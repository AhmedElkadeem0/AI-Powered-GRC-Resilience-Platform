"""Test risk reassessment from receiver events with synthetic records and disposable databases."""
import json
import sqlite3
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

import test_finding_service as api03
from test_finding_service import SECOND
from test_incident_service import BLOCK, EVIDENCE, FINDING, OTHER_ID, ROOT, exposed, reviewable

from incident_service import make_server
from risk_updates import (create_disposable, current_evidence, prepare, process_all, process_event, read_mappings,
                          read_scoring_policy, report)

BASELINE = ("risks", "controls", "risk_controls", "illustrative_review")
COMPUTED = ("risk_events", "risk_assessments", "risk_audit", "risk_source")
GRANT_RISK = "RISK-SYN-001"
REPAIR, RETEST = "evidence:fixture-retest", "evidence:fixture-second-retest"
# RISK-001 has no shipped mapping. Tests use this one to show what its rule accepts.
TENANT_READ = {"risk_id": "RISK-001", "control_id": "CTRL-001"}
REVIEW = {"repair": {"ref": REPAIR, "performed_by": "portal-team", "observed_at": "2026-12-23T12:10:00Z"},
          "retest": {"ref": RETEST, "performed_by": "independent-tester", "observed_at": "2026-12-23T12:20:00Z",
                     "check": "third_party_grant"}}


def review(part=None, **changes):
    result = deepcopy(REVIEW)
    if part:
        result[part] |= changes
    return result


class RiskUpdateTest(api03.FindingServiceTest):
    def setUp(self):
        super().setUp()
        self.register = self.database.with_name("register.sqlite3")
        create_disposable(self.register)
        self.baseline = self.stored(BASELINE)
        prepare(self.register)
        self.mappings, self.policy = read_mappings(), read_scoring_policy()

    def tearDown(self):
        self.assertEqual(self.stored(BASELINE), self.baseline, "The baseline register changed")

    def stored(self, tables=COMPUTED):
        with closing(sqlite3.connect(self.register)) as db:
            return {table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() for table in tables}

    def run_all(self):
        return process_all(self.register, self.database, self.mappings, self.policy)

    def run_event(self, stream, event_id):
        return process_event(stream, event_id, self.register, self.database, self.mappings, self.policy)

    def scores(self, risk=GRANT_RISK):
        """Return every inherent and residual score of a risk, oldest first."""
        with closing(sqlite3.connect(self.register)) as db:
            return db.execute("SELECT inherent_score, residual_score FROM risk_assessments "
                              "WHERE risk_id = ? ORDER BY assessment_id", (risk,)).fetchall()

    def current(self, risk=GRANT_RISK):
        return next(item for item in report(self.register)["risks"] if item["risk_id"] == risk)

    def changes(self):
        return [row[3] for row in self.stored()["risk_audit"]]

    def reasons(self):
        return [(row["stream"], row["event_id"], row["reason"]) for row in report(self.register)["pending_review"]]

    def map_second(self, **changes):
        self.mappings[SECOND] = self.mappings[FINDING] | {"finding_id": SECOND} | changes

    def remediate(self, **changes):
        record = deepcopy(self.second)
        record["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
        return record | {"revision": 3, "mttr_sec": 480, "residual_status": "remediation_observed",
                         "remediation_evidence_refs": [REPAIR, RETEST]} | changes

    def assert_one_audit_each(self):
        rows = self.stored()
        self.assertEqual([row[1] for row in rows["risk_audit"] if row[3] == "assessed"],
                         [row[0] for row in rows["risk_assessments"]])


class FindingUpdateTest(RiskUpdateTest):
    def test_mapped_finding_updates_inherent_risk_once(self):
        self.assertEqual({item["assessment"] for item in report(self.register)["risks"]}, {"pending"})
        self.accept_finding(self.finding)
        self.assertEqual(self.run_all(), {("finding", 1): "assessed"})
        # Without treatment evidence, residual risk equals inherent risk.
        self.assertEqual(self.scores(), [(9, 9)])
        before = self.stored()
        self.assertEqual(self.run_event("finding", 1), "duplicate")
        self.assertEqual(self.submit(self.sarif, content_type=api03.SARIF)[0], 200)
        self.assertEqual(self.run_all(), {})
        self.assertEqual(self.stored(), before)
        self.assert_one_audit_each()

    def test_other_risks_stay_pending(self):
        self.accept_finding(self.finding)
        self.run_all()
        pending = [item["risk_id"] for item in report(self.register)["risks"] if item["assessment"] == "pending"]
        self.assertEqual(pending, ["RISK-001", "RISK-002", "RISK-003", "RISK-004", "RISK-005"])

    def test_assessment_records_its_evidence_and_policy(self):
        self.accept_finding(self.finding)
        self.run_all()
        with closing(sqlite3.connect(self.register)) as db:
            policy = db.execute("SELECT policy_id, policy_version, policy_status FROM risk_assessments").fetchone()
            evidence = current_evidence(db, GRANT_RISK)
        self.assertEqual(policy, ("synthetic-test-risk-scoring", "2", "synthetic_test"))
        self.assertEqual([(item["finding_id"], item["control_id"], item["evidence_refs"]) for item in evidence],
                         [(FINDING, "CTRL-SYN-001", ["evidence:fixture-review"])])

    def test_second_finding_with_the_same_score(self):
        self.map_second()
        self.accept_finding(self.finding)
        self.accept_finding(self.other, (SECOND,))
        self.assertEqual(self.run_all(), {("finding", 1): "assessed", ("finding", 2): "evidence_only"})
        self.assertEqual(self.scores(), [(9, 9)])
        self.assertEqual([item["finding_id"] for item in self.current()["evidence"]], [FINDING, SECOND])

    def test_classification_is_not_an_input(self):
        severe, store = reviewable(OTHER_ID, 3, cwe_id="CWE-89", stride_category="elevation_of_privilege",
                                   mitre_technique_id="T1190",
                                   cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.server.evidence |= store
        self.mappings[OTHER_ID] = self.mappings[FINDING] | {"finding_id": OTHER_ID}
        self.accept_finding(severe, (OTHER_ID,))
        self.run_all()
        self.assertEqual(self.scores(), [(9, 9)])


class PendingReviewTest(RiskUpdateTest):
    def test_unmapped_finding_on_the_same_asset(self):
        self.accept_finding(self.other, (SECOND,))
        self.assertEqual(self.other["target_asset"], "merchant-portal")
        self.assertEqual(self.run_all(), {("finding", 1): "pending_review"})
        self.assertEqual(self.reasons(), [("finding", 1, "unmapped_finding")])
        self.assertEqual(self.scores(), [])
        self.assertEqual(self.run_all(), {})
        # An approved mapping releases the same event, once.
        self.map_second()
        self.assertEqual(self.run_all(), {("finding", 1): "assessed"})
        self.assertEqual(self.run_all(), {})
        self.assertEqual((self.scores(), self.reasons()), ([(9, 9)], []))

    def test_unsuitable_mapping(self):
        self.accept_finding(self.finding)
        approved = self.mappings[FINDING]
        for reason, change in {"mapping_not_approved": {"status": "proposed"},
                               "unknown_risk_or_control": {"control_id": "CTRL-002"},
                               "asset_mismatch": {"risk_id": "RISK-002", "control_id": "CTRL-002"}}.items():
            with self.subTest(reason):
                self.mappings[FINDING] = approved | change
                self.run_all()
                self.assertEqual((self.reasons(), self.scores()), ([("finding", 1, reason)], []))

    def test_no_applicable_policy(self):
        self.accept_finding(self.finding)
        selected = self.policy
        for policy in (None, selected | {"risks": {}}):
            self.policy = policy
            self.run_all()
            self.assertEqual((self.reasons(), self.scores()), ([("finding", 1, "no_applicable_policy")], []))
        self.policy = selected
        self.run_all()
        self.assertEqual(self.scores(), [(9, 9)])

    def test_pending_link(self):
        self.accept(self.first, self.second)
        self.run_all()
        self.assertEqual(self.reasons(), [("incident", 2, "link_pending")])
        self.assertEqual(self.scores(), [])

    def test_incident_without_a_finding(self):
        self.accept(self.first)
        self.assertEqual(self.run_all(), {("incident", 1): "pending_review"})
        self.assertEqual((self.reasons(), self.scores()), ([("incident", 1, "no_linked_finding")], []))

    def test_mismatched_link(self):
        self.first.update(target_asset="pay-api", finding_ids=[FINDING], mttd_sec=None)
        self.first["timeline"]["started_at"] = None
        self.accept(self.first)
        self.accept_finding(self.finding)
        self.run_all()
        self.assertEqual(self.reasons(), [("incident", 1, "link_mismatch")])
        self.assertEqual(self.scores(), [(9, 9)])

    def test_incident_linked_to_an_unmapped_finding(self):
        self.accept_finding(self.finding)
        self.run_all()
        self.accept_finding(self.other, (SECOND,))
        self.second["finding_ids"] = [SECOND]
        self.accept(self.first, self.second)
        self.run_all()
        self.assertEqual(self.reasons(), [("finding", 2, "unmapped_finding"), ("incident", 2, "unmapped_finding")])
        self.assertEqual(self.scores(), [(9, 9)])


class IncidentUpdateTest(RiskUpdateTest):
    def setUp(self):
        super().setUp()
        self.accept_finding(self.finding)
        self.run_all()

    def test_containment_changes_only_residual_risk(self):
        self.accept(self.first, self.second)
        self.assertEqual(self.run_all(), {("incident", 1): "superseded", ("incident", 2): "assessed"})
        self.assertEqual(self.scores(), [(9, 9), (9, 6)])
        self.assert_one_audit_each()
        before, after = (json.loads(value) for value in self.stored()["risk_audit"][1][4:6])
        self.assertEqual({key for key in after if after[key] != before[key]}, {"residual_likelihood", "residual_score"})

    def test_rollback_removes_the_credit_and_keeps_history(self):
        self.accept(self.first, self.second)
        self.run_all()
        history = self.stored()
        self.accept(self.third)
        self.assertEqual(self.run_all(), {("incident", 3): "assessed"})
        self.assertEqual(self.scores(), [(9, 9), (9, 6), (9, 9)])
        for table, rows in history.items():
            self.assertEqual([row for row in self.stored()[table] if row in rows], rows)
        self.assert_one_audit_each()

    def test_older_revision_cannot_replace_a_newer_assessment(self):
        self.accept(self.first, self.second, self.third)
        # The containment event is processed only after the rollback was assessed.
        self.assertEqual(self.run_event("incident", 3), "evidence_only")
        self.assertEqual([self.run_event("incident", event) for event in (2, 1)], ["superseded"] * 2)
        self.assertEqual(self.scores(), [(9, 9)])

    def test_late_older_event_keeps_the_newer_score(self):
        self.accept(self.first, self.second, self.remediate(residual_status="unknown"))
        self.mappings[FINDING]["remediation"] = review()
        self.accept(self.remediate(revision=4))
        self.assertEqual(self.run_event("incident", 4), "assessed")
        self.assertEqual([self.run_event("incident", event) for event in (3, 2, 1)], ["superseded"] * 3)
        self.assertEqual(self.scores(), [(9, 9), (9, 3)])

    def test_dropped_link_removes_the_credit(self):
        self.accept(self.first, self.second)
        self.run_all()
        self.accept(self.second | {"revision": 3, "finding_ids": []})
        self.run_all()
        self.assertEqual(self.scores(), [(9, 9), (9, 6), (9, 9)])

    def test_containment_without_relevant_or_current_effect(self):
        claim = exposed(self.second)
        for name, first, second in (("unlisted action", self.first, self.second),
                                    ("exposure observed", self.first | {"incident_id": claim["incident_id"]}, claim),
                                    ("unknown outcome", self.first, self.second | {"residual_status": "unknown"})):
            with self.subTest(name):
                actions = ["block_ip"] if name == "unlisted action" else ["revoke_grant"]
                self.mappings[FINDING]["containment_actions"] = actions
                self.accept(first, second)
                self.run_all()
                self.assertEqual(self.scores(), [(9, 9)])
            self.doCleanups()
            self.setUp()

    def test_remediation_needs_a_reviewed_repair_and_retest(self):
        self.accept(self.first, self.second, self.remediate())
        self.run_all()
        self.assertEqual(self.scores()[-1], (9, 6))
        self.mappings[FINDING]["remediation"] = review()
        self.accept(self.remediate(revision=4))
        self.run_all()
        self.assertEqual(self.scores()[-1], (9, 3))
        self.assertEqual({item["register_status"] for item in report(self.register)["risks"]}, {"open"})

    def test_untreated_finding_or_incident_decides(self):
        self.map_second()
        self.accept(self.first, self.second)
        self.run_all()
        self.assertEqual(self.scores()[-1], (9, 6))
        self.accept_finding(self.other, (SECOND,))
        self.run_all()
        self.assertEqual(self.scores()[-1], (9, 9))
        twin = self.second | {"incident_id": OTHER_ID, "finding_ids": [SECOND]}
        self.accept(self.first | {"incident_id": OTHER_ID}, twin)
        self.run_all()
        self.assertEqual(self.scores()[-1], (9, 6))
        self.accept(self.first | {"incident_id": SECOND, "finding_ids": [FINDING]})
        self.run_all()
        self.assertEqual(self.scores()[-1], (9, 9))


class OrderTest(RiskUpdateTest):
    def test_both_arrival_orders_converge(self):
        results = []
        for finding_first in (True, False):
            for stepwise in (True, False):
                with self.subTest(finding_first=finding_first, stepwise=stepwise):
                    steps = [lambda: self.accept(self.first), lambda: self.accept(self.second)]
                    steps.insert(0 if finding_first else 2, lambda: self.accept_finding(self.finding))
                    for step in steps:
                        step()
                        if stepwise:
                            self.run_all()
                    self.run_all()
                    self.assertEqual(self.scores()[-1], (9, 6))
                    self.assertEqual(self.reasons(), [])
                    results.append(self.current())
                self.tearDown()
                self.doCleanups()
                self.setUp()
        self.assertEqual(len(results), 4)
        self.assertTrue(all(result == results[0] for result in results))

    def test_late_finding_uses_the_latest_revision(self):
        self.accept(self.first, self.second, self.third)
        self.run_all()
        self.accept_finding(self.finding)
        self.run_all()
        self.assertEqual(self.scores(), [(9, 9)])

    def test_incident_waits_for_the_finding_event(self):
        self.accept_finding(self.finding)
        self.accept(self.first, self.second)
        self.assertEqual(self.run_event("incident", 2), "pending_review")
        self.assertEqual(self.reasons(), [("incident", 2, "finding_not_processed")])
        self.run_all()
        self.assertEqual((self.scores(), self.reasons()), ([(9, 6)], []))

    def test_same_number_in_both_streams(self):
        self.accept(self.first | {"finding_ids": [FINDING]})
        self.accept_finding(self.finding)
        self.assertEqual(self.run_all(), {("finding", 1): "assessed", ("incident", 1): "no_change"})
        self.assertEqual([row[:2] for row in self.stored()["risk_events"]], [("finding", 1), ("incident", 1)])


class TransactionTest(RiskUpdateTest):
    def setUp(self):
        super().setUp()
        self.accept(self.first, self.second)
        self.accept_finding(self.finding)

    def test_concurrent_processing(self):
        with ThreadPoolExecutor(8) as pool:
            outcomes = list(pool.map(lambda _: self.run_event("finding", 1), range(8)))
        self.assertEqual(sorted(outcomes), ["assessed"] + ["duplicate"] * 7)
        with ThreadPoolExecutor(8) as pool:
            for future in [pool.submit(self.run_all) for _ in range(8)]:
                future.result()
        self.assertEqual(self.scores(), [(9, 6)])
        self.assertEqual(len(self.stored()["risk_events"]), 3)
        self.assert_one_audit_each()

    def test_failed_write_is_retried_once(self):
        empty = self.stored()
        for table in ("risk_assessments", "risk_audit"):
            with self.subTest(table):
                with closing(sqlite3.connect(self.register)) as db:
                    db.execute(f"CREATE TRIGGER broken BEFORE INSERT ON {table} "
                               "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
                with self.assertRaisesRegex(sqlite3.Error, "synthetic failure"):
                    self.run_all()
                self.assertEqual(self.stored(), empty)
                with closing(sqlite3.connect(self.register)) as db:
                    db.execute("DROP TRIGGER broken")
        self.assertEqual(self.run_all()[("finding", 1)], "assessed")
        self.assertEqual(self.run_all(), {})
        self.assertEqual(self.scores(), [(9, 6)])
        self.assert_one_audit_each()

    def test_process_killed_before_the_commit(self):
        empty = self.stored()
        # normalize() first runs after the event marker is written and before the commit.
        script = ("import os, sys; sys.path.insert(0, sys.argv[1]); import risk_updates as r; "
                  "r.normalize = lambda _: os._exit(9); "
                  "r.process_event('finding', 1, sys.argv[2], sys.argv[3], r.read_mappings(), r.read_scoring_policy())")
        done = subprocess.run([sys.executable, "-c", script, ROOT / "grc", self.register, self.database])
        self.assertEqual(done.returncode, 9)
        self.assertEqual(self.stored(), empty)
        self.assertEqual(self.run_event("finding", 1), "assessed")
        self.assertEqual(self.run_event("finding", 1), "duplicate")
        self.assert_one_audit_each()

    def test_changed_event_is_refused(self):
        self.run_all()
        before = self.stored()
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("PRAGMA foreign_keys = OFF")
            db.execute("UPDATE finding_events SET finding_id = ?", (OTHER_ID,))
            db.commit()
        with self.assertRaisesRegex(ValueError, "other evidence"):
            self.run_event("finding", 1)
        self.assertEqual(self.stored(), before)

    def test_history_is_append_only(self):
        self.run_all()
        with closing(sqlite3.connect(self.register)) as db:
            for statement in ("UPDATE risk_assessments SET residual_score = 1", "DELETE FROM risk_assessments",
                              "UPDATE risk_audit SET evidence = ''", "DELETE FROM risk_audit"):
                with self.subTest(statement), self.assertRaisesRegex(sqlite3.Error, "append-only"):
                    db.execute(statement)

    def test_policy_change_applies_at_the_next_event(self):
        self.run_all()
        self.policy |= {"version": "3", "likelihood": {"exposed": 3, "contained": 1, "remediated": 1}}
        self.assertEqual(self.run_all(), {})
        self.accept(self.third)
        self.run_all()
        self.assertEqual([row[8] for row in self.stored()["risk_assessments"]], ["2", "3"])


class EvidenceOnlyTest(RiskUpdateTest):
    def setUp(self):
        super().setUp()
        self.accept_finding(self.finding)
        self.accept(self.first, self.second)
        self.run_all()

    def test_distinct_event_updates_the_evidence(self):
        before = self.stored()
        self.accept(self.second | {"revision": 3})
        self.assertEqual(self.run_all(), {("incident", 3): "evidence_only"})
        rows = self.stored()
        self.assertEqual(rows["risk_assessments"], before["risk_assessments"])
        self.assertEqual(rows["risk_audit"][:-1], before["risk_audit"])
        added = rows["risk_audit"][-1]
        self.assertEqual((added[1], added[3], added[7:9]), (before["risk_assessments"][-1][0], "evidence_only",
                                                            ("incident", 3)))
        self.assertEqual(added[4], added[5])
        self.assertEqual(self.current()["evidence"][0]["incidents"][0]["revision"], 3)
        # The evidence behind the earlier assessment stays in its own audit record.
        self.assertEqual(json.loads(before["risk_audit"][-1][6])[0]["incidents"][0]["revision"], 2)

    def test_exact_replay_writes_nothing(self):
        third = self.second | {"revision": 3}
        self.accept(third)
        self.run_all()
        before = self.register.read_bytes()
        self.assertEqual(self.post(third)[0], 200)
        self.assertEqual(self.submit(self.finding)[0], 200)
        self.assertEqual(self.run_all(), {})
        self.assertEqual([self.run_event(*event) for event in (("finding", 1), ("incident", 2), ("incident", 3))],
                         ["duplicate"] * 3)
        self.assertEqual(self.register.read_bytes(), before)


class BaselineRiskTest(RiskUpdateTest):
    def pristine(self):
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript((ROOT / "grc/risk_register.sql").read_text(encoding="utf-8"))
            return {table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() for table in BASELINE}

    def test_grant_lifecycle_leaves_the_baseline_alone(self):
        pristine = self.pristine()
        self.accept_finding(self.finding)
        self.accept(self.first)
        self.run_all()
        for revision in (self.second, self.third):
            self.accept(revision)
            self.run_all()
        self.assertEqual(self.scores(), [(9, 9), (9, 6), (9, 9)])
        self.assertEqual(self.scores("RISK-001"), [])
        self.assertEqual(self.current("RISK-001"), {"risk_id": "RISK-001", "register_status": "open",
                                                    "assessment": "pending", "evidence": None})
        after = self.stored(BASELINE)
        self.assertEqual({table: rows[:len(pristine[table])] for table, rows in after.items()}, pristine)
        self.assertEqual({table: len(rows) - len(pristine[table]) for table, rows in after.items()},
                         {"risks": 1, "controls": 1, "risk_controls": 1, "illustrative_review": 0})

    def test_grant_revocation_alone_never_lowers_risk_001(self):
        # Even a mapping that lists the action gives RISK-001 no containment credit.
        self.mappings[FINDING] |= TENANT_READ
        self.accept_finding(self.finding)
        self.run_all()
        self.accept(self.first, self.second)
        self.assertEqual(self.run_all()[("incident", 2)], "evidence_only")
        self.assertEqual(self.scores("RISK-001"), [(9, 9)])

    def test_risk_001_needs_the_repair_and_an_independent_cross_tenant_retest(self):
        complete = review("retest", check="cross_tenant_read")
        cases = {
            "no review": None, "retest of the grant only": review(),
            "same performer": complete | {"repair": REVIEW["repair"] | {"performed_by": "independent-tester"}},
            "unknown performer": complete | {"repair": REVIEW["repair"] | {"performed_by": ""}},
            "retest before the repair": complete | {"repair": REVIEW["repair"] | {"observed_at": "2026-12-23T12:30:00Z"}},
            "one record for both": complete | {"repair": REVIEW["repair"] | {"ref": RETEST}},
            "uncited repair": complete | {"repair": REVIEW["repair"] | {"ref": "evidence:fixture-late-retest"}},
            "uncited retest": complete | {"retest": complete["retest"] | {"ref": "evidence:fixture-late-retest"}},
            "complete": complete,
        }
        for name, remediation in cases.items():
            with self.subTest(name):
                self.mappings[FINDING] |= TENANT_READ | {"remediation": remediation}
                self.accept_finding(self.finding)
                self.run_all()
                self.accept(self.first, self.second, self.remediate())
                self.run_all()
                self.assertEqual(self.scores("RISK-001"), [(9, 9), (9, 3)] if name == "complete" else [(9, 9)])
                self.assertEqual(self.current("RISK-001")["register_status"], "open")
            self.tearDown()
            self.doCleanups()
            self.setUp()


class SyntheticScoringTest(RiskUpdateTest):
    def test_working_register_refuses_synthetic_scoring(self):
        self.accept_finding(self.finding)
        self.register = self.database.with_name("working.sqlite3")
        with closing(sqlite3.connect(self.register)) as db:
            db.executescript((ROOT / "grc/risk_register.sql").read_text(encoding="utf-8"))
        prepare(self.register)
        self.baseline, before = self.stored(BASELINE), self.stored()
        for run in (self.run_all, lambda: self.run_event("finding", 1)):
            with self.assertRaisesRegex(ValueError, "disposable"):
                run()
        self.assertEqual(self.stored(), before)

    def test_command_scores_only_when_asked(self):
        self.accept_finding(self.finding)
        command = [sys.executable, ROOT / "grc/risk_updates.py", "--register", self.register,
                   "--receiver", self.database]
        first = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertIn("finding event 1: pending_review", first.stdout)
        self.assertEqual((self.scores(), self.reasons()), ([], [("finding", 1, "no_applicable_policy")]))
        second = subprocess.run([*command, "--synthetic-scoring"], capture_output=True, text=True, check=True)
        self.assertIn("finding event 1: assessed", second.stdout)
        self.assertEqual(self.scores(), [(9, 9)])

    def test_disposable_register_is_always_new(self):
        with self.assertRaises(FileExistsError):
            create_disposable(self.register)


class SourceIdentityTest(RiskUpdateTest):
    def setUp(self):
        super().setUp()
        self.accept_finding(self.finding)
        self.accept(self.first, self.second)
        self.run_all()
        self.original = self.database

    def replace_source(self):
        """Give the same requests to a new receiver, so it reuses every event ID and subject."""
        self.database = self.original.with_name("replacement.sqlite3")
        make_server(port=0, database=self.database, incident_token="a", finding_token="b").server_close()
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("ATTACH ? AS original", (str(self.original),))
            for table in ("findings", "finding_events", "incident_revisions", "incident_finding_links",
                          "incident_events"):
                db.execute(f"INSERT INTO {table} SELECT * FROM original.{table}")
            db.commit()

    def test_replacement_with_the_same_event_ids(self):
        before = self.register.read_bytes()
        self.replace_source()
        # Every ID is settled, so filtering first would have hidden the replacement.
        for run in (self.run_all, lambda: self.run_event("finding", 1), lambda: self.run_event("incident", 2)):
            with self.assertRaisesRegex(ValueError, "another receiver"):
                run()
        self.assertEqual(self.register.read_bytes(), before)
        self.database = self.original
        self.assertEqual(self.run_all(), {})

    def test_replacement_with_a_new_event(self):
        before = self.register.read_bytes()
        self.replace_source()
        self.server.database = self.database
        self.accept(self.third)
        with self.assertRaisesRegex(ValueError, "another receiver"):
            self.run_all()
        with self.assertRaisesRegex(ValueError, "another receiver"):
            self.run_event("incident", 3)
        self.assertEqual(self.register.read_bytes(), before)

    def test_restart_keeps_the_identity(self):
        make_server(port=0, database=self.database, incident_token="a").server_close()
        self.assertEqual(self.run_all(), {})

    def test_source_without_an_identity(self):
        before = self.register.read_bytes()
        for statement in ("DELETE FROM receiver_identity", "DROP TABLE receiver_identity"):
            with closing(sqlite3.connect(self.database)) as db:
                db.execute(statement)
                db.commit()
            with self.subTest(statement), self.assertRaisesRegex(ValueError, "no identity"):
                self.run_all()
        self.assertEqual(self.register.read_bytes(), before)


class ConfigurationTest(unittest.TestCase):
    def test_invalid_files(self):
        policy, mapping = read_scoring_policy(), read_mappings()[FINDING]
        with TemporaryDirectory() as folder:
            path = Path(folder) / "file.json"
            self.assertIsNone(read_scoring_policy(path))
            for change in ({"status": "production"}, {"likelihood": {"exposed": 1, "contained": 2, "remediated": 1}},
                           {"impact": {"high": 0}}, {"risks": {"RISK-001": policy["risks"][GRANT_RISK]}},
                           {"risks": {"RISK-001": {"credit": ["remediated"], "retest": "third_party_grant"}}}):
                path.write_text(json.dumps(policy | change))
                with self.subTest(change), self.assertRaises(ValueError):
                    read_scoring_policy(path)
            for rows in ([mapping | {"approval_ref": ""}], [mapping, mapping], [mapping | {"extra": 1}],
                         [mapping | {"remediation": {"repair": REVIEW["repair"]}}]):
                path.write_text(json.dumps({"mappings": rows}))
                with self.subTest(rows), self.assertRaises(ValueError):
                    read_mappings(path)

    def test_register_must_exist(self):
        with TemporaryDirectory() as folder, self.assertRaises(FileNotFoundError):
            prepare(Path(folder) / "missing.sqlite3")


if __name__ == "__main__":
    unittest.main()
