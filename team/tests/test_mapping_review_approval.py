"""Test Phase 5 approval: identity, roles, delegation and the eligibility checks, against fixture sources.

Identities come from a fixture stub that maps account IDs to stable person IDs. Role assignments and delegations are
synthetic rows in each disposable database. Every control, record and person is synthetic and unrelated to CTRL-001.
The passing path runs only in T3.0, in its own database. Every other case starts from the same eligible record,
changes one thing, and must be refused without writing an approval event.
"""
import json
import sys
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "grc"), str(ROOT / "tests")]

from mapping_review import (ApprovalRefused, add_condition_name, approval_refusal, close_flag_on_successor, connect,
                            flag_test_evidence, migrate, record_approval, record_row, save_snapshot, snapshot_digest,
                            submit_record)
from test_mapping_review_records import CONTROLS, FIXTURE as RECORDS

SOURCES = json.loads((ROOT / "shared/fixtures/mapping-review-identities.json").read_text(encoding="utf-8"))
REREVIEW = json.loads((ROOT / "shared/fixtures/mapping-review-rereview.json").read_text(encoding="utf-8"))
CONDITIONS = REREVIEW["conditions"]
identity = SOURCES["accounts"].get  # The fixture stub: the verified person ID of an account, or None.
# The trusted source of the conditions each synthetic mapping depends on, keyed by proposal_id. None if unknown.
requirements = SOURCES["condition_requirements"].get
REVIEWED = datetime(2027, 1, 4, 9, 0, tzinfo=timezone.utc)
NOW = datetime(2027, 1, 11, 9, 0, tzinfo=timezone.utc)
PROPOSAL = "SYN-CTRL-200/SYN-CLAUSE-9/A"
RECORD = f"{PROPOSAL}/1"
CONFIRMED = [{"name": "gdpr_applicability", "status": "confirmed", "evidence_ref": "evidence:syn-assessment",
              "resolved_on": "2027-01-03"},
             {"name": "enforcement_verified", "status": "confirmed", "evidence_ref": "evidence:syn-test-run",
              "resolved_on": "2027-01-03"}]
LEAD, LEAD_ALT, REVIEWER_ALT = "acct-syn-grc-lead", "acct-syn-grc-lead-alt", "acct-syn-grc-reviewer-alt"


def fixed(moment):
    return lambda: moment


def eligible(record_id=RECORD, supersedes=None, **changes):
    """The standalone eligible synthetic record: supported, with an SRS relationship and confirmed conditions."""
    row = RECORDS["record"] | {
        "record_id": record_id, "proposal_id": PROPOSAL, "supersedes": supersedes,
        "supersession_reason": "synthetic re-review" if supersedes else None, "control_id": "SYN-CTRL-200",
        "control_version_id": "SYN-CTRL-200/v1", "control_snapshot_sha256": snapshot_digest(CONTROLS["plain"]),
        "clause_id": "SYN-CLAUSE-9", "review_outcome": "mapping_supported", "srs_relationship": "Partially Overlapping",
        "conditions": json.dumps(CONFIRMED), "reviewer_role": "GRC Reviewer",
        "reviewer_account_id": "acct-syn-grc-reviewer", "reviewer_person_id": "person-syn-grc-reviewer",
        "reviewer_delegation_ref": None}
    return row | changes


def build(database, **changes):
    """A disposable register holding only the fixture sources, one synthetic control and the eligible record."""
    migrate(database)
    save_snapshot(database, json.dumps(CONTROLS["plain"]), now=REVIEWED)
    for entry in CONDITIONS:
        add_condition_name(database, identity, LEAD, "GRC Lead", clock=fixed(REVIEWED), **entry)
    with closing(connect(database)) as db:
        for table in ("role_assignments", "delegations", "delegation_revocations"):
            for row in SOURCES[table]:
                db.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                           tuple(row.values()))
    submit_record(database, eligible(**changes), now=REVIEWED)


class ApprovalTestCase(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.database = self.folder / "approval_register.sqlite3"

    def table(self, name):
        with closing(connect(self.database)) as db:
            return db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()

    def state(self):
        return [self.table(name) for name in ("review_records", "approval_events", "rereview_flags",
                                              "rereview_closures", "delegations", "delegation_revocations")]

    def assert_refused(self, check, account=LEAD, role="GRC Lead", delegation=None, record_id=RECORD):
        """The approval is refused naming the check, the read-only check agrees, and nothing is written."""
        before = self.state()
        with self.assertRaises(ApprovalRefused) as raised:
            record_approval(self.database, identity, requirements, account, record_id, role, delegation,
                            clock=fixed(NOW))
        self.assertEqual(raised.exception.check, check, str(raised.exception))
        self.assertEqual(approval_refusal(self.database, identity, requirements, account, record_id, role, delegation,
                                          clock=fixed(NOW)).check, check)
        self.assertEqual(self.state(), before)
        self.assertEqual(self.table("approval_events"), [])

    def assert_would_pass(self, account=LEAD, role="GRC Lead", delegation=None, record_id=RECORD):
        """Every check passes. Only the read-only check runs, so no approval event is written outside T3.0."""
        self.assertIsNone(approval_refusal(self.database, identity, requirements, account, record_id, role,
                                           delegation, clock=fixed(NOW)))
        self.assertEqual(self.table("approval_events"), [])


class IsolatedPassingPathTest(ApprovalTestCase):
    def test_t3_0_one_approval_event_for_the_standalone_eligible_record(self):
        build(self.database)
        approval_id = record_approval(self.database, identity, requirements, LEAD, RECORD, "GRC Lead",
                                      clock=fixed(NOW))
        self.assertEqual(self.table("approval_events"), [(
            approval_id, RECORD, "GRC Reviewer", "acct-syn-grc-reviewer", "person-syn-grc-reviewer", None,
            "GRC Lead", LEAD, "person-syn-grc-lead", None, NOW.isoformat())])
        records = self.table("review_records")
        self.assertEqual([row[0] for row in records], [RECORD])
        self.assertFalse([row for row in records if "CTRL-001" in row[0] or "CTRL-001" in row[4]])
        # The record itself is unchanged by the approval.
        with closing(connect(self.database)) as db:
            columns = [column[1] for column in db.execute("PRAGMA table_info(review_records)")]
        self.assertEqual(dict(zip(columns, records[0])), record_row(eligible(), REVIEWED))


class EligibilityRefusalTest(ApprovalTestCase):
    def test_t3_1_a_superseded_record(self):
        build(self.database)
        submit_record(self.database, eligible(f"{PROPOSAL}/2", supersedes=RECORD), now=REVIEWED)
        self.assert_refused("current_decision")

    def test_t3_2_no_srs_relationship(self):
        build(self.database, srs_relationship=None)
        self.assert_refused("srs_relationship")

    def test_t3_3a_a_dependent_condition_is_unconfirmed(self):
        build(self.database, conditions=json.dumps([CONFIRMED[0], {"name": "enforcement_verified",
                                                                  "status": "unconfirmed"}]))
        self.assert_refused("conditions")

    def test_t3_3b_gdpr_applicability_is_ruled_out(self):
        build(self.database, conditions=json.dumps([CONFIRMED[0] | {"status": "ruled_out"}, CONFIRMED[1]]))
        self.assert_refused("conditions")

    def test_t3_3c_a_resolved_condition_without_evidence_or_date(self):
        # Submission refuses such conditions, so these rows are written directly to test the approval check alone.
        for name, broken in (("no evidence", {"evidence_ref": None}), ("no date", {"resolved_on": None})):
            with self.subTest(name):
                self.database = self.folder / f"{name.replace(' ', '_')}.sqlite3"
                build(self.database)
                condition = {key: value for key, value in (CONFIRMED[1] | broken).items() if value is not None}
                row = record_row(eligible(f"{PROPOSAL}/2", supersedes=RECORD,
                                          conditions=json.dumps([CONFIRMED[0], condition])), REVIEWED)
                with closing(connect(self.database)) as db:
                    db.execute(f"INSERT INTO review_records ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                               tuple(row.values()))
                self.assert_refused("conditions", record_id=f"{PROPOSAL}/2")

    def test_t3_4_an_open_flag_on_the_record(self):
        build(self.database)
        flag_test_evidence(self.database, RECORD, "Synthetic run changes the conclusion.", "evidence:syn",
                           clock=fixed(REVIEWED))
        self.assert_refused("open_flags")

    def test_an_unresolved_flag_on_an_earlier_decision_blocks_the_current_one(self):
        build(self.database)
        flag_id = flag_test_evidence(self.database, RECORD, "Synthetic run changes the conclusion.", "evidence:syn",
                                     clock=fixed(REVIEWED))
        submit_record(self.database, eligible(f"{PROPOSAL}/2", supersedes=RECORD), now=REVIEWED)
        refusal = approval_refusal(self.database, identity, requirements, LEAD, f"{PROPOSAL}/2", "GRC Lead",
                                   clock=fixed(NOW))
        self.assertIn(RECORD, str(refusal))
        self.assert_refused("open_flags", record_id=f"{PROPOSAL}/2")
        close_flag_on_successor(self.database, identity, "acct-syn-grc-reviewer", "GRC Reviewer", flag_id,
                                f"{PROPOSAL}/2", "Synthetic: /2 reflects the new run.", "evidence:syn-review",
                                clock=fixed(NOW))
        self.assert_would_pass(record_id=f"{PROPOSAL}/2")

    def test_t3_9_insufficient_evidence_has_no_approval_path(self):
        build(self.database, review_outcome="insufficient_evidence", srs_relationship=None)
        self.assert_refused("outcome")
        self.assert_refused("outcome", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-acting-approval")

    def test_a_proposed_record_is_refused(self):
        build(self.database, review_state="proposed")
        self.assert_refused("review_state")

    def test_a_missing_record(self):
        build(self.database)
        self.assert_refused("record", record_id=f"{PROPOSAL}/9")


class IdentityAndSeparationTest(ApprovalTestCase):
    def setUp(self):
        super().setUp()
        build(self.database)

    def test_t3_5_the_reviewer_cannot_approve_from_another_account(self):
        self.assert_refused("separation_of_duties", account=REVIEWER_ALT)
        self.assert_refused("separation_of_duties", account="acct-syn-grc-reviewer")

    def test_t3_6_an_unverifiable_approver(self):
        for account in ("acct-syn-unverified", "acct-syn-unknown", None):
            with self.subTest(account):
                self.assert_refused("identity", account=account)

    def test_t3_6_an_unverifiable_reviewer(self):
        cases = {"unverifiable account": {"reviewer_account_id": "acct-syn-unverified"},
                 "account of another person": {"reviewer_account_id": "acct-syn-outsider"}}
        for name, changes in cases.items():
            with self.subTest(name):
                self.database = self.folder / f"{name.replace(' ', '_')}.sqlite3"
                build(self.database, **changes)
                self.assert_refused("identity")

    def test_the_same_person_through_two_accounts_is_one_person(self):
        self.assert_would_pass(account=LEAD_ALT)


class AuthorityTest(ApprovalTestCase):
    def setUp(self):
        super().setUp()
        build(self.database)

    def test_t3_7_the_grc_lead_cannot_approve_a_decision_they_reviewed(self):
        self.database = self.folder / "lead_reviewed.sqlite3"
        build(self.database, reviewer_account_id=LEAD, reviewer_person_id="person-syn-grc-lead")
        self.assert_refused("separation_of_duties", account=LEAD_ALT)

    def test_the_approver_must_hold_the_grc_lead_role(self):
        self.assert_refused("role", account="acct-syn-outsider")
        self.assert_refused("role", account="acct-syn-project-lead")
        self.assert_refused("role", role="GRC Reviewer")
        self.assert_refused("role", role="GRC Lead", delegation="delegation-syn-acting-approval",
                            account="acct-syn-acting-lead")

    def test_t3_8a_acting_grc_lead_without_a_delegation(self):
        self.assert_refused("delegation_missing", account="acct-syn-acting-lead", role="Acting GRC Lead")
        self.assert_refused("delegation_missing", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-unknown")

    def test_t3_8b_an_expired_delegation(self):
        self.assert_refused("delegation_expired", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-expired-approval")

    def test_t3_8c_a_revoked_delegation(self):
        self.assert_refused("delegation_revoked", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-revoked-approval")

    def test_t3_8d_a_delegation_out_of_scope(self):
        self.assert_refused("delegation_out_of_scope", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-review-only")
        self.assert_refused("delegation_out_of_scope", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-other-person")

    def test_an_acting_lead_delegation_recorded_after_the_approval(self):
        # Its window covers the approval, but it was only recorded the day after.
        self.assert_refused("delegation_not_yet_recorded", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-late-approval")

    def test_a_substitute_reviewer_delegation_recorded_after_the_review(self):
        # Its window covers the review, but it was only recorded the next day, before the approval.
        self.database = self.folder / "late_review.sqlite3"
        build(self.database, reviewer_role="Substitute GRC Reviewer",
              reviewer_account_id="acct-syn-substitute-reviewer", reviewer_person_id="person-syn-substitute-reviewer",
              reviewer_delegation_ref="delegation-syn-late-review")
        self.assert_refused("reviewer_delegation_not_yet_recorded")

    def test_a_delegation_granted_without_the_project_lead_role(self):
        self.assert_refused("delegation_invalid", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-unauthorised-delegator")
        # The delegator was Project Lead when the window began, but no longer when the delegation was recorded.
        self.assert_refused("delegation_invalid", account="acct-syn-acting-lead", role="Acting GRC Lead",
                            delegation="delegation-syn-former-delegator")

    def test_a_valid_acting_grc_lead_delegation_passes_every_check(self):
        self.assert_would_pass(account="acct-syn-acting-lead", role="Acting GRC Lead",
                               delegation="delegation-syn-acting-approval")
        # A revocation after the moment of action does not invalidate it.
        self.assert_would_pass(account="acct-syn-acting-lead", role="Acting GRC Lead",
                               delegation="delegation-syn-later-revoked-approval")

    def test_t3_10_a_substitute_reviewer_under_a_valid_delegation(self):
        self.database = self.folder / "substitute.sqlite3"
        build(self.database, reviewer_role="Substitute GRC Reviewer",
              reviewer_account_id="acct-syn-substitute-reviewer", reviewer_person_id="person-syn-substitute-reviewer",
              reviewer_delegation_ref="delegation-syn-substitute-review")
        self.assert_would_pass()
        with closing(connect(self.database)) as db:
            stored = db.execute("SELECT reviewer_role, reviewer_delegation_ref FROM review_records").fetchone()
        self.assertEqual(stored, ("Substitute GRC Reviewer", "delegation-syn-substitute-review"))

    def test_a_reviewer_without_role_or_valid_delegation(self):
        cases = {
            "no reviewer role": ("reviewer_role", {"reviewer_account_id": "acct-syn-outsider",
                                                   "reviewer_person_id": "person-syn-outsider"}),
            "substitute without delegation": ("reviewer_delegation_missing", {
                "reviewer_role": "Substitute GRC Reviewer", "reviewer_account_id": "acct-syn-substitute-reviewer",
                "reviewer_person_id": "person-syn-substitute-reviewer"}),
            "revoked before the review": ("reviewer_delegation_revoked", {
                "reviewer_role": "Substitute GRC Reviewer", "reviewer_account_id": "acct-syn-substitute-reviewer",
                "reviewer_person_id": "person-syn-substitute-reviewer",
                "reviewer_delegation_ref": "delegation-syn-revoked-review"}),
            "delegation for someone else": ("reviewer_delegation_out_of_scope", {
                "reviewer_role": "Substitute GRC Reviewer", "reviewer_account_id": "acct-syn-substitute-reviewer",
                "reviewer_person_id": "person-syn-substitute-reviewer",
                "reviewer_delegation_ref": "delegation-syn-review-only"}),
        }
        for name, (check, changes) in cases.items():
            with self.subTest(name):
                self.database = self.folder / f"{name.replace(' ', '_')}.sqlite3"
                build(self.database, **changes)
                self.assert_refused(check)


class RequiredConditionTest(ApprovalTestCase):
    """Required conditions come from the trusted fixture requirements for each proposal, not from the record."""

    def build_for(self, clause, conditions):
        proposal = f"SYN-CTRL-200/SYN-CLAUSE-{clause}/A"
        build(self.database, record_id=f"{proposal}/1", proposal_id=proposal, conditions=json.dumps(conditions))
        return f"{proposal}/1"

    def test_a_missing_required_condition_is_refused(self):
        cases = {"empty array": [], "only gdpr_applicability": [CONFIRMED[0]],
                 "only enforcement_verified": [CONFIRMED[1]]}
        for name, conditions in cases.items():
            with self.subTest(name):
                self.database = self.folder / f"{name.replace(' ', '_')}.sqlite3"
                self.assert_refused("conditions", record_id=self.build_for(9, conditions))

    def test_a_gdpr_dependent_mapping_needs_gdpr_applicability(self):
        self.assert_refused("conditions", record_id=self.build_for(8, [CONFIRMED[1]]))
        self.database = self.folder / "gdpr_present.sqlite3"
        self.assert_would_pass(record_id=self.build_for(8, [CONFIRMED[0]]))

    def test_an_enforcement_claim_needs_enforcement_verified_only(self):
        self.assert_would_pass(record_id=self.build_for(7, [CONFIRMED[1]]))
        self.database = self.folder / "enforcement_missing.sqlite3"
        self.assert_refused("conditions", record_id=self.build_for(7, []))

    def test_an_unrelated_mapping_requires_no_condition(self):
        self.assert_would_pass(record_id=self.build_for(6, []))
        # A condition the mapping does not depend on is not examined, even if unconfirmed.
        self.database = self.folder / "carried.sqlite3"
        self.assert_would_pass(record_id=self.build_for(6, [{"name": "gdpr_applicability", "status": "unconfirmed"}]))

    def test_requirements_must_be_known_and_registered(self):
        self.assert_refused("condition_requirements", record_id=self.build_for(5, CONFIRMED))
        self.database = self.folder / "unknown.sqlite3"
        self.assert_refused("condition_requirements", record_id=self.build_for(4, CONFIRMED))

    def test_a_resolution_date_after_the_approval_date_is_refused(self):
        tomorrow = (NOW + timedelta(days=1)).date().isoformat()
        build(self.database, conditions=json.dumps([CONFIRMED[0], CONFIRMED[1] | {"resolved_on": tomorrow}]))
        self.assert_refused("conditions")

    def test_the_approval_date_itself_is_a_valid_resolution_date(self):
        today = NOW.date().isoformat()
        build(self.database, conditions=json.dumps([CONFIRMED[0] | {"resolved_on": today}, CONFIRMED[1]]))
        self.assert_would_pass()


if __name__ == "__main__":
    unittest.main()
