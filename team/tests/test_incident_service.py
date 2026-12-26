"""Test API-04 over loopback HTTP with synthetic records and a disposable database."""
import json
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from copy import deepcopy
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))
from findings import claim_digest, evidence_digest
from incident_service import ROUTE, IncidentReports, make_server, read_policy
from records import source_incident_id

# Synthetic values that exist only inside this test.
BLUE = "test-blue-token"
FINDINGS = "test-findings-token"
RUN = "42000000-0000-4000-8000-000000000001"
FINDING = "42000000-0000-4000-8000-000000000002"
GRANT_ACTION = "42000000-0000-4000-8000-000000000006"
BLOCK_ACTION = "42000000-0000-4000-8000-000000000007"
OTHER_ID = "42000000-0000-4000-8000-000000000099"


# A portal event that returned another merchant's report. It is separate from the grant scenario.
SOURCE = {"producer": "merchant-portal-audit", "event_id": "42000000-0000-4000-8000-000000000301"}
RETURNED = "evidence:fixture-report-returned"


def evidence(kind, observed_at="2026-12-23T12:05:00Z", **changes):
    record = {"kind": kind, "outcome": "confirmed", "exercise_run_id": RUN,
              "target_asset": "merchant-portal", "observed_at": observed_at}
    if kind in ("approval", "containment_effect", "legitimate_access", "service_health",
                "impact_assessment"):
        record.update(action_id=GRANT_ACTION, action_type="revoke_grant")
    if kind == "approval":
        record["decided_by"] = "human"
    if kind == "impact_assessment":
        record.update(impact="low", protected_scope=False)
    if kind == "containment_effect":
        record["executed_at"] = "2026-12-23T12:04:00Z"
    return record | changes


BLOCK = {"action_id": BLOCK_ACTION, "action_type": "block_ip"}
LOW = {"target_asset": "support-assistant"}
EVIDENCE = {
    RETURNED: evidence("observation", "2026-12-23T12:01:00Z", access_outcome="returned", log_sha256="a" * 64,
                       requesting_merchant_id="merchant-a", report_owner_merchant_id="merchant-b", **SOURCE),
    "evidence:fixture-ownership": evidence("incident_start", "2026-12-23T12:01:00Z",
                                           supports=[{"finding_id": FINDING, "step": 2}]),
    "evidence:fixture-grant": evidence("observation", "2026-12-23T12:00:00Z",
                                       supports=[{"finding_id": FINDING, "step": 1}]),
    "evidence:fixture-review": evidence("reproduction", "2026-12-23T12:03:30Z", finding_id=FINDING),
    "evidence:fixture-earlier-start": evidence("incident_start", "2026-12-23T12:00:30Z"),
    "evidence:fixture-approval": evidence("approval", "2026-12-23T12:03:00Z"),
    "evidence:fixture-grant-a-denied": evidence("containment_effect"),
    "evidence:fixture-merchant-b-own-report": evidence("legitimate_access"),
    "evidence:fixture-health": evidence("service_health"),
    "evidence:fixture-agent-approval": evidence("approval", "2026-12-23T12:03:00Z", decided_by="agent"),
    "evidence:fixture-refused-approval": evidence("approval", "2026-12-23T12:03:00Z", outcome="refuted"),
    "evidence:fixture-late-approval": evidence("approval", "2026-12-23T12:04:30Z"),
    "evidence:fixture-same-time-approval": evidence("approval", "2026-12-23T12:04:00Z"),
    "evidence:fixture-other-approval": evidence("approval", "2026-12-23T12:03:00Z", action_id=OTHER_ID),
    "evidence:fixture-block-approval": evidence("approval", "2026-12-23T12:03:00Z", **BLOCK),
    "evidence:fixture-second-confirmation": evidence("containment_effect", "2026-12-23T12:06:00Z"),
    "evidence:fixture-no-execution-time": evidence("containment_effect", executed_at=None),
    "evidence:fixture-executed-early": evidence("containment_effect", executed_at="2026-12-23T12:01:30Z"),
    "evidence:fixture-observed-early": evidence("containment_effect", executed_at="2026-12-23T12:05:30Z"),
    "evidence:fixture-source-blocked": evidence("containment_effect", **BLOCK),
    "evidence:fixture-gateway-health": evidence("service_health", **BLOCK),
    "evidence:fixture-block-again": evidence("containment_effect", "2026-12-23T12:08:00Z",
                                             executed_at="2026-12-23T12:07:00Z", **BLOCK),
    "evidence:fixture-low-start": evidence("incident_start", "2026-12-23T12:01:00Z", **LOW),
    "evidence:fixture-low-block": evidence("containment_effect", **BLOCK, **LOW),
    "evidence:fixture-low-health": evidence("service_health", **BLOCK, **LOW),
    "evidence:fixture-low-impact": evidence("impact_assessment", "2026-12-23T12:03:00Z", **BLOCK, **LOW),
    "evidence:fixture-low-block-untimed": evidence("containment_effect", executed_at=None, **BLOCK, **LOW),
    "evidence:fixture-second-retest": evidence("remediation", "2026-12-23T12:20:00Z"),
    "evidence:fixture-retest": evidence("remediation", "2026-12-23T12:10:00Z"),
    "evidence:fixture-late-retest": evidence("remediation", "2026-12-23T12:11:00Z"),
    "evidence:fixture-failed-retest": evidence("remediation", "2026-12-23T12:10:00Z", outcome="refuted"),
    "evidence:fixture-still-allowed": evidence("containment_effect", outcome="refuted"),
    "evidence:fixture-other-run": evidence("containment_effect", exercise_run_id=OTHER_ID),
    "evidence:fixture-other-asset": evidence("containment_effect", target_asset="pay-api"),
    "evidence:fixture-other-action": evidence("containment_effect", action_id=OTHER_ID),
    "evidence:fixture-before-detection": evidence("containment_effect", "2026-12-23T12:01:30Z"),
}


def fixture(name):
    return json.loads((ROOT / "shared/fixtures" / name).read_text(encoding="utf-8"))


def exposed(record):
    """Tie an incident to the returned report and claim that exposure."""
    record = deepcopy(record)
    record.update(incident_id=source_incident_id(**SOURCE), residual_status="exposure_observed")
    record["xai"]["evidence_refs"].append(RETURNED)
    return record


def verification(finding, store, **changes):
    """Stand in for a verifier who reviewed this exact claim and the evidence behind it."""
    poc = finding["verified_poc"]
    return evidence("finding_verification", poc["verified_at"], verification_id=poc["verification_id"],
                    supplied_by="exercise-coordinator", claim_sha256=claim_digest(finding),
                    evidence_sha256=evidence_digest(finding, store),
                    **{key: finding[key] for key in ("finding_id", "exercise_run_id", "target_asset")}) | changes


def reviewable(finding_id, number, **changes):
    """Copy the fixture finding under another ID, with its own evidence and verification."""
    finding = fixture("finding.json") | {"finding_id": finding_id} | changes
    finding["verified_poc"].update(verification_id=finding_id, evidence_refs=[f"evidence:fixture-review-{number}"])
    store = {f"evidence:fixture-review-{number}": evidence(
        "reproduction", "2026-12-23T12:03:30Z", finding_id=finding_id, target_asset=finding["target_asset"])}
    for step in finding["chain_steps"]:
        ref = f"evidence:fixture-step-{number}-{step['step']}"
        step["evidence_refs"] = [ref]
        store[ref] = evidence("observation", step["observed_at"],
                              supports=[{"finding_id": finding_id, "step": step["step"]}])
    store[f"evidence:fixture-verification-{number}"] = verification(finding, store)
    return finding, store


EVIDENCE["evidence:fixture-verification"] = verification(fixture("finding.json"), EVIDENCE)


class IncidentServiceTest(unittest.TestCase):
    tables = ("incident_revisions", "incident_finding_links", "incident_events", "findings",
              "finding_link_mismatches", "finding_events")

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.database = Path(folder.name) / "incidents.sqlite3"
        quiet = patch.object(IncidentReports, "log_message", lambda *_: None)
        quiet.start()
        self.addCleanup(quiet.stop)
        self.server = make_server(port=0, database=self.database, incident_token=BLUE,
                                  finding_token=FINDINGS, evidence=EVIDENCE)
        thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.first = fixture("incident-r1.json")
        self.second = fixture("incident-r2.json")
        self.third = deepcopy(self.second)
        self.third.update(revision=3, containment_status="rolled_back",
                          residual_status="unknown")

    def post(self, record, token=BLUE, content_type="application/json", path=ROUTE):
        body = record if isinstance(record, bytes) else json.dumps(record).encode("utf-8")
        headers = {"Content-Type": content_type}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        with closing(HTTPConnection(*self.server.server_address, timeout=5)) as connection:
            connection.request("POST", path, body, headers)
            response = connection.getresponse()
            self.assertEqual(response.getheader("Content-Type"), "application/json")
            return response.status, json.loads(response.read())

    def rows(self):
        with closing(sqlite3.connect(self.database)) as db:
            return {table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                    for table in self.tables}

    def accept(self, *records):
        for record in records:
            status, body = self.post(record)
            self.assertEqual((status, body), (201, {"record_ids": [record["incident_id"]],
                                                    "status": "accepted"}))

    def reject(self, record, status, error, **options):
        before = self.rows()
        actual, body = self.post(record, **options)
        self.assertEqual((actual, body["error"]), (status, error), body)
        self.assertEqual(self.rows(), before, "A rejected record changed the database")


class AcceptanceTest(IncidentServiceTest):
    def test_accepts_revision_1(self):
        self.accept(self.first)
        rows = self.rows()
        (incident, revision, content, producer, received_at), = rows["incident_revisions"]
        self.assertEqual((incident, revision, producer), (self.first["incident_id"], 1, "blue"))
        self.assertEqual(json.loads(content), self.first)
        self.assertTrue(received_at.endswith("Z"))
        self.assertEqual(rows["incident_finding_links"], [])
        self.assertEqual(len(rows["incident_events"]), 1)

    def test_accepts_revision_2_and_keeps_revision_1(self):
        self.accept(self.first)
        original = self.rows()["incident_revisions"][0]
        self.accept(self.second)
        rows = self.rows()
        self.assertEqual(rows["incident_revisions"][0], original)
        self.assertEqual(json.loads(rows["incident_revisions"][1][2]), self.second)
        self.assertEqual(rows["incident_finding_links"],
                         [(self.second["incident_id"], 2, FINDING, "pending")])
        self.assertEqual(len(rows["incident_events"]), 2)

    def test_retry_does_not_write_again(self):
        self.accept(self.first, self.second)
        before = self.rows()
        reordered = dict(reversed(self.second.items()))
        decimal = json.dumps(self.second).replace('"mttc_sec": 180', '"mttc_sec": 180.0').encode()
        # Revision 1 is retried after revision 2, so the latest state must also survive.
        for record in (self.second, reordered, decimal, self.first):
            self.assertEqual(self.post(record), (200, {"record_ids": [self.first["incident_id"]],
                                                       "status": "duplicate"}))
        self.assertEqual(self.rows(), before)

    def test_retry_succeeds_when_evidence_is_no_longer_available(self):
        self.accept(self.first, self.second)
        self.server.evidence = {}
        self.assertEqual(self.post(self.second)[0], 200)

    def test_simultaneous_retries_write_once(self):
        with ThreadPoolExecutor(8) as pool:
            statuses = [status for status, _ in pool.map(self.post, [self.first] * 8)]
        self.assertEqual(sorted(statuses), [200] * 7 + [201])
        self.assertEqual([len(table) for table in self.rows().values()], [1, 0, 1, 0, 0, 0])

    def test_failed_write_leaves_nothing_behind(self):
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("CREATE TRIGGER broken_outbox BEFORE INSERT ON incident_events "
                       "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
        self.reject(self.first, 503, "unavailable")
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("DROP TRIGGER broken_outbox")
        self.accept(self.first)

    def test_changed_content_for_an_accepted_revision(self):
        self.accept(self.first)
        self.first["xai"]["summary"] = "Changed"
        self.reject(self.first, 409, "revision_conflict")

    def test_revision_gap_can_be_retried(self):
        self.reject(self.second, 409, "revision_gap")
        self.accept(self.first, self.second)
        self.second["revision"] = 10 ** 30
        self.reject(self.second, 409, "revision_gap")


class ContainmentEvidenceTest(IncidentServiceTest):
    def setUp(self):
        super().setUp()
        self.accept(self.first)
        self.action = self.second["containment_action"]

    def test_missing_evidence(self):
        checks = self.action["post_action_checks"]
        for holder, key in ((self.action, "effect_evidence_refs"), (checks, "legitimate_access_refs"),
                            (checks, "service_health_refs")):
            with self.subTest(key):
                refs, holder[key] = holder[key], []
                self.reject(self.second, 422, "invalid_record")
                holder[key] = refs

    def test_unsuitable_effect_evidence(self):
        for name in ("unknown", "health", "source-blocked", "retest", "still-allowed", "other-run",
                     "other-asset", "other-action", "before-detection", "no-execution-time",
                     "executed-early", "observed-early"):
            with self.subTest(name):
                self.action["effect_evidence_refs"] = [f"evidence:fixture-{name}"]
                self.reject(self.second, 422, "invalid_evidence")

    def test_one_bad_reference_among_good_ones(self):
        self.action["effect_evidence_refs"].append("evidence:fixture-still-allowed")
        self.reject(self.second, 422, "invalid_evidence")

    def test_unsuitable_checks_and_approval(self):
        checks = self.action["post_action_checks"]
        for holder, key, value in (
            (checks, "legitimate_access_refs", ["evidence:fixture-health"]),
            (checks, "service_health_refs", ["evidence:fixture-gateway-health"]),
            (self.action, "approval_ref", "evidence:fixture-health"),
        ):
            with self.subTest(key):
                original, holder[key] = holder[key], value
                self.reject(self.second, 422, "invalid_evidence")
                holder[key] = original

    def test_action_type_must_match_the_evidence(self):
        self.action["action_type"] = "disable_user"
        self.reject(self.second, 422, "invalid_evidence")

    def test_ip_block_needs_no_legitimate_access_check(self):
        self.action.update(BLOCK, intent="Block synthetic source address",
                           approval_ref="evidence:fixture-block-approval",
                           effect_evidence_refs=["evidence:fixture-source-blocked"],
                           post_action_checks={"legitimate_access_refs": [],
                                               "service_health_refs": ["evidence:fixture-gateway-health"]})
        self.accept(self.second)

    def test_time_earlier_than_the_confirmed_effect(self):
        # The action ran at 12:04, but its effect was first confirmed at 12:05.
        self.second["timeline"]["contained_at"] = "2026-12-23T12:04:30Z"
        self.second["mttc_sec"] = 150
        self.reject(self.second, 422, "invalid_evidence")

    def test_health_and_access_checks_do_not_support_the_time(self):
        self.server.evidence = EVIDENCE | {
            ref: dict(EVIDENCE[ref], observed_at="2026-12-23T12:04:10Z")
            for ref in ("evidence:fixture-health", "evidence:fixture-merchant-b-own-report")}
        self.second["timeline"]["contained_at"] = "2026-12-23T12:04:30Z"
        self.second["mttc_sec"] = 150
        self.reject(self.second, 422, "invalid_evidence")

    def test_time_at_or_after_the_first_confirmation(self):
        self.action["effect_evidence_refs"].append("evidence:fixture-second-confirmation")
        self.accept(self.second)

    def test_only_a_later_confirmation(self):
        self.action["effect_evidence_refs"] = ["evidence:fixture-second-confirmation"]
        self.reject(self.second, 422, "invalid_evidence")
        self.second["timeline"]["contained_at"] = "2026-12-23T12:06:00Z"
        self.second["mttc_sec"] = 240
        self.accept(self.second)

    def test_containment_claim_before_confirmation(self):
        self.second["containment_status"] = "in_progress"
        self.reject(self.second, 422, "invalid_record")


class RollbackTest(IncidentServiceTest):
    def test_rollback_of_an_accepted_containment(self):
        self.accept(self.first, self.second, self.third)
        # A later revision can keep the same history.
        self.third["revision"] = 4
        self.accept(self.third)

    def test_rollback_without_an_accepted_containment(self):
        self.accept(self.first)
        self.third["revision"] = 2
        self.reject(self.third, 409, "rollback_mismatch")

    def test_first_revision_cannot_claim_rollback_history(self):
        self.third["revision"] = 1
        self.reject(self.third, 409, "rollback_mismatch")

    def test_rollback_cannot_use_another_incidents_containment(self):
        self.accept(self.first, self.second)
        self.first["incident_id"] = self.third["incident_id"] = OTHER_ID
        self.accept(self.first)
        self.third["revision"] = 2
        self.reject(self.third, 409, "rollback_mismatch")

    def test_rollback_cannot_change_the_history(self):
        self.accept(self.first, self.second)
        moved = deepcopy(self.third)
        moved["timeline"]["contained_at"] = "2026-12-23T12:04:00Z"
        moved["mttc_sec"] = 120
        action = deepcopy(self.third)
        action["containment_action"]["action_id"] = OTHER_ID
        refs = deepcopy(self.third)
        refs["containment_action"]["effect_evidence_refs"].append("evidence:fixture-other")
        for name, record in (("time", moved), ("action", action), ("evidence", refs)):
            with self.subTest(name):
                self.reject(record, 409, "rollback_mismatch")

    def test_rollback_cannot_drop_a_confirmed_containment(self):
        self.accept(self.first, self.second)
        self.third["timeline"]["contained_at"] = self.third["mttc_sec"] = None
        self.reject(self.third, 409, "rollback_mismatch")
        self.third["containment_action"] = None
        self.reject(self.third, 409, "rollback_mismatch")

    def test_rollback_of_an_unconfirmed_action(self):
        self.accept(self.first)
        self.third["revision"] = 2
        self.third["timeline"]["contained_at"] = self.third["mttc_sec"] = None
        self.accept(self.third)

    def new_attempt(self):
        attempt = deepcopy(self.third)
        attempt.update(revision=4, containment_status="in_progress", mttc_sec=None)
        attempt["timeline"]["contained_at"] = None
        attempt["containment_action"].update(BLOCK, approval_ref="evidence:fixture-block-approval",
                                             effect_evidence_refs=[])
        return attempt

    def test_new_attempt_after_a_rollback(self):
        self.accept(self.first, self.second, self.third)
        attempt = self.new_attempt()
        self.accept(attempt)
        attempt.update(revision=5, containment_status="rolled_back")
        self.accept(attempt)

    def test_new_attempt_can_be_confirmed_and_rolled_back(self):
        self.accept(self.first, self.second, self.third)
        attempt = self.new_attempt()
        self.accept(attempt)
        attempt.update(revision=5, containment_status="contained", mttc_sec=360,
                       residual_status="containment_observed")
        attempt["timeline"]["contained_at"] = "2026-12-23T12:08:00Z"
        attempt["containment_action"].update(
            effect_evidence_refs=["evidence:fixture-block-again"],
            post_action_checks={"legitimate_access_refs": [],
                                "service_health_refs": ["evidence:fixture-gateway-health"]})
        self.accept(attempt)
        # The rollback must match the newer containment, not the first one.
        self.third["revision"] = 6
        self.reject(self.third, 409, "rollback_mismatch")
        attempt.update(revision=6, containment_status="rolled_back", residual_status="unknown")
        self.accept(attempt)

    def test_new_attempt_cannot_be_confirmed_before_the_earlier_one(self):
        self.accept(self.first, self.second, self.third)
        attempt = self.new_attempt()
        attempt.update(containment_status="contained", mttc_sec=180)
        attempt["timeline"]["contained_at"] = "2026-12-23T12:05:00Z"
        attempt["containment_action"].update(
            effect_evidence_refs=["evidence:fixture-source-blocked"],
            post_action_checks={"legitimate_access_refs": [],
                                "service_health_refs": ["evidence:fixture-gateway-health"]})
        self.reject(attempt, 409, "containment_conflict")

    def test_rolled_back_action_cannot_be_reused(self):
        self.accept(self.first, self.second, self.third)
        self.second["revision"] = 4
        self.reject(self.second, 409, "containment_conflict")
        self.second.update(containment_status="in_progress", mttc_sec=None, residual_status="unknown")
        self.second["timeline"]["contained_at"] = None
        self.reject(self.second, 409, "containment_conflict")

    def test_containment_ends_only_through_a_rollback(self):
        self.accept(self.first, self.second)
        self.third.update(containment_status="in_progress", mttc_sec=None)
        self.third["timeline"]["contained_at"] = None
        self.reject(self.third, 409, "status_conflict")


class ApprovalPolicyTest(IncidentServiceTest):
    def setUp(self):
        super().setUp()
        self.accept(self.first)
        self.action = self.second["containment_action"]

    def low_impact(self, confidence=0.95, **action):
        """A block on a tier 3 asset that needs no approval under the default policy."""
        for record in (self.first, self.second):
            record.update(LOW, incident_id=OTHER_ID)
            record["xai"].update(confidence=confidence, evidence_refs=["evidence:fixture-low-start"])
        self.second["xai"]["evidence_refs"].append("evidence:fixture-low-impact")
        self.second["containment_action"].update(
            BLOCK, approval_ref=None, effect_evidence_refs=["evidence:fixture-low-block"],
            post_action_checks={"legitimate_access_refs": [],
                                "service_health_refs": ["evidence:fixture-low-health"]})
        self.second["containment_action"].update(action)

    def retype(self, action_type):
        """Make the evidence match another action type, so only approval can fail."""
        self.server.evidence = {ref: dict(item, action_type=action_type) if "action_type" in item else item
                                for ref, item in EVIDENCE.items()}

    def test_tier_1_and_2_isolation_needs_approval(self):
        self.retype("isolate_host")
        self.action.update(action_type="isolate_host", approval_ref=None)
        self.second["xai"]["confidence"] = 1
        for tier in (1, 2):
            with self.subTest(tier):
                self.server.assets["merchant-portal"] = tier
                self.reject(self.second, 422, "approval_required")
        self.action["approval_ref"] = "evidence:fixture-approval"
        self.accept(self.second)

    def test_unsuitable_approval(self):
        for name in ("agent", "refused", "other", "late", "same-time"):
            with self.subTest(name):
                self.action["approval_ref"] = f"evidence:fixture-{name}-approval"
                self.reject(self.second, 422, "invalid_evidence")

    def test_permitted_action_without_approval(self):
        self.low_impact(confidence=0.9)
        self.accept(self.first, self.second)

    def test_same_action_on_tier_2_needs_approval(self):
        self.low_impact()
        self.accept(self.first)
        self.server.assets["support-assistant"] = 2
        self.reject(self.second, 422, "approval_required")

    def test_low_or_unknown_confidence_needs_approval(self):
        self.low_impact()
        self.accept(self.first)
        for confidence in (0.89, None):
            with self.subTest(confidence):
                self.second["xai"]["confidence"] = confidence
                self.reject(self.second, 422, "approval_required")

    def test_unlisted_action_types_need_approval(self):
        self.low_impact()
        self.accept(self.first)
        for action_type in ("isolate_host", "disable_user", "other"):
            with self.subTest(action_type):
                self.retype(action_type)
                self.second["containment_action"]["action_type"] = action_type
                self.reject(self.second, 422, "approval_required")

    def test_waiver_needs_an_impact_assessment(self):
        self.low_impact()
        self.accept(self.first)
        self.server.evidence = {ref: item for ref, item in EVIDENCE.items() if item["kind"] != "impact_assessment"}
        self.reject(self.second, 422, "approval_required")

    def test_waiver_uses_the_store_rather_than_the_references(self):
        self.low_impact()
        self.second["xai"]["evidence_refs"] = ["evidence:fixture-low-start"]
        self.accept(self.first, self.second)

    def test_unreferenced_protected_scope_needs_approval(self):
        self.low_impact(approval_ref="evidence:fixture-low-approval")
        self.accept(self.first)
        ref = "evidence:fixture-protected"
        self.server.evidence = EVIDENCE | {
            ref: EVIDENCE["evidence:fixture-low-impact"] | {"protected_scope": True},
            "evidence:fixture-low-approval": evidence("approval", "2026-12-23T12:03:00Z", **BLOCK, **LOW)}
        self.assertNotIn(ref, self.second["xai"]["evidence_refs"])
        self.assertIn("evidence:fixture-low-impact", self.second["xai"]["evidence_refs"])
        self.second["containment_action"]["approval_ref"] = None
        self.reject(self.second, 422, "approval_required")
        self.second["containment_action"]["approval_ref"] = "evidence:fixture-low-approval"
        self.accept(self.second)

    def test_unavailable_lookup_needs_approval(self):
        self.low_impact()
        self.accept(self.first)
        for name, result in (("error", {"side_effect": ConnectionError}), ("no answer", {"return_value": None})):
            with self.subTest(name), patch.object(self.server, "find_assessments", **result):
                self.reject(self.second, 422, "approval_required")
        self.accept(self.second)

    def test_unsuitable_impact_assessment(self):
        self.low_impact()
        self.accept(self.first)
        ref = "evidence:fixture-low-impact"
        for name, change in {
            "protected scope": {"protected_scope": True}, "unknown scope": {"protected_scope": None},
            "scope as text": {"protected_scope": "false"}, "high impact": {"impact": "high"},
            "unknown impact": {"impact": "unknown"}, "not verified": {"outcome": "refuted"},
            "wrong kind": {"kind": "service_health"}, "other action": {"action_id": OTHER_ID},
            "other type": {"action_type": "isolate_host"}, "other asset": {"target_asset": "pay-api"},
            "other run": {"exercise_run_id": OTHER_ID},
            "after execution": {"observed_at": "2026-12-23T12:04:30Z"},
            "at execution": {"observed_at": "2026-12-23T12:04:00Z"},
        }.items():
            with self.subTest(name):
                self.server.evidence = EVIDENCE | {ref: EVIDENCE[ref] | change}
                self.reject(self.second, 422, "approval_required")
        for key in ("impact", "protected_scope"):
            with self.subTest(f"missing {key}"):
                self.server.evidence = EVIDENCE | {ref: {k: v for k, v in EVIDENCE[ref].items() if k != key}}
                self.reject(self.second, 422, "approval_required")
        self.server.evidence = EVIDENCE
        self.accept(self.second)

    def test_conflicting_impact_assessments(self):
        self.low_impact()
        self.accept(self.first)
        ref = "evidence:fixture-protected"
        self.server.evidence = EVIDENCE | {ref: EVIDENCE["evidence:fixture-low-impact"] | {"protected_scope": True}}
        self.second["xai"]["evidence_refs"].append(ref)
        self.reject(self.second, 422, "approval_required")

    def test_human_approval_replaces_the_waiver(self):
        self.low_impact(approval_ref="evidence:fixture-low-approval")
        self.accept(self.first)
        self.server.evidence = {ref: item for ref, item in EVIDENCE.items() if item["kind"] != "impact_assessment"}
        self.server.evidence["evidence:fixture-low-approval"] = evidence(
            "approval", "2026-12-23T12:03:00Z", **BLOCK, **LOW)
        self.accept(self.second)

    def test_waived_action_needs_an_assessment_while_running(self):
        self.low_impact(effect_evidence_refs=[])
        self.second["timeline"]["contained_at"] = self.second["mttc_sec"] = None
        self.second.update(containment_status="in_progress", residual_status="unknown")
        self.accept(self.first)
        self.server.evidence = {ref: item for ref, item in EVIDENCE.items() if item["kind"] != "impact_assessment"}
        self.reject(self.second, 422, "approval_required")
        self.server.evidence = EVIDENCE
        self.accept(self.second)

    def test_waived_containment_needs_execution_time(self):
        self.low_impact(effect_evidence_refs=["evidence:fixture-low-block-untimed"])
        self.accept(self.first)
        self.reject(self.second, 422, "invalid_evidence")

    def unconfirmed(self, status, approval):
        record = deepcopy(self.second)
        record.update(containment_status=status, mttc_sec=None, residual_status="unknown")
        record["timeline"]["contained_at"] = None
        record["containment_action"].update(approval_ref=approval, effect_evidence_refs=[])
        return record

    def test_order_left_unverified_is_checked_when_containment_is_claimed(self):
        for revision, status in ((2, "in_progress"), (3, "failed")):
            # There is no execution time yet, so approval order is unverified rather than confirmed.
            self.accept(dict(self.unconfirmed(status, "evidence:fixture-approval"), revision=revision))
        self.second["revision"] = 4
        for name in ("no-execution-time", "unknown"):
            with self.subTest(name):
                self.action["effect_evidence_refs"] = [f"evidence:fixture-{name}"]
                self.reject(self.second, 422, "invalid_evidence")
        with self.subTest("one untimed reference among good ones"):
            self.action["effect_evidence_refs"] = ["evidence:fixture-grant-a-denied",
                                                   "evidence:fixture-no-execution-time"]
            self.reject(self.second, 422, "invalid_evidence")
        self.action["effect_evidence_refs"] = ["evidence:fixture-grant-a-denied"]
        self.accept(self.second)

    def test_late_approval_surfaces_when_containment_is_claimed(self):
        self.accept(self.unconfirmed("in_progress", "evidence:fixture-late-approval"))
        self.second["revision"] = 3
        self.action["approval_ref"] = "evidence:fixture-late-approval"
        self.reject(self.second, 422, "invalid_evidence")

    def test_approval_is_checked_from_the_start_of_execution(self):
        self.second["timeline"]["contained_at"] = self.second["mttc_sec"] = None
        self.second["residual_status"] = "unknown"
        self.action["approval_ref"] = None
        for status in ("in_progress", "failed", "rolled_back"):
            with self.subTest(status):
                self.second["containment_status"] = status
                self.reject(self.second, 422, "approval_required")
                self.reject(dict(self.second, containment_action=None), 422, "approval_required")
        self.second["containment_status"] = "pending_approval"
        self.accept(self.second)

    def test_late_approval_of_an_unconfirmed_action(self):
        self.second["timeline"]["contained_at"] = self.second["mttc_sec"] = None
        self.second.update(containment_status="in_progress", residual_status="unknown")
        self.action["approval_ref"] = "evidence:fixture-late-approval"
        self.reject(self.second, 422, "invalid_evidence")

    def test_accepted_containment_survives_a_tier_change(self):
        self.low_impact()
        self.accept(self.first, self.second)
        self.server.assets["support-assistant"] = 1
        self.second["revision"] = 3
        self.accept(self.second)


class ContainmentHistoryTest(IncidentServiceTest):
    def setUp(self):
        super().setUp()
        self.accept(self.first, self.second)
        self.update = deepcopy(self.second)
        self.update["revision"] = 3

    def test_remediation_update(self):
        self.update["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
        self.update.update(mttr_sec=480, residual_status="remediation_observed",
                           remediation_evidence_refs=["evidence:fixture-retest"])
        self.accept(self.update)
        stored = json.loads(self.rows()["incident_revisions"][2][2])
        for key in ("containment_action", "mttc_sec"):
            self.assertEqual(stored[key], self.second[key])
        self.assertEqual(stored["timeline"]["contained_at"], self.second["timeline"]["contained_at"])

    def test_remediation_update_cannot_change_the_containment(self):
        self.update["timeline"].update(contained_at="2026-12-23T12:06:00Z", remediated_at="2026-12-23T12:10:00Z")
        self.update.update(mttc_sec=240, mttr_sec=480, remediation_evidence_refs=["evidence:fixture-retest"])
        self.reject(self.update, 409, "containment_conflict")

    def test_action_and_evidence_are_fixed(self):
        for key, value in (("intent", "Changed"), ("approval_ref", None), ("action_id", OTHER_ID),
                           ("effect_evidence_refs", ["evidence:fixture-grant-a-denied",
                                                     "evidence:fixture-second-confirmation"])):
            with self.subTest(key):
                changed = deepcopy(self.update)
                changed["containment_action"][key] = value
                self.reject(changed, 409, "containment_conflict")

    def test_new_action_needs_a_rollback_first(self):
        self.update["timeline"]["contained_at"] = "2026-12-23T12:08:00Z"
        self.update["mttc_sec"] = 360
        self.update["containment_action"].update(BLOCK, approval_ref="evidence:fixture-block-approval",
                                                 effect_evidence_refs=["evidence:fixture-block-again"])
        self.reject(self.update, 409, "containment_conflict")


class RemediationHistoryTest(IncidentServiceTest):
    def setUp(self):
        super().setUp()
        self.second["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
        self.second.update(mttr_sec=480, residual_status="remediation_observed",
                           remediation_evidence_refs=["evidence:fixture-retest"])
        self.accept(self.first, self.second)
        self.update = deepcopy(self.second)
        self.update["revision"] = 3

    def test_time_cannot_change(self):
        self.update["timeline"]["remediated_at"] = "2026-12-23T12:11:00Z"
        self.update["mttr_sec"] = 540
        self.reject(self.update, 409, "remediation_conflict")

    def test_time_keeps_its_accepted_form(self):
        self.update["timeline"]["remediated_at"] = "2026-12-23T12:10:00.0Z"
        self.reject(self.update, 409, "remediation_conflict")

    def test_mttr_cannot_change(self):
        self.reject(dict(self.update, mttr_sec=481), 422, "invalid_timing")

    def test_claim_cannot_be_removed(self):
        self.update["timeline"]["remediated_at"] = self.update["mttr_sec"] = None
        self.update["residual_status"] = "containment_observed"
        self.reject(self.update, 409, "remediation_conflict")
        self.reject(dict(self.update, remediation_evidence_refs=[]), 409, "remediation_conflict")

    def test_original_evidence_cannot_be_removed_or_replaced(self):
        self.reject(dict(self.update, remediation_evidence_refs=[]), 422, "invalid_record")
        self.reject(dict(self.update, remediation_evidence_refs=["evidence:fixture-second-retest"]),
                    409, "remediation_conflict")

    def test_evidence_can_be_added_and_then_stays(self):
        self.update["remediation_evidence_refs"].append("evidence:fixture-second-retest")
        self.accept(self.update)
        self.reject(dict(self.second, revision=4), 409, "remediation_conflict")

    def test_added_evidence_is_assessed(self):
        for name in ("unknown", "failed-retest", "grant-a-denied"):
            with self.subTest(name):
                refs = ["evidence:fixture-retest", f"evidence:fixture-{name}"]
                self.reject(dict(self.update, remediation_evidence_refs=refs), 422, "invalid_evidence")

    def test_accepted_evidence_is_not_judged_again(self):
        self.server.evidence = {ref: item for ref, item in EVIDENCE.items() if ref != "evidence:fixture-retest"}
        self.accept(self.update)

    def test_rollback_keeps_the_remediation(self):
        self.update.update(containment_status="rolled_back", residual_status="unknown")
        removed = deepcopy(self.update)
        removed["timeline"]["remediated_at"] = removed["mttr_sec"] = None
        self.reject(removed, 409, "remediation_conflict")
        self.accept(self.update)


class HistoryAndTimingTest(IncidentServiceTest):
    def test_stable_fields(self):
        self.accept(self.first)
        for key, value in (("exercise_run_id", OTHER_ID), ("target_asset", "pay-api"), ("alert_id", OTHER_ID)):
            with self.subTest(key):
                self.reject(dict(self.second, **{key: value}), 409, "history_conflict")
        self.second["timeline"]["detected_at"] = "2026-12-23T12:03:00Z"
        self.second["mttd_sec"] = self.second["mttc_sec"] = 120
        self.reject(self.second, 409, "history_conflict")

    def test_duration_arithmetic_and_order(self):
        self.reject(dict(self.first, mttd_sec=61), 422, "invalid_timing")
        self.accept(self.first)
        self.reject(dict(self.second, mttc_sec=181), 422, "invalid_timing")
        self.second["timeline"]["contained_at"] = "2026-12-23T12:01:30Z"
        self.reject(self.second, 422, "invalid_timing")

    def test_start_needs_evidence(self):
        self.first["timeline"]["started_at"] = "2026-12-23T12:00:30Z"
        self.first["mttd_sec"] = 90
        self.reject(self.first, 422, "invalid_evidence")
        self.first["xai"]["evidence_refs"].append("evidence:fixture-earlier-start")
        self.accept(self.first)
        # The earliest established start cannot move later again.
        self.reject(self.second, 409, "history_conflict")

    def test_later_revision_can_establish_an_earlier_start(self):
        self.first["timeline"]["started_at"] = self.first["mttd_sec"] = None
        self.accept(self.first, self.second)
        self.third["timeline"]["started_at"] = "2026-12-23T12:00:30Z"
        self.third["mttd_sec"] = 90
        self.third["xai"]["evidence_refs"].append("evidence:fixture-earlier-start")
        self.accept(self.third)

    def test_remediation_needs_its_own_evidence(self):
        self.accept(self.first)
        self.second["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
        self.second.update(mttr_sec=480, residual_status="remediation_observed")
        self.reject(self.second, 422, "invalid_record")
        for name in ("grant-a-denied", "failed-retest", "late-retest", "unknown"):
            with self.subTest(name):
                self.second["remediation_evidence_refs"] = [f"evidence:fixture-{name}"]
                self.reject(self.second, 422, "invalid_evidence")
        self.second["remediation_evidence_refs"] = ["evidence:fixture-retest"]
        self.accept(self.second)

    def test_failed_retest_makes_no_claim(self):
        self.accept(self.first)
        self.second["remediation_evidence_refs"] = ["evidence:fixture-failed-retest"]
        self.accept(self.second)

    def test_unknown_asset(self):
        self.reject(dict(self.first, target_asset="unknown-asset"), 422, "unknown_asset")


class ExposureEvidenceTest(IncidentServiceTest):
    """Post straight to the receiver, so nothing here depends on the checks of the Blue exporter."""

    def setUp(self):
        super().setUp()
        self.claim = exposed(self.first)
        self.server.evidence = deepcopy(EVIDENCE)

    def refuse(self, record):
        self.reject(record, 422, "unsupported_exposure")

    def unsuitable(self):
        """Yield evidence stores that cannot support the claim."""
        good = EVIDENCE[RETURNED]
        for name, change in {
                "denied": {"access_outcome": "denied"}, "no access outcome": {"access_outcome": None},
                "unconfirmed": {"outcome": "refuted"}, "no confirmation": {"outcome": None},
                "other kind": {"kind": "remediation"}, "other event": {"event_id": OTHER_ID},
                "other producer": {"producer": "another-feed"}, "no event": {"event_id": None},
                "other asset": {"target_asset": "pay-api"}, "other run": {"exercise_run_id": OTHER_ID},
                "no log digest": {"log_sha256": None}, "no time": {"observed_at": None},
                "same tenant": {"requesting_merchant_id": "merchant-b"},
                "no requester": {"requesting_merchant_id": None}, "no owner": {"report_owner_merchant_id": None},
                "no merchants": {"requesting_merchant_id": None, "report_owner_merchant_id": None},
                "empty requester": {"requesting_merchant_id": ""}, "invalid owner": {"report_owner_merchant_id": "B"},
                "owner is not text": {"report_owner_merchant_id": ["merchant-b"]}}.items():
            yield name, {RETURNED: good | change}
        yield "missing", {}
        for name, change in {
                "denied elsewhere": {"access_outcome": "denied"}, "refuted elsewhere": {"outcome": "refuted"},
                "other run elsewhere": {"exercise_run_id": OTHER_ID},
                "other asset elsewhere": {"target_asset": "pay-api"},
                "other log line elsewhere": {"log_sha256": "b" * 64},
                "other time elsewhere": {"observed_at": "2026-12-23T12:01:30Z"},
                "same tenant elsewhere": {"requesting_merchant_id": "merchant-b"},
                "other requester elsewhere": {"requesting_merchant_id": "merchant-c"},
                "other owner elsewhere": {"report_owner_merchant_id": "merchant-c"},
                "swapped merchants elsewhere": {"requesting_merchant_id": "merchant-b",
                                                "report_owner_merchant_id": "merchant-a"},
                "invalid owner elsewhere": {"report_owner_merchant_id": ""}}.items():
            # The snapshot does not cite the record that disagrees.
            yield name, {RETURNED: good, "evidence:fixture-second-review": good | change}

    def stores(self):
        base = {ref: item for ref, item in EVIDENCE.items() if ref != RETURNED}
        return [(name, base | store) for name, store in self.unsuitable()]

    def test_cross_tenant_return_is_accepted(self):
        self.accept(self.claim)
        rows = self.rows()
        self.assertEqual(json.loads(rows["incident_revisions"][0][2])["residual_status"], "exposure_observed")
        self.assertEqual([len(rows[table]) for table in ("incident_revisions", "incident_events")], [1, 1])

    def test_agreeing_evidence_is_accepted(self):
        self.server.evidence["evidence:fixture-second-review"] = EVIDENCE[RETURNED] | {"kind": "incident_start"}
        self.accept(self.claim)

    def test_unsuitable_evidence_is_refused(self):
        # A pending finding link must not be left behind either.
        self.claim["finding_ids"] = [FINDING]
        for name, store in self.stores():
            with self.subTest(name):
                self.server.evidence = store
                self.refuse(self.claim)
        self.assertEqual([len(table) for table in self.rows().values()], [0] * 6)

    def test_claim_needs_a_reference_to_the_evidence(self):
        self.claim["xai"]["evidence_refs"].remove(RETURNED)
        self.refuse(self.claim)
        self.claim["xai"]["evidence_refs"].append("evidence:fixture-not-stored")
        self.refuse(self.claim)

    def test_wording_and_other_references_prove_nothing(self):
        self.server.evidence[RETURNED]["access_outcome"] = "denied"
        self.claim["xai"].update(
            summary="merchant-a requested a report that belongs to merchant-b. The portal returned the report.",
            indicators=["requesting_merchant_id is merchant-a", "report_owner_merchant_id is merchant-b",
                        "access_outcome is returned"], confidence=1)
        self.refuse(self.claim)
        # A real return to the owner stays legitimate, whatever the explanation says.
        self.server.evidence[RETURNED].update(access_outcome="returned", requesting_merchant_id="merchant-b")
        self.refuse(self.claim)

    def test_legitimate_same_tenant_return_is_not_an_exposure(self):
        self.server.evidence[RETURNED].update(requesting_merchant_id="merchant-b")
        self.refuse(self.claim)
        self.accept(self.claim | {"residual_status": "unknown"})

    def test_merchant_ownership_can_come_only_from_the_cited_record(self):
        # The cited record names no owner. An uncited record of the same event does.
        self.server.evidence["evidence:fixture-second-review"] = EVIDENCE[RETURNED]
        self.server.evidence[RETURNED] = EVIDENCE[RETURNED] | {"report_owner_merchant_id": None}
        self.refuse(self.claim)
        self.claim["xai"]["evidence_refs"].append("evidence:fixture-second-review")
        self.accept(self.claim)

    def test_evidence_cannot_support_another_incident(self):
        for incident in (self.first["incident_id"], source_incident_id(SOURCE["producer"], OTHER_ID)):
            with self.subTest(incident):
                self.refuse(self.claim | {"incident_id": incident})

    def test_another_events_return_cannot_fill_a_gap(self):
        # This event has a confirmed record without an outcome. Only the other event returned a report.
        self.server.evidence[RETURNED]["event_id"] = OTHER_ID
        self.server.evidence["evidence:fixture-own-event"] = EVIDENCE[RETURNED] | {"access_outcome": None}
        self.claim["xai"]["evidence_refs"].append("evidence:fixture-own-event")
        self.refuse(self.claim)

    def test_denied_request_is_accepted_without_the_claim(self):
        self.server.evidence[RETURNED]["access_outcome"] = "denied"
        self.accept(self.claim | {"residual_status": "unknown"})

    def test_new_revision_needs_suitable_evidence(self):
        self.accept(self.claim)
        original = self.rows()
        for name, store in self.stores():
            with self.subTest(name):
                self.server.evidence = store
                self.refuse(self.claim | {"revision": 2, "finding_ids": [FINDING]})
        self.assertEqual(self.rows(), original)
        # An exact retry is only a receipt for the stored snapshot, even without its evidence.
        self.server.evidence = {}
        self.assertEqual(self.post(self.claim), (200, {"record_ids": [self.claim["incident_id"]],
                                                       "status": "duplicate"}))
        self.assertEqual(self.rows(), original)
        self.server.evidence = deepcopy(EVIDENCE)
        self.accept(self.claim | {"revision": 2})
        self.assertEqual(self.rows()["incident_revisions"][0], original["incident_revisions"][0])

    def test_later_revision_cannot_introduce_the_claim(self):
        self.accept(self.claim | {"residual_status": "unknown"})
        self.server.evidence[RETURNED]["access_outcome"] = "denied"
        self.refuse(self.claim | {"revision": 2})
        self.server.evidence[RETURNED]["access_outcome"] = "returned"
        self.accept(self.claim | {"revision": 2})


class KnownFindingTest(IncidentServiceTest):
    def test_known_findings(self):
        finding = fixture("finding.json")
        other, store = reviewable(OTHER_ID, 2, target_asset="pay-api")
        self.server.evidence = EVIDENCE | store
        for record in (finding, other):
            self.assertEqual(self.post(record, token=FINDINGS, path="/api/v1/findings")[0], 201)
        self.accept(self.first)
        self.reject(dict(self.second, finding_ids=[FINDING, OTHER_ID]), 409, "finding_mismatch")
        self.accept(self.second)
        self.assertEqual(self.rows()["incident_finding_links"][0][3], "resolved")


class RequestTest(IncidentServiceTest):
    def test_authentication_and_authorization(self):
        self.reject(self.first, 401, "unauthenticated", token=None)
        self.reject(self.first, 401, "unauthenticated", token="wrong")
        self.reject(self.first, 403, "forbidden", token=FINDINGS)
        self.reject(b"{", 401, "unauthenticated", token=None)

    def test_media_type(self):
        for value in ("text/plain", "application/sarif+json", ""):
            with self.subTest(value):
                self.reject(self.first, 415, "unsupported_media", content_type=value)
        self.assertEqual(self.post(self.first, content_type="application/json; charset=utf-8")[0], 201)

    def test_malformed_json(self):
        text = json.dumps(self.first)
        for name, body in {
            "empty": b"",
            "truncated": text[:-1].encode(),
            "not UTF-8": b"\xff",
            "duplicate key": text.replace('"revision": 1', '"revision": 1, "revision": 1').encode(),
            "not a number": text.replace('"mttd_sec": 60', '"mttd_sec": NaN').encode(),
            "overflow": text.replace('"mttd_sec": 60', '"mttd_sec": 1e999').encode(),
            "deep nesting": b"[" * 200_000,
        }.items():
            with self.subTest(name):
                self.reject(body, 422, "malformed_json")

    def test_contract_violations(self):
        cases = {"array": [self.first], "extra field": dict(self.first, owner="internal"),
                 "revision 0": dict(self.first, revision=0),
                 "boolean revision": dict(self.first, revision=True)}
        for value in ("2026-12-23T12:02:00+02:00", "2026-13-23T12:02:00Z", "2026-12-23T24:00:00Z"):
            cases[value] = deepcopy(self.first)
            cases[value]["timeline"]["detected_at"] = value
        for name, record in cases.items():
            with self.subTest(name):
                self.reject(record, 422, "invalid_record")

    def test_body_limit(self):
        with closing(HTTPConnection(*self.server.server_address, timeout=5)) as connection:
            connection.putrequest("POST", ROUTE)
            connection.putheader("Content-Length", str(10 ** 9))
            connection.endheaders()
            self.assertEqual(connection.getresponse().status, 413)

    def test_unknown_route(self):
        self.reject(self.first, 404, "not_found", path=ROUTE + "/other")


class StartupTest(unittest.TestCase):
    def test_tokens_must_be_present_and_separate(self):
        for incident, finding in ((None, None), ("", None), ("same", "same")):
            with self.subTest(incident), self.assertRaises(ValueError):
                make_server(port=0, database=":unused:", incident_token=incident, finding_token=finding)


    def test_policy_cannot_waive_more_than_low_impact_actions(self):
        rule = {"tiers": [3, 4], "min_confidence": 0.9}
        cases = {"tier 2": {"block_ip": dict(rule, tiers=[2, 3])}, "account": {"disable_user": rule},
                 "unlisted type": {"other": rule}, "no threshold": {"block_ip": {"tiers": [3]}},
                 "bad threshold": {"block_ip": dict(rule, min_confidence=1.5)},
                 "boolean threshold": {"block_ip": dict(rule, min_confidence=True)}}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            for name, rules in cases.items():
                path.write_text(json.dumps({"without_approval": rules}))
                with self.subTest(name), self.assertRaises(ValueError):
                    read_policy(path)
            path.write_text('{"without_approval": {}}')
            self.assertEqual(read_policy(path), {})


if __name__ == "__main__":
    unittest.main()
