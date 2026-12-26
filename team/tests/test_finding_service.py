"""Test API-03 and its links to API-04 over loopback HTTP with synthetic records."""
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from unittest.mock import patch

import test_incident_service as api04
from test_incident_service import (BLUE, EVIDENCE, FINDING, FINDINGS, OTHER_ID, evidence, fixture, reviewable,
                                   verification)

from findings import check_cvss, claim_digest
from incident_service import FINDING_ROUTE, read_links
from records import Rejection

SARIF = "application/sarif+json"
SECOND = "42000000-0000-4000-8000-000000000012"


class FindingServiceTest(api04.IncidentServiceTest):
    def setUp(self):
        super().setUp()
        self.finding = fixture("finding.json")
        self.sarif = fixture("findings.sarif.json")
        self.other, store = reviewable(SECOND, 2)
        self.server.evidence = EVIDENCE | store

    def batch(self, *findings):
        document = deepcopy(self.sarif)
        document["runs"][0]["results"] = [
            {"message": {"text": "Synthetic"}, "properties": {"purpleledgerFinding": item}} for item in findings]
        return document

    def submit(self, record, **options):
        return self.post(record, **{"token": FINDINGS, "path": FINDING_ROUTE} | options)

    def accept_finding(self, record, ids=(FINDING,), **options):
        self.assertEqual(self.submit(record, **options), (201, {"record_ids": list(ids), "status": "accepted"}))

    def refuse(self, record, status, error, **options):
        self.reject(record, status, error, **{"token": FINDINGS, "path": FINDING_ROUTE} | options)

    def link_states(self):
        return [(revision, finding, state) for _, revision, finding, state in self.rows()["incident_finding_links"]]


class FindingAcceptanceTest(FindingServiceTest):
    def test_accepts_json(self):
        self.accept_finding(self.finding)
        rows = self.rows()
        (finding, content, run, asset, reviewed, source, producer, received_at), = rows["findings"]
        self.assertEqual((finding, run, asset, source, producer),
                         (FINDING, self.finding["exercise_run_id"], "merchant-portal", "application/json", "findings"))
        self.assertEqual(json.loads(content), self.finding)
        self.assertEqual(reviewed, "[]")
        self.assertTrue(received_at.endswith("Z"))
        self.assertEqual(len(rows["finding_events"]), 1)

    def test_json_and_sarif_are_the_same_record(self):
        for first, second in (((self.finding, "application/json"), (self.sarif, SARIF)),
                              ((self.sarif, SARIF), (self.finding, "application/json"))):
            with self.subTest(first[1]):
                self.accept_finding(first[0], content_type=first[1])
                before = self.rows()
                self.assertEqual(self.submit(second[0], content_type=second[1]),
                                 (200, {"record_ids": [FINDING], "status": "duplicate"}))
                self.assertEqual(self.rows(), before)
                self.assertEqual(json.loads(before["findings"][0][1]), self.finding)
            self.doCleanups()
            self.setUp()

    def test_retry_ignores_key_order_and_later_evidence_loss(self):
        self.accept_finding(self.finding)
        before = self.rows()
        self.server.evidence = {}
        self.assertEqual(self.submit(dict(reversed(self.finding.items())))[0], 200)
        self.assertEqual(self.rows(), before)

    def test_conflicting_finding_id(self):
        self.accept_finding(self.finding)
        self.finding["cwe_id"] = "CWE-639"
        self.refuse(self.finding, 409, "finding_conflict")
        self.refuse(self.batch(self.other, self.finding), 409, "finding_conflict", content_type=SARIF)

    def test_simultaneous_submissions_write_once(self):
        def send(index):
            return (self.submit(self.sarif, content_type=SARIF) if index % 2 else self.submit(self.finding))[0]
        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(send, range(8)))
        self.assertEqual(sorted(statuses), [200] * 7 + [201])
        self.assertEqual((len(self.rows()["findings"]), len(self.rows()["finding_events"])), (1, 1))


class VerificationTest(FindingServiceTest):
    def test_verified_status_alone_is_not_enough(self):
        self.server.evidence = {ref: item for ref, item in EVIDENCE.items() if item["kind"] != "finding_verification"}
        self.refuse(self.finding, 422, "unverified_finding")
        self.refuse(self.sarif, 422, "unverified_finding", content_type=SARIF)
        self.server.evidence = {}
        self.refuse(self.finding, 422, "unverified_finding")

    def test_unverified_status(self):
        for value in ("unverified", None):
            with self.subTest(value):
                self.refuse(dict(self.finding, exploit_status=value), 422, "invalid_record")

    def test_unsuitable_verification(self):
        ref = "evidence:fixture-verification"
        for name, change in {
            "refuted": {"outcome": "refuted"}, "other finding": {"finding_id": OTHER_ID},
            "other run": {"exercise_run_id": OTHER_ID}, "other asset": {"target_asset": "pay-api"},
            "other verification": {"verification_id": OTHER_ID}, "other time": {"observed_at": "2026-12-23T12:03:00Z"},
            "supplied by the producer": {"supplied_by": "findings"}, "unknown supplier": {"supplied_by": None},
        }.items():
            with self.subTest(name):
                self.server.evidence = EVIDENCE | {ref: EVIDENCE[ref] | change}
                self.refuse(self.finding, 422, "unverified_finding")

    def test_conflicting_verification(self):
        self.server.evidence = EVIDENCE | {"evidence:fixture-second-opinion": verification(
            self.finding, EVIDENCE, verification_id=OTHER_ID, outcome="refuted")}
        self.refuse(self.finding, 422, "unverified_finding")

    def test_unsuitable_evidence(self):
        later = {"observed_at": "2026-12-23T12:04:30Z"}
        moved = {"observed_at": "2026-12-23T12:00:01Z"}
        for ref, change in (
            ("review", {"outcome": "refuted"}), ("review", {"kind": "observation"}), ("review", later),
            ("review", {"finding_id": OTHER_ID}), ("review", {"exercise_run_id": OTHER_ID}),
            ("grant", {"outcome": "refuted"}), ("grant", {"kind": "service_health"}), ("grant", later),
            ("grant", {"target_asset": "pay-api"}), ("grant", {"exercise_run_id": OTHER_ID}), ("grant", moved),
            ("grant", {"supports": None}), ("grant", {"supports": []}),
            ("grant", {"supports": [{"finding_id": FINDING, "step": 2}]}),
            ("grant", {"supports": [{"finding_id": SECOND, "step": 1}]}),
        ):
            with self.subTest(ref=ref, change=change):
                ref = f"evidence:fixture-{ref}"
                store = EVIDENCE | {ref: EVIDENCE[ref] | change}
                # The verifier reviewed this evidence, so only its own unsuitability can fail.
                store["evidence:fixture-verification"] = verification(self.finding, store)
                self.server.evidence = store
                self.refuse(self.finding, 422, "unverified_finding")

    def test_unresolved_evidence(self):
        for holder in (self.finding["verified_poc"], self.finding["chain_steps"][1]):
            with self.subTest(list(holder)):
                holder["evidence_refs"].append("evidence:fixture-unknown")
                self.refuse(self.finding, 422, "unverified_finding")
                holder["evidence_refs"].pop()


class ReviewedClaimTest(FindingServiceTest):
    def setUp(self):
        super().setUp()
        # A pending link and an unrelated accepted finding must also survive every rejection.
        self.accept(self.first, self.second)
        self.accept_finding(self.other, (SECOND,))

    def refuse_both(self, finding, error="claim_mismatch"):
        self.refuse(finding, 422, error)
        self.refuse(self.batch(finding), 422, error, content_type=SARIF)
        self.assertEqual(self.link_states(), [(2, FINDING, "pending")])

    def test_digest_is_deterministic(self):
        expected = "f461436bb2daff11385fdeb27f2b552c502aba7c78a15fa0b9ab46b6d67cc403"
        embedded = self.sarif["runs"][0]["results"][0]["properties"]["purpleledgerFinding"]
        for finding in (self.finding, embedded, dict(reversed(self.finding.items()))):
            self.assertEqual(claim_digest(finding), expected)

    def test_step_content(self):
        for name, edit in {
            "text": lambda steps: steps[0].update(observation="Changed"),
            "text of the last step": lambda steps: steps[1].update(observation="Changed"),
            "same time written differently": lambda steps: steps[0].update(observed_at="2026-12-23T12:00:00.0Z"),
            "removed step": lambda steps: steps.pop(),
        }.items():
            with self.subTest(name):
                changed = deepcopy(self.finding)
                edit(changed["chain_steps"])
                self.refuse_both(changed)

    def test_added_step(self):
        self.server.evidence["evidence:fixture-extra"] = evidence(
            "observation", "2026-12-23T12:02:00Z", supports=[{"finding_id": FINDING, "step": 3}])
        self.finding["chain_steps"].append({
            "step": 3, "asset_id": "merchant-portal", "observed_at": "2026-12-23T12:02:00Z",
            "observation": "Added after the review", "evidence_refs": ["evidence:fixture-extra"]})
        self.refuse_both(self.finding)

    def test_step_time(self):
        self.finding["chain_steps"][0]["observed_at"] = "2026-12-23T12:00:30Z"
        self.refuse_both(self.finding, "unverified_finding")
        # Moving the evidence with the step still does not match what was reviewed.
        self.server.evidence["evidence:fixture-grant"] = EVIDENCE["evidence:fixture-grant"] | {
            "observed_at": "2026-12-23T12:00:30Z"}
        self.refuse_both(self.finding)

    def test_supporting_references(self):
        for ref, source in (("evidence:fixture-other-grant", "evidence:fixture-grant"),
                            ("evidence:fixture-other-review", "evidence:fixture-review")):
            # The replacement is suitable by itself, but the verifier never saw it.
            self.server.evidence[ref] = EVIDENCE[source]
        for name, edit in {
            "replaced step reference": lambda f: f["chain_steps"][0].update(
                evidence_refs=["evidence:fixture-other-grant"]),
            "added step reference": lambda f: f["chain_steps"][0]["evidence_refs"].append(
                "evidence:fixture-other-grant"),
            "replaced PoC reference": lambda f: f["verified_poc"].update(
                evidence_refs=["evidence:fixture-other-review"]),
            "changed method": lambda f: f["verified_poc"].update(method="Changed"),
        }.items():
            with self.subTest(name):
                changed = deepcopy(self.finding)
                edit(changed)
                self.refuse_both(changed)

    def test_evidence_replaced_under_the_same_reference(self):
        store = self.server.evidence
        for ref in ("evidence:fixture-grant", "evidence:fixture-review"):
            with self.subTest(ref):
                self.server.evidence = store | {ref: store[ref] | {"content_sha256": "0" * 64}}
                self.refuse_both(self.finding)

    def test_verification_without_a_reviewed_claim(self):
        ref, store = "evidence:fixture-verification", self.server.evidence
        for key in ("claim_sha256", "evidence_sha256"):
            with self.subTest(key):
                self.server.evidence = store | {ref: {k: v for k, v in store[ref].items() if k != key}}
                self.refuse_both(self.finding)

    def test_corrected_claim_needs_a_new_verification(self):
        self.finding["chain_steps"][0]["observation"] = "Corrected"
        self.refuse_both(self.finding)
        self.finding["verified_poc"]["verification_id"] = OTHER_ID
        self.server.evidence["evidence:fixture-new-verification"] = verification(self.finding, self.server.evidence)
        self.accept_finding(self.finding)
        self.assertEqual(self.link_states(), [(2, FINDING, "resolved")])


class ClassificationTest(FindingServiceTest):
    def review(self, **fields):
        ref = "evidence:fixture-verification"
        self.server.evidence = EVIDENCE | {ref: EVIDENCE[ref] | {"reviewed_classification": fields}}

    def reviewed(self):
        with api04.closing(api04.sqlite3.connect(self.database)) as db:
            return json.loads(db.execute("SELECT reviewed_classification FROM findings").fetchone()[0])

    def test_unreviewed_classification_is_recorded_as_such(self):
        self.finding.update(cwe_id="CWE-639", stride_category="tampering")
        self.accept_finding(self.finding)
        self.assertEqual(self.reviewed(), [])

    def test_reviewed_classification_must_match(self):
        self.review(cwe_id="CWE-639")
        self.refuse(self.finding, 422, "claim_mismatch")
        self.review(mitre_technique_id="T1078")
        self.refuse(self.finding, 422, "claim_mismatch")
        self.review(mitre_technique_id=None, cwe_id="CWE-862")
        self.accept_finding(self.finding)
        self.assertEqual(self.reviewed(), ["cwe_id", "mitre_technique_id"])

    def test_review_cannot_name_other_fields(self):
        for fields in ({"severity": "high"}, {"target_asset": "merchant-portal"}):
            with self.subTest(fields):
                self.review(**fields)
                self.refuse(self.finding, 422, "claim_mismatch")


class FindingContentTest(FindingServiceTest):
    def test_assets(self):
        self.refuse(dict(self.finding, target_asset="unknown-asset"), 422, "unknown_asset")
        self.finding["chain_steps"][0]["asset_id"] = "unknown-asset"
        self.refuse(self.finding, 422, "unknown_asset")

    def test_chain_order(self):
        steps = self.finding["chain_steps"]
        gap, late, backwards = deepcopy(steps), deepcopy(steps), deepcopy(steps)
        gap[1]["step"] = 3
        late[1]["observed_at"] = "2026-12-23T12:04:01Z"
        backwards[0]["observed_at"] = "2026-12-23T12:01:01Z"
        for name, chain in {"gap": gap, "reversed": steps[::-1], "repeated": [steps[0], steps[0]],
                            "late": late, "backwards": backwards}.items():
            with self.subTest(name):
                self.refuse(dict(self.finding, chain_steps=chain), 422, "invalid_chain")

    def test_cvss(self):
        base = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
        four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        for vector in (base, base.replace("3.1", "3.0"), base + "/E:P/RL:O/RC:C/CR:H/MAV:N/MS:C", four,
                       four + "/E:P/CR:H/MSI:S/S:P/U:Amber", "CVSS:3.1/A:N/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N"):
            with self.subTest(vector):
                check_cvss(vector)
        for vector in (base[:-4], base + "/AV:N", base + "/XX:N", base.replace("AV:N", "AV:Z"), base + "/",
                       base + "/E", four[:-5], four.replace("AT:N/", ""), four.replace("AV:N/AC:L", "AC:L/AV:N"),
                       four + "/S:P/E:P", base.replace("3.1", "4.0")):
            with self.subTest(vector), self.assertRaises(Rejection):
                check_cvss(vector)
        self.refuse(dict(self.finding, cvss_vector="CVSS:3.1/AV:N"), 422, "invalid_cvss")

    def test_schema(self):
        for name, record in {"array": [self.finding], "extra field": dict(self.finding, owner="internal"),
                             "no steps": dict(self.finding, chain_steps=[])}.items():
            with self.subTest(name):
                self.refuse(record, 422, "invalid_record")
        self.finding["verified_poc"]["verified_at"] = "2026-13-23T12:04:00Z"
        self.refuse(self.finding, 422, "invalid_record")


class SarifTest(FindingServiceTest):
    def test_batch_and_mixed_retry(self):
        self.accept_finding(self.finding)
        document = self.batch(self.finding, self.other)
        self.accept_finding(document, (FINDING, SECOND), content_type=SARIF)
        self.assertEqual(self.submit(document, content_type=SARIF),
                         (200, {"record_ids": [FINDING, SECOND], "status": "duplicate"}))
        self.assertEqual(len(self.rows()["finding_events"]), 2)

    def test_batch_across_runs(self):
        document = self.batch(self.finding)
        document["runs"] += self.batch(self.other)["runs"]
        self.accept_finding(document, (FINDING, SECOND), content_type=SARIF)

    def test_invalid_batch_writes_nothing(self):
        self.accept(self.first, self.second)
        invalid, unverified = deepcopy(self.other), deepcopy(self.other)
        invalid["cvss_vector"] = "CVSS:3.1/AV:N"
        unverified["verified_poc"]["verification_id"] = OTHER_ID
        for name, record, error in (("invalid", invalid, "invalid_cvss"),
                                    ("unverified", unverified, "unverified_finding"),
                                    ("unknown asset", dict(self.other, target_asset="unknown-asset"), "unknown_asset"),
                                    ("repeated", self.finding, "repeated_finding")):
            with self.subTest(name):
                # The first finding is valid and has a pending link, which must also stay untouched.
                self.refuse(self.batch(self.finding, record), 422, error, content_type=SARIF)
        self.assertEqual(self.link_states(), [(2, FINDING, "pending")])

    def test_failed_write_leaves_nothing_behind(self):
        self.accept(self.first, self.second)
        with api04.closing(api04.sqlite3.connect(self.database)) as db:
            db.execute("CREATE TRIGGER broken_link BEFORE UPDATE ON incident_finding_links "
                       "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
        self.refuse(self.finding, 503, "unavailable")

    def test_envelope(self):
        def change(edit):
            document = deepcopy(self.sarif)
            edit(document, document["runs"][0])
            return document
        cases = {
            "version": change(lambda d, r: d.update(version="2.0.0")),
            "no tool": change(lambda d, r: r.pop("tool")),
            "unknown property": change(lambda d, r: d.update(extra=1)),
            "bad level": change(lambda d, r: r["results"][0].update(level="severe")),
            "no message": change(lambda d, r: r["results"][0].pop("message")),
            "bad URI": change(lambda d, r: r["tool"]["driver"].update(informationUri="not a uri")),
            "bad time": change(lambda d, r: r.update(invocations=[
                {"executionSuccessful": True, "endTimeUtc": "2026-13-01T00:00:00Z"}])),
            "no runs": change(lambda d, r: d.update(runs=[])),
            "no results": change(lambda d, r: r.update(results=[])),
            "no result list": change(lambda d, r: r.pop("results")),
            "result without a finding": change(lambda d, r: r["results"].append({"message": {"text": "Bare"}})),
            "inline external results": change(lambda d, r: d.update(
                inlineExternalProperties=[{"results": [{"message": {"text": "Hidden"}}]}])),
            "external results file": change(lambda d, r: r.update(
                externalPropertyFileReferences={"results": [{"location": {"uri": "https://example.invalid/r"}}]})),
        }
        for name, document in cases.items():
            with self.subTest(name):
                self.refuse(document, 422, "invalid_sarif", content_type=SARIF)

    def test_references_are_never_opened(self):
        location = {"physicalLocation": {"artifactLocation": {"uri": "https://example.invalid/poc"}}}
        self.sarif["runs"][0]["results"][0]["locations"] = [location]
        with patch("urllib.request.OpenerDirector.open", side_effect=AssertionError("Opened a reference")):
            self.accept_finding(self.sarif, content_type=SARIF)

    def test_media_type_selects_the_format(self):
        self.refuse(self.sarif, 422, "invalid_record")
        self.refuse(self.finding, 422, "invalid_sarif", content_type=SARIF)
        self.refuse(self.finding, 415, "unsupported_media", content_type="text/plain")

    def test_producers_are_separate(self):
        self.refuse(self.finding, 401, "unauthenticated", token=None)
        self.refuse(self.finding, 403, "forbidden", token=BLUE)
        self.refuse(self.sarif, 403, "forbidden", token=BLUE, content_type=SARIF)
        self.reject(self.first, 403, "forbidden", token=FINDINGS)


class ArrivalOrderTest(FindingServiceTest):
    def snapshots(self):
        return self.rows()["incident_revisions"]

    def test_incident_first(self):
        self.accept(self.first, self.second)
        self.assertEqual(self.link_states(), [(2, FINDING, "pending")])
        snapshots = self.snapshots()
        self.accept_finding(self.finding)
        self.assertEqual(self.link_states(), [(2, FINDING, "resolved")])
        self.assertEqual(self.snapshots(), snapshots)
        self.assertEqual(self.rows()["finding_link_mismatches"], [])

    def test_finding_first(self):
        self.accept_finding(self.sarif, content_type=SARIF)
        self.accept(self.first, self.second)
        self.assertEqual(self.link_states(), [(2, FINDING, "resolved")])

    def test_every_pending_revision_and_incident_resolves(self):
        twin = deepcopy(self.first)
        twin.update(incident_id=OTHER_ID, finding_ids=[SECOND, FINDING])
        self.accept(self.first, self.second, self.third, twin)
        self.accept_finding(self.finding)
        self.assertEqual(self.link_states(), [(2, FINDING, "resolved"), (3, FINDING, "resolved"),
                                              (1, SECOND, "pending"), (1, FINDING, "resolved")])

    def test_retries_do_not_process_links_again(self):
        self.accept(self.first, self.second)
        self.accept_finding(self.finding)
        before = self.rows()
        self.assertEqual(self.submit(self.sarif, content_type=SARIF)[0], 200)
        self.assertEqual(self.post(self.second)[0], 200)
        self.assertEqual(self.rows(), before)

    def test_mismatch_never_resolves(self):
        for field, value in (("target_asset", "pay-api"), ("exercise_run_id", OTHER_ID)):
            with self.subTest(field):
                self.first.update({field: value}, finding_ids=[FINDING])
                self.first["timeline"]["started_at"] = self.first["mttd_sec"] = None
                self.accept(self.first)
                snapshots = self.snapshots()
                self.accept_finding(self.finding)
                self.assertEqual(self.link_states(), [(1, FINDING, "pending")])
                self.assertEqual(self.snapshots(), snapshots)
                before = self.rows()
                self.assertEqual(self.submit(self.finding)[0], 200)
                self.assertEqual(self.post(self.first)[0], 200)
                self.assertEqual(self.rows(), before)
                self.assertEqual(read_links(self.database), [{
                    "incident_id": self.first["incident_id"], "revision": 1, "finding_id": FINDING,
                    "state": "pending", "mismatched_fields": [field]}])
                # A later revision that repeats the known mismatch is rejected.
                self.reject(dict(self.first, revision=2), 409, "finding_mismatch")
                self.accept(dict(self.first, revision=2, finding_ids=[]))
            self.doCleanups()
            self.setUp()

    def test_only_the_matching_incident_resolves(self):
        other = deepcopy(self.first)
        other.update(incident_id=OTHER_ID, target_asset="pay-api", finding_ids=[FINDING], mttd_sec=None)
        other["timeline"]["started_at"] = None
        self.accept(self.first, self.second, other)
        self.accept_finding(self.finding)
        self.assertEqual([link["state"] for link in read_links(self.database)], ["resolved", "pending"])

    def test_simultaneous_arrival_always_resolves(self):
        self.accept(self.first)
        jobs = [lambda: self.post(self.second)[0], lambda: self.submit(self.finding)[0],
                lambda: self.submit(self.sarif, content_type=SARIF)[0]] * 4
        with ThreadPoolExecutor(12) as pool:
            statuses = [future.result() for future in [pool.submit(job) for job in jobs]]
        self.assertEqual(sorted(statuses), [200] * 10 + [201] * 2)
        rows = self.rows()
        self.assertEqual(self.link_states(), [(2, FINDING, "resolved")])
        self.assertEqual([len(rows[table]) for table in ("findings", "finding_events", "incident_events")], [1, 1, 2])


if __name__ == "__main__":
    unittest.main()
