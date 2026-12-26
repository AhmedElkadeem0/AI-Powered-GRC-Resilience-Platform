"""Test Phase 6 condition validation: the condition registry and the conditions a review record may carry.

Every control, record, account and condition entry is synthetic. Databases are disposable files in temporary
folders. No CTRL-001 snapshot or record is created, no approval event is written, and nothing reads the Risk Register.
"""
import json
import sqlite3
import sys
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "grc"), str(ROOT / "tests")]

from mapping_review import (AccessError, ConditionError, add_condition_name, connect, create_draft, submit_draft,
                            submit_record)
from test_mapping_review_records import PROPOSAL, RegisterTestCase, record

FIXTURE = json.loads((ROOT / "shared/fixtures/mapping-review-rereview.json").read_text(encoding="utf-8"))
identity = FIXTURE["accounts"].get  # The fixture stub: the verified person ID of an account, or None.
LEAD, REVIEWER, UNVERIFIED = "acct-syn-grc-lead", "acct-syn-reviewer-1", "acct-syn-unverified"
T0 = datetime(2027, 1, 4, 9, 0, tzinfo=timezone.utc)
GDPR, ENFORCEMENT = (FIXTURE["conditions"][0]["name"], FIXTURE["conditions"][1]["name"])
CONFIRMED = {"status": "confirmed", "evidence_ref": "evidence:synthetic-test-run", "resolved_on": "2027-01-04"}


def fixed(moment):
    return lambda: moment


def conditions(*items):
    return json.dumps(list(items))


def add_initial_names(database):
    for entry in FIXTURE["conditions"]:
        add_condition_name(database, identity, LEAD, "GRC Lead", clock=fixed(T0), **entry)


class ConditionTestCase(RegisterTestCase):
    def setUp(self):
        super().setUp()
        add_initial_names(self.database)

    def registry(self):
        with closing(connect(self.database)) as db:
            return db.execute("SELECT * FROM condition_names ORDER BY name").fetchall()

    def assert_refused(self, items, message):
        """A record carrying these conditions is refused, and no record is written."""
        before = self.records()
        with self.assertRaisesRegex(ConditionError, message):
            submit_record(self.database, record(f"{PROPOSAL}/1", conditions=conditions(*items)), now=T0)
        self.assertEqual(self.records(), before)


class ConditionRegistryTest(ConditionTestCase):
    def test_the_initial_names_are_separate_conditions(self):
        rows = self.registry()
        self.assertEqual([row[0] for row in rows], [ENFORCEMENT, GDPR])
        for row in rows:
            self.assertEqual(json.loads(row[2]), ["unconfirmed", "confirmed", "ruled_out"])
            self.assertEqual(row[5:8], ("GRC Lead", LEAD, "person-syn-grc-lead"))
        carried = conditions({"name": GDPR, "status": "unconfirmed"}, {"name": ENFORCEMENT, "status": "unconfirmed"})
        submit_record(self.database, record(f"{PROPOSAL}/1", conditions=carried), now=T0)
        with closing(connect(self.database)) as db:
            (stored, srs), = db.execute("SELECT conditions, srs_relationship FROM review_records").fetchall()
        self.assertEqual(json.loads(stored), json.loads(carried))
        self.assertIsNone(srs)

    def test_only_the_grc_lead_adds_names_with_a_full_entry(self):
        before = self.registry()
        entry = FIXTURE["conditions"][0] | {"name": "syn_extra"}
        refusals = {
            "another role": (AccessError, "Only the GRC Lead", LEAD, "GRC Reviewer", {}),
            "unverifiable": (AccessError, "cannot be verified", UNVERIFIED, "GRC Lead", {}),
            "no definition": (ConditionError, "needs a name, definition", LEAD, "GRC Lead", {"definition": " "}),
            "no evidence": (ConditionError, "required evidence", LEAD, "GRC Lead", {"evidence_required": ""}),
            "no effect": (ConditionError, "eligibility effect", LEAD, "GRC Lead", {"eligibility_effect": None}),
            "unknown status": (ConditionError, "allowed_statuses", LEAD, "GRC Lead", {"allowed_statuses": ["maybe"]}),
            "no statuses": (ConditionError, "allowed_statuses", LEAD, "GRC Lead", {"allowed_statuses": []}),
            "repeated status": (ConditionError, "allowed_statuses", LEAD, "GRC Lead",
                                {"allowed_statuses": ["confirmed", "confirmed"]}),
        }
        for name, (error, message, account, role, changes) in refusals.items():
            with self.subTest(name), self.assertRaisesRegex(error, message):
                add_condition_name(self.database, identity, account, role, clock=fixed(T0), **entry | changes)
        with self.assertRaises(sqlite3.IntegrityError):
            add_condition_name(self.database, identity, LEAD, "GRC Lead", clock=fixed(T0), **FIXTURE["conditions"][0])
        self.assertEqual(self.registry(), before)


class ConditionValidationTest(ConditionTestCase):
    def test_an_unknown_name_is_refused(self):
        self.assert_refused([{"name": "syn_unknown", "status": "unconfirmed"}], "Unknown condition name: syn_unknown")

    def test_a_name_that_is_not_a_non_blank_string_is_refused(self):
        names = {"list": ["gdpr_applicability"], "object": {"name": "gdpr_applicability"}, "number": 7,
                 "blank": "  ", "empty": ""}
        for kind, name in names.items():
            with self.subTest(kind):
                self.assert_refused([{"name": name, "status": "unconfirmed"}],
                                    "needs a name that is a non-blank string")
        self.assert_refused([{"status": "unconfirmed"}], "needs a name that is a non-blank string")
        self.assertEqual(self.records(), [])

    def test_an_invalid_status_is_refused(self):
        for status in ("pending", "Confirmed", None, 1):
            with self.subTest(status):
                self.assert_refused([{"name": GDPR, "status": status}], "not an allowed status for gdpr_applicability")
        add_condition_name(self.database, identity, LEAD, "GRC Lead", clock=fixed(T0), **FIXTURE["conditions"][0] | {
            "name": "syn_no_ruling_out", "allowed_statuses": ["unconfirmed", "confirmed"]})
        self.assert_refused([{"name": "syn_no_ruling_out", "status": "ruled_out", "evidence_ref": "evidence:syn",
                              "resolved_on": "2027-01-04"}], "ruled_out is not an allowed status for syn_no_ruling_out")

    def test_a_resolved_condition_needs_evidence_and_a_date(self):
        for status in ("confirmed", "ruled_out"):
            resolved = CONFIRMED | {"name": GDPR, "status": status}
            cases = {
                "no evidence": ({key: value for key, value in resolved.items() if key != "evidence_ref"},
                                "evidence_ref"),
                "blank evidence": (resolved | {"evidence_ref": "  "}, "evidence_ref"),
                "no date": ({key: value for key, value in resolved.items() if key != "resolved_on"}, "resolved_on"),
                "impossible date": (resolved | {"resolved_on": "2027-02-30"}, "resolved_on"),
                "other format": (resolved | {"resolved_on": "04/01/2027"}, "resolved_on"),
                "date and time": (resolved | {"resolved_on": "2027-01-04T09:00"}, "resolved_on"),
                "not a string": (resolved | {"resolved_on": 20270104}, "resolved_on"),
            }
            for name, (item, message) in cases.items():
                with self.subTest(status=status, case=name):
                    self.assert_refused([item], f"{GDPR} is {status}, so it needs {message}")

    def test_a_resolved_condition_with_evidence_and_a_date_is_accepted(self):
        carried = conditions(CONFIRMED | {"name": ENFORCEMENT, "note": "Synthetic note."},
                             {"name": GDPR, "status": "ruled_out", "evidence_ref": "evidence:syn-assessment",
                              "resolved_on": "2027-01-04"})
        submit_record(self.database, record(f"{PROPOSAL}/1", conditions=carried), now=T0)
        self.assertEqual(len(self.records()), 1)

    def test_malformed_conditions_are_refused(self):
        cases = {
            "repeated name": ([{"name": GDPR, "status": "unconfirmed"}, {"name": GDPR, "status": "unconfirmed"}],
                              "appears more than once"),
            "unknown field": ([{"name": GDPR, "status": "unconfirmed", "srs_relationship": "Equivalent"}],
                              "Unknown condition fields: srs_relationship"),
            "unconfirmed with evidence": ([{"name": GDPR, "status": "unconfirmed", "evidence_ref": "evidence:syn"}],
                                          "unconfirmed, so it has no evidence_ref"),
            "note not text": ([{"name": GDPR, "status": "unconfirmed", "note": 3}], "note of gdpr_applicability"),
            "not an object": (["gdpr_applicability"], "must be a JSON object"),
        }
        for name, (items, message) in cases.items():
            with self.subTest(name):
                self.assert_refused(items, message)
        for raw in ('{"name": "gdpr_applicability"}', "not json", "null"):
            with self.subTest(raw), self.assertRaisesRegex(ConditionError, "must be a JSON array"):
                submit_record(self.database, record(f"{PROPOSAL}/1", conditions=raw), now=T0)
        self.assertEqual(self.records(), [])

    def test_a_draft_submission_gets_the_same_validation(self):
        drafts = json.loads((ROOT / "shared/fixtures/mapping-review-drafts.json").read_text(encoding="utf-8"))
        stub = drafts["accounts"].get
        content = {key: value for key, value in record(f"{PROPOSAL}/1").items()
                   if key not in ("proposal_id", "supersedes", "reviewer_account_id", "reviewer_person_id")}
        content["conditions"] = conditions({"name": GDPR, "status": "confirmed"})
        draft_id = create_draft(self.database, stub, "acct-syn-reviewer-1", PROPOSAL, content, clock=fixed(T0))
        before = (self.records(), self.drafts())
        with self.assertRaisesRegex(ConditionError, "needs evidence_ref"):
            submit_draft(self.database, stub, "acct-syn-reviewer-1", draft_id, clock=fixed(T0))
        self.assertEqual((self.records(), self.drafts()), before)


if __name__ == "__main__":
    unittest.main()
