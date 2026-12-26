"""Test Phase 6 re-review flags: what raises a flag, the two kinds of closure, and the deadline for starting review.

Every control, record, account and calendar is synthetic, and the clock is injected. Databases are disposable files
in temporary folders. No CTRL-001 snapshot or record is created, no approval event is written, nothing is sent to
anyone, and nothing reads the Risk Register.
"""
import json
import sqlite3
import sys
import unittest
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "grc"), str(ROOT / "tests")]

from mapping_review import (AccessError, BusinessCalendar, ConditionError, RereviewError, StaleDecisionError,
                            SubmissionError, close_flag_decision_stands, close_flag_on_successor,
                            close_flag_with_successor, connect, flag_clause_change, flag_condition_change,
                            flag_control_changes, flag_test_evidence, open_flags, overdue_flags, rereview_deadline,
                            save_snapshot, snapshot_digest, start_rereview, submit_record)
from test_mapping_review_conditions import FIXTURE, REVIEWER, UNVERIFIED, add_initial_names, fixed, identity
from test_mapping_review_records import B_DIGEST, CONTROLS, RegisterTestCase, record

CALENDAR = BusinessCalendar(timezone(timedelta(hours=FIXTURE["calendar"]["utc_offset_hours"])),
                            frozenset(date.fromisoformat(day) for day in FIXTURE["calendar"]["holidays"]),
                            frozenset(FIXTURE["calendar"]["weekend"]))
# Friday 8 January 2027, 10:00 in the fixture calendar's zone (08:00 UTC). Tuesday 12 January is a fixture holiday.
OPENED = datetime(2027, 1, 8, 8, 0, tzinfo=timezone.utc)
# Business days after it: Mon 11, Wed 13, Thu 14, Fri 15 and Mon 18. Overdue from Tue 19 00:00 local (Mon 18 22:00 UTC).
DEADLINE = datetime(2027, 1, 18, 22, 0, tzinfo=timezone.utc)
TICK = timedelta(microseconds=1)
FIRST, OTHER = "SYN-CTRL-100/SYN-CLAUSE-1/A", "SYN-CTRL-200/SYN-CLAUSE-2/A"
CHANGED_TEXT = "3" * 64
BOTH_UNCONFIRMED = json.dumps([{"name": "gdpr_applicability", "status": "unconfirmed"},
                               {"name": "enforcement_verified", "status": "unconfirmed"}])


def on_v2(record_id, **changes):
    """A synthetic record for FIRST bound to SYN-CTRL-100/v2, citing SYN-CLAUSE-1 with both conditions."""
    return record(record_id, proposal_id=FIRST, control_version_id="SYN-CTRL-100/v2", control_snapshot_sha256=B_DIGEST,
                  conditions=BOTH_UNCONFIRMED, **changes)


def successor_of(record_id, number):
    """A successor for close_flag_with_successor: the reviewer IDs come from the verified identity."""
    row = on_v2(f"{FIRST}/{number}", supersedes=record_id)
    return {key: value for key, value in row.items() if key not in ("reviewer_account_id", "reviewer_person_id")}


class RereviewTestCase(RegisterTestCase):
    """FIRST has /1 and its current decision /2 on SYN-CTRL-100/v2 and SYN-CLAUSE-1. OTHER has /1 on SYN-CTRL-200/v1,
    citing SYN-CLAUSE-2 with only enforcement_verified."""

    def setUp(self):
        super().setUp()
        add_initial_names(self.database)
        submit_record(self.database, on_v2(f"{FIRST}/1"), now=OPENED)
        submit_record(self.database, on_v2(f"{FIRST}/2", supersedes=f"{FIRST}/1"), now=OPENED)
        submit_record(self.database, record(
            f"{OTHER}/1", proposal_id=OTHER, control_id="SYN-CTRL-200", control_version_id="SYN-CTRL-200/v1",
            control_snapshot_sha256=snapshot_digest(CONTROLS["plain"]), clause_id="SYN-CLAUSE-2",
            conditions=json.dumps([{"name": "enforcement_verified", "status": "unconfirmed"}])), now=OPENED)

    def table(self, name):
        with closing(connect(self.database)) as db:
            return db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()

    def history(self):
        return self.table("review_records")

    def flagged(self):
        return [(flag["record_id"], flag["reason"]) for flag in open_flags(self.database)]

    def flag(self, record_id=f"{FIRST}/2", at=OPENED):
        return flag_test_evidence(self.database, record_id, "Synthetic test run changes the conclusion.",
                                  "evidence:syn-run-1", clock=fixed(at))

    def assert_no_approval(self):
        with closing(connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM approval_events").fetchone(), (0,))
            columns = {column[1] for column in db.execute("PRAGMA table_info(review_records)")}
        # pilot_status is not stored, so it stays pending_human_review while no approval event exists.
        self.assertNotIn("pilot_status", columns)


class FlagRaisingTest(RereviewTestCase):
    def test_a_control_content_change_flags_the_current_decision(self):
        history = self.history()
        self.assertEqual(flag_control_changes(self.database, "SYN-CTRL-100", clock=fixed(OPENED)), [])
        self.assertEqual(save_snapshot(self.database, json.dumps(CONTROLS["unicode_a"])), ("SYN-CTRL-100/v3", True))
        flags = flag_control_changes(self.database, "SYN-CTRL-100", clock=fixed(OPENED))
        self.assertEqual(len(flags), 1)
        self.assertEqual(self.flagged(), [(f"{FIRST}/2", "control_content")])
        self.assertIn("SYN-CTRL-100/v3", open_flags(self.database)[0]["detail"])
        # The superseded /1 and the other control's decision are not flagged, and an open flag is not repeated.
        self.assertEqual(flag_control_changes(self.database, "SYN-CTRL-100", clock=fixed(OPENED)), [])
        self.assertEqual(flag_control_changes(self.database, "SYN-CTRL-200", clock=fixed(OPENED)), [])
        self.assertEqual(self.history(), history)

    def test_a_cited_clause_change_flags_only_decisions_citing_it(self):
        flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-1", "1" * 64, "synthetic 1", clock=fixed(OPENED))
        self.assertEqual(self.flagged(), [])
        flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-3", CHANGED_TEXT, "synthetic 1",
                           clock=fixed(OPENED))
        self.assertEqual(self.flagged(), [], "a change to an unrelated clause raised a flag")
        flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-1", CHANGED_TEXT, "synthetic 1",
                           clock=fixed(OPENED))
        self.assertEqual(self.flagged(), [(f"{FIRST}/2", "clause_text_or_edition")])

    def test_a_framework_edition_change_flags_the_decision(self):
        flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-2", "1" * 64, "synthetic 2", clock=fixed(OPENED))
        self.assertEqual(self.flagged(), [(f"{OTHER}/1", "clause_text_or_edition")])
        with self.assertRaisesRegex(RereviewError, "64 lower-case"):
            flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-2", "A" * 64, "synthetic 2")

    def test_a_condition_status_change_flags_decisions_carrying_it(self):
        flag_condition_change(self.database, "gdpr_applicability", "unconfirmed", "No change.", clock=fixed(OPENED))
        self.assertEqual(self.flagged(), [])
        flag_condition_change(self.database, "gdpr_applicability", "confirmed", "Synthetic assessment.",
                              clock=fixed(OPENED))
        self.assertEqual(self.flagged(), [(f"{FIRST}/2", "condition_status")])
        flag_condition_change(self.database, "enforcement_verified", "ruled_out", "Synthetic failed test.",
                              clock=fixed(OPENED))
        self.assertEqual(sorted(self.flagged()),
                         [(f"{FIRST}/2", "condition_status"), (f"{OTHER}/1", "condition_status")])
        for name, status in (("syn_unknown", "confirmed"), ("gdpr_applicability", "pending"),
                             (["gdpr_applicability"], "confirmed"), ({"name": "gdpr_applicability"}, "confirmed")):
            with self.subTest(repr(name)), self.assertRaises(ConditionError):
                flag_condition_change(self.database, name, status, "Synthetic.", clock=fixed(OPENED))

    def test_new_test_evidence_flags_a_current_decision(self):
        self.flag()
        self.assertEqual(self.flagged(), [(f"{FIRST}/2", "test_evidence")])
        self.assertIn("evidence:syn-run-1", open_flags(self.database)[0]["detail"])
        refusals = {f"{FIRST}/1": "not the current decision", f"{FIRST}/9": "No review record"}
        for record_id, message in refusals.items():
            with self.subTest(record_id), self.assertRaisesRegex(RereviewError, message):
                self.flag(record_id)
        with self.assertRaisesRegex(RereviewError, "evidence reference"):
            flag_test_evidence(self.database, f"{FIRST}/2", "Synthetic.", " ", clock=fixed(OPENED))
        self.assertEqual(len(self.flagged()), 1)


class ClosureTest(RereviewTestCase):
    def test_a_changed_decision_closes_with_a_successor_in_one_transaction(self):
        flag_id = self.flag()
        history = self.history()
        successor, closure_id = close_flag_with_successor(self.database, identity, REVIEWER, "GRC Reviewer", flag_id,
                                                          successor_of(f"{FIRST}/2", 3), clock=fixed(OPENED))
        self.assertEqual(successor, f"{FIRST}/3")
        self.assertEqual(self.history()[:len(history)], history)
        with closing(connect(self.database)) as db:
            closure = db.execute("SELECT closure_id, flag_id, outcome, successor_record_id, closer_role, "
                                 "closer_account_id, closer_person_id FROM rereview_closures").fetchall()
            reviewer = db.execute("SELECT reviewer_account_id, reviewer_person_id FROM review_records "
                                  "WHERE record_id = ?", (successor,)).fetchone()
        self.assertEqual(closure, [(closure_id, flag_id, "successor", successor, "GRC Reviewer", REVIEWER,
                                    "person-syn-reviewer-1")])
        self.assertEqual(reviewer, (REVIEWER, "person-syn-reviewer-1"))
        self.assertEqual(self.flagged(), [])
        self.assert_no_approval()

    def test_a_successor_closure_uses_the_current_decision_check(self):
        flag_id = self.flag()
        submit_record(self.database, on_v2(f"{FIRST}/3", supersedes=f"{FIRST}/2"), now=OPENED)
        before = (self.history(), self.table("rereview_closures"))
        with self.assertRaises(StaleDecisionError) as raised:
            close_flag_with_successor(self.database, identity, REVIEWER, "GRC Reviewer", flag_id,
                                      successor_of(f"{FIRST}/2", "3b"), clock=fixed(OPENED))
        self.assertEqual(raised.exception.current_record_id, f"{FIRST}/3")
        self.assertEqual((self.history(), self.table("rereview_closures")), before)
        self.assertEqual(self.flagged(), [(f"{FIRST}/2", "test_evidence")])

    def test_a_refused_successor_or_closure_writes_neither(self):
        flag_id = self.flag()
        before = (self.history(), self.table("rereview_closures"))
        cases = {
            "supersedes another record": (RereviewError, "must supersede", successor_of(f"{FIRST}/1", 3)),
            "another proposal": (RereviewError, "must supersede",
                                 successor_of(f"{FIRST}/2", 3) | {"proposal_id": OTHER}),
            "invalid condition": (ConditionError, "Unknown condition",
                                  successor_of(f"{FIRST}/2", 3) | {"conditions": '[{"name": "syn_x", "status": "x"}]'}),
            "sets the reviewer": (SubmissionError, "cannot set reviewer_person_id",
                                  successor_of(f"{FIRST}/2", 3) | {"reviewer_person_id": "person-syn-other"}),
        }
        for name, (error, message, successor) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(error, message):
                close_flag_with_successor(self.database, identity, REVIEWER, "GRC Reviewer", flag_id, successor,
                                          clock=fixed(OPENED))
        with closing(connect(self.database)) as db:
            db.execute("CREATE TRIGGER test_block_closure BEFORE INSERT ON rereview_closures "
                       "BEGIN SELECT RAISE(ABORT, 'synthetic: closure blocked'); END")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "closure blocked"):
            close_flag_with_successor(self.database, identity, REVIEWER, "GRC Reviewer", flag_id,
                                      successor_of(f"{FIRST}/2", 3), clock=fixed(OPENED))
        self.assertEqual((self.history(), self.table("rereview_closures")), before)

    def test_a_decision_that_stands_closes_with_the_reason_and_evidence(self):
        flag_id = self.flag()
        history = self.history()
        for explanation, evidence in (("", "evidence:syn"), ("Synthetic reason.", " ")):
            with self.subTest(explanation=explanation), self.assertRaisesRegex(RereviewError, "explanation"):
                close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", flag_id, explanation,
                                           evidence, clock=fixed(OPENED))
        closure_id = close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", flag_id,
                                                "Synthetic: the new run does not change the conclusion.",
                                                "evidence:syn-run-1-review", clock=fixed(OPENED))
        (row,) = self.table("rereview_closures")
        self.assertEqual(row[:6], (closure_id, flag_id, "decision_stands", None,
                                   "Synthetic: the new run does not change the conclusion.",
                                   "evidence:syn-run-1-review"))
        self.assertEqual(self.history(), history)
        self.assertEqual(self.flagged(), [])
        with self.assertRaisesRegex(RereviewError, "already closed"):
            close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", flag_id, "Again.",
                                       "evidence:syn", clock=fixed(OPENED))
        self.assert_no_approval()

    def test_a_superseded_decision_cannot_stand(self):
        flag_id = self.flag()
        submit_record(self.database, on_v2(f"{FIRST}/3", supersedes=f"{FIRST}/2"), now=OPENED)
        with self.assertRaisesRegex(RereviewError, "no longer the current decision"):
            close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", flag_id, "Synthetic.",
                                       "evidence:syn", clock=fixed(OPENED))
        self.assertEqual(self.table("rereview_closures"), [])

    def test_a_flag_left_on_a_superseded_decision_is_closed_against_the_successor(self):
        first = self.flag(at=OPENED)
        (second,) = flag_condition_change(self.database, "gdpr_applicability", "confirmed", "Synthetic assessment.",
                                          clock=fixed(OPENED + timedelta(hours=1)))
        close_flag_with_successor(self.database, identity, REVIEWER, "GRC Reviewer", first,
                                  successor_of(f"{FIRST}/2", 3), clock=fixed(OPENED + timedelta(hours=2)))
        flags, history = self.table("rereview_flags"), self.history()
        # The second flag stays unresolved for the proposal, on its original record and with its original date.
        (left,) = open_flags(self.database, proposal_id=FIRST)
        self.assertEqual((left["flag_id"], left["record_id"], left["opened_at"], left["record_current"]),
                         (second, f"{FIRST}/2", (OPENED + timedelta(hours=1)).isoformat(), False))
        self.assertEqual(open_flags(self.database, record_id=f"{FIRST}/3"), [])
        # The earlier paths do not apply to it.
        with self.assertRaisesRegex(RereviewError, "Close the flag against the current successor"):
            close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", second, "Synthetic.",
                                       "evidence:syn", clock=fixed(OPENED))
        with self.assertRaises(StaleDecisionError):
            close_flag_with_successor(self.database, identity, REVIEWER, "GRC Reviewer", second,
                                      successor_of(f"{FIRST}/2", "3b"), clock=fixed(OPENED))

        def close(target, explanation="Synthetic: /3 already reflects the confirmed assessment.",
                  evidence="evidence:syn-assessment-review", flag_id=second):
            return close_flag_on_successor(self.database, identity, REVIEWER, "GRC Reviewer", flag_id, target,
                                           explanation, evidence, clock=fixed(OPENED + timedelta(hours=3)))

        refusals = {
            "no explanation": (RereviewError, "explanation", lambda: close(f"{FIRST}/3", explanation=" ")),
            "no evidence": (RereviewError, "evidence reviewed", lambda: close(f"{FIRST}/3", evidence="")),
            "stale target": (StaleDecisionError, f"{FIRST}/3", lambda: close(f"{FIRST}/2")),
            "another proposal": (RereviewError, f"belongs to {OTHER}", lambda: close(f"{OTHER}/1")),
            "missing target": (RereviewError, "No review record", lambda: close(f"{FIRST}/9")),
            "closed flag": (RereviewError, "already closed", lambda: close(f"{FIRST}/3", flag_id=first)),
            "unverifiable": (AccessError, "cannot be verified", lambda: close_flag_on_successor(
                self.database, identity, UNVERIFIED, "GRC Reviewer", second, f"{FIRST}/3", "Synthetic.", "evidence")),
        }
        closures = self.table("rereview_closures")
        for name, (error, message, attempt) in refusals.items():
            with self.subTest(name), self.assertRaisesRegex(error, message):
                attempt()
        self.assertEqual(self.table("rereview_closures"), closures)
        closure_id = close(f"{FIRST}/3")
        with closing(connect(self.database)) as db:
            row = db.execute("SELECT flag_id, outcome, successor_record_id, explanation, evidence_ref, "
                             "closer_person_id FROM rereview_closures WHERE closure_id = ?", (closure_id,)).fetchone()
        self.assertEqual(row, (second, "successor", f"{FIRST}/3",
                               "Synthetic: /3 already reflects the confirmed assessment.",
                               "evidence:syn-assessment-review", "person-syn-reviewer-1"))
        self.assertEqual(open_flags(self.database, proposal_id=FIRST), [])
        self.assertEqual((self.table("rereview_flags"), self.history()), (flags, history))
        self.assert_no_approval()

    def test_a_successor_closure_target_must_still_be_current(self):
        current = self.flag()
        with self.assertRaisesRegex(RereviewError, "still the current decision"):
            close_flag_on_successor(self.database, identity, REVIEWER, "GRC Reviewer", current, f"{FIRST}/2",
                                    "Synthetic.", "evidence:syn", clock=fixed(OPENED))
        submit_record(self.database, on_v2(f"{FIRST}/3", supersedes=f"{FIRST}/2"), now=OPENED)
        submit_record(self.database, on_v2(f"{FIRST}/4", supersedes=f"{FIRST}/3"), now=OPENED)
        with self.assertRaises(StaleDecisionError) as raised:
            close_flag_on_successor(self.database, identity, REVIEWER, "GRC Reviewer", current, f"{FIRST}/3",
                                    "Synthetic.", "evidence:syn", clock=fixed(OPENED))
        self.assertEqual(raised.exception.current_record_id, f"{FIRST}/4")
        close_flag_on_successor(self.database, identity, REVIEWER, "GRC Reviewer", current, f"{FIRST}/4",
                                "Synthetic: /4 resolves the new evidence.", "evidence:syn", clock=fixed(OPENED))
        self.assertEqual(open_flags(self.database), [])
        self.assertEqual(len(self.history()), 5)

    def test_an_unverifiable_identity_cannot_start_or_close(self):
        flag_id = self.flag()
        attempts = {
            "start": lambda: start_rereview(self.database, identity, UNVERIFIED, "GRC Reviewer", flag_id),
            "stands": lambda: close_flag_decision_stands(self.database, identity, UNVERIFIED, "GRC Reviewer", flag_id,
                                                         "Synthetic.", "evidence:syn"),
            "successor": lambda: close_flag_with_successor(self.database, identity, UNVERIFIED, "GRC Reviewer",
                                                           flag_id, successor_of(f"{FIRST}/2", 3)),
        }
        for name, attempt in attempts.items():
            with self.subTest(name), self.assertRaisesRegex(AccessError, "cannot be verified"):
                attempt()
        self.assertEqual((self.table("rereview_starts"), self.table("rereview_closures")), ([], []))


class DeadlineTest(RereviewTestCase):
    def test_the_deadline_counts_business_days_only(self):
        self.assertEqual(rereview_deadline(OPENED.isoformat(), CALENDAR), DEADLINE)
        no_holiday = BusinessCalendar(CALENDAR.time_zone)
        # Without the holiday the fifth business day is Friday 15 January.
        self.assertEqual(rereview_deadline(OPENED.isoformat(), no_holiday),
                         datetime(2027, 1, 15, 22, 0, tzinfo=timezone.utc))
        # Thursday 22:30 UTC is already Friday in the calendar's zone, so the count starts from Friday.
        late_thursday = datetime(2027, 1, 7, 22, 30, tzinfo=timezone.utc)
        self.assertEqual(rereview_deadline(late_thursday.isoformat(), CALENDAR), DEADLINE)

    def test_an_unstarted_flag_is_reported_overdue_at_the_deadline(self):
        flag_id = self.flag(at=OPENED)
        self.assertEqual(overdue_flags(self.database, CALENDAR, clock=fixed(DEADLINE - TICK)), [])
        (overdue,) = overdue_flags(self.database, CALENDAR, clock=fixed(DEADLINE))
        self.assertEqual((overdue["flag_id"], overdue["record_id"], overdue["deadline"]),
                         (flag_id, f"{FIRST}/2", DEADLINE.isoformat()))
        self.assertIsNone(overdue["started_at"])

    def test_a_started_or_closed_flag_is_not_overdue(self):
        started, closed = self.flag(at=OPENED), self.flag(f"{OTHER}/1", at=OPENED)
        start_rereview(self.database, identity, REVIEWER, "GRC Reviewer", started, clock=fixed(DEADLINE - TICK))
        with self.assertRaisesRegex(RereviewError, "already started"):
            start_rereview(self.database, identity, REVIEWER, "GRC Reviewer", started, clock=fixed(DEADLINE))
        close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", closed, "Synthetic reason.",
                                   "evidence:syn", clock=fixed(DEADLINE - TICK))
        with self.assertRaisesRegex(RereviewError, "already closed"):
            start_rereview(self.database, identity, REVIEWER, "GRC Reviewer", closed, clock=fixed(DEADLINE))
        self.assertEqual(overdue_flags(self.database, CALENDAR, clock=fixed(DEADLINE + timedelta(days=30))), [])
        (still_open,) = open_flags(self.database)
        self.assertEqual((still_open["flag_id"], still_open["started_at"]), (started, (DEADLINE - TICK).isoformat()))


class OpenFlagQueryTest(RereviewTestCase):
    def test_open_flags_can_be_queried_by_record_and_proposal(self):
        first = self.flag(at=OPENED)
        flag_condition_change(self.database, "enforcement_verified", "confirmed", "Synthetic run.",
                              clock=fixed(OPENED + timedelta(hours=1)))
        # Oldest first. The two condition flags opened together, so only their set is fixed.
        records = [flag["record_id"] for flag in open_flags(self.database)]
        self.assertEqual((records[0], sorted(records[1:])), (f"{FIRST}/2", [f"{FIRST}/2", f"{OTHER}/1"]))
        self.assertEqual([flag["reason"] for flag in open_flags(self.database, record_id=f"{FIRST}/2")],
                         ["test_evidence", "condition_status"])
        self.assertEqual([flag["record_id"] for flag in open_flags(self.database, proposal_id=OTHER)], [f"{OTHER}/1"])
        self.assertEqual(open_flags(self.database, record_id=f"{FIRST}/1"), [])
        close_flag_decision_stands(self.database, identity, REVIEWER, "GRC Reviewer", first, "Synthetic reason.",
                                   "evidence:syn", clock=fixed(OPENED))
        self.assertEqual([flag["reason"] for flag in open_flags(self.database, record_id=f"{FIRST}/2")],
                         ["condition_status"])
        self.assert_no_approval()


if __name__ == "__main__":
    unittest.main()
