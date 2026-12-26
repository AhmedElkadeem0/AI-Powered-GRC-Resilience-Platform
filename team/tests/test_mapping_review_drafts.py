"""Test the Phase 4 review draft lifecycle: ownership by verified person ID, seven-day expiry and submission.

Every control, record, account and person is synthetic. A fixture stub stands in for the identity interface, and the
clock is injected. Databases are disposable files in temporary folders. No CTRL-001 snapshot or record is created,
no approval event is written, and nothing reads the Risk Register.
"""
import json
import sqlite3
import sys
import threading
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "grc"), str(ROOT / "tests")]

import mapping_review
from mapping_review import (DRAFT_MANAGED, ControlVersionError, DraftAccessError, DraftError, DraftNotFoundError,
                            StaleDecisionError, SubmissionError, cancel_draft, connect, create_draft, expire_drafts,
                            open_draft, save_draft, submit_draft, submit_record)
from test_mapping_review_records import B_DIGEST, PROPOSAL, RegisterTestCase, record

ACCOUNTS = json.loads((ROOT / "shared/fixtures/mapping-review-drafts.json").read_text(encoding="utf-8"))["accounts"]
identity = ACCOUNTS.get  # The fixture stub: the verified person ID of an account, or None.
OWNER, OWNER_ALT, OTHER, UNVERIFIED = ("acct-syn-reviewer-1", "acct-syn-reviewer-1-alt", "acct-syn-reviewer-2",
                                       "acct-syn-unverified")
T0 = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
DAY, TICK = timedelta(days=1), timedelta(microseconds=1)


def fixed(moment):
    """An injected clock that always reads the given moment."""
    return lambda: moment


def content(record_id, supersedes=None, **changes):
    """Draft content for a synthetic record: everything except the fields the draft and identity supply."""
    row = record(record_id, supersedes=supersedes, **changes)
    return {key: value for key, value in row.items() if key not in DRAFT_MANAGED}


class DraftTestCase(RegisterTestCase):
    def create(self, record_id=f"{PROPOSAL}/1", supersedes=None, account=OWNER, at=T0, **changes):
        return create_draft(self.database, identity, account, PROPOSAL, content(record_id, supersedes, **changes),
                            supersedes, clock=fixed(at))

    def state(self):
        return self.records(), self.drafts()

    def assert_expired(self, draft_id, at):
        with self.assertRaisesRegex(DraftNotFoundError, "expired and was deleted"):
            open_draft(self.database, identity, OWNER, draft_id, clock=fixed(at))
        self.assertEqual(self.drafts(), [])


class DraftAccessTest(DraftTestCase):
    def test_the_owner_opens_edits_and_cancels(self):
        draft_id = self.create()
        opened = open_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual((opened["proposal_id"], opened["supersedes"], opened["owner_account_id"]),
                         (PROPOSAL, None, OWNER))
        self.assertEqual(opened["content"], content(f"{PROPOSAL}/1"))
        edited = content(f"{PROPOSAL}/1", decision_rationale="Synthetic rationale, edited.")
        save_draft(self.database, identity, OWNER, draft_id, edited, None, clock=fixed(T0 + DAY))
        self.assertEqual(open_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))["content"], edited)
        cancel_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual(self.state(), ([], []))

    def test_a_second_account_of_the_owner_is_allowed(self):
        draft_id = self.create()
        opened = open_draft(self.database, identity, OWNER_ALT, draft_id, clock=fixed(T0))
        self.assertEqual(opened["owner_account_id"], OWNER)
        save_draft(self.database, identity, OWNER_ALT, draft_id, content(f"{PROPOSAL}/1"), None,
                   clock=fixed(T0 + DAY))
        submitted = submit_draft(self.database, identity, OWNER_ALT, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual(submitted, f"{PROPOSAL}/1")
        with closing(connect(self.database)) as db:
            reviewer = db.execute("SELECT reviewer_account_id, reviewer_person_id FROM review_records").fetchall()
        self.assertEqual(reviewer, [(OWNER_ALT, "person-syn-reviewer-1")])
        self.assertEqual(self.drafts(), [])

    def test_another_person_is_refused(self):
        draft_id = self.create()
        before = self.state()
        attempts = {
            "open": lambda: open_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0)),
            "save": lambda: save_draft(self.database, identity, OTHER, draft_id, content(f"{PROPOSAL}/1"), None,
                                       clock=fixed(T0)),
            "cancel": lambda: cancel_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0)),
            "submit": lambda: submit_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0)),
        }
        for name, attempt in attempts.items():
            with self.subTest(name), self.assertRaisesRegex(DraftAccessError, "belongs to another person"):
                attempt()
        # A different person is refused even after the expiry, and the refusal deletes nothing.
        with self.assertRaises(DraftAccessError):
            open_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0 + 8 * DAY))
        self.assertEqual(self.state(), before)

    def test_an_unverifiable_identity_is_refused(self):
        draft_id = self.create()
        before = self.state()
        stubs = {"null in the fixture": (identity, UNVERIFIED), "unknown account": (identity, "acct-syn-unknown"),
                 "no account": (identity, None), "not a string": (lambda account: 7, OWNER),
                 "empty person ID": (lambda account: "", OWNER)}
        for name, (stub, account) in stubs.items():
            attempts = {
                "open": lambda: open_draft(self.database, stub, account, draft_id, clock=fixed(T0)),
                "save": lambda: save_draft(self.database, stub, account, draft_id, content(f"{PROPOSAL}/1"), None,
                                           clock=fixed(T0)),
                "cancel": lambda: cancel_draft(self.database, stub, account, draft_id, clock=fixed(T0)),
                "submit": lambda: submit_draft(self.database, stub, account, draft_id, clock=fixed(T0)),
            }
            for action, attempt in attempts.items():
                with self.subTest(name, action=action), self.assertRaisesRegex(DraftAccessError, "cannot be verified"):
                    attempt()
        self.assertEqual(self.state(), before)
        unopened = self.folder / "never_created.sqlite3"
        with self.assertRaisesRegex(DraftAccessError, "cannot be verified"):
            create_draft(unopened, identity, UNVERIFIED, PROPOSAL, content(f"{PROPOSAL}/1"), clock=fixed(T0))
        self.assertFalse(unopened.exists())

    def test_draft_content_cannot_set_managed_fields_and_times_need_a_zone(self):
        for field in DRAFT_MANAGED:
            with self.subTest(field), self.assertRaisesRegex(DraftError, f"cannot set {field}"):
                create_draft(self.database, identity, OWNER, PROPOSAL, content(f"{PROPOSAL}/1") | {field: "x"},
                             clock=fixed(T0))
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            self.create(at=T0.replace(tzinfo=None))
        self.assertEqual(self.drafts(), [])


class DraftExpiryTest(DraftTestCase):
    def test_the_draft_expires_exactly_seven_days_after_the_last_save(self):
        draft_id = self.create()
        opened = open_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + 7 * DAY - TICK))
        self.assertEqual(opened["expires_at"], (T0 + 7 * DAY).isoformat())
        self.assert_expired(draft_id, T0 + 7 * DAY)

    def test_expiry_processing_uses_the_same_boundary(self):
        first, second = self.create(), self.create(at=T0 + timedelta(hours=1))
        self.assertEqual(expire_drafts(self.database, clock=fixed(T0 + 7 * DAY - TICK)), [])
        self.assertEqual(expire_drafts(self.database, clock=fixed(T0 + 7 * DAY)), [first])
        self.assertEqual([row[0] for row in self.drafts()], [second])
        self.assertEqual(expire_drafts(self.database, clock=fixed(T0 + 7 * DAY + timedelta(hours=1))), [second])
        self.assertEqual(self.drafts(), [])

    def test_a_successful_save_restarts_the_seven_days(self):
        draft_id = self.create()
        save_draft(self.database, identity, OWNER, draft_id, content(f"{PROPOSAL}/1"), None, clock=fixed(T0 + 6 * DAY))
        opened = open_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + 13 * DAY - TICK))
        self.assertEqual(opened["expires_at"], (T0 + 13 * DAY).isoformat())
        self.assert_expired(draft_id, T0 + 13 * DAY)

    def test_reading_does_not_extend_the_expiry(self):
        draft_id = self.create()
        before = self.drafts()
        for day in (1, 3, 6):
            open_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + day * DAY))
        self.assertEqual(self.drafts(), before)
        self.assert_expired(draft_id, T0 + 7 * DAY)

    def test_a_failed_submission_does_not_extend_the_expiry(self):
        failures = {"digest mismatch": (ControlVersionError, {"control_snapshot_sha256": B_DIGEST}),
                    "unknown field": (SubmissionError, {"pilot_status": "approved"})}
        for name, (error, changes) in failures.items():
            with self.subTest(name):
                draft_id = self.create(**changes)
                before = self.state()
                with self.assertRaises(error):
                    submit_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + 6 * DAY))
                self.assertEqual(self.state(), before)
                self.assert_expired(draft_id, T0 + 7 * DAY)

    def test_an_expired_draft_cannot_be_submitted(self):
        draft_id = self.create()
        with self.assertRaisesRegex(DraftNotFoundError, "expired"):
            submit_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + 7 * DAY))
        self.assertEqual(self.state(), ([], []))

    def test_expiry_never_changes_submitted_records(self):
        submit_record(self.database, record(f"{PROPOSAL}/1"), now=T0)
        submit_record(self.database, record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1"), now=T0)
        stale = self.create(f"{PROPOSAL}/2b", supersedes=f"{PROPOSAL}/1", account=OTHER)
        self.create(f"{PROPOSAL}/3", supersedes=f"{PROPOSAL}/2")
        with closing(connect(self.database)) as db:
            history = [line for line in db.iterdump() if "review_records" in line]
        self.assertEqual(len(expire_drafts(self.database, clock=fixed(T0 + 7 * DAY))), 2)
        with self.assertRaises(DraftNotFoundError):
            open_draft(self.database, identity, OTHER, stale, clock=fixed(T0 + 8 * DAY))
        with closing(connect(self.database)) as db:
            self.assertEqual([line for line in db.iterdump() if "review_records" in line], history)
        self.assertEqual(len(self.records()), 2)


class DraftSubmissionTest(DraftTestCase):
    def test_a_successful_submission_appends_the_record_and_deletes_the_draft(self):
        draft_id = self.create()
        self.assertEqual(submit_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY)), f"{PROPOSAL}/1")
        expected = record(f"{PROPOSAL}/1") | {"recorded_at": (T0 + DAY).isoformat(timespec="seconds")}
        with closing(connect(self.database)) as db:
            db.row_factory = lambda cursor, values: dict(zip([column[0] for column in cursor.description], values))
            self.assertEqual(db.execute("SELECT * FROM review_records").fetchall(), [expected])
            self.assertEqual(db.execute("SELECT count(*) AS n FROM approval_events").fetchone()["n"], 0)
        self.assertIsNone(expected["srs_relationship"])
        self.assertEqual(self.drafts(), [])

    def test_the_append_and_the_deletion_share_one_transaction(self):
        draft_id = self.create()
        with closing(connect(self.database)) as db:
            db.execute("CREATE TRIGGER test_block_draft_delete BEFORE DELETE ON review_drafts "
                       "BEGIN SELECT RAISE(ABORT, 'synthetic: draft deletion blocked'); END")
        before = self.state()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "draft deletion blocked"):
            submit_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual(self.state(), before)
        with closing(connect(self.database)) as db:
            db.execute("DROP TRIGGER test_block_draft_delete")
        submit_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual((len(self.records()), self.drafts()), (1, []))

    def test_cancellation_appends_nothing(self):
        draft_id = self.create()
        cancel_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual(self.state(), ([], []))
        with self.assertRaisesRegex(DraftNotFoundError, "No draft"):
            submit_draft(self.database, identity, OWNER, draft_id, clock=fixed(T0 + DAY))
        self.assertEqual(self.records(), [])

    def test_a_stale_submission_keeps_the_draft_and_its_expiry(self):
        submit_record(self.database, record(f"{PROPOSAL}/1"), now=T0)
        draft_id = self.create(f"{PROPOSAL}/2b", supersedes=f"{PROPOSAL}/1", account=OTHER)
        submit_record(self.database, record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1"), now=T0 + DAY)
        before = self.state()
        with self.assertRaises(StaleDecisionError) as raised:
            submit_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0 + 2 * DAY))
        self.assertEqual(raised.exception.current_record_id, f"{PROPOSAL}/2")
        self.assertEqual(self.state(), before)
        opened = open_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0 + 6 * DAY))
        self.assertEqual(opened["expires_at"], (T0 + 7 * DAY).isoformat())
        # The reviewer reads the current decision and explicitly resubmits against it.
        save_draft(self.database, identity, OTHER, draft_id, content(f"{PROPOSAL}/3", supersedes=f"{PROPOSAL}/2"),
                   f"{PROPOSAL}/2", clock=fixed(T0 + 6 * DAY))
        submitted = submit_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0 + 6 * DAY))
        self.assertEqual(submitted, f"{PROPOSAL}/3")
        self.assertEqual([row[0] for row in self.records()], [f"{PROPOSAL}/1", f"{PROPOSAL}/2", f"{PROPOSAL}/3"])
        self.assertEqual(self.drafts(), [])

    def test_an_unresubmitted_stale_draft_expires_normally(self):
        submit_record(self.database, record(f"{PROPOSAL}/1"), now=T0)
        draft_id = self.create(f"{PROPOSAL}/2b", supersedes=f"{PROPOSAL}/1", account=OTHER)
        submit_record(self.database, record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1"), now=T0)
        with self.assertRaises(StaleDecisionError):
            submit_draft(self.database, identity, OTHER, draft_id, clock=fixed(T0 + 6 * DAY))
        self.assertEqual(expire_drafts(self.database, clock=fixed(T0 + 7 * DAY - TICK)), [])
        self.assertEqual(expire_drafts(self.database, clock=fixed(T0 + 7 * DAY)), [draft_id])
        self.assertEqual(len(self.records()), 2)


class DraftExpiryRaceTest(DraftTestCase):
    """A request that waits for the write lock is judged by the clock once it holds the lock, not when it arrived.

    The first connection holds the write lock. The operation starts on a second connection one microsecond before
    the expiry, the injected clock moves to the exact boundary while it waits, and then the lock is released.
    Events order the steps, so there are no sleeps.
    """

    def while_locked(self, operation):
        """Run operation(clock) against a held write lock. Return its outcome and every clock reading it took."""
        moment, readings, waiting, outcome = [T0 + 7 * DAY - TICK], [], threading.Event(), {}

        def clock():
            readings.append(moment[0])
            return moment[0]

        def traced_connect(database, **options):
            # Only the operation connects while this is patched in. The trace marks the start of its BEGIN
            # IMMEDIATE, which then waits on the held write lock.
            db = real_connect(database, **options)
            db.set_trace_callback(lambda sql: waiting.set() if sql.startswith("BEGIN IMMEDIATE") else None)
            return db

        def run():
            try:
                outcome["result"] = operation(clock)
            except BaseException as error:
                outcome["result"] = error

        real_connect = mapping_review.connect
        holder = sqlite3.connect(self.database, isolation_level=None)
        self.addCleanup(holder.close)
        holder.execute("BEGIN IMMEDIATE")
        with mock.patch.object(mapping_review, "connect", traced_connect):
            worker = threading.Thread(target=run)
            worker.start()
            self.assertTrue(waiting.wait(30), outcome)
            self.assertEqual(readings, [], "the clock was read before the write lock was held")
            moment[0] = T0 + 7 * DAY
            holder.execute("COMMIT")
            worker.join(30)
        self.assertFalse(worker.is_alive())
        return outcome["result"], readings

    def history(self):
        with closing(connect(self.database)) as db:
            return [line for line in db.iterdump() if "review_records" in line]

    def seed(self):
        """A submitted decision and a draft saved at T0 that supersedes it."""
        submit_record(self.database, record(f"{PROPOSAL}/1"), now=T0)
        return self.create(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1")

    def test_a_save_that_waited_past_the_expiry_reports_it_expired(self):
        draft_id = self.seed()
        history = self.history()
        result, readings = self.while_locked(lambda clock: save_draft(
            self.database, identity, OWNER, draft_id, content(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1"),
            f"{PROPOSAL}/1", clock=clock))
        self.assertIsInstance(result, DraftNotFoundError)
        self.assertIn("expired and was deleted", str(result))
        self.assertEqual(readings, [T0 + 7 * DAY])
        self.assertEqual(self.drafts(), [])
        self.assertEqual(self.history(), history)

    def test_a_submission_that_waited_past_the_expiry_reports_it_expired(self):
        draft_id = self.seed()
        history = self.history()
        result, readings = self.while_locked(
            lambda clock: submit_draft(self.database, identity, OWNER, draft_id, clock=clock))
        self.assertIsInstance(result, DraftNotFoundError)
        self.assertIn("expired and was deleted", str(result))
        self.assertEqual(readings, [T0 + 7 * DAY])
        self.assertEqual(self.drafts(), [])
        self.assertEqual(self.history(), history)
        self.assertEqual([row[0] for row in self.records()], [f"{PROPOSAL}/1"])


if __name__ == "__main__":
    unittest.main()
