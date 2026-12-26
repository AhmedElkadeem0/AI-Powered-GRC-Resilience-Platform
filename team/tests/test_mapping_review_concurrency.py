"""Test the current-decision rule under real contention from two SQLite connections to one temporary database.

The first submission pauses inside its transaction, after its checks, through the before_commit hook. The second
submission starts on its own connection and must wait for the first one's write lock. Events order the steps, so
there are no sleeps. Every record and reviewer is synthetic.
"""
import sqlite3
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "grc"), str(ROOT / "tests")]

import mapping_review
from mapping_review import StaleDecisionError, submit_record
from test_mapping_review_records import NOW, PROPOSAL, RegisterTestCase, draft, record

WAIT = 30


class ContentionTest(RegisterTestCase):
    def contend(self, winner, loser):
        """Run two submissions so that the loser starts while the winner holds its transaction open."""
        winner_checked, loser_waiting = threading.Event(), threading.Event()
        outcome = {}

        def hold():
            winner_checked.set()
            if not loser_waiting.wait(WAIT):
                raise TimeoutError("The second submission never started its transaction")

        def run(name, row, **options):
            try:
                outcome[name] = submit_record(self.database, row, now=NOW, **options)
            except BaseException as error:
                outcome[name] = error

        def traced_connect(database, **options):
            # Only the loser connects while this is patched in. The trace marks the start of its BEGIN IMMEDIATE,
            # which then waits on the winner's write lock.
            db = real_connect(database, **options)
            db.set_trace_callback(lambda sql: loser_waiting.set() if sql.startswith("BEGIN IMMEDIATE") else None)
            return db

        real_connect = mapping_review.connect
        first = threading.Thread(target=run, args=("winner", winner), kwargs={"before_commit": hold})
        first.start()
        self.assertTrue(winner_checked.wait(WAIT), outcome)
        # The winner holds the write lock: a connection that does not wait is refused.
        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            probe = sqlite3.connect(self.database, timeout=0, isolation_level=None)
            try:
                probe.execute("BEGIN IMMEDIATE")
            finally:
                probe.close()
        with mock.patch.object(mapping_review, "connect", traced_connect):
            second = threading.Thread(target=run, args=("loser", loser))
            second.start()
            first.join(WAIT)
            second.join(WAIT)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertTrue(loser_waiting.is_set())
        return outcome["winner"], outcome["loser"]

    def test_two_successors_of_one_decision_record_exactly_one(self):
        self.submit(record(f"{PROPOSAL}/1"))
        self.add_draft(draft("draft-syn-first", "first", f"{PROPOSAL}/1"))
        self.add_draft(draft("draft-syn-second", "second", f"{PROPOSAL}/1"))
        drafts = self.drafts()
        won, lost = self.contend(record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1"),
                                 record(f"{PROPOSAL}/2b", supersedes=f"{PROPOSAL}/1", reviewer="second"))
        self.assertEqual(won, f"{PROPOSAL}/2")
        self.assertIsInstance(lost, StaleDecisionError)
        self.assertEqual(lost.current_record_id, f"{PROPOSAL}/2")
        successors = [row[0] for row in self.records() if row[2] == f"{PROPOSAL}/1"]
        self.assertEqual(successors, [f"{PROPOSAL}/2"])
        self.assertEqual(len(self.records()), 2)
        self.assertEqual(self.drafts(), drafts)

    def test_two_initial_records_record_exactly_one(self):
        self.add_draft(draft("draft-syn-second", "second", None))
        drafts = self.drafts()
        won, lost = self.contend(record(f"{PROPOSAL}/1"), record(f"{PROPOSAL}/1b", reviewer="second"))
        self.assertEqual(won, f"{PROPOSAL}/1")
        self.assertIsInstance(lost, StaleDecisionError)
        self.assertEqual(lost.current_record_id, f"{PROPOSAL}/1")
        self.assertEqual([row[0] for row in self.records()], [f"{PROPOSAL}/1"])
        self.assertEqual(self.drafts(), drafts)


if __name__ == "__main__":
    unittest.main()
