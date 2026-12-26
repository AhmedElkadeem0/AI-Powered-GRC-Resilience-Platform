"""Test Phase 3 review record submission: binding to a saved control version and the current-decision rule.

Every control, record and reviewer is synthetic. Databases are disposable files in temporary folders. No CTRL-001
snapshot or record is created, no approval event is written, and nothing reads the Risk Register.
"""
import json
import sys
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from mapping_review import (ControlVersionError, StaleDecisionError, SubmissionError, connect, migrate,
                            save_snapshot, snapshot_digest, submit_record)

CONTROLS = json.loads((ROOT / "shared/fixtures/mapping-review-controls.json").read_text(encoding="utf-8"))["controls"]
FIXTURE = json.loads((ROOT / "shared/fixtures/mapping-review-records.json").read_text(encoding="utf-8"))
REVIEWERS = FIXTURE["reviewers"]
PROPOSAL = "SYN-CTRL-100/SYN-CLAUSE-1/A"
OTHER_PROPOSAL = "SYN-CTRL-100/SYN-CLAUSE-1/B"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
A_DIGEST, B_DIGEST = snapshot_digest(CONTROLS["unicode_a"]), snapshot_digest(CONTROLS["unicode_b"])


def record(record_id, proposal_id=PROPOSAL, supersedes=None, reviewer="first", **changes):
    """A synthetic record bound to SYN-CTRL-100/v1. srs_relationship stays null."""
    row = FIXTURE["record"] | REVIEWERS[reviewer] | {
        "record_id": record_id, "proposal_id": proposal_id, "supersedes": supersedes,
        "supersession_reason": "synthetic re-review" if supersedes else None, "control_id": "SYN-CTRL-100",
        "control_version_id": "SYN-CTRL-100/v1", "control_snapshot_sha256": A_DIGEST}
    return row | changes


def draft(draft_id, reviewer, supersedes, proposal_id=PROPOSAL):
    """A synthetic draft row. The draft lifecycle is Phase 4, so these only show that a submission leaves drafts."""
    person = REVIEWERS[reviewer]
    return {"draft_id": draft_id, "owner_person_id": person["reviewer_person_id"],
            "owner_account_id": person["reviewer_account_id"], "proposal_id": proposal_id, "supersedes": supersedes,
            "content": json.dumps({"decision_rationale": f"Synthetic draft by {reviewer}."}),
            "created_at": "2026-12-25T09:00:00+00:00", "last_saved_at": "2026-12-25T09:30:00+00:00"}


class RegisterTestCase(unittest.TestCase):
    """A migrated register with SYN-CTRL-100/v1 (A), SYN-CTRL-100/v2 (B) and SYN-CTRL-200/v1."""

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.database = self.folder / "review_register.sqlite3"
        migrate(self.database)
        saves = [save_snapshot(self.database, json.dumps(CONTROLS[name]), now=NOW)
                 for name in ("unicode_a", "unicode_b", "plain")]
        self.assertEqual(saves, [("SYN-CTRL-100/v1", True), ("SYN-CTRL-100/v2", True), ("SYN-CTRL-200/v1", True)])

    def submit(self, row, **options):
        return submit_record(self.database, row, now=NOW, **options)

    def add_draft(self, row):
        with closing(connect(self.database)) as db:
            db.execute(f"INSERT INTO review_drafts ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                       tuple(row.values()))

    def records(self):
        with closing(connect(self.database)) as db:
            return db.execute("SELECT * FROM review_records ORDER BY recorded_at, record_id").fetchall()

    def drafts(self):
        with closing(connect(self.database)) as db:
            return db.execute("SELECT * FROM review_drafts ORDER BY draft_id").fetchall()


class SubmissionTest(RegisterTestCase):
    def test_a_valid_submission_appends_a_bound_record(self):
        self.assertEqual(self.submit(record(f"{PROPOSAL}/1")), f"{PROPOSAL}/1")
        with closing(connect(self.database)) as db:
            db.row_factory = lambda cursor, values: dict(zip([column[0] for column in cursor.description], values))
            (stored,) = db.execute("SELECT * FROM review_records").fetchall()
            approvals = db.execute("SELECT count(*) AS n FROM approval_events").fetchone()["n"]
        self.assertEqual(stored, record(f"{PROPOSAL}/1") | {"recorded_at": NOW.isoformat()})
        self.assertIsNone(stored["srs_relationship"])
        self.assertEqual(approvals, 0)

    def test_a_successor_of_the_current_decision_is_appended(self):
        self.submit(record(f"{PROPOSAL}/1"))
        successor = record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1", reviewer="second",
                           control_version_id="SYN-CTRL-100/v2", control_snapshot_sha256=B_DIGEST)
        self.assertEqual(self.submit(successor), f"{PROPOSAL}/2")
        self.assertEqual([row[0] for row in self.records()], [f"{PROPOSAL}/1", f"{PROPOSAL}/2"])

    def assert_refused(self, row, error, message):
        """The submission is refused with nothing appended, and the hook never runs."""
        before = (self.records(), self.drafts())
        with self.assertRaisesRegex(error, message):
            self.submit(row, before_commit=lambda: self.fail("the hook ran for a refused submission"))
        self.assertEqual((self.records(), self.drafts()), before)

    def test_a_missing_version_is_rejected(self):
        self.add_draft(draft("draft-syn-1", "first", None))
        self.assert_refused(record(f"{PROPOSAL}/1", control_version_id="SYN-CTRL-100/v9"), ControlVersionError,
                            "No saved control version SYN-CTRL-100/v9")
        self.assertEqual(self.records(), [])

    def test_a_version_of_another_control_is_rejected(self):
        # The digest matches SYN-CTRL-200/v1, so only the control differs.
        row = record(f"{PROPOSAL}/1", control_version_id="SYN-CTRL-200/v1",
                     control_snapshot_sha256=snapshot_digest(CONTROLS["plain"]))
        self.assert_refused(row, ControlVersionError, "SYN-CTRL-200/v1 belongs to SYN-CTRL-200, not SYN-CTRL-100")
        self.assertEqual(self.records(), [])

    def test_a_digest_mismatch_is_rejected(self):
        self.submit(record(f"{PROPOSAL}/1"))
        cases = {"digest of another version": B_DIGEST, "upper-case digest": A_DIGEST.upper(),
                 "synthetic digest": "0" * 64}
        for name, digest in cases.items():
            with self.subTest(name):
                row = record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1", control_snapshot_sha256=digest)
                self.assert_refused(row, ControlVersionError, "does not match SYN-CTRL-100/v1")
        self.assertEqual(len(self.records()), 1)

    def test_a_stale_successor_reports_the_current_record_and_keeps_the_draft(self):
        self.submit(record(f"{PROPOSAL}/1"))
        self.add_draft(draft("draft-syn-second", "second", f"{PROPOSAL}/1"))
        self.submit(record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/1"))
        before = (self.records(), self.drafts())
        with self.assertRaises(StaleDecisionError) as raised:
            self.submit(record(f"{PROPOSAL}/2b", supersedes=f"{PROPOSAL}/1", reviewer="second"))
        self.assertEqual(raised.exception.current_record_id, f"{PROPOSAL}/2")
        self.assertIn(f"{PROPOSAL}/2", str(raised.exception))
        self.assertEqual((self.records(), self.drafts()), before)
        # Resubmitting against the current decision succeeds.
        self.submit(record(f"{PROPOSAL}/3", supersedes=f"{PROPOSAL}/2", reviewer="second"))
        self.assertEqual(len(self.records()), 3)

    def test_a_second_initial_record_is_stale(self):
        self.submit(record(f"{PROPOSAL}/1"))
        with self.assertRaises(StaleDecisionError) as raised:
            self.submit(record(f"{PROPOSAL}/1b", reviewer="second"))
        self.assertEqual(raised.exception.current_record_id, f"{PROPOSAL}/1")
        self.assertEqual(len(self.records()), 1)

    def test_a_cross_proposal_successor_is_rejected(self):
        self.submit(record(f"{PROPOSAL}/1"))
        self.submit(record(f"{OTHER_PROPOSAL}/1", proposal_id=OTHER_PROPOSAL))
        self.add_draft(draft("draft-syn-second", "second", f"{OTHER_PROPOSAL}/1", proposal_id=OTHER_PROPOSAL))
        row = record(f"{OTHER_PROPOSAL}/2", proposal_id=OTHER_PROPOSAL, supersedes=f"{PROPOSAL}/1", reviewer="second")
        self.assert_refused(row, SubmissionError, f"{PROPOSAL}/1 belongs to {PROPOSAL}, not {OTHER_PROPOSAL}")
        self.assertEqual(len(self.records()), 2)

    def test_a_missing_supersedes_target_is_rejected(self):
        self.submit(record(f"{PROPOSAL}/1"))
        self.assert_refused(record(f"{PROPOSAL}/2", supersedes=f"{PROPOSAL}/9"), SubmissionError,
                            "supersedes names no record")

    def test_the_version_is_checked_before_the_current_decision(self):
        self.submit(record(f"{PROPOSAL}/1"))
        self.assert_refused(record(f"{PROPOSAL}/1b", control_snapshot_sha256=B_DIGEST), ControlVersionError,
                            "does not match")

    def test_unknown_fields_and_a_supplied_recorded_at_are_refused(self):
        self.assert_refused(record(f"{PROPOSAL}/1", pilot_status="approved"), SubmissionError, "pilot_status")
        self.assert_refused(record(f"{PROPOSAL}/1") | {"recorded_at": "2026-12-25"}, SubmissionError, "recorded_at")
        self.assertEqual(self.records(), [])

    def test_a_failure_after_the_checks_appends_nothing(self):
        def fail():
            raise RuntimeError("synthetic failure before commit")

        with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
            self.submit(record(f"{PROPOSAL}/1"), before_commit=fail)
        self.assertEqual(self.records(), [])
        self.assertEqual(self.submit(record(f"{PROPOSAL}/1")), f"{PROPOSAL}/1")

    def test_insufficient_evidence_keeps_srs_relationship_null(self):
        row = record(f"{PROPOSAL}/1", review_outcome="insufficient_evidence", srs_relationship="Overlapping")
        with self.assertRaisesRegex(Exception, "CHECK"):
            self.submit(row)
        self.assertEqual(self.records(), [])


if __name__ == "__main__":
    unittest.main()
