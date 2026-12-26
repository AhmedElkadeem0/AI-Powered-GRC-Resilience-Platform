"""Test the Phase 1 schema and migrations of the review register on disposable databases with synthetic records.

No Risk Register file, no CTRL-001 record and no approval event is involved.
"""
import shutil
import sqlite3
import sys
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from mapping_review import MIGRATIONS, MigrationError, connect, migrate, migrations, statements

SCHEMA = ROOT / "grc/mapping_review_schema.sql"
TABLES = {"schema_migrations", "control_versions", "condition_names", "review_records", "review_drafts",
          "approval_events", "rereview_flags", "rereview_starts", "rereview_closures", "clause_selections",
          "role_assignments", "delegations", "delegation_revocations"}
# The migrations in the repository, and the number a new test migration takes after them.
VERSIONS = [version for version, *_ in migrations()]
NEXT = len(VERSIONS) + 1
APPEND_ONLY = TABLES - {"review_drafts"}
DIGEST = "0" * 64
PERSON = {"role": "GRC Reviewer", "account_id": "acct-syn-reviewer", "person_id": "person-syn-reviewer"}
TEXT_KEYS = {"control_versions": "version_id", "condition_names": "name", "review_records": "record_id",
             "review_drafts": "draft_id", "approval_events": "approval_id", "rereview_flags": "flag_id",
             "rereview_starts": "start_id", "rereview_closures": "closure_id", "clause_selections": "selection_id",
             "role_assignments": "assignment_id", "delegations": "delegation_id",
             "delegation_revocations": "delegation_id"}


def record(record_id, proposal_id="SYN-001/CLAUSE-1/A", supersedes=None, **changes):
    """A synthetic review record. It keeps srs_relationship null, as every Phase 1 fixture must."""
    row = {
        "record_id": record_id, "proposal_id": proposal_id, "supersedes": supersedes,
        "supersession_reason": "synthetic re-review" if supersedes else None,
        "control_id": "SYN-001", "control_version_id": "SYN-001/v1", "control_snapshot_sha256": DIGEST,
        "control_status_at_decision": "synthetic", "framework_id": "syn-framework", "framework_edition": "synthetic 1",
        "clause_id": "CLAUSE-1", "clause_title": "Synthetic clause", "page": "1",
        "source_url": "https://example.invalid/synthetic", "clause_text_sha256": DIGEST, "reference_pack_digest": DIGEST,
        "cited_excerpt": "a synthetic excerpt of five words", "excerpt_origin": "reviewer", "excerpt_verified": 1,
        "model_id": None, "run_artifact_ref": None, "run_artifact_sha256": None, "proposal_origin": "reviewer",
        "proposal_id_in_artifact": None, "original_relationship": "partial", "pipeline_outcome": "not_applicable",
        "pipeline_reason": "synthetic reviewer proposal", "review_outcome": "mapping_supported",
        "worksheet_relationship": None, "srs_relationship": None, "decision_rationale": "Synthetic rationale.",
        "scope": "synthetic", "confidence": None, "conditions": "[]", "reviewer_role": PERSON["role"],
        "reviewer_account_id": PERSON["account_id"], "reviewer_person_id": PERSON["person_id"],
        "reviewer_delegation_ref": None, "prepared_by": None, "decision_date": "2026-12-25", "worksheet_revision": None,
        "worksheet_digest": None, "review_state": "reviewer_confirmed", "recorded_at": "2026-12-25T00:00:00+00:00",
    }
    return row | changes


def insert(db, table, row):
    db.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))


def schema(db, skip=()):
    rows = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' "
                      "ORDER BY type, name").fetchall()
    return [row for row in rows if row[2] not in skip]


def rows():
    """One synthetic row for every table except approval_events, which Phase 1 never writes. Keys are in insert order."""
    return {
        "control_versions": {"version_id": "SYN-001/v1", "control_id": "SYN-001", "version_number": 1,
                             "snapshot": '{"control_id": "SYN-001"}', "snapshot_sha256": DIGEST,
                             "saved_at": "2026-12-25T00:00:00+00:00"},
        "condition_names": {"name": "syn_condition", "definition": "A synthetic condition.",
                            "allowed_statuses": '["unconfirmed", "confirmed", "ruled_out"]',
                            "evidence_required": "A synthetic note.", "eligibility_effect": "None in tests.",
                            "added_by_role": "GRC Lead", "added_by_account_id": "acct-syn-lead",
                            "added_by_person_id": "person-syn-lead", "added_at": "2026-12-25T00:00:00+00:00"},
        "review_records": record("SYN-001/CLAUSE-1/A/1"),
        "review_drafts": {"draft_id": "draft-1", "owner_person_id": PERSON["person_id"],
                          "owner_account_id": PERSON["account_id"], "proposal_id": "SYN-001/CLAUSE-1/A",
                          "supersedes": "SYN-001/CLAUSE-1/A/1", "content": "{}",
                          "created_at": "2026-12-25T00:00:00+00:00", "last_saved_at": "2026-12-25T00:00:00+00:00"},
        "rereview_flags": {"flag_id": "flag-1", "record_id": "SYN-001/CLAUSE-1/A/1", "reason": "test_evidence",
                           "detail": "Synthetic evidence.", "opened_at": "2026-12-25T00:00:00+00:00"},
        "rereview_starts": {"start_id": "start-1", "flag_id": "flag-1", "starter_role": PERSON["role"],
                            "starter_account_id": PERSON["account_id"], "starter_person_id": PERSON["person_id"],
                            "starter_delegation_ref": None, "started_at": "2026-12-25T00:00:00+00:00"},
        "rereview_closures": {"closure_id": "closure-1", "flag_id": "flag-1", "outcome": "decision_stands",
                              "successor_record_id": None, "explanation": "Synthetic: the decision stands.",
                              "evidence_ref": "evidence:synthetic", "closer_role": PERSON["role"],
                              "closer_account_id": PERSON["account_id"], "closer_person_id": PERSON["person_id"],
                              "closer_delegation_ref": None, "closed_at": "2026-12-25T00:00:00+00:00"},
        "clause_selections": {"selection_id": "selection-1", "control_id": "SYN-001", "framework_id": "syn-framework",
                              "clause_id": "CLAUSE-1", "selected_record_id": "SYN-001/CLAUSE-1/A/1",
                              "rationale": "Synthetic selection.", "selector_role": "GRC Lead",
                              "selector_account_id": "acct-syn-lead", "selector_person_id": "person-syn-lead",
                              "selected_at": "2026-12-25T00:00:00+00:00"},
        "role_assignments": {"assignment_id": "assignment-1", "person_id": "person-syn-lead", "role": "GRC Lead",
                             "valid_from": "2026-12-01T00:00:00+00:00", "valid_until": None,
                             "assigned_by_person_id": "person-syn-project-lead",
                             "recorded_at": "2026-12-01T00:00:00+00:00"},
        "delegations": {"delegation_id": "delegation-1", "delegator_person_id": "person-syn-lead",
                        "delegator_role": "GRC Lead", "delegate_person_id": PERSON["person_id"], "action": "review",
                        "acting_role": "Substitute GRC Reviewer", "valid_from": "2026-12-01T00:00:00+00:00",
                        "valid_until": "2026-12-31T00:00:00+00:00", "recorded_at": "2026-12-01T00:00:00+00:00"},
        "delegation_revocations": {"delegation_id": "delegation-1", "revoked_by_person_id": "person-syn-lead",
                                   "revoked_at": "2026-12-20T00:00:00+00:00"},
    }


def fixtures(db):
    for table, row in rows().items():
        insert(db, table, row)


class MappingReviewSchemaTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.database = self.folder / "review_register.sqlite3"

    def migrated(self):
        migrate(self.database)
        db = connect(self.database)
        self.addCleanup(db.close)
        return db

    def test_migration_initializes_an_empty_database(self):
        self.assertFalse(self.database.exists())
        self.assertEqual(migrate(self.database), VERSIONS)
        with closing(connect(self.database)) as db:
            self.assertEqual({name for kind, name, *_ in schema(db) if kind == "table"}, TABLES)
            ledger = db.execute("SELECT version, name, sha256 FROM schema_migrations ORDER BY version").fetchall()
            self.assertEqual(ledger, [(version, name, sha) for version, name, _, sha in migrations()])
            self.assertEqual(ledger[0][:2], (1, "initial"))
            self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone(), (1,))

    def test_rerun_changes_neither_schema_nor_data(self):
        db = self.migrated()
        fixtures(db)
        before = (schema(db), list(db.iterdump()))
        self.assertEqual(migrate(self.database), [])
        self.assertEqual((schema(db), list(db.iterdump())), before)

    def test_migrations_produce_the_schema_file(self):
        db = self.migrated()
        with closing(connect(self.folder / "from_schema_file.sqlite3")) as reference:
            for statement in statements(SCHEMA.read_text(encoding="utf-8")):
                reference.execute(statement)
            self.assertEqual(schema(db, skip={"schema_migrations"}), schema(reference))

    def test_edited_or_missing_migration_is_refused(self):
        folder = self.folder / "migrations"
        shutil.copytree(MIGRATIONS, folder)
        migrate(self.database, folder)
        (folder / "0001_initial.sql").write_text("-- edited\n" + (folder / "0001_initial.sql").read_text())
        with self.assertRaisesRegex(MigrationError, "missing or was edited"):
            migrate(self.database, folder)
        (folder / f"{NEXT + 1:04d}_gap.sql").write_text("SELECT 1;\n")
        with self.assertRaisesRegex(MigrationError, "without gaps"):
            migrate(self.database, folder)

    def test_a_failing_migration_changes_nothing(self):
        folder = self.folder / "migrations"
        shutil.copytree(MIGRATIONS, folder)
        migrate(self.database, folder)
        (folder / f"{NEXT:04d}_broken.sql").write_text("CREATE TABLE half_done (id INTEGER);\nCREATE TABLE broken (;\n")
        with closing(connect(self.database)) as db:
            before = (schema(db), list(db.iterdump()))
            with self.assertRaises(sqlite3.OperationalError):
                migrate(self.database, folder)
            self.assertEqual((schema(db), list(db.iterdump())), before)

    def test_a_migration_cannot_commit_its_own_work(self):
        folder = self.folder / "migrations"
        folder.mkdir()
        (folder / "0001_commits.sql").write_text("CREATE TABLE commit_test (id INTEGER);\nCOMMIT;\n")
        with self.assertRaisesRegex(sqlite3.DatabaseError, "not authorized"):
            migrate(self.database, folder)
        with closing(connect(self.database)) as db:
            # Neither the test table nor the migration ledger survived the rollback.
            self.assertEqual(schema(db), [])

    def test_a_migration_cannot_control_the_transaction(self):
        folder = self.folder / "migrations"
        shutil.copytree(MIGRATIONS, folder)
        migrate(self.database, folder)
        other = self.folder / "other.sqlite3"
        commands = {"BEGIN": "BEGIN;", "COMMIT": "COMMIT;", "END": "END;", "ROLLBACK": "ROLLBACK;",
                    "SAVEPOINT": "SAVEPOINT inside;", "RELEASE": "RELEASE inside;",
                    "ROLLBACK TO": "ROLLBACK TO inside;", "ATTACH": f"ATTACH DATABASE '{other}' AS other;",
                    "DETACH": "DETACH DATABASE other;"}
        migration = folder / f"{NEXT:04d}_control.sql"
        for name, command in commands.items():
            with self.subTest(name):
                migration.write_text(f"CREATE TABLE commit_test (id INTEGER);\n{command}\n")
                with self.assertRaisesRegex(sqlite3.DatabaseError, "not authorized"):
                    migrate(self.database, folder)
                with closing(connect(self.database)) as db:
                    self.assertNotIn("commit_test", {name for _, name, *_ in schema(db)})
                    self.assertEqual(db.execute("SELECT version FROM schema_migrations").fetchall(),
                                     [(version,) for version in VERSIONS])
                    self.assertFalse(db.in_transaction)
        migration.unlink()
        self.assertFalse(other.exists())
        # The runner can still begin, commit and roll back its own transactions.
        self.assertEqual(migrate(self.database, folder), [])

    def test_migration_0001_is_required_before_the_database_is_opened(self):
        empty, late = self.folder / "empty", self.folder / "late"
        empty.mkdir()
        late.mkdir()
        (late / "0002_later.sql").write_text("CREATE TABLE later (id INTEGER);\n")
        cases = {"missing folder": (self.folder / "missing", "does not exist"),
                 "empty folder": (empty, "holds no migrations"),
                 "starts after 0001": (late, "must start at 0001")}
        for name, (folder, message) in cases.items():
            with self.subTest(name):
                with self.assertRaisesRegex(MigrationError, message):
                    migrate(self.database, folder)
                self.assertFalse(self.database.exists())

    def test_history_tables_are_append_only(self):
        db = self.migrated()
        fixtures(db)
        keys = {"schema_migrations": "version", "control_versions": "version_id", "condition_names": "name",
                "review_records": "record_id", "rereview_flags": "flag_id", "rereview_starts": "start_id",
                "rereview_closures": "closure_id", "clause_selections": "selection_id",
                "role_assignments": "assignment_id", "delegations": "delegation_id",
                "delegation_revocations": "delegation_id"}
        for table, key in keys.items():
            with self.subTest(table):
                for change in (f"UPDATE {table} SET {key} = {key}", f"DELETE FROM {table}"):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, f"{table} is append-only"):
                        db.execute(change)
                expected = len(VERSIONS) if table == "schema_migrations" else 1
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone(), (expected,))
        # Phase 1 writes no approval event, so its triggers are checked by definition.
        triggers = {name for kind, name, table, _ in schema(db) if kind == "trigger" and table == "approval_events"}
        self.assertEqual(triggers, {"approval_events_update", "approval_events_delete"})
        self.assertEqual(set(keys) | {"approval_events"}, APPEND_ONLY)

    def test_text_primary_keys_are_required(self):
        db = self.migrated()
        fixtures(db)
        declared = {table: {column: (kind, notnull, pk) for _, column, kind, notnull, _, pk in
                            db.execute(f"PRAGMA table_info({table})")} for table in TEXT_KEYS}
        for table, key in TEXT_KEYS.items():
            self.assertEqual(declared[table][key], ("TEXT", 1, 1), table)
        # approval_events is checked by declaration only, so no approval event is ever attempted.
        for table, row in rows().items():
            key = TEXT_KEYS[table]
            with self.subTest(table):
                before = db.execute(f"SELECT count(*) FROM {table}").fetchone()
                with self.assertRaisesRegex(sqlite3.IntegrityError, f"NOT NULL constraint failed: {table}.{key}"):
                    insert(db, table, row | {key: None})
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone(), before)
        self.assertEqual(db.execute("SELECT count(*) FROM approval_events").fetchone(), (0,))

    def test_insert_or_replace_cannot_rewrite_history(self):
        db = self.migrated()
        self.assertEqual(db.execute("PRAGMA recursive_triggers").fetchone(), (1,))
        insert(db, "review_records", record("SYN-001/CLAUSE-1/A/1"))
        original = db.execute("SELECT * FROM review_records").fetchall()
        replacements = {
            "same record_id": record("SYN-001/CLAUSE-1/A/1", decision_rationale="Rewritten history."),
            "same initial record of the proposal": record("SYN-001/CLAUSE-1/A/1-rewritten"),
        }
        for verb in ("INSERT OR REPLACE", "REPLACE"):
            for name, row in replacements.items():
                with self.subTest(verb=verb, conflict=name):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "review_records is append-only"):
                        db.execute(f"{verb} INTO review_records ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                                   tuple(row.values()))
                    self.assertEqual(db.execute("SELECT * FROM review_records").fetchall(), original)

    def test_a_snapshot_digest_may_repeat_across_versions(self):
        db = self.migrated()
        digest_a, digest_b = "a" * 64, "b" * 64
        for number, digest in ((1, digest_a), (2, digest_b), (3, digest_a)):
            insert(db, "control_versions", rows()["control_versions"] | {
                "version_id": f"SYN-001/v{number}", "version_number": number, "snapshot_sha256": digest,
                "snapshot": f'{{"control_id": "SYN-001", "content": "{"A" if digest == digest_a else "B"}"}}'})
        self.assertEqual(db.execute("SELECT version_id, version_number, snapshot_sha256 FROM control_versions "
                                    "ORDER BY version_number").fetchall(),
                         [("SYN-001/v1", 1, digest_a), ("SYN-001/v2", 2, digest_b), ("SYN-001/v3", 3, digest_a)])
        # The version ID and the control/version-number pair stay unique. The CHECK ties one to the other.
        with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE constraint failed"):
            insert(db, "control_versions", rows()["control_versions"] | {
                "version_id": "SYN-001/v3", "version_number": 3, "snapshot_sha256": digest_b})
        self.assertEqual(db.execute("SELECT count(*) FROM control_versions").fetchone(), (3,))

    def test_only_drafts_can_change(self):
        db = self.migrated()
        fixtures(db)
        db.execute("UPDATE review_drafts SET content = '{\"note\": 1}', last_saved_at = '2026-12-26T00:00:00+00:00'")
        db.execute("DELETE FROM review_drafts")
        self.assertEqual(db.execute("SELECT count(*) FROM review_drafts").fetchone(), (0,))

    def test_one_initial_record_per_proposal(self):
        db = self.migrated()
        insert(db, "review_records", record("SYN-001/CLAUSE-1/A/1"))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
            insert(db, "review_records", record("SYN-001/CLAUSE-1/A/1b"))
        insert(db, "review_records", record("SYN-001/CLAUSE-1/B/1", proposal_id="SYN-001/CLAUSE-1/B"))

    def test_at_most_one_successor_per_record(self):
        db = self.migrated()
        insert(db, "review_records", record("SYN-001/CLAUSE-1/A/1"))
        insert(db, "review_records", record("SYN-001/CLAUSE-1/A/2", supersedes="SYN-001/CLAUSE-1/A/1"))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
            insert(db, "review_records", record("SYN-001/CLAUSE-1/A/2b", supersedes="SYN-001/CLAUSE-1/A/1"))
        insert(db, "review_records", record("SYN-001/CLAUSE-1/A/3", supersedes="SYN-001/CLAUSE-1/A/2"))

    def test_supersedes_must_name_a_record_of_the_same_proposal(self):
        db = self.migrated()
        insert(db, "review_records", record("SYN-001/CLAUSE-1/A/1"))
        insert(db, "review_records", record("SYN-001/CLAUSE-1/B/1", proposal_id="SYN-001/CLAUSE-1/B"))
        for target in ("SYN-001/CLAUSE-1/A/404", "SYN-001/CLAUSE-1/B/1"):
            with self.subTest(target), self.assertRaisesRegex(sqlite3.IntegrityError, "same proposal"):
                insert(db, "review_records", record("SYN-001/CLAUSE-1/A/2", supersedes=target))
        self.assertEqual(db.execute("SELECT count(*) FROM review_records").fetchone(), (2,))

    def test_fixtures_stay_unassigned_and_unapproved(self):
        db = self.migrated()
        fixtures(db)
        self.assertEqual(db.execute("SELECT count(*) FROM review_records WHERE srs_relationship IS NOT NULL").fetchone(),
                         (0,))
        # pilot_status is not stored. It stays pending_human_review because no approval event exists.
        self.assertEqual(db.execute("SELECT count(*) FROM approval_events").fetchone(), (0,))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "CHECK"):
            insert(db, "review_records", record("SYN-002/CLAUSE-1/A/1", proposal_id="SYN-002/CLAUSE-1/A",
                                                review_outcome="insufficient_evidence",
                                                srs_relationship="Partially Overlapping"))

    def test_connect_needs_an_explicit_safe_path(self):
        for database in (None, ""):
            with self.subTest(database), self.assertRaisesRegex(ValueError, "explicitly"):
                connect(database)
        with self.assertRaisesRegex(ValueError, "allow_memory"):
            connect(":memory:")
        decoy = self.folder / "risk_register.sqlite3"
        with self.assertRaisesRegex(ValueError, "never opens a Risk Register"):
            connect(decoy)
        self.assertFalse(decoy.exists())
        with self.assertRaises(FileNotFoundError):
            connect(self.folder / "missing" / "review.sqlite3")

    def test_attach_is_refused(self):
        db = self.migrated()
        other = self.folder / "other.sqlite3"
        with self.assertRaisesRegex(sqlite3.DatabaseError, "not authorized"):
            db.execute("ATTACH DATABASE ? AS other", (str(other),))
        self.assertFalse(other.exists())


if __name__ == "__main__":
    unittest.main()
