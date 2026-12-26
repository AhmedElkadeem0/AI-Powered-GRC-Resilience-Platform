"""Phase 7 integration checks: the register phases working together, on synthetic fixtures only.

Every database is a disposable file in a temporary folder. The register flows use the synthetic SYN-CTRL-100
fixtures. Approval is only refused or checked read-only, in a database built around the standalone synthetic T3.0
record, so no approval event is written here. The CTRL-001 checks read the pilot's fixtures and source as text and
never import or run the pilot. Nothing here opens, hashes or imports a Risk Register file.
"""
import ast
import json
import shutil
import sys
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "grc"), str(ROOT / "tests")]

from mapping_review import (MIGRATIONS, ApprovalRefused, ControlVersionError, StaleDecisionError, add_condition_name,
                            approval_refusal, close_flag_decision_stands, close_flag_on_successor,
                            close_flag_with_successor, connect, create_draft, flag_clause_change, flag_control_changes,
                            flag_test_evidence, migrate, migrations, open_draft, open_flags, record_approval,
                            save_snapshot, snapshot_digest, statements, submit_draft, submit_record)
from test_mapping_review_approval import (LEAD, NOW as APPROVAL_NOW, RECORD as T3_RECORD, build as build_t3,
                                          eligible, identity as t3_identity, requirements)
from test_mapping_review_records import CONTROLS, FIXTURE as RECORDS
from test_mapping_review_schema import SCHEMA, schema

ACCOUNTS = json.loads((ROOT / "shared/fixtures/mapping-review-drafts.json").read_text(encoding="utf-8"))["accounts"]
REREVIEW = json.loads((ROOT / "shared/fixtures/mapping-review-rereview.json").read_text(encoding="utf-8"))
identity = (ACCOUNTS | REREVIEW["accounts"]).get
PROPOSAL = "SYN-CTRL-100/SYN-CLAUSE-1/A"
START = datetime(2026, 12, 28, 9, 0, tzinfo=timezone.utc)
A_DIGEST, B_DIGEST = snapshot_digest(CONTROLS["unicode_a"]), snapshot_digest(CONTROLS["unicode_b"])
# Fields the draft owner may not set. The register fills them from the draft's columns and the verified identity.
MANAGED = ("proposal_id", "supersedes", "reviewer_account_id", "reviewer_person_id")


def fixed(moment):
    return lambda: moment


def ctrl_001_references(item):
    """Where a fixture object names CTRL-001: its control ID or the first segment of a compound identifier.

    Identifier fields are control_id, every other *_id field and supersedes. Object keys count too, because some
    fixtures key their entries by proposal ID. A compound identifier such as CTRL-001/AC-3/A/1 names its control in
    the first slash-delimited segment, so SYN-CTRL-001 or SYN-CTRL-100/CTRL-001 does not match.
    """
    found = [(key, value) for key, value in item.items()
             if (key.endswith("_id") or key == "supersedes") and isinstance(value, str)
             and value.split("/", 1)[0] == "CTRL-001"]
    return found + [("<key>", key) for key in item if key.split("/", 1)[0] == "CTRL-001"]


def record(number, supersedes=None, reviewer="first", **changes):
    """A synthetic SYN-CTRL-100 record bound to v1. srs_relationship stays null."""
    row = RECORDS["record"] | RECORDS["reviewers"][reviewer] | {
        "record_id": f"{PROPOSAL}/{number}", "proposal_id": PROPOSAL, "supersedes": supersedes,
        "supersession_reason": "synthetic re-review" if supersedes else None, "control_id": "SYN-CTRL-100",
        "control_version_id": "SYN-CTRL-100/v1", "control_snapshot_sha256": A_DIGEST}
    return row | changes


def draft_content(number, supersedes, **changes):
    return {key: value for key, value in record(number, supersedes, **changes).items() if key not in MANAGED}


def rows(database, table):
    with closing(connect(database)) as db:
        return db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()


def ledger(db):
    return db.execute("SELECT version, name, sha256 FROM schema_migrations ORDER BY version").fetchall()


def data(database):
    """Every row of every register table except the migration ledger, keyed by table."""
    with closing(connect(database)) as db:
        tables = [name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT "
                                                 "LIKE 'sqlite_%' AND name <> 'schema_migrations' ORDER BY name")]
        return {name: db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall() for name in tables}


class IntegrationTestCase(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.database = self.folder / "integration_register.sqlite3"

    def tearDown(self):
        # No integration database may hold an approval event, a CTRL-001 row or an assigned SRS relationship
        # outside the T3.0 record and its synthetic successors.
        for database in self.folder.glob("*.sqlite3"):
            with closing(connect(database)) as db:
                tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
                if "approval_events" in tables:
                    self.assertEqual(db.execute("SELECT count(*) FROM approval_events").fetchone(), (0,))
                if "review_records" in tables:
                    self.assertEqual(db.execute("SELECT count(*) FROM review_records WHERE control_id LIKE "
                                                "'%CTRL-001%' OR record_id LIKE '%CTRL-001%'").fetchone(), (0,))
                    self.assertEqual(db.execute("SELECT count(*) FROM review_records WHERE srs_relationship IS NOT "
                                                "NULL AND proposal_id <> ?", (eligible()["proposal_id"],)).fetchone(),
                                     (0,))
                if "control_versions" in tables:
                    self.assertEqual(db.execute("SELECT count(*) FROM control_versions WHERE control_id LIKE "
                                                "'%CTRL-001%'").fetchone(), (0,))

    def register(self):
        """A fresh register with SYN-CTRL-100/v1 (A) saved and the two fixture condition names registered."""
        self.assertEqual(migrate(self.database), [1, 2, 3])
        self.assertEqual(save_snapshot(self.database, json.dumps(CONTROLS["unicode_a"]), now=START),
                         ("SYN-CTRL-100/v1", True))
        for entry in REREVIEW["conditions"]:
            add_condition_name(self.database, identity, "acct-syn-grc-lead", "GRC Lead", clock=fixed(START), **entry)


class MigrationIntegrationTest(IntegrationTestCase):
    def partial_folder(self, last):
        """Byte-identical copies of migrations 0001 to `last`, as a register at that version would have applied."""
        folder = self.folder / f"migrations_to_{last:04d}"
        folder.mkdir()
        for path in sorted(MIGRATIONS.glob("*.sql"))[:last]:
            shutil.copyfile(path, folder / path.name)
        return folder

    def test_p7_1_migrations_0001_to_0003_apply_together_to_a_fresh_database(self):
        self.assertEqual([version for version, *_ in migrations()], [1, 2, 3])
        self.assertFalse(self.database.exists())
        self.assertEqual(migrate(self.database), [1, 2, 3])
        self.assertEqual(migrate(self.database), [])
        with closing(connect(self.database)) as db, closing(connect(self.folder / "reference.sqlite3")) as reference:
            for statement in statements(SCHEMA.read_text(encoding="utf-8")):
                reference.execute(statement)
            self.assertEqual(schema(db, skip={"schema_migrations"}), schema(reference))
            self.assertEqual(ledger(db), [(version, name, sha) for version, name, _, sha in migrations()])

    def test_p7_2_a_register_at_the_previous_version_upgrades_cleanly(self):
        upgraded, fresh = self.database, self.folder / "fresh.sqlite3"
        self.assertEqual(migrate(upgraded, self.partial_folder(2)), [1, 2])
        # Work done at version 0002: a snapshot, two decisions, a flag and a review start.
        save_snapshot(upgraded, json.dumps(CONTROLS["unicode_a"]), now=START)
        submit_record(upgraded, record(1), now=START)
        submit_record(upgraded, record(2, f"{PROPOSAL}/1"), now=START)
        flag = flag_test_evidence(upgraded, f"{PROPOSAL}/2", "Synthetic run.", "evidence:syn-run", clock=fixed(START))
        with closing(connect(upgraded)) as db:
            db.execute("INSERT INTO rereview_starts (start_id, flag_id, starter_role, starter_account_id, "
                       "starter_person_id, starter_delegation_ref, started_at) VALUES ('syn-start', ?, 'GRC Reviewer', "
                       "'acct-syn-reviewer-1', 'person-syn-reviewer-1', NULL, ?)", (flag, START.isoformat()))
            self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name = 'role_assignments'").fetchone())
        before = data(upgraded)

        self.assertEqual(migrate(upgraded), [3])
        self.assertEqual(migrate(upgraded), [])
        migrate(fresh)
        with closing(connect(upgraded)) as db, closing(connect(fresh)) as reference:
            self.assertEqual(schema(db), schema(reference))
            self.assertEqual(ledger(db), [(version, name, sha) for version, name, _, sha in migrations()])
        after = data(upgraded)
        self.assertEqual({name: value for name, value in after.items() if name in before}, before)
        self.assertEqual({name: value for name, value in after.items() if name not in before},
                         {"role_assignments": [], "delegations": [], "delegation_revocations": []})
        # The upgraded register keeps working: the open flag is still listed against its decision.
        listed = open_flags(upgraded, proposal_id=PROPOSAL)
        self.assertEqual([(item["flag_id"], item["record_current"]) for item in listed], [(flag, True)])

    def test_p7_3_a_register_at_version_0001_upgrades_through_both_later_migrations(self):
        self.assertEqual(migrate(self.database, self.partial_folder(1)), [1])
        save_snapshot(self.database, json.dumps(CONTROLS["unicode_a"]), now=START)
        submit_record(self.database, record(1), now=START)
        before = data(self.database)
        self.assertEqual(migrate(self.database), [2, 3])
        after = data(self.database)
        self.assertEqual({name: value for name, value in after.items() if name in before}, before)


class BindingAndDraftIntegrationTest(IntegrationTestCase):
    def test_p7_4_a_decision_is_bound_to_the_exact_control_version_and_digest(self):
        self.register()
        save_snapshot(self.database, json.dumps(CONTROLS["unicode_b"]), now=START)
        save_snapshot(self.database, json.dumps(CONTROLS["plain"]), now=START)
        refusals = {
            "digest of another version": record(1, control_snapshot_sha256=B_DIGEST),
            "version of another control": record(1, control_version_id="SYN-CTRL-200/v1"),
            "unsaved version": record(1, control_version_id="SYN-CTRL-100/v9"),
            "digest altered": record(1, control_snapshot_sha256="0" * 64),
        }
        for name, row in refusals.items():
            with self.subTest(name), self.assertRaises(ControlVersionError):
                submit_record(self.database, row, now=START)
        self.assertEqual(rows(self.database, "review_records"), [])
        self.assertEqual(submit_record(self.database, record(1), now=START), f"{PROPOSAL}/1")
        stored = rows(self.database, "review_records")
        with closing(connect(self.database)) as db:
            columns = [column[1] for column in db.execute("PRAGMA table_info(review_records)")]
            saved = db.execute("SELECT snapshot_sha256 FROM control_versions WHERE version_id = 'SYN-CTRL-100/v1'")
            (saved_digest,) = saved.fetchone()
        bound = dict(zip(columns, stored[0]))
        self.assertEqual((bound["control_version_id"], bound["control_snapshot_sha256"]), ("SYN-CTRL-100/v1", A_DIGEST))
        self.assertEqual(saved_digest, A_DIGEST)

    def test_p7_5_a_stale_submission_is_refused_and_both_drafts_are_kept(self):
        self.register()
        submit_record(self.database, record(1), now=START)
        first = create_draft(self.database, identity, "acct-syn-reviewer-1", PROPOSAL,
                             draft_content(2, f"{PROPOSAL}/1"), f"{PROPOSAL}/1", clock=fixed(START))
        second = create_draft(self.database, identity, "acct-syn-reviewer-2", PROPOSAL,
                              draft_content("2b", f"{PROPOSAL}/1", **RECORDS["reviewers"]["second"]),
                              f"{PROPOSAL}/1", clock=fixed(START))
        self.assertEqual(submit_draft(self.database, identity, "acct-syn-reviewer-1", first,
                                      clock=fixed(START + timedelta(hours=1))), f"{PROPOSAL}/2")
        later = fixed(START + timedelta(hours=2))
        kept = open_draft(self.database, identity, "acct-syn-reviewer-2", second, clock=later)
        records = rows(self.database, "review_records")
        with self.assertRaises(StaleDecisionError) as stale:
            submit_draft(self.database, identity, "acct-syn-reviewer-2", second, clock=later)
        self.assertEqual(stale.exception.current_record_id, f"{PROPOSAL}/2")
        self.assertEqual(rows(self.database, "review_records"), records)
        self.assertEqual(open_draft(self.database, identity, "acct-syn-reviewer-2", second,
                                    clock=fixed(START + timedelta(hours=3))), kept)
        # A direct submission of the same stale content is refused too.
        with self.assertRaises(StaleDecisionError):
            submit_record(self.database, record("2b", f"{PROPOSAL}/1", "second"), now=START)
        self.assertEqual(rows(self.database, "review_records"), records)

    def test_p7_6_a_draft_with_a_mismatched_digest_is_refused_and_kept(self):
        self.register()
        save_snapshot(self.database, json.dumps(CONTROLS["unicode_b"]), now=START)
        draft = create_draft(self.database, identity, "acct-syn-reviewer-1", PROPOSAL,
                             draft_content(1, None, control_snapshot_sha256=B_DIGEST), None, clock=fixed(START))
        kept = open_draft(self.database, identity, "acct-syn-reviewer-1", draft, clock=fixed(START))
        with self.assertRaises(ControlVersionError):
            submit_draft(self.database, identity, "acct-syn-reviewer-1", draft, clock=fixed(START + timedelta(days=1)))
        self.assertEqual(rows(self.database, "review_records"), [])
        self.assertEqual(open_draft(self.database, identity, "acct-syn-reviewer-1", draft,
                                    clock=fixed(START + timedelta(days=1))), kept)


class FlagIntegrationTest(IntegrationTestCase):
    def test_p7_7_end_to_end_proposal_review_stale_submission_flag_and_closure(self):
        self.register()
        submit_record(self.database, record(1), now=START)
        with self.assertRaises(StaleDecisionError):
            submit_record(self.database, record("1b", reviewer="second"), now=START)
        # A new control version flags the decision. Closing it with a successor re-binds the decision to v2.
        self.assertEqual(save_snapshot(self.database, json.dumps(CONTROLS["unicode_b"]), now=START),
                         ("SYN-CTRL-100/v2", True))
        (control_flag,) = flag_control_changes(self.database, "SYN-CTRL-100", clock=fixed(START))
        (clause_flag,) = flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-1", "3" * 64, "synthetic 1",
                                            clock=fixed(START))
        history = open_flags(self.database, proposal_id=PROPOSAL)
        self.assertEqual({item["flag_id"] for item in history}, {control_flag, clause_flag})
        rebound = draft_content(2, f"{PROPOSAL}/1", control_version_id="SYN-CTRL-100/v2",
                                control_snapshot_sha256=B_DIGEST, clause_text_sha256="3" * 64)
        successor, closure = close_flag_with_successor(
            self.database, identity, "acct-syn-reviewer-1", "GRC Reviewer", control_flag,
            rebound | {"proposal_id": PROPOSAL, "supersedes": f"{PROPOSAL}/1"}, clock=fixed(START + timedelta(days=1)))
        # The second flag stays open on the superseded decision and is still listed for the proposal.
        (left,) = open_flags(self.database, proposal_id=PROPOSAL)
        self.assertEqual((left["flag_id"], left["record_id"], left["record_current"]),
                         (clause_flag, f"{PROPOSAL}/1", False))
        close_flag_on_successor(self.database, identity, "acct-syn-reviewer-1", "GRC Reviewer", clause_flag, successor,
                                "The successor cites the new clause text.", "evidence:syn-clause",
                                clock=fixed(START + timedelta(days=1)))
        self.assertEqual(open_flags(self.database, proposal_id=PROPOSAL), [])
        closures = {row[1]: (row[2], row[3]) for row in rows(self.database, "rereview_closures")}
        self.assertEqual(closures, {control_flag: ("successor", successor), clause_flag: ("successor", successor)})
        self.assertEqual(rows(self.database, "rereview_closures")[0][0], closure)
        self.assertEqual(rows(self.database, "approval_events"), [])


class ApprovalBlockingIntegrationTest(IntegrationTestCase):
    """Approval is refused or checked read-only, in a database built around the standalone T3.0 record."""

    def refused(self, check, record_id):
        before = data(self.database)
        with self.assertRaises(ApprovalRefused) as raised:
            record_approval(self.database, t3_identity, requirements, LEAD, record_id, "GRC Lead",
                            clock=fixed(APPROVAL_NOW))
        self.assertEqual(raised.exception.check, check, str(raised.exception))
        self.assertEqual(approval_refusal(self.database, t3_identity, requirements, LEAD, record_id, "GRC Lead",
                                          clock=fixed(APPROVAL_NOW)).check, check)
        self.assertEqual(data(self.database), before)

    def would_pass(self, record_id):
        self.assertIsNone(approval_refusal(self.database, t3_identity, requirements, LEAD, record_id, "GRC Lead",
                                           clock=fixed(APPROVAL_NOW)))

    def test_p7_8_an_open_flag_blocks_approval_and_a_closure_writes_no_approval_event(self):
        build_t3(self.database)
        flag = flag_test_evidence(self.database, T3_RECORD, "Synthetic run.", "evidence:syn-run",
                                  clock=fixed(APPROVAL_NOW - timedelta(days=2)))
        self.refused("open_flags", T3_RECORD)
        records = rows(self.database, "review_records")
        close_flag_decision_stands(self.database, t3_identity, "acct-syn-grc-reviewer", "GRC Reviewer", flag,
                                   "The run does not change the conclusion.", "evidence:syn-review",
                                   clock=fixed(APPROVAL_NOW - timedelta(days=1)))
        (closure,) = rows(self.database, "rereview_closures")
        self.assertEqual((closure[1], closure[2], closure[3]), (flag, "decision_stands", None))
        self.assertEqual(rows(self.database, "review_records"), records)
        self.assertEqual(rows(self.database, "approval_events"), [])
        self.would_pass(T3_RECORD)

    def test_p7_9_a_flag_on_an_earlier_decision_blocks_approval_of_the_current_one(self):
        build_t3(self.database)
        proposal = eligible()["proposal_id"]
        day = timedelta(days=1)
        evidence = flag_test_evidence(self.database, T3_RECORD, "Synthetic run.", "evidence:syn-run",
                                      clock=fixed(APPROVAL_NOW - 3 * day))
        (clause,) = flag_clause_change(self.database, "syn-framework", "SYN-CLAUSE-9", "5" * 64, "synthetic 1",
                                       clock=fixed(APPROVAL_NOW - 3 * day))
        successor_row = {key: value for key, value in eligible(f"{proposal}/2", supersedes=T3_RECORD,
                                                               clause_text_sha256="5" * 64).items()
                         if key not in ("reviewer_account_id", "reviewer_person_id")}
        successor, _ = close_flag_with_successor(self.database, t3_identity, "acct-syn-grc-reviewer", "GRC Reviewer",
                                                 clause, successor_row, clock=fixed(APPROVAL_NOW - 2 * day))
        (left,) = open_flags(self.database, proposal_id=proposal)
        self.assertEqual((left["flag_id"], left["record_current"]), (evidence, False))
        self.refused("open_flags", successor)
        close_flag_on_successor(self.database, t3_identity, "acct-syn-grc-reviewer", "GRC Reviewer", evidence,
                                successor, "The successor already reflects the run.", "evidence:syn-review",
                                clock=fixed(APPROVAL_NOW - day))
        self.assertEqual(rows(self.database, "approval_events"), [])
        self.would_pass(successor)


class Ctrl001ExamplesTest(unittest.TestCase):
    """The pilot's CTRL-001 examples stay unassigned and pending. Files are read as text; the pilot is not run."""

    def walk(self, value):
        if isinstance(value, dict):
            yield value
            for item in value.values():
                yield from self.walk(item)
        elif isinstance(value, list):
            for item in value:
                yield from self.walk(item)

    def test_p7_10_ctrl_001_fixtures_carry_no_srs_relationship_or_other_status(self):
        found = 0
        for path in sorted((ROOT / "shared/fixtures").glob("*.json")):
            for item in self.walk(json.loads(path.read_text(encoding="utf-8"))):
                if item.get("control_id") == "CTRL-001":
                    found += 1
                    with self.subTest(path=path.name):
                        self.assertIsNone(item.get("srs_relationship"))
                        self.assertIn(item.get("review_status", "pending_human_review"), ("pending_human_review",))
                        self.assertIn(item.get("pilot_status", "pending_human_review"), ("pending_human_review",))
                if path.name.startswith("mapping-review-"):
                    self.assertEqual(ctrl_001_references(item), [], path.name)
        self.assertGreater(found, 0)

    def test_p7_10a_the_guard_catches_compound_ctrl_001_identifiers(self):
        def old_check(item):  # The guard before this fix: exact values of four fields only.
            return "CTRL-001" in {str(item.get(key)) for key in ("control_id", "record_id", "proposal_id",
                                                                  "version_id")}

        caught = {
            "record ID": {"control_id": "SYN-CTRL-100", "record_id": "CTRL-001/AC-3/A/1"},
            "proposal ID": {"control_id": "SYN-CTRL-100", "proposal_id": "CTRL-001/AC-3/A"},
            "supersedes": {"supersedes": "CTRL-001/AC-3/A/1"},
            "control version ID": {"control_version_id": "CTRL-001/v1"},
            "key by proposal ID": {"CTRL-001/AC-3/A": ["gdpr_applicability"]},
        }
        for name, item in caught.items():
            with self.subTest(name):
                self.assertFalse(old_check(item))
                self.assertTrue(ctrl_001_references(item))
        self.assertTrue(ctrl_001_references({"control_id": "CTRL-001"}))
        passing = [
            {"control_id": "SYN-CTRL-100", "record_id": "SYN-CTRL-100/SYN-CLAUSE-1/A/1",
             "proposal_id": "SYN-CTRL-100/SYN-CLAUSE-1/A", "control_version_id": "SYN-CTRL-100/v1",
             "supersedes": None},
            {"control_id": "SYN-CTRL-001", "record_id": "SYN-CTRL-001/CTRL-001/A/1"},
            {"SYN-CTRL-200/SYN-CLAUSE-9/A": ["gdpr_applicability"], "note": "CTRL-001 in free text"},
        ]
        for item in passing:
            with self.subTest(item=item):
                self.assertEqual(ctrl_001_references(item), [])

    def test_p7_11_the_pilot_can_only_mark_mappings_pending_human_review(self):
        tree = ast.parse((ROOT / "grc/control_mapping.py").read_text(encoding="utf-8"))
        constants = {node.targets[0].id: node.value.value for node in tree.body
                     if isinstance(node, ast.Assign) and len(node.targets) == 1
                     and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)}
        statuses = [value for node in ast.walk(tree) if isinstance(node, ast.Dict)
                    for key, value in zip(node.keys, node.values)
                    if isinstance(key, ast.Constant) and key.value in ("review_status", "pilot_status")]
        self.assertTrue(statuses)
        for value in statuses:
            resolved = constants.get(value.id) if isinstance(value, ast.Name) else getattr(value, "value", None)
            self.assertEqual(resolved, "pending_human_review", ast.unparse(value))
        self.assertNotIn("srs_relationship", ast.unparse(tree))


if __name__ == "__main__":
    unittest.main()
