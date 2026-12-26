"""Test Phase 2 control snapshots: validation, the historical canonical digest and versioning.

Every fixture is a synthetic control. Databases are disposable files in temporary folders. No CTRL-001 snapshot is
created, and nothing reads the Risk Register.
"""
import hashlib
import json
import sqlite3
import sys
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from mapping_review import (SNAPSHOT_FIELDS, SnapshotError, canonical_bytes, connect, migrate, parse_snapshot,
                            save_snapshot, snapshot_digest)

CONTROLS = json.loads((ROOT / "shared/fixtures/mapping-review-controls.json").read_text(encoding="utf-8"))["controls"]
A, B, PLAIN = CONTROLS["unicode_a"], CONTROLS["unicode_b"], CONTROLS["plain"]
# The historical canonical form of A, written out: sorted keys, no spaces, \uXXXX escapes, no trailing newline.
EXPECTED_BYTES = (rb'{"assessment_status":"synthetic / untested","control_id":"SYN-CTRL-100",'
                  rb'"expected_behavior":"Authorize each synthetic report read against the merchant\u2019s '
                  rb'ownership record.",'
                  rb'"fail_condition":"A receives B\u2019s report.\n\tRecord the failure.",'
                  rb'"pass_condition":"  Merchant A receives its own report; caf\u00e9 B\u2019s report stays hidden '
                  rb'\ud83d\ude00\r\nSecond line kept.  ",'
                  rb'"required_evidence":"Synthetic owner manifest, merchant ID, report ID and decision."}')
EXPECTED_DIGEST = "be18c5356dec51a474f96f1866fbeb7810381d4df28ef0787f56ef76d4b90a91"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)


def handoff(snapshot, **options):
    return json.dumps(snapshot, **options)


class SnapshotValidationTest(unittest.TestCase):
    def test_fixtures_are_synthetic(self):
        for name, control in CONTROLS.items():
            with self.subTest(name):
                self.assertTrue(control["control_id"].startswith("SYN-"))
                self.assertEqual(tuple(control), SNAPSHOT_FIELDS)

    def test_accepted_values_are_kept_exactly(self):
        parsed = parse_snapshot(handoff(A))
        self.assertEqual(parsed, A)
        self.assertTrue(parsed["pass_condition"].startswith("  ") and parsed["pass_condition"].endswith("  "))
        self.assertIn("\r\n", parsed["pass_condition"])
        self.assertIn("\n\t", parsed["fail_condition"])

    def test_missing_extra_and_duplicate_keys_are_rejected(self):
        missing = {key: value for key, value in A.items() if key != "required_evidence"}
        duplicate = handoff(A)[:-1] + ', "control_id": "SYN-CTRL-999"}'
        cases = {"missing": (handoff(missing), "missing \\['required_evidence'\\]"),
                 "extra": (handoff(A | {"owner": "synthetic"}), "extra \\['owner'\\]"),
                 "duplicate": (duplicate, "repeats control_id")}
        for name, (text, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(SnapshotError, message):
                parse_snapshot(text)

    def test_nulls_and_non_strings_are_rejected(self):
        for field in SNAPSHOT_FIELDS:
            for value, kind in ((None, "null"), (7, "int"), (True, "bool"), (["x"], "list"), ({"x": "y"}, "dict")):
                with self.subTest(field=field, value=value), \
                        self.assertRaisesRegex(SnapshotError, f"{field} must be a string, not {kind}"):
                    parse_snapshot(handoff(A | {field: value}))

    def test_empty_and_whitespace_only_strings_are_rejected(self):
        # str.isspace() decides: the no-break and em spaces count as whitespace.
        for field in SNAPSHOT_FIELDS:
            for value in ("", " ", "\t\r\n ", "\u00a0", "\u2003"):
                with self.subTest(field=field, value=value), \
                        self.assertRaisesRegex(SnapshotError, f"{field} is empty or only whitespace"):
                    parse_snapshot(handoff(A | {field: value}))

    def test_the_whitespace_check_follows_str_isspace(self):
        # A zero-width space is not whitespace for str.isspace(), so it is accepted and kept as is.
        self.assertFalse("\u200b".isspace())
        self.assertEqual(parse_snapshot(handoff(A | {"pass_condition": "\u200b"}))["pass_condition"], "\u200b")

    def test_lone_surrogates_are_rejected(self):
        # Each case is a JSON escape that decodes to a surrogate without its partner.
        cases = (("\\ud800", "D800"), ("\\udfff", "DFFF"), ("x\\udc00y", "DC00"), ("\\ude00\\ud83d", "DE00"))
        for field in SNAPSHOT_FIELDS:
            for escape, code in cases:
                text = handoff(A | {field: "SURROGATE-SLOT"}).replace('"SURROGATE-SLOT"', f'"{escape}"')
                with self.subTest(field=field, escape=escape), \
                        self.assertRaisesRegex(SnapshotError, f"{field} contains the lone surrogate U\\+{code}"):
                    parse_snapshot(text)

    def test_malformed_handoffs_are_rejected(self):
        cases = {"not an object": (handoff([A]), "one JSON object"),
                 "not JSON": ("{\"control_id\": ", "not valid JSON"),
                 "not UTF-8": (b"\xff\xfe{}", "not UTF-8"), "UTF-8 BOM": ("\ufeff" + handoff(A), "not valid JSON")}
        for name, (text, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(SnapshotError, message):
                parse_snapshot(text)


class SnapshotDigestTest(unittest.TestCase):
    def test_canonical_bytes_and_digest_are_fixed(self):
        content = canonical_bytes(A)
        self.assertEqual(content, EXPECTED_BYTES)
        self.assertEqual(snapshot_digest(A), EXPECTED_DIGEST)
        self.assertEqual(hashlib.sha256(EXPECTED_BYTES).hexdigest(), EXPECTED_DIGEST)
        self.assertTrue(content.isascii())
        self.assertFalse(content.startswith(b"\xef\xbb\xbf") or content.endswith(b"\n"))

    def test_handoff_formatting_does_not_change_the_digest(self):
        variants = {
            "reversed key order": handoff(dict(reversed(list(A.items())))),
            "indented": handoff(A, indent=4),
            "raw Unicode in the file": handoff(A, ensure_ascii=False),
            "escaped Unicode in the file": handoff(A),
            "uppercase hex escapes": handoff(A).replace("\\u00e9", "\\u00E9")
                                               .replace("\\ud83d\\ude00", "\\uD83D\\uDE00"),
            "escaped solidus": handoff(A).replace("synthetic / untested", "synthetic \\/ untested"),
            "spacing around tokens": "\n" + handoff(A, separators=(" , ", " : ")) + "\n",
        }
        for name, text in variants.items():
            with self.subTest(name):
                self.assertEqual(snapshot_digest(parse_snapshot(text)), EXPECTED_DIGEST)

    def test_a_valid_emoji_is_the_same_literal_or_escaped(self):
        value = "Synthetic \U0001F600 emoji"
        literal = handoff(A | {"expected_behavior": value}, ensure_ascii=False)
        escaped = handoff(A | {"expected_behavior": value})
        self.assertIn("\U0001F600", literal)
        self.assertIn("\\ud83d\\ude00", escaped)
        from_literal, from_escape = parse_snapshot(literal), parse_snapshot(escaped)
        self.assertEqual(from_literal["expected_behavior"], value)
        self.assertNotIn("\ufffd", from_literal["expected_behavior"])
        self.assertEqual(from_literal, from_escape)
        self.assertEqual(canonical_bytes(from_literal), canonical_bytes(from_escape))
        self.assertIn(b"\\ud83d\\ude00", canonical_bytes(from_literal))
        self.assertEqual(snapshot_digest(from_literal), snapshot_digest(from_escape))

    def test_a_change_inside_a_value_changes_the_digest(self):
        changes = {
            "trailing space": {"required_evidence": A["required_evidence"] + " "},
            "line ending": {"pass_condition": A["pass_condition"].replace("\r\n", "\n")},
            "Unicode normalization": {"pass_condition": A["pass_condition"].replace("caf\u00e9", "cafe\u0301")},
            "one character": {"control_id": "SYN-CTRL-101"},
        }
        for name, change in changes.items():
            with self.subTest(name):
                self.assertNotEqual(snapshot_digest(A | change), EXPECTED_DIGEST)


class SnapshotVersioningTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.database = self.folder / "review_register.sqlite3"
        migrate(self.database)

    def versions(self, control_id="SYN-CTRL-100"):
        with closing(connect(self.database)) as db:
            return db.execute("SELECT version_id, version_number, snapshot, snapshot_sha256, saved_at "
                              "FROM control_versions WHERE control_id = ? ORDER BY version_number",
                              (control_id,)).fetchall()

    def test_the_first_save_creates_v1_with_the_canonical_bytes(self):
        self.assertEqual(save_snapshot(self.database, handoff(A), now=NOW), ("SYN-CTRL-100/v1", True))
        (version_id, number, snapshot, sha, saved_at), = self.versions()
        self.assertEqual((version_id, number, sha, saved_at), ("SYN-CTRL-100/v1", 1, EXPECTED_DIGEST, NOW.isoformat()))
        self.assertEqual(snapshot.encode("utf-8"), EXPECTED_BYTES)
        self.assertEqual(hashlib.sha256(snapshot.encode("utf-8")).hexdigest(), sha)

    def test_saving_the_current_content_again_creates_no_version(self):
        save_snapshot(self.database, handoff(A), now=NOW)
        reformatted = handoff(A, indent=2, ensure_ascii=False)
        self.assertEqual(save_snapshot(self.database, reformatted), ("SYN-CTRL-100/v1", False))
        self.assertEqual(len(self.versions()), 1)

    def test_a_then_b_then_a_keeps_three_versions(self):
        results = [save_snapshot(self.database, handoff(content), now=NOW) for content in (A, B, A)]
        self.assertEqual(results, [("SYN-CTRL-100/v1", True), ("SYN-CTRL-100/v2", True), ("SYN-CTRL-100/v3", True)])
        v1, v2, v3 = self.versions()
        self.assertEqual(v1[3], v3[3])
        self.assertEqual(v1[2], v3[2])
        self.assertNotEqual(v1[3], v2[3])
        self.assertEqual(save_snapshot(self.database, handoff(A)), ("SYN-CTRL-100/v3", False))
        self.assertEqual(len(self.versions()), 3)

    def test_controls_are_versioned_separately(self):
        save_snapshot(self.database, handoff(A), now=NOW)
        self.assertEqual(save_snapshot(self.database, handoff(PLAIN), now=NOW), ("SYN-CTRL-200/v1", True))
        self.assertEqual(len(self.versions()), 1)

    def test_an_invalid_handoff_writes_nothing(self):
        save_snapshot(self.database, handoff(A), now=NOW)
        with self.assertRaises(SnapshotError):
            save_snapshot(self.database, handoff(B | {"pass_condition": "   "}))
        self.assertEqual(len(self.versions()), 1)
        unopened = self.folder / "never_created.sqlite3"
        with self.assertRaises(SnapshotError):
            save_snapshot(unopened, handoff(A | {"control_id": None}))
        self.assertFalse(unopened.exists())

    def test_a_lone_surrogate_never_reaches_the_database(self):
        text = handoff(A | {"control_id": "SURROGATE-SLOT"}).replace('"SURROGATE-SLOT"', '"SYN-CTRL-\\ud800"')
        target = self.folder / "never_created.sqlite3"
        with mock.patch("mapping_review.connect", side_effect=AssertionError("connect was attempted")) as connect:
            with self.assertRaisesRegex(SnapshotError, "control_id contains the lone surrogate U\\+D800"):
                save_snapshot(target, text)
        connect.assert_not_called()
        self.assertFalse(target.exists())
        self.assertEqual(len(self.versions()), 0)

    def test_saves_create_no_review_record_or_approval(self):
        for content in (A, B, PLAIN):
            save_snapshot(self.database, handoff(content), now=NOW)
        with closing(connect(self.database)) as db:
            counts = [db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                      for table in ("review_records", "approval_events")]
            versions = [row[0] for row in db.execute("SELECT version_id FROM control_versions")]
        self.assertEqual(counts, [0, 0])
        self.assertFalse([version for version in versions if not version.startswith("SYN-")])

    def test_saved_history_cannot_be_rewritten(self):
        save_snapshot(self.database, handoff(A), now=NOW)
        with closing(connect(self.database)) as db, \
                self.assertRaisesRegex(sqlite3.IntegrityError, "control_versions is append-only"):
            db.execute("UPDATE control_versions SET snapshot_sha256 = ?", ("0" * 64,))
        self.assertEqual(self.versions()[0][3], EXPECTED_DIGEST)


if __name__ == "__main__":
    unittest.main()
