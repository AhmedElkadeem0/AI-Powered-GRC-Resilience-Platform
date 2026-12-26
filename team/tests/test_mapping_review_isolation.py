"""Check that the review register code never reaches a Risk Register file.

Each check starts tests/mapping_review_isolation_probe.py in a fresh, isolated interpreter, which installs an audit
hook before importing any register code. No real Risk Register file is opened or hashed here.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PROBE = ROOT / "tests/mapping_review_isolation_probe.py"


def repository_roots():
    """This checkout and, for a worktree, the main checkout, whose Risk Register files are denied too."""
    common = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT,
                            capture_output=True, text=True, check=True).stdout.strip()
    return sorted({str(ROOT), str(Path(common).parent)})


class MappingReviewIsolationTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def probe(self, *args):
        # TMPDIR keeps every temporary database of the schema suite inside the allowed folder.
        done = subprocess.run([sys.executable, "-I", str(PROBE), "--allowed", str(self.folder), *args],
                              env={**os.environ, "TMPDIR": str(self.folder)}, capture_output=True, text=True,
                              timeout=600)
        self.assertTrue(done.stdout.strip(), done.stderr)
        return done.returncode, json.loads(done.stdout.strip().splitlines()[-1]), done.stderr

    def test_register_code_never_reaches_a_risk_register(self):
        code, report, log = self.probe("--roots", *repository_roots())
        self.assertEqual(report["violations"], [], log)
        self.assertEqual(code, 0, log)
        self.assertEqual(report["applied"], [[1, 2, 3], []])
        self.assertEqual(report["saves"], [["SYN-CTRL-100/v1", True], ["SYN-CTRL-100/v2", True],
                                           ["SYN-CTRL-100/v3", True]])
        proposal = "SYN-CTRL-100/SYN-CLAUSE-1/A"
        self.assertEqual(report["submissions"], [f"{proposal}/1", f"{proposal}/2", {"stale_current": f"{proposal}/2"}])
        self.assertGreaterEqual(report["suites"]["test_mapping_review_schema"], 19)
        self.assertEqual(report["drafts"], {"submitted": f"{proposal}/3", "expired": True})
        self.assertEqual(report["rereview"], {"overdue": True, "successor": f"{proposal}/4", "open": 0})
        self.assertEqual(report["approval"], {"refused": "separation_of_duties", "would_pass": True, "events": 0})
        for suite in ("snapshots", "records", "concurrency", "drafts", "conditions", "rereview", "approval",
                      "integration"):
            self.assertGreater(report["suites"][f"test_mapping_review_{suite}"], 0)
        self.assertEqual((report["failures"], report["errors"]), (0, 0))
        self.assertGreater(report["denied"], 0)
        self.assertTrue(report["connections"])
        # Both watched events were seen: file opens (fixtures, migrations, pilot source) and database connections.
        self.assertGreater(report["opens"], 0)
        allowed = os.path.realpath(self.folder) + os.sep
        self.assertTrue(all(path.startswith(allowed) for path in report["connections"]), report["connections"])

    def test_the_guard_blocks_every_route_to_a_decoy_register(self):
        decoy, outside = self.folder / "decoy", self.folder.parent / f"{self.folder.name}-outside"
        (decoy / "grc").mkdir(parents=True)
        outside.mkdir()
        self.addCleanup(shutil.rmtree, outside, True)
        contents = {"risk_register.sql": b"-- decoy, not a real register\n", "risk_register.sqlite3": b""}
        for name, data in contents.items():
            (decoy / "grc" / name).write_bytes(data)
        link = self.folder / "innocent_name.sql"
        link.symlink_to(decoy / "grc" / "risk_register.sql")
        code, report, log = self.probe("--roots", str(decoy), "--guard-check", str(decoy), str(outside), str(link))
        self.assertEqual(set(report["attempts"].values()), {"blocked"}, report["attempts"])
        self.assertEqual(code, 0, log)
        self.assertEqual(len(report["violations"]), len(report["attempts"]))
        for name, data in contents.items():
            self.assertEqual((decoy / "grc" / name).read_bytes(), data)
        self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
