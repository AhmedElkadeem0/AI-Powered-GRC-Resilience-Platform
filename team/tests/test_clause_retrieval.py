"""Test SRS M08-02 clause retrieval against the local reference pack, using a fictional regulation PDF.

The expected results were written by hand before the retrieval code. No Risk Register file, database,
external API or model is involved, and no proposal gets an SRS relationship or leaves pending_human_review.
"""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from clause_retrieval import PACK, load_pack, retrieve
from regulatory_ingestion import extract_clauses
from test_regulatory_ingestion import make_pdf

SCRIPT = ROOT / "grc/clause_retrieval.py"
# Fictional regulator. Clause 2 runs onto page 2. Each clause targets one outcome: a strong textual match (AC-3),
# a partial match whose retention period the candidate does not state (CP-9(d)), and no match at all.
REGULATION = [
    ["Fictional Harbour Data Office", "Document ID: FHDO-SEC-0042", "Synthetic Data Handling Rule (not a real regulation)",
     "1. A payment operator shall enforce approved authorizations for logical access to",
     "customer information and system resources in line with its access control policy.",
     "2. Backup copies of settlement information shall be protected", "Page 1 of 2"],
    ["and retained for a minimum of 30 days.",
     "3. The operator shall publish its complaint handling fees on its public website every year.", "Page 2 of 2"],
]
CLAUSE_1 = ("A payment operator shall enforce approved authorizations for logical access to customer information "
            "and system resources in line with its access control policy.")
CLAUSE_2 = "Backup copies of settlement information shall be protected and retained for a minimum of 30 days."
CLAUSE_3 = "The operator shall publish its complaint handling fees on its public website every year."
AC_3 = ("Enforce approved authorizations for logical access to information and system resources in accordance with "
        "applicable access control policies.")
CP_9D = "Protect the confidentiality, integrity, and availability of backup information."

# Hand-written expectations. Terms are reported as the words first used in each text, lower-cased.
EXPECTED_SUPPORTED = {
    "input": {"document_id": "FHDO-SEC-0042", "clause_id": "1", "pages": [1]},
    "candidate": {"framework_id": "nist-sp-800-53-r5", "clause_id": "AC-3", "excerpt": AC_3,
                  "source_reference": {"framework": "NIST SP 800-53",
                                       "edition": "Revision 5, September 2020, includes updates as of 12-10-2020",
                                       "section": "Chapter Three, Access Control", "page": "23", "pdf_page": 50,
                                       "source_url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf"}},
    "retrieval": {"rank": 1, "basis": "strong_textual_overlap", "shared_count": 10, "input_term_count": 14,
                  "score": "0.7143",
                  "shared_terms": ["enforce", "approved", "authorizations", "logical", "access", "information",
                                   "system", "resources", "control", "policy"]},
    "missing_input_terms": ["payment", "operator", "customer", "line"],
    "candidate_only_terms": ["accordance", "applicable"],
    "unstated_quantities": [],
}
EXPECTED_PARTIAL = {
    "input": {"document_id": "FHDO-SEC-0042", "clause_id": "2", "pages": [1, 2]},
    "candidate": {"framework_id": "nist-sp-800-53-r5", "clause_id": "CP-9(d)", "excerpt": CP_9D},
    "retrieval": {"rank": 1, "basis": "partial_textual_overlap", "shared_count": 3, "input_term_count": 9,
                  "score": "0.3333", "shared_terms": ["backup", "information", "protected"]},
    "missing_input_terms": ["copies", "settlement", "retained", "minimum", "30", "days"],
    "candidate_only_terms": ["confidentiality", "integrity", "availability"],
    "unstated_quantities": ["30"],
}
EXPECTED_UNMATCHED = {
    "input": {"document_id": "FHDO-SEC-0042", "clause_id": "3", "pages": [2], "text": CLAUSE_3},
    "status": "unmatched", "proposals": [], "closest": None,
}


class ClauseRetrievalTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.pdf_path = cls.folder / "fhdo.pdf"
        cls.pdf_path.write_bytes(make_pdf(REGULATION))
        cls.clauses = extract_clauses(cls.pdf_path)
        cls.report = retrieve(cls.clauses)

    def result(self, clause_id):
        return next(r for r in self.report["results"] if r["input"]["clause_id"] == clause_id)

    def assert_subset(self, expected, actual):
        for key, value in expected.items():
            if isinstance(value, dict):
                self.assert_subset(value, actual[key])
            else:
                self.assertEqual(actual[key], value, key)

    def test_pdf_extraction_feeds_the_report(self):
        self.assertEqual([(c["clause_id"], c["pages"], c["text"]) for c in self.clauses],
                         [("1", [1], CLAUSE_1), ("2", [1, 2], CLAUSE_2), ("3", [2], CLAUSE_3)])
        self.assertEqual([r["status"] for r in self.report["results"]], ["candidates", "candidates", "unmatched"])

    def test_supported_candidate(self):
        proposals = self.result("1")["proposals"]
        self.assertEqual(len(proposals), 1)
        self.assert_subset(EXPECTED_SUPPORTED, proposals[0])

    def test_partial_match_states_its_gaps(self):
        proposals = self.result("2")["proposals"]
        self.assertEqual(len(proposals), 1)
        self.assert_subset(EXPECTED_PARTIAL, proposals[0])
        gaps = " ".join(proposals[0]["gaps"])
        self.assertIn("'30'", gaps)
        self.assertIn("copies, settlement, retained, minimum, 30, days", gaps)

    def test_unmatched_clause_is_not_forced(self):
        self.assert_subset(EXPECTED_UNMATCHED, self.result("3"))
        self.assertIn("Every excerpt in this pack falls below the candidate threshold", self.result("3")["reason"])

    def test_every_proposal_stays_pending_without_srs_relationship(self):
        proposals = [p for r in self.report["results"] for p in r["proposals"]]
        self.assertTrue(proposals)
        for proposal in proposals:
            self.assertEqual(proposal["review_status"], "pending_human_review")
            self.assertIn("srs_relationship", proposal)
            self.assertIsNone(proposal["srs_relationship"])
            self.assertIn("not proof", proposal["score_note"])

    def test_input_text_and_citations_are_preserved_exactly(self):
        for clause, result in zip(self.clauses, self.report["results"]):
            self.assertEqual(result["input"], clause)
            for proposal in result["proposals"]:
                self.assertEqual(proposal["input"], {k: clause[k] for k in ("document_id", "clause_id", "pages")})

    def test_candidate_excerpts_and_references_come_verbatim_from_the_pack(self):
        pack = load_pack()
        excerpts = {(e["framework_id"], e["clause_id"]): e for e in pack["excerpts"]}
        for result in self.report["results"]:
            for proposal in result["proposals"]:
                candidate = proposal["candidate"]
                source = excerpts[(candidate["framework_id"], candidate["clause_id"])]
                self.assertEqual(candidate["excerpt"], source["text"])
                self.assertEqual(candidate["lead_in"], source.get("lead_in"))
                self.assertEqual(candidate["source_reference"]["page"], source["page"])
                self.assertEqual(candidate["source_reference"]["pdf_page"], source["pdf_page"])

    def test_output_is_repeatable(self):
        again = retrieve(extract_clauses(self.pdf_path))
        self.assertEqual(json.dumps(again, sort_keys=True), json.dumps(self.report, sort_keys=True))

    def test_ties_are_broken_by_framework_and_clause_id_not_file_order(self):
        pack = json.loads(PACK.read_text(encoding="utf-8"))
        twin = {"framework_id": "nist-sp-800-53-r5", "title": "Synthetic twin", "section": "Synthetic",
                "page": "1", "pdf_page": 1, "text": "Rotate signing keys for settlement files every quarter."}
        clause = {"document_id": "SYN-TIE-1", "clause_id": "1", "pages": [1],
                  "text": "Operators shall rotate signing keys for settlement files."}
        orders = []
        for ids in (["ZZ-2", "ZZ-1"], ["ZZ-1", "ZZ-2"]):
            pack["excerpts"] = [dict(twin, clause_id=i) for i in ids]
            path = self.folder / "tie-pack.json"
            path.write_text(json.dumps(pack), encoding="utf-8")
            proposals = retrieve([clause], pack_path=path)["results"][0]["proposals"]
            self.assertEqual(proposals[0]["retrieval"]["score"], proposals[1]["retrieval"]["score"])
            orders.append([(p["retrieval"]["rank"], p["candidate"]["clause_id"]) for p in proposals])
        self.assertEqual(orders, [[(1, "ZZ-1"), (2, "ZZ-2")]] * 2)

    def test_closest_below_threshold_is_reported_for_unmatched(self):
        clause = {"document_id": "SYN-NEAR-1", "clause_id": "1", "pages": [3],
                  "text": "Keep backup tapes in a fire safe at the head office building near the river."}
        result = retrieve([clause])["results"][0]
        self.assertEqual(result["status"], "unmatched")
        self.assertEqual(result["closest"]["clause_id"], "CP-9(d)")
        self.assertEqual(result["closest"]["shared_terms"], ["backup"])

    def test_gap_and_match_text_refer_to_the_scored_excerpt(self):
        proposal = self.result("2")["proposals"][0]
        self.assertTrue(proposal["matched"].startswith("3 of 9 input terms also appear in the scored excerpt:"))
        self.assertEqual(proposal["gaps"][:3], [
            "The scored excerpt does not mention these input terms: copies, settlement, retained, minimum, 30, days.",
            "The quantity or period '30' is not stated in the scored excerpt.",
            "The scored excerpt also has terms the input does not mention: confidentiality, integrity, availability."])

    def test_zero_negative_and_non_integer_limits_are_rejected(self):
        for limit in (0, -1, -5, True, 2.0, "3", None):
            with self.subTest(limit=limit), self.assertRaises(ValueError) as caught:
                retrieve(self.clauses, limit=limit)
            self.assertIn("candidate limit must be a positive integer", str(caught.exception))
        self.assertEqual(len(retrieve(self.clauses, limit=1)["results"][0]["proposals"]), 1)

    def test_command_line_rejects_bad_limits_without_report_or_traceback(self):
        for limit in ("0", "-2"):
            with self.subTest(limit=limit):
                run = subprocess.run([sys.executable, str(SCRIPT), str(self.pdf_path), "--limit", limit],
                                     capture_output=True, text=True)
                self.assertEqual(run.returncode, 2)
                self.assertEqual(run.stdout, "")
                self.assertIn("candidate limit must be a positive integer", run.stderr)
                self.assertNotIn("Traceback", run.stderr)

    def test_pack_without_excerpts_is_rejected(self):
        pack = json.loads(PACK.read_text(encoding="utf-8"))
        for excerpts in ([], None):
            pack["excerpts"] = excerpts
            path = self.folder / "empty-pack.json"
            path.write_text(json.dumps(pack), encoding="utf-8")
            with self.subTest(excerpts=excerpts), self.assertRaises(ValueError) as caught:
                retrieve(self.clauses, pack_path=path)
            self.assertIn("empty-pack.json has no excerpts to rank", str(caught.exception))
        run = subprocess.run([sys.executable, str(SCRIPT), str(self.pdf_path), "--pack", str(path)],
                             capture_output=True, text=True)
        self.assertEqual((run.returncode, run.stdout), (2, ""))
        self.assertIn("has no excerpts to rank", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_digest_is_of_the_bytes_used_for_ranking(self):
        # Re-serialised with different spacing, so its digest differs from the committed pack's.
        path = self.folder / "respaced-pack.json"
        path.write_bytes(json.dumps(json.loads(PACK.read_bytes()), indent=4).encode("utf-8"))
        reads, original = [], Path.read_bytes

        def counted(self_path):
            data = original(self_path)
            if self_path == path:
                reads.append(data)
            return data

        with mock.patch.object(Path, "read_bytes", counted), mock.patch.object(Path, "read_text") as read_text:
            report = retrieve(self.clauses, pack_path=path)
        read_text.assert_not_called()
        self.assertEqual(len(reads), 1)
        self.assertEqual(report["pack"]["sha256"], hashlib.sha256(reads[0]).hexdigest())
        self.assertNotEqual(report["pack"]["sha256"], hashlib.sha256(PACK.read_bytes()).hexdigest())
        self.assertEqual(report["results"], self.report["results"])

    def test_rejects_records_that_are_not_ingestion_output(self):
        with self.assertRaises(ValueError):
            retrieve([{"document_id": "X", "clause_id": "1", "text": "No pages field."}])

    def test_command_line_runs_from_pdf_to_report(self):
        run = subprocess.run([sys.executable, str(SCRIPT), str(self.pdf_path)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(json.loads(run.stdout), json.loads(json.dumps(self.report)))
        bad = subprocess.run([sys.executable, str(SCRIPT), str(self.folder / "absent.pdf")], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("not a readable PDF", bad.stderr)


if __name__ == "__main__":
    unittest.main()
