"""Test the M08-02 regulation review report on the two synthetic regulation PDFs and the hand-authored conflict.

Expected values were checked by hand against the fixture text. No Risk Register file, database, external API or
model is involved, and no candidate gets an SRS relationship or leaves pending_human_review.
"""
import contextlib
import copy
import io
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from regulation_report import DEMO_CONFLICTS, ReportError, build_report, demo_paths, main, markdown
from synthetic_pdf import make_pdf

EXPECTED_MARKDOWN = ROOT / "grc/fixtures/regulation-report.expected.md"
RETENTION = ("The institution shall retain those audit records, including the merchant user identifiers they "
             "contain, for no less than 365 days from the date of each event.")


class RegulationReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.folder = Path(folder.name)
        cls.paths = demo_paths(cls.folder)
        cls.report = build_report(cls.paths, DEMO_CONFLICTS)

    def obligation(self, document_id, clause_id):
        return next(o for o in self.report["obligations"]
                    if (o["document_id"], o["clause_id"]) == (document_id, clause_id))

    def conflict_file(self, change):
        data = json.loads(DEMO_CONFLICTS.read_text(encoding="utf-8"))
        change(data["conflicts"][0])
        path = self.folder / "conflicts.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def test_obligations_keep_their_page_citations(self):
        self.assertEqual([(o["citation"], o["status"]) for o in self.report["obligations"]], [
            ("NPDA-CIRC-2026-07 clause 1, page 1", "candidates"),
            ("NPDA-CIRC-2026-07 clause 2, page 1", "candidates"),
            ("NPDA-CIRC-2026-07 clause 3, pages 1-2", "candidates"),
            ("NPDA-CIRC-2026-07 clause 4, page 2", "no_sufficient_match"),
            ("NPDA-CIRC-2026-07 clause 5, page 2", "candidates"),
            ("DPC-RULE-2026-03 clause 1, page 1", "no_sufficient_match"),
            ("DPC-RULE-2026-03 clause 2, page 1", "candidates")])
        self.assertEqual(self.obligation("NPDA-CIRC-2026-07", "3")["text"], RETENTION)

    def test_cited_candidate(self):
        top = self.obligation("NPDA-CIRC-2026-07", "2")["candidates"][0]
        self.assertEqual(top["reference_citation"],
                         "NIST SP 800-53 AU-3, Chapter Three, Audit and Accountability, page 67 (PDF page 94)")
        self.assertEqual(top["candidate"]["source_reference"]["source_url"],
                         "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf")
        self.assertEqual((top["retrieval"]["rank"], top["retrieval"]["basis"], top["retrieval"]["score"]),
                         (1, "strong_textual_overlap", "0.8235"))
        self.assertEqual(top["input"], {"document_id": "NPDA-CIRC-2026-07", "clause_id": "2", "pages": [1]})

    def test_shared_wording_never_becomes_equivalence(self):
        # Near-verbatim synthetic text scores 1.0 against GDPR Art. 25(2) and is still only a proposal.
        top = self.obligation("DPC-RULE-2026-03", "2")["candidates"][0]
        self.assertEqual((top["candidate"]["clause_id"], top["retrieval"]["score"]), ("Art. 25(2)", "1.0000"))
        candidates = [c for o in self.report["obligations"] for c in o["candidates"]]
        self.assertEqual(len(candidates), 10)
        for candidate in candidates:
            self.assertEqual(candidate["review_status"], "pending_human_review")
            self.assertIsNone(candidate["srs_relationship"])
            self.assertIn("needs human review", candidate["gaps"][-1])

    def test_partial_candidate_states_the_unmet_retention_period(self):
        top = self.obligation("NPDA-CIRC-2026-07", "3")["candidates"][0]
        self.assertEqual((top["candidate"]["clause_id"], top["retrieval"]["basis"]), ("AU-3", "partial_textual_overlap"))
        self.assertEqual(top["unstated_quantities"], ["365"])

    def test_obligation_with_no_sufficient_match_is_reported_as_a_gap(self):
        erasure = self.obligation("DPC-RULE-2026-03", "1")
        self.assertEqual(erasure["candidates"], [])
        self.assertIn("below the candidate threshold", erasure["reason"])
        # Three shared terms with Art. 25(2) are shown, not promoted to a candidate.
        self.assertEqual(erasure["closest"], {"framework_id": "gdpr-2016-679", "clause_id": "Art. 25(2)",
                                              "score": "0.1875", "shared_terms": ["data", "controller", "personal"]})
        self.assertEqual(self.report["gaps"]["no_sufficient_match"],
                         ["NPDA-CIRC-2026-07 clause 4, page 2", "DPC-RULE-2026-03 clause 1, page 1"])

    def test_missing_reference_coverage_is_named(self):
        rows = {r["framework"]: (r["excerpts"], r["status"]) for r in self.report["gaps"]["reference_coverage"]}
        self.assertEqual(rows, {"ISO/IEC 27001": (0, "missing_reference"), "ISO/IEC 42001": (0, "missing_reference"),
                                "PCI-DSS": (0, "missing_reference"), "GDPR": (4, "partial_excerpts"),
                                "NIST SP 800-53": (5, "partial_excerpts"), "NIST SP 800-30": (0, "missing_reference"),
                                "Egypt PDPL (Law No. 151 of 2020)": (0, "missing_reference")})

    def test_conflicting_pair_is_routed_to_review_with_both_citations(self):
        [conflict] = self.report["conflicts"]
        self.assertEqual((conflict["outcome"], conflict["review_status"], conflict["resolution"], conflict["detected_by"]),
                         ("requires_human_review", "pending_human_review", None, "hand_authored_fixture"))
        self.assertEqual([s["citation"] for s in conflict["obligations"]],
                         ["NPDA-CIRC-2026-07 clause 3, pages 1-2", "DPC-RULE-2026-03 clause 1, page 1"])
        for side in conflict["obligations"]:
            self.assertIn(side["quoted_text"], side["clause_text"])

    def test_no_conflict_is_inferred_without_a_hand_authored_file(self):
        # Clause 2 of NPDA and clause 1 of DPC both talk about audit records and identifiers; that is not a conflict.
        report = build_report(self.paths)
        self.assertEqual(report["conflicts"], [])
        self.assertEqual(report["summary"]["conflicts_routed_to_review"], 0)

    def test_conflict_file_cannot_resolve_or_misquote(self):
        def resolve(conflict):
            conflict["outcome"] = "resolved_in_favour_of_npda"

        def misquote(conflict):
            conflict["obligations"][0]["quoted_text"] = "retain those audit records for 30 days"

        def unknown_clause(conflict):
            conflict["obligations"][1]["clause_id"] = "9"

        def one_side(conflict):
            del conflict["obligations"][1]

        for change, message in ((resolve, "outcome must be requires_human_review"),
                                (misquote, "does not appear in the extracted text"),
                                (unknown_clause, "not among the extracted obligations"),
                                (one_side, "at least two different obligations")):
            with self.subTest(change.__name__), self.assertRaisesRegex(ReportError, message):
                build_report(self.paths, self.conflict_file(change))

    def test_conflict_quote_must_be_non_empty_text(self):
        for value in ("", " \t\n ", None, 365, ["retain those audit records"]):
            def blank(conflict):
                conflict["obligations"][0]["quoted_text"] = value

            path = self.conflict_file(blank)
            with self.subTest(quoted_text=value):
                with self.assertRaises(ReportError) as caught:
                    build_report(self.paths, path)
                self.assertEqual(str(caught.exception), "CONFLICT-SYN-001: the quote for NPDA-CIRC-2026-07 clause 3, "
                                                        "pages 1-2 must be non-empty text")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(main([*map(str, self.paths), "--conflicts", str(path)]), 2)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("must be non-empty text", err.getvalue())

    def test_unsupported_document_is_reported_not_dropped(self):
        scanned = self.folder / "scanned.pdf"
        scanned.write_bytes(make_pdf([["Document ID: SCAN-1", "1. A rule."], []]))
        report = build_report([*self.paths, scanned])
        self.assertEqual(report["documents"][-1]["status"], "unsupported")
        self.assertIn("no extractable text on page(s) 2", report["documents"][-1]["reason"])
        self.assertEqual(report["summary"]["documents_unsupported"], 1)
        self.assertEqual(report["summary"]["obligations"], 7)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main([*map(str, self.paths), str(scanned)]), 1)
        self.assertEqual(json.loads(out.getvalue())["summary"]["documents_unsupported"], 1)

    def test_duplicate_document_id_is_rejected(self):
        twin = self.folder / "twin.pdf"
        twin.write_bytes(self.paths[0].read_bytes())
        with self.assertRaisesRegex(ReportError, "already supplied"):
            build_report([self.paths[0], twin])

    def test_demo_command_reproduces_the_expected_report(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["--demo", "--format", "markdown"]), 0)
        self.assertEqual(out.getvalue(), EXPECTED_MARKDOWN.read_text(encoding="utf-8"))
        self.assertEqual(markdown(copy.deepcopy(self.report)), out.getvalue())


if __name__ == "__main__":
    unittest.main()
