"""Test SRS M08-02 regulation PDF ingestion with fictional regulations built as PDFs inside the test.

The fixtures are written byte for byte by make_pdf, so they are readable here and identical on every run.
No Risk Register file, database, external API or model is involved.
"""
import json
import logging
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from regulatory_ingestion import IngestionError, extract_clauses

SCRIPT = ROOT / "grc/regulatory_ingestion.py"
logging.getLogger("pypdf").setLevel(logging.ERROR)

# Fictional regulator and rules. Clause 3 runs from page 1 onto page 2, and its second line starts with "30",
# which is not the next clause number and must stay part of clause 3.
SYNTHETIC_REG = [
    ["Fictional Harbour Payments Authority", "Document ID: FHPA-REG-0099", "Synthetic Settlement Rule (not a real regulation)",
     "1. A payment institution shall keep a register of settlement accounts.",
     "2. The register shall be reviewed by the compliance officer every quarter.",
     "3. Records of each settlement shall be retained for at least", "Page 1 of 2"],
    ["Document ID: FHPA-REG-0099", "30 days after the end of the business relationship,",
     "and shall be produced on request.", "4. Breaches shall be reported to the Authority.", "Page 2 of 2"],
]
# The page 2 header repeats the document ID; it is named as furniture so it is not read as clause 3 text.
FHPA_FURNITURE = ["Document ID: FHPA-REG-0099"]
EXPECTED = [
    {"document_id": "FHPA-REG-0099", "clause_id": "1", "pages": [1],
     "text": "A payment institution shall keep a register of settlement accounts."},
    {"document_id": "FHPA-REG-0099", "clause_id": "2", "pages": [1],
     "text": "The register shall be reviewed by the compliance officer every quarter."},
    {"document_id": "FHPA-REG-0099", "clause_id": "3", "pages": [1, 2],
     "text": "Records of each settlement shall be retained for at least 30 days after the end of the business "
             "relationship, and shall be produced on request."},
    {"document_id": "FHPA-REG-0099", "clause_id": "4", "pages": [2],
     "text": "Breaches shall be reported to the Authority."},
]
# A second, differently shaped fictional regulation: nested numbering, a line-end hyphen and a three-page clause.
NESTED_REG = [
    ["Document ID: ZZ-CODE-7", "Imaginary Ledger Code", "1.1 Operators shall name an accountable officer.",
     "1.2 The officer shall approve the annual recon-", "ciliation plan.", "2. Incidents", "2.1 An incident shall be"],
    ["logged within one business day", "and classified by severity;"],
    ["the log shall be kept for two years.", "2.1.1 Severity levels are low, medium and high."],
]
NESTED_EXPECTED = [
    {"document_id": "ZZ-CODE-7", "clause_id": "1.1", "pages": [1], "text": "Operators shall name an accountable officer."},
    {"document_id": "ZZ-CODE-7", "clause_id": "1.2", "pages": [1],
     "text": "The officer shall approve the annual recon-ciliation plan."},
    {"document_id": "ZZ-CODE-7", "clause_id": "2", "pages": [1], "text": "Incidents"},
    {"document_id": "ZZ-CODE-7", "clause_id": "2.1", "pages": [1, 2, 3],
     "text": "An incident shall be logged within one business day and classified by severity; "
             "the log shall be kept for two years."},
    {"document_id": "ZZ-CODE-7", "clause_id": "2.1.1", "pages": [3], "text": "Severity levels are low, medium and high."},
]


def make_pdf(pages):
    """Return a minimal PDF with one Helvetica text line per entry; an empty page list item gives a textless page."""
    def escape(text):
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    kids = " ".join(f"{4 + 2 * i} 0 R" for i in range(len(pages)))
    objects = ["<< /Type /Catalog /Pages 2 0 R >>", f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>",
               "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    for i, lines in enumerate(pages):
        body = "".join(f"({escape(line)}) Tj T* " for line in lines)
        stream = f"BT /F1 11 Tf 14 TL 72 760 Td {body}ET" if lines else "0 0 1 rg 72 72 100 100 re f"
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                       f"/Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>")
        objects.append(f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream")
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n{body}\nendobj\n".encode("latin-1")
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += "".join(f"{offset:010d} 00000 n \n" for offset in offsets).encode()
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


class RegulatoryIngestionTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def pdf(self, content, name="synthetic.pdf"):
        path = self.folder / name
        path.write_bytes(content if isinstance(content, bytes) else make_pdf(content))
        return path

    def failure(self, path):
        with self.assertRaises(IngestionError) as caught:
            extract_clauses(path)
        return str(caught.exception)

    def test_extracts_synthetic_regulation_as_expected(self):
        self.assertEqual(extract_clauses(self.pdf(SYNTHETIC_REG), furniture=FHPA_FURNITURE), EXPECTED)

    def test_several_clauses_on_one_page_cite_only_that_page(self):
        records = extract_clauses(self.pdf(SYNTHETIC_REG), furniture=FHPA_FURNITURE)
        self.assertEqual([(r["clause_id"], r["pages"]) for r in records[:2]], [("1", [1]), ("2", [1])])

    def test_clause_across_page_boundary_cites_both_pages(self):
        clause = extract_clauses(self.pdf(SYNTHETIC_REG), furniture=FHPA_FURNITURE)[2]
        self.assertEqual(clause["pages"], [1, 2])
        self.assertIn("at least 30 days", clause["text"])
        self.assertNotIn("Page 1", clause["text"])
        self.assertNotIn("FHPA-REG-0099", clause["text"])

    def test_unseen_nested_regulation_with_three_page_clause(self):
        self.assertEqual(extract_clauses(self.pdf(NESTED_REG)), NESTED_EXPECTED)

    def test_single_page_document_keeps_every_line(self):
        records = extract_clauses(self.pdf([["Document ID: ONE-1", "1. Only rule.", "2. Second rule."]]))
        self.assertEqual([r["text"] for r in records], ["Only rule.", "Second rule."])

    def test_document_id_argument_overrides_header(self):
        records = extract_clauses(self.pdf(SYNTHETIC_REG), "OVERRIDE-1", FHPA_FURNITURE)
        self.assertEqual({r["document_id"] for r in records}, {"OVERRIDE-1"})

    def test_extraction_is_repeatable(self):
        first = self.pdf(SYNTHETIC_REG, "a.pdf")
        second = self.pdf(SYNTHETIC_REG, "b.pdf")
        self.assertEqual(first.read_bytes(), second.read_bytes())
        runs = [json.dumps(extract_clauses(path, furniture=FHPA_FURNITURE), sort_keys=True) for path in (first, first, second)]
        self.assertEqual(len(set(runs)), 1)

    def test_textless_pdf_fails_with_diagnostic(self):
        message = self.failure(self.pdf([[], []]))
        self.assertIn("no extractable text on page(s) 1, 2 of 2", message)
        self.assertIn("OCR is out of scope", message)

    def test_one_textless_page_rejects_whole_pdf_naming_it(self):
        # Without the check, clause 3 would be stitched from pages 1 and 3 across the missing page 2.
        pages = [SYNTHETIC_REG[0], [], SYNTHETIC_REG[1], ["Document ID: FHPA-REG-0099", "5. Final rule."], []]
        message = self.failure(self.pdf(pages))
        self.assertIn("no extractable text on page(s) 2, 5 of 5", message)

    def test_repeated_body_lines_are_kept(self):
        # The same sentence ends a clause on every page, and an unnamed banner tops every page: both stay.
        banner, line = "Synthetic Rulebook Edition 1", "This duty applies to every branch."
        pages = [[banner, "Document ID: REP-1", "1. Keep a ledger.", line],
                 [banner, "2. Keep a journal.", line],
                 [banner, "3. Keep receipts.", line]]
        records = extract_clauses(self.pdf(pages))
        self.assertEqual([r["text"] for r in records],
                         [f"Keep a ledger. {line} {banner}", f"Keep a journal. {line} {banner}", f"Keep receipts. {line}"])
        self.assertEqual([r["pages"] for r in records], [[1, 2], [2, 3], [3]])

    def test_only_named_furniture_and_matching_page_numbers_are_dropped(self):
        banner = "Synthetic Rulebook Edition 1"
        pages = [[banner, "Document ID: FUR-1", "1. Retain files for", "Page 7 of 9", "Page 1 of 2"],
                 [banner, "five years.", "2. Destroy them after.", "Page 2"]]
        records = extract_clauses(self.pdf(pages), furniture=[banner])
        # "Page 7 of 9" names neither this page nor the page count, so it is body text and is kept.
        self.assertEqual(records[0]["text"], "Retain files for Page 7 of 9 five years.")
        self.assertEqual(records[0]["pages"], [1, 2])
        self.assertEqual(records[1]["text"], "Destroy them after.")

    def test_unnamed_document_id_header_stays_in_clause_text(self):
        clause = extract_clauses(self.pdf(SYNTHETIC_REG))[2]
        self.assertIn("at least Document ID: FHPA-REG-0099 30 days", clause["text"])
        self.assertEqual(clause["pages"], [1, 2])

    def test_document_id_line_inside_clause_is_kept_with_its_page(self):
        pages = [["Document ID: REG-EV-1", "1. The operator shall attach the evidence record labelled"],
                 ["Document ID: EVIDENCE-7", "to each filing.", "2. Filings are kept on site."]]
        records = extract_clauses(self.pdf(pages))
        self.assertEqual(records[0], {"document_id": "REG-EV-1", "clause_id": "1", "pages": [1, 2],
                                      "text": "The operator shall attach the evidence record labelled "
                                              "Document ID: EVIDENCE-7 to each filing."})
        self.assertEqual(records[1]["pages"], [2])

    def test_document_id_is_not_taken_from_clause_text(self):
        path = self.pdf([["1. Records carry a label such as", "Document ID: EVIDENCE-7", "on the cover."]])
        self.assertIn("no 'Document ID:' line before the first clause", self.failure(path))
        self.assertIn("Document ID: EVIDENCE-7", extract_clauses(path, "GIVEN-2")[0]["text"])

    def test_line_end_hyphen_is_kept_when_joining(self):
        pages = [["Document ID: HYP-1", "1. Apply a risk-", "based review to cross-", "Border transfers -",
                  "and log them."]]
        self.assertEqual(extract_clauses(self.pdf(pages))[0]["text"],
                         "Apply a risk-based review to cross-Border transfers - and log them.")

    def test_unreadable_file_fails_with_diagnostic(self):
        message = self.failure(self.pdf(b"this is not a PDF at all\n"))
        self.assertIn("not a readable PDF", message)
        self.assertIn("synthetic.pdf", message)

    def test_truncated_pdf_fails_with_diagnostic(self):
        self.assertIn("not a readable PDF", self.failure(self.pdf(make_pdf(SYNTHETIC_REG)[:60])))

    def test_missing_file_fails_with_diagnostic(self):
        self.assertIn("not a readable PDF", self.failure(self.folder / "absent.pdf"))

    def test_text_without_numbered_clauses_fails(self):
        message = self.failure(self.pdf([["Document ID: X-1", "Introduction only.", "7. Out of sequence."]]))
        self.assertIn("no numbered clauses", message)

    def test_missing_document_id_fails_unless_given(self):
        path = self.pdf([["1. A rule without a header."]])
        self.assertIn("no 'Document ID:' line", self.failure(path))
        self.assertEqual(extract_clauses(path, "GIVEN-1")[0]["document_id"], "GIVEN-1")

    def test_command_line_prints_records_and_reports_errors(self):
        good = subprocess.run([sys.executable, str(SCRIPT), str(self.pdf(SYNTHETIC_REG)),
                               "--furniture", FHPA_FURNITURE[0]], capture_output=True, text=True)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(json.loads(good.stdout), EXPECTED)
        bad = subprocess.run([sys.executable, str(SCRIPT), str(self.pdf([[]], "blank.pdf"))], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("no extractable text", bad.stderr)


if __name__ == "__main__":
    unittest.main()
