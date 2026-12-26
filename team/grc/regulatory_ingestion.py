"""Extract numbered clauses from a regulation PDF into structured records (SRS M08-02, first slice).

Local and deterministic: pypdf reads the text layer, nothing is sent anywhere and no model is used.
Each record holds the document ID, clause ID, clause text and every page the clause spans.
A PDF with any page lacking a text layer is rejected, so clauses are never stitched across missing text;
OCR, indexing and mapping are out of scope.
"""
import argparse
import json
import re
import sys
from pathlib import Path

from pypdf import PdfReader
from pypdf.errors import PdfReadError

DOCUMENT_ID = re.compile(r"^Document ID:\s*(\S+)$")
PAGE_NUMBER = re.compile(r"^Page (\d+)(?: of (\d+))?$")
# "1.", "2.3" or "4.2.1" followed by text. Only accepted when it continues the numbering (see follows).
CLAUSE = re.compile(r"^(\d+(?:\.\d+)*)\.?\s+(\S.*)$")


class IngestionError(ValueError):
    """The PDF cannot be ingested. The message says why."""


def page_lines(path):
    """Return the non-empty, whitespace-normalised text lines of each page."""
    try:
        reader = PdfReader(path)
        if reader.is_encrypted:
            raise IngestionError(f"{path}: PDF is encrypted; supply an unencrypted copy")
        pages = [page.extract_text() or "" for page in reader.pages]
    except (PdfReadError, OSError, ValueError, KeyError, TypeError) as error:
        if isinstance(error, IngestionError):
            raise
        raise IngestionError(f"{path}: not a readable PDF ({type(error).__name__}: {error})") from error
    if not pages:
        raise IngestionError(f"{path}: PDF has no pages")
    lines = [[" ".join(line.split()) for line in text.splitlines()] for text in pages]
    lines = [[line for line in page if line] for page in lines]
    blank = [str(number) for number, page in enumerate(lines, 1) if not page]
    if blank:
        raise IngestionError(f"{path}: no extractable text on page(s) {', '.join(blank)} of {len(pages)}; "
                             "it may be a scanned image, and OCR is out of scope")
    return lines


def is_page_number(line, page_number, page_count):
    """True for "Page N" or "Page N of M" where N is this page and M, if given, is the page count."""
    match = PAGE_NUMBER.match(line)
    return bool(match) and int(match.group(1)) == page_number and match.group(2) in (None, str(page_count))


def follows(previous, candidate):
    """True if clause number candidate can come straight after previous (next sibling, first child or a parent's sibling)."""
    if previous is None:
        return candidate in ((1,), (1, 1))
    if candidate == previous + (1,):
        return True
    return any(candidate == previous[:depth] + (previous[depth] + 1,) for depth in range(len(previous)))


def join(parts):
    """Join wrapped lines with spaces; a line ending in an attached hyphen joins the next line directly, hyphen kept."""
    text = ""
    for part in parts:
        if text.endswith("-") and not text[-2:-1].isspace():
            text += part
        else:
            text = f"{text} {part}" if text else part
    return text


def preamble(lines):
    """Return the lines of the first page that come before its first clause."""
    for index, line in enumerate(lines):
        match = CLAUSE.match(line)
        if match and follows(None, tuple(map(int, match.group(1).split(".")))):
            return lines[:index]
    return lines


def extract_clauses(path, document_id=None, furniture=()):
    """Return the clause records of the PDF at path, in document order.

    The document ID is the argument if given, otherwise the "Document ID:" line of the first-page preamble.
    Dropped lines: the preamble before the first clause, "Page N [of M]" lines that match their page, and
    lines exactly equal to an entry of furniture (headers and footers named by the caller, such as a
    repeated "Document ID:" header). Any other line is kept, even if it repeats on every page.
    """
    pages = page_lines(path)
    furniture = {" ".join(line.split()) for line in furniture}
    if document_id is None:
        found = [m.group(1) for m in map(DOCUMENT_ID.match, preamble(pages[0])) if m]
        if not found:
            raise IngestionError(f"{path}: no 'Document ID:' line before the first clause on page 1; "
                                 "pass document_id explicitly")
        document_id = found[0]
    clauses, number = [], None
    for page_number, lines in enumerate(pages, 1):
        for line in lines:
            if line in furniture or is_page_number(line, page_number, len(pages)):
                continue
            match = CLAUSE.match(line)
            candidate = tuple(map(int, match.group(1).split("."))) if match else None
            if candidate and follows(number, candidate):
                number = candidate
                clauses.append({"clause_id": match.group(1), "parts": [match.group(2)], "pages": [page_number]})
            elif clauses:
                clauses[-1]["parts"].append(line)
                if clauses[-1]["pages"][-1] != page_number:
                    clauses[-1]["pages"].append(page_number)
    if not clauses:
        raise IngestionError(f"{path}: text found but no numbered clauses starting at 1 or 1.1")
    return [{"document_id": document_id, "clause_id": c["clause_id"], "text": join(c["parts"]), "pages": c["pages"]}
            for c in clauses]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path, help="regulation PDF with a text layer")
    parser.add_argument("--document-id", help="override the 'Document ID:' line of the first-page preamble")
    parser.add_argument("--furniture", action="append", default=[], metavar="LINE",
                        help="exact header or footer line to drop (repeatable)")
    args = parser.parse_args()
    try:
        records = extract_clauses(args.pdf, args.document_id, args.furniture)
    except IngestionError as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(records, indent=2, sort_keys=True))
