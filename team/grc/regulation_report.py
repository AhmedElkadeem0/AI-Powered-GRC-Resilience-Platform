"""Turn unseen regulation PDFs into one cited review report (SRS M08-02, M09-03 gaps, Handout conflict example).

Pipeline: regulatory_ingestion extracts numbered obligations with page citations, clause_retrieval ranks
reference-pack candidates for each, and this module adds the explicit gaps, the reference coverage against the
SRS M08-01 framework list and any hand-authored conflicts. Local and deterministic; no model or API is called.

Candidates stay proposals: pending_human_review with no SRS relationship. A conflict is only ever read from a
hand-authored fixture whose quotes must appear in the extracted text; nothing is inferred from shared wording,
and every conflict is routed to a person with no resolution.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from clause_retrieval import LIMIT, PACK, PENDING, SCORE_NOTE, positive_limit, retrieve
from regulatory_ingestion import IngestionError, extract_clauses
from synthetic_pdf import make_pdf

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = ROOT / "grc/required_frameworks.json"
DEMO_REGULATIONS = ROOT / "grc/fixtures/synthetic-regulations.json"
DEMO_CONFLICTS = ROOT / "grc/fixtures/regulation-conflicts.json"
REVIEW = "requires_human_review"
CONFLICT_FIELDS = ("conflict_id", "title", "obligations", "scope_assumption", "incompatibility",
                   "exemptions_checked", "options_for_reviewer", "outcome")
QUOTE_FIELDS = ("document_id", "clause_id", "quoted_text")
NOTICE = ("Synthetic review aid. Every candidate is a proposal ranked by shared wording; none is an equivalence, "
          "coverage or applicability decision, and none has been reviewed.")
OPEN_ITEMS = (
    "Real-time RAG indexing: retrieval runs over a fixed local reference pack; nothing is indexed into a live store.",
    "Operational mapping: no candidate is mapped to an organizational control, given an M09-01 relationship type "
    "or written to the mapping review register.",
    "Explainable rationale (M09-02): candidates show shared terms and gaps only; a substantive legal or technical "
    "rationale still has to be written and reviewed by a person.",
    "Conflict detection: conflicts come from a hand-authored fixture; there is no automatic conflict detector.",
)


class ReportError(ValueError):
    """The inputs cannot produce a report. The message says why."""


def normalise(text):
    return " ".join(text.split())


def cite(record):
    pages = record["pages"]
    span = f"page {pages[0]}" if len(pages) == 1 else f"pages {pages[0]}-{pages[-1]}"
    return f"{record['document_id']} clause {record['clause_id']}, {span}"


def cite_reference(candidate):
    source = candidate["source_reference"]
    return (f"{source['framework']} {candidate['clause_id']}, {source['section']}, page {source['page']} "
            f"(PDF page {source['pdf_page']})")


def ingest(paths, furniture=()):
    """Return (documents, clauses). A PDF that cannot be ingested is listed as unsupported, with the reason."""
    documents, clauses = [], []
    for path in paths:
        path = Path(path)
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            digest = None
        try:
            records = extract_clauses(path, furniture=furniture)
        except IngestionError as error:
            documents.append({"file_name": path.name, "sha256": digest, "status": "unsupported",
                              "reason": str(error).removeprefix(f"{path}: ")})
            continue
        document_id = records[0]["document_id"]
        if any(d.get("document_id") == document_id for d in documents):
            raise ReportError(f"{path.name}: document ID {document_id} was already supplied by another PDF")
        documents.append({"file_name": path.name, "sha256": digest, "status": "ingested",
                          "document_id": document_id, "obligation_count": len(records)})
        clauses += records
    return documents, clauses


def load_conflicts(path, clauses):
    """Check a hand-authored conflict file against the extracted obligations and return the routed conflicts."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    by_key = {(c["document_id"], c["clause_id"]): c for c in clauses}
    routed = []
    for conflict in data["conflicts"]:
        name = conflict.get("conflict_id", "?")
        if set(conflict) != set(CONFLICT_FIELDS):
            raise ReportError(f"{name}: expected fields {', '.join(CONFLICT_FIELDS)}")
        if conflict["outcome"] != REVIEW:
            raise ReportError(f"{name}: outcome must be {REVIEW}; a conflict is never resolved here")
        quotes = conflict["obligations"]
        keys = [(q.get("document_id"), q.get("clause_id")) for q in quotes]
        if len(quotes) < 2 or len(set(keys)) != len(keys):
            raise ReportError(f"{name}: a conflict needs at least two different obligations")
        sides = []
        for quote, key in zip(quotes, keys):
            if set(quote) != set(QUOTE_FIELDS):
                raise ReportError(f"{name}: each obligation needs {', '.join(QUOTE_FIELDS)}")
            clause = by_key.get(key)
            if clause is None:
                raise ReportError(f"{name}: {key[0]} clause {key[1]} is not among the extracted obligations")
            # An empty quote is a substring of every clause, so it would cite nothing.
            if not isinstance(quote["quoted_text"], str) or not normalise(quote["quoted_text"]):
                raise ReportError(f"{name}: the quote for {cite(clause)} must be non-empty text")
            if normalise(quote["quoted_text"]) not in normalise(clause["text"]):
                raise ReportError(f"{name}: the quote for {cite(clause)} does not appear in the extracted text")
            sides.append({"citation": cite(clause), "document_id": key[0], "clause_id": key[1],
                          "pages": clause["pages"], "quoted_text": quote["quoted_text"], "clause_text": clause["text"]})
        routed.append({"conflict_id": name, "title": conflict["title"], "obligations": sides,
                       "scope_assumption": conflict["scope_assumption"],
                       "incompatibility": conflict["incompatibility"],
                       "exemptions_checked": conflict["exemptions_checked"],
                       "options_for_reviewer": conflict["options_for_reviewer"],
                       "detected_by": "hand_authored_fixture", "outcome": REVIEW, "review_status": PENDING,
                       "resolution": None})
    return routed


def coverage(pack_path, required_path=REQUIRED):
    """Compare the reference pack with the SRS M08-01 framework list."""
    pack = json.loads(Path(pack_path).read_text(encoding="utf-8"))
    counts = {f["framework_id"]: 0 for f in pack["frameworks"]}
    for excerpt in pack["excerpts"]:
        counts[excerpt["framework_id"]] += 1
    rows = []
    for item in json.loads(Path(required_path).read_text(encoding="utf-8"))["frameworks"]:
        count = counts.get(item["pack_framework_id"], 0)
        rows.append({"framework": item["framework"], "pack_framework_id": item["pack_framework_id"],
                     "excerpts": count, "status": "partial_excerpts" if count else "missing_reference",
                     "note": item["note"]})
    return rows


def coverage_item(references):
    held = [r for r in references if r["excerpts"]]
    return (f"Full framework coverage: the pack holds {sum(r['excerpts'] for r in held)} excerpts from {len(held)} of "
            f"the {len(references)} SRS M08-01 frameworks, selected for one control rather than full baselines.")


def build_report(paths, conflicts_path=None, pack_path=PACK, limit=LIMIT, furniture=(), required_path=REQUIRED):
    documents, clauses = ingest(paths, furniture)
    retrieved = retrieve(clauses, pack_path, limit)
    obligations = []
    for result in retrieved["results"]:
        clause = result["input"]
        entry = {"citation": cite(clause), "document_id": clause["document_id"], "clause_id": clause["clause_id"],
                 "pages": clause["pages"], "text": clause["text"],
                 "status": "candidates" if result["proposals"] else "no_sufficient_match",
                 "candidates": [dict(p, reference_citation=cite_reference(p["candidate"])) for p in result["proposals"]]}
        if not result["proposals"]:
            entry["reason"], entry["closest"] = result["reason"], result["closest"]
        obligations.append(entry)
    conflicts = load_conflicts(conflicts_path, clauses) if conflicts_path else []
    unmatched = [o["citation"] for o in obligations if o["status"] == "no_sufficient_match"]
    references = coverage(pack_path, required_path)
    return {"report": "grc-regulation-review", "version": 1, "notice": NOTICE, "score_note": SCORE_NOTE,
            "documents": documents, "pack": retrieved["pack"], "method": retrieved["method"],
            "obligations": obligations,
            "gaps": {"no_sufficient_match": unmatched, "reference_coverage": references},
            "conflicts": conflicts,
            "summary": {"documents_ingested": sum(d["status"] == "ingested" for d in documents),
                        "documents_unsupported": sum(d["status"] == "unsupported" for d in documents),
                        "obligations": len(obligations),
                        "obligations_with_candidates": len(obligations) - len(unmatched),
                        "obligations_without_sufficient_match": len(unmatched),
                        "candidates": sum(len(o["candidates"]) for o in obligations),
                        "required_frameworks_missing": sum(r["status"] == "missing_reference" for r in references),
                        "conflicts_routed_to_review": len(conflicts)},
            "open_items": [OPEN_ITEMS[0], coverage_item(references), *OPEN_ITEMS[1:]]}


def markdown(report):
    out = ["# Regulation review report", "", f"> {report['notice']}", "", "## Summary", ""]
    out += [f"- {key.replace('_', ' ').capitalize()}: {value}" for key, value in report["summary"].items()]
    pack, method = report["pack"], report["method"]
    out += ["", f"Reference pack: `{pack['path']}` version {pack['pack_version']}, SHA-256 `{pack['sha256']}`.",
            f"Candidate threshold: at least {method['min_shared_terms']} shared terms and {method['min_score']} of the "
            f"obligation's terms; at most {method['limit']} candidates per obligation.", "", "## Documents", ""]
    for d in report["documents"]:
        if d["status"] == "ingested":
            out.append(f"- `{d['file_name']}`: {d['document_id']}, {d['obligation_count']} obligations, "
                       f"SHA-256 `{d['sha256']}`")
        else:
            out.append(f"- `{d['file_name']}`: **unsupported**. {d['reason']}")
    out += ["", "## Obligations and ranked candidates", "", f"_{report['score_note']}_"]
    for o in report["obligations"]:
        out += ["", f"### {o['citation']}", "", f"> {o['text']}", ""]
        if not o["candidates"]:
            out.append(f"**No sufficient match.** {o['reason']}")
            if o["closest"]:
                out.append(f"Closest excerpt, below threshold: {o['closest']['framework_id']} {o['closest']['clause_id']} "
                           f"(score {o['closest']['score']}, shared: {', '.join(o['closest']['shared_terms'])}).")
            continue
        for p in o["candidates"]:
            r = p["retrieval"]
            out += [f"{r['rank']}. **{p['reference_citation']}**: {p['candidate']['title']}",
                    f"   - Excerpt: \"{p['candidate']['excerpt']}\"",
                    f"   - Overlap: {r['basis']}, score {r['score']}. {p['matched']}"]
            out += [f"   - Gap: {gap}" for gap in p["gaps"]]
            out.append(f"   - Status: {p['review_status']}; SRS relationship: none assigned")
    out += ["", "## Gaps", "", "Obligations with no sufficient match in the pack:", ""]
    out += [f"- {citation}" for citation in report["gaps"]["no_sufficient_match"]] or ["- none"]
    out += ["", "Reference coverage against SRS M08-01:", "", "| Framework | Pack excerpts | Status | Note |",
            "| --- | --- | --- | --- |"]
    out += [f"| {r['framework']} | {r['excerpts']} | {r['status']} | {r['note'] or ''} |"
            for r in report["gaps"]["reference_coverage"]]
    out += ["", "## Conflicts routed to human review", ""]
    if not report["conflicts"]:
        out.append("None supplied. Conflicts are only read from a hand-authored file.")
    for c in report["conflicts"]:
        out += [f"### {c['conflict_id']}: {c['title']}", "", f"Outcome: **{c['outcome']}** "
                f"({c['review_status']}, detected by {c['detected_by']}, no resolution recorded).", ""]
        out += [f"- {side['citation']}: \"{side['quoted_text']}\"" for side in c["obligations"]]
        out += ["", f"Scope assumption: {c['scope_assumption']}", "", f"Why they conflict: {c['incompatibility']}", "",
                f"Exemptions checked: {c['exemptions_checked']}", "", "Options for the reviewer (none chosen):", ""]
        out += [f"- {option}" for option in c["options_for_reviewer"]]
        out.append("")
    out += ["## Open items", ""] + [f"- {item}" for item in report["open_items"]]
    return "\n".join(out) + "\n"


def demo_paths(folder):
    """Write the synthetic regulation PDFs into folder and return their paths."""
    spec = json.loads(DEMO_REGULATIONS.read_text(encoding="utf-8"))
    paths = []
    for document in spec["documents"]:
        path = Path(folder) / document["file_name"]
        path.write_bytes(make_pdf(document["pages"]))
        paths.append(path)
    return paths


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("pdf", nargs="*", type=Path, help="regulation PDFs with a text layer")
    parser.add_argument("--demo", action="store_true",
                        help="write the synthetic regulation PDFs to a temporary folder and use the demo conflict file")
    parser.add_argument("--conflicts", type=Path, help="hand-authored conflict file to check and route to review")
    parser.add_argument("--pack", type=Path, default=PACK, help="reference pack JSON")
    parser.add_argument("--limit", type=int, default=LIMIT, help="candidates kept per obligation (positive integer)")
    parser.add_argument("--furniture", action="append", default=[], metavar="LINE",
                        help="exact header or footer line to drop (repeatable)")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    if args.demo == bool(args.pdf):
        parser.error("give one or more PDFs, or --demo")
    try:
        positive_limit(args.limit)
        with TemporaryDirectory() as folder:
            paths = demo_paths(folder) if args.demo else args.pdf
            conflicts = args.conflicts or (DEMO_CONFLICTS if args.demo else None)
            report = build_report(paths, conflicts, args.pack, args.limit, args.furniture)
    except (ReportError, ValueError, KeyError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(markdown(report) if args.format == "markdown" else json.dumps(report, indent=2, sort_keys=True), end="")
    if args.format == "json":
        print()
    return 1 if report["summary"]["documents_unsupported"] else 0


if __name__ == "__main__":
    sys.exit(main())
