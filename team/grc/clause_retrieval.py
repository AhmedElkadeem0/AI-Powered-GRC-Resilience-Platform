"""Rank reference-pack excerpts as review candidates for clauses extracted from a regulation PDF (SRS M08-02).

Local, deterministic and transparent: terms are lower-cased words with a fixed stop list and suffix rules,
and the score is the share of a clause's terms that also appear in an excerpt. The score only orders
candidates. It is not proof of equivalence, coverage or applicability. Every proposal stays
pending_human_review with no SRS relationship; a clause without an acceptable candidate is reported unmatched.
"""
import argparse
import hashlib
import json
import re
import sys
from fractions import Fraction
from pathlib import Path

from regulatory_ingestion import IngestionError, extract_clauses

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "grc/control_mapping_references.json"
PENDING = "pending_human_review"
INPUT_FIELDS = ("document_id", "clause_id", "text", "pages")
# A candidate shares at least MIN_SHARED terms and MIN_SCORE of the clause's terms; a strong one meets both STRONG_ limits.
MIN_SHARED, MIN_SCORE = 2, Fraction(1, 4)
STRONG_SHARED, STRONG_SCORE = 3, Fraction(1, 2)
LIMIT = 3
STOP_WORDS = frozenset("""a all also an and any appropriate are as at be by each ensure ensures ensuring for from has have
in including into is it its may measure measures must no not of on only or other per shall should such than that the
their then these this those to which who will with within""".split())
# Tried in order; the first that leaves a stem of at least four letters is removed. Then a trailing "e" is dropped.
SUFFIXES = ("ations", "ation", "ions", "ion", "ings", "ing", "ies", "ed", "s")
SCORE_NOTE = "The score ranks shared wording only. It is not proof of equivalence, coverage or applicability."


def stem(word):
    for suffix in SUFFIXES:
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            if suffix == "s" and word[-2] in "siu":
                continue
            word = word[:-len(suffix)] + ("y" if suffix == "ies" else "")
            break
    return word[:-1] if word.endswith("e") and len(word) > 4 else word


def terms(text):
    """Return {stem: first word that produced it}, in text order."""
    found = {}
    for word in re.findall(r"[a-z0-9]+", text.lower()):
        if word not in STOP_WORDS and (len(word) >= 3 or word.isdigit()):
            found.setdefault(stem(word), word)
    return found


def parse_pack(data, name):
    """Parse reference-pack bytes and check that it has excerpts, each listed once under a known framework."""
    pack = json.loads(data.decode("utf-8"))
    if not pack.get("excerpts"):
        raise ValueError(f"{name} has no excerpts to rank")
    keys = [(item["framework_id"], item["clause_id"]) for item in pack["excerpts"]]
    frameworks = {item["framework_id"] for item in pack["frameworks"]}
    if len(set(keys)) != len(keys) or not {framework for framework, _ in keys} <= frameworks:
        raise ValueError(f"{name} repeats a clause or names an unknown framework")
    return pack


def load_pack(path=PACK):
    return parse_pack(Path(path).read_bytes(), Path(path).name)


def positive_limit(value):
    """Return value if it is a positive integer (not a bool), else raise ValueError."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"candidate limit must be a positive integer; got {value!r}")
    return value


def candidate(excerpt, framework):
    """Describe an excerpt exactly as the pack gives it."""
    return {"framework_id": excerpt["framework_id"], "framework": framework["framework"],
            "clause_id": excerpt["clause_id"], "title": excerpt["title"], "excerpt": excerpt["text"],
            "lead_in": excerpt.get("lead_in"),
            "source_reference": {"framework": framework["framework"], "edition": framework["edition"],
                                 "section": excerpt["section"], "page": excerpt["page"], "pdf_page": excerpt["pdf_page"],
                                 "source_url": framework["source_url"], "source_sha256": framework.get("source_sha256")}}


def compare(clause_terms, excerpt):
    excerpt_terms = terms(excerpt["text"])
    shared = [stem_ for stem_ in clause_terms if stem_ in excerpt_terms]
    return excerpt_terms, shared, Fraction(len(shared), len(clause_terms) or 1)


def proposal(clause, clause_terms, excerpt, framework, rank, excerpt_terms, shared, score):
    words = lambda stems, source: [source[s] for s in stems]
    missing = [s for s in clause_terms if s not in excerpt_terms]
    extra = [s for s in excerpt_terms if s not in clause_terms]
    quantities = [clause_terms[s] for s in missing if clause_terms[s].isdigit()]
    strong = len(shared) >= STRONG_SHARED and score >= STRONG_SCORE
    gaps = []
    if missing:
        gaps.append(f"The scored excerpt does not mention these input terms: {', '.join(words(missing, clause_terms))}.")
    gaps += [f"The quantity or period '{q}' is not stated in the scored excerpt." for q in quantities]
    if extra:
        gaps.append(f"The scored excerpt also has terms the input does not mention: {', '.join(words(extra, excerpt_terms))}.")
    gaps.append("Whether the framework applies, and whether the clauses mean the same thing, needs human review.")
    return {"input": {key: clause[key] for key in ("document_id", "clause_id", "pages")},
            "candidate": candidate(excerpt, framework),
            "retrieval": {"rank": rank, "basis": "strong_textual_overlap" if strong else "partial_textual_overlap",
                          "score": f"{float(score):.4f}", "shared_count": len(shared), "input_term_count": len(clause_terms),
                          "shared_terms": words(shared, clause_terms)},
            "matched": f"{len(shared)} of {len(clause_terms)} input terms also appear in the scored excerpt: "
                       f"{', '.join(words(shared, clause_terms))}.",
            "missing_input_terms": words(missing, clause_terms), "candidate_only_terms": words(extra, excerpt_terms),
            "unstated_quantities": quantities, "gaps": gaps, "applicability_note": framework.get("applicability"),
            "score_note": SCORE_NOTE, "review_status": PENDING, "srs_relationship": None}


def retrieve(clauses, pack_path=PACK, limit=LIMIT):
    """Return a candidate report for ingestion records, in input order.

    Candidates are ordered by score, then shared-term count, then framework ID and clause ID, so ties do not
    depend on file order. At most limit candidates are kept per clause. The pack is read once, and the reported
    SHA-256 is of exactly those bytes.
    """
    positive_limit(limit)
    data = Path(pack_path).read_bytes()
    pack = parse_pack(data, Path(pack_path).name)
    frameworks = {item["framework_id"]: item for item in pack["frameworks"]}
    results = []
    for clause in clauses:
        if set(clause) != set(INPUT_FIELDS):
            raise ValueError(f"expected an ingestion record with {', '.join(INPUT_FIELDS)}; got {', '.join(sorted(clause))}")
        clause_terms = terms(clause["text"])
        scored = sorted(((compare(clause_terms, e), e) for e in pack["excerpts"]),
                        key=lambda item: (-item[0][2], -len(item[0][1]), item[1]["framework_id"], item[1]["clause_id"]))
        kept = [(c, e) for c, e in scored if len(c[1]) >= MIN_SHARED and c[2] >= MIN_SCORE][:limit]
        result = {"input": dict(clause), "status": "candidates" if kept else "unmatched",
                  "proposals": [proposal(clause, clause_terms, e, frameworks[e["framework_id"]], rank, *c)
                                for rank, (c, e) in enumerate(kept, 1)]}
        if not kept:
            (_, shared, score), excerpt = scored[0]
            result["reason"] = (f"Every excerpt in this pack falls below the candidate threshold: at least {MIN_SHARED} "
                                f"shared terms and {MIN_SCORE} of this clause's {len(clause_terms)} terms.")
            result["closest"] = {"framework_id": excerpt["framework_id"], "clause_id": excerpt["clause_id"],
                                 "score": f"{float(score):.4f}", "shared_terms": [clause_terms[s] for s in shared]
                                 } if shared else None
        results.append(result)
    return {"pack": {"path": str(Path(pack_path).relative_to(ROOT)) if Path(pack_path).is_relative_to(ROOT) else str(pack_path),
                     "pack_version": pack.get("pack_version"),
                     "sha256": hashlib.sha256(data).hexdigest()},
            "method": {"min_shared_terms": MIN_SHARED, "min_score": str(MIN_SCORE), "strong_shared_terms": STRONG_SHARED,
                       "strong_score": str(STRONG_SCORE), "limit": limit, "scored_text": "excerpt text only"},
            "score_note": SCORE_NOTE, "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path, help="regulation PDF with a text layer")
    parser.add_argument("--document-id", help="override the 'Document ID:' line of the first-page preamble")
    parser.add_argument("--furniture", action="append", default=[], metavar="LINE",
                        help="exact header or footer line to drop (repeatable)")
    parser.add_argument("--pack", type=Path, default=PACK, help="reference pack JSON")
    parser.add_argument("--limit", type=int, default=LIMIT, help="candidates kept per clause (positive integer)")
    args = parser.parse_args()
    try:
        positive_limit(args.limit)
        report = retrieve(extract_clauses(args.pdf, args.document_id, args.furniture), args.pack, args.limit)
    except (IngestionError, ValueError, KeyError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(report, indent=2, sort_keys=True))
