# GRC regulation review report (stage 1)

This stage turns previously unseen regulation PDFs into one cited review report. It reuses the merged extractor ([`grc/regulatory_ingestion.py`](../grc/regulatory_ingestion.py)) and retriever ([`grc/clause_retrieval.py`](../grc/clause_retrieval.py)), and adds [`grc/regulation_report.py`](../grc/regulation_report.py). **Every input is synthetic.** The two regulators are fictional, and no candidate, gap or conflict in the report is a compliance decision.

Nothing here calls a model or an API, opens the Risk Register or an operational database, or writes to the mapping review register.

## Run it

Python 3.11 or later with the packages in [`grc/requirements.txt`](../grc/requirements.txt) (only `pypdf` is used here).

```bash
python3 grc/regulation_report.py --demo --format markdown
```

`--demo` writes the two synthetic PDFs described in [`grc/fixtures/synthetic-regulations.json`](../grc/fixtures/synthetic-regulations.json) into a temporary folder, ingests them and checks the hand-authored [conflict file](../grc/fixtures/regulation-conflicts.json). The output must equal [`grc/fixtures/regulation-report.expected.md`](../grc/fixtures/regulation-report.expected.md) byte for byte, which `tests/test_regulation_report.py` checks. Leave out `--format markdown` for the JSON report.

To run it on other PDFs:

```bash
python3 grc/regulation_report.py path/to/a.pdf path/to/b.pdf --conflicts path/to/conflicts.json
```

Exit codes: 0 report produced; 1 report produced but at least one PDF was unsupported (listed in the report with the reason); 2 invalid input, such as a conflict file that misquotes a clause.

## What the report holds

- **Obligations** with their citation: document ID, clause number and the page or pages the clause spans.
- **Ranked candidates** from the reference pack, each with its framework, clause, section, printed page, PDF page and source URL, the shared terms, the unmet terms and any unstated quantity. Every candidate is `pending_human_review` with `srs_relationship = null`. A score of 1.0 (synthetic DPC clause 2 against GDPR Art. 25(2)) is still only a proposal.
- **Gaps**: obligations with no sufficient match (here NPDA clause 4 and DPC clause 1), and the reference coverage against the seven SRS M08-01 frameworks. Five have no excerpt in the pack.
- **Conflicts** read only from a hand-authored file. Each side's quote must appear in the extracted text, the outcome must be `requires_human_review`, and the report records no resolution. Without the file the report lists no conflict, even though NPDA clause 3 and DPC clause 1 share wording.
- **Unsupported documents**, such as a PDF with a page that has no text layer, with the extractor's reason.
- **Open items** that this stage does not cover.

## The flagged conflict

`CONFLICT-SYN-001` sets NPDA-CIRC-2026-07 clause 3 (keep audit records with merchant user identifiers for at least 365 days) against DPC-RULE-2026-03 clause 1 (erase a data subject's identifiers in logs and audit records within 30 days of a verified request). It is the Handout's retention-versus-deletion example, built from two synthetic regulators because the pack has no authorized PDPL text and no GDPR Article 17 excerpt. A person wrote the analysis, and the reviewer options are listed without choosing one.

## Acceptance status for this stage

| Criterion | Status |
| --- | --- |
| M08-02: unseen PDF to structured obligations with page citations | Demonstrated locally |
| M08-02: cited candidates retrieved reproducibly | Demonstrated against a fixed local pack |
| M08-02: unsupported documents reported | Demonstrated (textless page) |
| M08-02: immediate indexing into a RAG store, user upload | Open |
| M08-01: missing reference coverage identified | Demonstrated; coverage itself is 2 of 7 frameworks, 9 excerpts |
| M09-03: obligations with no sufficient match | Demonstrated |
| Handout: one flagged conflict with both citations, routed to review | Demonstrated with a hand-authored fixture |
| M09-02: substantive rationale for every proposed mapping | Open: candidates show shared terms and gaps only |
| M09-01: relationship types, many-to-many mapping | Open |

## Still open

- Real-time RAG indexing and an upload path.
- Full framework coverage: ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, NIST SP 800-30 and Egypt PDPL have no authorized text in the pack.
- Operational mapping to organizational controls, M09-01 relationship types and the mapping review register.
- Automatic conflict detection. Conflicts are hand-authored by design in this stage.
