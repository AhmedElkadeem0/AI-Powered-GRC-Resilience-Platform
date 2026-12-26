# PurpleLedger GRC standalone report (draft)

Draft of 25 December 2026, for team review. It covers the standalone CNC 419 GRC work that can be reproduced from this repository. **Every input and result here is synthetic.** The regulators in the regulation demo are fictional, the BIA and optimizer figures are invented, and nothing here supports a real compliance, risk or recovery decision. Nothing reads the Risk Register or an operational database, calls a model or project API, or approves any risk, exception or mapping.

Acceptance criteria come from the Enterprise SRS (modules M08 to M12) and the CNC 419 Capstone Handout.

## 1. Reproduce

### With Docker (recommended)

Needs Docker Engine with Compose v2. Run from the repository root:

```bash
bash grc/docker/smoke.sh
```

The script builds the image with no cache, checks that it holds no Risk Register, database or credential file, and runs four services. Each service runs with no network, a read-only file system, no Linux capabilities and a non-root user:

| Service | Command | Expected |
| --- | --- | --- |
| `regulation-report` | `docker compose -f grc/docker/compose.yaml run --rm regulation-report` | Byte-identical to `grc/fixtures/regulation-report.expected.md` |
| `bia-demo` | `docker compose -f grc/docker/compose.yaml run --rm bia-demo` | Recovery time passes at the boundary (30 = MTD 30); recovery point fails (15 > RPO 5) |
| `optimizer-demo` | `docker compose -f grc/docker/compose.yaml run --rm optimizer-demo` | Selects SG-B and SG-C: cost 10 of budget 10, reduction 10 |
| `grc-tests` | `docker compose -f grc/docker/compose.yaml run --rm grc-tests` | 92 tests across five files, all OK |

The build context is limited by `grc/docker/Dockerfile.dockerignore` to the files the image copies. The base image is pinned by digest and `pypdf` by version. Image IDs differ between builds because of build timestamps; the outputs above do not.

### Without Docker

Python 3.11 or later and `pypdf==7.3.0`:

```bash
python3 grc/regulation_report.py --demo --format markdown
python3 grc/bia_validator.py --demo
python3 grc/safeguard_optimizer.py --demo
python3 tests/test_regulation_report.py
```

### Evidence

- [Clean Docker smoke test, 25 December 2026](demos/evidence/2026-12-25-grc-docker-smoke.txt), run on commit 4c584b9 with the packaging files uncommitted.
- [Expected regulation report](../grc/fixtures/regulation-report.expected.md), checked by `tests/test_regulation_report.py` and by the smoke test.

## 2. Regulation review report (SRS M08-02, M09-03; Handout conflict example)

**Scope: offline PDF extraction and cited candidate retrieval, with a hand-authored conflict routed to human review.**

`grc/regulation_report.py` builds two synthetic PDFs from `grc/fixtures/synthetic-regulations.json`: NPDA-CIRC-2026-07, a fictional payments circular with five clauses over two pages, and DPC-RULE-2026-03, a fictional privacy rule with two clauses. Neither text appears in the reference pack. The merged extractor (`grc/regulatory_ingestion.py`) reads the PDF text layer and splits it into numbered obligations with page citations. The merged retriever (`grc/clause_retrieval.py`) ranks excerpts from the local reference pack by shared terms.

| Result | Value |
| --- | --- |
| Obligations extracted | 7, one spanning pages 1–2 |
| Obligations with ranked candidates | 5 (10 candidates in total) |
| Obligations with no sufficient match | 2: NPDA clause 4 (change of registered office) and DPC clause 1 (erasure on request) |
| SRS M08-01 frameworks with no reference text | 5 of 7: ISO/IEC 27001, ISO/IEC 42001, PCI-DSS, NIST SP 800-30, Egypt PDPL |
| Conflicts routed to human review | 1, hand-authored |

How to read the candidates:

- Each candidate cites its framework, clause, section, printed page, PDF page and source URL, and lists the shared terms, the terms each side lacks and any quantity the candidate does not state.
- The score ranks shared wording only. It is never treated as equivalence, coverage or applicability. Every candidate stays `pending_human_review` with no SRS relationship type.
- DPC clause 2 scores 1.0 against GDPR Art. 25(2) and is still only a proposal.
- NPDA clause 3, the 365-day audit retention rule, overlaps AU-3 only on "audit records". The report flags 365 as a period AU-3 does not state.
- DPC clause 1 has no candidate. The closest excerpt, GDPR Art. 25(2), shares three terms and falls below the threshold, so the report lists it as a gap rather than forcing a match.

### Flagged conflict: CONFLICT-SYN-001

The conflict is **hand-authored and routed to human review**. No code detected it, and the report records no resolution.

- NPDA-CIRC-2026-07 clause 3, pages 1–2: retain audit records, including merchant user identifiers, for no less than 365 days.
- DPC-RULE-2026-03 clause 1, page 1: erase a data subject's personal data, including identifiers held in logs and audit records, within 30 days of a verified request.

For an event on day 0 and an erasure request on day 10, DPC requires erasure by day 40 and NPDA requires retention until day 365. Neither clause states an exemption or an order of precedence. The report shows both citations and quotes, the scope assumption, and three options for the reviewer without choosing one. The pair follows the Handout's retention-versus-deletion example. It uses two synthetic regulators because the pack has no authorized PDPL text and no GDPR Article 17 excerpt.

The report checks that each quote is non-empty text found in the extracted clause, and that the outcome is `requires_human_review`. Without the hand-authored file the report lists no conflict, even though the two clauses share wording.

## 3. BIA validator (SRS M12-01)

`grc/bia_validator.py` checks two independent constraints with exact decimal arithmetic: **RTO + WRT ≤ MTD** and **modelled data loss ≤ RPO**.

The demo, `synthetic-payment-api-demo`, has RTO 20, WRT 10, MTD 30, RPO 5 and data loss 15, all in minutes.

- Recovery time **passes** at the boundary: 20 + 10 = 30, within MTD 30, with 0 minutes to spare.
- Recovery point **fails**: 15 exceeds RPO 5 by 10 minutes.
- Overall result: failed, on the recovery point.

The 23 tests cover:
- equality at each boundary passes, and one minute over fails;
- each constraint failing alone, both failing, and the two constraints being independent;
- fractional and high-precision minutes;
- zero values;
- invalid input, with every problem reported;
- exit codes.

The validator is not wired to the API-01 inventory. Real RTO and WRT values await the business review.

## 4. Safeguard optimizer (SRS M11-02)

`grc/safeguard_optimizer.py` picks the set of safeguards with the highest total estimated risk reduction whose cost stays within a **hard budget cap**. The search is an exact dynamic programme over cost.

**Assumption:** the synthetic reductions are additive. A set's reduction is the sum of its members' estimates, with no overlap, dependency or diminishing return between safeguards.

The demo has a budget of 10 and three safeguards: SG-A (cost 6, reduction 7), SG-B (5, 5) and SG-C (5, 5).
- The optimizer selects **SG-B and SG-C**: cost 10, reduction 10, nothing left over.
- Taking the single highest-value safeguard first, SG-A, would leave 4 and yield only 7.

The 18 tests cover:
- the exact-budget boundary;
- unaffordable safeguards, which are listed and never selected;
- the stated tie-breaks;
- agreement with brute-force search on small synthetic sets;
- input validation.

The output states the assumption and that the optimizer does not read or change the Risk Register, and does not accept or close any risk.

## 5. Acceptance status

| SRS item | Status in this draft |
| --- | --- |
| M08-02 unseen PDF to cited obligations, reproducible cited retrieval, unsupported documents reported | Demonstrated offline |
| M08-01 core knowledge base | Partial: 9 excerpts from NIST SP 800-53 and GDPR; 5 frameworks missing |
| M09-03 obligations without a match | Demonstrated; compliance drift is open |
| Handout: one flagged framework conflict | Demonstrated: hand-authored, routed to human review |
| M12-01 BIA, RTO + WRT ≤ MTD and the RPO check | Demonstrated with synthetic inputs |
| M11-02 budget optimizer | Demonstrated with synthetic inputs |
| M09-02 explainable rationale | Partial: CTRL-001 pilot with checked citations and the mapping review register; regulation candidates have no rationale yet |
| M10-03/04 dynamic risk updates | Implemented on main for a synthetic risk; not part of this package because it reads the Risk Register SQL |
| M01-01/02/04/05 contracts | Partial: API-01 to API-04 schemas and local receivers on main; owner and resilience fields missing |
| M01-06, M08-03, M08-04, M09-01, M09-04, M10-01, M10-02, M11-01, M11-03, M12-02, M12-03, M12-04 | No verified implementation yet |

## 6. Open items

- **Automatic conflict detection.** Conflicts are hand-authored by design; there is no detector.
- **Live RAG indexing.** Retrieval runs over a fixed local reference pack. There is no upload path and nothing is indexed into a live store.
- **Operational mapping.** No candidate is mapped to an organizational control, given an M09-01 relationship type or written to the mapping review register.
- Full framework coverage, which needs authorized ISO, PCI DSS, NIST SP 800-30 and PDPL texts.
- The rest of the mandatory backlog listed in section 5.

## 7. Submission deliverables

| Deliverable | State |
| --- | --- |
| Docker/Compose | GRC-only image and Compose file in `grc/docker/`, clean smoke test passed. A repository-wide Compose file and README entry need agreement with Blue. |
| GRC report | This draft |
| Narrated demo | Not started. Suggested script: the `smoke.sh` run, then the regulation report's gaps and CONFLICT-SYN-001, the BIA boundary and the optimizer selection. |
