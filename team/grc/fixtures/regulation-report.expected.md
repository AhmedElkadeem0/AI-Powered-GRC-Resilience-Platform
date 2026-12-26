# Regulation review report

> Synthetic review aid. Every candidate is a proposal ranked by shared wording; none is an equivalence, coverage or applicability decision, and none has been reviewed.

## Summary

- Documents ingested: 2
- Documents unsupported: 0
- Obligations: 7
- Obligations with candidates: 5
- Obligations without sufficient match: 2
- Candidates: 10
- Required frameworks missing: 5
- Conflicts routed to review: 1

Reference pack: `grc/control_mapping_references.json` version 1, SHA-256 `a6a33ead58183afb4e9aa295a698ef6cf4a731ffde6ee0048268bb3e539cefc6`.
Candidate threshold: at least 2 shared terms and 1/4 of the obligation's terms; at most 3 candidates per obligation.

## Documents

- `npda-circ-2026-07.pdf`: NPDA-CIRC-2026-07, 5 obligations, SHA-256 `833cc4149d1feb6235ccb76cba7cd65aecbddc89c523596bd93d5c574ff62f73`
- `dpc-rule-2026-03.pdf`: DPC-RULE-2026-03, 2 obligations, SHA-256 `0255d9f17c3e04814267bbcc11b54d009960b2990cf8864a422ae568dc45eced`

## Obligations and ranked candidates

_The score ranks shared wording only. It is not proof of equivalence, coverage or applicability._

### NPDA-CIRC-2026-07 clause 1, page 1

> A licensed payment institution shall uniquely identify and authenticate merchant users or processes acting on behalf of merchant users before it releases any merchant report.

1. **NIST SP 800-53 IA-8, Chapter Three, Identification and Authentication, page 143 (PDF page 170)**: Identification and Authentication (Non-organizational Users)
   - Excerpt: "Uniquely identify and authenticate non-organizational users or processes acting on behalf of non-organizational users."
   - Overlap: strong_textual_overlap, score 0.5000. 7 of 14 input terms also appear in the scored excerpt: uniquely, identify, authenticate, users, processes, acting, behalf.
   - Gap: The scored excerpt does not mention these input terms: licensed, payment, institution, merchant, before, releases, report.
   - Gap: The scored excerpt also has terms the input does not mention: non, organizational.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned
2. **NIST SP 800-53 AC-6, Chapter Three, Access Control, page 36 (PDF page 63)**: Least Privilege
   - Excerpt: "Employ the principle of least privilege, allowing only authorized accesses for users (or processes acting on behalf of users) that are necessary to accomplish assigned organizational tasks."
   - Overlap: partial_textual_overlap, score 0.2857. 4 of 14 input terms also appear in the scored excerpt: users, processes, acting, behalf.
   - Gap: The scored excerpt does not mention these input terms: licensed, payment, institution, uniquely, identify, authenticate, merchant, before, releases, report.
   - Gap: The scored excerpt also has terms the input does not mention: employ, principle, least, privilege, allowing, authorized, accesses, necessary, accomplish, assigned, organizational, tasks.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned

### NPDA-CIRC-2026-07 clause 2, page 1

> Audit records for merchant report access shall establish what type of event occurred, when the event occurred, where the event occurred, the source of the event, the outcome of the event and the identity of any individuals associated with the event.

1. **NIST SP 800-53 AU-3, Chapter Three, Audit and Accountability, page 67 (PDF page 94)**: Content of Audit Records
   - Excerpt: "Ensure that audit records contain information that establishes the following: a. What type of event occurred; b. When the event occurred; c. Where the event occurred; d. Source of the event; e. Outcome of the event; and f. Identity of any individuals, subjects, or objects/entities associated with the event."
   - Overlap: strong_textual_overlap, score 0.8235. 14 of 17 input terms also appear in the scored excerpt: audit, records, establish, what, type, event, occurred, when, where, source, outcome, identity, individuals, associated.
   - Gap: The scored excerpt does not mention these input terms: merchant, report, access.
   - Gap: The scored excerpt also has terms the input does not mention: contain, information, following, subjects, objects, entities.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned

### NPDA-CIRC-2026-07 clause 3, pages 1-2

> The institution shall retain those audit records, including the merchant user identifiers they contain, for no less than 365 days from the date of each event.

1. **NIST SP 800-53 AU-3, Chapter Three, Audit and Accountability, page 67 (PDF page 94)**: Content of Audit Records
   - Excerpt: "Ensure that audit records contain information that establishes the following: a. What type of event occurred; b. When the event occurred; c. Where the event occurred; d. Source of the event; e. Outcome of the event; and f. Identity of any individuals, subjects, or objects/entities associated with the event."
   - Overlap: partial_textual_overlap, score 0.2857. 4 of 14 input terms also appear in the scored excerpt: audit, records, contain, event.
   - Gap: The scored excerpt does not mention these input terms: institution, retain, merchant, user, identifiers, they, less, 365, days, date.
   - Gap: The quantity or period '365' is not stated in the scored excerpt.
   - Gap: The scored excerpt also has terms the input does not mention: information, establishes, following, what, type, occurred, when, where, source, outcome, identity, individuals, subjects, objects, entities, associated.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned

### NPDA-CIRC-2026-07 clause 4, page 2

> The institution shall notify the Authority in writing of any change to its registered office address within 10 working days.

**No sufficient match.** Every excerpt in this pack falls below the candidate threshold: at least 2 shared terms and 1/4 of this clause's 11 terms.

### NPDA-CIRC-2026-07 clause 5, page 2

> The institution shall protect the confidentiality, integrity and availability of backup information for settlement systems.

1. **NIST SP 800-53 CP-9(d), Chapter Three, Contingency Planning, page 126 (PDF page 153)**: System Backup
   - Excerpt: "Protect the confidentiality, integrity, and availability of backup information."
   - Overlap: strong_textual_overlap, score 0.6667. 6 of 9 input terms also appear in the scored excerpt: protect, confidentiality, integrity, availability, backup, information.
   - Gap: The scored excerpt does not mention these input terms: institution, settlement, systems.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned
2. **GDPR Art. 32(1)(b), Chapter IV, Section 2, page L 119/52 (PDF page 52)**: Security of processing
   - Excerpt: "the ability to ensure the ongoing confidentiality, integrity, availability and resilience of processing systems and services;"
   - Overlap: partial_textual_overlap, score 0.4444. 4 of 9 input terms also appear in the scored excerpt: confidentiality, integrity, availability, systems.
   - Gap: The scored excerpt does not mention these input terms: institution, protect, backup, information, settlement.
   - Gap: The scored excerpt also has terms the input does not mention: ability, ongoing, resilience, processing, services.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned
3. **GDPR Art. 5(1)(f), Chapter II, page L 119/36 (PDF page 36)**: Principles relating to processing of personal data
   - Excerpt: "processed in a manner that ensures appropriate security of the personal data, including protection against unauthorised or unlawful processing and against accidental loss, destruction or damage, using appropriate technical or organisational measures (‘integrity and confidentiality’)."
   - Overlap: partial_textual_overlap, score 0.3333. 3 of 9 input terms also appear in the scored excerpt: protect, confidentiality, integrity.
   - Gap: The scored excerpt does not mention these input terms: institution, availability, backup, information, settlement, systems.
   - Gap: The scored excerpt also has terms the input does not mention: processed, manner, security, personal, data, against, unauthorised, unlawful, accidental, loss, destruction, damage, using, technical, organisational.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned

### DPC-RULE-2026-03 clause 1, page 1

> Upon a verified request from a data subject, a controller shall erase all personal data relating to that data subject, including identifiers held in logs and audit records, within 30 days of the request.

**No sufficient match.** Every excerpt in this pack falls below the candidate threshold: at least 2 shared terms and 1/4 of this clause's 16 terms.
Closest excerpt, below threshold: gdpr-2016-679 Art. 25(2) (score 0.1875, shared: data, controller, personal).

### DPC-RULE-2026-03 clause 2, page 1

> A controller shall implement technical and organisational measures for ensuring that, by default, only personal data which are necessary for each specific purpose of the processing are processed.

1. **GDPR Art. 25(2), Chapter IV, Section 1, page L 119/48 (PDF page 48)**: Data protection by design and by default
   - Excerpt: "The controller shall implement appropriate technical and organisational measures for ensuring that, by default, only personal data which are necessary for each specific purpose of the processing are processed. That obligation applies to the amount of personal data collected, the extent of their processing, the period of their storage and their accessibility. In particular, such measures shall ensure that by default personal data are not made accessible without the individual's intervention to an indefinite number of natural persons."
   - Overlap: strong_textual_overlap, score 1.0000. 11 of 11 input terms also appear in the scored excerpt: controller, implement, technical, organisational, default, personal, data, necessary, specific, purpose, processing.
   - Gap: The scored excerpt also has terms the input does not mention: obligation, applies, amount, collected, extent, period, storage, accessibility, particular, made, accessible, without, individual, intervention, indefinite, number, natural, persons.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned
2. **GDPR Art. 5(1)(f), Chapter II, page L 119/36 (PDF page 36)**: Principles relating to processing of personal data
   - Excerpt: "processed in a manner that ensures appropriate security of the personal data, including protection against unauthorised or unlawful processing and against accidental loss, destruction or damage, using appropriate technical or organisational measures (‘integrity and confidentiality’)."
   - Overlap: partial_textual_overlap, score 0.4545. 5 of 11 input terms also appear in the scored excerpt: technical, organisational, personal, data, processing.
   - Gap: The scored excerpt does not mention these input terms: controller, implement, default, necessary, specific, purpose.
   - Gap: The scored excerpt also has terms the input does not mention: manner, security, protection, against, unauthorised, unlawful, accidental, loss, destruction, damage, using, integrity, confidentiality.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned
3. **GDPR Art. 32(1)(d), Chapter IV, Section 2, page L 119/52 (PDF page 52)**: Security of processing
   - Excerpt: "a process for regularly testing, assessing and evaluating the effectiveness of technical and organisational measures for ensuring the security of the processing."
   - Overlap: partial_textual_overlap, score 0.2727. 3 of 11 input terms also appear in the scored excerpt: technical, organisational, processing.
   - Gap: The scored excerpt does not mention these input terms: controller, implement, default, personal, data, necessary, specific, purpose.
   - Gap: The scored excerpt also has terms the input does not mention: regularly, testing, assessing, evaluating, effectiveness, security.
   - Gap: Whether the framework applies, and whether the clauses mean the same thing, needs human review.
   - Status: pending_human_review; SRS relationship: none assigned

## Gaps

Obligations with no sufficient match in the pack:

- NPDA-CIRC-2026-07 clause 4, page 2
- DPC-RULE-2026-03 clause 1, page 1

Reference coverage against SRS M08-01:

| Framework | Pack excerpts | Status | Note |
| --- | --- | --- | --- |
| ISO/IEC 27001 | 0 | missing_reference | ISO text needs a licence; none is held. |
| ISO/IEC 42001 | 0 | missing_reference | ISO text needs a licence; none is held. |
| PCI-DSS | 0 | missing_reference | No permission to reuse PCI DSS text was confirmed. |
| GDPR | 4 | partial_excerpts |  |
| NIST SP 800-53 | 5 | partial_excerpts |  |
| NIST SP 800-30 | 0 | missing_reference | Not yet added to the reference pack. |
| Egypt PDPL (Law No. 151 of 2020) | 0 | missing_reference | No authorized PDPL text was obtained. |

## Conflicts routed to human review

### CONFLICT-SYN-001: Audit-record retention versus erasure on request

Outcome: **requires_human_review** (pending_human_review, detected by hand_authored_fixture, no resolution recorded).

- NPDA-CIRC-2026-07 clause 3, pages 1-2: "retain those audit records, including the merchant user identifiers they contain, for no less than 365 days from the date of each event"
- DPC-RULE-2026-03 clause 1, page 1: "erase all personal data relating to that data subject, including identifiers held in logs and audit records, within 30 days of the request"

Scope assumption: Both rules bind the same institution for the same merchant users: it is licensed by NPDA and is a controller under DPC. This is assumed for the synthetic case and is not established for PayHarbor.

Why they conflict: Take a merchant-report access event on day 0 and a verified erasure request from that merchant user on day 10. DPC-RULE-2026-03 clause 1 requires the user's identifier in that audit record to be erased by day 40. NPDA-CIRC-2026-07 clause 3 requires the same record, with the identifier, to be kept until day 365. Both cannot be met for that record.

Exemptions checked: Neither extracted clause states an exemption, a legal-obligation override, a pseudonymisation alternative or an order of precedence between the two regulators.

Options for the reviewer (none chosen):

- Seek a ruling or guidance on precedence between the two regulators.
- Ask whether pseudonymising the identifier would satisfy both texts; neither text says so.
- Confirm whether both rules really apply to the same merchant users.

## Open items

- Real-time RAG indexing: retrieval runs over a fixed local reference pack; nothing is indexed into a live store.
- Full framework coverage: the pack holds 9 excerpts from 2 of the 7 SRS M08-01 frameworks, selected for one control rather than full baselines.
- Operational mapping: no candidate is mapped to an organizational control, given an M09-01 relationship type or written to the mapping review register.
- Explainable rationale (M09-02): candidates show shared terms and gaps only; a substantive legal or technical rationale still has to be written and reviewed by a person.
- Conflict detection: conflicts come from a hand-authored fixture; there is no automatic conflict detector.
