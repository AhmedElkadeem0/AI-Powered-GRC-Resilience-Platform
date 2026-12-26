# CTRL-001 review decisions

This page records the reviewer decisions for the CTRL-001 [control-mapping pilot](grc-control-mapping.md). It is a record of a review, not pilot output, and it changes nothing that the pilot stores or reports.

## Status

- The decisions were confirmed **in the review worksheet only**. Nothing has been approved in the pilot or any other system, and every mapping in the pilot remains `pending_human_review`.
- **GDPR applicability remains unconfirmed.** It applies only if a merchant report holds personal data and PayHarbor falls within Article 3. The GDPR `partial` decisions hold only if it is confirmed.
- The live Qwen output is unchanged and is kept outside the repository, with the worksheet.

## Record

| Item | Value |
|---|---|
| Worksheet | CTRL-001 human-review worksheet, revision 3 (confirmed copy) |
| Worksheet SHA-256 | `a109746017f2f9fc1cfc6e9a57186d5a1009207243bfb157446341c22c22deba` |
| Prepared by | Claude (AI assistant), under the supervision of the GRC lead |
| Confirmed by | GRC lead |
| Confirmed on | 2026-12-25 |
| Live run reviewed | One run with `SovereignEG/Qwen3.8-27B-FP8` on 2026-12-25. See [Live run](grc-control-mapping.md#live-run) |
| Reference pack | `grc/control_mapping_references.json`, digest `53fe8411…51bc5c`, as recorded in the run |

## Decisions

The origin column separates Qwen's proposals from the reviewer's own recommendation. AC-3 has two entries: Qwen's `direct` proposal, which stays rejected, and a separate reviewer recommendation for a narrower `partial`. Each rationale is copied from revision 3.

| Entry | Origin | Worksheet decision | Rationale | Cited reference |
|---|---|---|---|---|
| AC-3 Entry A | Qwen's original proposal: `direct`, rejected by the pipeline | `insufficient_evidence` for the `direct` proposal as written | The quote is the whole AC-3 statement, but CTRL-001 covers merchant report reads only and names no access control policy, so direct is unsupported. Qwen's covers text also says the pass/fail conditions demonstrate enforcement; they are assessment criteria and CTRL-001 is untested. The pipeline's rejection stands. | NIST SP 800-53 Rev. 5 AC-3, Access Enforcement, page 23. [Source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| AC-3 Entry B | AI-assisted reviewer recommendation, separate from Qwen | `partial`, design level, limited to merchant report reads. CTRL-001 is proposed and untested, and enforcement is unverified | CTRL-001 requires an authorization check for each merchant report read, based on the authenticated merchant and authoritative report ownership. That meets the cited part of AC-3 for one kind of information resource. Enforcement has not been verified, so the mapping describes the control as written. | NIST SP 800-53 Rev. 5 AC-3, Access Enforcement, page 23. Confirmed quote: "Enforce approved authorizations for logical access to information". [Source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| AC-6 | Qwen proposal: `direct`, rejected by the pipeline | `insufficient_evidence` | Limiting a merchant to its own reports allows only authorized accesses for that action, but least privilege also needs access limited to what assigned tasks require. CTRL-001 defines no tasks or roles, and AC-3 is the closer clause. The pipeline's rejection of direct stands. | NIST SP 800-53 Rev. 5 AC-6, Least Privilege, page 36. [Source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| AU-3 | Qwen proposal: `partial`, accepted by the pipeline | `insufficient_evidence` | The quote asks for audit record content. Qwen's claim rests only on CTRL-001's required evidence, which lists what an assessor collects to test the control. CTRL-001 does not require the system to write audit records. Revisit only if the control is changed to require logging of each report-read decision. | NIST SP 800-53 Rev. 5 AU-3, Content of Audit Records, page 67. [Source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| CP-9(d) | Qwen proposal: `insufficient_evidence`, accepted by the pipeline | `insufficient_evidence` | CTRL-001 says nothing about backup information. Qwen, the support check and this review agree. | NIST SP 800-53 Rev. 5 CP-9(d), System Backup, page 126. [Source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| IA-8 | Qwen proposal: `partial`, rejected by the pipeline | `insufficient_evidence` | CTRL-001 uses the authenticated merchant ID as an input. It does not require the system to identify or authenticate the merchant, which is what IA-8 asks. The pipeline's rejection of partial stands. | NIST SP 800-53 Rev. 5 IA-8, Identification and Authentication (Non-organizational Users), page 143. [Source](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| Art. 5(1)(f) | Qwen proposal: `partial`, accepted by the pipeline | `partial`, conditional on GDPR applicability | An ownership check before each report read is a technical measure against unauthorised processing. Qwen's quote also covers accidental loss, destruction or damage, which CTRL-001 does not address, and its claim says the control ensures only the owner can access a report, which is not verified. Narrow both. GDPR applicability is unconfirmed. | GDPR Art. 5(1)(f), Principles relating to processing of personal data, page L 119/36. Confirmed quote: "protection against unauthorised or unlawful processing". [Source](http://publications.europa.eu/resource/cellar/3e485e15-11bd-11e6-ba9a-01aa75ed71a1.0006.01/DOC_1) |
| Art. 25(2) | Qwen proposal: `partial`, accepted by the pipeline | `insufficient_evidence` | Qwen's quote is the data-minimisation sentence and does not support its claim about who can access a report. Another sentence of the paragraph mentions accessibility, but re-citing it would make the reviewer, not Qwen, supply the evidence, and it would assume PayHarbor is the controller. The access point is already covered under Art. 5(1)(f). GDPR applicability is unconfirmed. | GDPR Art. 25(2), Data protection by design and by default, page L 119/48. [Source](http://publications.europa.eu/resource/cellar/3e485e15-11bd-11e6-ba9a-01aa75ed71a1.0006.01/DOC_1) |
| Art. 32(1)(b) | Qwen proposal: `partial`, accepted by the pipeline | `partial`, conditional on GDPR applicability, limited to confidentiality, low confidence | The quote is exact and the claim is limited to confidentiality, which a per-read ownership check supports at the design level. Qwen says the control enforces authorization; it requires it, and enforcement is not verified. One check is a narrow contribution to the ability the clause asks for. | GDPR Art. 32(1)(b), Security of processing, page L 119/52. Confirmed quote: "the ability to ensure the ongoing confidentiality, integrity, availability and resilience of processing systems and services". [Source](http://publications.europa.eu/resource/cellar/3e485e15-11bd-11e6-ba9a-01aa75ed71a1.0006.01/DOC_1) |
| Art. 32(1)(d) | Qwen proposal: `partial`, accepted by the pipeline | `insufficient_evidence` | The quote asks for a process for regularly testing and evaluating security measures. Qwen's claim rests on CTRL-001's pass/fail conditions and required evidence, which are assessment criteria, not a process the control requires. CTRL-001 is untested and sets no schedule. | GDPR Art. 32(1)(d), Security of processing, page L 119/52. [Source](http://publications.europa.eu/resource/cellar/3e485e15-11bd-11e6-ba9a-01aa75ed71a1.0006.01/DOC_1) |

Editions: NIST SP 800-53 is Revision 5, September 2020, includes updates as of 12-10-2020. GDPR is Regulation (EU) 2016/679, OJ L 119, 4.5.2016, English, as first published. Pages are those of the official PDFs.

## Not decided here

- Where the pilot should store human decisions. Until that exists, this page is the only record in the repository.
- GDPR applicability, and whether the team keeps NIST and GDPR as the frameworks for this pilot.
- Whether CTRL-001 works. It is `proposed / untested`, so a mapping describes the control as written.
