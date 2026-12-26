# Control-mapping pilot

This CNC 419 pilot asks Qwen to map one internal control to two frameworks and checks every citation before a person sees it. It has been tested with hand-written answers and run once against a live Qwen model on 25 December 2026. The [live run](#live-run) gave five partial suggestions that a person has not reviewed yet.

## Scope

| Source | What this pilot covers |
|---|---|
| M08-01 Core knowledge base | Nine excerpts from two of the listed frameworks. There is no index or upload |
| M09-02 Mapping rationale | An excerpt, its reference and a short explanation for each suggestion |
| M09-03 Gap analysis | What the control leaves unmet in each clause. No drift from Red findings |
| E03-01 Conflicts | A format that needs valid citations for both requirements. No real conflict has been found or tested |

The relationships are `direct`, `partial` and `insufficient_evidence`, as requested for this pilot. M09-01 uses Equivalent, Overlapping, Partially Overlapping and Framework-Specific for requirements across frameworks, so this pilot does not meet M09-01.

## Control

CTRL-001 comes from the `controls` table in `grc/risk_register.sql`:

> Authorize each report read against the authenticated merchant and authoritative report ownership.

It is linked to RISK-001 on `merchant-portal`. Its status is `proposed / untested`, so a mapping describes the control as written and does not show that it works. The program loads the SQL into memory and never opens or changes a register file.

## Frameworks

Both are named in SRS M08-01 and in the CNC 419 handout.

| Framework and edition | Why |
|---|---|
| NIST SP 800-53 Revision 5, September 2020, with updates as of 12-10-2020 | Specific technical controls for access, identity and audit records. Free United States government publication |
| GDPR, Regulation (EU) 2016/679, OJ L 119, 4.5.2016 | Legal requirements, so the pilot compares two different kinds of source. EUR-Lex allows reuse with acknowledgement, according to a search summary of its legal notice. Confirm the wording before a live run |

The inventory lists PCI-DSS and PDPL for `merchant-portal`, and neither is used here. No permission to send PCI DSS text to an API was confirmed. An authorized PDPL text was not obtained for this pilot. ISO standards need a license. GDPR applies only if a report holds personal data and PayHarbor falls under Article 3, which is not established. The team should decide whether these two frameworks are the right ones to keep.

`grc/control_mapping_references.json` holds each excerpt with its clause ID, section and page, and each source with its edition, URL and SHA-256. Each excerpt was compared with the page of the official PDF on 25 December 2026. The NIST statements also match the NIST OSCAL catalog, release 5.2.0. Later GDPR corrigenda were not checked. CP-9(d) is about backups and is included on purpose, to see whether the model claims a mapping that the control does not support.

## Run

```sh
python3 grc/control_mapping.py --fixture supported
python3 grc/control_mapping.py --show-request
```

The first replays a hand-written answer. The second prints the messages of the first request and sends nothing. The other fixture cases are `invented_clause` and `unsupported_excerpt`.

A live run needs an endpoint that accepts OpenAI-style chat completions:

| Variable | Value |
|---|---|
| `QWEN_BASE_URL` | Base address without `/chat/completions`. It must use https, except on this machine |
| `QWEN_MODEL` | Exact model ID. It must name a Qwen model |
| `QWEN_API_KEY` | The key. Not needed for a local endpoint |

```sh
python3 grc/control_mapping.py
```

A run makes at most two requests. They hold only the instructions, the control's own fields and the excerpts. The risk, the merchant data and the scope notes stay out. The key is never printed, and redirects are refused. If a setting is missing or a call fails, the program exits with an error and no suggestions.

## Reference validation

1. All nine excerpts are sent in file order. Nothing is searched or ranked.
2. Each proposal must have the expected fields and no others, so a model cannot add an approval.
3. The control ID, framework and clause must exist in the supplied pack. An invented clause is rejected.
4. The excerpt must be an exact run of at least five words from that clause. Only line breaks and quote styles are ignored.
5. Two proposals for one clause are both rejected.
6. A second request checks every remaining proposal against CTRL-001 and the full clause from the pack. It gets the exact quote, relationship, covers claim and unmet explanation that the reviewer will read, and judges each one separately. A coverage claim broader than the control is rejected as `coverage_overstated`, a wrong unmet part as `gap_misstated`, a quote that does not back the claim as `quote_does_not_support_claim`, and a relationship that the control does not meet as `excerpt_does_not_support_mapping`. Anything short of four clear yeses means the proposal is rejected. The checker now reads the first explanation, so it may be persuaded by it. The prompt asks it to judge each part against the control and the clause only.
7. The edition, page and URL in the output come from the pack, not from the model.

Every clause gets one result. A clause without a valid proposal is `insufficient_evidence`. Rejected proposals are listed separately with the reason.

Steps 2 to 5 are deterministic. Step 6 is a model judgment and can be wrong, especially since the same model answers both requests. Exact quotes prove that the text exists, not that the mapping is correct.

## Live run

One live run for CTRL-001 completed on 25 December 2026, with the reference pack above (SHA-256 `53fe8411…51bc5c`). The output is kept outside the repository and is not committed. The endpoint and key are not recorded here.

| Item | Value |
|---|---|
| Model ID | `SovereignEG/Qwen3.8-27B-FP8`, reported by the provider on both requests |
| Requests | Two: the mapping and the support check, with the support check described in step 6 |
| Settings | Set in the environment of one process by a temporary launcher outside the repository |

An earlier attempt the same day set `QWEN_MODEL` to `Qwen3.8-27B-FP8`. The provider answered as `SovereignEG/Qwen3.8-27B-FP8`, so the model check stopped it after the first request and it produced nothing.

### Suggestions

GDPR applicability is not confirmed. See [Frameworks](#frameworks).

| Clause | Relationship | Covers | Unmet |
|---|---|---|---|
| NIST AU-3 | `partial` | Timestamps, merchant ID, report ID, decision and content ID in the required evidence | Where the event occurred, and the event type |
| GDPR Art. 5(1)(f) | `partial` | Protection against unauthorised processing | Accidental loss, destruction or damage |
| GDPR Art. 25(2) | `partial` | Access limited to the owning merchant | Amount of data, extent of processing and storage period |
| GDPR Art. 32(1)(b) | `partial` | Confidentiality | Integrity, availability and resilience |
| GDPR Art. 32(1)(d) | `partial` | Pass and fail conditions that make the control testable | A regular process. The control is `proposed / untested` |

The model itself gave CP-9(d) `insufficient_evidence`, and the support check agreed. AC-3, AC-6 and IA-8 are `insufficient_evidence` because their proposals were rejected. There were no conflicts.

### Rejected

| Clause | Proposed | Reason |
|---|---|---|
| AC-3 | `direct` | `excerpt_does_not_support_mapping`. The clause covers all information and system resources under access control policies. The control covers report reads and names no policy |
| AC-6 | `direct` | `excerpt_does_not_support_mapping`. Least privilege covers all accesses and tasks. The control covers report reads only |
| IA-8 | `partial` | `excerpt_does_not_support_mapping`. The control relies on an authenticated merchant ID and does not require identification or authentication itself |

### Notes for the reviewer

These points come from reading the output. Neither model request raised them.

- AU-3 and Art. 32(1)(d) rest on the required evidence and the pass and fail conditions. Those fields describe how the control will be assessed, not behavior that it requires, so both suggestions may overreach.
- The Art. 25(2) quote is about collecting only the data that is needed. The covers claim is about who can access the data, which another sentence of the same paragraph addresses.
- AC-3 and AC-6 may be `partial`. A rejected proposal becomes `insufficient_evidence`, and the program never lowers it to `partial`. See the [reviewer entry for AC-3](#reviewer-entries).
- The same model answered both requests, so the support check is not independent.

The live output above is unchanged, including the rejection of AC-3 as `direct`. A detailed AI-assisted review of every suggestion and rejection is kept outside the repository with the live output.

## Reviewer entries

These entries come from the review, not from Qwen or the pipeline. They are not mappings until a person accepts them.

### NIST SP 800-53 Rev. 5 AC-3, Access Enforcement

| Field | Value |
|---|---|
| Origin | AI-assisted reviewer recommendation |
| Relationship | Candidate `partial` |
| Rationale | CTRL-001 requires an authorization decision for each merchant report read, based on the authenticated merchant and authoritative report ownership. This covers report reads within AC-3's broader requirement for logical access to information and system resources |
| Evidence | "Enforce approved authorizations for logical access to information", from the AC-3 statement in the reference pack |
| Source | NIST SP 800-53, Revision 5, September 2020, includes updates as of 12-10-2020. AC-3, Chapter Three, Access Control, page 23 (PDF page 50). [Official PDF](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf) |
| Unmet | Other information and system resources, and the applicable access control policies, which CTRL-001 does not name |
| Limitation | CTRL-001 is `proposed / untested`. Its pass and fail conditions say how to assess enforcement. They do not show that enforcement happens |
| Status | `pending_human_review` |

The full AC-3 statement is: "Enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies."

## Review

Every suggestion and conflict is `pending_human_review`. The program cannot set any other value and stores nothing. The reviewer reads the control, the excerpt on the cited page and the unmet part, looks at the rejected list, and decides whether the framework applies. There is no place to record that decision yet.
