# PurpleLedger cross-course contracts

This implementation baseline covers API-01 through API-04. The SRS mandates the routes and behavior described in M01-02–05, M04-04, M07-04 and DEP-01. The handout’s CNC 418, CNC 411 and CNC 419 data-exchange sections define the cross-course fields. The schema versions, names of additional fields, enum values and retry semantics below are team design decisions for review at Gate 1.

| Interface | Ownership | Contract |
|---|---|---|
| API-01 | GRC publishes to peers | `GET /api/v1/assets/profile`. Default response schema v2. Existing legacy query behavior remains documented in the handoff. |
| API-02 | Exercise coordinator issues IDs, telemetry preserves tags | Carry `X-Exercise-Run-ID` as a lowercase UUID and `X-Attack-Stage` as a 1-based decimal stage in HTTP and structured syslog. Treat them as untrusted correlation metadata. Preserve missing tags as unknown and exclude tags and derived proxies from ML features. |
| API-03 | Authorized evidence producer writes to GRC | `POST /api/v1/findings` with canonical JSON or SARIF 2.1.0. Blue receives evidence through the agreed handoff. |
| API-04 | Blue writes to GRC | `POST /api/v1/incidents` with a complete incident snapshot and revision. GRC computes the risk impact from accepted evidence. |

Use [OpenAPI](../shared/contracts/integration.openapi.json), [finding JSON Schema](../shared/schemas/finding.v1.json), [incident JSON Schema](../shared/schemas/incident.v1.json) and the [fixtures](../shared/fixtures/). Use separate authenticated service identities for API-03 and API-04. Transport and endpoint deployment are implementation work. Send RFC 3339 UTC timestamps with a literal `Z` and up to six fractional digits. Join by stable `target_asset` from API-01 and `exercise_run_id`. Accept delayed links only after checking both keys. Keep provenance and receive time in the receiver’s audit. Resolve evidence references through the approved evidence store and keep their contents inert. Never fetch an arbitrary URI presented in a record.

## API-03 verified findings

`application/json` carries one finding. A finding has the handout’s identifiers and classification fields, a verified status, a verification record and ordered chain steps. A single observation uses one step. Steps begin at 1, follow array order and have nondecreasing observed times at or before verification. All asset references must resolve in the published inventory. Validate CVSS vector syntax and metrics with a parser. Use null for MITRE when no match is justified. Verify provenance, producer authorization, verification record and evidence resolution before acceptance. A self-declared `verified` string or untrusted fixture is insufficient in live mode. References link to separate authorized evidence, including the reproducibility record. Store the finding as an immutable snapshot and trigger inherent-risk reassessment once.

`application/sarif+json` carries SARIF 2.1.0. Validate the entire envelope against the OASIS standard schema. Each submitted result must include one canonical finding under `properties.purpleledgerFinding`. Validate and normalize each embedded finding just as for JSON. The same finding sent in JSON and SARIF shares its ID and deduplication key. Accept a SARIF request atomically after all records pass validation. Reject repeated finding IDs within a single batch. A batch with a mix of exact retries and new findings returns 201 if any new finding was committed. Use the embedded canonical record as the authoritative application data. [OASIS SARIF 2.1.0 standard](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

### Findings receiver behavior

`grc/incident_service.py` serves this route beside API-04, with a separate producer token and the same database. These are choices where the contract leaves room. They need team review.

| Topic | Choice |
|---|---|
| Verification record | The receiver looks up every `finding_verification` record in its evidence store that names the finding ID or the verification ID. Each one must be `confirmed`, name the same finding, asset and run, and have a `supplied_by` other than the submitting producer. At least one must carry the submitted `verification_id`, and each that does must match `verified_at` and the [reviewed claim](#reviewed-claim). An unsuitable record outweighs the others |
| PoC evidence | Each reference resolves to a confirmed `reproduction` record of the same finding, asset and run |
| Step evidence | Each reference resolves to a confirmed `observation` or `incident_start` record of the same run and of the step's asset. Its `supports` list names this finding ID and step number, and its `observed_at` equals the step's |
| PoC evidence time | It cannot be observed after `verified_at` |
| Exercise run | There is no registry of runs yet. A run is checked only by matching the verification and evidence records |
| Classification | CVSS 3.0, 3.1 and 4.0 vectors are parsed for complete base metrics, known metrics and allowed values. `cwe_id`, `stride_category`, `mitre_technique_id` and `cvss_vector` are the producer's own statements unless the verifier lists them. See [Reviewed claim](#reviewed-claim) |
| SARIF envelope | Validated against the OASIS schema, including date and URI formats. Every run needs a result. Results in inline or external property files are rejected, because they would escape the canonical check |
| SARIF storage | Only the canonical finding is stored, with the media type it arrived in. The rest of the envelope is discarded |
| Downstream event | Each accepted finding adds one `finding_events` row in the same transaction. The [risk updates](#risk-updates) consume it |

Errors use the same body as API-04. A stored finding ID is compared before evidence is checked, so an identical retry returns 200 even if evidence is no longer available, and changed content returns 409.

### Reviewed claim

A verification record covers one exact claim. It cannot be reused after the claim or its evidence changes. The record carries these fields:

| Field | Content |
|---|---|
| `claim_sha256` | SHA-256 of the canonical finding without the four classification fields. It covers the IDs, asset, method, verification time, every evidence reference, and each step's number, asset, time and text in order |
| `evidence_sha256` | SHA-256 of an object that maps every referenced evidence ID to its stored record, so a record cannot be replaced under the same reference |
| `reviewed_classification` | Optional. The classification fields that the verifier actually reviewed, with the reviewed values. Each must match the finding |

Both digests use the normalized JSON that decides retries: UTF-8, sorted object keys, preserved array order, no spaces, non-ASCII characters escaped, and whole numbers without a decimal point. JSON and SARIF submissions of one finding therefore give the same digest. A mismatch returns 422 with `claim_mismatch`. A corrected claim needs a new review under a new `verification_id`.

The stored finding lists in `reviewed_classification` which classification fields were reviewed. Treat any other classification value as unreviewed.

### Links between findings and incidents

| Arrival | Result |
|---|---|
| Finding first | An incident revision that references it gets a `resolved` link if asset and run match, and otherwise returns 409 |
| Incident first | The link starts `pending`. Accepting the finding resolves every pending link with the same finding ID, asset and run, in the same transaction |
| Incident first, asset or run differs | The link stays `pending` and `finding_link_mismatches` records which fields differ. The finding is still accepted. A later revision that repeats the reference returns 409, so Blue must drop or correct it |

Accepted incident snapshots never change. `python3 grc/incident_service.py --links` lists the state of each link and any mismatched fields. No HTTP route exposes them, because the contract defines none.

## API-04 incident snapshots

Start at revision 1 and increment on each complete snapshot. Keep incident ID, exercise ID, asset and initial alert ID stable. The incident can be accepted before peer evidence arrives using an empty `finding_ids` list. If a supplied finding reference is unresolved, retain it as a pending link and prohibit evidence-based scoring from that reference until resolution. Reject a known link with mismatched asset or run. XAI records observed evidence, indicators and decision rationale, with optional confidence as a distinct value. Keep the approval reference and containment evidence on the action. The approval policy comes from M07, including human approval for high-impact actions. Residual status reports observations from Blue. GRC owns residual risk and closure.

### Containment and remediation evidence

| Field | What the evidence must show |
|---|---|
| containment_action.effect_evidence_refs | This specific action took effect. For the merchant-grant scenario, merchant A's previously working grant is denied. For an IP block, traffic from that source is denied. |
| containment_action.post_action_checks.legitimate_access_refs | Unaffected parties keep their own access. For the merchant-grant scenario, merchant B still reads its own report. |
| containment_action.post_action_checks.service_health_refs | The service affected by the action stays healthy. For the merchant-grant scenario, payment operations stay healthy. Choose a check that fits the service for other actions. |
| remediation_evidence_refs | The outcome of a remediation or retest. Keep it empty when there is none. |

`containment_action.action_type` selects the evidence rules. Its values are `revoke_grant`, `block_ip`, `isolate_host`, `disable_user` and `other`. A non-null `contained_at`, a non-null `mttc_sec`, a `contained` status or a `containment_observed` residual status is a containment claim. Every claim requires `contained_at`, `mttc_sec`, an action, effect evidence for that action and a health check of the affected service. A `revoke_grant` action also requires legitimate-access evidence. That list is optional for other actions. A health reference alone never confirms containment. The lists can be empty before containment is confirmed.

| containment_status | contained_at and mttc_sec | containment_observed |
|---|---|---|
| `not_started`, `pending_approval`, `in_progress`, `failed` | Both null | Not allowed |
| `contained` | Both required, with the evidence above | Allowed |
| `rolled_back` | Both kept from the earlier confirmed containment, with its action and evidence. Both null if containment was never confirmed | Not allowed |

A `rolled_back` record that keeps this history describes the earlier containment. It does not say that the action is still effective. The receiver must verify that the earlier accepted revision confirmed the containment, and that `contained_at`, `mttc_sec` and the action with its evidence are unchanged from it. If a new attempt starts after a rollback, the earlier timing stays in the earlier accepted revisions.

### Containment time and history

`contained_at` is the time from which evidence confirms that the action took effect. Each effect evidence record states when the action was executed and when its effect was observed. Execution cannot precede detection, and observation cannot precede execution. The receiver rejects a `contained_at` earlier than the first confirmed effect observation. The execution time alone does not support an earlier value. Service-health and unaffected-access checks are separate outcome evidence. Both are still required where the table above says so, but they never support `contained_at`.

Once a containment is accepted, `contained_at`, `mttc_sec` and the whole `containment_action`, including its approval and evidence, stay unchanged in every later `contained` revision and in its rollback. A remediation update adds `remediated_at`, `mttr_sec` and `remediation_evidence_refs` beside them.

Once a remediation is accepted, every later revision keeps its `remediated_at` and `mttr_sec` and every accepted entry in `remediation_evidence_refs`, whatever the containment status. More confirmed remediation evidence can be added, and it then stays too. If a later check shows the exposure again, report it through `residual_status`.

| Latest accepted status | Next revision |
|---|---|
| `contained` | `contained` with the same containment, or `rolled_back` with the same containment |
| `rolled_back` | `rolled_back`, or a new attempt with a new `action_id`. If the new attempt is confirmed, its `contained_at` must be later than the earlier containment |
| Any other | Any status that its own evidence supports |

### Exposure evidence

`residual_status` set to `exposure_observed` claims that a source event returned a report to a merchant that does not own it. The receiver checks this claim for every new incident and every new revision, using only its own configured evidence store. XAI wording, merchants or an outcome that the producer states, and the mere presence of a reference prove nothing.

**Source event.** The incident ID names the event. It is the version 5 UUID, in the URL namespace, of the normalized JSON object with the event's `producer` and `event_id`. `source_incident_id` in `grc/records.py` computes it. An incident with any other ID cannot claim an observed exposure.

The claim is accepted only if both of these hold:

1. At least one entry in `xai.evidence_refs` resolves to an `observation` or `incident_start` record of this source event that establishes the mismatch by itself. It has `access_outcome` set to `returned`, and `requesting_merchant_id` and `report_owner_merchant_id` that are both valid and different. A valid ID is `merchant-` followed by lowercase letters or digits, with single hyphens between groups.
2. Every stored record of this source event is `confirmed`, names the same asset and exercise run, and does not state another `access_outcome`. The records also agree on `observed_at`, `log_sha256` and both merchant IDs, wherever they state them. A record that disagrees outweighs the others, even if the snapshot does not cite it.

Otherwise the receiver returns 422 with `unsupported_exposure`. The check runs before anything is written, so no revision, finding link or event is stored. A record that lacks `producer` or `event_id` is not tied to any event, so it can neither support nor contradict the claim.

| Case | Result |
|---|---|
| A report returned to its owner | The claim is refused, because this is a legitimate read |
| Either merchant ID is missing or invalid | The claim is refused |
| A denied request, with `residual_status` set to `unknown` | Accepted if the rest of the snapshot is valid |
| An exact retry of an accepted snapshot | 200 `duplicate`, and nothing is written. The evidence is not checked again, so the receipt is not a new verification |
| A new revision that repeats the claim | Checked again against the current evidence |
| A snapshot stored before this rule | Unchanged |

The assessor must take the owner from the authoritative ownership record and not only from the portal log. The receiver cannot tell where the value came from. The two ID fields fit the portal evidence format, so another source format needs its own reviewed rule before it can support this claim.

The evidence describes one past event. It does not show whether the exposure still exists, for example after a rollback. Evidence of another event belongs to that event's own incident.

### Approval policy

This implements M07-02. The receiver takes the asset tier from the API-01 inventory. Every executed action needs human approval unless both of these hold:

1. `grc/approval_policy.json` permits its type for that tier, and `xai.confidence` reaches the configured threshold.
2. The receiver looks up every `impact_assessment` in its evidence store with the same `exercise_run_id`, `target_asset`, `action_id` and `action_type`. At least one exists, and each one is confirmed with `impact` set to `low` and `protected_scope` set to `false`.

Unknown confidence, an unlisted action type or an unlisted tier needs approval. So does a lookup that is unavailable or returns nothing, and any returned assessment that is unconfirmed or incomplete, reports another impact or scope, or was not made strictly before every known execution time. One such assessment outweighs the others. Blue lists its assessments in `xai.evidence_refs` for traceability, but the references do not decide the waiver. An assessment that the record leaves out still counts. The local receiver looks in its synthetic evidence map. Protected scope covers the assets that the [topology](enterprise-topology.md) excludes from automatic isolation, and the assessor decides whether an action reaches them.

An action counts as executed when the status is `in_progress`, `contained`, `failed` or `rolled_back`. Such a status without an action is also rejected.

| Limit | Value |
|---|---|
| Permitted by the policy settings, approved 23 December 2026 | `block_ip` on tiers 3 and 4 with confidence of at least 0.9 |
| The policy file can never waive | Any action on tiers 1 and 2, `disable_user`, or `other` |

Required approval must resolve to a confirmed human decision for the same action, asset and run, made strictly before every execution time in the effect evidence.

**Unverified approval order.** An `in_progress` or `failed` record, or a rollback of an unconfirmed action, may have no execution time. The receiver still requires the approval or a qualifying assessment, but its order relative to execution stays unverified. Acceptance of such a record is not evidence that approval came first. A containment claim cannot pass in that state, because every effect evidence record must carry `executed_at`. An action that fails without execution evidence stays unverified.

An accepted containment is not judged again if the tier, confidence or policy changes later.

A non-null `remediated_at`, a non-null `mttr_sec` or a `remediation_observed` status is a remediation claim. A claim requires `remediated_at`, `mttr_sec` and at least one entry in `remediation_evidence_refs`. References alone make no claim, so a failed retest can be recorded without a remediation time. The receiver must resolve and assess every reference before accepting the claim. Containment evidence does not support remediation.

### Incident timing

| Field | Proposed per-incident duration in seconds |
|---|---|
| mttd_sec | detected_at minus started_at |
| mttc_sec | contained_at minus detected_at |
| mttr_sec | remediated_at minus detected_at |

`started_at` is the earliest independently established activity linked to this incident. Keep `started_at` and `mttd_sec` null when the start is unknown. A linked finding can move `started_at` earlier in a later incident revision when its evidence establishes an earlier start. Linking a finding or copying its first step time is not enough. In the fixtures, the 12:00 grant record alone does not establish the start of incident activity, so `started_at` stays at 12:01 and MTTD stays at 60 seconds. `detected_at` is the first detection and stays fixed across revisions. Recalculate MTTD whenever `started_at` changes.

Use null for any duration when either anchor is unavailable. Compute means separately across eligible measured incidents. Known milestones must be in chronological order. Keep confirmed historical timestamps if an action is later rolled back and reflect the current outcome in a new revision. A containment rollback requires reassessment. Do not set a remediation timestamp from a containment claim alone.

### Where each rule is enforced

| Rule | JSON Schema and OpenAPI | Receiver |
|---|---|---|
| Approval | None beyond the reference format | Apply the approval policy for the asset tier and check that a human approved the same action before it ran |
| Containment evidence | A record with a containment time has MTTC, an action, effect evidence and a health check. A `revoke_grant` action also has legitimate-access evidence | Check that `action_type` matches the action performed. Resolve each reference and assess that it shows the stated outcome for this action, affected service, asset and run |
| Containment state | Only `contained` and `rolled_back` records can have a containment time or MTTC. Only `contained` records can report `containment_observed` | Check that status changes follow the accepted revisions |
| Rollback history | A `rolled_back` record that keeps a containment time also keeps MTTC, the action and its evidence | Verify the earlier accepted revision and that its containment time, MTTC, action and evidence are unchanged |
| Remediation evidence | A claim has a time, MTTR and a reference | Resolve each reference and assess that it independently supports the outcome and time |
| MTTD | Null exactly when `started_at` is null, and never negative | Check that it equals `detected_at` minus `started_at` |
| Exposure | None beyond the enum | Check `exposure_observed` against stored evidence of the incident's source event, asset, run and both merchants |
| Start time | Timestamp format or null | Check that evidence establishes the start and any earlier value in a later revision |
| Detection time | Timestamp format | Reject a revision that changes `detected_at` |
| Other timing | Timestamp format and nonnegative durations | Check milestone order, MTTC and MTTR arithmetic |

Timestamp format checks need a validator with `format` assertion enabled. The local receiver in `grc/incident_service.py` implements the receiver checks as described under [Receiver behavior](#receiver-behavior). The fixture script covers the evidence kinds, fixed detection time, rollback history against the preceding revision, milestone order and duration arithmetic for synthetic records only. It uses a fixed map in place of an evidence store and does not check start-time evidence.

These changes revise incident schema v1 before its Gate 1 freeze and before any API-04 receiver exists. The schema version stays at 1. `outcome_evidence_refs` is replaced, and `action_type` and `remediation_evidence_refs` are added as required fields. Producers and consumers of the earlier draft must update their fixtures and validators, because records in the old shape fail validation.

### Receiver behavior

These are choices of the local receiver where the contract leaves room. They need team review.

| Topic | Choice |
|---|---|
| 422 or 409 | 422 when a snapshot is wrong by itself or its evidence does not support it. 409 when it contradicts accepted state, including a rollback that does not match the accepted containment |
| Error body | `error` holds a stable code such as `revision_gap` or `rollback_mismatch`, and `detail` explains it |
| Evidence record | `kind`, `outcome` (`confirmed` or `refuted`), `exercise_run_id`, `target_asset` and `observed_at`. Containment, approval and assessment records also carry `action_id` and `action_type`. Approval records carry `decided_by`, effect records carry `executed_at`, and assessment records carry `impact` and `protected_scope`. Records of a source event carry `producer`, `event_id`, `access_outcome` (`returned` or `denied`), `requesting_merchant_id`, `report_owner_merchant_id` and `log_sha256`. Kinds are `observation`, `incident_start`, `approval`, `containment_effect`, `legitimate_access`, `service_health`, `impact_assessment` and `remediation` |
| Start time | One entry in `xai.evidence_refs` must resolve to an `incident_start` record observed at `started_at`. An accepted start can only move earlier. An exposure claim also resolves these entries, as described under [Exposure evidence](#exposure-evidence). Without either claim they are stored without being resolved |
| Containment evidence | Every reference must be confirmed for the same action, asset and run, and observed at or after detection |
| Remediation evidence | Every reference must be confirmed and observed at or after detection, and at least one by `remediated_at` |
| Rollback | It is compared with the latest accepted `contained` revision. It can omit the time only for a later action that was never confirmed |
| Approval | A supplied `approval_ref` must show approval of the same action. A missing one is accepted only where the [approval policy](#approval-policy) permits it |
| Finding links | A link to a known finding resolves on arrival. Others stay `pending`. See [Links between findings and incidents](#links-between-findings-and-incidents) |
| Downstream event | Each accepted revision adds one `incident_events` row in the same transaction. The [risk updates](#risk-updates) consume it |

## Risk updates

`grc/risk_updates.py` implements a first slice of SRS M10-03 and M10-04, tested only with synthetic evidence. It reads the receiver's accepted records and writes assessments beside the register. The five baseline risks and controls stay unchanged, including `likelihood`, `register_status` and `assessment_status`. Closure and acceptance stay with the GRC approval process (M11-03).

### Synthetic grant risk

The fixtures record a third-party grant and its revocation. They state no cross-tenant read, so they do not support RISK-001. `grc/synthetic_grant_risk.sql` adds RISK-SYN-001 and CTRL-SYN-001 for them, in disposable registers only. RISK-001 has no mapping yet, so it stays open and pending.

### Scoring policy

The repository has no approved scoring rule. `grc/scoring_policy.json` is a synthetic test policy, version 2, and PayHarbor has not approved its levels. Scoring with it is an explicit choice:

- Without `--synthetic-scoring`, no policy applies and scores stay pending.
- A register without the `disposable_register` table refuses a `synthetic_test` policy. `--create-disposable` builds a register that has it.

Every assessment stores the policy ID, version, status and SHA-256.

| Input | Source | Level |
|---|---|---|
| Impact | `baseline_impact` in the register | low 1, moderate 2, high 3 |
| Inherent likelihood | At least one mapped, accepted finding | 3 |
| Residual likelihood | The least treated mapped finding | exposed 3, contained 2, remediated 1 |

Inherent score = impact × inherent likelihood. Residual score = impact × residual likelihood. Without treatment credit, residual equals inherent. CWE, STRIDE, MITRE and CVSS values are never inputs.

`risks` in the policy lists the covered risks. `credit` names the treatments that can lower each one, and `retest` names the check that its retest must perform.

| Risk | Containment credit | Required retest |
|---|---|---|
| RISK-SYN-001 | Yes | `third_party_grant` |
| RISK-001 | Never. The code refuses a policy that allows it | `cross_tenant_read` |

### Mapping

`grc/risk_mappings.json` ties one finding ID to one risk and control. It needs `approved` status and an `approval_ref`, and the finding's asset must also match the risk's asset. An incident reaches a risk only through a resolved link to a mapped finding.

| Mapping field | Use |
|---|---|
| `containment_actions` | The action types that are relevant to this risk. Other containment gives no credit |
| `remediation` | Null, or the reviewed `repair` and `retest`. Each has `ref`, `performed_by` and `observed_at`, and the retest has `check` |

### Which evidence counts

Only the latest accepted revision of each incident counts.

| Evidence | Effect |
|---|---|
| `contained`, with `containment_observed` or `remediation_observed` and a relevant action, for a risk that allows containment credit | Contained |
| `remediation_observed`, citing both the reviewed repair and a later retest by another performer with the required check | Remediated |
| `rolled_back`, `exposure_observed`, `unknown`, or a dropped link | No containment credit |
| Several incidents or findings | The least treated one decides |

The receiver confirms that remediation evidence is suitable, but its records do not say who did a repair or retest, or which check ran. Those facts come from the reviewer who approves the mapping.

### Outcomes

| Outcome | Meaning |
|---|---|
| `assessed` | A score or the policy changed. One assessment and one audit record were added |
| `evidence_only` | The scores stay the same but the evidence differs, such as a newer revision. One audit record was added for the current assessment |
| `no_change` | The scores and the evidence were already current |
| `superseded` | A newer accepted revision exists, and its own event drives the score |
| `pending_review` | Nothing eligible yet. `reason` says why, and each run checks the event again |

The newest `risk_audit` row of a risk holds its current evidence. Older rows keep the evidence behind earlier assessments.

Reasons are `unmapped_finding`, `mapping_not_approved`, `unknown_risk_or_control`, `asset_mismatch`, `no_applicable_policy`, `no_linked_finding`, `link_pending`, `link_mismatch` and `finding_not_processed`. A changed policy or mapping does not rescore settled events. It applies at the next event for that risk.

### Receiver identity

The receiver gives each database a random `database_id` in `receiver_identity` on its first start, and later starts keep it. The register is bound to that identity in the same transaction as its first processed event. Every run compares it before looking at which event IDs are settled, and each event compares it again under the write lock. Another database, or one without an identity, is refused and nothing is written. A file copy of the receiver database has the same identity.

### Atomic commit and retry

The receiver and the register are separate SQLite files, and no transaction spans them. The atomic commit happens in the register alone:

1. Take the register's write lock with `BEGIN IMMEDIATE`.
2. Read the receiver through one read-only snapshot and check its identity. Reading after the lock means that a later writer never uses older evidence.
3. Write the `risk_events` row, any `risk_assessments` row and its `risk_audit` row.
4. Commit all of them together.

The primary key of `risk_events` is the stream and the event ID, because both outboxes number their events from 1. After a crash before step 4, SQLite discards the partial write, no marker exists, and the next run processes the event. After step 4 the marker exists, and an exact replay returns `duplicate` and writes nothing. The receiver is never told that an event was processed, so there is no second commit to lose.

Assessments and audit records are append-only, enforced by triggers.

## Acceptance and retry behavior

Return 201 only after a new record or revision is committed. Return 200 for an identical retry of a previously accepted snapshot. Return 409 for an existing immutable ID or revision with different normalized content, or for a revision gap. The sender retries a gap after the missing revision is accepted. Never overwrite the latest state on a retry of an older revision. Enforce acceptance, deduplication and the downstream event atomically. Use deterministic normalized JSON for comparison, ignoring object key order and preserving array order. Return 401/403 for failed authentication or authorization, 415 for unsupported media and 422 for malformed or contract-invalid content. Unverified findings must receive 422. No rejected record changes the risk register. Use bounded retries for delivery failures and record the actual outcome.

Backend acceptance still requires endpoint tests for record provenance, identifier joins, revision conflicts, malformed bodies and authorization. Fixture validation checks the contract artifacts and a sample exercise trace. It provides no live API-03 or API-04 evidence.
