# Mapping review register

The review register records human decisions about the mappings that the [control-mapping pilot](grc-control-mapping.md) suggests, and checks whether a decision may be approved. It is code and tests only. No operational register exists. Every test runs on synthetic fixtures and disposable SQLite databases, and no real mapping has been approved.

## Status

- **Built:** phases 1 to 7 (PRs 13 to 18 and 23), from control snapshots to approval checks and integration tests.
- **Tested only on synthetic data:**
  - The tests use synthetic controls (`SYN-CTRL-100`, `SYN-CTRL-200`), fixture identities, roles and delegations, and temporary databases.
  - No CTRL-001 snapshot or record exists in any register.
  - The only approval event any test writes is for a standalone synthetic record, in its own temporary database.
- **CTRL-001 is unchanged:**
  - The CTRL-001 decisions were confirmed in the [review worksheet](grc-ctrl-001-review-decisions.md) only.
  - Every pilot mapping remains `pending_human_review`.
  - No SRS M09-01 relationship is assigned (`srs_relationship` is null).
- **Not ready for operational use:** see [Open prerequisites](#open-prerequisites). Approving any system mapping still needs separate authorisation.

## Files

| Path | What it holds |
|---|---|
| `grc/mapping_review.py` | The register: snapshots, drafts, submission, conditions, re-review flags and approval |
| `grc/mapping_review_migrations/` | Migrations `0001_initial`, `0002_rereview_starts` and `0003_roles_and_delegations` |
| `grc/mapping_review_schema.sql` | The reference schema, equal to the result of all migrations |
| `shared/fixtures/mapping-review-*.json` | Synthetic controls, records, draft and re-review identities, roles, delegations and condition requirements |
| `tests/test_mapping_review_*.py` | One suite per phase, plus `integration` and `isolation` |
| `tests/mapping_review_isolation_probe.py` | The guarded process that the isolation suite starts |

The register is its own SQLite file. It is separate from the Risk Register, never opens a file whose name starts with `risk_register`, and refuses `ATTACH`.

## Running the tests

Run these from the repository root. Each suite creates its databases in temporary folders and deletes them afterwards. None of them needs a service, a network connection, a model endpoint or the operational database.

The integration suite checks that the phases work together:

```sh
python3 tests/test_mapping_review_integration.py -v
```

It runs 12 tests:

- **Migrations:** `0001` to `0003` on a fresh database, and clean upgrades from `0002` and from `0001`.
- **Binding:** decisions bound to the exact control version and digest, with stale and mismatched submissions refused and drafts kept.
- **End to end:** one flow from proposal to flag closure.
- **Approval blocking:**
  - open flags, including one on an earlier decision, block approval;
  - these tests only refuse approval or check it read-only, so they write no approval event.
- **CTRL-001:** checks that the CTRL-001 examples carry no SRS relationship and stay `pending_human_review`.

The isolation suite checks that no register code reaches a Risk Register file:

```sh
python3 tests/test_mapping_review_isolation.py -v
```

It runs 2 tests.

- **The register run:**
  - It starts a fresh `python3 -I` process that installs an audit hook before any register code is imported.
  - The hook watches the `open` and `sqlite3.connect` events.
  - It fails on any access to a `risk_register*` path, or on any database outside the test's temporary folder.
  - It runs every register suite, including the integration suite, under that hook.
- **The guard check:** confirms the hook blocks each route to a decoy register, which the test creates in its temporary folder.

Neither suite opens or hashes a real Risk Register file.

The other register suites can be run the same way:

```sh
python3 tests/test_mapping_review_approval.py -v
python3 tests/test_mapping_review_conditions.py -v
python3 tests/test_mapping_review_rereview.py -v
python3 tests/test_mapping_review_drafts.py -v
python3 tests/test_mapping_review_records.py -v
python3 tests/test_mapping_review_concurrency.py -v
python3 tests/test_mapping_review_snapshots.py -v
python3 tests/test_mapping_review_schema.py -v
```

On the reviewed Phase 7 commit, all 12 integration tests and both isolation tests passed. The repository has no CI workflows, so these are local results.

Do not run `tests/test_control_mapping.py` as part of the register checks. It tests the pilot and reads `grc/risk_register.sql`. This guide gives no command that creates or migrates a register outside a temporary folder.

## Review workflow

This is the workflow as the code implements it today, exercised only by the tests.

1. **Snapshot the control.**
   - `save_snapshot` stores the control's six agreed fields as canonical JSON with its SHA-256, as `<control>/v1`, `/v2` and so on.
   - Saving unchanged content returns the latest version.
2. **Draft a decision.**
   - A reviewer can create, save, reopen or cancel a draft, and only its owner, identified by person ID, can use it.
   - A draft expires seven days after its last save. Reading it does not extend that time.
3. **Submit the decision.** `submit_record`, or `submit_draft` for a draft, appends an immutable review record in one transaction. The submission is refused, and nothing is written, if:
   - the record does not name a saved control version with exactly that digest;
   - its conditions are not valid entries from the condition registry;
   - its `supersedes` value is wrong. The first review record for a proposal must have `supersedes = null`, and every later record must name the proposal's current decision in `supersedes`. A record that names an earlier decision is stale and raises `StaleDecisionError`.

   A refused submission appends no review record. If an unexpired draft fails a submission check, its contents and expiry are preserved. If the draft has already expired, the register deletes it and refuses the submission.
4. **Change a decision.** A new record names the current decision in `supersedes` and becomes the current decision. Earlier records are never edited or deleted.
5. **Re-review flags.**
   - **Raising a flag:** a flag opens on a current decision when its control snapshot, clause text or edition, a condition's status or new test evidence changes. Flags are raised by explicit calls, not automatically.
   - **Deadline:** review of a flag should start within five business days. Overdue flags are listed for the GRC Lead.
   - **Closing a flag:** either with a successor record, or by recording that the decision stands, with the evidence reviewed. A flag left on a superseded decision is closed against the current successor. No closure writes an approval event.
6. **Approval.**
   - `record_approval` runs every eligibility check and writes the approval event in one transaction. `approval_refusal` runs the same checks without writing.
   - A refusal names the failed check and writes nothing. The checks are:
     - a supporting outcome (`insufficient_evidence` never qualifies);
     - a decision that is more than `proposed`;
     - verified identities for approver and reviewer;
     - separation of duties by person ID, so the reviewer may not approve their own decision, even from another account;
     - authority: a GRC Lead, or an Acting GRC Lead delegated by the Project Lead; and a GRC Reviewer, or a delegated substitute, when the decision was recorded. Each delegation is checked at the time of the action;
     - the exact current decision;
     - an assigned SRS M09-01 relationship (Equivalent, Overlapping, Partially Overlapping or Framework-Specific);
     - required conditions:
       - the condition names come from a trusted source keyed by proposal ID, independent of the review record;
       - approval is refused if that source has no entry for the proposal, or names a condition that is not in the condition registry;
       - each required condition must be `confirmed` in the record, with an evidence reference and a resolution date on or before the approval date (in UTC);
     - no open re-review flag on any decision of the proposal.

`record_approval` writes its event only to the `approval_events` table of the review register. The current implementation has no integration that updates the pilot: nothing changes a pilot mapping's `pending_human_review` status, whether or not an approval event exists. No approval event exists outside disposable test databases.

## Worksheet confirmation and system approval

These are different things, and only the first has happened for CTRL-001.

| | Worksheet confirmation | System approval |
|---|---|---|
| What it is | The GRC lead confirms reviewer decisions in the human-review worksheet | An approval event written by `record_approval` in an operational register |
| Where it lives | The worksheet outside the repository, summarised in [CTRL-001 review decisions](grc-ctrl-001-review-decisions.md) | The `approval_events` table of the register |
| Checks applied | Human judgement, recorded with rationale and cited references | Every eligibility check in the workflow above, in one transaction |
| Effect on the pilot | None. Every mapping stays `pending_human_review` | None today. The event is written to the register's `approval_events` table only; no integration updates the pilot's `pending_human_review` status |
| CTRL-001 today | Confirmed on 2026-12-25 (worksheet revision 3) | **Not done.** No CTRL-001 snapshot, record or approval event exists |

In the register, a worksheet decision would be recorded with `review_state = worksheet_confirmed`. That records a decision; it is not an approval. System approval of any mapping needs separate authorisation, even once the prerequisites below are met.

## Open prerequisites

The register is not ready for operational use. Each point needs a team decision or separate authorisation:

- **Operational register.**
  - The path, owner and backup are agreed, but the service account, folder and database have not been created.
  - No operational migration has been run.
- **Identity source.** Approver and reviewer identities come from a fixture stub that maps accounts to person IDs. The real identity source is not decided.
- **Roles and delegations.**
  - **No grant path:** the tables exist, but nothing grants or revokes roles or delegations; the tests insert synthetic rows.
  - **Upgraded registers:** a register upgraded from `0002` has empty role tables, so every approval is refused until they are filled.
  - **Reviewer's role:** submissions and re-review actions record the reviewer's role as declared; it is verified only at approval time.
- **Condition requirements.** The conditions each mapping depends on come from a fixture. Their operational source is not decided, and the two condition names have fixture wording that needs the GRC Lead's definitions.
- **Calendar and escalation.** The business-day calendar for the five-day deadline is a fixture, and overdue flags are only listed. The real calendar and escalation channel are not decided.
- **CTRL-001.**
  - **Not in the register:** no CTRL-001 snapshot has been saved, and its decisions have not been entered.
  - **SRS relationship:** none is assigned to any CTRL-001 mapping.
  - **GDPR applicability:** still unconfirmed.
  - **Test coverage:** the integration tests check only the CTRL-001 files in the repository, not pilot outputs kept outside it.
- **Raw model output.** The check of how raw model output is stored is deferred.
