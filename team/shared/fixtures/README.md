# Synthetic contract fixtures

Use these records only in standalone development or disposable tests. No fixture represents an observed assessment or an approved action. Evidence references are inert identifiers for synthetic data. Use a fixture resolver in tests.

1. Load the current API-01 fixture and resolve `merchant-portal` to tier 2.
2. Validate `incident-r1.json` with an empty finding list and unknown containment and remediation times. Its `residual_status` is `unknown`, because the scenario states an ownership mismatch and not a returned report.
3. Validate `finding.json` and `findings.sarif.json`. Both represent the same finding and must deduplicate to one when both are sent to API-03.
4. Validate `incident-r2.json`. It links the finding later and reports a scoped synthetic containment observation. Separate references cover the denied merchant A grant, merchant B's access to its own report and payment health. Remediation evidence is empty, and the remediation time and MTTR stay null. `started_at` stays at 12:01 because the finding's 12:00 step records only that a grant audit record exists. That record alone does not establish the start of incident activity, so MTTD stays at 60 seconds.
5. In endpoint tests, send revision 2 ahead of revision 1 and expect 409. Retry after revision 1 is accepted. Resend either accepted snapshot and expect 200 without another downstream event.

`merchant-portal-audit.jsonl` is separate from these records. It holds four synthetic audit log lines for the [Blue detection slice](../../docs/blue-telemetry-detection.md) under its own run ID. The last line is truncated on purpose.

`blue-export-audit.jsonl` and `blue-export-evidence.json` are for the Blue export to API-04. The evidence map stands in for assessed records of two log lines, each tied to its producer and `event_id`. They state the requesting merchant and the report owner, as an assessor would after checking the ownership record. Each `log_sha256` covers the exact line, so update it if the line changes.

`windows-security-auth.xml` and `linux-auth.log` are hand-written sign-in records for the [Blue authentication parsers](../../docs/blue-auth-telemetry.md). Each file has valid, unsupported and truncated records. The Linux file uses the traditional format without a year, so read it as 2026 in Africa/Cairo.

`signin-scenarios.json` holds seven hand-written sign-in scenarios with their supporting records for `blue/auth_scenarios.py`, which renders them as synthetic logs. The rules are in the [scenario brief](../../docs/blue-auth-scenario-brief.md). It is test input only and not part of any dataset.

`dns-resolver.jsonl` holds twelve hand-written resolver records for the [Blue DNS features](../../docs/blue-dns-features.md), with a repeated, a conflicting, an incomplete and a truncated record among them. `dns-resolver.expected.json` states the expected result and was written by hand, so do not regenerate it from the output.

`dns-events.jsonl` holds twelve hand-written resolver records for the [DNS v1 events](../../docs/blue-dns-features.md#dns-v1-events). `dns-events.expected.json` holds the four complete events, one duplicate and seven rejections they must give. It was written by hand before the integration, so do not regenerate it either.

`fortigate-traffic.log` and `suricata-eve-alert.jsonl` each hold eight hand-written records for the [Blue perimeter parsers](../../docs/blue-perimeter-logs.md): three that give an event, two of them identical, and five that must be rejected. The matching `.expected.json` files were written by hand before the parsers, so do not regenerate them from the output.

`control-mapping-responses.json` holds hand-written answers for the [control-mapping pilot](../../docs/grc-control-mapping.md). No model produced them, so they are not mapping suggestions.

Consumers of the earlier incident v1 draft must replace their copied incident fixtures and update their validators. See the [integration contract](../../docs/integration-contracts.md).

Run from the PurpleLedger root with `handoff/requirements-check.txt` installed in a virtual environment.

```sh
python3 handoff/check_integration_contracts.py
```

Supply `--sarif-schema shared/schemas/sarif-schema-2.1.0.json` to also validate the complete SARIF envelope.
