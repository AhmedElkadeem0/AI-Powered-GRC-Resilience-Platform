# PayHarbor asset profiles · API-01

**23 December 2026 · response schema v2 · route /api/v1/assets/profile**

Use `handoff/asset-profiles.example.json` for standalone development. For local HTTP, start the service from the PurpleLedger root with Python 3.11 or later.

```sh
python3 handoff/check_profiles.py
python3 grc/asset_service.py
```

In another terminal, read the current profiles.

```sh
curl -fsS http://127.0.0.1:8119/api/v1/assets/profile
```

The response is an array with the header `X-Asset-Profile-Schema: 2`. GRC owns the inventory. The service binds to loopback and validates the inventory at startup. Restart after editing. All current hostnames come from the existing synthetic URLs ending in `.invalid`. They are placeholders. Inventory membership gives no permission to act on a system.

## Which contract to use

| Purpose | File |
|---|---|
| Current schema | [asset-profiles.v2.json](../shared/schemas/asset-profiles.v2.json) |
| HTTP contract | [OpenAPI 3.0.3](../shared/contracts/asset-profiles.openapi.json) |
| Current offline data | [asset-profiles.example.json](asset-profiles.example.json) |
| Historical schema and example | [v1 schema](../shared/schemas/asset-profiles.v1.json) and [v1 fixture](asset-profiles.v1.example.json) |

The handout’s CNC 419 data exchange specifies six fields. SRS M01-02 adds `hostname` on the same URL. M01-01 allows tiers 1–4. We call this response schema v2 to preserve the original schema for migration. Version selectors and the response header are team conventions.

**Migration for strict consumers.** The default response now has seven required fields. Update the validator to v2 before using the default route. An old consumer can temporarily request `GET /api/v1/assets/profile?schema=1` for the six-field projection. If any asset has tier 4, this request returns HTTP 409. Upgrade the consumer before retrying. The producer never drops a row or converts tier 4 to another value. Unsupported, empty or repeated selectors return HTTP 400. Explicit `?schema=2` matches the default. The frozen v1 fixture is for regression testing only.

## Current fields

| Field | Consumer interpretation |
|---|---|
| asset_id | Stable unique join key. Copy it into target_asset. Never join by array order, address or hostname. |
| hostname | Short DNS-style name or dot-separated host name. No scheme, path or port. |
| ip_or_url | Address assigned by the lab owner. It can change independently of the asset ID. |
| criticality_tier | Integer 1–4. Existing team assignments use 1 for critical dependencies, 2 for important operations and 3 for supporting services. Tier 4 is supported and currently unassigned. |
| mtd_minutes | Nonnegative maximum tolerable downtime in minutes. |
| rpo_minutes | Nonnegative maximum tolerable data-loss interval in minutes, independent of MTD. |
| applicable_standards | Distinct framework names for scoping. These do not prove compliance. |

These fields describe assets across runs. Keep risk scores, business owners, evidence and exercise identifiers outside the public profile. Producer validation rejects duplicate asset IDs across rows. JSON Schema alone cannot enforce that join constraint.

## What each script does

- `grc/asset_service.py` reads the JSON-compatible inventory in `enterprise.yaml`, uses the v2 field and format rules, and prepares both permitted HTTP representations from the same snapshot. It does not modify the risk database.
- `handoff/check_profiles.py` checks the exported fixture, compares OpenAPI components to the schema files and tests tiers 1–4 and invalid inputs using temporary data. With `--http`, it serves two temporary loopback inventories, checks migration behavior and measures 100 sequential requests. With `--spec`, it also runs independent JSON Schema and OpenAPI validators.

```sh
python3 handoff/check_profiles.py --http
# Optional formal validation in a virtual environment
python3 -m pip install -r handoff/requirements-check.txt
python3 handoff/check_profiles.py --spec
```

After an approved inventory edit, run `cp enterprise.yaml handoff/asset-profiles.example.json` and rerun the checks. Leave the legacy fixture unchanged. Review the example records in the OpenAPI file when publishing a new snapshot.

## Independent consumer checks still due

1. The evidence liaison resolves `merchant-portal` from a supplied synthetic finding. The Blue consumer independently resolves a synthetic audit event to the same asset, hostname and tier 2.
2. Change only the tier in a temporary fixture to 4. The consumer should read 4 dynamically. An unknown asset stays unresolved and cannot authorize an automatic action.
3. Record input version, observed output, reviewer and date. Keep local test results separate from any live integrated demonstration.
