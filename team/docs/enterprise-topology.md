# PayHarbor enterprise topology

Design baseline for SRS M01-01, M01-06, M05-01–04 and constraints A-01–04. The lab network and recovery design are proposed. Deployment and live telemetry still require verification.

## Isolated lab network

```mermaid
flowchart LR
  subgraph CLIENT["Synthetic client network"]
    A["Merchant A and Merchant B"]
    W["win-client-01"]
  end
  subgraph EDGE["Perimeter"]
    FW["fw-edge-01 · FortiGate"]
    IDS["ids-edge-01 · Suricata on mirrored edge traffic"]
  end
  subgraph APP["Application network"]
    P["merchant-portal"]
    API["pay-api"]
    SA["support-assistant"]
  end
  subgraph CORE["Restricted identity and data network"]
    DC["dc01 · Windows AD and DNS"]
    DB["recon-db · Linux"]
  end
  subgraph MGMT["Management and security network"]
    SOC["blue-soc-01 · collectors and SOC"]
    GRC["grc-01 · API and risk register"]
    E["evidence-01 · evidence intake"]
    OPS["Operator, Analyst, CISO and Admin"]
  end
  subgraph REC["Isolated recovery segment"]
    BK["backup-01 · restore staging"]
  end
  A --> FW --> P
  FW --> API
  FW -->|"Mirrored telemetry"| IDS
  P -->|"Tenant-scoped report reads"| DB
  SA -->|"Tenant-scoped support corpus"| DB
  API -->|"Settlement records"| DB
  W -->|"Staff identity"| DC
  FW -.-> SOC
  IDS -.-> SOC
  W -.-> SOC
  DC -.-> SOC
  DB -.-> SOC
  P -.-> SOC
  API -.-> SOC
  SA -.-> SOC
  E -->|"API-03"| GRC
  SOC -->|"API-04"| GRC
  GRC -->|"API-01"| SOC
  GRC -->|"API-01"| E
  OPS --> SOC
  OPS --> GRC
  OPS --> E
  DB -->|"Backup export"| BK
  DC -->|"Directory backup export"| BK
```

| Segment | Proposed private subnet | Boundary |
|---|---|---|
| Client | 10.77.10.0/24 | Synthetic merchant sessions and staff test workstation. Deny management access. |
| Application | 10.77.20.0/24 | Merchant portal, payments API and Linux-hosted support service. Allow only named service dependencies into the core. |
| Identity and data | 10.77.30.0/24 | AD/DNS and reconciliation database. Separate their service access policies even if they share a lab subnet. |
| Management and security | 10.77.40.0/24 | Collector, peer APIs and role-specific operator access. No general routing from clients. |
| Recovery | 10.77.50.0/24 | Separate restore staging. Restrict backup transfer and restore access. |

The firewall sits between the client and application segments and mediates routed access between lab zones. Suricata observes a mirror and supplies an independent telemetry source. FortiGate and Suricata are the chosen design baseline, subject to lab availability. Retain the SRS grading distinction if different equipment is demonstrated. Record actual VM inventory, collector transport, timestamps and device footprints before calling the topology live. Use local VM networks and internal Compose networks. Bind operator access locally. Keep lab routes off university and corporate networks.

## Asset and dependency register

The first five IDs are the existing API-01 profile and risk-register join keys. Infrastructure IDs below are reserved in this design and remain outside the current five-profile feed. Add their lab addresses, owners and recovery values to API-01 through a reviewed inventory change before using them as cross-course `target_asset` values.

| Asset ID | Zone and workload | Proposed accountable role | Tier | Dependencies and telemetry |
|---|---|---|---:|---|
| pay-api | Application · authorizations/refunds | Payments Operations Manager | 1 | Gateway and durable payment ledger. App audit and transaction health. Reconciliation receives settlement records. |
| dc01 | Identity/data · Windows AD and DNS | Identity and Access Manager | 1 | DNS, time and directory backups. Windows Security, Sysmon and AD events. |
| merchant-portal | Application · settlement reports | Merchant Operations Manager | 2 | Merchant identity, tenant grant store and recon-db. Grant and report ownership audit. |
| recon-db | Identity/data · Linux settlement store | Settlement Operations Manager | 2 | Payment records and retrievable backups. Database audit plus auth.log, syslog and auditd. |
| support-assistant | Application · Linux support service | Merchant Support Manager | 3 | Merchant identity, scoped corpus and model endpoint. Retrieval provenance and application audit. |
| fw-edge-01 | Perimeter · FortiGate | Network Operations Lead | 1 | Zone gateway, configuration backup and time. Firewall syslog. |
| ids-edge-01 | Perimeter · Suricata sensor | SOC Lead | 2 | Traffic mirror and time. Structured network telemetry. |
| win-client-01 | Client · Windows test endpoint | Endpoint Operations Lead | 4 | dc01 and time. Windows Security and Sysmon logs. |
| blue-soc-01 | Management · ingestion and response | SOC Lead | 1 | Telemetry transport, evidence storage and GRC API. Audit and queue health. |
| grc-01 | Management · inventory and risk | CISO / Risk Owner | 1 | Persistent risk store, identity and backups. Incident, finding and approval audit. |
| evidence-01 | Management · supplied assessment evidence | Evidence Coordinator | 2 | Evidence storage and authorized API-03 identity. Submission and verification audit. |
| backup-01 | Recovery · restore staging | Continuity Lead | 2 | Isolated storage and restore access. Backup and restore log. |

Recovery targets for the first five assets come from `enterprise.yaml`. Propose a local cold restore environment for the design. Confirm the separate site decision, RTO and WRT at the business review, especially whether a cold restore could meet the payment MTD. Infrastructure recovery targets and actual lab IPs are pending. Protect dc01, gateways, Blue, GRC, backup and the payment dependency path from automatic isolation. Use a common lab clock and keep clock quality visible in telemetry.

## Identities and trust

Merchant A and Merchant B have separate tenant identities. Staff identities use AD. The external reporting connector holds separate grants per tenant. A scoped action against A’s grant must preserve B’s own report access and payment health. The Red Operator handles supplied assessment evidence. The SOC Analyst investigates and approves actions within authorization. The CISO owns risk acceptance. The Admin configures the platform. Use distinct service identities for API-03 and API-04 and audit their writes. Standalone mode uses the contract fixtures. Integrated mode exchanges the same records over HTTP within the lab.
