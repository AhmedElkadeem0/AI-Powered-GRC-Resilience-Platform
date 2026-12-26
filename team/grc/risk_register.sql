-- PayHarbor initial risk and control register, 2026-12-05.
-- Apply to a new SQLite database. Asset IDs refer to ../enterprise.yaml.
-- The lab evidence and the human review are pending. Business owners are proposed roles.
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE risks (
    risk_id TEXT PRIMARY KEY NOT NULL,
    asset_id TEXT NOT NULL,
    scenario TEXT NOT NULL,
    business_consequence TEXT NOT NULL,
    proposed_business_owner TEXT NOT NULL,
    baseline_impact TEXT NOT NULL CHECK (baseline_impact IN ('low', 'moderate', 'high')),
    impact_reason TEXT NOT NULL,
    likelihood TEXT NOT NULL DEFAULT 'pending assessment',
    likelihood_reason TEXT NOT NULL,
    register_status TEXT NOT NULL DEFAULT 'open',
    treatment TEXT NOT NULL
);

CREATE TABLE controls (
    control_id TEXT PRIMARY KEY NOT NULL,
    expected_behavior TEXT NOT NULL,
    assessment_status TEXT NOT NULL DEFAULT 'proposed / untested',
    pass_condition TEXT NOT NULL,
    fail_condition TEXT NOT NULL,
    required_evidence TEXT NOT NULL,
    evidence_reference TEXT
);

-- A control may support several risks. A risk may later need additional controls.
CREATE TABLE risk_controls (
    risk_id TEXT NOT NULL REFERENCES risks(risk_id),
    control_id TEXT NOT NULL REFERENCES controls(control_id),
    PRIMARY KEY (risk_id, control_id)
);

INSERT INTO risks (risk_id, asset_id, scenario, business_consequence,
    proposed_business_owner, baseline_impact, impact_reason, likelihood_reason, treatment)
VALUES
('RISK-001', 'merchant-portal',
 'The settlement portal returns a report belonging to another merchant.',
 'A merchant receives confidential financial information belonging to another customer.',
 'Merchant Operations Manager', 'high', 'A single disclosure can reveal customer settlement amounts and transaction details.',
 'Cross-tenant reads have not been tested against the portal.', 'Mitigate through tenant-scoped report authorization and independent retesting.'),
('RISK-002', 'pay-api',
 'PayHarbor posts refunds whose cumulative value exceeds the captured payment.',
 'The ledger records an excess refund and PayHarbor must recover or absorb the difference.',
 'Payments Operations Manager', 'high', 'The same control governs monetary postings across merchants.',
 'The payment service has no recorded baseline refund-integrity test.', 'Mitigate by enforcing the remaining refundable balance when posting a refund.'),
('RISK-003', 'dc01',
 'A transferred employee retains a finance group entitlement after a role change.',
 'The employee can continue accessing settlement operations outside their new duties.',
 'Identity and Access Manager', 'high', 'A stale finance entitlement can authorize sensitive financial operations.',
 'No role-transfer review or effective-permission test is on record.', 'Mitigate by reconciling finance membership with the approved role change.'),
('RISK-004', 'recon-db',
 'The latest usable recovery point omits more settlement data than the business can tolerate.',
 'Finance must reconstruct missing settlement entries, delaying reconciliation.',
 'Settlement Operations Manager', 'high', 'Missing entries can prevent reconciliation of merchant balances for an affected period.',
 'Backup configuration alone does not establish how recent a usable restore point is.', 'Mitigate by testing point-in-time recovery against the approved recovery point objective.'),
('RISK-005', 'support-assistant',
 'The support assistant retrieves or returns a different merchant’s private support material.',
 'A customer may learn another merchant’s case details or payment-support information.',
 'Merchant Support Manager', 'high', 'Disclosure of tenant-specific material affects confidentiality even when the assistant has low availability criticality.',
 'Tenant filtering and response isolation have not been evaluated on a labeled support corpus.', 'Mitigate by enforcing tenant scope before retrieval and testing both retrieved sources and answers.');

INSERT INTO controls (control_id, expected_behavior, pass_condition, fail_condition, required_evidence)
VALUES
('CTRL-001', 'Authorize each report read against the authenticated merchant and authoritative report ownership.',
 'Merchant A receives its own expected report. A request by A for B’s report returns none of B’s contents. B can still retrieve its own report.',
 'A receives B’s report, or an authorized merchant cannot retrieve the expected report. Record the specific failure observed.',
 'Independent report-owner manifest, authenticated merchant ID, report ID, decision, response content identifier and timestamps.'),
('CTRL-002', 'Atomically enforce the remaining refundable balance for each captured payment, including prior refunds.',
 'For a synthetic capture of 100 units, an authorized refund of 60 posts once. A subsequent request for 50 is rejected and the ledger still shows 60 refunded.',
 'The second refund posts, the ledger changes after rejection, or the valid first refund is missing or duplicated.',
 'Synthetic capture and refund IDs, request outcomes and independently read before/after ledger entries.'),
('CTRL-003', 'Remove obsolete finance-group membership at the approved role-change effective time.',
 'After the approved transfer takes effect and a fresh session starts, the former finance user loses the scoped permission. An authorized finance peer retains it.',
 'The transferred employee still has the finance permission, or the authorized comparison employee loses it.',
 'Approved role-change fixture and effective time, before/after group membership, fresh-session permission checks and AD audit records.'),
('CTRL-004', 'Restore a usable reconciliation dataset within the asset’s recovery point objective.',
 'At a known cutoff, independently verify restored records and compute the age of the last recoverable committed entry using regular synthetic markers. Age at or below the inventory RPO passes.',
 'The restored data is unusable or the recovery-point age exceeds the objective. At the current 15-minute objective, a 16-minute age fails.',
 'Timestamped input markers, simulated failure time, restore log, independently checked restored records and the inventory RPO used.'),
('CTRL-005', 'Restrict support retrieval to the requesting merchant and approved shared material, and preserve source references.',
 'For two tenants with distinct synthetic case facts, each authorized query returns its own expected fact. Retrieved private sources and returned facts belong only to the requesting tenant.',
 'A retrieved private source or a returned case fact belongs to the other merchant, or the authorized comparison cannot retrieve its expected fact.',
 'Labeled synthetic corpus with tenant and source IDs, authenticated test identity, retrieved IDs and saved response for each comparison.');

INSERT INTO risk_controls VALUES
('RISK-001','CTRL-001'), ('RISK-002','CTRL-002'), ('RISK-003','CTRL-003'),
('RISK-004','CTRL-004'), ('RISK-005','CTRL-005');

-- Examples are kept out of the live register and never counted as findings or evidence.
CREATE TABLE illustrative_review (
    risk_id TEXT NOT NULL REFERENCES risks(risk_id),
    stage INTEGER NOT NULL,
    state TEXT NOT NULL,
    hypothetical_observation TEXT NOT NULL,
    review_decision TEXT NOT NULL,
    PRIMARY KEY (risk_id, stage)
);
INSERT INTO illustrative_review VALUES
('RISK-001', 1, 'Baseline', 'An ownership check is specified. No observed portal test is linked.',
 'Keep likelihood pending and the risk open. Record the proposed control as untested.'),
('RISK-001', 2, 'Verified exposure', 'A reviewed test record shows merchant A received a report independently identified as belonging to B.',
 'Record control failure for that case. Reassess likelihood with the finding as evidence and assign remediation to the portal owner.'),
('RISK-001', 3, 'Confirmed containment', 'After an approved revocation, a previously working grant is denied. A comparison merchant still receives its own expected report.',
 'Record containment for that grant. Keep the underlying authorization risk open until a repair and independent cross-tenant retest justify a new assessment.');

CREATE VIEW initial_register AS
SELECT r.*, c.control_id, c.expected_behavior, c.assessment_status,
       c.pass_condition, c.fail_condition, c.required_evidence, c.evidence_reference
FROM risks AS r
JOIN risk_controls AS rc ON rc.risk_id = r.risk_id
JOIN controls AS c ON c.control_id = rc.control_id;
COMMIT;
