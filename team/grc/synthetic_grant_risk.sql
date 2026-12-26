-- Synthetic third-party grant risk for disposable registers. Apply after risk_register.sql.
-- Never apply it to the working register. PayHarbor has not reviewed this risk or control.
PRAGMA foreign_keys = ON;
BEGIN;

-- Synthetic scoring runs only where this table exists.
CREATE TABLE disposable_register (notice TEXT NOT NULL);
INSERT INTO disposable_register VALUES ('Synthetic test data. Delete after use.');

INSERT INTO risks (risk_id, asset_id, scenario, business_consequence,
    proposed_business_owner, baseline_impact, impact_reason, likelihood_reason, treatment)
VALUES
('RISK-SYN-001', 'merchant-portal',
 'A third-party reporting connector uses a grant beyond the merchant it was issued for.',
 'A third party can read settlement reports of a merchant that did not authorize it.',
 'Merchant Operations Manager', 'high', 'Synthetic value for tests.',
 'Synthetic risk. Only fixture evidence exists.', 'Mitigate by revoking the grant, then repairing and retesting grant scope.');

INSERT INTO controls (control_id, expected_behavior, pass_condition, fail_condition, required_evidence)
VALUES
('CTRL-SYN-001', 'Limit each third-party grant to the merchant that authorized it, and revoke it on demand.',
 'The revoked grant is denied. An unaffected merchant still reads its own report.',
 'The revoked grant still works, or an unaffected merchant loses its own access.',
 'Synthetic grant ID, denied request, unaffected merchant check and service health.');

INSERT INTO risk_controls VALUES ('RISK-SYN-001', 'CTRL-SYN-001');
COMMIT;
