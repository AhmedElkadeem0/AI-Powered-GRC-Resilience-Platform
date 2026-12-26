-- Role assignments and delegations, read when an approval is checked. Times are UTC ISO 8601 text.
CREATE TABLE role_assignments (
    assignment_id TEXT NOT NULL PRIMARY KEY,
    person_id TEXT NOT NULL CHECK (person_id <> ''),
    role TEXT NOT NULL CHECK (role IN ('GRC Reviewer', 'GRC Lead', 'Project Lead')),
    valid_from TEXT NOT NULL,
    valid_until TEXT,
    assigned_by_person_id TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);
-- Each delegation is time-limited. The GRC Lead delegates review to a substitute GRC Reviewer, and the project lead
-- delegates approval to an Acting GRC Lead.
CREATE TABLE delegations (
    delegation_id TEXT NOT NULL PRIMARY KEY,
    delegator_person_id TEXT NOT NULL,
    delegator_role TEXT NOT NULL,
    delegate_person_id TEXT NOT NULL CHECK (delegate_person_id <> ''),
    action TEXT NOT NULL,
    acting_role TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    CHECK (valid_until > valid_from),
    CHECK (delegate_person_id <> delegator_person_id),
    CHECK ((action = 'review' AND acting_role = 'Substitute GRC Reviewer' AND delegator_role = 'GRC Lead')
        OR (action = 'approval' AND acting_role = 'Acting GRC Lead' AND delegator_role = 'Project Lead'))
);
CREATE TABLE delegation_revocations (
    delegation_id TEXT NOT NULL PRIMARY KEY REFERENCES delegations (delegation_id),
    revoked_by_person_id TEXT NOT NULL,
    revoked_at TEXT NOT NULL
);
CREATE TRIGGER role_assignments_update BEFORE UPDATE ON role_assignments BEGIN SELECT RAISE(ABORT, 'role_assignments is append-only'); END;
CREATE TRIGGER role_assignments_delete BEFORE DELETE ON role_assignments BEGIN SELECT RAISE(ABORT, 'role_assignments is append-only'); END;
CREATE TRIGGER delegations_update BEFORE UPDATE ON delegations BEGIN SELECT RAISE(ABORT, 'delegations is append-only'); END;
CREATE TRIGGER delegations_delete BEFORE DELETE ON delegations BEGIN SELECT RAISE(ABORT, 'delegations is append-only'); END;
CREATE TRIGGER delegation_revocations_update BEFORE UPDATE ON delegation_revocations BEGIN SELECT RAISE(ABORT, 'delegation_revocations is append-only'); END;
CREATE TRIGGER delegation_revocations_delete BEFORE DELETE ON delegation_revocations BEGIN SELECT RAISE(ABORT, 'delegation_revocations is append-only'); END;
