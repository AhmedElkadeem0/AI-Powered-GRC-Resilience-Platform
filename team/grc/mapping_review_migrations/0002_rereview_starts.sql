-- Record when the review of a re-review flag starts, for the five-business-day deadline. One start per flag.
CREATE TABLE rereview_starts (
    start_id TEXT NOT NULL PRIMARY KEY,
    flag_id TEXT NOT NULL UNIQUE REFERENCES rereview_flags (flag_id),
    starter_role TEXT NOT NULL,
    starter_account_id TEXT NOT NULL,
    starter_person_id TEXT NOT NULL,
    starter_delegation_ref TEXT,
    started_at TEXT NOT NULL
);
CREATE TRIGGER rereview_starts_update BEFORE UPDATE ON rereview_starts BEGIN SELECT RAISE(ABORT, 'rereview_starts is append-only'); END;
CREATE TRIGGER rereview_starts_delete BEFORE DELETE ON rereview_starts BEGIN SELECT RAISE(ABORT, 'rereview_starts is append-only'); END;
