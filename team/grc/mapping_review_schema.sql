-- Current schema of the GRC mapping review register. A separate SQLite file from the Risk Register.
-- Migrations in grc/mapping_review_migrations/ must produce exactly this schema.
-- schema_migrations is created by the runner in grc/mapping_review.py, not here.
-- pilot_status is not stored: the pilot reports it, and only a future approval event can change it.

-- A snapshot digest may repeat across versions, for example when content returns to an earlier state.
CREATE TABLE control_versions (
    version_id TEXT NOT NULL PRIMARY KEY,
    control_id TEXT NOT NULL CHECK (control_id <> ''),
    version_number INTEGER NOT NULL CHECK (version_number > 0),
    snapshot TEXT NOT NULL CHECK (json_valid(snapshot)),
    snapshot_sha256 TEXT NOT NULL CHECK (length(snapshot_sha256) = 64 AND snapshot_sha256 NOT GLOB '*[^0-9a-f]*'),
    saved_at TEXT NOT NULL,
    CHECK (version_id = control_id || '/v' || version_number),
    UNIQUE (control_id, version_number)
);

CREATE TABLE condition_names (
    name TEXT NOT NULL PRIMARY KEY CHECK (name GLOB '[a-z]*' AND name NOT GLOB '*[^a-z0-9_]*'),
    definition TEXT NOT NULL CHECK (definition <> ''),
    allowed_statuses TEXT NOT NULL CHECK (json_valid(allowed_statuses) AND json_type(allowed_statuses) = 'array'),
    evidence_required TEXT NOT NULL CHECK (evidence_required <> ''),
    eligibility_effect TEXT NOT NULL CHECK (eligibility_effect <> ''),
    added_by_role TEXT NOT NULL,
    added_by_account_id TEXT NOT NULL,
    added_by_person_id TEXT NOT NULL,
    added_at TEXT NOT NULL
);

CREATE TABLE review_records (
    record_id TEXT NOT NULL PRIMARY KEY,
    proposal_id TEXT NOT NULL CHECK (proposal_id <> ''),
    supersedes TEXT REFERENCES review_records (record_id),
    supersession_reason TEXT,
    control_id TEXT NOT NULL,
    control_version_id TEXT NOT NULL,
    control_snapshot_sha256 TEXT NOT NULL,
    control_status_at_decision TEXT,
    framework_id TEXT NOT NULL,
    framework_edition TEXT NOT NULL,
    clause_id TEXT NOT NULL,
    clause_title TEXT,
    page TEXT,
    source_url TEXT NOT NULL,
    clause_text_sha256 TEXT NOT NULL,
    reference_pack_digest TEXT NOT NULL,
    cited_excerpt TEXT NOT NULL,
    excerpt_origin TEXT NOT NULL,
    excerpt_verified INTEGER NOT NULL CHECK (excerpt_verified IN (0, 1)),
    model_id TEXT,
    run_artifact_ref TEXT,
    run_artifact_sha256 TEXT,
    proposal_origin TEXT NOT NULL CHECK (proposal_origin IN ('model', 'reviewer')),
    proposal_id_in_artifact TEXT,
    original_relationship TEXT,
    pipeline_outcome TEXT NOT NULL CHECK (pipeline_outcome IN ('accepted', 'rejected', 'not_applicable')),
    pipeline_reason TEXT,
    review_outcome TEXT NOT NULL CHECK (review_outcome IN ('mapping_supported', 'insufficient_evidence')),
    worksheet_relationship TEXT,
    srs_relationship TEXT CHECK (srs_relationship IN
        ('Equivalent', 'Overlapping', 'Partially Overlapping', 'Framework-Specific')),
    decision_rationale TEXT NOT NULL CHECK (decision_rationale <> ''),
    scope TEXT,
    confidence TEXT,
    conditions TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(conditions) AND json_type(conditions) = 'array'),
    reviewer_role TEXT NOT NULL,
    reviewer_account_id TEXT NOT NULL,
    reviewer_person_id TEXT NOT NULL,
    reviewer_delegation_ref TEXT,
    prepared_by TEXT,
    decision_date TEXT NOT NULL,
    worksheet_revision TEXT,
    worksheet_digest TEXT,
    review_state TEXT NOT NULL CHECK (review_state IN ('proposed', 'worksheet_confirmed', 'reviewer_confirmed')),
    recorded_at TEXT NOT NULL,
    CHECK (supersedes IS NULL OR supersedes <> record_id),
    CHECK ((supersedes IS NULL) = (supersession_reason IS NULL)),
    CHECK (review_outcome = 'mapping_supported' OR srs_relationship IS NULL)
);
-- One initial record per proposal, and at most one successor per record.
CREATE UNIQUE INDEX one_initial_record_per_proposal ON review_records (proposal_id) WHERE supersedes IS NULL;
CREATE UNIQUE INDEX one_successor_per_record ON review_records (supersedes) WHERE supersedes IS NOT NULL;
CREATE INDEX review_records_by_proposal ON review_records (proposal_id);
CREATE TRIGGER review_records_same_proposal BEFORE INSERT ON review_records
WHEN NEW.supersedes IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM review_records WHERE record_id = NEW.supersedes AND proposal_id = NEW.proposal_id)
BEGIN SELECT RAISE(ABORT, 'supersedes must name an existing record of the same proposal'); END;

-- Unsubmitted drafts are the only rows that may be changed or deleted.
CREATE TABLE review_drafts (
    draft_id TEXT NOT NULL PRIMARY KEY,
    owner_person_id TEXT NOT NULL,
    owner_account_id TEXT NOT NULL,
    proposal_id TEXT NOT NULL,
    supersedes TEXT,
    content TEXT NOT NULL CHECK (json_valid(content)),
    created_at TEXT NOT NULL,
    last_saved_at TEXT NOT NULL
);

CREATE TABLE approval_events (
    approval_id TEXT NOT NULL PRIMARY KEY,
    record_id TEXT NOT NULL REFERENCES review_records (record_id),
    reviewer_role TEXT NOT NULL,
    reviewer_account_id TEXT NOT NULL,
    reviewer_person_id TEXT NOT NULL,
    reviewer_delegation_ref TEXT,
    approver_role TEXT NOT NULL,
    approver_account_id TEXT NOT NULL,
    approver_person_id TEXT NOT NULL,
    approver_delegation_ref TEXT,
    approved_at TEXT NOT NULL,
    CHECK (approver_person_id <> reviewer_person_id)
);

CREATE TABLE rereview_flags (
    flag_id TEXT NOT NULL PRIMARY KEY,
    record_id TEXT NOT NULL REFERENCES review_records (record_id),
    reason TEXT NOT NULL CHECK (reason IN ('control_content', 'clause_text_or_edition', 'test_evidence', 'condition_status')),
    detail TEXT NOT NULL,
    opened_at TEXT NOT NULL
);

CREATE TABLE rereview_closures (
    closure_id TEXT NOT NULL PRIMARY KEY,
    flag_id TEXT NOT NULL UNIQUE REFERENCES rereview_flags (flag_id),
    outcome TEXT NOT NULL CHECK (outcome IN ('successor', 'decision_stands')),
    successor_record_id TEXT REFERENCES review_records (record_id),
    explanation TEXT,
    evidence_ref TEXT,
    closer_role TEXT NOT NULL,
    closer_account_id TEXT NOT NULL,
    closer_person_id TEXT NOT NULL,
    closer_delegation_ref TEXT,
    closed_at TEXT NOT NULL,
    CHECK ((outcome = 'successor' AND successor_record_id IS NOT NULL)
        OR (outcome = 'decision_stands' AND successor_record_id IS NULL
            AND coalesce(explanation, '') <> '' AND coalesce(evidence_ref, '') <> ''))
);

-- When the review of a flag starts, for the five-business-day deadline. One start per flag.
CREATE TABLE rereview_starts (
    start_id TEXT NOT NULL PRIMARY KEY,
    flag_id TEXT NOT NULL UNIQUE REFERENCES rereview_flags (flag_id),
    starter_role TEXT NOT NULL,
    starter_account_id TEXT NOT NULL,
    starter_person_id TEXT NOT NULL,
    starter_delegation_ref TEXT,
    started_at TEXT NOT NULL
);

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

CREATE TABLE clause_selections (
    selection_id TEXT NOT NULL PRIMARY KEY,
    control_id TEXT NOT NULL,
    framework_id TEXT NOT NULL,
    clause_id TEXT NOT NULL,
    selected_record_id TEXT NOT NULL REFERENCES review_records (record_id),
    rationale TEXT NOT NULL CHECK (rationale <> ''),
    selector_role TEXT NOT NULL,
    selector_account_id TEXT NOT NULL,
    selector_person_id TEXT NOT NULL,
    selected_at TEXT NOT NULL
);

-- Submitted history never changes.
CREATE TRIGGER control_versions_update BEFORE UPDATE ON control_versions BEGIN SELECT RAISE(ABORT, 'control_versions is append-only'); END;
CREATE TRIGGER control_versions_delete BEFORE DELETE ON control_versions BEGIN SELECT RAISE(ABORT, 'control_versions is append-only'); END;
CREATE TRIGGER condition_names_update BEFORE UPDATE ON condition_names BEGIN SELECT RAISE(ABORT, 'condition_names is append-only'); END;
CREATE TRIGGER condition_names_delete BEFORE DELETE ON condition_names BEGIN SELECT RAISE(ABORT, 'condition_names is append-only'); END;
CREATE TRIGGER review_records_update BEFORE UPDATE ON review_records BEGIN SELECT RAISE(ABORT, 'review_records is append-only'); END;
CREATE TRIGGER review_records_delete BEFORE DELETE ON review_records BEGIN SELECT RAISE(ABORT, 'review_records is append-only'); END;
CREATE TRIGGER approval_events_update BEFORE UPDATE ON approval_events BEGIN SELECT RAISE(ABORT, 'approval_events is append-only'); END;
CREATE TRIGGER approval_events_delete BEFORE DELETE ON approval_events BEGIN SELECT RAISE(ABORT, 'approval_events is append-only'); END;
CREATE TRIGGER rereview_flags_update BEFORE UPDATE ON rereview_flags BEGIN SELECT RAISE(ABORT, 'rereview_flags is append-only'); END;
CREATE TRIGGER rereview_flags_delete BEFORE DELETE ON rereview_flags BEGIN SELECT RAISE(ABORT, 'rereview_flags is append-only'); END;
CREATE TRIGGER rereview_closures_update BEFORE UPDATE ON rereview_closures BEGIN SELECT RAISE(ABORT, 'rereview_closures is append-only'); END;
CREATE TRIGGER rereview_closures_delete BEFORE DELETE ON rereview_closures BEGIN SELECT RAISE(ABORT, 'rereview_closures is append-only'); END;
CREATE TRIGGER clause_selections_update BEFORE UPDATE ON clause_selections BEGIN SELECT RAISE(ABORT, 'clause_selections is append-only'); END;
CREATE TRIGGER clause_selections_delete BEFORE DELETE ON clause_selections BEGIN SELECT RAISE(ABORT, 'clause_selections is append-only'); END;
CREATE TRIGGER rereview_starts_update BEFORE UPDATE ON rereview_starts BEGIN SELECT RAISE(ABORT, 'rereview_starts is append-only'); END;
CREATE TRIGGER rereview_starts_delete BEFORE DELETE ON rereview_starts BEGIN SELECT RAISE(ABORT, 'rereview_starts is append-only'); END;
CREATE TRIGGER role_assignments_update BEFORE UPDATE ON role_assignments BEGIN SELECT RAISE(ABORT, 'role_assignments is append-only'); END;
CREATE TRIGGER role_assignments_delete BEFORE DELETE ON role_assignments BEGIN SELECT RAISE(ABORT, 'role_assignments is append-only'); END;
CREATE TRIGGER delegations_update BEFORE UPDATE ON delegations BEGIN SELECT RAISE(ABORT, 'delegations is append-only'); END;
CREATE TRIGGER delegations_delete BEFORE DELETE ON delegations BEGIN SELECT RAISE(ABORT, 'delegations is append-only'); END;
CREATE TRIGGER delegation_revocations_update BEFORE UPDATE ON delegation_revocations BEGIN SELECT RAISE(ABORT, 'delegation_revocations is append-only'); END;
CREATE TRIGGER delegation_revocations_delete BEFORE DELETE ON delegation_revocations BEGIN SELECT RAISE(ABORT, 'delegation_revocations is append-only'); END;
