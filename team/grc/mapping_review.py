"""GRC mapping review register: snapshots, drafts, review submission, conditions, re-review and approval.

The register is its own SQLite file. Every call needs an explicit database path, and nothing here reads or
writes the Risk Register.
"""
import argparse
import hashlib
import json
import re
import sqlite3
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parent / "mapping_review_migrations"
MEMORY = ":memory:"
MIGRATION_NAME = re.compile(r"(\d{4})_([a-z0-9_]+)\.sql")
# The agreed control fields. A snapshot holds exactly these, each a non-blank string.
SNAPSHOT_FIELDS = ("control_id", "expected_behavior", "assessment_status", "pass_condition", "fail_condition",
                   "required_evidence")
# A draft expires this long after its last successful save. Reading it or a failed submission does not move that.
DRAFT_RETENTION = timedelta(days=7)
# Set from the draft's own columns, the verified identity or the register, never from draft content.
DRAFT_MANAGED = ("proposal_id", "supersedes", "reviewer_account_id", "reviewer_person_id", "recorded_at")
# Every condition status. The registry lists which of them each condition name allows.
CONDITION_STATUSES = ("unconfirmed", "confirmed", "ruled_out")
CONDITION_FIELDS = ("name", "status", "note", "evidence_ref", "resolved_on")
# The review of a re-review flag must start within this many business days of the flag opening.
REREVIEW_START_DAYS = 5
# Set from the verified identity or the register when a flag is closed with a successor.
SUCCESSOR_MANAGED = ("reviewer_account_id", "reviewer_person_id", "recorded_at")
# The runner owns this table, so a migration cannot drop or rewrite the history of migrations.
LEDGER = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY CHECK (version > 0),
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS schema_migrations_update BEFORE UPDATE ON schema_migrations
BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END;
CREATE TRIGGER IF NOT EXISTS schema_migrations_delete BEFORE DELETE ON schema_migrations
BEGIN SELECT RAISE(ABORT, 'schema_migrations is append-only'); END;
"""


class MigrationError(Exception):
    """The migrations on disk do not match the ones already applied."""


class SnapshotError(ValueError):
    """A control snapshot handoff is not exactly the six agreed, non-blank string fields."""


class SubmissionError(ValueError):
    """A review record was refused, and nothing was appended."""


class ControlVersionError(SubmissionError):
    """The record does not name a saved version of its control with exactly that snapshot digest."""


class StaleDecisionError(SubmissionError):
    """The record does not supersede the current decision of its proposal. The current record ID is reported."""

    def __init__(self, proposal_id, current_record_id):
        super().__init__(f"The current decision for {proposal_id} is {current_record_id}. Read it and resubmit")
        self.proposal_id, self.current_record_id = proposal_id, current_record_id


class ConditionError(SubmissionError):
    """A condition name, status or resolution is not allowed by the condition registry."""


class AccessError(ValueError):
    """The caller's identity cannot be verified, or the caller may not take this action."""


class DraftError(ValueError):
    """A draft operation was refused. Submitted records are never changed by draft operations."""


class DraftAccessError(DraftError, AccessError):
    """The caller's identity cannot be verified, or belongs to a different person from the draft's owner."""


class DraftNotFoundError(DraftError):
    """There is no such draft, or it expired and was deleted."""


class RereviewError(ValueError):
    """A re-review flag, start or closure was refused. Nothing was written."""


@dataclass(frozen=True)
class BusinessCalendar:
    """Business days in one time zone: every day except the weekend days (0 is Monday) and the listed holidays."""
    time_zone: timezone
    holidays: frozenset = frozenset()
    weekend: frozenset = frozenset({5, 6})

    def is_business_day(self, day):
        return day.weekday() not in self.weekend and day not in self.holidays


def deny_attach(action, *_):
    # The register works on one file. ATTACH could reach any other database, so it is refused.
    return sqlite3.SQLITE_DENY if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH) else sqlite3.SQLITE_OK


def deny_migration_control(action, *details):
    # The runner owns the transaction. SQLITE_TRANSACTION covers BEGIN, COMMIT, END and ROLLBACK, and
    # SQLITE_SAVEPOINT covers SAVEPOINT, RELEASE and ROLLBACK TO.
    if action in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SAVEPOINT):
        return sqlite3.SQLITE_DENY
    return deny_attach(action, *details)


@contextmanager
def migration_sql(connection):
    """Refuse transaction and savepoint commands while migration-file SQL runs, then restore the usual rules."""
    connection.set_authorizer(deny_migration_control)
    try:
        yield
    finally:
        connection.set_authorizer(deny_attach)


def connect(database, allow_memory=False):
    """Open the register at an explicit path, with foreign keys and recursive triggers on and ATTACH refused."""
    if database is None or str(database) == "":
        raise ValueError("Give the register database path explicitly")
    if str(database) == MEMORY:
        if not allow_memory:
            raise ValueError("An in-memory register needs allow_memory=True")
        target = MEMORY
    else:
        path = Path(database).resolve()
        if path.name.startswith("risk_register"):
            raise ValueError("The review register never opens a Risk Register file")
        if not path.parent.is_dir():
            raise FileNotFoundError(f"{path.parent} does not exist")
        target = str(path)
    db = sqlite3.connect(target, isolation_level=None, timeout=30)
    db.execute("PRAGMA foreign_keys = ON")
    # REPLACE deletes the conflicting row, and only fires DELETE triggers when recursive triggers are on.
    # Without this, INSERT OR REPLACE would rewrite append-only history.
    db.execute("PRAGMA recursive_triggers = ON")
    db.set_authorizer(deny_attach)
    return db


def statements(script):
    """Split a migration into complete SQL statements, trigger bodies included."""
    pending = ""
    for line in script.splitlines(keepends=True):
        pending += line
        if sqlite3.complete_statement(pending):
            yield pending.strip()
            pending = ""
    if pending.strip() and not all(part.strip().startswith("--") for part in pending.strip().splitlines()):
        raise MigrationError("A migration ends with an incomplete statement")


def migrations(folder=MIGRATIONS):
    """Return (version, name, sql, sha256) for each migration file, numbered from 0001 without gaps."""
    folder = Path(folder)
    if not folder.is_dir():
        raise MigrationError(f"The migration folder {folder} does not exist")
    found = []
    for path in sorted(folder.glob("*.sql")):
        match = MIGRATION_NAME.fullmatch(path.name)
        if not match:
            raise MigrationError(f"{path.name} is not named NNNN_name.sql")
        sql = path.read_bytes()
        found.append((int(match[1]), match[2], sql.decode("utf-8"), hashlib.sha256(sql).hexdigest()))
    if not found:
        raise MigrationError(f"The migration folder {folder} holds no migrations")
    if found[0][0] != 1:
        raise MigrationError(f"Migrations must start at 0001, not {found[0][0]:04d}")
    if [version for version, *_ in found] != list(range(1, len(found) + 1)):
        raise MigrationError("Migrations must be numbered 0001, 0002 and so on without gaps")
    return found


def migrate(database, folder=MIGRATIONS):
    """Apply the pending migrations in one transaction and return their versions.

    Applied migrations must still match the files on disk. Running it again on an up-to-date register changes nothing.
    The migrations are read and checked before the database is opened, so a bad folder never creates a file.
    """
    available = migrations(folder)
    with closing(connect(database)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            for statement in statements(LEDGER):
                connection.execute(statement)
            applied = {version: sha for version, sha in
                       connection.execute("SELECT version, sha256 FROM schema_migrations ORDER BY version")}
            known = {version: sha for version, _, _, sha in available}
            for version, sha in applied.items():
                if known.get(version) != sha:
                    raise MigrationError(f"Applied migration {version:04d} is missing or was edited")
            done = []
            for version, name, sql, sha in available:
                if version in applied:
                    continue
                with migration_sql(connection):
                    for statement in statements(sql):
                        connection.execute(statement)
                connection.execute("INSERT INTO schema_migrations (version, name, sha256, applied_at) VALUES (?, ?, ?, ?)",
                                   (version, name, sha, datetime.now(timezone.utc).isoformat(timespec="seconds")))
                done.append(version)
            connection.execute("COMMIT")
        except BaseException as error:
            # Keep the original error. A failed rollback is only added as a note.
            try:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
            except sqlite3.Error as failure:
                error.add_note(f"The rollback also failed: {failure}")
            raise
    return done


def reject_duplicates(pairs):
    keys = [key for key, _ in pairs]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise SnapshotError(f"The snapshot repeats {', '.join(repeated)}")
    return dict(pairs)


def parse_snapshot(handoff):
    """Read a JSON handoff into a validated snapshot. Duplicate keys are refused, unlike a default JSON parser."""
    if isinstance(handoff, bytes):
        try:
            handoff = handoff.decode("utf-8")
        except UnicodeDecodeError:
            raise SnapshotError("The snapshot is not UTF-8") from None
    try:
        snapshot = json.loads(handoff, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as error:
        raise SnapshotError(f"The snapshot is not valid JSON: {error.msg}") from None
    return validate_snapshot(snapshot)


def validate_snapshot(snapshot):
    """Check the six fields and return them unchanged. Blankness and lone surrogates are refused, never repaired."""
    if not isinstance(snapshot, dict):
        raise SnapshotError("The snapshot must be one JSON object")
    missing = [field for field in SNAPSHOT_FIELDS if field not in snapshot]
    extra = sorted(set(snapshot) - set(SNAPSHOT_FIELDS))
    if missing or extra:
        raise SnapshotError(f"The snapshot is missing {missing or 'nothing'} and has extra {extra or 'nothing'}")
    for field in SNAPSHOT_FIELDS:
        value = snapshot[field]
        if not isinstance(value, str):
            raise SnapshotError(f"{field} must be a string, not {'null' if value is None else type(value).__name__}")
        if value == "" or value.isspace():
            raise SnapshotError(f"{field} is empty or only whitespace")
        # JSON decodes a valid surrogate-pair escape into one character, so any surrogate left is a lone one.
        lone = next((char for char in value if "\ud800" <= char <= "\udfff"), None)
        if lone:
            raise SnapshotError(f"{field} contains the lone surrogate U+{ord(lone):04X}")
    return {field: snapshot[field] for field in SNAPSHOT_FIELDS}


def canonical_bytes(snapshot):
    """The bytes that are hashed and stored: the historical canonical JSON, ASCII-escaped, with no newline."""
    text = json.dumps(validate_snapshot(snapshot), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return text.encode("utf-8")


def snapshot_digest(snapshot):
    return hashlib.sha256(canonical_bytes(snapshot)).hexdigest()


def save_snapshot(database, handoff, now=None):
    """Save a control snapshot from a JSON handoff and return (version_id, created).

    The first save of a control is v1. If the content equals the control's latest version, nothing is saved and
    that version is returned. Any other content becomes the next version, even if an older version had it.
    The handoff is validated before the database is opened.
    """
    snapshot = parse_snapshot(handoff)
    content = canonical_bytes(snapshot)
    sha = hashlib.sha256(content).hexdigest()
    saved_at = (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")
    control_id = snapshot["control_id"]
    with closing(connect(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            latest = db.execute("SELECT version_id, version_number, snapshot_sha256 FROM control_versions "
                                "WHERE control_id = ? ORDER BY version_number DESC LIMIT 1", (control_id,)).fetchone()
            if latest and latest[2] == sha:
                db.execute("COMMIT")
                return latest[0], False
            number = latest[1] + 1 if latest else 1
            version_id = f"{control_id}/v{number}"
            db.execute("INSERT INTO control_versions (version_id, control_id, version_number, snapshot, "
                       "snapshot_sha256, saved_at) VALUES (?, ?, ?, ?, ?, ?)",
                       (version_id, control_id, number, content.decode("ascii"), sha, saved_at))
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
    return version_id, True


def check_control_version(db, record):
    """Refuse a record whose control version is missing, belongs to another control or has another digest."""
    version_id = record.get("control_version_id")
    saved = db.execute("SELECT control_id, snapshot_sha256 FROM control_versions WHERE version_id = ?",
                       (version_id,)).fetchone()
    if saved is None:
        raise ControlVersionError(f"No saved control version {version_id}")
    if saved[0] != record.get("control_id"):
        raise ControlVersionError(f"{version_id} belongs to {saved[0]}, not {record.get('control_id')}")
    if saved[1] != record.get("control_snapshot_sha256"):
        raise ControlVersionError(f"The snapshot SHA-256 does not match {version_id}")


def current_decision(db, proposal_id):
    """The record of the proposal that no other record supersedes, or None before the first decision."""
    row = db.execute("SELECT record_id FROM review_records AS r WHERE proposal_id = ? AND NOT EXISTS "
                     "(SELECT 1 FROM review_records WHERE supersedes = r.record_id)", (proposal_id,)).fetchone()
    return row[0] if row else None


def check_current(db, record):
    """Refuse a record unless supersedes names the current decision of the same proposal, or there is none yet."""
    proposal_id, supersedes = record.get("proposal_id"), record.get("supersedes")
    if supersedes is not None:
        target = db.execute("SELECT proposal_id FROM review_records WHERE record_id = ?", (supersedes,)).fetchone()
        if target is None:
            raise SubmissionError(f"supersedes names no record: {supersedes}")
        if target[0] != proposal_id:
            raise SubmissionError(f"{supersedes} belongs to {target[0]}, not {proposal_id}")
    current = current_decision(db, proposal_id)
    if current != supersedes:
        raise StaleDecisionError(proposal_id, current)


def text(value):
    return isinstance(value, str) and value.strip() != ""


def condition_registry(db):
    rows = db.execute("SELECT name, allowed_statuses FROM condition_names")
    return {name: json.loads(statuses) for name, statuses in rows}


def check_conditions(db, conditions):
    """Refuse conditions the registry does not allow. Each name appears once, and a resolved status needs evidence."""
    try:
        conditions = json.loads(conditions) if isinstance(conditions, str) else None
    except json.JSONDecodeError:
        conditions = None
    if not isinstance(conditions, list):
        raise ConditionError("conditions must be a JSON array")
    registry, seen = condition_registry(db), set()
    for condition in conditions:
        if not isinstance(condition, dict):
            raise ConditionError("Each condition must be a JSON object")
        extra = sorted(set(condition) - set(CONDITION_FIELDS))
        if extra:
            raise ConditionError(f"Unknown condition fields: {', '.join(extra)}")
        name, status = condition.get("name"), condition.get("status")
        if not text(name):
            raise ConditionError("Each condition needs a name that is a non-blank string")
        if name not in registry:
            raise ConditionError(f"Unknown condition name: {name}")
        if name in seen:
            raise ConditionError(f"The condition {name} appears more than once")
        seen.add(name)
        if status not in CONDITION_STATUSES or status not in registry[name]:
            raise ConditionError(f"{status} is not an allowed status for {name}")
        if "note" in condition and not isinstance(condition["note"], str):
            raise ConditionError(f"The note of {name} must be a string")
        if status == "unconfirmed":
            if "evidence_ref" in condition or "resolved_on" in condition:
                raise ConditionError(f"{name} is unconfirmed, so it has no evidence_ref or resolved_on")
            continue
        if not text(condition.get("evidence_ref")):
            raise ConditionError(f"{name} is {status}, so it needs evidence_ref")
        resolved_on = condition.get("resolved_on")
        try:
            valid = isinstance(resolved_on, str) and date.fromisoformat(resolved_on).isoformat() == resolved_on
        except ValueError:
            valid = False
        if not valid:
            raise ConditionError(f"{name} is {status}, so it needs resolved_on as a YYYY-MM-DD date")


def add_condition_name(database, identity, account_id, role, name, definition, allowed_statuses, evidence_required,
                       eligibility_effect, clock=None):
    """Add a name to the condition registry. Only the GRC Lead adds names, each with its full entry.

    The role is the one the caller acts in. Checking that the person holds it belongs to Phase 5.
    """
    person_id = verified_person(identity, account_id, AccessError)
    if role != "GRC Lead":
        raise AccessError("Only the GRC Lead adds condition names")
    statuses = list(allowed_statuses) if isinstance(allowed_statuses, (list, tuple)) else None
    if not statuses or len(set(statuses)) != len(statuses) or not set(statuses) <= set(CONDITION_STATUSES):
        raise ConditionError(f"allowed_statuses must be distinct values from {', '.join(CONDITION_STATUSES)}")
    if not all(text(value) for value in (name, definition, evidence_required, eligibility_effect)):
        raise ConditionError("A condition name needs a name, definition, required evidence and eligibility effect")
    with write_transaction(database) as db:
        now = instant(clock)
        db.execute("INSERT INTO condition_names (name, definition, allowed_statuses, evidence_required, "
                   "eligibility_effect, added_by_role, added_by_account_id, added_by_person_id, added_at) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (name, definition, json.dumps(statuses), evidence_required, eligibility_effect, role, account_id,
                    person_id, now.isoformat()))


def record_row(record, now=None):
    """The row to append: the record plus recorded_at, which only the register sets."""
    if "recorded_at" in record:
        raise SubmissionError("recorded_at is set by the register")
    return dict(record) | {"recorded_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")}


@contextmanager
def write_transaction(database):
    """One BEGIN IMMEDIATE transaction on the register, committed on success and rolled back on any error."""
    with closing(connect(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def append_record(db, row, before_commit=None):
    """Check and append a record row inside the caller's transaction, and return its record ID."""
    columns = {name for _, name, *_ in db.execute("PRAGMA table_info(review_records)")}
    unknown = sorted(set(row) - columns)
    if unknown:
        raise SubmissionError(f"Unknown review record fields: {', '.join(unknown)}")
    check_conditions(db, row.get("conditions", "[]"))
    check_control_version(db, row)
    check_current(db, row)
    if before_commit:
        before_commit()
    db.execute(f"INSERT INTO review_records ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
               tuple(row.values()))
    return row["record_id"]


def submit_record(database, record, now=None, before_commit=None):
    """Append a review record and return its record ID.

    One BEGIN IMMEDIATE transaction checks that the record names a saved version of its control with exactly that
    snapshot digest, checks that supersedes is the current decision of the proposal (None for the first decision),
    and appends the record. A refused submission appends nothing and leaves review_drafts untouched, so a losing
    reviewer keeps their draft. before_commit is a test hook, called with no arguments after both checks.
    """
    row = record_row(record, now)
    with write_transaction(database) as db:
        return append_record(db, row, before_commit)


def utc_now():
    return datetime.now(timezone.utc)


def instant(clock=None):
    """Sample the clock in UTC. Clock values must be timezone-aware.

    Draft operations call this only once BEGIN IMMEDIATE holds the write lock, so a request that waited for the lock
    is judged at the moment it proceeds.
    """
    now = (clock or utc_now)()
    if now.tzinfo is None:
        raise ValueError("Draft times must be timezone-aware")
    return now.astimezone(timezone.utc)


def verified_person(identity, account_id, error=DraftAccessError):
    """The person ID that the identity interface verifies for an account. Anything else is refused."""
    person_id = identity(account_id) if account_id else None
    if not isinstance(person_id, str) or not person_id:
        raise error(f"The identity of account {account_id} cannot be verified")
    return person_id


def draft_content(content):
    if not isinstance(content, dict):
        raise DraftError("Draft content must be a JSON object")
    managed = sorted(set(content) & set(DRAFT_MANAGED))
    if managed:
        raise DraftError(f"Draft content cannot set {', '.join(managed)}")
    return json.dumps(content, sort_keys=True)


def draft_expiry(last_saved_at):
    return datetime.fromisoformat(last_saved_at) + DRAFT_RETENTION


def owned_draft(db, draft_id, person_id, now):
    """Return the draft if person_id owns it. An expired draft is deleted and None is returned."""
    row = db.execute("SELECT draft_id, owner_person_id, owner_account_id, proposal_id, supersedes, content, "
                     "created_at, last_saved_at FROM review_drafts WHERE draft_id = ?", (draft_id,)).fetchone()
    if row is None:
        raise DraftNotFoundError(f"No draft {draft_id}")
    if row[1] != person_id:
        raise DraftAccessError(f"Draft {draft_id} belongs to another person")
    if now >= draft_expiry(row[7]):
        db.execute("DELETE FROM review_drafts WHERE draft_id = ?", (draft_id,))
        return None
    return row


def expired(draft_id):
    return DraftNotFoundError(f"Draft {draft_id} expired and was deleted")


def create_draft(database, identity, account_id, proposal_id, content, supersedes=None, clock=None):
    """Save a new draft owned by the verified person behind account_id, and return its draft ID."""
    person_id = verified_person(identity, account_id)
    if not isinstance(proposal_id, str) or not proposal_id:
        raise DraftError("A draft needs a proposal_id")
    draft_id, text = uuid.uuid4().hex, draft_content(content)
    with write_transaction(database) as db:
        now = instant(clock)
        db.execute("INSERT INTO review_drafts (draft_id, owner_person_id, owner_account_id, proposal_id, supersedes, "
                   "content, created_at, last_saved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (draft_id, person_id, account_id, proposal_id, supersedes, text, now.isoformat(), now.isoformat()))
    return draft_id


def open_draft(database, identity, account_id, draft_id, clock=None):
    """Return the owner's draft, with its expiry. Reading it does not extend the expiry."""
    person_id = verified_person(identity, account_id)
    with write_transaction(database) as db:
        now = instant(clock)
        row = owned_draft(db, draft_id, person_id, now)
    if row is None:
        raise expired(draft_id)
    return {"draft_id": row[0], "owner_account_id": row[2], "proposal_id": row[3], "supersedes": row[4],
            "content": json.loads(row[5]), "created_at": row[6], "last_saved_at": row[7],
            "expires_at": draft_expiry(row[7]).isoformat()}


def save_draft(database, identity, account_id, draft_id, content, supersedes, clock=None):
    """Replace the owner's draft content and supersedes target. A successful save restarts the seven days."""
    person_id = verified_person(identity, account_id)
    text = draft_content(content)
    with write_transaction(database) as db:
        now = instant(clock)
        row = owned_draft(db, draft_id, person_id, now)
        if row:
            db.execute("UPDATE review_drafts SET content = ?, supersedes = ?, last_saved_at = ? WHERE draft_id = ?",
                       (text, supersedes, now.isoformat(), draft_id))
    if row is None:
        raise expired(draft_id)


def cancel_draft(database, identity, account_id, draft_id, clock=None):
    """Delete the owner's draft. Nothing is appended."""
    person_id = verified_person(identity, account_id)
    with write_transaction(database) as db:
        now = instant(clock)
        row = owned_draft(db, draft_id, person_id, now)
        if row:
            db.execute("DELETE FROM review_drafts WHERE draft_id = ?", (draft_id,))
    if row is None:
        raise expired(draft_id)


def submit_draft(database, identity, account_id, draft_id, clock=None):
    """Submit the owner's draft as a review record and return its record ID.

    The Phase 3 checks, the append and the deletion of the draft run in one transaction. The reviewer's account and
    person IDs come from the verified identity. If the submission is refused, for example because the draft targets
    a superseded decision, nothing is appended and the draft and its expiry stay as they were.
    """
    person_id = verified_person(identity, account_id)
    with write_transaction(database) as db:
        now = instant(clock)
        row = owned_draft(db, draft_id, person_id, now)
        if row:
            record = json.loads(row[5]) | {"proposal_id": row[3], "supersedes": row[4],
                                           "reviewer_account_id": account_id, "reviewer_person_id": person_id}
            record_id = append_record(db, record_row(record, now))
            db.execute("DELETE FROM review_drafts WHERE draft_id = ?", (draft_id,))
    if row is None:
        raise expired(draft_id)
    return record_id


def expire_drafts(database, clock=None):
    """Delete every draft whose expiry has passed and return their IDs. Only review_drafts is touched."""
    with write_transaction(database) as db:
        now = instant(clock)
        gone = [draft_id for draft_id, saved in db.execute("SELECT draft_id, last_saved_at FROM review_drafts")
                if now >= draft_expiry(saved)]
        db.executemany("DELETE FROM review_drafts WHERE draft_id = ?", [(draft_id,) for draft_id in gone])
    return sorted(gone)


def rereview_deadline(opened_at, calendar):
    """When the review of a flag becomes overdue: the end of the fifth business day after the day it opened."""
    day = datetime.fromisoformat(opened_at).astimezone(calendar.time_zone).date()
    counted = 0
    while counted < REREVIEW_START_DAYS:
        day += timedelta(days=1)
        counted += calendar.is_business_day(day)
    return datetime.combine(day + timedelta(days=1), time(), calendar.time_zone).astimezone(timezone.utc)


# Current decisions: records that no other record supersedes.
CURRENT = "FROM review_records AS r WHERE NOT EXISTS (SELECT 1 FROM review_records WHERE supersedes = r.record_id)"


def is_current(db, record_id):
    return db.execute("SELECT NOT EXISTS (SELECT 1 FROM review_records WHERE supersedes = ?)",
                      (record_id,)).fetchone()[0] == 1


def open_flag(db, record_id, reason, detail, now):
    """Open a flag on a record, unless one for the same reason is already open. Return its ID, or None."""
    already = db.execute("SELECT 1 FROM rereview_flags AS f WHERE record_id = ? AND reason = ? AND NOT EXISTS "
                         "(SELECT 1 FROM rereview_closures WHERE flag_id = f.flag_id)", (record_id, reason)).fetchone()
    if already:
        return None
    flag_id = uuid.uuid4().hex
    db.execute("INSERT INTO rereview_flags (flag_id, record_id, reason, detail, opened_at) VALUES (?, ?, ?, ?, ?)",
               (flag_id, record_id, reason, detail, now.isoformat()))
    return flag_id


def flag_all(db, rows, reason, describe, now):
    return [flag_id for flag_id in (open_flag(db, row[0], reason, describe(row), now) for row in rows) if flag_id]


def flag_control_changes(database, control_id, clock=None):
    """Flag every current decision on the control that cites a snapshot other than its latest saved version."""
    with write_transaction(database) as db:
        now = instant(clock)
        latest = db.execute("SELECT version_id, snapshot_sha256 FROM control_versions WHERE control_id = ? "
                            "ORDER BY version_number DESC LIMIT 1", (control_id,)).fetchone()
        if latest is None:
            raise RereviewError(f"No saved version of {control_id}")
        rows = db.execute(f"SELECT record_id, control_version_id {CURRENT} AND control_id = ? "
                          "AND control_snapshot_sha256 <> ?", (control_id, latest[1])).fetchall()
        return flag_all(db, rows, "control_content",
                        lambda row: f"{control_id} is now {latest[0]}; the decision cites {row[1]}", now)


def flag_clause_change(database, framework_id, clause_id, clause_text_sha256, framework_edition, clock=None):
    """Flag every current decision citing this clause whose clause digest or edition differs.

    Only decisions citing this clause are compared, so a change to another clause raises no flag.
    """
    if not (isinstance(clause_text_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", clause_text_sha256)):
        raise RereviewError("clause_text_sha256 must be 64 lower-case hexadecimal characters")
    if not text(framework_edition):
        raise RereviewError("A clause change needs the framework edition")
    with write_transaction(database) as db:
        now = instant(clock)
        rows = db.execute(f"SELECT record_id, clause_text_sha256, framework_edition {CURRENT} AND framework_id = ? "
                          "AND clause_id = ? AND (clause_text_sha256 <> ? OR framework_edition <> ?)",
                          (framework_id, clause_id, clause_text_sha256, framework_edition)).fetchall()
        return flag_all(db, rows, "clause_text_or_edition", lambda row: (
            f"{framework_id} {clause_id} is now {framework_edition}, text {clause_text_sha256}; the decision cites "
            f"{row[2]}, text {row[1]}"), now)


def flag_condition_change(database, name, status, detail, clock=None):
    """Flag every current decision that carries the condition with a different status."""
    if not text(detail):
        raise RereviewError("A condition change needs a detail")
    with write_transaction(database) as db:
        now = instant(clock)
        registry = condition_registry(db)
        if not text(name) or name not in registry or status not in registry[name]:
            raise ConditionError(f"{status} is not an allowed status for the condition {name}")
        rows = db.execute(f"SELECT record_id, (SELECT json_extract(value, '$.status') FROM json_each(r.conditions) "
                          f"WHERE json_extract(value, '$.name') = ?) AS held {CURRENT} AND held <> ?",
                          (name, status)).fetchall()
        return flag_all(db, rows, "condition_status",
                        lambda row: f"{name} is now {status}; the decision has {row[1]}. {detail}", now)


def flag_test_evidence(database, record_id, detail, evidence_ref, clock=None):
    """Flag a current decision because new test evidence changes its conclusion, citing that evidence."""
    if not text(detail) or not text(evidence_ref):
        raise RereviewError("Test evidence needs a detail and an evidence reference")
    with write_transaction(database) as db:
        now = instant(clock)
        if db.execute("SELECT 1 FROM review_records WHERE record_id = ?", (record_id,)).fetchone() is None:
            raise RereviewError(f"No review record {record_id}")
        if not is_current(db, record_id):
            raise RereviewError(f"{record_id} is not the current decision")
        return open_flag(db, record_id, "test_evidence", f"{detail} Evidence: {evidence_ref}", now)


def open_flag_row(db, flag_id):
    """The flag's record and proposal, if the flag exists and has no closure."""
    row = db.execute("SELECT f.record_id, r.proposal_id FROM rereview_flags AS f JOIN review_records AS r "
                     "USING (record_id) WHERE f.flag_id = ?", (flag_id,)).fetchone()
    if row is None:
        raise RereviewError(f"No re-review flag {flag_id}")
    if db.execute("SELECT 1 FROM rereview_closures WHERE flag_id = ?", (flag_id,)).fetchone():
        raise RereviewError(f"The flag {flag_id} is already closed")
    return row


def start_rereview(database, identity, account_id, role, flag_id, clock=None):
    """Record that the review of an open flag has started, and return the start ID. A flag starts once.

    The role is the one the caller acts in. Checking that the person holds it belongs to Phase 5.
    """
    person_id = verified_person(identity, account_id, AccessError)
    with write_transaction(database) as db:
        now = instant(clock)
        open_flag_row(db, flag_id)
        if db.execute("SELECT 1 FROM rereview_starts WHERE flag_id = ?", (flag_id,)).fetchone():
            raise RereviewError(f"The review of flag {flag_id} has already started")
        start_id = uuid.uuid4().hex
        db.execute("INSERT INTO rereview_starts (start_id, flag_id, starter_role, starter_account_id, "
                   "starter_person_id, starter_delegation_ref, started_at) VALUES (?, ?, ?, ?, ?, NULL, ?)",
                   (start_id, flag_id, role, account_id, person_id, now.isoformat()))
    return start_id


def insert_closure(db, flag_id, outcome, successor, explanation, evidence_ref, role, account_id, person_id, now):
    closure_id = uuid.uuid4().hex
    db.execute("INSERT INTO rereview_closures (closure_id, flag_id, outcome, successor_record_id, explanation, "
               "evidence_ref, closer_role, closer_account_id, closer_person_id, closer_delegation_ref, closed_at) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
               (closure_id, flag_id, outcome, successor, explanation, evidence_ref, role, account_id, person_id,
                now.isoformat()))
    return closure_id


def close_flag_decision_stands(database, identity, account_id, role, flag_id, explanation, evidence_ref, clock=None):
    """Close a flag without a new record and return the closure ID.

    The closure explains why the flagged decision stands and cites the evidence reviewed. The flagged decision must
    still be current. No record or approval event is written.
    """
    person_id = verified_person(identity, account_id, AccessError)
    if not text(explanation) or not text(evidence_ref):
        raise RereviewError("A decision that stands needs an explanation and the evidence reviewed")
    with write_transaction(database) as db:
        now = instant(clock)
        record_id, _ = open_flag_row(db, flag_id)
        if not is_current(db, record_id):
            raise RereviewError(f"{record_id} is no longer the current decision, so it cannot stand. "
                                "Close the flag against the current successor")
        return insert_closure(db, flag_id, "decision_stands", None, explanation, evidence_ref, role, account_id,
                              person_id, now)


def close_flag_with_successor(database, identity, account_id, role, flag_id, record, clock=None):
    """Append a successor to the flagged decision and close the flag with a link to it, in one transaction.

    The successor must supersede the flagged record in the same proposal, and passes the usual submission checks,
    including the current-decision check. Its reviewer account and person IDs come from the verified identity. If
    anything is refused, neither the successor nor the closure is written. Return (record_id, closure_id).
    """
    person_id = verified_person(identity, account_id, AccessError)
    managed = sorted(set(record) & set(SUCCESSOR_MANAGED))
    if managed:
        raise SubmissionError(f"The successor cannot set {', '.join(managed)}")
    with write_transaction(database) as db:
        now = instant(clock)
        record_id, proposal_id = open_flag_row(db, flag_id)
        if record.get("proposal_id") != proposal_id or record.get("supersedes") != record_id:
            raise RereviewError(f"The successor must supersede {record_id} in the proposal {proposal_id}")
        row = record_row(dict(record) | {"reviewer_account_id": account_id, "reviewer_person_id": person_id}, now)
        successor = append_record(db, row)
        return successor, insert_closure(db, flag_id, "successor", successor, None, None, role, account_id,
                                         person_id, now)


def close_flag_on_successor(database, identity, account_id, role, flag_id, successor_record_id, explanation,
                            evidence_ref, clock=None):
    """Close a flag whose record has since been superseded, linking it to the current successor. Return the closure ID.

    This is for a flag left open when another closure or submission superseded its record. The reviewer names the
    current decision of the same proposal and records why it resolves the flag and the evidence reviewed. Both links
    are checked in the closure transaction. No record is appended, and the flag itself is not changed.
    """
    person_id = verified_person(identity, account_id, AccessError)
    if not text(explanation) or not text(evidence_ref):
        raise RereviewError("Closing a flag against a successor needs an explanation and the evidence reviewed")
    with write_transaction(database) as db:
        now = instant(clock)
        record_id, proposal_id = open_flag_row(db, flag_id)
        if is_current(db, record_id):
            raise RereviewError(f"{record_id} is still the current decision. Close the flag with a new successor, "
                                "or record that the decision stands")
        target = db.execute("SELECT proposal_id FROM review_records WHERE record_id = ?",
                            (successor_record_id,)).fetchone()
        if target is None:
            raise RereviewError(f"No review record {successor_record_id}")
        if target[0] != proposal_id:
            raise RereviewError(f"{successor_record_id} belongs to {target[0]}, not {proposal_id}")
        current = current_decision(db, proposal_id)
        if successor_record_id != current:
            raise StaleDecisionError(proposal_id, current)
        return insert_closure(db, flag_id, "successor", successor_record_id, explanation, evidence_ref, role,
                              account_id, person_id, now)


def open_flag_rows(db, record_id, proposal_id):
    """Rows of flags without a closure, for one record, one proposal (including its earlier decisions) or all."""
    return db.execute("SELECT f.flag_id, f.record_id, r.proposal_id, f.reason, f.detail, f.opened_at, "
                      "s.started_at, NOT EXISTS (SELECT 1 FROM review_records WHERE supersedes = f.record_id) "
                      "FROM rereview_flags AS f JOIN review_records AS r USING (record_id) "
                      "LEFT JOIN rereview_starts AS s USING (flag_id) "
                      "WHERE NOT EXISTS (SELECT 1 FROM rereview_closures WHERE flag_id = f.flag_id) "
                      "AND (?1 IS NULL OR f.record_id = ?1) AND (?2 IS NULL OR r.proposal_id = ?2) "
                      "ORDER BY f.opened_at, f.flag_id", (record_id, proposal_id)).fetchall()


def open_flags(database, record_id=None, proposal_id=None):
    """Flags without a closure, oldest first, optionally for one record or proposal, with any review start.

    A proposal's flags include those on its earlier decisions. record_current says whether the flagged record is
    still the proposal's current decision; a flag on a superseded record is closed with close_flag_on_successor.
    """
    keys = ("flag_id", "record_id", "proposal_id", "reason", "detail", "opened_at", "started_at")
    with closing(connect(database)) as db:
        rows = open_flag_rows(db, record_id, proposal_id)
    return [dict(zip(keys, row)) | {"record_current": bool(row[-1])} for row in rows]


def overdue_flags(database, calendar, clock=None):
    """Open flags whose review has not started by the deadline, for local escalation to the GRC Lead.

    This only reports them. Nothing is sent anywhere.
    """
    now = instant(clock)
    overdue = []
    for flag in open_flags(database):
        deadline = rereview_deadline(flag["opened_at"], calendar)
        if flag["started_at"] is None and now >= deadline:
            overdue.append(flag | {"deadline": deadline.isoformat()})
    return overdue


class ApprovalRefused(ValueError):
    """An approval was refused. check names the failed check. No approval event was written."""

    def __init__(self, check, message):
        super().__init__(f"{check}: {message}")
        self.check = check


def moment(value):
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def holds_role(db, person_id, role, at):
    """Whether a role assignment gives the person this role at that moment."""
    for valid_from, valid_until in db.execute("SELECT valid_from, valid_until FROM role_assignments "
                                              "WHERE person_id = ? AND role = ?", (person_id, role)):
        if moment(valid_from) <= at and (valid_until is None or at < moment(valid_until)):
            return True
    return False


def check_delegation(db, delegation_id, person_id, action, at, prefix=""):
    """Refuse unless the delegation was recorded by that moment, names this person and action, is inside its window
    at that moment, was not revoked before it, and was granted by someone who then held the delegating role.

    The delegation's recorded_at is its grant time.
    """
    row = None
    if delegation_id:
        row = db.execute("SELECT delegator_person_id, delegator_role, delegate_person_id, action, valid_from, "
                         "valid_until, recorded_at FROM delegations WHERE delegation_id = ?",
                         (delegation_id,)).fetchone()
    if row is None:
        raise ApprovalRefused(f"{prefix}delegation_missing", f"No delegation {delegation_id} for this {action}")
    delegator, delegator_role, delegate, covered, valid_from, valid_until, granted = row
    if moment(granted) > at:
        raise ApprovalRefused(f"{prefix}delegation_not_yet_recorded",
                              f"Delegation {delegation_id} was recorded at {granted}, after the {action}")
    if delegate != person_id or covered != action:
        raise ApprovalRefused(f"{prefix}delegation_out_of_scope",
                              f"Delegation {delegation_id} covers {covered} by {delegate}, not {action} by {person_id}")
    if not moment(valid_from) <= at < moment(valid_until):
        raise ApprovalRefused(f"{prefix}delegation_expired",
                              f"Delegation {delegation_id} is valid from {valid_from} until {valid_until}")
    revoked = db.execute("SELECT revoked_at FROM delegation_revocations WHERE delegation_id = ?",
                         (delegation_id,)).fetchone()
    if revoked and moment(revoked[0]) <= at:
        raise ApprovalRefused(f"{prefix}delegation_revoked", f"Delegation {delegation_id} was revoked at {revoked[0]}")
    if not holds_role(db, delegator, delegator_role, moment(granted)):
        raise ApprovalRefused(f"{prefix}delegation_invalid", f"{delegator} did not hold the {delegator_role} role "
                                                             f"when delegation {delegation_id} was recorded")


def check_authority(db, person_id, role, delegation_id, at, direct, substitute, action, prefix=""):
    """The person acts in the direct role by holding it, or in the substitute role under a valid delegation."""
    if role == direct and delegation_id is None:
        if not holds_role(db, person_id, direct, at):
            raise ApprovalRefused(f"{prefix}role", f"{person_id} does not hold the {direct} role at {at.isoformat()}")
    elif role == substitute:
        check_delegation(db, delegation_id, person_id, action, at, prefix)
    else:
        raise ApprovalRefused(f"{prefix}role", f"{role} cannot {action} without the matching delegation")


def unsupported_condition(conditions, required, today):
    """The first required condition the record does not resolve in support of the mapping, or None.

    A required condition must be present and confirmed, with an evidence reference and a resolved_on date that is a
    valid YYYY-MM-DD date no later than today. Still unconfirmed, ruled out, missing or resolved in the future does
    not support the mapping. Conditions the mapping does not depend on are not examined.
    """
    try:
        carried = json.loads(conditions)
    except (TypeError, json.JSONDecodeError):
        carried = None
    if not isinstance(carried, list):
        carried = []
    by_name = {condition.get("name"): condition for condition in carried
               if isinstance(condition, dict) and isinstance(condition.get("name"), str)}
    for name in sorted(required):
        condition = by_name.get(name, {})
        resolved_on = condition.get("resolved_on")
        try:
            resolved = date.fromisoformat(resolved_on) if isinstance(resolved_on, str) else None
        except ValueError:
            resolved = None
        if (condition.get("status") != "confirmed" or not text(condition.get("evidence_ref")) or resolved is None
                or resolved.isoformat() != resolved_on or resolved > today):
            return name
    return None


SRS_RELATIONSHIPS = ("Equivalent", "Overlapping", "Partially Overlapping", "Framework-Specific")
APPROVAL_FIELDS = ("record_id", "proposal_id", "review_outcome", "review_state", "srs_relationship", "conditions",
                   "reviewer_role", "reviewer_account_id", "reviewer_person_id", "reviewer_delegation_ref",
                   "recorded_at")


def check_approval(db, identity, requirements, account_id, record_id, acting_role, delegation_ref, now):
    """Run every approval check inside the caller's transaction and return what the event records.

    The checks run in a fixed order and the first failure is raised as ApprovalRefused naming it.
    """
    row = db.execute(f"SELECT {', '.join(APPROVAL_FIELDS)} FROM review_records WHERE record_id = ?",
                     (record_id,)).fetchone()
    if row is None:
        raise ApprovalRefused("record", f"No review record {record_id}")
    record = dict(zip(APPROVAL_FIELDS, row))
    if record["review_outcome"] != "mapping_supported":
        raise ApprovalRefused("outcome", f"{record['review_outcome']} has no approval path")
    if record["review_state"] == "proposed":
        raise ApprovalRefused("review_state", f"{record_id} is only proposed; no person has decided it")
    approver = identity(account_id) if account_id else None
    if not text(approver):
        raise ApprovalRefused("identity", f"The approver's account {account_id} cannot be verified")
    reviewer = record["reviewer_person_id"]
    if not text(reviewer) or identity(record["reviewer_account_id"]) != reviewer:
        raise ApprovalRefused("identity", f"The reviewer of {record_id} cannot be verified")
    if approver == record["reviewer_person_id"]:
        raise ApprovalRefused("separation_of_duties", "The approver is the person who reviewed this decision")
    check_authority(db, approver, acting_role, delegation_ref, now, "GRC Lead", "Acting GRC Lead", "approval")
    check_authority(db, record["reviewer_person_id"], record["reviewer_role"], record["reviewer_delegation_ref"],
                    moment(record["recorded_at"]), "GRC Reviewer", "Substitute GRC Reviewer", "review", "reviewer_")
    if current_decision(db, record["proposal_id"]) != record_id:
        raise ApprovalRefused("current_decision", f"{record_id} is not the current decision of {record['proposal_id']}")
    if record["srs_relationship"] not in SRS_RELATIONSHIPS:
        raise ApprovalRefused("srs_relationship", "No valid SRS M09-01 relationship is assigned to this record")
    required = requirements(record["proposal_id"])
    if required is None:
        raise ApprovalRefused("condition_requirements",
                              f"No trusted condition requirements are known for {record['proposal_id']}")
    unknown = sorted(set(required) - set(condition_registry(db)))
    if unknown:
        raise ApprovalRefused("condition_requirements",
                              f"Required conditions not in the registry: {', '.join(unknown)}")
    missing = unsupported_condition(record["conditions"], required, now.date())
    if missing:
        raise ApprovalRefused("conditions", f"{missing} is not confirmed with an evidence reference and a resolution "
                                            f"date on or before {now.date().isoformat()}")
    flags = open_flag_rows(db, None, record["proposal_id"])
    if flags:
        raise ApprovalRefused("open_flags", f"{len(flags)} re-review flag(s) are open for {record['proposal_id']}, "
                                            f"on {', '.join(sorted({flag[1] for flag in flags}))}")
    return record, {"approver_role": acting_role, "approver_account_id": account_id, "approver_person_id": approver,
                    "approver_delegation_ref": delegation_ref}


def approval_refusal(database, identity, requirements, account_id, record_id, acting_role, delegation_ref=None,
                     clock=None):
    """Run the approval checks without writing anything. Return the ApprovalRefused that would stop an approval,
    or None if it would be recorded now."""
    with closing(connect(database)) as db:
        try:
            check_approval(db, identity, requirements, account_id, record_id, acting_role, delegation_ref,
                           instant(clock))
        except ApprovalRefused as refusal:
            return refusal
    return None


def record_approval(database, identity, requirements, account_id, record_id, acting_role, delegation_ref=None,
                    clock=None):
    """Record an approval event and return its ID, if every check passes in the same transaction.

    The approver acts as GRC Lead by holding that role, or as Acting GRC Lead under a delegation from the project
    lead. The reviewer must have been the GRC Reviewer, or a substitute under a delegation from the GRC Lead, when
    the record was submitted. Both identities must be verified and be different people. The record must support the
    mapping, have been decided by a person, be the current decision, carry a valid SRS relationship, resolve every
    required condition in support of the mapping by the approval date, and its proposal must have no open re-review
    flag. Any failure raises ApprovalRefused naming the check, and nothing is written.

    requirements is the trusted source of the conditions each mapping depends on: a callable from proposal_id to the
    required condition names, or None when none are known, which refuses the approval. It is never derived from the
    record's own conditions or from free text. Tests supply it from shared/fixtures/mapping-review-identities.json.
    """
    with write_transaction(database) as db:
        now = instant(clock)
        record, approver = check_approval(db, identity, requirements, account_id, record_id, acting_role,
                                          delegation_ref, now)
        approval_id = uuid.uuid4().hex
        db.execute("INSERT INTO approval_events (approval_id, record_id, reviewer_role, reviewer_account_id, "
                   "reviewer_person_id, reviewer_delegation_ref, approver_role, approver_account_id, "
                   "approver_person_id, approver_delegation_ref, approved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (approval_id, record_id, record["reviewer_role"], record["reviewer_account_id"],
                    record["reviewer_person_id"], record["reviewer_delegation_ref"], approver["approver_role"],
                    approver["approver_account_id"], approver["approver_person_id"],
                    approver["approver_delegation_ref"], now.isoformat()))
    return approval_id


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, help="Path of the review register. There is no default")
    options = parser.parse_args()
    applied = migrate(options.database)
    print(f"Applied migrations: {', '.join(f'{version:04d}' for version in applied) or 'none'}")
