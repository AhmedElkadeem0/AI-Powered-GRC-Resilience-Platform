"""One SQLite file for everything, and the activity log that every change writes to."""
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from .team import ROOT, TABLES, now

START = "0" * 64
DAYS = 90      # how long a login token works unless told otherwise
SCHEMA = """
CREATE TABLE IF NOT EXISTS people (
    name TEXT PRIMARY KEY COLLATE NOCASE,
    role TEXT NOT NULL,
    mark TEXT NOT NULL UNIQUE,
    added_at TEXT NOT NULL,
    disabled_at TEXT,
    expires_at TEXT,
    secret TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    business_owner TEXT NOT NULL,
    purpose TEXT NOT NULL,
    hostname TEXT NOT NULL UNIQUE COLLATE NOCASE,
    ip_or_url TEXT NOT NULL UNIQUE COLLATE NOCASE,
    criticality_tier INTEGER NOT NULL CHECK (criticality_tier BETWEEN 1 AND 4),
    mtd_minutes INTEGER NOT NULL CHECK (mtd_minutes >= 0),
    rpo_minutes INTEGER NOT NULL CHECK (rpo_minutes >= 0),
    applicable_standards TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity (
    n INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    who TEXT NOT NULL,
    what TEXT NOT NULL,
    subject TEXT NOT NULL,
    details TEXT NOT NULL,
    previous TEXT NOT NULL,
    hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS activity_no_change BEFORE UPDATE ON activity
BEGIN SELECT RAISE(ABORT, 'the activity log only grows'); END;
CREATE TRIGGER IF NOT EXISTS activity_no_removal BEFORE DELETE ON activity
BEGIN SELECT RAISE(ABORT, 'the activity log only grows'); END;
"""


def path():
    return os.getenv("GRC_DB") or str(ROOT / "out/grc.db")


@contextmanager
def reading():
    db = sqlite3.connect(path(), timeout=5, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    try:
        yield db
    finally:
        db.close()


@contextmanager
def changing():
    """One transaction. The change and its log entry are both saved, or neither is."""
    with reading() as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.execute("ROLLBACK")
            raise
        db.execute("COMMIT")


def soon(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="microseconds").replace("+00:00", "Z")


def shape(db):
    """Create what is missing, and bring an older database up to date."""
    db.executescript(SCHEMA + TABLES)
    if "expires_at" not in {row["name"] for row in db.execute("PRAGMA table_info(people)")}:
        db.execute("BEGIN IMMEDIATE")
        db.execute("ALTER TABLE people ADD COLUMN expires_at TEXT")
        db.execute("UPDATE people SET expires_at = ?", (soon(DAYS),))
        note(db, "GRC", "older logins given an end date", "logins", days=DAYS)
        db.execute("COMMIT")
    if "secret" not in {row["name"] for row in db.execute("PRAGMA table_info(people)")}:      # the salted hash of the password for the screen
        db.execute("ALTER TABLE people ADD COLUMN secret TEXT")


def prepare():
    os.makedirs(os.path.dirname(path()), exist_ok=True)
    with reading() as db:
        shape(db)


def digest(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def note(db, who, what, subject, **details):
    """Add one entry inside the caller's transaction. Each entry carries the hash of the one before it."""
    last = db.execute("SELECT n, hash FROM activity ORDER BY n DESC LIMIT 1").fetchone()
    entry = {"n": last["n"] + 1 if last else 1, "at": now(), "who": who, "what": what, "subject": subject,
             "details": json.dumps(details, sort_keys=True), "previous": last["hash"] if last else START}
    db.execute("INSERT INTO activity VALUES (:n, :at, :who, :what, :subject, :details, :previous, :hash)",
               entry | {"hash": digest(entry)})


def activity(db, find="", limit=100):
    """The newest matching entries, and whether the whole chain is still intact."""
    words, found, matching, total, previous, intact = find.casefold().split(), [], 0, 0, START, True
    for row in map(dict, db.execute("SELECT * FROM activity ORDER BY n")):
        mark, total = row.pop("hash"), total + 1
        intact = intact and row["n"] == total and row["previous"] == previous and digest(row) == mark
        previous = mark
        del row["previous"]
        if all(word in " ".join(map(str, row.values())).casefold() for word in words):
            matching += 1
            found.append(row | {"details": json.loads(row["details"])})
    return {"entries": found[::-1][:limit], "matching": matching, "total": total, "intact": intact}
