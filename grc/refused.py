"""Refused sign-ins and messages. They are counted per hour, and only the first of each kind in an hour reaches the activity log,
so that someone who keeps trying cannot fill it. The token that was tried is never kept."""
import sqlite3

from . import db as data
from .team import now

SCHEMA = """
CREATE TABLE IF NOT EXISTS refused_access (
    hour TEXT NOT NULL, who TEXT NOT NULL, reason TEXT NOT NULL, count INTEGER NOT NULL, last_at TEXT NOT NULL, PRIMARY KEY (hour, who, reason)
);
"""


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)


def count(who, reason):
    at = now()
    try:
        with data.changing() as db:
            n = db.execute("INSERT INTO refused_access VALUES (?, ?, ?, 1, ?) ON CONFLICT DO UPDATE SET count = count + 1, last_at = excluded.last_at RETURNING count", (at[:13], who, reason, at)).fetchone()[0]
            if n == 1:
                data.note(db, "GRC", "access refused", who, reason=reason)
    except sqlite3.OperationalError:      # a busy database must not turn a clear refusal into an error
        pass


def view(db, limit=20):
    return [dict(r) for r in db.execute("SELECT * FROM refused_access ORDER BY last_at DESC LIMIT ?", (limit,))]
