"""Copies of the database, and putting one back.

  python3 -m grc.backup make [folder]      copy the database while the platform runs
  python3 -m grc.backup list               the copies in the usual folder
  python3 -m grc.backup check FILE         is this copy complete and unaltered
  python3 -m grc.backup restore FILE       put it back; what it replaces is kept as a copy first

The platform also makes a copy when it starts, at most once a day, and keeps the newest 14 of those. They lie next to the
database, so keep some copies on another machine too. A copy is not encrypted: treat it like the database itself.
"""
import hashlib
import os
import shutil
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import db as data

KEEP, TABLES = 14, {"people", "assets", "activity"}


def folder():
    return Path(data.path()).resolve().parent / "backups"


def private(file):
    """Create the file so that only its owner can read it. Fails if it exists."""
    os.close(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))


def check(file):
    """Raise ValueError unless this is a complete GRC database whose activity log is intact."""
    file = Path(file).resolve()
    if not file.is_file():
        raise ValueError(f"there is no file {file}")
    try:
        with closing(sqlite3.connect(f"{file.as_uri()}?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            if [r[0] for r in db.execute("PRAGMA integrity_check")] != ["ok"] or db.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("the file is damaged")
            if not TABLES <= {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}:
                raise ValueError("this is not a database of this platform")
            log = data.activity(db, limit=1)
    except sqlite3.DatabaseError as error:
        raise ValueError("the file is damaged or not a database") from error
    if not log["intact"]:
        raise ValueError("its activity log has been altered")
    return {"file": file, "entries": log["total"], "last": log["entries"][0]["at"] if log["entries"] else None, "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}


def make(where=None, kind="manual"):
    where = Path(where or folder())
    where.mkdir(parents=True, exist_ok=True, mode=0o700)
    file = where / f"grc-{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}-{kind}.db"
    half = file.with_suffix(".part")
    private(half)
    try:
        with data.reading() as db, closing(sqlite3.connect(half)) as copy:
            db.backup(copy)
        found = check(half)
        half.rename(file)
    finally:
        half.unlink(missing_ok=True)
    with data.changing() as db:
        data.note(db, "GRC" if kind == "daily" else "Command line", "backup made", file.name, sha256=found["sha256"], entries=found["entries"])
    return found | {"file": file}


def copies():
    return sorted(folder().glob("grc-*.db"), key=lambda f: f.name)


def newest():
    files = copies()
    return {"name": files[-1].name, "at": datetime.fromtimestamp(files[-1].stat().st_mtime, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")} if files else None


def daily():
    """At the start of the platform. A copy that fails is reported, but does not keep the platform from starting."""
    with data.reading() as db:
        if not db.execute("SELECT 1 FROM activity").fetchone():
            return
    try:
        mine = [f for f in copies() if f.name.endswith("-daily.db")]
        if not mine or datetime.fromtimestamp(mine[-1].stat().st_mtime, timezone.utc) < datetime.now(timezone.utc) - timedelta(days=1):
            mine.append(make(kind="daily")["file"])
            for old in mine[:-KEEP]:
                old.unlink()
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"No backup was made: {error}", file=sys.stderr)
        with data.changing() as db:
            data.note(db, "GRC", "backup failed", "database", reason=str(error))


def restore(file):
    """Prepare the copy beside the database first, then replace the content in one step, so a failure half way changes nothing."""
    source, live = check(file), Path(data.path()).resolve()
    live.parent.mkdir(parents=True, exist_ok=True)
    folder().mkdir(parents=True, exist_ok=True, mode=0o700)
    people, replaced, healthy = [], None, False
    if live.exists() and live.stat().st_size:
        try:
            replaced = make(kind="replaced")
            with data.reading() as db:
                people, healthy = [dict(r) for r in db.execute("SELECT * FROM people")], True
        except (ValueError, sqlite3.Error):
            kept = folder() / f"damaged-{time.time_ns()}.db"
            private(kept)
            shutil.copyfile(live, kept)
            replaced = {"file": kept, "entries": None, "sha256": hashlib.sha256(kept.read_bytes()).hexdigest()}
    stage = live.with_name(f"restore-{time.time_ns()}.part")
    private(stage)
    try:
        shutil.copyfile(source["file"], stage)
        with closing(sqlite3.connect(stage, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            data.shape(db)
            db.execute("BEGIN")
            # Logins stay as they are today. Otherwise an old copy would let stopped people and replaced tokens in again.
            for p in people:
                db.execute(f"INSERT OR REPLACE INTO people ({', '.join(p)}) VALUES ({', '.join('?' * len(p))})", tuple(p.values()))
            data.note(db, "Command line", "backup restored", Path(file).name, sha256=source["sha256"], entries=source["entries"],
                      replaced=replaced and {"file": replaced["file"].name, "sha256": replaced["sha256"], "entries": replaced["entries"]}, logins="kept from today" if healthy else "from the backup")
            db.execute("COMMIT")
        check(stage)
        if healthy:
            with closing(sqlite3.connect(stage)) as new, closing(sqlite3.connect(live, timeout=10)) as old:
                new.backup(old)
        else:
            os.replace(stage, live)
    finally:
        stage.unlink(missing_ok=True)
    return source | {"replaced": replaced, "logins_kept": healthy}


def main(args):
    start = time.perf_counter()
    try:
        match args:
            case ["make"] | ["make", _]:
                got = make(*args[1:])
                print(f"Saved {got['file']}\n{got['entries']} log entries, checked, in {time.perf_counter() - start:.1f} s.")
            case ["list"]:
                print("\n".join(f"{f}  {f.stat().st_size / 1e6:.1f} MB" for f in copies()) or "No copies yet.")
            case ["check", file]:
                got = check(file)
                print(f"Complete. {got['entries']} log entries, the last from {got['last']}.\nSHA-256 {got['sha256']}")
            case ["restore", file]:
                got = restore(file)
                print(f"Restored in {time.perf_counter() - start:.1f} s, up to {got['last']}. Restart the platform.")
                if got["replaced"]:
                    print(f"What it replaced is kept in {got['replaced']['file']}")
                if not got["logins_kept"]:
                    print("The logins come from the backup. Check them: python3 -m grc.people list")
            case _:
                raise SystemExit(__doc__)
    except (ValueError, OSError, sqlite3.Error) as error:
        raise SystemExit(f"That did not work: {error}.")


if __name__ == "__main__":
    main(sys.argv[1:])
