"""Which systems depend on which, single points of failure, and STRIDE threats per system (SRS M10-02).

Fixed rules decide all of it. The local AI may draft more threats, see local_ai.py; a person takes them over or not.
"""
import json
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from . import assets
from . import db as data
from .team import ROOT, conflict, invalid, now, require

START = json.loads((ROOT / "data/architecture.json").read_text(encoding="utf-8"))["assets"]
STRIDE = {"spoofing": "Pretending to be someone else", "tampering": "Changing something", "repudiation": "Denying an action", "information_disclosure": "Leaking information",
          "denial_of_service": "Stopping the service", "elevation_of_privilege": "Gaining more rights"}
SERVICE = {"spoofing": "Someone signs in with another person's account or token.", "tampering": "Someone changes a request or a stored value they should not touch.", "repudiation": "Someone denies an action, and no log proves it.",
           "information_disclosure": "A user receives data that belongs to someone else.", "denial_of_service": "Too many requests make the service stop.", "elevation_of_privilege": "A normal user reaches functions meant for administrators."}
# What can go wrong with each kind of system. A missing letter means that it hardly applies to that kind.
THREATS = {
    "web_app": SERVICE, "api": SERVICE,
    "llm_chatbot": SERVICE | {"tampering": "Hidden instructions in a message or document change what the assistant does.", "information_disclosure": "The assistant reveals another customer's material or its own instructions.", "elevation_of_privilege": "The assistant is talked into an action that the user may not do."},
    "database": {"tampering": "Records are changed outside the application.", "repudiation": "A direct change leaves no name behind.", "information_disclosure": "Records are copied by someone with database access.", "denial_of_service": "The database is lost or locked."},
    "windows_ad": {"spoofing": "A stolen password or ticket is used to sign in.", "tampering": "Group membership is changed without approval.", "repudiation": "A shared administrator account hides who acted.", "information_disclosure": "Password hashes are copied.", "denial_of_service": "Nobody can sign in while it is down.", "elevation_of_privilege": "An ordinary account becomes an administrator."},
    "linux_host": {"spoofing": "A stolen key opens a session.", "tampering": "Files or programs are replaced.", "information_disclosure": "Stored files are read by the wrong person.", "denial_of_service": "The server is filled up or switched off.", "elevation_of_privilege": "A normal account gains full control."},
    "firewall": {"spoofing": "Traffic with a false sender address is let in.", "tampering": "A rule is changed to let an attacker in.", "repudiation": "Nobody can tell who changed a rule.", "denial_of_service": "It is flooded, and all outside traffic stops.", "elevation_of_privilege": "Its management page is reached from outside."},
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS dependencies (
    n INTEGER PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    outside INTEGER NOT NULL,
    needs TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS dependencies_no_update BEFORE UPDATE ON dependencies BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
CREATE TRIGGER IF NOT EXISTS dependencies_no_delete BEFORE DELETE ON dependencies BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
"""
Name = Annotated[str, StringConstraints(min_length=1, max_length=60)]


class Edit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    outside: bool
    needs: list[Annotated[list[Name], Field(min_length=1, max_length=6)]] = Field(max_length=12)      # every group is needed; any one of a group is enough
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=1000)]
    seen: int = Field(ge=0)


def prepare():
    with data.reading() as db:
        fresh = not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'dependencies'").fetchone()
        db.executescript(SCHEMA)
    if fresh:
        with data.changing() as db:
            here = {row[0] for row in db.execute("SELECT asset_id FROM assets")}
            for a, x in START.items():
                if a in here:
                    save(db, a, x["outside"], x["needs"], "Starting entry", "GRC")


def save(db, asset_id, outside, needs, reason, who):
    db.execute("INSERT INTO dependencies (asset_id, outside, needs, reason, who, at) VALUES (?,?,?,?,?,?)", (asset_id, outside, json.dumps(needs), reason, who, now()))


def recorded(db):
    """asset -> its newest entry."""
    return {r["asset_id"]: {"n": r["n"], "outside": bool(r["outside"]), "needs": json.loads(r["needs"])} for r in db.execute("SELECT * FROM dependencies ORDER BY n")}


def edit(asset_id, change, who):
    with data.changing() as db:
        here, old = {row[0] for row in db.execute("SELECT asset_id FROM assets")}, recorded(db).get(asset_id)
        require(asset_id in here, 404, "not_found", "There is no such asset")
        needs = [list(dict.fromkeys(g)) for g in change.needs]
        invalid(all(x in here for g in needs for x in g), "unknown_asset", "One of these systems does not exist")
        invalid(all(asset_id not in g for g in needs), "needs_itself", "A system cannot need itself")
        conflict(change.seen == (old["n"] if old else 0), "changed_meanwhile", "Someone else changed this. Load it again")
        invalid(not old or (old["outside"], old["needs"]) != (change.outside, needs), "nothing_changed", "Nothing was changed")
        save(db, asset_id, change.outside, needs, change.reason, who)
        data.note(db, who, "dependencies changed", asset_id, needs=needs, outside=change.outside, reason=change.reason)
    return {"saved": True}


def stopped(first, needs):
    """Everything that stops when `first` stops. A need with alternatives fails only when all of them have stopped."""
    down = {first}
    while more := {a for a, groups in needs.items() if a not in down and any(group and down.issuperset(group) for group in groups)}:
        down |= more
    return down - {first}


def view(db, risks, findings):
    """`risks` and `findings` as the register sees them, so that each threat shows whether it is proven, recorded or neither."""
    everything = {a["asset_id"]: a for a in assets.everything(db)}
    known = recorded(db)
    needs = {a: known[a]["needs"] if a in known else [] for a in everything}
    rows = []
    for a, asset in everything.items():
        down = sorted(stopped(a, needs), key=lambda x: (everything[x]["criticality_tier"], x))
        tight = min([everything[x]["mtd_minutes"] for x in down], default=None)
        threats = []
        for letter, text in THREATS[asset["kind"]].items():
            threats.append({"stride": letter, "text": text, "proven_by": [f["finding_id"] for f in findings if f["target_asset"] == a and f["stride_category"] == letter],
                            "risks": [r["risk_id"] for r in risks if r["asset_id"] == a and letter in r["stride"]]})
        rows.append({"asset_id": a, "name": asset["name"], "tier": asset["criticality_tier"], "kind": asset["kind"], "recorded": known[a]["n"] if a in known else 0, "outside": a in known and known[a]["outside"], "needs": needs[a], "stops": down, "tightest_mtd": tight, "threats": threats})
    return {"assets": rows, "names": {a: x["name"] for a, x in everything.items()}, "stride": STRIDE,
            "single_points": [r["asset_id"] for r in sorted(rows, key=lambda r: (-len(r["stops"]), r["tier"])) if r["stops"]]}
