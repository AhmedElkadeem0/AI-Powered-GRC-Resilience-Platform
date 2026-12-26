"""The incident team's duties and the legal clocks after a possible data breach (SRS M12-03).

A person decides that personal data may be affected and from which moment the company knew: the law counts from there, not from
the alarm. The platform only computes the deadlines, shows what is due, and keeps who did what and when.

GDPR Art. 33(1): the authority within 72 hours, unless a risk to people is unlikely. Art. 34(1): people, without undue delay, if the risk is high.
Egypt, Law 151 of 2020 Art. 7: the Center within 72 hours, at once if national security is involved; people within three working days after that report.
"""
import json
from datetime import UTC, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

from pydantic import Field

from . import assets
from . import db as data
from .risks import Strict, moment, text
from .team import ROOT, conflict, invalid, now, require

PLAN = json.loads((ROOT / "data/response.json").read_text(encoding="utf-8"))
TASKS = {t["id"]: t for t in PLAN["tasks"]}
CAIRO, WEEKEND = ZoneInfo("Africa/Cairo"), (4, 5)      # Friday and Saturday
LAWS = {"GDPR": "GDPR", "PDPL": "Egypt PDPL"}
DUTIES = {"gdpr_authority": ("GDPR", "Report to the data protection authority", "GDPR Art. 33(1)"), "gdpr_people": ("GDPR", "Tell the people affected", "GDPR Art. 34(1)"),
          "pdpl_center": ("PDPL", "Report to the Personal Data Protection Center", "Egypt PDPL Art. 7"), "pdpl_people": ("PDPL", "Tell the people affected", "Egypt PDPL Art. 7")}
SCHEMA = """
CREATE TABLE IF NOT EXISTS breaches (
    n INTEGER PRIMARY KEY,
    breach_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL,
    UNIQUE (breach_id, version)
);
CREATE TABLE IF NOT EXISTS breach_steps (
    n INTEGER PRIMARY KEY,
    breach_id TEXT NOT NULL,
    step TEXT NOT NULL,
    done_at TEXT,
    note TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("breaches", "breach_steps") for what in ("UPDATE", "DELETE"))


class Breach(Strict):
    asset_id: text(1, 60)
    incident_id: text(1, 60) | None = None
    aware_at: text(16, 40)
    laws: list[Literal[tuple(LAWS)]] = Field(max_length=2)
    risk: Literal["unknown", "unlikely", "risk", "high"]
    national_security: bool
    personal_data: bool      # False records why it was not a breach
    summary: text(10, 1000)
    closed: bool = False
    version: int = Field(ge=0)
    reason: text(5, 1000)


class Step(Strict):
    step: Literal[tuple(TASKS) + tuple(DUTIES)]
    done_at: text(16, 40) | None      # None takes back a mistake
    note: text(5, 1000)
    seen: int = Field(ge=0)


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)


def clock():
    return datetime.now(UTC)


def stamp(when):
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parsed(value, name):
    try:
        found = moment(value)
    except ValueError:
        found = None
    invalid(found and found.tzinfo, "wrong_time", f"{name} needs a date, a time and a time zone")
    invalid(found <= clock() + timedelta(minutes=1), "wrong_time", f"{name} cannot be in the future")
    return found


def working_days(start, days):
    """The end of the given working day in Egypt after start. Public holidays are not known here, and they would only give more time."""
    day = start.astimezone(CAIRO).date()
    while days:
        day += timedelta(days=1)
        days -= day.weekday() not in WEEKEND
    return datetime.combine(day, time(23, 59, 59), CAIRO)


def duties(b, done):
    """(id, due or None, note) for each legal duty that applies."""
    aware, out = moment(b["aware_at"]), []
    if not b["personal_data"]:
        return out
    if "GDPR" in b["laws"]:
        if b["risk"] == "unlikely":
            out.append(("gdpr_authority", None, "Not needed while a risk to people is unlikely. The reason must stay on file."))
        else:
            out.append(("gdpr_authority", aware + timedelta(hours=72), "72 hours after the company knew. A later report must explain the delay."))
        if b["risk"] == "high":
            out.append(("gdpr_people", aware, "Without undue delay, because the risk to people is high. The law names no number of hours."))
        elif b["risk"] != "unlikely":
            out.append(("gdpr_people", None, "Needed only if the risk to people is high."))
    if "PDPL" in b["laws"]:
        out.append(("pdpl_center", aware if b["national_security"] else aware + timedelta(hours=72), "At once, because national security is involved." if b["national_security"] else "72 hours after the company knew. This law has no exception for a small risk."))
        told = done.get("pdpl_center")
        out.append(("pdpl_people", working_days(moment(told["done_at"]), 3) if told else None, "Three working days after the report to the Center, until the end of the day in Cairo. Friday and Saturday do not count." if told else "Three working days, counted from the report to the Center."))
    return out


def state(due, done, waiting):
    if done:
        return ("done_late" if due and moment(done["done_at"]) > due else "done")
    if not due:
        return "waiting" if waiting else "not_needed"
    return "late" if clock() > due else "open"


def steps(b, asset, rows):
    """Every task and duty with its deadline. rows: the newest record of each step."""
    done, aware, out = {k: r for k, r in rows.items() if r["done_at"]}, moment(b["aware_at"]), []
    for t in TASKS.values():
        due = aware + timedelta(minutes=t["minutes"][asset["criticality_tier"] - 1])
        out.append({"id": t["id"], "name": t["name"], "kind": "task", "due": due, "note": "Our own target, not a law.", "source": None, "by": [PLAN["roles"][r] for r, x in t["raci"].items() if x == "R"], "answers": next(PLAN["roles"][r] for r, x in t["raci"].items() if x == "A")})
    for key, due, note in duties(b, done):
        out.append({"id": key, "name": DUTIES[key][1], "kind": "law", "due": due, "note": note, "source": DUTIES[key][2], "by": [PLAN["roles"]["dpo"]], "answers": PLAN["roles"]["ciso"]})
    for s in out:
        due, record = s["due"], done.get(s["id"])
        s |= {"due": due and stamp(due), "state": state(due, record, s["id"] == "pdpl_people"), "at_once": bool(due) and s["kind"] == "law" and due == aware, "record": record and {k: record[k] for k in ("done_at", "note", "who", "at")}, "seen": rows.get(s["id"], {"n": 0})["n"]}
    return sorted(out, key=lambda s: (s["due"] is None, s["due"] or ""))


def latest(db):
    return {r["breach_id"]: json.loads(r["content"]) | {k: r[k] for k in ("breach_id", "version", "reason", "who", "at")} for r in db.execute("SELECT * FROM breaches ORDER BY n")}


def recorded(db):
    out = {}
    for r in map(dict, db.execute("SELECT * FROM breach_steps ORDER BY n")):
        out.setdefault(r["breach_id"], {})[r["step"]] = r
    return out


def laws_for(asset):
    return [k for k in LAWS if any(k in s.upper() for s in asset["applicable_standards"])]


def incidents(db):
    return [json.loads(r["content"]) for r in db.execute("SELECT content FROM incident_revisions r WHERE revision = (SELECT MAX(revision) FROM incident_revisions x WHERE x.incident_id = r.incident_id) ORDER BY incident_id")]


def view(db):
    known, rows, out = {a["asset_id"]: a for a in assets.everything(db)}, recorded(db), []
    for b in latest(db).values():
        asset = known[b["asset_id"]]
        out.append(b | {"asset": asset["name"], "tier": asset["criticality_tier"], "steps": steps(b, asset, rows.get(b["breach_id"], {})) if b["personal_data"] else [], "history": [dict(r) | {"content": None} for r in db.execute("SELECT version, reason, who, at FROM breaches WHERE breach_id = ? ORDER BY n DESC", (b["breach_id"],))]})
    judged = {b["incident_id"] for b in out}
    # Blue does not say whether personal data is involved, so incidents on assets under a privacy law wait for a person.
    ask = [{"incident_id": i["incident_id"], "asset_id": i["target_asset"], "asset": known[i["target_asset"]]["name"], "detected_at": i["timeline"]["detected_at"], "summary": i["xai"]["summary"], "laws": laws_for(known[i["target_asset"]])}
           for i in incidents(db) if i["incident_id"] not in judged and i["target_asset"] in known and laws_for(known[i["target_asset"]])]
    return {"now": stamp(clock()), "breaches": sorted(out, key=lambda b: (b["closed"] or not b["personal_data"], b["aware_at"])), "ask": ask, "roles": PLAN["roles"], "tasks": PLAN["tasks"], "laws": LAWS}


def record(breach_id, change, who):
    """Open a case (breach_id None), or change what is known about it. Every version stays."""
    content = change.model_dump(exclude={"version", "reason"})
    content["laws"] = sorted(set(content["laws"]))
    content["aware_at"] = stamp(parsed(change.aware_at, "The moment the company knew"))
    invalid(not change.personal_data or change.laws, "laws", "Choose at least one law, or record that no personal data was affected")
    with data.changing() as db:
        known = latest(db)
        old = known.get(breach_id)
        require(breach_id is None or old, 404, "not_found", "There is no such case")
        invalid(db.execute("SELECT 1 FROM assets WHERE asset_id = ?", (change.asset_id,)).fetchone(), "unknown_asset", "There is no such asset")
        if change.incident_id:
            found = next((i for i in incidents(db) if i["incident_id"] == change.incident_id), None)
            invalid(found and found["target_asset"] == change.asset_id, "unknown_incident", "There is no such incident on this asset")
            conflict(all(b["incident_id"] != change.incident_id for k, b in known.items() if k != breach_id), "exists", "There is already a case for this incident")
        conflict(change.version == (old["version"] if old else 0), "changed_meanwhile", "This case was changed since you opened it. Load it again")
        if change.closed:
            asset = next(a for a in assets.everything(db) if a["asset_id"] == change.asset_id)
            left = [s["name"] for s in steps(content, asset, recorded(db).get(breach_id, {})) if s["state"] in ("open", "late", "waiting")] if change.personal_data else []
            conflict(not left, "still_open", f"These steps are still open: {'; '.join(left)}")
        breach_id = breach_id or f"BREACH-{len(known) + 1:03d}"
        db.execute("INSERT INTO breaches (breach_id, version, content, reason, who, at) VALUES (?,?,?,?,?,?)", (breach_id, change.version + 1, json.dumps(content, sort_keys=True), change.reason, who, now()))
        changed = {k: {"from": old and old[k], "to": v} for k, v in content.items() if not old or old[k] != v}
        data.note(db, who, "breach case changed" if old else "breach case opened" if change.personal_data else "breach ruled out", breach_id, reason=change.reason, changes=changed)
    return {"breach_id": breach_id}


def step(breach_id, change, who):
    with data.changing() as db:
        b = latest(db).get(breach_id)
        require(b, 404, "not_found", "There is no such case")
        conflict(b["personal_data"] and not b["closed"], "closed", "This case is closed")
        rows = recorded(db).get(breach_id, {})
        old = rows.get(change.step)
        conflict((old["n"] if old else 0) == change.seen, "changed_meanwhile", "Someone else recorded this step. Load it again")
        asset = next(a for a in assets.everything(db) if a["asset_id"] == b["asset_id"])
        invalid(any(s["id"] == change.step for s in steps(b, asset, rows)), "not_needed", "This law does not apply to the case")
        done = change.done_at and parsed(change.done_at, "The time of the step")
        invalid(not done or done >= moment(b["aware_at"]) - timedelta(minutes=1), "wrong_time", "A step cannot be done before the company knew")
        invalid(done or old and old["done_at"], "nothing_changed", "This step is not recorded as done")
        db.execute("INSERT INTO breach_steps (breach_id, step, done_at, note, who, at) VALUES (?,?,?,?,?,?)", (breach_id, change.step, done and stamp(done), change.note, who, now()))
        data.note(db, who, "breach step done" if done else "breach step taken back", breach_id, step=change.step, done_at=done and stamp(done), note=change.note)
    return {"step": change.step}
