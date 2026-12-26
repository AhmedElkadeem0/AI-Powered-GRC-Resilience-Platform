"""The register of AI models used by Red, Blue, GRC and the company (SRS M08-04).

Each model answers the same questions. Fixed rules decide which questions matter for it, and the answers show what is met, open
or not known. An answer is a statement by a person, not a proof. Blue's incidents are checked against the limits Blue claims.
"""
import json
from datetime import date
from typing import Literal

from pydantic import Field

from . import assets, breach
from . import db as data
from .risks import Strict, text
from .team import ROOT, conflict, invalid, now, require

START = json.loads((ROOT / "data/ai-models.json").read_text(encoding="utf-8"))["models"]
TEAMS = ("Red", "Blue", "GRC", "Company")
RUNS = {"own": "On our own machine", "hosted": "At a hosting service", "unknown": "Not known"}
ACTS = {"advises": "It only advises", "asks": "It acts after a person agrees", "limited": "It acts alone within limits", "free": "It acts alone without limits", "unknown": "Not known"}
PERSONAL = {"none": "None", "pseudonyms": "Only with names replaced", "yes": "Yes", "unknown": "Not known"}
STATES = {"yes": "Met", "no": "Open", "unknown": "Not known", "not_needed": "Not needed"}
# question: (what must be true, where it comes from)
QUESTIONS = {
    "minimise": ("It gets only the data it needs", "GDPR Art. 5(1)(c), PDPL Art. 3, ISO/IEC 42001 A.7"),
    "limits": ("What it may do alone is limited in writing", "ISO/IEC 42001 A.9"),
    "override": ("A person can stop it or overrule it", "ISO/IEC 42001 A.9, GDPR Art. 22"),
    "injection": ("Hidden instructions in its input cannot steer it", "ISO/IEC 42001 6.1.2, OWASP LLM01"),
    "test": ("It was tested on data it had not seen", "ISO/IEC 42001 A.6"),
    "logs": ("What it did is logged", "ISO/IEC 42001 A.6"),
    "data": ("The origin and quality of its training data are recorded", "ISO/IEC 42001 A.7"),
    "risk": ("Its risks were assessed", "ISO/IEC 42001 6.1.2"),
    "impact": ("Its effect on people was assessed", "ISO/IEC 42001 6.1.4, GDPR Art. 35"),
    "supplier": ("The duties of its supplier are agreed", "ISO/IEC 42001 A.10, GDPR Art. 28"),
    "abroad": ("Personal data does not leave the country without a licence", "PDPL Art. 14"),
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_models (
    n INTEGER PRIMARY KEY,
    model_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL,
    UNIQUE (model_id, version)
);
CREATE TABLE IF NOT EXISTS ai_approvals (
    model INTEGER PRIMARY KEY REFERENCES ai_models(n),
    decided TEXT NOT NULL CHECK (decided IN ('approved', 'stopped')),
    until TEXT,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS ai_approvals_four_eyes BEFORE INSERT ON ai_approvals
WHEN NEW.decided = 'approved' AND (SELECT who FROM ai_models WHERE n = NEW.model) = NEW.who COLLATE NOCASE
BEGIN SELECT RAISE(ABORT, 'nobody approves their own entry'); END;
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("ai_models", "ai_approvals") for what in ("UPDATE", "DELETE"))


class Answer(Strict):
    state: Literal[tuple(STATES)]
    why: text(5, 600)


class Entry(Strict):
    name: text(3, 100)
    team: Literal[TEAMS]
    kind: text(3, 200)
    purpose: text(10, 400)
    owner: text(2, 80)
    runs: Literal[tuple(RUNS)]
    language: bool | None      # whether it reads or writes language; None is not known
    personal_data: Literal[tuple(PERSONAL)]
    acts: Literal[tuple(ACTS)]
    answers: dict[Literal[tuple(QUESTIONS)], Answer] = Field(min_length=len(QUESTIONS))
    source: text(3, 300)


class Edit(Entry):
    version: int = Field(ge=0)
    reason: text(5, 1000)


class Approval(Strict):
    decided: Literal["approved", "stopped"]
    until: str | None = None
    reason: text(5, 1000)
    seen: int = Field(ge=1)


def prepare():
    with data.reading() as db:
        fresh = not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'ai_models'").fetchone()
        db.executescript(SCHEMA)
    if fresh:
        with data.changing() as db:
            for row in START:
                save(db, row["id"], Entry(**{k: v for k, v in row.items() if k != "id"}).model_dump(), 1, "Starting entry", "GRC")
            data.note(db, "GRC", "sample AI models loaded", "AI models", count=len(START))


def save(db, model_id, content, version, reason, who):
    db.execute("INSERT INTO ai_models (model_id, version, content, reason, who, at) VALUES (?,?,?,?,?,?)", (model_id, version, json.dumps(content, sort_keys=True), reason, who, now()))


def doubts(m):
    """Answers that contradict the entry itself. "Not needed" must follow from the facts."""
    a, out = {k: x["state"] for k, x in m["answers"].items()}, {}
    if a["injection"] == "not_needed" and m["language"] is not False:
        out["injection"] = "It handles language, so this question matters."
    if a["limits"] in ("yes", "not_needed") and m["acts"] == "free":
        out["limits"] = "It acts alone without limits."
    if a["limits"] == "not_needed":
        out["limits"] = "Every model needs written limits."
    if a["minimise"] == "not_needed" and m["personal_data"] != "none":
        out["minimise"] = "It gets personal data."
    if a["supplier"] == "not_needed" and m["runs"] != "own":
        out["supplier"] = "Someone else may run it."
    if a["abroad"] == "not_needed" and m["runs"] != "own" and m["personal_data"] != "none":
        out["abroad"] = "Personal data may reach someone else's machine."
    out |= {k: "This always matters." for k in ("override", "test", "logs", "data", "risk") if a[k] == "not_needed"}
    return out


def broken_limits(db):
    """Containment on a critical asset without a recorded approval: Blue says that this never happens."""
    tiers = assets.tiers(db)
    return [f"Incident {i['incident_id'][-4:]}: “{i['containment_action']['intent']}” on {i['target_asset']} (tier {tiers[i['target_asset']]}) has no recorded approval." for i in breach.incidents(db)
            if i["containment_action"] and not i["containment_action"]["approval_ref"] and tiers.get(i["target_asset"], 1) <= 2]


def view(db):
    newest, approvals, out = {}, {r["model"]: dict(r) for r in db.execute("SELECT * FROM ai_approvals")}, []
    for r in map(dict, db.execute("SELECT * FROM ai_models ORDER BY n")):
        newest.setdefault(r["model_id"], []).append(r)
    for model_id, rows in newest.items():
        r, m = rows[-1], json.loads(rows[-1]["content"])
        doubt, given = doubts(m), approvals.get(r["n"])
        counts = {s: sum(1 for k, x in m["answers"].items() if (("no" if k in doubt else x["state"]) == s)) for s in STATES}
        live = broken_limits(db) if m["team"] == "Blue" and m["acts"] in ("limited", "free") else []
        state = "NOT_APPROVED" if not given else "STOPPED" if given["decided"] == "stopped" else "EXPIRED" if given["until"] < str(date.fromisoformat(now()[:10])) else "APPROVED"
        out.append(m | {"model_id": model_id, "n": r["n"], "version": r["version"], "reason": r["reason"], "who": r["who"], "at": r["at"], "doubts": doubt, "counts": counts, "broken": live, "state": state, "approval": given})
    return {"models": out, "questions": {k: {"text": t, "source": s} for k, (t, s) in QUESTIONS.items()}, "runs": RUNS, "acts": ACTS, "personal": PERSONAL, "states": STATES, "teams": TEAMS}


def edit(model_id, change, who):
    with data.changing() as db:
        rows = {m["model_id"]: m for m in view(db)["models"]}
        old = rows.get(model_id)
        require(model_id is None or old, 404, "not_found", "There is no such model")
        conflict(change.version == (old["version"] if old else 0), "changed_meanwhile", "This entry was changed since you opened it. Load it again")
        content = change.model_dump(exclude={"version", "reason"})
        changed = {k: {"from": old and old[k], "to": v} for k, v in content.items() if not old or old[k] != v}
        invalid(changed, "nothing_changed", "Nothing was changed")
        model_id = model_id or f"AI-{len(rows) + 1:02d}"
        save(db, model_id, content, change.version + 1, change.reason, who)
        data.note(db, who, "AI model changed" if old else "AI model added", model_id, reason=change.reason, fields=sorted(changed))
    return {"model_id": model_id}


def approve(model_id, change, who):
    from .treatment import day
    with data.changing() as db:
        m = next((x for x in view(db)["models"] if x["model_id"] == model_id), None)
        require(m, 404, "not_found", "There is no such model")
        conflict(change.seen == m["n"], "changed_meanwhile", "This entry was changed since you opened it. Load it again")
        conflict(not m["approval"], "wrong_state", "This version is already decided. A change of the entry opens it again")
        if change.decided == "approved":
            day(change.until or "", 365)
            require(m["who"].casefold() != who.casefold(), 403, "own_entry", "Nobody approves their own entry. Another CISO must do it")
            conflict(not m["counts"]["unknown"], "unknown", "A model cannot be approved while answers are not known")
        db.execute("INSERT INTO ai_approvals VALUES (?,?,?,?,?,?)", (m["n"], change.decided, change.until if change.decided == "approved" else None, change.reason, who, now()))
        data.note(db, who, f"AI model {change.decided}", model_id, reason=change.reason, until=change.until, open=m["counts"]["no"])
    return {"decided": change.decided}
