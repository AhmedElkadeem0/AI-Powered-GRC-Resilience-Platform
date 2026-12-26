"""What the company does about each risk, exceptions to controls, and the CISO's signature (SRS M11-01, M11-03).

Accepting a risk and making an exception stay locked in PENDING_CISO_APPROVAL until a CISO, who may not be the person who
proposed it, signs with a reason. The signature covers a fingerprint of exactly what the CISO saw. It stops counting when its
end date passes, when the risk is edited, or when any method scores the risk higher than on the day of signing.
No plan lowers a score: only evidence does that, see risks.py.
"""
import hashlib
import json
from datetime import UTC, date, datetime, timedelta
from typing import Literal

from pydantic import Field

from . import db as data
from . import risks
from .budget import SAFEGUARDS, after
from .methods import LEVELS, METHODS, score
from .risks import Strict, text
from .team import ROOT, conflict, invalid, now, require

STRATEGIES = {"mitigate": "Mitigate", "transfer": "Transfer", "avoid": "Avoid", "accept": "Accept"}
PENDING, MOST_DAYS = "PENDING_CISO_APPROVAL", {"accept": 365, "exception": 365}
CONTROLS = {c["id"]: c for c in json.loads((ROOT / "data/controls.json").read_text(encoding="utf-8"))["controls"]}
SCHEMA = """
CREATE TABLE IF NOT EXISTS proposals (
    n INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('mitigate', 'transfer', 'avoid', 'accept', 'exception')),
    subject TEXT NOT NULL,
    content TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proposal_decisions (
    n INTEGER PRIMARY KEY,
    proposal INTEGER NOT NULL REFERENCES proposals(n),
    decided TEXT NOT NULL CHECK (decided IN ('approved', 'rejected', 'ended', 'done')),
    reason TEXT NOT NULL,
    mark TEXT NOT NULL,
    basis TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL,
    UNIQUE (proposal, decided)
);
CREATE TRIGGER IF NOT EXISTS proposal_decisions_four_eyes BEFORE INSERT ON proposal_decisions
WHEN NEW.decided IN ('approved', 'rejected') AND (SELECT who FROM proposals WHERE n = NEW.proposal) = NEW.who COLLATE NOCASE
BEGIN SELECT RAISE(ABORT, 'nobody signs their own proposal'); END;
CREATE TRIGGER IF NOT EXISTS proposal_decisions_signed_once BEFORE INSERT ON proposal_decisions
WHEN NEW.decided IN ('approved', 'rejected') AND EXISTS (SELECT 1 FROM proposal_decisions WHERE proposal = NEW.proposal)
BEGIN SELECT RAISE(ABORT, 'this proposal is already decided'); END;
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("proposals", "proposal_decisions") for what in ("UPDATE", "DELETE"))


class Plan(Strict):
    strategy: Literal[tuple(STRATEGIES)]
    how: text(10, 1000)      # what will be done, or for acceptance why the risk is bearable
    until: text(10, 10)      # done by, or for acceptance the last day it counts
    safeguards: list[Literal[tuple(SAFEGUARDS)]] = Field(default=[], max_length=len(SAFEGUARDS))
    partner: Literal["insurance", "outsourcing"] | None = None
    seen: int = Field(ge=0)      # the plan this one replaces


class Exemption(Strict):
    control_id: Literal[tuple(CONTROLS)]
    asset_id: text(1, 60)
    how: text(10, 1000)
    instead: text(10, 1000)
    until: text(10, 10)


class Verdict(Strict):
    decided: Literal["approved", "rejected", "ended", "done"]
    reason: text(5, 1000)
    mark: text(64, 64)


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)


def today():
    return datetime.now(UTC).date()


def day(value, most):
    try:
        found = date.fromisoformat(value)
    except ValueError:
        found = None
    invalid(found and len(value) == 10 and found.isoformat() == value, "wrong_date", "Write the date as YYYY-MM-DD")
    invalid(today() < found <= today() + timedelta(days=most), "wrong_date", f"The date must be after today and within {most} days")
    return value


def basis(db, risk):
    """What a signature about a risk rests on: its version, its residual scores, and how far the score history had come."""
    return {"version": risk["version"], "residual": {m: {k: s["residual"][k] for k in ("level", "score")} for m, s in risk["scores"].items()},
            "history": db.execute("SELECT COALESCE(MAX(n), 0) FROM risk_scores").fetchone()[0]}


def fingerprint(row, about):
    """Changes when anything the signer was shown changes. The position in the score history is not shown, so it is left out."""
    shown = {"proposal": {k: row[k] for k in ("n", "kind", "subject", "content", "who", "at")}, "about": {k: v for k, v in about.items() if k != "history"}}
    return hashlib.sha256(json.dumps(shown, sort_keys=True).encode()).hexdigest()


def lapsed(db, risk, signed):
    """Why a signed acceptance no longer counts, or None. The score history only grows, so a rise is not forgotten when it falls again."""
    if risk["version"] != signed["version"]:
        return "The risk was edited after the signature."
    for row in db.execute("SELECT * FROM risk_scores WHERE risk_id = ? AND n > ? ORDER BY n", (risk["risk_id"], signed["history"])):
        old, new = signed["residual"].get(row["method"]), json.loads(row["result"])["residual"]
        if old and (new["level"], new["score"]) > (old["level"], old["score"]):
            return f"The risk got worse after the signature: {row['cause']}."
    return None


def state(db, row, decided, risk):
    """(state, why) of one proposal. Only APPROVED means that a risk is accepted or an exception is allowed."""
    until, over = json.loads(row["content"])["until"], date.fromisoformat(json.loads(row["content"])["until"]) < today()
    if row["kind"] not in MOST_DAYS:
        if "done" in decided:
            return "DONE", "Carried out. The score falls only when evidence confirms it, or when a person rates the risk again."
        return ("OVERDUE", f"It should have been done by {until}.") if over else ("IN_PROGRESS", f"To be done by {until}.")
    if "ended" in decided:
        return "ENDED", f"{decided['ended']['who']} ended it: {decided['ended']['reason']}"
    if "rejected" in decided:
        return "REJECTED", f"{decided['rejected']['who']} rejected it: {decided['rejected']['reason']}"
    if "approved" not in decided:
        return PENDING, "The end date has passed. Propose it again with a new date." if over else "It does not count until a CISO signs it."
    if over:
        return "EXPIRED", f"It ended on {until}. Decide again."
    if risk and (why := lapsed(db, risk, json.loads(decided["approved"]["basis"]))):
        return "LAPSED", f"{why} It must be decided again."
    return "APPROVED", f"Signed by {decided['approved']['who']}. It counts until {until}."


def expected(risk, chosen, weights):
    """The levels if every chosen safeguard works as estimated."""
    facts = after(risk, chosen)
    return {m: score(m, facts["tried"], facts["succeeds"], facts["impact"], weights)["level"] for m in METHODS}


def everything(db):
    """Every proposal with its state, newest first."""
    decided, known, out, weights = {}, {r["risk_id"]: r for r in risks.assessed(db)}, [], risks.weights(db)["content"]
    for row in map(dict, db.execute("SELECT * FROM proposal_decisions ORDER BY n")):
        decided.setdefault(row["proposal"], {})[row["decided"]] = row
    for row in map(dict, db.execute("SELECT * FROM proposals ORDER BY n DESC")):
        mine, risk = decided.get(row["n"], {}), known.get(row["subject"])
        about = basis(db, risk) if risk else {"control": CONTROLS[json.loads(row["content"])["control_id"]]["text"]}
        now_is, why = state(db, row, mine, risk)
        content = json.loads(row["content"])
        out.append({k: row[k] for k in ("n", "kind", "subject", "who", "at")} | content | {"state": now_is, "why": why, "mark": fingerprint(row, about), "basis": about,
                    "expected": expected(risk, content["safeguards"], weights) if risk and content.get("safeguards") else None,
                    "decisions": [{k: d[k] for k in ("decided", "reason", "who", "at", "mark")} for d in mine.values()]})
    return out, known


def view(db):
    proposals, known = everything(db)
    method = risks.chosen(db)["method"]
    plans = {}
    for p in proposals:
        if p["kind"] != "exception":
            plans.setdefault(p["subject"], []).append(p)
    rows = [{"risk_id": k, "scenario": r["scenario"], "owner": r["owner"], "level": r["scores"][method]["residual"]["level"], "plan": plans.get(k, [None])[0], "earlier": plans.get(k, [])[1:],
             "safeguards": [s for s, x in SAFEGUARDS.items() if k in x["effects"]]} for k, r in known.items()]
    rows.sort(key=lambda r: (-r["level"], r["risk_id"]))
    return {"risks": rows, "exceptions": [p for p in proposals if p["kind"] == "exception"], "waiting": sum(p["state"] == PENDING for r in rows for p in [r["plan"]] if p) + sum(p["kind"] == "exception" and p["state"] == PENDING for p in proposals),
            "method": {"id": method, "name": METHODS[method]["name"]}, "levels": LEVELS, "strategies": STRATEGIES, "safeguards": SAFEGUARDS, "controls": {k: {x: c[x] for x in ("name", "text", "assets")} for k, c in CONTROLS.items()}}


def keep(db, kind, subject, content, who):
    n = db.execute("INSERT INTO proposals (kind, subject, content, who, at) VALUES (?,?,?,?,?)", (kind, subject, json.dumps(content, sort_keys=True), who, now())).lastrowid
    waits = kind in MOST_DAYS
    data.note(db, who, "exception proposed" if kind == "exception" else "risk treatment proposed" if waits else "risk treatment planned", subject, proposal=n, plan=kind, **content, **({"state": PENDING} if waits else {}))
    return {"proposal": n, "state": PENDING if waits else "IN_PROGRESS"}


def plan(risk_id, change, who):
    content = change.model_dump(exclude={"strategy", "seen"})
    content["safeguards"] = sorted(set(content["safeguards"]))
    invalid((change.strategy == "transfer") == bool(change.partner), "partner", "Say whether insurance or outsourcing takes the risk, and only for a transfer")
    invalid(change.strategy == "mitigate" or not change.safeguards, "safeguards", "Only a mitigation uses safeguards")
    day(change.until, MOST_DAYS.get(change.strategy, 1095))
    with data.changing() as db:
        require(db.execute("SELECT 1 FROM risks WHERE risk_id = ?", (risk_id,)).fetchone(), 404, "not_found", "There is no such risk")
        wrong = [s for s in change.safeguards if risk_id not in SAFEGUARDS[s]["effects"]]
        invalid(not wrong, "safeguards", f"{', '.join(wrong)} does nothing for this risk")
        last = db.execute("SELECT COALESCE(MAX(n), 0) FROM proposals WHERE subject = ? AND kind != 'exception'", (risk_id,)).fetchone()[0]
        conflict(last == change.seen, "changed_meanwhile", "Someone else changed this plan while you were writing. Load it again")
        return keep(db, change.strategy, risk_id, content, who)


def exempt(change, who):
    day(change.until, MOST_DAYS["exception"])
    invalid(change.asset_id in CONTROLS[change.control_id]["assets"], "other_asset", "This control does not cover that asset")
    subject = f"{change.control_id} on {change.asset_id}"
    with data.changing() as db:
        live = [p for p in everything(db)[0] if p["subject"] == subject and p["state"] in (PENDING, "APPROVED") and date.fromisoformat(p["until"]) >= today()]
        conflict(not live, "exists", "There is already an exception for this control and asset")
        return keep(db, "exception", subject, change.model_dump(), who)


NEEDS = {"approved": "sign_decisions", "rejected": "sign_decisions", "ended": "sign_decisions", "done": "edit_risks"}
FROM = {"approved": (PENDING,), "rejected": (PENDING,), "ended": ("APPROVED", "LAPSED"), "done": ("IN_PROGRESS", "OVERDUE")}


def decide(n, change, who):
    with data.changing() as db:
        rows, known = everything(db)
        row = next((p for p in rows if p["n"] == n), None)
        require(row, 404, "not_found", "There is no such proposal")
        conflict(row["kind"] == "exception" or n == max(p["n"] for p in rows if p["subject"] == row["subject"]), "replaced", "A newer plan has replaced this one")
        conflict(row["state"] in FROM[change.decided], "wrong_state", f"This is not possible while it is {row['state']}")
        if change.decided in ("approved", "rejected"):
            require(row["who"].casefold() != who.casefold(), 403, "own_proposal", "Nobody signs their own proposal. Another CISO must decide")
        conflict(change.decided != "approved" or date.fromisoformat(row["until"]) >= today(), "too_late", "The end date has passed. It must be proposed again")
        conflict(change.mark == row["mark"], "changed_meanwhile", "The risk or the proposal changed since you opened it. Load it again")
        db.execute("INSERT INTO proposal_decisions (proposal, decided, reason, mark, basis, who, at) VALUES (?,?,?,?,?,?,?)", (n, change.decided, change.reason, change.mark, json.dumps(row["basis"], sort_keys=True), who, now()))
        data.note(db, who, f"{'exception' if row['kind'] == 'exception' else 'risk acceptance' if row['kind'] == 'accept' else 'risk treatment'} {change.decided}", row["subject"], proposal=n, reason=change.reason, fingerprint=change.mark)
    return {"decided": change.decided}
