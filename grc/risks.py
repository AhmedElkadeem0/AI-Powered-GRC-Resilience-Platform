"""The risk register with live scores (SRS M10-01, M10-03, M10-04).

Each risk has three scores: before any attack was proven, inherent (with what Red proved), and residual (after what Blue
confirmed). A verified finding raises the score at once. Only confirmed evidence lowers it: a control that merely exists
earns nothing.
"""
import json
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from . import db as data
from .architecture import STRIDE
from .methods import AREAS, LEVELS, METHODS, START, described, score
from .team import ROOT, conflict, invalid, now, require

SCHEMA = """
CREATE TABLE IF NOT EXISTS risks (
    risk_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    content TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_evidence_decisions (
    n INTEGER PRIMARY KEY,
    risk_id TEXT NOT NULL REFERENCES risks(risk_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    decided TEXT NOT NULL CHECK (decided IN ('counts', 'does_not_count', 'fix_confirmed')),
    fix TEXT,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_scores (
    n INTEGER PRIMARY KEY,
    risk_id TEXT NOT NULL REFERENCES risks(risk_id),
    method TEXT NOT NULL,
    result TEXT NOT NULL,
    cause TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_method (
    n INTEGER PRIMARY KEY,
    method TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_weights (
    n INTEGER PRIMARY KEY,
    content TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("risk_evidence_decisions", "risk_scores", "risk_method", "risk_weights") for what in ("UPDATE", "DELETE"))
STAGES = ("before", "inherent", "residual")
CONTROLS = {c["id"]: c["name"] for c in json.loads((ROOT / "data/controls.json").read_text(encoding="utf-8"))["controls"]}


# The containment actions of the incident format. "other" is left out: nobody can say in advance that it helps.
ACTIONS = {"revoke_grant": "Revoke a grant", "block_ip": "Block an address", "isolate_host": "Isolate the machine", "disable_user": "Disable the account"}


def text(least, most):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=least, max_length=most)]


Level = Annotated[int, Field(ge=1, le=5)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Impact(Strict):
    confidentiality: Level
    integrity: Level
    availability: Level
    legal: Level


class Risk(Strict):
    asset_id: text(1, 60)
    scenario: text(10, 400)
    consequence: text(10, 400)
    owner: text(2, 80)
    stride: list[Literal[tuple(STRIDE)]] = Field(min_length=1, max_length=6)
    cwes: list[Annotated[str, StringConstraints(pattern=r"^CWE-[1-9][0-9]{0,5}$")]] = Field(max_length=20)
    controls: list[Literal[tuple(CONTROLS)]] = Field(max_length=20)
    contained_by: list[Literal[tuple(ACTIONS)]] = Field(max_length=4)
    tried: Level
    succeeds: Level
    impact: Impact

    @field_validator("owner")
    @classmethod
    def a_role(cls, value):
        if "@" in value:
            raise ValueError("name a role, not a person's address")
        return value


class Edit(Risk):
    version: int = Field(ge=0)
    reason: text(5, 1000)


class Evidence(Strict):
    finding_id: text(1, 60)
    decided: Literal["counts", "does_not_count", "fix_confirmed"]
    reason: text(5, 1000)
    seen: int = Field(ge=0)


class Method(Strict):
    method: Literal[tuple(METHODS)]
    reason: text(5, 1000)
    seen: int = Field(ge=0)


Share = Annotated[int, Field(ge=0, le=100)]


class Chances(Strict):
    tried: Share
    succeeds: Share


class Shares(Strict):
    confidentiality: Share
    integrity: Share
    availability: Share
    legal: Share


class Weights(Strict):
    likelihood: Chances
    impact: Shares
    ranks: Shares
    reason: text(5, 1000)
    seen: int = Field(ge=0)


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)
    with data.changing() as db:
        if not db.execute("SELECT 1 FROM risk_method").fetchone():
            rows = json.loads((ROOT / "data/risks.json").read_text(encoding="utf-8"))["risks"]
            here = {row[0] for row in db.execute("SELECT asset_id FROM assets")}
            for row in rows:
                if row["asset_id"] in here:
                    save(db, row["risk_id"], Risk(**{k: v for k, v in row.items() if k != "risk_id"}).model_dump(), 1, "GRC")
            db.execute("INSERT INTO risk_method (method, reason, who, at) VALUES ('nist-800-30', 'Starting method', 'GRC', ?)", (now(),))
            data.note(db, "GRC", "sample risks loaded", "risks", count=len(rows))
        refresh(db, "The platform started")


def save(db, risk_id, risk, version, who):
    db.execute("INSERT INTO risks VALUES (?,?,?,?,?,?) ON CONFLICT (risk_id) DO UPDATE SET asset_id = excluded.asset_id, content = excluded.content, version = excluded.version, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
               (risk_id, risk["asset_id"], json.dumps(risk, sort_keys=True), version, now(), who))


def register(db):
    return [json.loads(row["content"]) | {k: row[k] for k in ("risk_id", "version", "updated_at", "updated_by")} for row in db.execute("SELECT * FROM risks ORDER BY risk_id")]


def moment(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def all_findings(db):
    return [json.loads(row["content"]) for row in db.execute("SELECT content FROM findings ORDER BY received_at, finding_id")]


def incidents_of(db):
    """finding -> the latest version of every incident that still names it, without mismatches."""
    out = {}
    for row in db.execute("SELECT l.finding_id, r.content FROM incident_revisions r JOIN incident_finding_links l USING (incident_id, revision) LEFT JOIN finding_link_mismatches m USING (incident_id, revision, finding_id) "
                          "WHERE l.state = 'resolved' AND m.finding_id IS NULL AND r.revision = (SELECT MAX(revision) FROM incident_revisions x WHERE x.incident_id = r.incident_id) ORDER BY r.incident_id"):
        out.setdefault(row["finding_id"], []).append(json.loads(row["content"]))
    return out


def one_state(risk, finding, incident, decision):
    """(state, why) for one finding in one incident. States: exposed, contained, fixed."""
    verified, times = moment(finding["verified_poc"]["verified_at"]), incident["timeline"]
    status, action, who = incident["residual_status"], incident["containment_action"], f"Incident {incident['incident_id'][-4:]}, version {incident['revision']}"
    if status == "remediation_observed" and times["remediated_at"] and moment(times["remediated_at"]) > verified:
        if decision and decision["decided"] == "fix_confirmed" and decision["fix"] == fix_mark(incident):
            return "fixed", f"{who}: the fix was confirmed, and {decision['who']} confirmed an independent retest."
        waiting = " A fix is reported, but it counts only after a person confirms an independent retest."
    else:
        waiting = ""
    if status in ("containment_observed", "remediation_observed") and incident["containment_status"] == "contained" and action:
        if moment(times["contained_at"]) <= verified:
            return "exposed", f"{who}: the containment is older than Red's proof, so it did not stop this attack." + waiting
        if action["action_type"] in risk["contained_by"]:
            return "contained", f"{who}: Blue confirmed “{ACTIONS.get(action['action_type'], 'another action')}”, which stops this attack for now." + waiting
        return "exposed", f"{who}: Blue confirmed “{ACTIONS.get(action['action_type'], 'another action')}”, but for this risk that does not repair the weakness." + waiting
    return "exposed", f"{who}: nothing confirms that the attack is stopped." + waiting


def fix_mark(incident):
    return f"{incident['incident_id']} {incident['timeline']['remediated_at']}"


def evidence(risk, findings, incidents, decided):
    """The findings on this asset that match the risk's weaknesses, or that a person linked, and what each one means now."""
    rows = []
    for f in findings:
        decision = decided.get((risk["risk_id"], f["finding_id"]))
        matches = f["cwe_id"] in risk["cwes"]
        if f["target_asset"] != risk["asset_id"] or not (matches or decision):
            continue
        counts = decision["decided"] != "does_not_count" if decision else True
        linked = incidents.get(f["finding_id"], [])
        states = [one_state(risk, f, i, decision) for i in linked] or [("exposed", "Blue has reported no incident for it.")]
        state = next(s for s in ("exposed", "contained", "fixed") if any(s == x for x, _ in states))      # the worst one counts
        rows.append({"finding_id": f["finding_id"], "cwe_id": f["cwe_id"], "verified_at": f["verified_poc"]["verified_at"], "counts": counts, "matched": matches, "state": state, "why": [w for _, w in states],
                     "fix_waiting": next((fix_mark(i) for i in linked if state != "fixed" and i["residual_status"] == "remediation_observed" and i["timeline"]["remediated_at"]), None), "decision": decision and {k: decision[k] for k in ("n", "decided", "reason", "who", "at")}})
    return rows


def assess(risk, proof, weights=START):
    """Facts for the three stages, and the score of each stage with every method."""
    counted, base = [e["state"] for e in proof if e["counts"]], risk["succeeds"]
    after = {"exposed": 5, "contained": base, "fixed": max(1, base - 1)}      # proven to work; stopped for now; repaired
    succeeds = {"before": base, "inherent": 5 if counted else base, "residual": max((after[s] for s in counted), default=base)}
    return {"succeeds_by_stage": succeeds, "scores": {m: {stage: score(m, risk["tried"], succeeds[stage], risk["impact"], weights) for stage in STAGES} for m in METHODS}}


def decisions(db):
    return {(row["risk_id"], row["finding_id"]): dict(row) for row in db.execute("SELECT * FROM risk_evidence_decisions ORDER BY n")}


def assessed(db):
    findings, incidents, decided, now_used = all_findings(db), incidents_of(db), decisions(db), weights(db)["content"]
    out = []
    for risk in register(db):
        proof = evidence(risk, findings, incidents, decided)
        out.append(risk | {"evidence": proof} | assess(risk, proof, now_used))
    return out


def short(result):
    return {stage: {k: result[stage][k] for k in ("level", "score", "likelihood")} for stage in STAGES}


def refresh(db, cause):
    """Work out every risk again and record each score that changed. Safe to repeat; call it inside the transaction of the change."""
    last = {(row["risk_id"], row["method"]): json.loads(row["result"]) for row in db.execute("SELECT * FROM risk_scores ORDER BY n")}
    moved = {}
    for risk in assessed(db):
        for method, result in risk["scores"].items():
            new, old = short(result), last.get((risk["risk_id"], method))
            if not old or {s: {k: new[s][k] for k in old[s]} for s in old} != old:      # rows saved before likelihood was kept lack it
                db.execute("INSERT INTO risk_scores (risk_id, method, result, cause, at) VALUES (?,?,?,?,?)", (risk["risk_id"], method, json.dumps(new), cause, now()))
                if old:
                    moved.setdefault(risk["risk_id"], {})[METHODS[method]["name"]] = ", ".join(f"{s} {LEVELS[old[s]['level'] - 1]} to {LEVELS[new[s]['level'] - 1]}" for s in ("inherent", "residual"))
    for risk_id, changes in moved.items():
        data.note(db, "GRC", "risk recalculated", risk_id, cause=cause, **changes)


def chosen(db):
    return dict(db.execute("SELECT * FROM risk_method ORDER BY n DESC LIMIT 1").fetchone())


def weights(db):
    row = db.execute("SELECT * FROM risk_weights ORDER BY n DESC LIMIT 1").fetchone()
    return dict(row) | {"content": json.loads(row["content"])} if row else {"n": 0, "content": START, "reason": "Starting weights", "who": "GRC", "at": None}


def weigh(change, who):
    """New weights for ISO/IEC 27005 and OCTAVE Allegro. Every score is worked out again at once, and a signature whose risk now scores higher lapses."""
    new = change.model_dump(exclude={"reason", "seen"})
    invalid(sum(new["likelihood"].values()) == sum(new["impact"].values()) == 100, "not_100", "The shares of likelihood, and those of impact, must each add up to 100")
    invalid(sorted(new["ranks"].values()) == [1, 2, 3, 4], "wrong_ranks", "Give each area a different rank from 1 to 4")
    with data.changing() as db:
        old = weights(db)
        conflict(old["n"] == change.seen, "changed_meanwhile", "Someone else changed the weights. Load them again")
        invalid(old["content"] != new, "nothing_changed", "Nothing was changed")
        db.execute("INSERT INTO risk_weights (content, reason, who, at) VALUES (?,?,?,?)", (json.dumps(new, sort_keys=True), change.reason, who, now()))
        data.note(db, who, "risk weights changed", "risk method", was=old["content"], now=new, reason=change.reason)
        refresh(db, f"{who} changed the weights")
    return {"saved": True}


def view(db):
    history = {}
    for row in db.execute("SELECT * FROM risk_scores ORDER BY n DESC LIMIT 5000"):
        mine = history.setdefault(row["risk_id"], {}).setdefault(row["method"], [])
        if len(mine) < 40:
            mine.append({"method": row["method"], "at": row["at"], "cause": row["cause"], **json.loads(row["result"])})
    method, rows = chosen(db), [r | {"history": sum(history.get(r["risk_id"], {}).values(), []), "control_names": {c: CONTROLS[c] for c in r["controls"]}} for r in assessed(db)]
    rows.sort(key=lambda r: tuple(-r["scores"][method["method"]][s][k] for s in ("residual", "inherent") for k in ("level", "score")) + (r["risk_id"],))
    return {"method": method, "weights": weights(db), "methods": described(weights(db)["content"]), "levels": LEVELS, "areas": AREAS, "stride": STRIDE, "controls": CONTROLS, "actions": ACTIONS, "risks": rows}


def names(db):
    """For the trace from a requirement to its risks."""
    method = chosen(db)["method"]
    return {r["risk_id"]: f"{r['scenario']} Residual risk now: {LEVELS[r['scores'][method]['residual']['level'] - 1]}." for r in assessed(db)}


def edit(risk_id, change, who):
    """Add (risk_id None) or change a risk."""
    risk = change.model_dump(exclude={"version", "reason"})
    for key in ("stride", "cwes", "controls", "contained_by"):
        risk[key] = list(dict.fromkeys(risk[key]))
    with data.changing() as db:
        invalid(db.execute("SELECT 1 FROM assets WHERE asset_id = ?", (risk["asset_id"],)).fetchone(), "unknown_asset", "There is no such asset")
        rows = {r["risk_id"]: r for r in register(db)}
        before = rows.get(risk_id)
        if risk_id is None:
            risk_id = f"RISK-{max((int(r[5:]) for r in rows), default=0) + 1:03d}"
        else:
            require(before, 404, "not_found", "There is no such risk")
        conflict(change.version == (before["version"] if before else 0), "changed_meanwhile", "This risk was changed since you opened it. Load it again")
        changed = {k: {"from": before[k] if before else None, "to": v} for k, v in risk.items() if not before or before[k] != v}
        invalid(changed, "nothing_changed", "Nothing was changed")
        conflict(not before or before["asset_id"] == risk["asset_id"], "asset_fixed", "A risk stays with its asset, because its evidence does. Add a new risk instead")
        save(db, risk_id, risk, change.version + 1, who)
        data.note(db, who, "risk changed" if before else "risk added", risk_id, reason=change.reason, changes=changed)
        refresh(db, f"{who} {'changed' if before else 'added'} the risk")
    return {"risk_id": risk_id}


def decide(risk_id, change, who):
    """Count a finding for a risk, leave it out, or confirm that its fix was retested by someone independent."""
    with data.changing() as db:
        risk = next((r for r in register(db) if r["risk_id"] == risk_id), None)
        require(risk, 404, "not_found", "There is no such risk")
        finding = next((f for f in all_findings(db) if f["finding_id"] == change.finding_id), None)
        require(finding, 404, "not_found", "There is no such finding")
        invalid(finding["target_asset"] == risk["asset_id"], "other_asset", "This finding is about another asset")
        decided = decisions(db)
        old = decided.get((risk_id, change.finding_id))
        conflict((old["n"] if old else 0) == change.seen, "changed_meanwhile", "Someone else decided this while you were reading. Load it again")
        fix = None
        if change.decided == "fix_confirmed":
            row = next(iter(evidence(risk, [finding], incidents_of(db), decided)), None)
            fix = row and row["fix_waiting"]
            conflict(fix, "no_fix", "Blue has not reported a confirmed fix for this finding that still waits for a retest")
        db.execute("INSERT INTO risk_evidence_decisions (risk_id, finding_id, decided, fix, reason, who, at) VALUES (?,?,?,?,?,?,?)", (risk_id, change.finding_id, change.decided, fix, change.reason, who, now()))
        data.note(db, who, "risk evidence decided", risk_id, finding=change.finding_id, decided=change.decided, reason=change.reason)
        refresh(db, f"{who} decided about a finding")
    return {"decided": change.decided}


def choose(change, who):
    with data.changing() as db:
        old = chosen(db)
        conflict(old["n"] == change.seen, "changed_meanwhile", "Someone else changed the method. Load it again")
        invalid(old["method"] != change.method, "nothing_changed", "This method is already in use")
        db.execute("INSERT INTO risk_method (method, reason, who, at) VALUES (?,?,?,?)", (change.method, change.reason, who, now()))
        data.note(db, who, "risk method chosen", change.method, was=old["method"], reason=change.reason)
    return {"method": change.method}
