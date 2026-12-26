"""After-action reviews (SRS M12-04): what an incident shows, measured against our targets, and what should change.

The platform drafts the facts and the recommendations by fixed rules, and each recommendation names its reason. A person adds the
cause and the lessons and chooses the recommendations. A CISO, who may not be the author, approves the review.
"""
import hashlib
import json
from html import escape as e

from pydantic import Field

from . import assets, breach, continuity, risks, treatment
from . import db as data
from .report import STYLE
from .risks import Strict, text
from .team import conflict, invalid, now, require

SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews (
    n INTEGER PRIMARY KEY,
    incident_id TEXT NOT NULL,
    content TEXT NOT NULL,
    facts TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_approvals (
    review INTEGER PRIMARY KEY REFERENCES reviews(n),
    reason TEXT NOT NULL,
    mark TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS review_approvals_four_eyes BEFORE INSERT ON review_approvals
WHEN (SELECT who FROM reviews WHERE n = NEW.review) = NEW.who COLLATE NOCASE
BEGIN SELECT RAISE(ABORT, 'nobody approves their own review'); END;
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("reviews", "review_approvals") for what in ("UPDATE", "DELETE"))


class Review(Strict):
    cause: text(10, 2000)
    lessons: text(10, 2000)
    accepted: list[text(1, 80)] = Field(max_length=40)
    basis: text(64, 64)      # the facts the author saw
    seen: int = Field(ge=0)


class Approval(Strict):
    reason: text(5, 1000)
    mark: text(64, 64)


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)


def digest(thing):
    return hashlib.sha256(json.dumps(thing, sort_keys=True).encode()).hexdigest()


def length(minutes):
    return f"{minutes:g} minutes"


def measures(i, asset, goal):
    """Detection, containment and recovery against the target of the asset's tier. A time Blue did not measure is never called met."""
    aim = breach.PLAN["targets"][str(asset["criticality_tier"])]
    back = goal["rto_minutes"] + goal["wrt_minutes"] if goal else asset["mtd_minutes"]
    out = []
    for key, name, field, limit, source in (("detect", "Time to detect (MTTD)", "mttd_sec", aim["detect"], f"target for tier {asset['criticality_tier']}"), ("contain", "Time to contain (MTTC)", "mttc_sec", aim["contain"], f"target for tier {asset['criticality_tier']}"),
                                            ("recover", "Time to recover (MTTR)", "mttr_sec", back, "the asset's recovery targets, RTO + WRT" if goal else "the asset's longest downtime, because it has no recovery targets")):
        took = i[field]
        out.append({"key": key, "name": name, "seconds": took, "limit": limit, "source": source, "met": None if took is None else took <= limit * 60})
    return out


def facts(db, i, known, goals, cases, plans, register):
    """Everything the draft says about one incident, computed from what is stored."""
    asset = known[i["target_asset"]]
    numbers, case = measures(i, asset, goals.get(asset["asset_id"])), next((b for b in cases if b["incident_id"] == i["incident_id"]), None)
    found = [f for f in risks.all_findings(db) if f["finding_id"] in i["finding_ids"] and f["target_asset"] == asset["asset_id"]]
    weak = sorted({f["cwe_id"] for f in found})
    broken = [c for c in treatment.CONTROLS.values() if asset["asset_id"] in c["assets"] and set(c["cwes"]) & set(weak)]
    touched = [r for r in register if any(p["finding_id"] in i["finding_ids"] and p["counts"] for p in r["evidence"])]
    advice = []

    def add(key, words, why, owner, control=None):
        advice.append({"id": key, "text": words, "why": why, "owner": owner, "control": control})
    for m in numbers:
        if m["met"] is False:
            what = {"detect": "Improve the detection rule for this attack, and test it again", "contain": "Prepare and practise the containment step, so that it takes less time", "recover": "Change the recovery plan or its targets, and practise it"}[m["key"]]
            add(m["key"], f"{what}.", f"{m['name']} took {length(round(m['seconds'] / 60, 1))}, more than the {length(m['limit'])} allowed by {m['source']}.", "Security operations" if m["key"] != "recover" else asset["business_owner"])
        elif m["met"] is None:
            add(f"{m['key']}-unknown", f"Find out the {m['name'].lower()}, or record why it cannot be known.", "Blue did not report it, so nobody can say whether the target was met.", "Security operations")
    for c in broken:
        add(f"control-{c['id']}", f"Change {c['id']} “{c['name']}”: add a regular test that proves it works.", f"Red got past it on {asset['name']} ({', '.join(w for w in weak if w in c['cwes'])}).", c["owner"], c["id"])
    if found and not broken:
        add("no-control", f"Write a control for {', '.join(weak)} on {asset['name']}.", "No control covers this weakness on this asset.", asset["business_owner"])
    if i["residual_status"] != "remediation_observed":
        add("fix", "Repair the cause. Stopping the attack is not a repair.", "Blue has not confirmed a fix.", asset["business_owner"])
    elif any(p["state"] != "fixed" for r in touched for p in r["evidence"] if p["finding_id"] in i["finding_ids"] and p["counts"]):
        add("retest", "Let someone independent retest the fix.", "A fix was reported, but no independent retest is confirmed.", asset["business_owner"])
    for r in touched:
        plan = plans.get(r["risk_id"])
        if not plan or plan["state"] in ("REJECTED", "EXPIRED", "LAPSED", "ENDED", "OVERDUE"):
            add(f"risk-{r['risk_id']}", f"Decide how to treat {r['risk_id']}.", f"This incident touches it, and its treatment is {'missing' if not plan else plan['state'].lower()}.", r["owner"])
    late = [s for s in case["steps"] if s["state"] in ("late", "done_late") and s["kind"] == "law"] if case else []
    if late:
        add("deadline", "Change the breach procedure so that legal reports leave in time.", f"Late: {'; '.join(s['name'] + ' (' + s['source'] + ')' for s in late)}.", "Data protection officer", "CTRL-008" if "CTRL-008" in treatment.CONTROLS else None)
    if not case and breach.laws_for(asset):
        add("judge", "Decide whether personal data was affected, and record the answer.", f"{asset['name']} falls under {' and '.join(breach.LAWS[x] for x in breach.laws_for(asset))}, and nobody has decided yet.", "Data protection officer")
    line = [{"at": i["timeline"][k], "what": t} for k, t in (("started_at", "The attack started"), ("detected_at", "Blue detected it"), ("contained_at", "The attack was stopped"), ("remediated_at", "The weakness was repaired")) if i["timeline"][k]]
    line += [{"at": f["verified_poc"]["verified_at"], "what": f"Red's proof of {f['cwe_id']} was verified"} for f in found]
    if case and case["personal_data"]:
        line += [{"at": case["aware_at"], "what": "The company knew that personal data may be affected"}] + [{"at": s["record"]["done_at"], "what": s["name"]} for s in case["steps"] if s["record"]]
    return {"incident_id": i["incident_id"], "revision": i["revision"], "asset": asset["name"], "tier": asset["criticality_tier"], "summary": i["xai"]["summary"], "indicators": i["xai"]["indicators"], "rationale": i["xai"]["decision_rationale"], "evidence": sorted({*i["xai"]["evidence_refs"], *i["remediation_evidence_refs"]}),
            "action": i["containment_action"] and i["containment_action"]["intent"], "containment": i["containment_status"], "residual": i["residual_status"], "findings": [{"finding_id": f["finding_id"], "cwe_id": f["cwe_id"]} for f in found],
            "measures": numbers, "timeline": sorted(line, key=lambda x: risks.moment(x["at"])), "risks": [{"risk_id": r["risk_id"], "scenario": r["scenario"]} for r in touched], "case": case and {"breach_id": case["breach_id"], "personal_data": case["personal_data"]}, "advice": advice}


def view(db):
    known, goals, cases, register = {a["asset_id"]: a for a in assets.everything(db)}, continuity.targets(db), breach.view(db)["breaches"], risks.assessed(db)
    plans, approved, saved = {}, {r["review"]: dict(r) for r in db.execute("SELECT * FROM review_approvals")}, {}
    for p in treatment.everything(db)[0]:
        if p["kind"] != "exception":
            plans.setdefault(p["subject"], p)
    for r in map(dict, db.execute("SELECT * FROM reviews ORDER BY n")):
        saved.setdefault(r["incident_id"], []).append(json.loads(r["content"]) | {"n": r["n"], "who": r["who"], "at": r["at"], "facts": json.loads(r["facts"]), "mark": digest({k: r[k] for k in ("n", "incident_id", "content", "facts", "who", "at")}), "approval": approved.get(r["n"])})
    out = []
    for i in breach.incidents(db):
        if i["target_asset"] in known:
            now_is, mine = facts(db, i, known, goals, cases, plans, register), saved.get(i["incident_id"], [])
            out.append({"incident_id": i["incident_id"], "facts": now_is, "basis": digest(now_is), "review": mine[-1] if mine else None, "earlier": len(mine[:-1]), "outdated": bool(mine) and mine[-1]["facts"] != now_is})
    return out


def one(db, incident_id):
    found = next((x for x in view(db) if x["incident_id"] == incident_id), None)
    require(found, 404, "not_found", "There is no such incident")
    return found


def write(incident_id, change, who):
    with data.changing() as db:
        x = one(db, incident_id)
        conflict(change.seen == (x["review"]["n"] if x["review"] else 0), "changed_meanwhile", "Someone else saved this review. Load it again")
        conflict(change.basis == x["basis"], "changed_meanwhile", "The facts changed since you opened this review. Load it again")
        invalid(set(change.accepted) <= {a["id"] for a in x["facts"]["advice"]}, "unknown_advice", "One of these recommendations does not exist")
        content = change.model_dump(include={"cause", "lessons"}) | {"accepted": sorted(set(change.accepted))}
        n = db.execute("INSERT INTO reviews (incident_id, content, facts, who, at) VALUES (?,?,?,?,?)", (incident_id, json.dumps(content, sort_keys=True), json.dumps(x["facts"], sort_keys=True), who, now())).lastrowid
        data.note(db, who, "after-action review written", incident_id, review=n, accepted=content["accepted"])
    return {"review": n}


def approve(incident_id, change, who):
    with data.changing() as db:
        r = one(db, incident_id)["review"]
        require(r, 404, "not_found", "Nobody has written this review yet")
        conflict(not r["approval"], "wrong_state", "This review is already approved")
        require(r["who"].casefold() != who.casefold(), 403, "own_review", "Nobody approves their own review. Another CISO must do it")
        conflict(change.mark == r["mark"], "changed_meanwhile", "This review was changed since you opened it. Load it again")
        db.execute("INSERT INTO review_approvals VALUES (?,?,?,?,?)", (r["n"], change.reason, r["mark"], who, now()))
        data.note(db, who, "after-action review approved", incident_id, review=r["n"], reason=change.reason, fingerprint=r["mark"])
    return {"approved": r["n"]}


def document(x, who):
    """The review as one HTML file. A written review shows the facts its author saw."""
    r = x["review"]
    f = r["facts"] if r else x["facts"]
    state = "Draft: nobody has written the cause and the lessons yet" if not r else f"Approved by {r['approval']['who']} on {r['approval']['at'][:10]}: {r['approval']['reason']}" if r["approval"] else f"Written by {r['who']}, not approved yet"
    met = {True: "met", False: "<b class=alert>missed</b>", None: "<b class=open>not measured</b>"}
    rows = "".join(f"<tr><td>{e(m['name'])}</td><td>{'–' if m['seconds'] is None else length(round(m['seconds'] / 60, 1))}</td><td>{length(m['limit'])}, {e(m['source'])}</td><td>{met[m['met']]}</td></tr>" for m in f["measures"])
    accepted = set(r["accepted"]) if r else set()
    advice = "".join(f"<tr><td>{e(a['text'])}<br><small>{e(a['why'])}</small></td><td>{e(a['owner'])}</td><td>{'accepted' if a['id'] in accepted else 'not accepted' if r else 'open'}</td></tr>" for a in f["advice"])
    items = lambda rows: "<ul>" + "".join(f"<li>{e(t)}</li>" for t in rows) + "</ul>" if rows else "<p>None.</p>"      # noqa: E731
    return (f"<!DOCTYPE html><html lang=en><meta charset=utf-8><title>After-action review {e(f['incident_id'][-4:])}</title><style>{STYLE}</style><h1>After-action review: {e(f['summary'])}</h1><p>{e(state)}.</p>"
            f"<p class=soft>Incident {e(f['incident_id'])}, version {f['revision']}, on {e(f['asset'])} (tier {f['tier']}). Exported by {e(who)} on {now()[:10]}. Invented data. The facts and recommendations are computed by rules; cause, lessons and choices are a person's.</p>"
            f"<h2>What happened</h2>{items([t['at'][:19].replace('T', ' ') + ' UTC: ' + t['what'] for t in f['timeline']])}<p>{e(f['rationale'])}</p><h3>Signs Blue saw</h3>{items(f['indicators'])}<h3>What Blue did</h3><p>{e(f['action'] or 'No containment is recorded')}.</p>"
            f"<h2>Against our targets</h2><table><tr><th>Measure</th><th>Took</th><th>Allowed</th><th>Result</th></tr>{rows}</table>"
            f"<h2>Cause</h2><p>{e(r['cause'] if r else 'Not written yet')}</p><h2>Lessons</h2><p>{e(r['lessons'] if r else 'Not written yet')}</p>"
            f"<h2>Recommendations</h2><table><tr><th>What should change</th><th>Owner</th><th>Decision</th></tr>{advice}</table><h2>Risks this touches</h2>{items([y['risk_id'] + ': ' + y['scenario'] for y in f['risks']])}<h2>Proof</h2>{items(f['evidence'] + ['Finding ' + y['finding_id'] + ' (' + y['cwe_id'] + ')' for y in f['findings']])}")
