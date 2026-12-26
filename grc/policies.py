"""Internal documents on three levels (SRS M08-03) and the link from a requirement to them (M09-04).

Executive policy, tactical standard and step-by-step procedure are put together from drafted blocks, one per duty. A block
appears only when a loaded requirement asks for that duty, and each sentence carries its citations and the strictest time
found. An analyst may reword it, a CISO who did not write it approves it, and the platform says when the reasons have changed.
"""
import hashlib
import json
from datetime import timedelta
from html import escape as e

from pydantic import Field

from . import db as data
from . import regulations, reviews, treatment
from .duties import LABEL
from .report import KIND, STYLE
from .risks import Strict, moment, text
from .team import ROOT, conflict, invalid, now, require

TOPICS = {t["id"]: t for t in json.loads((ROOT / "data/policies.json").read_text(encoding="utf-8"))["topics"]}
TIERS = {"policy": "Executive policy", "standard": "Control standard", "procedure": "Operating procedure"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS policies (
    n INTEGER PRIMARY KEY,
    topic TEXT NOT NULL,
    content TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policy_approvals (
    policy INTEGER PRIMARY KEY REFERENCES policies(n),
    reason TEXT NOT NULL,
    mark TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS policy_approvals_four_eyes BEFORE INSERT ON policy_approvals
WHEN (SELECT who FROM policies WHERE n = NEW.policy) = NEW.who COLLATE NOCASE
BEGIN SELECT RAISE(ABORT, 'nobody approves their own policy'); END;
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("policies", "policy_approvals") for what in ("UPDATE", "DELETE"))


class Save(Strict):
    words: dict[text(1, 60), text(5, 1000)] = Field(max_length=200)      # only the sentences a person reworded
    basis: text(64, 64)
    seen: int = Field(ge=0)
    reason: text(5, 1000)


class Approval(Strict):
    reason: text(5, 1000)
    mark: text(64, 64)


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)


def digest(thing):
    return hashlib.sha256(json.dumps(thing, sort_keys=True).encode()).hexdigest()


def strictest(clauses, duty):
    """The hardest time for each kind of limit, with the clause it comes from. "Without undue delay" has no number and is named beside it."""
    found = {}
    for c in clauses:
        for x in c["u"]["duties"][duty]["limits"]:
            kind = "soon" if x["hours"] == 0 else x["kind"]
            old = found.get(kind)
            if not old or (x["hours"] > old[0] if kind == "at_least" else x["hours"] < old[0]):
                found[kind] = (x["hours"], x["words"], regulations.label(c))
    return [{"words": w, "source": s} for _, w, s in (found[k] for k in ("at_least", "within", "every", "soon") if k in found)]


def draft(topic, library, controls, asked):
    """The document as the loaded requirements ask for it now."""
    lines = {k: [] for k in TIERS}
    for duty, block in topic["duties"].items():
        clauses = [c for c in library.values() if duty in c["u"]["duties"] and not c["u"]["duties"][duty]["forbidden"]]
        if not clauses:
            continue
        sources = [{"document_id": c["document_id"], "number": c["number"], "label": regulations.label(c), "kind": c["document_kind"]} for c in clauses]
        ours = [c["id"] for c in controls if LABEL[duty] in c["duties"]]
        lines["policy"].append({"id": f"{duty}.policy", "text": block["policy"], "sources": sources})
        lines["standard"].append({"id": f"{duty}.standard", "text": block["standard"], "limits": strictest(clauses, duty), "sources": sources, "controls": ours})
        lines["procedure"] += [{"id": f"{duty}.step{i}", "text": f"{s['do']}.", "who": s["who"], "proof": s["proof"], "duty": LABEL[duty]} for i, s in enumerate(block["steps"], 1)]
    used = {c for x in lines["standard"] for c in x["controls"]}
    return lines | {"asked": [a for a in asked if a["control"] in used]}


def requests(db):
    """Recommendations of approved after-action reviews that name one of our controls."""
    return [{"control": a["control"], "text": a["text"], "why": a["why"], "incident_id": x["incident_id"]} for x in reviews.view(db) if x["review"] and x["review"]["approval"]
            for a in x["review"]["facts"]["advice"] if a["control"] and a["id"] in x["review"]["accepted"]]


def differences(old, new):
    """What changed since a version was written, in words."""
    out = []
    for tier in ("policy", "standard"):
        was, then = {x["id"]: x for x in old[tier]}, {x["id"]: x for x in new[tier]}
        if tier == "standard":
            for k, x in then.items():
                duty = LABEL[k.split(".")[0]]
                if k not in was:
                    out.append(f"A loaded requirement now asks to {duty}.")
                    continue
                more = {s["label"] for s in x["sources"]} - {s["label"] for s in was[k]["sources"]}
                less = {s["label"] for s in was[k]["sources"]} - {s["label"] for s in x["sources"]}
                out += [f"{', '.join(sorted(more))} now also asks to {duty}."] if more else []
                out += [f"{', '.join(sorted(less))} no longer asks to {duty}."] if less else []
                if x["limits"] != was[k]["limits"]:
                    out.append(f"The strictest time to {duty} is now: {'; '.join(l['words'] + ' (' + l['source'] + ')' for l in x['limits']) or 'none'}.")
                if x["controls"] != was[k]["controls"]:
                    out.append(f"Other controls now serve the duty to {duty}.")
            out += [f"No loaded requirement asks to {LABEL[k.split('.')[0]]} any more." for k in was if k not in then]
    out += [f"An approved review asks: {a['text']}" for a in new["asked"] if a not in old["asked"]]
    return out or (["The drafted building blocks changed."] if old != new else [])


def view(db):
    library, controls, asked, saved = regulations.library(db), regulations.controls(db), requests(db), {}
    approvals = {r["policy"]: dict(r) for r in db.execute("SELECT * FROM policy_approvals")}
    for r in map(dict, db.execute("SELECT * FROM policies ORDER BY n")):
        content = json.loads(r["content"])
        saved.setdefault(r["topic"], []).append({k: r[k] for k in ("n", "reason", "who", "at")} | content | {"mark": digest({k: r[k] for k in ("n", "topic", "content", "reason", "who", "at")}), "approval": approvals.get(r["n"])})
    exceptions, broken = [p for p in treatment.everything(db)[0] if p["kind"] == "exception" and p["state"] == "APPROVED"], {c["id"] for c in controls if c["broken_by"]}
    out = []
    for t in TOPICS.values():
        fresh, versions = draft(t, library, controls, asked), saved.get(t["id"], [])
        last, valid = versions[-1] if versions else None, next((v for v in reversed(versions) if v["approval"]), None)
        changed = differences(last["lines"], fresh) if last else []
        used = sorted({c for x in fresh["standard"] for c in x["controls"]})
        due = valid and (moment(valid["approval"]["at"]) + timedelta(days=365)).strftime("%Y-%m-%d")
        out.append({k: t[k] for k in ("id", "name", "owner", "aim")} | {"draft": fresh, "basis": digest(fresh), "version": last, "valid": valid and {"n": valid["n"], "who": valid["approval"]["who"], "at": valid["approval"]["at"]}, "versions": len(versions), "changed": changed, "review_due": due,
                    "state": "NOT_WRITTEN" if not last else "WAITING" if not last["approval"] else "OUTDATED" if changed else "REVIEW_DUE" if due <= now()[:10] else "VALID",
                    "broken": [c for c in used if c in broken], "exceptions": [{"control_id": x["control_id"], "asset_id": x["asset_id"], "until": x["until"]} for x in exceptions if x["control_id"] in used]})
    return {"topics": out, "tiers": TIERS}


def one(db, topic):
    found = next((t for t in view(db)["topics"] if t["id"] == topic), None)
    require(found, 404, "not_found", "There is no such document")
    return found


def write(topic, change, who):
    with data.changing() as db:
        t = one(db, topic)
        conflict(change.seen == (t["version"]["n"] if t["version"] else 0), "changed_meanwhile", "Someone else saved this document. Load it again")
        conflict(change.basis == t["basis"], "changed_meanwhile", "The requirements changed since you opened it. Load it again")
        known = {x["id"]: x["text"] for k in TIERS for x in t["draft"][k]}
        invalid(known, "empty", "No loaded requirement asks for anything in this document")
        invalid(set(change.words) <= set(known), "unknown_line", "One of these sentences does not exist")
        content = {"lines": t["draft"], "words": {k: v for k, v in change.words.items() if v != known[k]}}
        n = db.execute("INSERT INTO policies (topic, content, reason, who, at) VALUES (?,?,?,?,?)", (topic, json.dumps(content, sort_keys=True), change.reason, who, now())).lastrowid
        data.note(db, who, "policy written", t["name"], policy=n, reworded=sorted(content["words"]), reason=change.reason)
    return {"policy": n}


def approve(topic, change, who):
    with data.changing() as db:
        t = one(db, topic)
        v = t["version"]
        require(v, 404, "not_found", "Nobody has written this document yet")
        conflict(not v["approval"], "wrong_state", "This version is already approved")
        require(v["who"].casefold() != who.casefold(), 403, "own_policy", "Nobody approves their own document. Another CISO must do it")
        conflict(not t["changed"], "outdated", "The requirements changed since it was written. It must be written again first")
        conflict(change.mark == v["mark"], "changed_meanwhile", "This document was changed since you opened it. Load it again")
        db.execute("INSERT INTO policy_approvals VALUES (?,?,?,?,?)", (v["n"], change.reason, v["mark"], who, now()))
        data.note(db, who, "policy approved", t["name"], policy=v["n"], reason=change.reason, fingerprint=v["mark"])
    return {"approved": v["n"]}


def trace(db, analysis):
    """Add to each requirement the internal documents that carry its duties (M09-04)."""
    state = {t["id"]: t["state"] for t in view(db)["topics"]}
    for c in analysis["clauses"]:
        keys = {d["key"] for d in c["duties"] if not d["forbidden"]}
        c["trace"]["policies"] = [{"id": t["id"], "name": t["name"], "state": state[t["id"]]} for t in TOPICS.values() if keys & set(t["duties"])]
    return analysis


def document(t, who):
    """All three levels as one HTML file."""
    v = t["version"]
    lines, words = (v["lines"], v["words"]) if v else (t["draft"], {})
    state = "Draft from the loaded requirements. Nobody has written it as a company document yet" if not v else f"Written by {v['who']}, waiting for a CISO's approval" if not v["approval"] else f"Approved by {v['approval']['who']} on {v['approval']['at'][:10]}: {v['approval']['reason']}. To be reviewed by {t['review_due']}"
    say = lambda x: e(words.get(x["id"], x["text"])) + (" <small>(reworded by a person)</small>" if x["id"] in words else "")      # noqa: E731
    cite = lambda x: "<small>" + e("; ".join(s["label"] + (f" ({KIND[s['kind']]})" if s["kind"] == "summary" else "") for s in x["sources"])) + "</small>"      # noqa: E731
    first = "".join(f"<li>{say(x)}<br>{cite(x)}</li>" for x in lines["policy"])
    second = "".join(f"<tr><td>{say(x)}{''.join(f'<br><strong>Strictest time: {e(m['words'])}</strong> <small>{e(m['source'])}</small>' for m in x['limits'])}</td><td>{cite(x)}</td><td>{e(', '.join(x['controls'])) or '<span class=open>No control</span>'}</td></tr>" for x in lines["standard"])
    third = "".join(f"<tr><td>{i}</td><td>{e(x['who'])}</td><td>{say(x)}<br><small>To {e(x['duty'])}</small></td><td>{e(x['proof'])}</td></tr>" for i, x in enumerate(lines["procedure"], 1))
    asked = "".join(f"<li>{e(a['text'])}<br><small>{e(a['why'])} Incident {e(a['incident_id'][-4:])}</small></li>" for a in lines["asked"])
    return (f"<!DOCTYPE html><html lang=en><meta charset=utf-8><title>{e(t['name'])}</title><style>{STYLE}</style><h1>{e(t['name'])}</h1><p>{e(state)}.</p>" + (f"<p class=alert>Outdated: {e(' '.join(t['changed']))}</p>" if t["changed"] else "")
            + f"<p class=soft>Owner: {e(t['owner'])}. Exported by {e(who)} on {now()[:10]}. Invented company. The citations are added by the platform, and summaries are not official texts.</p>"
            f"<h2>1. Executive policy</h2><p>{e(t['aim'])}</p><ul>{first}</ul><h2>2. Control standard</h2><table><tr><th>Requirement</th><th>Because of</th><th>Our controls</th></tr>{second}</table>" + (f"<h3>Asked for by after-action reviews</h3><ul>{asked}</ul>" if asked else "")
            + f"<h2>3. Operating procedure</h2><table><tr><th>Step</th><th>Who</th><th>What</th><th>Proof</th></tr>{third}</table>")
