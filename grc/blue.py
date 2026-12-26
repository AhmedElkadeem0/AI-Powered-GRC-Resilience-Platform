"""Translates what the real Blue system sends into the team's agreed incident format (API-04).

Blue's own record has no version number, no milestones as times, and no proof. This file adds what follows from the record and leaves out
what nobody has proven. A time to detect, a containment or a repair that Blue states becomes a claim: it appears on the Evidence
page, and once an analyst has entered the evidence and a CISO has confirmed it, a new version of the incident carries it.
Every message from Blue is kept as it came. The result still passes the team's receiver, unchanged.

Blue needs one setting: GRC_URL=http://blue:<GRC_BLUE_TOKEN>@127.0.0.1:8419/blue
Blue writes messages that it could not deliver to out/outbox.jsonl and never sends them again. To bring them in:

  python3 -m grc.blue OUTBOX_FILE [http://127.0.0.1:8419]      needs GRC_BLUE_TOKEN
"""
import hashlib
import json
import os
import re
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone
from itertools import combinations

from jsonschema import Draft202012Validator

from . import assets, attack, evidence
from . import db as data
from .risks import ACTIONS
from .team import ROUTE, Rejection, check_evidence, check_history, check_record, invalid, now, parse, timestamp

SCHEMA = """
CREATE TABLE IF NOT EXISTS blue_records (
    n INTEGER PRIMARY KEY, incident_id TEXT NOT NULL, content TEXT NOT NULL, sha256 TEXT NOT NULL, received_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS blue_records_of ON blue_records (incident_id, n);
CREATE TABLE IF NOT EXISTS blue_states (
    incident_id TEXT PRIMARY KEY, n INTEGER NOT NULL, state TEXT NOT NULL, content TEXT NOT NULL
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS blue_records_no_{what.lower()} BEFORE {what} ON blue_records
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for what in ("UPDATE", "DELETE"))
UUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
SECONDS = {"anyOf": [{"type": "number", "minimum": 0, "maximum": 1e9}, {"type": "null"}]}
# What we rely on in Blue's record (its contracts/incident.schema.json). Fields that Blue may add later do no harm.
RECORD = {"type": "object", "required": ["incident_id", "exercise_run_id", "target_asset", "mttd_sec", "mttc_sec", "mttr_sec", "containment_action", "residual_status", "mitre_technique_ids", "detected_at_utc", "confidence", "explanation"],
          "properties": {"incident_id": {"type": "string", "pattern": f"^{UUID}$"}, "exercise_run_id": {"type": ["string", "null"]}, "target_asset": {"type": "string", "minLength": 1, "maxLength": 200},
                         "mttd_sec": SECONDS, "mttc_sec": SECONDS, "mttr_sec": SECONDS, "containment_action": {"type": "string", "minLength": 1}, "residual_status": {"enum": ["open", "pending_approval", "contained", "rejected"]},
                         "mitre_technique_ids": {"type": "array", "items": {"type": "string", "pattern": r"^T\d{4}(\.\d{3})?$"}}, "detected_at_utc": {"type": "string"}, "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                         "explanation": {"type": "object", "required": ["reasoning"], "properties": {"reasoning": {"type": "string", "pattern": r"\S"}}}}}
CHECK = Draft202012Validator(RECORD)
ONE = re.compile(r"(block_ip|disable_user|isolate_host):(.+?)=(\w+)(?=; (?:block_ip|disable_user|isolate_host):|$)")
MINE = re.compile(rf"evidence:blue-({UUID})-([a-z]+)(?:-\d+)?")
# key: (kind of evidence, what Blue states)
CLAIMS = {"start": ("incident_start", "The attack began {mttd} s before Blue detected it"), "approval": ("approval", "A person approved the action before it ran"), "effect": ("containment_effect", "The action took effect"),
          "health": ("service_health", "The service still ran after the action"), "fixed": ("remediation", "The system was recovered {mttr} s after detection")}
turn = threading.Lock()


def prepare(receiver):
    with data.reading() as db:
        db.executescript(SCHEMA)
        late = [r[0] for r in db.execute("SELECT incident_id FROM blue_records GROUP BY incident_id HAVING MAX(n) > COALESCE((SELECT n FROM blue_states s WHERE s.incident_id = blue_records.incident_id), 0)")]
    for incident in late:       # the service stopped between keeping a message and translating it
        update(receiver, incident)


def alone(incident):
    """The run ID of an incident outside any exercise. The format demands one. No exercise can have this one, so it links to nothing."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"no exercise: {incident}"))


def z(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def label(intent, target):
    return f"{ACTIONS[intent]}: {target}"


def known(raw):
    """Check the record and read its parts. Blue puts all actions into one text."""
    problem = next(CHECK.iter_errors(raw), None)
    invalid(not problem, "invalid_record", problem and f"{'.'.join(map(str, problem.absolute_path)) or 'record'}: {problem.message}"[:300])
    try:
        detected = datetime.fromisoformat(raw["detected_at_utc"])
    except ValueError:
        detected = None
    invalid(detected and detected.tzinfo, "invalid_record", "detected_at_utc is not a time with its zone")
    invalid(detected <= datetime.now(timezone.utc) + timedelta(minutes=5), "invalid_record", "detected_at_utc lies in the future")
    actions = {(a, b): s for a, b, s in ONE.findall(raw["containment_action"])}       # the latest state of the same action counts
    invalid(actions or raw["containment_action"] == "none", "invalid_record", "containment_action cannot be read")
    run = (raw["exercise_run_id"] or "").lower()
    return {"detected": detected, "actions": actions, "run": run if re.fullmatch(UUID, run) else None}


def action(incident, pairs, attempt, proof):
    """One action in the agreed format. Several of Blue's become one, because the format has room for one."""
    kinds = {intent for intent, _ in pairs}
    return {"action_id": str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([incident, attempt, sorted(pairs)]))), "action_type": kinds.pop() if len(kinds) == 1 else "other", "intent": "; ".join(label(*p) for p in sorted(pairs)),
            "approval_ref": next(iter(proof.get("approval", [])), None), "effect_evidence_refs": proof.get("effect", []), "post_action_checks": {"legitimate_access_refs": [], "service_health_refs": proof.get("health", [])}}


def build(raw, mark, history, store, findings, use):
    """The incident as far as it is proven. `use` names the proven claims to include."""
    parts, incident, last = known(raw), raw["incident_id"], history[-1] if history else None
    run, asset = (last["exercise_run_id"], last["target_asset"]) if last else (parts["run"] or alone(incident), raw["target_asset"])       # fixed by the first version
    detected = last["timeline"]["detected_at"] if last else z(parts["detected"])
    since = lambda t: (timestamp(t) - timestamp(detected)).total_seconds()      # noqa: E731
    attempt = sum(h["containment_status"] == "rolled_back" and (i == 0 or history[i - 1]["containment_status"] != "rolled_back") for i, h in enumerate(history))
    forced = {p for p, s in parts["actions"].items() if s == "enforced"}
    asked = {p for p, s in parts["actions"].items() if s == "pending_approval"}
    draft = action(incident, forced, attempt, {}) if forced else None

    def proof(key, act=None):
        return sorted(ref for ref, x in store.items() if (m := MINE.fullmatch(ref)) and m[1] == incident and m[2] == key and x["kind"] == CLAIMS[key][0] and x["outcome"] == "confirmed" and x["exercise_run_id"] == run
                      and x["target_asset"] == asset and (not act or (x.get("action_id"), x.get("action_type")) == (act["action_id"], act["action_type"])))
    earliest = lambda refs: min((store[r]["observed_at"] for r in refs), key=timestamp)      # noqa: E731
    found = {k: proof(k, draft if k in ("approval", "effect", "health") else None) for k in CLAIMS if draft or k in ("start", "fixed")}
    times, refs = {"started_at": None, "detected_at": detected, "contained_at": None, "remediated_at": None}, [f"evidence:blue-{incident}-record-{mark[:12]}"]
    if found["start"] and "start" in use:
        times["started_at"] = earliest(found["start"])
        refs += found["start"]

    status, act, wanted = "not_started", None, []
    settled = last and last["containment_status"] == "contained"
    if settled or (last and last["containment_status"] == "rolled_back" and not forced and not asked):
        holds = settled and set(last["containment_action"]["intent"].split("; ")) <= {label(*p) for p in forced}
        status, act, times["contained_at"] = "contained" if holds else "rolled_back", last["containment_action"], last["timeline"]["contained_at"]
    elif forced and forced == set(parts["actions"]):
        wanted = ["approval", "effect", "health"]
        if found["effect"] and found["health"] and "contained" in use:
            status, act, times["contained_at"] = "contained", action(incident, forced, attempt, found), earliest(found["effect"])
    elif asked:
        status, act = "pending_approval", action(incident, asked, attempt, {})

    fixes = last["remediation_evidence_refs"] if last and last["timeline"]["remediated_at"] else []
    if fixes:
        times["remediated_at"] = last["timeline"]["remediated_at"]
    elif raw["mttr_sec"] is not None:
        wanted.append("fixed")
        if found["fixed"] and "fixed" in use:
            fixes, times["remediated_at"] = found["fixed"], earliest(found["fixed"])
    if raw["mttd_sec"] is not None and not times["started_at"]:
        wanted.insert(0, "start")

    names = [f"{attack.KNOWN['techniques'].get(t, [None])[0] or 'Technique'} ({t})" for t in raw["mitre_technique_ids"]]
    signs = [f"{f['value']:g} {f['meaning']}" for f in raw["explanation"].get("features") or [] if isinstance(f, dict) and isinstance(f.get("value"), (int, float)) and f["value"] and str(f.get("meaning") or "").strip()]
    record = {"schema_version": "1", "incident_id": incident, "revision": len(history) + 1, "exercise_run_id": run, "target_asset": asset, "mitre_technique_id": next(iter(raw["mitre_technique_ids"]), None),
              "finding_ids": sorted({f["finding_id"] for f in findings if f["exercise_run_id"].lower() == run and f["target_asset"] == asset} | set(last["finding_ids"] if last else [])),
              "alert_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"blue alert: {incident}")),
              "xai": {"summary": f"Blue detected {', '.join(names) or 'unusual activity'}", "evidence_refs": refs, "indicators": signs[:12] or ["Blue named no single measurement"], "decision_rationale": raw["explanation"]["reasoning"][:4000], "confidence": raw["confidence"]},
              "timeline": times, "mttd_sec": -since(times["started_at"]) if times["started_at"] else None, "mttc_sec": since(times["contained_at"]) if times["contained_at"] else None, "mttr_sec": since(times["remediated_at"]) if times["remediated_at"] else None,
              "containment_action": act, "containment_status": status, "remediation_evidence_refs": fixes,
              "residual_status": "remediation_observed" if fixes and raw["mttr_sec"] is not None else "containment_observed" if status == "contained" else "unknown"}

    at = lambda seconds: z(parts["detected"] + timedelta(seconds=seconds))      # noqa: E731
    guess = {"start": {"observed_at": at(-(raw["mttd_sec"] or 0))}, "effect": {"observed_at": at(raw["mttc_sec"] or 0)}, "fixed": {"observed_at": at(raw["mttr_sec"] or 0)}}
    claims = [{"key": k, "text": CLAIMS[k][1].format(mttd=raw["mttd_sec"], mttr=raw["mttr_sec"]), "proven": bool(found.get(k)),
               "suggest": {"kind": CLAIMS[k][0], "exercise_run_id": run, "target_asset": asset} | guess.get(k, {}) | ({"action_id": draft["action_id"], "action_type": draft["action_type"]} if k in ("approval", "effect", "health") else {})} for k in wanted]
    return record, claims, remarks(raw, parts, run, asset, forced)


def remarks(raw, parts, run, asset, forced):
    """What cannot be passed on, said openly."""
    out = []
    if tried := [label(*p) for p, s in parts["actions"].items() if s == "simulated"]:
        out.append(f"Blue only simulated this, so it stopped nothing: {'; '.join(tried)}.")
    if forced and forced != set(parts["actions"]):
        out.append("Only part of Blue's actions is in force, so the attack does not count as contained.")
    if not parts["run"] and run == alone(raw["incident_id"]):
        out.append("Blue names no single exercise. The incident cannot be linked to Red's findings.")
    elif parts["run"] != run:
        out.append(f"Blue now names {'another' if parts['run'] else 'no single'} exercise. The first one stays, because it is fixed in the agreed format.")
    if raw["target_asset"] != asset:
        out.append(f"Blue now names the asset {raw['target_asset']}. The first one stays, because it is fixed in the agreed format.")
    return out


def passes(record, history, receiver):
    """The team's own checks, without saving anything. Returns the objection, if any."""
    try:
        check_record(record, receiver.validator)
        check_history(record, history)
        check_evidence(record, history, receiver.evidence, receiver.assets.get(record["target_asset"]), receiver.policy, receiver.find_assessments, receiver.find_event_records)
    except Rejection as problem:
        return problem.detail


def same(a, b):
    """Is there anything new for GRC? The reference to Blue's message alone is not news."""
    bare = lambda r: r | {"revision": 0, "xai": r["xai"] | {"evidence_refs": [x for x in r["xai"]["evidence_refs"] if "-record-" not in x]}}      # noqa: E731
    return bare(a) == bare(b)


def update(receiver, incident):
    """Translate the latest message about an incident again. Runs when Blue sends one, and when evidence, a finding or an asset arrives that changes the result."""
    with turn:
        judge = receiver.with_evidence()
        with data.reading() as db:
            row = db.execute("SELECT * FROM blue_records WHERE incident_id = ? ORDER BY n DESC LIMIT 1", (incident,)).fetchone()
            if not row:
                return None
            history = [json.loads(r[0]) for r in db.execute("SELECT content FROM incident_revisions WHERE incident_id = ? ORDER BY revision", (incident,))]
            findings = [json.loads(r[0]) for r in db.execute("SELECT content FROM findings")]
            tiers = assets.tiers(db)
        raw = json.loads(row["content"])
        ask = lambda use: build(raw, row["sha256"], history, judge.evidence, findings, use)      # noqa: E731
        objections = []
        for size in (3, 2, 1, 0):       # with every proven claim, and with fewer if the team's rules refuse one
            for use in combinations(("start", "contained", "fixed"), size):
                record, claims, said = ask(use)
                if record["target_asset"] not in tiers:
                    return keep(incident, row["n"], "held", claims, said + [f"The asset {record['target_asset']} is not in the inventory. Add it, or correct it in Blue. Until then the incident waits here."])
                if problem := passes(record, history, judge):
                    objections.append(problem)
                    continue
                said += [f"A claim was left out: {x}." for x in dict.fromkeys(objections)]
                if not history or not same(record, history[-1]):
                    try:
                        receiver.receive(ROUTE, "application/json", json.dumps(record).encode())
                    except Rejection as problem:
                        return keep(incident, row["n"], "refused", claims, said + [f"The incident was refused: {problem.detail}."])
                return keep(incident, row["n"], "passed_on", claims, said)
        return keep(incident, row["n"], "refused", claims, said + [f"The newest message was refused: {x}." for x in dict.fromkeys(objections)])


def keep(incident, n, state, claims, said):
    with data.changing() as db:
        before = db.execute("SELECT state FROM blue_states WHERE incident_id = ?", (incident,)).fetchone()
        db.execute("INSERT OR REPLACE INTO blue_states VALUES (?,?,?,?)", (incident, n, state, json.dumps({"claims": claims, "remarks": said})))
        if state != "passed_on" and (not before or before["state"] != state):
            data.note(db, "GRC", f"Blue message {state}", incident, reason=said[-1])
    return state


def receive(receiver, body, only_new=False):
    raw = parse(body)
    known(raw)
    incident, content = raw["incident_id"], json.dumps(raw, sort_keys=True)
    with data.changing() as db:
        last = db.execute("SELECT content FROM blue_records WHERE incident_id = ? ORDER BY n DESC LIMIT 1", (incident,)).fetchone()
        if last and only_new and last["content"] != content:
            return {"incident_id": incident, "status": "newer_known"}
        if not last or last["content"] != content:
            db.execute("INSERT INTO blue_records (incident_id, content, sha256, received_at) VALUES (?,?,?,?)", (incident, content, hashlib.sha256(content.encode()).hexdigest(), now()))
    return {"incident_id": incident, "status": update(receiver, incident)}


def refresh(receiver, *, run=None, asset=None, ref=None):
    """Something arrived that may change older incidents: a finding of this exercise, an asset that was missing, or evidence for a claim."""
    if ref:
        found = [m[1]] if (m := MINE.fullmatch(ref)) else []
    else:
        with data.reading() as db:
            rows = [(r["incident_id"], json.loads(r["content"])) for r in db.execute("SELECT incident_id, content FROM blue_records WHERE n IN (SELECT MAX(n) FROM blue_records GROUP BY incident_id)")]
        found = [i for i, raw in rows if (run and (raw["exercise_run_id"] or "").lower() == run.lower()) or (asset and raw["target_asset"] == asset)]
    for incident in found:
        update(receiver, incident)


def view(db, mode):
    """Blue's own words per incident, with what is not proven and a filled-in form for each claim."""
    entered = evidence.rows(db, mode)
    out = {}
    for s in db.execute("SELECT s.*, r.content AS raw, r.received_at FROM blue_states s JOIN blue_records r ON r.n = s.n ORDER BY s.n DESC"):
        raw, content = json.loads(s["raw"]), json.loads(s["content"])
        for c in content["claims"]:
            stem = f"evidence:blue-{s['incident_id']}-{c['key']}"
            mine = [r for r in entered if (m := MINE.fullmatch(r["ref"])) and (m[1], m[2]) == (s["incident_id"], c["key"])]
            taken = db.execute("SELECT COUNT(*) FROM evidence_records WHERE ref = ? OR ref GLOB ?", (stem, f"{stem}-[0-9]*")).fetchone()[0]
            fits = [r for r in mine if all(r["content"].get(k) == c["suggest"].get(k) for k in ("action_id",))]
            c["state"] = "proven" if c.pop("proven") else "waiting" if any(r["state"] == "waiting" for r in fits) else "open"
            c["suggest"]["ref"] = f"{stem}-{taken + 1}" if taken else stem
        out[s["incident_id"]] = {"state": s["state"], "received_at": s["received_at"], **content,
                                 "said": {k: raw[k] for k in ("target_asset", "containment_action", "residual_status", "mttd_sec", "mttc_sec", "mttr_sec", "detected_at_utc", "mitre_technique_ids")} | {"execution_mode": raw.get("execution_mode")}}
    return out


def bring_in(client, file):
    """Send the last message about each incident in Blue's outbox. Yields (status, incident, answer)."""
    newest = {}
    with open(file, encoding="utf-8") as f:
        for line in filter(str.strip, f):
            r = json.loads(line)
            newest[r["incident_id"]] = r        # the file is in order, so the last message about an incident counts
    for incident, record in newest.items():
        r = client.post("/blue/api/v1/incidents?only_new=true", json=record, auth=("blue", os.environ["GRC_BLUE_TOKEN"]))
        yield r.status_code, incident, r.json().get("status") or r.json().get("detail")


def main(args):
    import httpx
    if not args or len(args) > 2:
        raise SystemExit(__doc__)
    bad = 0
    with httpx.Client(base_url=args[1] if len(args) == 2 else "http://127.0.0.1:8419", timeout=20) as client:
        for code, incident, answer in bring_in(client, args[0]):
            bad += code >= 400
            print(f"{code}  {incident}  {answer}")
    print("newer_known: GRC already has another message about that incident. The file does not say which is newer, so nothing was changed.")
    sys.exit(bad > 0)


if __name__ == "__main__":
    main(sys.argv[1:])
