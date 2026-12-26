"""Evidence records that people enter here (SRS M01-04, M01-05). A claim by Red or Blue counts only when such a record supports it.

One person enters a record and a CISO, someone else, confirms it. Only then can a claim rest on it. Records are never changed;
a wrong one is withdrawn and entered again under a new reference. A withdrawal does not undo messages accepted earlier.
A record counts only in the mode it was entered in, so invented records never vouch for real reports.
"""
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from . import assets
from . import db as data
from .forms import Strict, Text
from .team import CLASSIFICATION, check_verification, claim_digest, conflict, evidence_digest, invalid, now, read_findings, require, timestamp

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_records (
    ref TEXT PRIMARY KEY, mode TEXT NOT NULL, content TEXT NOT NULL, note TEXT NOT NULL, who TEXT NOT NULL, at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_verdicts (
    n INTEGER PRIMARY KEY, ref TEXT NOT NULL REFERENCES evidence_records(ref), decided TEXT NOT NULL CHECK (decided IN ('confirmed', 'refused', 'withdrawn')),
    reason TEXT NOT NULL, who TEXT NOT NULL, at TEXT NOT NULL
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("evidence_records", "evidence_verdicts") for what in ("UPDATE", "DELETE"))

ACTION, EVENT = ("action_id", "action_type"), ("producer", "event_id", "access_outcome", "requesting_merchant_id", "report_owner_merchant_id", "log_sha256")
# kind: (what it shows, fields it needs, fields it may have). The team's receiver decides what each kind can support.
KINDS = {
    "reproduction": ("The attack was repeated and worked", ("finding_id",), ()),
    "observation": ("One step of an attack was seen", (), ("finding_id", "step", *EVENT)),
    "incident_start": ("The first activity of an incident was seen", (), ("finding_id", "step", *EVENT)),
    "finding_verification": ("Someone independent checked a whole finding", (), ()),
    "approval": ("A person approved an action before it ran", ACTION, ()),
    "impact_assessment": ("Someone judged what an action would affect", (*ACTION, "impact", "protected_scope"), ()),
    "containment_effect": ("An action ran and took effect", (*ACTION, "executed_at"), ()),
    "legitimate_access": ("Rightful users could still work after the action", ACTION, ()),
    "service_health": ("The service still ran after the action", ACTION, ()),
    "remediation": ("The weakness was repaired or tested again", (), ()),
}
PROOF = ("unverified_finding", "claim_mismatch", "invalid_evidence", "unsupported_exposure", "approval_required")      # refusals that a record can settle
UUID = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")]
Time = Annotated[str, StringConstraints(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")]
Merchant = Annotated[str, StringConstraints(pattern=r"^merchant-[a-z0-9]+(-[a-z0-9]+)*$")]
Hash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Entry(Strict):
    ref: Annotated[str, StringConstraints(pattern=r"^evidence:[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$")]
    kind: Literal[tuple(KINDS)]
    outcome: Literal["confirmed", "not_confirmed"]
    note: Text(10, 1000)
    exercise_run_id: UUID | None = None
    target_asset: Text(1, 60) | None = None
    observed_at: Time | None = None
    finding_id: UUID | None = None
    step: Annotated[int, Field(ge=1, le=100)] | None = None
    action_id: UUID | None = None
    action_type: Literal["revoke_grant", "block_ip", "isolate_host", "disable_user", "other"] | None = None
    executed_at: Time | None = None
    impact: Literal["low", "medium", "high"] | None = None
    protected_scope: bool | None = None
    producer: Text(1, 100) | None = None
    event_id: Text(1, 200) | None = None
    access_outcome: Literal["returned", "denied"] | None = None
    requesting_merchant_id: Merchant | None = None
    report_owner_merchant_id: Merchant | None = None
    log_sha256: Hash | None = None
    finding: dict | None = None             # finding_verification: the finding exactly as Red sends it
    classification: bool = False            # finding_verification: the weakness type, threat type, technique and severity were checked too


class Verdict(Strict):
    decided: Literal["confirmed", "refused", "withdrawn"]
    reason: Text(5, 1000)
    seen: int = 0


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA)


def rows(db, mode):
    last = {v["ref"]: dict(v) for v in db.execute("SELECT * FROM evidence_verdicts ORDER BY n")}
    return [dict(r) | {"content": json.loads(r["content"]), "verdict": last.get(r["ref"]), "state": last[r["ref"]]["decided"] if r["ref"] in last else "waiting"}
            for r in db.execute("SELECT * FROM evidence_records WHERE mode = ? ORDER BY at DESC, ref", (mode,))]


def confirmed(db, mode):
    """What a claim may rest on, besides the evidence file."""
    return {r["ref"]: r["content"] for r in rows(db, mode) if r["state"] == "confirmed"}


def moment(value, name):
    try:
        found = timestamp(value)
    except ValueError:
        found = None
    invalid(found, "bad_time", f"{name} is not a real time")
    invalid(found <= datetime.now(timezone.utc) + timedelta(minutes=1), "bad_time", f"{name} lies in the future")
    return found


def verification(entry, store, who, receiver, media):
    """Build the record of an independent check. The platform works out the fingerprints that tie it to this exact finding and its evidence."""
    invalid(entry.finding, "missing", "Add the finding that was checked")
    finding, = read_findings(entry.finding, media, receiver.finding_validators, receiver.assets)
    poc = finding["verified_poc"]
    record = {"kind": entry.kind, "outcome": entry.outcome, "exercise_run_id": finding["exercise_run_id"], "target_asset": finding["target_asset"], "observed_at": poc["verified_at"],
              "verification_id": poc["verification_id"], "supplied_by": who, "claim_sha256": claim_digest(finding), "evidence_sha256": evidence_digest(finding, store), "finding_id": finding["finding_id"]}
    if entry.classification:
        record["reviewed_classification"] = {k: finding[k] for k in CLASSIFICATION}
    if entry.outcome == "confirmed":
        # Judge it now by the rule that will judge Red's message, so a record that cannot work is refused here.
        known = [i for i in store.values() if i.get("kind") == "finding_verification" and (i.get("finding_id") == finding["finding_id"] or i.get("verification_id") == poc["verification_id"])]
        check_verification(finding, "findings", store, known + [record])
    return record


def build(entry, store, who, receiver, media):
    given = {k: v for k, v in entry.model_dump(exclude={"ref", "note", "classification"}).items() if v is not None}
    if entry.kind == "finding_verification":
        extra = given.keys() - {"kind", "outcome", "finding"}
        invalid(not extra, "not_wanted", f"These come from the finding itself: {', '.join(sorted(extra))}")
        record = verification(entry, store, who, receiver, media)
    else:
        _, needs, may = KINDS[entry.kind]
        needs = ("exercise_run_id", "target_asset", "observed_at", *needs)
        missing, extra = [k for k in needs if k not in given], given.keys() - {"kind", "outcome", *needs, *may}
        invalid(not missing, "missing", f"This kind also needs: {', '.join(missing)}")
        invalid(not extra and not entry.classification, "not_wanted", f"This kind does not use: {', '.join(sorted(extra)) or 'classification'}")
        invalid(("finding_id" in given) == ("step" in given) or entry.kind == "reproduction", "missing", "Give the finding and its step together")
        invalid(("producer" in given) == ("event_id" in given), "missing", "Give the source of the event and its ID together")
        record = given
        if "step" in given:
            record = {k: v for k, v in given.items() if k not in ("finding_id", "step")} | {"supports": [{"finding_id": given["finding_id"], "step": given["step"]}]}
        if entry.kind == "approval":
            record["decided_by"] = "human"
    invalid(record["target_asset"] in receiver.assets, "unknown_asset", f"There is no asset {record['target_asset']}")
    seen = moment(record["observed_at"], "The time it was seen")
    if "executed_at" in record:
        invalid(moment(record["executed_at"], "The time it ran") <= seen, "bad_time", "An action cannot take effect before it ran")
    return record


def add(entry, who, receiver, media="application/json"):
    with data.changing() as db:
        store = receiver.evidence_now(db)
        taken = entry.ref in store or db.execute("SELECT 1 FROM evidence_records WHERE ref = ?", (entry.ref,)).fetchone()
        conflict(not taken, "exists", f"{entry.ref} is taken. A record is never replaced, so use a new reference")
        record = build(entry, store, who, receiver, media)
        db.execute("INSERT INTO evidence_records VALUES (?,?,?,?,?,?)", (entry.ref, receiver.mode, json.dumps(record, sort_keys=True), entry.note, who, now()))
        data.note(db, who, "evidence added", entry.ref, kind=entry.kind, outcome=entry.outcome, note=entry.note)
    return {"ref": entry.ref, "state": "waiting"}


def decide(ref, change, who, mode):
    with data.changing() as db:
        r = next((r for r in rows(db, mode) if r["ref"] == ref), None)
        require(r, 404, "not_found", "There is no such record")
        conflict((r["verdict"] or {"n": 0})["n"] == change.seen, "changed_meanwhile", "Someone else decided this while you were reading. Load it again")
        conflict(r["state"] == ("confirmed" if change.decided == "withdrawn" else "waiting"), "wrong_state", "Only a waiting record can be confirmed or refused, and only a confirmed one withdrawn")
        require(change.decided == "refused" or r["who"].casefold() != who.casefold(), 403, "own_record", "Nobody confirms or withdraws their own record. Another CISO must do it")
        db.execute("INSERT INTO evidence_verdicts (ref, decided, reason, who, at) VALUES (?,?,?,?,?)", (ref, change.decided, change.reason, who, now()))
        data.note(db, who, f"evidence {change.decided}", ref, reason=change.reason)
    return {"ref": ref, "state": change.decided}


def view(db, mode):
    refused = [dict(r) | {"details": json.loads(r["details"])} for r in db.execute("SELECT at, who, details FROM activity WHERE what IN ('finding refused', 'incident refused') ORDER BY n DESC LIMIT 200")]
    return {"records": rows(db, mode), "kinds": {k: {"text": t, "needs": needs, "may": may} for k, (t, needs, may) in KINDS.items()}, "assets": sorted(assets.tiers(db)),
            "refused": [{"at": r["at"], "who": r["who"], "detail": r["details"]["detail"]} for r in refused if r["details"].get("error") in PROOF][:5]}
