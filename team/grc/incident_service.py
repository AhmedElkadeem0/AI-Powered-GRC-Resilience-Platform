"""Accept findings (API-03) and Blue Team incident snapshots (API-04) from local development clients."""
import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import uuid
from contextlib import closing
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from asset_service import read_profiles
from findings import SARIF, FindingValidators, check_verification, read_findings
from records import (PARTIES, Rejection, check_schema, conflict, invalid, make_validator, normalize, now, parse,
                     require, shows_exposure, source_incident_id, timestamp)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "shared/schemas/incident.v1.json"
POLICY = ROOT / "grc/approval_policy.json"
DATABASE = ROOT / "grc/incidents.sqlite3"
ROUTE = "/api/v1/incidents"
FINDING_ROUTE = "/api/v1/findings"
# Each route has one producer identity and its own media types.
ROUTES = {ROUTE: ("blue", ("application/json",)), FINDING_ROUTE: ("findings", ("application/json", SARIF))}
MAX_BODY = 1024 * 1024
STABLE_FIELDS = ("exercise_run_id", "target_asset", "alert_id")
# A policy file can waive approval only within these limits. Disabling a user is always high impact.
WAIVABLE_TIERS = {3, 4}
WAIVABLE_ACTIONS = {"block_ip", "isolate_host", "revoke_grant"}
# The kinds of evidence that can show what a source event did.
EVENT_KINDS = ("observation", "incident_start")
# Every stored record of one event that states these must state the same value.
EVENT_FACTS = ("observed_at", "log_sha256", *PARTIES)
EXECUTED = ("in_progress", "contained", "failed", "rolled_back")

# Accepted rows are only ever inserted, except that a pending link can become resolved.
# incident_events and finding_events are the outboxes for risk reassessment.
# receiver_identity tells consumers which database numbered those events.
TABLES = """
CREATE TABLE IF NOT EXISTS receiver_identity (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    database_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_revisions (
    incident_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    content TEXT NOT NULL,
    producer TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, revision)
);
CREATE TABLE IF NOT EXISTS incident_finding_links (
    incident_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'resolved')),
    PRIMARY KEY (incident_id, revision, finding_id),
    FOREIGN KEY (incident_id, revision) REFERENCES incident_revisions (incident_id, revision)
);
CREATE TABLE IF NOT EXISTS incident_events (
    event_id INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (incident_id, revision),
    FOREIGN KEY (incident_id, revision) REFERENCES incident_revisions (incident_id, revision)
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY NOT NULL,
    content TEXT NOT NULL,
    exercise_run_id TEXT NOT NULL,
    target_asset TEXT NOT NULL,
    reviewed_classification TEXT NOT NULL,
    source_format TEXT NOT NULL,
    producer TEXT NOT NULL,
    received_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_events (
    event_id INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    finding_id TEXT NOT NULL UNIQUE REFERENCES findings (finding_id),
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_link_mismatches (
    incident_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    finding_id TEXT NOT NULL REFERENCES findings (finding_id),
    mismatched_fields TEXT NOT NULL,
    found_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, revision, finding_id),
    FOREIGN KEY (incident_id, revision, finding_id)
        REFERENCES incident_finding_links (incident_id, revision, finding_id)
);
"""


def read_policy(path=POLICY):
    """Return the action types that can run without approval, each with its tiers and confidence."""
    rules = json.loads(path.read_text(encoding="utf-8"))["without_approval"]
    for action_type, rule in rules.items():
        if action_type not in WAIVABLE_ACTIONS:
            raise ValueError(f"{action_type} always needs approval")
        if set(rule) != {"tiers", "min_confidence"} or not set(rule["tiers"]) <= WAIVABLE_TIERS:
            raise ValueError(f"{action_type}: expected tiers 3 or 4 and min_confidence")
        if type(rule["min_confidence"]) not in (int, float) or not 0 <= rule["min_confidence"] <= 1:
            raise ValueError(f"{action_type}: min_confidence must be between 0 and 1")
    return rules


def permitted(record, tier, policy):
    """Check the policy settings. Unknown values are never permitted."""
    action, confidence = record["containment_action"], record["xai"]["confidence"]
    rule = policy.get(action["action_type"]) if action else None
    return bool(rule and tier in rule["tiers"] and confidence is not None
                and confidence >= rule["min_confidence"])


def check_record(record, validator):
    """Check everything a snapshot can show without stored state."""
    check_schema(record, validator)
    start, detect, contain, repair = (
        timestamp(record["timeline"][key])
        for key in ("started_at", "detected_at", "contained_at", "remediated_at")
    )
    known = [value for value in (start, detect, contain, repair) if value]
    invalid(known == sorted(known), "invalid_timing", "Milestones are out of order")
    for key, first, last in (("mttd_sec", start, detect), ("mttc_sec", detect, contain),
                             ("mttr_sec", detect, repair)):
        expected = (last - first).total_seconds() if first and last else None
        invalid(record[key] == expected, "invalid_timing", f"{key} does not match the timeline")


def same_containment(record, earlier):
    return (record["timeline"]["contained_at"] == earlier["timeline"]["contained_at"]
            and record["mttc_sec"] == earlier["mttc_sec"]
            and record["containment_action"] == earlier["containment_action"])


def check_history(record, accepted):
    """Compare a snapshot with the accepted revisions, oldest first."""
    status = record["containment_status"]
    time = record["timeline"]["contained_at"]
    action = record["containment_action"]
    confirmed = [row for row in accepted if row["containment_status"] == "contained"]
    if accepted:
        latest = accepted[-1]
        for key in STABLE_FIELDS:
            conflict(record[key] == latest[key], "history_conflict", f"{key} is fixed across revisions")
        before, after = latest["timeline"], record["timeline"]
        conflict(before["detected_at"] == after["detected_at"], "history_conflict",
                 "detected_at is fixed across revisions")
        if before["started_at"]:
            conflict(after["started_at"] and timestamp(after["started_at"]) <= timestamp(before["started_at"]),
                     "history_conflict", "started_at can only move earlier")
        if before["remediated_at"]:
            conflict(after["remediated_at"] == before["remediated_at"] and record["mttr_sec"] == latest["mttr_sec"]
                     and set(record["remediation_evidence_refs"]) >= set(latest["remediation_evidence_refs"]),
                     "remediation_conflict", "Keep the accepted remediation time, MTTR and evidence")
        conflict(latest["containment_status"] != "contained" or status in ("contained", "rolled_back"),
                 "status_conflict", "A confirmed containment ends only through a rollback")
    if status != "rolled_back":
        closed = {row["containment_action"]["action_id"] for row in accepted
                  if row["containment_status"] == "rolled_back" and row["containment_action"]}
        conflict(not action or action["action_id"] not in closed, "containment_conflict",
                 "A new attempt after a rollback needs a new action_id")
        if status == "contained" and confirmed:
            earlier = confirmed[-1]
            if latest["containment_status"] == "contained":
                conflict(same_containment(record, earlier), "containment_conflict",
                         "The accepted containment time, MTTC, action and evidence are fixed until a rollback")
            else:
                conflict(timestamp(time) > timestamp(earlier["timeline"]["contained_at"]), "containment_conflict",
                         "A new containment must be later than the one that was rolled back")
        return
    if time:
        conflict(confirmed, "rollback_mismatch", "No accepted revision confirmed this containment")
        conflict(same_containment(record, confirmed[-1]), "rollback_mismatch",
                 "The containment time, MTTC, action and evidence must match the accepted containment")
    elif confirmed:
        # Only a later attempt that was never confirmed can be rolled back without a time.
        actions = {row["containment_action"]["action_id"] for row in confirmed}
        conflict(accepted[-1]["containment_status"] != "contained"
                 and action and action["action_id"] not in actions, "rollback_mismatch",
                 "Keep the time, MTTC, action and evidence of the accepted containment")


def low_impact(record, executions, find_assessments):
    """Check every stored assessment of this action. One that is unsuitable outweighs any other."""
    action = record["containment_action"]
    try:
        found = find_assessments(record["exercise_run_id"], record["target_asset"],
                                 action["action_id"], action["action_type"])
    except Exception:
        # Without an answer, a human has to decide.
        return False
    return bool(found) and all(
        item.get("outcome") == "confirmed" and item.get("impact") == "low" and item.get("protected_scope") is False
        and item.get("observed_at") and all(timestamp(item["observed_at"]) < executed for executed in executions)
        for item in found)


def check_exposure(record, evidence, find_event_records):
    """Require trusted evidence that the source event returned a report to a merchant that does not own it.

    The incident ID names the source event, so evidence for another event cannot support the claim. One
    record that disagrees outweighs the others, whether or not the snapshot refers to it.
    """
    known = find_event_records(record["incident_id"])
    cited = [evidence[ref] for ref in record["xai"]["evidence_refs"] if ref in evidence]
    invalid(any(item in known and item.get("kind") in EVENT_KINDS and shows_exposure(item) for item in cited),
            "unsupported_exposure",
            "No xai.evidence_refs entry shows that the source event returned a report to another merchant")
    invalid(all(item.get("outcome") == "confirmed" and item.get("access_outcome") in (None, "returned")
                and all(item.get(key) == record[key] for key in ("exercise_run_id", "target_asset"))
                for item in known)
            and all(len({normalize(item[key]) for item in known if item.get(key) is not None}) == 1
                    for key in EVENT_FACTS),
            "unsupported_exposure", "The stored evidence for this source event does not consistently confirm it")


def check_evidence(record, accepted, evidence, tier, policy, find_assessments, find_event_records):
    """Resolve and assess the references behind each claim. References are never fetched."""
    status = record["containment_status"]
    timeline = record["timeline"]
    detected = timestamp(timeline["detected_at"])

    def supports(ref, kind, action=None):
        item = evidence.get(ref)
        return bool(item) and item["kind"] == kind and item["outcome"] == "confirmed" and all(
            item[key] == record[key] for key in ("exercise_run_id", "target_asset")
        ) and (action is None or all(item.get(key) == action[key] for key in ("action_id", "action_type")))

    def assess(refs, kind, action=None):
        for ref in refs:
            invalid(supports(ref, kind, action) and timestamp(evidence[ref]["observed_at"]) >= detected,
                    "invalid_evidence", f"{ref} is not suitable {kind} evidence for this incident")

    if timeline["started_at"]:
        start = timestamp(timeline["started_at"])
        invalid(any(supports(ref, "incident_start") and timestamp(evidence[ref]["observed_at"]) == start
                    for ref in record["xai"]["evidence_refs"]),
                "invalid_evidence", "No xai.evidence_refs entry establishes started_at")
    if record["residual_status"] == "exposure_observed":
        check_exposure(record, evidence, find_event_records)
    action = record["containment_action"]
    # check_history keeps an accepted containment unchanged, so it is not judged again
    # under a tier, confidence or policy that changed later.
    settled = timeline["contained_at"] and any(
        row["containment_status"] == "contained" and same_containment(record, row) for row in accepted)
    if not settled:
        approval = action and action["approval_ref"]
        if approval:
            invalid(supports(approval, "approval", action), "invalid_evidence",
                    "approval_ref does not show approval of this action")
        # Before containment is confirmed there may be no execution time. The order then stays unverified.
        executions = [timestamp(evidence[ref]["executed_at"]) for ref in (action or {}).get("effect_evidence_refs", [])
                      if supports(ref, "containment_effect", action) and evidence[ref].get("executed_at")]
        waived = permitted(record, tier, policy) and low_impact(record, executions, find_assessments)
        if status in EXECUTED and not waived:
            invalid(approval, "approval_required", "This action needs human approval before it runs")
            invalid(evidence[approval].get("decided_by") == "human", "invalid_evidence",
                    "approval_ref does not show a human decision")
            approved = timestamp(evidence[approval]["observed_at"])
            invalid(all(approved < executed for executed in executions), "invalid_evidence",
                    "The approval does not predate the execution of this action")
    if status == "contained" and not settled:
        checks = action["post_action_checks"]
        effects = action["effect_evidence_refs"]
        assess(effects, "containment_effect", action)
        for ref in effects:
            executed = timestamp(evidence[ref].get("executed_at"))
            invalid(executed and detected <= executed <= timestamp(evidence[ref]["observed_at"]), "invalid_evidence",
                    f"{ref} does not show when the action ran and then took effect")
        invalid(min(timestamp(evidence[ref]["observed_at"]) for ref in effects) <= timestamp(timeline["contained_at"]),
                "invalid_evidence", "contained_at is earlier than the first confirmation that the action took effect")
        assess(checks["legitimate_access_refs"], "legitimate_access", action)
        assess(checks["service_health_refs"], "service_health", action)
    if timeline["remediated_at"]:
        # check_history keeps an accepted claim and its evidence, so only additions are assessed.
        claimed = accepted and accepted[-1]["timeline"]["remediated_at"]
        known = accepted[-1]["remediation_evidence_refs"] if claimed else []
        refs = [ref for ref in record["remediation_evidence_refs"] if ref not in known]
        assess(refs, "remediation")
        invalid(claimed or any(timestamp(evidence[ref]["observed_at"]) <= timestamp(timeline["remediated_at"]) for ref in refs),
                "invalid_evidence", "No remediation evidence was observed by remediated_at")


def link_findings(db, record):
    """Return each link's state. An unresolved finding stays pending and supports no scoring."""
    links = []
    for finding_id in record["finding_ids"]:
        finding = db.execute("SELECT exercise_run_id, target_asset FROM findings WHERE finding_id = ?",
                             (finding_id,)).fetchone()
        conflict(finding in (None, (record["exercise_run_id"], record["target_asset"])),
                 "finding_mismatch", f"Finding {finding_id} belongs to another asset or run")
        links.append((finding_id, "resolved" if finding else "pending"))
    return links


def resolve_links(db, finding, received):
    """Resolve the pending links to a new finding. Return those that disagree on the run or asset."""
    pending = db.execute(
        "SELECT incident_id, revision, content FROM incident_finding_links JOIN incident_revisions "
        "USING (incident_id, revision) WHERE finding_id = ? AND state = 'pending'",
        (finding["finding_id"],)).fetchall()
    mismatches = []
    for incident, revision, content in pending:
        snapshot = json.loads(content)
        fields = [key for key in ("exercise_run_id", "target_asset") if snapshot[key] != finding[key]]
        link = (incident, revision, finding["finding_id"])
        if fields:
            db.execute("INSERT INTO finding_link_mismatches VALUES (?, ?, ?, ?, ?)",
                       (*link, json.dumps(fields), received))
            mismatches.append(link)
        else:
            db.execute("UPDATE incident_finding_links SET state = 'resolved' "
                       "WHERE incident_id = ? AND revision = ? AND finding_id = ?", link)
    return mismatches


def read_links(database=DATABASE):
    """List every finding link with its state and any mismatch, for operators and tests."""
    with closing(connect(database)) as db:
        rows = db.execute("SELECT incident_id, revision, finding_id, state, mismatched_fields "
                          "FROM incident_finding_links LEFT JOIN finding_link_mismatches "
                          "USING (incident_id, revision, finding_id) ORDER BY incident_finding_links.rowid")
        return [{"incident_id": incident, "revision": revision, "finding_id": finding, "state": state,
                 "mismatched_fields": json.loads(fields or "[]")}
                for incident, revision, finding, state, fields in rows]


class IncidentReports(BaseHTTPRequestHandler):
    timeout = 10

    def do_POST(self):
        try:
            status, body = self.receive()
        except Rejection as problem:
            status, body = problem.status, {"error": problem.error, "detail": problem.detail}
        except sqlite3.Error as problem:
            self.log_error("Database unavailable: %s", problem)
            status, body = HTTPStatus.SERVICE_UNAVAILABLE, {
                "error": "unavailable", "detail": "Nothing was committed. Retry later"}
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        if status == HTTPStatus.UNAUTHORIZED:
            self.send_header("WWW-Authenticate", "Bearer")
        self.end_headers()
        self.wfile.write(payload)

    def receive(self):
        # Read the body first. Closing with unread data can reset the client before it sees the response.
        length = self.headers.get("Content-Length", "")
        require(re.fullmatch(r"[0-9]{1,20}", length), HTTPStatus.LENGTH_REQUIRED, "length_required",
                "Send a Content-Length")
        require(int(length) <= MAX_BODY, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too_large",
                f"The limit is {MAX_BODY} bytes")
        body = self.rfile.read(int(length))
        route = urlsplit(self.path).path
        require(route in ROUTES, HTTPStatus.NOT_FOUND, "not_found", "Unknown route")
        owner, formats = ROUTES[route]
        producer = self.authorize(owner)
        media = self.headers.get("Content-Type", "").partition(";")[0].strip().lower()
        require(media in formats, HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_media",
                f"Send {' or '.join(formats)}")
        record = parse(body)
        if route == FINDING_ROUTE:
            findings = read_findings(record, media, self.server.finding_validators, self.server.assets)
            return self.commit_findings(findings, media, producer)
        check_record(record, self.server.validator)
        return self.commit(record, producer)

    def authorize(self, owner):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        digest = hashlib.sha256(token.strip().encode("utf-8")).digest()
        name = next((name for name, known in self.server.producers.items()
                     if hmac.compare_digest(known, digest)), None)
        require(scheme.lower() == "bearer" and name, HTTPStatus.UNAUTHORIZED, "unauthenticated",
                "Missing or invalid producer identity")
        require(name == owner, HTTPStatus.FORBIDDEN, "forbidden", "This producer cannot use this route")
        return name

    def commit(self, record, producer):
        """Accept a snapshot with its links and event in one transaction, or change nothing."""
        incident, revision = record["incident_id"], record["revision"]
        content = normalize(record)
        accepted = HTTPStatus.CREATED, {"record_ids": [incident], "status": "accepted"}
        with closing(connect(self.server.database)) as db, db:
            # Take the write lock before reading, so simultaneous retries are serialized.
            db.execute("BEGIN IMMEDIATE")
            stored = [row for row, in db.execute(
                "SELECT content FROM incident_revisions WHERE incident_id = ? ORDER BY revision", (incident,))]
            if revision <= len(stored):
                conflict(stored[revision - 1] == content, "revision_conflict",
                         "This revision was accepted with different content")
                return HTTPStatus.OK, {"record_ids": [incident], "status": "duplicate"}
            conflict(revision == len(stored) + 1, "revision_gap", f"Send revision {len(stored) + 1} first")
            tier = self.server.assets.get(record["target_asset"])
            invalid(tier, "unknown_asset", "target_asset is not in the published inventory")
            history = [json.loads(row) for row in stored]
            check_history(record, history)
            check_evidence(record, history, self.server.evidence, tier, self.server.policy,
                           self.server.find_assessments, self.server.find_event_records)
            links = link_findings(db, record)
            received = now()
            db.execute("INSERT INTO incident_revisions VALUES (?, ?, ?, ?, ?)",
                       (incident, revision, content, producer, received))
            db.executemany("INSERT INTO incident_finding_links VALUES (?, ?, ?, ?)",
                           [(incident, revision, *link) for link in links])
            db.execute("INSERT INTO incident_events (event_type, incident_id, revision, created_at) "
                       "VALUES ('incident.accepted', ?, ?, ?)", (incident, revision, received))
        return accepted

    def commit_findings(self, findings, media, producer):
        """Accept every new finding of a request with its links and event, or change nothing."""
        ids = [finding["finding_id"] for finding in findings]
        added, mismatches = False, []
        with closing(connect(self.server.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for finding in findings:
                finding_id, content = finding["finding_id"], normalize(finding)
                stored = db.execute("SELECT content FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
                if stored:
                    conflict(stored[0] == content, "finding_conflict",
                             f"Finding {finding_id} was accepted with different content")
                    continue
                reviewed = check_verification(finding, producer, self.server.evidence,
                                              self.server.find_verifications(finding))
                received = now()
                db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (finding_id, content, finding["exercise_run_id"], finding["target_asset"],
                            json.dumps(reviewed), media, producer, received))
                db.execute("INSERT INTO finding_events (event_type, finding_id, created_at) "
                           "VALUES ('finding.accepted', ?, ?)", (finding_id, received))
                mismatches += resolve_links(db, finding, received)
                added = True
        for link in mismatches:
            self.log_error("Incident %s revision %s keeps finding %s pending: run or asset mismatch", *link)
        if added:
            return HTTPStatus.CREATED, {"record_ids": ids, "status": "accepted"}
        return HTTPStatus.OK, {"record_ids": ids, "status": "duplicate"}


class IncidentServer(ThreadingHTTPServer):
    def find_verifications(self, finding):
        """Return every verification record that names this finding or its verification ID."""
        check = finding["verified_poc"]["verification_id"]
        return [item for item in self.evidence.values() if item.get("kind") == "finding_verification"
                and (item.get("finding_id") == finding["finding_id"] or item.get("verification_id") == check)]

    def find_event_records(self, incident):
        """Return every record about the source event that this incident ID belongs to."""
        return [item for item in self.evidence.values() if item.get("producer") and item.get("event_id")
                and source_incident_id(item["producer"], item["event_id"]) == incident]

    def find_assessments(self, exercise_run_id, target_asset, action_id, action_type):
        """Return every impact assessment of one action, whether or not a record references it."""
        wanted = {"kind": "impact_assessment", "exercise_run_id": exercise_run_id, "target_asset": target_asset,
                  "action_id": action_id, "action_type": action_type}
        return [item for item in self.evidence.values() if all(item.get(key) == wanted[key] for key in wanted)]


def connect(database):
    # Autocommit mode leaves BEGIN to commit(). The context manager still commits or rolls back.
    db = sqlite3.connect(database, timeout=5, isolation_level=None)
    db.execute("PRAGMA foreign_keys = ON")
    return db


def make_server(port=8120, database=DATABASE, incident_token=None, finding_token=None, evidence=None,
                policy=POLICY):
    """Prepare the receiver. Without an evidence store, every claim that needs evidence is rejected.

    evidence maps a reference to its assessed record. Findings are accepted only
    with a finding_token, which identifies their separate producer.
    """
    if not incident_token:
        raise ValueError("Set a token for the incident producer")
    if finding_token == incident_token:
        raise ValueError("API-03 and API-04 need separate service identities")
    tokens = {"blue": incident_token, "findings": finding_token}
    validator, rules = make_validator(SCHEMA), read_policy(policy)
    finding_validators = FindingValidators()
    assets = {row["asset_id"]: row["criticality_tier"] for row in read_profiles()}
    with closing(connect(database)) as db:
        db.executescript(TABLES)
        # The first start of a database sets its identity. Later starts keep it.
        db.execute("INSERT OR IGNORE INTO receiver_identity VALUES (1, ?)", (str(uuid.uuid4()),))
    server = IncidentServer(("127.0.0.1", port), IncidentReports)
    server.producers = {name: hashlib.sha256(token.encode("utf-8")).digest()
                        for name, token in tokens.items() if token}
    server.validator, server.assets, server.database = validator, assets, database
    server.finding_validators, server.evidence, server.policy = finding_validators, evidence or {}, rules
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, help="JSON object of assessed evidence records by reference")
    parser.add_argument("--links", action="store_true", help="Print every finding link as JSON lines and exit")
    options = parser.parse_args()
    if options.links:
        for link in read_links() if DATABASE.exists() else ():
            print(json.dumps(link))
        parser.exit()
    store = json.loads(options.evidence.read_text(encoding="utf-8")) if options.evidence else None
    with make_server(incident_token=os.environ.get("PURPLELEDGER_INCIDENT_TOKEN"),
                     finding_token=os.environ.get("PURPLELEDGER_FINDING_TOKEN"), evidence=store) as server:
        server.serve_forever()
