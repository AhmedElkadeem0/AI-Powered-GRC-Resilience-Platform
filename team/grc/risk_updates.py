"""Reassess mapped risks from accepted findings (M10-03) and incident revisions (M10-04)."""
import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from findings import digest
from incident_service import DATABASE, connect
from records import normalize, now, timestamp

ROOT = Path(__file__).resolve().parents[1]
REGISTER = ROOT / "grc/risk_register.sqlite3"
REGISTER_SQL = ROOT / "grc/risk_register.sql"
SYNTHETIC_SQL = ROOT / "grc/synthetic_grant_risk.sql"
POLICY = ROOT / "grc/scoring_policy.json"
MAPPINGS = ROOT / "grc/risk_mappings.json"
# Findings come first, so an incident is assessed after the findings it links to.
STREAMS = {
    "finding": "SELECT finding_id FROM finding_events WHERE event_id = ?",
    "incident": "SELECT incident_id || '/' || revision FROM incident_events WHERE event_id = ?",
}
# From least to most treated.
TREATMENTS = ("exposed", "contained", "remediated")
# No policy file can loosen these. Containing one grant does not repair the RISK-001 authorization flaw.
FIXED_RULES = {"RISK-001": {"credit": ["remediated"], "retest": "cross_tenant_read"}}
MAPPING_FIELDS = {"finding_id", "risk_id", "control_id", "status", "approval_ref", "rationale",
                  "containment_actions", "remediation"}
REMEDIATION_FIELDS = {"repair": {"ref", "performed_by", "observed_at"},
                      "retest": {"ref", "performed_by", "observed_at", "check"}}
SCORES = ("impact_level", "inherent_likelihood", "inherent_score", "residual_likelihood", "residual_score")
POLICY_FIELDS = ("policy_id", "policy_version", "policy_status", "policy_sha256")

# These tables sit beside the baseline register, which this module only reads.
# The newest risk_audit row of a risk holds its current evidence, whether or not the scores changed.
TABLES = f"""
CREATE TABLE IF NOT EXISTS risk_source (
    only_row INTEGER PRIMARY KEY CHECK (only_row = 1),
    database_id TEXT NOT NULL,
    bound_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_events (
    stream TEXT NOT NULL CHECK (stream IN ('finding', 'incident')),
    event_id INTEGER NOT NULL,
    subject TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN
        ('assessed', 'evidence_only', 'no_change', 'superseded', 'pending_review')),
    reason TEXT NOT NULL,
    first_processed_at TEXT NOT NULL,
    processed_at TEXT NOT NULL,
    PRIMARY KEY (stream, event_id)
);
CREATE TABLE IF NOT EXISTS risk_assessments (
    assessment_id INTEGER PRIMARY KEY,
    risk_id TEXT NOT NULL REFERENCES risks (risk_id),
    {" INTEGER NOT NULL, ".join(SCORES)} INTEGER NOT NULL,
    {" TEXT NOT NULL, ".join(POLICY_FIELDS)} TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS risk_audit (
    audit_id INTEGER PRIMARY KEY,
    assessment_id INTEGER NOT NULL REFERENCES risk_assessments (assessment_id),
    risk_id TEXT NOT NULL REFERENCES risks (risk_id),
    change TEXT NOT NULL CHECK (change IN ('assessed', 'evidence_only')),
    before TEXT,
    after TEXT NOT NULL,
    evidence TEXT NOT NULL,
    stream TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (stream, event_id, risk_id),
    FOREIGN KEY (stream, event_id) REFERENCES risk_events (stream, event_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_audit_per_assessment ON risk_audit (assessment_id) WHERE change = 'assessed';
""" + "".join(
    f"CREATE TRIGGER IF NOT EXISTS {table}_{action.lower()} BEFORE {action} ON {table} "
    f"BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;\n"
    for table in ("risk_assessments", "risk_audit") for action in ("UPDATE", "DELETE"))


def read_scoring_policy(path=POLICY):
    """Return the selected policy, or None when there is none and scores must stay pending."""
    if not path.exists():
        return None
    policy = json.loads(path.read_text(encoding="utf-8"))
    if policy["status"] not in ("synthetic_test", "approved"):
        raise ValueError("A scoring policy is either synthetic_test or approved")
    levels = [policy["likelihood"][name] for name in TREATMENTS]
    if any(type(level) is not int or level < 1 for level in (*levels, *policy["impact"].values())):
        raise ValueError("Policy levels must be positive integers")
    if levels != sorted(levels, reverse=True):
        raise ValueError("Treatment cannot raise likelihood")
    if any(set(rule) != {"credit", "retest"} or not set(rule["credit"]) <= {"contained", "remediated"}
           for rule in policy["risks"].values()):
        raise ValueError("A risk rule needs credit and retest")
    if any(policy["risks"].get(risk, rule) != rule for risk, rule in FIXED_RULES.items()):
        raise ValueError("RISK-001 needs a repair and an independent cross-tenant retest")
    return policy


def read_mappings(path=MAPPINGS):
    """Return the reviewed mappings by finding ID."""
    rows = json.loads(path.read_text(encoding="utf-8"))["mappings"]
    if any(set(row) != MAPPING_FIELDS for row in rows):
        raise ValueError(f"A mapping needs exactly {', '.join(sorted(MAPPING_FIELDS))}")
    if any(row["status"] == "approved" and not row["approval_ref"] for row in rows):
        raise ValueError("An approved mapping needs an approval_ref")
    for review in (row["remediation"] for row in rows if row["remediation"]):
        if {name: set(part) for name, part in review.items()} != REMEDIATION_FIELDS:
            raise ValueError("A remediation review needs a complete repair and retest")
    mappings = {row["finding_id"]: row for row in rows}
    if len(mappings) != len(rows):
        raise ValueError("Map each finding_id once")
    return mappings


def create_disposable(register):
    """Build a new register with the baseline and the synthetic grant risk."""
    with open(register, "x"):
        pass
    with closing(connect(register)) as db:
        for script in (REGISTER_SQL, SYNTHETIC_SQL):
            db.executescript(script.read_text(encoding="utf-8"))


def prepare(register=REGISTER):
    """Add the assessment tables to an existing register."""
    if not Path(register).exists():
        raise FileNotFoundError(f"Create {register} from grc/risk_register.sql first")
    with closing(connect(register)) as db:
        db.executescript(TABLES)


def read_receiver(database):
    """Open one consistent, read-only view of the accepted findings and incidents."""
    source = sqlite3.connect(f"{Path(database).resolve().as_uri()}?mode=ro", uri=True, timeout=5,
                             isolation_level=None)
    source.execute("BEGIN")
    return source


def check_source(db, source):
    """Return the receiver's identity. Refuse any receiver but the one the register is bound to."""
    table = source.execute("SELECT 1 FROM sqlite_master WHERE name = 'receiver_identity'").fetchone()
    row = table and source.execute("SELECT database_id FROM receiver_identity").fetchone()
    if not row:
        raise ValueError("The receiver database has no identity. Start the receiver once to set it")
    database_id, = row
    bound = db.execute("SELECT database_id FROM risk_source").fetchone()
    if bound and bound[0] != database_id:
        raise ValueError("The register is bound to another receiver database")
    return database_id


def check_policy(db, policy):
    """Keep synthetic scores out of a working register."""
    if policy and policy["status"] == "synthetic_test" and not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'disposable_register'").fetchone():
        raise ValueError("Synthetic scoring needs a disposable register")


def retested(mapping, rule, refs):
    """Check a reviewed repair and a later retest by someone else, both cited by the accepted revision."""
    review = mapping["remediation"]
    if not review:
        return False
    repair, retest = review["repair"], review["retest"]
    return ({repair["ref"], retest["ref"]} <= set(refs) and repair["ref"] != retest["ref"]
            and retest["check"] == rule["retest"]
            and bool(repair["performed_by"] and retest["performed_by"])
            and repair["performed_by"] != retest["performed_by"]
            and timestamp(retest["observed_at"]) > timestamp(repair["observed_at"]))


class Reassessment:
    """The state that one event is processed against. The caller holds the register's write lock."""

    def __init__(self, db, source, mappings, policy):
        self.db, self.source, self.mappings, self.policy = db, source, mappings, policy

    def obstacle(self, finding_id):
        """Return why a finding cannot support a score, or None."""
        mapping = self.mappings.get(finding_id)
        if not mapping:
            return "unmapped_finding"
        if mapping["status"] != "approved":
            return "mapping_not_approved"
        risk = self.db.execute("SELECT asset_id FROM risks JOIN risk_controls USING (risk_id) "
                               "WHERE risk_id = ? AND control_id = ?",
                               (mapping["risk_id"], mapping["control_id"])).fetchone()
        if not risk:
            return "unknown_risk_or_control"
        if risk != self.source.execute("SELECT target_asset FROM findings WHERE finding_id = ?",
                                       (finding_id,)).fetchone():
            return "asset_mismatch"
        if not self.policy or mapping["risk_id"] not in self.policy["risks"]:
            return "no_applicable_policy"
        return None

    def assessed(self, finding_id):
        """Only a finding whose own event was processed counts, so M10-03 always sets inherent risk."""
        return self.db.execute("SELECT 1 FROM risk_events WHERE stream = 'finding' AND subject = ? "
                               "AND outcome != 'pending_review'", (finding_id,)).fetchone()

    def scope(self, stream, subject):
        """Return the risks that an event can affect, and why it affects none."""
        if stream == "finding":
            reason = self.obstacle(subject)
            return ([] if reason else [self.mappings[subject]["risk_id"]]), reason
        incident, _, revision = subject.rpartition("/")
        # Only the latest accepted revision drives a score. Its own event does the work.
        newest, = self.source.execute("SELECT MAX(revision) FROM incident_revisions WHERE incident_id = ?",
                                      (incident,)).fetchone()
        if int(revision) < newest:
            return [], "superseded"
        # A link from an earlier revision counts too, because a later one can drop the link and its credit.
        linked = self.source.execute("SELECT DISTINCT finding_id FROM incident_finding_links "
                                     "WHERE incident_id = ? AND state = 'resolved'", (incident,))
        risks = {self.mappings[finding]["risk_id"] for finding, in linked
                 if not self.obstacle(finding) and self.assessed(finding)}
        if risks:
            return sorted(risks), None
        links = self.source.execute(
            "SELECT finding_id, state, mismatched_fields FROM incident_finding_links "
            "LEFT JOIN finding_link_mismatches USING (incident_id, revision, finding_id) "
            "WHERE incident_id = ? AND revision = ?", (incident, int(revision))).fetchall()
        reasons = {"link_mismatch" if fields else "link_pending" if state == "pending"
                   else self.obstacle(finding) or "finding_not_processed" for finding, state, fields in links}
        return [], ", ".join(sorted(reasons)) or "no_linked_finding"

    def treatments(self, finding_id):
        """Judge the latest accepted revision of every incident that links to the finding."""
        mapping = self.mappings[finding_id]
        rule = self.policy["risks"][mapping["risk_id"]]
        rows = self.source.execute(
            "SELECT content FROM incident_revisions AS latest "
            "JOIN incident_finding_links USING (incident_id, revision) "
            "WHERE finding_id = ? AND state = 'resolved' AND revision = "
            "(SELECT MAX(revision) FROM incident_revisions WHERE incident_id = latest.incident_id) "
            "ORDER BY incident_id", (finding_id,))
        found = []
        for content, in rows:
            record = json.loads(content)
            action, observed = record["containment_action"], record["residual_status"]
            repairs, effects = record["remediation_evidence_refs"], (action or {}).get("effect_evidence_refs", [])
            # The receiver verified the evidence. A later observed or unknown exposure still cancels the credit.
            if (observed == "remediation_observed" and "remediated" in rule["credit"]
                    and retested(mapping, rule, repairs)):
                state = "remediated"
            elif (observed in ("containment_observed", "remediation_observed")
                  and record["containment_status"] == "contained" and "contained" in rule["credit"]
                  and action["action_type"] in mapping["containment_actions"]):
                state = "contained"
            else:
                state = "exposed"
            found.append({"incident_id": record["incident_id"], "revision": record["revision"],
                          "containment_status": record["containment_status"], "residual_status": observed,
                          "treatment": state, "containment_evidence_refs": effects,
                          "remediation_evidence_refs": repairs})
        return found

    def assess(self, risk_id, current):
        """Compute a risk from all its eligible evidence. Nothing is added to an earlier score."""
        levels, evidence = self.policy["likelihood"], []
        for finding_id, mapping in sorted(self.mappings.items()):
            if mapping["risk_id"] != risk_id or self.obstacle(finding_id):
                continue
            if finding_id != current and not self.assessed(finding_id):
                continue
            poc = json.loads(self.source.execute("SELECT content FROM findings WHERE finding_id = ?",
                                                 (finding_id,)).fetchone()[0])["verified_poc"]
            incidents = self.treatments(finding_id)
            evidence.append({
                "finding_id": finding_id, "control_id": mapping["control_id"],
                "mapping_approval": mapping["approval_ref"], "verification_id": poc["verification_id"],
                "evidence_refs": poc["evidence_refs"], "incidents": incidents,
                # The least treated incident decides, and a finding without one is untreated.
                "treatment": min((item["treatment"] for item in incidents), key=TREATMENTS.index,
                                 default="exposed")})
        impact, = self.db.execute("SELECT baseline_impact FROM risks WHERE risk_id = ?", (risk_id,)).fetchone()
        level, inherent = self.policy["impact"][impact], levels["exposed"]
        residual = max(levels[item["treatment"]] for item in evidence)
        scores = dict(zip(SCORES, (level, inherent, level * inherent, residual, level * residual)))
        policy = dict(zip(POLICY_FIELDS, (*(self.policy[key] for key in ("policy_id", "version", "status")),
                                          digest(self.policy))))
        return scores | policy, evidence


def latest(db, risk_id):
    """Return the ID and compared values of the current assessment, or None while scores are pending."""
    fields = (*SCORES, *POLICY_FIELDS)
    row = db.execute(f"SELECT assessment_id, {', '.join(fields)} FROM risk_assessments WHERE risk_id = ? "
                     "ORDER BY assessment_id DESC LIMIT 1", (risk_id,)).fetchone()
    return (row[0], dict(zip(fields, row[1:]))) if row else (None, None)


def current_evidence(db, risk_id):
    row = db.execute("SELECT evidence FROM risk_audit WHERE risk_id = ? ORDER BY audit_id DESC LIMIT 1",
                     (risk_id,)).fetchone()
    return json.loads(row[0]) if row else None


def process_event(stream, event_id, register=REGISTER, receiver=DATABASE, mappings=None, policy=None):
    """Process one outbox event in one register transaction, or change nothing.

    The event's marker, any assessment and its audit record commit together in the register.
    The receiver is only read, so a crash before that commit leaves the event unprocessed.
    """
    with closing(connect(register)) as db, db:
        # Take the write lock before reading the receiver. A later writer then never sees older evidence.
        db.execute("BEGIN IMMEDIATE")
        check_policy(db, policy)
        with closing(read_receiver(receiver)) as source:
            database_id = check_source(db, source)
            found = source.execute(STREAMS[stream], (event_id,)).fetchone()
            if not found:
                raise LookupError(f"The receiver has no {stream} event {event_id}")
            subject, = found
            earlier = db.execute("SELECT subject, outcome, reason FROM risk_events WHERE stream = ? AND event_id = ?",
                                 (stream, event_id)).fetchone()
            if earlier and earlier[0] != subject:
                raise ValueError(f"{stream} event {event_id} was processed for other evidence. "
                                 "The receiver database was changed")
            if earlier and earlier[1] != "pending_review":
                return "duplicate"
            work = Reassessment(db, source, mappings or {}, policy)
            risks, reason = work.scope(stream, subject)
            if earlier and earlier[2] == reason:
                return "duplicate"
            results = [(risk, *work.assess(risk, subject)) for risk in risks]
        time = now()
        changes = []
        for risk, after, evidence in results:
            assessment, before = latest(db, risk)
            if before != after:
                changes.append(("assessed", risk, None, before, after, evidence))
            elif current_evidence(db, risk) != evidence:
                changes.append(("evidence_only", risk, assessment, before, after, evidence))
        kinds = {change[0] for change in changes}
        outcome = ("assessed" if "assessed" in kinds else "evidence_only" if kinds else "no_change" if risks
                   else "superseded" if reason == "superseded" else "pending_review")
        db.execute("INSERT OR IGNORE INTO risk_source VALUES (1, ?, ?)", (database_id, time))
        db.execute("INSERT INTO risk_events VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
                   "outcome = excluded.outcome, reason = excluded.reason, processed_at = excluded.processed_at",
                   (stream, event_id, subject, outcome, reason or "", time, time))
        for kind, risk, assessment, before, after, evidence in changes:
            if kind == "assessed":
                values = {"risk_id": risk, **after, "created_at": time}
                assessment = db.execute(f"INSERT INTO risk_assessments ({', '.join(values)}) "
                                        f"VALUES ({', '.join('?' * len(values))})", tuple(values.values())).lastrowid
            db.execute("INSERT INTO risk_audit (assessment_id, risk_id, change, before, after, evidence, stream, "
                       "event_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (assessment, risk, kind, before and normalize(before), normalize(after), normalize(evidence),
                        stream, event_id, time))
    return outcome


def process_all(register=REGISTER, receiver=DATABASE, mappings=None, policy=None):
    """Process every new event and check the pending reviews again. Return what was recorded."""
    with closing(connect(register)) as db, closing(read_receiver(receiver)) as source:
        # Event IDs from another database would look settled, so check the source before using them.
        check_source(db, source)
        check_policy(db, policy)
        settled = set(db.execute("SELECT stream, event_id FROM risk_events WHERE outcome != 'pending_review'"))
        waiting = [(stream, event_id) for stream in STREAMS
                   for event_id, in source.execute(f"SELECT event_id FROM {stream}_events ORDER BY event_id")
                   if (stream, event_id) not in settled]
    outcomes = {event: process_event(*event, register, receiver, mappings, policy) for event in waiting}
    return {event: outcome for event, outcome in outcomes.items() if outcome != "duplicate"}


def report(register=REGISTER):
    """Return the current assessment of every risk and the events that wait for review."""
    with closing(connect(register)) as db:
        risks = [{"risk_id": risk, "register_status": status, "assessment": latest(db, risk)[1] or "pending",
                  "evidence": current_evidence(db, risk)}
                 for risk, status in db.execute("SELECT risk_id, register_status FROM risks ORDER BY risk_id")]
        reviews = [dict(zip(("stream", "event_id", "subject", "reason"), row)) for row in db.execute(
            "SELECT stream, event_id, subject, reason FROM risk_events WHERE outcome = 'pending_review' "
            "ORDER BY stream, event_id")]
    return {"risks": risks, "pending_review": reviews}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--register", type=Path, default=REGISTER, help="Register built from risk_register.sql")
    parser.add_argument("--receiver", type=Path, default=DATABASE, help="Database of the API-03 and API-04 receiver")
    parser.add_argument("--create-disposable", action="store_true",
                        help="Build a new disposable register at --register and exit")
    parser.add_argument("--synthetic-scoring", action="store_true",
                        help="Score with the synthetic test policy. Needs a disposable register")
    options = parser.parse_args()
    if options.create_disposable:
        create_disposable(options.register)
        parser.exit()
    selected = read_scoring_policy() if options.synthetic_scoring else None
    prepare(options.register)
    for (name, number), result in process_all(options.register, options.receiver, read_mappings(), selected).items():
        print(f"{name} event {number}: {result}")
    print(json.dumps(report(options.register), indent=2))
