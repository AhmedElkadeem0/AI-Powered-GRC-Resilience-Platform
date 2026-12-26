"""Findings from Red (API-03) and incidents from Blue (API-04).

The checks and the storage are the team's receiver, unchanged. This file connects them to our database and registry.
"""
import json
import os
from http import HTTPStatus

from . import assets, risks
from . import db as data
from .team import (FINDING_ROUTE, POLICY, ROUTES, SARIF, SCHEMA, FindingValidators, IncidentReports, IncidentServer, ROOT,
                   Rejection, check_record, make_validator, parse, read_findings, read_policy, require)

MOCK_EVIDENCE = ROOT / "data/mock/evidence.json"
SENDERS = {FINDING_ROUTE: "Red Team", "/api/v1/incidents": "Blue Team"}


def mode():
    value = os.getenv("GRC_MODE") or "standalone"
    if value not in ("standalone", "integrated"):
        raise RuntimeError("GRC_MODE must be standalone or integrated")
    return value


def evidence():
    """What a claim may rest on. Sample evidence is trusted only in standalone mode, so it can never vouch for real reports."""
    file = MOCK_EVIDENCE if mode() == "standalone" else os.getenv("GRC_EVIDENCE")
    if not file:
        return {}
    with open(file, encoding="utf-8") as f:
        return json.load(f)


class Receiver:
    commit, commit_findings = IncidentReports.commit, IncidentReports.commit_findings
    find_verifications, find_event_records, find_assessments = (
        IncidentServer.find_verifications, IncidentServer.find_event_records, IncidentServer.find_assessments)

    def __init__(self):
        self.server, self.database = self, data.path()      # the borrowed methods look for these on their server
        self.validator, self.finding_validators, self.policy = make_validator(SCHEMA), FindingValidators(), read_policy(POLICY)
        self.evidence = evidence()

    @property
    def assets(self):
        with data.reading() as db:
            return assets.tiers(db)

    def log_error(self, message, *values):      # a link mismatch; it is stored and shown with the incident
        pass

    def receive(self, route, media, body):
        """Check and store one message. Accepted and refused messages both reach the activity log; exact repeats do not."""
        producer, formats = ROUTES[route]
        finding = route == FINDING_ROUTE
        subject = "finding" if finding else "incident"
        try:
            require(media in formats, HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_media", f"Send {' or '.join(formats)}")
            record = parse(body)
            if finding:
                status, answer = self.commit_findings(read_findings(record, media, self.finding_validators, self.assets), media, producer)
            else:
                check_record(record, self.validator)
                status, answer = self.commit(record, producer)
        except Rejection as problem:
            with data.changing() as db:
                data.note(db, SENDERS[route], f"{subject} refused", subject, status=int(problem.status), error=problem.error, detail=problem.detail)
            raise
        if status == HTTPStatus.CREATED:
            more = {"format": "SARIF" if media == SARIF else "JSON"} if finding else {"revision": record["revision"]}
            with data.changing() as db:
                data.note(db, SENDERS[route], f"{subject} accepted", ", ".join(answer["record_ids"]), **more)
                risks.refresh(db, "Red proved an attack" if finding else f"Blue reported incident {record['incident_id'][-4:]}, version {record['revision']}")
        return int(status), answer


def findings(db, limit=200):
    links = {}
    for row in db.execute("SELECT DISTINCT finding_id, incident_id FROM incident_finding_links WHERE state = 'resolved'"):
        links.setdefault(row["finding_id"], []).append(row["incident_id"])
    return [{"finding": json.loads(row["content"]), "reviewed": json.loads(row["reviewed_classification"]), "received_at": row["received_at"],
             "format": "SARIF" if row["source_format"] == SARIF else "JSON", "incidents": links.get(row["finding_id"], [])}
            for row in db.execute("SELECT * FROM findings ORDER BY received_at DESC LIMIT ?", (limit,))]


def incidents(db, limit=200):
    """The latest revision of each incident, with the links it makes to findings."""
    rows = db.execute("SELECT * FROM incident_revisions AS r WHERE revision = (SELECT MAX(revision) FROM incident_revisions "
                      "WHERE incident_id = r.incident_id) ORDER BY received_at DESC LIMIT ?", (limit,)).fetchall()
    return [{"incident": json.loads(row["content"]), "received_at": row["received_at"],
             "links": [{"finding_id": link["finding_id"], "state": "mismatch" if link["mismatched_fields"] else link["state"]} for link in db.execute(
                 "SELECT finding_id, state, mismatched_fields FROM incident_finding_links LEFT JOIN finding_link_mismatches "
                 "USING (incident_id, revision, finding_id) WHERE incident_id = ? AND revision = ?", (row["incident_id"], row["revision"]))]}
            for row in rows]
