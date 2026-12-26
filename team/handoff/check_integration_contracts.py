"""Validate the design fixtures. This does not call live ingestion endpoints."""
import argparse
import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, validators
from openapi_schema_validator import OAS30Validator
from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parents[1]
# Stand-in for the evidence store. A receiver must resolve and assess real references.
FIXTURE_EVIDENCE = {
    "evidence:fixture-grant-a-denied": "revoke_grant effect",
    "evidence:fixture-merchant-b-own-report": "revoke_grant legitimate access",
    "evidence:fixture-health": "revoke_grant service health",
    "evidence:fixture-source-blocked": "block_ip effect",
    "evidence:fixture-gateway-health": "block_ip service health",
    "evidence:fixture-retest": "remediation",
}


def read(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def timestamp(value):
    return datetime.fromisoformat(value) if value else None


def require_evidence(refs, kind):
    require(refs and all(FIXTURE_EVIDENCE.get(ref) == kind for ref in refs),
            f"Missing or unsuitable {kind} evidence")


def rejects(function, *values):
    try:
        function(*values)
    except AssertionError:
        return True
    return False


def validate_fixture_incident(row):
    timeline = row["timeline"]
    start, detect, contain, repair = (
        timestamp(timeline[key])
        for key in ("started_at", "detected_at", "contained_at", "remediated_at")
    )
    known = [value for value in (start, detect, contain, repair) if value is not None]
    require(known == sorted(known), "Out-of-order incident timestamps")
    for key, first, last in (
        ("mttd_sec", start, detect),
        ("mttc_sec", detect, contain),
        ("mttr_sec", detect, repair),
    ):
        expected = (last - first).total_seconds() if first and last else None
        require(row[key] == expected, f"Inconsistent {key}")
    status = row["containment_status"]
    require(contain or status != "contained", "Contained incident is missing its time")
    require(not contain or status in ("contained", "rolled_back"),
            f"Containment time on a {status} incident")
    require(status == "contained" or row["residual_status"] != "containment_observed",
            f"Current containment claimed on a {status} incident")
    if contain:
        action = row["containment_action"]
        require(action, "Containment time is missing its action")
        kind = action["action_type"]
        checks = action["post_action_checks"]
        require_evidence(action["effect_evidence_refs"], f"{kind} effect")
        require_evidence(checks["service_health_refs"], f"{kind} service health")
        if kind == "revoke_grant" or checks["legitimate_access_refs"]:
            require_evidence(checks["legitimate_access_refs"], f"{kind} legitimate access")
    if repair or row["residual_status"] == "remediation_observed":
        require(repair, "Remediation claim is missing its time")
        require_evidence(row["remediation_evidence_refs"], "remediation")


def validate_fixture_revision(before, after):
    for key in ("incident_id", "exercise_run_id", "target_asset", "alert_id"):
        require(before[key] == after[key], f"Changed {key} across revisions")
    require(after["revision"] == before["revision"] + 1, "Invalid fixture revisions")
    require(before["timeline"]["detected_at"] == after["timeline"]["detected_at"],
            "Changed detected_at across revisions")
    if after["containment_status"] == "rolled_back":
        # Stand-in for the receiver's lookup of the earlier accepted revision.
        require(before["timeline"]["contained_at"] == after["timeline"]["contained_at"],
                "Rollback changes the earlier containment time")
        if after["timeline"]["contained_at"]:
            require(before["containment_action"] == after["containment_action"],
                    "Rollback changes the earlier containment action or evidence")


def check_incident_regressions(before, after, schema_accepts):
    # Each case lists whether the schemas alone can reject it.
    cases = []

    def case(name, schema_rejects, base=after):
        row = deepcopy(base)
        cases.append((name, row, schema_rejects))
        return row

    row = case("health-only containment", True)
    row["containment_action"]["effect_evidence_refs"] = []
    row["containment_action"]["post_action_checks"]["legitimate_access_refs"] = []
    row = case("health reference offered as revocation evidence", False)
    row["containment_action"]["effect_evidence_refs"] = ["evidence:fixture-health"]
    row = case("containment without a merchant B check", True)
    row["containment_action"]["post_action_checks"]["legitimate_access_refs"] = []
    row = case("containment without a payment health check", True)
    row["containment_action"]["post_action_checks"]["service_health_refs"] = []

    blocked = deepcopy(after)
    blocked["containment_action"].update(
        action_type="block_ip",
        intent="Block synthetic source address",
        effect_evidence_refs=["evidence:fixture-source-blocked"],
        post_action_checks={"legitimate_access_refs": [],
                            "service_health_refs": ["evidence:fixture-gateway-health"]},
    )
    row = case("IP block without evidence of its effect", True)
    row["containment_action"] = deepcopy(blocked["containment_action"])
    row["containment_action"]["effect_evidence_refs"] = []
    row = case("IP block supported by grant evidence", False)
    row["containment_action"] = deepcopy(blocked["containment_action"])
    row["containment_action"]["effect_evidence_refs"] = ["evidence:fixture-grant-a-denied"]
    row = case("IP block with another service's health check", False)
    row["containment_action"] = deepcopy(blocked["containment_action"])
    row["containment_action"]["post_action_checks"]["service_health_refs"] = ["evidence:fixture-health"]

    # The evidence stays on the action so that only the inconsistent claim can fail.
    unconfirmed = deepcopy(after)
    unconfirmed["timeline"]["contained_at"] = unconfirmed["mttc_sec"] = None
    unconfirmed["residual_status"] = "unknown"
    pending = []
    for status in ("not_started", "pending_approval", "in_progress", "failed"):
        base = deepcopy(unconfirmed)
        base["containment_status"] = status
        if status == "not_started":
            base["containment_action"] = None
        pending.append(base)
        row = case(f"{status} with contained_at", True, base)
        row["timeline"]["contained_at"] = "2026-12-23T12:05:00Z"
        row = case(f"{status} with MTTC", True, base)
        row["mttc_sec"] = 180
        row = case(f"{status} with containment_observed", True, base)
        row["residual_status"] = "containment_observed"
        row = case(f"{status} with a complete containment claim", True)
        row["containment_status"] = status

    row = case("contained without a time", True)
    row["timeline"]["contained_at"] = row["mttc_sec"] = None
    row = case("contained without MTTC", True)
    row["mttc_sec"] = None
    row = case("contained without an action", True)
    row["containment_action"] = None

    rolled_back = deepcopy(after)
    rolled_back.update(revision=3, containment_status="rolled_back",
                       residual_status="unknown")
    row = case("rollback that claims current containment", True, rolled_back)
    row["residual_status"] = "containment_observed"
    row = case("rollback history without an action", True, rolled_back)
    row["containment_action"] = None
    row = case("rollback history without evidence of effect", True, rolled_back)
    row["containment_action"]["effect_evidence_refs"] = []
    row = case("rollback history without a merchant B check", True, rolled_back)
    row["containment_action"]["post_action_checks"]["legitimate_access_refs"] = []
    row = case("rollback history without a health check", True, rolled_back)
    row["containment_action"]["post_action_checks"]["service_health_refs"] = []
    row = case("rollback with MTTC but no containment time", True, rolled_back)
    row["timeline"]["contained_at"] = None

    row = case("remediation without evidence", True)
    row["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
    row["mttr_sec"] = 480
    row = case("remediation status without a time", True)
    row["residual_status"] = "remediation_observed"
    row["remediation_evidence_refs"] = ["evidence:fixture-retest"]
    row = case("containment evidence offered as remediation evidence", False)
    row["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
    row["mttr_sec"] = 480
    row["remediation_evidence_refs"] = ["evidence:fixture-grant-a-denied"]

    case("MTTD that disagrees with the timestamps", False)["mttd_sec"] = 61
    case("MTTD without a start", True)["timeline"]["started_at"] = None
    case("null MTTD with a known start", True)["mttd_sec"] = None

    for name, row, schema_rejects in cases:
        require(rejects(validate_fixture_incident, row), f"Fixture check accepted {name}")
        for accepts in schema_accepts:
            require(accepts(row) != schema_rejects, f"Unexpected schema result for {name}")

    old = deepcopy(after)
    action = old["containment_action"]
    del action["action_type"], action["effect_evidence_refs"], action["post_action_checks"]
    action["outcome_evidence_refs"] = ["evidence:fixture-health"]
    require(not any(accepts(old) for accepts in schema_accepts),
            "Accepted the superseded containment evidence shape")

    # Positive controls keep the new rules from rejecting valid records.
    earlier = deepcopy(after)
    earlier["timeline"]["started_at"] = "2026-12-23T12:00:30Z"
    earlier["mttd_sec"] = 90
    unknown = deepcopy(after)
    unknown["timeline"]["started_at"] = unknown["mttd_sec"] = None
    repaired = deepcopy(after)
    repaired["timeline"]["remediated_at"] = "2026-12-23T12:10:00Z"
    repaired["mttr_sec"] = 480
    repaired["remediation_evidence_refs"] = ["evidence:fixture-retest"]
    repaired["residual_status"] = "remediation_observed"
    valid = [(before, row) for row in (blocked, earlier, unknown, repaired, *pending)]
    for previous, row in (*valid, (after, rolled_back)):
        validate_fixture_incident(row)
        validate_fixture_revision(previous, row)
        require(all(accepts(row) for accepts in schema_accepts), "Rejected a valid incident")

    moved = deepcopy(after)
    moved["timeline"]["detected_at"] = "2026-12-23T12:03:00Z"
    moved["mttd_sec"] = moved["mttc_sec"] = 120
    validate_fixture_incident(moved)
    require(rejects(validate_fixture_revision, before, moved), "Accepted a moved detected_at")

    # The schemas see one revision at a time, so only a history check can reject these.
    unproven = deepcopy(rolled_back)
    unproven["revision"] = 2
    require(rejects(validate_fixture_revision, before, unproven),
            "Accepted a rollback of a containment that was never confirmed")
    changed = deepcopy(rolled_back)
    changed["timeline"]["contained_at"] = "2026-12-23T12:04:00Z"
    changed["mttc_sec"] = 120
    validate_fixture_incident(changed)
    require(rejects(validate_fixture_revision, after, changed),
            "Accepted a rollback that changes the containment time")
    swapped = deepcopy(rolled_back)
    swapped["containment_action"]["action_id"] = "42000000-0000-4000-8000-000000000007"
    require(rejects(validate_fixture_revision, after, swapped),
            "Accepted a rollback that changes the containment action")


def check(sarif_schema=None):
    finding = read("shared/fixtures/finding.json")
    sarif = read("shared/fixtures/findings.sarif.json")
    before = read("shared/fixtures/incident-r1.json")
    after = read("shared/fixtures/incident-r2.json")
    api = read("shared/contracts/integration.openapi.json")
    validate(api)

    for name, component, examples in (
        ("finding", "Finding", [finding]),
        ("incident", "Incident", [before, after]),
    ):
        schema = read(f"shared/schemas/{name}.v1.json")
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        openapi_validator = OAS30Validator(api["components"]["schemas"][component])
        for fixture in examples:
            validator.validate(fixture)
            openapi_validator.validate(fixture)
        bad = deepcopy(examples[0])
        if name == "finding":
            bad["exploit_status"] = "unverified"
        else:
            bad["timeline"]["detected_at"] = "2026-12-23T12:02:00+02:00"
        require(not validator.is_valid(bad), f"Unexpectedly accepted invalid {name}")
        if name == "incident":
            check_incident_regressions(before, after,
                                       (validator.is_valid, openapi_validator.is_valid))

    if sarif_schema:
        schema = read(sarif_schema)
        validators.validator_for(schema)(schema).validate(sarif)
    embedded = sarif["runs"][0]["results"][0]["properties"]["purpleledgerFinding"]
    require(finding == embedded, "JSON and SARIF identity or content differs")
    assets = {item["asset_id"] for item in read("handoff/asset-profiles.example.json")}
    require(finding["target_asset"] in assets, "Unknown finding asset")
    steps = finding["chain_steps"]
    require(all(step["asset_id"] in assets for step in steps), "Unknown step asset")
    require([step["step"] for step in steps] == list(range(1, len(steps) + 1)),
            "Nonconsecutive chain steps")
    times = [timestamp(step["observed_at"]) for step in steps]
    require(times == sorted(times) and times[-1] <= timestamp(finding["verified_poc"]["verified_at"]),
            "Invalid verification sequence")
    for row in (before, after):
        validate_fixture_incident(row)
        for key in ("target_asset", "exercise_run_id"):
            require(row[key] == finding[key], f"Mismatched {key}")
    validate_fixture_revision(before, after)
    require(after["timeline"]["remediated_at"] is None and after["mttr_sec"] is None and
            not after["remediation_evidence_refs"], "Containment-only fixture claims remediation")
    require(not before["finding_ids"] and after["finding_ids"] == [finding["finding_id"]],
            "Late finding fixture did not preserve its link")
    print("PASS: OpenAPI 3.0, JSON Schemas, fixture parity, chain order, joins and KPI arithmetic")
    print("PASS: incident evidence and MTTD regression checks")
    if sarif_schema:
        print("PASS: SARIF sample against supplied OASIS SARIF schema")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sarif-schema", type=Path, help="Local copy of OASIS SARIF 2.1.0 schema")
    check(**vars(parser.parse_args()))
