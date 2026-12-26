"""Read API-03 findings from canonical JSON or SARIF 2.1.0 and check their evidence."""
import hashlib
from pathlib import Path

from records import check_schema, invalid, make_validator, normalize, timestamp

SCHEMAS = Path(__file__).resolve().parents[1] / "shared/schemas"
SARIF = "application/sarif+json"
# Kinds that can support a chain step. An incident start is also an observation of activity.
STEP_KINDS = ("observation", "incident_start")
# The producer's own judgment. It is outside the reviewed claim unless the verifier lists it.
CLASSIFICATION = ("cwe_id", "stride_category", "mitre_technique_id", "cvss_vector")

# Metric values from the FIRST specifications. The base metrics come first.
CVSS_3_BASE = {"AV": "N A L P", "AC": "L H", "PR": "N L H", "UI": "N R", "S": "U C", "C": "N L H", "I": "N L H",
               "A": "N L H"}
CVSS_3 = CVSS_3_BASE | {
    "E": "X U P F H", "RL": "X O T W U", "RC": "X U R C", "CR": "X L M H", "IR": "X L M H", "AR": "X L M H",
    **{f"M{name}": f"X {values}" for name, values in CVSS_3_BASE.items()}}
CVSS_4_BASE = {"AV": "N A L P", "AC": "L H", "AT": "N P", "PR": "N L H", "UI": "N P A", "VC": "H L N", "VI": "H L N",
               "VA": "H L N", "SC": "H L N", "SI": "H L N", "SA": "H L N"}
CVSS_4 = CVSS_4_BASE | {
    "E": "X A P U", "CR": "X H M L", "IR": "X H M L", "AR": "X H M L",
    **{f"M{name}": f"X {values}" for name, values in CVSS_4_BASE.items()},
    "MSI": "X S H L N", "MSA": "X S H L N", "S": "X N P", "AU": "X N Y", "R": "X A U I", "V": "X D C",
    "RE": "X L M H", "U": "X Clear Green Amber Red"}


class FindingValidators:
    def __init__(self):
        self.finding = make_validator(SCHEMAS / "finding.v1.json")
        self.sarif = make_validator(SCHEMAS / "sarif-schema-2.1.0.json")


def check_cvss(vector):
    """Parse a CVSS 3.0, 3.1 or 4.0 vector. Version 4.0 also fixes the metric order."""
    version, *parts = vector.split("/")
    base, metrics = (CVSS_4_BASE, CVSS_4) if version == "CVSS:4.0" else (CVSS_3_BASE, CVSS_3)
    pairs = [part.partition(":")[::2] for part in parts]
    names = [name for name, _ in pairs]
    invalid(len(set(names)) == len(names) and set(base) <= set(names)
            and all(name in metrics and value in metrics[name].split() for name, value in pairs),
            "invalid_cvss", "cvss_vector needs every base metric once, with values the version defines")
    if version == "CVSS:4.0":
        invalid(names == [name for name in metrics if name in names], "invalid_cvss",
                "CVSS 4.0 metrics must follow the specified order")


def read_findings(document, media, validators, assets):
    """Return the canonical findings of one request after checking all that needs no stored state."""
    findings = read_sarif(document, validators.sarif) if media == SARIF else [document]
    for finding in findings:
        check_finding(finding, validators.finding, assets)
    ids = [finding["finding_id"] for finding in findings]
    invalid(len(set(ids)) == len(ids), "repeated_finding", "A batch can carry each finding_id once")
    return findings


def read_sarif(document, validator):
    """Check the whole envelope. Locations and external files in it are never opened."""
    check_schema(document, validator, "invalid_sarif")
    # Results outside runs would otherwise be dropped without a canonical finding.
    invalid(not any(item.get("results") for item in document.get("inlineExternalProperties", []))
            and not any(run.get("externalPropertyFileReferences", {}).get("results") for run in document["runs"]),
            "invalid_sarif", "Send every result inside its run")
    invalid(document["runs"] and all(run.get("results") for run in document["runs"]), "invalid_sarif",
            "Every run needs at least one result")
    results = [result for run in document["runs"] for result in run["results"]]
    invalid(all("purpleledgerFinding" in result.get("properties", {}) for result in results), "invalid_sarif",
            "Every result needs properties.purpleledgerFinding")
    return [result["properties"]["purpleledgerFinding"] for result in results]


def check_finding(finding, validator, assets):
    check_schema(finding, validator)
    check_cvss(finding["cvss_vector"])
    steps = finding["chain_steps"]
    invalid({finding["target_asset"], *(step["asset_id"] for step in steps)} <= set(assets), "unknown_asset",
            "Every asset must be in the published inventory")
    invalid([step["step"] for step in steps] == list(range(1, len(steps) + 1)), "invalid_chain",
            "Steps must begin at 1 and follow the array order")
    times = [timestamp(step["observed_at"]) for step in steps]
    invalid(times == sorted(times) and times[-1] <= timestamp(finding["verified_poc"]["verified_at"]),
            "invalid_chain", "Steps must be in time order and end by verified_at")


def digest(value):
    return hashlib.sha256(normalize(value).encode("utf-8")).hexdigest()


def claim_digest(finding):
    """Identify what a verifier reviewed: the whole finding, in order, without its classification."""
    return digest({key: value for key, value in finding.items() if key not in CLASSIFICATION})


def evidence_digest(finding, evidence):
    """Identify the evidence records behind a claim, so none can be replaced under the same reference."""
    holders = [finding["verified_poc"], *finding["chain_steps"]]
    return digest({ref: evidence.get(ref) for holder in holders for ref in holder["evidence_refs"]})


def check_verification(finding, producer, evidence, verifications):
    """Require suitable evidence and an independent review of this exact claim.

    Return the classification fields that the verifier reviewed.
    """
    poc = finding["verified_poc"]
    verified_at = timestamp(poc["verified_at"])
    bound = ("finding_id", "exercise_run_id", "target_asset")

    def assess(refs, kinds, suits, **expected):
        for ref in refs:
            item = evidence.get(ref) or {}
            invalid(item.get("kind") in kinds and item.get("outcome") == "confirmed" and item.get("observed_at")
                    and suits(item) and all(item.get(key) == value for key, value in expected.items()),
                    "unverified_finding", f"{ref} is not suitable {' or '.join(kinds)} evidence for this finding")

    assess(poc["evidence_refs"], ("reproduction",), lambda item: timestamp(item["observed_at"]) <= verified_at,
           **{key: finding[key] for key in bound})
    for step in finding["chain_steps"]:
        purpose = {"finding_id": finding["finding_id"], "step": step["step"]}
        event_time = timestamp(step["observed_at"])
        assess(step["evidence_refs"], STEP_KINDS,
               lambda item: purpose in (item.get("supports") or []) and timestamp(item["observed_at"]) == event_time,
               exercise_run_id=finding["exercise_run_id"], target_asset=step["asset_id"])

    invalid(all(item.get("outcome") == "confirmed" and item.get("supplied_by") not in (None, "", producer)
                and all(item.get(key) == finding[key] for key in bound) for item in verifications),
            "unverified_finding", "A verification record of this finding is unsuitable or conflicting")
    matching = [item for item in verifications if item.get("verification_id") == poc["verification_id"]]
    invalid(matching and all(timestamp(item.get("observed_at")) == verified_at for item in matching),
            "unverified_finding", "No independent record confirms this verification")
    claim, support = claim_digest(finding), evidence_digest(finding, evidence)
    invalid(all(item.get("claim_sha256") == claim and item.get("evidence_sha256") == support for item in matching),
            "claim_mismatch", "The verifier reviewed a different claim or different evidence")
    reviewed = {}
    for item in matching:
        fields = item.get("reviewed_classification") or {}
        invalid(set(fields) <= set(CLASSIFICATION) and all(finding[key] == fields[key] for key in fields),
                "claim_mismatch", "The verifier reviewed a different classification")
        reviewed |= fields
    return sorted(reviewed)
