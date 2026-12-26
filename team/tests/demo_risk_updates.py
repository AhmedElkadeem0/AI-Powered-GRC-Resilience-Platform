"""Print the synthetic grant risk before and after each event, using disposable databases.

RISK-001 is compared with a fresh copy of the baseline at the end.
"""
import json

from test_finding_service import SARIF
from test_risk_updates import BaselineRiskTest


def show(case, title):
    named = [f"{stream} {event}: {name}" for (stream, event), name in case.run_all().items()]
    current, rows = case.current(), case.stored()
    value = current["assessment"]
    print(f"\n{title}")
    print("  outcomes   ", ", ".join(named) or "none")
    if value == "pending":
        print("  assessment  pending")
    else:
        print(f"  inherent    {value['impact_level']} x {value['inherent_likelihood']} = {value['inherent_score']}")
        print(f"  residual    {value['impact_level']} x {value['residual_likelihood']} = {value['residual_score']}")
        print(f"  policy      {value['policy_id']} v{value['policy_version']} ({value['policy_status']})")
        for finding in current["evidence"]:
            print(f"  evidence    finding {finding['finding_id']} {', '.join(finding['evidence_refs'])}")
            for item in finding["incidents"]:
                print(f"              incident {item['incident_id']} revision {item['revision']} "
                      f"{item['treatment']} {', '.join(item['containment_evidence_refs'])}")
    print(f"  stored      {len(rows['risk_assessments'])} assessments, audit {case.changes()}")


def risk_001(tables):
    return {table: [row for row in tables[table] if "RISK-001" in row or "CTRL-001" in row] for table in tables}


if __name__ == "__main__":
    case = BaselineRiskTest()
    case.setUp()
    try:
        print("RISK-SYN-001 / CTRL-SYN-001, synthetic scoring on a disposable register")
        show(case, "Start")
        case.accept_finding(case.finding)
        show(case, "Finding accepted (M10-03)")
        case.accept(case.first, case.second)
        show(case, "Containment accepted, revision 2 (M10-04)")
        before = case.register.read_bytes()
        replies = case.submit(case.sarif, content_type=SARIF), case.post(case.second)
        print("\nExact replay of the finding and revision 2")
        print("  receiver   ", " and ".join(body["status"] for _, body in replies))
        print("  events     ", case.run_event("finding", 1), "and", case.run_event("incident", 2))
        print("  register   ", "byte-identical" if case.register.read_bytes() == before else "CHANGED")
        case.accept(case.second | {"revision": 3})
        show(case, "Revision 3 accepted, same containment")
        case.accept(case.third | {"revision": 4})
        show(case, "Rollback accepted, revision 4")

        fresh, stored = risk_001(case.pristine()), risk_001(case.stored(("risks", "controls", "risk_controls",
                                                                        "illustrative_review")))
        print("\nRISK-001 / CTRL-001 compared with a fresh baseline")
        print("  stored rows", "identical" if fresh == stored else "CHANGED")
        print("  current    ", json.dumps(case.current("RISK-001")))
        print("  assessments", len(case.scores("RISK-001")))
        case.tearDown()
    finally:
        case.doCleanups()
