"""Send the sample Red and Blue messages to a running GRC over HTTP, as the real teams would. Safe to run twice.

  python3 -m grc.load_mock [attack|containment|fix] [http://127.0.0.1:8419]

Without a stage it sends the attack and the containment. "fix" adds the version in which the weakness is repaired. It needs GRC_RED_TOKEN and GRC_BLUE_TOKEN
"""
import json
import os
import sys

import httpx

from .team import FINDING_ROUTE, ROOT, ROUTE, SARIF

STAGES = {"attack": [("incident-r1.json", ROUTE, "GRC_BLUE_TOKEN", "application/json"), ("finding.json", FINDING_ROUTE, "GRC_RED_TOKEN", "application/json"), ("findings.sarif.json", FINDING_ROUTE, "GRC_RED_TOKEN", SARIF)],
          "containment": [("incident-r2.json", ROUTE, "GRC_BLUE_TOKEN", "application/json")], "fix": [("incident-r3.json", ROUTE, "GRC_BLUE_TOKEN", "application/json")]}
MESSAGES = STAGES["attack"] + STAGES["containment"]


def send(client, messages=MESSAGES):
    """Yield (file, status, answer). The SARIF file repeats the finding, so it must come back as a duplicate."""
    for name, route, key, media in messages:
        r = client.post(route, content=(ROOT / "data/mock" / name).read_bytes(), headers={"Authorization": f"Bearer {os.environ[key]}", "Content-Type": media})
        yield name, r.status_code, r.json()


if __name__ == "__main__":
    args, bad = sys.argv[1:], False
    messages = STAGES[args.pop(0)] if args and args[0] in STAGES else MESSAGES
    with httpx.Client(base_url=args[0] if args else "http://127.0.0.1:8419", timeout=10) as client:
        for name, status, answer in send(client, messages):
            bad |= status >= 400
            print(f"{status}  {name:<22} {answer.get('status') or json.dumps(answer)}")
    sys.exit(bad)
