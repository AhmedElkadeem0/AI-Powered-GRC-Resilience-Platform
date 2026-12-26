"""Send the sample Red and Blue messages to a running GRC over HTTP, as the real teams would. Safe to run twice.

  python3 -m grc.load_mock [http://127.0.0.1:8419]      needs GRC_RED_TOKEN and GRC_BLUE_TOKEN
"""
import json
import os
import sys

import httpx

from .team import FINDING_ROUTE, ROOT, ROUTE, SARIF

MESSAGES = [("incident-r1.json", ROUTE, "GRC_BLUE_TOKEN", "application/json"), ("finding.json", FINDING_ROUTE, "GRC_RED_TOKEN", "application/json"),
            ("findings.sarif.json", FINDING_ROUTE, "GRC_RED_TOKEN", SARIF), ("incident-r2.json", ROUTE, "GRC_BLUE_TOKEN", "application/json")]


def send(client):
    """Yield (file, status, answer). The SARIF file repeats the finding, so it must come back as a duplicate."""
    for name, route, key, media in MESSAGES:
        r = client.post(route, content=(ROOT / "data/mock" / name).read_bytes(), headers={"Authorization": f"Bearer {os.environ[key]}", "Content-Type": media})
        yield name, r.status_code, r.json()


if __name__ == "__main__":
    bad = False
    with httpx.Client(base_url=sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8419", timeout=10) as client:
        for name, status, answer in send(client):
            bad |= status >= 400
            print(f"{status}  {name:<22} {answer.get('status') or json.dumps(answer)}")
    sys.exit(bad)
