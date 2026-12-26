"""Serve the shared PayHarbor inventory to local development clients."""
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

INVENTORY = Path(__file__).resolve().parents[1] / "enterprise.yaml"
SCHEMA = INVENTORY.parent / "shared/schemas/asset-profiles.v2.json"
ROUTE = "/api/v1/assets/profile"


class AssetProfiles(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != ROUTE:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        versions = parse_qs(url.query, keep_blank_values=True).get("schema", ["2"])
        if len(versions) != 1 or versions[0] not in ("1", "2"):
            self.send_error(HTTPStatus.BAD_REQUEST, "Specify schema=1 or schema=2 once")
            return
        version = versions[0]
        payload = self.server.payloads[version]
        if payload is None:
            self.send_error(HTTPStatus.CONFLICT, "Tier 4 requires profile schema 2")
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Asset-Profile-Schema", version)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def read_profiles(path=INVENTORY):
    """Validate the public inventory before binding a port or exporting a fixture."""
    profiles = json.loads(path.read_text(encoding="utf-8"))
    contract = json.loads(SCHEMA.read_text(encoding="utf-8"))["items"]
    fields = set(contract["required"])
    rules = contract["properties"]
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("Expected a nonempty list of asset profiles")
    seen = set()
    for index, profile in enumerate(profiles):
        if not isinstance(profile, dict) or set(profile) != fields:
            raise ValueError(f"Profile {index}: expected exactly {sorted(fields)}")
        asset = profile["asset_id"]
        if not isinstance(asset, str) or not re.fullmatch(rules["asset_id"]["pattern"], asset):
            raise ValueError(f"Profile {index}: invalid asset_id")
        if asset in seen:
            raise ValueError(f"Duplicate asset_id: {asset}")
        seen.add(asset)
        host = profile["hostname"]
        if (not isinstance(host, str) or len(host) > rules["hostname"]["maxLength"]
                or not re.fullmatch(rules["hostname"]["pattern"], host)):
            raise ValueError(f"{asset}: invalid hostname")
        address = profile["ip_or_url"]
        if not isinstance(address, str) or not address.strip():
            raise ValueError(f"{asset}: missing address")
        tier = profile["criticality_tier"]
        if type(tier) is not int or tier not in rules["criticality_tier"]["enum"]:
            raise ValueError(f"{asset}: invalid tier")
        for field in ("mtd_minutes", "rpo_minutes"):
            if type(profile[field]) is not int or profile[field] < 0:
                raise ValueError(f"{asset}: {field} must be a nonnegative integer")
        standards = profile["applicable_standards"]
        if (not isinstance(standards, list)
                or any(not isinstance(item, str) or not item.strip() for item in standards)
                or len(set(standards)) != len(standards)):
            raise ValueError(f"{asset}: invalid standards list")
    return profiles


def make_server(port=8119, path=INVENTORY):
    """Cache a single validated snapshot. Never omit or renumber a tier-4 asset."""
    profiles = read_profiles(path)
    legacy = None
    if all(row["criticality_tier"] in (1, 2, 3) for row in profiles):
        legacy = json.dumps([{k: v for k, v in row.items() if k != "hostname"}
                             for row in profiles]).encode("utf-8")
    server = HTTPServer(("127.0.0.1", port), AssetProfiles)
    server.payloads = {"2": json.dumps(profiles).encode("utf-8"), "1": legacy}
    return server


if __name__ == "__main__":
    with make_server() as server:
        server.serve_forever()
