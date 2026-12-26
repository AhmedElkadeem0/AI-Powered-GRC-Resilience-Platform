"""Check API-01 offline by default. Optional flags test localhost and formal schemas."""
import argparse
import json
import sys
import tempfile
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from time import perf_counter
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))
from asset_service import AssetProfiles, ROUTE, make_server, read_profiles


def load(filename):
    return json.loads((ROOT / filename).read_text(encoding="utf-8"))


def require(ok, description):
    if not ok:
        raise AssertionError(description)


def check(spec=False, http=False):
    profiles = read_profiles()
    current = load("handoff/asset-profiles.example.json")
    old = load("handoff/asset-profiles.v1.example.json")
    require(current == profiles, "Current fixture differs from inventory")
    api = load("shared/contracts/asset-profiles.openapi.json")
    schemas = {v: load(f"shared/schemas/asset-profiles.v{v}.json") for v in (1, 2)}
    for version, schema in schemas.items():
        component = api["components"]["schemas"][f"ProfilesV{version}"]
        require(component == {k: v for k, v in schema.items() if k != "$schema"},
                f"OpenAPI schema v{version} diverges from JSON Schema")
    expected = {"asset_id", "hostname", "ip_or_url", "criticality_tier", "mtd_minutes",
                "rpo_minutes", "applicable_standards"}
    require(all(set(row) == expected for row in profiles), "Wrong API-01 fields")
    require(all(set(row) == expected - {"hostname"} for row in old), "Wrong v1 fixture")
    sample = profiles[0]
    cases = {
        "empty inventory": [],
        "missing asset_id": [{k: v for k, v in sample.items() if k != "asset_id"}],
        "missing hostname": old,
        "negative MTD": [dict(sample, mtd_minutes=-1)],
        "negative RPO": [dict(sample, rpo_minutes=-1)],
        "empty address": [dict(sample, ip_or_url=" ")],
        "duplicate framework": [dict(sample, applicable_standards=["A", "A"])],
        "unpublished field": [dict(sample, owner="internal")],
    }
    for host in ("", " ", "bad name", "a..b", "-host", "a" * 64, "https://host", None):
        cases[f"invalid hostname {host!r}"] = [dict(sample, hostname=host)]
    for tier in (0, 5, -1, 2.5, "4", True, None):
        cases[f"invalid tier {tier!r}"] = [dict(sample, criticality_tier=tier)]

    if spec:
        from jsonschema import Draft202012Validator
        from openapi_spec_validator import validate
        validate(api)
        for schema in schemas.values():
            Draft202012Validator.check_schema(schema)
        v1, v2 = (Draft202012Validator(schemas[v]) for v in (1, 2))
        v1.validate(old)
        v2.validate(profiles)
        require(not v1.is_valid(profiles), "v1 mistakenly accepts the v2 shape")
        require(not v1.is_valid([dict(old[0], criticality_tier=4)]), "v1 accepts tier 4")
        for label, records in cases.items():
            require(not v2.is_valid(records), f"v2 JSON Schema accepted {label}")
        print("PASS: OpenAPI 3.0, both JSON Schemas and fixture compatibility")

    # Cross-row ID uniqueness is a producer constraint, beyond the item schema.
    cases["duplicate ID"] = [sample, dict(sample, hostname="other.invalid")]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "temporary.json"
        for label, records in cases.items():
            path.write_text(json.dumps(records))
            try:
                read_profiles(path)
            except ValueError:
                continue
            raise AssertionError(f"Producer accepted {label}")
        for tier in range(1, 5):
            records = [dict(sample, criticality_tier=tier)]
            path.write_text(json.dumps(records))
            require(read_profiles(path) == records, f"Tier {tier} failed")
            if spec:
                v2.validate(records)
        print(f"PASS: {len(profiles)} current profiles, tiers 1–4 and {len(cases)} rejection cases")
        if http:
            check_http(profiles, path)


@contextmanager
def running(**kwargs):
    with make_server(port=0, **kwargs) as server, patch.object(AssetProfiles, "log_message", lambda *_: None):
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def request(address, query, status=200, version="2"):
    connection = HTTPConnection(*address, timeout=3)
    try:
        start = perf_counter()
        connection.request("GET", ROUTE + query)
        response = connection.getresponse()
        body = response.read()
        elapsed_ms = (perf_counter() - start) * 1000
        require(response.status == status, f"{query} returned {response.status}, expected {status}")
        if status == 200:
            require(response.getheader("X-Asset-Profile-Schema") == version, "Wrong schema header")
            require(response.getheader("Content-Type") == "application/json", "Wrong media type")
            return json.loads(body), elapsed_ms
    finally:
        connection.close()


def check_http(profiles, tier4_file):
    durations = []
    with running() as address:
        for _ in range(100):
            rows, elapsed_ms = request(address, "")
            require(rows == profiles, "HTTP response differs from inventory")
            durations.append(elapsed_ms)
        require(request(address, "?schema=2")[0] == profiles, "Explicit v2 differs")
        if any(row["criticality_tier"] == 4 for row in profiles):
            request(address, "?schema=1", 409)
        else:
            legacy = request(address, "?schema=1", version="1")[0]
            projection = [{k: v for k, v in row.items() if k != "hostname"} for row in profiles]
            require(legacy == projection, "Legacy projection lost data")
        for query in ("?schema=", "?schema=3", "?schema=1&schema=2"):
            request(address, query, 400)
    with running(path=tier4_file) as address:
        require(request(address, "")[0] == read_profiles(tier4_file), "Tier 4 missing from API")
        request(address, "?schema=1", 409)
    durations.sort()
    print(f"API-01 localhost, {len(durations)} sequential GETs, new connections, ms: "
          f"p50={durations[49]:.3f} p95={durations[94]:.3f} max={durations[-1]:.3f}")
    require(durations[-1] < 500, "Observed an API-01 response at or above 500 ms")
    print("PASS: default and explicit v2, legacy selector, errors and tier-4 protection")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http", action="store_true", help="Start a temporary loopback service and time 100 GETs")
    parser.add_argument("--spec", action="store_true", help="Requires jsonschema and openapi-spec-validator")
    check(**vars(parser.parse_args()))
