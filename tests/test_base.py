"""Everything runs on a temporary database with invented people."""
import json
import os
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from grc import db, load_mock, people
from grc.api import app
from grc.team import FINDING_ROUTE, MAX_BODY, ROUTE, SARIF

RED, BLUE = "r" * 40, "b" * 40
MOCK = Path(__file__).parents[1] / "data/mock"


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


class Base(unittest.TestCase):
    env = {}

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        env = patch.dict(os.environ, {"GRC_DB": f"{folder.name}/grc.db", "GRC_RED_TOKEN": RED, "GRC_BLUE_TOKEN": BLUE, "GRC_MODE": "", "GRC_EVIDENCE": "", "GRC_AI": ""} | self.env)
        env.start()
        self.addCleanup(env.stop)
        client = TestClient(app)
        self.c = client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        self.as_ = {role: bearer(people.add(f"Test {role}", role)) for role in people.ROLES}

    def get(self, path, role="auditor"):
        return self.c.get(f"/api/v1/{path}", headers=self.as_[role])

    def asset(self, asset_id="staff-wiki"):
        return next(a for a in self.get("assets").json() if a["asset_id"] == asset_id)

    def put(self, asset_id, body, role="admin"):
        return self.c.put(f"/api/v1/assets/{asset_id}", json=body, headers=self.as_[role])

    def change(self, asset_id="staff-wiki", **changes):
        keep = {k: v for k, v in self.asset(asset_id).items() if k not in ("asset_id", "updated_at", "updated_by")}
        return keep | {"reason": "test"} | changes

    def post(self, route, name, token, media="application/json"):
        return self.c.post(route, content=(MOCK / name).read_bytes(), headers=bearer(token) | {"Content-Type": media})


class Logins(Base):
    def test_every_page_needs_a_login_and_roles_differ(self):
        for path in ("me", "assets", "findings", "incidents", "activity"):
            for headers in ({}, bearer("wrong"), bearer(RED), {"Authorization": "Bearer "}):
                self.assertEqual(self.c.get(f"/api/v1/{path}", headers=headers).status_code, 401, path)
        self.assertEqual([self.get("activity", role).status_code for role in ("admin", "analyst", "ciso", "auditor")], [200, 403, 200, 200])
        self.assertEqual([self.put("staff-wiki", self.change(purpose=role), role).status_code for role in ("analyst", "ciso", "auditor", "admin")], [403, 403, 403, 200])

    def test_tokens_are_not_stored_and_can_be_replaced_or_stopped(self):
        token = people.add("Sam Lee", "analyst")
        self.assertNotIn(token.encode(), Path(os.environ["GRC_DB"]).read_bytes())
        new = people.renew("sam lee")
        self.assertEqual([self.c.get("/api/v1/me", headers=bearer(t)).status_code for t in (token, new)], [401, 200])
        people.disable("Sam Lee")
        self.assertEqual(self.c.get("/api/v1/me", headers=bearer(new)).status_code, 401)
        for name, role in (("SAM LEE", "ciso"), ("Red Team", "admin"), ("x\ny<", "admin"), ("New", "boss")):
            with self.assertRaises(ValueError):
                people.add(name, role)
        with self.assertRaises(ValueError):
            people.renew("Sam Lee")

    def test_weak_or_shared_service_tokens_stop_the_start(self):
        for red, blue in ((RED, RED), ("short", BLUE)):
            with patch.dict(os.environ, {"GRC_RED_TOKEN": red, "GRC_BLUE_TOKEN": blue}), self.assertRaises(RuntimeError), TestClient(app):
                pass


class Assets(Base):
    def test_profile_is_published_as_agreed(self):
        start = time.perf_counter()
        r = self.c.get("/api/v1/assets/profile")
        self.assertLess(time.perf_counter() - start, 0.5)      # SRS M01-02
        self.assertEqual((r.status_code, r.headers["x-asset-profile-schema"], len(r.json())), (200, "2", 10))
        self.assertEqual(set(r.json()[0]), {"asset_id", "hostname", "ip_or_url", "criticality_tier", "mtd_minutes", "rpo_minutes", "applicable_standards"})
        self.assertEqual({a["criticality_tier"] for a in r.json()}, {1, 2, 3, 4})
        self.assertEqual(self.c.get("/api/v1/assets/profile?schema=1").status_code, 400)

    def test_edit_is_published_logged_and_guarded(self):
        change = self.change(criticality_tier=3)
        r = self.put("staff-wiki", change)
        self.assertEqual((r.status_code, r.json()["version"], r.json()["updated_by"]), (200, 2, "Test admin"))
        self.assertIn(3, [a["criticality_tier"] for a in self.c.get("/api/v1/assets/profile").json() if a["asset_id"] == "staff-wiki"])
        entry = self.get("activity").json()["entries"][0]
        self.assertEqual((entry["who"], entry["what"], entry["details"]["changes"]), ("Test admin", "asset changed", {"criticality_tier": {"from": 4, "to": 3}}))
        self.assertEqual(self.put("staff-wiki", change | {"purpose": "old copy"}).status_code, 409)
        self.assertEqual(self.put("staff-wiki", self.change()).json()["error"], "nothing_changed")

    def test_two_editors_at_once(self):
        bodies = [self.change(purpose=f"editor {n}") for n in range(6)]
        with ThreadPoolExecutor(6) as pool:
            codes = sorted(r.status_code for r in pool.map(lambda b: self.put("staff-wiki", b), bodies))
        self.assertEqual(codes, [200] + [409] * 5)
        self.assertTrue(self.get("activity").json()["intact"])

    def test_add_and_refuse(self):
        new = self.change(version=0, name="Shop", hostname="shop", ip_or_url="10.10.0.90")
        self.assertEqual(self.put("web-shop", new).status_code, 200)
        self.assertEqual(self.put("web-shop", new).status_code, 409)
        self.assertEqual(self.put("Bad_ID", new | {"hostname": "x", "ip_or_url": "y"}).status_code, 422)
        self.assertEqual(self.put("other", new).json()["error"], "address_in_use")
        for wrong in ({"criticality_tier": 5}, {"mtd_minutes": -1}, {"mtd_minutes": 1.5}, {"rpo_minutes": True}, {"business_owner": "sam@example.com"}, {"name": " "},
                      {"hostname": "http://x"}, {"kind": "toaster"}, {"applicable_standards": ["GDPR", "GDPR"]}, {"reason": ""}, {"extra": 1}):
            self.assertEqual(self.put("web-shop", self.change("web-shop") | wrong).status_code, 422, wrong)
        self.assertEqual(self.asset("web-shop")["version"], 1)


class Reports(Base):
    def test_samples_arrive_once_and_link_up(self):
        self.assertEqual([code for _, code, _ in load_mock.send(self.c)], [201, 201, 200, 201])      # the SARIF copy is a repeat
        self.assertEqual([code for _, code, _ in load_mock.send(self.c)], [200] * 4)
        (finding,), (incident,) = self.get("findings").json(), self.get("incidents").json()
        self.assertEqual((incident["incident"]["revision"], incident["links"][0]["state"]), (2, "resolved"))
        self.assertEqual(finding["incidents"], [incident["incident"]["incident_id"]])
        self.assertEqual([e["what"] for e in self.get("activity").json()["entries"] if e["who"].endswith("Team")], ["incident accepted", "finding accepted", "incident accepted"])

    def test_sarif_alone(self):
        self.assertEqual(self.post(FINDING_ROUTE, "findings.sarif.json", RED, SARIF).status_code, 201)
        self.assertEqual(self.get("findings").json()[0]["format"], "SARIF")

    def test_senders_keep_to_their_route(self):
        for route, name, token, code in ((ROUTE, "incident-r1.json", RED, 403), (FINDING_ROUTE, "finding.json", BLUE, 403), (ROUTE, "incident-r1.json", "x", 401)):
            self.assertEqual(self.post(route, name, token).status_code, code)
        self.assertEqual(self.c.post(ROUTE, content=b"{}", headers=self.as_["admin"]).status_code, 401)      # a person is not Blue

    def test_bad_messages_change_nothing_and_are_logged(self):
        good, sent = json.loads((MOCK / "finding.json").read_text()), bearer(RED) | {"Content-Type": "application/json"}
        cases = [(b"{", 422), (b'{"a":1,"a":2}', 422), (b"[" * 100_000, 422), (b"x" * (MAX_BODY + 1), 413), (json.dumps(good | {"exploit_status": "claimed"}).encode(), 422),
                 (json.dumps(good | {"target_asset": "nowhere"}).encode(), 422), (json.dumps(good | {"finding_id": "42000000-0000-4000-8000-0000000000ff"}).encode(), 422)]
        for body, code in cases:
            self.assertEqual(self.c.post(FINDING_ROUTE, content=body, headers=sent).status_code, code, body[:40])
        self.assertEqual(self.c.post(FINDING_ROUTE, content=b"{}", headers=sent | {"Content-Type": "text/plain"}).status_code, 415)
        self.assertEqual(self.post(ROUTE, "incident-r2.json", BLUE).json()["error"], "revision_gap")
        self.assertEqual((self.get("findings").json(), self.get("incidents").json()), ([], []))
        self.assertEqual(self.get("activity?find=refused").json()["matching"], 8)      # all but the one that was too large to read

    def test_an_asset_added_here_can_be_reported_on(self):
        self.put("web-shop", self.change(version=0, hostname="shop", ip_or_url="10.10.0.90"))
        body = json.loads((MOCK / "incident-r1.json").read_text()) | {"target_asset": "web-shop", "mttd_sec": None}
        body["timeline"]["started_at"] = None
        r = self.c.post(ROUTE, json=body, headers=bearer(BLUE))
        self.assertEqual(r.status_code, 201, r.text)


class Integrated(Base):
    env = {"GRC_MODE": "integrated"}

    def test_sample_evidence_vouches_for_nothing(self):
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).json()["error"], "unverified_finding")
        self.assertEqual(self.get("me").json()["mode"], "integrated")


class Activity(Base):
    def test_tampering_shows(self):
        load = lambda: self.get("activity").json()
        self.assertTrue(load()["intact"])
        with db.reading() as d:
            for sql in ("UPDATE activity SET who = 'x'", "DELETE FROM activity"):
                with self.assertRaises(sqlite3.IntegrityError):
                    d.execute(sql)
            d.execute("DROP TRIGGER activity_no_change")
            d.execute("UPDATE activity SET who = 'Somebody else' WHERE n = 2")
        self.assertFalse(load()["intact"])

    def test_change_and_entry_are_saved_together(self):
        before = self.get("activity").json()["total"]
        with patch("grc.db.digest", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            people.disable("Test analyst")
        self.assertEqual(self.get("me", "analyst").status_code, 200)
        self.assertEqual(self.get("activity").json()["total"], before)

    def test_state_survives_a_restart(self):
        list(load_mock.send(self.c))
        self.put("staff-wiki", self.change(purpose="Kept"))
        with TestClient(app) as again:
            self.assertEqual(len(again.get("/api/v1/findings", headers=self.as_["ciso"]).json()), 1)
        self.assertEqual((self.asset()["purpose"], self.get("activity").json()["intact"]), ("Kept", True))

    def test_screen_is_locked_down(self):
        r = self.c.get("/")
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        self.assertNotIn("innerHTML", self.c.get("/app.js").text)


if __name__ == "__main__":
    unittest.main()
