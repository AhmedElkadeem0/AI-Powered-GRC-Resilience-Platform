"""The translator for the real Blue system. data/mock/blue-records.json holds four messages exactly as Blue's own demo sent them."""
import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from grc import blue, db
from grc.api import app
from grc.team import FINDING_ROUTE

from .test_base import BLUE, MOCK, RED, Base, bearer

REAL = json.loads((MOCK / "blue-records.json").read_text())
PORTAL, DC, ASSISTANT, LONE = REAL
URL = "/blue/api/v1/incidents"


class Blue(Base):
    env = {"GRC_MODE": "integrated"}

    def say(self, record, auth=("blue", BLUE), query=""):
        return self.c.post(URL + query, json=record, auth=auth)

    def now_(self, record):
        return next((x["incident"] for x in self.get("incidents").json() if x["incident"]["incident_id"] == record["incident_id"]), None)

    def heard(self, record):
        return self.get("blue").json()[record["incident_id"]]

    def prove(self, record, key, **more):
        claim = next(c for c in self.heard(record)["claims"] if c["key"] == key)
        ref = claim["suggest"]["ref"]
        r = self.c.post("/api/v1/evidence", json=claim["suggest"] | {"outcome": "confirmed", "note": "Compared with Blue's audit log"} | more, headers=self.as_["analyst"])
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(next(c for c in self.heard(record)["claims"] if c["key"] == key)["state"], "waiting")
        r = self.c.put(f"/api/v1/evidence/{ref}/decision", json={"decided": "confirmed", "reason": "Checked it myself"}, headers=self.as_["ciso"])
        self.assertEqual(r.status_code, 200, r.text)

    BLOCKED = PORTAL | {"containment_action": "block_ip:10.20.1.66=enforced", "residual_status": "contained", "mttc_sec": 40.5, "execution_mode": "enforced"}

    def contain(self, record, approved="2026-12-01T00:50:30Z", ran="2026-12-01T00:50:45Z", **seen):
        self.prove(record, "approval", observed_at=approved)
        self.prove(record, "effect", executed_at=ran, **seen)
        self.prove(record, "health", observed_at="2026-12-01T00:51:30Z")


class Arrival(Blue):
    def test_real_messages_arrive_once(self):
        for _ in range(2):
            self.assertEqual([(r.status_code, r.json()["status"]) for r in map(self.say, REAL)], [(202, "passed_on")] * 4)
        got = {i["target_asset"] + (i["mitre_technique_id"] or ""): i for i in (x["incident"] for x in self.get("incidents").json())}
        self.assertEqual({k: (i["revision"], i["containment_status"], i["residual_status"], i["mttd_sec"], i["mttc_sec"]) for k, i in got.items()}, dict.fromkeys(
            ("merchant-portalT1557.002", "dc01T1110.003", "support-assistantT1053.003"), (1, "pending_approval", "unknown", None, None)) | {"dc01T1110.003": (1, "pending_approval", "unknown", None, None)})
        self.assertEqual(self.now_(DC)["containment_action"]["action_type"], "other")      # two kinds of action in one
        self.assertEqual([x["outside_exercise"] for x in self.get("incidents").json()].count(True), 1)
        self.assertTrue(any("no single exercise" in t for t in self.heard(LONE)["remarks"]))
        self.assertIn("statements by Blue have no proof yet", self.get("work", "analyst").text)
        self.assertTrue(self.get("activity").json()["intact"])

    def test_blue_reads_the_assets_and_only_its_token_works(self):
        self.assertEqual(self.c.get("/blue/api/v1/assets/profile", auth=("blue", BLUE)).json(), self.c.get("/api/v1/assets/profile").json())
        self.assertEqual([self.say(PORTAL, auth).status_code for auth in (None, ("blue", "x"), ("blue", RED))], [401, 401, 403])
        self.assertEqual(self.c.post(URL, json=PORTAL, headers={"Authorization": "Basic %%%"}).status_code, 401)
        self.assertEqual(self.get("incidents").json(), [])

    def test_no_asset_sits_on_an_address_that_blue_gives_to_something_else(self):
        taken = {"10.10.0.2", "10.10.0.50", "10.10.0.51"}      # DNS resolver, SIEM and GRC server, fixed in Blue's soar.py
        self.assertEqual([a["asset_id"] for a in self.c.get("/api/v1/assets/profile").json() if a["ip_or_url"] in taken], [])

    def test_unreadable_records_are_refused_so_that_blue_keeps_them(self):
        for wrong in ({"incident_id": "x"}, {"residual_status": "fine"}, {"mttd_sec": -1}, {"mttd_sec": True}, {"mttd_sec": 1e300}, {"confidence": 2}, {"containment_action": "something else"}, {"detected_at_utc": "yesterday"}, {"detected_at_utc": "2026-12-01T00:00:00"},
                      {"detected_at_utc": "2126-12-01T00:00:00+00:00"}, {"mitre_technique_ids": ["<b>"]}, {"explanation": {}}, {"target_asset": ""}):
            self.assertEqual(self.say(PORTAL | wrong).status_code, 422, wrong)
        self.assertEqual(self.c.post(URL, content=b"[1", auth=("blue", BLUE)).status_code, 422)
        self.assertEqual(self.say(PORTAL | {"a_new_field": 1}).status_code, 202)

    def test_an_unknown_asset_waits_until_it_is_added(self):
        record = PORTAL | {"target_asset": "web-shop"}
        self.assertEqual(self.say(record).json()["status"], "held")
        self.assertIsNone(self.now_(record))
        self.assertIn("could not be passed on", self.get("work", "analyst").text)
        self.put("web-shop", self.change(version=0, hostname="shop", ip_or_url="10.10.0.90"))
        self.assertEqual((self.now_(record)["revision"], self.heard(record)["state"]), (1, "passed_on"))

    def test_what_the_format_fixes_stays_and_is_said(self):
        self.say(PORTAL)
        self.say(PORTAL | {"exercise_run_id": None, "target_asset": "pay-api", "confidence": 0.5})
        i, said = self.now_(PORTAL), " ".join(self.heard(PORTAL)["remarks"])
        self.assertEqual((i["revision"], i["exercise_run_id"], i["target_asset"], i["xai"]["confidence"]), (2, PORTAL["exercise_run_id"], "merchant-portal", 0.5))
        self.assertIn("names no single exercise", said)
        self.assertIn("names the asset pay-api", said)

    def test_a_message_kept_before_a_crash_is_translated_at_the_next_start(self):
        with patch("grc.blue.update", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            self.say(PORTAL)
        self.assertIsNone(self.now_(PORTAL))
        with TestClient(app):
            pass
        self.assertEqual(self.now_(PORTAL)["revision"], 1)

    def test_the_outbox_never_overwrites_what_came_directly(self):
        file = db.path() + ".jsonl"
        with open(file, "w") as f:
            f.write("\n".join(json.dumps(r) for r in (PORTAL, PORTAL | {"confidence": 0.7}, DC)) + "\n")
        self.say(DC | {"confidence": 0.9})
        self.assertEqual([(code, answer) for code, _, answer in blue.bring_in(self.c, file)], [(202, "passed_on"), (202, "newer_known")])
        self.assertEqual((self.now_(DC)["xai"]["confidence"], self.now_(PORTAL)["xai"]["confidence"]), (0.9, 0.7))


class Proof(Blue):
    def test_the_whole_life_of_an_incident(self):
        self.say(PORTAL)
        self.prove(PORTAL, "start")
        self.assertEqual((self.now_(PORTAL)["mttd_sec"], self.now_(PORTAL)["revision"]), (8.0, 2))

        self.say(self.BLOCKED)      # Blue says contained; nothing proves it yet
        i = self.now_(PORTAL)
        self.assertEqual((i["containment_status"], i["mttc_sec"], [c["key"] for c in self.heard(PORTAL)["claims"]]), ("not_started", None, ["approval", "effect", "health"]))
        self.contain(self.BLOCKED)
        i = self.now_(PORTAL)
        self.assertEqual((i["containment_status"], i["residual_status"], i["mttc_sec"], i["containment_action"]["action_type"]), ("contained", "containment_observed", 40.5, "block_ip"))

        self.say(self.BLOCKED | {"mttr_sec": 600})
        self.assertIsNone(self.now_(PORTAL)["mttr_sec"])
        self.prove(PORTAL, "fixed")
        i = self.now_(PORTAL)
        self.assertEqual((i["mttr_sec"], i["residual_status"], i["containment_status"]), (600.0, "remediation_observed", "contained"))

        gone = self.BLOCKED | {"containment_action": "block_ip:10.20.1.66=expired", "residual_status": "open"}
        self.say(gone)      # the block ended
        i = self.now_(PORTAL)
        self.assertEqual((i["containment_status"], i["mttc_sec"], i["mttr_sec"], i["residual_status"]), ("rolled_back", 40.5, 600.0, "unknown"))
        self.say(gone | {"confidence": 0.8})
        self.assertEqual(self.now_(PORTAL)["containment_status"], "rolled_back")

        self.say(self.BLOCKED | {"mttc_sec": 90})      # a second attempt needs its own proof
        self.assertEqual(self.now_(PORTAL)["containment_status"], "not_started")
        self.contain(self.BLOCKED, "2026-12-01T00:52:00Z", "2026-12-01T00:52:10Z", observed_at="2026-12-01T00:52:20Z")
        self.assertEqual((self.now_(PORTAL)["containment_status"], self.now_(PORTAL)["mttc_sec"], self.heard(PORTAL)["state"]), ("contained", 127.0, "passed_on"))
        self.assertTrue(self.get("activity").json()["intact"])

    def test_a_simulated_block_never_counts(self):
        self.say(self.BLOCKED | {"containment_action": "block_ip:10.20.1.66=simulated", "execution_mode": "simulated"})
        said = self.heard(PORTAL)
        self.assertEqual((self.now_(PORTAL)["containment_status"], [c["key"] for c in said["claims"]]), ("not_started", ["start"]))
        self.assertTrue(any("only simulated" in t for t in said["remarks"]))
        self.say(self.BLOCKED | {"containment_action": "block_ip:10.20.1.66=enforced; isolate_host:build01=simulated"})
        self.assertEqual([c["key"] for c in self.heard(PORTAL)["claims"]], ["start"])

    def test_a_claim_that_breaks_the_rules_is_left_out_but_the_rest_arrives(self):
        self.say(self.BLOCKED)
        self.contain(self.BLOCKED, approved="2026-12-01T00:50:50Z")      # approved after it ran
        self.prove(PORTAL, "start")
        i = self.now_(PORTAL)
        self.assertEqual((i["containment_status"], i["mttd_sec"], self.heard(PORTAL)["state"]), ("not_started", 8.0, "passed_on"))
        self.assertTrue(any("does not predate" in t for t in self.heard(PORTAL)["remarks"]))

    def test_proof_for_one_action_does_not_cover_another(self):
        self.say(self.BLOCKED)
        self.contain(self.BLOCKED)
        self.assertEqual(self.now_(PORTAL)["containment_status"], "contained")
        self.say(DC | {"containment_action": "block_ip:10.20.2.77=enforced", "residual_status": "contained", "mttc_sec": 5})
        self.assertEqual(self.now_(DC)["containment_status"], "not_started")
        more = self.BLOCKED | {"containment_action": "block_ip:10.20.1.66=enforced; block_ip:10.20.1.67=enforced"}
        self.say(more)      # the proven one still holds
        self.assertEqual(self.now_(PORTAL)["containment_action"]["intent"], "Block an address: 10.20.1.66")

    def test_an_odd_target_cannot_break_out(self):
        for text in ("disable_user:a; b=c=enforced", "disable_user:x=enforced; block_ip:1.2.3.4=enforced"):
            self.assertTrue(blue.ONE.findall(text))
        self.assertEqual(blue.ONE.findall("disable_user:a; b=c=enforced"), [("disable_user", "a; b=c", "enforced")])


class WithRed(Blue):
    env = {"GRC_MODE": "standalone"}      # Red's sample finding needs the sample evidence

    def test_a_finding_that_arrives_later_is_linked(self):
        finding = json.loads((MOCK / "finding.json").read_text())
        record = PORTAL | {"exercise_run_id": finding["exercise_run_id"], "detected_at_utc": "2026-12-23T12:10:00.000+00:00"}
        self.say(record)
        self.assertEqual(self.now_(record)["finding_ids"], [])
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).status_code, 201)
        self.assertEqual((self.now_(record)["revision"], self.now_(record)["finding_ids"]), (2, [finding["finding_id"]]))
        risk = next(r for r in self.get("risks").json()["risks"] if r["risk_id"] == "RISK-006")
        self.assertEqual(risk["evidence"][0]["state"], "exposed")


if __name__ == "__main__":
    unittest.main()
