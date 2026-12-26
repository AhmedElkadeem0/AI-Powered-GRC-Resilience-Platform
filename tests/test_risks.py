"""Scoring methods, live scores from Red and Blue, and dependencies."""
import json
import os
import sqlite3

from grc import db, load_mock, methods, risks
from grc.architecture import MAP, stopped
from grc.team import FINDING_ROUTE, ROUTE
from tests.test_base import BLUE, RED, Base, unittest

FINDING = "42000000-0000-4000-8000-000000000002"
FLAT = {"confidentiality": 1, "integrity": 1, "availability": 1, "legal": 1}


class Methods(unittest.TestCase):
    def test_nist_by_hand(self):
        for tried, succeeds, impact, level in ((4, 3, 4, 3), (4, 5, 4, 4), (5, 5, 5, 5), (1, 5, 5, 3), (3, 4, 5, 4), (5, 5, 1, 1), (2, 3, 3, 2)):
            self.assertEqual(methods.score("nist-800-30", tried, succeeds, FLAT | {"legal": impact})["level"], level, (tried, succeeds, impact))

    def test_iso_by_hand(self):
        got = methods.score("iso-27005", 4, 3, {"confidentiality": 4, "integrity": 2, "availability": 1, "legal": 4})
        self.assertEqual((got["score"], got["level"]), (11.6, 3))      # 3.4 x (2.8 + 4) / 2 = 11.56
        self.assertEqual(methods.score("iso-27005", 3, 3, dict.fromkeys(FLAT, 4))["level"], 4)      # exactly 12
        self.assertEqual(methods.score("iso-27005", 3, 4, FLAT | {"availability": 5})["level"], 4)      # one disaster is not averaged away
        self.assertEqual((methods.score("iso-27005", 1, 1, FLAT)["level"], methods.score("iso-27005", 5, 5, dict.fromkeys(FLAT, 5))["level"]), (1, 5))
        self.assertEqual((sum(methods.LIKELIHOOD_WEIGHTS.values()), sum(methods.IMPACT_WEIGHTS.values())), (100, 100))

    def test_more_danger_never_lowers_a_score(self):
        steps = range(1, 6)
        for m in methods.METHODS:
            for t in steps:
                for s in steps:
                    for i in steps:
                        here = methods.score(m, t, s, dict.fromkeys(FLAT, i))["score"]
                        for worse in ((t + 1, s, i), (t, s + 1, i), (t, s, i + 1)):
                            if max(worse) <= 5:
                                self.assertGreaterEqual(methods.score(m, *worse[:2], dict.fromkeys(FLAT, worse[2]))["score"], here)


class Dependencies(unittest.TestCase):
    def test_failure_spreads_only_without_an_alternative(self):
        needs = {"a": [], "b": [["a"]], "c": [["b"]], "d": [["b", "e"]], "e": [], "f": [["d"], ["e"]]}
        self.assertEqual([stopped(x, needs) for x in "abe"], [{"b", "c"}, {"c"}, {"f"}])
        self.assertEqual(stopped("a", {"a": [["b"]], "b": [["a"]]}), {"b"})      # a circle ends
        self.assertEqual(stopped("dc01", {k: v["needs"] for k, v in MAP.items()}), {"recon-db", "pay-api", "merchant-portal", "support-assistant", "backup01", "build01", "staff-wiki"})


class Register(Base):
    def risk(self, risk_id="RISK-006"):
        return next(r for r in self.get("risks").json()["risks"] if r["risk_id"] == risk_id)

    def levels(self, risk_id="RISK-006", method="nist-800-30"):
        return [self.risk(risk_id)["scores"][method][s]["level"] for s in risks.STAGES]

    def send(self, stage):
        for name, route, _, media in load_mock.STAGES[stage]:
            self.assertLess(self.post(route, name, RED if route == FINDING_ROUTE else BLUE, media).status_code, 300, name)

    def put(self, path, body, role="analyst"):
        return self.c.put(f"/api/v1/{path}", json=body, headers=self.as_[role])

    def evidence(self, decided, risk_id="RISK-006", role="analyst", seen=0, finding=FINDING):
        return self.put(f"risks/{risk_id}/evidence", {"finding_id": finding, "decided": decided, "reason": "Checked the report", "seen": seen}, role).status_code

    def body(self, risk_id="RISK-006", **changes):
        r = self.risk(risk_id)
        return {k: r[k] for k in risks.Edit.model_fields if k in r} | {"reason": "Reviewed with owner"} | changes

    def test_attack_containment_and_fix_move_the_scores(self):
        self.assertEqual(self.levels(), [3, 3, 3])
        self.send("attack")
        self.assertEqual(self.levels(), [3, 4, 4])
        self.assertEqual(self.levels("RISK-001"), [3, 4, 4])
        self.assertEqual(self.levels("RISK-002"), [3, 3, 3])
        self.send("containment")
        self.assertEqual(self.levels(), [3, 4, 3])
        self.assertEqual(self.levels("RISK-001"), [3, 4, 4])      # revoking one grant does not repair the portal
        self.assertIn("does not repair", " ".join(self.risk("RISK-001")["evidence"][0]["why"]))
        self.assertEqual(self.evidence("fix_confirmed"), 409)      # no fix reported yet
        self.send("fix")
        self.assertEqual(self.levels("RISK-001"), [3, 4, 4])      # reported, not retested
        self.assertEqual(self.evidence("fix_confirmed", "RISK-001"), 200)
        self.assertEqual([self.risk("RISK-001")["evidence"][0]["state"], self.risk("RISK-001")["succeeds_by_stage"]], ["fixed", {"before": 3, "inherent": 5, "residual": 2}])
        history = [h for h in self.risk("RISK-001")["history"] if h["method"] == "iso-27005"]
        self.assertEqual([h["cause"] for h in history], ["Test analyst decided about a finding", "Red proved an attack", "The platform started"])
        self.assertGreaterEqual(self.get("activity?find=recalculated").json()["matching"], 4)
        self.assertTrue(self.get("activity").json()["intact"])

    def test_scores_are_not_recorded_twice(self):
        self.send("attack")
        with db.changing() as d:
            n = d.execute("SELECT COUNT(*) FROM risk_scores").fetchone()[0]
            risks.refresh(d, "again")
            self.assertEqual(d.execute("SELECT COUNT(*) FROM risk_scores").fetchone()[0], n)
            with self.assertRaises(sqlite3.IntegrityError):
                d.execute("DELETE FROM risk_scores")
        self.send("attack")      # an exact repeat
        with db.reading() as d:
            self.assertEqual(d.execute("SELECT COUNT(*) FROM risk_scores").fetchone()[0], n)

    def test_containment_older_than_the_proof_and_a_rollback_earn_nothing(self):
        risk = self.risk() | {"contained_by": ["revoke_grant"]}
        finding = json.loads((load_mock.ROOT / "data/mock/finding.json").read_text())
        incident = json.loads((load_mock.ROOT / "data/mock/incident-r2.json").read_text())
        state = lambda i, f=finding: risks.one_state(risk, f, i, None)[0]  # noqa: E731
        self.assertEqual(state(incident), "contained")
        self.assertEqual(state(incident, finding | {"verified_poc": finding["verified_poc"] | {"verified_at": "2026-12-23T12:06:00Z"}}), "exposed")
        self.assertEqual(state(incident | {"containment_status": "rolled_back"}), "exposed")
        self.assertEqual(state(incident | {"residual_status": "exposure_observed"}), "exposed")

    def test_a_person_can_leave_a_finding_out(self):
        self.send("attack")
        self.assertEqual([self.evidence("does_not_count", "RISK-001", role) for role in ("admin", "auditor", "analyst", "analyst")], [403, 403, 200, 409])
        self.assertEqual(self.levels("RISK-001"), [3, 3, 3])
        self.assertEqual(self.levels(), [3, 4, 4])
        self.assertEqual([self.evidence("counts", "RISK-002"), self.evidence("counts", "RISK-099"), self.evidence("counts", finding="nope")], [422, 404, 404])

    def test_editing(self):
        self.assertEqual([self.put("risks/RISK-006", self.body(tried=5), r).status_code for r in ("admin", "auditor", "analyst")], [403, 403, 200])
        self.assertEqual(self.risk()["tried"], 5)
        self.assertEqual(self.put("risks/RISK-006", self.body(version=1, tried=4)).status_code, 409)
        self.assertEqual(self.put("risks/RISK-006", self.body(asset_id="dc01")).status_code, 409)
        for wrong in ({"tried": 6}, {"tried": "3"}, {"stride": []}, {"cwes": ["862"]}, {"controls": ["CTRL-999"]}, {"owner": "sam@example.com"}, {"scenario": " "}, {"contained_by": ["other"]}, {"reason": ""}):
            self.assertEqual(self.put("risks/RISK-006", self.body(**wrong)).status_code, 422, wrong)
        add = lambda **c: self.c.post("/api/v1/risks", json=self.body(version=0, **c), headers=self.as_["ciso"])  # noqa: E731
        self.assertEqual(add().json(), {"risk_id": "RISK-009"})
        self.assertEqual(add(asset_id="nothing").status_code, 422)
        self.assertEqual(self.risk("RISK-009")["scores"]["nist-800-30"]["before"]["level"], self.levels()[0])

    def test_only_the_ciso_chooses_the_method(self):
        body = {"method": "iso-27005", "reason": "The board asked for it", "seen": self.get("risks").json()["method"]["n"]}
        self.assertEqual([self.put("risk-method", body, r).status_code for r in ("analyst", "admin", "auditor", "ciso", "ciso")], [403, 403, 403, 200, 409])
        self.assertEqual(self.get("risks").json()["method"]["who"], "Test ciso")
        self.assertEqual(self.put("risk-method", body | {"method": "guess"}, "ciso").status_code, 422)

    def test_trace_and_architecture(self):
        self.send("attack")
        self.assertEqual({*risks.ACTIONS, "other"}, set(json.loads((load_mock.ROOT / "team/shared/schemas/incident.v1.json").read_text())["properties"]["containment_action"]["anyOf"][0]["properties"]["action_type"]["enum"]))
        control = next(c for c in self.get("controls").json() if c["id"] == "CTRL-001")
        self.assertIn("Residual risk now: High.", control["risk_names"]["RISK-001"])
        a = self.get("architecture").json()
        self.assertEqual(a["single_points"][:2], ["dc01", "edge-fw"])
        portal = next(x for x in a["assets"] if x["asset_id"] == "merchant-portal")
        leak = next(t for t in portal["threats"] if t["stride"] == "information_disclosure")
        self.assertEqual((leak["proven_by"], leak["risks"]), ([FINDING], ["RISK-001", "RISK-006"]))
        self.assertNotIn("staff-wiki", next(x for x in a["assets"] if x["asset_id"] == "merchant-portal")["stops"])
        for path in ("risks", "architecture"):
            self.assertEqual(self.c.get(f"/api/v1/{path}").status_code, 401)

    def test_an_older_database_gets_the_register(self):
        with sqlite3.connect(os.environ["GRC_DB"]) as d:
            for t in ("risk_scores", "risk_evidence_decisions", "risk_method", "risks"):
                d.execute(f"DROP TABLE {t}")
        risks.prepare()
        self.assertEqual(len(self.get("risks").json()["risks"]), 8)
