"""Evidence entered by people, checked against the team's own sample messages, and the controls that help against a technique."""
import json
import unittest

from grc import attack, db
from grc.team import FINDING_ROUTE, ROUTE

from .test_base import BLUE, MOCK, RED, Base, bearer

SAMPLE = json.loads((MOCK / "evidence.json").read_text())
FINDING = json.loads((MOCK / "finding.json").read_text())


def entry(ref):
    """The sample record as a person would type it."""
    r = dict(SAMPLE[ref])
    body = {"ref": ref, "note": "Seen in the invented portal log by the lab"} | {k: v for k, v in r.items() if k not in ("supports", "decided_by")}
    if "supports" in r:
        body |= r["supports"][0]
    return body


VERIFIED = {"ref": "evidence:fixture-verification", "kind": "finding_verification", "outcome": "confirmed", "note": "Repeated by someone outside Red", "finding": FINDING}


class Evidence(Base):
    env = {"GRC_MODE": "integrated"}      # no sample file: everything must come from people

    def add(self, body, role="analyst"):
        return self.c.post("/api/v1/evidence", json=body, headers=self.as_[role])

    def decide(self, ref, decided="confirmed", seen=0, role="ciso"):
        return self.c.put(f"/api/v1/evidence/{ref}/decision", json={"decided": decided, "reason": "Compared with the source", "seen": seen}, headers=self.as_[role])

    def enter(self, *refs):
        for ref in refs:
            r = self.add(entry(ref))
            self.assertEqual(r.status_code, 201, r.text)
            self.assertEqual(self.decide(ref).status_code, 200)

    def test_the_whole_way_from_refusal_to_acceptance(self):
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).status_code, 422)
        self.assertEqual(len(self.get("evidence").json()["refused"]), 1)
        self.assertEqual(self.add(VERIFIED).json()["error"], "unverified_finding")      # its evidence is not there yet
        self.enter("evidence:fixture-review", "evidence:fixture-grant", "evidence:fixture-ownership")
        self.assertEqual(self.add(VERIFIED).status_code, 201)
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).status_code, 422)      # not confirmed yet
        self.assertIn("evidence record waits", self.get("work", "ciso").text)
        self.assertEqual(self.decide(VERIFIED["ref"]).status_code, 200)
        self.assertNotIn("evidence record waits", self.get("work", "ciso").text)
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).status_code, 201)
        self.assertEqual(self.post(ROUTE, "incident-r1.json", BLUE).status_code, 201)
        self.enter(*(f"evidence:fixture-{x}" for x in ("approval", "grant-a-denied", "merchant-b-own-report", "health")))
        self.assertEqual(self.post(ROUTE, "incident-r2.json", BLUE).status_code, 201)
        self.enter("evidence:fixture-repair", "evidence:fixture-retest")
        self.assertEqual(self.post(ROUTE, "incident-r3.json", BLUE).status_code, 201)
        self.assertTrue(self.get("activity").json()["intact"])

    def test_the_verifier_can_vouch_for_the_classification(self):
        self.enter("evidence:fixture-review", "evidence:fixture-grant", "evidence:fixture-ownership")
        self.assertEqual(self.add(VERIFIED | {"classification": True}).status_code, 201)
        self.decide(VERIFIED["ref"])
        self.post(FINDING_ROUTE, "finding.json", RED)
        self.assertEqual(len(self.get("findings").json()[0]["reviewed"]), 4)

    def test_a_record_that_disagrees_or_is_withdrawn_stops_a_claim(self):
        self.enter("evidence:fixture-review", "evidence:fixture-grant", "evidence:fixture-ownership")
        self.add(VERIFIED)
        self.decide(VERIFIED["ref"])
        self.add(VERIFIED | {"ref": "evidence:second-look", "outcome": "not_confirmed"})
        self.decide("evidence:second-look")
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).json()["error"], "unverified_finding")
        seen = next(r["verdict"]["n"] for r in self.get("evidence").json()["records"] if r["ref"] == "evidence:second-look")
        self.assertEqual(self.decide("evidence:second-look", "withdrawn").status_code, 409)      # an old view
        self.assertEqual(self.decide("evidence:second-look", "withdrawn", seen).status_code, 200)
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).status_code, 201)

    def test_two_people_and_no_replacing(self):
        body = entry("evidence:fixture-repair")
        self.assertEqual([self.add(body, role).status_code for role in ("admin", "ciso", "auditor", "analyst")], [403, 403, 403, 201])
        self.assertEqual(self.add(body).json()["error"], "exists")
        self.assertEqual(self.decide(body["ref"], role="analyst").status_code, 403)
        with db.changing() as d:      # the same person, moved to another role
            d.execute("UPDATE people SET role = 'ciso' WHERE name = 'Test analyst'")
        self.assertEqual(self.decide(body["ref"], role="analyst").json()["error"], "own_record")
        self.assertEqual(self.decide(body["ref"], "refused").status_code, 200)
        self.assertEqual(self.decide(body["ref"]).status_code, 409)
        self.assertEqual(self.add(body | {"ref": "evidence:again"}, "ciso").status_code, 403)

    def test_wrong_records_are_refused(self):
        good, effect = entry("evidence:fixture-review"), entry("evidence:fixture-grant-a-denied")
        for wrong in (good | {"ref": "review"}, good | {"target_asset": "nowhere"}, good | {"observed_at": "2026-13-41T12:00:00Z"}, good | {"observed_at": "2126-01-01T12:00:00Z"}, {k: v for k, v in good.items() if k != "finding_id"},
                      good | {"impact": "low"}, good | {"note": "short"}, good | {"extra": 1}, effect | {"executed_at": "2026-12-23T12:06:00Z"}, entry("evidence:fixture-grant") | {"step": None},
                      VERIFIED | {"finding": {"finding_id": "x"}}, VERIFIED | {"target_asset": "merchant-portal"}, {k: v for k, v in VERIFIED.items() if k != "finding"}):
            self.assertEqual(self.add(wrong).status_code, 422, wrong)
        self.assertEqual(self.get("evidence").json()["records"], [])


class Modes(Base):
    def test_records_from_the_sample_mode_never_vouch_for_real_reports(self):
        from grc import evidence, intake
        body = entry("evidence:fixture-repair") | {"ref": "evidence:mine"}
        self.assertEqual(self.c.post("/api/v1/evidence", json=body, headers=self.as_["analyst"]).status_code, 201)
        self.c.put("/api/v1/evidence/evidence:mine/decision", json={"decided": "confirmed", "reason": "Compared with it"}, headers=self.as_["ciso"])
        with db.reading() as d:
            self.assertEqual((list(evidence.confirmed(d, "standalone")), evidence.confirmed(d, "integrated")), (["evidence:mine"], {}))
            self.assertIn("evidence:fixture-retest", intake.Receiver().evidence_now(d))
        taken = self.c.post("/api/v1/evidence", json=entry("evidence:fixture-repair"), headers=self.as_["analyst"])
        self.assertEqual(taken.json()["error"], "exists")      # the file has it


class Techniques(Base):
    def test_controls_against_a_technique(self):
        with db.reading() as d:
            exploit = attack.view(d, "T1190", "merchant-portal")
            self.assertEqual([c["number"] for c in exploit["controls"]], ["AC-3", "AC-6", "IA-2", "IA-8", "RA-5", "SI-2"])
            self.assertIn("CTRL-001", [c["id"] for c in exploit["ours"]])
            self.assertEqual(attack.view(d, "T1190.999", "merchant-portal")["used"], "T1190")
            self.assertEqual((attack.view(d, None, "x"), attack.view(d, "T9999", "x")["name"]), (None, None))

    def test_it_is_shown_with_an_incident(self):
        body = json.loads((MOCK / "incident-r1.json").read_text()) | {"mitre_technique_id": "T1110.003"}
        self.assertEqual(self.c.post(ROUTE, json=body, headers=bearer(BLUE)).status_code, 201)
        shown = self.get("incidents").json()[0]["technique"]
        self.assertEqual((shown["name"], "IA-2" in [c["number"] for c in shown["controls"]]), ("Password Spraying", True))


if __name__ == "__main__":
    unittest.main()
