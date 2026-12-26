"""Internal documents on three levels, the complete trace, and the register of AI models."""
import json
import sqlite3
from datetime import date, timedelta
from unittest.mock import patch

from grc import db, load_mock, models, people, policies
from grc.duties import DUTIES
from grc.team import FINDING_ROUTE
from tests.test_base import BLUE, RED, Base, bearer, unittest

NEW_RULE = b"""Example Logging Rule
Article 1
The company shall review the logs of its systems every 12 hours.
Article 2
The company shall keep the logs for at least 36 months.
"""


class More(Base):
    def setUp(self):
        super().setUp()
        self.as_["ciso2"] = bearer(people.add("Second Ciso", "ciso"))

    def send(self, stage):
        for name, route, _, media in load_mock.STAGES[stage]:
            self.assertLess(self.post(route, name, RED if route == FINDING_ROUTE else BLUE, media).status_code, 300)


class Policies(More):
    def one(self, topic="logging"):
        return next(t for t in self.get("policies").json()["topics"] if t["id"] == topic)

    def write(self, topic="logging", role="analyst", **more):
        t = self.one(topic)
        return self.c.put(f"/api/v1/policies/{topic}", json={"words": {}, "basis": t["basis"], "seen": t["version"]["n"] if t["version"] else 0, "reason": "Checked with the owner"} | more, headers=self.as_[role]).status_code

    def approve(self, topic="logging", role="ciso", **more):
        t = self.one(topic)
        return self.c.put(f"/api/v1/policies/{topic}/approval", json={"reason": "Fits the company", "mark": t["version"]["mark"] if t["version"] else "0" * 64} | more, headers=self.as_[role]).status_code

    def test_every_duty_has_one_place_and_every_sentence_a_source(self):
        placed = [d for t in policies.TOPICS.values() for d in t["duties"]]
        self.assertEqual(sorted(placed), sorted(set(placed)))
        self.assertEqual(set(DUTIES) - set(placed), {"tell_other"})      # telling "someone else" is too vague for a rule of our own
        for t in self.get("policies").json()["topics"]:
            self.assertTrue(all(x["sources"] for k in ("policy", "standard") for x in t["draft"][k]))
            self.assertTrue(t["draft"]["procedure"])

    def test_the_strictest_time_wins(self):
        def limits(duty, topic):
            return {m["words"]: m["source"] for x in self.one(topic)["draft"]["standard"] if x["id"] == f"{duty}.standard" for m in x["limits"]}
        self.assertIn("at least 12 months", limits("keep", "logging"))
        self.assertIn("once a day", limits("review_logs", "logging"))
        self.assertTrue(any("72 hours" in w for w in limits("tell_authority", "incidents")))
        self.assertIn("within three working days", limits("tell_people", "incidents"))
        r = self.c.post("/api/v1/documents?document_id=EXAMPLE-LOG&name=Example%20Logging%20Rule", content=NEW_RULE, headers=self.as_["analyst"] | {"Content-Type": "text/plain"})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual([w for w in limits("keep", "logging") if "month" in w], ["at least 36 months"])
        self.assertEqual([w for w in limits("review_logs", "logging") if "hour" in w or "day" in w], ["every 12 hours"])

    def test_writing_and_approving(self):
        self.assertEqual([self.approve(), self.write(role="auditor"), self.write(role="admin"), self.write(words={"invented.policy": "Some new words"}), self.write(basis="0" * 64), self.write(reason="?")], [404, 403, 403, 422, 409, 422])
        self.assertEqual(self.c.put("/api/v1/policies/nothing", json={"words": {}, "basis": "0" * 64, "seen": 0, "reason": "Checked it"}, headers=self.as_["analyst"]).status_code, 404)
        self.assertEqual(self.write(role="ciso", words={"keep.policy": "We keep records for three years."}), 200)
        self.assertEqual([self.write(seen=0), self.approve(), self.approve(role="analyst"), self.approve(role="ciso2", mark="0" * 64), self.approve(role="ciso2"), self.approve(role="ciso2")], [409, 403, 403, 409, 200, 409])
        t = self.one()
        self.assertEqual((t["state"], t["valid"]["who"], t["version"]["words"]), ("VALID", "Second Ciso", {"keep.policy": "We keep records for three years."}))
        with db.reading() as c, patch.object(policies, "now", lambda: f"{date.today() + timedelta(days=366)}T00:00:00Z"):
            self.assertEqual(policies.one(c, "logging")["state"], "REVIEW_DUE")
        self.assertEqual(self.write(), 200)
        self.assertEqual((self.one()["state"], self.one()["valid"]["who"]), ("WAITING", "Second Ciso"))      # the approved version counts until the new one is approved

    def test_a_new_rule_makes_it_outdated(self):
        self.assertEqual([self.write(), self.approve()], [200, 200])
        self.c.post("/api/v1/documents?document_id=EXAMPLE-LOG&name=Example%20Logging%20Rule", content=NEW_RULE, headers=self.as_["analyst"] | {"Content-Type": "text/plain"})
        t = self.one()
        self.assertEqual(t["state"], "OUTDATED")
        self.assertTrue(any("36 months" in x for x in t["changed"]), t["changed"])
        self.write()
        self.assertEqual((self.one()["state"], self.one()["changed"]), ("WAITING", []))

    def test_records_cannot_be_changed_or_self_approved(self):
        self.write(role="ciso")
        with db.reading() as c:
            for sql in ("UPDATE policies SET who = 'x'", "DELETE FROM policies", "INSERT INTO policy_approvals VALUES (1, 'Fine', 'x', 'test CISO', 'x')", "UPDATE ai_models SET who = 'x'", "DELETE FROM ai_models"):
                with self.assertRaises(sqlite3.IntegrityError, msg=sql):
                    c.execute(sql)

    def test_accepted_review_advice_reaches_the_standard(self):
        for stage in ("attack", "containment", "fix"):
            self.send(stage)
        self.assertFalse(any(self.one(t)["draft"]["asked"] for t in policies.TOPICS))
        x = self.get("reviews").json()[0]
        self.c.put(f"/api/v1/reviews/{x['incident_id']}", json={"cause": "The portal trusted the grant", "lessons": "The check was missing", "accepted": ["control-CTRL-001"], "basis": x["basis"], "seen": 0}, headers=self.as_["analyst"])
        x = self.get("reviews").json()[0]
        self.assertEqual(self.c.put(f"/api/v1/reviews/{x['incident_id']}/approval", json={"reason": "Clear and complete", "mark": x["review"]["mark"]}, headers=self.as_["ciso"]).status_code, 200)
        self.assertEqual([a["control"] for a in self.one("access")["draft"]["asked"]], ["CTRL-001"])
        self.assertIn("CTRL-001", self.one("access")["broken"])

    def test_the_whole_chain(self):
        """Clause, control, policy with procedure, evidence of Red and Blue, risk."""
        self.send("attack"), self.send("containment")
        self.write("access"), self.approve("access")
        found = [(c, x) for d in self.get("documents").json() for c in self.get(f"documents/{d['document_id']}").json()["clauses"] for x in c["trace"]["controls"] if x["id"] == "CTRL-001"]
        self.assertTrue(found)
        for c, x in found:
            self.assertIn({"id": "access", "name": "Access", "state": "VALID"}, c["trace"]["policies"])
            self.assertEqual([i["containment"] for i in x["broken_by"][0]["blue"]], ["contained"])
            self.assertIn("RISK-001", x["risk_names"])

    def test_the_download_is_safe_and_has_three_levels(self):
        self.write(words={"keep.policy": "<script>alert(1)</script> is kept"})
        page = self.get("policies/logging/report").text
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)
        for title in ("1. Executive policy", "2. Control standard", "3. Operating procedure", "reworded by a person"):
            self.assertIn(title, page)


class Register(More):
    def model(self, model_id):
        return next(m for m in self.get("models").json()["models"] if m["model_id"] == model_id)

    def edit(self, model_id="AI-05", role="analyst", version=None, reason="Checked again", **changes):
        m = self.model(model_id)
        body = {k: m[k] for k in models.Entry.model_fields} | {"version": m["version"] if version is None else version, "reason": reason} | changes
        return self.c.put(f"/api/v1/models/{model_id}", json=body, headers=self.as_[role])

    def decide(self, model_id="AI-05", role="ciso", **more):
        return self.c.put(f"/api/v1/models/{model_id}/approval", json={"decided": "approved", "until": str(date.today() + timedelta(days=90)), "reason": "Useful and limited", "seen": self.model(model_id)["n"]} | more, headers=self.as_[role]).status_code

    def test_the_start(self):
        self.assertEqual({m["team"] for m in self.get("models").json()["models"]}, {"Red", "Blue", "GRC", "Company"})
        self.assertEqual(self.model("AI-04")["counts"]["unknown"], len(models.QUESTIONS))      # nobody told us about Red's model
        self.assertFalse(any(m["doubts"] for m in self.get("models").json()["models"]))

    def test_an_answer_must_fit_the_facts(self):
        a = self.model("AI-05")["answers"]
        self.assertEqual(self.edit(answers=a | {"injection": {"state": "not_needed", "why": "We think so"}, "logs": {"state": "not_needed", "why": "We think so"}}, personal_data="yes", acts="free").status_code, 200)
        m = self.model("AI-05")
        self.assertEqual(set(m["doubts"]), {"injection", "logs", "limits", "abroad"})
        self.assertGreaterEqual(m["counts"]["no"], 4)

    def test_editing(self):
        a = self.model("AI-05")["answers"]
        self.assertEqual([self.edit(role="auditor", name="Another").status_code, self.edit(version=9, name="Another").status_code, self.edit().status_code, self.edit(answers={k: v for k, v in a.items() if k != "logs"}).status_code, self.edit(acts="magic").status_code], [403, 409, 422, 422, 422])
        body = {k: self.model("AI-05")[k] for k in models.Entry.model_fields} | {"version": 0, "reason": "A new model", "name": "Fraud score"}
        self.assertEqual(self.c.post("/api/v1/models", json=body, headers=self.as_["analyst"]).json(), {"model_id": "AI-09"})

    def test_approval(self):
        self.assertEqual([self.decide(role="analyst"), self.decide("AI-04"), self.decide(until=None), self.decide(until=str(date.today() + timedelta(days=400))), self.decide(), self.decide()], [403, 409, 422, 422, 200, 409])
        self.assertEqual(self.decide("AI-04", decided="stopped", until=None), 200)
        self.assertEqual([self.model(x)["state"] for x in ("AI-04", "AI-05", "AI-06")], ["STOPPED", "APPROVED", "NOT_APPROVED"])
        self.assertEqual(self.edit(role="ciso", name="Second reader").status_code, 200)      # a change ends the approval
        self.assertEqual([self.model("AI-05")["state"], self.decide(), self.decide(role="ciso2")], ["NOT_APPROVED", 403, 200])
        with db.reading() as c, patch.object(models, "now", lambda: f"{date.today() + timedelta(days=91)}T00:00:00Z"):
            self.assertEqual(next(m for m in models.view(c)["models"] if m["model_id"] == "AI-05")["state"], "EXPIRED")

    def test_blue_is_held_to_its_limits(self):
        self.send("attack"), self.send("containment")
        action = json.loads(json.dumps(self.get("incidents").json()))
        self.assertTrue(action)
        with db.reading() as c:
            live = models.broken_limits(c)
            real = models.breach.incidents(c)
            acted = next(i for i in real if i["containment_action"])
            self.assertEqual(live, [] if acted["containment_action"]["approval_ref"] else live)
            for ref, count in (("APR-1", 0), (None, 1)):
                changed = [acted | {"containment_action": acted["containment_action"] | {"approval_ref": ref}}]
                with patch.object(models.breach, "incidents", lambda _, x=changed: x):
                    self.assertEqual(len(models.broken_limits(c)), count)
                    self.assertEqual(len(next(m for m in models.view(c)["models"] if m["model_id"] == "AI-01")["broken"]), count)


class Work(More):
    def test_each_role_sees_its_own_work(self):
        self.send("attack"), self.send("containment")
        self.c.put("/api/v1/policies/ai", json={"words": {}, "basis": next(t["basis"] for t in self.get("policies").json()["topics"] if t["id"] == "ai"), "seen": 0, "reason": "Checked it"}, headers=self.as_["ciso"])
        got = {role: " | ".join(w["text"] for w in self.get("work", role).json()) for role in ("admin", "analyst", "ciso", "ciso2", "auditor")}
        self.assertIn("1 policy waits for your approval", got["ciso2"])
        self.assertNotIn("policy waits", got["ciso"])      # the author cannot approve it
        self.assertNotIn("your", got["analyst"])
        self.assertIn("must be judged", got["analyst"])
        self.assertIn("exposed to a proven attack", got["admin"])
        self.assertIn("contradicted by a proven attack", got["auditor"])
        self.assertEqual(len(set(got.values())), 5)


if __name__ == "__main__":
    unittest.main()
