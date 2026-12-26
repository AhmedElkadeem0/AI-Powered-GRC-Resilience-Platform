"""Decisions about risks, the CISO's signature, and the budget. The expected numbers were worked out by hand or by brute force."""
import itertools
import json
import sqlite3
import random
from datetime import timedelta
from unittest.mock import patch

from grc import budget, db, load_mock, people, risks, treatment
from grc.team import FINDING_ROUTE
from tests.test_base import BLUE, RED, Base, bearer, unittest

import safeguard_optimizer  # the team's, on the path since grc.team was loaded


class Plans(Base):
    def setUp(self):
        super().setUp()
        self.as_["ciso2"] = bearer(people.add("Second Ciso", "ciso"))

    def view(self):
        return self.get("treatments").json()

    def plan(self, risk_id="RISK-002"):
        return next(r for r in self.view()["risks"] if r["risk_id"] == risk_id)["plan"]

    def propose(self, strategy="accept", risk_id="RISK-002", role="analyst", days=90, **more):
        old = self.plan(risk_id)
        body = {"strategy": strategy, "how": "The loss is small and is watched", "until": str(treatment.today() + timedelta(days=days)), "seen": old["n"] if old else 0} | more
        return self.c.post(f"/api/v1/risks/{risk_id}/treatment", json=body, headers=self.as_[role])

    def decide(self, decided="approved", role="ciso", risk_id="RISK-002", p=None, **more):
        p = p or self.plan(risk_id)
        return self.c.put(f"/api/v1/proposals/{p['n']}/decision", json={"decided": decided, "reason": "Discussed with the owner", "mark": p["mark"]} | more, headers=self.as_[role]).status_code

    def send(self, stage):
        for name, route, _, media in load_mock.STAGES[stage]:
            self.assertLess(self.post(route, name, RED if route == FINDING_ROUTE else BLUE, media).status_code, 300)

    def test_every_risk_can_get_each_strategy(self):
        extra = {"mitigate": {"safeguards": ["SG-03"]}, "transfer": {"partner": "insurance"}, "avoid": {}, "accept": {}}
        for r in self.view()["risks"]:
            for s in treatment.STRATEGIES:
                more = extra[s] if r["risk_id"] == "RISK-002" else {k: v for k, v in extra[s].items() if k != "safeguards"}
                self.assertEqual(self.propose(s, r["risk_id"], **more).status_code, 201, (r["risk_id"], s))
                self.assertEqual(self.plan(r["risk_id"])["state"], "PENDING_CISO_APPROVAL" if s == "accept" else "IN_PROGRESS")
        self.assertEqual(len(self.view()["risks"][0]["earlier"]), 3)

    def test_acceptance_is_locked_until_another_ciso_signs(self):
        before = self.get("risks").json()["risks"]
        self.assertEqual(self.propose(role="ciso").json()["state"], "PENDING_CISO_APPROVAL")
        self.assertEqual(self.view()["waiting"], 1)
        self.assertEqual([self.decide(role=r) for r in ("analyst", "admin", "auditor", "ciso")], [403] * 4)
        self.assertEqual([self.decide(role="ciso2", reason="  "), self.decide(role="ciso2", mark="0" * 64), self.decide("done", "analyst"), self.decide("ended", "ciso2")], [422, 409, 409, 409])
        self.assertEqual(self.plan()["state"], "PENDING_CISO_APPROVAL")
        self.assertEqual(self.decide(role="ciso2"), 200)
        p = self.plan()
        self.assertEqual((p["state"], p["decisions"][0]["who"], p["decisions"][0]["mark"]), ("APPROVED", "Second Ciso", p["mark"]))
        self.assertEqual([self.decide(role="ciso2"), self.decide("rejected", "ciso2")], [409, 409])
        self.assertEqual([r["scores"] for r in self.get("risks").json()["risks"]], [r["scores"] for r in before])      # a decision lowers nothing
        self.assertEqual(self.get("activity?find=acceptance+approved").json()["matching"], 1)

    def test_the_database_itself_refuses_a_shortcut(self):
        self.propose(role="ciso")
        n = self.plan()["n"]
        row = "INSERT INTO proposal_decisions (proposal, decided, reason, mark, basis, who, at) VALUES (?, ?, 'x', 'x', '{}', ?, 'x')"
        with db.reading() as c:
            for who in ("Test ciso", "TEST CISO"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "own proposal"):
                    c.execute(row, (n, "approved", who))
            c.execute(row, (n, "rejected", "Second Ciso"))
            for text, values in ((row, (n, "approved", "Second Ciso")), ("UPDATE proposals SET content = '{}'", ()), ("DELETE FROM proposal_decisions", ())):
                with self.assertRaises(sqlite3.IntegrityError):
                    c.execute(text, values)

    def test_a_signature_lapses_when_the_risk_gets_worse_and_stays_lapsed(self):
        self.propose(risk_id="RISK-006")
        self.assertEqual(self.decide(risk_id="RISK-006"), 200)
        self.send("attack")
        p = self.plan("RISK-006")
        self.assertEqual((p["state"], "Red proved an attack" in p["why"]), ("LAPSED", True))
        self.send("containment")      # the score is back where it was
        self.assertEqual(self.plan("RISK-006")["state"], "LAPSED")
        self.propose(risk_id="RISK-006")
        self.assertEqual((self.decide(risk_id="RISK-006"), self.plan("RISK-006")["state"]), (200, "APPROVED"))

    def test_the_signer_must_have_seen_the_present_risk(self):
        self.propose(risk_id="RISK-006")
        seen = self.plan("RISK-006")
        self.send("attack")
        self.assertEqual([self.decide(p=seen), self.decide(risk_id="RISK-006")], [409, 200])

    def test_an_edit_ends_the_signature(self):
        self.propose()
        self.decide()
        r = next(r for r in self.get("risks").json()["risks"] if r["risk_id"] == "RISK-002")
        body = {k: r[k] for k in risks.Edit.model_fields if k in r} | {"reason": "New wording", "consequence": "Customers and the bank lose money."}
        self.assertEqual(self.c.put("/api/v1/risks/RISK-002", json=body, headers=self.as_["analyst"]).status_code, 200)
        self.assertEqual(self.plan()["state"], "LAPSED")

    def test_time_limits(self):
        self.assertEqual([self.propose(days=d).status_code for d in (0, -1, 366, 365)], [422, 422, 422, 201])
        self.assertEqual([self.propose(until=x).status_code for x in ("2027-02-30", "20270201AB", "next month")], [422] * 3)
        self.propose(days=30)
        pending, day = self.plan(), treatment.today()
        with patch("grc.treatment.today", lambda: day + timedelta(days=31)):
            self.assertEqual(self.decide(), 409)
        self.assertEqual(self.decide(p=pending), 200)
        for days, want in ((30, "APPROVED"), (31, "EXPIRED")):
            with patch("grc.treatment.today", lambda: day + timedelta(days=days)):
                self.assertEqual(self.plan()["state"], want)
        self.propose("avoid", days=10)
        with patch("grc.treatment.today", lambda: day + timedelta(days=11)):
            self.assertEqual((self.plan()["state"], self.decide("done", "analyst"), self.plan()["state"]), ("OVERDUE", 200, "DONE"))

    def test_wrong_plans_are_refused(self):
        for strategy, more in (("mitigate", {"safeguards": ["SG-05"]}), ("mitigate", {"safeguards": ["SG-99"]}), ("accept", {"safeguards": ["SG-03"]}), ("transfer", {}), ("avoid", {"partner": "insurance"}), ("ignore", {}), ("avoid", {"how": "no"})):
            self.assertEqual(self.propose(strategy, **more).status_code, 422, (strategy, more))
        self.assertEqual([self.propose(role=r).status_code for r in ("admin", "auditor")], [403, 403])
        self.assertEqual([self.propose().status_code, self.propose(seen=0).status_code], [201, 409])
        old = self.plan()
        self.propose("avoid")
        self.assertEqual([self.decide(p=old), self.decide("approved")], [409, 409])      # replaced; an avoidance needs no signature
        self.assertEqual(self.c.post("/api/v1/risks/RISK-999/treatment", json={"strategy": "avoid", "how": "Stop the service", "until": str(treatment.today() + timedelta(days=9)), "seen": 0}, headers=self.as_["analyst"]).status_code, 404)

    def test_exceptions_are_locked_too(self):
        body = {"control_id": "CTRL-011", "asset_id": "build01", "how": "The supplier's update breaks the build", "instead": "The machine is cut off from the internet", "until": str(treatment.today() + timedelta(days=60))}
        send = lambda role="analyst", **more: self.c.post("/api/v1/exceptions", json=body | more, headers=self.as_[role]).status_code
        self.assertEqual([send("auditor"), send(asset_id="dc01"), send(), send()], [403, 422, 201, 409])
        now = lambda: self.view()["exceptions"][0]
        self.assertEqual((now()["state"], self.view()["waiting"]), ("PENDING_CISO_APPROVAL", 1))
        self.assertEqual([self.decide(p=now(), role="analyst"), self.decide(p=now())], [403, 200])
        self.assertEqual([now()["state"], send(), self.decide("ended", p=now()), now()["state"], send()], ["APPROVED", 409, 200, "ENDED", 201])

    def test_the_budget_follows_the_register(self):
        ask = lambda money, role="auditor": self.get(f"portfolio?budget={money}", role).json()
        before = ask(60000)
        self.assertNotIn("SG-01", [s["id"] for s in before["chosen"]])
        self.send("attack")
        after = ask(60000)
        self.assertIn("SG-01", [s["id"] for s in after["chosen"]])      # Red proved exactly this weakness
        self.assertEqual([self.get(f"portfolio?budget={x}").status_code for x in ("-1", "1.5", "x")], [422] * 3)
        self.propose("mitigate", "RISK-001", safeguards=["SG-01"])
        self.assertIn("SG-01", [s["id"] for s in ask(60000)["chosen"]])
        self.decide("done", "analyst", "RISK-001")
        got = ask(500000)
        self.assertEqual((got["have"], "SG-01" in [s["id"] for s in got["chosen"]]), (["SG-01"], False))


FLAT = {"confidentiality": 5, "integrity": 5, "availability": 5, "legal": 5}


def risk(n, succeeds=5):
    return {"risk_id": f"R{n}", "scenario": "x", "tried": 5, "succeeds_by_stage": {"residual": succeeds}, "impact": FLAT}


class Budget(unittest.TestCase):
    def test_by_hand(self):
        """Tried 5, impact 5: an ISO point total of (40x5 + 60xS) / 100 x 5. S 5 gives 25, S 3 gives 19, S 1 gives 13."""
        goods = {"A": {"name": "a", "cost": 6, "effects": {"R1": {"succeeds": 1}}}, "B": {"name": "b", "cost": 5, "effects": {"R1": {"succeeds": 3}}}, "C": {"name": "c", "cost": 5, "effects": {"R2": {"succeeds": 1}}}}
        ask = lambda money: budget.best([risk(1), risk(2)], money, (), goods)
        self.assertEqual([([s["id"] for s in x["chosen"]], x["cost"], x["gain"]) for x in map(ask, (4, 5, 6, 10, 11, 99))],
                         [([], 0, 0), (["C"], 5, 12), (["C"], 5, 12), (["B", "C"], 10, 18), (["A", "C"], 11, 24), (["A", "C"], 11, 24)])      # A and B overlap, so B is never added to A
        self.assertEqual((ask(4)["next"], ask(10)["next"], ask(99)["next"]), ({"budget": 5, "gain": 12.0}, {"budget": 11, "gain": 24.0}, None))

    def test_agrees_with_the_teams_optimizer_without_overlap_and_with_brute_force_with_it(self):
        dice = random.Random(419)
        for _ in range(25):
            rows = [risk(i) for i in range(6)]
            alone = {f"S{i}": {"name": "s", "cost": dice.randint(1, 9), "effects": {f"R{i}": {"succeeds": dice.randint(1, 5)}}} for i in range(6)}
            money = dice.randint(0, 30)
            mine = budget.best(rows, money, (), alone)
            theirs = safeguard_optimizer.optimize({"budget": money, "safeguards": [{"safeguard_id": s, "cost": x["cost"], "estimated_risk_reduction": 3 * (5 - x["effects"][f"R{s[1]}"]["succeeds"])} for s, x in alone.items()]})
            self.assertEqual((mine["gain"], str(mine["cost"])), (float(theirs["total_estimated_risk_reduction"]), theirs["total_cost"]))
            mixed = {f"S{i}": {"name": "s", "cost": dice.randint(1, 9), "effects": {f"R{r}": {dice.choice(["succeeds", "legal", "integrity"]): dice.randint(1, 4)} for r in dice.sample(range(6), 3)}} for i in range(6)}
            total = lambda pick: round(sum(budget.points(r, (), mixed) - budget.points(r, pick, mixed) for r in rows))
            picks = [p for n in range(7) for p in itertools.combinations(sorted(mixed), n) if sum(mixed[s]["cost"] for s in p) <= money]
            self.assertEqual(round(budget.best(rows, money, (), mixed)["gain"] * 10), max(map(total, picks)))

    def test_the_catalogue_is_sound(self):
        known = {r["risk_id"]: r for r in json.loads((risks.ROOT / "data/risks.json").read_text())["risks"]}
        for s in budget.SAFEGUARDS.values():
            for risk_id, effects in s["effects"].items():
                now = {"succeeds": known[risk_id]["succeeds"], **known[risk_id]["impact"]}
                self.assertTrue(all(1 <= to < now[fact] for fact, to in effects.items()), (s["id"], risk_id))


if __name__ == "__main__":
    unittest.main()
