"""Recovery targets, sites, contracts, breach clocks and reviews. Deadlines and limits were worked out by hand."""
import sqlite3
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from grc import breach, continuity, contracts, db, load_mock, people
from grc.reading import read
from grc.team import FINDING_ROUTE, ROOT
from tests.test_base import BLUE, RED, Base, bearer, unittest


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


class Recovery(Base):
    def row(self, asset_id="merchant-portal", budget=""):
        return next(a for a in self.get(f"continuity{budget}").json()["assets"] if a["asset_id"] == asset_id)

    def set(self, asset_id="merchant-portal", rto=60, wrt=30, loss=15, role="analyst", **more):
        old = self.row(asset_id)["targets"]
        return self.c.put(f"/api/v1/continuity/{asset_id}", json={"rto_minutes": rto, "wrt_minutes": wrt, "data_loss_minutes": loss, "version": old["version"] if old else 0, "reason": "Agreed with owner"} | more, headers=self.as_[role])

    def test_rto_and_wrt_must_fit_into_mtd(self):
        self.assertEqual([self.set(rto=91).status_code, self.set(rto=90).status_code], [422, 200])      # 90 + 30 = 120, the limit
        self.assertIn("exceeds MTD 120", self.set(rto=100).json()["detail"])
        self.assertEqual([self.set(rto=x).status_code for x in (-1, 1.5, "60", None)], [422] * 4)
        self.assertEqual([self.set(role=r).status_code for r in ("admin", "auditor")], [403, 403])
        self.assertEqual(self.set(version=9, rto=5).status_code, 409)
        self.assertEqual(self.c.put("/api/v1/assets/merchant-portal", json=self.change("merchant-portal", mtd_minutes=119), headers=self.as_["admin"]).status_code, 422)
        self.assertEqual(self.c.put("/api/v1/assets/merchant-portal", json=self.change("merchant-portal", mtd_minutes=121), headers=self.as_["admin"]).status_code, 200)

    def test_the_database_holds_the_rule_too(self):
        with db.reading() as c:
            for sql in ("UPDATE recovery SET rto_minutes = 1000 WHERE asset_id = 'pay-api'", "UPDATE assets SET mtd_minutes = 24 WHERE asset_id = 'pay-api'", "INSERT INTO recovery VALUES ('staff-wiki', 4320, 1, 0, 1, 'x', 'x')"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "must not exceed MTD"):
                    c.execute(sql)

    def test_data_loss_is_a_separate_question(self):
        r = self.row("recon-db")["result"]
        self.assertEqual((r["recovery_time"]["passed"], r["recovery_point"]["passed"]), (True, False))
        self.assertEqual(self.set("recon-db", 120, 60, 10).status_code, 200)
        self.assertTrue(self.row("recon-db")["result"]["passed"])

    def test_sites(self):
        site = {a["asset_id"]: (a["site"]["id"], a["paid"]) for a in self.get("continuity?budget=100000").json()["assets"]}
        self.assertEqual(site, {"dc01": ("hot", True), "edge-fw": ("hot", False), "pay-api": ("mirrored", False), "backup01": ("warm", True), "merchant-portal": ("hot", False), "recon-db": ("hot", False),
                                "build01": ("shared", False), "onboarding-web": ("shared", False), "support-assistant": ("warm", False), "staff-wiki": ("cold", False)})
        self.assertEqual(self.row("pay-api")["left"], 20)
        self.assertEqual([w["name"] for w in self.row("pay-api")["waits_for"]], ["Reconciliation database"])
        tier2 = {"mtd_minutes": 800, "criticality_tier": 2}
        self.assertEqual([continuity.site_for(tier2 | x, None)[0]["id"] for x in ({}, {"criticality_tier": 3}, {"mtd_minutes": 4320}, {"mtd_minutes": 29})], ["warm", "shared", "cold", "mirrored"])
        self.assertIsNone(continuity.site_for(tier2 | {"mtd_minutes": 0}, None)[0])


PORTAL, GOAL = {"mtd_minutes": 120, "name": "Portal"}, {"rto_minutes": 60}


def kinds(*clauses):
    return {(f["kind"], f["clause"]) for f in contracts.audit([{"number": str(i + 1), "text": t} for i, t in enumerate(clauses)], PORTAL, GOAL)}


class Contracts(Base):
    def sample(self, name):
        return contracts.audit(read(ROOT / f"data/samples/hosting-contract-{name}.txt", every=True)["parts"], PORTAL, GOAL)

    def test_the_two_invented_contracts(self):
        weak = {(f["kind"], f["clause"]) for f in self.sample("weak")}
        self.assertLessEqual({("unenforceable", x) for x in ("1.2", "2.1", "2.2", "4.1", "4.2", "6.1")} | {("vague", x) for x in ("2.1", "3.1", "5.1")} | {("too_weak", "2.1"), ("too_weak", "5.2")}, weak)
        self.assertEqual({f["kind"] for f in self.sample("strong")}, {"fits"})

    def test_every_quote_is_word_for_word(self):
        for name in ("weak", "strong"):
            parts = {p["number"]: p["text"] for p in read(ROOT / f"data/samples/hosting-contract-{name}.txt", every=True)["parts"]}
            for f in self.sample(name):
                if f["quote"]:
                    self.assertIn(f["quote"], parts[f["clause"]])

    def test_numbers(self):
        """99.7% of a 30-day month leaves 129.6 minutes, 99.8% leaves 86.4. The portal bears 120."""
        self.assertIn(("too_weak", "1"), kinds("The platform shall be available 99.7% of each month."))
        self.assertIn(("fits", "1"), kinds("The platform shall be available 99.8% of each month."))
        self.assertIn(("too_weak", "1"), kinds("The Supplier shall restore the service within two hours."))
        self.assertIn(("fits", "1"), kinds("The Supplier shall restore the service within one hour."))
        self.assertIn(("fits", "1"), kinds("Uptime in a month is at least 99.95%. If it is less than 99.95% but equal to or greater than 99.0%, the Supplier shall credit 10%."))

    def test_harmless_sentences_raise_nothing(self):
        flagged = {c for k, c in kinds("Service credits may not be transferred to another account.", "The Customer may change its contact person at any time.", "Invoices are available on request.", "Planned maintenance of up to 60 minutes per month is excluded.") if k != "missing"}
        self.assertEqual(flagged, set())

    def test_upload(self):
        send = lambda body, role="analyst", asset="pay-api", name="New supplier": self.c.post("/api/v1/contracts", params={"name": name, "asset_id": asset}, content=body, headers=self.as_[role]).status_code      # noqa: E731
        text = b"1. The Supplier will use best efforts to keep the platform running.\n2. The Supplier shall repair it as soon as possible.\n"
        self.assertEqual([send(text, "auditor"), send(text, asset="nothing"), send(b""), send(b"\x00\x01"), send(text), send(text)], [403, 404, 400, 422, 201, 409])
        self.assertEqual(self.get("contracts").json()[0]["asset"], "Payment API")


class Breaches(Base):
    def setUp(self):
        super().setUp()
        self.now = at("2026-12-20T12:00:00")
        self.clock = patch("grc.breach.clock", lambda: self.now)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def body(self, **more):
        return {"asset_id": "merchant-portal", "aware_at": "2026-12-20T10:00:00Z", "laws": ["GDPR", "PDPL"], "risk": "high", "national_security": False, "personal_data": True, "summary": "A merchant saw another report", "version": 0, "reason": "The logs show it"} | more

    def open(self, role="analyst", **more):
        return self.c.post("/api/v1/breaches", json=self.body(**more), headers=self.as_[role])

    def edit(self, **more):
        return self.c.put("/api/v1/breaches/BREACH-001", json=self.body(**more), headers=self.as_["analyst"]).status_code

    def steps(self):
        return {s["id"]: s for s in self.get("breaches").json()["breaches"][0]["steps"]}

    def done(self, step, when="2026-12-20T11:00:00Z", role="analyst", seen=None):
        return self.c.put("/api/v1/breaches/BREACH-001/steps", json={"step": step, "done_at": when, "note": "Report 17", "seen": self.steps()[step]["seen"] if seen is None else seen}, headers=self.as_[role]).status_code

    def test_legal_deadlines(self):
        self.assertEqual(self.open().status_code, 201)
        s = self.steps()
        self.assertEqual((s["gdpr_authority"]["due"], s["pdpl_center"]["due"]), ("2026-12-23T10:00:00Z",) * 2)
        self.assertEqual((s["gdpr_people"]["at_once"], s["pdpl_people"]["state"]), (True, "waiting"))
        self.now = at("2026-12-23T10:00:01")
        self.assertEqual(self.steps()["gdpr_authority"]["state"], "late")
        self.assertEqual([self.done("gdpr_authority", "2026-12-23T10:00:00Z"), self.done("pdpl_center", "2026-12-23T10:00:01Z")], [200, 200])
        s = self.steps()
        self.assertEqual((s["gdpr_authority"]["state"], s["pdpl_center"]["state"]), ("done", "done_late"))
        # Reported on Wednesday 23 December. Working days: Thursday, Sunday, Monday 28. Midnight in Cairo is 22:00 UTC in winter.
        self.assertEqual((s["pdpl_people"]["state"], s["pdpl_people"]["due"]), ("open", "2026-12-28T21:59:59Z"))

    def test_working_days_in_egypt(self):
        for start, want in (("2026-12-24T08:00:00", "2026-12-29"), ("2026-12-25T08:00:00", "2026-12-29"), ("2026-12-27T08:00:00", "2026-12-30"), ("2026-12-26T22:30:00", "2026-12-30")):      # the last is already Sunday in Cairo
            self.assertEqual(str(breach.working_days(at(start), 3).date()), want, start)
        self.assertEqual(breach.stamp(breach.working_days(at("2026-07-05T08:00:00"), 3)), "2026-07-08T20:59:59Z")      # summer time

    def test_what_is_needed_depends_on_the_judgement(self):
        self.open(risk="unlikely")
        s = self.steps()
        self.assertEqual((s["gdpr_authority"]["state"], "gdpr_people" in s, s["pdpl_center"]["state"]), ("not_needed", False, "open"))      # the Egyptian law has no such exception
        self.assertEqual(self.edit(version=1, national_security=True, laws=["PDPL"]), 200)
        s = self.steps()
        self.assertEqual((s["pdpl_center"]["at_once"], s["pdpl_center"]["state"], "gdpr_authority" in s), (True, "late", False))
        self.assertEqual(self.edit(version=2, personal_data=False, laws=[]), 200)
        self.assertEqual(self.get("breaches").json()["breaches"][0]["steps"], [])

    def test_refusals_and_corrections(self):
        self.assertEqual([self.open(r).status_code for r in ("admin", "auditor")], [403, 403])
        self.assertEqual([self.open(**x).status_code for x in ({"aware_at": "2026-12-20T13:00:00Z"}, {"aware_at": "2026-12-20T10:00:00"}, {"aware_at": "yesterday afternoon"}, {"laws": []}, {"laws": ["CCPA"]}, {"asset_id": "nothing"}, {"incident_id": "nothing"})], [422] * 7)
        self.open()
        self.assertEqual([self.done("open", x) for x in ("2026-12-20T09:00:00Z", "2026-12-21T09:00:00Z", None, "2026-12-20T10:20:00Z")], [422, 422, 422, 200])
        self.assertEqual([self.done("open", seen=0), self.done("open", role="auditor")], [409, 403])
        self.assertEqual(self.steps()["open"]["state"], "done")      # tier 2 has 30 minutes
        self.assertEqual((self.done("open", None), self.steps()["open"]["record"]), (200, None))
        self.assertEqual(self.edit(version=1, closed=True), 409)      # steps are still open

    def test_a_case_closes_when_everything_is_done(self):
        self.open(laws=["PDPL"])
        for s in ("open", "evidence", "stopped", "management", "judge", "statement", "pdpl_center"):
            self.assertEqual(self.done(s), 200)
        self.assertEqual([self.edit(version=1, laws=["PDPL"], closed=True), self.done("pdpl_people"), self.edit(version=1, laws=["PDPL"], closed=True), self.edit(version=1, laws=["PDPL"], closed=True)], [409, 200, 200, 409])


class Reviews(Base):
    def setUp(self):
        super().setUp()
        self.as_["ciso2"] = bearer(people.add("Second Ciso", "ciso"))
        for stage in ("attack", "containment", "fix"):
            for name, route, _, media in load_mock.STAGES[stage]:
                self.assertLess(self.post(route, name, RED if route == FINDING_ROUTE else BLUE, media).status_code, 300)

    def one(self):
        return self.get("reviews").json()[0]

    def write(self, role="analyst", **more):
        x = self.one()
        return self.c.put(f"/api/v1/reviews/{x['incident_id']}", json={"cause": "The portal trusted the grant alone", "lessons": "Blue was fast. The check was missing", "accepted": ["control-CTRL-001"], "basis": x["basis"], "seen": x["review"]["n"] if x["review"] else 0} | more, headers=self.as_[role]).status_code

    def approve(self, role="ciso", **more):
        x = self.one()
        return self.c.put(f"/api/v1/reviews/{x['incident_id']}/approval", json={"reason": "Clear and complete", "mark": x["review"]["mark"] if x["review"] else "0" * 64} | more, headers=self.as_[role]).status_code

    def test_the_draft(self):
        """Tier 2: detect within 15 minutes and contain within 60. Recovery must fit RTO 60 + WRT 30. Blue took 1, 3 and 58 minutes."""
        f = self.one()["facts"]
        self.assertEqual([(m["seconds"], m["limit"], m["met"]) for m in f["measures"]], [(60, 15, True), (180, 60, True), (3480, 90, True)])
        self.assertEqual({a["id"] for a in f["advice"]}, {"control-CTRL-001", "retest", "risk-RISK-001", "risk-RISK-006", "judge"})
        self.assertEqual([t["at"] for t in f["timeline"]], sorted(t["at"] for t in f["timeline"]))
        self.c.put("/api/v1/continuity/merchant-portal", json={"rto_minutes": 40, "wrt_minutes": 10, "data_loss_minutes": 15, "version": 1, "reason": "Stricter now"}, headers=self.as_["analyst"])
        self.assertEqual([m["met"] for m in self.one()["facts"]["measures"]], [True, True, False])      # 58 minutes is more than 50
        self.assertIn("recover", {a["id"] for a in self.one()["facts"]["advice"]})

    def test_writing_and_approving(self):
        self.assertEqual([self.approve(), self.write("auditor"), self.write(accepted=["invented"]), self.write(basis="0" * 64), self.write(cause="?")], [404, 403, 422, 409, 422])
        self.assertEqual([self.write("ciso"), self.approve("ciso"), self.approve("analyst"), self.approve("ciso2", mark="0" * 64), self.approve("ciso2"), self.approve("ciso2")], [200, 403, 403, 409, 200, 409])
        self.assertFalse(self.one()["outdated"])
        self.assertEqual(self.c.post("/api/v1/breaches", headers=self.as_["analyst"], json={"asset_id": "merchant-portal", "incident_id": self.one()["incident_id"], "aware_at": "2026-12-23T12:02:00Z", "laws": [], "risk": "unknown", "national_security": False, "personal_data": False, "summary": "Only test records were visible", "version": 0, "reason": "Checked with the owner"}).status_code, 201)
        self.assertTrue(self.one()["outdated"])
        self.assertNotIn("judge", {a["id"] for a in self.one()["facts"]["advice"]})
        self.assertEqual(self.write(), 200)
        self.assertIsNone(self.one()["review"]["approval"])

    def test_the_report_is_safe(self):
        self.write(cause="<script>alert(1)</script> in the portal")
        page = self.get(f"reviews/{self.one()['incident_id']}/report").text
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
