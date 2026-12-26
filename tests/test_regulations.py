"""Uploading a regulation, mapping it, and deciding about the proposals."""
import json
import sqlite3
from unittest.mock import patch

from grc import db, regulations
from grc.duties import compare, conflict, gap, understand
from grc.team import FINDING_ROUTE, ROOT
from tests.test_base import RED, Base, unittest

SAMPLES = ROOT / "data/samples"


def relation(a, b):
    found = compare(understand(a), understand(b))
    return found and found["relation"]


class Rules(unittest.TestCase):
    def test_relations_follow_duties_not_wording(self):
        logs = "Audit logs must be retained for at least 12 months."
        self.assertEqual(relation(logs, "Audit logs must be retained for at least one year."), "equivalent")
        self.assertEqual(relation(logs, logs), "equivalent")
        self.assertEqual(relation(logs, "Audit logs must be retained for at least 5 years."), "overlapping")
        self.assertEqual(relation(logs, "Audit logs must be retained for at least 12 months and reviewed every week."), "partial")
        self.assertIsNone(relation("The firm must report a personal data breach to the authority within 72 hours.", "The firm must report a change of address to the authority within 72 hours."))
        self.assertIsNone(relation("Protect logs from unauthorized deletion.", "Personal data must be deleted on request."))

    def test_the_stricter_side_is_named(self):
        found = compare(understand("Report a data breach to the authority within 24 hours."), understand("Report a data breach to the authority within 72 hours."), "A", "B")
        self.assertIn("A is stricter", " ".join(found["reasons"]))

    def test_conflicts(self):
        keep, erase = understand("Audit logs with customer names must be kept for five years."), understand("Personal data must be erased within 30 days of a request.")
        self.assertTrue(conflict(keep, erase, "A", "B")["certain"])
        self.assertFalse(conflict(understand("Audit logs must be kept for five years."), erase, "A", "B")["certain"])
        self.assertIsNone(conflict(understand("Audit logs must be kept for 7 days."), erase, "A", "B"))
        self.assertIsNone(conflict(erase, erase, "A", "B"))

    def test_gap_compares_times_and_scope(self):
        need = understand("Audit logs must be kept for at least five years.")
        state = lambda text: gap(need, [("C", understand(text), "Logs")])[0]["state"]  # noqa: E731
        self.assertEqual([state("Audit logs are kept for 12 months."), state("Audit logs are kept for 6 years."), state("Doors are locked.")], ["partial", "covered", "missing"])

    def test_each_time_goes_to_its_own_duty(self):
        duties = understand("A firm shall make backup copies every day and shall test the recovery of these backups every 6 months.")["duties"]
        self.assertEqual({k: [x["words"] for x in d["limits"]] for k, d in duties.items()}, {"backup": ["every day"], "test_recovery": ["every 6 months"]})

    def test_every_quote_is_word_for_word(self):
        for f in json.loads((ROOT / "data/frameworks.json").read_text()):
            for number, _, text in f["clauses"]:
                for duty in understand(text)["duties"].values():
                    self.assertIn(duty["quote"], text, number)


class Regulations(Base):
    def add(self, name="payment-data-regulation.pdf", document_id="SDPS-REG", role="analyst", content=None):
        return self.c.post("/api/v1/documents", params={"document_id": document_id, "name": "Payment regulation"}, content=content if content is not None else (SAMPLES / name).read_bytes(), headers=self.as_[role])

    def clause(self, number, document_id="SDPS-REG"):
        return next(c for c in self.get(f"documents/{document_id}").json()["clauses"] if c["number"] == number)

    def decide(self, number, to, decided, kind="mapping", role="ciso", seen=0):
        return self.c.put("/api/v1/decisions", headers=self.as_[role], json={"kind": kind, "a": {"document_id": "SDPS-REG", "number": number}, "b": {"document_id": to[0], "number": to[1]}, "decided": decided, "reason": "Read both texts", "seen": seen})

    def test_seven_frameworks_are_loaded_and_labelled(self):
        kinds = {d["name"]: d["kind"] for d in self.get("documents").json()}
        self.assertEqual(kinds, {"NIST SP 800-53": "official", "NIST SP 800-30": "official", "GDPR": "official", "ISO/IEC 27001": "summary", "ISO/IEC 42001": "summary", "PCI DSS": "summary", "Egypt PDPL": "summary"})

    def test_upload_to_report(self):
        self.assertEqual(self.add().json(), {"document_id": "SDPS-REG", "parts": 17, "pages": 3, "split_by": "headings"})
        breach = self.clause("Art. 6(1)")
        self.assertEqual(breach["pages"], [2])
        link = next(x for x in breach["links"] if x["to"]["document_id"] == "GDPR")
        self.assertEqual((link["to"]["number"], link["proposal"]["relation"]), ("Art. 33(1)", "overlapping"))
        self.assertIn("is stricter", " ".join(link["proposal"]["reasons"]))
        keep = self.clause("Art. 4(2)")
        self.assertEqual({x["to"]["document"] for x in keep["conflicts"]}, {"GDPR", "Egypt PDPL"})
        self.assertTrue(any("Art. 17(3)(b)" in w["where"] for x in keep["conflicts"] for w in x["ways_out"]))
        self.assertEqual(self.clause("Art. 12")["state"], "not_understood")
        report = self.get("documents/SDPS-REG/report").text
        for text in ("Art. 6(1), page 2", "Possible conflict", "Waiting for a decision", "own summary, not official text", "A person must read it"):
            self.assertIn(text, report)

    def test_who_may_do_what(self):
        self.assertEqual([self.add(role=r).status_code for r in ("admin", "ciso", "auditor", "analyst")], [403, 403, 403, 201])
        self.assertEqual([self.decide("Art. 6(1)", ("GDPR", "Art. 33(1)"), "overlapping", role=r).status_code for r in ("admin", "auditor", "analyst")], [403, 403, 200])
        self.assertEqual([self.decide("Art. 4(2)", ("GDPR", "Art. 17(1)"), "real", "conflict", r).status_code for r in ("analyst", "auditor", "ciso")], [403, 403, 200])
        for path in ("documents", "documents/GDPR", "documents/GDPR/report", "controls", "duties", "quality", "clauses?find=breach"):
            self.assertEqual(self.c.get(f"/api/v1/{path}").status_code, 401, path)

    def test_decisions_are_kept_and_a_stale_one_is_refused(self):
        self.add()
        self.assertEqual(self.decide("Art. 6(1)", ("GDPR", "Art. 33(1)"), "partial").status_code, 200)
        self.assertEqual(self.decide("Art. 6(1)", ("GDPR", "Art. 33(1)"), "equivalent").status_code, 409)
        link = next(x for x in self.clause("Art. 6(1)")["links"] if x["to"]["document_id"] == "GDPR")
        self.assertEqual((link["decision"]["decided"], link["decision"]["proposed"], link["decision"]["who"]), ("partial", "overlapping", "Test ciso"))
        # the same decision is seen from the other document
        other = next(x for x in self.clause("Art. 33(1)", "GDPR")["links"] if x["to"]["document_id"] == "SDPS-REG")
        self.assertEqual(other["decision"]["decided"], "partial")
        with db.changing() as d, self.assertRaises(sqlite3.IntegrityError):
            d.execute("UPDATE decisions SET decided = 'equivalent'")
        for bad in (("Art. 99", ("GDPR", "Art. 33(1)"), "partial"), ("Art. 6(1)", ("GDPR", "Art. 99"), "partial")):
            self.assertEqual(self.decide(*bad).status_code, 404)
        self.assertEqual(self.decide("Art. 6(1)", ("GDPR", "Art. 34(1)"), "real").status_code, 400)
        self.assertEqual(self.decide("Art. 6(1)", ("SDPS-REG", "Art. 6(2)"), "partial").status_code, 400)

    def test_a_person_can_correct_a_reading_and_add_a_missed_link(self):
        self.add()
        body = {"number": "Art. 12", "duties": ["tell_other"], "reason": "Paying is a duty to the authority", "seen": 0}
        put = lambda b, role="analyst": self.c.put("/api/v1/documents/SDPS-REG/reading", json=b, headers=self.as_[role]).status_code  # noqa: E731
        self.assertEqual([put(body, "auditor"), put(body | {"duties": ["fly"]}), put(body), put(body)], [403, 422, 200, 409])
        clause = self.clause("Art. 12")
        self.assertEqual((clause["state"], clause["read_by"]["who"], clause["specific"]), ("read", "Test analyst", True))
        self.assertEqual(self.decide("Art. 12", ("GDPR", "Art. 44"), "partial").status_code, 200)
        self.assertIsNone(self.clause("Art. 12")["links"][0]["proposal"])
        self.assertFalse(self.clause("Art. 12")["specific"])

    def test_a_red_finding_contradicts_the_control(self):
        self.add()
        broken = lambda: [c["id"] for c in self.get("controls").json() if c["broken_by"]]  # noqa: E731
        self.assertEqual(broken(), [])
        self.assertEqual(self.post(FINDING_ROUTE, "finding.json", RED).status_code, 201)
        self.assertEqual(broken(), ["CTRL-001"])
        self.assertTrue(any(x["broken_by"] and x["risk_names"] for x in self.clause("Art. 3")["trace"]["controls"]))

    def test_bad_files_are_refused_and_logged(self):
        for content, why in ((b"", "empty"), (b"\x89PNG\0\0", "neither"), (b"%PDF-1.4 broken", "cannot be used"), (b"Hello there.", "no numbered parts"), ("يجب على المؤسسة حماية البيانات الشخصية".encode() * 9, "Arabic")):
            r = self.add(content=content)
            self.assertIn(r.status_code, (400, 422), why)
            self.assertIn(why, r.json()["detail"])
        with patch.object(regulations, "MOST_BYTES", 10):
            self.assertEqual(self.add().status_code, 413)
        self.assertEqual(self.add(document_id="../x").status_code, 400)
        self.assertEqual([self.add().status_code, self.add(document_id="OTHER").status_code, self.add("erasure-rule.pdf").status_code], [201, 409, 409])
        self.assertGreater(self.get("activity?find=refused").json()["matching"], 2)

    def test_uploaded_text_cannot_become_page_code(self):
        text = b"1. A firm must keep <script>alert(1)</script> audit logs for 5 years.\n2. A firm must <img src=x onerror=alert(1)> encrypt data."
        self.assertEqual(self.add(content=text).status_code, 201)
        report = self.get("documents/SDPS-REG/report").text
        self.assertNotIn("<script", report)
        self.assertNotIn("<img", report)

    def test_uploads_can_be_searched_and_map_to_each_other(self):
        self.add()
        self.add("audit-retention-circular.pdf", "NPDA-CIRC")
        self.assertIn("SDPS-REG", {c["document_id"] for c in self.get("clauses?find=settlement report").json()["clauses"]})
        self.assertEqual(self.get("clauses?find=GDPR Art. 33").json()["clauses"][0]["number"], "Art. 33(1)")
        self.assertIn("NPDA-CIRC", {x["to"]["document_id"] for x in self.clause("Art. 4(2)")["links"]})

    def test_measured_quality(self):
        q = self.get("quality").json()
        self.assertGreaterEqual(q["real"]["duties"]["recall"], 0.9)
        self.assertEqual(q["real"]["parts_read_right"], 56)
        self.assertEqual([s["parts_extra"] for s in q["samples"]], [0, 0])
