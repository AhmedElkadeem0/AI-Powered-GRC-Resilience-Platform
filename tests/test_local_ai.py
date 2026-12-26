"""Search by meaning, drafts of the local AI, editable dependencies and weights. The model itself is replaced here, so no test needs Ollama."""
import json
import os
import sqlite3
import time
from unittest.mock import patch

import httpx

from grc import db, local_ai, methods
from tests.test_base import Base, unittest

TOPICS = ("breach", "log", "backup")


def fake(said=None, down=False):
    """Vectors that only know three topics, and a fixed answer of the language model."""
    def post(route, body, timeout):
        if down:
            raise httpx.ConnectError("away")
        if route == "embed":
            return {"embeddings": [[float(t in x.lower()) for t in TOPICS] + [0.1] for x in body["input"]]}
        return {"message": {"content": said if isinstance(said, str) else json.dumps(said)}}
    return patch.object(local_ai, "post", post)


class WithAI(Base):
    def setUp(self):
        super().setUp()
        on = patch.dict(os.environ, {"GRC_OLLAMA": "http://127.0.0.1:11434"})
        on.start()
        self.addCleanup(on.stop)

    def draft(self, path, body=None, role="analyst"):
        r = self.c.post(f"/api/v1/ai/{path}", json=body, headers=self.as_[role])
        self.assertEqual(r.status_code, 202, r.text)
        for _ in range(200):
            d = self.get("ai/draft", role).json()
            if not d["running"]:
                return d
            time.sleep(0.02)
        self.fail("the draft never ended")


class Search(WithAI):
    def test_meaning_first_and_words_when_the_ai_is_away(self):
        with fake():
            local_ai.fill()
            r = self.get("clauses?find=backup please").json()
            self.assertEqual(r["how"], "meaning")
            self.assertIn("backup", (r["clauses"][0]["title"] + r["clauses"][0]["text"]).lower())
            self.assertEqual(self.get("clauses?find=GDPR Art. 33").json()["clauses"][0]["number"], "Art. 33(1)")
        with fake(down=True):
            r = self.get("clauses?find=backup").json()
            self.assertEqual((r["how"], bool(r["clauses"])), ("words", True))

    def test_half_read_documents_are_not_searched_by_meaning(self):
        with fake():
            local_ai.fill()
            with db.changing() as c:
                c.execute("DELETE FROM vectors WHERE number = 'Art. 44'")
            with patch.object(local_ai, "learn", lambda: None):
                self.assertEqual(self.get("clauses?find=backup").json()["how"], "words")

    def test_an_uploaded_rule_is_found_too(self):
        with fake():
            local_ai.fill()
            r = self.c.post("/api/v1/documents?document_id=NEW-RULE&name=New%20Rule", content=b"New Rule\nArticle 1\nThe company shall make a backup of its breach log.\n", headers=self.as_["analyst"] | {"Content-Type": "text/plain"})
            self.assertEqual(r.status_code, 201, r.text)
            local_ai.fill()
            self.assertEqual(self.get("clauses?find=backup breach log").json()["clauses"][0]["document_id"], "NEW-RULE")

    def test_only_this_computer(self):
        for url in ("https://example.com", "http://example.com:11434", "http://127.0.0.1@example.com", "http://127.0.0.1:11434/x", "http://192.168.1.5:11434"):
            with patch.dict(os.environ, {"GRC_OLLAMA": url}), self.assertRaises(RuntimeError, msg=url):
                local_ai.address()

    def test_off_means_off(self):
        with patch.dict(os.environ, {"GRC_OLLAMA": ""}):
            self.assertEqual(self.c.post("/api/v1/ai/threats/pay-api", headers=self.as_["analyst"]).status_code, 409)
            self.assertFalse(self.get("me").json()["local_ai"])


class Drafts(WithAI):
    def test_threats_must_come_through_a_real_dependency(self):
        good = {"stride": "spoofing", "through": "edge-fw", "text": "Someone sends requests with a false address."}
        with fake({"threats": [good, good, good | {"through": "backup01"}, good | {"stride": "magic"}, good | {"stride": "tampering", "text": "Short."}]}):
            r = self.draft("threats/pay-api")["result"]
        self.assertEqual((r["threats"], r["refused"]), ([good], 4))
        self.assertEqual(self.c.post("/api/v1/ai/threats/dc01", headers=self.as_["analyst"]).status_code, 409)      # it needs nothing
        self.assertEqual(self.c.post("/api/v1/ai/threats/pay-api", headers=self.as_["auditor"]).status_code, 403)

    def test_trouble_is_explained(self):
        with fake("not json"):
            self.assertIn("could not be used", self.draft("threats/pay-api")["problem"])
        with fake(down=True):
            self.assertIn("Ollama did not answer", self.draft("threats/pay-api")["problem"])
        self.assertIsNone(self.get("ai/draft", "ciso").json())      # nobody else sees it

    def test_nothing_close_is_said(self):
        with fake():
            local_ai.fill()
            for likeness, close in ((0.29, False), (0.31, True)):
                with patch.object(local_ai, "nearest", lambda d, q, x=likeness: [(x, ("GDPR", "Art. 44"))]):
                    self.assertEqual(self.get("clauses?find=Which colour has the door").json()["close"], close)

    def test_one_at_a_time(self):
        with local_ai.thinking:
            self.assertEqual(self.c.post("/api/v1/ai/threats/pay-api", headers=self.as_["analyst"]).status_code, 409)


class Dependencies(Base):
    def edit(self, asset_id="staff-wiki", role="analyst", **more):
        x = next(a for a in self.get("architecture").json()["assets"] if a["asset_id"] == asset_id)
        return self.c.put(f"/api/v1/architecture/{asset_id}", json={"outside": x["outside"], "needs": x["needs"], "seen": x["recorded"], "reason": "Checked with the owner"} | more, headers=self.as_[role]).status_code

    def stops(self, asset_id):
        return next(a for a in self.get("architecture").json()["assets"] if a["asset_id"] == asset_id)["stops"]

    def test_a_change_moves_the_single_points_of_failure(self):
        self.assertNotIn("staff-wiki", self.stops("backup01"))
        self.assertEqual(self.edit(needs=[["dc01"], ["backup01"]]), 200)
        self.assertIn("staff-wiki", self.stops("backup01"))
        self.assertEqual(self.edit(needs=[["dc01", "backup01"]]), 200)      # now either one is enough
        self.assertNotIn("staff-wiki", self.stops("backup01"))

    def test_refusals(self):
        self.assertEqual([self.edit(role="auditor"), self.edit(), self.edit(needs=[["staff-wiki"]]), self.edit(needs=[["nothing"]]), self.edit(needs=[[]]), self.edit(needs=[], seen=99)], [403, 422, 422, 422, 422, 409])
        with db.reading() as c, self.assertRaises(sqlite3.IntegrityError):
            c.execute("UPDATE dependencies SET who = 'x'")


class Weights(Base):
    def save(self, role="ciso", seen=None, **more):
        w = self.get("risks").json()["weights"]
        return self.c.put("/api/v1/risk-weights", json=w["content"] | {"reason": "Agreed by the board", "seen": w["n"] if seen is None else seen} | more, headers=self.as_[role]).status_code

    def test_new_weights_score_every_risk_again(self):
        areas = dict.fromkeys(methods.AREAS, 0)
        self.assertEqual([self.save("analyst"), self.save(), self.save(likelihood={"tried": 50, "succeeds": 60}), self.save(impact=areas), self.save(ranks=areas | {"legal": 4}), self.save(seen=5)], [403, 422, 422, 422, 422, 409])
        before = {r["risk_id"]: r["scores"] for r in self.get("risks").json()["risks"]}
        self.assertEqual(self.save(likelihood={"tried": 100, "succeeds": 0}, impact=areas | {"legal": 100}), 200)
        v = self.get("risks").json()
        for r in v["risks"]:
            got, tried, i = r["scores"]["iso-27005"]["residual"], r["tried"], r["impact"]
            self.assertAlmostEqual(got["score"], tried * (i["legal"] + max(i.values())) / 2, delta=0.051)
            self.assertEqual(r["scores"]["nist-800-30"], before[r["risk_id"]]["nist-800-30"])
        self.assertIn("100% tried", " ".join(v["methods"]["iso-27005"]["weights"]))
        self.assertTrue(any("changed the weights" in h["cause"] for r in v["risks"] for h in r["history"]))
        self.assertEqual(self.save(ranks={"confidentiality": 1, "integrity": 2, "availability": 3, "legal": 4}), 200)
        self.assertIn("legal duties 4", " ".join(self.get("risks").json()["methods"]["octave-allegro"]["weights"]))


if __name__ == "__main__":
    unittest.main()
