"""The hosted second reader, with invented answers. Nothing here leaves the machine."""
import json
import os
import time
from unittest.mock import patch

import httpx

from grc import second_reader
from grc.regulations import merge
from tests.test_base import Base, unittest

TEXT = b"1. A firm must keep customers\xe2\x80\x99 records secret and encrypted.\n2. A firm must rehearse how it gets going again after a fire.\n3. A firm must pay a fee."
KEY = "invented-key-for-tests"
ON = {"GRC_AI": "qwen", "QWEN_BASE_URL": "https://model.example/v1", "QWEN_MODEL": "Qwen-test", "QWEN_API_KEY": KEY}


def answer(*duties, status=200, headers=None):
    content = json.dumps({"duties": [{"label": k, "quote": q} for k, q in duties]})
    return httpx.Response(status, headers=headers, json={"choices": [{"message": {"content": content}}]})


def model(url, json, **_):
    text = json["messages"][1]["content"]
    if "encrypted" in text:
        return answer(("encrypt", "keep customers' records secret and encrypted"), ("officer", "appoint a data officer"), ("fly", "A firm must keep"))
    return answer(("test_recovery", "rehearse how it gets going")) if "fire" in text else answer()


class Checks(unittest.TestCase):
    def test_only_known_labels_with_real_quotes_are_accepted(self):
        text = "Keep  customers’ records\nencrypted at all times."
        good = json.dumps({"duties": [{"label": "encrypt", "quote": "customers' records encrypted"}, {"label": "erase", "quote": "delete the records"}, {"label": "keep", "quote": "Keep"}, {"label": ["x"], "quote": 3}]})
        self.assertEqual(second_reader.check(f"<think>{{}}</think>```json\n{good}\n```", text), ({"encrypt": "customers’ records\nencrypted"}, 3))
        for bad in ("", "no", "[]", "{}", '{"duties": 3}', '{"duties": [1]}', '{"duties": [{"label": "keep"}]}'):
            with self.assertRaises(second_reader.NoAnswer):
                second_reader.check(bad, text)

    def test_settings(self):
        with patch.dict(os.environ, {"GRC_AI": ""}):
            self.assertIsNone(second_reader.settings())
        with patch.dict(os.environ, ON):
            self.assertEqual(second_reader.settings()[2], "model.example")
        for wrong in ({"GRC_AI": "other"}, {"QWEN_API_KEY": ""}, {"QWEN_BASE_URL": "http://model.example"}, {"QWEN_BASE_URL": "https://a:b@model.example"}, {"QWEN_BASE_URL": "https://model.example/?key=1"}):
            with patch.dict(os.environ, ON | wrong), self.assertRaises(RuntimeError) as caught:
                second_reader.settings()
            self.assertNotIn(KEY, str(caught.exception))

    def test_it_waits_when_told_to_and_gives_up_on_a_wrong_key(self):
        with patch.dict(os.environ, ON), patch("time.sleep") as sleep:
            with patch("httpx.post", side_effect=[answer(status=429, headers={"Retry-After": "7"}), answer(("encrypt", "must be encrypted"))]):
                self.assertEqual(second_reader.ask("It must be encrypted")[0], {"encrypt": "must be encrypted"})
            sleep.assert_called_once_with(7)
            with patch("httpx.post", return_value=answer(status=401)) as post, self.assertRaises(second_reader.NoAnswer) as caught:
                second_reader.ask("x")
            self.assertEqual((post.call_count, KEY in str(caught.exception)), (1, False))


class Merging(unittest.TestCase):
    def test_a_time_only_the_second_reader_saw_is_kept(self):
        year, day = [{"kind": "every", "hours": 8760, "words": "once a year"}], [{"kind": "every", "hours": 24, "words": "every day"}]
        duty = lambda x: {"quote": "q", "forbidden": False, "limits": x}  # noqa: E731
        self.assertEqual([merge(duty([]), duty(year))["limits"], merge(duty(day), duty(year))["limits"], merge(None, duty([]))["by"], merge(duty([]), None)["by"]], [year, day, "ai", "rules"])


class Off(Base):
    env = {"GRC_AI": "off"}

    def test_nothing_is_sent_when_off(self):
        with patch("httpx.post") as post:
            self.assertEqual(self.c.post("/api/v1/documents/GDPR/second-reading", headers=self.as_["analyst"]).status_code, 409)
        post.assert_not_called()
        self.assertIsNone(self.get("me").json()["second_reader"])


class On(Base):
    env = ON

    def setUp(self):
        super().setUp()
        r = self.c.post("/api/v1/documents", params={"document_id": "FIRM", "name": "Firm rule"}, content=TEXT, headers=self.as_["analyst"])
        self.assertEqual(r.status_code, 201)

    def ask(self, role="analyst", document="FIRM"):
        return self.c.post(f"/api/v1/documents/{document}/second-reading", headers=self.as_[role])

    def wait(self):
        for _ in range(100):
            state = self.get("documents/FIRM/second-reading").json()
            if not state["running"]:
                return state
            time.sleep(0.05)
        self.fail("still running")

    def parts(self):
        return {c["number"]: c for c in self.get("documents/FIRM").json()["clauses"]}

    def test_two_readers(self):
        before = self.parts()
        with patch("httpx.post", side_effect=model) as post:
            self.assertEqual([self.ask(r).status_code for r in ("admin", "ciso", "auditor")] + [self.ask(document="NOPE").status_code], [403, 403, 403, 404])
            self.assertEqual(post.call_count, 0)      # uploading alone sends nothing
            self.assertEqual(self.ask().status_code, 202)
            state = self.wait()
            self.assertEqual((state["read"], state["left"], post.call_count), (3, 0, 3))
            self.assertEqual(self.ask().status_code, 409)      # nothing is sent twice
        after = self.parts()
        by = lambda number: {d["key"]: d["by"] for d in after[number]["duties"]}  # noqa: E731
        self.assertEqual(by("1")["encrypt"], "both")
        self.assertNotIn("officer", by("1"))
        self.assertEqual((before["2"]["state"], by("2")["test_recovery"]), ("not_understood", "ai"))
        self.assertEqual({x["proposal"]["support"] for x in after["2"]["links"]}, {"one"})
        self.assertIn("both", {x["proposal"]["support"] for x in after["1"]["links"]})
        self.assertEqual(after["3"]["state"], "not_understood")
        report = self.get("documents/FIRM/report").text
        self.assertIn("[Qwen only, check]", report)
        log = json.dumps(self.get("activity?find=second").json())
        self.assertIn("model.example", log)
        self.assertNotIn(KEY, log + report + json.dumps(self.get("me").json()))
        # a person's reading replaces both readers
        self.c.put("/api/v1/documents/FIRM/reading", json={"number": "2", "duties": [], "reason": "Not a duty for us", "seen": 0}, headers=self.as_["analyst"])
        self.assertEqual(self.parts()["2"]["duties"], [])

    def test_a_failing_provider_changes_nothing_and_can_be_tried_again(self):
        before = self.parts()
        with patch("httpx.post", return_value=answer(status=401)):
            self.ask()
            state = self.wait()
        self.assertEqual((state["read"], state["problem"]), (0, "the provider answered with HTTP 401"))
        self.assertEqual(self.parts(), before)
        with patch("httpx.post", side_effect=model):
            self.assertEqual(self.ask().status_code, 202)
            self.assertEqual(self.wait()["read"], 3)
