"""Test the control-mapping checks with hand-written answers and a loopback stub. No Qwen model is called."""
import json
import os
import subprocess
import sys
import unittest
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from control_mapping import (FIXTURES, INSUFFICIENT, PENDING, Fixture, ProviderError, Qwen, check_messages, clause,
                             mapping_messages, propose, read_control, read_references)

CONTROL = "CTRL-001"
NIST, GDPR = "nist-sp-800-53-r5", "gdpr-2016-679"
KEY = "test-key-for-the-loopback-stub"
CASES = json.loads(FIXTURES.read_text(encoding="utf-8"))["cases"]


class Answers(Fixture):
    def __init__(self, *answers):
        self.answers, self.calls = iter(answers), []


def run(case, change=None):
    answers = deepcopy(CASES[case]["answers"])
    if change:
        change(*answers)
    return propose(CONTROL, Answers(*answers))


def relationships(result):
    return {item["clause_id"]: item["relationship"] for item in result["suggestions"]}


def reasons(result):
    return {item["proposal"].get("clause_id"): item["reason"] for item in result["rejected"]}


class ControlMappingTest(unittest.TestCase):
    def test_supported_mappings_wait_for_review(self):
        result = run("supported")
        self.assertEqual(result["rejected"], [])
        self.assertEqual((result["run_type"], result["model_id"]), ("fixture", None))
        self.assertEqual({item["review_status"] for item in result["suggestions"]}, {PENDING})
        found = {name: value for name, value in relationships(result).items() if value != INSUFFICIENT}
        self.assertEqual(found, {"AC-3": "partial", "Art. 5(1)(f)": "partial"})
        first = result["suggestions"][0]
        self.assertEqual((first["framework"], first["clause_id"], first["page"]), ("NIST SP 800-53", "AC-3", "23"))

    def test_every_clause_gets_one_result(self):
        result = run("supported")
        self.assertEqual([clause(item) for item in result["suggestions"]],
                         [clause(item) for item in read_references(CONTROL)["excerpts"]])
        self.assertEqual({item["basis"] for item in result["suggestions"] if item["relationship"] == INSUFFICIENT},
                         {"no_valid_mapping"})

    def test_invented_clause_is_rejected(self):
        result = run("invented_clause")
        self.assertEqual(reasons(result), {"AC-99": "unknown_clause"})
        self.assertNotIn("AC-99", relationships(result))
        self.assertEqual(relationships(result)["AC-3"], "partial")

    def test_unsupported_excerpt_becomes_insufficient_evidence(self):
        result = run("unsupported_excerpt")
        # The CP-9(d) quote is exact, so only the support check stops it. The AC-6 quote belongs to AC-3.
        self.assertEqual(reasons(result), {"CP-9(d)": "excerpt_does_not_support_mapping",
                                           "AC-6": "excerpt_not_in_clause"})
        self.assertEqual({relationships(result)[name] for name in ("CP-9(d)", "AC-6")}, {INSUFFICIENT})

    def test_bad_proposals_are_rejected(self):
        changes = {
            "unknown_framework": {"framework_id": "iso-27001-2022"},
            "unknown_clause": {"framework_id": GDPR},
            "wrong_control": {"control_id": "CTRL-002"},
            "excerpt_not_in_clause": {"excerpt": "Enforce approved authorizations for all physical access"},
            "excerpt_too_short": {"excerpt": "Enforce approved authorizations"},
            "malformed: $.relationship fails the enum rule": {"relationship": "equivalent"},
            "malformed: $.unmet fails the pattern rule": {"unmet": " "},
            "malformed: $ fails the additionalProperties rule": {"review_status": "approved"},
        }
        for reason, change in changes.items():
            with self.subTest(reason):
                result = run("supported", lambda answer, _: answer["mappings"][0].update(change))
                self.assertEqual([item["reason"] for item in result["rejected"]], [reason])
                self.assertEqual(relationships(result)["AC-3"], INSUFFICIENT)

    def test_quote_must_hold_whole_words(self):
        result = run("supported", lambda answer, _: answer["mappings"][0].update(
            excerpt="force approved authorizations for logical access"))
        self.assertEqual(reasons(result), {"AC-3": "excerpt_not_in_clause"})

    def test_two_answers_for_one_clause_are_both_rejected(self):
        result = run("supported", lambda answer, _: answer["mappings"].append(
            {**answer["mappings"][0], "relationship": "direct"}))
        self.assertEqual([item["reason"] for item in result["rejected"]], ["repeated_clause"] * 2)
        self.assertEqual(relationships(result)["AC-3"], INSUFFICIENT)

    def test_missing_or_repeated_check_is_no_support(self):
        for change in (lambda _, check: check["checks"].pop(0),
                       lambda _, check: check["checks"].append(check["checks"][0]),
                       lambda _, check: check["checks"][0].update(quote_supported="yes")):
            self.assertEqual(reasons(run("supported", change)), {"AC-3": "excerpt_does_not_support_mapping"})

    def test_overstated_coverage_is_rejected(self):
        # The AC-3 quote, clause and partial relationship stay valid. Only the coverage claim says too much.
        overstated = ("The control enforces approved authorizations for all logical access to information and "
                      "system resources in accordance with the access control policy.")
        first = deepcopy(CASES["supported"]["answers"][0])
        claim = first["mappings"][0]
        claim["covers"] = overstated
        provider = Answers(first, {"checks": [
            {"framework_id": NIST, "clause_id": "AC-3", "quote_supported": True, "relationship_supported": True,
             "covers_supported": False, "unmet_supported": True,
             "reason": "CTRL-001 governs report reads only, not all information and system resources, and names no policy."},
            {"framework_id": GDPR, "clause_id": "Art. 5(1)(f)", "quote_supported": True,
             "relationship_supported": True, "covers_supported": True, "unmet_supported": True,
             "reason": "Refusing cross-merchant reads protects against one form of unauthorised processing."}]})
        requests = []
        ask = provider.ask
        provider.ask = lambda chat: requests.append(chat) or ask(chat)

        result = propose(CONTROL, provider)
        checked = requests[1][1]["content"]
        for text in (claim["excerpt"], overstated, claim["unmet"], read_references(CONTROL)["excerpts"][0]["text"]):
            self.assertIn(json.dumps(text, ensure_ascii=False), checked)
        self.assertEqual(reasons(result), {"AC-3": "coverage_overstated"})
        self.assertEqual(relationships(result)["AC-3"], INSUFFICIENT)
        self.assertEqual(relationships(result)["Art. 5(1)(f)"], "partial")
        self.assertNotIn(overstated, json.dumps(result["suggestions"]))

    def test_conflict_needs_two_valid_citations(self):
        sides = [{key: item[key] for key in ("framework_id", "clause_id", "excerpt")}
                 for item in CASES["supported"]["answers"][0]["mappings"]]

        def conflict(*references):
            return run("supported", lambda answer, _: answer["conflicts"].append(
                {"references": list(references), "explanation": "Synthetic test of the format, not a real conflict."}))

        accepted = conflict(*sides)["conflicts"]
        self.assertEqual([side["clause_id"] for side in accepted[0]["references"]], ["AC-3", "Art. 5(1)(f)"])
        self.assertEqual(accepted[0]["review_status"], PENDING)
        for reason, second in (("same_clause_twice", sides[0]),
                               ("unknown_clause", {**sides[1], "clause_id": "Art. 99(9)"})):
            result = conflict(sides[0], second)
            self.assertEqual(result["conflicts"], [])
            self.assertEqual([item["reason"] for item in result["rejected_conflicts"]], [reason])

    def test_model_input_holds_only_the_control_and_excerpts(self):
        control, pack = read_control(CONTROL), read_references(CONTROL)
        chat = mapping_messages(control, pack)
        self.assertEqual(chat, mapping_messages(control, read_references(CONTROL)))
        data = json.loads(chat[1]["content"])
        self.assertEqual(data["control"], control)
        self.assertEqual([item["text"] for item in data["excerpts"]], [item["text"] for item in pack["excerpts"]])
        self.assertEqual(set(data), {"control", "excerpts"})
        self.assertNotIn("RISK-", chat[1]["content"])
        # The checker reads the same quote, covers and unmet as the reviewer, beside the full clause from the pack.
        claim = CASES["supported"]["answers"][0]["mappings"][1]
        checked = json.loads(check_messages(control, pack, [claim])[1]["content"])["proposals"][0]
        source = pack["excerpts"][5]
        self.assertEqual((checked["quote"], checked["covers"], checked["unmet"], checked["relationship"]),
                         (claim["excerpt"], claim["covers"], claim["unmet"], claim["relationship"]))
        self.assertEqual((checked["lead_in"], checked["clause_text"]), (source["lead_in"], source["text"]))

    def test_unreadable_answer_produces_nothing(self):
        for answer in ([], {"mappings": []}, {"mappings": {}, "conflicts": []}):
            with self.assertRaises(ProviderError):
                propose(CONTROL, Answers(answer))


class Stub(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.path, self.headers.get("Authorization"), body))
        status, model = self.server.reply
        self.send_response(status)
        if status == 302:
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/elsewhere")
        self.end_headers()
        answer = json.dumps(next(self.server.answers)) if status == 200 else KEY
        self.wfile.write(json.dumps({"model": model or body["model"], "usage": {"total_tokens": 1},
                                     "choices": [{"message": {"content": answer}}]}).encode())

    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("Authorization"), None))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_):
        pass


class ProviderTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Stub)
        self.server.seen, self.server.reply = [], (200, None)
        self.server.answers = iter(CASES["supported"]["answers"])
        Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.settings = {"QWEN_BASE_URL": f"http://127.0.0.1:{self.server.server_port}/v1",
                         "QWEN_MODEL": "qwen-stub", "QWEN_API_KEY": KEY}

    def test_request_uses_the_settings_and_the_key_stays_out_of_the_result(self):
        result = propose(CONTROL, Qwen(self.settings))
        self.assertEqual([(path, key) for path, key, _ in self.server.seen],
                         [("/v1/chat/completions", f"Bearer {KEY}")] * 2)
        self.assertEqual({body["model"] for _, _, body in self.server.seen}, {"qwen-stub"})
        self.assertEqual((result["model_id"], len(result["calls"])), ("qwen-stub", 2))
        self.assertNotIn(KEY, json.dumps(result))

    def test_failed_calls_stop_the_run_without_the_key(self):
        for reply, expected in (((500, None), "HTTP 500"), ((302, None), "HTTP 302"), ((200, "llama"), "'llama'")):
            self.server.seen.clear()
            self.server.reply, self.server.answers = reply, iter(CASES["supported"]["answers"])
            with self.assertRaisesRegex(ProviderError, expected) as caught:
                propose(CONTROL, Qwen(self.settings))
            self.assertNotIn(KEY, str(caught.exception))
            self.assertEqual(len(self.server.seen), 1)

    def test_bad_settings_send_nothing(self):
        for change, expected in (({"QWEN_API_KEY": "", "QWEN_BASE_URL": "https://qwen.invalid/v1"}, "QWEN_API_KEY"),
                                 ({"QWEN_BASE_URL": "http://qwen.invalid/v1"}, "https"),
                                 ({"QWEN_BASE_URL": "https://user:secret@qwen.invalid/v1"}, "credentials"),
                                 ({"QWEN_MODEL": "llama3.2:latest"}, "Qwen model")):
            with self.subTest(expected), self.assertRaisesRegex(ProviderError, expected):
                Qwen({**self.settings, **change})
        self.assertEqual(self.server.seen, [])

    def test_command_reports_missing_settings(self):
        environment = {name: value for name, value in os.environ.items() if not name.startswith("QWEN_")}
        done = subprocess.run([sys.executable, str(ROOT / "grc/control_mapping.py")], env=environment,
                              capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertIn("Set QWEN_BASE_URL, QWEN_MODEL, QWEN_API_KEY", done.stderr)


if __name__ == "__main__":
    unittest.main()
