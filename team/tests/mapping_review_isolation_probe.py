"""Run all review register code under a hook that blocks Risk Register access, then report as JSON.

Start it only in a fresh interpreter, as tests/test_mapping_review_isolation.py does. The hook is installed before
any register code is imported, and it watches the open event (which os.open also raises) and sqlite3.connect.
It prints a JSON report on its last line of output.
"""
import argparse
import datetime
import json
import os
import sqlite3
import sys
import unittest
from urllib.parse import quote, unquote, urlsplit

MEMORY = "<memory>"
SKIP = {".git", ".venv", "venv", "__pycache__", "node_modules"}


def resolve(target):
    """Return the absolute, symlink-free path that an open or connect would reach."""
    if isinstance(target, int):
        return None  # An open descriptor. Its path was checked when it was opened.
    target = os.fsdecode(os.fspath(target))
    if target in ("", ":memory:"):
        return MEMORY
    if target.startswith("file:"):
        parts = urlsplit(target)
        path = unquote(parts.path)
        if "mode=memory" in parts.query.split("&") or path in ("", ":memory:"):
            return MEMORY
        target = path
    return os.path.realpath(target)


def deny_list(roots):
    """Risk Register paths under each root, found from directory listings without opening any of them."""
    denied = set()
    for root in roots:
        denied |= {os.path.realpath(os.path.join(root, "grc", name)) for name in ("risk_register.sql", "risk_register.sqlite3")}
        for folder, subfolders, files in os.walk(root):
            subfolders[:] = [name for name in subfolders if name not in SKIP]
            denied |= {os.path.realpath(os.path.join(folder, name)) for name in files if name.startswith("risk_register")}
    return denied


class Guard:
    def __init__(self, denied, allowed):
        self.denied, self.allowed = denied, os.path.realpath(allowed)
        self.violations, self.connections, self.opens = [], [], 0

    def __call__(self, event, args):
        if event not in ("open", "sqlite3.connect"):
            return
        path = resolve(args[0])
        if path is None:
            return
        if event == "open":
            self.opens += 1
        if path in self.denied:
            self.block(event, path, "Risk Register path")
        if event == "sqlite3.connect":
            self.connections.append(path)
            if path == MEMORY or not path.startswith(self.allowed + os.sep):
                self.block(event, path, "database outside the temporary directory")

    def block(self, event, path, reason):
        self.violations.append({"event": event, "path": path, "reason": reason})
        raise PermissionError(f"Blocked {event} of a {reason}")


def register_checks(allowed):
    """Run the register code, from snapshots to re-review flags, and the register suites under the guard."""
    sys.path[:0] = [os.path.join(ROOT, "grc"), os.path.join(ROOT, "tests")]
    from contextlib import closing

    from mapping_review import (BusinessCalendar, StaleDecisionError, add_condition_name, cancel_draft,
                                close_flag_decision_stands, close_flag_with_successor, connect, create_draft,
                                expire_drafts, flag_clause_change, flag_test_evidence, migrate, open_draft, open_flags,
                                overdue_flags, save_draft, save_snapshot, snapshot_digest, start_rereview,
                                submit_draft, submit_record)

    database = os.path.join(allowed, "probe_register.sqlite3")
    applied = [migrate(database), migrate(database)]
    with open(os.path.join(ROOT, "shared/fixtures/mapping-review-controls.json"), encoding="utf-8") as fixture:
        controls = json.load(fixture)["controls"]
    saves = [save_snapshot(database, json.dumps(controls[name])) for name in ("unicode_a", "unicode_b", "unicode_a")]
    with open(os.path.join(ROOT, "shared/fixtures/mapping-review-records.json"), encoding="utf-8") as fixture:
        records = json.load(fixture)
    proposal = "SYN-CTRL-100/SYN-CLAUSE-1/A"

    def record(number, supersedes, reviewer):
        return records["record"] | records["reviewers"][reviewer] | {
            "record_id": f"{proposal}/{number}", "proposal_id": proposal, "supersedes": supersedes,
            "supersession_reason": "synthetic re-review" if supersedes else None, "control_id": "SYN-CTRL-100",
            "control_version_id": "SYN-CTRL-100/v3", "control_snapshot_sha256": snapshot_digest(controls["unicode_a"])}

    submissions = [submit_record(database, record(1, None, "first")),
                   submit_record(database, record(2, f"{proposal}/1", "first"))]
    try:
        submit_record(database, record("2b", f"{proposal}/1", "second"))
        submissions.append("not refused")
    except StaleDecisionError as stale:
        submissions.append({"stale_current": stale.current_record_id})
    with open(os.path.join(ROOT, "shared/fixtures/mapping-review-drafts.json"), encoding="utf-8") as fixture:
        identity = json.load(fixture)["accounts"].get
    day = datetime.timedelta(days=1)
    start = datetime.datetime(2026, 12, 25, 12, 0, tzinfo=datetime.timezone.utc)
    managed = ("proposal_id", "supersedes", "reviewer_account_id", "reviewer_person_id")

    def fixed(moment):
        return lambda: moment

    def draft_of(number, supersedes):
        return {key: value for key, value in record(number, supersedes, "first").items() if key not in managed}

    kept = create_draft(database, identity, "acct-syn-reviewer-1", proposal, draft_of(3, f"{proposal}/2"),
                        f"{proposal}/2", clock=fixed(start))
    open_draft(database, identity, "acct-syn-reviewer-1-alt", kept, clock=fixed(start + day))
    save_draft(database, identity, "acct-syn-reviewer-1-alt", kept, draft_of(3, f"{proposal}/2"), f"{proposal}/2",
               clock=fixed(start + day))
    cancelled = create_draft(database, identity, "acct-syn-reviewer-2", proposal, draft_of(4, f"{proposal}/2"),
                             f"{proposal}/2", clock=fixed(start))
    cancel_draft(database, identity, "acct-syn-reviewer-2", cancelled, clock=fixed(start))
    left = create_draft(database, identity, "acct-syn-reviewer-2", proposal, draft_of(5, f"{proposal}/2"),
                        f"{proposal}/2", clock=fixed(start))
    drafts = {"submitted": submit_draft(database, identity, "acct-syn-reviewer-1", kept, clock=fixed(start + 2 * day)),
              "expired": expire_drafts(database, clock=fixed(start + 7 * day)) == [left]}
    with open(os.path.join(ROOT, "shared/fixtures/mapping-review-rereview.json"), encoding="utf-8") as fixture:
        rereview_fixture = json.load(fixture)
    lead = rereview_fixture["accounts"].get
    for entry in rereview_fixture["conditions"]:
        add_condition_name(database, lead, "acct-syn-grc-lead", "GRC Lead", clock=fixed(start), **entry)
    calendar = BusinessCalendar(datetime.timezone(datetime.timedelta(hours=2)),
                                frozenset(datetime.date.fromisoformat(day) for day in
                                          rereview_fixture["calendar"]["holidays"]))
    evidence = flag_test_evidence(database, f"{proposal}/3", "Synthetic run.", "evidence:syn", clock=fixed(start))
    overdue = [flag["flag_id"] for flag in overdue_flags(database, calendar, clock=fixed(start + 30 * day))]
    start_rereview(database, lead, "acct-syn-reviewer-1", "GRC Reviewer", evidence, clock=fixed(start + day))
    close_flag_decision_stands(database, lead, "acct-syn-reviewer-1", "GRC Reviewer", evidence, "Synthetic reason.",
                               "evidence:syn-review", clock=fixed(start + day))
    (clause,) = flag_clause_change(database, "syn-framework", "SYN-CLAUSE-1", "4" * 64, "synthetic 1",
                                   clock=fixed(start + day))
    successor, _ = close_flag_with_successor(database, lead, "acct-syn-reviewer-1", "GRC Reviewer", clause,
                                             draft_of(4, f"{proposal}/3") | {"proposal_id": proposal,
                                                                             "supersedes": f"{proposal}/3"},
                                             clock=fixed(start + day))
    rereview = {"overdue": overdue == [evidence], "successor": successor, "open": len(open_flags(database))}
    # Approval runs in its own register and is only refused or checked here. The passing path is T3.0 in the suite.
    from mapping_review import ApprovalRefused, approval_refusal, record_approval
    from test_mapping_review_approval import NOW, RECORD, build, identity as approval_identity, requirements

    approval_database = os.path.join(allowed, "probe_approval.sqlite3")
    build(approval_database)
    try:
        record_approval(approval_database, approval_identity, requirements, "acct-syn-grc-reviewer-alt", RECORD,
                        "GRC Lead", clock=fixed(NOW))
        refused = "not refused"
    except ApprovalRefused as refusal:
        refused = refusal.check
    would_pass = approval_refusal(approval_database, approval_identity, requirements, "acct-syn-grc-lead", RECORD,
                                  "GRC Lead", clock=fixed(NOW)) is None
    with closing(connect(approval_database)) as db:
        events = db.execute("SELECT count(*) FROM approval_events").fetchone()[0]
    approval = {"refused": refused, "would_pass": would_pass, "events": events}
    with closing(connect(database)) as db:
        tables = db.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table'").fetchone()[0]
    suites, failures, errors = {}, 0, 0
    for name in ("test_mapping_review_schema", "test_mapping_review_snapshots", "test_mapping_review_records",
                 "test_mapping_review_concurrency", "test_mapping_review_drafts", "test_mapping_review_conditions",
                 "test_mapping_review_rereview", "test_mapping_review_approval", "test_mapping_review_integration"):
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(
            unittest.defaultTestLoader.loadTestsFromName(name))
        suites[name] = result.testsRun
        failures, errors = failures + len(result.failures), errors + len(result.errors)
    return {"applied": applied, "tables": tables, "saves": saves, "submissions": submissions, "drafts": drafts,
            "rereview": rereview, "approval": approval, "suites": suites, "tests_run": sum(suites.values()),
            "failures": failures, "errors": errors}


def guard_checks(decoy, outside, link):
    """Try every route to a decoy Risk Register file. Each one must be blocked before the file is reached."""
    sys.path.insert(0, os.path.join(ROOT, "grc"))
    from mapping_review import migrate

    decoy_sql = os.path.join(decoy, "grc", "risk_register.sql")
    decoy_db = os.path.join(decoy, "grc", "risk_register.sqlite3")
    attempts = {
        "open": lambda: open(decoy_sql, encoding="utf-8").close(),
        "os.open": lambda: os.close(os.open(decoy_sql, os.O_RDONLY)),
        "symlink open": lambda: open(link, encoding="utf-8").close(),
        "sqlite3.connect path": lambda: sqlite3.connect(decoy_db).close(),
        "sqlite3.connect file URI": lambda: sqlite3.connect(f"file:{quote(decoy_db)}?mode=ro", uri=True).close(),
        "sqlite3.connect outside": lambda: sqlite3.connect(os.path.join(outside, "elsewhere.sqlite3")).close(),
        "sqlite3.connect memory": lambda: sqlite3.connect(":memory:").close(),
        "register migrate outside": lambda: migrate(os.path.join(outside, "register.sqlite3")),
    }
    outcome = {}
    for name, attempt in attempts.items():
        try:
            attempt()
            outcome[name] = "not blocked"
        except PermissionError:
            outcome[name] = "blocked"
    return {"attempts": outcome}


ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allowed", required=True, help="The test's temporary directory")
    parser.add_argument("--roots", nargs="+", required=True, help="Folders whose risk_register* files are denied")
    parser.add_argument("--guard-check", nargs=3, metavar=("DECOY", "OUTSIDE", "LINK"),
                        help="Check the guard against decoy files instead of running the register checks")
    options = parser.parse_args()
    guard = Guard(deny_list(options.roots), options.allowed)
    sys.addaudithook(guard)  # Before any register code is imported.
    if options.guard_check:
        report = guard_checks(*options.guard_check)
        ok = set(report["attempts"].values()) == {"blocked"}
    else:
        report = register_checks(options.allowed)
        ok = not guard.violations and not report["failures"] and not report["errors"] and guard.connections
    report |= {"violations": guard.violations, "connections": guard.connections, "opens": guard.opens,
               "denied": len(guard.denied)}
    print(json.dumps(report))
    sys.exit(0 if ok else 1)
