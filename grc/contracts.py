"""Reads a supplier's contract and flags promises that are vague or cannot be enforced (SRS M12-02).

Fixed rules look for the wording, and every remark quotes it. They only know English contract language and miss unusual wording,
so a remark is a question for a lawyer and not a verdict. The numbers a contract does give are compared with what the asset can bear.
"""
import hashlib
import json
import re
import tempfile

from . import assets, continuity, regulations
from . import db as data
from .duties import WORDS, plain, sentences
from .reading import Unreadable, read, read_safely
from .team import ROOT, now, require

SCHEMA = """
CREATE TABLE IF NOT EXISTS contracts (
    contract_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    file_hash TEXT NOT NULL UNIQUE,
    parts TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL
);
"""
UNIT = {"second": 1 / 60, "minute": 1, "hour": 60, "day": 1440, "week": 10080, "month": 43200}
TIME = re.compile(rf"\b(\d+|{'|'.join(WORDS)})\)?\s+(?:(?:working|business|calendar|full|consecutive)\s+)?({'|'.join(UNIT)})s?\b", re.I)
NUMBER = r"(\d{2,3}(?:[.,]\d+)?)\s?(?:%|per ?cent)"
PERCENT = re.compile(rf"\b{NUMBER}", re.I)
# A table of credits names percentages that are steps and not promises, such as "less than 99.9% but at least 99.0%".
STEPS = re.compile(rf"(?:less than|below|under|<)\s*{NUMBER}(?:\s*(?:but|and|to)?\s*(?:is )?(?:equal to or |greater than or equal to |at least |greater than |more than |or |higher than |above |>=? ?|≥ ?)+{NUMBER})?|{NUMBER}\s*(?:-|–|to)\s*(?:<|less than|below)\s*{NUMBER}", re.I)
UPTIME = re.compile(r"\b(?:availab(?:le|ility)|up-?time)\b|(?:%|per ?cent) of the time\b", re.I)
FLOOR = re.compile(rf"(?:>=|≥)\s*{NUMBER}", re.I)
FIX = re.compile(r"\b(?:restor\w+|recover\w*|resum\w+|resolv\w+|repair\w*)\b", re.I)
CREDIT = re.compile(r"\b(?:service )?credits?\b|\bpenalt\w+|\bcompensat\w+|\bliquidated damages\b|\brefund\w*", re.I)
BREACH = re.compile(r"\b(?:data breach|security (?:breach|incident)|breach of (?:security|personal data))", re.I)
TELL = re.compile(r"\b(?:inform|notif\w+|report|tell)\b", re.I)
VAGUE = re.compile(r"\b(?:(?:commercially )?reasonable (?:efforts?|endeavours?|endeavors?|commercial efforts?)|best (?:efforts?|endeavours?|endeavors?)|(?:shall|will) (?:endeavou?r|strive|aim|seek|try)\b|aims? to|"
                   r"as soon as (?:is )?(?:reasonably )?(?:practicable|possible)|where(?:ver)? (?:possible|practicable|feasible)|promptly|in a timely manner|without unreasonable delay|within a reasonable (?:time|period)|industry[- ]standards?|good industry practice|high(?:ly)? availab\w+)", re.I)
CHANGE = re.compile(r"(?<!customer )(?<!client )(?<!you )\bmay (?:change|modify|amend|alter|update|revise|vary)\b[^.;]*\b(?:at any time|without (?:prior )?notice|by (?:publishing|posting)|at its (?:sole )?discretion|from time to time)", re.I)
SOLE = re.compile(r"\b(?:sole|exclusive|only)(?: and (?:sole|exclusive))? remed(?:y|ies)\b", re.I)
WILL = re.compile(r"\bmay (?:\w+ )?(?:issue|grant|offer|give|award|provide|pay|credit)\b|\bdiscretion\b|\bgoodwill\b", re.I)
CLAIM = re.compile(r"\b(?:must|shall) (?:submit|file|request|claim|notify|contact|open|make)\b|\brequests? must be\b|\bforfeit\w*|\bdisqualif\w+", re.I)
AWAY = re.compile(r"\b(?:exclud\w+|not (?:be )?(?:includ\w+|count\w*)|except\w*|does not apply)\b", re.I)
MAINTENANCE = re.compile(r"\bmaintenance\b", re.I)
LIABLE = re.compile(r"\b(?:not (?:be )?liable|no liability|excludes? (?:all|any) liability)\b", re.I)
PERIOD = re.compile(r"\b(?:month\w*|quarter\w*|year\w*|annual\w*|week\w*|30 days)\b", re.I)
MEASURE = re.compile(r"\b(?:measured|monitored|calculated by|monitoring service|probe)\b", re.I)
END = re.compile(r"\b(?:terminat\w+|cancel\w*)\b", re.I)


def minutes(sentence, near):
    """The times in a sentence that follow the word matched by near, in minutes."""
    m = near.search(sentence)
    return [(float(x[1]) if x[1].isdigit() else WORDS[x[1].lower()]) * UNIT[x[2].lower()] for x in TIME.finditer(sentence, m.start())] if m else []


def audit(parts, asset, target=None):
    found, uptimes, fixes, breaches, seen = [], [], [], [], {k: False for k in ("measure", "credit", "end")}

    def add(kind, clause, words, why, better):
        found.append({"kind": kind, "clause": clause, "quote": words, "why": why, "better": better})
    for p in parts:
        whole = plain(p["text"])
        for a, b in sentences(whole):
            s, at = whole[a:b], p["number"]
            up, credit, vague = UPTIME.search(s), CREDIT.search(s), VAGUE.search(s)
            numbers = [n for x in (PERCENT if up else FLOOR).findall(STEPS.sub(" ", s)) if 90 <= (n := float(x.replace(",", "."))) <= 100 and not (n == 100 and (credit or re.search(r"\bcalculat|\bpercentage\b|\bsubtract", s, re.I)))]
            seen["measure"] |= bool(MEASURE.search(s))
            seen["end"] |= bool(END.search(s) and re.search(r"\bcustomer|client|you\b", s, re.I))
            if vague:
                add("vague", at, s, f"“{vague[0]}” can mean anything, so nobody can prove that the supplier broke it.", "Ask for a number: a percentage, a time or a named standard with its version.")
            if numbers:
                uptimes.append((max(numbers), at, s))      # lower numbers beside it are steps of a credit table
                if not PERIOD.search(whole):
                    add("unenforceable", at, s, "The percentage has no period. Over ten years, even a very long outage fits into it.", "Name the period, such as each calendar month.")
            if MAINTENANCE.search(s) and AWAY.search(s) and not TIME.search(s):
                add("unenforceable", at, s, "Maintenance does not count and has no limit, so any outage can be called maintenance.", "Limit it, such as 60 minutes a month announced a week before.")
            if credit and WILL.search(s) and not re.search(r"\bcustomer may\b", s, re.I):
                add("unenforceable", at, s, "The supplier decides whether to pay, so there is no penalty.", "Write that the supplier shall pay it, how much, and without a request.")
            if credit and CLAIM.search(s):
                add("unenforceable", at, s, "The money is paid only if the customer notices the outage and asks in the right way and in time.", "Write that it is paid without a request.")
            if credit and not WILL.search(s) and re.search(r"\b(?:shall|will|must)\b", s, re.I) and (re.search(r"\d", s)):
                seen["credit"] = True
            if SOLE.search(s):
                add("unenforceable", at, s, "The customer gives up every other right, even after a long outage.", "Keep the right to damages and to end the contract.")
            if CHANGE.search(s):
                add("unenforceable", at, s, "The supplier can weaken every promise alone.", "Changes need the customer's agreement, or give a right to leave.")
            if LIABLE.search(s):
                add("unenforceable", at, s, "The supplier does not pay for the damage it causes.", "Agree on an amount up to which the supplier pays.")
            if FIX.search(s):
                fixes += [(at, s, n) for n in minutes(s, FIX)[:1]]
            if BREACH.search(s) and TELL.search(s):
                breaches += [(at, s, n) for n in minutes(s, BREACH)[:1]]
    mtd, name = asset["mtd_minutes"], asset["name"]
    if not uptimes:
        add("missing", None, None, "No availability is promised as a number.", "Ask for a percentage for each calendar month.")
    else:
        share, at, s = min(uptimes)
        down = round((100 - share) / 100 * UNIT["month"], 1)
        words = f"{share:g}% allows {down:g} minutes of outage in a month, all at once if it happens that way. {name} can bear {mtd}."
        found.append({"kind": "too_weak" if down > mtd else "fits", "clause": at, "quote": s, "why": words, "better": f"At least {100 - mtd / UNIT['month'] * 100:.2f}% would be needed." if down > mtd else ""})
        if not seen["measure"]:
            add("missing", None, None, "Nobody is named who measures the availability, so every number can be disputed.", "Agree on who measures, how often and from where.")
    if fixes:
        at, s, n = max(fixes, key=lambda x: x[2])
        limit = target["rto_minutes"] if target else mtd
        add("too_weak" if n > limit else "fits", at, s, f"Restored within {n:g} minutes. {name} must run again after {limit}.", "Ask for a time within that limit." if n > limit else "")
    else:
        add("missing", None, None, "No time is promised for restoring the service.", f"{name} needs it back within {target['rto_minutes'] if target else mtd} minutes.")
    if breaches:
        at, s, n = max(breaches, key=lambda x: x[2])
        late = n > 1440
        add("too_weak" if late else "fits", at, s, f"A breach is reported within {n / 60:g} hours. " + ("Laws may count 72 hours from the moment the company knows, and a late supplier leaves customers unprotected meanwhile." if late else "That leaves time for the legal deadlines."), "Ask for 24 hours or less." if late else "")
    else:
        add("missing", None, None, "The supplier does not promise when it reports a data breach.", "Ask for 24 hours or less.")
    if not seen["credit"]:
        add("missing", None, None, "No fixed penalty exists for missing the promise.", "Agree on an amount for each step below the promise.")
    if not seen["end"]:
        add("missing", None, None, "The customer has no right to leave after repeated failures.", "Agree on it, such as after two missed months in a year.")
    order = ["unenforceable", "vague", "too_weak", "missing", "fits"]
    return sorted(found, key=lambda f: order.index(f["kind"]))


def prepare():
    with data.reading() as db:
        fresh = not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'contracts'").fetchone()
        db.executescript(SCHEMA)
    if fresh:
        with data.changing() as db:
            if db.execute("SELECT 1 FROM assets WHERE asset_id = 'merchant-portal'").fetchone():
                for file, name in (("weak", "Harbourlight Hosting (invented)"), ("strong", "Lighthouse Datacentres (invented)")):
                    path = ROOT / f"data/samples/hosting-contract-{file}.txt"
                    keep(db, name, "merchant-portal", path.read_bytes(), read(path, every=True)["parts"], "GRC")


def keep(db, name, asset_id, content, parts, who):
    n = db.execute("INSERT INTO contracts (name, asset_id, file_hash, parts, who, at) VALUES (?,?,?,?,?,?)", (name, asset_id, hashlib.sha256(content).hexdigest(), json.dumps(parts), who, now())).lastrowid
    data.note(db, who, "contract added", name, contract=n, asset=asset_id, parts=len(parts))
    return n


def upload(content, name, asset_id, who):
    name = " ".join(name.split())
    require(3 <= len(name) <= 160 and name.isprintable(), 400, "bad_name", "The name needs 3 to 160 letters")
    require(content, 400, "empty", "The file is empty")

    def check(db):
        require(db.execute("SELECT 1 FROM assets WHERE asset_id = ?", (asset_id,)).fetchone(), 404, "not_found", "There is no such asset")
        require(not db.execute("SELECT 1 FROM contracts WHERE file_hash = ?", (hashlib.sha256(content).hexdigest(),)).fetchone(), 409, "exists", "This exact file is already here")
    with data.reading() as db:
        check(db)
    require(regulations.reader.acquire(blocking=False), 503, "busy", "Two files are being read already. Try again in a minute")
    try:
        with tempfile.NamedTemporaryFile() as f:
            f.write(content)
            f.flush()
            parts = read_safely(f.name, every=True)["parts"]
    except Unreadable as problem:
        with data.changing() as db:
            data.note(db, who, "contract refused", name, reason=str(problem))
        require(False, 422, "unreadable", f"The file cannot be used: {problem}")
    finally:
        regulations.reader.release()
    with data.changing() as db:
        check(db)
        return {"contract_id": keep(db, name, asset_id, content, parts, who), "parts": len(parts)}


def view(db):
    known, goals = {a["asset_id"]: a for a in assets.everything(db)}, continuity.targets(db)
    return [{k: r[k] for k in ("contract_id", "name", "asset_id", "who", "at")} | {"asset": known[r["asset_id"]]["name"], "parts": len(json.loads(r["parts"])), "findings": audit(json.loads(r["parts"]), known[r["asset_id"]], goals.get(r["asset_id"]))}
            for r in db.execute("SELECT * FROM contracts ORDER BY contract_id DESC")]
