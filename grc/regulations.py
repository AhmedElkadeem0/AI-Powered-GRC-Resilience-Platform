"""Regulations and frameworks: uploads, proposed mappings, gaps, conflicts, tracing, and what people decided about them.

Proposals are worked out from the stored text each time and are never stored as facts. Decisions by people are stored, are
never overwritten, and carry the proposal the person saw.
"""
import hashlib
import json
import re
import tempfile
import threading
from functools import lru_cache
from http import HTTPStatus
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

from . import db as data
from . import intake, risks, second_reader
from .duties import DUTIES, LABEL, compare, conflict, gap, limits, quote, understand
from .reading import Unreadable, read_safely
from .team import ROOT, now, require

from clause_retrieval import terms  # noqa: E402  (found through grc.team)

MOST_BYTES = 10_000_000
RELATIONS = ("equivalent", "overlapping", "partial", "unrelated")
CONFLICT = ("real", "not_real")
SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    document_id TEXT PRIMARY KEY COLLATE NOCASE,
    name TEXT NOT NULL,
    edition TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('official', 'summary', 'uploaded')),
    source TEXT,
    note TEXT NOT NULL,
    file_hash TEXT UNIQUE,
    pages INTEGER,
    split_by TEXT,
    added_at TEXT NOT NULL,
    added_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS clauses (
    document_id TEXT NOT NULL REFERENCES documents(document_id),
    position INTEGER NOT NULL,
    number TEXT NOT NULL,
    title TEXT NOT NULL,
    text TEXT NOT NULL,
    pages TEXT NOT NULL,
    PRIMARY KEY (document_id, number)
);
CREATE TABLE IF NOT EXISTS readings (
    n INTEGER PRIMARY KEY,
    document_id TEXT NOT NULL,
    number TEXT NOT NULL,
    duties TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL,
    FOREIGN KEY (document_id, number) REFERENCES clauses(document_id, number)
);
CREATE TABLE IF NOT EXISTS decisions (
    n INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('mapping', 'conflict')),
    a_document TEXT NOT NULL, a_number TEXT NOT NULL,
    b_document TEXT NOT NULL, b_number TEXT NOT NULL,
    proposed TEXT,
    decided TEXT NOT NULL,
    reason TEXT NOT NULL,
    who TEXT NOT NULL,
    at TEXT NOT NULL,
    FOREIGN KEY (a_document, a_number) REFERENCES clauses(document_id, number),
    FOREIGN KEY (b_document, b_number) REFERENCES clauses(document_id, number)
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS {table}_no_{what.lower()} BEFORE {what} ON {table}
BEGIN SELECT RAISE(ABORT, 'this record only grows'); END;
""" for table in ("clauses", "readings", "decisions") for what in ("UPDATE", "DELETE"))
reader = threading.BoundedSemaphore(2)
understood = lru_cache(maxsize=20_000)(understand)
CONTROLS = json.loads((ROOT / "data/controls.json").read_text(encoding="utf-8"))

Text = lambda least, most: Annotated[str, StringConstraints(strip_whitespace=True, min_length=least, max_length=most, pattern=r"^[^\x00-\x08\x0b-\x1f\x7f]*$")]  # noqa: E731


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Reading(Strict):
    number: Text(1, 40)
    duties: list[Literal[tuple(DUTIES)]]
    reason: Text(5, 1000)
    seen: int = 0


class Place(Strict):
    document_id: Text(1, 40)
    number: Text(1, 40)


class Decision(Strict):
    kind: Literal["mapping", "conflict"]
    a: Place
    b: Place
    decided: Literal[RELATIONS + CONFLICT]
    reason: Text(5, 2000)
    seen: int = 0       # the last decision on this pair that the person saw, 0 for none


def prepare():
    with data.reading() as db:
        db.executescript(SCHEMA + second_reader.SCHEMA)
    with data.changing() as db:
        if db.execute("SELECT 1 FROM documents").fetchone():
            return
        for f in json.loads((ROOT / "data/frameworks.json").read_text(encoding="utf-8")):
            save(db, f["document_id"], f["name"], f["edition"], f["text_kind"], f["source"], f["note"], None, None, None,
                 [{"number": n, "title": t, "text": x, "pages": []} for n, t, x in f["clauses"]], "GRC")


def save(db, document_id, name, edition, kind, source, note, file_hash, pages, split_by, parts, who):
    db.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?)", (document_id, name, edition, kind, source, note, file_hash, pages, split_by, now(), who))
    db.executemany("INSERT INTO clauses VALUES (?,?,?,?,?,?)", [(document_id, i, p["number"], p["title"], p["text"], json.dumps(p["pages"])) for i, p in enumerate(parts)])
    data.note(db, who, "document added", document_id, name=name, parts=len(parts), **({"file_sha256": file_hash} if file_hash else {}))


def upload(content, document_id, name, who):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{1,39}", document_id), HTTPStatus.BAD_REQUEST, "bad_id", "The short ID needs 2 to 40 letters, digits or hyphens")
    name = " ".join(name.split())
    require(3 <= len(name) <= 160 and name.isprintable(), HTTPStatus.BAD_REQUEST, "bad_name", "The name needs 3 to 160 letters")
    require(content, HTTPStatus.BAD_REQUEST, "empty", "The file is empty")
    mark = hashlib.sha256(content).hexdigest()

    def unused(db):
        same = db.execute("SELECT document_id FROM documents WHERE file_hash = ?", (mark,)).fetchone()
        require(not same, HTTPStatus.CONFLICT, "exists", f"This exact file is already here as {same and same[0]}")
        require(not db.execute("SELECT 1 FROM documents WHERE document_id = ?", (document_id,)).fetchone(), HTTPStatus.CONFLICT, "exists", f"The ID {document_id} is taken")
    with data.reading() as db:
        unused(db)
    require(reader.acquire(blocking=False), HTTPStatus.SERVICE_UNAVAILABLE, "busy", "Two files are being read already. Try again in a minute")
    try:
        with tempfile.NamedTemporaryFile() as f:
            f.write(content)
            f.flush()
            result = read_safely(f.name)
    except Unreadable as problem:
        with data.changing() as db:
            data.note(db, who, "document refused", document_id, reason=str(problem))
        require(False, HTTPStatus.UNPROCESSABLE_ENTITY, "unreadable", f"The file cannot be used: {problem}")
    finally:
        reader.release()
    numbers = {}
    for p in result["parts"]:       # a number can return, for example in an annex
        numbers[p["number"]] = numbers.get(p["number"], 0) + 1
        if numbers[p["number"]] > 1:
            p["number"] += f" [{numbers[p['number']]}]"
    with data.changing() as db:
        unused(db)
        save(db, document_id, name, "Uploaded file", "uploaded", None, "Split into parts by a program. Check the parts against the file.", mark, result["pages"], result["how"], result["parts"], who)
    return {"document_id": document_id, "parts": len(result["parts"]), "pages": result["pages"], "split_by": result["how"]}


def documents(db):
    return [dict(row) for row in db.execute("SELECT d.*, (SELECT COUNT(*) FROM clauses c WHERE c.document_id = d.document_id) AS parts FROM documents d ORDER BY kind != 'uploaded', added_at DESC, name")]


def last(rows, key):
    return {key(row): dict(row) for row in rows}


def merge(rules, ai):
    """One duty from two readers. The second reader's quote can hold a time that the rules gave to another duty."""
    if rules and ai:
        return rules | {"by": "both", "limits": rules["limits"] or ai["limits"]}
    return (rules or ai) | {"by": "rules" if rules else "ai"}


def library(db):
    """Every clause with its duties. A person's reading replaces the others. Otherwise each duty says who found it."""
    second = second_reader.readings(db)
    corrected = last(db.execute("SELECT * FROM readings ORDER BY n"), lambda r: (r["document_id"], r["number"]))
    out = {}
    for row in db.execute("SELECT c.*, d.name AS document, d.kind AS document_kind FROM clauses c JOIN documents d USING (document_id) ORDER BY document_id, position"):
        key, u = (row["document_id"], row["number"]), understood(row["text"])
        person = corrected.get(key)
        if person:
            chosen = json.loads(person["duties"])
            u = u | {"duties": {k: u["duties"].get(k) or {"quote": quote(row["text"], 0, 0), "forbidden": False, "limits": limits(row["text"])} for k in chosen}}
        elif key in second:
            rules, ai = u["duties"], second[key]
            u = u | {"duties": {k: merge(rules.get(k), ai.get(k)) for k in DUTIES if k in rules or k in ai}, "checked": True}
        out[key] = {"document_id": key[0], "document": row["document"], "document_kind": row["document_kind"], "number": key[1], "title": row["title"],
                    "text": row["text"], "pages": json.loads(row["pages"]), "u": u, "read_by": person and {k: person[k] for k in ("n", "who", "at", "reason")}}
    return out


def pair(a, b):
    return (a, b) if a < b else (b, a)


def decisions(db):
    return last(db.execute("SELECT * FROM decisions ORDER BY n"), lambda r: (r["kind"], (r["a_document"], r["a_number"]), (r["b_document"], r["b_number"])))


def label(c):
    return f"{c['document']} {c['number']}"


def clash(one, other):
    """The conflict between two clauses whichever way round, seen from the first."""
    if found := conflict(one["u"], other["u"], label(one), label(other)):
        return found
    if found := conflict(other["u"], one["u"], label(other), label(one)):
        return found | {"here": found["there"], "there": found["here"]}


def agreed(u):
    """Only the duties that both readers found, or all of them where there was one reader or a person."""
    return u | {"duties": {k: d for k, d in u["duties"].items() if d.get("by", "both") == "both"}} if u.get("checked") else u


def propose(one, other):
    """The proposed relation. It rests on duties both readers found when there are any, because those are far more often right."""
    x, y, names = one["u"], other["u"], (label(one), label(other))
    if not (x.get("checked") or y.get("checked")):
        return compare(x, y, *names)
    if found := compare(agreed(x), agreed(y), *names):
        return found | {"support": "both"}
    if found := compare(x, y, *names):
        return found | {"support": "one"}


def ways_out(clause, everything):
    """Exceptions in the clause itself or elsewhere in its document. Each may settle a conflict, so the reviewer has to see them."""
    own = [{"where": label(clause), "words": w} for w in clause["u"]["ways_out"]]
    article = re.match(r"\D*\d+", clause["number"])
    near = [c for c in everything.values() if article and c is not clause and c["document_id"] == clause["document_id"] and re.match(rf"{re.escape(article[0])}(?!\d)", c["number"])]
    return own + [{"where": label(c), "words": c["text"][:700]} for c in near if c["u"]["ways_out"]]


def decision_view(row, proposal):
    return row and {k: row[k] for k in ("n", "decided", "reason", "who", "at", "proposed")} | {"proposal_changed": row["proposed"] != proposal}


def brief(c):
    return {k: c[k] for k in ("document_id", "document", "document_kind", "number", "title", "text", "pages")}


def controls(db):
    """Our controls, and the verified Red findings that contradict them (drift)."""
    scenarios, linked = risks.names(db), {r["risk_id"]: r["controls"] for r in risks.register(db)}
    findings, answers = [row["finding"] for row in intake.findings(db, 100_000)], risks.incidents_of(db)
    return [c | {"broken_by": [{"finding_id": f["finding_id"], "cwe_id": f["cwe_id"], "asset": f["target_asset"], "verified_at": f["verified_poc"]["verified_at"],
                                "blue": [{"incident_id": i["incident_id"], "containment": i["containment_status"], "residual": i["residual_status"]} for i in answers.get(f["finding_id"], [])]}
                               for f in findings if f["target_asset"] in c["assets"] and f["cwe_id"] in c["cwes"]],
                 "duties": [LABEL[k] for k in understood(c["text"])["duties"]], "risk_names": {r: s for r, s in scenarios.items() if c["id"] in linked[r]}} for c in CONTROLS["controls"]]


def analyse(db, document_id):
    document = next((d for d in documents(db) if d["document_id"].casefold() == document_id.casefold()), None)
    require(document, HTTPStatus.NOT_FOUND, "not_found", "There is no such document")
    everything, decided, own_controls = library(db), decisions(db), controls(db)
    others = {k: c for k, c in everything.items() if k[0] != document["document_id"]}
    control = {c["id"]: c for c in own_controls}
    read_controls = [(c["id"], understood(c["text"]), c["name"]) for c in own_controls]
    chosen = {}
    for (kind, a, b), row in decided.items():
        chosen.setdefault((kind, a), {})[b] = row
        chosen.setdefault((kind, b), {})[a] = row
    clauses = []
    for key, c in everything.items():
        if key[0] != document["document_id"]:
            continue
        links, clashes = [], []
        for k, o in others.items():
            found, row = propose(c, o), chosen.get(("mapping", key), {}).get(k)
            if found or row:
                links.append({"to": brief(o), "proposal": found, "decision": decision_view(row, found and found["relation"])})
        for k, o in everything.items():
            if k == key:
                continue
            found, row = clash(c, o), chosen.get(("conflict", key), {}).get(k)
            if found or row:
                clashes.append({"to": brief(o), "proposal": found, "ways_out": ways_out(c, everything) + ways_out(o, everything), "decision": decision_view(row, found and found["kind"])})
        links.sort(key=lambda x: (not x["decision"], (x["proposal"] or {}).get("support") == "one", -(x["proposal"] or {"closeness": 0})["closeness"], x["to"]["document_id"], x["to"]["number"]))
        gaps = gap(c["u"], read_controls)
        used = [control[i] for i in dict.fromkeys(i for g in gaps for i in g["controls"])]
        live = [x for x in links if not (x["decision"] and x["decision"]["decided"] == "unrelated")]
        clauses.append(brief(c) | {
            "duties": [{"key": k, "label": LABEL[k], "quote": d["quote"], "forbidden": d["forbidden"], "by": d.get("by"), "limits": [x["words"] for x in d["limits"]]} for k, d in c["u"]["duties"].items()],
            "read_by": c["read_by"], "state": "read" if c["u"]["duties"] else "no_duty" if c["read_by"] or not c["u"]["obliges"] else "not_understood",
            "links": links, "specific": bool(c["u"]["duties"]) and not live, "gaps": gaps, "conflicts": clashes,
            "trace": {"controls": [{k: x[k] for k in ("id", "name", "text", "owner", "assets", "broken_by", "risk_names")} for x in used], "policies": []}})
    return document | {"second_reader": second_reader.status(db, document["document_id"]), "clauses": clauses, "totals": totals(clauses)}


def totals(clauses):
    links = [x for c in clauses for x in c["links"]]
    count = lambda rows, test: sum(map(bool, map(test, rows)))  # noqa: E731
    gaps = [g for c in clauses for g in c["gaps"]]
    return {"parts": len(clauses), "with_duties": count(clauses, lambda c: c["duties"]), "not_understood": count(clauses, lambda c: c["state"] == "not_understood"), "specific": count(clauses, lambda c: c["specific"]),
            "links": len(links), "strong": count(links, lambda x: (x["proposal"] or {}).get("support") == "both"), "reviewed": count(links, lambda x: x["decision"]), "relations": {r: count(links, lambda x: (x["decision"]["decided"] if x["decision"] else x["proposal"]["relation"]) == r) for r in RELATIONS},
            "conflicts": sum(len(c["conflicts"]) for c in clauses), "conflicts_open": sum(not x["decision"] for c in clauses for x in c["conflicts"]),
            "gaps": {s: count(gaps, lambda g: g["state"] == s) for s in ("covered", "partial", "missing")}, "broken": count(clauses, lambda c: any(x["broken_by"] for x in c["trace"]["controls"]))}


def need_clause(everything, document_id, number):
    clause = everything.get((document_id, number))
    require(clause, HTTPStatus.NOT_FOUND, "not_found", f"There is no {number} in {document_id}")
    return clause


def current(row, seen):
    require((row["n"] if row else 0) == seen, HTTPStatus.CONFLICT, "changed", "Someone else decided this while you were reading. Reload and look again")


def correct_reading(document_id, change, who):
    with data.changing() as db:
        clause = need_clause(library(db), document_id, change.number)
        current(clause["read_by"], change.seen)
        duties = [k for k in DUTIES if k in change.duties]
        db.execute("INSERT INTO readings (document_id, number, duties, reason, who, at) VALUES (?,?,?,?,?,?)", (document_id, change.number, json.dumps(duties), change.reason, who, now()))
        data.note(db, who, "reading corrected", f"{document_id} {change.number}", duties=[LABEL[k] for k in duties], was=[LABEL[k] for k in clause["u"]["duties"]], reason=change.reason)
    return {"number": change.number}


def decide(change, who):
    a, b = (change.a.document_id, change.a.number), (change.b.document_id, change.b.number)
    require(a != b and (change.kind == "conflict" or a[0] != b[0]), HTTPStatus.BAD_REQUEST, "same", "Choose two requirements from different documents")
    require(change.decided in (RELATIONS if change.kind == "mapping" else CONFLICT), HTTPStatus.BAD_REQUEST, "bad_decision", "That answer does not fit this question")
    a, b = pair(a, b)
    with data.changing() as db:
        everything = library(db)
        x, y = need_clause(everything, *a), need_clause(everything, *b)
        current(decisions(db).get((change.kind, a, b)), change.seen)
        found = propose(x, y) if change.kind == "mapping" else clash(x, y)
        proposed = found and found["relation" if change.kind == "mapping" else "kind"]
        db.execute("INSERT INTO decisions (kind, a_document, a_number, b_document, b_number, proposed, decided, reason, who, at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (change.kind, *a, *b, proposed, change.decided, change.reason, who, now()))
        data.note(db, who, f"{change.kind} decided", f"{' '.join(a)} and {' '.join(b)}", proposed=proposed or "nothing", decided=change.decided, reason=change.reason)
    return {"decided": change.decided}


def search(db, words, limit=20):
    """Clauses of every document, uploads included, that share words with the question. A person uses it to find a link the rules missed."""
    wanted, rows = terms(words).keys(), []
    for c in library(db).values():
        shared = len(wanted & terms(f"{c['document']} {c['number']} {c['title']} {c['text']}").keys())
        if shared or words.casefold() in label(c).casefold():
            rows.append((words.casefold() not in label(c).casefold(), -shared, len(c["text"]), brief(c)))
    return [c for *_, c in sorted(rows, key=lambda r: r[:3])[:limit]]


@lru_cache(maxsize=1)
def quality():
    from .evaluate_mapping import everything
    return everything()
