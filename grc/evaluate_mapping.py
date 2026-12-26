"""Compares the proposed mappings and conflicts with the answers in data/expected.json.   python3 -m grc.evaluate_mapping"""
import json

from .duties import compare, conflict, understand
from .reading import read
from .team import ROOT


def share(part, whole):
    return round(part / whole, 2) if whole else None


def measure(sample, known):
    parts = {p["number"]: understand(p["text"]) for p in read(ROOT / "data/samples" / sample["file"])["parts"]}
    got = {(n, k): c["relation"] for n, u in parts.items() for k, v in known.items() if (c := compare(u, v))}
    want = {(n, k): r for n, row in sample["mappings"].items() for k, r in row.items()}
    clashes = {(n, k) for n, u in parts.items() for k, v in known.items() if conflict(u, v, "", "") or conflict(v, u, "", "")}
    wanted, right = set(map(tuple, sample["conflicts"])), want.keys() & got.keys()
    return {"file": sample["file"], "use": sample["use"], "parts_expected": len(sample["mappings"]), "parts_read_right": len(parts.keys() & sample["mappings"].keys()), "parts_extra": len(parts.keys() - sample["mappings"].keys()),
            "links": {"expected": len(want), "proposed": len(got), "right": len(right), "precision": share(len(right), len(got)), "recall": share(len(right), len(want))},
            "relations": {r: {"expected": sum(w == r for w in want.values()), "proposed": sum(g == r for g in got.values()), "right": sum(got.get(p) == r for p, w in want.items() if w == r)} for r in ("equivalent", "overlapping", "partial")},
            "conflicts": {"expected": len(wanted), "proposed": len(clashes), "right": len(wanted & clashes)},
            "missed": [" / ".join(p) for p in sorted(want.keys() - got.keys())], "extra": [" / ".join(p) for p in sorted(got.keys() - want.keys())],
            "other_relation": [f"{' / '.join(p)}: expected {r}, proposed {got[p]}" for p, r in sorted(want.items()) if p in got and got[p] != r],
            "conflicts_missed": [" / ".join(p) for p in sorted(wanted - clashes)], "conflicts_extra": [" / ".join(p) for p in sorted(clashes - wanted)]}


def second(real, rules, want):
    """The same count with the recorded answers of the second reader. They are replayed, so measuring sends nothing."""
    recorded = json.loads((ROOT / "data/second-reading.json").read_text(encoding="utf-8"))
    ai = {n: set(row) for n, row in recorded["duties"].items()}
    sets = {"second_alone": ai, "both_agree": {n: ai[n] & rules[n] for n in rules}, "either": {n: ai[n] | rules[n] for n in rules}}
    out = {"model": recorded["model"], "recorded": recorded["recorded"]}
    for name, rows in sets.items():
        got = {(n, d) for n, row in rows.items() for d in row}
        out[name] = {"proposed": len(got), "right": len(want & got), "precision": share(len(want & got), len(got)), "recall": share(len(want & got), len(want))}
    return out


def measure_duties(real, understood=understand):
    """How many duties are recognised in a text the rules had never seen."""
    parts = {p["number"]: set(understood(p["text"])["duties"]) for p in read(ROOT / "data/samples" / real["file"])["parts"]}
    want = {(n, d) for n, row in real["duties"].items() for d in row}
    got = {(n, d) for n, row in parts.items() for d in row}
    return {"file": real["file"], "use": real["use"], "parts_expected": len(real["duties"]), "parts_read_right": len(parts.keys() & real["duties"].keys()), "parts_extra": len(parts.keys() - real["duties"].keys()),
            "duties": {"expected": len(want), "proposed": len(got), "right": len(want & got), "precision": share(len(want & got), len(got)), "recall": share(len(want & got), len(want))},
            "with_second_reader": second(real, parts, want),
            "missed": [": ".join(p) for p in sorted(want - got)], "extra": [": ".join(p) for p in sorted(got - want)]}


def everything():
    expected = json.loads((ROOT / "data/expected.json").read_text(encoding="utf-8"))
    known = {f"{f['document_id']} {number}": understand(text) for f in json.loads((ROOT / "data/frameworks.json").read_text(encoding="utf-8")) for number, _, text in f["clauses"]}
    return {"notice": expected["notice"], "samples": [measure(s, known) for s in expected["samples"]], "real": measure_duties(expected["real"])}


if __name__ == "__main__":
    print(json.dumps(everything(), indent=1))
