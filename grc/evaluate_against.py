"""Compares our links between frameworks with those of CISO Assistant, an open-source GRC platform (AGPL-3.0). Its files are not part of
this project: download them to a folder outside it first, see docs/DECISIONS.md.

  python3 -m grc.evaluate_against FOLDER
"""
import json
import re
import sys
from pathlib import Path

from .duties import compare, understand
from .team import ROOT

COMMIT = "d7aaaf1840a790ff628b23633b6c5740229d412e"
NIST, ISO, PCI = "NIST-800-53", "ISO-27001", "PCI-DSS"
FILES = {"nist": "mapping-nist-sp-800-53-rev5-to-iso27001-2022.yaml", "iso": "mapping-iso27001-2022-and-scf-2025.2.2.yaml", "pci": "mapping-pcidss-4_0-and-scf-2025.2.2.yaml"}
LINE = re.compile(r"- source_requirement_urn: \S+:(\S+)\n\s+target_requirement_urn: \S+:(\S+)\n")


def links(folder, name):
    """{requirement: what it is linked to}. Only these two lines are needed, so no YAML reader is."""
    out = {}
    for a, b in LINE.findall((Path(folder) / FILES[name]).read_text(encoding="utf-8")):
        out.setdefault(a.lower(), set()).add(b.lower())
    return out


def score(known, one, other, theirs, comparable):
    ours = {(a, b) for a, x in known[one].items() for b, y in known[other].items() if a in comparable and compare(x, y)}
    show = lambda pairs: [" / ".join(p) for p in sorted(pairs)]      # noqa: E731
    return {"pairs": len(comparable) * len(known[other]), "ours": len(ours), "theirs": len(theirs), "both": len(ours & theirs), "only_ours": show(ours - theirs), "only_theirs": show(theirs - ours),
            "left_out": sorted(known[one].keys() - comparable)}


def everything(folder):
    known = {f["document_id"]: {n: understand(text) for n, _, text in f["clauses"]} for f in json.loads((ROOT / "data/frameworks.json").read_text(encoding="utf-8"))}
    nist, iso, pci = (links(folder, k) for k in ("nist", "iso", "pci"))
    direct = {(a, b) for a in known[NIST] for b in known[ISO] if b.lower() in nist.get(a.lower(), ())}
    # PCI DSS and ISO have no direct list. Both are linked to the Secure Controls Framework, so two that share a control there count as linked.
    shared = {(a, b) for a in known[PCI] for b in known[ISO] if pci.get(a.lower(), set()) & iso.get(b.lower(), set())}
    return {"commit": COMMIT, "nist_iso": score(known, NIST, ISO, direct, {a for a in known[NIST] if a.lower() in nist}), "pci_iso": score(known, PCI, ISO, shared, {a for a in known[PCI] if a.lower() in pci})}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(everything(sys.argv[1]), indent=1))
