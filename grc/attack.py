"""Which NIST controls help against an ATT&CK technique, and which of our own controls ask for the same duty.

The links between techniques and NIST controls are MITRE's, see data/attack-controls.json. They say what helps in general. They do not
show that a control failed: only evidence does that.
"""
import json

from . import regulations
from .duties import compare
from .team import ROOT

KNOWN = json.loads((ROOT / "data/attack-controls.json").read_text(encoding="utf-8"))
NIST = "NIST-800-53"


def view(db, technique, asset):
    if not technique:
        return None
    used = technique if technique in KNOWN["techniques"] else technique.partition(".")[0]
    if used not in KNOWN["techniques"]:
        return {"id": technique, "name": None, "controls": [], "others": 0, "ours": []}
    name, numbers = KNOWN["techniques"][used]
    held = [dict(r) for r in db.execute("SELECT number, title, text FROM clauses WHERE document_id = ? ORDER BY position", (NIST,)) if r["number"] in numbers]
    duties = [regulations.understood(c["text"]) for c in held]
    ours = [{"id": c["id"], "name": c["name"]} for c in regulations.CONTROLS["controls"] if asset in c["assets"] and any(compare(regulations.understood(c["text"]), d) for d in duties)]
    return {"id": technique, "used": used, "name": name, "controls": [{"number": c["number"], "title": c["title"]} for c in held], "others": len(numbers) - len(held), "ours": ours}
