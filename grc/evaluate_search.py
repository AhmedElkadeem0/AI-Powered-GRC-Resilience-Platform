"""How often the search puts a right requirement first, or among the first five: python3 -m grc.evaluate_search (needs GRC_OLLAMA for the search by meaning).

The questions are in data/questions.json. Every second one was used to choose the search settings, so only the others measure it.
"""
import json
import os
import tempfile

from .team import ROOT


def main():
    from . import assets, db, local_ai, regulations, risks
    q = json.loads((ROOT / "data/questions.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as folder:
        os.environ["GRC_DB"] = f"{folder}/search.db"
        db.prepare(), assets.seed(), regulations.prepare(), risks.prepare()
        with db.reading() as c:
            c.executescript(local_ai.SCHEMA)
        local_ai.fill()
        with db.reading() as c:
            for name, find in (("Shared words", lambda t: regulations.search(c, t, 5)), ("Meaning", lambda t: local_ai.search(c, t, 5)[2])):
                for half, use in ((1, "measured"), (0, "used to choose")):
                    places = [next((i for i, f in enumerate(find(x["question"])) if [f["document_id"], f["number"]] in x["expected"]), 9) for x in q["questions"][half::2]]
                    print(f"{name:13} {use:15} first: {places.count(0):2} of {len(places)}   in the first five: {sum(p < 5 for p in places):2}")
            print("Unanswerable questions noticed:", sum(not local_ai.search(c, t)[1] for t in q["unanswerable"]), "of", len(q["unanswerable"]), "| answerable ones wrongly called so:", sum(not local_ai.search(c, x["question"])[1] for x in q["questions"][1::2]), "of", len(q["questions"][1::2]))


if __name__ == "__main__":
    main()
