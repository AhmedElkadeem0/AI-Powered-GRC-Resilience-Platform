"""Which safeguards lower the risks most within a budget (SRS M11-02).

The search tries every combination, so its answer is the best one and always the same. The team's optimizer adds benefits up,
which counts twice when two safeguards do the same job. Here every combination is scored as a whole: when two safeguards lower
the same number of a risk, only the stronger one counts. Benefits are counted in ISO/IEC 27005 points, whichever method the
company uses, because the other methods have too few steps to compare. This is advice: it changes no plan and no score.
"""
import json

from .methods import AREAS, START, score
from .team import ROOT

SAFEGUARDS = {s["id"]: s for s in json.loads((ROOT / "data/safeguards.json").read_text(encoding="utf-8"))["safeguards"]}
MOST = 16      # each safeguard doubles the number of combinations
if len(SAFEGUARDS) > MOST or any(type(s["cost"]) is not int or s["cost"] < 1 for s in SAFEGUARDS.values()):
    raise RuntimeError(f"data/safeguards.json may hold at most {MOST} safeguards, each with a whole cost of at least 1")
ABOUT = ["Every combination is tried, so no better choice exists for these estimates.",
         "Benefit is the fall in ISO/IEC 27005 points (0 to 25 for each risk), starting from the risk as it is now. After Red proves an attack, repairing that weakness is worth more.",
         "If two safeguards lower the same number of a risk, only the stronger one counts.",
         "Equal benefit: the cheaper choice wins, then the one with fewer safeguards, then the lower numbers.",
         "Costs and effects are invented and must be checked by the team."]


def after(risk, chosen, catalogue=SAFEGUARDS):
    """The facts of a risk if these safeguards work as estimated."""
    facts = {"tried": risk["tried"], "succeeds": risk["succeeds_by_stage"]["residual"], **risk["impact"]}
    for s in chosen:
        for fact, to in catalogue[s]["effects"].get(risk["risk_id"], {}).items():
            facts[fact] = min(facts[fact], to)
    return {"tried": facts["tried"], "succeeds": facts["succeeds"], "impact": {k: facts[k] for k in AREAS}}


def points(risk, chosen, catalogue, weights=START):
    """Tenths of an ISO point, as a whole number, so that sums are exact."""
    f = after(risk, chosen, catalogue)
    return round(score("iso-27005", f["tried"], f["succeeds"], f["impact"], weights)["score"] * 10)


def best(rows, budget, have=(), catalogue=SAFEGUARDS, weights=START):
    """rows: assessed risks. have: safeguards already carried out. They are never bought again, and their effect is counted first."""
    options = [s for s in sorted(catalogue) if s not in have]
    size, tables, start = len(options), [], 0
    for risk in rows:
        mine = [i for i, s in enumerate(options) if risk["risk_id"] in catalogue[s]["effects"]]
        mask, base, table = sum(1 << i for i in mine), points(risk, have, catalogue, weights), {}
        start += base
        for pick in range(1 << len(mine)):
            bits = [i for j, i in enumerate(mine) if pick >> j & 1]
            table[sum(1 << i for i in bits)] = base - points(risk, [*have, *(options[i] for i in bits)], catalogue, weights)
        if mine:
            tables.append((mask, table))
    costs, top, curve = [0] * (1 << size), None, {}
    for pick in range(1 << size):
        if pick:
            low = pick & -pick
            costs[pick] = costs[pick ^ low] + catalogue[options[low.bit_length() - 1]]["cost"]
        cost, gain = costs[pick], sum(table[pick & mask] for mask, table in tables)
        if gain > curve.get(cost, -1):
            curve[cost] = gain
        if cost <= budget:
            key = (gain, -cost, -pick.bit_count(), [-i for i in range(size) if pick >> i & 1])
            if top is None or key > top[0]:
                top = key, pick
    chosen, steps, most = [s for i, s in enumerate(options) if top[1] >> i & 1], [], -1
    for cost in sorted(curve):
        if curve[cost] > most:
            most = curve[cost]
            steps.append((cost, most))
    cost, gain = costs[top[1]], top[0][0]
    more = next(((c, g) for c, g in steps if c > budget and g > gain), None)
    levels = []
    for risk in rows:
        was, then = points(risk, have, catalogue, weights), points(risk, [*have, *chosen], catalogue, weights)
        if was != then:
            levels.append({"risk_id": risk["risk_id"], "scenario": risk["scenario"], "before": was / 10, "after": then / 10, "by": [s for s in chosen if risk["risk_id"] in catalogue[s]["effects"]]})
    return {"budget": budget, "chosen": [{"id": s, "name": catalogue[s]["name"], "cost": catalogue[s]["cost"], "risks": sorted(catalogue[s]["effects"])} for s in chosen], "cost": cost, "left": budget - cost,
            "now": start / 10, "gain": gain / 10, "per_thousand": round(gain * 100 / cost, 2) if cost else None, "risks": levels, "have": sorted(have), "not_chosen": [{"id": s, "name": catalogue[s]["name"], "cost": catalogue[s]["cost"]} for s in options if s not in chosen],
            "next": more and {"budget": more[0], "gain": more[1] / 10}, "about": ABOUT}
