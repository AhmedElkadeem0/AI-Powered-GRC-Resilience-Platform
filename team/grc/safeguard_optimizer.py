"""Choose safeguards within a budget for the highest total estimated risk reduction (SRS M11-02), synthetic inputs only.

Assumption: the synthetic risk-reduction estimates are additive, so a set reduces risk by the sum of its members'
estimates, with no overlap, dependency or diminishing return between safeguards.
The search is exact (every affordable combination is covered by a dynamic programme over total cost), and
arithmetic is exact decimal. This is decision support only: it does not read or change the Risk Register and does
not accept, approve or close any risk.
"""
import argparse
import json
import sys
from decimal import Context, Decimal, Inexact, InvalidOperation, Rounded, localcontext
from pathlib import Path

FIELDS = ("safeguard_id", "cost", "estimated_risk_reduction")
MAX_SAFEGUARDS = 20  # the number of distinct cost totals can double with each safeguard
MAX_VALUE = Decimal("1e15")  # parsed, not computed, so no caller context can round it at import
MAX_PLACES = 6
# Sums of at most 20 values below 10^15 with 6 places fit easily; any rounding raises.
EXACT = Context(prec=60, traps=[Inexact, Rounded, InvalidOperation])
ASSUMPTION = ("Estimated risk reductions are synthetic and treated as additive: a set's reduction is the sum of its "
              "members' estimates, with no overlap, dependency or diminishing return between safeguards.")
TIE_BREAK = ("Highest total estimated reduction; then lowest total cost; then fewest safeguards; then, comparing "
             "safeguard IDs in sorted order, the selection that includes the first ID where they differ.")
SCOPE_NOTE = ("Decision support with synthetic inputs only. It does not read or change the Risk Register and does "
              "not accept, approve or close any risk.")
# Hand-checked: taking SG-A (highest reduction) first leaves 4, so neither 5-cost safeguard fits (total 7);
# SG-B with SG-C costs exactly 10 and reduces 10.
DEMO = {"budget": 10, "safeguards": [
    {"safeguard_id": "SG-A", "cost": 6, "estimated_risk_reduction": 7},
    {"safeguard_id": "SG-B", "cost": 5, "estimated_risk_reduction": 5},
    {"safeguard_id": "SG-C", "cost": 5, "estimated_risk_reduction": 5}]}


class SafeguardInputError(ValueError):
    """Inputs that cannot be optimized. Lists every problem found."""

    def __init__(self, problems):
        super().__init__("; ".join(problems))
        self.problems = problems


# strip and text are copied from grc/bia_validator.py rather than imported: that module computes Decimal(10) ** 40
# at import, which raises under a caller context with low precision and the Rounded trap.
def strip(value):
    """The same number without trailing zeros, built from its digits so no context can round it."""
    if not value:
        return Decimal(0)
    sign, digits, exponent = value.as_tuple()
    written = "".join(map(str, digits))
    kept = written.rstrip("0")
    return Decimal((sign, tuple(map(int, kept)), exponent + len(written) - len(kept)))


def text(value):
    """Exact fixed-point form."""
    if not value:
        return "0"
    written = f"{value:f}"
    return written.rstrip("0").rstrip(".") if "." in written else written


def number(value, name, problems):
    """Return value as an exact non-negative Decimal without trailing zeros, or record why it cannot be one.

    A float counts as the number it prints as. Trailing zeros are dropped digit by digit before the scale check,
    so 1.000... passes and a nonzero digit past MAX_PLACES is rejected, never rounded away.
    """
    if type(value) not in (int, float, Decimal):  # bool is an int subclass, so compare types exactly
        problems.append(f"{name} must be a number, not {type(value).__name__}")
        return None
    exact = Decimal(str(value)) if type(value) is float else Decimal(value)
    if not exact.is_finite():
        problems.append(f"{name} must be finite")
    elif exact < 0:
        problems.append(f"{name} must not be negative")
    elif exact > MAX_VALUE:
        problems.append(f"{name} is out of range: at most 10^15 is supported")
    elif -strip(exact).as_tuple().exponent > MAX_PLACES:
        problems.append(f"{name} is out of range: at most {MAX_PLACES} decimal places are supported")
    else:
        return strip(exact)
    return None


def read_inputs(inputs):
    """Return (budget, safeguards sorted by ID) as exact decimals, or raise SafeguardInputError."""
    if not isinstance(inputs, dict):
        raise SafeguardInputError(["expected an object with budget and safeguards"])
    problems = [f"unknown field {name!r}" for name in inputs if name not in ("budget", "safeguards")]
    budget = number(inputs["budget"], "budget", problems) if "budget" in inputs else problems.append("budget is missing")
    items = inputs.get("safeguards")
    if "safeguards" not in inputs:
        problems.append("safeguards is missing")
        items = []
    elif not isinstance(items, list):
        problems.append("safeguards must be a list")
        items = []
    elif len(items) > MAX_SAFEGUARDS:
        raise SafeguardInputError(problems + [f"at most {MAX_SAFEGUARDS} safeguards are supported; got {len(items)}"])
    safeguards, seen = [], set()
    for index, item in enumerate(items):
        where = f"safeguards[{index}]"
        if not isinstance(item, dict):
            problems.append(f"{where} must be an object")
            continue
        safeguard_id = item.get("safeguard_id")
        if not isinstance(safeguard_id, str) or not safeguard_id.strip():
            problems.append(f"{where}: safeguard_id must be a non-empty string")
            continue
        where = f"{where} ({safeguard_id})"
        if safeguard_id in seen:
            problems.append(f"duplicate safeguard_id {safeguard_id!r}")
            continue
        seen.add(safeguard_id)
        found = len(problems)
        problems += [f"{where}: unknown field {name!r}" for name in item if name not in FIELDS]
        values = {}
        for name in FIELDS[1:]:
            if name not in item:
                problems.append(f"{where}: {name} is missing")
            else:
                values[name] = number(item[name], f"{where}: {name}", problems)
        if len(problems) == found:
            safeguards.append({"safeguard_id": safeguard_id, **values})
    if problems:
        raise SafeguardInputError(problems)
    return budget, sorted(safeguards, key=lambda s: s["safeguard_id"])


def optimize(inputs):
    """Return the selected safeguards, their total cost and total estimated reduction, or raise SafeguardInputError.

    best maps each reachable total cost to the best selection with exactly that cost, ranked by
    (reduction, -count, mask). mask has the bit for the first sorted ID highest, so a larger mask includes the
    first differing ID. All three parts add up when a safeguard joins two disjoint selections, so keeping one
    selection per cost loses no optimum and the tie-break stays exact.
    """
    budget, safeguards = read_inputs(inputs)
    n = len(safeguards)
    best = {Decimal(0): (Decimal(0), 0, 0)}
    with localcontext(EXACT):
        for index, item in enumerate(safeguards):
            bit = 1 << (n - 1 - index)
            for cost, (reduction, count, mask) in list(best.items()):
                new_cost = cost + item["cost"]
                if new_cost > budget:
                    continue
                candidate = (reduction + item["estimated_risk_reduction"], count + 1, mask | bit)
                current = best.get(new_cost)
                if current is None or (candidate[0], -candidate[1], candidate[2]) > (current[0], -current[1], current[2]):
                    best[new_cost] = candidate
    # copy_negate is exact whatever the caller's context, so close costs never tie by rounding.
    cost, (reduction, count, mask) = max(best.items(),
                                         key=lambda kv: (kv[1][0], kv[0].copy_negate(), -kv[1][1], kv[1][2]))
    chosen = [s for index, s in enumerate(safeguards) if mask >> (n - 1 - index) & 1]
    with localcontext(EXACT):
        remaining = budget - cost
    return {"budget": text(budget),
            "selected": [{"safeguard_id": s["safeguard_id"], "cost": text(s["cost"]),
                          "estimated_risk_reduction": text(s["estimated_risk_reduction"])} for s in chosen],
            "total_cost": text(cost), "total_estimated_risk_reduction": text(reduction), "remaining_budget": text(remaining),
            "unaffordable": [s["safeguard_id"] for s in safeguards if s["cost"] > budget],
            "assumption": ASSUMPTION, "tie_break": TIE_BREAK, "scope_note": SCOPE_NOTE}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("input", nargs="?", type=Path, help="JSON object with budget and safeguards")
    source.add_argument("--demo", action="store_true", help="Optimize the built-in synthetic example")
    args = parser.parse_args()
    try:
        inputs = DEMO if args.demo else json.loads(args.input.read_text(encoding="utf-8"), parse_float=Decimal)
        result = optimize(inputs)
    except (SafeguardInputError, json.JSONDecodeError, OSError) as error:
        print(json.dumps({"error": "invalid_input", "detail": str(error)}, indent=2))
        sys.exit(2)
    print(json.dumps({"input": inputs, "result": result}, indent=2, default=text))
