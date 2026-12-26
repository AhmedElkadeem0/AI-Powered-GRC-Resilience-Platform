"""Check business impact analysis recovery targets (SRS M12-01) with synthetic inputs in minutes.

Recovery time and recovery point are separate constraints. Both must pass for the analysis to pass.
Arithmetic and comparisons are exact, and reported minutes are exact decimal strings.
"""
import argparse
import json
import sys
from decimal import Context, Decimal, Inexact, InvalidOperation, Rounded, localcontext
from pathlib import Path

# Field names follow API-01, which already publishes mtd_minutes and rpo_minutes.
FIELDS = ("rto_minutes", "wrt_minutes", "mtd_minutes", "rpo_minutes", "data_loss_minutes")
# The supported range keeps every accepted value, and RTO + WRT, within EXACT's precision.
MAX_MINUTES = Decimal("1e40")  # parsed, not computed, so no caller context can round it at import
MAX_PLACES = 20
# Any rounding raises, so a result can never come from an approximated sum.
EXACT = Context(prec=80, traps=[Inexact, Rounded, InvalidOperation])
# Clearly synthetic. RTO and WRT for PayHarbor assets are still pending the business review.
DEMO = {"scenario": "synthetic-payment-api-demo", "rto_minutes": 20, "wrt_minutes": 10, "mtd_minutes": 30,
        "rpo_minutes": 5, "data_loss_minutes": 15}


class BIAInputError(ValueError):
    """Inputs that cannot be evaluated. Lists every problem found."""

    def __init__(self, problems):
        super().__init__("; ".join(problems))
        self.problems = problems


def strip(value):
    """The same number without trailing zeros, built from its digits so no context can round it.

    1.000 becomes 1 and 0E-1000 becomes 0, so written zeros never count against EXACT's precision.
    """
    if not value:
        return Decimal(0)
    sign, digits, exponent = value.as_tuple()
    written = "".join(map(str, digits))
    kept = written.rstrip("0")
    return Decimal((sign, tuple(map(int, kept)), exponent + len(written) - len(kept)))


def text(value):
    """Exact fixed-point form, so a reported value never hides a difference that decides the result."""
    if not value:
        return "0"
    written = f"{value:f}"
    return written.rstrip("0").rstrip(".") if "." in written else written


def read_minutes(inputs):
    """Return the five durations as exact decimals. A float counts as the number it prints as.

    Read JSON with parse_float=Decimal, as the command line does, to keep every written digit.
    """
    if not isinstance(inputs, dict):
        raise BIAInputError(["expected an object with " + ", ".join(FIELDS)])
    problems = [f"unknown field {name!r}" for name in inputs if name not in FIELDS + ("scenario",)]
    minutes = {}
    for name in FIELDS:
        value = inputs.get(name)
        if name not in inputs or value is None:
            problems.append(f"{name} is missing")
            continue
        if type(value) not in (int, float, Decimal):  # bool is an int subclass, so compare types exactly
            problems.append(f"{name} must be a number of minutes, not {type(value).__name__}")
            continue
        exact = Decimal(str(value)) if type(value) is float else Decimal(value)
        if not exact.is_finite():
            problems.append(f"{name} must be finite")
        elif exact < 0:
            problems.append(f"{name} must not be negative")
        elif exact > MAX_MINUTES:
            problems.append(f"{name} is out of range: at most 10^40 minutes is supported")
        elif -strip(exact).as_tuple().exponent > MAX_PLACES:
            problems.append(f"{name} is out of range: at most {MAX_PLACES} decimal places are supported")
        else:
            minutes[name] = strip(exact)
    if problems:
        raise BIAInputError(problems)
    return minutes


def evaluate(inputs):
    """Return both constraint results and the overall verdict, or raise BIAInputError."""
    m = read_minutes(inputs)
    with localcontext(EXACT):
        recovery = m["rto_minutes"] + m["wrt_minutes"]
        time_margin = abs(m["mtd_minutes"] - recovery)
        loss_margin = abs(m["rpo_minutes"] - m["data_loss_minutes"])
    # Decimal comparisons are exact whatever the context.
    time_ok = recovery <= m["mtd_minutes"]
    loss_ok = m["data_loss_minutes"] <= m["rpo_minutes"]
    rto, wrt, mtd, rpo, loss = (text(m[name]) for name in FIELDS)
    recovery_time = {
        "constraint": "RTO + WRT <= MTD", "recovery_minutes": text(recovery), "limit_minutes": mtd,
        "passed": time_ok,
        "explanation": (f"Recovery time passes: RTO {rto} + WRT {wrt} = {text(recovery)} min is within MTD {mtd}"
                        f" min ({text(time_margin)} min to spare)." if time_ok else
                        f"Recovery time fails: RTO {rto} + WRT {wrt} = {text(recovery)} min exceeds MTD {mtd}"
                        f" min by {text(time_margin)} min.")}
    recovery_point = {
        "constraint": "modelled data loss <= RPO", "data_loss_minutes": loss, "limit_minutes": rpo,
        "passed": loss_ok,
        "explanation": (f"Recovery point passes: modelled data loss {loss} min is within RPO {rpo} min"
                        f" ({text(loss_margin)} min to spare)." if loss_ok else
                        f"Recovery point fails: modelled data loss {loss} min exceeds RPO {rpo} min"
                        f" by {text(loss_margin)} min.")}
    failed = [name for name, ok in (("recovery time", time_ok), ("recovery point", loss_ok)) if not ok]
    return {"passed": not failed, "recovery_time": recovery_time, "recovery_point": recovery_point,
            "explanation": ("Both recovery constraints pass." if not failed else
                            "Failed constraint: " + " and ".join(failed) + ".")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("input", nargs="?", type=Path, help="JSON object with the five *_minutes fields")
    source.add_argument("--demo", action="store_true", help="Evaluate the built-in synthetic example")
    args = parser.parse_args()
    try:
        inputs = DEMO if args.demo else json.loads(args.input.read_text(encoding="utf-8"), parse_float=Decimal)
        result = evaluate(inputs)
    except (BIAInputError, json.JSONDecodeError) as error:
        print(json.dumps({"error": "invalid_input", "detail": str(error)}, indent=2))
        sys.exit(2)
    # Echo decimal inputs as exact strings rather than rounding them back to floats.
    print(json.dumps({"input": inputs} | result, indent=2, default=text))
    # The demo shows a mixed result on purpose, so it reports success once it has run.
    sys.exit(0 if args.demo or result["passed"] else 1)
