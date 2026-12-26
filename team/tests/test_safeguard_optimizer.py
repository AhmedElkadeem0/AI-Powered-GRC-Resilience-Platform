"""Test the SRS M11-02 safeguard optimizer with synthetic budgets and hand-checked selections.

Estimated risk reductions are assumed additive. No Risk Register file, database or approval workflow is involved.
"""
import json
import subprocess
import sys
import unittest
from decimal import Context, Decimal, localcontext
from itertools import combinations, permutations
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from safeguard_optimizer import DEMO, MAX_SAFEGUARDS, SafeguardInputError, optimize

SCRIPT = ROOT / "grc/safeguard_optimizer.py"


def sg(safeguard_id, cost, reduction):
    return {"safeguard_id": safeguard_id, "cost": cost, "estimated_risk_reduction": reduction}


def selected_ids(result):
    return [item["safeguard_id"] for item in result["selected"]]


def greedy(budget, safeguards):
    """Take the highest remaining reduction that still fits. Used only to show it is not optimal."""
    total, spent = 0, 0
    for item in sorted(safeguards, key=lambda s: -s["estimated_risk_reduction"]):
        if spent + item["cost"] <= budget:
            spent += item["cost"]
            total += item["estimated_risk_reduction"]
    return total


def brute_force_best(budget, safeguards):
    """Highest additive reduction over every affordable subset."""
    return max(sum(s["estimated_risk_reduction"] for s in subset)
               for size in range(len(safeguards) + 1) for subset in combinations(safeguards, size)
               if sum(s["cost"] for s in subset) <= budget)


# Hand-checked: SG-A has the highest reduction (and the best reduction per unit of cost), so a greedy choice
# takes it first (cost 6, reduction 7) and then neither 5-cost safeguard fits the remaining 4. Taking SG-B and SG-C
# instead costs exactly 10 and reduces 10.
GREEDY_TRAP = {"budget": 10, "safeguards": [sg("SG-A", 6, 7), sg("SG-B", 5, 5), sg("SG-C", 5, 5)]}


class SafeguardOptimizerTest(unittest.TestCase):
    def rejected(self, inputs):
        with self.assertRaises(SafeguardInputError) as caught:
            optimize(inputs)
        return caught.exception.problems

    def test_beats_taking_the_highest_value_safeguard_first(self):
        result = optimize(GREEDY_TRAP)
        self.assertEqual(greedy(10, GREEDY_TRAP["safeguards"]), 7)
        self.assertEqual(selected_ids(result), ["SG-B", "SG-C"])
        self.assertEqual((result["total_cost"], result["total_estimated_risk_reduction"]), ("10", "10"))
        self.assertEqual(result["remaining_budget"], "0")

    def test_exact_budget_is_affordable(self):
        safeguards = [sg("SG-1", 4, 3), sg("SG-2", 5, 4), sg("SG-3", 6, 6)]
        result = optimize({"budget": 9, "safeguards": safeguards})
        self.assertEqual(selected_ids(result), ["SG-1", "SG-2"])
        self.assertEqual((result["total_cost"], result["total_estimated_risk_reduction"]), ("9", "7"))
        # One cent less and the pair no longer fits, so SG-3 alone is best.
        decimal = [sg("SG-1", Decimal("4.50"), 3), sg("SG-2", Decimal("4.49"), 4), sg("SG-3", 6, 6)]
        self.assertEqual(selected_ids(optimize({"budget": Decimal("8.99"), "safeguards": decimal})), ["SG-1", "SG-2"])
        self.assertEqual(selected_ids(optimize({"budget": Decimal("8.98"), "safeguards": decimal})), ["SG-3"])

    def test_unaffordable_safeguards_are_listed_and_never_selected(self):
        result = optimize({"budget": 5, "safeguards": [sg("SG-X", 12, 100), sg("SG-Y", 3, 2), sg("SG-Z", 2, 2)]})
        self.assertEqual(selected_ids(result), ["SG-Y", "SG-Z"])
        self.assertEqual(result["unaffordable"], ["SG-X"])
        self.assertEqual((result["total_cost"], result["total_estimated_risk_reduction"]), ("5", "4"))

    def test_nothing_affordable_selects_nothing(self):
        result = optimize({"budget": 1, "safeguards": [sg("SG-X", 2, 5)]})
        self.assertEqual((result["selected"], result["total_cost"], result["total_estimated_risk_reduction"]), ([], "0", "0"))
        self.assertEqual(optimize({"budget": 0, "safeguards": []})["selected"], [])

    def test_equal_reduction_prefers_lower_cost(self):
        result = optimize({"budget": 10, "safeguards": [sg("SG-P", 7, 5), sg("SG-Q", 4, 5)]})
        self.assertEqual(selected_ids(result), ["SG-Q"])

    def test_equal_reduction_and_cost_prefers_fewer_safeguards(self):
        result = optimize({"budget": 6, "safeguards": [sg("SG-M2", 3, 3), sg("SG-M3", 3, 3), sg("SG-M1", 6, 6)]})
        self.assertEqual(selected_ids(result), ["SG-M1"])

    def test_full_tie_prefers_earliest_id_whatever_the_input_order(self):
        items = [sg("SG-T2", 5, 4), sg("SG-T1", 5, 4), sg("SG-T3", 5, 4)]
        for order in permutations(items):
            with self.subTest(order=[s["safeguard_id"] for s in order]):
                self.assertEqual(selected_ids(optimize({"budget": 5, "safeguards": list(order)})), ["SG-T1"])

    def test_zero_reduction_safeguard_is_not_selected_even_if_free(self):
        result = optimize({"budget": 4, "safeguards": [sg("SG-FREE", 0, 0), sg("SG-R", 4, 1)]})
        self.assertEqual(selected_ids(result), ["SG-R"])

    def test_matches_brute_force_on_small_synthetic_sets(self):
        cases = [GREEDY_TRAP,
                 {"budget": 15, "safeguards": [sg("A", 5, 9), sg("B", 6, 10), sg("C", 4, 6), sg("D", 3, 5), sg("E", 7, 12)]},
                 {"budget": 7, "safeguards": [sg("A", 1, 1), sg("B", 3, 4), sg("C", 4, 5), sg("D", 5, 7)]}]
        for case in cases:
            with self.subTest(budget=case["budget"]):
                best = optimize(case)
                self.assertEqual(Decimal(best["total_estimated_risk_reduction"]),
                                 brute_force_best(case["budget"], case["safeguards"]))
                self.assertLessEqual(Decimal(best["total_cost"]), case["budget"])

    def test_selection_and_tie_break_match_exhaustive_search(self):
        # Small integers make ties common. The exhaustive key is the documented tie-break, written independently.
        rng = Random(41902)
        for case in range(300):
            size = rng.randint(0, 7)
            safeguards = [sg(f"S{i}", rng.randint(0, 6), rng.randint(0, 6)) for i in rng.sample(range(10), size)]
            budget = rng.randint(0, 15)
            ids = sorted(s["safeguard_id"] for s in safeguards)

            def key(subset):
                chosen = {s["safeguard_id"] for s in subset}
                return (sum(s["estimated_risk_reduction"] for s in subset), -sum(s["cost"] for s in subset),
                        -len(subset), tuple(i in chosen for i in ids))

            subsets = [subset for n in range(size + 1) for subset in combinations(safeguards, n)
                       if sum(s["cost"] for s in subset) <= budget]
            expected = sorted(s["safeguard_id"] for s in max(subsets, key=key))
            with self.subTest(case=case):
                self.assertEqual(selected_ids(optimize({"budget": budget, "safeguards": safeguards})), expected)

    def test_result_is_repeatable_and_states_assumption_and_scope(self):
        first, second = optimize(GREEDY_TRAP), optimize(json.loads(json.dumps(GREEDY_TRAP)))
        self.assertEqual(first, second)
        self.assertIn("additive", first["assumption"])
        self.assertIn("does not read or change the Risk Register", first["scope_note"])
        self.assertIn("approve", first["scope_note"])

    def test_invalid_inputs_report_every_problem(self):
        cases = {
            "not an object": ([], ["expected an object with budget and safeguards"]),
            "missing fields": ({}, ["budget is missing", "safeguards is missing"]),
            "unknown top-level field": ({"budget": 1, "safeguards": [], "approved": True}, ["unknown field 'approved'"]),
            "negative budget": ({"budget": -1, "safeguards": []}, ["budget must not be negative"]),
            "bool budget": ({"budget": True, "safeguards": []}, ["budget must be a number, not bool"]),
            "string budget": ({"budget": "10", "safeguards": []}, ["budget must be a number, not str"]),
            "infinite budget": ({"budget": Decimal("Infinity"), "safeguards": []}, ["budget must be finite"]),
            "safeguards not a list": ({"budget": 1, "safeguards": {}}, ["safeguards must be a list"]),
            "safeguard not an object": ({"budget": 1, "safeguards": [5]}, ["safeguards[0] must be an object"]),
            "missing safeguard fields": ({"budget": 1, "safeguards": [{"safeguard_id": "A"}]},
                                         ["safeguards[0] (A): cost is missing",
                                          "safeguards[0] (A): estimated_risk_reduction is missing"]),
            "unknown safeguard field": ({"budget": 1, "safeguards": [dict(sg("A", 1, 1), risk_accepted=True)]},
                                        ["safeguards[0] (A): unknown field 'risk_accepted'"]),
            "bad IDs": ({"budget": 1, "safeguards": [sg("", 1, 1), sg(7, 1, 1)]},
                        ["safeguards[0]: safeguard_id must be a non-empty string",
                         "safeguards[1]: safeguard_id must be a non-empty string"]),
            "duplicate IDs": ({"budget": 1, "safeguards": [sg("A", 1, 1), sg("A", 2, 2)]}, ["duplicate safeguard_id 'A'"]),
            "negative cost and NaN reduction": ({"budget": 1, "safeguards": [sg("A", -1, Decimal("NaN"))]},
                                                ["safeguards[0] (A): cost must not be negative",
                                                 "safeguards[0] (A): estimated_risk_reduction must be finite"]),
            "too many places": ({"budget": Decimal("1.0000001"), "safeguards": []},
                                ["budget is out of range: at most 6 decimal places are supported"]),
            "too large": ({"budget": 10 ** 16, "safeguards": []},
                          ["budget is out of range: at most 10^15 is supported"]),
        }
        for name, (inputs, problems) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.rejected(inputs), problems)

    def test_written_trailing_zeros_are_accepted_exactly(self):
        one = Decimal("1." + "0" * 100)
        result = optimize({"budget": one, "safeguards": [sg("SG-1", one, one)]})
        self.assertEqual(selected_ids(result), ["SG-1"])
        self.assertEqual((result["budget"], result["total_cost"], result["total_estimated_risk_reduction"],
                          result["remaining_budget"]), ("1", "1", "1", "0"))

    def test_nonzero_digit_past_six_places_is_rejected_not_rounded(self):
        value = Decimal("0.123456" + "0" * 35 + "1")
        self.assertEqual(self.rejected({"budget": value, "safeguards": []}),
                         ["budget is out of range: at most 6 decimal places are supported"])
        self.assertEqual(self.rejected({"budget": 1, "safeguards": [sg("SG-1", value, 1)]}),
                         ["safeguards[0] (SG-1): cost is out of range: at most 6 decimal places are supported"])

    def test_cost_tie_break_ignores_the_callers_decimal_context(self):
        # Equal reductions, so the cheaper B must win; at precision 2 both costs would round to 1.0.
        safeguards = [sg("SG-A", Decimal("1.02"), 1), sg("SG-B", Decimal("1.01"), 1)]
        with localcontext(Context(prec=2)):
            result = optimize({"budget": 2, "safeguards": safeguards})
        self.assertEqual(selected_ids(result), ["SG-B"])
        self.assertEqual((result["total_cost"], result["remaining_budget"]), ("1.01", "0.99"))

    def test_imports_and_runs_under_a_low_precision_context_with_rounded_trapped(self):
        # A fresh interpreter, so the module's import-time constants are built under the hostile context.
        code = ("import decimal, json, sys\n"
                "context = decimal.getcontext(); context.prec = 2; context.traps[decimal.Rounded] = True\n"
                f"sys.path.insert(0, {str(ROOT / 'grc')!r})\n"
                "import safeguard_optimizer as s\n"
                "print(json.dumps({'max': str(s.MAX_VALUE), 'bia_loaded': 'bia_validator' in sys.modules,\n"
                "                  'demo': s.optimize(s.DEMO)}))\n")
        run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        result = json.loads(run.stdout)
        self.assertEqual(result["max"], "1E+15")
        self.assertFalse(result["bia_loaded"])
        self.assertEqual(result["demo"], json.loads(json.dumps(optimize(DEMO))))

    def test_too_many_safeguards_is_rejected(self):
        safeguards = [sg(f"SG-{i:02d}", 1, 1) for i in range(MAX_SAFEGUARDS + 1)]
        self.assertEqual(self.rejected({"budget": 5, "safeguards": safeguards}),
                         [f"at most {MAX_SAFEGUARDS} safeguards are supported; got {MAX_SAFEGUARDS + 1}"])

    def test_command_line(self):
        demo = subprocess.run([sys.executable, str(SCRIPT), "--demo"], capture_output=True, text=True)
        self.assertEqual(demo.returncode, 0, demo.stderr)
        self.assertEqual(json.loads(demo.stdout)["result"], json.loads(json.dumps(optimize(DEMO))))
        with TemporaryDirectory() as folder:
            good, bad = Path(folder) / "good.json", Path(folder) / "bad.json"
            good.write_text('{"budget": 8.99, "safeguards": [{"safeguard_id": "SG-1", "cost": 4.50, '
                            '"estimated_risk_reduction": 3}, {"safeguard_id": "SG-2", "cost": 4.49, '
                            '"estimated_risk_reduction": 4.1}]}')
            bad.write_text('{"budget": -1, "safeguards": []}')
            run = subprocess.run([sys.executable, str(SCRIPT), str(good)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(json.loads(run.stdout)["result"]["total_estimated_risk_reduction"], "7.1")
            run = subprocess.run([sys.executable, str(SCRIPT), str(bad)], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(run.stdout)["error"], "invalid_input")
            self.assertNotIn("Traceback", run.stderr)


if __name__ == "__main__":
    unittest.main()
