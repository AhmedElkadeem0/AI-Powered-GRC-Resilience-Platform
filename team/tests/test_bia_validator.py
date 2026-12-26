"""Test the SRS M12-01 business impact analysis validator with synthetic recovery targets.

No Risk Register file, asset inventory or service is involved.
"""
import json
import subprocess
import sys
import unittest
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "grc"))

from bia_validator import DEMO, FIELDS, MAX_MINUTES, BIAInputError, evaluate

SCRIPT = ROOT / "grc/bia_validator.py"
# Both constraints sit exactly on their limits.
BOUNDARY = {"rto_minutes": 40, "wrt_minutes": 20, "mtd_minutes": 60, "rpo_minutes": 15, "data_loss_minutes": 15}


def inputs(**changes):
    return BOUNDARY | changes


def run_cli(folder, document):
    """Run the command line on raw JSON text, so no digit passes through a Python float first."""
    path = Path(folder) / "synthetic.json"
    path.write_text(document)
    return subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True)


class BIAValidatorTest(unittest.TestCase):
    def rejected(self, record):
        with self.assertRaises(BIAInputError) as caught:
            evaluate(record)
        return caught.exception.problems

    def test_recovery_time_equal_to_mtd_passes(self):
        result = evaluate(BOUNDARY)
        self.assertEqual(result["recovery_time"] | {"explanation": None},
                         {"constraint": "RTO + WRT <= MTD", "recovery_minutes": "60", "limit_minutes": "60",
                          "passed": True, "explanation": None})
        self.assertTrue(result["passed"])
        self.assertEqual(result["explanation"], "Both recovery constraints pass.")

    def test_recovery_time_one_minute_over_mtd_fails(self):
        result = evaluate(inputs(wrt_minutes=21))
        self.assertEqual((result["recovery_time"]["recovery_minutes"], result["recovery_time"]["limit_minutes"]),
                         ("61", "60"))
        self.assertFalse(result["recovery_time"]["passed"])
        self.assertIn("exceeds MTD 60 min by 1 min", result["recovery_time"]["explanation"])
        self.assertFalse(result["passed"])

    def test_data_loss_equal_to_rpo_passes(self):
        point = evaluate(BOUNDARY)["recovery_point"]
        self.assertEqual(point | {"explanation": None},
                         {"constraint": "modelled data loss <= RPO", "data_loss_minutes": "15", "limit_minutes": "15",
                          "passed": True, "explanation": None})

    def test_data_loss_one_minute_over_rpo_fails(self):
        result = evaluate(inputs(data_loss_minutes=16))
        self.assertFalse(result["recovery_point"]["passed"])
        self.assertIn("exceeds RPO 15 min by 1 min", result["recovery_point"]["explanation"])
        self.assertFalse(result["passed"])

    def test_time_passes_and_point_fails(self):
        result = evaluate(inputs(data_loss_minutes=16))
        self.assertTrue(result["recovery_time"]["passed"])
        self.assertTrue(result["recovery_point"]["explanation"].startswith("Recovery point fails"))
        self.assertEqual(result["explanation"], "Failed constraint: recovery point.")

    def test_point_passes_and_time_fails(self):
        result = evaluate(inputs(rto_minutes=41))
        self.assertTrue(result["recovery_point"]["passed"])
        self.assertTrue(result["recovery_time"]["explanation"].startswith("Recovery time fails"))
        self.assertEqual(result["explanation"], "Failed constraint: recovery time.")

    def test_both_fail(self):
        result = evaluate(inputs(rto_minutes=41, data_loss_minutes=16))
        self.assertEqual(result["explanation"], "Failed constraint: recovery time and recovery point.")

    def test_constraints_are_independent(self):
        # MTD plays no part in the recovery point, and RPO none in recovery time.
        self.assertTrue(evaluate(inputs(mtd_minutes=10**6, rpo_minutes=15))["recovery_point"]["passed"])
        self.assertTrue(evaluate(inputs(rpo_minutes=0, data_loss_minutes=0))["recovery_time"]["passed"])
        result = evaluate(inputs(rto_minutes=10**30, wrt_minutes=1, mtd_minutes=10**30))
        self.assertEqual((result["recovery_time"]["passed"], result["recovery_point"]["passed"]), (False, True))

    def test_fractional_minutes_compare_as_written(self):
        result = evaluate(inputs(rto_minutes=0.1, wrt_minutes=0.2, mtd_minutes=0.3))
        self.assertEqual(result["recovery_time"]["recovery_minutes"], "0.3")
        self.assertTrue(result["recovery_time"]["passed"])
        self.assertFalse(evaluate(inputs(data_loss_minutes=15.5))["recovery_point"]["passed"])

    def test_cli_keeps_the_boundary_at_point_three(self):
        with TemporaryDirectory() as folder:
            run = run_cli(folder, json.dumps(inputs(rto_minutes=0.1, wrt_minutes=0.2, mtd_minutes=0.3)))
        self.assertEqual(run.returncode, 0)
        self.assertEqual(json.loads(run.stdout)["recovery_time"]["recovery_minutes"], "0.3")

    def test_cli_keeps_digits_beyond_float_precision(self):
        # json.loads would read 1.0000000000000001 as the float 1.0 and pass it.
        document = ('{"rto_minutes": 1.0000000000000001, "wrt_minutes": 0, "mtd_minutes": 1,'
                    ' "rpo_minutes": 5, "data_loss_minutes": 5}')
        with TemporaryDirectory() as folder:
            run = run_cli(folder, document)
        output = json.loads(run.stdout)
        self.assertEqual(run.returncode, 1)
        self.assertEqual(output["input"]["rto_minutes"], "1.0000000000000001")
        self.assertEqual(output["recovery_time"] | {"explanation": None},
                         {"constraint": "RTO + WRT <= MTD", "recovery_minutes": "1.0000000000000001",
                          "limit_minutes": "1", "passed": False, "explanation": None})
        self.assertIn("exceeds MTD 1 min by 0.0000000000000001 min", output["recovery_time"]["explanation"])
        self.assertTrue(output["recovery_point"]["passed"])
        self.assertEqual(output["explanation"], "Failed constraint: recovery time.")

    def test_cli_accepts_written_zeros_beyond_exact_precision(self):
        # Unnormalised, these need more digits than the exact context holds, and the sum raised Rounded.
        for written, value in (("1." + "0" * 100, "1"), ("0e-1000", "0")):
            document = (f'{{"rto_minutes": {written}, "wrt_minutes": 0, "mtd_minutes": 1,'
                        ' "rpo_minutes": 5, "data_loss_minutes": 5}')
            with self.subTest(written=written[:12]), TemporaryDirectory() as folder:
                run = run_cli(folder, document)
                self.assertEqual((run.returncode, run.stderr), (0, ""))
                output = json.loads(run.stdout)
                self.assertEqual((output["recovery_time"]["recovery_minutes"],
                                  output["recovery_time"]["limit_minutes"]), (value, "1"))
                self.assertTrue(output["recovery_time"]["passed"])
                self.assertTrue(output["passed"])

    def test_sum_beyond_default_decimal_precision(self):
        # The default 28-digit decimal context would round 10^30 + 1 down to 10^30 and pass it.
        record = inputs(rto_minutes=10**30, wrt_minutes=1, mtd_minutes=10**30)
        time = evaluate(record)["recovery_time"]
        self.assertFalse(time["passed"])
        self.assertEqual(time["recovery_minutes"], "1" + "0" * 29 + "1")
        self.assertEqual(time["limit_minutes"], "1" + "0" * 30)
        self.assertIn("by 1 min", time["explanation"])
        with TemporaryDirectory() as folder:
            run = run_cli(folder, json.dumps(record))
            self.assertEqual(run.returncode, 1)
            self.assertFalse(json.loads(run.stdout)["recovery_time"]["passed"])
            # The same values written in exponent form are still exact.
            run = run_cli(folder, json.dumps(BOUNDARY).replace('"rto_minutes": 40', '"rto_minutes": 1e30')
                          .replace('"wrt_minutes": 20', '"wrt_minutes": 1')
                          .replace('"mtd_minutes": 60', '"mtd_minutes": 1e30'))
            self.assertEqual(run.returncode, 1)

    def test_decimal_inputs(self):
        self.assertTrue(evaluate(inputs(data_loss_minutes=Decimal("15.00")))["recovery_point"]["passed"])
        self.assertFalse(evaluate(inputs(data_loss_minutes=Decimal("15.00000000000000000001")))["passed"])

    def test_supported_range(self):
        self.assertTrue(evaluate(inputs(rto_minutes=10**40 - 20, mtd_minutes=MAX_MINUTES))["passed"])
        self.assertFalse(evaluate(inputs(rto_minutes=10**40 - 19, mtd_minutes=MAX_MINUTES))["passed"])
        self.assertTrue(evaluate(inputs(rpo_minutes=Decimal("15." + "0" * 19 + "1")))["passed"])
        self.assertTrue(evaluate(inputs(rpo_minutes=Decimal("15." + "0" * 30)))["passed"])
        cases = [(10**40 + 1, "at most 10^40 minutes"), (10**400, "at most 10^40 minutes"),
                 (1e300, "at most 10^40 minutes"), (Decimal("1E+41"), "at most 10^40 minutes"),
                 (Decimal("15." + "0" * 20 + "1"), "at most 20 decimal places"),
                 (1e-30, "at most 20 decimal places"), (Decimal("1E-999999999"), "at most 20 decimal places")]
        for value, reason in cases:
            with self.subTest(value=value):
                problems = self.rejected(inputs(rpo_minutes=value))
                self.assertEqual(len(problems), 1)
                self.assertIn("rpo_minutes is out of range", problems[0])
                self.assertIn(reason, problems[0])

    def test_zero_values_are_accepted(self):
        self.assertTrue(evaluate(dict.fromkeys(FIELDS, 0))["passed"])
        self.assertEqual(evaluate(inputs(rpo_minutes=-0.0, data_loss_minutes=0))["recovery_point"]["limit_minutes"],
                         "0")

    def test_missing_values(self):
        for name in FIELDS:
            with self.subTest(name=name):
                self.assertEqual(self.rejected({k: v for k, v in BOUNDARY.items() if k != name}),
                                 [f"{name} is missing"])
                self.assertEqual(self.rejected(inputs(**{name: None})), [f"{name} is missing"])
        self.assertEqual(len(self.rejected({})), len(FIELDS))

    def test_invalid_values(self):
        cases = [(-1, "must not be negative"), (-0.5, "must not be negative"),
                 (Decimal("-1E-20"), "must not be negative"), (float("nan"), "must be finite"),
                 (float("inf"), "must be finite"), (float("-inf"), "must be finite"),
                 (Decimal("NaN"), "must be finite"), (Decimal("sNaN"), "must be finite"),
                 (Decimal("Infinity"), "must be finite"), ("30", "not str"), ("", "not str"),
                 (True, "not bool"), (False, "not bool"), ([30], "not list"), ({"value": 30}, "not dict")]
        for name in FIELDS:
            for value, reason in cases:
                with self.subTest(name=name, value=value):
                    problems = self.rejected(inputs(**{name: value}))
                    self.assertEqual(len(problems), 1)
                    self.assertIn(name, problems[0])
                    self.assertIn(reason, problems[0])

    def test_every_problem_is_reported(self):
        problems = self.rejected({"rto_minutes": -1, "wrt_minutes": True, "mtd_minutes": "60", "rpo": 15})
        self.assertEqual(problems, ["unknown field 'rpo'", "rto_minutes must not be negative",
                                    "wrt_minutes must be a number of minutes, not bool",
                                    "mtd_minutes must be a number of minutes, not str", "rpo_minutes is missing",
                                    "data_loss_minutes is missing"])

    def test_non_object_input(self):
        for record in (None, [], [BOUNDARY], "BOUNDARY", 60):
            with self.subTest(record=record):
                self.assertEqual(len(self.rejected(record)), 1)

    def test_demo_runs(self):
        run = subprocess.run([sys.executable, str(SCRIPT), "--demo"], capture_output=True, text=True, check=True)
        output = json.loads(run.stdout)
        self.assertEqual(output["input"], DEMO)
        self.assertTrue(output["recovery_time"]["passed"])
        self.assertFalse(output["recovery_point"]["passed"])
        self.assertFalse(output["passed"])

    def test_imports_and_runs_under_a_low_precision_context_with_rounded_trapped(self):
        # A fresh interpreter, so the module's import-time constants are built under the hostile context.
        code = ("import decimal, json, sys\n"
                "context = decimal.getcontext(); context.prec = 2; context.traps[decimal.Rounded] = True\n"
                f"sys.path.insert(0, {str(ROOT / 'grc')!r})\n"
                "import bia_validator as b\n"
                "print(json.dumps({'max': str(b.MAX_MINUTES), 'demo': b.evaluate(b.DEMO)}, default=b.text))\n")
        run = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        result = json.loads(run.stdout)
        self.assertEqual(Decimal(result["max"]), Decimal(10**40))
        self.assertEqual(result["demo"], json.loads(json.dumps(evaluate(DEMO))))

    def test_command_line_exit_codes(self):
        with TemporaryDirectory() as folder:
            for record, code in ((BOUNDARY, 0), (inputs(rto_minutes=41), 1), (inputs(rto_minutes=-1), 2)):
                with self.subTest(record=record):
                    self.assertEqual(run_cli(folder, json.dumps(record)).returncode, code)
            for document in ("{not json", json.dumps(BOUNDARY).replace("40", "NaN", 1)):
                with self.subTest(document=document):
                    run = run_cli(folder, document)
                    self.assertEqual((run.returncode, json.loads(run.stdout)["error"]), (2, "invalid_input"))


if __name__ == "__main__":
    unittest.main()
