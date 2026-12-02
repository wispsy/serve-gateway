import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("load_profile", Path(__file__).parents[1] / "scripts/load_profile.py")
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class LoadGateTests(unittest.TestCase):
    def test_failed_gate_retains_partial_measurements(self):
        async def fail(args, report):
            report["partial"] = {"operations": 3, "traced_bytes": 123}
            raise profile.GateFailure("fixture correctness gate")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "failure.json"
            with patch.object(profile.sys, "argv", ["load_profile.py", "--output", str(path)]), \
                    patch.object(profile, "hardware", return_value={}), \
                    patch.object(profile.platform, "platform", return_value="fixture"), \
                    patch.object(profile.subprocess, "check_output", side_effect=["0" * 40, b""]), \
                    patch.object(profile, "exercise", side_effect=fail):
                with self.assertRaises(profile.GateFailure):
                    profile.main()
            receipt = json.loads(path.read_text())
            self.assertFalse(receipt["passed"])
            self.assertEqual(receipt["partial"]["operations"], 3)
            self.assertEqual(receipt["gate"], "fixture correctness gate")

    def test_latency_quantiles_require_progress(self):
        result = profile.latency(list(range(1, 101)))
        self.assertEqual(result["p95_seconds"], 95)
        self.assertEqual(result["p99_seconds"], 99)
        with self.assertRaisesRegex(AssertionError, "no completed"):
            profile.latency([])

    def test_each_resource_budget_rejects_regression(self):
        base = {"tasks": 1, "descriptors": 10, "traced_bytes": 1, "peak_rss_bytes": 1}
        profile.check_resources(base, base, 4)
        for field, value, label in (("tasks", 100, "task"), ("descriptors", 30, "descriptor"),
                                    ("traced_bytes", 40 * 1024**2, "memory"), ("peak_rss_bytes", 150 * 1024**2, "RSS")):
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, label):
                profile.check_resources(base, base | {field: value}, 4)

    def test_absent_descriptor_measurement_is_explicit(self):
        base = {"tasks": 1, "descriptors": None, "traced_bytes": 1, "peak_rss_bytes": 1}
        profile.check_resources(base, base, 4)
