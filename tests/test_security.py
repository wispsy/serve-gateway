from pathlib import Path
import runpy
import unittest

PROFILE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/security_profile.py"))


class SecurityTests(unittest.TestCase):
    def test_seeded_envelopes_fail_closed(self):
        self.assertEqual(PROFILE["fuzz_envelopes"](1729, 64)["rejected"], 64)

    def test_seeded_reconnect_and_rate_load_keep_finite_registries(self):
        result = PROFILE["fuzz_policy"](1729, 500)
        self.assertLessEqual(result["max_principals"], result["capacity"])
        self.assertGreater(result["rejected"], 0)
