"""Selected-pair evidence accepts direct peer-reflexive ICE and excludes relays."""

import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("browser_profile", Path(__file__).resolve().parents[1] / "scripts/qualify_signaling.py")
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class CandidateEvidenceTests(unittest.TestCase):
    def proof(self, local="host", remote="host", **changes):
        return {"state": "connected", "channel": "open", "local_type": local, "remote_type": remote, **changes}

    def test_actual_peer_reflexive_pair_and_host_pairs_are_direct(self):
        # Firefox's remote prflx pair from the retained failed browser receipt.
        profile.assert_direct_pair([self.proof(), self.proof(remote="prflx")])
        profile.assert_direct_pair([self.proof(local="prflx"), self.proof("prflx", "prflx")])

    def test_relay_server_reflexive_unknown_and_missing_evidence_fail(self):
        for key in ("local_type", "remote_type"):
            for value in ("relay", "srflx", "unknown", None):
                with self.subTest(key=key, value=value), self.assertRaises(AssertionError):
                    profile.assert_direct_pair([self.proof(), self.proof(**{key: value})])
        for proof in (self.proof(state="connecting"), self.proof(channel="closed"),
                      {"state": "connected", "channel": "open"}):
            with self.assertRaises(AssertionError):
                profile.assert_direct_pair([self.proof(), proof])
        with self.assertRaises(AssertionError):
            profile.assert_direct_pair([self.proof()])
