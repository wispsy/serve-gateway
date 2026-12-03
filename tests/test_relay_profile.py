"""Relay acceptance requires selected relay candidates at both browser endpoints."""

import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('relay_profile', Path(__file__).resolve().parents[1] / 'scripts/qualify_relay_network.py')
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class EvidenceTests(unittest.TestCase):
    def proof(self, **changes):
        return {'state': 'connected', 'channel': 'open', 'local_type': 'relay', 'remote_type': 'relay', **changes}

    def test_both_selected_local_candidates_must_be_relayed(self):
        profile.assert_relay_pair([self.proof(), self.proof(remote_type='prflx')])
        for value in ('host', 'srflx', 'prflx', None):
            with self.assertRaises(AssertionError):
                profile.assert_relay_pair([self.proof(), self.proof(local_type=value)])
        for proof in (self.proof(state='failed'), self.proof(channel='closed'), self.proof(remote_type=None)):
            with self.assertRaises(AssertionError):
                profile.assert_relay_pair([self.proof(), proof])
        with self.assertRaises(AssertionError):
            profile.assert_relay_pair([self.proof()])
