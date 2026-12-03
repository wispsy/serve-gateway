"""Relay acceptance requires selected relay candidates at both browser endpoints."""

import importlib.util
import asyncio
import errno
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, patch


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


class BlockedProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_udp_denial_counts_only_when_blocking_is_expected(self):
        loop = asyncio.get_running_loop()
        with patch.object(loop, 'sock_sendto', new_callable=AsyncMock, side_effect=PermissionError(errno.EPERM, 'denied')):
            self.assertEqual(await profile.udp_probe(('127.0.0.1', 3478), available=False), 'permission_denied')
            with self.assertRaises(PermissionError):
                await profile.udp_probe(('127.0.0.1', 3478), available=True)

    async def test_tcp_policy_denial_does_not_accept_a_missing_listener(self):
        with patch.object(profile.asyncio, 'open_connection', new_callable=AsyncMock,
                side_effect=PermissionError(errno.EPERM, 'denied')):
            self.assertEqual(await profile.tcp_blocked(('127.0.0.1', 3478)), 'permission_denied')
        with patch.object(profile.asyncio, 'open_connection', new_callable=AsyncMock,
                side_effect=ConnectionRefusedError(errno.ECONNREFUSED, 'refused')):
            with self.assertRaises(ConnectionRefusedError):
                await profile.tcp_blocked(('127.0.0.1', 3478))
