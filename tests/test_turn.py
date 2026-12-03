"""Real authenticated allocations, relay directions, roles, expiry and ownership."""

import asyncio
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from serve_gateway.relay_credentials import SharedSecretCredentials
from serve_gateway.stun import (AttributeType as A, MessageClass as C, Method as M, StunAttribute,
    StunError, StunMessage, decode, decode_address, decode_error, encode, encode_address, verify_integrity)
from serve_gateway.stun_server import StunLimits
from serve_gateway.turn import PeerPolicy, RelayLimits, decode_channel, encode_channel
from serve_gateway.turn_server import RelayAddress, TurnServer, read_secret
from turn_client import TurnClient


class PolicyTests(unittest.TestCase):
    def test_private_mapped_link_local_multicast_and_explicit_fixture_policy(self):
        policy = PeerPolicy()
        for host in ('127.0.0.1', '10.0.0.1', '169.254.169.254', '192.0.2.1', '::1', 'fe80::1',
                     '::ffff:127.0.0.1', '::ffff:169.254.169.254', '224.0.0.1', 'ff02::1', '0.0.0.0', '::'):
            with self.subTest(host=host):
                self.assertFalse(policy.allows(host))
        self.assertTrue(policy.allows('8.8.8.8'))
        self.assertTrue(PeerPolicy(('127.0.0.1/32',)).allows('127.0.0.1'))
        self.assertFalse(PeerPolicy(('0.0.0.0/0',)).allows('224.0.0.1'))
        self.assertFalse(PeerPolicy(('0.0.0.0/0',)).allows('255.255.255.255'))

    def test_channel_range_padding_and_malformed_frames(self):
        for data in (b'', b'a', b'abc', b'abcd'):
            for padded in (False, True):
                self.assertEqual(decode_channel(encode_channel(0x4000, data, padded=padded), padded=padded), (0x4000, data))
        self.assertEqual(decode_channel(encode_channel(0x4FFF, b'a')), (0x4FFF, b'a'))
        for packet in (b'', b'@\0\0', b'@\0\0\x04a', b'P\0\0\0', b'\x7f\xff\0\0'):
            with self.assertRaises(StunError):
                decode_channel(packet)
        with self.assertRaises(StunError):
            decode_channel(encode_channel(0x4000, b'a'), padded=True)

    def test_config_and_secret_file_boundaries(self):
        for values in ({'max_per_account': 33}, {'max_lifetime': 599}, {'max_session': 0},
                       {'max_data_bytes': 65535}, {'rate_bytes': float('nan')}, {'port_min': 80},
                       {'max_allocations': True}):
            with self.assertRaises(ValueError):
                RelayLimits(**values)
        for values in (('0.0.0.0', None), ('127.0.0.1', '::1'), ('localhost', None)):
            with self.assertRaises(ValueError):
                RelayAddress(*values)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'secret'
            path.write_bytes(b's' * 32)
            path.chmod(0o600)
            self.assertEqual(read_secret(path), b's' * 32)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                read_secret(path)
            path.chmod(0o600)
            alias = path.with_name('alias')
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                read_secret(alias)


class TurnTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.time, self.wall = [0.0], [1000.0]
        self.issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid', clock=lambda: self.wall[0])
        self.server = TurnServer(self.issuer, port=0,
            relay_limits=RelayLimits(max_allocations=4, max_per_account=2),
            peer_policy=PeerPolicy(('127.0.0.1/32', '::1/128')),
            clock=lambda: self.time[0], wall_clock=lambda: self.wall[0])
        await self.server.start()
        self.addAsyncCleanup(self.server.close)
        self.clients = []

    def client(self, account='account', *, modern=False, credential=None):
        selected = self.issuer.issue(account) if credential is None else credential
        client = TurnClient(self.server.address, selected, modern=modern)
        self.addCleanup(client.close)
        self.clients.append(client)
        return client

    def code(self, message):
        return decode_error(message.get(A.ERROR_CODE))[0]

    def peer(self):
        peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        peer.bind(('127.0.0.1', 0))
        peer.setblocking(False)
        self.addCleanup(peer.close)
        return peer

    async def test_legacy_and_modern_authenticated_allocation_and_delete(self):
        for modern in (False, True):
            client = self.client('modern' if modern else 'legacy', modern=modern)
            result = await client.allocate(StunAttribute(A.LIFETIME, struct.pack('!I', 10)))
            self.assertEqual(result.kind, C.SUCCESS)
            self.assertEqual(int.from_bytes(result.get(A.LIFETIME)), 600)
            self.assertEqual(decode_address(result.get(A.XOR_MAPPED_ADDRESS), result.transaction_id), client.socket.getsockname())
            self.assertTrue(49152 <= client.relay[1] <= 65535)
            deleted = await client.request(M.REFRESH, StunAttribute(A.LIFETIME, bytes(4)))
            self.assertEqual((deleted.kind, deleted.get(A.LIFETIME)), (C.SUCCESS, bytes(4)))
        self.assertEqual(self.server.status.allocations, 0)
        self.assertTrue(all(not entry.in_use for entry in self.server.pool._endpoints.values()))

    async def test_bidirectional_send_data_and_bound_channel(self):
        client, peer = self.client(), self.peer()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.assertEqual((await client.permission((peer.getsockname()[0], 0))).kind, C.SUCCESS)
        transaction = secrets.token_bytes(12)
        packet = encode(StunMessage(M.SEND, C.INDICATION, transaction, (
            client.peer_attribute(peer.getsockname(), transaction), StunAttribute(A.DATA, b'outbound'))))
        await client.send(packet)
        loop = asyncio.get_running_loop()
        data, relay = await asyncio.wait_for(loop.sock_recvfrom(peer, 1024), 2)
        self.assertEqual((data, relay), (b'outbound', client.relay))
        await loop.sock_sendto(peer, b'inbound', relay)
        indicated = decode(await client.receive())
        self.assertEqual((indicated.method, indicated.kind, indicated.get(A.DATA)), (M.DATA, C.INDICATION, b'inbound'))
        self.assertEqual(decode_address(indicated.get(A.XOR_PEER_ADDRESS), indicated.transaction_id), peer.getsockname())
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        await client.send(encode_channel(0x4000, b'channel-out'))
        self.assertEqual((await asyncio.wait_for(loop.sock_recvfrom(peer, 1024), 2))[0], b'channel-out')
        await loop.sock_sendto(peer, b'channel-in', relay)
        self.assertEqual(decode_channel(await client.receive()), (0x4000, b'channel-in'))
        self.assertEqual((self.server.status.bytes_to_peer, self.server.status.bytes_to_client), (19, 17))

    async def test_nonce_source_binding_expiry_and_signed_renewal(self):
        client = self.client(credential=self.issuer.issue('account', ttl=3600))
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        other = self.client(credential=client.credential)
        other.realm, other.nonce, other.password_algorithms = client.realm, client.nonce, client.password_algorithms
        response = await other.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'))
        self.assertEqual(self.code(response), 438)
        self.wall[0] += 601
        response = await client.request(M.REFRESH)
        self.assertEqual(self.code(response), 438)
        self.assertTrue(verify_integrity(client.last_response, client.key()))
        client.nonce = response.get(A.NONCE)
        self.assertEqual((await client.request(M.REFRESH)).kind, C.SUCCESS)

    async def test_admission_expiry_preserves_existing_hashed_session_key(self):
        credential = self.issuer.issue('account', ttl=5)
        client = self.client(credential=credential)
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.wall[0] += 6
        self.assertIsNone(self.issuer.lookup(credential.username, 1))
        self.assertEqual((await client.request(M.REFRESH)).kind, C.SUCCESS)
        other = self.client(credential=credential)
        self.assertEqual(self.code(await other.allocate()), 401)

    async def test_wrong_integrity_credentials_roles_and_negotiation(self):
        client = self.client()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        bad = replace(client.credential, password='not-the-password')
        self.assertEqual(self.code(await client.request(M.REFRESH, credential=bad)), 401)
        other = self.issuer.issue('other')
        self.assertEqual(self.code(await client.request(M.REFRESH, credential=other)), 441)
        self.assertEqual(self.code(await client.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'))), 437)
        modern = self.client('modern', modern=True)
        await modern.challenge()
        modern.password_algorithms = b'\0\x01\0\0'
        self.assertEqual(self.code(await modern.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'))), 400)

    async def test_account_quota_is_shared_by_distinct_expiry_usernames(self):
        first = self.client()
        self.assertEqual((await first.allocate()).kind, C.SUCCESS)
        self.wall[0] += 1
        second = self.client()
        self.assertNotEqual(first.credential.username, second.credential.username)
        self.assertEqual((await second.allocate()).kind, C.SUCCESS)
        third = self.client()
        self.assertEqual(self.code(await third.allocate()), 486)
        self.assertEqual(self.server.status.allocations, 2)

    async def test_permission_channel_and_session_expiry_do_not_renew_on_data(self):
        client, peer = self.client(), self.peer()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        self.time[0] = 301
        await client.send(encode_channel(0x4000, b'must-drop'))
        await asyncio.sleep(0.01)
        self.assertEqual(self.server.status.bytes_to_peer, 0)
        self.assertEqual((self.server.status.permissions, self.server.status.channels), (0, 1))
        self.assertEqual((await client.permission(peer.getsockname())).kind, C.SUCCESS)
        self.time[0] = 601
        self.assertEqual(self.server.status.allocations, 0)
        self.assertEqual(self.code(await client.request(M.REFRESH)), 437)

    async def test_family_transport_optional_reservation_and_channel_errors(self):
        client = self.client()
        await client.challenge()
        self.assertEqual(self.code(await client.request(M.ALLOCATE)), 400)
        self.assertEqual(self.code(await client.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x06\0\0\0'))), 442)
        self.assertEqual(self.code(await client.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'),
            StunAttribute(A.REQUESTED_ADDRESS_FAMILY, b'\x02\0\0\0'))), 440)
        self.assertEqual(self.code(await client.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'),
            StunAttribute(A.EVEN_PORT, b'\x80'))), 508)
        self.assertEqual(self.code(await client.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'),
            StunAttribute(A.DONT_FRAGMENT, b''))), 420)
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        peer = self.peer()
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        different = (peer.getsockname()[0], peer.getsockname()[1] + 1)
        self.assertEqual(self.code(await client.channel(different)), 400)
        self.assertEqual(self.code(await client.channel(peer.getsockname(), 0x4001)), 400)
        self.assertEqual(self.code(await client.channel(peer.getsockname(), 0x5000)), 400)

    async def test_byte_pressure_empty_payload_cost_and_endpoint_cleanup(self):
        client, peer = self.client(), self.peer()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        allocation = next(iter(self.server.service._allocations.values()))
        allocation.to_peer.tokens = 63
        await client.send(encode_channel(0x4000, b''))
        await asyncio.sleep(0.01)
        self.assertEqual(allocation.to_peer.tokens, 63)
        await self.server.close()
        self.assertEqual(self.server.status.allocations, 0)
        self.assertFalse(self.server.ready)
        self.assertEqual(self.server.control._owned.fileno(), -1)
        self.assertTrue(all(entry.sock.fileno() == -1 for entry in self.server.pool._endpoints.values()))

    async def test_default_private_peer_policy_and_unauthorized_data(self):
        self.server.service.peer_policy = PeerPolicy()
        client, peer = self.client(), self.peer()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.assertEqual(self.code(await client.permission(peer.getsockname())), 403)
        await client.send(encode_channel(0x4000, b'not-bound'))
        await asyncio.sleep(0.01)
        self.assertEqual(self.server.status.bytes_to_peer, 0)

    async def test_data_packet_limits_are_separate_from_control_and_cover_both_directions(self):
        client, peer = self.client(), self.peer()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        allocation = next(iter(self.server.service._allocations.values()))
        allocation.packets_to_peer.tokens = 0
        await client.send(encode_channel(0x4000, b'limited'))
        self.assertEqual((await client.request(M.REFRESH)).kind, C.SUCCESS)
        self.assertEqual(self.server.status.bytes_to_peer, 0)
        allocation.packets_to_peer.tokens = 1
        self.server.service._packets_peer.tokens = 0
        await client.send(encode_channel(0x4000, b'global-limit'))
        self.assertEqual((await client.request(M.REFRESH)).kind, C.SUCCESS)
        self.assertEqual(self.server.status.bytes_to_peer, 0)
        allocation.packets_to_client.tokens = 0
        self.server.service.on_peer(allocation.slot, b'limited', peer.getsockname())
        self.assertEqual(self.server.status.bytes_to_client, 0)
        allocation.packets_to_client.tokens = 1
        self.server.service._packets_client.tokens = 0
        self.server.service.on_peer(allocation.slot, b'global-limit', peer.getsockname())
        self.assertEqual(self.server.status.bytes_to_client, 0)

    async def test_retransmitted_allocate_does_not_allocate_twice_and_collision_drops(self):
        client = self.client()
        await client.challenge()
        transaction = secrets.token_bytes(12)
        packet = client.wire(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'), transaction=transaction)
        await client.send(packet)
        original = await client.receive()
        await client.send(packet)
        self.assertEqual(await client.receive(), original)
        self.assertEqual(self.server.status.allocations, 1)
        changed = client.wire(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'),
            StunAttribute(A.LIFETIME, struct.pack('!I', 1200)), transaction=transaction)
        await client.send(changed)
        await asyncio.sleep(0.01)
        self.assertEqual(self.server.status.collisions, 1)

    async def test_permission_request_is_atomic_and_capacity_is_finite(self):
        client = self.client()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.server.service.relay_limits = replace(self.server.service.relay_limits, max_permissions=1, max_channels=1)
        transaction = secrets.token_bytes(12)
        result = await client.request(M.CREATE_PERMISSION,
            client.peer_attribute(('127.0.0.1', 0), transaction),
            client.peer_attribute(('169.254.169.254', 0), transaction), transaction=transaction)
        self.assertEqual(self.code(result), 403)
        self.assertEqual(self.server.status.permissions, 0)
        peer = self.peer()
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        self.assertEqual(self.code(await client.channel((peer.getsockname()[0], peer.getsockname()[1] + 1), 0x4001)), 508)
        self.assertEqual(self.code(await client.permission(('8.8.8.8', 0))), 508)
        self.assertEqual((self.server.status.permissions, self.server.status.channels), (1, 1))

    async def test_expired_channel_falls_back_to_data_without_extending_permission(self):
        client, peer = self.client(), self.peer()
        self.assertEqual((await client.allocate()).kind, C.SUCCESS)
        self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
        self.time[0] = 300
        self.assertEqual((await client.request(M.REFRESH)).kind, C.SUCCESS)
        self.time[0] = 590
        self.assertEqual((await client.permission(peer.getsockname())).kind, C.SUCCESS)
        self.time[0] = 601
        loop = asyncio.get_running_loop()
        await loop.sock_sendto(peer, b'fallback', client.relay)
        result = decode(await client.receive())
        self.assertEqual((result.method, result.get(A.DATA)), (M.DATA, b'fallback'))
        self.assertEqual(self.server.status.channels, 0)
        self.time[0] = 891
        await loop.sock_sendto(peer, b'expired', client.relay)
        await asyncio.sleep(0.01)
        self.assertEqual((self.server.status.permissions, self.server.status.bytes_to_client), (0, 8))

    async def test_fixed_session_ceiling_refuses_renewal_before_lease_would_exceed_it(self):
        client = self.client()
        self.assertEqual((await client.allocate(StunAttribute(A.LIFETIME, struct.pack('!I', 3600)))).kind, C.SUCCESS)
        self.time[0] = 3100
        self.assertEqual(self.code(await client.request(M.REFRESH)), 403)
        self.assertEqual(self.server.status.allocations, 1)
        self.time[0] = 3601
        self.assertEqual(self.server.status.allocations, 0)

    async def test_partial_pool_startup_and_cancelled_close_release_every_descriptor(self):
        loop = asyncio.get_running_loop()
        actual = loop.create_datagram_endpoint
        calls = [0]
        async def fail_second(*args, **kwargs):
            calls[0] += 1
            if calls[0] == 2:
                raise OSError('fixture-bind-failure')
            return await actual(*args, **kwargs)
        partial = TurnServer(self.issuer, port=0, relay_limits=RelayLimits(max_allocations=2, max_per_account=1))
        with patch.object(loop, 'create_datagram_endpoint', fail_second), self.assertRaises(OSError):
            await partial.start()
        self.assertTrue(all(entry.sock.fileno() == -1 for entry in partial.pool._endpoints.values()))
        await partial.close()
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.server.control._close
        async def delayed():
            entered.set()
            await release.wait()
            await original()
        self.server.control._close = delayed
        task = asyncio.create_task(self.server.close())
        await entered.wait()
        task.cancel()
        release.set()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(all(entry.sock.fileno() == -1 for entry in self.server.pool._endpoints.values()))

    async def test_late_pool_startup_cancellation_keeps_socket_ownership(self):
        loop = asyncio.get_running_loop()
        actual = loop.create_datagram_endpoint
        entered, release = asyncio.Event(), asyncio.Event()
        async def delayed(*args, **kwargs):
            entered.set()
            await release.wait()
            return await actual(*args, **kwargs)
        selected = TurnServer(self.issuer, port=0, relay_limits=RelayLimits(max_allocations=1, max_per_account=1))
        with patch.object(loop, 'create_datagram_endpoint', delayed):
            task = asyncio.create_task(selected.start())
            await entered.wait()
            task.cancel()
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertFalse(selected.ready)
        self.assertTrue(all(entry.sock.fileno() == -1 for entry in selected.pool._endpoints.values()))

    async def test_released_pool_slot_has_a_fixed_quarantine(self):
        selected = TurnServer(self.issuer, port=0,
            relay_limits=RelayLimits(max_allocations=1, max_per_account=1), clock=lambda: self.time[0], wall_clock=lambda: self.wall[0])
        async with selected:
            first = TurnClient(selected.address, self.issuer.issue('one'))
            second = TurnClient(selected.address, self.issuer.issue('two'))
            self.addCleanup(first.close)
            self.addCleanup(second.close)
            self.assertEqual((await first.allocate()).kind, C.SUCCESS)
            self.assertEqual((await first.request(M.REFRESH, StunAttribute(A.LIFETIME, bytes(4)))).kind, C.SUCCESS)
            self.assertEqual(self.code(await second.allocate()), 508)
            self.time[0] = 31
            self.assertEqual((await second.allocate()).kind, C.SUCCESS)
            self.assertEqual(first.relay, second.relay)

    @unittest.skipUnless(socket.has_ipv6, 'IPv6 socket capability unavailable')
    async def test_ipv4_control_can_select_ipv6_relay(self):
        import errno
        selected = TurnServer(self.issuer, port=0, addresses=(RelayAddress('127.0.0.1'), RelayAddress('::1')),
            relay_limits=RelayLimits(max_allocations=1, max_per_account=1), peer_policy=PeerPolicy(('::1/128',)),
            clock=lambda: self.time[0], wall_clock=lambda: self.wall[0])
        try:
            await selected.start()
        except OSError as error:
            if error.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                self.skipTest('IPv6 loopback unavailable')
            raise
        try:
            client = TurnClient(selected.address, self.issuer.issue('v6'))
            peer = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            self.addCleanup(client.close)
            self.addCleanup(peer.close)
            peer.bind(('::1', 0))
            peer.setblocking(False)
            self.assertEqual((await client.allocate(StunAttribute(A.REQUESTED_ADDRESS_FAMILY, b'\x02\0\0\0'))).kind, C.SUCCESS)
            self.assertEqual(client.relay[0], '::1')
            self.assertEqual((await client.permission(peer.getsockname()[:2])).kind, C.SUCCESS)
            await asyncio.get_running_loop().sock_sendto(peer, b'ipv6', client.relay)
            result = decode(await client.receive())
            self.assertEqual(result.get(A.DATA), b'ipv6')
            self.assertEqual(decode_address(result.get(A.XOR_PEER_ADDRESS), result.transaction_id), peer.getsockname()[:2])
        finally:
            await selected.close()


class RuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_cli_uses_private_secret_and_stops_all_owned_ports(self):
        with tempfile.TemporaryDirectory() as temporary:
            key = Path(temporary) / 'secret'
            ready, heartbeat, metrics = (Path(temporary) / name for name in ('ready', 'heartbeat', 'metrics'))
            key.write_bytes(b's' * 32)
            key.chmod(0o600)
            process = await asyncio.create_subprocess_exec(sys.executable, '-I', '-m', 'serve_gateway.turn_server',
                '--secret-file', str(key), '--realm', 'relay.invalid', '--port', '0', '--allow-peer', '127.0.0.1/32',
                '--ready', str(ready), '--heartbeat', str(heartbeat), '--metrics', str(metrics),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            try:
                receipt = json.loads(await asyncio.wait_for(process.stdout.readline(), 5))
                self.assertEqual(receipt['pid'], process.pid)
                self.assertIn('turn-udp', receipt['capabilities'])
                self.assertEqual(json.loads(ready.read_bytes())['pid'], process.pid)
                issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid')
                client = TurnClient(tuple(receipt['address']), issuer.issue('cli'))
                try:
                    self.assertEqual((await client.allocate()).kind, C.SUCCESS)
                    relay = client.relay
                finally:
                    client.close()
                async with asyncio.timeout(2):
                    while not metrics.exists() or json.loads(metrics.read_bytes())['received'] < 2:
                        await asyncio.sleep(0.01)
                for path in (ready, heartbeat, metrics):
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    self.assertNotIn(b's' * 32, path.read_bytes())
                self.assertTrue(json.loads(heartbeat.read_bytes())['ready'])
                self.assertEqual(json.loads(metrics.read_bytes())['allocations'], 1)
                process.send_signal(signal.SIGTERM)
                stdout, stderr = await asyncio.wait_for(process.communicate(), 5)
                self.assertEqual((process.returncode, stdout, stderr), (0, b'', b''))
                self.assertTrue(all(not path.exists() for path in (ready, heartbeat, metrics)))
                for address in (tuple(receipt['address']), relay):
                    rebound = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        rebound.bind(address)
                    finally:
                        rebound.close()
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.wait()
