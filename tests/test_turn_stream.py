"""Real TCP/TLS framing, authenticated relay and bounded connection ownership."""

import asyncio
from dataclasses import replace
import secrets
import socket
import ssl
import struct
import tempfile
import unittest
from unittest.mock import patch

from serve_gateway.relay_credentials import SharedSecretCredentials
from serve_gateway.stun import (AttributeType as A, MessageClass as C, Method as M, StunAttribute,
    StunError, StunMessage, decode, encode)
from serve_gateway.turn import PeerPolicy, RelayLimits, decode_channel, encode_channel
from serve_gateway.turn_server import TurnServer
from serve_gateway.turn_stream import StreamLimits, frame_size, tls_context
from tls_fixture import certificate
from turn_client import TurnClient, TurnStreamClient


class FramingTests(unittest.TestCase):
    def test_known_stream_headers_and_limits(self):
        self.assertEqual(frame_size(bytes.fromhex('00010000')), 20)
        self.assertEqual(frame_size(bytes.fromhex('0111000c')), 32)
        self.assertEqual(frame_size(bytes.fromhex('40000001')), 8)
        self.assertEqual(frame_size(bytes.fromhex('4fff0004')), 8)
        for header in (b'', bytes.fromhex('00010001'), bytes.fromhex('50000000'), bytes.fromhex('80000000')):
            with self.assertRaises(StunError):
                frame_size(header)
        with self.assertRaises(StunError):
            frame_size(bytes.fromhex('0001fffc'), maximum=1024)
        for options in ({'max_connections': True}, {'max_per_source': 65}, {'timeout_frame': float('nan')},
                        {'max_output_bytes': 511}, {'backlog': 257}):
            with self.assertRaises(ValueError):
                StreamLimits(**options)


class StreamTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.cert, cls.key = certificate(cls.temporary.name)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    async def asyncSetUp(self):
        self.issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid')
        self.server = TurnServer(self.issuer, port=0, tcp_port=0, tls_port=0,
            ssl_context=tls_context(self.cert, self.key),
            relay_limits=RelayLimits(max_allocations=4, max_per_account=4),
            stream_limits=StreamLimits(max_connections=4, max_per_source=4),
            peer_policy=PeerPolicy(('127.0.0.1/32',)))
        await self.server.start()
        self.addAsyncCleanup(self.server.close)

    async def client(self, *, secure=False, modern=False):
        context = ssl.create_default_context(cafile=self.cert) if secure else None
        reader, writer = await asyncio.open_connection(*self.server.stream_addresses['tls' if secure else 'tcp'][:2],
            ssl=context, server_hostname='localhost' if secure else None)
        client = TurnStreamClient(reader, writer, self.issuer.issue('account'), modern=modern)
        self.addAsyncCleanup(client.close)
        return client

    def peer(self):
        peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        peer.bind(('127.0.0.1', 0))
        peer.setblocking(False)
        self.addCleanup(peer.close)
        return peer

    async def eventually(self, predicate):
        async with asyncio.timeout(2):
            while not predicate():
                await asyncio.sleep(0.005)

    async def test_actual_tcp_and_verified_tls_bidirectional_udp_relay(self):
        for secure in (False, True):
            client, peer = await self.client(secure=secure, modern=secure), self.peer()
            self.assertEqual((await client.allocate()).kind, C.SUCCESS)
            self.assertEqual((await client.permission(peer.getsockname())).kind, C.SUCCESS)
            transaction = secrets.token_bytes(12)
            await client.send(encode(StunMessage(M.SEND, C.INDICATION, transaction, (
                client.peer_attribute(peer.getsockname(), transaction), StunAttribute(A.DATA, b'indicated')))))
            loop = asyncio.get_running_loop()
            self.assertEqual((await asyncio.wait_for(loop.sock_recvfrom(peer, 100), 2))[0], b'indicated')
            await loop.sock_sendto(peer, b'returned', client.relay)
            self.assertEqual(decode(await client.receive()).get(A.DATA), b'returned')
            self.assertEqual((await client.channel(peer.getsockname())).kind, C.SUCCESS)
            await client.send(encode_channel(0x4000, b'one', padded=True))
            self.assertEqual((await asyncio.wait_for(loop.sock_recvfrom(peer, 100), 2))[0], b'one')
            await loop.sock_sendto(peer, b'two', client.relay)
            response = await client.receive()
            self.assertEqual((len(response), decode_channel(response, padded=True)), (8, (0x4000, b'two')))
            if secure:
                self.assertIn(client.writer.get_extra_info('ssl_object').version(), ('TLSv1.2', 'TLSv1.3'))
            await client.close()
            await self.eventually(lambda: self.server.status.allocations == 0)
        self.assertTrue(self.server.ready)

    async def test_fragmented_and_coalesced_stun_keep_response_order(self):
        for secure in (False, True):
            client = await self.client(secure=secure)
            packets = [client.wire(M.BINDING, authenticated=False) for _ in range(3)]
            for start in range(0, len(packets[0]), 3):
                await client.send(packets[0][start:start + 3])
                await asyncio.sleep(0.001)
            self.assertEqual(decode(await client.receive()).transaction_id, decode(packets[0]).transaction_id)
            await client.send(b''.join(packets[1:]))
            for packet in packets[1:]:
                self.assertEqual(decode(await client.receive()).transaction_id, decode(packet).transaction_id)

    async def test_fragmented_channel_and_coalesced_data_are_framed_without_loss(self):
        client, peer = await self.client(), self.peer()
        await client.allocate()
        await client.channel(peer.getsockname())
        packet = encode_channel(0x4000, b'one', padded=True)
        await client.send(packet[:3])
        await asyncio.sleep(0.005)
        await client.send(packet[3:] + encode_channel(0x4000, b'twot', padded=True))
        loop = asyncio.get_running_loop()
        self.assertEqual((await asyncio.wait_for(loop.sock_recvfrom(peer, 100), 2))[0], b'one')
        self.assertEqual((await asyncio.wait_for(loop.sock_recvfrom(peer, 100), 2))[0], b'twot')

    async def test_invalid_and_oversized_frames_close_only_the_connection(self):
        for packet in (bytes.fromhex('50000000'), bytes.fromhex('00010001'), bytes.fromhex('0001fffc')):
            client = await self.client()
            await client.send(packet)
            self.assertEqual(await asyncio.wait_for(client.reader.read(1), 2), b'')
        self.assertEqual(self.server.streams[0].invalid, 3)
        self.assertTrue(self.server.ready)

    async def test_incomplete_frame_has_fixed_deadline_and_idle_sessions_expire(self):
        stream = self.server.streams[0]
        stream.limits = replace(stream.limits, timeout_frame=0.06, timeout_idle=0.2)
        client = await self.client()
        await client.send(b'\0')
        await asyncio.sleep(0.04)
        await client.send(b'\1')
        try:
            closed = await asyncio.wait_for(client.reader.read(1), 0.1)
        except ConnectionResetError:
            # Aborting an incomplete TCP frame may report a reset instead of EOF.
            pass
        else:
            self.assertEqual(closed, b'')
        await self.eventually(lambda: not stream._sessions)
        stream.limits = replace(stream.limits, timeout_idle=0.03)
        idle = await self.client()
        self.assertEqual(await asyncio.wait_for(idle.reader.read(1), 1), b'')
        self.assertTrue(self.server.ready)

    async def test_connection_loss_releases_allocation_and_transaction_state(self):
        client = await self.client()
        await client.allocate()
        self.assertEqual(self.server.status.allocations, 1)
        await client.close()
        await self.eventually(lambda: self.server.status.allocations == 0)
        self.assertEqual(self.server.status.transactions, 0)
        udp = TurnClient(self.server.address, self.issuer.issue('account'))
        self.addCleanup(udp.close)
        self.assertEqual((await udp.allocate()).kind, C.SUCCESS)

    async def test_tls_identity_is_verified_and_handshake_reservations_are_bounded(self):
        address = self.server.stream_addresses['tls']
        with self.assertRaises(ssl.SSLCertVerificationError):
            await asyncio.open_connection(*address[:2], ssl=ssl.create_default_context(), server_hostname='localhost')
        stream = self.server.streams[1]
        await self.eventually(lambda: not stream._sessions)
        stream.limits = replace(stream.limits, max_connections=2, max_per_source=2, timeout_handshake=0.1)
        clients = [await asyncio.open_connection(*address[:2]) for _ in range(2)]
        for _, writer in clients:
            self.addAsyncCleanup(self.close_writer, writer)
        await self.eventually(lambda: len(stream._sessions) == 2)
        reader, writer = await asyncio.open_connection(*address[:2])
        self.addAsyncCleanup(self.close_writer, writer)
        self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
        self.assertEqual(len(stream._sessions), 2)
        await self.eventually(lambda: not stream._sessions)
        self.assertGreaterEqual(stream.refused, 3)
        self.assertTrue(self.server.ready)

    async def close_writer(self, writer):
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ConnectionError):
            pass

    async def test_output_pressure_and_paused_writer_deadline_release_allocation(self):
        client = await self.client()
        await client.allocate()
        stream = self.server.streams[0]
        session = next(iter(stream._sessions))
        with patch.object(session.transport, 'get_write_buffer_size', return_value=stream.limits.max_output_bytes):
            self.assertFalse(session.send(b'bounded'))
        await self.eventually(lambda: self.server.status.allocations == 0)
        self.assertEqual(stream.output_dropped, 1)
        second = await self.client()
        await second.allocate()
        session = next(entry for entry in stream._sessions if not entry.stopping)
        stream.limits = replace(stream.limits, timeout_write=0.02)
        session.pause_writing()
        self.assertEqual(await asyncio.wait_for(second.reader.read(1), 1), b'')
        self.assertEqual(self.server.status.allocations, 0)

    async def test_close_cancellation_finishes_active_and_incomplete_tls_cleanup(self):
        client = await self.client()
        await client.allocate()
        reader, writer = await asyncio.open_connection(*self.server.stream_addresses['tls'][:2])
        self.addAsyncCleanup(self.close_writer, writer)
        await self.eventually(lambda: bool(self.server.streams[1]._sessions))
        closing = asyncio.create_task(self.server.close())
        await asyncio.sleep(0)
        closing.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await closing
        self.assertEqual(self.server.status.allocations, 0)
        self.assertTrue(all(not stream._sessions and not stream._pending and stream._sock.fileno() == -1 for stream in self.server.streams))
        self.assertFalse(self.server.ready)

    async def test_partial_stream_startup_rolls_back_pool_udp_and_tcp_listeners(self):
        occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        occupied.bind(('127.0.0.1', 0))
        occupied.listen()
        self.addCleanup(occupied.close)
        failing = TurnServer(self.issuer, port=0, tcp_port=0, tls_port=occupied.getsockname()[1],
            ssl_context=tls_context(self.cert, self.key), relay_limits=RelayLimits(max_allocations=2))
        with self.assertRaises(OSError):
            await failing.start()
        self.assertEqual(failing.control._owned.fileno(), -1)
        self.assertTrue(all(stream._sock.fileno() == -1 for stream in failing.streams))
        self.assertTrue(all(entry.sock.fileno() == -1 for entry in failing.pool._endpoints.values()))
