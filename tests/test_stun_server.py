"""Finite Binding state, real datagrams, adopted ownership and CLI cleanup."""

import asyncio
from dataclasses import asdict
import errno
import json
import signal
import socket
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from serve_gateway.stun import (AttributeType as A, MessageClass as C, Method, StunAttribute,
    StunMessage, decode, decode_address, decode_error, encode, verify_fingerprint)
from serve_gateway.stun_server import StunLimits, StunServer, StunService, _Protocol


def request(index=0, *attributes, method=Method.BINDING, kind=C.REQUEST):
    return encode(StunMessage(method, kind, index.to_bytes(12), tuple(attributes)), fingerprint=True)


class ServiceTests(unittest.TestCase):
    def test_binding_address_families_and_unauthenticated_usage(self):
        service = StunService()
        for index, address in enumerate((('192.0.2.1', 5000), ('2001:db8::1', 5001, 0, 0))):
            result = service.handle(request(index), address)
            message = decode(result)
            self.assertEqual((message.kind, message.transaction_id), (C.SUCCESS, index.to_bytes(12)))
            self.assertEqual(decode_address(message.get(A.XOR_MAPPED_ADDRESS), message.transaction_id), address[:2])
            self.assertTrue(verify_fingerprint(result))
            self.assertIsNone(message.get(A.MESSAGE_INTEGRITY))
        plain = encode(StunMessage(1, C.REQUEST, bytes(12)))
        self.assertEqual(decode(service.handle(plain, ('192.0.2.2', 5000))).kind, C.SUCCESS)

    def test_required_optional_unknown_attributes_and_method_errors(self):
        service = StunService()
        result = decode(service.handle(request(0, StunAttribute(0xFFFF, b'optional')), ('192.0.2.1', 5000)))
        self.assertEqual(result.kind, C.SUCCESS)
        result = decode(service.handle(request(1, StunAttribute(0x7777, b'required')), ('192.0.2.1', 5000)))
        self.assertEqual(decode_error(result.get(A.ERROR_CODE))[0], 420)
        self.assertEqual(result.get(A.UNKNOWN_ATTRIBUTES), b'\x77\x77')
        result = decode(service.handle(request(2, method=0xFFF), ('192.0.2.1', 5000)))
        self.assertEqual(decode_error(result.get(A.ERROR_CODE))[0], 400)

    def test_malformed_indication_response_and_bad_fingerprint_are_dropped(self):
        service = StunService()
        for packet in (b'', request()[:-1], request(kind=C.INDICATION), request(kind=C.SUCCESS), request()[:-1] + b'\xff'):
            self.assertIsNone(service.handle(packet, ('192.0.2.1', 5000)))
        self.assertIsNone(service.handle(request(), ('not-a-numeric-ip', 5000)))
        self.assertIsNone(service.handle(request(), ('192.0.2.1', 0)))
        self.assertEqual(service.status.transactions, 0)

    def test_cache_retransmit_collision_and_fixed_expiry(self):
        now = [0.0]
        service = StunService(StunLimits(timeout_transaction=1), clock=lambda: now[0])
        original = request()
        response = service.handle(original, ('192.0.2.1', 5000))
        now[0] = 0.9
        self.assertEqual(service.handle(original, ('192.0.2.1', 5000)), response)
        changed = request(0, StunAttribute(A.SOFTWARE, b'changed'))
        self.assertIsNone(service.handle(changed, ('192.0.2.1', 5000)))
        self.assertEqual(service.status.collisions, 1)
        now[0] = 1.1
        self.assertIsNotNone(service.handle(changed, ('192.0.2.1', 5000)))
        self.assertEqual(service.status.replayed, 1)

    def test_source_budget_is_shared_across_udp_ports_and_refills(self):
        now = [0.0]
        service = StunService(StunLimits(source_burst=2, rate_source=1), clock=lambda: now[0])
        self.assertIsNotNone(service.handle(request(), ('192.0.2.1', 5000)))
        self.assertIsNotNone(service.handle(request(), ('192.0.2.1', 5001)))
        self.assertIsNone(service.handle(request(), ('192.0.2.1', 5002)))
        self.assertEqual(service.status.sources, 1)
        now[0] = 1.0
        self.assertIsNotNone(service.handle(request(), ('192.0.2.1', 5002)))

    def test_global_and_registry_capacity_then_idle_cleanup(self):
        service = StunService(StunLimits(global_burst=2))
        for host in ('192.0.2.1', '192.0.2.2'):
            self.assertIsNotNone(service.handle(request(), (host, 5000)))
        self.assertIsNone(service.handle(request(), ('192.0.2.3', 5000)))
        now = [0.0]
        service = StunService(StunLimits(max_sources=1, max_transactions=1,
            timeout_transaction=1, timeout_source=2), clock=lambda: now[0])
        self.assertIsNotNone(service.handle(request(), ('192.0.2.1', 5000)))
        self.assertIsNone(service.handle(request(), ('192.0.2.2', 5000)))
        self.assertIsNone(service.handle(request(1), ('192.0.2.1', 5000)))
        self.assertIsNotNone(service.handle(request(), ('192.0.2.1', 5000)))
        now[0] = 2.1
        self.assertEqual((service.status.sources, service.status.transactions), (0, 0))
        self.assertIsNotNone(service.handle(request(), ('192.0.2.2', 5000)))
        service.close()
        self.assertFalse(service.status.live)
        self.assertEqual((service.status.sources, service.status.transactions), (0, 0))
        self.assertIsNone(service.handle(request(), ('192.0.2.1', 5000)))

    def test_limits_oversize_and_fixed_aggregate_status(self):
        for values in ({'rate_source': float('nan')}, {'timeout_close': 0}, {'source_burst': True},
                       {'max_datagram_bytes': 65536}, {'max_attributes': 129}, {'max_reply_bytes': 100},
                       {'max_output_bytes': 128}):
            with self.assertRaises(ValueError):
                StunLimits(**values)
        service = StunService()
        self.assertIsNone(service.handle(request(0, StunAttribute(0xFFFF, bytes(4096))), ('192.0.2.1', 5000)))
        self.assertEqual(set(asdict(service.status)), {'live', 'sources', 'transactions', 'received', 'responded', 'dropped', 'replayed', 'collisions'})

    def test_output_pressure_and_unexpected_handler_failure_stay_bounded(self):
        sent, aborted = [], []
        transport = SimpleNamespace(get_write_buffer_size=lambda: 65536,
            sendto=lambda *args: sent.append(args), abort=lambda: aborted.append(True))
        owner = SimpleNamespace(service=StunService(), _closing=False, _transport=transport,
            output_dropped=0, transport_errors=0, _closed=asyncio.Event(), _failed=False, ready=True)
        owner.send = lambda packet, address: StunServer.send(owner, packet, address)
        protocol = _Protocol(owner)
        protocol.datagram_received(request(), ('192.0.2.1', 5000))
        self.assertEqual((owner.output_dropped, sent), (1, []))
        def failed(*args):
            raise RuntimeError('private-packet-details')
        owner.service.handle = failed
        protocol.datagram_received(request(), ('192.0.2.1', 5000))
        self.assertTrue(owner._failed)
        self.assertEqual(aborted, [True])
        self.assertFalse(owner.service.status.live)


class SocketTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, address, *, family=socket.AF_INET):
        client = socket.socket(family, socket.SOCK_DGRAM)
        try:
            client.bind(('127.0.0.1' if family == socket.AF_INET else '::1', 0))
            client.setblocking(False)
            loop = asyncio.get_running_loop()
            await loop.sock_sendto(client, request(10), address)
            packet = await asyncio.wait_for(loop.sock_recv(client, 4096), 1)
            message = decode(packet)
            self.assertEqual(decode_address(message.get(A.XOR_MAPPED_ADDRESS), message.transaction_id), client.getsockname()[:2])
            self.assertTrue(verify_fingerprint(packet))
        finally:
            client.close()

    async def test_real_ipv4_and_listener_release(self):
        server = StunServer(port=0)
        async with server:
            self.assertTrue(server.ready)
            address = server.address
            await self.exchange(address)
        self.assertFalse(server.ready)
        self.assertIsNone(server.address)
        rebound = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rebound.bind(address)
        finally:
            rebound.close()
        with self.assertRaisesRegex(RuntimeError, 'single_use'):
            await server.start()

    @unittest.skipUnless(socket.has_ipv6, 'IPv6 socket capability unavailable')
    async def test_real_ipv6(self):
        server = StunServer(host='::1', port=0)
        try:
            await server.start()
        except OSError as error:
            if error.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                self.skipTest('IPv6 loopback unavailable')
            raise
        try:
            await self.exchange(server.address, family=socket.AF_INET6)
        finally:
            await server.close()

    async def test_duplicate_borrowed_socket_and_failed_bind(self):
        borrowed = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(borrowed.close)
        borrowed.bind(('127.0.0.1', 0))
        async with StunServer(sock=borrowed) as server:
            await self.exchange(server.address)
        self.assertGreaterEqual(borrowed.fileno(), 0)
        failed = StunServer(port=borrowed.getsockname()[1])
        with self.assertRaises(OSError):
            await failed.start()
        self.assertFalse(failed.ready)
        await failed.close()

    async def test_startup_cancellation_releases_the_late_created_transport(self):
        loop = asyncio.get_running_loop()
        actual = loop.create_datagram_endpoint
        entered, release = asyncio.Event(), asyncio.Event()
        async def delayed(*args, **kwargs):
            entered.set()
            await release.wait()
            return await actual(*args, **kwargs)
        server = StunServer(port=0)
        with patch.object(loop, 'create_datagram_endpoint', delayed):
            task = asyncio.create_task(server.start())
            await entered.wait()
            address = server._owned.getsockname()
            task.cancel()
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertFalse(server.ready)
        self.assertEqual(server._owned.fileno(), -1)
        await server.close()

    async def test_close_cancellation_finishes_cleanup(self):
        server = await StunServer(port=0).start()
        original = server._close
        entered, release = asyncio.Event(), asyncio.Event()
        async def delayed():
            entered.set()
            await release.wait()
            await original()
        server._close = delayed
        task = asyncio.create_task(server.close())
        await entered.wait()
        task.cancel()
        release.set()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(server._owned.fileno(), -1)
        await server.close()

    async def test_installed_module_cli_terminates_and_releases_listener(self):
        process = await asyncio.create_subprocess_exec(sys.executable, '-I', '-m', 'serve_gateway.stun_server', '--port', '0',
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            receipt = json.loads(await asyncio.wait_for(process.stdout.readline(), 3))
            self.assertEqual(receipt['pid'], process.pid)
            self.assertEqual(receipt['capabilities'], ['stun-udp-binding'])
            self.assertTrue(receipt['ready'])
            await self.exchange(tuple(receipt['address']))
            process.send_signal(signal.SIGTERM)
            stdout, stderr = await asyncio.wait_for(process.communicate(), 3)
            self.assertEqual((process.returncode, stdout, stderr), (0, b'', b''))
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
