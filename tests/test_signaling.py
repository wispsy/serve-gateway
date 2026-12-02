"""Discovery privacy, negotiation state, revocation, replay and finite budgets."""

import asyncio
from dataclasses import asdict
import json
import unittest

from serve_gateway.signaling import Signaling, SignalingError, SignalingLimits


class SignalingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now = [100.0]
        self.denied = set()
        async def authorize(principal, operation, other):
            return (principal, operation, other) not in self.denied
        self.authorize = authorize
        self.service = self.make()
        self.sequences = {}

    def make(self, **limits):
        service = Signaling(authorize=self.authorize, clock=lambda: self.now[0], limits=SignalingLimits(**limits))
        self.addCleanup(service.close)
        return service

    async def peer(self, principal, *, service=None):
        service = service or self.service
        peer = await service.connect(principal)
        ready = json.loads(await service.outgoing(peer.id, await peer.connection.receive()))
        self.assertEqual(ready, {"v": 1, "op": "ready", "peer": peer.id})
        return peer

    async def command(self, peer, operation, *, service=None, seq=None, **values):
        service = service or self.service
        if seq is None:
            seq = self.sequences.get(peer.id, 0) + 1
            self.sequences[peer.id] = seq
        await service.command(peer.id, json.dumps({"v": 1, "op": operation, "seq": seq, **values}).encode())

    async def packet(self, peer, *, service=None):
        service = service or self.service
        message = await asyncio.wait_for(peer.connection.receive(), 1)
        raw = await service.outgoing(peer.id, message)
        return None if raw is None else json.loads(raw)

    async def offer(self, one, two, *, service=None):
        await self.command(one, "offer", service=service, to=two.id, description="v=0\r\nfixture-offer")
        ack = await self.packet(one, service=service)
        offered = await self.packet(two, service=service)
        self.assertEqual((ack["op"], offered["op"], offered["from"]), ("offered", "offer", one.id))
        self.assertEqual(ack["negotiation"], offered["negotiation"])
        return ack["negotiation"]

    async def test_discovery_is_mutual_filtered_and_opaque(self):
        one, two, hidden = [await self.peer(name) for name in ("principal-one", "principal-two", "hidden-principal")]
        self.denied.add(("hidden-principal", "discover", "principal-one"))
        await self.command(one, "discover")
        value = await self.packet(one)
        self.assertEqual(value, {"v": 1, "op": "peers", "seq": 1, "peers": [two.id]})
        self.assertNotIn("principal", json.dumps(value))
        self.assertNotIn(hidden.id, json.dumps(value))
        self.assertNotIn("principal", repr(asdict(self.service.status)))

    async def test_offer_answer_ice_roles_and_replay(self):
        one, two, outsider = [await self.peer(name) for name in ("one", "two", "three")]
        key = await self.offer(one, two)
        with self.assertRaisesRegex(SignalingError, "replayed"):
            await self.command(one, "offer", seq=1, to=two.id, description="duplicate")
        self.assertEqual(self.service.status.negotiations, 1)
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await self.command(outsider, "answer", negotiation=key, description="forged")
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await self.command(one, "answer", negotiation=key, description="wrong-role")
        await self.command(two, "answer", negotiation=key, description="v=0\r\nfixture-answer")
        self.assertEqual((await self.packet(one))["description"], "v=0\r\nfixture-answer")
        self.assertEqual((await self.packet(two))["op"], "sent")
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await self.command(two, "answer", negotiation=key, description="second-answer")
        candidate = {"candidate": "candidate:fixture", "sdpMid": "0", "sdpMLineIndex": 0, "usernameFragment": "fixture"}
        await self.command(one, "ice", negotiation=key, candidate=candidate)
        self.assertEqual((await self.packet(two))["candidate"], candidate)
        await self.packet(one)
        await self.command(two, "ice", negotiation=key, candidate=None)
        self.assertIsNone((await self.packet(one))["candidate"])
        await self.packet(two)

    async def test_expiry_drops_queued_sdp_and_retry_gets_fresh_identity(self):
        service = self.make(timeout_negotiation=2)
        one, two = [await self.peer(name, service=service) for name in ("one", "two")]
        await self.command(one, "offer", service=service, to=two.id, description="sensitive-sdp")
        old = (await self.packet(one, service=service))["negotiation"]
        self.now[0] += 3
        self.assertIsNone(await self.packet(two, service=service))
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await self.command(two, "answer", service=service, negotiation=old, description="late")
        new = await self.offer(one, two, service=service)
        self.assertNotEqual(old, new)
        self.assertGreaterEqual(service.status.expired, 1)

    async def test_revocation_filters_queued_discovery_and_signals(self):
        one, two = [await self.peer(name) for name in ("one", "two")]
        await self.command(one, "discover")
        self.denied.add(("one", "discover", "two"))
        self.assertEqual((await self.packet(one))["peers"], [])
        self.denied.clear()
        await self.command(one, "offer", to=two.id, description="private-description")
        await self.packet(one)
        self.denied.add(("two", "signal", "one"))
        self.assertIsNone(await self.packet(two))
        self.assertEqual(self.service.status.negotiations, 0)

    async def test_absent_and_forbidden_targets_have_same_error(self):
        one, two = [await self.peer(name) for name in ("one", "two")]
        self.denied.add(("two", "offer", "one"))
        for target in (two.id, "a" * 32):
            with self.assertRaisesRegex(SignalingError, "^unavailable$"):
                await self.command(one, "offer", to=target, description="fixture")
        self.assertEqual(self.service.status.negotiations, 0)

    async def test_registry_and_principal_capacities_release_on_disconnect(self):
        service = self.make(max_peers=2, max_peers_per_principal=1)
        one = await self.peer("one", service=service)
        with self.assertRaisesRegex(SignalingError, "overloaded"):
            await service.connect("one")
        two = await self.peer("two", service=service)
        with self.assertRaisesRegex(SignalingError, "overloaded"):
            await service.connect("three")
        service.disconnect(one.id)
        fresh = await self.peer("one", service=service)
        self.assertNotEqual(one.id, fresh.id)
        self.assertEqual(service.status.peers, 2)
        self.assertTrue(one.connection.closed)
        self.assertFalse(two.connection.closed)

    async def test_negotiation_and_candidate_limits(self):
        service = self.make(max_negotiations=1, max_candidates_per_peer=1)
        one, two = [await self.peer(name, service=service) for name in ("one", "two")]
        key = await self.offer(one, two, service=service)
        with self.assertRaisesRegex(SignalingError, "overloaded"):
            await self.command(one, "offer", service=service, to=two.id, description="extra")
        await self.command(one, "ice", service=service, negotiation=key, candidate=None)
        await self.packet(two, service=service)
        await self.packet(one, service=service)
        with self.assertRaisesRegex(SignalingError, "overloaded"):
            await self.command(one, "ice", service=service, negotiation=key, candidate=None)
        await self.command(one, "cancel", service=service, negotiation=key)
        self.assertEqual((await self.packet(one, service=service))["op"], "cancelled")
        self.assertEqual((await self.packet(two, service=service))["op"], "cancelled")
        self.assertEqual(service.status.negotiations, 0)

    async def test_slow_recipient_is_disconnected_and_state_removed(self):
        service = self.make(queue_size=1)
        one, two = [await self.peer(name, service=service) for name in ("one", "two")]
        await self.command(one, "offer", service=service, to=two.id, description="queued")
        key = (await self.packet(one, service=service))["negotiation"]
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await self.command(one, "ice", service=service, negotiation=key, candidate=None)
        self.assertTrue(two.connection.closed)
        self.assertEqual((service.status.peers, service.status.negotiations), (1, 0))

    async def test_expired_peer_and_close_release_all_gateway_registries(self):
        service = self.make(timeout_peer=2)
        one = await self.peer("one", service=service)
        self.now[0] += 1
        await self.command(one, "ping", service=service)
        await self.packet(one, service=service)
        self.now[0] += 1.5
        self.assertEqual(service.status.peers, 1)
        self.now[0] += 1
        self.assertEqual(service.status.peers, 0)
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await self.command(one, "discover", service=service)
        service.close()
        self.assertFalse(service.status.live)
        self.assertEqual((service.gateway.status.connections, service.gateway.status.subscriptions), (0, 0))

    async def test_strict_envelopes_and_bounded_opaque_data(self):
        one = await self.peer("one")
        invalid = [b'{"v":1,"v":1,"op":"ping","seq":1}', b'[]', b'\xff',
            b'{"v":true,"op":"ping","seq":1}', b'{"v":1,"op":"ping","seq":true}',
            b'{"v":1,"op":"ping","seq":NaN}', b'[' * 2000 + b']' * 2000,
            json.dumps({"v": 1, "op": "subscribe", "seq": 1}).encode(),
            json.dumps({"v": 1, "op": "offer", "seq": 1, "to": "a" * 32, "description": "x", "from": "forged"}).encode(),
            json.dumps({"v": 1, "op": "offer", "seq": 1, "to": "a" * 32, "description": "\ud800"}).encode(),
            json.dumps({"v": 1, "op": "ice", "seq": 1, "negotiation": "a" * 32,
                        "candidate": {"candidate": "x", "sdpMLineIndex": True}}).encode()]
        for raw in invalid:
            with self.subTest(size=len(raw)):
                with self.assertRaisesRegex(SignalingError, "protocol_error"):
                    await self.service.command(one.id, raw)
        with self.assertRaisesRegex(SignalingError, "too_large"):
            await self.command(one, "offer", to="a" * 32, description="x" * 32769)
        self.assertEqual(self.service.status.negotiations, 0)

    async def test_policy_deadline_failure_and_pending_admission_are_bounded(self):
        async def slow(principal, action, other):
            await asyncio.sleep(1)
            return True
        service = Signaling(authorize=slow, limits=SignalingLimits(timeout_policy=0.01))
        self.addCleanup(service.close)
        with self.assertRaisesRegex(SignalingError, "unavailable"):
            await service.connect("one")
        self.assertEqual(service.status.peers, 0)
        entered, release = asyncio.Event(), asyncio.Event()
        async def waiting(principal, action, other):
            entered.set()
            await release.wait()
            return True
        service = Signaling(authorize=waiting, limits=SignalingLimits(max_peers=1))
        self.addCleanup(service.close)
        pending = asyncio.create_task(service.connect("one"))
        try:
            await entered.wait()
            with self.assertRaisesRegex(SignalingError, "overloaded"):
                await service.connect("two")
            release.set()
            await pending
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)

    async def test_busy_rejection_does_not_release_another_operation(self):
        one = await self.peer("one")
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.service.authorize
        async def waiting(principal, action, other):
            entered.set()
            await release.wait()
            return await original(principal, action, other)
        self.service.authorize = waiting
        pending = asyncio.create_task(self.command(one, "ping", seq=1))
        try:
            await entered.wait()
            for _ in range(2):
                with self.assertRaisesRegex(SignalingError, "busy"):
                    await self.command(one, "ping", seq=2)
            release.set()
            await pending
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        self.assertEqual((await self.packet(one))["op"], "pong")


class LimitsTests(unittest.TestCase):
    def test_invalid_configuration(self):
        for values in ({"max_peers": True}, {"max_negotiations": 0}, {"timeout_peer": float("nan")},
                       {"timeout_send": -1}, {"max_packet_bytes": 1024}, {"max_candidates_per_peer": 100000}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                SignalingLimits(**values)
