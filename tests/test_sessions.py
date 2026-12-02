import asyncio
import json
import unittest

from serve_gateway import (CapacityError, ConnectionClosed, GatewayApp, Limits,
                           NetworkLimits, SessionError, SessionGateway, SessionPolicy, TokenCredentials)
from test_asgi import Client, authenticate, authorize


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class SessionTests(unittest.IsolatedAsyncioTestCase):
    def gateway(self, **kwargs):
        gateway = SessionGateway(**kwargs)
        self.addCleanup(gateway.close)
        return gateway

    async def test_devices_connections_presence_and_shared_sequence(self):
        gateway = self.gateway()
        first, other = gateway.create("peer"), gateway.create("peer")
        sibling = gateway.resume("peer", first.session.id, first.token, 0)
        for lease in (first, sibling, other):
            gateway.subscribe(lease.connection.id, "updates")
        gateway.publish("updates", b"hello", sender=other.connection.id)
        messages = [await lease.connection.receive() for lease in (first, sibling, other)]
        self.assertEqual(len({m.id for m in messages}), 1)
        self.assertEqual([m.sequence for m in messages], [1, 1, 1])
        self.assertEqual([p.connections for p in gateway.presence], [2, 1])
        gateway.disconnect(first.connection.id)
        self.assertEqual(gateway.subscriptions(first.session.id), ("updates",))
        gateway.disconnect(sibling.connection.id)
        self.assertEqual([p.connections for p in gateway.presence], [0, 1])
        self.assertIsNotNone(gateway.presence[0].expires_at)
        self.assertIsNone(gateway.presence[1].expires_at)

    async def test_resume_rotates_binds_identity_and_replays_duplicate_ids(self):
        gateway = self.gateway()
        lease = gateway.create("one")
        self.assertNotIn(lease.token, repr(lease))
        self.assertNotIn(lease.token, repr(gateway._states))
        gateway.subscribe(lease.connection.id, "updates")
        gateway.publish("updates", b"one")
        delivered = await lease.connection.receive()
        gateway.disconnect(lease.connection.id)
        gateway.publish("updates", b"two")
        with self.assertRaisesRegex(SessionError, "resume_denied"):
            gateway.resume("two", lease.session.id, lease.token, 0)
        resumed = gateway.resume("one", lease.session.id, lease.token, 0)
        self.assertNotEqual(lease.token, resumed.token)
        self.assertEqual([(m.sequence, m.payload) for m in resumed.replay], [(1, b"one"), (2, b"two")])
        self.assertEqual(resumed.replay[0].id, delivered.id)
        with self.assertRaisesRegex(SessionError, "resume_denied"):
            gateway.resume("one", lease.session.id, lease.token, 0)
        gateway.disconnect(resumed.connection.id)
        again = gateway.resume("one", lease.session.id, resumed.token, 1)
        self.assertEqual(again.replay[0].id, resumed.replay[1].id)

    async def test_cursor_errors_and_capacity_do_not_consume_credential(self):
        gateway = self.gateway(policy=SessionPolicy(max_connections_per_session=1))
        lease = gateway.create("peer")
        for cursor in (-1, 1, True, 1.5):
            with self.assertRaisesRegex(SessionError, "invalid_cursor"):
                gateway.resume("peer", lease.session.id, lease.token, cursor)
        with self.assertRaises(CapacityError):
            gateway.resume("peer", lease.session.id, lease.token, 0)
        gateway.disconnect(lease.connection.id)
        resumed = gateway.resume("peer", lease.session.id, lease.token, 0)
        self.assertEqual(resumed.session, lease.session)

    async def test_bounded_history_and_explicit_gap(self):
        gateway = self.gateway(policy=SessionPolicy(max_replay_messages=2, max_replay_bytes=4))
        lease = gateway.create("peer")
        gateway.subscribe(lease.connection.id, "updates")
        gateway.disconnect(lease.connection.id)
        for payload in (b"a", b"bb", b"ccc"):
            gateway.publish("updates", payload)
        state = gateway._states[lease.session.id]
        self.assertEqual((len(state.replay), state.replay_bytes, state.floor), (1, 3, 2))
        with self.assertRaisesRegex(SessionError, "replay_gap"):
            gateway.resume("peer", lease.session.id, lease.token, 1)
        resumed = gateway.resume("peer", lease.session.id, lease.token, 2)
        self.assertEqual([m.sequence for m in resumed.replay], [3])

    async def test_offline_expiry_reclaims_presence_subscriptions_and_peers(self):
        clock = Clock()
        gateway = self.gateway(clock=clock, policy=SessionPolicy(timeout_offline=5))
        lease, active = gateway.create("one"), gateway.create("two")
        gateway.subscribe(lease.connection.id, "updates")
        gateway.disconnect(lease.connection.id)
        clock.now += 5
        self.assertEqual(gateway.sweep(), (lease.session.id,))
        self.assertEqual(tuple(gateway.peers), ("two",))
        self.assertEqual((gateway.channels, gateway._subscriptions), ((), 0))
        self.assertEqual(gateway.presence[0].session_id, active.session.id)
        with self.assertRaisesRegex(SessionError, "resume_denied"):
            gateway.resume("one", lease.session.id, lease.token, 0)

    async def test_credential_expiry_and_injected_policy(self):
        class Credentials(TokenCredentials):
            def __init__(self):
                self.count = 0
            def issue(self):
                self.count += 1
                return f"fixture-{self.count:032}"
        clock, credentials = Clock(), Credentials()
        gateway = self.gateway(clock=clock, credentials=credentials, policy=SessionPolicy(timeout_credential=3))
        lease = gateway.create("one")
        resumed = gateway.resume("one", lease.session.id, lease.token, 0)
        self.assertEqual(credentials.count, 2)
        clock.now += 3
        with self.assertRaises(SessionError):
            gateway.resume("one", lease.session.id, resumed.token, 0)
        self.assertFalse(lease.connection.closed)

    async def test_evict_oldest_offline_but_preserve_active_and_atomic_limits(self):
        clock = Clock()
        gateway = self.gateway(limits=Limits(max_sessions=2), clock=clock)
        oldest, active = gateway.create("oldest"), gateway.create("active")
        with self.assertRaises(CapacityError):
            gateway.create("full")
        gateway.disconnect(oldest.connection.id)
        clock.now += 1
        replacement = gateway.create("new")
        self.assertNotIn(oldest.session.id, gateway.sessions)
        self.assertIn(active.session.id, gateway.sessions)
        self.assertIn(replacement.session.id, gateway.sessions)
        self.assertEqual(len(gateway.presence), 2)
        full = self.gateway(limits=Limits(max_connections=1, max_sessions=2))
        live = full.create("one")
        offline = full.open_session("two")
        with self.assertRaises(CapacityError):
            full.create("three")
        self.assertIn(offline.id, full.sessions)
        self.assertFalse(live.connection.closed)

    async def test_subscription_limits_revocation_and_slow_consumer_replay(self):
        gateway = self.gateway(limits=Limits(queue_size=1, max_subscriptions=1),
                               policy=SessionPolicy(max_subscriptions_per_session=1))
        lease, second = gateway.create("one"), gateway.create("two")
        gateway.subscribe(lease.connection.id, "updates")
        gateway.subscribe(lease.connection.id, "updates")
        for connection, channel in [(lease.connection.id, "other"), (second.connection.id, "updates")]:
            with self.assertRaises(CapacityError):
                gateway.subscribe(connection, channel)
        gateway.publish("updates", b"one")
        self.assertEqual(gateway.publish("updates", b"two").rejected, (lease.connection.id,))
        gateway.disconnect(lease.connection.id)
        resumed = gateway.resume("one", lease.session.id, lease.token, 0)
        self.assertEqual([m.payload for m in resumed.replay], [b"one", b"two"])
        gateway.unsubscribe(resumed.connection.id, "updates")
        self.assertEqual(len(gateway._states[lease.session.id].replay), 0)
        waiter = asyncio.create_task(resumed.connection.receive())
        gateway.revoke(lease.session.id)
        with self.assertRaises(ConnectionClosed):
            await waiter
        with self.assertRaises(SessionError):
            gateway.resume("one", lease.session.id, resumed.token, 2)
        self.assertEqual(gateway._subscriptions, 0)

    async def test_channel_limit_and_unsubscribe_purges_pending_messages(self):
        gateway = self.gateway(limits=Limits(max_channels=1))
        lease = gateway.create("one")
        gateway.subscribe(lease.connection.id, "old")
        with self.assertRaises(CapacityError):
            gateway.subscribe(lease.connection.id, "new")
        gateway.publish("old", b"removed")
        gateway.unsubscribe(lease.connection.id, "old")
        gateway.subscribe(lease.connection.id, "old")
        self.assertTrue(lease.connection._queue.empty())
        gateway.publish("old", b"fresh")
        self.assertEqual((await lease.connection.receive()).payload, b"fresh")

    def test_invalid_policies(self):
        for kwargs in ({"timeout_offline": float("nan")}, {"timeout_credential": 0},
                       {"max_replay_messages": True}, {"max_replay_bytes": -1}, {"evict_offline": 1}):
            with self.assertRaises(ValueError):
                SessionPolicy(**kwargs)


class NetworkSessionTests(unittest.IsolatedAsyncioTestCase):
    def app(self, **kwargs):
        gateway = kwargs.pop("gateway", SessionGateway())
        self.addCleanup(gateway.close)
        return GatewayApp(gateway=gateway, authenticate=authenticate, authorize=authorize,
                          allowed_origins=("https://client.example",), **kwargs)

    async def attach(self, app, *, peer="one", resume=None, binary=False):
        client = Client(app, peer, binary=binary)
        self.addAsyncCleanup(client.close)
        self.assertEqual((await client.event())["type"], "websocket.accept")
        self.assertEqual((await client.packet())["op"], "session_required")
        value = {"v": 1, "op": "open"} if resume is None else {"v": 1, "op": "resume", **resume}
        if binary:
            from serve_gateway.asgi import encode
            event = encode(value, app.limits, binary=True)
            client.inbox.put_nowait({"type": "websocket.receive", "bytes": event["bytes"]})
        else:
            client.inbox.put_nowait({"type": "websocket.receive", "text": json.dumps(value)})
        return client, await client.packet()

    async def test_reconnect_replay_live_sequence_and_binary_resume(self):
        app = self.app()
        first, lease = await self.attach(app)
        first.command("subscribe")
        await first.packet()
        app.gateway.publish("updates", b"one")
        initial = await first.packet()
        self.assertEqual(initial["sequence"], 1)
        await first.close()
        app.gateway.publish("updates", b"two")
        second, resumed = await self.attach(app, resume={"session": lease["session"], "token": lease["token"], "last_seen": 0}, binary=True)
        self.assertEqual((resumed["op"], resumed["sequence"]), ("resumed", 2))
        replay = [await second.packet(), await second.packet()]
        self.assertEqual([m["sequence"] for m in replay], [1, 2])
        self.assertEqual(replay[0]["id"], initial["id"])
        app.gateway.publish("updates", b"three")
        live = await second.packet()
        self.assertEqual((live["sequence"], live["payload"]), (3, b"three"))
        self.assertEqual(app.gateway.presence[0].connections, 1)

    async def test_identity_binding_rotation_and_gap_errors(self):
        app = self.app(gateway=SessionGateway(policy=SessionPolicy(max_replay_messages=1)))
        first, lease = await self.attach(app)
        first.command("subscribe")
        await first.packet()
        await first.close()
        credentials = {"session": lease["session"], "token": lease["token"], "last_seen": 0}
        denied, packet = await self.attach(app, peer="two", resume=credentials)
        self.assertEqual(packet["code"], "resume_denied")
        self.assertEqual((await denied.event())["code"], 1008)
        app.gateway.publish("updates", b"one")
        app.gateway.publish("updates", b"two")
        gap, packet = await self.attach(app, resume=credentials)
        self.assertEqual(packet["code"], "replay_gap")
        self.assertEqual((await gap.event())["code"], 1008)
        valid, rotated = await self.attach(app, resume=credentials | {"last_seen": 1})
        self.assertEqual(rotated["op"], "resumed")
        await valid.packet()
        old, packet = await self.attach(app, resume=credentials | {"last_seen": 2})
        self.assertEqual(packet["code"], "resume_denied")
        self.assertEqual((await old.event())["code"], 1008)

    async def test_resume_reauthorizes_and_discards_revoked_history(self):
        allowed = True
        async def authz(peer, action, channel):
            return allowed
        app = GatewayApp(gateway=SessionGateway(), authenticate=authenticate, authorize=authz,
                         allowed_origins=("https://client.example",))
        self.addCleanup(app.gateway.close)
        first, lease = await self.attach(app)
        first.command("subscribe", "private")
        await first.packet()
        await first.close()
        app.gateway.publish("private", b"secret")
        allowed = False
        second, _ = await self.attach(app, resume={"session": lease["session"], "token": lease["token"], "last_seen": 0})
        self.assertEqual(app.gateway.subscriptions(lease["session"]), ())
        self.assertEqual(len(app.gateway._states[lease["session"]].replay), 0)
        self.assertTrue(second.outbox.empty())
        allowed = True
        second.command("subscribe", "private")
        await second.packet()
        allowed = False
        app.gateway.publish("private", b"new secret")
        self.assertEqual((await second.packet())["code"], "forbidden")
        self.assertEqual(app.gateway.subscriptions(lease["session"]), ())
        app.gateway.revoke(lease["session"])
        self.assertEqual((await second.event())["code"], 1001)

    async def test_rejects_forged_handshake_and_duplicate_commands(self):
        app = self.app()
        client = Client(app)
        self.addAsyncCleanup(client.close)
        await client.event()
        await client.packet()
        client.inbox.put_nowait({"type": "websocket.receive", "text": '{"v":1,"op":"open","peer":"forged"}'})
        self.assertEqual((await client.event())["code"], 1002)
        self.assertFalse(app.gateway.sessions)
        valid, _ = await self.attach(app)
        for _ in range(2):
            valid.command("subscribe", request_id="same")
            self.assertEqual((await valid.packet())["op"], "subscribed")
        self.assertEqual(app.gateway._subscriptions, 1)
        valid.command("publish", payload=b"one", request_id="same")
        replies = [await valid.packet(), await valid.packet()]
        self.assertEqual({r["op"] for r in replies}, {"published", "message"})
        self.assertEqual(next(r["sequence"] for r in replies if r["op"] == "message"), 1)
        valid.command("publish", payload=b"one", request_id="same")
        replies = [await valid.packet(), await valid.packet()]
        self.assertEqual(next(r["sequence"] for r in replies if r["op"] == "message"), 2)

    async def test_shutdown_keeps_borrowed_offline_session_for_owner(self):
        app = self.app()
        client, lease = await self.attach(app)
        client.command("subscribe")
        await client.packet()
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        lifetime = asyncio.create_task(app({"type": "lifespan"}, incoming.get, outgoing.put))
        incoming.put_nowait({"type": "lifespan.shutdown"})
        self.assertEqual((await client.event())["code"], 1001)
        self.assertEqual((await outgoing.get())["type"], "lifespan.shutdown.complete")
        await lifetime
        self.assertIn(lease["session"], app.gateway.sessions)
        self.assertEqual(app.gateway.presence[0].connections, 0)

    async def test_shutdown_interrupts_an_unfinished_session_handshake(self):
        app = self.app(limits=NetworkLimits(timeout_policy=10, timeout_send=0.5))
        client = Client(app)
        self.addAsyncCleanup(client.close)
        await client.event()
        self.assertEqual((await client.packet())["op"], "session_required")
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        lifetime = asyncio.create_task(app({"type": "lifespan"}, incoming.get, outgoing.put))
        incoming.put_nowait({"type": "lifespan.shutdown"})
        self.assertEqual((await client.event())["code"], 1001)
        self.assertEqual((await outgoing.get())["type"], "lifespan.shutdown.complete")
        await lifetime
        self.assertEqual(app._slots, 0)
        self.assertFalse(app.gateway.sessions)
