import asyncio
import json
import struct
from types import SimpleNamespace
import unittest

from serve_gateway import (CapacityError, ConnectionClosed, DistributionError, DistributionLimits,
                           Gateway, GatewayApp, IPCBridge, Invalidation, Limits, Message, SessionGateway,
                           VersionedInvalidator)


async def allow(worker, peer, channel):
    return True


class Bus:
    peer_id = "worker-one"
    limits = SimpleNamespace(max_message_bytes=65536)

    def __init__(self):
        self.events = asyncio.Queue(maxsize=32)
        self.channels = set()
        self.published = []
        self.rejected = 0

    async def subscribe(self, channel):
        self.channels.add(channel)

    async def unsubscribe(self, channel):
        self.channels.discard(channel)

    async def publish(self, channel, payload):
        self.published.append((channel, payload))
        self.events.put_nowait(SimpleNamespace(channel=channel, payload=payload, peer_id=self.peer_id))
        return SimpleNamespace(accepted=1, rejected=self.rejected)

    async def receive(self):
        return await self.events.get()


class DistributionTests(unittest.IsolatedAsyncioTestCase):
    async def bridge(self, gateway=None, bus=None, **options):
        gateway = gateway or SessionGateway(Limits(max_message_bytes=1024))
        bus = bus or Bus()
        bridge = IPCBridge(gateway, bus, ["updates"], authorize=options.pop("authorize", allow), **options)
        await bridge.start()
        self.addAsyncCleanup(bridge.close)
        self.addCleanup(gateway.close)
        bridge.mark_reconciled()
        return bridge, gateway, bus

    async def wait(self, condition):
        async with asyncio.timeout(1):
            while not condition():
                await asyncio.sleep(0.001)

    async def test_preserves_message_identity_and_recipient_replay(self):
        bridge, gateway, bus = await self.bridge()
        lease = gateway.create("alice")
        gateway.subscribe(lease.connection.id, "updates")
        report = await bridge.publish("updates", b"binary\0\xff", sender=lease.connection.id)
        message = await asyncio.wait_for(lease.connection.receive(), 1)
        self.assertEqual((message.id, message.peer_id, message.sequence), (report.message_id, "alice", 1))
        self.assertEqual(message.payload, b"binary\0\xff")
        bus.events.put_nowait(SimpleNamespace(channel="updates", payload=bus.published[0][1], peer_id=bus.peer_id))
        await self.wait(lambda: bridge.duplicates == 1)
        gateway.disconnect(lease.connection.id)
        resumed = gateway.resume("alice", lease.session.id, lease.token, 0)
        self.assertEqual([m.id for m in resumed.replay], [report.message_id])
        self.assertEqual(len(bridge._seen), 1)

    async def test_out_of_order_drops_and_gaps_require_reconciliation(self):
        bridge, gateway, bus = await self.bridge()
        await bridge.publish("updates", b"one")
        await self.wait(lambda: bridge.received == 1)
        raw = bus.published[0][1]
        size = struct.unpack("!I", raw[:4])[0]
        value = json.loads(raw[4:4 + size])
        value.update(id="third", sequence=3)
        metadata = json.dumps(value).encode()
        bus.events.put_nowait(SimpleNamespace(channel="updates", payload=struct.pack("!I", len(metadata)) + metadata + b"three", peer_id=bus.peer_id))
        await self.wait(lambda: bridge.received == 2)
        self.assertTrue(bridge.needs_reconciliation)
        self.assertFalse(bridge.ready)
        bus.events.put_nowait(SimpleNamespace(channel="updates", payload=raw, peer_id=bus.peer_id))
        await self.wait(lambda: bridge.duplicates == 1)

    async def test_spoofed_worker_and_denied_peer_fail_closed(self):
        for forged in (True, False):
            async def authorization(worker, peer, channel):
                return peer != "denied"
            bridge, gateway, bus = await self.bridge(authorize=authorization)
            metadata = json.dumps({"v": 1, "id": "id", "peer": "denied" if not forged else "alice", "worker": "forged" if forged else bus.peer_id, "epoch": "epoch", "sequence": 1}).encode()
            bus.events.put_nowait(SimpleNamespace(channel="updates", payload=struct.pack("!I", len(metadata)) + metadata + b"secret", peer_id=bus.peer_id))
            await self.wait(lambda: bridge.failure is not None)
            self.assertFalse(bridge.ready)
            self.assertEqual(bridge.received, 0)
            self.assertNotIn("secret", bridge.failure)

    async def test_malformed_metadata_and_envelope_bounds(self):
        for raw in (b"", struct.pack("!I", 3000) + b"{}", b"x" * 65537,
                    struct.pack("!I", 13) + b'{"v":1,"v":1}'):
            bridge, _, bus = await self.bridge()
            bus.events.put_nowait(SimpleNamespace(channel="updates", payload=raw, peer_id=bus.peer_id))
            await self.wait(lambda: bridge.failure is not None)
            self.assertEqual(bridge.received, 0)

    async def test_deduplication_registries_have_finite_capacity(self):
        bridge, _, bus = await self.bridge(limits=DistributionLimits(max_seen=2, max_streams=2))
        for index in range(5):
            bridge.epoch = str(index)
            await bridge.publish("updates", bytes([index]))
            await self.wait(lambda: bridge.received == index + 1)
        self.assertEqual(len(bridge._seen), 2)
        self.assertEqual(len(bridge._streams), 2)

    async def test_local_queue_overflow_disconnects_and_retains_replay(self):
        gateway = SessionGateway(Limits(max_message_bytes=1024, queue_size=1))
        bridge, gateway, _ = await self.bridge(gateway)
        lease = gateway.create("alice")
        gateway.subscribe(lease.connection.id, "updates")
        first = await bridge.publish("updates", b"one")
        await self.wait(lambda: bridge.received == 1)
        second = await bridge.publish("updates", b"two")
        await self.wait(lambda: bridge.received == 2)
        self.assertTrue(lease.connection.closed)
        self.assertTrue(bridge.needs_reconciliation)
        with self.assertRaises(ConnectionClosed):
            await lease.connection.receive()
        resumed = gateway.resume("alice", lease.session.id, lease.token, 0)
        self.assertEqual([m.id for m in resumed.replay], [first.message_id, second.message_id])

    async def test_partial_broker_delivery_is_visible(self):
        bridge, _, bus = await self.bridge()
        bus.rejected = 1
        report = await bridge.publish("updates", b"one")
        self.assertEqual((report.accepted, report.rejected), (1, 1))
        self.assertFalse(bridge.ready)
        with self.assertRaisesRegex(DistributionError, "reconciliation_required"):
            await bridge.publish("updates", b"two")

    async def test_bounded_pending_and_cancelled_publish(self):
        bridge, _, bus = await self.bridge(limits=DistributionLimits(max_pending=1))
        entered = asyncio.Event()
        async def blocked(channel, payload):
            entered.set()
            await asyncio.Event().wait()
        bus.publish = blocked
        task = asyncio.create_task(bridge.publish("updates", b"one"))
        await entered.wait()
        with self.assertRaises(CapacityError):
            await bridge.publish("updates", b"two")
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(bridge._pending, 0)
        self.assertTrue(bridge.needs_reconciliation)

    async def test_startup_rollback_and_borrowed_resource_ownership(self):
        bus = Bus()
        gateway = Gateway(Limits(max_message_bytes=1024))
        async def subscribe(channel):
            if channel == "denied":
                raise OSError("forbidden")
            bus.channels.add(channel)
        bus.subscribe = subscribe
        bridge = IPCBridge(gateway, bus, ["updates", "denied"], authorize=allow)
        with self.assertRaises(OSError):
            await bridge.start()
        self.assertFalse(bus.channels)
        self.assertFalse(gateway._closed)
        await bridge.close()
        gateway.close()

    async def test_application_owned_versioned_invalidation(self):
        versions, invalidated = {"note": 2}, []
        async def get_version(key):
            return versions.get(key)
        async def invalidate(key, version):
            invalidated.append((key, version))
            versions[key] = version
        handler = VersionedInvalidator("updates", get_version=get_version, invalidate=invalidate)
        bridge, _, _ = await self.bridge(on_message=handler)
        for version in (1, 2, 3, 3):
            await bridge.publish("updates", Invalidation("note", version).encode())
        await self.wait(lambda: bridge.received == 4)
        self.assertEqual(invalidated, [("note", 3)])
        self.assertEqual(versions["note"], 3)

    async def test_configuration_and_trusted_delivery(self):
        with self.assertRaises(ValueError):
            IPCBridge(Gateway(), Bus(), ["updates"], authorize=allow)
        for channels in ([], ["a", "a"], "updates"):
            with self.assertRaises(ValueError):
                IPCBridge(Gateway(Limits(max_message_bytes=1024)), Bus(), channels, authorize=allow)
        gateway = Gateway(Limits(max_message_bytes=2))
        with self.assertRaises(CapacityError):
            gateway.deliver(Message("updates", b"big"))
        for value in (True, -1, 2**63):
            with self.assertRaises(ValueError):
                Invalidation("note", value)
        with self.assertRaises(ValueError):
            Invalidation.decode(b'{"key":"note","version":1,"version":2}')

    async def test_asgi_publisher_uses_bus_echo_once(self):
        from test_asgi import Client, authenticate, authorize
        gateway = Gateway(Limits(max_message_bytes=1024))
        bridge, gateway, _ = await self.bridge(gateway)
        app = GatewayApp(gateway, authenticate=authenticate, authorize=authorize,
                         allowed_origins=("https://client.example",), publisher=bridge.publish)
        client = Client(app)
        self.addAsyncCleanup(client.close)
        await client.start()
        client.command("subscribe")
        self.assertEqual((await client.packet())["op"], "subscribed")
        client.command("publish", payload=b"hello")
        packets = [await client.packet(), await client.packet()]
        self.assertEqual({packet["op"] for packet in packets}, {"published", "message"})
        self.assertEqual(bridge.received, 1)
