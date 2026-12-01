import asyncio
import unittest

from serve_gateway import CapacityError, ConnectionClosed, Gateway, Limits, Message, Peer


class ModelTests(unittest.TestCase):
    def test_identifiers_and_limits(self):
        for value in ("", "contains space", "a\nb", "x" * 129):
            with self.assertRaises(ValueError):
                Peer(value)
        for value in (0, -1, True):
            with self.assertRaises(ValueError):
                Limits(queue_size=value)
        with self.assertRaises(ValueError):
            Message("updates", bytearray(b"mutable"))


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    def connection(self, gateway, peer="example"):
        return gateway.connect(gateway.open_session(peer).id)

    async def test_fan_out_and_channel_isolation(self):
        gateway = Gateway()
        first, second = self.connection(gateway, "one"), self.connection(gateway, "two")
        gateway.subscribe(first.id, "updates")
        gateway.subscribe(second.id, "elsewhere")
        report = gateway.publish("updates", b"hello", sender=first.id)
        self.assertEqual(report.delivered, (first.id,))
        message = await first.receive()
        self.assertEqual((message.payload, message.peer_id), (b"hello", "one"))
        self.assertTrue(second._queue.empty())
        gateway.close()

    async def test_partial_overflow_is_explicit_and_order_is_preserved(self):
        gateway = Gateway(Limits(queue_size=1, max_message_bytes=4))
        first, second = self.connection(gateway), self.connection(gateway)
        for connection in (first, second):
            gateway.subscribe(connection.id, "updates")
        gateway.publish("updates", b"one")
        await second.receive()
        report = gateway.publish("updates", b"two")
        self.assertEqual(report.rejected, (first.id,))
        self.assertEqual(report.delivered, (second.id,))
        self.assertEqual((await first.receive()).payload, b"one")
        self.assertEqual((await second.receive()).payload, b"two")
        with self.assertRaises(CapacityError):
            gateway.publish("updates", b"large")
        gateway.close()

    async def test_sessions_and_connections_are_distinct(self):
        gateway = Gateway()
        session = gateway.open_session("peer")
        first, second = gateway.connect(session.id), gateway.connect(session.id)
        gateway.disconnect(first.id)
        self.assertIn(session.id, gateway.sessions)
        self.assertFalse(second.closed)
        gateway.close_session(session.id)
        self.assertTrue(second.closed)
        self.assertFalse(gateway.peers)

    async def test_disconnect_wakes_all_waiters_and_releases_subscriptions(self):
        gateway = Gateway()
        connection = self.connection(gateway)
        gateway.subscribe(connection.id, "updates")
        waits = [asyncio.create_task(connection.receive()) for _ in range(2)]
        await asyncio.sleep(0)
        gateway.disconnect(connection.id)
        for task in waits:
            with self.assertRaises(ConnectionClosed):
                await asyncio.wait_for(task, 1)
        self.assertEqual(gateway.channels, ())
        self.assertEqual(gateway._subscriptions, 0)
        gateway.close()

    async def test_cancelled_receive_does_not_leave_a_hidden_consumer(self):
        gateway = Gateway()
        connection = self.connection(gateway)
        gateway.subscribe(connection.id, "updates")
        task = asyncio.create_task(connection.receive())
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        gateway.publish("updates", b"next")
        self.assertEqual((await asyncio.wait_for(connection.receive(), 1)).payload, b"next")
        gateway.close()

    async def test_registry_budgets_and_failed_operations_are_atomic(self):
        gateway = Gateway(Limits(max_peers=1, max_sessions=2, max_connections=1, max_channels=1, max_subscriptions=1))
        session = gateway.open_session("one")
        with self.assertRaises(CapacityError):
            gateway.open_session("two")
        gateway.open_session("one")
        with self.assertRaises(CapacityError):
            gateway.open_session("one")
        connection = gateway.connect(session.id)
        with self.assertRaises(CapacityError):
            gateway.connect(session.id)
        gateway.subscribe(connection.id, "one")
        gateway.subscribe(connection.id, "one")
        with self.assertRaises(CapacityError):
            gateway.subscribe(connection.id, "two")
        self.assertEqual([c.name for c in gateway.channels], ["one"])
        self.assertEqual(gateway._subscriptions, 1)
        gateway.close()
        self.assertFalse(gateway.connections)
        with self.assertRaises(RuntimeError):
            gateway.open_session("one")

    async def test_unknown_sender_and_immutable_registry(self):
        gateway = Gateway()
        with self.assertRaises(KeyError):
            gateway.publish("updates", b"x", sender="unknown")
        with self.assertRaises(TypeError):
            gateway.peers["forged"] = Peer("forged")
        gateway.close()
