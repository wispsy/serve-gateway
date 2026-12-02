import asyncio
from dataclasses import FrozenInstanceError
from pathlib import Path
import tempfile
import unittest

from serve_gateway import Config, Gateway, GatewayApp, IPCBridge, Limits, SessionGateway, load_config
from test_asgi import Client, authenticate, authorize
from test_distribution import Bus, allow


class ConfigTests(unittest.TestCase):
    def test_strict_file_overrides_and_optional_adapters(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'gateway.toml'
            path.write_text('[gateway]\nqueue_size=2\nmax_message_bytes=1024\n[sessions]\ntimeout_offline=10.0\n[principal]\ncommand_burst=4\n[distribution]\nmax_envelope_bytes=65536\n')
            config = load_config(path, overrides={'gateway': {'queue_size': 3}})
            self.assertEqual(config.gateway.queue_size, 3)
            self.assertEqual(config.gateway.max_message_bytes, 1024)
            self.assertIsInstance(config.create_gateway(), SessionGateway)
            self.assertEqual(config.principal.command_burst, 4)
            with self.assertRaises(FrozenInstanceError):
                config.gateway = Limits()
            for raw in ('[secrets]\ntoken="private"', '[gateway]\nqueue_size=false', '[network]\ntimeout_send=nan', '[gateway]\npassword="private"', '[sessions]\ntimeout_offline="private"', '[network]\nmax_packet_bytes=10'):
                path.write_text(raw)
                with self.subTest(raw=raw), self.assertRaises(ValueError) as error:
                    load_config(path)
                self.assertNotIn('private', str(error.exception))
        with self.assertRaises(ValueError):
            Config(gateway={})
        with self.assertRaises(ValueError):
            load_config(overrides={'distribution': {}})


class OperationTests(unittest.IsolatedAsyncioTestCase):
    async def test_aggregate_metrics_and_redacted_observer_failures(self):
        for gateway in (Gateway(Limits(queue_size=1)), SessionGateway(Limits(queue_size=1))):
            events = []
            def observer(event):
                events.append(event)
                raise RuntimeError('private token')
            gateway._observer = observer
            with self.assertLogs('serve_gateway.diagnostics', level='ERROR') as records:
                session = gateway.open_session('private-principal')
                connection = gateway.connect(session.id)
                gateway.subscribe(connection.id, 'private-channel')
                gateway.publish('private-channel', b'private payload')
                gateway.publish('private-channel', b'private payload')
                snapshot = gateway.status
                self.assertEqual((snapshot.connections, snapshot.queued, snapshot.delivered, snapshot.rejected), (1, 1, 1, 1))
                if isinstance(gateway, SessionGateway):
                    self.assertEqual(snapshot.replay_messages, 2)
                self.assertNotIn('private', repr(events) + repr(records.output))
                self.assertEqual((await connection.receive()).payload, b'private payload')
                gateway.close()
            self.assertFalse(gateway.status.live)
            self.assertEqual(gateway.status.connections, 0)

    async def test_dependency_readiness_failure_and_reconciliation(self):
        gateway = Gateway(Limits(max_message_bytes=1024))
        bridge = IPCBridge(gateway, Bus(), ['updates'], authorize=allow)
        current = [bridge]
        app = GatewayApp(gateway, authenticate=authenticate, authorize=authorize,
                         allowed_origins=('https://client.example',), readiness=lambda: current[0].ready)
        self.addCleanup(gateway.close)
        await bridge.start()
        self.addAsyncCleanup(bridge.close)
        self.assertTrue(app.status.live)
        self.assertFalse(app.status.ready)
        client = Client(app)
        self.assertEqual((await client.event())['code'], 1013)
        await client.close()
        bridge.mark_reconciled()
        self.assertTrue(app.status.ready)
        client = Client(app)
        await client.start()
        await client.close()
        bridge.bus.events.put_nowait(object())
        async with asyncio.timeout(2):
            while bridge.failure is None:
                await asyncio.sleep(0)
        self.assertTrue(app.status.live)
        self.assertFalse(app.status.ready)
        self.assertNotIn('object', repr(app.status))
        replacement = IPCBridge(gateway, Bus(), ['updates'], authorize=allow)
        await replacement.start()
        self.addAsyncCleanup(replacement.close)
        current[0] = replacement
        self.assertFalse(app.status.ready)
        replacement.mark_reconciled()
        self.assertTrue(app.status.ready)
        self.assertEqual((app.status.accepted, app.status.rejected), (1, 1))

    async def test_publisher_failure_is_counted_and_redacted(self):
        async def fail(*args, **kwargs):
            raise OSError('private adapter credential')
        events = []
        app = GatewayApp(authenticate=authenticate, authorize=authorize,
                         allowed_origins=('https://client.example',), publisher=fail, observer=events.append)
        client = Client(app)
        await client.start()
        client.command('publish', payload=b'private payload')
        self.assertEqual((await client.event())['code'], 1013)
        await client.close()
        self.assertEqual(app.status.failures, 1)
        self.assertTrue(any(event.name == 'adapter.unavailable' for event in events))
        self.assertNotIn('private', repr(events))
        self.assertEqual(app.status.connections, 0)
        app.gateway.close()
