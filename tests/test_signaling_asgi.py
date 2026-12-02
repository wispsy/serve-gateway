"""Optional signaling ASGI lifecycle and fail-closed network boundaries."""

import asyncio
import json
import unittest

from serve_gateway import PrincipalLimits, QuotaPolicy
from serve_gateway.signaling import SignalingApp, SignalingLimits


class Client:
    def __init__(self, app, principal="one", *, origin="https://client.example", protocols=None):
        self.input, self.output = asyncio.Queue(), asyncio.Queue()
        self.input.put_nowait({"type": "websocket.connect"})
        self.task = asyncio.create_task(app({"type": "websocket", "principal": principal,
            "headers": [] if origin is None else [(b"origin", origin.encode())],
            "subprotocols": [SignalingApp.protocol] if protocols is None else protocols},
            self.input.get, self.output.put))

    async def event(self):
        return await asyncio.wait_for(self.output.get(), 1)

    async def packet(self):
        event = await self.event()
        return json.loads(event["text"]) if event["type"] == "websocket.send" else event

    def command(self, seq, operation, **values):
        self.input.put_nowait({"type": "websocket.receive",
                              "text": json.dumps({"v": 1, "seq": seq, "op": operation, **values})})

    async def close(self):
        if not self.task.done():
            self.input.put_nowait({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(self.task, 1)


class SignalingASGITests(unittest.IsolatedAsyncioTestCase):
    async def app(self, *, authenticate=None, **values):
        async def identity(scope):
            return scope.get("principal")
        async def authorize(principal, operation, other):
            return principal != "denied"
        app = SignalingApp(authenticate=authenticate or identity, authorize=authorize,
                           allowed_origins=("https://client.example",), **values)
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        task = asyncio.create_task(app({"type": "lifespan"}, incoming.get, outgoing.put))
        incoming.put_nowait({"type": "lifespan.startup"})
        self.assertEqual((await outgoing.get())["type"], "lifespan.startup.complete")
        async def stop():
            incoming.put_nowait({"type": "lifespan.shutdown"})
            self.assertEqual((await asyncio.wait_for(outgoing.get(), 1))["type"], "lifespan.shutdown.complete")
            await task
        self.addAsyncCleanup(stop)
        return app

    async def client(self, app, **options):
        client = Client(app, **options)
        self.addAsyncCleanup(client.close)
        return client

    async def test_actual_asgi_channel_flow_and_cleanup(self):
        app = await self.app()
        one, two = [await self.client(app, principal=name) for name in ("one", "two")]
        self.assertEqual((await one.event())["subprotocol"], SignalingApp.protocol)
        self.assertEqual((await two.event())["type"], "websocket.accept")
        ready_one, ready_two = await one.packet(), await two.packet()
        one.command(1, "discover")
        self.assertEqual((await one.packet())["peers"], [ready_two["peer"]])
        one.command(2, "offer", to=ready_two["peer"], description="fixture-offer")
        offered, offer = await one.packet(), await two.packet()
        self.assertEqual(offer["from"], ready_one["peer"])
        two.command(1, "answer", negotiation=offered["negotiation"], description="fixture-answer")
        self.assertEqual((await one.packet())["op"], "answer")
        self.assertEqual((await two.packet())["op"], "sent")
        await one.close()
        await two.close()
        self.assertEqual((app.status.peers, app.status.negotiations), (0, 0))

    async def test_origins_identity_subprotocols_and_provider_errors_fail_closed(self):
        app = await self.app()
        for options in ({"origin": None}, {"origin": "https://forged.example"}, {"principal": None},
                        {"principal": "denied"}, {"protocols": ["serve-gateway.v1"]}):
            client = await self.client(app, **options)
            self.assertEqual((await client.event())["type"], "websocket.close")
        async def failed(scope):
            raise RuntimeError("private-provider-detail")
        broken = await self.app(authenticate=failed)
        client = await self.client(broken)
        event = await client.event()
        self.assertEqual(event, {"type": "websocket.close", "code": 1008})
        self.assertNotIn("private", repr(event))
        self.assertEqual(broken.status.peers, 0)

    async def test_forged_envelope_binary_and_replay(self):
        app = await self.app()
        client = await self.client(app)
        await client.event()
        await client.packet()
        client.command(1, "ping")
        self.assertEqual((await client.packet())["op"], "pong")
        client.command(1, "ping")
        self.assertEqual(await client.packet(), {"v": 1, "op": "error", "code": "replayed", "seq": 1})
        client.command(2, "offer", to="a" * 32, description="x", principal="forged")
        self.assertEqual(await client.event(), {"type": "websocket.close", "code": 1002})
        other = await self.client(app, principal="two")
        await other.event()
        await other.packet()
        other.input.put_nowait({"type": "websocket.receive", "bytes": b"not-signaling-json"})
        self.assertEqual((await other.event())["code"], 1002)

    async def test_peer_expiry_and_quota_close_links(self):
        now = [100.0]
        app = await self.app(limits=SignalingLimits(timeout_peer=1, sweep_interval=0.01), clock=lambda: now[0])
        client = await self.client(app)
        await client.event()
        await client.packet()
        now[0] += 2
        self.assertEqual((await client.event())["type"], "websocket.close")
        policy = QuotaPolicy(PrincipalLimits(command_burst=2, commands_per_second=0.001))
        limited = await self.app(principal_policy=policy)
        client = await self.client(limited)
        await client.event()
        await client.packet()
        client.command(1, "ping")
        self.assertEqual((await client.event())["code"], 1013)

    async def test_lifespan_cancellation_closes_links_and_maintenance(self):
        async def identity(scope):
            return "one"
        async def authorize(principal, action, other):
            return True
        app = SignalingApp(authenticate=identity, authorize=authorize, allowed_origins=("https://client.example",))
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        lifetime = asyncio.create_task(app({"type": "lifespan"}, incoming.get, outgoing.put))
        incoming.put_nowait({"type": "lifespan.startup"})
        await outgoing.get()
        client = await self.client(app)
        await client.event()
        await client.packet()
        lifetime.cancel()
        await asyncio.gather(lifetime, return_exceptions=True)
        self.assertEqual((await client.event())["type"], "websocket.close")
        self.assertFalse(app.ready)
        self.assertFalse(app.status.live)
        self.assertEqual(app.status.peers, 0)
        self.assertEqual(app.signaling.gateway.status.connections, 0)

    async def test_stalled_handshake_consumes_a_bounded_slot_and_times_out(self):
        app = await self.app(limits=SignalingLimits(max_peers=1, timeout_policy=0.01))
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        stalled = asyncio.create_task(app({"type": "websocket"}, incoming.get, outgoing.put))
        await asyncio.sleep(0)
        second = await self.client(app)
        self.assertEqual(await second.event(), {"type": "websocket.close", "code": 1013})
        self.assertEqual(await asyncio.wait_for(outgoing.get(), 1), {"type": "websocket.close", "code": 1013})
        await stalled
        self.assertEqual(app.status.peers, 0)
