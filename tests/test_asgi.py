import asyncio
import base64
import json
import struct
import unittest

from serve_gateway import Gateway, GatewayApp, Limits, NetworkLimits


async def authenticate(scope):
    return scope.get("principal")


async def authorize(peer, action, channel):
    return channel != "private" or peer == "one"


class Client:
    def __init__(self, app, peer="one", origin=b"https://client.example", *, binary=False, slow=None):
        self.inbox, self.outbox = asyncio.Queue(), asyncio.Queue()
        self.slow = slow
        self.binary = binary
        async def send(event):
            if slow is not None and event["type"] == "websocket.send" and '"op":"message"' in event.get("text", ""):
                slow[0].set()
                await slow[1].wait()
            await self.outbox.put(event)
        self.inbox.put_nowait({"type": "websocket.connect"})
        self.task = asyncio.create_task(app({"type": "websocket", "principal": peer,
            "headers": [] if origin is None else [(b"origin", origin)],
            "subprotocols": ["serve-gateway.v1.binary" if binary else "serve-gateway.v1"]}, self.inbox.get, send))

    async def event(self):
        return await asyncio.wait_for(self.outbox.get(), 2)

    async def packet(self):
        event = await self.event()
        if event["type"] != "websocket.send":
            return event
        if "bytes" in event:
            raw = event["bytes"]
            assert raw[:4] == b"SGW1"
            size = struct.unpack("!H", raw[4:6])[0]
            return json.loads(raw[6:6 + size]) | {"payload": raw[6 + size:]}
        return json.loads(event["text"])

    async def start(self):
        event = await self.event()
        if event["type"] == "websocket.accept":
            assert (await self.packet())["op"] == "connected"
        return event

    def command(self, operation, channel="updates", payload=None, **extra):
        value = {"v": 1, "op": operation, "channel": channel, **extra}
        if self.binary:
            header = json.dumps(value).encode()
            event = {"type": "websocket.receive", "bytes": b"SGW1" + struct.pack("!H", len(header)) + header + (payload or b"")}
        else:
            if payload is not None:
                value["data"] = base64.b64encode(payload).decode()
            event = {"type": "websocket.receive", "text": json.dumps(value)}
        self.inbox.put_nowait(event)

    async def close(self):
        if not self.task.done():
            self.inbox.put_nowait({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(self.task, 2)


class ASGITests(unittest.IsolatedAsyncioTestCase):
    def app(self, **kwargs):
        return GatewayApp(authenticate=authenticate, authorize=authorize, allowed_origins=("https://client.example",), **kwargs)

    async def client(self, app, *args, **kwargs):
        client = Client(app, *args, **kwargs)
        self.addAsyncCleanup(client.close)
        return client, await client.start()

    async def test_json_fanout_and_authenticated_sender(self):
        app = self.app()
        one, _ = await self.client(app)
        two, _ = await self.client(app, "two")
        one.command("subscribe")
        self.assertEqual((await one.packet())["op"], "subscribed")
        two.command("publish", payload=b"hello\0\xff", request_id="request")
        self.assertEqual((await two.packet())["request_id"], "request")
        message = await one.packet()
        self.assertEqual((message["op"], message["peer"], base64.b64decode(message["data"])), ("message", "two", b"hello\0\xff"))
        await one.close()
        await two.close()
        self.assertFalse(app.gateway.connections)
        self.assertFalse(app.gateway.sessions)

    async def test_binary_envelope_round_trip(self):
        app = self.app()
        one, accepted = await self.client(app, binary=True)
        two, _ = await self.client(app, "two", binary=True)
        self.assertEqual(accepted["subprotocol"], "serve-gateway.v1.binary")
        one.command("subscribe")
        await one.packet()
        two.command("publish", payload=b"\0\xffbinary")
        await two.packet()
        message = await one.packet()
        self.assertEqual((message["op"], message["payload"]), ("message", b"\0\xffbinary"))

    async def test_authentication_origin_and_capacity_denials(self):
        app = self.app(limits=NetworkLimits(max_connections=1))
        for peer, origin in [(None, b"https://client.example"), ("one", b"https://evil.example"), ("one", None)]:
            _, event = await self.client(app, peer, origin)
            self.assertEqual(event["type"], "websocket.close")
        first, _ = await self.client(app)
        _, denied = await self.client(app, "two")
        self.assertEqual(denied["code"], 1013)
        await first.close()
        _, accepted = await self.client(app, "two")
        self.assertEqual(accepted["type"], "websocket.accept")

    async def test_cross_principal_authorization_and_revocation(self):
        allow = True
        async def authz(peer, action, channel):
            return allow and (channel != "private" or peer == "one")
        app = GatewayApp(authenticate=authenticate, authorize=authz, allowed_origins=("https://client.example",))
        one, _ = await self.client(app)
        two, _ = await self.client(app, "two")
        two.command("subscribe", "private")
        self.assertEqual((await two.packet())["code"], "forbidden")
        one.command("subscribe", "private")
        await one.packet()
        allow = False
        app.gateway.publish("private", b"must-not-leak")
        self.assertEqual((await one.packet())["code"], "forbidden")
        self.assertEqual(app.gateway.channels, ())

    async def test_malformed_and_forged_envelopes_close(self):
        app = self.app()
        cases = [('{"v":1,"v":1,"op":"subscribe","channel":"x"}', 1002),
                 ('{"v":true,"op":"subscribe","channel":"x"}', 1002),
                 ('{"v":1,"op":"publish","channel":"x","data":"!"}', 1003),
                 ('{"v":1,"op":"publish","channel":"x","data":"","peer":"forged"}', 1002)]
        for raw, code in cases:
            client, _ = await self.client(app)
            client.inbox.put_nowait({"type": "websocket.receive", "text": raw})
            self.assertEqual((await client.event())["code"], code)
            await client.close()

    async def test_encoded_packet_limits(self):
        app = self.app(gateway=Gateway(Limits(max_message_bytes=8)), limits=NetworkLimits(max_packet_bytes=4200))
        client, _ = await self.client(app)
        client.inbox.put_nowait({"type": "websocket.receive", "text": "x" * 4201})
        self.assertEqual((await client.event())["code"], 1009)

    async def test_slow_consumer_and_shutdown_release_registrations(self):
        entered, release = asyncio.Event(), asyncio.Event()
        app = self.app(limits=NetworkLimits(timeout_send=0.03))
        client, _ = await self.client(app, slow=(entered, release))
        client.command("subscribe")
        await client.packet()
        app.gateway.publish("updates", b"hello")
        await entered.wait()
        self.assertEqual((await client.event())["code"], 1013)
        await client.close()
        self.assertFalse(app.gateway.connections)
        self.assertEqual(app._slots, 0)

    async def test_lifespan_preserves_a_borrowed_gateway(self):
        gateway = Gateway()
        external = gateway.connect(gateway.open_session("external").id)
        app = self.app(gateway=gateway)
        client, _ = await self.client(app)
        incoming, outgoing = asyncio.Queue(), asyncio.Queue()
        lifetime = asyncio.create_task(app({"type": "lifespan"}, incoming.get, outgoing.put))
        incoming.put_nowait({"type": "lifespan.startup"})
        self.assertEqual((await outgoing.get())["type"], "lifespan.startup.complete")
        incoming.put_nowait({"type": "lifespan.shutdown"})
        self.assertEqual((await client.event())["code"], 1001)
        self.assertEqual((await outgoing.get())["type"], "lifespan.shutdown.complete")
        await lifetime
        self.assertFalse(external.closed)
        gateway.close()
