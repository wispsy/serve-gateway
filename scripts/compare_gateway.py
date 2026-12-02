"""Real authenticated clients over two independently selected ASGI servers."""

import asyncio
import base64
from importlib.metadata import version
import json
import struct

import uvicorn
from websockets.exceptions import InvalidStatus
from websockets.asyncio.client import connect

from serve_asgi import Config, Server
from serve_gateway import GatewayApp, PrincipalLimits, QuotaPolicy, load_config


async def authenticate(scope):
    token = dict(scope["headers"]).get(b"authorization")
    return {b"Bearer fixture-one": "one", b"Bearer fixture-two": "two"}.get(token)


async def authorize(peer, action, channel):
    return channel != "private" or peer == "one"


def binary(value, payload=b""):
    raw = json.dumps(value).encode()
    return b"SGW1" + struct.pack("!H", len(raw)) + raw + payload


def unpack(raw):
    size = struct.unpack("!H", raw[4:6])[0]
    return json.loads(raw[6:6 + size]), raw[6 + size:]


async def exercise(backend, *, resumable=False):
    profile = load_config(overrides={"gateway": {"queue_size": 16}, **({"sessions": {}} if resumable else {})})
    events = []
    app = GatewayApp(gateway=profile.create_gateway(observer=events.append),
                     authenticate=authenticate, authorize=authorize, allowed_origins=("https://client.example",),
                     principal_policy=QuotaPolicy(PrincipalLimits(command_burst=256, commands_per_second=64)),
                     limits=profile.network, observer=events.append)
    assert app.status.live and app.status.ready
    if backend == "serve-asgi":
        server = Server(app, Config(port=0, lifespan="on"))
        task = asyncio.create_task(server.serve())
        await asyncio.wait_for(server.started.wait(), 5)
        address = server.address[:2]
    else:
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, lifespan="on", ws="websockets-sansio", log_level="critical"))
        task = asyncio.create_task(server.serve())
        async with asyncio.timeout(5):
            while not server.started:
                await asyncio.sleep(0.01)
        address = server.servers[0].sockets[0].getsockname()[:2]
    uri = f"ws://{address[0]}:{address[1]}/"
    def client(peer, mode="serve-gateway.v1"):
        return connect(uri, subprotocols=[mode], origin="https://client.example", additional_headers={"authorization": "Bearer fixture-" + peer}, compression=None)
    try:
        if resumable:
            async with client("one") as first:
                assert json.loads(await first.recv())["op"] == "session_required"
                await first.send(json.dumps({"v": 1, "op": "open"}))
                lease = json.loads(await first.recv())
                await first.send(json.dumps({"v": 1, "op": "subscribe", "channel": "updates"}))
                assert json.loads(await first.recv())["op"] == "subscribed"
                app.gateway.publish("updates", b"one")
                first_message = json.loads(await first.recv())
                assert first_message["sequence"] == 1
            async with asyncio.timeout(5):
                while app.gateway.connections:
                    await asyncio.sleep(0.01)
            app.gateway.publish("updates", b"two")
            async with client("one", "serve-gateway.v1.binary") as resumed:
                assert unpack(await resumed.recv())[0]["op"] == "session_required"
                await resumed.send(binary({"v": 1, "op": "resume", "session": lease["session"], "token": lease["token"], "last_seen": 0}))
                rotated = unpack(await resumed.recv())[0]
                assert rotated["op"] == "resumed" and rotated["token"] != lease["token"]
                messages = [unpack(await resumed.recv()), unpack(await resumed.recv())]
                assert [m[0]["sequence"] for m in messages] == [1, 2]
                assert messages[0][0]["id"] == first_message["id"]
                assert [m[1] for m in messages] == [b"one", b"two"]
                app.gateway.publish("updates", b"three")
                live, payload = unpack(await resumed.recv())
                assert live["sequence"] == 3 and payload == b"three"
            async with client("one") as stale:
                await stale.recv()
                await stale.send(json.dumps({"v": 1, "op": "resume", "session": lease["session"], "token": lease["token"], "last_seen": 3}))
                assert json.loads(await stale.recv())["code"] == "resume_denied"
                await stale.wait_closed()
                assert stale.close_code == 1008
            return {"offline_replay": "pass", "credential_rotation": "pass", "json_to_binary_resume": "pass", "live_order": "pass"}
        async with client("one") as first, client("two") as second:
            assert json.loads(await first.recv())["op"] == "connected"
            assert json.loads(await second.recv())["op"] == "connected"
            await first.send(json.dumps({"v": 1, "op": "subscribe", "channel": "updates"}))
            assert json.loads(await first.recv())["op"] == "subscribed"
            await second.send(json.dumps({"v": 1, "op": "publish", "channel": "updates", "data": base64.b64encode(b"hello\0\xff").decode()}))
            assert json.loads(await second.recv())["op"] == "published"
            message = json.loads(await first.recv())
            assert message["peer"] == "two" and base64.b64decode(message["data"]) == b"hello\0\xff"
            extra = []
            try:
                for _ in range(3):
                    connection = await client("one").__aenter__()
                    extra.append(connection)
                    assert json.loads(await connection.recv())["op"] == "connected"
                refused = False
                try:
                    async with client("one"):
                        pass
                except InvalidStatus as error:
                    refused = error.response.status_code == 403
                assert refused
            finally:
                await asyncio.gather(*(connection.close() for connection in extra))
            async with asyncio.timeout(5):
                while app.gateway.usage("one").connections != 1:
                    await asyncio.sleep(0.01)
            await second.send(json.dumps({"v": 1, "op": "subscribe", "channel": "private"}))
            assert json.loads(await second.recv())["code"] == "forbidden"
        async with client("one", "serve-gateway.v1.binary") as first, client("two", "serve-gateway.v1.binary") as second:
            assert unpack(await first.recv())[0]["op"] == "connected"
            await second.recv()
            await first.send(binary({"v": 1, "op": "subscribe", "channel": "updates"}))
            assert unpack(await first.recv())[0]["op"] == "subscribed"
            await second.send(binary({"v": 1, "op": "publish", "channel": "updates"}, b"\0\xffbinary"))
            await second.recv()
            message, payload = unpack(await first.recv())
            assert message["peer"] == "two" and payload == b"\0\xffbinary"
        async with asyncio.timeout(5):
            while app.gateway.connections:
                await asyncio.sleep(0.01)
        return {"json": "pass", "binary": "pass", "authorization": "pass", "principal_admission": "pass", "disconnect_cleanup": "pass"}
    finally:
        if backend == "serve-asgi":
            server.shutdown()
        else:
            server.should_exit = True
        await asyncio.wait_for(task, 5)
        app.gateway.close()
        assert not app.status.live and not app.status.ready
        assert events and all(not hasattr(event, "payload") for event in events)


async def main(*, require_installed=False):
    import serve_gateway
    if require_installed:
        assert "site-packages" in serve_gateway.__file__, "qualify the installed package with --no-editable"
    own, reference = await exercise("serve-asgi"), await exercise("uvicorn")
    assert own == reference
    sessions, reference_sessions = await exercise("serve-asgi", resumable=True), await exercise("uvicorn", resumable=True)
    assert sessions == reference_sessions
    print(json.dumps({"reference": "uvicorn " + version("uvicorn"), "client": "websockets " + version("websockets"),
                      "matching": own, "matching_sessions": sessions}, indent=2))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-installed", action="store_true")
    asyncio.run(main(require_installed=parser.parse_args().require_installed))
