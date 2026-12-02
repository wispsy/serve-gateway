"""Real authenticated clients over two independently selected ASGI servers."""

import asyncio
import base64
from importlib.metadata import version
import json
import struct

import uvicorn
from websockets.asyncio.client import connect

from serve_asgi import Config, Server
from serve_gateway import GatewayApp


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


async def exercise(backend):
    app = GatewayApp(authenticate=authenticate, authorize=authorize, allowed_origins=("https://client.example",))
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
        async with client("one") as first, client("two") as second:
            assert json.loads(await first.recv())["op"] == "connected"
            assert json.loads(await second.recv())["op"] == "connected"
            await first.send(json.dumps({"v": 1, "op": "subscribe", "channel": "updates"}))
            assert json.loads(await first.recv())["op"] == "subscribed"
            await second.send(json.dumps({"v": 1, "op": "publish", "channel": "updates", "data": base64.b64encode(b"hello\0\xff").decode()}))
            assert json.loads(await second.recv())["op"] == "published"
            message = json.loads(await first.recv())
            assert message["peer"] == "two" and base64.b64decode(message["data"]) == b"hello\0\xff"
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
        return {"json": "pass", "binary": "pass", "authorization": "pass", "disconnect_cleanup": "pass"}
    finally:
        if backend == "serve-asgi":
            server.shutdown()
        else:
            server.should_exit = True
        await asyncio.wait_for(task, 5)


async def main():
    own, reference = await exercise("serve-asgi"), await exercise("uvicorn")
    assert own == reference
    print(json.dumps({"reference": "uvicorn " + version("uvicorn"), "client": "websockets " + version("websockets"), "matching": own}, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
