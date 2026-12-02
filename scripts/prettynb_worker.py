"""Qualification-only worker: application-owned cache hints over optional IPC."""

import argparse
import asyncio
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import time

from serve_asgi import Config, Listener, Server
from serve_gateway import DistributionError, IPCBridge, Invalidation, Limits, SessionGateway, VersionedInvalidator
from serve_runner import IPCClient


async def run(arguments):
    assert all(importlib.util.find_spec(name) is None for name in ("uvicorn", "gunicorn", "fastapi", "starlette"))
    sys.path.insert(0, str(arguments.web))
    from main import api
    from tortoise import connections
    from serve_gateway import __file__ as gateway_file
    assert "site-packages" in gateway_file
    name = os.environ["PROFILE_WORKER"]
    control = Path(os.environ["PROFILE_CONTROL"])
    allowed_peers = frozenset(json.loads((control / "peers.json").read_text()))
    status = {"cached_revision": 0, "invalidations": 0, "missed_announcements": 0}
    known = {}
    bridge = bus = gateway = None
    stopped = asyncio.Event()

    async def current():
        rows = await connections.get("default").execute_query_dict(
            "SELECT id,current_revision FROM prettynb_notes WHERE canonical_route='/qualified'")
        return rows[0] if rows else None

    async def cached(key):
        return known.get(key)

    async def invalidate(key, version):
        async with api.state.storage_lock:
            value = await current()
            if value is None or value["id"] != key or value["current_revision"] < version:
                raise ValueError("invalidation does not match committed application state")
            api.state.public_index.signature = None
            known.clear()
            known[key] = value["current_revision"]
            status["cached_revision"] = value["current_revision"]
            status["invalidations"] += 1

    async def authorize(worker, peer, channel):
        return worker in allowed_peers and peer is None and channel == "public-index"

    async def application(scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/__qualification__/messaging":
            value = {**status, "ready": bridge.ready if bridge else False,
                     "received": bridge.received if bridge else 0, "duplicates": bridge.duplicates if bridge else 0,
                     "epoch": bridge.epoch if bridge else None}
            await send({"type": "http.response.start", "status": 200})
            await send({"type": "http.response.body", "body": json.dumps(value).encode()})
            return
        response_status = None
        async def identify(event):
            nonlocal response_status
            if event["type"] == "http.response.start":
                response_status = event["status"]
                event = {**event, "headers": [*event.get("headers", ()), (b"x-test-worker", str(os.getpid()).encode())]}
            await send(event)
        await api(scope, receive, identify)
        if scope["type"] != "http" or scope["method"] not in ("PUT", "POST", "DELETE") or not response_status or response_status >= 300:
            return
        if not scope["path"].startswith(("/api/publishing/publication", "/api/publishment")):
            return
        value = await current()
        if value is not None:
            if bridge is None or not bridge.ready:
                status["missed_announcements"] += 1
            else:
                with contextlib.suppress(DistributionError):
                    await bridge.publish("public-index", Invalidation(value["id"], value["current_revision"]).encode())

    listener = Listener(path=arguments.unix) if arguments.unix else Listener(fd=arguments.fd)
    server = Server(application, Config(lifespan="on", max_body_bytes=16 * 1024 * 1024, timeout_shutdown=2), listener=listener)
    task = asyncio.create_task(server.serve())
    ready = asyncio.create_task(server.started.wait())
    heartbeat = None
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stopped.set)
    try:
        done, _ = await asyncio.wait((task, ready), return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            await task
            raise RuntimeError("application failed before startup")
        bus = await IPCClient.connect(control / "events.sock", name, (control / f"{name}.credential").read_bytes())
        gateway = SessionGateway(Limits(max_message_bytes=1024))
        bridge = IPCBridge(gateway, bus, ["public-index"], authorize=authorize,
                           on_message=VersionedInvalidator("public-index", get_version=cached, invalidate=invalidate))
        await bridge.start()
        value = await current()
        if value is not None:
            known[value["id"]] = value["current_revision"]
            status["cached_revision"] = value["current_revision"]
            api.state.public_index.signature = None
        bridge.mark_reconciled()
        async def beat():
            path = os.environ.get("SERVE_HEARTBEAT")
            if path:
                path = Path(path)
                while True:
                    temporary = path.with_suffix(".tmp")
                    temporary.write_text(json.dumps({"timestamp": time.monotonic(), "ready": server.status.ready and bridge.ready}))
                    temporary.replace(path)
                    await asyncio.sleep(0.02)
        heartbeat = asyncio.create_task(beat())
        stop = asyncio.create_task(stopped.wait())
        try:
            done, _ = await asyncio.wait((task, stop), return_when=asyncio.FIRST_COMPLETED)
            if task in done:
                await task
        finally:
            stop.cancel()
            await asyncio.gather(stop, return_exceptions=True)
    finally:
        ready.cancel()
        if heartbeat is not None:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)
        if bridge is not None:
            await bridge.close()
        if bus is not None:
            await bus.close()
        if gateway is not None:
            gateway.close()
        server.shutdown()
        await asyncio.gather(task, ready, return_exceptions=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", action="store_true", required=True)
    parser.add_argument("--web", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fd", type=int)
    group.add_argument("--unix", type=Path)
    asyncio.run(run(parser.parse_args()))
