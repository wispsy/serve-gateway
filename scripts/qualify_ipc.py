"""Real runner IPC, worker death/rejoin, invalidation and saturation qualification."""

import asyncio
import json
import os
from pathlib import Path
import secrets
import signal
import sys
import tempfile

from serve_gateway import Gateway, IPCBridge, Invalidation, Limits, Message, SessionGateway, VersionedInvalidator
from serve_runner import IPCClient, IPCError, IPCLimits, IPCServer


async def allow(worker, peer, channel):
    return worker in ("publisher", "worker") and peer in (None, "browser") and channel == "updates"


def save(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


async def wait(predicate):
    async with asyncio.timeout(10):
        while not predicate():
            await asyncio.sleep(0.01)


async def worker(directory):
    # This fixture's state file belongs to the application, outside gateway/IPC.
    versions = json.loads((directory / "state.json").read_text())
    async def get_version(key):
        return versions.get(key)
    async def invalidate(key, version):
        versions[key] = version
    bus = await IPCClient.connect(directory / "events.sock", "worker", (directory / "worker.secret").read_bytes())
    gateway = SessionGateway(Limits(max_message_bytes=32768))
    lease = gateway.create("browser")
    gateway.subscribe(lease.connection.id, "updates")
    bridge = IPCBridge(gateway, bus, ["updates"], authorize=allow,
                       on_message=VersionedInvalidator("updates", get_version=get_version, invalidate=invalidate))
    stopped = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopped.set)
    seen = []
    async def collect():
        while True:
            message = await lease.connection.receive()
            seen.append(message.id)
    collector = None
    try:
        await bridge.start()
        bridge.mark_reconciled()
        collector = asyncio.create_task(collect())
        while not stopped.is_set():
            save(directory / "worker.json", {"ready": bridge.ready, "versions": versions, "ids": seen,
                                              "received": bridge.received, "duplicates": bridge.duplicates})
            await asyncio.sleep(0.01)
    finally:
        if collector is not None:
            collector.cancel()
            await asyncio.gather(collector, return_exceptions=True)
        await bridge.close()
        await bus.close()
        gateway.close()


async def exercise():
    with tempfile.TemporaryDirectory(prefix="gateway-ipc-", dir="/tmp") as temporary:
        directory = Path(temporary)
        credentials = {name: secrets.token_bytes(32) for name in ("publisher", "worker", "slow")}
        credential_path = directory / "worker.secret"
        credential_path.write_bytes(credentials["worker"])
        credential_path.chmod(0o600)
        save(directory / "state.json", {"note": 0})
        server = IPCServer(directory / "events.sock", credentials,
                           authorize=lambda peer, op, channel: channel == "updates" and peer != "slow" or channel == "saturation" and peer in ("publisher", "slow"))
        child = bus = bridge = slow = None
        gateway = Gateway(Limits(max_message_bytes=32768))
        async def start_worker():
            status = directory / "worker.json"
            status.unlink(missing_ok=True)
            process = await asyncio.create_subprocess_exec(sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(directory))
            try:
                await wait(lambda: status.exists() and json.loads(status.read_text())["ready"])
            except BaseException:
                process.kill()
                await process.wait()
                raise
            return process
        def snapshot():
            return json.loads((directory / "worker.json").read_text())
        try:
            await server.start()
            with_unauthorized = False
            try:
                await IPCClient.connect(server.path, "worker", b"wrong" * 8)
            except IPCError:
                with_unauthorized = True
            assert with_unauthorized
            bus = await IPCClient.connect(server.path, "publisher", credentials["publisher"])
            forbidden = False
            try:
                await bus.subscribe("private")
            except IPCError:
                forbidden = True
            assert forbidden
            bridge = IPCBridge(gateway, bus, ["updates"], authorize=allow)
            await bridge.start()
            bridge.mark_reconciled()
            child = await start_worker()
            payload = Invalidation("note", 1).encode()
            save(directory / "state.json", {"note": 1})
            report = await bridge.publish("updates", payload)
            assert report.accepted == 2 and report.rejected == 0
            # Replay the original application ID through a new broker envelope.
            await bus.publish("updates", bridge._encode(Message("updates", payload, None, report.message_id), 1))
            await wait(lambda: snapshot()["versions"]["note"] == 1 and snapshot()["duplicates"] == 1 and len(snapshot()["ids"]) == 1)
            child.kill()
            await child.wait()
            child = None
            await wait(lambda: "worker" not in server._peers)
            save(directory / "state.json", {"note": 2})
            assert (await bridge.publish("updates", Invalidation("note", 2).encode())).accepted == 1
            child = await start_worker()
            assert snapshot()["versions"]["note"] == 2 and snapshot()["ids"] == []
            save(directory / "state.json", {"note": 3})
            third = await bridge.publish("updates", Invalidation("note", 3).encode())
            await wait(lambda: snapshot()["versions"]["note"] == 3 and snapshot()["ids"] == [third.message_id])
            slow = await IPCClient.connect(server.path, "slow", credentials["slow"], limits=IPCLimits(max_queue=1))
            await slow.subscribe("saturation")
            await bus.publish("saturation", b"one")
            await bus.publish("saturation", b"two")
            await asyncio.wait_for(slow._closed.wait(), 2)
            saturated = False
            try:
                await slow.receive()
            except IPCError:
                saturated = True
            assert saturated
            print(json.dumps({"multi_process": "passed", "duplicates": "suppressed", "worker_death_rejoin": "passed",
                              "application_version_reconciliation": "passed", "unauthorized": "rejected", "saturation": "explicit_failure"}))
        finally:
            if child is not None and child.returncode is None:
                child.send_signal(signal.SIGTERM)
                try:
                    await asyncio.wait_for(child.wait(), 3)
                except TimeoutError:
                    child.kill()
                    await child.wait()
            if bridge is not None:
                await bridge.close()
            for client in (slow, bus):
                if client is not None:
                    await client.close()
            gateway.close()
            await server.close()


if __name__ == "__main__":
    asyncio.run(worker(Path(sys.argv[2])) if len(sys.argv) == 3 and sys.argv[1] == "--worker" else exercise())
