"""Real application clients, optional invalidation, worker rejoin and rollback."""

import argparse
import asyncio
import json
from pathlib import Path
import secrets
import sys
import tempfile

from serve_runner import IPCServer


async def qualify(manifest, asgi_source):
    sys.path.insert(0, str(asgi_source / "scripts"))
    from prettynb_profile import Site, populate, publication, request, verify
    async def call(site, method, path, **options):
        return await asyncio.to_thread(request, site.address, method, path, **options)
    async def revision_etag(site, authenticated):
        return (await call(site, "GET", "/api/publishing/inventory", headers=authenticated)).json()["pages"][0]["etag"]
    async def messaging(site, predicate):
        async with asyncio.timeout(10):
            while True:
                value = (await call(site, "GET", "/__qualification__/messaging")).json()
                if predicate(value):
                    return value
                await asyncio.sleep(0.02)
    with tempfile.TemporaryDirectory(prefix="gateway-app-", dir="/tmp") as temporary:
        directory = Path(temporary)
        control = directory / "control"
        control.mkdir(mode=0o700)
        credentials = {name: secrets.token_bytes(32) for name in ("writer", "reader")}
        (control / "peers.json").write_text(json.dumps(list(credentials)))
        for name, secret in credentials.items():
            path = control / f"{name}.credential"
            path.write_bytes(secret)
            path.chmod(0o600)
        server = IPCServer(control / "events.sock", credentials,
                           authorize=lambda peer, op, channel: peer in credentials and channel == "public-index")
        writer, reader = Site(manifest, directory / "writer"), Site(manifest, directory / "reader")
        reader._environment = dict(writer._environment)
        for name, site in (("writer", writer), ("reader", reader)):
            site.worker_script = Path(__file__).with_name("prettynb_worker.py").resolve()
            site._environment.update(PROFILE_WORKER=name, PROFILE_CONTROL=str(control))
        try:
            await server.start()
            await asyncio.to_thread(writer.start)
            await asyncio.to_thread(reader.start)
            await messaging(writer, lambda value: value["ready"])
            await messaging(reader, lambda value: value["ready"])
            authenticated = await asyncio.to_thread(populate, writer)
            await messaging(reader, lambda value: value["cached_revision"] == 1)
            assert (await call(reader, "GET", "/api/search?q=Qualified")).json()["total"] == 1
            etag = await revision_etag(writer, authenticated)
            async def publish(index):
                site = writer if index % 2 == 0 else reader
                return await call(site, "PUT", "/api/publishing/publication",
                    headers={**authenticated, "If-Match": etag},
                    value=publication(f"<p>Qualified persistent content winner-{index}</p>"))
            results = await asyncio.gather(*(publish(index) for index in range(8)))
            assert sorted(reply.status for reply in results) == [200] + [412] * 7
            winner = next(index for index, reply in enumerate(results) if reply.status == 200)
            await messaging(reader, lambda value: value["cached_revision"] == 2 and value["invalidations"] >= 1)
            for site in (writer, reader):
                assert f"winner-{winner}".encode() in (await call(site, "GET", "/qualified")).body
                assert (await call(site, "GET", f"/api/search?q=winner-{winner}")).json()["total"] == 1
            previous = await messaging(reader, lambda value: value["ready"])
            reader.process.kill()
            await asyncio.to_thread(reader.process.wait)
            await asyncio.to_thread(reader.stop)
            async with asyncio.timeout(5):
                while "reader" in server._peers:
                    await asyncio.sleep(0.01)
            etag = await revision_etag(writer, authenticated)
            reply = await call(writer, "PUT", "/api/publishing/publication", headers={**authenticated, "If-Match": etag},
                               value=publication("<p>Qualified persistent content missed-event</p>"))
            assert reply.status == 200
            await asyncio.to_thread(reader.start)
            resumed = await messaging(reader, lambda value: value["ready"] and value["cached_revision"] == 3)
            assert resumed["epoch"] != previous["epoch"]
            assert (await call(reader, "GET", "/api/search?q=missed-event")).json()["total"] == 1
            await server.close()
            await messaging(writer, lambda value: not value["ready"])
            etag = await revision_etag(writer, authenticated)
            reply = await call(writer, "PUT", "/api/publishing/publication", headers={**authenticated, "If-Match": etag},
                               value=publication("<p>Qualified persistent content fallback-state</p>"))
            assert reply.status == 200
            assert (await call(reader, "GET", "/api/search?q=fallback-state")).json()["total"] == 1
            await asyncio.to_thread(reader.close)
            await asyncio.to_thread(writer.stop)
            await asyncio.to_thread(writer.start, "rollback")
            await asyncio.to_thread(verify, writer, authenticated)
            assert (await call(writer, "GET", "/api/search?q=fallback-state")).json()["total"] == 1
        finally:
            await asyncio.gather(asyncio.to_thread(reader.close), asyncio.to_thread(writer.close))
            await server.close()
    return {"application_revision": manifest["application_revision"], "application_wheel": manifest["application_wheel"],
            "serving_wheel": manifest["serving_wheel"], "paired_wheels": manifest["extra_wheels"],
            "checks": ["actual_authenticated_application_clients", "two_process_cache_invalidation", "concurrent_conditional_writes",
                       "reader_death_and_explicit_rejoin", "missed_event_application_reconciliation", "broker_outage_read_correctness",
                       "prior_server_and_messaging_rollback"],
            "application_realtime": "HTTP clients and application-owned revision snapshots; no browser WebSocket/SSE feature at selected revision"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--asgi-source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    result = asyncio.run(qualify(json.loads(arguments.manifest.read_text()), arguments.asgi_source.resolve()))
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"checks": len(result["checks"]), "status": "passed"}))
