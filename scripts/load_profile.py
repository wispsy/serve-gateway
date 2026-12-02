"""Bounded mixed fan-out/resume and two-process IPC soak qualification."""

import argparse
import asyncio
from collections import deque
import gc
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import secrets
import subprocess
import sys
import tempfile
import time
import tracemalloc

from serve_gateway import (CapacityError, DistributionLimits, Gateway, IPCBridge, Limits,
                           SessionGateway, SessionPolicy)

BUDGETS = {"p99_seconds": 5.0, "recovery_seconds": 10.0, "shutdown_seconds": 5.0,
           "retained_bytes": 8 * 1024**2, "bytes_per_joined_peer": 1024**2}


def hardware():
    cpu, memory = None, None
    if sys.platform == "darwin":
        try:
            cpu = subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], text=True, timeout=2, stderr=subprocess.DEVNULL).strip()
            memory = int(subprocess.check_output(["/usr/sbin/sysctl", "-n", "hw.memsize"], text=True, timeout=2, stderr=subprocess.DEVNULL))
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    elif sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.split(":", 1)[0].strip() in ("model name", "Hardware"):
                    cpu = line.split(":", 1)[1].strip()
                    break
            memory = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError):
            pass
    return {"cpu_model": cpu, "logical_cpus": os.cpu_count(), "memory_bytes": memory}


class GateFailure(AssertionError):
    """A fixed fixture gate name, safe to retain in failure receipts."""


def require(value, label):
    if not value:
        raise GateFailure(label)


def latency(values):
    values = sorted(values)
    require(bool(values), "no completed operations")
    return {f"p{p}_seconds": values[min(len(values) - 1, math.ceil(len(values) * p / 100) - 1)]
            for p in (50, 95, 99)} | {"samples": len(values), "max_seconds": values[-1]}


def snapshot(gateway=None):
    gc.collect()
    fds = None
    for path in ("/proc/self/fd", "/dev/fd"):
        try:
            fds = len(os.listdir(path))
            break
        except OSError:
            pass
    current, peak = tracemalloc.get_traced_memory()
    result = {"seconds": time.monotonic(), "traced_bytes": current, "traced_peak_bytes": peak,
              "peak_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024),
              "tasks": len(asyncio.all_tasks()), "descriptors": fds}
    if gateway is not None:
        result.update(peers=len(gateway.peers), sessions=len(gateway.sessions), connections=len(gateway.connections),
                      queue_depth=max((link._queue.qsize() for link in gateway.connections.values()), default=0))
    return result


def resource_budgets(peers):
    return {"extra_tasks": peers * 4 + 32, "extra_descriptors": 16,
            "extra_traced_bytes": 32 * 1024**2 + peers * 256 * 1024,
            "extra_peak_rss_bytes": 128 * 1024**2 + peers * 1024**2}


def check_resources(base, sample, peers):
    budgets = resource_budgets(peers)
    require(sample["peak_rss_bytes"] <= base["peak_rss_bytes"] + budgets["extra_peak_rss_bytes"], "RSS growth budget")
    require(sample["tasks"] <= base["tasks"] + budgets["extra_tasks"], "task budget")
    if base["descriptors"] is not None and sample["descriptors"] is not None:
        require(sample["descriptors"] <= base["descriptors"] + budgets["extra_descriptors"], "descriptor budget")
    require(sample["traced_bytes"] <= base["traced_bytes"] + budgets["extra_traced_bytes"], "live memory budget")


async def mixed(args, report):
    base = snapshot()
    gateway = SessionGateway(Limits(max_peers=args.peers, max_sessions=args.peers,
                             max_connections=args.peers, max_subscriptions=args.peers,
                             queue_size=8, max_message_bytes=1024),
                             policy=SessionPolicy(max_replay_messages=16, max_replay_bytes=16384))
    leases = [gateway.create(f"peer-{number}") for number in range(args.peers)]
    for lease in leases:
        gateway.subscribe(lease.connection.id, "large")
    joined = snapshot(gateway)
    report["mixed"] = data = {"baseline": base, "joined": joined, "queue_slots": 8,
                              "replay_messages": 16, "replay_bytes": 16384}
    data["traced_bytes_per_joined_peer"] = max(0, joined["traced_bytes"] - base["traced_bytes"]) / args.peers
    require(data["traced_bytes_per_joined_peer"] <= BUDGETS["bytes_per_joined_peer"], "peer allocation budget")
    try:
        try:
            gateway.create("over-capacity")
        except CapacityError:
            pass
        else:
            raise GateFailure("peer capacity must reject")
        # A disconnected subscriber recovers one missed message from bounded replay.
        old = leases[0]
        gateway.disconnect(old.connection.id)
        gateway.publish("large", b"missed")
        for lease in leases[1:]:
            require((await lease.connection.receive()).payload == b"missed", "warmup payload")
        leases[0] = gateway.resume("peer-0", old.session.id, old.token, 0)
        require([message.payload for message in leases[0].replay] == [b"missed"], "offline replay")
        values, dispatch, recovery = (deque(maxlen=4096) for _ in range(3))
        trends = deque(maxlen=256)
        data["trends"] = []
        count = rejected = reconnects = peak_queue = 0
        start = sampled = time.monotonic()
        while time.monotonic() - start < args.seconds:
            count += 1
            data["last_publish"] = count
            payload = count.to_bytes(8, "big") + b"x" * 1016
            begin = time.monotonic()
            delivery = gateway.publish("large", payload)
            data["last_delivery"] = {"accepted": len(delivery.delivered), "rejected": len(delivery.rejected)}
            dispatch.append(time.monotonic() - begin)
            peak_queue = max(peak_queue, max(link._queue.qsize() for link in gateway.connections.values()))
            require(len(delivery.delivered) == args.peers - (count > 8), "fast subscriber delivery")
            require(len(delivery.rejected) == int(count > 8), "slow subscriber rejection accounting")
            rejected += len(delivery.rejected)
            messages = await asyncio.gather(*(lease.connection.receive() for lease in leases[:-1]))
            require(all(message.payload == payload and message.sequence == count + 1 for message in messages), "fan-out payload/order")
            values.append(time.monotonic() - begin)
            if count % 8 == 0:
                begin = time.monotonic()
                for number in range(max(1, (args.peers - 1) // 4)):
                    old = leases[number]
                    gateway.disconnect(old.connection.id)
                    leases[number] = gateway.resume(f"peer-{number}", old.session.id, old.token, count + 1)
                    require(not leases[number].replay, "current cursor must not replay duplicates")
                    reconnects += 1
                recovery.append(time.monotonic() - begin)
            if time.monotonic() - sampled >= 0.5:
                sample = snapshot(gateway)
                trends.append(sample)
                data.update(publishes=count, reconnects=reconnects, rejected=rejected, trends=list(trends))
                check_resources(base, sample, args.peers)
                require(sample["queue_depth"] <= 8, "queue capacity")
                require(all(len(state.replay) <= 16 and state.replay_bytes <= 16384 for state in gateway._states.values()), "replay capacity")
                sampled = time.monotonic()
        require(count > 8 and rejected > 0 and reconnects > 0, "mixed workload progress")
        elapsed = time.monotonic() - start
        data.update(publishes=count, fast_deliveries=count * (args.peers - 1), rejected=rejected,
                    reconnects=reconnects, peak_queue=peak_queue, elapsed_seconds=elapsed,
                    publishes_per_second=count / elapsed, fanout_latency=latency(values),
                    dispatch_latency=latency(dispatch), resume_latency=latency(recovery), trends=list(trends))
        require(data["fanout_latency"]["p99_seconds"] <= BUDGETS["p99_seconds"], "fan-out latency budget")
        require(data["resume_latency"]["p99_seconds"] <= BUDGETS["recovery_seconds"], "session resume budget")
    finally:
        begin = time.monotonic()
        gateway.close()
        leases.clear()
        data["shutdown_seconds"] = time.monotonic() - begin
        data["stopped"] = snapshot(gateway)
        require(data["shutdown_seconds"] <= BUDGETS["shutdown_seconds"], "gateway shutdown budget")
        require(data["stopped"]["connections"] == data["stopped"]["sessions"] == data["stopped"]["peers"] == 0, "registry cleanup")
        require(data["stopped"]["traced_bytes"] <= base["traced_bytes"] + BUDGETS["retained_bytes"], "retained allocation budget")


async def allow(worker, peer, channel):
    return worker in ("publisher", "worker-0", "worker-1") and peer is None and channel == "load"


async def worker(args):
    from serve_runner import IPCClient
    tracemalloc.start()
    directory = args.worker
    bus = await IPCClient.connect(directory / "events.sock", args.identity, (directory / (args.identity + ".key")).read_bytes())
    gateway = Gateway(Limits(max_peers=args.peers, max_sessions=args.peers, max_connections=args.peers,
                            max_subscriptions=args.peers, queue_size=8, max_message_bytes=1024))
    links = []
    for number in range(args.peers):
        session = gateway.open_session(f"peer-{number}")
        link = gateway.connect(session.id)
        gateway.subscribe(link.id, "load")
        links.append(link)
    bridge = IPCBridge(gateway, bus, ["load"], authorize=allow, limits=DistributionLimits(max_seen=128, max_streams=4))
    values, last = deque(maxlen=4096), [0] * args.peers
    async def collect(number, link):
        while True:
            message = await link.receive()
            sequence = int.from_bytes(message.payload[:8], "big")
            require(sequence > last[number] and message.payload[16:] == b"x" * 1008, "IPC payload/order")
            values.append((time.perf_counter_ns() - int.from_bytes(message.payload[8:16], "big")) / 1e9)
            last[number] = sequence
    tasks = []
    reader = asyncio.StreamReader()
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    try:
        await bridge.start()
        bridge.mark_reconciled()
        tasks = [asyncio.create_task(collect(number, link)) for number, link in enumerate(links)]
        print(json.dumps({"ready": True, "sample": snapshot(gateway)}), flush=True)
        while line := await reader.readline():
            command = json.loads(line)
            if command == "stop":
                break
            async with asyncio.timeout(5):
                while min(last) < command["sequence"]:
                    require(all(not task.done() for task in tasks) and bridge.ready, "IPC consumer health")
                    await asyncio.sleep(0.001)
            require(len(bridge._seen) <= 128 and len(bridge._streams) <= 4, "IPC deduplication capacity")
            print(json.dumps({"sequence": min(last), "latency": latency(values), "received": bridge.received,
                              "sample": snapshot(gateway)}), flush=True)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await bridge.close()
        await bus.close()
        gateway.close()
        transport.close()
    print(json.dumps({"stopped": snapshot(gateway)}), flush=True)


async def cross_worker(args, report):
    from serve_runner import IPCClient, IPCLimits, IPCServer
    with tempfile.TemporaryDirectory(prefix="gateway-load-", dir="/tmp") as temporary:
        directory = Path(temporary)
        credentials = {name: secrets.token_bytes(32) for name in ("publisher", "worker-0", "worker-1")}
        for name, credential in credentials.items():
            path = directory / (name + ".key")
            path.write_bytes(credential)
            path.chmod(0o600)
        server = IPCServer(directory / "events.sock", credentials, limits=IPCLimits(max_queue=8),
                           authorize=lambda peer, operation, channel: channel == "load")
        gateway = Gateway(Limits(max_message_bytes=1024))
        children, bus, bridge = [], None, None
        report["ipc"] = data = {"workers": 2, "peers_per_worker": args.peers, "trends": []}
        async def read(process):
            line = await asyncio.wait_for(process.stdout.readline(), 10)
            require(bool(line), "IPC worker exited")
            return json.loads(line)
        async def query(process, command):
            process.stdin.write(json.dumps(command).encode() + b"\n")
            await process.stdin.drain()
            return await read(process)
        async def launch(number):
            process = await asyncio.create_subprocess_exec(sys.executable, "-I", str(Path(__file__).resolve()),
                            "--worker", str(directory), "--identity", f"worker-{number}", "--peers", str(args.peers),
                            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
            children.append(process)
            ready = await read(process)
            require(ready["ready"], "IPC worker readiness")
            return process, ready["sample"]
        try:
            await server.start()
            bus = await IPCClient.connect(directory / "events.sock", "publisher", credentials["publisher"])
            bridge = IPCBridge(gateway, bus, ["load"], authorize=allow)
            await bridge.start()
            bridge.mark_reconciled()
            active = [await launch(number) for number in range(2)]
            base = snapshot()
            start = sampled = time.monotonic()
            sequence, rejoined = 0, False
            trends, values = deque(maxlen=256), deque(maxlen=4096)
            while time.monotonic() - start < args.seconds or not rejoined:
                sequence += 1
                data["last_sequence"] = sequence
                begin = time.perf_counter_ns()
                payload = sequence.to_bytes(8, "big") + begin.to_bytes(8, "big") + b"x" * 1008
                delivery = await bridge.publish("load", payload)
                data["last_delivery"] = {"accepted": delivery.accepted, "rejected": delivery.rejected}
                require(delivery.accepted == 3 and delivery.rejected == 0, "IPC acceptance accounting")
                replies = await asyncio.gather(*(query(child, {"sequence": sequence}) for child, _ in active))
                data["last_workers"] = replies
                values.append((time.perf_counter_ns() - begin) / 1e9)
                for reply, (_, baseline) in zip(replies, active):
                    require(reply["sequence"] == sequence, "all remote peers observed current sequence")
                    check_resources(baseline, reply["sample"], args.peers)
                    require(reply["sample"]["queue_depth"] <= 8, "IPC receive queues")
                if not rejoined and time.monotonic() - start >= args.seconds / 2:
                    recovery = time.monotonic()
                    dead = active[1][0]
                    dead.kill()
                    await dead.wait()
                    async with asyncio.timeout(5):
                        while "worker-1" in server._peers:
                            await asyncio.sleep(0.001)
                    active[1] = await launch(1)
                    data["rejoin_seconds"] = time.monotonic() - recovery
                    require(data["rejoin_seconds"] <= BUDGETS["recovery_seconds"], "worker rejoin budget")
                    rejoined = True
                if time.monotonic() - sampled >= 0.5:
                    own = snapshot()
                    trends.append({"owner": own, "workers": [reply["sample"] for reply in replies]})
                    data["trends"] = list(trends)
                    check_resources(base, own, args.peers)
                    sampled = time.monotonic()
                await asyncio.sleep(0.002)
            data.update(publishes=sequence, remote_deliveries=sequence * args.peers * 2,
                        elapsed_seconds=time.monotonic() - start, fanout_latency=latency(values),
                        worker_latency=[reply["latency"] for reply in replies], trends=list(trends))
            require(data["fanout_latency"]["p99_seconds"] <= BUDGETS["p99_seconds"], "IPC fan-out latency budget")
            begin = time.monotonic()
            data["stopped"] = await asyncio.gather(*(query(child, "stop") for child, _ in active))
            require(all(item["stopped"]["connections"] == item["stopped"]["sessions"] == item["stopped"]["peers"] == 0
                        for item in data["stopped"]), "remote registry cleanup")
            for child, _ in active:
                require(await asyncio.wait_for(child.wait(), 5) == 0, "IPC worker shutdown")
            data["worker_shutdown_seconds"] = time.monotonic() - begin
            require(data["worker_shutdown_seconds"] <= BUDGETS["shutdown_seconds"], "IPC shutdown budget")
        finally:
            for child in children:
                if child.returncode is None:
                    child.kill()
                await child.wait()
            if bridge is not None:
                await bridge.close()
            if bus is not None:
                await bus.close()
            await server.close()
            gateway.close()


async def exercise(args, report):
    tracemalloc.start()
    await mixed(args, report)
    await cross_worker(args, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=2, help="seconds for each mixed/IPC lane (0.5-600)")
    parser.add_argument("--peers", type=int, default=32, help="peers per gateway (4-256)")
    parser.add_argument("--output", type=Path, default=Path("reports/load.json"))
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--identity", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not math.isfinite(args.seconds) or not 0.5 <= args.seconds <= 600 or not 4 <= args.peers <= 256:
        parser.error("seconds must be 0.5-600 and peers 4-256")
    if args.worker is not None:
        asyncio.run(worker(args))
        return
    report = {"schema": 1, "passed": False, "platform": platform.platform(), "machine": platform.machine(),
              "hardware": hardware(),
              "resource_budgets": resource_budgets(args.peers),
              "cpus": os.cpu_count(), "python": platform.python_version(), "seconds_per_lane": args.seconds,
              "peers": args.peers, "budgets": BUDGETS,
              "source": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "source_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"])),
              "profile_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    try:
        asyncio.run(exercise(args, report))
        report["passed"] = True
    except BaseException as exc:
        report["failure"] = type(exc).__name__
        if isinstance(exc, GateFailure):
            report["gate"] = str(exc)
        raise
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"passed": True, "output": str(args.output), "mixed": report["mixed"]["publishes"], "ipc": report["ipc"]["publishes"]}))


if __name__ == "__main__":
    main()
