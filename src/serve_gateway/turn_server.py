"""Owned prebound UDP relay ports and a separately runnable TURN profile."""

import argparse
import asyncio
from dataclasses import asdict, dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import time

from .relay_credentials import SharedSecretCredentials, _secret
from .runtime_files import remove_receipts, write_receipt
from .stun_server import StunServer
from .turn import PeerPolicy, RelayLimits, RelaySlot, TurnService
from .turn_stream import TurnStreamServer, tls_context


@dataclass(frozen=True, slots=True)
class RelayAddress:
    host: str
    advertised: str | None = None

    def __post_init__(self):
        try:
            if not isinstance(self.host, str) or "%" in self.host or self.advertised is not None and (not isinstance(self.advertised, str) or "%" in self.advertised):
                raise ValueError
            host = ipaddress.ip_address(self.host)
            advertised = ipaddress.ip_address(self.host if self.advertised is None else self.advertised)
            if host.version != advertised.version or advertised.is_unspecified or advertised.is_multicast:
                raise ValueError
        except ValueError:
            raise ValueError("numeric bind and usable advertised relay address of the same family required") from None
        object.__setattr__(self, "host", str(host))
        object.__setattr__(self, "advertised", str(advertised))


@dataclass(slots=True)
class _Endpoint:
    slot: RelaySlot = field(repr=False)
    sock: object = field(repr=False)
    transport: object = field(default=None, repr=False)
    closed: asyncio.Event = field(default_factory=asyncio.Event, repr=False)
    in_use: bool = False
    available_at: float = 0


class _PeerProtocol(asyncio.DatagramProtocol):
    def __init__(self, pool, endpoint):
        self.pool, self.endpoint = pool, endpoint

    def connection_made(self, transport):
        self.endpoint.transport = transport

    def datagram_received(self, packet, address):
        if self.pool._closing or not self.endpoint.in_use:
            return
        try:
            self.pool.receive(self.endpoint.slot, packet, address)
        except Exception:
            self.pool.fatal()

    def error_received(self, error):
        self.pool.transport_errors += 1

    def connection_lost(self, error):
        self.endpoint.closed.set()


class RelayPool:
    """Finite per-family port pool; unused/quarantined endpoints drop peer data."""

    def __init__(self, addresses, limits, *, receive, fatal, max_output_bytes=65536,
                 timeout_close=2, clock=time.monotonic):
        if not isinstance(addresses, tuple) or not 1 <= len(addresses) <= 2 or any(not isinstance(item, RelayAddress) for item in addresses):
            raise ValueError("one explicit relay address per selected family required")
        families = {ipaddress.ip_address(item.host).version for item in addresses}
        if len(families) != len(addresses) or not isinstance(limits, RelayLimits) or not callable(receive) or not callable(fatal) or not callable(clock):
            raise ValueError("typed pool limits and lifecycle callbacks required")
        if type(max_output_bytes) is not int or not 128 <= max_output_bytes <= 1048576 or type(timeout_close) not in (int, float) or not 0 < timeout_close <= 86400:
            raise ValueError("finite pool output and close budgets required")
        self.addresses, self.families, self.limits = addresses, frozenset(families), limits
        self.receive, self.fatal, self.clock = receive, fatal, clock
        self.max_output_bytes, self.timeout_close = max_output_bytes, timeout_close
        self._endpoints, self._creations = {}, []
        self._used = self._closing = False
        self._cleanup = None
        self.transport_errors = self.output_dropped = 0

    @property
    def ready(self):
        return not self._closing and len(self._endpoints) == len(self.families) * self.limits.max_allocations and all(
            entry.transport is not None and not entry.transport.is_closing() for entry in self._endpoints.values())

    async def start(self):
        if self._used or self._closing:
            raise RuntimeError("relay_pool_single_use")
        self._used = True
        randomizer = secrets.SystemRandom()
        try:
            for address in self.addresses:
                family = ipaddress.ip_address(address.host).version
                candidates = randomizer.sample(range(self.limits.port_min, self.limits.port_max + 1),
                    min(self.limits.port_max - self.limits.port_min + 1, self.limits.max_allocations * 8))
                bound = 0
                for port in candidates:
                    if self._closing:
                        raise RuntimeError("relay_pool_stopping")
                    sock = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
                    try:
                        if family == 6:
                            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        sock.bind((address.host, port))
                        sock.setblocking(False)
                    except OSError:
                        sock.close()
                        continue
                    identifier = len(self._endpoints)
                    slot = RelaySlot(identifier, family, (address.advertised, sock.getsockname()[1]))
                    endpoint = self._endpoints[identifier] = _Endpoint(slot, sock)
                    creation = asyncio.create_task(asyncio.get_running_loop().create_datagram_endpoint(
                        lambda endpoint=endpoint: _PeerProtocol(self, endpoint), sock=sock))
                    self._creations.append(creation)
                    await asyncio.shield(creation)
                    bound += 1
                    if bound == self.limits.max_allocations:
                        break
                if bound != self.limits.max_allocations:
                    raise OSError("relay_port_pool_unavailable")
            if self._closing:
                raise RuntimeError("relay_pool_stopping")
            return self
        except BaseException:
            await self.close()
            raise

    def acquire(self, family, *, even=False):
        now = self.clock()
        candidates = [entry for entry in self._endpoints.values() if not entry.in_use and entry.available_at <= now and
            entry.slot.family == family and (not even or entry.slot.address[1] % 2 == 0)]
        if self._closing or not candidates:
            return None
        selected = secrets.choice(candidates)
        selected.in_use = True
        return selected.slot

    def release(self, slot):
        endpoint = self._endpoints[slot.identifier]
        endpoint.in_use = False
        endpoint.available_at = self.clock() + self.limits.timeout_reuse

    def sendto(self, slot, packet, address):
        endpoint = self._endpoints.get(slot.identifier)
        if self._closing or endpoint is None or not endpoint.in_use or endpoint.transport is None or endpoint.transport.is_closing():
            return False
        if endpoint.transport.get_write_buffer_size() + len(packet) > self.max_output_bytes:
            self.output_dropped += 1
            return False
        try:
            endpoint.transport.sendto(packet, address)
            return True
        except (OSError, ValueError):
            self.transport_errors += 1
            return False

    async def _close(self):
        try:
            if self._creations:
                await asyncio.gather(*self._creations, return_exceptions=True)
            endpoints = tuple(self._endpoints.values())
            for endpoint in endpoints:
                if endpoint.transport is not None:
                    endpoint.transport.close()
                else:
                    endpoint.closed.set()
            async def wait():
                await asyncio.gather(*(endpoint.closed.wait() for endpoint in endpoints))
            try:
                await asyncio.wait_for(wait(), self.timeout_close)
            except TimeoutError:
                for endpoint in endpoints:
                    if endpoint.transport is not None:
                        endpoint.transport.abort()
                await asyncio.wait_for(wait(), self.timeout_close)
        finally:
            for endpoint in self._endpoints.values():
                endpoint.sock.close()

    async def close(self):
        self._closing = True
        if self._cleanup is None:
            self._cleanup = asyncio.create_task(self._close())
        try:
            await asyncio.shield(self._cleanup)
        except asyncio.CancelledError:
            await self._cleanup
            raise


class TurnServer:
    """Own a control socket, finite UDP relay pool and idle-state maintenance."""

    def __init__(self, credentials, *, host="127.0.0.1", port=3478, sock=None,
                 addresses=(RelayAddress("127.0.0.1"),), limits=None, relay_limits=None,
                 peer_policy=None, clock=time.monotonic, wall_clock=time.time,
                 tcp_port=None, tls_port=None, ssl_context=None, stream_limits=None):
        selected = RelayLimits() if relay_limits is None else relay_limits
        self.pool = RelayPool(addresses, selected, receive=self._receive, fatal=self._fail, clock=clock)
        self.service = TurnService(credentials, self.pool, send=self._send, limits=limits,
            relay_limits=selected, peer_policy=peer_policy, clock=clock, wall_clock=wall_clock)
        self.pool.max_output_bytes = self.service.limits.max_output_bytes
        self.pool.timeout_close = self.service.limits.timeout_close
        self.control = StunServer(self.service, host=host, port=port, sock=sock)
        if tls_port is not None and ssl_context is None or tls_port is None and ssl_context is not None:
            raise ValueError("TLS port and server certificate context must be selected together")
        self.streams = tuple(TurnStreamServer(self.service, host=host, port=value,
            ssl_context=ssl_context if secure else None, limits=stream_limits)
            for secure, value in ((False, tcp_port), (True, tls_port)) if value is not None)
        self._used = self._closing = self._failed = False
        self._maintenance = self._cleanup = None

    @property
    def ready(self):
        return not self._closing and not self._failed and self.pool.ready and self.control.ready and all(stream.ready for stream in self.streams)

    @property
    def address(self):
        return self.control.address if self.ready else None

    @property
    def status(self):
        return self.service.status

    @property
    def stream_addresses(self):
        return {"tls" if stream.ssl_context is not None else "tcp": stream.address for stream in self.streams}

    def _send(self, packet, address):
        return self.control.send(packet, address)

    def _receive(self, slot, packet, address):
        self.service.on_peer(slot, packet, address)

    def _fail(self):
        self._failed = True
        self.service.close()
        if self.control._transport is not None:
            self.control._transport.abort()

    async def _maintain(self):
        try:
            while not self._closing:
                await asyncio.sleep(self.service.relay_limits.sweep_interval)
                if not self.ready:
                    self._fail()
                    return
                self.service.sweep(force=True)
        except asyncio.CancelledError:
            pass
        except Exception:
            self._fail()

    async def start(self):
        if self._used or self._closing:
            raise RuntimeError("turn_server_single_use")
        self._used = True
        try:
            await self.pool.start()
            await self.control.start()
            for stream in self.streams:
                await stream.start()
            if not self.ready:
                raise RuntimeError("turn_server_not_ready")
            self._maintenance = asyncio.create_task(self._maintain())
            return self
        except BaseException:
            await self.close()
            raise

    async def _close(self):
        try:
            if self._maintenance is not None:
                self._maintenance.cancel()
                await asyncio.gather(self._maintenance, return_exceptions=True)
            results = await asyncio.gather(*(stream.close() for stream in self.streams), return_exceptions=True)
            await self.control.close()
            if any(isinstance(result, BaseException) for result in results):
                raise RuntimeError("turn_stream_cleanup_failed")
        finally:
            await self.pool.close()

    async def close(self):
        self._closing = True
        self.service.close()
        if self._cleanup is None:
            self._cleanup = asyncio.create_task(self._close())
        try:
            await asyncio.shield(self._cleanup)
        except asyncio.CancelledError:
            await self._cleanup
            raise

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *error):
        await self.close()


def read_secret(path):
    path = Path(path)
    directory = path.parent.stat()
    if directory.st_uid != os.getuid() or directory.st_mode & 0o077:
        raise ValueError("relay secret directory must be private and owned")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or not 32 <= info.st_size <= 4096:
            raise ValueError("relay secret must be a private owned bounded file")
        return _secret(source.read(4097))


async def _run(args):
    heartbeat = args.heartbeat or os.environ.get("SERVE_HEARTBEAT_PATH")
    receipts = [os.path.abspath(path) for path in (args.ready, heartbeat, args.metrics) if path is not None]
    protected = {os.path.abspath(path) for path in (args.secret_file, args.cert_file, args.key_file) if path is not None}
    if len(set(receipts)) != len(receipts) or set(receipts) & protected:
        raise ValueError("relay_receipts_require_distinct_paths")
    credentials = SharedSecretCredentials(read_secret(args.secret_file), realm=args.realm)
    addresses = tuple(RelayAddress(value) for value in (args.relay_host or ["127.0.0.1"]))
    context = tls_context(args.cert_file, args.key_file) if args.tls_port is not None else None
    sock = socket.socket(fileno=os.dup(args.fd)) if args.fd is not None else None
    owned = {}
    try:
        async with TurnServer(credentials, host=args.host, port=args.port, sock=sock,
                addresses=addresses, peer_policy=PeerPolicy(tuple(args.allow_peer)),
                tcp_port=args.tcp_port, tls_port=args.tls_port, ssl_context=context) as server:
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            for item in (signal.SIGTERM, signal.SIGINT):
                loop.add_signal_handler(item, stop.set)
            receipt = {"ready": server.ready, "pid": os.getpid(), "address": server.address,
                "streams": server.stream_addresses,
                "capabilities": ["stun-udp-binding", "turn-udp"] + ["turn-" + key for key in server.stream_addresses],
                "relay_capacity": server.service.relay_limits.max_allocations}
            if args.ready:
                owned[args.ready] = write_receipt(args.ready, receipt)
            print(json.dumps(receipt), flush=True)
            requested, failed = asyncio.create_task(stop.wait()), asyncio.create_task(server.control._closed.wait())
            try:
                while not requested.done() and not failed.done():
                    status = asdict(server.status)
                    if heartbeat:
                        owned[heartbeat] = write_receipt(heartbeat, {"timestamp": loop.time(),
                            "ready": server.ready, "progress": status["received"]})
                    if args.metrics:
                        owned[args.metrics] = write_receipt(args.metrics, {"pid": os.getpid(),
                            "timestamp": loop.time(), "ready": server.ready, **status})
                    await asyncio.wait((requested, failed), timeout=0.1, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in (requested, failed):
                    task.cancel()
                await asyncio.gather(requested, failed, return_exceptions=True)
                for item in (signal.SIGTERM, signal.SIGINT):
                    loop.remove_signal_handler(item)
            if server._failed or server.control._failed:
                raise RuntimeError("turn_service_failed")
    finally:
        if sock is not None:
            sock.close()
        remove_receipts(owned)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secret-file", type=Path, required=True)
    parser.add_argument("--realm", default="serve-gateway")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3478)
    parser.add_argument("--fd", type=int)
    parser.add_argument("--relay-host", action="append")
    parser.add_argument("--allow-peer", action="append", default=[])
    parser.add_argument("--tcp-port", type=int)
    parser.add_argument("--tls-port", type=int)
    parser.add_argument("--cert-file", type=Path)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--heartbeat", type=Path)
    parser.add_argument("--metrics", type=Path)
    args = parser.parse_args()
    if args.fd is not None and args.fd < 0:
        parser.error("invalid TURN descriptor")
    if args.tls_port is not None and (args.cert_file is None or args.key_file is None) or args.tls_port is None and (args.cert_file is not None or args.key_file is not None):
        parser.error("TLS requires --tls-port, --cert-file and --key-file together")
    try:
        asyncio.run(_run(args))
    except Exception:
        parser.exit(1, "TURN service failed\n")


__all__ = ["RelayAddress", "RelayPool", "TurnServer", "read_secret", "main"]


if __name__ == "__main__":
    main()
