"""Finite modern STUN Binding service and independently owned UDP listener."""

import argparse
import asyncio
from dataclasses import dataclass, fields
import hashlib
import ipaddress
import json
import math
import os
import signal
import socket
import struct
import time

from .stun import (AttributeType as A, MessageClass, Method, StunAttribute, StunError, StunMessage,
                   decode, encode, encode_address, error_attribute, verify_fingerprint)


@dataclass(frozen=True, slots=True)
class StunLimits:
    max_datagram_bytes: int = 4096
    max_reply_bytes: int = 512
    max_attributes: int = 32
    max_sources: int = 512
    max_transactions: int = 1024
    max_output_bytes: int = 65536
    source_burst: int = 40
    global_burst: int = 400
    rate_source: float = 20.0
    rate_global: float = 200.0
    timeout_source: float = 60.0
    timeout_transaction: float = 40.0
    timeout_close: float = 2.0

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith(("rate_", "timeout_")):
                if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 86400:
                    raise ValueError("STUN rates and deadlines must be finite and positive")
            elif type(value) is not int or not 1 <= value <= 1048576:
                raise ValueError("STUN capacities must be bounded positive integers")
        if not 20 <= self.max_datagram_bytes <= 65507 or not 128 <= self.max_reply_bytes <= 65507:
            raise ValueError("invalid STUN datagram/reply budget")
        if self.max_attributes > 128 or self.max_reply_bytes > self.max_output_bytes:
            raise ValueError("invalid STUN attribute/output budget")


@dataclass(frozen=True, slots=True)
class StunStatus:
    live: bool
    sources: int
    transactions: int
    received: int
    responded: int
    dropped: int
    replayed: int
    collisions: int


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float
    expires: float

    def take(self, now, rate, burst):
        self.tokens = min(burst, self.tokens + max(0, now - self.updated) * rate)
        self.updated = max(self.updated, now)
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True


class StunService:
    """Single-loop unauthenticated Binding usage; not an ICE connectivity-check agent."""

    def __init__(self, limits=None, *, clock=time.monotonic):
        self.limits = StunLimits() if limits is None else limits
        if not isinstance(self.limits, StunLimits) or not callable(clock):
            raise ValueError("typed STUN limits and a clock are required")
        self.clock = clock
        now = self._now()
        self._global = _Bucket(float(self.limits.global_burst), now, 0)
        self._sources, self._transactions = {}, {}
        self._received = self._responded = self._dropped = self._replayed = self._collisions = 0
        self._closed = False

    def _now(self):
        value = self.clock()
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError("STUN clock must be finite")
        return value

    def sweep(self):
        now = self._now()
        for key, source in tuple(self._sources.items()):
            if source.expires <= now:
                del self._sources[key]
        for key, (expires, digest, response) in tuple(self._transactions.items()):
            if expires <= now:
                del self._transactions[key]

    @property
    def live(self):
        return not self._closed

    @property
    def status(self):
        self.sweep()
        return StunStatus(not self._closed, len(self._sources), len(self._transactions),
                          self._received, self._responded, self._dropped, self._replayed, self._collisions)

    def close(self):
        self._closed = True
        self._sources.clear()
        self._transactions.clear()

    def _source(self, address):
        if not isinstance(address, tuple) or len(address) not in (2, 4) or not isinstance(address[0], str) or "%" in address[0]:
            raise StunError("invalid_address")
        if type(address[1]) is not int or not 1 <= address[1] <= 65535:
            raise StunError("invalid_address")
        try:
            ip = ipaddress.ip_address(address[0])
        except ValueError:
            raise StunError("invalid_address") from None
        scope = address[3] if len(address) == 4 else 0
        if type(scope) is not int or not 0 <= scope <= 2**32 - 1 or len(address) == 4 and ip.version != 6:
            raise StunError("invalid_address")
        return str(ip), address[1], scope

    def _admit(self, source, now):
        limits = self.limits
        if not self._global.take(now, limits.rate_global, limits.global_burst):
            return False
        # A source cannot bypass its budget merely by rotating UDP ports.
        bucket = self._sources.get(source[0])
        if bucket is None:
            if len(self._sources) >= limits.max_sources:
                return False
            bucket = self._sources[source[0]] = _Bucket(float(limits.source_burst), now, now + limits.timeout_source)
        if not bucket.take(now, limits.rate_source, limits.source_burst):
            return False
        bucket.expires = now + limits.timeout_source
        return True

    def _reply(self, message, source):
        if message.method != Method.BINDING:
            attributes = (error_attribute(400, "Bad Request"),)
            kind = MessageClass.ERROR
        else:
            understood = {int(value) for value in A}
            unknown = sorted({item.code for item in message.attributes if item.code < 0x8000 and item.code not in understood})
            if unknown:
                attributes = (error_attribute(420, "Unknown Attribute"),
                    StunAttribute(A.UNKNOWN_ATTRIBUTES, b"".join(struct.pack("!H", code) for code in unknown)))
                kind = MessageClass.ERROR
            else:
                attributes = (StunAttribute(A.XOR_MAPPED_ADDRESS, encode_address(source[:2], message.transaction_id)),
                              StunAttribute(A.SOFTWARE, b"serve-gateway"))
                kind = MessageClass.SUCCESS
        return encode(StunMessage(message.method, kind, message.transaction_id, attributes), fingerprint=True)

    def handle(self, packet, address):
        self._received += 1
        if self._closed:
            self._dropped += 1
            return None
        try:
            source = self._source(address)
            now = self._now()
            self.sweep()
            if not self._admit(source, now):
                raise StunError("overloaded")
            message = decode(packet, max_message_bytes=self.limits.max_datagram_bytes,
                             max_attributes=self.limits.max_attributes)
            if message.kind != MessageClass.REQUEST:
                raise StunError("not_request")
            if message.get(A.FINGERPRINT) is not None and not verify_fingerprint(packet):
                raise StunError("invalid_fingerprint")
            key = source, message.transaction_id
            digest = hashlib.sha256(packet).digest()
            previous = self._transactions.get(key)
            if previous is not None:
                if previous[1] != digest:
                    self._collisions += 1
                    raise StunError("transaction_collision")
                self._replayed += 1
                response = previous[2]
            else:
                if len(self._transactions) >= self.limits.max_transactions:
                    raise StunError("overloaded")
                response = self._reply(message, source)
                if len(response) > self.limits.max_reply_bytes:
                    raise StunError("too_large")
                self._transactions[key] = now + self.limits.timeout_transaction, digest, response
            self._responded += 1
            return response
        except StunError:
            self._dropped += 1
            return None


class _Protocol(asyncio.DatagramProtocol):
    def __init__(self, owner):
        self.owner = owner

    def connection_made(self, transport):
        self.owner._transport = transport

    def datagram_received(self, packet, address):
        owner = self.owner
        if owner._closing:
            return
        try:
            response = owner.service.handle(packet, address)
            if response is not None:
                owner.send(response, address)
        except Exception:
            # Never let an event-loop traceback print datagrams or peer addresses.
            owner._failed = True
            owner.service.close()
            owner._transport.abort()

    def error_received(self, error):
        self.owner.transport_errors += 1

    def connection_lost(self, error):
        self.owner._closed.set()


class StunServer:
    """Own a numeric UDP endpoint or duplicate an explicitly supplied socket."""

    def __init__(self, service=None, *, host="127.0.0.1", port=3478, sock=None):
        self.service = StunService() if service is None else service
        if not isinstance(self.service, StunService) or not isinstance(host, str) or "%" in host or type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("typed service and numeric UDP endpoint are required")
        try:
            self._ip = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("numeric STUN host required") from None
        if sock is not None and (not isinstance(sock, socket.socket) or sock.family not in (socket.AF_INET, socket.AF_INET6) or sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_DGRAM):
            raise ValueError("explicit socket must be an IPv4/IPv6 datagram socket")
        self._borrowed, self._port = sock, port
        self._owned = self._transport = self._creation = self._cleanup = None
        self._used = self._closing = self._failed = False
        self._closed = asyncio.Event()
        self.output_dropped = self.transport_errors = 0

    @property
    def ready(self):
        return self._transport is not None and not self._transport.is_closing() and not self._closing and not self._failed and self.service.live

    def send(self, packet, address):
        if not self.ready or self._transport.get_write_buffer_size() + len(packet) > self.service.limits.max_output_bytes:
            self.output_dropped += 1
            return False
        try:
            self._transport.sendto(packet, address)
            return True
        except (OSError, ValueError):
            self.transport_errors += 1
            return False

    @property
    def address(self):
        return self._transport.get_extra_info("sockname") if self.ready else None

    async def start(self):
        if self._used or self._closing:
            raise RuntimeError("stun_server_single_use")
        self._used = True
        try:
            self._owned = self._borrowed.dup() if self._borrowed is not None else socket.socket(
                socket.AF_INET if self._ip.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
            if self._borrowed is None:
                self._owned.bind((str(self._ip), self._port))
            if self._owned.getsockname()[1] == 0:
                raise ValueError("supplied UDP socket must already be bound")
            self._owned.setblocking(False)
            self._creation = asyncio.create_task(asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _Protocol(self), sock=self._owned))
            await asyncio.shield(self._creation)
            if self._closing:
                raise RuntimeError("stun_server_stopping")
            return self
        except BaseException:
            await self.close()
            raise

    async def _close(self):
        try:
            if self._creation is not None:
                await asyncio.gather(self._creation, return_exceptions=True)
            if self._transport is not None:
                self._transport.close()
                try:
                    await asyncio.wait_for(self._closed.wait(), self.service.limits.timeout_close)
                except TimeoutError:
                    self._transport.abort()
                    await asyncio.wait_for(self._closed.wait(), self.service.limits.timeout_close)
        finally:
            if self._owned is not None:
                self._owned.close()
            self._closed.set()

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


async def _run(args):
    sock = socket.socket(fileno=os.dup(args.fd)) if args.fd is not None else None
    try:
        server = StunServer(host=args.host, port=args.port, sock=sock)
        async with server:
            stopped = asyncio.Event()
            loop = asyncio.get_running_loop()
            for item in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(item, stopped.set)
            print(json.dumps({"ready": server.ready, "address": server.address, "pid": os.getpid(), "capabilities": ["stun-udp-binding"]}), flush=True)
            stop, closed = asyncio.create_task(stopped.wait()), asyncio.create_task(server._closed.wait())
            try:
                await asyncio.wait((stop, closed), return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in (stop, closed):
                    task.cancel()
                await asyncio.gather(stop, closed, return_exceptions=True)
                for item in (signal.SIGINT, signal.SIGTERM):
                    loop.remove_signal_handler(item)
            if server._failed:
                raise RuntimeError("stun_service_failed")
    finally:
        if sock is not None:
            sock.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3478)
    parser.add_argument("--fd", type=int)
    args = parser.parse_args()
    if args.fd is not None and args.fd < 0:
        parser.error("invalid STUN descriptor")
    try:
        asyncio.run(_run(args))
    except Exception:
        parser.exit(1, "STUN service failed\n")


__all__ = ["StunLimits", "StunServer", "StunService", "StunStatus", "main"]


if __name__ == "__main__":
    main()
