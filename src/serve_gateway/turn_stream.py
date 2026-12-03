"""Finite TCP/TLS client streams for the shared UDP TURN allocation service."""

import asyncio
from dataclasses import dataclass, fields
import ipaddress
import math
import secrets
import socket
import ssl
import struct

from .stun import MAX_MESSAGE_BYTES, StunError
from .turn import TurnService


@dataclass(frozen=True, slots=True)
class StreamLimits:
    max_connections: int = 64
    max_per_source: int = 8
    max_input_bytes: int = 65536
    max_output_bytes: int = 65536
    max_frames_per_read: int = 128
    backlog: int = 64
    timeout_handshake: float = 10.0
    timeout_frame: float = 10.0
    timeout_idle: float = 120.0
    timeout_write: float = 5.0
    timeout_close: float = 2.0

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith("timeout_"):
                if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 86400:
                    raise ValueError("finite stream deadlines required")
            elif type(value) is not int or not 1 <= value <= 1048576:
                raise ValueError("bounded stream capacities required")
        if self.max_connections > 256 or self.max_per_source > self.max_connections or self.backlog > 256:
            raise ValueError("stream connection budgets exceed supported profile")
        if not 1024 <= self.max_input_bytes <= 1048576 or not 512 <= self.max_output_bytes <= 1048576:
            raise ValueError("stream byte budgets must fit control exchanges")


def frame_size(header, *, maximum=MAX_MESSAGE_BYTES):
    """Determine the padded stream frame size from exactly four initial bytes."""
    if not isinstance(header, bytes) or len(header) != 4:
        raise StunError("invalid_stream_header")
    first, length = struct.unpack("!HH", header)
    if first & 0xC000 == 0:
        if length % 4:
            raise StunError("invalid_stream_header")
        size = 20 + length
    elif 0x4000 <= first <= 0x4FFF:
        size = 4 + ((length + 3) & ~3)
    else:
        raise StunError("invalid_stream_header")
    if size > maximum:
        raise StunError("stream_frame_too_large")
    return size


def tls_context(certfile, keyfile):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile, keyfile)
    return context


class _Session(asyncio.Protocol):
    def __init__(self, owner, sock, address):
        self.owner, self.sock, self.address = owner, sock, address
        self.context = secrets.token_hex(16)
        self.client = owner.service._client(address, self.context)
        self.transport = self.pending = None
        self.buffer = bytearray()
        self.frame_timer = self.idle_timer = self.write_timer = None
        self.closed = asyncio.Event()
        self.stopping = False

    async def attach(self):
        try:
            options = {}
            if self.owner.ssl_context is not None:
                options = {"ssl": self.owner.ssl_context,
                    "ssl_handshake_timeout": self.owner.limits.timeout_handshake,
                    "ssl_shutdown_timeout": self.owner.limits.timeout_close}
            transport, _ = await asyncio.get_running_loop().connect_accepted_socket(lambda: self, self.sock, **options)
            self.transport = transport
            if self.owner._closing or self.stopping:
                self.stop()
        except asyncio.CancelledError:
            self.stop()
            raise
        except (OSError, ssl.SSLError, ConnectionError, TimeoutError):
            self.owner.refused += 1
            self.stop()
        except Exception:
            self.owner.fail()
            self.stop()
        finally:
            self.pending = None
            if self.transport is None:
                self.finish()

    def connection_made(self, transport):
        self.transport = transport
        if self.owner._closing or self.stopping:
            self.stop()
            return
        high = self.owner.limits.max_output_bytes // 2
        transport.set_write_buffer_limits(high=high, low=high // 2)
        self.touch()

    def touch(self):
        if self.idle_timer is not None:
            self.idle_timer.cancel()
        self.idle_timer = asyncio.get_running_loop().call_later(self.owner.limits.timeout_idle, self.stop)

    def send(self, packet):
        transport = self.transport
        if self.stopping or transport is None or transport.is_closing():
            return False
        if transport.get_write_buffer_size() + len(packet) > self.owner.limits.max_output_bytes:
            self.owner.output_dropped += 1
            self.stop()
            return False
        try:
            transport.write(packet)
            return True
        except (OSError, ValueError, RuntimeError):
            self.stop()
            return False

    def data_received(self, data):
        if self.stopping:
            return
        limits = self.owner.limits
        try:
            if len(self.buffer) + len(data) > limits.max_input_bytes:
                raise StunError("stream_input_full")
            self.buffer.extend(data)
            frames = 0
            maximum = min(limits.max_input_bytes, max(self.owner.service.limits.max_datagram_bytes,
                self.owner.service.relay_limits.max_data_bytes + 512), MAX_MESSAGE_BYTES)
            while len(self.buffer) >= 4 and not self.stopping:
                size = frame_size(bytes(self.buffer[:4]), maximum=maximum)
                if len(self.buffer) < size:
                    break
                frames += 1
                if frames > limits.max_frames_per_read:
                    raise StunError("stream_frame_budget")
                packet = bytes(self.buffer[:size])
                del self.buffer[:size]
                if self.frame_timer is not None:
                    self.frame_timer.cancel()
                    self.frame_timer = None
                response = self.owner.service.handle(packet, self.address, context=self.context, send=self.send)
                if response is not None:
                    self.send(response)
                self.touch()
            if self.buffer and self.frame_timer is None:
                # Fixed deadline for this incomplete frame; trickled bytes do not reset it.
                self.frame_timer = asyncio.get_running_loop().call_later(limits.timeout_frame, self.stop)
        except StunError:
            self.owner.invalid += 1
            self.stop()
        except Exception:
            self.owner.fail()
            self.stop()

    def pause_writing(self):
        if not self.stopping and self.transport is not None:
            self.transport.pause_reading()
            if self.write_timer is None:
                self.write_timer = asyncio.get_running_loop().call_later(self.owner.limits.timeout_write, self.stop)

    def resume_writing(self):
        if self.write_timer is not None:
            self.write_timer.cancel()
            self.write_timer = None
        if not self.stopping and self.transport is not None:
            self.transport.resume_reading()

    def stop(self):
        self.stopping = True
        self.owner.service.release(self.client)
        self.buffer.clear()
        for timer in (self.frame_timer, self.idle_timer, self.write_timer):
            if timer is not None:
                timer.cancel()
        if self.transport is not None:
            self.transport.abort()
        else:
            self.sock.close()

    def finish(self):
        self.stop()
        self.sock.close()
        self.owner._sessions.discard(self)
        self.closed.set()

    def connection_lost(self, error):
        self.finish()


class TurnStreamServer:
    """Borrow a TURN service; own a finite TCP or TLS listener and its sessions.

    Capacity is reserved before TLS negotiation, so incomplete handshakes are
    included in the same connection limit as authenticated sessions.
    """

    def __init__(self, service, *, host="127.0.0.1", port=3478, ssl_context=None, limits=None):
        if not isinstance(service, TurnService) or not isinstance(host, str) or "%" in host or type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("explicit service and numeric stream endpoint required")
        try:
            self._ip = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("numeric stream host required") from None
        if ssl_context is not None and (not isinstance(ssl_context, ssl.SSLContext) or
                ssl_context.protocol != ssl.PROTOCOL_TLS_SERVER or ssl_context.minimum_version < ssl.TLSVersion.TLSv1_2):
            raise ValueError("server TLS context with minimum TLS 1.2 required")
        self.limits = StreamLimits() if limits is None else limits
        if not isinstance(self.limits, StreamLimits):
            raise ValueError("typed stream limits required")
        self.service, self.ssl_context, self._port = service, ssl_context, port
        self._sessions, self._pending = set(), set()
        self._sock = self._accepting = self._cleanup = None
        self._used = self._closing = self._failed = False
        self.refused = self.invalid = self.output_dropped = 0

    @property
    def ready(self):
        return not self._closing and not self._failed and self.service.live and self._accepting is not None and not self._accepting.done()

    @property
    def address(self):
        return self._sock.getsockname() if self.ready else None

    def fail(self):
        self._failed = True
        self.service.close()
        for session in tuple(self._sessions):
            session.stop()

    async def _accept(self):
        accepted = None
        try:
            while not self._closing:
                sock, address = await asyncio.get_running_loop().sock_accept(self._sock)
                accepted = sock
                source = self.service._source(address)
                if max(len(self._sessions), len(self._pending)) >= self.limits.max_connections or sum(
                        entry.client[1][0] == source[0] for entry in self._sessions) >= self.limits.max_per_source or not self.service._admit(source, self.service._now()):
                    self.refused += 1
                    sock.close()
                    accepted = None
                    continue
                sock.setblocking(False)
                session = _Session(self, sock, address)
                self._sessions.add(session)
                accepted = None
                session.pending = asyncio.create_task(session.attach())
                self._pending.add(session.pending)
                session.pending.add_done_callback(self._pending.discard)
        except asyncio.CancelledError:
            pass
        except Exception:
            self.fail()
        finally:
            if accepted is not None:
                accepted.close()

    async def start(self):
        if self._used or self._closing:
            raise RuntimeError("turn_stream_single_use")
        self._used = True
        try:
            self._sock = socket.socket(socket.AF_INET if self._ip.version == 4 else socket.AF_INET6, socket.SOCK_STREAM)
            if self._ip.version == 6:
                self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((str(self._ip), self._port))
            self._sock.listen(self.limits.backlog)
            self._sock.setblocking(False)
            self._accepting = asyncio.create_task(self._accept())
            return self
        except BaseException:
            await self.close()
            raise

    async def _close(self):
        if self._accepting is not None:
            self._accepting.cancel()
            await asyncio.gather(self._accepting, return_exceptions=True)
        if self._sock is not None:
            self._sock.close()
        sessions = tuple(self._sessions)
        for session in sessions:
            session.stop()
        pending = tuple(self._pending)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if sessions:
            await asyncio.wait_for(asyncio.gather(*(session.closed.wait() for session in sessions)), self.limits.timeout_close)

    async def close(self):
        self._closing = True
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


__all__ = ["StreamLimits", "TurnStreamServer", "frame_size", "tls_context"]
