"""Optional, bounded worker distribution over an injected authenticated IPC bus."""

import asyncio
from collections import OrderedDict
from dataclasses import dataclass, fields
import json
import math
import struct
import time
from typing import Protocol
from uuid import uuid4

from .gateway import CapacityError
from .models import Message, identifier


class DistributionError(OSError):
    """Transient distribution failed; application state may need reconciliation."""


class IPCBus(Protocol):
    peer_id: str
    async def subscribe(self, channel: str) -> None: ...
    async def unsubscribe(self, channel: str) -> None: ...
    async def publish(self, channel: str, payload: bytes): ...
    async def receive(self): ...


@dataclass(frozen=True, slots=True)
class DistributionLimits:
    max_envelope_bytes: int = 65536
    max_metadata_bytes: int = 2048
    max_channels: int = 128
    max_pending: int = 16
    max_seen: int = 4096
    max_streams: int = 1024
    timeout_io: float = 5.0
    timeout_seen: float = 300.0

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith("timeout_"):
                if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                    raise ValueError("distribution deadlines must be finite and positive")
            elif type(value) is not int or value <= 0:
                raise ValueError("distribution capacities must be positive integers")
        if self.max_metadata_bytes + 4 >= self.max_envelope_bytes:
            raise ValueError("envelope must accommodate metadata and payload")


@dataclass(frozen=True, slots=True)
class DistributionReport:
    message_id: str
    accepted: int
    rejected: int


def _pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError("duplicate metadata field")
        value[key] = item
    return value


def _constant(value):
    raise ValueError("invalid number")


class IPCBridge:
    """One worker, one borrowed authenticated bus, and a fixed channel allowlist.

    Authorization and invalidation callbacks are async and deadline bounded.
    The caller owns the bus and gateway, including their final close operations.
    """

    def __init__(self, gateway, bus: IPCBus, channels, *, authorize, on_message=None, limits=None, clock=time.monotonic):
        self.gateway, self.bus = gateway, bus
        self.limits = limits or DistributionLimits()
        if not isinstance(channels, (tuple, list)):
            raise ValueError("channels must be an explicit bounded list or tuple")
        self.channels = tuple(channels)
        if not self.channels or len(self.channels) > self.limits.max_channels or len(set(self.channels)) != len(self.channels):
            raise ValueError("channels must be a finite nonempty unique allowlist")
        for channel in self.channels:
            identifier(channel)
        identifier(bus.peer_id)
        if not callable(authorize):
            raise ValueError("explicit worker/peer/channel authorization is required")
        if gateway.limits.max_message_bytes + self.limits.max_metadata_bytes + 4 > self.limits.max_envelope_bytes:
            raise ValueError("IPC envelope must fit gateway payload plus metadata")
        bus_limits = getattr(bus, "limits", None)
        if bus_limits is not None and self.limits.max_envelope_bytes > bus_limits.max_message_bytes:
            raise ValueError("IPC bus payload budget is smaller than the bridge envelope")
        self.authorize, self.on_message, self.clock = authorize, on_message, clock
        self.epoch = uuid4().hex
        self._sequences = {channel: 0 for channel in self.channels}
        self._seen, self._streams = OrderedDict(), OrderedDict()
        self._lock = asyncio.Lock()
        self._task = None
        self._subscribed = []
        self._pending = 0
        self._publish_tasks = set()
        self._used = self._closing = False
        self.needs_reconciliation = True
        self.failure = None
        self.received = self.duplicates = self.overflows = 0

    @property
    def ready(self):
        return self._task is not None and not self._task.done() and not self._closing and not self.needs_reconciliation

    def mark_reconciled(self):
        if self._task is None or self._task.done() or self._closing:
            raise DistributionError("bridge_unavailable")
        self.needs_reconciliation = False

    async def start(self):
        if self._used:
            raise DistributionError("bridge_single_use")
        self._used = True
        try:
            async with asyncio.timeout(self.limits.timeout_io):
                for channel in self.channels:
                    self._subscribed.append(channel)
                    await self.bus.subscribe(channel)
            self._task = asyncio.create_task(self._receive())
            return self
        except BaseException:
            await self.close()
            raise

    async def _allowed(self, worker, peer, channel):
        try:
            async with asyncio.timeout(self.limits.timeout_io):
                return await self.authorize(worker, peer, channel) is True
        except Exception:
            return False

    def _encode(self, message, sequence):
        metadata = json.dumps({"v": 1, "id": message.id, "peer": message.peer_id,
                               "worker": self.bus.peer_id, "epoch": self.epoch, "sequence": sequence},
                              separators=(",", ":")).encode()
        if len(metadata) > self.limits.max_metadata_bytes:
            raise CapacityError("distribution metadata limit")
        return struct.pack("!I", len(metadata)) + metadata + message.payload

    def _decode(self, event):
        raw = event.payload
        if event.channel not in self.channels or not isinstance(raw, bytes) or not 4 <= len(raw) <= self.limits.max_envelope_bytes:
            raise DistributionError("invalid_envelope")
        size = struct.unpack("!I", raw[:4])[0]
        if size > self.limits.max_metadata_bytes or size + 4 > len(raw):
            raise DistributionError("invalid_envelope")
        try:
            value = json.loads(raw[4:4 + size], object_pairs_hook=_pairs, parse_constant=_constant)
            if not isinstance(value, dict) or set(value) != {"v", "id", "peer", "worker", "epoch", "sequence"} or type(value["v"]) is not int or value["v"] != 1:
                raise ValueError
            for field in ("id", "worker", "epoch"):
                identifier(value[field])
            if value["worker"] != event.peer_id or type(value["sequence"]) is not int or not 0 < value["sequence"] < 2**63:
                raise ValueError
            message = Message(event.channel, raw[4 + size:], value["peer"], value["id"])
            if len(message.payload) > self.gateway.limits.max_message_bytes:
                raise ValueError
        except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
            raise DistributionError("invalid_envelope") from exc
        return message, value["worker"], value["epoch"], value["sequence"]

    async def publish(self, channel, payload, *, sender=None):
        if not self.ready:
            raise DistributionError("reconciliation_required")
        identifier(channel)
        if channel not in self.channels:
            raise DistributionError("channel_not_distributed")
        if not isinstance(payload, bytes) or len(payload) > self.gateway.limits.max_message_bytes:
            raise CapacityError("message byte limit reached")
        peer = None if sender is None else self.gateway.sessions[self.gateway.connections[sender].session_id].peer_id
        if self._pending >= self.limits.max_pending:
            raise CapacityError("distribution pending limit")
        self._pending += 1
        task = asyncio.current_task()
        self._publish_tasks.add(task)
        try:
            async with asyncio.timeout(self.limits.timeout_io):
                async with self._lock:
                    if not self.ready:
                        raise DistributionError("bridge_unavailable")
                    if not await self._allowed(self.bus.peer_id, peer, channel):
                        raise DistributionError("forbidden")
                    self._sequences[channel] += 1
                    if self._sequences[channel] >= 2**63:
                        raise DistributionError("sequence_exhausted")
                    message = Message(channel, payload, peer)
                    result = await self.bus.publish(channel, self._encode(message, self._sequences[channel]))
                    if any(type(getattr(result, key, None)) is not int or getattr(result, key) < 0 for key in ("accepted", "rejected")):
                        raise DistributionError("invalid_delivery_report")
                    if result.rejected:
                        self.needs_reconciliation = True
                        self.overflows += result.rejected
                    return DistributionReport(message.id, result.accepted, result.rejected)
        except asyncio.CancelledError:
            self.needs_reconciliation = True
            raise
        except Exception:
            self.needs_reconciliation = True
            raise DistributionError("publish_incomplete") from None
        finally:
            self._pending -= 1
            self._publish_tasks.discard(task)

    def _remember(self, message, worker, epoch, sequence):
        now = self.clock()
        while self._seen and next(iter(self._seen.values())) <= now - self.limits.timeout_seen:
            self._seen.popitem(last=False)
        stream = (worker, epoch, message.channel)
        previous = self._streams.get(stream)
        key = (worker, epoch, message.id)
        if key in self._seen or previous is not None and sequence <= previous:
            self.duplicates += 1
            return False
        if previous is not None and sequence != previous + 1:
            self.needs_reconciliation = True
        self._streams[stream] = sequence
        self._streams.move_to_end(stream)
        self._seen[key] = now
        while len(self._seen) > self.limits.max_seen:
            self._seen.popitem(last=False)
        while len(self._streams) > self.limits.max_streams:
            self._streams.popitem(last=False)
        return True

    async def _receive(self):
        try:
            while True:
                event = await self.bus.receive()
                message, worker, epoch, sequence = self._decode(event)
                if not await self._allowed(worker, message.peer_id, message.channel):
                    raise DistributionError("forbidden")
                if not self._remember(message, worker, epoch, sequence):
                    continue
                if self.on_message is not None:
                    async with asyncio.timeout(self.limits.timeout_io):
                        await self.on_message(message)
                report = self.gateway.deliver(message)
                self.received += 1
                if report.rejected:
                    self.overflows += len(report.rejected)
                    self.needs_reconciliation = True
                    for connection in report.rejected:
                        self.gateway.disconnect(connection)
        except asyncio.CancelledError:
            raise
        except Exception:
            self.failure = "receive_failed"
            self.needs_reconciliation = True

    async def close(self):
        self._closing = True
        self.needs_reconciliation = True
        pending = tuple(task for task in self._publish_tasks if task is not asyncio.current_task())
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        try:
            async with asyncio.timeout(self.limits.timeout_io):
                for channel in reversed(self._subscribed):
                    try:
                        await self.bus.unsubscribe(channel)
                    except OSError:
                        pass
        except TimeoutError:
            pass
        finally:
            self._subscribed.clear()

    async def __aenter__(self):
        return await self.start()

    async def __aexit__(self, *exc):
        await self.close()


@dataclass(frozen=True, slots=True)
class Invalidation:
    key: str
    version: int

    def __post_init__(self):
        identifier(self.key)
        if type(self.version) is not int or not 0 <= self.version < 2**63:
            raise ValueError("version must be a nonnegative 63-bit integer")

    def encode(self):
        return json.dumps({"key": self.key, "version": self.version}, separators=(",", ":")).encode()

    @classmethod
    def decode(cls, payload):
        if not isinstance(payload, bytes) or len(payload) > 2048:
            raise ValueError("invalid invalidation")
        value = json.loads(payload, object_pairs_hook=_pairs, parse_constant=_constant)
        if not isinstance(value, dict) or set(value) != {"key", "version"}:
            raise ValueError("invalid invalidation")
        return cls(**value)


class VersionedInvalidator:
    """Consult application-owned versions; never store authoritative state here."""

    def __init__(self, channel, *, get_version, invalidate):
        identifier(channel)
        self.channel, self.get_version, self.invalidate = channel, get_version, invalidate

    async def __call__(self, message):
        if message.channel == self.channel:
            event = Invalidation.decode(message.payload)
            current = await self.get_version(event.key)
            if current is None or current < event.version:
                await self.invalidate(event.key, event.version)
