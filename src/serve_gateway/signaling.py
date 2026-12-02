"""Optional, process-local browser signaling through bounded gateway channels."""

import asyncio
from dataclasses import dataclass, field, fields
import inspect
import json
import math
import re
import time
from uuid import uuid4

from .gateway import CapacityError, Gateway, Limits
from .models import Connection, ConnectionClosed, Message, identifier
from .policy import PrincipalLimits, QuotaPolicy


class SignalingError(ValueError):
    """Fixed protocol/policy code; never includes an SDP, candidate or principal."""

    def __init__(self, code, *, sequence=None):
        super().__init__(code)
        self.sequence = sequence


@dataclass(frozen=True, slots=True)
class SignalingLimits:
    max_peers: int = 128
    max_peers_per_principal: int = 2
    max_negotiations: int = 128
    max_negotiations_per_peer: int = 8
    max_discovery_results: int = 32
    max_description_bytes: int = 32768
    max_candidate_bytes: int = 4096
    max_candidates_per_peer: int = 64
    max_packet_bytes: int = 131072
    queue_size: int = 16
    timeout_peer: float = 60.0
    timeout_negotiation: float = 30.0
    timeout_policy: float = 2.0
    timeout_send: float = 5.0
    sweep_interval: float = 1.0

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith("timeout_") or item.name == "sweep_interval":
                if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 86400:
                    raise ValueError("signaling deadlines must be finite and positive")
            else:
                maximum = 1048576 if item.name.endswith("_bytes") else 4096
                if type(value) is not int or not 1 <= value <= maximum:
                    raise ValueError("signaling capacities must be bounded positive integers")
        if self.max_packet_bytes < 2 * max(self.max_description_bytes, self.max_candidate_bytes) + 1024:
            raise ValueError("signaling packet must fit escaped content and routing metadata")


@dataclass(frozen=True, slots=True)
class SignalingPeer:
    id: str
    connection: Connection = field(repr=False)


@dataclass(frozen=True, slots=True)
class SignalingStatus:
    live: bool
    peers: int
    negotiations: int
    forwarded: int
    rejected: int
    expired: int


@dataclass(slots=True)
class _Peer:
    public: SignalingPeer
    principal: str = field(repr=False)
    session: str
    channel: str
    expires: float
    sequence: int = 0


@dataclass(slots=True)
class _Negotiation:
    initiator: str
    recipient: str
    expires: float
    answered: bool = False
    candidates: dict = field(default_factory=dict)


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise SignalingError("protocol_error")
        result[key] = value
    return result


def _constant(value):
    raise SignalingError("protocol_error")


def _handle(value):
    if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{32}", value) is None:
        raise SignalingError("protocol_error")


def _text(value, maximum, *, empty=False):
    if not isinstance(value, str) or not empty and not value:
        raise SignalingError("protocol_error")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        raise SignalingError("protocol_error") from None
    if size > maximum:
        raise SignalingError("too_large")
    if any(ord(character) < 32 and character not in "\r\n\t" for character in value):
        raise SignalingError("protocol_error")


class Signaling:
    """Own ephemeral peers/negotiations; browsers own ICE, DTLS/SCTP and data."""

    def __init__(self, *, authorize, limits=None, principal_policy=None, clock=time.monotonic):
        self.limits = SignalingLimits() if limits is None else limits
        if not isinstance(self.limits, SignalingLimits) or not callable(authorize) or not callable(clock):
            raise ValueError("typed limits, explicit authorization and a clock are required")
        self.authorize, self.clock = authorize, clock
        self.policy = principal_policy if principal_policy is not None else QuotaPolicy(
            PrincipalLimits(max_principals=self.limits.max_peers,
                            max_connections=self.limits.max_peers_per_principal), clock=clock)
        if not isinstance(getattr(self.policy, "limits", None), PrincipalLimits) or any(
                not callable(getattr(self.policy, name, None)) or inspect.iscoroutinefunction(getattr(self.policy, name))
                for name in ("connect", "allow", "disconnect")):
            raise ValueError("principal policy requires connect, allow and disconnect")
        self.gateway = Gateway(Limits(max_peers=self.limits.max_peers, max_sessions=self.limits.max_peers,
            max_connections=self.limits.max_peers, max_channels=self.limits.max_peers,
            max_subscriptions=self.limits.max_peers, queue_size=self.limits.queue_size,
            max_message_bytes=self.limits.max_packet_bytes))
        self._peers, self._negotiations, self._busy = {}, {}, set()
        self._pending = self._forwarded = self._rejected = self._expired = 0
        self._closed = False

    def _now(self):
        now = self.clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError("signaling clock must be finite")
        return now

    @property
    def status(self):
        self.sweep()
        return SignalingStatus(not self._closed, len(self._peers), len(self._negotiations),
                               self._forwarded, self._rejected, self._expired)

    async def _allowed(self, principal, action, other=None):
        try:
            async with asyncio.timeout(self.limits.timeout_policy):
                return await self.authorize(principal, action, other) is True
        except Exception:
            return False

    async def _mutual(self, one, two, action):
        return (await self._allowed(one.principal, action, two.principal) and
                await self._allowed(two.principal, action, one.principal))

    def _peer(self, handle):
        self.sweep()
        if self._closed or handle not in self._peers:
            raise SignalingError("unavailable")
        return self._peers[handle]

    def _charge(self, peer, operation, size):
        try:
            accepted = self.policy.allow(peer.principal, operation, "signaling", size) is True
        except Exception:
            accepted = False
        if not accepted:
            raise SignalingError("overloaded")

    async def connect(self, principal):
        """Authenticate outside this API; each connection gets a new non-resumable handle."""
        try:
            identifier(principal)
            principal.encode("utf-8")
        except (ValueError, UnicodeError, AttributeError):
            raise SignalingError("unavailable") from None
        if self._closed or self._pending >= self.limits.max_peers:
            raise SignalingError("overloaded")
        self._pending += 1
        attached = False
        session = None
        try:
            if not await self._allowed(principal, "join"):
                raise SignalingError("unavailable")
            self.sweep()
            if self._closed or len(self._peers) >= self.limits.max_peers or sum(
                    peer.principal == principal for peer in self._peers.values()) >= self.limits.max_peers_per_principal:
                raise SignalingError("overloaded")
            try:
                attached = self.policy.connect(principal) is True
            except Exception:
                attached = False
            if not attached:
                raise SignalingError("overloaded")
            session = self.gateway.open_session(principal)
            connection = self.gateway.connect(session.id)
            handle = uuid4().hex
            channel = "signal-" + handle
            self.gateway.subscribe(connection.id, channel)
            public = SignalingPeer(handle, connection)
            self._peers[handle] = _Peer(public, principal, session.id, channel,
                                       self._now() + self.limits.timeout_peer)
            self._send(handle, {"op": "ready", "peer": handle})
            return public
        except BaseException:
            if session is not None:
                self.gateway.close_session(session.id)
            if attached:
                self.policy.disconnect(principal)
            raise
        finally:
            self._pending -= 1

    def disconnect(self, handle):
        peer = self._peers.pop(handle, None)
        if peer is None:
            return
        for key, negotiation in tuple(self._negotiations.items()):
            if handle in (negotiation.initiator, negotiation.recipient):
                del self._negotiations[key]
        if peer.session in self.gateway.sessions:
            self.gateway.close_session(peer.session)
        try:
            self.policy.disconnect(peer.principal)
        except Exception:
            pass

    def sweep(self):
        now = self._now()
        for handle, peer in tuple(self._peers.items()):
            if peer.expires <= now or peer.public.connection.closed:
                self.disconnect(handle)
                self._expired += 1
        for key, negotiation in tuple(self._negotiations.items()):
            if negotiation.expires <= now:
                del self._negotiations[key]
                self._expired += 1

    def _send(self, recipient, value, *, sender=None):
        peer = self._peers.get(recipient)
        if peer is None:
            return False
        raw = json.dumps({"v": 1, **value}, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
        if len(raw) > self.limits.max_packet_bytes:
            raise SignalingError("too_large")
        source = self._peers[sender].public.connection.id if sender is not None else None
        report = self.gateway.publish(peer.channel, raw, sender=source)
        if report.rejected:
            self._rejected += 1
            self.disconnect(recipient)
            return False
        return True

    def _decode(self, raw):
        if not isinstance(raw, bytes):
            raise SignalingError("protocol_error")
        if len(raw) > self.limits.max_packet_bytes:
            raise SignalingError("too_large")
        try:
            value = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
        except (ValueError, UnicodeError, RecursionError):
            raise SignalingError("protocol_error") from None
        schemas = {"ping": (), "discover": (), "offer": ("to", "description"),
                   "answer": ("negotiation", "description"), "ice": ("negotiation", "candidate"),
                   "cancel": ("negotiation",)}
        if not isinstance(value, dict) or type(value.get("v")) is not int or value["v"] != 1:
            raise SignalingError("protocol_error")
        operation = value.get("op")
        if not isinstance(operation, str) or operation not in schemas or set(value) != {"v", "op", "seq", *schemas[operation]}:
            raise SignalingError("protocol_error")
        if type(value["seq"]) is not int or not 1 <= value["seq"] <= 2**53 - 1:
            raise SignalingError("protocol_error")
        if "to" in value:
            _handle(value["to"])
        if "negotiation" in value:
            _handle(value["negotiation"])
        if "description" in value:
            _text(value["description"], self.limits.max_description_bytes)
        if operation == "ice" and value["candidate"] is not None:
            candidate = value["candidate"]
            if not isinstance(candidate, dict) or "candidate" not in candidate or candidate.keys() - {
                    "candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"}:
                raise SignalingError("protocol_error")
            _text(candidate["candidate"], self.limits.max_candidate_bytes, empty=True)
            for key in ("sdpMid", "usernameFragment"):
                if candidate.get(key) is not None:
                    _text(candidate[key], 256, empty=True)
            index = candidate.get("sdpMLineIndex")
            if index is not None and (type(index) is not int or not 0 <= index <= 65535):
                raise SignalingError("protocol_error")
        return value

    async def command(self, handle, raw):
        acquired = False
        value = None
        try:
            peer = self._peer(handle)
            self._charge(peer, "publish", len(raw) if isinstance(raw, bytes) else 0)
            value = self._decode(raw)
            if handle in self._busy:
                raise SignalingError("busy")
            if value["seq"] != peer.sequence + 1:
                raise SignalingError("replayed")
            peer.sequence = value["seq"]
            self._busy.add(handle)
            acquired = True
            try:
                async with asyncio.timeout(self.limits.timeout_policy):
                    await self._command(handle, peer, value)
            except TimeoutError:
                raise SignalingError("unavailable") from None
        except SignalingError as exc:
            if value is not None:
                exc.sequence = value["seq"]
            self._rejected += 1
            raise
        except CapacityError:
            self._rejected += 1
            raise
        finally:
            if acquired:
                self._busy.discard(handle)

    async def _command(self, handle, peer, value):
        operation, seq = value["op"], value["seq"]
        if not await self._allowed(peer.principal, "join") or self._peer(handle) is not peer:
            raise SignalingError("unavailable")
        if operation == "ping":
            peer.expires = self._now() + self.limits.timeout_peer
            self._send(handle, {"op": "pong", "seq": seq})
            return
        if operation == "discover":
            found = []
            for other in tuple(self._peers.values()):
                if other is not peer and await self._mutual(peer, other, "discover"):
                    if other.public.id in self._peers:
                        found.append(other.public.id)
                    if len(found) == self.limits.max_discovery_results:
                        break
            self._peer(handle)
            self._send(handle, {"op": "peers", "seq": seq, "peers": found})
            return
        if operation == "offer":
            other = self._peers.get(value["to"])
            if other is None or other is peer or not await self._mutual(peer, other, "offer"):
                raise SignalingError("unavailable")
            if self._peer(handle) is not peer or self._peer(other.public.id) is not other:
                raise SignalingError("unavailable")
            if len(self._negotiations) >= self.limits.max_negotiations or any(sum(
                    participant in (item.initiator, item.recipient) for item in self._negotiations.values()) >=
                    self.limits.max_negotiations_per_peer for participant in (handle, other.public.id)):
                raise SignalingError("overloaded")
            key = uuid4().hex
            self._negotiations[key] = _Negotiation(handle, other.public.id,
                                                  self._now() + self.limits.timeout_negotiation)
            if not self._send(other.public.id, {"op": "offer", "negotiation": key, "from": handle,
                                               "description": value["description"]}, sender=handle):
                self._negotiations.pop(key, None)
                raise SignalingError("unavailable")
            self._forwarded += 1
            self._send(handle, {"op": "offered", "seq": seq, "negotiation": key, "to": other.public.id})
            return
        key = value["negotiation"]
        negotiation = self._negotiations.get(key)
        if negotiation is None or handle not in (negotiation.initiator, negotiation.recipient):
            raise SignalingError("unavailable")
        other_id = negotiation.recipient if handle == negotiation.initiator else negotiation.initiator
        other = self._peer(other_id)
        if not await self._mutual(peer, other, "signal"):
            self._negotiations.pop(key, None)
            raise SignalingError("unavailable")
        self._peer(handle)
        if self._negotiations.get(key) is not negotiation:
            raise SignalingError("unavailable")
        if operation == "cancel":
            del self._negotiations[key]
            self._send(other_id, {"op": "cancelled", "negotiation": key})
            self._send(handle, {"op": "cancelled", "seq": seq, "negotiation": key})
            return
        if operation == "answer":
            if handle != negotiation.recipient or negotiation.answered:
                raise SignalingError("unavailable")
            negotiation.answered = True
            packet = {"op": "answer", "negotiation": key, "from": handle, "description": value["description"]}
        else:
            count = negotiation.candidates.get(handle, 0)
            if count >= self.limits.max_candidates_per_peer:
                raise SignalingError("overloaded")
            negotiation.candidates[handle] = count + 1
            packet = {"op": "ice", "negotiation": key, "from": handle, "candidate": value["candidate"]}
        if not self._send(other_id, packet, sender=handle):
            self._negotiations.pop(key, None)
            raise SignalingError("unavailable")
        self._forwarded += 1
        self._send(handle, {"op": "sent", "seq": seq, "negotiation": key})

    async def outgoing(self, handle, message: Message):
        """Recheck grants/expiry immediately before exposing a queued payload."""
        peer = self._peer(handle)
        if not isinstance(message, Message) or message.channel != peer.channel:
            raise SignalingError("unavailable")
        value = json.loads(message.payload)
        async with asyncio.timeout(self.limits.timeout_policy):
            if not await self._allowed(peer.principal, "join"):
                raise SignalingError("unavailable")
            if value["op"] == "peers":
                visible = []
                for other_id in value["peers"]:
                    other = self._peers.get(other_id)
                    if other is not None and await self._mutual(peer, other, "discover"):
                        visible.append(other_id)
                value["peers"] = visible
            if value["op"] in ("offer", "answer", "ice"):
                item = self._negotiations.get(value["negotiation"])
                other = self._peers.get(value["from"])
                if item is None or other is None or handle not in (item.initiator, item.recipient):
                    return None
                if not await self._mutual(peer, other, "signal"):
                    self._negotiations.pop(value["negotiation"], None)
                    return None
                self.sweep()
                if self._negotiations.get(value["negotiation"]) is not item:
                    return None
        if self._peer(handle) is not peer:
            return None
        if value["op"] == "peers":
            value["peers"] = [other for other in value["peers"] if other in self._peers]
        self._charge(peer, "receive", len(message.payload))
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()

    def error(self, handle, code, *, sequence=None):
        if code not in {"protocol_error", "too_large", "unavailable", "overloaded", "replayed", "busy"}:
            code = "unavailable"
        value = {"op": "error", "code": code}
        if type(sequence) is int and 1 <= sequence <= 2**53 - 1:
            value["seq"] = sequence
        self._send(handle, value)

    def close(self):
        if self._closed:
            return
        for handle in tuple(self._peers):
            self.disconnect(handle)
        self.gateway.close()
        self._closed = True


class SignalingApp:
    """ASGI JSON signaling; authentication, origins and peer grants are explicit."""

    protocol = "serve-gateway.signaling.v1"

    def __init__(self, *, authenticate, authorize, allowed_origins, limits=None,
                 principal_policy=None, clock=time.monotonic):
        if not callable(authenticate) or not isinstance(allowed_origins, (tuple, list, set, frozenset)) or any(
                not isinstance(origin, str) or not origin or origin == "*" for origin in allowed_origins):
            raise ValueError("authentication and explicit non-wildcard origins are required")
        self.authenticate, self.allowed_origins = authenticate, frozenset(allowed_origins)
        self.signaling = Signaling(authorize=authorize, limits=limits, principal_policy=principal_policy, clock=clock)
        self.limits = self.signaling.limits
        self._stop, self._idle = asyncio.Event(), asyncio.Event()
        self._idle.set()
        self._active = set()
        self._started = False
        self._maintenance = None

    @property
    def ready(self):
        return self._started and not self._stop.is_set() and self.signaling.status.live

    @property
    def status(self):
        return self.signaling.status

    async def _maintain(self):
        try:
            while not self._stop.is_set():
                try:
                    await asyncio.wait_for(self._stop.wait(), self.limits.sweep_interval)
                except TimeoutError:
                    self.signaling.sweep()
        except Exception:
            self._stop.set()
            self.signaling.close()

    async def _lifespan(self, receive, send):
        try:
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    if self._started:
                        raise ValueError("signaling application is single-use")
                    self._started = True
                    self._maintenance = asyncio.create_task(self._maintain())
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await self._close()
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        finally:
            await self._close()

    async def _close(self):
        self._stop.set()
        self.signaling.close()
        try:
            await asyncio.wait_for(self._idle.wait(), self.limits.timeout_send)
        except TimeoutError:
            tasks = tuple(self._active)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._maintenance is not None:
            self._maintenance.cancel()
            await asyncio.gather(self._maintenance, return_exceptions=True)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 404, "headers": [(b"content-length", b"0")]})
            await send({"type": "http.response.body"})
            return
        if scope["type"] != "websocket":
            raise ValueError("unsupported ASGI scope")
        async def output(event):
            async with asyncio.timeout(self.limits.timeout_send):
                await send(event)
        if not self.ready or len(self._active) >= self.limits.max_peers:
            await output({"type": "websocket.close", "code": 1013})
            return
        task = asyncio.current_task()
        self._active.add(task)
        self._idle.clear()
        peer = None
        children = []
        accepted = denied = False
        closing = 1001
        async def deny(code):
            nonlocal denied
            denied = True
            await output({"type": "websocket.close", "code": code})
        try:
            async with asyncio.timeout(self.limits.timeout_policy):
                event = await receive()
            if event["type"] != "websocket.connect":
                closing = 1002
                return
            origins = [value.decode("latin1") for key, value in scope.get("headers", ()) if key.lower() == b"origin"]
            if len(origins) != 1 or origins[0] not in self.allowed_origins:
                await deny(1008)
                return
            offered = scope.get("subprotocols", ())
            if offered and self.protocol not in offered:
                await deny(1002)
                return
            try:
                async with asyncio.timeout(self.limits.timeout_policy):
                    principal = await self.authenticate(scope)
            except Exception:
                await deny(1008)
                return
            try:
                peer = await self.signaling.connect(principal)
            except SignalingError as exc:
                await deny(1013 if str(exc) == "overloaded" else 1008)
                return
            except Exception:
                await deny(1013)
                return
            if not self.ready:
                await deny(1013)
                return
            await output({"type": "websocket.accept", "subprotocol": self.protocol if offered else None})
            accepted = True
            async def incoming():
                while True:
                    event = await receive()
                    if event["type"] == "websocket.disconnect":
                        return
                    if event["type"] != "websocket.receive" or not isinstance(event.get("text"), str) or event.get("bytes") is not None:
                        raise SignalingError("protocol_error")
                    try:
                        raw = event["text"].encode("utf-8")
                    except UnicodeError:
                        raise SignalingError("protocol_error") from None
                    try:
                        await self.signaling.command(peer.id, raw)
                    except SignalingError as exc:
                        if str(exc) in ("protocol_error", "too_large", "overloaded"):
                            raise
                        self.signaling.error(peer.id, str(exc), sequence=exc.sequence)
            async def outgoing():
                while True:
                    message = await peer.connection.receive()
                    raw = await self.signaling.outgoing(peer.id, message)
                    if raw is not None:
                        await output({"type": "websocket.send", "text": raw.decode()})
            inbound, outbound = asyncio.create_task(incoming()), asyncio.create_task(outgoing())
            stopped = asyncio.create_task(self._stop.wait())
            children = [inbound, outbound, stopped]
            done, _ = await asyncio.wait(children, return_when=asyncio.FIRST_COMPLETED)
            for child in (inbound, outbound):
                if child in done:
                    await child
        except SignalingError as exc:
            closing = {"protocol_error": 1002, "too_large": 1009, "overloaded": 1013}.get(str(exc), 1008)
        except CapacityError:
            closing = 1013
        except ConnectionClosed:
            pass
        except (OSError, TimeoutError):
            closing = 1013
        except Exception:
            closing = 1011 if accepted else 1013
        finally:
            for child in children:
                child.cancel()
            await asyncio.gather(*children, return_exceptions=True)
            if peer is not None:
                self.signaling.disconnect(peer.id)
            if accepted or not denied:
                try:
                    await output({"type": "websocket.close", "code": closing})
                except (OSError, TimeoutError):
                    pass
            self._active.discard(task)
            if not self._active:
                self._idle.set()


__all__ = ["Signaling", "SignalingApp", "SignalingError", "SignalingLimits", "SignalingPeer", "SignalingStatus"]
