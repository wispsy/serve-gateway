"""Versioned messaging over a standard ASGI WebSocket application."""

import asyncio
import base64
from dataclasses import dataclass, fields
import json
import math
import logging
import inspect
import struct

from .diagnostics import AppStatus, GatewayEvent, notify
from .gateway import CapacityError, Gateway
from .models import ConnectionClosed, identifier
from .sessions import SessionError, SessionGateway, SessionMessage
from .policy import PrincipalLimits

MAGIC = b"SGW1"
logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class NetworkLimits:
    max_connections: int = 128
    max_packet_bytes: int = 131072
    max_metadata_bytes: int = 4096
    timeout_policy: float = 2.0
    timeout_send: float = 5.0
    timeout_idle: float = 300.0

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith("timeout_"):
                if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                    raise ValueError("network deadlines must be finite and positive")
            elif type(value) is not int or value <= 0:
                raise ValueError("network capacities must be positive integers")
        if self.max_metadata_bytes > 65535:
            raise ValueError("binary metadata must fit the version-one length field")


class EnvelopeError(ValueError):
    def __init__(self, code=1002):
        self.code = code


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise EnvelopeError()
        result[key] = value
    return result


def _constant(value):
    raise EnvelopeError()


def decode(event, limits, *, session_handshake=False):
    binary = event.get("bytes")
    text = event.get("text")
    if (binary is None) == (text is None):
        raise EnvelopeError()
    raw = binary if binary is not None else text.encode("utf-8")
    if len(raw) > limits.max_packet_bytes:
        raise EnvelopeError(1009)
    payload = None
    if binary is not None:
        if len(raw) < 6 or raw[:4] != MAGIC:
            raise EnvelopeError(1003)
        length = struct.unpack("!H", raw[4:6])[0]
        if length > limits.max_metadata_bytes or 6 + length > len(raw):
            raise EnvelopeError(1009)
        payload, raw = raw[6 + length:], raw[6:6 + length]
    try:
        value = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise EnvelopeError() from exc
    if not isinstance(value, dict) or type(value.get("v")) is not int or value["v"] != 1:
        raise EnvelopeError()
    operation = value.get("op")
    if session_handshake:
        if payload:
            raise EnvelopeError()
        if operation == "open" and set(value) == {"v", "op"}:
            return value, None
        if operation == "resume" and set(value) == {"v", "op", "session", "token", "last_seen"}:
            try:
                identifier(value["session"])
                SessionGateway._validate_token(value["token"])
            except ValueError as exc:
                raise EnvelopeError() from exc
            if type(value["last_seen"]) is not int or value["last_seen"] < 0:
                raise EnvelopeError()
            return value, None
        raise EnvelopeError()
    if operation not in ("subscribe", "unsubscribe", "publish"):
        raise EnvelopeError()
    allowed = {"v", "op", "channel", "request_id"} | ({"data"} if operation == "publish" and binary is None else set())
    if set(value) - allowed or "channel" not in value:
        raise EnvelopeError()
    try:
        identifier(value["channel"])
        if "request_id" in value:
            identifier(value["request_id"])
    except ValueError as exc:
        raise EnvelopeError() from exc
    if operation == "publish":
        if binary is None:
            try:
                payload = base64.b64decode(value["data"], validate=True)
            except (KeyError, ValueError, TypeError) as exc:
                raise EnvelopeError(1003) from exc
    elif payload:
        raise EnvelopeError()
    return value, payload


def encode(value, limits, *, payload=None, binary=False):
    if payload is not None and not binary:
        value = value | {"data": base64.b64encode(payload).decode()}
    raw = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    if binary:
        if len(raw) > limits.max_metadata_bytes:
            raise EnvelopeError(1009)
        raw = MAGIC + struct.pack("!H", len(raw)) + raw + (payload or b"")
    if len(raw) > limits.max_packet_bytes:
        raise EnvelopeError(1009)
    return {"type": "websocket.send", "bytes": raw} if binary else {"type": "websocket.send", "text": raw.decode()}


class GatewayApp:
    def __init__(self, gateway=None, *, authenticate, authorize, allowed_origins=(), allow_missing_origin=False, limits=None, publisher=None, principal_policy=None, observer=None, readiness=None):
        if not callable(authenticate) or not callable(authorize):
            raise ValueError("explicit asynchronous authentication and authorization callbacks are required")
        self.gateway = gateway if gateway is not None else Gateway()
        self.publisher = publisher
        if principal_policy is not None and (not isinstance(getattr(principal_policy, "limits", None), PrincipalLimits) or
                any(not callable(getattr(principal_policy, method, None)) or inspect.iscoroutinefunction(getattr(principal_policy, method)) for method in ("connect", "allow", "disconnect"))):
            raise ValueError("principal_policy requires typed limits and synchronous lifecycle/allow hooks")
        self.principal_policy = principal_policy
        self._owns_gateway = gateway is None
        self.authenticate, self.authorize = authenticate, authorize
        self.allowed_origins = frozenset(allowed_origins)
        self.allow_missing_origin = allow_missing_origin
        self.limits = limits or NetworkLimits()
        if self.limits.max_packet_bytes < 4 * ((self.gateway.limits.max_message_bytes + 2) // 3) + self.limits.max_metadata_bytes + 6:
            raise ValueError("packet budget must fit the gateway payload and encoded metadata")
        self._active = {}
        self._slots = 0
        self._shutdown = asyncio.Event()
        if readiness is not None and (not callable(readiness) or inspect.iscoroutinefunction(readiness)):
            raise ValueError("readiness must be a synchronous callable")
        self._readiness = readiness
        self._observer = observer
        self._live = True
        self._accepted = self._rejected = self._failures = 0

    @property
    def status(self):
        live = self._live
        ready = live and not self._shutdown.is_set() and self.gateway.status.live
        if ready and self._readiness is not None:
            try:
                ready = self._readiness() is True
            except Exception:
                ready = False
        return AppStatus(live, ready, self._slots, self._accepted, self._rejected,
                         self._failures, self.gateway.status)

    def _emit(self, name, connection_id=None):
        notify(self._observer, GatewayEvent(name, self.status, connection_id))

    async def _allowed(self, peer, action, channel):
        try:
            async with asyncio.timeout(self.limits.timeout_policy):
                return await self.authorize(peer, action, channel) is True
        except Exception:
            return False

    def _principal_allow(self, peer, action, channel=None, size=0):
        if self.principal_policy is not None:
            try:
                allowed = self.principal_policy.allow(peer, action, channel, size) is True
            except Exception:
                allowed = False
            if not allowed:
                raise CapacityError("principal budget rejected")

    def _principal_usage(self, peer, *, opening=False, connection=None, channel=None):
        if self.principal_policy is None:
            return
        if isinstance(self.gateway, SessionGateway):
            self.gateway.sweep()
        usage, limits = self.gateway.usage(peer), self.principal_policy.limits
        if opening and usage.sessions >= limits.max_sessions:
            raise CapacityError("principal session limit")
        if connection is None and usage.connections >= limits.max_connections:
            raise CapacityError("principal connection limit")
        if channel is not None and not self.gateway.has_subscription(connection, channel) and usage.subscriptions >= limits.max_subscriptions:
            raise CapacityError("principal subscription limit")

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    self._emit("app.started")
                    await send({"type": "lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    self._shutdown.set()
                    self._emit("app.draining")
                    if self._owns_gateway:
                        self.gateway.close()
                    async with asyncio.timeout(self.limits.timeout_send):
                        while self._slots:
                            await asyncio.sleep(0.01)
                    self._live = False
                    self._emit("app.stopped")
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 404, "headers": [(b"content-length", b"0")]})
            await send({"type": "http.response.body"})
            return
        if scope["type"] != "websocket":
            raise ValueError("unsupported ASGI scope")
        async def deny(code=1008):
            self._rejected += 1
            self._emit("connection.rejected")
            try:
                async with asyncio.timeout(self.limits.timeout_send):
                    await send({"type": "websocket.close", "code": code})
            except (OSError, TimeoutError):
                pass
        if not self.status.ready or self._slots >= self.limits.max_connections:
            await deny(1013)
            return
        self._slots += 1
        session = connection = None
        children = []
        accepted = False
        principal_attached = False
        peer = None
        closing = None
        lock = asyncio.Lock()
        async def output(event):
            async with asyncio.timeout(self.limits.timeout_send):
                async with lock:
                    await send(event)
        try:
            async with asyncio.timeout(self.limits.timeout_policy):
                event = await receive()
            if event["type"] != "websocket.connect":
                return
            origins = [v.decode("latin1") for k, v in scope.get("headers", []) if k.lower() == b"origin"]
            if len(origins) > 1 or origins and origins[0] not in self.allowed_origins or not origins and not self.allow_missing_origin:
                await deny()
                return
            try:
                async with asyncio.timeout(self.limits.timeout_policy):
                    peer = await self.authenticate(scope)
                identifier(peer)
            except Exception:
                await deny()
                return
            if self._shutdown.is_set():
                await deny(1013)
                return
            if self.principal_policy is not None:
                try:
                    principal_attached = self.principal_policy.connect(peer) is True
                except Exception:
                    principal_attached = False
                if not principal_attached:
                    raise CapacityError("principal admission rejected")
            offered = scope.get("subprotocols", [])
            protocol = next((p for p in ("serve-gateway.v1.binary", "serve-gateway.v1") if p in offered), None)
            if offered and protocol is None:
                await deny(1002)
                return
            binary = protocol == "serve-gateway.v1.binary"
            await output({"type": "websocket.accept", "subprotocol": protocol})
            accepted = True
            async def emit(value, payload=None):
                await output(encode(value, self.limits, payload=payload, binary=binary))
            resumable = isinstance(self.gateway, SessionGateway)
            lease = None
            overloaded = asyncio.Event()
            if resumable:
                await emit({"v": 1, "op": "session_required"})
                hello, stopped = asyncio.create_task(receive()), asyncio.create_task(self._shutdown.wait())
                children = [hello, stopped]
                try:
                    async with asyncio.timeout(self.limits.timeout_policy):
                        done, _ = await asyncio.wait(children, return_when=asyncio.FIRST_COMPLETED)
                    if stopped in done:
                        closing = 1001
                        return
                    event = hello.result()
                finally:
                    for child in children:
                        child.cancel()
                    await asyncio.gather(*children, return_exceptions=True)
                    children = []
                if event["type"] == "websocket.disconnect":
                    return
                if event["type"] != "websocket.receive":
                    raise EnvelopeError()
                value, _ = decode(event, self.limits, session_handshake=True)
                if self._shutdown.is_set():
                    closing = 1001
                    return
                if value["op"] == "open":
                    self._principal_allow(peer, "open")
                    self._principal_usage(peer, opening=True)
                    lease = self.gateway.create(peer)
                else:
                    self._principal_allow(peer, "resume")
                    self._principal_usage(peer)
                    lease = self.gateway.resume(peer, value["session"], value["token"], value["last_seen"])
                session, connection = lease.session, lease.connection
                self._active[connection.id] = overloaded
                for channel in self.gateway.subscriptions(session.id):
                    allowed = await self._allowed(peer, "subscribe", channel)
                    if connection.closed:
                        raise ConnectionClosed()
                    if not allowed:
                        self.gateway.remove_subscription(session.id, channel)
            else:
                self._principal_allow(peer, "open")
                self._principal_usage(peer, opening=True)
                session = self.gateway.open_session(peer)
                connection = self.gateway.connect(session.id)
            self._active[connection.id] = overloaded
            self._accepted += 1
            self._emit("connection.accepted", connection.id)
            if lease is None:
                await emit({"v": 1, "op": "connected", "session": session.id})
            else:
                await emit({"v": 1, "op": "connected" if value["op"] == "open" else "resumed",
                            "session": session.id, "token": lease.token, "sequence": lease.sequence})

            async def deliver(message):
                if self._shutdown.is_set():
                    raise ConnectionClosed()
                if connection.closed:
                    raise ConnectionClosed()
                self._principal_allow(peer, "receive", message.channel, len(message.payload))
                if resumable and message.channel not in self.gateway.subscriptions(session.id):
                    return
                if not await self._allowed(peer, "receive", message.channel):
                    if not connection.closed:
                        self.gateway.unsubscribe(connection.id, message.channel)
                    await emit({"v": 1, "op": "error", "code": "forbidden"})
                    return
                if connection.closed:
                    raise ConnectionClosed()
                if resumable and message.channel not in self.gateway.subscriptions(session.id):
                    return
                metadata = {"v": 1, "op": "message", "id": message.id, "peer": message.peer_id, "channel": message.channel}
                if isinstance(message, SessionMessage):
                    metadata["sequence"] = message.sequence
                await emit(metadata, message.payload)

            if lease is not None:
                for message in lease.replay:
                    await deliver(message)
            lease = None
            if resumable:
                del value
            async def incoming():
                while True:
                    async with asyncio.timeout(self.limits.timeout_idle):
                        event = await receive()
                    if event["type"] == "websocket.disconnect":
                        return
                    if event["type"] != "websocket.receive":
                        raise EnvelopeError()
                    value, payload = decode(event, self.limits)
                    operation, channel = value["op"], value["channel"]
                    self._principal_allow(peer, operation, channel, len(payload) if payload is not None else 0)
                    reply = {"v": 1, "request_id": value.get("request_id")}
                    allowed = await self._allowed(peer, operation, channel)
                    if connection.closed:
                        raise ConnectionClosed()
                    if not allowed:
                        await emit(reply | {"op": "error", "code": "forbidden"})
                        continue
                    if operation == "subscribe":
                        self._principal_usage(peer, connection=connection.id, channel=channel)
                        self.gateway.subscribe(connection.id, channel)
                        await emit(reply | {"op": "subscribed", "channel": channel})
                    elif operation == "unsubscribe":
                        self.gateway.unsubscribe(connection.id, channel)
                        await emit(reply | {"op": "unsubscribed", "channel": channel})
                    else:
                        if len(payload) > self.gateway.limits.max_message_bytes:
                            raise EnvelopeError(1009)
                        if self.publisher is None:
                            report = self.gateway.publish(channel, payload, sender=connection.id)
                            for rejected in report.rejected:
                                if rejected in self._active:
                                    self._active[rejected].set()
                        else:
                            async with asyncio.timeout(self.limits.timeout_send):
                                report = await self.publisher(channel, payload, sender=connection.id)
                        self._emit("message.published", connection.id)
                        await emit(reply | {"op": "published", "overflow": bool(report.rejected)})
            async def outgoing():
                while True:
                    await deliver(await connection.receive())
            inbound, outbound = asyncio.create_task(incoming()), asyncio.create_task(outgoing())
            shutdown, overflow = asyncio.create_task(self._shutdown.wait()), asyncio.create_task(overloaded.wait())
            children = [inbound, outbound, shutdown, overflow]
            done, _ = await asyncio.wait(children, return_when=asyncio.FIRST_COMPLETED)
            if shutdown in done:
                closing = 1001
            elif overflow in done:
                closing = 1013
            for task in (inbound, outbound):
                if task in done:
                    try:
                        await task
                    except EnvelopeError as exc:
                        closing = exc.code
                    except CapacityError:
                        closing = 1013
                    except ConnectionClosed:
                        closing = 1001
                    except TimeoutError:
                        closing = 1013
                    except OSError:
                        self._failures += 1
                        self._emit("adapter.unavailable", connection.id)
                        closing = 1013
        except CapacityError:
            if not accepted:
                await deny(1013)
            else:
                closing = 1013
        except EnvelopeError as exc:
            if accepted:
                closing = exc.code
            else:
                await deny(exc.code)
        except SessionError as exc:
            code = str(exc)
            known = code in ("resume_denied", "invalid_cursor", "replay_gap")
            await emit({"v": 1, "op": "error", "code": code if known else "session_unavailable"})
            closing = 1008 if known else 1013
        except ConnectionClosed:
            closing = 1001
        except (OSError, TimeoutError):
            self._failures += 1
            self._emit("adapter.unavailable", connection.id if connection else None)
            if accepted:
                closing = 1013
            else:
                await deny()
        except Exception:
            self._failures += 1
            self._emit("operation.failed", connection.id if connection else None)
            logger.error("Gateway operation failed")
            if accepted:
                closing = 1011
            else:
                await deny(1013)
        finally:
            for task in children:
                task.cancel()
            await asyncio.gather(*children, return_exceptions=True)
            if connection is not None:
                self._active.pop(connection.id, None)
            if session is not None and session.id in self.gateway.sessions:
                if isinstance(self.gateway, SessionGateway):
                    if connection is not None and connection.id in self.gateway.connections:
                        self.gateway.disconnect(connection.id)
                else:
                    self.gateway.close_session(session.id)
            if closing is not None and accepted:
                try:
                    await output({"type": "websocket.close", "code": closing})
                except (OSError, TimeoutError):
                    pass
            self._slots -= 1
            self._emit("connection.closed", connection.id if connection else None)
            if principal_attached:
                try:
                    self.principal_policy.disconnect(peer)
                except Exception:
                    logger.error("Principal policy cleanup failed")
