"""Bounded process-local sessions, rotating credentials and ordered replay."""

from collections import deque
from dataclasses import dataclass, field, fields, replace
import hashlib
import hmac
import math
import secrets
import time
from typing import Protocol

from .gateway import CapacityError, Gateway
from .models import Connection, DeliveryReport, Message, PrincipalUsage, Session, Subscription, identifier


class SessionError(ValueError):
    """A credential or replay cursor cannot resume a session."""


class CredentialPolicy(Protocol):
    def issue(self) -> str: ...
    def digest(self, token: str) -> bytes: ...


class TokenCredentials:
    def issue(self) -> str:
        return secrets.token_urlsafe(32)

    def digest(self, token: str) -> bytes:
        return hashlib.sha256(token.encode("ascii")).digest()


@dataclass(frozen=True, slots=True)
class SessionPolicy:
    timeout_offline: float = 300.0
    timeout_credential: float = 3600.0
    max_connections_per_session: int = 4
    max_subscriptions_per_session: int = 32
    max_replay_messages: int = 64
    max_replay_bytes: int = 262144
    evict_offline: bool = True

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith("timeout_"):
                if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                    raise ValueError("session deadlines must be finite and positive")
            elif item.name == "evict_offline":
                if type(value) is not bool:
                    raise ValueError("evict_offline must be a boolean")
            elif type(value) is not int or value <= 0:
                raise ValueError("session capacities must be positive integers")


@dataclass(frozen=True, slots=True)
class SessionMessage(Message):
    sequence: int = 1

    def __post_init__(self):
        Message.__post_init__(self)
        if type(self.sequence) is not int or self.sequence <= 0:
            raise ValueError("sequence must be a positive integer")


@dataclass(frozen=True, slots=True)
class SessionLease:
    session: Session
    connection: Connection
    token: str = field(repr=False)
    sequence: int = 0
    replay: tuple[SessionMessage, ...] = ()


@dataclass(frozen=True, slots=True)
class Presence:
    peer_id: str
    session_id: str
    connections: int
    expires_at: float | None


@dataclass(slots=True)
class _State:
    offline_since: float
    credential_until: float = 0
    digest: bytes = field(default=b"", repr=False)
    sequence: int = 0
    floor: int = 0
    replay_bytes: int = 0
    replay: deque = field(default_factory=deque)
    channels: set[str] = field(default_factory=set)


class SessionGateway(Gateway):
    """A Gateway whose subscriptions belong to sessions, not their connections.

    All operations run synchronously on one event loop. The inherited process
    limits bound identities/connections/channels and *logical* subscriptions.
    """

    def __init__(self, limits=None, *, policy=None, credentials=None, clock=time.monotonic, observer=None):
        super().__init__(limits, observer=observer)
        self.policy = policy or SessionPolicy()
        self.credentials = credentials or TokenCredentials()
        self.clock = clock
        self._states: dict[str, _State] = {}

    @property
    def status(self):
        return replace(super().status,
                       replay_messages=sum(len(s.replay) for s in self._states.values()),
                       replay_bytes=sum(s.replay_bytes for s in self._states.values()))

    def _links(self, session_id):
        return tuple(c for c in self._connections.values() if c.session_id == session_id)

    def sweep(self) -> tuple[str, ...]:
        now = self.clock()
        expired = tuple(sid for sid, state in self._states.items()
                        if not self._links(sid) and now - state.offline_since >= self.policy.timeout_offline)
        for sid in expired:
            self.close_session(sid)
        return expired

    @property
    def presence(self) -> tuple[Presence, ...]:
        self.sweep()
        return tuple(Presence(self._sessions[sid].peer_id, sid, len(self._links(sid)),
                              None if self._links(sid) else state.offline_since + self.policy.timeout_offline)
                     for sid, state in self._states.items())

    def open_session(self, peer_id: str) -> Session:
        self._check_open()
        identifier(peer_id)
        self.sweep()
        full = len(self.sessions) >= self.limits.max_sessions
        peer_full = peer_id not in self.peers and len(self.peers) >= self.limits.max_peers
        if self.policy.evict_offline and (full or peer_full):
            # Evict only if that single eviction can actually admit this peer.
            candidates = [sid for sid in self._states if not self._links(sid) and
                          (not peer_full or sum(s.peer_id == self._sessions[sid].peer_id
                                               for s in self.sessions.values()) == 1)]
            if candidates:
                self.close_session(min(candidates, key=lambda sid: self._states[sid].offline_since))
        session = super().open_session(peer_id)
        self._states[session.id] = _State(self.clock())
        return session

    def connect(self, session_id: str) -> Connection:
        self._check_open()
        self.sweep()
        self._states[session_id]
        if len(self._links(session_id)) >= self.policy.max_connections_per_session:
            raise CapacityError("session connection limit reached")
        return super().connect(session_id)

    def _token(self):
        token = self.credentials.issue()
        self._validate_token(token)
        digest = self.credentials.digest(token)
        if not isinstance(digest, bytes) or not digest:
            raise ValueError("credential policy must return a nonempty bytes digest")
        return token, digest

    @staticmethod
    def _validate_token(token):
        if not isinstance(token, str) or not 32 <= len(token) <= 256 or any(not 33 <= ord(c) <= 126 for c in token):
            raise SessionError("resume_denied")

    def create(self, peer_id: str) -> SessionLease:
        token, digest = self._token()
        # Do not evict an existing session when no connection could be admitted.
        if len(self.connections) >= self.limits.max_connections:
            raise CapacityError("connection limit reached")
        session = self.open_session(peer_id)
        try:
            connection = self.connect(session.id)
        except BaseException:
            self.close_session(session.id)
            raise
        state = self._states[session.id]
        state.digest, state.credential_until = digest, self.clock() + self.policy.timeout_credential
        return SessionLease(session, connection, token)

    def resume(self, peer_id: str, session_id: str, token: str, last_seen: int) -> SessionLease:
        self._check_open()
        self.sweep()
        identifier(peer_id)
        identifier(session_id)
        self._validate_token(token)
        state, session = self._states.get(session_id), self.sessions.get(session_id)
        try:
            valid = state is not None and session.peer_id == peer_id and self.clock() < state.credential_until and \
                hmac.compare_digest(state.digest, self.credentials.digest(token))
        except (ValueError, TypeError, UnicodeError):
            valid = False
        if not valid:
            raise SessionError("resume_denied")
        if type(last_seen) is not int or not 0 <= last_seen <= state.sequence:
            raise SessionError("invalid_cursor")
        if last_seen < state.floor:
            raise SessionError("replay_gap")
        token, digest = self._token()
        connection = self.connect(session_id)
        state.digest, state.credential_until = digest, self.clock() + self.policy.timeout_credential
        return SessionLease(session, connection, token, state.sequence,
                            tuple(m for m in state.replay if m.sequence > last_seen))

    def subscriptions(self, session_id: str) -> tuple[str, ...]:
        return tuple(sorted(self._states[session_id].channels))

    def usage(self, peer_id: str) -> PrincipalUsage:
        base = super().usage(peer_id)
        subscriptions = sum(len(self._states[session.id].channels) for session in self.sessions.values() if session.peer_id == peer_id)
        return PrincipalUsage(base.sessions, base.connections, subscriptions)

    def has_subscription(self, connection_id: str, channel: str) -> bool:
        return channel in self._states[self.connections[connection_id].session_id].channels

    def subscribe(self, connection_id: str, channel: str) -> Subscription:
        self._check_open()
        state = self._states[self.connections[connection_id].session_id]
        identifier(channel)
        if channel not in state.channels:
            if self._subscriptions >= self.limits.max_subscriptions or len(state.channels) >= self.policy.max_subscriptions_per_session:
                raise CapacityError("subscription limit reached")
            if channel not in self._channels and len(self._channels) >= self.limits.max_channels:
                raise CapacityError("channel limit reached")
            state.channels.add(channel)
            self._channels.setdefault(channel, set()).add(self.connections[connection_id].session_id)
            self._subscriptions += 1
        return Subscription(connection_id, channel)

    def unsubscribe(self, connection_id: str, channel: str) -> None:
        self.remove_subscription(self.connections[connection_id].session_id, channel)

    def remove_subscription(self, session_id: str, channel: str) -> None:
        state = self._states[session_id]
        if channel in state.channels:
            state.channels.remove(channel)
            self._channels[channel].remove(session_id)
            self._subscriptions -= 1
            if not self._channels[channel]:
                del self._channels[channel]
            # Revoked/unsubscribed content must not survive into a later resume.
            state.replay = deque(m for m in state.replay if m.channel != channel)
            state.replay_bytes = sum(len(m.payload) for m in state.replay)
            for connection in self._links(session_id):
                retained = []
                while not connection._queue.empty():
                    message = connection._queue.get_nowait()
                    if message.channel != channel:
                        retained.append(message)
                for message in retained:
                    connection._queue.put_nowait(message)

    def publish(self, channel: str, payload: bytes, *, sender: str | None = None) -> DeliveryReport:
        self._check_open()
        identifier(channel)
        if not isinstance(payload, bytes):
            raise ValueError("payload must be immutable bytes")
        if len(payload) > self.limits.max_message_bytes:
            raise CapacityError("message byte limit reached")
        peer = None if sender is None else self.sessions[self.connections[sender].session_id].peer_id
        self.sweep()
        envelope = Message(channel, payload, peer)
        return self.deliver(envelope)

    def deliver(self, envelope: Message) -> DeliveryReport:
        """Retain remote identity while assigning local recipient sequences."""
        self._check_open()
        if not isinstance(envelope, Message):
            raise ValueError("message must be a Message")
        if len(envelope.payload) > self.limits.max_message_bytes:
            raise CapacityError("message byte limit reached")
        self.sweep()
        channel, payload, peer = envelope.channel, envelope.payload, envelope.peer_id
        delivered, rejected = [], []
        for sid in sorted(self._channels.get(channel, ())):
            state = self._states[sid]
            state.sequence += 1
            message = SessionMessage(channel, payload, peer, envelope.id, state.sequence)
            state.replay.append(message)
            state.replay_bytes += len(payload)
            while len(state.replay) > self.policy.max_replay_messages or state.replay_bytes > self.policy.max_replay_bytes:
                dropped = state.replay.popleft()
                state.replay_bytes -= len(dropped.payload)
                state.floor = dropped.sequence
            for connection in self._links(sid):
                if connection._queue.full():
                    rejected.append(connection.id)
                else:
                    connection._queue.put_nowait(message)
                    delivered.append(connection.id)
        self._delivered += len(delivered)
        self._rejected += len(rejected)
        self._emit("message.delivered")
        return DeliveryReport(tuple(delivered), tuple(rejected))

    def disconnect(self, connection_id: str) -> None:
        connection = self._connections.pop(connection_id)
        connection._close()
        if not self._links(connection.session_id):
            self._states[connection.session_id].offline_since = self.clock()
        self._emit("connection.closed")

    def close_session(self, session_id: str) -> None:
        for channel in tuple(self._states[session_id].channels):
            self.remove_subscription(session_id, channel)
        super().close_session(session_id)
        del self._states[session_id]

    def revoke(self, session_id: str) -> None:
        """Drop credentials, replay, subscriptions and every live connection."""
        self.close_session(session_id)
