"""Single-event-loop, process-local fan-out with explicit finite capacity."""

from dataclasses import dataclass, fields
from types import MappingProxyType

from .diagnostics import GatewayEvent, GatewayStatus, notify
from .models import Channel, Connection, DeliveryReport, Message, Peer, PrincipalUsage, Session, Subscription, identifier


class CapacityError(RuntimeError):
    """An operation would exceed a configured resource budget."""


@dataclass(frozen=True, slots=True)
class Limits:
    max_peers: int = 128
    max_sessions: int = 128
    max_connections: int = 256
    max_channels: int = 128
    max_subscriptions: int = 1024
    queue_size: int = 16
    max_message_bytes: int = 65_536

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{field.name} must be a positive integer")


class Gateway:
    def __init__(self, limits: Limits | None = None, *, observer=None) -> None:
        self.limits = limits or Limits()
        self._peers: dict[str, Peer] = {}
        self._sessions: dict[str, Session] = {}
        self._connections: dict[str, Connection] = {}
        self._channels: dict[str, set[str]] = {}
        self._subscriptions = 0
        self._closed = False
        self._observer = observer
        self._delivered = self._rejected = 0

    @property
    def status(self):
        return GatewayStatus(not self._closed, len(self._peers), len(self._sessions),
                             len(self._connections), len(self._channels), self._subscriptions,
                             sum(c._queue.qsize() for c in self._connections.values()),
                             self._delivered, self._rejected)

    def _emit(self, name):
        notify(self._observer, GatewayEvent(name, self.status))

    @property
    def peers(self):
        return MappingProxyType(self._peers)

    @property
    def sessions(self):
        return MappingProxyType(self._sessions)

    @property
    def connections(self):
        return MappingProxyType(self._connections)

    @property
    def channels(self) -> tuple[Channel, ...]:
        return tuple(Channel(name) for name in self._channels)

    def _check_open(self) -> None:
        if self._closed:
            raise RuntimeError("gateway is closed")

    def get_peer(self, peer_id: str) -> Peer | None:
        return self._peers.get(peer_id)

    def usage(self, peer_id: str) -> PrincipalUsage:
        identifier(peer_id)
        sessions = {session.id for session in self.sessions.values() if session.peer_id == peer_id}
        connections = {link.id for link in self.connections.values() if link.session_id in sessions}
        return PrincipalUsage(len(sessions), len(connections), sum(len(members & connections) for members in self._channels.values()))

    def has_subscription(self, connection_id: str, channel: str) -> bool:
        self._connections[connection_id]
        return connection_id in self._channels.get(channel, ())

    def open_session(self, peer_id: str) -> Session:
        self._check_open()
        identifier(peer_id)
        if len(self._sessions) >= self.limits.max_sessions:
            raise CapacityError("session limit reached")
        if peer_id not in self._peers and len(self._peers) >= self.limits.max_peers:
            raise CapacityError("peer limit reached")
        self._peers.setdefault(peer_id, Peer(peer_id))
        session = Session(peer_id)
        self._sessions[session.id] = session
        self._emit("session.opened")
        return session

    def connect(self, session_id: str) -> Connection:
        self._check_open()
        self._sessions[session_id]
        if len(self._connections) >= self.limits.max_connections:
            raise CapacityError("connection limit reached")
        connection = Connection(session_id, self.limits.queue_size)
        self._connections[connection.id] = connection
        self._emit("connection.opened")
        return connection

    def subscribe(self, connection_id: str, channel: str) -> Subscription:
        self._check_open()
        self._connections[connection_id]
        identifier(channel)
        members = self._channels.get(channel, set())
        if connection_id not in members:
            if self._subscriptions >= self.limits.max_subscriptions:
                raise CapacityError("subscription limit reached")
            if channel not in self._channels and len(self._channels) >= self.limits.max_channels:
                raise CapacityError("channel limit reached")
            self._channels.setdefault(channel, set()).add(connection_id)
            self._subscriptions += 1
        return Subscription(connection_id, channel)

    def unsubscribe(self, connection_id: str, channel: str) -> None:
        members = self._channels.get(channel)
        if members is not None and connection_id in members:
            members.remove(connection_id)
            self._subscriptions -= 1
            if not members:
                del self._channels[channel]

    def publish(self, channel: str, payload: bytes, *, sender: str | None = None) -> DeliveryReport:
        self._check_open()
        identifier(channel)
        if not isinstance(payload, bytes):
            raise ValueError("payload must be immutable bytes")
        if len(payload) > self.limits.max_message_bytes:
            raise CapacityError("message byte limit reached")
        peer_id = None
        if sender is not None:
            connection = self._connections[sender]
            peer_id = self._sessions[connection.session_id].peer_id
        message = Message(channel, payload, peer_id)
        return self.deliver(message)

    def deliver(self, message: Message) -> DeliveryReport:
        """Deliver a validated, trusted envelope without replacing its identity."""
        self._check_open()
        if not isinstance(message, Message):
            raise ValueError("message must be a Message")
        if len(message.payload) > self.limits.max_message_bytes:
            raise CapacityError("message byte limit reached")
        delivered, rejected = [], []
        for connection_id in sorted(self._channels.get(message.channel, ())):
            queue = self._connections[connection_id]._queue
            if queue.full():
                rejected.append(connection_id)
            else:
                queue.put_nowait(message)
                delivered.append(connection_id)
        self._delivered += len(delivered)
        self._rejected += len(rejected)
        self._emit("message.delivered")
        return DeliveryReport(tuple(delivered), tuple(rejected))

    def disconnect(self, connection_id: str) -> None:
        connection = self._connections.pop(connection_id)
        for channel in tuple(self._channels):
            self.unsubscribe(connection_id, channel)
        connection._close()
        self._emit("connection.closed")

    def close_session(self, session_id: str) -> None:
        session = self._sessions[session_id]
        for connection in tuple(self._connections.values()):
            if connection.session_id == session_id:
                self.disconnect(connection.id)
        del self._sessions[session_id]
        if not any(s.peer_id == session.peer_id for s in self._sessions.values()):
            del self._peers[session.peer_id]

    def close(self) -> None:
        for session_id in tuple(self._sessions):
            self.close_session(session_id)
        self._closed = True
        self._emit("gateway.closed")
