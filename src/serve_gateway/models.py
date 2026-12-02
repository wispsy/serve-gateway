"""Distinct identities, ephemeral messages and replaceable transport seams."""

import asyncio
from dataclasses import dataclass, field
from typing import Protocol
from uuid import uuid4


def identifier(value: str) -> None:
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("identifiers must contain 1-128 visible non-space characters")


@dataclass(frozen=True, slots=True)
class Peer:
    id: str

    def __post_init__(self) -> None:
        identifier(self.id)


@dataclass(frozen=True, slots=True)
class Session:
    peer_id: str
    id: str = field(default_factory=lambda: uuid4().hex)

    def __post_init__(self) -> None:
        identifier(self.peer_id)
        identifier(self.id)


@dataclass(frozen=True, slots=True)
class Channel:
    name: str

    def __post_init__(self) -> None:
        identifier(self.name)


@dataclass(frozen=True, slots=True)
class Message:
    channel: str
    payload: bytes
    peer_id: str | None = None
    id: str = field(default_factory=lambda: uuid4().hex)

    def __post_init__(self) -> None:
        identifier(self.channel)
        identifier(self.id)
        if self.peer_id is not None:
            identifier(self.peer_id)
        if not isinstance(self.payload, bytes):
            raise ValueError("payload must be immutable bytes")


@dataclass(frozen=True, slots=True)
class Subscription:
    connection_id: str
    channel: str


@dataclass(frozen=True, slots=True)
class DeliveryReport:
    delivered: tuple[str, ...]
    rejected: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PrincipalUsage:
    sessions: int
    connections: int
    subscriptions: int


class ConnectionClosed(OSError):
    """An in-memory connection has been disconnected."""


class Connection:
    def __init__(self, session_id: str, queue_size: int) -> None:
        self.id = uuid4().hex
        self.session_id = session_id
        self._queue: asyncio.Queue[Message] = asyncio.Queue(maxsize=queue_size)
        self._closed = asyncio.Event()

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    async def receive(self) -> Message:
        """Wait for one message; disconnect or cancellation may discard delivery."""
        if self.closed:
            raise ConnectionClosed("connection is closed")
        message = asyncio.create_task(self._queue.get())
        closed = asyncio.create_task(self._closed.wait())
        try:
            await asyncio.wait((message, closed), return_when=asyncio.FIRST_COMPLETED)
            if self.closed:
                raise ConnectionClosed("connection is closed")
            return message.result()
        finally:
            message.cancel()
            closed.cancel()
            await asyncio.gather(message, closed, return_exceptions=True)

    def _close(self) -> None:
        self._closed.set()
        while not self._queue.empty():
            self._queue.get_nowait()


class Transport(Protocol):
    async def send(self, message: Message) -> None: ...
    async def close(self) -> None: ...


class Registry(Protocol):
    def get_peer(self, peer_id: str) -> Peer | None: ...


class Relay(Protocol):
    def publish(self, channel: str, payload: bytes, *, sender: str | None = None) -> DeliveryReport: ...
