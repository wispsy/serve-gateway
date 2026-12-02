"""Immutable aggregate diagnostics without principals, channels or payloads."""

from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class GatewayStatus:
    live: bool
    peers: int
    sessions: int
    connections: int
    channels: int
    subscriptions: int
    queued: int
    delivered: int
    rejected: int
    replay_messages: int = 0
    replay_bytes: int = 0


@dataclass(frozen=True, slots=True)
class AppStatus:
    live: bool
    ready: bool
    connections: int
    accepted: int
    rejected: int
    failures: int
    gateway: GatewayStatus


@dataclass(frozen=True, slots=True)
class GatewayEvent:
    name: str
    status: GatewayStatus | AppStatus
    connection_id: str | None = None


def notify(observer, event):
    logger.debug(event.name, extra={'connection_id': event.connection_id,
                                  'connections': event.status.connections})
    if observer is not None:
        try:
            observer(event)
        except Exception:
            logger.error('Gateway observer failed')
