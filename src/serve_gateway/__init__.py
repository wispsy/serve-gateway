"""Transport-independent, bounded messaging primitives."""

from .gateway import CapacityError, Gateway, Limits
from .models import Channel, Connection, ConnectionClosed, DeliveryReport, Message, Peer, Registry, Relay, Session, Subscription, Transport

__all__ = ["CapacityError", "Channel", "Connection", "ConnectionClosed", "DeliveryReport", "Gateway", "Limits", "Message", "Peer", "Registry", "Relay", "Session", "Subscription", "Transport"]


def main() -> None:
    from .cli import main as cli

    cli()
