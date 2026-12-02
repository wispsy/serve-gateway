"""Transport-independent, bounded messaging primitives."""

from .gateway import CapacityError, Gateway, Limits
from .distribution import DistributionError, DistributionLimits, DistributionReport, IPCBridge, IPCBus, Invalidation, VersionedInvalidator
from .asgi import GatewayApp, NetworkLimits
from .sessions import CredentialPolicy, Presence, SessionError, SessionGateway, SessionLease, SessionMessage, SessionPolicy, TokenCredentials
from .models import Channel, Connection, ConnectionClosed, DeliveryReport, Message, Peer, Registry, Relay, Session, Subscription, Transport

__all__ = ["CapacityError", "Channel", "Connection", "ConnectionClosed", "DeliveryReport", "Gateway", "GatewayApp", "Limits", "NetworkLimits", "Message", "Peer", "Registry", "Relay", "Session", "Subscription", "Transport"]
__all__ += ["CredentialPolicy", "Presence", "SessionError", "SessionGateway", "SessionLease", "SessionMessage", "SessionPolicy", "TokenCredentials"]
__all__ += ["DistributionError", "DistributionLimits", "DistributionReport", "IPCBridge", "IPCBus", "Invalidation", "VersionedInvalidator"]


def main() -> None:
    from .cli import main as cli

    cli()
