# Bounded in-memory messaging

The [optional STUN foundation](stun.md) begins the separately qualified first-party relay track; stable messaging exports remain independent.

[Authenticated UDP relaying](turn.md) defines credential admission, allocation leases, peer policy, finite capacity and socket ownership.

[Native endpoint feasibility](native-endpoints.md) compares an optional DTLS binding with a compiled OpenSSL wrapper and records the remaining data-only endpoint decision.

The initial gateway is process-local, ephemeral and used in one event loop. A peer is an identity, a session is a logical interaction and a connection has a bounded receive queue. Sessions survive individual connection closure until explicitly closed. The in-memory API itself has no authentication or persistence. The optional ASGI adapter supplies injected authentication/authorization and bounded JSON/binary messaging.

```python
import asyncio
from serve_gateway import Gateway, Limits

async def example():
    gateway = Gateway(Limits(queue_size=8))
    try:
        session = gateway.open_session("example")
        connection = gateway.connect(session.id)
        gateway.subscribe(connection.id, "updates")
        report = gateway.publish("updates", b"hello", sender=connection.id)
        print(report, (await connection.receive()).payload)
    finally:
        gateway.close()

asyncio.run(example())
```

Run `uv run serve-gateway --demo` for a complete bounded example. Registry/Transport/Relay protocols define replaceable seams; the base implementation never imports a server or supervisor.

## Delivery and capacity

Messages carry immutable bytes, a channel, optional source peer and a generated ID. IDs distinguish messages; they do not promise deduplication or durable delivery. `publish` synchronously attempts every subscriber queue without blocking. Its DeliveryReport lists accepted and rejected connection IDs; a full queue rejects that delivery while other subscribers may succeed. The caller decides whether and how to retry. Per-connection accepted message order follows publish order. Cancellation/disconnect may discard an in-flight delivery; there are no acknowledgements, replay or exactly-once guarantees.

Defaults bound peers/sessions/channels to 128 each, connections to 256, total subscriptions to 1024, queue slots to 16 per connection and payloads to 64 KiB. Identifiers have 1-128 characters without ASCII whitespace/control characters. Positive integer budgets reject booleans. CapacityError rejects registrations, subscriptions or oversized messages before mutation. Subscribing twice is idempotent; no hidden backlog is created.

Disconnect releases subscriptions, discards queued messages and wakes all receive waiters with ConnectionClosed. Closing a session disconnects its connections; the last session removes its peer. Closing a gateway releases all registrations. Missing IDs raise KeyError. The base Gateway owner closes sessions explicitly. The optional [SessionGateway](sessions.md) supplies expiry, presence, persistent session subscriptions and bounded replay; cross-worker distribution remains separate. Peer IDs are supplied by the caller and are not authenticated identities. Apply authorization before exposing messaging to untrusted clients.

See [development and releases](development.md) and the [implementation plan](../IMPLEMENTATION_PLAN.md).

[Initial developer qualification](qualification-v0.1.md) records the foundation release-review scope and reproduction commands.

[ASGI network messaging](asgi.md) defines authentication/origin policy, envelopes, backpressure and interoperability.

[Resumable sessions](sessions.md) defines credentials, replay cursors, presence, expiry and subscription revocation.

[Cross-worker distribution](distribution.md) defines the optional authenticated IPC seam, finite deduplication and application-owned version reconciliation.

[Pretty Notebook shared-state qualification](prettynb.md) records actual application clients, optional cache invalidation, worker rejoin and messaging rollback.

[Gateway security and abuse policy](security.md) covers principal quotas, identity/replay threats, redacted failures and seeded regression gates.

[Sustained messaging load](load.md) defines mixed fan-out, slow-consumer, reconnect and cross-worker workloads with finite regression gates.

[Configuration, diagnostics and recovery](operations.md) covers strict typed profiles, aggregate events, liveness/readiness and reconciled adapter replacement.

[Core compatibility and guarantees](stability.md) records the v1 API, delivery/recovery contract and qualification evidence requirements.

[Optional browser discovery and signaling](signaling.md) provides authorized opaque peer discovery and bounded browser-native offer/answer/ICE forwarding through gateway channels.
