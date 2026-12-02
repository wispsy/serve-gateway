# Cross-worker distribution over local IPC

`IPCBridge` adapts a dedicated authenticated bus exposing `IPCBus` to either `Gateway` or `SessionGateway`. Runtime imports remain independent. `serve_runner.IPCClient` implements the seam; other transports may implement the same contract. The caller creates/authenticates the bus, owns its final close, and reserves that client's receive stream and configured subscriptions exclusively for the bridge.

```python
from serve_gateway import IPCBridge, Limits, SessionGateway, VersionedInvalidator

gateway = SessionGateway(Limits(max_message_bytes=32768))
# bus = await IPCClient.connect(private_path, worker_id, worker_credential)
# Application-provided async callbacks:
# authorize_worker(worker_id, application_peer_id, channel) -> bool
# get_version(key) -> int | None
# invalidate(key, announced_version) -> None
bridge = IPCBridge(gateway, bus, ["updates"], authorize=authorize_worker,
                   on_message=VersionedInvalidator("updates", get_version=get_version,
                                                  invalidate=invalidate))
await bridge.start()
# Read current authoritative application state and reconcile missed versions.
bridge.mark_reconciled()
report = await bridge.publish("updates", payload, sender=connection_id)
# On owner shutdown: await bridge.close(); await bus.close(); gateway.close()
```

Pass `publisher=bridge.publish` to `GatewayApp(gateway, ...)` to route network publishes through IPC. Existing per-client authentication/origin/channel/receive policies still apply. The asynchronous publisher returns worker queue counts; a network `published` reply's overflow flag reflects broker worker-queue rejection. Subsequent receiver queue/callback failures can occur after that acknowledgement. Python applications must call `bridge.publish` for distributed publication; `gateway.publish` remains explicitly local. `gateway.deliver(Message(...))` preserves a trusted envelope's identity and is an internal adapter seam, not an authentication API.

## Ordering, identity and overflow

Channels are a fixed nonempty bounded list/tuple. Every bridge subscribes once per selected IPC channel, including the publisher's own worker. Publication reaches local subscribers only through that broker echo, avoiding a double local publish. A successful report acknowledges worker queue acceptance, not delivery to browsers, application processing or persistence.

Each binary envelope carries bounded version-one JSON metadata, the original message ID/application peer, the source worker, a new bridge epoch and a per-channel sequence. The worker claim must match the IPC-authenticated source. Explicit async worker/peer/channel authorization runs on publish and receive. Workers are trusted application principals: configure runner's endpoint credentials and channel policy as well as the bridge policy. Browser authentication never comes from a worker name. Malformed, spoofed or denied inbound envelopes stop that bridge, expose only a fixed failure reason and require reconciliation.

Each source epoch/channel retains broker arrival order; concurrent workers have no global total order. Receiver session sequence numbers remain local to that session and preserve message IDs in its replay history. Presence, credentials, sessions and replay remain process-local; route resumptions to their owning live worker. This adapter does not migrate sessions or provide distributed presence.

Deduplication uses `(authenticated worker, epoch, message ID)` with a TTL/count bound plus bounded per-stream sequence watermarks. Repeated/older sequences are dropped; a forward sequence gap sets `needs_reconciliation`. A first event after joining has no historical cursor. Deduplication cannot cover arbitrary historical replay after eviction/restart. A fresh application retry creates a new ID and may duplicate a side effect; cancelled/failed publications have an uncertain outcome and are never automatically retried.

Defaults: 64 KiB envelope, 2 KiB metadata, 128 selected channels, 16 pending publications, 4096 deduplication IDs with a 300-second TTL, 1024 stream watermarks and a 5-second operation/callback/cleanup deadline. Gateway payload plus the full metadata allowance and four-byte prefix must fit the envelope, and the envelope must fit the injected IPC client's payload limit. The example's 32 KiB gateway payload fits runner's default 64 KiB IPC payload. Larger values require explicitly coordinated frame budgets. No unbounded forwarding queue is added.

Broker rejection is returned in `DistributionReport` and sets reconciliation required. A full local connection queue disconnects that link, marks reconciliation required and leaves any bounded session replay for the session owner. `GatewayApp` then closes detached links; it does not claim downstream success from a worker acknowledgement. Queue limits and callback timeouts apply even during resumption. Bridge close cancels outstanding publications and its receive task, and unsubscribes within one cleanup deadline. Borrowed bus/gateway resources remain caller-owned.

## State reconciliation and lifecycle

Readiness starts false with `needs_reconciliation=True`. Reconcile current application state after subscriptions are active, then call `mark_reconciled()`. IPC failures, observed sequence gaps and overflows clear readiness. Consult `ready`, `failure`, `received`, `duplicates` and `overflows` from application health/diagnostics. A dead receive task cannot be marked reconciled; construct a new bus/bridge, authenticate, subscribe and reconcile again. There is no automatic retry/reconnect or broker replay. Maintain any required bus heartbeat within runner's configured idle deadline.

`Invalidation(key, version).encode()` carries a bounded key and nonnegative 63-bit version. `VersionedInvalidator` invokes application-owned `get_version`/`invalidate` only when the announced version is newer or unknown. It stores no durable version/cache/document state. The application owns atomic version comparisons, current-state reloads, concurrent writes and reconciliation after missed events. The event is a hint to reread authoritative state; it never becomes the persisted edit. Race-free reconciliation requires the application's own version/transaction policy while events remain subscribed.

## Verification

The default suite uses injected buses to cover original IDs/replay, duplicates/out-of-order/gaps, finite registries, forged worker provenance, authorization, malformed metadata, cancellation, queue overflow, startup rollback and ASGI publisher injection. No runner installation is required for these tests or the base package.

`uv run --locked --group qualification python scripts/qualify_ipc.py` uses a pinned development-only runner revision and real private Unix IPC. It checks independent processes, duplicate suppression, killed-worker rejoin, missed-event reconciliation from application-owned fixture state, authorization and saturation. Linux/macOS CI runs that profile. End-to-end Pretty Notebook state/realtime behavior remains GW-06.
