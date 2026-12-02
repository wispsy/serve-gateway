# Configuration, diagnostics and recovery

The base package uses only the standard library. `Config` composes immutable `Limits`, `NetworkLimits` and optional `SessionPolicy`, `PrincipalLimits` and `DistributionLimits`. `load_config(path, overrides={...})` accepts only the tables and fields below; per-table explicit overrides replace file values, and defaults fill absent fields. No implicit file, environment expansion, dynamic import, token or endpoint is loaded from TOML.

```toml
[gateway]
max_peers = 128
max_sessions = 128
max_connections = 256
queue_size = 16
max_message_bytes = 1024

[network]
max_connections = 128
timeout_policy = 2.0
timeout_send = 5.0

[sessions]
timeout_offline = 300.0
max_replay_messages = 64
max_replay_bytes = 262144

[principal]
max_connections = 4
command_burst = 64

[distribution]
max_envelope_bytes = 65536
max_pending = 16
```

Every field of the corresponding dataclass is available in its table. Omit optional tables to disable those configured policies; an empty optional table explicitly selects its defaults. Unknown fields/tables, wrong types, nonfinite deadlines and packet/envelope budgets too small for payload plus metadata fail before construction. `serve-gateway --config gateway.toml --check-config` checks without starting adapters. The demo also accepts `--config`.

## Explicit composition

```python
from serve_gateway import GatewayApp, QuotaPolicy, load_config

profile = load_config("gateway.toml")
gateway = profile.create_gateway(observer=record_event)
app = GatewayApp(
    gateway,
    authenticate=authenticate,
    authorize=authorize,
    allowed_origins=("https://client.example",),
    limits=profile.network,
    principal_policy=QuotaPolicy(profile.principal) if profile.principal else None,
    observer=record_event,
)
```

`authenticate`/`authorize` are explicit async application functions. `record_event` is a quick synchronous observer. Neither authentication code nor origin trust is supplied by capacity configuration. Run the standard ASGI callable on a chosen server, for example `uvicorn example:app --host 127.0.0.1 --port 8000 --lifespan on` with separately installed optional Uvicorn. The owner closes the borrowed gateway after server shutdown. A `GatewayApp` with no supplied gateway owns and closes its default instance. There are no imports of serve-asgi or serve-runner in the runtime package.

For distribution, inject an authenticated bus into `IPCBridge`, `authorize` each worker/peer/channel and pass `limits=profile.distribution`. Inject `publisher=bridge.publish` and `readiness=lambda: bridge.ready` into the app. The owner starts/stops the bridge and bus and reconciles application versions before `mark_reconciled()`. The bridge is single-use; replace it after receive failure. Do not expose local bus credentials or connection addresses through health endpoints.

## Health and telemetry

`gateway.status` is an immutable aggregate of lifecycle, peer/session/connection/channel/subscription counts, queued messages and cumulative delivered/rejected queue attempts. Session gateways also report retained replay messages/bytes. An offline replay entry is not counted as delivery to a live connection.

`app.status.live` remains true through dependency failures and draining; `ready` additionally requires an open gateway, no shutdown and a successful optional synchronous readiness callback. A false/erroring callback rejects new connections with 1013; it does not restart dependencies or forcibly stop existing links. Readiness functions must be quick, pure and nonblocking. Health routes, authentication and database checks remain application-owned; the default HTTP response is still 404.

App status includes active slots, accepted sessions, admission rejections and operational failures. Immutable `GatewayEvent` snapshots expose fixed names, aggregate counts and optional generated connection IDs for correlation. They exclude principal/channel names, payloads, credentials and arbitrary exception text. Inject an observer for metrics or tracing, using a separately bounded asynchronous exporter if needed. Callback exceptions are isolated and logged with a fixed message. Python logging under `serve_gateway` offers structured connection/count fields; exporting telemetry requires no mandatory backend. Do not use generated IDs as metric labels.

## Capacity and failure policy

Size all worker-local limits together. Connection queues consume at most `max_connections * queue_size * max_message_bytes` payload capacity plus object/transport overhead. Replay additionally consumes up to `max_sessions * max_replay_bytes`; packet, distribution, metadata and principal capacities add independent ceilings. Use [load receipts](load.md) and actual RSS/descriptor/queue measurements to qualify the intended workload. Quotas reduce abuse within an authenticated principal; they do not replace authorization.

[Session policy](sessions.md) owns TTL, credential rotation, replay windows, subscription revocation and offline eviction. [Distribution policy](distribution.md) owns ordering, deduplication and gaps. Local delivery is transient and may partially fan out. Overflow, disconnect/cancellation or process death can discard events. No exactly-once or durable application persistence guarantee is made.

## Recovery and operator exercises

1. Record artifact/configuration identity and sanitized aggregate health. Deny a cross-principal/private subscription and verify it fails before accepting traffic.
2. Stop or corrupt the injected bus in a staging exercise. Confirm the bridge requires reconciliation, the app stays live but unready and new clients are refused. Active publishers receive a bounded failure/1013; failure diagnostics omit adapter exception text.
3. Close the failed bridge, reconnect an authenticated bus and construct a replacement. Read authoritative application versions and refresh stale caches. Only then mark reconciled and admit new traffic. Recheck missed invalidations after every rejoin; in-memory deduplication is finite.
4. Reconnect within a session replay window and verify sequence/cursor behavior. On replay gap, expiry, revocation or process restart, authenticate again and fetch authoritative application state. Do not restore stale resume credentials or treat a gateway memory dump as a database backup.
5. Roll back to a retained artifact/configuration and reconcile again before readiness. Application database/state backup and migrations remain application-owned; reverting messaging cannot revert committed edits.

`tests/test_operations.py` exercises configuration boundaries, aggregate redaction, dependency failure/replacement and readiness recovery. `scripts/compare_gateway.py` exercises JSON/binary auth, quota, session replay and the operational profile on both server implementations from a normal installed package in CI. Linux/macOS source and isolated wheel/source checks retain the same base-runtime independence. No service provisioning or deployment is performed by these commands.
