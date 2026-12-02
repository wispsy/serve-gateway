# Gateway security and abuse policy

The gateway supplies bounded transport-independent state and explicit policy seams. Authentication, grants, current authorization and durable application state belong to the caller. A Python caller with access to Gateway/SessionGateway is trusted to supply identities and apply policy; exposing registry/transport methods directly to an untrusted network is outside that boundary.

## Threat model and controls

| Boundary | Control and qualification |
| --- | --- |
| Forged peer identity | Network envelopes cannot supply a peer; GatewayApp uses the authenticated principal. IPC envelope provenance must match the bus-authenticated worker, followed by explicit worker/peer/channel authorization. |
| Unauthorized subscriptions/content | Explicit origin, authentication and channel callbacks; authorization runs on each operation, resumed subscription and outbound/replayed message. Session/channel revocation removes retained/queued content. Bytes already sent cannot be recalled. |
| Credential replay | Peer-bound rotating resume credentials, bounded replay cursors and expiry; stale/revoked tokens fail closed. Request IDs correlate commands and do not deduplicate application side effects. |
| Principal exhaustion | An injected PrincipalPolicy bounds active connections, retained sessions, subscriptions, commands and payload work per principal, in addition to existing global budgets. |
| Reconnect storms | Quota state survives disconnect until inactive TTL; reconnecting spends the same command window. Registry capacity refuses new identities instead of evicting active ones. |
| Malformed envelopes | Strict version/type/field/base64/binary bounds, duplicate-field and non-finite-number refusal, finite decode inputs and seeded fuzz regression gates. |
| Diagnostic leakage | Aggregate principal status has no principal/channel/token values. Provider failures emit fixed codes/messages; exception text is not serialized or logged. Fixture credentials/private application logs never enter security receipts. |
| Discovery/signaling abuse | The optional [signaling layer](signaling.md) requires mutually authorized opaque discovery, fixed negotiation/peer expiry, sequence and candidate budgets, and current grant checks before queued output. SDP/ICE is disclosed only to authorized participants; relay/native scope retains its approval gates. |

GatewayApp does not infer trusted origins from proxy headers. Socket/proxy trust belongs to the selected ASGI server/ingress; allowed origins are explicit application policy. TLS and operating-system isolation also remain with their owners. Per-principal quotas cannot authenticate a principal or replace a tenant/channel permission check.

## Injecting quotas

```python
from serve_gateway import GatewayApp, PrincipalLimits, QuotaPolicy

policy = QuotaPolicy(PrincipalLimits(max_connections=4, max_sessions=4,
                    max_subscriptions=32, command_burst=64, commands_per_second=32,
                    byte_burst=1048576, bytes_per_second=262144))
app = GatewayApp(gateway, authenticate=authenticate, authorize=authorize,
                 allowed_origins=("https://client.example",), principal_policy=policy)
```

The policy is an explicit opt-in to preserve the existing adapter contract; existing global connection/queue/frame/time budgets always apply. `PrincipalPolicy` defines synchronous `connect`, `allow` and `disconnect` hooks plus immutable `PrincipalLimits`. Hook errors/non-true results reject safely. Keep hooks quick and nonblocking. A custom shared/cluster policy can be injected by its owner; the supplied QuotaPolicy is process-local, uses one event loop and never adds a service/dependency.

Defaults cap 128 retained principals, four active connections, four sessions and 32 subscriptions per principal. Open/resume commands, incoming subscribe/unsubscribe/publish and outgoing/replayed messages spend a shared command token. Publication and delivery spend payload bytes separately; encoded-envelope overhead remains bounded by NetworkLimits. Attempts refused by application authorization still spend their command budget. Connection admission also spends a command token. Session/subscription counts come from the actual gateway, including offline resumable sessions and logical session subscriptions; repeated subscriptions remain idempotent.

The default token buckets allow 64 commands and 1 MiB of payload work initially, refilling at 32 commands/second and 256 KiB/second up to those burst caps. Insufficient budget closes/rejects with 1013, using the server's normal pre-accept refusal when applicable. Other principals keep their own budgets. Quota state retains an inactive principal for 300 seconds; active principals never expire by that timer. `sweep()` supports owner-driven expiry and admission also sweeps. Gateway session expiry/revocation remains a separate SessionPolicy responsibility. Aggregate `policy.status` exposes counts and admitted/rejected operation totals without identity data. An injected monotonic clock makes refill/expiry reproducible.

Use one policy across adapters sharing a gateway if they need shared local connection accounting. Counts/rates are not automatically coordinated across processes or independent gateways. Global/session queue overflow and authorization revocation retain their existing meanings. Slow/over-budget receive and replay close a link; bounded session replay does not become an acknowledgement or durable delivery guarantee.

## Qualification and incident reproduction

The focused suite tests command/byte refill, reconnect windows, finite TTL registries, other-principal isolation, connection/session/subscription admission, offline subscription counts, idempotence, current authorization, forged identities and provider error redaction. Real WebSocket clients run with an injected policy over both serve-asgi and the pinned alternative server, including actual over-cap admission refusal, binary messaging and resumption/rotation.

`uv run --locked python scripts/security_profile.py --seed 1729 --cases 1000 --output reports/security.json` fuzzes malformed/forged envelopes and finite principal accounting with a virtual clock. Counts are bounded to 1–10000; the receipt records source, seed and corpus digest without payloads or credentials. Frozen regressions should accompany any finding before acceptance expectations change. Linux/macOS `security.yaml` uses a small pull-request sample plus scheduled/manual larger runs and retains redacted receipts. Load/fan-out/reconnect soak trends remain GW-08; these gates are not a blanket security certification.
