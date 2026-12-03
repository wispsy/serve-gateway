# Release notes

## 1.0.0 — 2026-12-03

First stable release of the documented core API and compatibility policy. CPython 3.14 on Linux/macOS is the qualified platform matrix; base runtime dependencies remain empty. All changes below are included in this release.

### First-party relay foundation

- Bounded STUN wire codec, standard-library HMAC/fingerprint verification and IPv4/IPv6 address helpers.
- Published vectors, malformed-input and integrity-boundary regressions; no additional runtime dependency or core export change.
- Independently owned UDP Binding service with finite source/transaction/rate/output budgets, retransmission/collision handling and cancellation-safe socket/CLI cleanup.
- Authenticated TURN UDP allocations, temporary account-bound credentials, nonce renewal, permissions/channels and opaque bidirectional forwarding with finite port, byte and packet budgets.
- Optional TCP/TLS client access to the same UDP relay pool with bounded framing, pre-handshake capacity reservation, certificate verification tests and immediate connection-owned allocation cleanup.
- Explicit authenticated browser relay credentials with retained account issuance limits and protected PID/readiness/heartbeat/aggregate metric receipts for independent supervision.
- Isolated Chromium/Firefox relay fallback and bounded parser/traffic/resource profiles with retained sanitized qualification receipts.

### Browser qualification

- Packaged bounded browser client and private loopback authentication/health fixture with explicit control opt-in.
- Development-only Chromium/Firefox qualification for timeout/retry, direct data with signaling offline, reconnect and current grant enforcement.
- Accept direct peer-reflexive ICE evidence learned by native connectivity checks while continuing to exclude relay/server-reflexive paths from the no-server fixture.

### Optional browser signaling

- Authorized opaque peer discovery and browser-native offer/answer/ICE forwarding through bounded gateway channels.
- Strict sequence/role/grant checks, finite peer/negotiation/candidate/queue budgets and privacy-preserving expiration/revocation.
- Independent optional ASGI subprotocol with explicit origins, lifecycle cleanup and unchanged base runtime dependencies.

### Core stable contract

- Frozen public API/signature and coroutine contract checks from source and installed artifacts.
- Compatibility/deprecation policy, explicit ordering/delivery/recovery guarantees and private security reporting guidance.
- Stable qualification review ties independent installation, backend, IPC, security, load and application evidence to its tested source.

### Independent operations

- Strict optional TOML profiles, immutable redacted aggregate events and separate app liveness/readiness.
- Explicit adapter failure/reconciliation guidance and installed alternative-server qualification.

### Sustained messaging qualification

- Checked large-channel fan-out with saturated slow consumers, rotating session resumes and bounded replay.
- Two-process IPC load/rejoin, peer/session allocation and task/descriptor trends with retained Linux/macOS soak evidence.

### Principal security policy

- Injectable per-principal connection/session/subscription quotas and finite command/payload token buckets that survive reconnects.
- Redacted provider failures, seeded envelope/abuse qualification and real-client policy checks across independent servers.

### Application shared-state qualification

- Installed Pretty Notebook clients across two workers, with checked-write conflicts, optional IPC cache hints, missed-event reconciliation and broker-outage correctness.
- Private fixture credentials, explicit worker rejoin and retained server/messaging rollback on Linux/macOS.

### Worker distribution

- Optional authenticated IPC bridge with preserved IDs, bounded deduplication, worker provenance and explicit gap/overflow reconciliation.
- Injected asynchronous network publication and application-owned version-aware invalidation.
- Real multi-process runner qualification including worker death/rejoin, authorization and saturation; base runtime dependencies remain empty.

### Network messaging

- Standalone ASGI WebSocket application with explicit authentication/origin/authorization policy and serialized JSON/binary sends.
- Bounded envelopes, slow-consumer cleanup, caller-owned lifecycle and independent server interoperability.
- Identity-bound resumable sessions with rotating credentials, bounded ordered replay, offline presence/expiry and session-wide channel revocation.

### Package foundations

- Standalone Python >=3.14 package with no external runtime dependencies.
- Documented process-local fan-out, finite registries/queues, explicit overflow, cancellation and peer/session/connection isolation.
- Locked build, Linux/macOS checks, isolated wheel/source execution and OIDC publishing workflow.

Qualification receipts cover their declared workloads and durations. See the [stable core contract](docs/stability.md) for supported guarantees and limits. Production deployment requires its own application-specific verification and authorization.
