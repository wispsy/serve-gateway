# Release notes

## Principal security policy — unreleased

- Injectable per-principal connection/session/subscription quotas and finite command/payload token buckets that survive reconnects.
- Redacted provider failures, seeded envelope/abuse qualification and real-client policy checks across independent servers.

## Application shared-state qualification — unreleased

- Installed Pretty Notebook clients across two workers, with checked-write conflicts, optional IPC cache hints, missed-event reconciliation and broker-outage correctness.
- Private fixture credentials, explicit worker rejoin and retained server/messaging rollback on Linux/macOS.

## Worker distribution — unreleased

- Optional authenticated IPC bridge with preserved IDs, bounded deduplication, worker provenance and explicit gap/overflow reconciliation.
- Injected asynchronous network publication and application-owned version-aware invalidation.
- Real multi-process runner qualification including worker death/rejoin, authorization and saturation; base runtime dependencies remain empty.

## Network messaging — unreleased

- Standalone ASGI WebSocket application with explicit authentication/origin/authorization policy and serialized JSON/binary sends.
- Bounded envelopes, slow-consumer cleanup, caller-owned lifecycle and independent server interoperability.
- Identity-bound resumable sessions with rotating credentials, bounded ordered replay, offline presence/expiry and session-wide channel revocation.

## 0.1.0 — qualified foundation, unreleased

- Standalone Python >=3.14 package with no external runtime dependencies.
- Documented process-local fan-out, finite registries/queues, explicit overflow, cancellation and peer/session/connection isolation.
- Locked build, Linux/macOS checks, isolated wheel/source execution and OIDC publishing workflow.

This source label does not indicate a PyPI release. Production conformance, sustained-load guarantees and application deployment remain later qualification gates. See the coordinated implementation plan and the v0.1 qualification guide.
