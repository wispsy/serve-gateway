# Core gateway compatibility and guarantees

This is the v1 core contract selected for release qualification. The source version remains the unreleased `0.1.0` scaffold until a separately authorized version/publication change. Optional discovery, signaling, relays and native endpoints are not part of this contract and do not block core qualification.

## Supported surface and compatibility

The root `serve_gateway.__all__` exports are the supported Python surface: gateway/model/transport contracts, session policy and credentials, IPC distribution/invalidation, principal policy, configuration and diagnostic values. Public constructors, public methods/properties, dataclass field order/mutability and coroutine boundaries are recorded in `tests/contracts/public-api-v1.json`. The contract test runs from source and both independently installed distributions. Private names and direct mutation of internal queues/registries are outside this surface. Implement the exported protocols through explicit adapters; no optional backend is imported by the base installation.

After the first stable release, compatible additions use minor releases and corrective changes use patch releases. Removal, incompatible signatures, wire/schema changes and changed delivery meanings require a major release. Deprecations identify a replacement and migration path in release notes and remain supported for at least two minor releases and six months, whichever is longer, before removal in a major release. An urgent security restriction may shorten that window with explicit advisory/release notes. Review a contract fixture change against this policy; a regenerated fixture is not by itself proof of compatibility.

Strict TOML and wire parsers reject unknown keys. Adding a field or operation does not make new producers compatible with older consumers: negotiate/deploy matching versions before sending it. Version-one JSON/binary ASGI envelopes and IPC bridge envelopes retain their documented meanings. Package versions and protocol versions are distinct. Runtime methods are owned by one event loop/thread. CPython 3.14 on Linux/macOS is the qualified matrix; later Python minors require their own CI evidence. Windows, alternate interpreters and cross-host IPC are not qualified.

## Delivery and recovery contract

| Boundary | Guarantee | Evidence |
| --- | --- | --- |
| Local publish | Synchronous fan-out queues messages in invocation order per recipient; `DeliveryReport` identifies accepted/rejected links. Acceptance is not client processing. Full queues reject explicitly. | `test_gateway.py`, `test_sessions.py` |
| Resumable session | Process-local credentials rotate on successful resume; bounded history replays original IDs/sequences before live messages. Old cursors may duplicate; evicted history gives an explicit gap. | `test_sessions.py`, `test_asgi.py`, real-client backend comparison |
| IPC publication | Acknowledges worker queue acceptance. Source epoch/channel ordering and bounded deduplication apply; no global worker order, durable replay or automatic retry. Cancellation may leave an uncertain outcome. | `test_distribution.py`, multi-process `qualify_ipc.py` |
| Overflow or worker loss | Explicit rejection/disconnection and reconciliation-required readiness. Rejoin authenticates, resubscribes and reconciles authoritative versions before readiness. | IPC kill/rejoin/saturation profile, `test_operations.py` |
| Identity and grants | Network identities come from explicit authentication; current channel/origin/worker policy is checked at documented boundaries. Python adapters are trusted. Opt-in per-principal quotas supplement finite global budgets. | `test_policy.py`, `test_security.py`, seeded security profile |
| Process restart | Sessions, presence, replay, credentials and deduplication are lost. Durable edits belong to the application; clients reauthenticate and reload current state. | Pretty Notebook shared-state/rollback profile |
| Shutdown | Owned network tasks/links close within configured cooperative deadlines. Borrowed gateway/bus resources remain caller-owned. Cancellation cannot preempt blocking callbacks. | source/installed suites, load shutdown gates |

The plain `Gateway` reports overflow and leaves link lifecycle to its caller; `SessionGateway`/network/distribution adapters apply their documented detach/close rules. Inspect reports rather than assuming all recipients succeeded. Session sequences are local to each recipient session and are not durable offsets. A retry can duplicate an application side effect. There is no exactly-once, cluster-wide presence or durable messaging guarantee.

Use encrypted ingress and explicit origin/authentication/channel policies for network access. Diagnostic hooks return sanitized counts/fixed codes, but the application owns its own logs and safe observer callbacks. Report a suspected vulnerability privately through the repository's security reporting route in [SECURITY.md](../SECURITY.md).

## Qualification and reproducible evidence

Ordinary Linux/macOS CI compiles/tests, builds wheel/source artifacts, checks metadata and empty runtime dependencies, runs installed contract/behavior tests, compares installed messaging over serve-asgi/Uvicorn, and exercises independent-process IPC. The security, sustained-load and real-application workflows are separate reproducible gates; their reports record the tested source and finite settings. They must all pass on the selected qualification revision before declaring that revision qualified.

```sh
uv run --locked python -W error -m unittest discover -s tests -p test_public_api.py -v
gh workflow run security.yaml --ref test/GW-13-stable-guarantees -f cases=1000 -f seed=1729
gh workflow run load.yaml --ref test/GW-13-stable-guarantees -f seconds=120 -f peers=64
gh workflow run application.yaml --ref test/GW-13-stable-guarantees
```

Select the intended branch/ref explicitly and retain its run URL, head SHA, artifact hashes, OS/Python, profile settings and outcome in the qualification issue/PR. Re-run affected evidence after behavior changes; unchanged source profiles can retain their passing receipts. Wheel/source checks verify installation, not registry publication or reproducible byte-for-byte builds. Finite-duration fixture thresholds in [load.md](load.md) are regression budgets, not deployment SLOs or indefinite-uptime guarantees. Installed alternative-server comparison and IPC checks cover explicit pinned development adapters; base runtime dependencies remain empty.

For an incident or upgrade, follow [operations and recovery](operations.md). Keep the previous reviewed artifact/configuration, restore application data through its owner, reconcile versions after every bridge restart, and admit traffic only when ready. Messaging rollback cannot undo committed application edits. Relay/native infrastructure and production deployment require their own explicit decisions and evidence.
