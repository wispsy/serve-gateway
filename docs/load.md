# Sustained messaging qualification

```sh
uv sync --locked --group qualification
uv run --locked --group qualification python -W error scripts/load_profile.py --seconds 60 --peers 32 --output reports/load.json
```

The receipt identifies source revision/dirty status, profile hash, Python, OS, architecture, CPU model/count, physical memory (or explicit missing metadata), capacities, computed resource ceilings and actual duration. Both sequential lanes run for `--seconds` (0.5–600); each gateway has `--peers` (4–256) joined peers. A joined peer here has one session, connection and subscription. This is a loopback/core messaging workload without browser/HTTP, TLS or application-storage costs. Network adapters and real application composition retain their independent interoperability profiles.

The [initial macOS baseline](baselines/load-macos.json) records an actual 60-second run per lane with 32 peers per gateway. Its dirty flag identifies the pre-commit qualification run and its profile hash identifies the code. CPU/RAM metadata was added on the same host after that run. Committed Linux/macOS CI receipts provide subsequent comparison points. Reproduce the same workload before comparing measurements.

The mixed lane publishes checked, sequential 1 KiB messages to one large channel. Every peer except one slow consumer drains through the actual asynchronous connection API. The slow queue fills to eight slots and explicitly rejects further deliveries; every fast recipient continues to receive the current payload in order. Retained session replay is capped at 16 messages/16 KiB. A disconnected session first recovers a missed message, then bursts of a quarter of fast peers repeatedly reconnect with rotated tokens and current cursors. No duplicate replay is accepted. One over-capacity admission must fail before load begins.

The IPC lane runs two independent child processes with authenticated private Unix sockets, a local broker, fixed channel authorization and bounded distribution deduplication. Each publish waits for application-level observation by every remote peer before the next publish; broker queue acceptance alone is insufficient. It checks each 1 KiB payload and increasing sequence, kills one owned child mid-run, reconnects a fresh process/epoch and continues delivery. The source process also receives its subscribed broker echo, so each publish must report three accepted worker queues and zero rejection. Rejoin begins after previous messages were observed; it demonstrates recovery of future delivery, without promising replay during worker absence. The existing IPC outage profile separately verifies missed-event reconciliation and saturation.

## Measurements and gates

Latency uses nearest-rank p50/p95/p99 over the final 4,096 samples. Mixed fan-out covers publish through every fast recipient; dispatch covers the synchronous publish; resume covers a reconnect burst. IPC owner latency includes both child observation/control replies. Remote latency uses the same host's monotonic performance clock from publication through individual recipient observation. Tracing, sampling, garbage collection and harness overhead are included. Throughput is descriptive and can be compared only on equivalent hardware/versions/settings.

| Measurement | Fixture regression gate |
| --- | --- |
| Correctness | Checked payload/order, explicit slow rejection, all fast peers progress |
| Fan-out p99 | ≤5 seconds |
| Session resume / worker rejoin | ≤10 seconds |
| Gateway / worker shutdown | ≤5 seconds and empty registries |
| Traced bytes per joined peer/session/connection | ≤1 MiB incremental |
| Live allocations | Baseline +32 MiB +256 KiB/peer |
| OS peak RSS | Baseline +128 MiB +1 MiB/peer |
| Post-close retained allocations | Initial mixed baseline +8 MiB |
| Tasks | Baseline +4/peer +32 |
| Descriptors | Baseline +16 when measurable |
| Queues / replay / deduplication | Configured finite slots/bytes/entries |

Memory per joined peer includes the local workload harness and its lease objects; it does not separately attribute peer versus session storage. Tracemalloc measures live Python allocations; OS RSS is a process high-water mark and includes native storage. Neither metric includes kernel socket buffers. Task/descriptor/memory snapshots retain at most 256 windows per lane; quantiles and other collectors are bounded as well. Child snapshots cover each actual worker process. Parent IPC snapshots include the broker, publisher and harness. Private credentials are file-protected and never included in receipts.

PRs run two seconds/lane with 16 peers; main runs 60 seconds/lane with 64 peers; the weekly schedule runs 300 seconds/lane. Manual runs choose settings up to the stated limits. CI always retains partial failure receipts and exits nonzero on a failed gate. Preserve the failing source/hash/settings and compare task/descriptor/live-memory windows on equivalent hardware before changing budgets. These are finite-duration qualification receipts, not production SLOs or evidence of indefinite uptime.
