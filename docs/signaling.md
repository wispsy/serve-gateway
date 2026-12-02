# Authorized browser discovery and signaling

`serve_gateway.signaling` is an optional, process-local layer for browser-native data-channel negotiation. It uses ordinary bounded `Gateway` channels internally and a separate `serve-gateway.signaling.v1` JSON WebSocket subprotocol. The existing messaging protocol/core API keeps its own contract. No native WebRTC, media, STUN/TURN server, crypto implementation or runtime dependency is introduced.

```python
from serve_gateway.signaling import SignalingApp, SignalingLimits

async def authenticate(scope):
    # Supply an identity through application-owned authentication middleware.
    return scope.get("state", {}).get("authenticated_peer")

async def authorize(principal, action, other):
    # Consult current application grants; return exactly True to allow.
    # action: join, discover, offer or signal; other is None only for join.
    return await application_grants.allow(principal, action, other)

app = SignalingApp(authenticate=authenticate, authorize=authorize,
                   allowed_origins=("https://client.example",),
                   limits=SignalingLimits())
```

Mount the WebSocket application through an ASGI router and forward its lifespan. Before startup and during drain it refuses new connections. HTTP scopes return 404; application-owned endpoints can separately expose `app.ready` and the aggregate `app.status`. Authentication and exact non-wildcard Origin matching precede acceptance. Missing/duplicate/unlisted origins and unknown offered subprotocols fail closed. Use encrypted ingress for non-loopback traffic. No camera or microphone is required for data channels.

## Identity, grants and privacy

Every authenticated connection receives a fresh opaque peer handle. Handles are routing references, not credentials, and cannot be used to resume a connection. Discovery lists only currently connected handles for which **both** principals permit `discover`. No raw principal, device metadata, global presence feed, SDP or ICE value appears in discovery/status diagnostics. Reconnect, expiry and process restart discard the prior handle and all its negotiations.

Both principals must permit `offer` before an offer is queued. `signal` permission is checked for later signals and again immediately before queued offer/answer/ICE output. Discovery permissions are also rechecked on output. Denial/absence share `unavailable`; clients cannot distinguish a forbidden target from a nonexistent handle through an offer result. Removing grants prevents queued sensitive payloads from leaving; it cannot recall bytes already sent. Do not log SDP, ICE candidates, authentication state or raw provider exceptions. SDP/ICE may reveal network information to an authorized peer; the application owns that disclosure decision.

## Version-one commands and responses

The server first sends `{"v":1,"op":"ready","peer":"OPAQUE_HANDLE"}`. Commands are text JSON objects with integer `v=1` and strictly consecutive integer `seq`, starting at one. Unknown/duplicate fields, invalid types, non-finite numbers, malformed UTF-8, binary packets and oversized input are refused. One operation per connection executes at a time. Valid commands consume their sequence even when application grants or state refuse them; structural errors close the link. Duplicate/out-of-order sequences return `replayed` without repeating the operation. Replies include their command's `seq` when available.

| Command fields after `v`, `seq` | Meaning / response |
| --- | --- |
| `op: "ping"` | Renew this peer's finite TTL; `pong`. Other commands do not renew it. |
| `op: "discover"` | Bounded current authorized handles; `peers` with a `peers` array. |
| `op: "offer", to, description` | Nonempty bounded browser SDP text; server allocates a fresh negotiation ID, queues `offer` with `from`/`description` to the target and returns `offered` with `negotiation`/`to`. |
| `op: "answer", negotiation, description` | Only the original recipient can answer once; the initiator receives `answer`. |
| `op: "ice", negotiation, candidate` | Either participant can send bounded trickled ICE, including before answer. Candidate is null or the browser `toJSON()` object with only candidate/sdpMid/sdpMLineIndex/usernameFragment. |
| `op: "cancel", negotiation` | Either participant ends signaling state; both receive `cancelled`. |

Answer/ICE forward `negotiation`/`from` and their bounded description/candidate; successful senders receive `sent`. Acknowledgements mean gateway queue acceptance, not browser processing or a working data channel. Caller timeouts/cancellation can leave an uncertain delivery outcome. There is no automatic offer retry or durable signaling replay.

The server bounds opaque content and roles; it does not parse SDP, implement ICE, select codecs, perform cryptography or proxy data-channel traffic. Browsers apply descriptions/candidates using native WebRTC. A client must queue a finite number of ICE candidates until its remote description/negotiation ID is ready, handle offer collisions and reject unknown/expired negotiations. Retry uses a fresh offer and negotiation ID; old IDs never revive. The browser owns its own negotiation timer and peer-connection cleanup. After direct connectivity is established, application data may continue independently of the signaling connection.

## Finite state and lifecycle

Defaults allow 128 peers, two per principal, 128 simultaneous negotiations, eight per peer and 32 discovery results. A connection has 16 queued packets; each wire packet is at most 128 KiB. SDP is at most 32 KiB and candidate text 4 KiB, with at most 64 candidate events per participant/negotiation. JSON escaping and routing metadata must fit the configured packet allowance. The default per-principal `QuotaPolicy` also bounds retained principals, reconnects, command/payload rates and bursts; inject a compatible synchronous policy to select application budgets.

Peer TTL is 60 seconds, renewed only by ping. Negotiation TTL is fixed at 30 seconds from offer creation; neither an answer nor candidate extends it. The ASGI owner sweeps once a second and every library operation enforces expiration. Policy/whole-command work has a two-second cooperative deadline and network output five seconds. Full recipient queues disconnect that link and remove its negotiation state. Admission/quota/timeout pressure closes with 1013, malformed packets with 1002 (1009 for size), and policy loss with 1008. Application callbacks must remain nonblocking and cancellation-cooperative.

Disconnect, peer expiry and shutdown release owned channels, subscriptions and negotiation state. Queued signals are checked for live state before output. The service stores **no SDP or ICE history** outside its finite gateway delivery queues. `Signaling` can also be used directly by trusted Python adapters through connect/command/outgoing/disconnect/sweep/close. That owner must enforce its transport admission, call `outgoing` before exposing queued payloads and schedule periodic `sweep` when idle. One event loop owns the service. Callers must not mutate its internal gateway or substitute untrusted message envelopes.

State is process-local: route all participants in a discovery/signaling group to the same owner. This layer does not provide distributed discovery, session migration, durable event replay or direct connectivity across arbitrary NATs. STUN/TURN and native endpoints remain the separately approved GW-11/GW-12 decisions. Application authentication and external shared state remain application-owned.

## Verification

`uv run --locked python -W error -m unittest discover -s tests -p 'test_signaling*.py' -v` checks discovery filtering, opaque identities, role/grant checks, replay/expiry/retry, malformed envelopes, principal/negotiation/candidate/queue bounds, policy deadlines, ASGI origin/admission and cancellation cleanup. The ordinary distribution gate exercises these same tests from isolated wheel and source installations. Real-browser data-channel verification is provided by the [Chromium/Firefox profile](browser-qualification.md), alongside this deterministic protocol suite.
