# Resumable sessions and presence

`SessionGateway` adds process-local resumption to `Gateway`. A peer is an authenticated identity; each device normally opens its own session. A session owns its subscriptions, replay history and rotating credential. A session can have several transport connections, each with its own bounded queue. Disconnecting the last connection marks the session offline without removing its subscriptions.

```python
from serve_gateway import SessionGateway, SessionPolicy

gateway = SessionGateway(policy=SessionPolicy(timeout_offline=300))
try:
    first = gateway.create("example")
    gateway.subscribe(first.connection.id, "updates")
    gateway.disconnect(first.connection.id)
    gateway.publish("updates", b"while offline")
    resumed = gateway.resume("example", first.session.id, first.token, last_seen=0)
    assert resumed.replay[0].sequence == 1
    # Save resumed.token securely; first.token has now been invalidated.
finally:
    gateway.close()
```

All operations run on one event loop. Low-level `open_session`/`connect` remain trusted Python operations; use `create`/`resume` to obtain a credential and replay lease. Network authentication and authorization remain the application's responsibility.

## Network handshake

Pass an explicitly owned `SessionGateway` to `GatewayApp`, using the authentication, authorization and origin policy described in [ASGI messaging](asgi.md):

```python
sessions = SessionGateway()
app = GatewayApp(gateway=sessions, authenticate=authenticate, authorize=authorize,
                 allowed_origins=("https://client.example",))
```

After WebSocket acceptance, a resumable application emits `{"v":1,"op":"session_required"}`. Within `NetworkLimits.timeout_policy`, the client sends exactly one of:

```json
{"v":1,"op":"open"}
{"v":1,"op":"resume","session":"SESSION_ID","token":"CREDENTIAL","last_seen":7}
```

The server replies with op=connected/resumed, session, a **new** token and the session's current sequence watermark. Replay messages follow in order, then live messages. Every message adds an integer sequence scoped to the recipient session; all connections of that session receive the same message ID and sequence. The watermark is informational: persist `last_seen` only as messages are actually processed. JSON and binary modes use the same handshake; binary controls have empty payloads. Resuming from JSON into binary is supported. A regular `Gateway` keeps its original immediate connected handshake and ephemeral network session.

Resume credentials never replace peer authentication. The authenticated peer must own the session. Invalid, revoked, expired or previously rotated tokens return resume_denied and close 1008. A future/invalid cursor returns invalid_cursor; history that has been evicted returns replay_gap. Failed validation, cursor checks or connection admission do not consume a valid credential. A successful resume rotates it, including when another connection remains active. There is one current credential per session; applications should use separate sessions for independently managed devices. Concurrent resumes with the same credential admit only the first.

Tokens belong in the encrypted application connection, never in URLs or logs. The default `TokenCredentials` issues 32 random bytes encoded with URL-safe base64. Only a SHA-256 digest is retained, compared in constant time; lease representations omit the token. `credentials=` accepts an injected `CredentialPolicy` with `issue() -> str` and `digest(token) -> bytes`. Issued tokens must contain 32–256 visible ASCII characters; digests must be nonempty bytes. The issuer must supply strong, unique credentials and stable digests. An application must securely store the returned credential; there is no recovery of a lost rotation response. An already active connection can continue after credential expiry; `revoke(session_id)` immediately closes all connections and removes all session state.

## Replay, subscriptions and revocation

Publishing through this gateway records one envelope per subscribed session, even offline, then attempts every live connection queue. Sequence numbers increase in publish order. Replay is a bounded retry window and can include duplicates of messages already delivered: clients deduplicate by session/sequence or message ID. An older valid cursor intentionally replays those same IDs; a cursor beyond the latest sequence is refused. Request IDs correlate replies and do not deduplicate publishes. Repeating a publish creates a new message and sequence. No application side effect or acknowledgement is persisted.

The adapter reauthorizes all retained subscriptions on resume and each message before exposing its payload. A refused channel is removed from the whole logical session, including retained history and queued content. Explicit `unsubscribe` has that same session-wide lifetime. Sequence gaps can result from channel removal or authorization filtering. Policy providers should permit unsubscribe where appropriate. Python callers must enforce their own policy and can call `remove_subscription(session_id, channel)` for proactive revocation or `revoke` for an entire session.

Replay precedes newer queued live messages. Slow queues return rejected connection IDs; network publishers close affected network links with 1013. Direct Python publishers must inspect `DeliveryReport` themselves. Sends also have a deadline. Rejected live delivery remains eligible for replay within its window; neither a published reply nor a queue acceptance guarantees processing. If a cursor falls behind evicted history, the client must explicitly reconcile its application state or open a new session. Restarting the process loses all sessions, credentials, presence and history. Cross-worker ownership and routing remain a separate milestone.

## Presence and finite budgets

`presence` is a bounded snapshot of session ID, peer ID, connection count and offline expiry in the injected monotonic clock's units. A session is online while it has connections; offline presence is retained for the TTL. It is advisory local connection state, with no distributed availability claim. Call `sweep()` from an application timer if expiry must happen without traffic. Creation, connection, resume, publish and presence reads also sweep expired offline sessions. An active session is not expired by the offline TTL.

Default `SessionPolicy`: offline TTL 300 seconds; credential validity 3600 seconds; four connections and 32 logical subscriptions per session; replay of at most 64 messages **and** 256 KiB of payload per session. History evicts oldest messages to satisfy both bounds. `Limits` still caps peers, sessions, connections, distinct channels, total logical subscriptions, per-connection queue size and payload size. Empty payloads still count toward the message limit. An event larger than the replay byte budget can be delivered live while immediately moving the replay floor past that event.

Creation expires old sessions first. At capacity, the default eviction policy may reclaim the oldest offline session only when that eviction can admit the new peer/session; active sessions are preserved. Set `evict_offline=False` to refuse instead. Session expiry/eviction/revocation reclaims subscriptions, history and the last peer reference. Disconnect alone retains them. A borrowed gateway stays caller-owned through ASGI shutdown; network connections detach and become offline. Close the gateway when its owner stops.

## Verification

The session suite covers separate devices and multiple links, identity-bound credential rotation, injected policy, expiry/eviction, replay count/byte limits, explicit gaps, duplicate IDs/cursors/commands, authorization revocation, channel/subscription budgets, queue refusal and shutdown ownership. Installed wheel and source distributions run these fixtures in isolated environments. The development-only `scripts/compare_gateway.py` profile performs real disconnect, offline publish, JSON-to-binary resume, replay, live ordering and stale-token rejection over both pinned serve-asgi and Uvicorn.
