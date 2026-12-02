# Browser-native signaling qualification

The optional signaling module has a browser client, a private loopback fixture and a reproducible Chromium/Firefox profile. Browsers supply actual RTCPeerConnection/RTCDataChannel, ICE, DTLS and SCTP implementations. The client uses `iceServers: []`; no public STUN service, TURN relay, media capture or native Python WebRTC package is used in this gate.

## Reproduce

```sh
uv sync --locked --group browser-qualification --no-editable
uv run --locked --group browser-qualification --no-editable python -m playwright install --with-deps chromium firefox
uv run --locked --group browser-qualification --no-editable python -I scripts/qualify_signaling.py --require-installed --output /tmp/signaling.json
```

The development group pins Playwright 1.65.3 and the qualified ASGI source `85d0fba`, whose public inherited-listener and status APIs are required by this fixture. Other existing development pins are retained. Base wheel runtime dependencies remain empty. Playwright installs its matched browsers and platform development prerequisites; the script itself provisions only owned temporary loopback processes/directories. Ordinary source/installed tests do not require Playwright or browser executables.

The focused `signaling.yaml` workflow runs on changed signaling/client/profile paths, manual dispatch and reusable calls. For a branch where the new workflow is not yet registered on main, `gh workflow run ci.yaml --ref BRANCH -f browser_qualification=true` starts ordinary checks plus the same reusable browser job. Receipts are retained as `browser-signaling`; no raw browser/network traces, credentials, SDP or ICE values are uploaded.

## What the profile proves

1. Launch a normally installed package with an owned loopback listener, private fixture manifest and explicit test-control opt-in. Wait for PID-specific readiness within a finite deadline.
2. Authenticate one Chromium context and one Firefox context with separate fixture credentials. A third isolated context authenticates an outside principal. Both permitted peers discover each other's opaque handles; the outside principal sees neither and cannot inject an offer.
3. Withhold the receiver's acceptance until the five-second server negotiation expires and both clients' finite timers release state. Retry with a fresh negotiation ID and automatic acceptance. Both native peer connections and data channels must open; native stats must report direct host or peer-reflexive candidates. The profile configures no ICE servers and rejects server-reflexive/relay types. ICE can learn peer-reflexive candidates during connectivity checks, as described in [RFC 8445 section 7.3.1.3](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.3).
4. Exchange data in both directions. Close both signaling WebSockets, wait for their gateway registrations to disappear, then deliver another message over the still-open native channel. The server's signaling-forward count must stay unchanged.
5. Close the native links, reconnect with fresh opaque handles and revoke the pair's grants through a separately authenticated fixture-only control. Current discovery and a new offer must be refused. Close all browser contexts and verify empty peer registries, clean subprocess exit and readiness-file cleanup.

The receipt records source/profile hashes, Python/platform/Playwright and both actual browser versions, fixed phase names, counts, elapsed time and candidate **types only**. It does not retain candidates, addresses, keys, session cookies, peer handles, payloads or provider exception text. A failed assertion, deadline or dirty cleanup fails the gate; browser call logs are not copied into receipts.

This is a same-host direct-connectivity fixture with finite budgets. It does not qualify arbitrary NAT/firewall paths, relay infrastructure, browser versions not recorded by the run, or production capacity. Authenticated signaling does not give the gateway control over an established direct data channel: application endpoints must enforce continuing data authorization and close links when required. Changing signaling grants stops new signaling; it cannot recall a direct browser message.

## Private example application

`python -m serve_gateway.signaling_demo` serves the packaged client and signaling adapter through an explicitly installed serve-asgi backend. It binds only `127.0.0.1`, supports an explicitly injected loopback descriptor (or runner's `--inherited` worker seam), writes protected readiness/heartbeat receipts, and owns bounded signal/drain cleanup. Authentication is example-only: an Origin-checked POST exchanges a fixture key for an HttpOnly SameSite=Strict cookie. Keys never appear in URLs or the static client. The application owns real authentication and grants when using `SignalingApp` outside this fixture.

Supply `--manifest /private/fixture.json` under an owned 0700 directory with a 0600 regular file. Schema: integer `v=1`, a `peers` mapping of fixture principal to a distinct 32–256-character URL-safe random key, and `pairs` listing mutually allowed principal pairs. A separate `control` credential plus the explicit `--qualification-controls` flag enables only the bounded fixture grant allow/deny endpoint. Controls are disabled by default. The automated profile creates/removes this private material itself; never commit it or copy it into reports.

The client bounds command promises, event queues, SDP/candidate buffers, direct message sizes, buffered output and displayed history. It has an explicit acceptance toggle for the timeout exercise and a discovery disconnect button for the direct-path proof. Browser errors are presented as fixed states without exposing SDP/candidate details. See the [signaling contract](signaling.md) for server roles, sequence numbers, expiration and single-owner routing requirements.
