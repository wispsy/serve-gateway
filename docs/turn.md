# Authenticated UDP relay

The optional `serve_gateway.turn_server` module implements a bounded first-party
TURN UDP profile using the standard library. It is independent of gateway
messaging, signaling, ASGI and runner. The base runtime dependency set remains
empty. See [STUN framing and Binding](stun.md) for the shared wire codec.

This stage supplies UDP relayed peer traffic with UDP, TCP and TLS client access.
Browser fallback, restricted-network qualification and supervised operation have
separate Project tasks. The implementation is not yet a qualified public relay or
a native WebRTC endpoint.

## Application ownership and credentials

```python
from serve_gateway.relay_credentials import SharedSecretCredentials
from serve_gateway.turn_server import RelayAddress, TurnServer

# Read 32–4096 random bytes from application-owned private storage.
issuer = SharedSecretCredentials(secret_bytes, realm="relay.example")

async def run():
    async with TurnServer(
        issuer,
        host="0.0.0.0",
        addresses=(RelayAddress("0.0.0.0", "203.0.113.10"),),
    ) as relay:
        # Authorize this account in the application before issuing credentials.
        credential = issuer.issue("account_42", ttl=300)
        # Deliver credential.username and credential.password privately to the
        # authorized client with the explicitly configured TURN URL.
        await application_shutdown.wait()
```

The documentation address above is illustrative. Supply the actual numeric
advertised address reachable by clients and peers. Bind and advertised families
must agree; DNS, external-address discovery and router port mapping are not
inferred. One pool address per IPv4/IPv6 family is supported. An IPv4 control
client can request an IPv6 relay when that pool is explicitly configured.

`SharedSecretCredentials` derives a temporary password with HMAC-SHA256 from the
shared secret and canonical `expiry:account` username. It retains no issued
password registry. Account IDs use 1–64 ASCII letters, digits, `_` or `-`; realms
and usernames use the documented printable ASCII profile. Arbitrary Unicode
identities, USERHASH and PRECIS processing are outside this profile.

The synchronous `CredentialProvider.lookup(username, password_algorithm)` seam
can supply application-owned credentials. It must be nonblocking and return a
validated `TurnCredential` with stable account identity, realm, expiry and the
appropriate long-term MD5 or SHA256 key. Provider failures fail closed without
including credentials in errors. MD5 is used only for the legacy TURN key
derivation specified by the protocol; packet integrity uses HMAC.

Credential expiry controls **new allocation admission**. An existing allocation
retains its derived integrity key so that expiry does not unexpectedly break
Refresh, permission renewal or deletion. Its original username, password
algorithm and fixed session deadline remain binding. Revocation of an admitted
session requires the owner to release that allocation or stop its service;
issuing a different expiry username does not reset per-account quotas.

## Protocol and lifetime contract

- UDP Binding returns the observed transport address. Allocate challenges with
  a source-bound authenticated nonce, realm and password algorithm list.
- Legacy SHA1 message integrity and modern SHA256 password/integrity negotiation
  are supported. Modern clients echo the advertised algorithm list and selected
  algorithm. Invalid integrity fails authentication; a valid key with a stale
  nonce receives an authenticated 438 challenge. Nonces expire after 600 seconds
  by default and cannot be transferred to another client endpoint.
- Allocate creates one UDP relay per client transport tuple. Refresh renews or
  deletes it; CreatePermission admits peer IPs; ChannelBind associates a peer
  address with a channel in the RFC 8656 range `0x4000`–`0x4fff`.
- Send/Data indications and ChannelData carry opaque bytes in both directions.
  Permission checks apply to both. Permissions last 300 seconds and channels 600
  seconds. Data traffic renews neither. An expired channel can fall back to a
  Data indication while its separately renewed permission remains valid.
- Allocation leases default to at least 600 seconds and are capped at 3600.
  Each session has a fixed 3600-second default ceiling. A renewal that cannot
  grant the protocol's 600-second minimum within that ceiling is refused with
  403; the existing grant remains usable until its existing deadline. Refresh
  with lifetime zero releases it immediately.
- Identical retransmissions receive cached replies without creating duplicate
  allocations. Reusing the same transaction ID with different bytes is dropped.
  Deallocation removes that client's cached replies. Control caches are finite
  and expire independently of allocation state.

Requested UDP transport and explicit address family are checked. Even-port
selection without reservation is supported when a matching pool slot is free.
Reserved port pairs/tokens return 508; unsupported peer TCP transport returns
442. DONT-FRAGMENT and USERHASH return 420. Additional-address-family requests,
dual allocations, mobility, third-party authorization and DTLS client transport
are not implemented. Unknown optional attributes do not enable those features.

## Capacity, policy and cleanup

`RelayLimits` defaults to 32 allocations globally, two per stable account, and
32 permissions/channels per allocation. The configured port window is
49152–65535. The pool prebinds up to the global allocation limit **per configured
family**, while the allocation quota remains shared across families. Startup
fails and closes all acquired descriptors if the selected finite pool cannot be
bound. Advertised NAT mappings must preserve every selected relay port.

Releasing an allocation immediately disables forwarding. Its prebound pool
socket remains owned by the service, quarantined for 30 seconds before reuse;
all pool descriptors close on service shutdown. Delayed network datagrams can
still arrive after quarantine, so clients must authenticate their own peer data.

Peer policy permits global unicast by default. Private, loopback, link-local,
documentation and IPv4-mapped private destinations require explicit
`PeerPolicy(allow_networks=(... ,))` entries. Unspecified, multicast and limited
broadcast destinations remain refused even with an allow entry. Allowing a
private subnet deliberately grants access to that subnet; fixtures use narrow
loopback entries only.

Data defaults to 16 KiB per datagram. Separate token buckets in each direction
limit each allocation to 128 KiB/s and 256 packets/s, with 64 KiB/128-packet
bursts; global limits are 4 MiB/s and 4096 packets/s with 256 KiB/1024-packet
bursts. Byte accounting charges payload length plus 64 bytes even for an empty
datagram. Rejected/malformed data consumes packet admission budget. Control
source/rate/transaction limits remain independently bounded by `StunLimits`.
Pending transport output is bounded; overload drops data without a hidden
retry queue. Accepted byte counters indicate local enqueue, not peer delivery.

An idle maintenance task expires state without requiring new client traffic.
Expiry is also checked on every forwarding decision. Cancellation-safe close
releases allocations, control sockets, pool sockets and the maintenance task.
Aggregate status exposes counts and byte totals, not identities, keys, peer
addresses or payloads.

## Local CLI and verification

### TCP and TLS clients

`TurnServer(..., tcp_port=3478)` explicitly enables a TCP listener alongside UDP.
`tls_port=5349, ssl_context=...` adds a separate TLS listener using a server
`SSLContext` with minimum TLS 1.2. `turn_stream.tls_context(certfile, keyfile)`
creates that context from application-owned certificate/key files. Clients must
validate the trusted certificate chain and configured server name. Certificates,
trust distribution and renewal remain operator-owned; no insecure client
verification override is supplied. These transports still request UDP relay
endpoints; peer TCP relaying is not implemented.

TCP/TLS listeners share the UDP service's allocation/account quotas, pool,
permissions and byte/packet budgets. Each connection has a unique context, so
reusing a TCP endpoint cannot inherit another connection's allocation or nonce.
Connection loss releases its allocation and cached transactions immediately.
Stopping an independently borrowed `TurnStreamServer` closes only its own
listener/sessions; the owner retains the shared service and pool.

Framing accepts fragmented/coalesced STUN and four-byte-padded ChannelData.
Invalid frame types/lengths, input overflow and excessive frames per read close
that connection. Stream defaults bound each listener to 64 active connections
(including incomplete TLS handshakes), eight per source IP, a backlog of 64,
64 KiB input/output and 128 frames per read. Accept admission also consumes the
shared control source/rate budget before starting TLS. Handshakes have 10 seconds,
incomplete frames a fixed 10 seconds, idle connections 120 seconds and stalled
writes five seconds. Trickling partial bytes does not reset the frame deadline.
Output is written directly to a bounded transport buffer; slow/full output closes
the client and releases its allocation. There is no additional writer queue.
The limits are configurable with `StreamLimits`; tighter byte limits can refuse
otherwise valid larger data frames.

```sh
uv run python -m serve_gateway.turn_server \
  --secret-file /private/application/relay-secret --realm relay.example \
  --host 127.0.0.1 --port 3478 --tcp-port 3478 --tls-port 5349 \
  --cert-file /private/application/fullchain.pem \
  --key-file /private/application/private-key.pem
```

The readiness record includes each explicitly selected stream listener. Startup
failure in any listener rolls back all earlier listeners and relay ports. Shutdown
also closes active connections and incomplete TLS handshakes, with a two-second
default cleanup deadline.

### UDP fixture

```sh
uv run python -m serve_gateway.turn_server \
  --secret-file /private/application/relay-secret \
  --realm relay.example --host 127.0.0.1 --port 3478 \
  --relay-host 127.0.0.1 --allow-peer 127.0.0.1/32
```

The secret must be a private regular file owned by the current user, under an
owned private directory; symlinks are refused. The example explicitly permits
local fixture peers. The CLI prints only operator readiness/address/capacity,
accepts an optional borrowed UDP `--fd`, and closes all owned sockets on TERM/INT.
Do not expose an unqualified fixture to public traffic.

### Protected health and metrics

`--ready PATH`, `--heartbeat PATH` and `--metrics PATH` select independent local
receipts. `SERVE_HEARTBEAT_PATH` supplies the heartbeat path when the flag is
absent, matching the optional runner contract. Receipt paths must be distinct
from each other and the credential/certificate/key inputs. Their parent
directories must be private and owned; existing public files and symlinks are
refused. Atomic replacements use mode 0600 and at most 4096 bytes. Normal shutdown
removes only each last owned inode, preserving a different replacement owner.

The readiness receipt identifies the current PID, explicitly selected listener
addresses and capabilities after all listeners and the relay pool are ready.
Heartbeat and aggregate metrics update every 100 ms. Heartbeats contain a local
monotonic timestamp, readiness and a received-packet progress counter; metrics
also contain the current PID and finite allocation/permission/channel/drop/byte
counts. They omit account IDs, usernames, nonces, keys, peer addresses and data.
No public HTTP health/credential/metrics listener is opened by the relay CLI.

A supervisor must validate the current PID and heartbeat freshness; a stale
receipt left by an abruptly killed process is not readiness for its replacement.
Restart discards allocations, permission/channel state and nonce secrets. Clients
must acquire a new allocation and renegotiate; active relay sessions do not
migrate. [Optional browser configuration](signaling.md#optional-browser-relay-configuration)
delivers temporary credentials through application authentication.

Focused checks cover real IPv4/IPv6 allocations, independent credential key
derivation, legacy/modern integrity, source-bound nonce renewal, bidirectional
indications/channels, permission/channel/session expiry, account quotas,
transaction collisions, byte/packet pressure and partial/cancelled startup.
Published STUN vectors qualify shared integrity calculations. Independent
browser and restricted-network interoperability are tracked separately.
TCP/TLS tests generate short-lived fixture certificates with the development
`openssl` CLI, validate TLS identity without bypasses, and cover fragmented and
coalesced framing, handshake capacity, stalled frames/writes, disconnect cleanup
and partial-startup rollback from source and installed distributions.

```sh
uv run --locked python -W error -m unittest discover -s tests -p 'test_turn.py' -v
uv run --locked python -W error -m unittest discover -s tests -p 'test_relay_credentials.py' -v
uv run --locked python -W error -m unittest discover -s tests -p 'test_turn_stream.py' -v
```

Protocol references: [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html),
[RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html).

[Relay qualification](relay-qualification.md) defines actual browser-selected
relay and independently blocked UDP/TCP fallback acceptance and exact network
boundaries.
