# First-party relay qualification

Relay acceptance combines the [published STUN vectors](stun.md), real UDP and
certificate-verified TCP/TLS protocol tests, protected credential/health tests,
the existing direct Chromium/Firefox profile, and the isolated network profile
in `scripts/qualify_relay_network.py`. Passing evidence qualifies the recorded
source and finite settings; public deployment and registry publication remain
separate.

The Ubuntu 24.04 browser workflow installs the declared development tools and normal
gateway package, then creates a disposable network namespace with loopback and
one isolated fixture interface. A default route points only to that dummy
interface so browser route discovery has a primary local address; it has no
external interface or public connectivity. Certificate tooling
generates a short-lived CA and server certificate; Chromium's private NSS store
and the dedicated Firefox profile import that CA. Chain/name validation remains
enabled, and an independent untrusted client must fail verification.
Both browsers must also load a certificate-verified HTTPS fixture before the
relay cases. The TLS fallback offers explicit literal-address and reserved
`relay.test` URLs for the same certificate/listener; the fixture host maps only
to the isolated interface. This covers the browsers' differing native ICE name
resolution paths without treating host-file mapping as general DNS qualification.

| Case | Required evidence |
| --- | --- |
| Direct default | Existing Chromium/Firefox profile with no configured ICE server; selected host/peer-reflexive pairs and data with signaling disconnected. |
| Forced UDP relay | Both browsers select a local relay candidate, exchange data in both directions, and continue after signaling disconnects; relay byte counts increase. |
| UDP blocked | An independent UDP Binding probe is denied or times out under an owned firewall rule; browser configuration offers UDP and TCP; selected relays have live TCP allocations and carry data. |
| UDP and plain TCP blocked | Independent probes verify both blocks; browser configuration additionally offers trusted TLS; selected relays have live TLS allocations and carry data. |

Firewall changes are refused outside the explicit private namespace, scoped to
the selected control ports, and removed on exit. UDP relay peer ports remain
available. Reports contain browser/Python/platform/source/profile identities,
candidate **types**, aggregate transport counts and fixed outcomes. They omit
credentials, SDP, raw candidates/addresses, peer handles, browser traces and
message contents.

The profile is finite development qualification of IPv4 client access and
IPv4 UDP relaying in this isolated topology. Real IPv6 relay selection and
bidirectional forwarding are checked by the protocol suite, separately from the
browser profile. Public networks, NAT/router combinations, proxy tunneling,
packet-loss/latency envelopes, dual allocations, peer TCP relaying, native DTLS
endpoints and media are outside this evidence. No result is inferred from a URL
configuration alone; the retained workflow receipt must pass.

The [runner recovery profile](https://github.com/wispsy/serve-runner/blob/main/docs/connectivity.md#first-party-relay-supervision)
qualifies installed process supervision, current-PID/fresh-heartbeat admission,
two forced relay crashes, independent signaling availability and owned process/
receipt cleanup on Linux/macOS. A restart loses allocations and requires clients
to allocate and negotiate again.

Source and installed distribution suites also cover credential admission expiry,
nonce renewal, permission/channel/session deadlines, retransmissions/collisions,
account/global quotas, private-peer policy, byte/packet limits, partial startup,
fragmented/coalesced frames, handshake capacity, stalled readers/writers and
cancellation-safe socket ownership. These checks establish their declared
boundaries; they do not measure sustained bandwidth by themselves.

## Bounded parser and traffic profile

`scripts/relay_profile.py` runs a seeded 10,000-case corpus against an injected
in-memory pool, followed by a 60-second real UDP relay run with four independent
authenticated clients and 256-byte bidirectional ChannelData. Mutations cannot
cause external network traffic: the parser pool has no sockets. The corpus mixes
valid authenticated operations, invalid integrity/framing, truncation, random
bytes and varying sources. It requires successful/refused/dropped cases and
checks finite source/transaction/allocation/permission/channel state after every
operation. Close must release all state.

The traffic run paces each client at no more than 100 round trips/second, requires
at least ten completed round trips/second per client, and bounds p99 latency to
one second. It reuses existing resource observations, bounds live traced growth
to 8 MiB, peak RSS growth to 64 MiB and descriptors during traffic to the joined
count plus two. Default-deallocation and close must release all owned tasks and
descriptors. The source bounds durations to 1–120 seconds, clients to 1–4 and
corpus size to 100–20,000. This finite profile measures correctness and resource
trends at its declared offered load; it does not establish maximum bandwidth or
production endurance. Linux/macOS CI uses normal installed packages and retains
the source/profile/settings, counts, latency and resource observations.

```sh
uv run --locked --no-editable python -I -W error scripts/relay_profile.py --require-installed
```

Certificate store references:
[Chromium Linux certificate management](https://chromium.googlesource.com/chromium/src.git/+/master/docs/linux/cert_management.md),
[Firefox CA configuration](https://support.mozilla.org/en-US/kb/setting-certificate-authorities-firefox).
