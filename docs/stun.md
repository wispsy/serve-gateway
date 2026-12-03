# Optional STUN protocol foundation

`serve_gateway.stun` implements bounded RFC 8489 wire messages independently of the stable messaging API. It uses standard-library framing, address, HMAC and CRC primitives. The base installation and root exports are unchanged. Network service, TURN allocation/relay and constrained-network qualification are separate [GW-11](https://github.com/wispsy/serve-gateway/issues/11) stages.

```python
import secrets
from serve_gateway.stun import MessageClass, Method, StunMessage, decode, encode

request = StunMessage(Method.BINDING, MessageClass.REQUEST, secrets.token_bytes(12))
wire = encode(request, fingerprint=True)
assert decode(wire).transaction_id == request.transaction_id
```

## Framing and limits

`StunMessage` and `StunAttribute` are immutable. A message has a 12-bit method, a request/indication/success/error class, exactly 12 transaction-ID bytes and a tuple of at most 128 attributes. Attribute values and transaction IDs are hidden from their representations. Callers must also avoid logging raw wire bytes, decoded values or credential state.

The decoder requires one exact modern message: a 20-byte header, magic cookie, clear leading type bits, aligned body length and complete attribute values/padding. Legacy RFC 3489 framing is excluded. Padding octets may have any value. Unknown and repeated ordinary attributes are preserved; `get(code)` returns the first effective value and `all(code)` returns all effective values. Applications determine supported required attributes.

The hard maximum is 65,552 bytes and 128 wire attributes. `decode(..., max_message_bytes=..., max_attributes=...)` allows stricter per-usage limits. Ignored attributes still count against the wire budget. These framing maxima do not imply an IP/UDP path can carry that size; services enforce their own smaller control/datagram/data budgets. Malformed input raises fixed `StunError` codes without sensitive content. The codec creates no sockets, tasks or state registries.

## Integrity and fingerprints

`encode(message, integrity_key=key, integrity="sha1", fingerprint=True)` appends MESSAGE-INTEGRITY and FINGERPRINT. Select `integrity="sha256"` for full 32-byte MESSAGE-INTEGRITY-SHA256. Credential preparation and key derivation belong to the authentication mechanism; a raw password, prepared short-term password and derived long-term key are distinct inputs.

Use `verify_integrity(original_wire, key, algorithm="sha1" | "sha256")` and, when applicable, `verify_fingerprint(original_wire)`. They return false for absent/mismatched protection and raise protocol errors for invalid framing. SHA-256 verification requires the full 32 bytes; a usage permitting truncation needs a separately reviewed verifier. Each verifier uses the first corresponding integrity field and constant-time comparison. HMAC length adjustment and fingerprint ordering follow [RFC 8489 sections 14.5–14.7](https://www.rfc-editor.org/rfc/rfc8489.html#section-14.5).

`decode` excludes ordinary attributes after the first integrity field, as required by RFC 8489 section 9, while retaining integrity/fingerprint metadata. Later unsigned usernames, peer addresses or data fields therefore do not become application input. Both integrity forms may be present. Select and validate the required mechanism before acting: decoding does not authenticate a packet, and FINGERPRINT is a checksum.

Always verify original bytes. Re-encoding normalizes padding and excludes ignored attributes, so it is not an authenticity-preserving copy. Automatic protection refuses existing integrity/fingerprint fields. Without automatic protection, literal supplied attributes are framed and checked structurally; callers own their mechanism and validity.

## Attribute helpers and qualification

`encode_address((numeric_host, port), transaction_id, xor=True)` and `decode_address(value, transaction_id, xor=True)` support IPv4/IPv6 XOR addresses; IPv6 masking includes the transaction ID. Set `xor=False` for ordinary mapped addresses. DNS and scope IDs are not inferred. Received reserved address/error bits are ignored; emitted bits are zero. `error_attribute(code, reason)` and `decode_error(value)` support 300–699 errors with bounded UTF-8 text. Services should use fixed public reasons.

Tests retain [RFC 5769](https://www.rfc-editor.org/rfc/rfc5769.html) request, IPv4/IPv6 and long-term HMAC vectors, including nonzero padding, and the SHA-256 vector corrected by [RFC 8489 erratum 8434](https://www.rfc-editor.org/errata/eid8434). They cover method/class fields, tampering, unsigned tails, address/port boundaries, framing, limits and a deterministic malformed corpus. Source and installed wheel/source checks run without additional runtime packages.

Next stages add an owned Binding datagram service, authenticated TURN UDP allocations/relaying, TCP/TLS access and browser/network/security/resource qualification. Native endpoint work compares optional DTLS bindings or a narrow compiled OpenSSL wrapper. Public deployment and publication remain separate operations.
