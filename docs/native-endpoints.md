# Native data endpoint feasibility

Decision date: 2026-12-02. GW-12 is a feasibility/dependency gate. Native endpoint
implementation remains deferred; no native binding is selected for the runtime,
and base installation still has no external dependencies. A narrowly scoped
data-only endpoint proposal can use the evidence below without requiring a
custom compiled extension as its starting point.

A **native extension** is a compiled Python-importable component, commonly C,
C++ or Rust. A **DTLS binding** exposes an existing native cryptographic library
to Python. A narrow OpenSSL wrapper would call OpenSSL's DTLS state machine;
it would not implement cryptography. Python's standard `ssl` API currently
provides no public DTLS context, so that bridge is a separate optional choice.
[Python SSL API](https://docs.python.org/3.14/library/ssl.html),
[Python extension modules](https://docs.python.org/3.14/extending/extending.html).

## Candidate comparison

| Choice | Evidence and ownership | Decision |
| --- | --- | --- |
| pyOpenSSL 26.4.0 / cryptography 50.0.2 | Public DTLS contexts, BIO input/output, MTU controls, timers and peer certificate access. Existing native ownership and binary distribution are supplied upstream. The probe below passed locally; CI repeats it on Linux/macOS. | Preferred candidate for a further optional data-only spike; runtime adoption remains unapproved. |
| Narrow C/C++/Rust OpenSSL extension | Would expose the needed DTLS/BIO/timer/certificate operations directly, while owning allocation/free, callbacks, error translation, cancellation, ABI/linking, supported wheels and security updates. | No demonstrated API gap yet justifies assuming this maintenance. Reconsider only for a measured missing public API or packaging constraint. |
| Full existing WebRTC stack | aiortc already implements ICE, DTLS, SCTP and data channels, but its declared dependencies also include media/SRTP components. | Useful architectural/interoperability reference; not selected for this independent data-only runtime. |

The review inspected public API documentation, installed source ownership and
the pinned candidate's behavior. pyOpenSSL's memory connections use stream memory
BIOs. A production ICE transport would need explicit bounded datagram/record
handling and loss/reordering/fragmentation tests; the probe's record splitting
is an experiment, not a reusable network transport. A future custom wrapper must
own its OpenSSL objects and avoid borrowing private CPython `_ssl` pointers.
[pyOpenSSL API](https://pyopenssl.org/en/latest/api/ssl.html),
[connection implementation](https://github.com/pyca/pyopenssl/blob/26.4.0/src/OpenSSL/SSL.py),
[OpenSSL memory BIO semantics](https://docs.openssl.org/3.4/man3/BIO_s_mem/).

Upstream packaging adds a distinct cryptographic update surface. The evaluated
macOS wheel uses OpenSSL 4.0.3, while that CPython interpreter's `ssl` uses
OpenSSL 3.5.8. Record the actual versions per platform, review upstream advisories,
supported wheels, redistribution notices and maintenance policy before runtime
adoption. This review and finite probe are not an independent cryptographic or
memory-safety audit. The candidate has not been qualified as a browser endpoint.

## Reproducible bounded probe

`scripts/probe_native_dtls.py` creates short-lived in-memory identities, fixes
DTLS 1.2 and a 1200-byte ciphertext MTU, drops the initial handshake flight and
requires timer-driven retransmission. Both peers pin the expected SHA256
certificate fingerprint and validity interval. It checks bidirectional encrypted
bytes, rejection of a wrong fingerprint, rejection of a replay and rejection of
a modified fresh record followed by acceptance of its valid original. Handshake
rounds, output reads and record sizes are bounded; no sockets, keys, fingerprints
or plaintext are retained in the report.

The evaluation-only workflow installs exact candidate versions in an isolated
environment. These are development probe inputs, not project dependencies:

```sh
uv run --no-project --python 3.14 \
  --with pyOpenSSL==26.4.0 --with cryptography==50.0.2 \
  --with cffi==2.1.1 --with pycparser==3.12 \
  python -I -W error scripts/probe_native_dtls.py
```

Reports retain interpreter/platform/library/profile identities and fixed
outcomes. This does not test ICE nomination, browser DTLS negotiation, SCTP,
DCEP, cancellation/resource trends, cookie/anti-amplification admission, malformed
peer traffic or public networks. Those omissions prevent a native endpoint claim.

## Implementation decision that remains

DTLS alone does not provide a WebRTC data channel. A scoped optional endpoint
must also select ICE/consent behavior, authenticated SDP fingerprint/role binding,
SCTP reliability/congestion/fragmentation and DCEP channel establishment. Its
contract must bound peers, streams, messages, retransmissions, queue bytes,
handshake/idle deadlines and shutdown. The acceptance matrix must include real
Chromium/Firefox data-only interoperability, direct/relay paths, packet loss/
reordering, wrong fingerprints, malformed SCTP/DCEP, flow control and cleanup.
[RFC 8831](https://www.rfc-editor.org/rfc/rfc8831.html),
[RFC 8832](https://www.rfc-editor.org/rfc/rfc8832.html).

Before implementation, approve the optional dependency set and finite endpoint
contract, including whether to reuse an existing complete stack or own the
remaining protocol state machines. Audio/video, SRTP/codecs, publication and
public deployment remain separate needs-driven decisions.
[aiortc implementation](https://github.com/aiortc/aiortc),
[declared dependencies](https://github.com/aiortc/aiortc/blob/main/pyproject.toml).
