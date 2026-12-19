<table>
  <tr>
    <td><img src="https://raw.githubusercontent.com/wispsy/serve-gateway/main/docs/assets/serve-gateway-avatar.png" width="75" alt="serve-gateway mark" /></td>
    <td>
      <h1>serve-gateway</h1>
      <a href="https://github.com/wispsy/serve-gateway/actions/workflows/ci.yaml"><img src="https://img.shields.io/badge/CI%20%F0%9F%8D%91-private-blue" alt="CI 🍑 | private" /></a>
      <a href="https://pypi.org/project/serve-gateway/"><img src="https://img.shields.io/pypi/v/serve-gateway" alt="pypi | version" /></a>
      <a href="#quickstart"><img src="https://img.shields.io/badge/python-3.14%2B-blue" alt="python | 3.14+" /></a>
    </td>
  </tr>
</table>

Transport-independent peers, sessions, channels and bounded messaging, with an authenticated ASGI adapter and optional resumable sessions.

Python >=3.14, with CPython 3.14 on Linux and macOS qualified. No external Python runtime dependencies. Version 1.0.0 establishes the documented stable core API and compatibility policy.

See [getting started and supported behavior](https://github.com/wispsy/serve-gateway/blob/main/docs/README.md), the [coordinated implementation plan](IMPLEMENTATION_PLAN.md), and [Project 32](https://github.com/orgs/wispsy/projects/32).

[Sustained messaging qualification](https://github.com/wispsy/serve-gateway/blob/main/docs/load.md) provides reproducible mixed fan-out, session recovery and cross-worker resource measurements.

## Quickstart

Install the stable release with Python 3.14 or later and check the available commands.

```sh
python -m pip install serve-gateway==1.0.1
serve-gateway --help
```

In a compatible [Evok](https://github.com/wispsy/evok) project, run
`ev add serve-gateway` followed by `ev install`.

For source development:

```sh
uv sync --locked
uv run serve-gateway --help
uv run python -m unittest discover -s tests -v
```

[Development and releases](https://github.com/wispsy/serve-gateway/blob/main/docs/development.md) describes testing, artifact checks and Trusted Publishing. Protocol/security/production claims depend on their explicit qualification issues.

[Configuration, diagnostics and recovery](https://github.com/wispsy/serve-gateway/blob/main/docs/operations.md) covers strict typed profiles, aggregate events, liveness/readiness and reconciled adapter replacement.

[Core compatibility and guarantees](https://github.com/wispsy/serve-gateway/blob/main/docs/stability.md) records the v1 API, delivery/recovery contract and qualification evidence requirements.

[Optional browser discovery and signaling](https://github.com/wispsy/serve-gateway/blob/main/docs/signaling.md) provides authorized opaque peer discovery and bounded browser-native offer/answer/ICE forwarding through gateway channels.

[Optional STUN protocol foundation](https://github.com/wispsy/serve-gateway/blob/main/docs/stun.md) supplies bounded wire framing, integrity/fingerprint checks and IPv4/IPv6 address helpers for the first-party relay track.

[Authenticated UDP relaying](https://github.com/wispsy/serve-gateway/blob/main/docs/turn.md) adds temporary credentials, finite TURN allocations, peer permissions and bidirectional UDP forwarding.
