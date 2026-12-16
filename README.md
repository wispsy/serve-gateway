<table>
  <tr>
    <td><img src="https://raw.githubusercontent.com/wispsy/serve-gateway/main/docs/assets/serve-gateway-avatar.png" width="75" alt="serve-gateway mark" /></td>
    <td>
      <h1>serve-gateway</h1>
      <a href="https://pypi.org/project/serve-gateway/"><img src="https://img.shields.io/pypi/v/serve-gateway" alt="PyPI version" /></a>
    </td>
  </tr>
</table>

Transport-independent peers, sessions, channels and bounded messaging, with an authenticated ASGI adapter and optional resumable sessions.

Python >=3.14, with CPython 3.14 on Linux and macOS qualified. No external Python runtime dependencies. Version 1.0.0 establishes the documented stable core API and compatibility policy.

See [getting started and supported behavior](docs/README.md), the [coordinated implementation plan](IMPLEMENTATION_PLAN.md), and [Project 32](https://github.com/orgs/wispsy/projects/32).

[Sustained messaging qualification](docs/load.md) provides reproducible mixed fan-out, session recovery and cross-worker resource measurements.

## Quickstart

Install the stable release with Python 3.14 or later and check the available commands.

```sh
python -m pip install serve-gateway==1.0.0
serve-gateway --help
```

For source development:

```sh
uv sync --locked
uv run serve-gateway --help
uv run python -m unittest discover -s tests -v
```

[Development and releases](docs/development.md) describes testing, artifact checks and Trusted Publishing. Protocol/security/production claims depend on their explicit qualification issues.

[Configuration, diagnostics and recovery](docs/operations.md) covers strict typed profiles, aggregate events, liveness/readiness and reconciled adapter replacement.

[Core compatibility and guarantees](docs/stability.md) records the v1 API, delivery/recovery contract and qualification evidence requirements.

[Optional browser discovery and signaling](docs/signaling.md) provides authorized opaque peer discovery and bounded browser-native offer/answer/ICE forwarding through gateway channels.

[Optional STUN protocol foundation](docs/stun.md) supplies bounded wire framing, integrity/fingerprint checks and IPv4/IPv6 address helpers for the first-party relay track.

[Authenticated UDP relaying](docs/turn.md) adds temporary credentials, finite TURN allocations, peer permissions and bidirectional UDP forwarding.
