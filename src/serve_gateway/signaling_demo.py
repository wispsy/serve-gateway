"""Private loopback browser fixture; application authentication stays replaceable."""

import argparse
import asyncio
import hmac
from http.cookies import SimpleCookie
from importlib.resources import files
import json
import os
from pathlib import Path
import signal
import socket
import stat
from urllib.parse import urlsplit

from .models import identifier
from .policy import PrincipalLimits, QuotaPolicy
from .relay_browser import RelayBrowserConfig
from .relay_credentials import SharedSecretCredentials
from .runtime_files import private_parent as _private_parent, write_receipt as _write_receipt, remove_receipts
from .signaling import SignalingApp, SignalingLimits, _constant, _pairs


def _token(value):
    return isinstance(value, str) and 32 <= len(value) <= 256 and all(
        char.isascii() and (char.isalnum() or char in "-_") for char in value)


def load_manifest(path):
    path = Path(path)
    _private_parent(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 65536:
        raise ValueError("fixture_manifest_must_be_private")
    data = json.loads(path.read_bytes(), object_pairs_hook=_pairs, parse_constant=_constant)
    if not isinstance(data, dict) or data.keys() - {"v", "peers", "pairs", "control"} or type(data.get("v")) is not int or data["v"] != 1:
        raise ValueError("invalid_fixture_manifest")
    peers = data.get("peers")
    if not isinstance(peers, dict) or not 1 <= len(peers) <= 128 or not all(_token(value) for value in peers.values()):
        raise ValueError("invalid_fixture_peers")
    for principal in peers:
        identifier(principal)
    if len(set(peers.values())) != len(peers):
        raise ValueError("fixture_credentials_must_be_distinct")
    pairs = data.get("pairs")
    if not isinstance(pairs, list) or len(pairs) > 128 or any(not isinstance(pair, list) or len(pair) != 2 or
            any(not isinstance(name, str) or name not in peers for name in pair) or pair[0] == pair[1] for pair in pairs):
        raise ValueError("invalid_fixture_grants")
    if "control" in data and not _token(data["control"]):
        raise ValueError("invalid_fixture_control")
    return data


class DemoApp:
    """Example-only cookie login and assets, with explicitly enabled test controls."""

    def __init__(self, manifest, origin, *, limits=None, controls=False, relay=None):
        parsed = urlsplit(origin)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port or parsed.path or parsed.query or parsed.fragment or parsed.netloc != f"127.0.0.1:{parsed.port}":
            raise ValueError("fixture_requires_an_explicit_loopback_origin")
        self.origin, self.manifest, self.controls = origin, load_manifest(manifest), controls
        if relay is not None and not isinstance(relay, RelayBrowserConfig):
            raise ValueError("explicit typed browser relay configuration required")
        self.relay = relay
        self.relay_quota = QuotaPolicy(PrincipalLimits(command_burst=8, commands_per_second=1))
        if controls and "control" not in self.manifest:
            raise ValueError("qualification_controls_require_a_separate_credential")
        self.pairs = {frozenset(pair) for pair in self.manifest["pairs"]}
        async def authenticate(scope):
            values = [value for key, value in scope.get("headers", ()) if key.lower() == b"cookie"]
            if len(values) != 1 or len(values[0]) > 4096:
                return None
            try:
                cookies = SimpleCookie()
                cookies.load(values[0].decode("ascii"))
                supplied = cookies["signal_fixture"].value
                if not _token(supplied):
                    return None
                return next((name for name, token in self.manifest["peers"].items()
                             if hmac.compare_digest(supplied, token)), None)
            except (ValueError, UnicodeError, KeyError):
                return None
        async def authorize(principal, action, other):
            return principal in self.manifest["peers"] if action == "join" else frozenset((principal, other)) in self.pairs
        self.signaling = SignalingApp(authenticate=authenticate, authorize=authorize,
                                     allowed_origins=(origin,), limits=limits)
        self._authenticate = authenticate

    async def _body(self, receive):
        result = bytearray()
        async with asyncio.timeout(2):
            while True:
                event = await receive()
                if event["type"] != "http.request":
                    raise ValueError("invalid_fixture_request")
                result.extend(event.get("body", b""))
                if len(result) > 4096:
                    raise ValueError("fixture_request_too_large")
                if not event.get("more_body", False):
                    return json.loads(result, object_pairs_hook=_pairs, parse_constant=_constant)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan" or scope["type"] == "websocket" and scope.get("path") == "/signal":
            await self.signaling(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        async def response(status, value, *, content_type=b"application/json", headers=()):
            body = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
            policy = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' " +
                      self.origin.replace("http:", "ws:", 1) + "; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
            await send({"type": "http.response.start", "status": status, "headers": [
                (b"content-type", content_type), (b"content-length", str(len(body)).encode()),
                (b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
                (b"referrer-policy", b"no-referrer"), (b"content-security-policy", policy.encode()), *headers]})
            await send({"type": "http.response.body", "body": b"" if scope.get("method") == "HEAD" else body})
        path, method = scope.get("path"), scope.get("method")
        assets = {"/": ("signaling.html", b"text/html; charset=utf-8"),
                  "/client.js": ("signaling.js", b"text/javascript; charset=utf-8"),
                  "/style.css": ("signaling.css", b"text/css; charset=utf-8")}
        if method in ("GET", "HEAD") and path in assets:
            name, kind = assets[path]
            await response(200, files("serve_gateway").joinpath("web", name).read_bytes(), content_type=kind)
        elif method == "GET" and path == "/health":
            status = self.signaling.status
            await response(200, {"ready": self.signaling.ready, "live": status.live, "pid": os.getpid(),
                "capabilities": ["discovery", "browser-signaling"], "peers": status.peers,
                "negotiations": status.negotiations, "forwarded": status.forwarded})
        elif method == "GET" and path == "/settings":
            limits = self.signaling.limits
            await response(200, {"negotiation_ms": round(1000 * limits.timeout_negotiation) + 1000,
                "request_ms": round(1000 * (limits.timeout_policy + limits.timeout_send)) + 1000,
                "ping_ms": max(100, round(1000 * limits.timeout_peer / 3)),
                "max_packet_bytes": limits.max_packet_bytes, "max_candidates": limits.max_candidates_per_peer})
        elif method == "POST" and path in ("/session", "/__qualification", "/relay-settings"):
            origins = [value for key, value in scope.get("headers", ()) if key.lower() == b"origin"]
            if origins != [self.origin.encode()]:
                await response(403, {"error": "denied"})
                return
            try:
                value = await self._body(receive)
                if path == "/relay-settings":
                    principal = await self._authenticate(scope)
                    if principal is None:
                        await response(401, {"error": "denied"})
                        return
                    if not isinstance(value, dict) or value:
                        raise ValueError
                    if not self.relay_quota.connect(principal):
                        await response(429, {"error": "limited"})
                        return
                    try:
                        configured = self.relay.configuration(principal) if self.relay is not None else {
                            "rtc": {"iceServers": [], "iceTransportPolicy": "all"}}
                        await response(200, configured)
                    finally:
                        self.relay_quota.disconnect(principal)
                elif path == "/session":
                    if not isinstance(value, dict) or set(value) != {"identity", "key"}:
                        raise ValueError
                    expected = self.manifest["peers"].get(value["identity"]) if isinstance(value["identity"], str) else None
                    if expected is None or not _token(value["key"]) or not hmac.compare_digest(value["key"], expected):
                        await response(401, {"error": "denied"})
                        return
                    cookie = f"signal_fixture={expected}; HttpOnly; SameSite=Strict; Path=/"
                    await response(200, {"ok": True}, headers=[(b"set-cookie", cookie.encode())])
                else:
                    supplied = [value.decode("ascii") for key, value in scope.get("headers", ()) if key.lower() == b"authorization"]
                    if not self.controls or len(supplied) != 1 or not hmac.compare_digest(
                            supplied[0], "Bearer " + self.manifest["control"]):
                        await response(403, {"error": "denied"})
                        return
                    if not isinstance(value, dict) or set(value) != {"op", "pair"} or value["op"] not in ("allow", "deny") or value["pair"] not in self.manifest["pairs"]:
                        raise ValueError
                    pair = frozenset(value["pair"])
                    self.pairs.add(pair) if value["op"] == "allow" else self.pairs.discard(pair)
                    await response(200, {"ok": True})
            except (ValueError, TypeError, KeyError, UnicodeError, TimeoutError):
                await response(400, {"error": "invalid_request"})
        else:
            await response(404, {"error": "not_found"})


async def run(args):
    from serve_asgi import Config, Listener, Server
    if args.fd is not None:
        sock = socket.socket(fileno=os.dup(args.fd))
    elif args.inherited:
        descriptors = os.environ.get("SERVE_LISTEN_FDS", "").split(",")
        if len(descriptors) != 1 or not descriptors[0].isdecimal():
            raise ValueError("fixture_requires_one_inherited_listener")
        sock = socket.socket(fileno=os.dup(int(descriptors[0])))
    else:
        sock = socket.socket()
        sock.bind(("127.0.0.1", args.port))
        sock.listen(128)
    owned = {}
    server = task = None
    try:
        address = sock.getsockname()
        if sock.family != socket.AF_INET or address[0] != "127.0.0.1" or address[1] == 0:
            raise ValueError("fixture_listener_must_be_loopback")
        origin = f"http://127.0.0.1:{address[1]}"
        relay = None
        if args.relay_secret is not None:
            from .turn_server import read_secret
            relay = RelayBrowserConfig(SharedSecretCredentials(read_secret(args.relay_secret), realm=args.relay_realm),
                tuple(args.relay_url), ttl=args.relay_ttl, policy=args.ice_policy)
        app = DemoApp(args.manifest, origin, limits=SignalingLimits(timeout_negotiation=args.negotiation_timeout),
                      controls=args.qualification_controls, relay=relay)
        server = Server(app, Config(lifespan="on", timeout_shutdown=1), listener=Listener(fd=sock.fileno()))
        loop = asyncio.get_running_loop()
        for selected in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(selected, server.shutdown)
        task = asyncio.create_task(server.serve())
        ready = asyncio.create_task(server.started.wait())
        try:
            done, _ = await asyncio.wait((task, ready), return_when=asyncio.FIRST_COMPLETED)
            if task in done:
                await task
                raise RuntimeError("fixture_failed_before_readiness")
        finally:
            ready.cancel()
            await asyncio.gather(ready, return_exceptions=True)
        if args.ready:
            owned[Path(args.ready)] = _write_receipt(args.ready, {"origin": origin, "pid": os.getpid(), "ready": app.signaling.ready})
        heartbeat = args.heartbeat or (os.environ.get("SERVE_HEARTBEAT_PATH") if args.inherited else None)
        while not task.done():
            if heartbeat:
                owned[Path(heartbeat)] = _write_receipt(heartbeat, {"timestamp": loop.time(), "ready": app.signaling.ready and server.status.ready})
            await asyncio.sleep(0.05)
        await task
    finally:
        if server is not None:
            server.shutdown()
        if task is not None:
            await asyncio.gather(task, return_exceptions=True)
        sock.close()
        remove_receipts(owned)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8000)
    listener = parser.add_mutually_exclusive_group()
    listener.add_argument("--fd", type=int)
    listener.add_argument("--inherited", action="store_true")
    parser.add_argument("--ready", type=Path)
    parser.add_argument("--heartbeat", type=Path)
    parser.add_argument("--negotiation-timeout", type=float, default=30)
    parser.add_argument("--qualification-controls", action="store_true")
    parser.add_argument("--relay-secret", type=Path)
    parser.add_argument("--relay-realm", default="serve-gateway")
    parser.add_argument("--relay-url", action="append", default=[])
    parser.add_argument("--relay-ttl", type=int, default=300)
    parser.add_argument("--ice-policy", choices=("all", "relay"), default="all")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535 or args.fd is not None and args.fd < 0:
        parser.error("invalid fixture listener")
    if bool(args.relay_url) != (args.relay_secret is not None) or not args.relay_url and args.ice_policy != "all":
        parser.error("relay URLs and private secret must be selected together")
    try:
        asyncio.run(run(args))
    except Exception:
        parser.exit(1, "signaling fixture failed\n")


if __name__ == "__main__":
    main()
