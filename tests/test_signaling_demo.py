"""Private example credentials, HTTP origin policy and packaged client assets."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from serve_gateway.signaling_demo import DemoApp, load_manifest


class DemoTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="signal-demo-", dir="/tmp")
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "manifest.json"
        self.manifest = {"v": 1, "peers": {"alpha": "a" * 32, "beta": "b" * 32, "outsider": "c" * 32},
                         "pairs": [["alpha", "beta"]], "control": "d" * 32}
        self.path.write_text(json.dumps(self.manifest))
        self.path.chmod(0o600)
        self.app = DemoApp(self.path, "http://127.0.0.1:8000", controls=True)

    async def request(self, path, method="GET", value=None, *, origin="http://127.0.0.1:8000", headers=()):
        incoming = asyncio.Queue()
        incoming.put_nowait({"type": "http.request", "body": json.dumps(value).encode() if value is not None else b""})
        events = []
        async def send(event):
            events.append(event)
        await self.app({"type": "http", "path": path, "method": method,
                        "headers": [(b"origin", origin.encode()), *headers]}, incoming.get, send)
        return events[0], events[1]["body"]

    async def test_assets_have_no_embedded_credentials_and_bounded_health(self):
        for path, fragment in (("/", b"Peer link"), ("/client.js", b"RTCPeerConnection"), ("/style.css", b"color-scheme")):
            start, body = await self.request(path)
            self.assertEqual(start["status"], 200)
            self.assertIn(fragment, body)
            self.assertNotIn(b"a" * 32, body)
            self.assertIn(b"content-security-policy", dict(start["headers"]))
        _, body = await self.request("/health")
        self.assertEqual(json.loads(body)["capabilities"], ["discovery", "browser-signaling"])
        self.assertNotIn("alpha", body.decode())

    async def test_login_is_explicit_origin_checked_and_cookie_is_http_only(self):
        for value in ({"identity": "alpha", "key": "wrong"}, {"identity": "absent", "key": "a" * 32}):
            start, _ = await self.request("/session", "POST", value)
            self.assertEqual(start["status"], 401)
        start, _ = await self.request("/session", "POST", {"identity": "alpha", "key": "a" * 32}, origin="https://forged.example")
        self.assertEqual(start["status"], 403)
        start, _ = await self.request("/session", "POST", {"identity": "alpha", "key": "a" * 32})
        self.assertEqual(start["status"], 200)
        self.assertIn(b"HttpOnly; SameSite=Strict", dict(start["headers"])[b"set-cookie"])

    async def test_qualification_controls_require_explicit_opt_in_and_separate_key(self):
        value = {"op": "deny", "pair": ["alpha", "beta"]}
        start, _ = await self.request("/__qualification", "POST", value)
        self.assertEqual(start["status"], 403)
        start, _ = await self.request("/__qualification", "POST", value, headers=[(b"authorization", b"Bearer " + b"d" * 32)])
        self.assertEqual(start["status"], 200)
        self.assertEqual(self.app.pairs, set())
        self.app = DemoApp(self.path, "http://127.0.0.1:8000")
        start, _ = await self.request("/__qualification", "POST", value, headers=[(b"authorization", b"Bearer " + b"d" * 32)])
        self.assertEqual(start["status"], 403)

    async def test_manifest_permissions_types_and_distinct_credentials(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            load_manifest(self.path)
        self.path.chmod(0o600)
        self.manifest["peers"]["beta"] = "a" * 32
        self.path.write_text(json.dumps(self.manifest))
        with self.assertRaises(ValueError):
            load_manifest(self.path)
