"""Private example credentials, HTTP origin policy and packaged client assets."""

import asyncio
import json
from pathlib import Path
import tempfile
import unittest

from serve_gateway.signaling_demo import DemoApp, load_manifest
from serve_gateway.relay_browser import RelayBrowserConfig
from serve_gateway.relay_credentials import SharedSecretCredentials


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

    async def test_relay_settings_require_session_and_exact_origin(self):
        cookie = [(b'cookie', b'signal_fixture=' + b'a' * 32)]
        for headers in ((), [(b'cookie', b'signal_fixture=invalid')], cookie * 2):
            start, _ = await self.request('/relay-settings', 'POST', {}, headers=headers)
            self.assertEqual(start['status'], 401)
        start, _ = await self.request('/relay-settings', 'POST', {}, origin='https://forged.example', headers=cookie)
        self.assertEqual(start['status'], 403)
        start, body = await self.request('/relay-settings', 'POST', {}, headers=cookie)
        self.assertEqual(start['status'], 200)
        self.assertEqual(json.loads(body), {'rtc': {'iceServers': [], 'iceTransportPolicy': 'all'}})
        self.assertEqual(dict(start['headers'])[b'cache-control'], b'no-store')
        start, _ = await self.request('/relay-settings', 'POST', {'identity': 'beta'}, headers=cookie)
        self.assertEqual(start['status'], 400)

    async def test_private_temporary_credentials_preserve_account_and_expire(self):
        now = [1000.0]
        issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid', clock=lambda: now[0])
        relay = RelayBrowserConfig(issuer, ('turn:127.0.0.1:3478?transport=udp',), ttl=5, policy='relay')
        self.app = DemoApp(self.path, 'http://127.0.0.1:8000', relay=relay)
        cookie = [(b'cookie', b'signal_fixture=' + b'a' * 32)]
        start, body = await self.request('/relay-settings', 'POST', {}, headers=cookie)
        first = json.loads(body)
        self.assertEqual((start['status'], first['expires_at']), (200, 1005))
        self.assertEqual(first['rtc']['iceTransportPolicy'], 'relay')
        issued = first['rtc']['iceServers'][0]
        credential = issuer.lookup(issued['username'], 1)
        self.assertIsNotNone(credential)
        self.assertNotIn('alpha', issued['username'])
        now[0] += 1
        _, body = await self.request('/relay-settings', 'POST', {}, headers=cookie)
        replacement = json.loads(body)['rtc']['iceServers'][0]
        self.assertNotEqual(issued['username'], replacement['username'])
        self.assertEqual(credential.account, issuer.lookup(replacement['username'], 1).account)
        for public_path in ('/', '/client.js', '/settings', '/health'):
            _, public = await self.request(public_path)
            self.assertNotIn(issued['credential'].encode(), public)
            self.assertNotIn(issued['username'].encode(), public)
        now[0] += 5
        self.assertIsNone(issuer.lookup(issued['username'], 1))

    async def test_credential_requests_have_a_retained_account_rate_budget(self):
        cookie = [(b'cookie', b'signal_fixture=' + b'a' * 32)]
        for _ in range(8):
            start, _ = await self.request('/relay-settings', 'POST', {}, headers=cookie)
            self.assertEqual(start['status'], 200)
        start, _ = await self.request('/relay-settings', 'POST', {}, headers=cookie)
        self.assertEqual(start['status'], 429)
        self.assertEqual(self.app.relay_quota.status.connections, 0)
        self.assertEqual(self.app.relay_quota.status.principals, 1)

    async def test_relay_configuration_requires_explicit_supported_urls(self):
        issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid')
        for url in ('https://relay.invalid', 'turn:relay.invalid', 'turn:user:password@relay.invalid:3478?transport=udp',
                    'turns:relay.invalid:5349?transport=udp', 'turn:relay.invalid:99999?transport=tcp',
                    'turn:relay.invalid:3478?transport=udp&extra=true', 'turn:relay.invalid:3478/path?transport=tcp'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                RelayBrowserConfig(issuer, (url,))
        for urls in ((), ([],), ('turn:relay.invalid:3478?transport=udp',) * 2):
            with self.assertRaises(ValueError):
                RelayBrowserConfig(issuer, urls)
        self.assertIsInstance(RelayBrowserConfig(issuer, ('turns:localhost:5349?transport=tcp',)), RelayBrowserConfig)
