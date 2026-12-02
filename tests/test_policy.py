import json
import unittest

from serve_gateway import (GatewayApp, PrincipalLimits, QuotaPolicy, SessionError, SessionGateway,
                           TokenCredentials)
from test_asgi import Client, authenticate, authorize


class PolicyTests(unittest.TestCase):
    def test_command_and_byte_refill_share_principal_budgets(self):
        now = [0.0]
        policy = QuotaPolicy(PrincipalLimits(command_burst=3, byte_burst=10, commands_per_second=1, bytes_per_second=4), clock=lambda: now[0])
        self.assertTrue(policy.connect("one"))
        self.assertTrue(policy.allow("one", "publish", "updates", 10))
        self.assertFalse(policy.allow("one", "receive", "updates", 1))
        now[0] = 0.25
        self.assertTrue(policy.allow("one", "receive", "updates", 1))
        self.assertEqual(policy.status.accepted, 3)
        self.assertEqual(policy.status.rejected, 1)
        self.assertNotIn("one", repr(policy.status))

    def test_reconnect_cannot_reset_a_rate_window(self):
        now = [0.0]
        policy = QuotaPolicy(PrincipalLimits(command_burst=2, commands_per_second=1), clock=lambda: now[0])
        for _ in range(2):
            self.assertTrue(policy.connect("one"))
            policy.disconnect("one")
        self.assertFalse(policy.connect("one"))
        now[0] = 1
        self.assertTrue(policy.connect("one"))

    def test_registry_ttl_never_evicts_active_principals(self):
        now = [0.0]
        policy = QuotaPolicy(PrincipalLimits(max_principals=2, timeout_inactive=2), clock=lambda: now[0])
        self.assertTrue(policy.connect("one"))
        self.assertTrue(policy.connect("two"))
        self.assertFalse(policy.connect("three"))
        policy.disconnect("one")
        now[0] = 3
        self.assertTrue(policy.connect("three"))
        self.assertEqual(policy.status.principals, 2)
        self.assertEqual(policy.status.connections, 2)
        self.assertIn("two", policy._states)

    def test_policy_validation_and_backward_clock(self):
        for value in (0, True, float("nan"), float("inf"), 2**1000):
            with self.assertRaises(ValueError):
                PrincipalLimits(commands_per_second=value)
        for value in (0, True, 2**54):
            with self.assertRaises(ValueError):
                PrincipalLimits(command_burst=value)
        now = [2.0]
        policy = QuotaPolicy(PrincipalLimits(command_burst=1), clock=lambda: now[0])
        policy.connect("one")
        now[0] = 1
        self.assertFalse(policy.allow("one", "publish", "updates"))
        with self.assertRaises(ValueError):
            policy.allow("one", "publish", "updates", True)


class NetworkPolicyTests(unittest.IsolatedAsyncioTestCase):
    def app(self, *, gateway=None, policy=None, **options):
        gateway = gateway or __import__("serve_gateway").Gateway()
        self.addCleanup(gateway.close)
        return GatewayApp(gateway, authenticate=authenticate, authorize=options.pop("authorize", authorize),
                          allowed_origins=("https://client.example",), principal_policy=policy or QuotaPolicy(), **options)

    async def client(self, app, peer="one", *, session=False, resume=None):
        client = Client(app, peer)
        self.addAsyncCleanup(client.close)
        if not session:
            return client, await client.start()
        self.assertEqual((await client.event())["type"], "websocket.accept")
        self.assertEqual((await client.packet())["op"], "session_required")
        hello = {"v": 1, "op": "open"} if resume is None else {"v": 1, "op": "resume", **resume}
        client.inbox.put_nowait({"type": "websocket.receive", "text": json.dumps(hello)})
        return client, await client.packet()

    async def test_connection_quota_preserves_another_principal(self):
        policy = QuotaPolicy(PrincipalLimits(max_connections=1))
        app = self.app(policy=policy)
        one, _ = await self.client(app)
        rejected, response = await self.client(app)
        self.assertEqual((response["type"], response["code"]), ("websocket.close", 1013))
        two, response = await self.client(app, "two")
        self.assertEqual(response["type"], "websocket.accept")
        self.assertEqual(policy.status.connections, 2)
        await one.close()
        await two.close()
        self.assertEqual(policy.status.connections, 0)

    async def test_command_exhaustion_closes_without_subscription_mutation(self):
        policy = QuotaPolicy(PrincipalLimits(command_burst=3))
        app = self.app(policy=policy)
        client, _ = await self.client(app)
        client.command("subscribe", "one")
        self.assertEqual((await client.packet())["op"], "subscribed")
        client.command("subscribe", "two")
        self.assertEqual((await client.event())["code"], 1013)
        await client.task
        self.assertFalse(app.gateway.channels)
        self.assertEqual(policy.status.connections, 0)

    async def test_publish_and_receive_payload_budgets(self):
        app = self.app(policy=QuotaPolicy(PrincipalLimits(byte_burst=4)))
        publisher, _ = await self.client(app)
        publisher.command("publish", payload=b"large")
        self.assertEqual((await publisher.event())["code"], 1013)
        subscriber, _ = await self.client(app, "two")
        subscriber.command("subscribe")
        await subscriber.packet()
        app.gateway.publish("updates", b"large")
        self.assertEqual((await subscriber.event())["code"], 1013)

    async def test_retained_session_cap_allows_valid_resume(self):
        gateway = SessionGateway()
        app = self.app(gateway=gateway, policy=QuotaPolicy(PrincipalLimits(max_sessions=1)))
        first, lease = await self.client(app, session=True)
        await first.close()
        rejected, packet = await self.client(app, session=True)
        self.assertEqual((packet["type"], packet["code"]), ("websocket.close", 1013))
        resumed, packet = await self.client(app, session=True, resume={"session": lease["session"], "token": lease["token"], "last_seen": 0})
        self.assertEqual(packet["op"], "resumed")
        self.assertEqual(gateway.usage("one").sessions, 1)

    async def test_subscription_quota_counts_offline_sessions_and_is_idempotent(self):
        gateway = SessionGateway()
        app = self.app(gateway=gateway, policy=QuotaPolicy(PrincipalLimits(max_subscriptions=1)))
        first, lease = await self.client(app, session=True)
        for _ in range(2):
            first.command("subscribe", "first")
            self.assertEqual((await first.packet())["op"], "subscribed")
        self.assertEqual(gateway.usage("one").subscriptions, 1)
        await first.close()
        second, _ = await self.client(app, session=True)
        second.command("subscribe", "second")
        self.assertEqual((await second.event())["code"], 1013)
        self.assertEqual(gateway.usage("one").subscriptions, 1)

    async def test_authorization_change_cannot_expose_queued_content(self):
        allowed = True
        async def policy(peer, action, channel):
            return allowed
        app = self.app(authorize=policy)
        client, _ = await self.client(app)
        client.command("subscribe")
        await client.packet()
        allowed = False
        app.gateway.publish("updates", b"private-content")
        packet = await client.packet()
        self.assertEqual(packet["code"], "forbidden")
        self.assertNotIn("private-content", repr(packet))

    async def test_session_provider_failure_is_redacted(self):
        class Credentials(TokenCredentials):
            def issue(self):
                raise SessionError("private-credential-material")
        app = self.app(gateway=SessionGateway(credentials=Credentials()))
        client, packet = await self.client(app, session=True)
        self.assertEqual(packet["code"], "session_unavailable")
        self.assertNotIn("private-credential-material", repr(packet))
        self.assertEqual((await client.event())["code"], 1013)

    async def test_unexpected_provider_exception_does_not_reach_logs(self):
        class Credentials(TokenCredentials):
            def issue(self):
                raise RuntimeError("private-credential-material")
        app = self.app(gateway=SessionGateway(credentials=Credentials()))
        with self.assertLogs("serve_gateway.asgi", level="ERROR") as logs:
            client, packet = await self.client(app, session=True)
        self.assertEqual(packet["code"], 1011)
        self.assertNotIn("private-credential-material", repr(logs.output))
        await client.task
        self.assertEqual(app.principal_policy.status.connections, 0)

    async def test_forged_publish_identity_fails_before_delivery(self):
        app = self.app()
        client, _ = await self.client(app)
        client.inbox.put_nowait({"type": "websocket.receive", "text": '{"v":1,"op":"publish","channel":"updates","data":"","peer":"forged"}'})
        self.assertEqual((await client.event())["code"], 1002)
