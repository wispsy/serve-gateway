"""Temporary admission credentials, redaction and source-bound nonce integrity."""

import hashlib
import unittest

from serve_gateway.relay_credentials import NonceManager, SharedSecretCredentials


class CredentialTests(unittest.TestCase):
    def test_independent_legacy_modern_key_derivation_and_expiry(self):
        now = [1000.0]
        issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid', clock=lambda: now[0])
        temporary = issuer.issue('account', ttl=5)
        for algorithm in (1, 2):
            result = issuer.lookup(temporary.username, algorithm)
            material = (temporary.username + ':relay.invalid:' + temporary.password).encode()
            expected = hashlib.md5(material, usedforsecurity=False).digest() if algorithm == 1 else hashlib.sha256(material).digest()
            self.assertEqual(result.key, expected)
            self.assertEqual(result.account, 'account')
            self.assertNotIn(temporary.password, repr(result))
            self.assertNotIn(temporary.username, repr(result))
        self.assertNotIn(temporary.password, repr(temporary))
        now[0] = 1005
        self.assertIsNone(issuer.lookup(temporary.username, 1))

    def test_invalid_identity_ttl_algorithm_and_key_inputs(self):
        issuer = SharedSecretCredentials(b's' * 32, realm='relay.invalid', clock=lambda: 1000)
        for username in ('', '01005:account', '1000:account', '99999999:account', '1005:bad account', '1005:unicodeé'):
            self.assertIsNone(issuer.lookup(username, 1))
        self.assertIsNone(issuer.lookup('1005:account', True))
        for action in (lambda: SharedSecretCredentials(b'bad', realm='relay.invalid'),
                       lambda: SharedSecretCredentials(b's' * 32, realm='bad realm'),
                       lambda: issuer.issue('bad/account'), lambda: issuer.issue('account', ttl=True),
                       lambda: issuer.issue('account', ttl=3601)):
            with self.assertRaises(ValueError):
                action()

    def test_nonce_tampering_source_binding_and_fixed_expiry(self):
        now = [1000.0]
        manager = NonceManager(secret=b'n' * 32, timeout=10, clock=lambda: now[0])
        nonce = manager.issue(b'source-one')
        self.assertEqual(len(nonce), 88)
        self.assertTrue(nonce.startswith(b'obMatJos2gAAA'))
        self.assertTrue(manager.valid(nonce, b'source-one'))
        self.assertFalse(manager.valid(nonce, b'source-two'))
        self.assertFalse(manager.valid(nonce[:-1] + (b'A' if nonce[-1:] != b'A' else b'B'), b'source-one'))
        self.assertFalse(manager.valid(nonce + b'=', b'source-one'))
        self.assertFalse(manager.valid(b'obMatJos2AAAA' + nonce[13:], b'source-one'))
        now[0] = 1011
        self.assertFalse(manager.valid(nonce, b'source-one'))
        self.assertNotEqual(manager.issue(b'source-one'), nonce)
