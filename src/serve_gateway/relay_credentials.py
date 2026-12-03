"""ASCII temporary TURN credentials and source-bound authenticated nonces."""

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import math
import re
import secrets
import struct
import time
from typing import Protocol


def _clock(clock):
    value = clock()
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 2**53:
        raise ValueError("relay wall clock must be finite and nonnegative")
    return value


def _ascii(value, maximum):
    return isinstance(value, str) and 1 <= len(value) <= maximum and all(33 <= ord(char) <= 126 and char not in '\\"' for char in value)


def _account(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) is not None


def _secret(value):
    if not isinstance(value, bytes) or not 32 <= len(value) <= 4096:
        raise ValueError("relay secrets require 32–4096 bytes")
    return value


@dataclass(frozen=True, slots=True)
class TemporaryCredential:
    username: str = field(repr=False)
    password: str = field(repr=False)
    expires_at: int


@dataclass(frozen=True, slots=True)
class TurnCredential:
    account: str = field(repr=False)
    username: str = field(repr=False)
    realm: str = field(repr=False)
    key: bytes = field(repr=False)
    password_algorithm: int
    expires_at: float

    def __post_init__(self):
        if not _account(self.account) or not _ascii(self.username, 160) or not _ascii(self.realm, 127):
            raise ValueError("invalid relay credential identity")
        if type(self.password_algorithm) is not int or self.password_algorithm not in (1, 2) or not isinstance(self.key, bytes) or len(self.key) != (16 if self.password_algorithm == 1 else 32):
            raise ValueError("invalid relay credential key")
        if type(self.expires_at) not in (int, float) or not math.isfinite(self.expires_at) or self.expires_at <= 0:
            raise ValueError("invalid relay credential expiry")


class CredentialProvider(Protocol):
    realm: str
    def lookup(self, username: str, password_algorithm: int) -> TurnCredential | None: ...


class SharedSecretCredentials:
    """Trusted application issuer; lookup is nonblocking and retains no issued passwords.

    The application authorizes account access before issue(). Stable account IDs
    are independent of expiry usernames, so fresh credentials do not reset quotas.
    """

    def __init__(self, secret, *, realm, max_ttl=3600, clock=time.time):
        self._secret = _secret(secret)
        if not _ascii(realm, 127) or type(max_ttl) is not int or not 1 <= max_ttl <= 86400 or not callable(clock):
            raise ValueError("explicit relay realm, finite credential TTL and clock required")
        self.realm, self.max_ttl, self.clock = realm, max_ttl, clock

    def _password(self, username):
        return base64.b64encode(hmac.digest(self._secret, b"turn-credential-v1:" + username.encode("ascii"), "sha256")).decode("ascii")

    def issue(self, account, *, ttl=300):
        if not _account(account) or type(ttl) is not int or not 1 <= ttl <= self.max_ttl:
            raise ValueError("valid account and bounded credential TTL required")
        expiry = int(_clock(self.clock)) + ttl
        username = str(expiry) + ":" + account
        return TemporaryCredential(username, self._password(username), expiry)

    def lookup(self, username, password_algorithm):
        if not _ascii(username, 160) or type(password_algorithm) is not int or password_algorithm not in (1, 2):
            return None
        expiry_text, separator, account = username.partition(":")
        if not separator or not _account(account) or not expiry_text.isascii() or not expiry_text.isdecimal() or len(expiry_text) > 16:
            return None
        expiry = int(expiry_text)
        now = _clock(self.clock)
        if str(expiry) != expiry_text or not now < expiry <= now + self.max_ttl + 1:
            return None
        material = (username + ":" + self.realm + ":" + self._password(username)).encode("ascii")
        key = hashlib.md5(material, usedforsecurity=False).digest() if password_algorithm == 1 else hashlib.sha256(material).digest()
        return TurnCredential(account, username, self.realm, key, password_algorithm, expiry)


class NonceManager:
    """Stateless RFC 8489 nonce cookie advertising password algorithm negotiation."""

    prefix = b"obMatJos2gAAA"

    def __init__(self, *, secret=None, timeout=600, clock=time.time):
        self._secret = _secret(secrets.token_bytes(32) if secret is None else secret)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 3600 or not callable(clock):
            raise ValueError("finite nonce lifetime and clock required")
        self.timeout, self.clock = timeout, clock

    def _tag(self, body, source):
        if not isinstance(source, bytes) or not 1 <= len(source) <= 512:
            raise ValueError("bounded nonce source identity required")
        return hmac.digest(self._secret, self.prefix + struct.pack("!H", len(source)) + source + body, "sha256")

    def issue(self, source):
        body = struct.pack("!Q", int(_clock(self.clock))) + secrets.token_bytes(16)
        return self.prefix + base64.urlsafe_b64encode(body + self._tag(body, source)).rstrip(b"=")

    def valid(self, value, source):
        if not isinstance(value, bytes) or not value.startswith(self.prefix) or len(value) != 88:
            return False
        encoded = value[len(self.prefix):]
        try:
            raw = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        except ValueError:
            return False
        if len(raw) != 56 or base64.urlsafe_b64encode(raw).rstrip(b"=") != encoded:
            return False
        if not hmac.compare_digest(raw[24:], self._tag(raw[:24], source)):
            return False
        age = _clock(self.clock) - struct.unpack_from("!Q", raw)[0]
        return 0 <= age <= self.timeout


__all__ = ["CredentialProvider", "NonceManager", "SharedSecretCredentials", "TemporaryCredential", "TurnCredential"]
