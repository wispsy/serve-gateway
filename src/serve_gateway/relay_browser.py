"""Explicit browser TURN URLs and account-bound temporary credential issuance."""

from dataclasses import dataclass, field
import hashlib
import re
from urllib.parse import urlsplit

from .relay_credentials import SharedSecretCredentials


def _url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 512 or not value.isascii():
        raise ValueError("explicit bounded ASCII TURN URL required")
    scheme, separator, remainder = value.partition(":")
    if not separator or scheme not in ("turn", "turns") or remainder.startswith("//"):
        raise ValueError("explicit TURN scheme required")
    try:
        parsed = urlsplit("//" + remainder)
        if not parsed.hostname or not parsed.port or parsed.username is not None or parsed.password is not None or parsed.path or parsed.fragment or "%" in parsed.netloc:
            raise ValueError
        if not re.fullmatch(r"[A-Za-z0-9.:-]+", parsed.hostname):
            raise ValueError
        allowed = ("transport=tcp",) if scheme == "turns" else ("transport=udp", "transport=tcp")
        if parsed.query not in allowed:
            raise ValueError
    except ValueError:
        raise ValueError("TURN URL requires an explicit host, port and supported transport") from None
    return value


@dataclass(frozen=True, slots=True)
class RelayBrowserConfig:
    issuer: SharedSecretCredentials = field(repr=False)
    urls: tuple[str, ...]
    ttl: int = 300
    policy: str = "all"

    def __post_init__(self):
        if not isinstance(self.issuer, SharedSecretCredentials) or not isinstance(self.urls, tuple) or not 1 <= len(self.urls) <= 4 or any(not isinstance(value, str) for value in self.urls) or len(set(self.urls)) != len(self.urls):
            raise ValueError("explicit issuer and one to four distinct TURN URLs required")
        for value in self.urls:
            _url(value)
        if type(self.ttl) is not int or not 1 <= self.ttl <= self.issuer.max_ttl or self.policy not in ("all", "relay"):
            raise ValueError("bounded credential lifetime and explicit ICE policy required")

    def configuration(self, principal):
        if not isinstance(principal, str) or not 1 <= len(principal) <= 128:
            raise ValueError("authorized application principal required")
        account = hashlib.sha256(principal.encode("utf-8")).hexdigest()
        credential = self.issuer.issue(account, ttl=self.ttl)
        return {"rtc": {"iceServers": [{"urls": list(self.urls), "username": credential.username,
                    "credential": credential.password}], "iceTransportPolicy": self.policy},
                "expires_at": credential.expires_at}


__all__ = ["RelayBrowserConfig"]
