"""Strict typed, optional TOML profiles; application policy stays injected."""

from dataclasses import dataclass, field, fields
from pathlib import Path
import tomllib

from .asgi import NetworkLimits
from .distribution import DistributionLimits
from .gateway import Gateway, Limits
from .policy import PrincipalLimits
from .sessions import SessionGateway, SessionPolicy


@dataclass(frozen=True, slots=True)
class Config:
    gateway: Limits = field(default_factory=Limits)
    network: NetworkLimits = field(default_factory=NetworkLimits)
    sessions: SessionPolicy | None = None
    principal: PrincipalLimits | None = None
    distribution: DistributionLimits | None = None

    def __post_init__(self):
        for name, kind in _TABLES.items():
            value = getattr(self, name)
            if not isinstance(value, kind) and not (value is None and name in ('sessions', 'principal', 'distribution')):
                raise ValueError('configuration requires typed limits and policies')
        if self.network.max_packet_bytes < 4 * ((self.gateway.max_message_bytes + 2) // 3) + self.network.max_metadata_bytes + 6:
            raise ValueError('network packet budget must fit encoded payload and metadata')
        if self.distribution is not None and self.gateway.max_message_bytes + self.distribution.max_metadata_bytes + 4 > self.distribution.max_envelope_bytes:
            raise ValueError('distribution envelope must fit payload and metadata')

    def create_gateway(self, *, observer=None):
        if self.sessions is not None:
            return SessionGateway(self.gateway, policy=self.sessions, observer=observer)
        return Gateway(self.gateway, observer=observer)


_TABLES = {'gateway': Limits, 'network': NetworkLimits, 'sessions': SessionPolicy,
           'principal': PrincipalLimits, 'distribution': DistributionLimits}


def load_config(path: str | Path | None = None, *, overrides: dict | None = None) -> Config:
    """Precedence: defaults, explicitly named file, then per-table overrides."""
    document = {}
    if path is not None:
        try:
            with open(path, 'rb') as source:
                document = tomllib.load(source)
        except (OSError, ValueError):
            raise ValueError('unable to read gateway configuration') from None
    overrides = overrides or {}
    if not isinstance(overrides, dict) or document.keys() - _TABLES.keys() or overrides.keys() - _TABLES.keys():
        raise ValueError('unknown gateway configuration table')
    result = {}
    for name, kind in _TABLES.items():
        if name not in document and name not in overrides:
            continue
        file_values, explicit = document.get(name, {}), overrides.get(name, {})
        if not isinstance(file_values, dict) or not isinstance(explicit, dict):
            raise ValueError('configuration sections must be tables')
        values = file_values | explicit
        if values.keys() - {f.name for f in fields(kind)}:
            raise ValueError('unknown gateway configuration field')
        result[name] = kind(**values)
    return Config(**result)
