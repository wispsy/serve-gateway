"""Finite injectable principal quotas and deterministic token-bucket accounting."""

from dataclasses import dataclass, fields
import math
import time
from typing import Protocol

from .models import identifier


@dataclass(frozen=True, slots=True)
class PrincipalLimits:
    max_principals: int = 128
    max_connections: int = 4
    max_sessions: int = 4
    max_subscriptions: int = 32
    command_burst: int = 64
    byte_burst: int = 1048576
    commands_per_second: float = 32.0
    bytes_per_second: float = 262144.0
    timeout_inactive: float = 300.0

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name in ("commands_per_second", "bytes_per_second", "timeout_inactive"):
                if type(value) not in (int, float) or not 0 < value <= 2**53 or not math.isfinite(value):
                    raise ValueError("principal rates and deadlines must be finite and positive")
            elif type(value) is not int or not 0 < value <= 2**53:
                raise ValueError("principal capacities must be positive bounded integers")


@dataclass(frozen=True, slots=True)
class PrincipalStatus:
    principals: int
    connections: int
    accepted: int
    rejected: int


class PrincipalPolicy(Protocol):
    limits: PrincipalLimits
    def connect(self, principal: str) -> bool: ...
    def allow(self, principal: str, operation: str, channel: str | None = None, size: int = 0) -> bool: ...
    def disconnect(self, principal: str) -> None: ...


@dataclass(slots=True)
class _State:
    commands: float
    bytes: float
    updated: float
    seen: float
    connections: int = 0


class QuotaPolicy:
    """One loop, finite identity retention, shared command/payload budgets per peer."""

    def __init__(self, limits=None, *, clock=time.monotonic):
        self.limits, self.clock = limits or PrincipalLimits(), clock
        if not isinstance(self.limits, PrincipalLimits) or not callable(clock):
            raise ValueError("typed principal limits and a clock callable are required")
        self._states = {}
        self._accepted = self._rejected = 0

    @property
    def status(self):
        return PrincipalStatus(len(self._states), sum(state.connections for state in self._states.values()),
                               self._accepted, self._rejected)

    def _now(self):
        value = self.clock()
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError("principal clock must be finite")
        return value

    def sweep(self):
        now = self._now()
        expired = [peer for peer, state in self._states.items()
                   if state.connections == 0 and now - state.seen >= self.limits.timeout_inactive]
        for peer in expired:
            del self._states[peer]
        return len(expired)

    def _charge(self, state, size):
        now = self._now()
        elapsed = max(0, now - state.updated)
        state.commands = min(self.limits.command_burst, state.commands + elapsed * self.limits.commands_per_second)
        state.bytes = min(self.limits.byte_burst, state.bytes + elapsed * self.limits.bytes_per_second)
        state.updated = max(state.updated, now)
        state.seen = max(state.seen, state.updated)
        if state.commands < 1 or state.bytes < size:
            self._rejected += 1
            return False
        state.commands -= 1
        state.bytes -= size
        self._accepted += 1
        return True

    def connect(self, principal):
        identifier(principal)
        self.sweep()
        state = self._states.get(principal)
        if state is None:
            if len(self._states) >= self.limits.max_principals:
                self._rejected += 1
                return False
            now = self._now()
            state = _State(float(self.limits.command_burst), float(self.limits.byte_burst), now, now)
            self._states[principal] = state
        if state.connections >= self.limits.max_connections:
            self._rejected += 1
            return False
        if not self._charge(state, 0):
            return False
        state.connections += 1
        return True

    def allow(self, principal, operation, channel=None, size=0):
        identifier(principal)
        if channel is not None:
            identifier(channel)
        if operation not in ("connect", "open", "resume", "subscribe", "unsubscribe", "publish", "receive") or type(size) is not int or size < 0:
            raise ValueError("invalid principal operation or payload size")
        state = self._states.get(principal)
        if state is None or state.connections == 0:
            self._rejected += 1
            return False
        return self._charge(state, size)

    def disconnect(self, principal):
        state = self._states.get(principal)
        if state is not None and state.connections:
            state.connections -= 1
            state.seen = max(state.seen, self._now())
