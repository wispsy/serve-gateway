"""Bounded authenticated TURN state; sockets and transport delivery are injected."""

from dataclasses import dataclass, field, fields
import hashlib
import inspect
import ipaddress
import json
import math
import secrets
import struct
import time

from .relay_credentials import NonceManager, TurnCredential, _ascii, _clock
from .stun import (AttributeType as A, MAX_MESSAGE_BYTES, MessageClass as C, Method as M, StunAttribute,
    StunError, StunMessage, decode, decode_address, encode, encode_address, error_attribute,
    verify_fingerprint, verify_integrity)
from .stun_server import StunService, _Bucket


PASSWORD_ALGORITHMS = b"\x00\x02\x00\x00\x00\x01\x00\x00"
_REASONS = {400: "Bad Request", 401: "Unauthenticated", 403: "Forbidden", 420: "Unknown Attribute",
    437: "Allocation Mismatch", 438: "Stale Nonce", 440: "Address Family not Supported",
    441: "Wrong Credentials", 442: "Unsupported Transport Protocol", 443: "Peer Address Family Mismatch",
    486: "Allocation Quota Reached", 508: "Insufficient Capacity"}


@dataclass(frozen=True, slots=True)
class RelayLimits:
    max_allocations: int = 32
    max_per_account: int = 2
    max_permissions: int = 32
    max_channels: int = 32
    max_data_bytes: int = 16384
    burst_bytes: int = 65536
    global_burst_bytes: int = 262144
    packet_burst: int = 128
    global_packet_burst: int = 1024
    rate_bytes: float = 131072.0
    rate_global_bytes: float = 4194304.0
    rate_packets: float = 256.0
    rate_global_packets: float = 4096.0
    max_lifetime: int = 3600
    max_session: int = 3600
    timeout_nonce: float = 600.0
    timeout_reuse: float = 30.0
    sweep_interval: float = 1.0
    port_min: int = 49152
    port_max: int = 65535

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name.startswith(("rate_", "timeout_")) or item.name == "sweep_interval":
                if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 2**30:
                    raise ValueError("relay rates and deadlines must be finite and positive")
            elif type(value) is not int or not 1 <= value <= 1048576:
                raise ValueError("relay capacities must be bounded positive integers")
        if self.max_allocations > 256 or self.max_per_account > self.max_allocations or self.max_permissions > 128 or self.max_channels > 128:
            raise ValueError("relay registry budgets exceed supported profile")
        if not 600 <= self.max_lifetime <= 3600 or not 600 <= self.max_session <= 86400:
            raise ValueError("relay leases require the 600-second default and finite session budget")
        if self.max_data_bytes > 64000 or self.burst_bytes < self.max_data_bytes + 64 or self.global_burst_bytes < self.burst_bytes:
            raise ValueError("relay byte budgets must fit one bounded datagram")
        if not 1024 <= self.port_min <= self.port_max <= 65535 or self.port_max - self.port_min + 1 < self.max_allocations:
            raise ValueError("relay port window must fit the selected pool")
        if self.timeout_nonce > 3600 or self.sweep_interval > 60 or self.timeout_reuse > 3600:
            raise ValueError("relay maintenance deadlines exceed supported profile")


@dataclass(frozen=True, slots=True)
class PeerPolicy:
    allow_networks: tuple[str, ...] = ()
    _networks: tuple = field(init=False, repr=False)

    def __post_init__(self):
        if not isinstance(self.allow_networks, tuple) or len(self.allow_networks) > 64:
            raise ValueError("bounded explicit peer networks required")
        try:
            networks = tuple(ipaddress.ip_network(item, strict=True) for item in self.allow_networks if isinstance(item, str))
        except ValueError:
            raise ValueError("invalid relay peer network") from None
        if len(networks) != len(self.allow_networks):
            raise ValueError("invalid relay peer network")
        object.__setattr__(self, "_networks", networks)

    def allows(self, host):
        address = ipaddress.ip_address(host)
        checked = address.ipv4_mapped if address.version == 6 and address.ipv4_mapped is not None else address
        if checked.is_unspecified or checked.is_multicast or checked.version == 4 and int(checked) == 0xFFFFFFFF:
            return False
        return checked.is_global or any(checked.version == network.version and checked in network for network in self._networks)


@dataclass(frozen=True, slots=True)
class RelaySlot:
    identifier: int
    family: int
    address: tuple = field(repr=False)


@dataclass(frozen=True, slots=True)
class TurnStatus:
    live: bool
    sources: int
    transactions: int
    allocations: int
    permissions: int
    channels: int
    received: int
    responded: int
    dropped: int
    replayed: int
    collisions: int
    bytes_to_peer: int
    bytes_to_client: int


@dataclass(slots=True)
class _Bytes:
    tokens: float
    updated: float

    def refill(self, now, rate, burst):
        self.tokens = min(burst, self.tokens + max(0, now - self.updated) * rate)
        self.updated = max(self.updated, now)


@dataclass(slots=True)
class _Allocation:
    client: tuple = field(repr=False)
    credential: TurnCredential = field(repr=False)
    slot: RelaySlot = field(repr=False)
    deliver: object = field(repr=False)
    expires: float
    hard_expires: float
    to_peer: _Bytes = field(repr=False)
    to_client: _Bytes = field(repr=False)
    packets_to_peer: _Bucket = field(repr=False)
    packets_to_client: _Bucket = field(repr=False)
    permissions: dict = field(default_factory=dict, repr=False)
    channels: dict = field(default_factory=dict, repr=False)


class _Refused(Exception):
    def __init__(self, code, *, credential=None, algorithm="sha1", challenge=False, extra=()):
        super().__init__("relay_request_refused")
        self.code, self.credential, self.algorithm = code, credential, algorithm
        self.challenge, self.extra = challenge, extra


def encode_channel(number, data, *, padded=False):
    if type(number) is not int or not 0x4000 <= number <= 0x4FFF or not isinstance(data, bytes) or len(data) > 65535 or type(padded) is not bool:
        raise StunError("invalid_channel")
    result = struct.pack("!HH", number, len(data)) + data
    return result + bytes((-len(data)) % 4) if padded else result


def decode_channel(packet, *, padded=False, max_data_bytes=64000):
    if not isinstance(packet, bytes) or len(packet) < 4 or type(padded) is not bool or type(max_data_bytes) is not int or not 0 <= max_data_bytes <= 65535:
        raise StunError("invalid_channel")
    number, size = struct.unpack_from("!HH", packet)
    exact, aligned = 4 + size, 4 + ((size + 3) & ~3)
    if not 0x4000 <= number <= 0x4FFF or size > max_data_bytes or (len(packet) != aligned if padded else len(packet) not in (exact, aligned)):
        raise StunError("invalid_channel")
    return number, packet[4:exact]


class TurnService(StunService):
    """One loop, injected finite relay pool and nonblocking credential provider."""

    def __init__(self, credentials, pool, *, send, limits=None, relay_limits=None, peer_policy=None,
                 clock=time.monotonic, wall_clock=time.time):
        super().__init__(limits, clock=clock)
        self.relay_limits = RelayLimits() if relay_limits is None else relay_limits
        self.peer_policy = PeerPolicy() if peer_policy is None else peer_policy
        if not isinstance(self.relay_limits, RelayLimits) or not isinstance(self.peer_policy, PeerPolicy):
            raise ValueError("typed relay limits and peer policy required")
        if not _ascii(getattr(credentials, "realm", None), 127) or not callable(getattr(credentials, "lookup", None)) or inspect.iscoroutinefunction(credentials.lookup):
            raise ValueError("explicit ASCII realm and synchronous credential provider required")
        if not callable(send) or any(not callable(getattr(pool, name, None)) for name in ("acquire", "release", "sendto")) or not callable(wall_clock):
            raise ValueError("finite pool, output callback and wall clock required")
        self.credentials, self.realm, self.pool, self.send = credentials, credentials.realm, pool, send
        self.wall_clock = wall_clock
        if self.limits.max_reply_bytes < 512 or self.limits.max_datagram_bytes < 1024 or self.limits.max_attributes < 16:
            raise ValueError("TURN control budgets must fit authenticated protocol exchanges")
        self.nonces = NonceManager(timeout=self.relay_limits.timeout_nonce, clock=wall_clock)
        self._allocations, self._slots = {}, {}
        now = self._now()
        self._next_sweep = now
        self._global_peer = _Bytes(float(self.relay_limits.global_burst_bytes), now)
        self._global_client = _Bytes(float(self.relay_limits.global_burst_bytes), now)
        self._packets_peer = _Bucket(float(self.relay_limits.global_packet_burst), now, 0)
        self._packets_client = _Bucket(float(self.relay_limits.global_packet_burst), now, 0)
        self._bytes_peer = self._bytes_client = 0

    @property
    def status(self):
        self.sweep(force=True)
        return TurnStatus(not self._closed, len(self._sources), len(self._transactions), len(self._allocations),
            sum(len(item.permissions) for item in self._allocations.values()),
            sum(len(item.channels) for item in self._allocations.values()), self._received, self._responded,
            self._dropped, self._replayed, self._collisions, self._bytes_peer, self._bytes_client)

    def sweep(self, *, force=False):
        now = self._now()
        if not force and now < self._next_sweep:
            return
        self._next_sweep = now + self.relay_limits.sweep_interval
        super().sweep()
        for key, allocation in tuple(self._allocations.items()):
            if allocation.expires <= now or allocation.hard_expires <= now:
                self.release(key)
                continue
            allocation.permissions = {ip: expires for ip, expires in allocation.permissions.items() if expires > now}
            allocation.channels = {number: entry for number, entry in allocation.channels.items() if entry[1] > now}

    def _allocation(self, client):
        allocation = self._allocations.get(client)
        if allocation is not None and min(allocation.expires, allocation.hard_expires) <= self._now():
            self.release(client)
            return None
        return allocation

    def release(self, client):
        allocation = self._allocations.pop(client, None)
        if allocation is not None:
            self._slots.pop(allocation.slot.identifier, None)
            self.pool.release(allocation.slot)
        for key in tuple(self._transactions):
            if key[0] == client:
                del self._transactions[key]

    def close(self):
        for key in tuple(self._allocations):
            self.release(key)
        super().close()

    def _client(self, address, context):
        if context is not None and (not isinstance(context, str) or not 1 <= len(context) <= 64 or not context.isascii()):
            raise StunError("invalid_context")
        return context, self._source(address)

    def _nonce_source(self, client):
        return json.dumps(client, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    def _challenge(self, client):
        return (StunAttribute(A.REALM, self.realm.encode("ascii")),
                StunAttribute(A.NONCE, self.nonces.issue(self._nonce_source(client))),
                StunAttribute(A.PASSWORD_ALGORITHMS, PASSWORD_ALGORITHMS))

    def _authenticate(self, message, packet, client):
        if message.get(A.MESSAGE_INTEGRITY) is None and message.get(A.MESSAGE_INTEGRITY_SHA256) is None:
            raise _Refused(401, challenge=True)
        username, realm, nonce = message.get(A.USERNAME), message.get(A.REALM), message.get(A.NONCE)
        if username is None or realm is None or nonce is None:
            raise _Refused(400)
        try:
            username, realm = username.decode("ascii"), realm.decode("ascii")
        except UnicodeError:
            raise _Refused(401, challenge=True) from None
        if not _ascii(username, 160) or realm != self.realm:
            raise _Refused(401, challenge=True)
        selected, algorithms = message.get(A.PASSWORD_ALGORITHM), message.get(A.PASSWORD_ALGORITHMS)
        legacy = selected is None and algorithms is None
        if legacy:
            password_algorithm = 1
        else:
            if algorithms != PASSWORD_ALGORITHMS or selected not in (b"\0\x01\0\0", b"\0\x02\0\0"):
                raise _Refused(400)
            password_algorithm = int.from_bytes(selected[:2])
        existing = self._allocation(client)
        if existing is not None and username == existing.credential.username:
            credential = existing.credential
            if password_algorithm != credential.password_algorithm:
                raise _Refused(400)
        else:
            try:
                credential = self.credentials.lookup(username, password_algorithm)
                if inspect.iscoroutine(credential):
                    credential.close()
                    credential = None
            except Exception:
                credential = None
            if not isinstance(credential, TurnCredential) or credential.username != username or credential.realm != self.realm or credential.password_algorithm != password_algorithm or credential.expires_at <= _clock(self.wall_clock):
                raise _Refused(401, challenge=True)
        request_algorithm = "sha256" if message.get(A.MESSAGE_INTEGRITY_SHA256) is not None else "sha1"
        if not verify_integrity(packet, credential.key, algorithm=request_algorithm):
            raise _Refused(401, challenge=True)
        response_algorithm = "sha1" if legacy else "sha256"
        if not self.nonces.valid(nonce, self._nonce_source(client)):
            raise _Refused(438, credential=credential, algorithm=response_algorithm, challenge=True)
        return credential, response_algorithm

    def _required(self, message, code, size=None):
        value = message.get(code)
        if value is None or size is not None and len(value) != size:
            raise _Refused(400)
        return value

    def _family(self, message, *, default=4):
        value = message.get(A.REQUESTED_ADDRESS_FAMILY)
        if value is None:
            return default
        if len(value) != 4 or value[0] not in (1, 2):
            raise _Refused(400)
        return 4 if value[0] == 1 else 6

    def _peer(self, value, transaction, allocation, *, port_required=False):
        try:
            address = decode_address(value, transaction)
        except StunError:
            raise _Refused(400) from None
        if ipaddress.ip_address(address[0]).version != allocation.slot.family:
            raise _Refused(443)
        if port_required and address[1] == 0:
            raise _Refused(400)
        if not self.peer_policy.allows(address[0]):
            raise _Refused(403)
        return address

    def _lifetime(self, message, now, *, remaining=None, refresh=False):
        value = message.get(A.LIFETIME)
        if value is not None and len(value) != 4:
            raise _Refused(400)
        desired = int.from_bytes(value) if value is not None else 600
        if refresh and desired == 0:
            return 0
        maximum = min(self.relay_limits.max_lifetime, self.relay_limits.max_session)
        if remaining is not None:
            maximum = min(maximum, int(remaining))
        if maximum < 600:
            raise _Refused(403)
        return min(maximum, max(600, desired))

    def _process(self, message, client, credential, deliver):
        now, limits = self._now(), self.relay_limits
        unknown = sorted({item.code for item in message.attributes if item.code < 0x8000 and
            (item.code not in {int(value) for value in A} or item.code in (A.DONT_FRAGMENT, A.USERHASH))})
        if unknown:
            raise _Refused(420, extra=(StunAttribute(A.UNKNOWN_ATTRIBUTES, b"".join(struct.pack("!H", code) for code in unknown)),))
        allocation = self._allocation(client)
        if allocation is not None:
            allocation.permissions = {ip: expires for ip, expires in allocation.permissions.items() if expires > now}
            allocation.channels = {number: entry for number, entry in allocation.channels.items() if entry[1] > now}
        if message.method == M.ALLOCATE:
            if allocation is not None:
                raise _Refused(437)
            transport = self._required(message, A.REQUESTED_TRANSPORT, 4)
            if transport[0] != 17:
                raise _Refused(442)
            even = message.get(A.EVEN_PORT)
            reservation = message.get(A.RESERVATION_TOKEN)
            if reservation is not None and (even is not None or message.get(A.REQUESTED_ADDRESS_FAMILY) is not None):
                raise _Refused(400)
            if reservation is not None:
                raise _Refused(508)
            if even is not None and len(even) != 1:
                raise _Refused(400)
            if even is not None and even[0] & 0x80:
                raise _Refused(508)
            family = self._family(message)
            if family not in self.pool.families:
                raise _Refused(440)
            if len(self._allocations) >= limits.max_allocations or sum(
                    entry.credential.account == credential.account for entry in self._allocations.values()) >= limits.max_per_account:
                raise _Refused(486)
            lifetime = self._lifetime(message, now)
            slot = self.pool.acquire(family, even=even is not None)
            if slot is None:
                raise _Refused(508)
            allocation = _Allocation(client, credential, slot, deliver, now + lifetime, now + limits.max_session,
                _Bytes(float(limits.burst_bytes), now), _Bytes(float(limits.burst_bytes), now),
                _Bucket(float(limits.packet_burst), now, 0), _Bucket(float(limits.packet_burst), now, 0))
            self._allocations[client] = allocation
            self._slots[slot.identifier] = allocation
            return (StunAttribute(A.XOR_RELAYED_ADDRESS, encode_address(slot.address, message.transaction_id)),
                StunAttribute(A.LIFETIME, struct.pack("!I", lifetime)),
                StunAttribute(A.XOR_MAPPED_ADDRESS, encode_address(client[1][:2], message.transaction_id)))
        if allocation is None:
            raise _Refused(437)
        if credential.username != allocation.credential.username:
            raise _Refused(441)
        if message.method == M.REFRESH:
            if self._family(message, default=allocation.slot.family) != allocation.slot.family:
                raise _Refused(443)
            lifetime = self._lifetime(message, now, remaining=allocation.hard_expires - now, refresh=True)
            if lifetime == 0:
                self.release(client)
            else:
                allocation.expires = now + lifetime
            return (StunAttribute(A.LIFETIME, struct.pack("!I", lifetime)),)
        if message.method == M.CREATE_PERMISSION:
            values = message.all(A.XOR_PEER_ADDRESS)
            if not values:
                raise _Refused(400)
            peers = {self._peer(value, message.transaction_id, allocation)[0] for value in values}
            if len(peers | allocation.permissions.keys()) > limits.max_permissions:
                raise _Refused(508)
            allocation.permissions.update((peer, now + 300) for peer in peers)
            return ()
        if message.method == M.CHANNEL_BIND:
            number = int.from_bytes(self._required(message, A.CHANNEL_NUMBER, 4)[:2])
            peer = self._peer(self._required(message, A.XOR_PEER_ADDRESS), message.transaction_id, allocation, port_required=True)
            if not 0x4000 <= number <= 0x4FFF or number in allocation.channels and allocation.channels[number][0] != peer or any(
                    current != number and entry[0] == peer for current, entry in allocation.channels.items()):
                raise _Refused(400)
            if len(allocation.channels) + (number not in allocation.channels) > limits.max_channels or len(allocation.permissions.keys() | {peer[0]}) > limits.max_permissions:
                raise _Refused(508)
            allocation.channels[number] = peer, now + 600
            allocation.permissions[peer[0]] = now + 300
            return ()
        raise _Refused(400)

    def _charge_data(self, allocation, payload, *, to_peer):
        now, limits = self._now(), self.relay_limits
        amount = len(payload) + 64  # Includes a fixed per-datagram cost, even for empty payloads.
        local = allocation.to_peer if to_peer else allocation.to_client
        global_bucket = self._global_peer if to_peer else self._global_client
        local.refill(now, limits.rate_bytes, limits.burst_bytes)
        global_bucket.refill(now, limits.rate_global_bytes, limits.global_burst_bytes)
        if len(payload) > limits.max_data_bytes or min(local.tokens, global_bucket.tokens) < amount:
            return False
        local.tokens -= amount
        global_bucket.tokens -= amount
        return True

    def _charge_packet(self, allocation, *, to_peer):
        now, limits = self._now(), self.relay_limits
        local = allocation.packets_to_peer if to_peer else allocation.packets_to_client
        global_bucket = self._packets_peer if to_peer else self._packets_client
        if not local.take(now, limits.rate_packets, limits.packet_burst) or not global_bucket.take(now, limits.rate_global_packets, limits.global_packet_burst):
            raise StunError("relay_packet_budget")

    def _to_peer(self, allocation, peer, payload):
        if peer[1] == 0 or allocation.permissions.get(peer[0], 0) <= self._now() or not self.peer_policy.allows(peer[0]) or not self._charge_data(allocation, payload, to_peer=True):
            raise StunError("relay_refused")
        if self.pool.sendto(allocation.slot, payload, peer) is not True:
            raise StunError("relay_output_full")
        self._bytes_peer += len(payload)

    def on_peer(self, slot, payload, address):
        if self._closed:
            return
        self.sweep()
        allocation = self._slots.get(slot.identifier)
        try:
            if allocation is None or self._allocation(allocation.client) is not allocation:
                raise StunError("no_allocation")
            self._charge_packet(allocation, to_peer=False)
            source = self._source(address)[:2]
            if allocation.permissions.get(source[0], 0) <= self._now() or not self.peer_policy.allows(source[0]) or not self._charge_data(allocation, payload, to_peer=False):
                raise StunError("relay_refused")
            number = next((number for number, entry in allocation.channels.items() if entry[0] == source and entry[1] > self._now()), None)
            if number is not None:
                packet = encode_channel(number, payload, padded=allocation.client[0] is not None)
            else:
                transaction = secrets.token_bytes(12)
                packet = encode(StunMessage(M.DATA, C.INDICATION, transaction, (
                    StunAttribute(A.XOR_PEER_ADDRESS, encode_address(source, transaction)), StunAttribute(A.DATA, payload))))
            if allocation.deliver(packet) is not True:
                raise StunError("relay_output_full")
            self._bytes_client += len(payload)
        except StunError:
            self._dropped += 1

    def handle(self, packet, address, *, context=None, send=None):
        self._received += 1
        if self._closed:
            self._dropped += 1
            return None
        try:
            client = self._client(address, context)
            self.sweep()
            allocation = self._allocation(client)
            if isinstance(packet, bytes) and packet and 0x40 <= packet[0] <= 0x4F:
                if allocation is None:
                    raise StunError("no_allocation")
                self._charge_packet(allocation, to_peer=True)
                number, payload = decode_channel(packet, padded=context is not None, max_data_bytes=self.relay_limits.max_data_bytes)
                channel = allocation.channels.get(number)
                if channel is None or channel[1] <= self._now():
                    raise StunError("no_channel")
                self._to_peer(allocation, channel[0], payload)
                return None
            indication = isinstance(packet, bytes) and len(packet) >= 2 and struct.unpack_from("!H", packet)[0] & 0xC110 == 0x0010
            if indication:
                if allocation is None:
                    raise StunError("no_allocation")
                self._charge_packet(allocation, to_peer=True)
            elif not self._admit(client[1], self._now()):
                raise StunError("overloaded")
            maximum = min(MAX_MESSAGE_BYTES, max(self.limits.max_datagram_bytes, self.relay_limits.max_data_bytes + 512))
            message = decode(packet, max_message_bytes=maximum, max_attributes=self.limits.max_attributes)
            if message.get(A.FINGERPRINT) is not None and not verify_fingerprint(packet):
                raise StunError("invalid_fingerprint")
            if message.kind == C.INDICATION:
                if allocation is None or message.method != M.SEND or any(
                        item.code < 0x8000 and (item.code not in {int(value) for value in A} or item.code == A.DONT_FRAGMENT) for item in message.attributes):
                    raise StunError("invalid_indication")
                value, payload = message.get(A.XOR_PEER_ADDRESS), message.get(A.DATA)
                if value is None or payload is None:
                    raise StunError("invalid_indication")
                try:
                    peer = self._peer(value, message.transaction_id, allocation, port_required=True)
                except _Refused:
                    raise StunError("invalid_indication") from None
                self._to_peer(allocation, peer, payload)
                return None
            if message.kind != C.REQUEST or len(packet) > self.limits.max_datagram_bytes:
                raise StunError("overloaded")
            cache_key, digest = (client, message.transaction_id), hashlib.sha256(packet).digest()
            cached = self._transactions.get(cache_key)
            if cached is not None:
                if cached[1] != digest:
                    self._collisions += 1
                    raise StunError("transaction_collision")
                self._replayed += 1
                self._responded += 1
                return cached[2]
            if len(self._transactions) >= self.limits.max_transactions:
                raise StunError("overloaded")
            credential, algorithm = None, "sha1"
            try:
                if message.method == M.BINDING:
                    response = self._reply(message, client[1])
                else:
                    credential, algorithm = self._authenticate(message, packet, client)
                    delivery = send if send is not None else lambda data: self.send(data, address)
                    if not callable(delivery):
                        raise _Refused(400)
                    attributes = self._process(message, client, credential, delivery)
                    attributes += (StunAttribute(A.SOFTWARE, b"serve-gateway"),)
                    response = encode(StunMessage(message.method, C.SUCCESS, message.transaction_id, attributes),
                        integrity_key=credential.key, integrity=algorithm, fingerprint=True)
            except _Refused as refused:
                if refused.credential is not None:
                    credential, algorithm = refused.credential, refused.algorithm
                attributes = (error_attribute(refused.code, _REASONS[refused.code]),) + refused.extra
                if refused.challenge:
                    attributes += self._challenge(client)
                attributes += (StunAttribute(A.SOFTWARE, b"serve-gateway"),)
                response = encode(StunMessage(message.method, C.ERROR, message.transaction_id, attributes),
                    integrity_key=credential.key if credential is not None else None, integrity=algorithm, fingerprint=True)
            if len(response) > self.limits.max_reply_bytes:
                raise StunError("too_large")
            self._transactions[cache_key] = self._now() + self.limits.timeout_transaction, digest, response
            self._responded += 1
            return response
        except StunError:
            self._dropped += 1
            return None


__all__ = ["PASSWORD_ALGORITHMS", "PeerPolicy", "RelayLimits", "RelaySlot", "TurnService", "TurnStatus",
           "decode_channel", "encode_channel"]
