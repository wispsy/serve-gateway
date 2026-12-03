"""Bounded RFC 8489 wire messages using standard-library integrity primitives."""

from dataclasses import dataclass, field
from enum import IntEnum
import hmac
import ipaddress
import struct
import zlib


MAGIC_COOKIE = 0x2112A442
MAX_MESSAGE_BYTES = 65552
MAX_ATTRIBUTES = 128
_HEADER = struct.Struct("!HHI12s")
_ATTRIBUTE = struct.Struct("!HH")


class StunError(ValueError):
    """Fixed framing/limit code without packet, address or credential contents."""


class MessageClass(IntEnum):
    REQUEST = 0
    INDICATION = 1
    SUCCESS = 2
    ERROR = 3


class Method(IntEnum):
    BINDING = 0x001
    ALLOCATE = 0x003
    REFRESH = 0x004
    SEND = 0x006
    DATA = 0x007
    CREATE_PERMISSION = 0x008
    CHANNEL_BIND = 0x009


class AttributeType(IntEnum):
    MAPPED_ADDRESS = 0x0001
    USERNAME = 0x0006
    MESSAGE_INTEGRITY = 0x0008
    ERROR_CODE = 0x0009
    UNKNOWN_ATTRIBUTES = 0x000A
    CHANNEL_NUMBER = 0x000C
    LIFETIME = 0x000D
    XOR_PEER_ADDRESS = 0x0012
    DATA = 0x0013
    REALM = 0x0014
    NONCE = 0x0015
    XOR_RELAYED_ADDRESS = 0x0016
    REQUESTED_ADDRESS_FAMILY = 0x0017
    EVEN_PORT = 0x0018
    REQUESTED_TRANSPORT = 0x0019
    DONT_FRAGMENT = 0x001A
    MESSAGE_INTEGRITY_SHA256 = 0x001C
    PASSWORD_ALGORITHM = 0x001D
    USERHASH = 0x001E
    XOR_MAPPED_ADDRESS = 0x0020
    RESERVATION_TOKEN = 0x0022
    PRIORITY = 0x0024
    USE_CANDIDATE = 0x0025
    PASSWORD_ALGORITHMS = 0x8002
    SOFTWARE = 0x8022
    FINGERPRINT = 0x8028
    ICE_CONTROLLED = 0x8029
    ICE_CONTROLLING = 0x802A


_INTEGRITY = {AttributeType.MESSAGE_INTEGRITY, AttributeType.MESSAGE_INTEGRITY_SHA256}
_PROTECTED = _INTEGRITY | {AttributeType.FINGERPRINT}


def _uint(value, maximum):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
        raise StunError("invalid_integer")
    return int(value)


def _transaction(value):
    if not isinstance(value, bytes) or len(value) != 12:
        raise StunError("invalid_transaction")
    return value


@dataclass(frozen=True, slots=True)
class StunAttribute:
    code: int
    value: bytes = field(repr=False)

    def __post_init__(self):
        _uint(self.code, 65535)
        if not isinstance(self.value, bytes) or len(self.value) > 65535:
            raise StunError("invalid_attribute")


@dataclass(frozen=True, slots=True)
class StunMessage:
    method: int
    kind: MessageClass
    transaction_id: bytes = field(repr=False)
    attributes: tuple[StunAttribute, ...] = ()

    def __post_init__(self):
        _uint(self.method, 4095)
        _uint(self.kind, 3)
        _transaction(self.transaction_id)
        object.__setattr__(self, "kind", MessageClass(self.kind))
        if not isinstance(self.attributes, tuple) or len(self.attributes) > MAX_ATTRIBUTES or any(
                not isinstance(item, StunAttribute) for item in self.attributes):
            raise StunError("invalid_attributes")

    def get(self, code):
        """Return the first effective attribute value, or None."""
        return next((item.value for item in self.attributes if item.code == code), None)

    def all(self, code):
        return tuple(item.value for item in self.attributes if item.code == code)


def _type(method, kind):
    low, middle, high = method & 15, (method >> 4) & 7, method >> 7
    return low | middle << 5 | high << 9 | (kind & 1) << 4 | (kind >> 1) << 8


def _scan(packet, maximum=MAX_MESSAGE_BYTES, attributes=MAX_ATTRIBUTES):
    if type(maximum) is not int or not 20 <= maximum <= MAX_MESSAGE_BYTES or type(attributes) is not int or not 1 <= attributes <= MAX_ATTRIBUTES:
        raise StunError("invalid_limits")
    if not isinstance(packet, bytes) or len(packet) < 20:
        raise StunError("invalid_header")
    if len(packet) > maximum:
        raise StunError("too_large")
    message_type, length, cookie, transaction = _HEADER.unpack_from(packet)
    if message_type & 0xC000 or cookie != MAGIC_COOKIE or length % 4 or length + 20 != len(packet):
        raise StunError("invalid_header")
    frames, position = [], 20
    while position < len(packet):
        if len(frames) == attributes:
            raise StunError("too_many_attributes")
        if position + 4 > len(packet):
            raise StunError("invalid_attribute")
        code, size = _ATTRIBUTE.unpack_from(packet, position)
        end = position + 4 + size
        padded = (end + 3) & ~3
        if padded > len(packet):
            raise StunError("invalid_attribute")
        if code == AttributeType.MESSAGE_INTEGRITY and size != 20:
            raise StunError("invalid_integrity")
        if code == AttributeType.MESSAGE_INTEGRITY_SHA256 and (not 16 <= size <= 32 or size % 4):
            raise StunError("invalid_integrity")
        if code == AttributeType.FINGERPRINT and (size != 4 or padded != len(packet)):
            raise StunError("invalid_fingerprint")
        frames.append((code, position, end, packet[position + 4:end]))
        position = padded
    method = (message_type & 15) | ((message_type >> 5) & 7) << 4 | ((message_type >> 9) & 31) << 7
    kind = ((message_type >> 4) & 1) | ((message_type >> 8) & 1) << 1
    return method, MessageClass(kind), transaction, frames


def decode(packet, *, max_message_bytes=MAX_MESSAGE_BYTES, max_attributes=MAX_ATTRIBUTES):
    """Decode one exact message; exclude ordinary attributes after integrity.

    RFC 8489 section 9 requires ignoring ordinary attributes after the first
    integrity attribute. Keep integrity/fingerprint metadata for verification.
    Integrity verification must use the original wire bytes, including padding.
    """
    method, kind, transaction, frames = _scan(packet, max_message_bytes, max_attributes)
    effective, protected = [], False
    for code, start, end, value in frames:
        if not protected or code in _PROTECTED:
            effective.append(StunAttribute(code, value))
        if code in _INTEGRITY:
            protected = True
    return StunMessage(method, kind, transaction, tuple(effective))


def _header(message, body_length):
    if body_length > 65532:
        raise StunError("too_large")
    return _HEADER.pack(_type(message.method, message.kind), body_length, MAGIC_COOKIE, message.transaction_id)


def _field(code, value):
    return _ATTRIBUTE.pack(code, len(value)) + value + bytes((-len(value)) % 4)


def _algorithm(name):
    if name == "sha1":
        return AttributeType.MESSAGE_INTEGRITY, 20
    if name == "sha256":
        return AttributeType.MESSAGE_INTEGRITY_SHA256, 32
    raise StunError("invalid_algorithm")


def _key(key):
    if not isinstance(key, bytes) or not 1 <= len(key) <= 4096:
        raise StunError("invalid_key")
    return key


def encode(message, *, integrity_key=None, integrity="sha1", fingerprint=False):
    """Build one message, optionally appending integrity and fingerprint.

    Literal supplied attributes are framed with zero padding. Adding protection
    refuses existing protection attributes; verifying a received packet always
    requires its original bytes, rather than a re-encoded decoded object.
    """
    if not isinstance(message, StunMessage) or type(fingerprint) is not bool:
        raise StunError("invalid_message")
    code, size = _algorithm(integrity)
    if (integrity_key is not None or fingerprint) and any(item.code in _PROTECTED for item in message.attributes):
        raise StunError("existing_protection")
    body = b"".join(_field(item.code, item.value) for item in message.attributes)
    if integrity_key is not None:
        prefix = _header(message, len(body) + 4 + size) + body
        body += _field(code, hmac.digest(_key(integrity_key), prefix, integrity))
    if fingerprint:
        prefix = _header(message, len(body) + 8) + body
        body += _field(AttributeType.FINGERPRINT, struct.pack("!I", zlib.crc32(prefix) ^ 0x5354554E))
    result = _header(message, len(body)) + body
    _scan(result)
    return result


def verify_integrity(packet, key, *, algorithm="sha1"):
    """Verify the first chosen integrity field over original bytes; SHA256 is full length."""
    key = _key(key)
    code, size = _algorithm(algorithm)
    method, kind, transaction, frames = _scan(packet)
    for current, start, end, value in frames:
        if current == code:
            if len(value) != size:
                return False
            prefix = packet[:2] + struct.pack("!H", end - 20) + packet[4:start]
            return hmac.compare_digest(value, hmac.digest(key, prefix, algorithm))
    return False


def verify_fingerprint(packet):
    method, kind, transaction, frames = _scan(packet)
    for code, start, end, value in frames:
        if code == AttributeType.FINGERPRINT:
            expected = struct.pack("!I", zlib.crc32(packet[:start]) ^ 0x5354554E)
            return hmac.compare_digest(value, expected)
    return False


def encode_address(address, transaction_id, *, xor=True):
    """Encode a numeric (host, port) pair; IPv6 masking includes the transaction ID."""
    _transaction(transaction_id)
    if type(xor) is not bool or not isinstance(address, tuple) or len(address) != 2 or not isinstance(address[0], str) or "%" in address[0]:
        raise StunError("invalid_address")
    port = _uint(address[1], 65535)
    try:
        ip = ipaddress.ip_address(address[0])
    except ValueError:
        raise StunError("invalid_address") from None
    packed = ip.packed
    if xor:
        port ^= MAGIC_COOKIE >> 16
        mask = struct.pack("!I", MAGIC_COOKIE) + transaction_id
        packed = bytes(one ^ two for one, two in zip(packed, mask))
    return struct.pack("!BBH", 0, 1 if ip.version == 4 else 2, port) + packed


def decode_address(value, transaction_id, *, xor=True):
    _transaction(transaction_id)
    if type(xor) is not bool or not isinstance(value, bytes) or len(value) not in (8, 20):
        raise StunError("invalid_address")
    reserved, family, port = struct.unpack_from("!BBH", value)
    if family not in (1, 2) or len(value) != (8 if family == 1 else 20):
        raise StunError("invalid_address")
    packed = value[4:]
    if xor:
        port ^= MAGIC_COOKIE >> 16
        mask = struct.pack("!I", MAGIC_COOKIE) + transaction_id
        packed = bytes(one ^ two for one, two in zip(packed, mask))
    return str(ipaddress.ip_address(packed)), port


def error_attribute(code, reason):
    if type(code) is not int or not 300 <= code <= 699 or not isinstance(reason, str) or len(reason) > 127 or any(ord(char) < 32 for char in reason):
        raise StunError("invalid_error")
    try:
        text = reason.encode("utf-8")
    except UnicodeError:
        raise StunError("invalid_error") from None
    return StunAttribute(AttributeType.ERROR_CODE, bytes((0, 0, code // 100, code % 100)) + text)


def decode_error(value):
    if not isinstance(value, bytes) or not 4 <= len(value) <= 512:
        raise StunError("invalid_error")
    code = (value[2] & 7) * 100 + value[3]
    if not 3 <= value[2] & 7 <= 6 or value[3] > 99:
        raise StunError("invalid_error")
    try:
        reason = value[4:].decode("utf-8")
    except UnicodeError:
        raise StunError("invalid_error") from None
    error_attribute(code, reason)
    return code, reason


__all__ = ["AttributeType", "MAGIC_COOKIE", "MAX_ATTRIBUTES", "MAX_MESSAGE_BYTES", "MessageClass", "Method",
           "StunAttribute", "StunError", "StunMessage", "decode", "decode_address", "decode_error", "encode",
           "encode_address", "error_attribute", "verify_fingerprint", "verify_integrity"]
