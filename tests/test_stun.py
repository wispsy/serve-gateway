"""Published wire vectors and adversarial bounds for the optional STUN codec."""

import hashlib
import hmac
import random
import struct
import unittest

from serve_gateway.stun import (AttributeType as A, MAX_ATTRIBUTES, MessageClass as C, Method,
    StunAttribute, StunError, StunMessage, decode, decode_address, decode_error, encode, encode_address,
    error_attribute, verify_fingerprint, verify_integrity)


# Published protocol octets: https://www.rfc-editor.org/rfc/rfc5769.html, sections 2.1–2.4.
REQUEST = bytes.fromhex('''
000100582112a442b7e7a701bc34d686fa87dfae
802200105354554e207465737420636c69656e74
002400046e0001ff80290008932ff9b151263b36
000600096576746a3a68367659202020
000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2
80280004e57a3bcf''')
IPV4 = bytes.fromhex('''
0101003c2112a442b7e7a701bc34d686fa87dfae
8022000b7465737420766563746f7220
002000080001a147e112a643
000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7
80280004c07d4c96''')
IPV6 = bytes.fromhex('''
010100482112a442b7e7a701bc34d686fa87dfae
8022000b7465737420766563746f7220
002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9
00080014a382954e4be67bf11784c97c8292c275bfe3ed41
80280004c8fb0b4c''')
LONG_TERM = bytes.fromhex('''
000100602112a44278ad3433c6ad72c029da412e
00060012e3839ee38388e383aae38383e382afe382b90000
0015001c662f2f3439396b39353464364f4c33346f4c39465354767936347341
0014000b6578616d706c652e6f726700
00080014f67024656dd64a3e02b8e0712e85c9a28ca89666''')
# RFC 8489 appendix B.1 with verified erratum 8434 (length, algorithm and tag).
SHA256_LONG_TERM = bytes.fromhex('''
000100902112a44278ad3433c6ad72c029da412e
001e00204a3cf38fef6992bda952c6780417da0f24819415569e60b205c46e41407f1704
001500296f624d61744a6f733241414143662f2f3439396b39353464364f4c33346f4c39465354767936347341000000
0014000b6578616d706c652e6f726700
001d000400020000
001c0020b5c7bf005b6c52a21c51c5e892f81924136296cb927c43149309278cc6518e65''')
PASSWORD = b'VOkJxbRl1RmTxUk/WvJxBt'
TRANSACTION = bytes.fromhex('b7e7a701bc34d686fa87dfae')


class VectorTests(unittest.TestCase):
    def test_published_request_and_both_address_families(self):
        for packet in (REQUEST, IPV4, IPV6):
            with self.subTest(packet=packet[:2]):
                self.assertTrue(verify_integrity(packet, PASSWORD))
                self.assertTrue(verify_fingerprint(packet))
                self.assertFalse(verify_integrity(packet, b'wrong'))
                self.assertFalse(verify_integrity(packet, PASSWORD, algorithm='sha256'))
        request = decode(REQUEST)
        self.assertEqual((request.method, request.kind, request.transaction_id), (Method.BINDING, C.REQUEST, TRANSACTION))
        self.assertEqual(request.get(A.USERNAME), b'evtj:h6vY')
        self.assertEqual(decode_address(decode(IPV4).get(A.XOR_MAPPED_ADDRESS), TRANSACTION), ('192.0.2.1', 32853))
        self.assertEqual(decode_address(decode(IPV6).get(A.XOR_MAPPED_ADDRESS), TRANSACTION), ('2001:db8:1234:5678:11:2233:4455:6677', 32853))

    def test_published_long_term_hmac_after_external_string_preparation(self):
        # Preparation/key selection belongs to the credential mechanism, not the wire codec.
        key = hashlib.md5('マトリックス:example.org:TheMatrIX'.encode(), usedforsecurity=False).digest()
        self.assertTrue(verify_integrity(LONG_TERM, key))
        self.assertFalse(verify_fingerprint(LONG_TERM))
        self.assertEqual(decode(LONG_TERM).get(A.REALM), b'example.org')

    def test_sha256_published_erratum_vector(self):
        key = hashlib.sha256('マトリックス:example.org:TheMatrIX'.encode()).digest()
        self.assertTrue(verify_integrity(SHA256_LONG_TERM, key, algorithm='sha256'))
        self.assertFalse(verify_integrity(SHA256_LONG_TERM, key))
        self.assertEqual(decode(SHA256_LONG_TERM).get(A.PASSWORD_ALGORITHM), b'\0\x02\0\0')


class CodecTests(unittest.TestCase):
    def message(self, *attributes, method=1, kind=C.REQUEST):
        return StunMessage(method, kind, TRANSACTION, tuple(attributes))

    def test_all_method_and_class_bits_round_trip(self):
        for method, kind, expected in ((1, C.REQUEST, 0x0001), (1, C.SUCCESS, 0x0101),
                (3, C.ERROR, 0x0113), (0x10, C.INDICATION, 0x0030),
                (0x80, C.REQUEST, 0x0200), (0xFFF, C.ERROR, 0x3FFF)):
            self.assertEqual(int.from_bytes(encode(self.message(method=method, kind=kind))[:2]), expected)
        for method in range(4096):
            for kind in C:
                self.assertEqual(decode(encode(self.message(method=method, kind=kind))), self.message(method=method, kind=kind))

    def test_unknown_duplicate_and_arbitrary_padding_attributes(self):
        attributes = (StunAttribute(0x7777, b'abc'), StunAttribute(0x7777, b'de'))
        packet = encode(self.message(*attributes))
        packet = packet[:27] + b'\xff' + packet[28:]
        result = decode(packet)
        self.assertEqual(result.all(0x7777), (b'abc', b'de'))
        self.assertEqual(result.get(0x7777), b'abc')
        self.assertIsNone(result.get(A.USERNAME))

    def test_sha1_sha256_fingerprint_and_body_tampering(self):
        message = self.message(StunAttribute(A.USERNAME, b'opaque'))
        for algorithm in ('sha1', 'sha256'):
            packet = encode(message, integrity_key=b'secret', integrity=algorithm, fingerprint=True)
            self.assertTrue(verify_integrity(packet, b'secret', algorithm=algorithm))
            self.assertTrue(verify_fingerprint(packet))
            changed = packet[:24] + bytes((packet[24] ^ 1,)) + packet[25:]
            self.assertFalse(verify_integrity(changed, b'secret', algorithm=algorithm))
            self.assertFalse(verify_fingerprint(changed))
        self.assertFalse(verify_integrity(encode(message), b'secret'))

    def test_unprotected_tail_is_ignored_and_still_counted(self):
        packet = encode(self.message(StunAttribute(A.USERNAME, b'allowed')), integrity_key=b'secret')
        tail = struct.pack('!HH', A.USERNAME, 6) + b'denied\0\0'
        packet = packet[:2] + struct.pack('!H', len(packet) - 20 + len(tail)) + packet[4:] + tail
        self.assertTrue(verify_integrity(packet, b'secret'))
        self.assertEqual(decode(packet).all(A.USERNAME), (b'allowed',))
        with self.assertRaisesRegex(StunError, 'too_many_attributes'):
            decode(packet, max_attributes=2)

    def test_integrity_fields_can_both_be_verified_in_wire_order(self):
        first = encode(self.message(StunAttribute(A.USERNAME, b'allowed')), integrity_key=b'secret')
        prefix = first[:2] + struct.pack('!H', len(first) - 20 + 36) + first[4:]
        packet = prefix + struct.pack('!HH', A.MESSAGE_INTEGRITY_SHA256, 32) + hmac.digest(b'secret', prefix, 'sha256')
        self.assertTrue(verify_integrity(packet, b'secret'))
        self.assertTrue(verify_integrity(packet, b'secret', algorithm='sha256'))

    def test_truncated_sha256_requires_a_separately_defined_usage(self):
        first = encode(self.message())
        prefix = first[:2] + struct.pack('!H', 20) + first[4:]
        packet = prefix + struct.pack('!HH', A.MESSAGE_INTEGRITY_SHA256, 16) + hmac.digest(b'secret', prefix, 'sha256')[:16]
        self.assertEqual(len(decode(packet).get(A.MESSAGE_INTEGRITY_SHA256)), 16)
        self.assertFalse(verify_integrity(packet, b'secret', algorithm='sha256'))

    def test_address_masking_families_ports_and_reserved_bits(self):
        for address in (('0.0.0.0', 0), ('255.255.255.255', 65535), ('::', 0), ('2001:db8::1', 65535)):
            for xor in (False, True):
                value = encode_address(address, TRANSACTION, xor=xor)
                self.assertEqual(decode_address(b'\xff' + value[1:], TRANSACTION, xor=xor), address)
        for value in (b'', bytes(8), b'\0\x02' + bytes(6)):
            with self.assertRaises(StunError):
                decode_address(value, TRANSACTION)

    def test_error_code_reserved_bits_and_safe_representations(self):
        value = error_attribute(438, 'Stale Nonce').value
        self.assertEqual(decode_error(b'\xff\xff' + bytes((value[2] | 0xF8,)) + value[3:]), (438, 'Stale Nonce'))
        self.assertNotIn('private-key', repr(self.message(StunAttribute(A.NONCE, b'private-key'))))
        for value in (b'', b'\0\0\x02\0', b'\0\0\x07\0', b'\0\0\x04\xff', b'\0\0\x04\0\xff'):
            with self.assertRaises(StunError):
                decode_error(value)

    def test_header_attribute_integrity_and_fingerprint_boundaries(self):
        for cut in range(len(REQUEST)):
            with self.assertRaises(StunError):
                decode(REQUEST[:cut])
        for offset, replacement in ((0, b'\xc0'), (2, b'\0\x01'), (4, b'\0\0\0\0'), (22, b'\xff\xff')):
            packet = REQUEST[:offset] + replacement + REQUEST[offset + len(replacement):]
            with self.assertRaises(StunError):
                decode(packet)
        for kind, size in ((A.MESSAGE_INTEGRITY, 16), (A.MESSAGE_INTEGRITY_SHA256, 12), (A.FINGERPRINT, 8)):
            with self.assertRaises(StunError):
                encode(self.message(StunAttribute(kind, bytes(size))))
        with self.assertRaises(StunError):
            encode(self.message(StunAttribute(A.FINGERPRINT, bytes(4)), StunAttribute(A.USERNAME, b'x')))
        with self.assertRaises(StunError):
            decode(REQUEST + b'\0')

    def test_constructor_and_explicit_capacity_validation(self):
        for action in (lambda: StunAttribute(True, b''), lambda: StunAttribute(1, bytearray()),
                       lambda: self.message(method=4096), lambda: self.message(kind=True),
                       lambda: StunMessage(1, C.REQUEST, b''),
                       lambda: self.message(*(StunAttribute(1, b'') for _ in range(MAX_ATTRIBUTES + 1))),
                       lambda: encode(self.message(StunAttribute(1, bytes(65535)))),
                       lambda: decode(REQUEST, max_message_bytes=20), lambda: decode(REQUEST, max_attributes=True),
                       lambda: encode(self.message(), integrity_key=b''),
                       lambda: encode(self.message(), integrity='md5'),
                       lambda: encode(self.message(StunAttribute(A.MESSAGE_INTEGRITY, bytes(20))), integrity_key=b'x')):
            with self.assertRaises(StunError):
                action()

    def test_seeded_malformed_corpus_has_only_fixed_protocol_failures(self):
        randomizer = random.Random(8489)
        for index in range(1000):
            packet = randomizer.randbytes(randomizer.randrange(256))
            try:
                decode(packet)
            except StunError as error:
                self.assertLess(len(str(error)), 32)
