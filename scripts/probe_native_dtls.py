"""Development-only DTLS dependency probe; no gateway runtime dependency."""

import argparse
import datetime
import hashlib
import hmac
from importlib.metadata import version
import json
from pathlib import Path
import platform
import ssl
import time

from OpenSSL import SSL
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def identity():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'native-probe')])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    return key, cert


def pair(*, wrong_pin=False):
    identities = [identity(), identity()]
    connections = []
    for number, (key, cert) in enumerate(identities):
        expected = identities[1-number][1].fingerprint(hashes.SHA256())
        if wrong_pin and number == 0:
            expected = bytes(32)
        context = SSL.Context(SSL.DTLS_METHOD)
        context.set_min_proto_version(0xFEFD)
        context.set_max_proto_version(0xFEFD)
        context.use_certificate(cert)
        context.use_privatekey(key)
        def verify(connection, certificate, error, depth, ok, expected=expected):
            certificate = certificate.to_cryptography()
            now = datetime.datetime.now(datetime.UTC)
            return depth == 0 and certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc and hmac.compare_digest(certificate.fingerprint(hashes.SHA256()), expected)
        context.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, verify)
        connection = SSL.Connection(context, None)
        connection.set_ciphertext_mtu(1200)
        (connection.set_connect_state if number == 0 else connection.set_accept_state)()
        connections.append(connection)
    return connections


def drain(connection):
    records = []
    for _ in range(64):
        try:
            flight = connection.bio_read(16384)
        except SSL.WantReadError:
            return records
        offset = 0
        while offset < len(flight):
            assert len(flight) - offset >= 13
            size = 13 + int.from_bytes(flight[offset+11:offset+13])
            assert 13 <= size <= 1200 and offset + size <= len(flight)
            records.append(flight[offset:offset+size])
            offset += size
    raise AssertionError('bounded_output_exceeded')


def handshake(connections):
    for _ in range(32):
        for number, connection in enumerate(connections):
            if not connection.get_finished():
                try:
                    connection.do_handshake()
                except SSL.WantReadError:
                    pass
            for packet in drain(connection):
                connections[1-number].bio_write(packet)
        if all(connection.get_finished() for connection in connections):
            return
    raise AssertionError('handshake_round_limit')


def probe():
    client, server = pair()
    try:
        client.do_handshake()
    except SSL.WantReadError:
        pass
    assert drain(client)
    timeout = client.DTLSv1_get_timeout()
    assert timeout is not None and 0 <= timeout <= 2
    time.sleep(timeout + 0.02)
    assert client.DTLSv1_handle_timeout()
    retried = drain(client)
    assert retried
    for packet in retried:
        server.bio_write(packet)
    handshake([client, server])
    assert client.get_protocol_version_name() == 'DTLSv1.2'
    client.send(b'native-probe')
    packets = drain(client)
    for packet in packets:
        server.bio_write(packet)
    assert server.recv(64) == b'native-probe'
    server.send(b'probe-reply')
    for packet in drain(server):
        client.bio_write(packet)
    assert client.recv(64) == b'probe-reply'
    for packet in packets:
        server.bio_write(packet)
    try:
        server.recv(64)
    except SSL.WantReadError:
        pass
    else:
        raise AssertionError('replay_not_refused')
    client.send(b'tamper-check')
    fresh = drain(client)
    assert len(fresh) == 1
    tampered = bytearray(fresh[0])
    tampered[-1] ^= 1
    server.bio_write(tampered)
    try:
        server.recv(64)
    except (SSL.WantReadError, SSL.Error):
        pass
    else:
        raise AssertionError('tampering_not_refused')
    server.bio_write(fresh[0])
    assert server.recv(64) == b'tamper-check'
    try:
        handshake(pair(wrong_pin=True))
    except SSL.Error:
        pass
    else:
        raise AssertionError('wrong_fingerprint_not_refused')
    return {'protocol': client.get_protocol_version_name(), 'cipher': client.get_cipher_name(),
        'memory_bio': True, 'mtu': 1200, 'lost_first_flight_retransmitted': True,
        'pinned_fingerprint': True, 'wrong_fingerprint_refused': True,
        'application_bytes_round_trip': True, 'replay_refused': True, 'tampering_refused': True,
        'browser_interoperability': False, 'ice_sctp_dcep_implemented': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('reports/native-dtls.json'))
    args = parser.parse_args()
    report = {'passed': False, 'python': platform.python_version(), 'platform': platform.platform(),
        'pyopenssl': version('pyOpenSSL'), 'cryptography': version('cryptography'),
        'openssl': SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode(), 'python_openssl': ssl.OPENSSL_VERSION,
        'profile_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    try:
        report.update(probe())
        report['passed'] = True
    except Exception as error:
        report['failure'] = type(error).__name__
    finally:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    if not report['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
