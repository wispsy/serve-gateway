"""Finite seeded TURN abuse corpus and real bidirectional UDP relay soak."""

import argparse
import asyncio
from collections import Counter
from dataclasses import asdict
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import random
import secrets
import socket
import struct
import subprocess
import time
import traceback
import tracemalloc

from serve_gateway.relay_credentials import SharedSecretCredentials
from serve_gateway.stun import (AttributeType as A, MessageClass as C, Method as M, StunAttribute,
    StunMessage, decode, decode_error, encode, encode_address)
from serve_gateway.stun_server import StunLimits
from serve_gateway.turn import PeerPolicy, RelayLimits, RelaySlot, TurnService, decode_channel, encode_channel
from serve_gateway.turn_server import TurnServer


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


class MemoryPool:
    """No network effects: parser mutations cannot select real destinations."""
    families = frozenset((4,))

    def __init__(self):
        self.used = set()

    def acquire(self, family, *, even=False):
        for number in range(4):
            if number not in self.used:
                self.used.add(number)
                return RelaySlot(number, 4, ('127.0.0.1', 50000 + 2 * number))

    def release(self, slot):
        self.used.discard(slot.identifier)

    def sendto(self, slot, packet, address):
        return slot.identifier in self.used


def fuzz(cases):
    rng, now = random.Random(86568489), [0.0]
    issuer = SharedSecretCredentials(b'f' * 32, realm='relay.invalid', clock=lambda: 1000)
    credential = issuer.issue('corpus', ttl=3600)
    source, pool = ('127.0.0.1', 12345), MemoryPool()
    service = TurnService(issuer, pool, send=lambda *_: True, clock=lambda: now[0], wall_clock=lambda: 1000,
        limits=StunLimits(max_sources=8, max_transactions=32, timeout_source=1, timeout_transaction=0.5,
            source_burst=256, global_burst=256, rate_source=200, rate_global=200),
        relay_limits=RelayLimits(max_allocations=4, max_per_account=2), peer_policy=PeerPolicy(('127.0.0.1/32',)))
    challenge = decode(service.handle(encode(StunMessage(M.ALLOCATE, C.REQUEST, rng.randbytes(12))), source))
    nonce = challenge.get(A.NONCE)
    key = hashlib.md5((credential.username + ':relay.invalid:' + credential.password).encode(), usedforsecurity=False).digest()
    def request(method):
        transaction = rng.randbytes(12)
        values = {
            M.ALLOCATE: (StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'),),
            M.REFRESH: (StunAttribute(A.LIFETIME, struct.pack('!I', 600)),),
            M.CREATE_PERMISSION: (StunAttribute(A.XOR_PEER_ADDRESS, encode_address(('127.0.0.1', 12346), transaction)),),
            M.CHANNEL_BIND: (StunAttribute(A.CHANNEL_NUMBER, bytes.fromhex('40000000')),
                StunAttribute(A.XOR_PEER_ADDRESS, encode_address(('127.0.0.1', 12346), transaction))),
            M.BINDING: (),
        }[method]
        values += (StunAttribute(A.USERNAME, credential.username.encode()),
            StunAttribute(A.REALM, b'relay.invalid'), StunAttribute(A.NONCE, nonce))
        return encode(StunMessage(method, C.REQUEST, transaction, values), integrity_key=key, fingerprint=True)
    outcomes, peaks = Counter(), {'sources': 0, 'transactions': 0, 'allocations': 0, 'permissions': 0, 'channels': 0}
    try:
        for index in range(cases):
            now[0] += 0.01
            packet = request(rng.choice(tuple(M(value) for value in (1, 3, 4, 8, 9))))
            mode = index % 6
            if mode == 0:
                packet = rng.randbytes(rng.randrange(0, 8192))
            elif mode == 1:
                changed = bytearray(packet)
                changed[rng.randrange(len(changed))] ^= 1 << rng.randrange(8)
                packet = bytes(changed)
            elif mode == 2:
                packet = packet[:rng.randrange(len(packet))]
            elif mode == 3:
                packet += rng.randbytes(rng.randrange(1, 9))
            address = source if index % 7 else ('198.18.0.' + str(index % 250 + 1), 10000 + index % 50000)
            reply = service.handle(packet, address)
            if reply is None:
                outcomes['dropped'] += 1
            else:
                assert len(reply) <= service.limits.max_reply_bytes
                parsed = decode(reply)
                outcomes[str(decode_error(parsed.get(A.ERROR_CODE))[0]) if parsed.kind == C.ERROR else 'success'] += 1
            status = service.status
            for field in peaks:
                peaks[field] = max(peaks[field], getattr(status, field))
            assert status.sources <= 8 and status.transactions <= 32 and status.allocations <= 4
            assert status.permissions <= 4 * 32 and status.channels <= 4 * 32
        assert outcomes['dropped'] > 0 and outcomes['success'] > 0 and outcomes['437'] > 0
    finally:
        service.close()
    assert not pool.used and service.status.allocations == 0
    return {'seed': 86568489, 'cases': cases, 'outcomes': dict(outcomes), 'peaks': peaks,
        'network_effects': False, 'state_released': True}


async def soak(seconds, clients_count, report):
    root = Path(__file__).resolve().parents[1]
    observations = module('relay_resource_observations', root / 'scripts/load_profile.py')
    Client = module('relay_protocol_client', root / 'tests/turn_client.py').TurnClient
    issuer = SharedSecretCredentials(secrets.token_bytes(32), realm='relay.invalid')
    baseline = observations.snapshot()
    server = TurnServer(issuer, port=0, relay_limits=RelayLimits(max_allocations=8, max_per_account=2),
        peer_policy=PeerPolicy(('127.0.0.1/32',)))
    clients, jobs, latencies = [], [], []
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind(('127.0.0.1', 0))
    peer.setblocking(False)
    loop = asyncio.get_running_loop()
    async def echo():
        while True:
            data, address = await loop.sock_recvfrom(peer, 65535)
            await loop.sock_sendto(peer, data, address)
    await server.start()
    try:
        for index in range(clients_count):
            client = Client(server.address, issuer.issue('soak_' + str(index), ttl=3600))
            clients.append(client)
            assert (await client.allocate()).kind == C.SUCCESS
            assert (await client.channel(peer.getsockname())).kind == C.SUCCESS
        jobs.append(asyncio.create_task(echo()))
        joined = observations.snapshot()
        deadline = time.monotonic() + seconds
        async def traffic(client, number):
            delivered = 0
            while time.monotonic() < deadline:
                payload = struct.pack('!II', number, delivered) + b'x' * 248
                started = time.monotonic()
                await client.send(encode_channel(0x4000, payload))
                channel, returned = decode_channel(await client.receive())
                assert channel == 0x4000 and returned == payload
                latencies.append(time.monotonic() - started)
                delivered += 1
                await asyncio.sleep(0.01)
            return delivered
        traffic_jobs = [asyncio.create_task(traffic(client, index)) for index, client in enumerate(clients)]
        jobs.extend(traffic_jobs)
        samples = []
        while any(not task.done() for task in traffic_jobs):
            await asyncio.sleep(min(1, seconds))
            samples.append(observations.snapshot())
            status = server.status
            assert status.allocations == clients_count and status.permissions == clients_count and status.channels == clients_count
        delivered = await asyncio.gather(*traffic_jobs)
        assert min(delivered) >= max(1, int(seconds * 10))
        measured = observations.latency(latencies)
        assert measured['p99_seconds'] < 1
        for sample in samples:
            assert sample['tasks'] <= joined['tasks'] + clients_count + 4
            assert sample['traced_bytes'] <= joined['traced_bytes'] + 8 * 1024**2
            assert sample['peak_rss_bytes'] <= joined['peak_rss_bytes'] + 64 * 1024**2
            if sample['descriptors'] is not None and joined['descriptors'] is not None:
                assert sample['descriptors'] <= joined['descriptors'] + 2
        report['soak'] = {'duration_seconds': seconds, 'clients': clients_count, 'payload_bytes': 256,
            'completed_round_trips': sum(delivered), 'per_client': delivered, 'latency': measured,
            'joined': joined, 'last': samples[-1], 'status': asdict(server.status)}
        for client in clients:
            assert (await client.request(M.REFRESH, StunAttribute(A.LIFETIME, bytes(4)))).kind == C.SUCCESS
        assert server.status.allocations == 0
    finally:
        for job in jobs:
            job.cancel()
        await asyncio.gather(*jobs, return_exceptions=True)
        for client in clients:
            client.close()
        peer.close()
        await server.close()
    released = observations.snapshot()
    assert released['tasks'] <= baseline['tasks']
    if released['descriptors'] is not None and baseline['descriptors'] is not None:
        assert released['descriptors'] <= baseline['descriptors']
    assert released['traced_bytes'] <= baseline['traced_bytes'] + 8 * 1024**2
    report['released'] = released
    report['resource_gates'] = {'live_growth_bytes': 8 * 1024**2, 'rss_growth_bytes': 64 * 1024**2,
        'descriptor_growth_during_traffic': 2, 'all_owned_descriptors_and_tasks_released': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds', type=int, default=60)
    parser.add_argument('--clients', type=int, default=4)
    parser.add_argument('--cases', type=int, default=10000)
    parser.add_argument('--require-installed', action='store_true')
    parser.add_argument('--output', type=Path, default=Path('reports/relay-limits.json'))
    args = parser.parse_args()
    if not 1 <= args.seconds <= 120 or not 1 <= args.clients <= 4 or not 100 <= args.cases <= 20000:
        parser.error('bounded duration/client/corpus settings required')
    report = {'passed': False, 'python': platform.python_version(), 'platform': platform.platform(),
        'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        'profile_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    started = time.monotonic()
    tracemalloc.start()
    try:
        if args.require_installed:
            import serve_gateway
            assert 'site-packages' in serve_gateway.__file__, 'normal installed package required'
        report['fuzz'] = fuzz(args.cases)
        asyncio.run(soak(args.seconds, args.clients, report))
        report['passed'] = True
    except Exception as error:
        report['failure'] = type(error).__name__
        report['failure_location'] = [{'function': frame.name, 'line': frame.lineno}
            for frame in traceback.extract_tb(error.__traceback__) if frame.filename == __file__]
    finally:
        report['elapsed_seconds'] = round(time.monotonic() - started, 3)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    if not report['passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
