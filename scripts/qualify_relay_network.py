"""Installed real-browser relaying inside an explicitly isolated Linux network."""

import argparse
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import asdict
import errno
import hashlib
import importlib.util
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback

from serve_gateway.relay_credentials import SharedSecretCredentials
from serve_gateway.stun import AttributeType, MessageClass, Method, StunMessage, decode, decode_error, encode
from serve_gateway.turn import PeerPolicy, RelayLimits
from serve_gateway.turn_server import RelayAddress, TurnServer
from serve_gateway.turn_stream import tls_context


def command(arguments):
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    if result.returncode:
        raise RuntimeError('qualification_command_failed')
    return result.stdout


def certificates(root):
    ca, ca_key, cert, key, csr = (root / value for value in ('ca.pem', 'ca.key', 'server.pem', 'server.key', 'server.csr'))
    command(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-days', '2', '-subj', '/CN=Relay Qualification CA', '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', str(ca_key), '-out', str(ca)])
    command(['openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-subj', '/CN=localhost', '-keyout', str(key), '-out', str(csr)])
    extensions = root / 'extensions'
    extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:relay.test,IP:127.0.0.1,IP:198.18.0.1\n')
    command(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(ca), '-CAkey', str(ca_key),
        '-set_serial', '1', '-days', '2', '-extfile', str(extensions), '-out', str(cert)])
    ca_key.chmod(0o600)
    key.chmod(0o600)
    return ca, cert, key


def trust(database, ca):
    database.mkdir(parents=True, mode=0o700)
    command(['certutil', '-N', '-d', 'sql:' + str(database), '--empty-password'])
    command(['certutil', '-A', '-d', 'sql:' + str(database), '-n', 'Relay Qualification CA', '-t', 'C,,', '-i', str(ca)])


def isolated():
    if sys.platform != 'linux' or {name for _, name in socket.if_nameindex()} != {'lo', 'relay-fixture'}:
        raise RuntimeError('explicit_private_network_namespace_required')
    # Hosted Linux can restrict reading another process's namespace to root.
    initial_namespace = int(command(['sudo', '-n', 'stat', '-Lc', '%i', '/proc/1/ns/net']))
    if os.stat('/proc/self/ns/net').st_ino == initial_namespace:
        raise RuntimeError('explicit_private_network_namespace_required')


@asynccontextmanager
async def blocked(udp_port, *, tcp_port=None):
    isolated()
    rules = [['-p', 'udp', '--dport', str(udp_port), '-j', 'DROP']]
    if tcp_port is not None:
        rules.append(['-p', 'tcp', '--dport', str(tcp_port), '-j', 'DROP'])
    owned = []
    try:
        for rule in rules:
            command(['sudo', '-n', 'iptables', '-A', 'OUTPUT', *rule])
            owned.append(rule)
        yield
    finally:
        for rule in reversed(owned):
            command(['sudo', '-n', 'iptables', '-D', 'OUTPUT', *rule])


async def udp_probe(address, *, available):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        request = StunMessage(Method.BINDING, MessageClass.REQUEST, secrets.token_bytes(12))
        try:
            await asyncio.get_running_loop().sock_sendto(sock, encode(request), address)
        except PermissionError:
            if available:
                raise
            return 'permission_denied'
        try:
            packet = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(sock, 4096), 0.25 if not available else 2)
        except TimeoutError:
            if available:
                raise
            return 'timeout'
        assert available and decode(packet).transaction_id == request.transaction_id
    finally:
        sock.close()


async def tcp_blocked(address):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(*address[:2]), 0.25)
    except TimeoutError:
        return 'timeout'
    except OSError as error:
        if error.errno in (errno.EPERM, errno.EACCES):
            return 'permission_denied'
        raise
    writer.close()
    await writer.wait_closed()
    raise AssertionError('plain_tcp_was_not_blocked')


def assert_relay_pair(proofs):
    assert len(proofs) == 2
    assert all(proof.get('state') == 'connected' and proof.get('channel') == 'open' and
        proof.get('local_type') == 'relay' and proof.get('remote_type') in ('relay', 'prflx') for proof in proofs)


def load_profile():
    path = Path(__file__).with_name('qualify_signaling.py')
    spec = importlib.util.spec_from_file_location('relay_signaling_profile', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


async def browser_pair(root, ca, report):
    from playwright.async_api import async_playwright
    home, firefox_profile = root / 'chromium-home', root / 'firefox-profile'
    trust(home / '.pki' / 'nssdb', ca)
    trust(firefox_profile, ca)
    async with async_playwright() as playwright:
        chromium = await playwright.chromium.launch(env={**os.environ, 'HOME': str(home)})
        firefox = None
        chrome_context = None
        try:
            chrome_context = await chromium.new_context()
            firefox = await playwright.firefox.launch_persistent_context(str(firefox_profile))
            page = firefox.pages[0] if firefox.pages else await firefox.new_page()
            report['browsers'] = {'chromium': chromium.version, 'firefox': await page.evaluate('navigator.userAgent')}
            yield chrome_context, firefox
        finally:
            if chrome_context is not None:
                await chrome_context.close()
            if firefox is not None:
                await firefox.close()
            await chromium.close()


browser_pair = asynccontextmanager(browser_pair)


async def https_trust(contexts, ssl_context, report):
    async def serve(reader, writer):
        try:
            async with asyncio.timeout(3):
                await reader.readuntil(b'\r\n\r\n')
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok')
                await writer.drain()
        except (OSError, ValueError, asyncio.IncompleteReadError, TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass
    async with await asyncio.start_server(serve, '198.18.0.1', 0, ssl=ssl_context, limit=4096) as server:
        url = 'https://relay.test:' + str(server.sockets[0].getsockname()[1])
        report['browser_https_trust'] = []
        for context in contexts:
            page = await context.new_page()
            try:
                response = await page.goto(url, timeout=15000)
                assert response.status == 200
                report['browser_https_trust'].append(True)
            finally:
                await page.close()


async def exercise(root, contexts, relay, secret, urls, name, profile, report):
    from playwright.async_api import expect
    directory = root / name
    directory.mkdir(mode=0o700)
    manifest = profile.fixture_manifest()
    arguments = ('--relay-secret', str(secret), '--relay-realm', 'relay.invalid', '--ice-policy', 'relay',
        *(value for url in urls for value in ('--relay-url', url)))
    before = relay.status
    report['phase'] = name + ':start'
    async with profile.fixture_server(directory, manifest, negotiation_timeout=30, relay_arguments=arguments) as origin:
        pages = [await context.new_page() for context in contexts]
        try:
            alpha, beta = pages
            await profile.login(alpha, origin, manifest, 'alpha')
            beta_id = await profile.login(beta, origin, manifest, 'beta')
            assert await profile.discover(alpha) == [beta_id]
            await alpha.locator('#peer').select_option(beta_id)
            await alpha.locator('#link').click()
            for index, page in enumerate(pages):
                report['phase'] = name + ':connected-' + str(index)
                await expect(page.locator('#link-status')).to_have_attribute('data-state', 'connected', timeout=45000)
            report['phase'] = name + ':delivery'
            await profile.exchange(alpha, beta, 'relay-outbound')
            await profile.exchange(beta, alpha, 'relay-inbound')
            proofs = [await page.evaluate('() => window.demo.proof()') for page in pages]
            assert_relay_pair(proofs)
            after = relay.status
            assert after.bytes_to_peer > before.bytes_to_peer and after.bytes_to_client > before.bytes_to_client
            for page in pages:
                await page.locator('#disconnect-signaling').click()
            await profile.exchange(alpha, beta, 'relay-with-discovery-offline')
            report[name] = {'selected_pairs': proofs, 'bidirectional_delivery': True,
                'signaling_offline_delivery': True, 'relay_bytes_increased': True,
                'tcp_allocations': sum(session.client in relay.service._allocations for session in relay.streams[0]._sessions),
                'tls_allocations': sum(session.client in relay.service._allocations for session in relay.streams[1]._sessions)}
        except BaseException:
            report['failure_snapshot'] = {'relay': asdict(relay.status), 'browser_states': [
                await page.evaluate('''async () => ({state: document.getElementById('link-status').dataset.state,
                    evidence: window.relayEvidence, proof: await window.demo.proof()})''') for page in pages]}
            raise
        finally:
            for page in pages:
                await page.close()


async def run(report, *, require_installed):
    import serve_gateway
    isolated()
    if require_installed:
        assert 'site-packages' in serve_gateway.__file__, 'normal installed package required'
    profile = load_profile()
    report['phase'] = 'certificates'
    report['network'] = {'private_namespace': True, 'interfaces': ['lo', 'relay-fixture'], 'public_network': False}
    with tempfile.TemporaryDirectory(prefix='relay-network-', dir='/tmp') as temporary:
        root = Path(temporary)
        secret = root / 'secret'
        secret.write_bytes(secrets.token_bytes(32))
        secret.chmod(0o600)
        ca, cert, key = certificates(root)
        issuer = SharedSecretCredentials(secret.read_bytes(), realm='relay.invalid')
        tls_failures = Counter()
        class ObservedTLS(ssl.SSLObject):
            def do_handshake(self):
                try:
                    return super().do_handshake()
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    raise
                except ssl.SSLError as error:
                    reason = getattr(error, 'reason', 'OTHER_TLS_ERROR')
                    label = reason if reason in tls_failures or len(tls_failures) < 16 else 'OTHER_TLS_ERROR'
                    tls_failures[label] += 1
                    report['tls_failures'] = dict(tls_failures)
                    raise
        server_context = tls_context(cert, key)
        server_context.sslobject_class = ObservedTLS
        async with TurnServer(issuer, host='198.18.0.1', port=0, tcp_port=0, tls_port=0, ssl_context=server_context,
                addresses=(RelayAddress('198.18.0.1'),),
                relay_limits=RelayLimits(max_allocations=16, max_per_account=4),
                peer_policy=PeerPolicy(('198.18.0.0/24',))) as relay:
            outcomes = Counter()
            original = relay.service.handle
            def observed(packet, address, **options):
                response = original(packet, address, **options)
                if response is not None:
                    parsed = decode(response)
                    code = decode_error(parsed.get(AttributeType.ERROR_CODE))[0] if parsed.kind == MessageClass.ERROR else 'success'
                    label = str(parsed.method) + ':' + str(code)
                    outcomes[label if label in outcomes or len(outcomes) < 128 else 'other'] += 1
                    report['control_outcomes'] = dict(outcomes)
                return response
            relay.service.handle = observed
            udp_port = relay.address[1]
            tcp_port, tls_port = (relay.stream_addresses[name][1] for name in ('tcp', 'tls'))
            udp_url, tcp_url, tls_url, tls_dns_url = (f'turn:198.18.0.1:{udp_port}?transport=udp',
                f'turn:198.18.0.1:{tcp_port}?transport=tcp', f'turns:198.18.0.1:{tls_port}?transport=tcp',
                f'turns:relay.test:{tls_port}?transport=tcp')
            # Independent clients verify chain/hostname and require a failure with untrusted roots.
            context = ssl.create_default_context(cafile=ca)
            _, writer = await asyncio.open_connection('198.18.0.1', tls_port, ssl=context, server_hostname='localhost')
            writer.close()
            await writer.wait_closed()
            with_untrusted = False
            try:
                _, untrusted = await asyncio.open_connection('198.18.0.1', tls_port, ssl=ssl.create_default_context(), server_hostname='localhost')
                untrusted.close()
                await untrusted.wait_closed()
            except ssl.SSLCertVerificationError:
                with_untrusted = True
            assert with_untrusted
            report['tls_verification'] = {'trusted_chain_and_name': True, 'untrusted_root_refused': True, 'browser_bypass': False}
            async with browser_pair(root, ca, report) as contexts:
                report['phase'] = 'browser-https-trust'
                await https_trust(contexts, server_context, report)
                for context in contexts:
                    await context.add_init_script('''
                        window.relayEvidence = {types: [], errors: [], states: [], gathering: [], configuration: []};
                        const keep = (key, value) => { if (window.relayEvidence[key].length < 32) window.relayEvidence[key].push(value); };
                        window.RTCPeerConnection = new Proxy(window.RTCPeerConnection, { construct(target, args) {
                            const pc = Reflect.construct(target, args);
                            const configuration = pc.getConfiguration();
                            keep('configuration', {servers: configuration.iceServers.length, policy: configuration.iceTransportPolicy});
                            pc.addEventListener('icecandidate', event => { if (event.candidate) keep('types', event.candidate.type); });
                            pc.addEventListener('icecandidateerror', event => keep('errors', event.errorCode));
                            pc.addEventListener('connectionstatechange', () => keep('states', pc.connectionState));
                            pc.addEventListener('icegatheringstatechange', () => keep('gathering', pc.iceGatheringState));
                            return pc;
                        }});
                    ''')
                await udp_probe(relay.address, available=True)
                await exercise(root, contexts, relay, secret, (udp_url,), 'forced_udp', profile, report)
                async with blocked(udp_port):
                    report['tcp_fallback_block_evidence'] = {'udp': await udp_probe(relay.address, available=False)}
                    await exercise(root, contexts, relay, secret, (udp_url, tcp_url), 'udp_blocked_tcp', profile, report)
                    assert report['udp_blocked_tcp']['tcp_allocations'] >= 2
                async with blocked(udp_port, tcp_port=tcp_port):
                    report['tls_fallback_block_evidence'] = {'udp': await udp_probe(relay.address, available=False),
                        'tcp': await tcp_blocked(relay.stream_addresses['tcp'])}
                    await exercise(root, contexts, relay, secret, (udp_url, tcp_url, tls_url, tls_dns_url), 'udp_tcp_blocked_tls', profile, report)
                    assert report['udp_tcp_blocked_tls']['tls_allocations'] >= 2
        assert all(entry.sock.fileno() == -1 for entry in relay.pool._endpoints.values())
        report['cleanup'] = {'relay_sockets_closed': True, 'browser_contexts_closed': True}
        report['phase'] = 'complete'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-installed', action='store_true')
    parser.add_argument('--output', type=Path, default=Path('reports/relay-network.json'))
    args = parser.parse_args()
    report = {'passed': False, 'python': platform.python_version(), 'platform': platform.platform(),
        'playwright': version('playwright'), 'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
        'profile_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    started = time.monotonic()
    try:
        asyncio.run(run(report, require_installed=args.require_installed))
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
