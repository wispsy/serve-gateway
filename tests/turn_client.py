"""Small explicit protocol client; credential keys are derived independently."""

import asyncio
import hashlib
import secrets
import socket
import struct

from serve_gateway.stun import (AttributeType as A, MessageClass as C, Method as M, StunAttribute,
    StunMessage, decode, decode_address, decode_error, encode, verify_integrity)


class TurnClient:
    def __init__(self, address, credential, *, modern=False, family=socket.AF_INET):
        self.address, self.credential, self.modern = address, credential, modern
        self.socket = socket.socket(family, socket.SOCK_DGRAM)
        self.socket.bind(('127.0.0.1' if family == socket.AF_INET else '::1', 0))
        self.socket.setblocking(False)
        self.realm = self.nonce = self.password_algorithms = None

    def close(self):
        self.socket.close()

    def key(self, *, credential=None):
        selected = self.credential if credential is None else credential
        material = selected.username.encode() + b':' + self.realm + b':' + selected.password.encode()
        return hashlib.sha256(material).digest() if self.modern else hashlib.md5(material, usedforsecurity=False).digest()

    def wire(self, method, *attributes, authenticated=True, transaction=None, credential=None):
        values = list(attributes)
        selected = self.credential if credential is None else credential
        if authenticated:
            values.extend((StunAttribute(A.USERNAME, selected.username.encode()),
                StunAttribute(A.REALM, self.realm), StunAttribute(A.NONCE, self.nonce)))
            if self.modern:
                values.extend((StunAttribute(A.PASSWORD_ALGORITHMS, self.password_algorithms),
                    StunAttribute(A.PASSWORD_ALGORITHM, b'\0\x02\0\0')))
        message = StunMessage(method, C.REQUEST, secrets.token_bytes(12) if transaction is None else transaction, tuple(values))
        return encode(message, integrity_key=self.key(credential=selected) if authenticated else None,
            integrity='sha256' if self.modern else 'sha1', fingerprint=True)

    async def send(self, packet):
        await asyncio.get_running_loop().sock_sendto(self.socket, packet, self.address)

    async def receive(self):
        return await asyncio.wait_for(asyncio.get_running_loop().sock_recv(self.socket, 65535), 2)

    async def request(self, method, *attributes, **options):
        packet = self.wire(method, *attributes, **options)
        await self.send(packet)
        response = await self.receive()
        self.last_response = response
        result = decode(response)
        if result.transaction_id != decode(packet).transaction_id:
            raise AssertionError('unexpected transaction')
        return result

    async def challenge(self):
        result = await self.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'), authenticated=False)
        if decode_error(result.get(A.ERROR_CODE))[0] != 401:
            raise AssertionError('allocation did not require authentication')
        self.realm, self.nonce = result.get(A.REALM), result.get(A.NONCE)
        self.password_algorithms = result.get(A.PASSWORD_ALGORITHMS)
        return result

    async def allocate(self, *attributes):
        await self.challenge()
        result = await self.request(M.ALLOCATE, StunAttribute(A.REQUESTED_TRANSPORT, b'\x11\0\0\0'), *attributes)
        if result.kind == C.SUCCESS:
            if not verify_integrity(self.last_response, self.key(), algorithm='sha256' if self.modern else 'sha1'):
                raise AssertionError('unauthenticated allocation success')
            self.relay = decode_address(result.get(A.XOR_RELAYED_ADDRESS), result.transaction_id)
        return result

    def peer_attribute(self, peer, transaction):
        from serve_gateway.stun import encode_address
        return StunAttribute(A.XOR_PEER_ADDRESS, encode_address(peer, transaction))

    async def permission(self, peer):
        transaction = secrets.token_bytes(12)
        return await self.request(M.CREATE_PERMISSION, self.peer_attribute(peer, transaction), transaction=transaction)

    async def channel(self, peer, number=0x4000):
        transaction = secrets.token_bytes(12)
        return await self.request(M.CHANNEL_BIND, StunAttribute(A.CHANNEL_NUMBER, struct.pack('!HH', number, 0)),
            self.peer_attribute(peer, transaction), transaction=transaction)


class TurnStreamClient(TurnClient):
    def __init__(self, reader, writer, credential, *, modern=False):
        self.reader, self.writer, self.credential, self.modern = reader, writer, credential, modern
        self.realm = self.nonce = self.password_algorithms = None

    async def close(self):
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (OSError, ConnectionError):
            pass

    async def send(self, packet):
        self.writer.write(packet)
        await self.writer.drain()

    async def receive(self):
        async def read():
            header = await self.reader.readexactly(4)
            kind, size = struct.unpack('!HH', header)
            remaining = size + 16 if kind & 0xC000 == 0 else (size + 3) & ~3
            if remaining > 65548:
                raise AssertionError('oversized stream response')
            return header + await self.reader.readexactly(remaining)
        return await asyncio.wait_for(read(), 2)
