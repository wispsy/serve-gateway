import asyncio
import serve_gateway
assert "site-packages" in serve_gateway.__file__
async def smoke():
    gateway = serve_gateway.Gateway()
    session = gateway.open_session("example")
    connection = gateway.connect(session.id)
    gateway.subscribe(connection.id, "updates")
    report = gateway.publish("updates", b"hello")
    assert report.delivered == (connection.id,)
    assert (await connection.receive()).payload == b"hello"
    class RecordingTransport:
        def __init__(self):
            self.messages = []
        async def send(self, message):
            self.messages.append(message)
        async def close(self):
            pass
    transport = RecordingTransport()
    gateway.publish("updates", b"adapter")
    await transport.send(await connection.receive())
    assert transport.messages[0].payload == b"adapter"
    await transport.close()
    gateway.close_session(session.id)
    assert not gateway.connections
    resumable = serve_gateway.SessionGateway()
    lease = resumable.create("example")
    resumable.subscribe(lease.connection.id, "updates")
    resumable.disconnect(lease.connection.id)
    resumable.publish("updates", b"offline")
    resumed = resumable.resume("example", lease.session.id, lease.token, 0)
    assert resumed.replay[0].payload == b"offline" and resumed.replay[0].sequence == 1
    assert resumed.token != lease.token
    resumable.revoke(lease.session.id)
    assert resumed.connection.closed and not resumable.presence
    resumable.close()
asyncio.run(smoke())

import subprocess
import sys
result = subprocess.run([sys.executable, "-I", "-m", 'serve_gateway', *['--unknown-option']], capture_output=True)
assert result.returncode == 2

profile = serve_gateway.load_config(overrides={"gateway": {"queue_size": 2}})
configured = profile.create_gateway()
assert configured.limits.queue_size == 2 and configured.status.live
configured.close()
assert not configured.status.live
result = subprocess.run([sys.executable, "-I", "-m", "serve_gateway", "--check-config"], capture_output=True)
assert result.returncode == 0
