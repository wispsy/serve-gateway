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
asyncio.run(smoke())

import subprocess
import sys
result = subprocess.run([sys.executable, "-I", "-m", 'serve_gateway', *['--unknown-option']], capture_output=True)
assert result.returncode == 2
