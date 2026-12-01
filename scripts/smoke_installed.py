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
    gateway.close_session(session.id)
    assert not gateway.connections
asyncio.run(smoke())
