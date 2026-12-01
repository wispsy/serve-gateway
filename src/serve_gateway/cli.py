import argparse
import asyncio
from importlib.metadata import version

from .gateway import Gateway


async def demo() -> None:
    gateway = Gateway()
    try:
        session = gateway.open_session("example")
        connection = gateway.connect(session.id)
        gateway.subscribe(connection.id, "updates")
        gateway.publish("updates", b"Hello from serve-gateway!")
        print((await connection.receive()).payload.decode())
    finally:
        gateway.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Transport-independent bounded messaging")
    parser.add_argument("--version", action="version", version=version("serve-gateway"))
    parser.add_argument("--demo", action="store_true", help="run a process-local pub/sub example")
    args = parser.parse_args()
    if args.demo:
        asyncio.run(demo())
    else:
        parser.print_help()
