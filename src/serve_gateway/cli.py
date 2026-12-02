import argparse
import asyncio
from importlib.metadata import version

from .config import load_config
from .gateway import Gateway


async def demo(config=None) -> None:
    gateway = (config or load_config()).create_gateway()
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
    parser.add_argument("--config", help="explicit gateway TOML profile")
    parser.add_argument("--check-config", action="store_true", help="validate without starting adapters")
    args = parser.parse_args()
    try:
        load_config(args.config)
    except (OSError, ValueError, TypeError):
        parser.error("invalid gateway configuration")
    if args.check_config:
        print("Gateway configuration is valid")
        return
    if args.demo:
        asyncio.run(demo(load_config(args.config)))
    else:
        parser.print_help()
