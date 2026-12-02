"""Seeded envelope and finite-principal abuse qualification without external tools."""

import argparse
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess

from serve_gateway import PrincipalLimits, QuotaPolicy
from serve_gateway.asgi import EnvelopeError, NetworkLimits, decode


def malformed(seed, count):
    randomizer = random.Random(seed)
    for index in range(count):
        channel = "channel-" + str(randomizer.randrange(32))
        choice = index % 9
        if choice == 0:
            yield {"text": '{"v":1,"v":1,"op":"subscribe","channel":"updates"}'}, False
        elif choice == 1:
            yield {"text": json.dumps({"v": True, "op": "subscribe", "channel": channel})}, False
        elif choice == 2:
            yield {"text": json.dumps({"v": 1, "op": "subscribe", "channel": channel + "\0"})}, False
        elif choice == 3:
            yield {"text": json.dumps({"v": 1, "op": "discover-any-peer", "channel": channel})}, False
        elif choice == 4:
            yield {"text": json.dumps({"v": 1, "op": "publish", "channel": channel, "data": "", "peer": "forged"})}, False
        elif choice == 5:
            yield {"text": json.dumps({"v": 1, "op": "publish", "channel": channel, "data": "$" * randomizer.randrange(1, 80)})}, False
        elif choice == 6:
            yield {"bytes": b"SGW1" + struct.pack("!H", 4097) + randomizer.randbytes(20)}, False
        elif choice == 7:
            depth = randomizer.choice((10, 100, 1100))
            yield {"text": "[" * depth + "0" + "]" * depth}, False
        else:
            yield {"text": json.dumps({"v": 1, "op": "resume", "session": channel, "token": "short", "last_seen": -1})}, True


def fuzz_envelopes(seed, count):
    digest = hashlib.sha256()
    for index, (event, handshake) in enumerate(malformed(seed, count)):
        digest.update(event.get("bytes") or event["text"].encode())
        try:
            decode({"type": "websocket.receive", **event}, NetworkLimits(), session_handshake=handshake)
        except EnvelopeError:
            continue
        raise AssertionError(f"seed {seed} case {index} was accepted")
    return {"rejected": count, "corpus_sha256": digest.hexdigest()}


def fuzz_policy(seed, count):
    randomizer, now = random.Random(seed), [0.0]
    limits = PrincipalLimits(max_principals=16, max_connections=2, command_burst=8, byte_burst=64,
                             commands_per_second=4, bytes_per_second=32, timeout_inactive=1)
    policy = QuotaPolicy(limits, clock=lambda: now[0])
    maximum = 0
    for _ in range(count):
        peer = "principal-" + str(randomizer.randrange(48))
        operation = randomizer.randrange(4)
        if operation == 0:
            policy.connect(peer)
        elif operation == 1:
            policy.disconnect(peer)
        elif operation == 2:
            policy.allow(peer, "publish", "updates", randomizer.randrange(0, 80))
        else:
            now[0] += 0.01
            policy.sweep()
        status = policy.status
        maximum = max(maximum, status.principals)
        assert status.principals <= limits.max_principals
        assert status.connections <= limits.max_principals * limits.max_connections
    return {"operations": count, "max_principals": maximum, "capacity": limits.max_principals,
            "accepted": policy.status.accepted, "rejected": policy.status.rejected}


def run(seed, count):
    result = {"seed": seed, "cases": count, "envelopes": fuzz_envelopes(seed, count), "principal_policy": fuzz_policy(seed, count)}
    try:
        result["source_commit"] = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        result["source_commit"] = None
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=1729)
    parser.add_argument("--cases", type=int, default=1000)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    if not 1 <= arguments.cases <= 10000:
        parser.error("cases must be between 1 and 10000")
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = run(arguments.seed, arguments.cases)
    except Exception as error:
        arguments.output.write_text(json.dumps({"seed": arguments.seed, "cases": arguments.cases,
                                               "failure_type": type(error).__name__}) + "\n")
        raise
    arguments.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
