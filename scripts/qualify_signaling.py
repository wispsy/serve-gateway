"""Two real browser engines, authorized signaling and direct native data exchange."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.request import Request, urlopen

def fixture_manifest():
    return {"v": 1, "peers": {name: secrets.token_urlsafe(32) for name in ("alpha", "beta", "outsider")},
            "pairs": [["alpha", "beta"]], "control": secrets.token_urlsafe(32)}


def http(origin, path, *, value=None, control=None):
    headers = {"Origin": origin}
    if control is not None:
        headers["Authorization"] = "Bearer " + control
    body = None if value is None else json.dumps(value).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
    with urlopen(Request(origin + path, data=body, headers=headers), timeout=5) as response:
        return json.load(response)


@asynccontextmanager
async def fixture_server(root, manifest, *, negotiation_timeout=5, relay_arguments=()):
    credentials, ready = root / "manifest.json", root / "ready.json"
    credentials.write_text(json.dumps(manifest))
    credentials.chmod(0o600)
    listener = socket.socket()
    process = None
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(128)
        process = await asyncio.create_subprocess_exec(sys.executable, "-I", "-m", "serve_gateway.signaling_demo",
            "--manifest", str(credentials), "--ready", str(ready), "--fd", str(listener.fileno()),
            "--negotiation-timeout", str(negotiation_timeout), "--qualification-controls", *relay_arguments,
            pass_fds=(listener.fileno(),), start_new_session=True,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        async with asyncio.timeout(15):
            while not ready.exists():
                if process.returncode is not None:
                    raise RuntimeError("fixture_exited_before_ready")
                await asyncio.sleep(0.01)
        receipt = json.loads(ready.read_text())
        assert receipt["pid"] == process.pid and receipt["ready"] is True
        yield receipt["origin"]
    finally:
        if process is not None and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 5)
            except TimeoutError:
                process.kill()
                await process.wait()
        listener.close()
        if process is not None:
            assert process.returncode == 0, "fixture did not stop cleanly"
        assert not ready.exists(), "fixture readiness receipt leaked"


async def login(page, origin, manifest, identity, *, navigate=True):
    from playwright.async_api import expect
    if navigate:
        await page.goto(origin)
        await page.wait_for_function("() => Boolean(window.demo)")
    await page.locator("#identity").select_option(identity)
    await page.locator("#key").fill(manifest["peers"][identity])
    await page.locator("#connect").click()
    await expect(page.locator("#signaling-status")).to_have_attribute("data-state", "online")
    handle = await page.evaluate("() => window.demo.peer")
    assert isinstance(handle, str) and len(handle) == 32
    return handle


async def discover(page):
    # Await the same client method used by Refresh; no timing sleeps or synthetic RTC.
    return await page.evaluate("() => window.demo.refresh()")


async def exchange(sender, receiver, message):
    from playwright.async_api import expect
    await sender.locator("#message").fill(message)
    await sender.locator("#send").click()
    await expect(receiver.locator("#messages li").filter(has_text="Received: " + message)).to_have_count(1)


def assert_direct_pair(proofs):
    """ICE connectivity checks can learn peer-reflexive candidates without a relay."""
    assert len(proofs) == 2
    assert all(proof["state"] == "connected" and proof["channel"] == "open" for proof in proofs)
    assert all(proof.get(key) in ("host", "prflx") for proof in proofs for key in ("local_type", "remote_type"))


async def exercise_browsers(origin, manifest, *, report=None, interruption=None):
    """Shared application fixture; an owning runtime may inject a bounded outage exercise."""
    from playwright.async_api import async_playwright, expect
    report = {} if report is None else report
    report["phase"] = "launch"
    expect.set_options(timeout=15000)
    async with async_playwright() as playwright:
        chromium = await playwright.chromium.launch()
        firefox = None
        contexts = []
        try:
            firefox = await playwright.firefox.launch()
            report["versions"] = {"chromium": chromium.version, "firefox": firefox.version}
            for browser in (chromium, firefox, chromium):
                context = await browser.new_context()
                context.set_default_timeout(15000)
                contexts.append(context)
            alpha, beta, outsider = [await context.new_page() for context in contexts]
            report["phase"] = "authenticate"
            first_alpha = await login(alpha, origin, manifest, "alpha")
            first_beta = await login(beta, origin, manifest, "beta")
            await login(outsider, origin, manifest, "outsider")

            report["phase"] = "discovery-authorization"
            assert await discover(alpha) == [first_beta]
            assert await discover(beta) == [first_alpha]
            assert await discover(outsider) == []
            refused = await outsider.evaluate("target => window.demo.request('offer', {to: target, description: 'fixture'}).then(() => false, () => true)", first_alpha)
            assert refused is True
            assert await alpha.evaluate("() => window.demo.metrics.incoming") == 0
            report["discovery_authorization"] = "pass"

            report["phase"] = "timeout"
            await beta.locator("#auto-answer").uncheck()
            await alpha.locator("#peer").select_option(first_beta)
            await alpha.locator("#link").click()
            await expect(beta.locator("#link-status")).to_have_attribute("data-state", "waiting")
            await alpha.wait_for_function("() => typeof window.demo.negotiation === 'string'")
            expired_key = await alpha.evaluate("() => window.demo.negotiation")
            await expect(alpha.locator("#link-status")).to_have_attribute("data-state", "timeout")
            await expect(beta.locator("#link-status")).to_have_attribute("data-state", "timeout")
            health = await asyncio.to_thread(http, origin, "/health")
            assert health["negotiations"] == 0
            assert await alpha.evaluate("() => window.demo.metrics.timeouts") == 1
            report["expired_negotiation"] = "removed"

            report["phase"] = "native-connect"
            await beta.locator("#auto-answer").check()
            await alpha.locator("#link").click()
            await expect(alpha.locator("#link-status")).to_have_attribute("data-state", "connected")
            await expect(beta.locator("#link-status")).to_have_attribute("data-state", "connected")
            current_key = await alpha.evaluate("() => window.demo.negotiation")
            assert current_key and current_key != expired_key
            proofs = [await page.evaluate("() => window.demo.proof()") for page in (alpha, beta)]
            report["native"] = proofs
            assert_direct_pair(proofs)
            report["timeout_retry"] = "fresh native negotiation connected"

            if interruption is not None:
                report["phase"] = "runtime-outage"
                report["runtime"] = await interruption()

            report["phase"] = "direct-data"
            await exchange(alpha, beta, "alpha-to-beta")
            await exchange(beta, alpha, "beta-to-alpha")
            await alpha.locator("#disconnect-signaling").click()
            await beta.locator("#disconnect-signaling").click()
            await expect(alpha.locator("#signaling-status")).to_have_attribute("data-state", "offline")
            await expect(beta.locator("#signaling-status")).to_have_attribute("data-state", "offline")
            async with asyncio.timeout(5):
                while (await asyncio.to_thread(http, origin, "/health"))["peers"] != 1:
                    await asyncio.sleep(0.02)
            before = await asyncio.to_thread(http, origin, "/health")
            await exchange(alpha, beta, "direct-with-signaling-offline")
            after = await asyncio.to_thread(http, origin, "/health")
            assert before["forwarded"] == after["forwarded"]
            report["direct_messages"] = 3
            report["offline_signaling_data"] = "pass; signaling forward count unchanged"

            report["phase"] = "reconnect-and-revoke"
            await alpha.locator("#close-link").click()
            await expect(beta.locator("#link-status")).to_have_attribute("data-state", "idle")
            await expect(beta.locator("#close-link")).to_be_disabled()
            new_alpha = await login(alpha, origin, manifest, "alpha", navigate=False)
            new_beta = await login(beta, origin, manifest, "beta", navigate=False)
            assert new_alpha != first_alpha and new_beta != first_beta
            await asyncio.to_thread(http, origin, "/__qualification", value={"op": "deny", "pair": ["alpha", "beta"]}, control=manifest["control"])
            assert await discover(alpha) == []
            assert await discover(beta) == []
            refused = await alpha.evaluate("target => window.demo.request('offer', {to: target, description: 'fixture'}).then(() => false, () => true)", new_beta)
            assert refused is True
            report["grant_revocation"] = "new discovery and negotiation refused"
            report["fresh_reconnect_handles"] = True
            report["metrics"] = [await page.evaluate("() => ({...window.demo.metrics})") for page in (alpha, beta)]
            report["phase"] = "complete"
        finally:
            for context in contexts:
                await context.close()
            if firefox is not None:
                await firefox.close()
            await chromium.close()
    async with asyncio.timeout(5):
        while (await asyncio.to_thread(http, origin, "/health"))["peers"]:
            await asyncio.sleep(0.02)
    report["closed_peer_registries"] = "empty"
    return report


async def run(report, *, require_installed=False):
    import serve_gateway
    if require_installed:
        assert "site-packages" in serve_gateway.__file__, "normal installed package required"
    with tempfile.TemporaryDirectory(prefix="signaling-browser-", dir="/tmp") as temporary:
        root = Path(temporary)
        manifest = fixture_manifest()
        async with fixture_server(root, manifest) as origin:
            report["browsers"] = {}
            async with asyncio.timeout(90):
                await exercise_browsers(origin, manifest, report=report["browsers"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("reports/signaling.json"))
    parser.add_argument("--require-installed", action="store_true")
    args = parser.parse_args()
    report = {"passed": False, "python": platform.python_version(), "platform": platform.platform(),
              "playwright": version("playwright"), "negotiation_timeout_seconds": 5,
              "source": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()}
    with Path(__file__).open("rb") as profile:
        report["profile_sha256"] = hashlib.file_digest(profile, "sha256").hexdigest()
    start = time.monotonic()
    try:
        asyncio.run(run(report, require_installed=args.require_installed))
        report["passed"] = True
    except Exception as exc:
        # Browser call logs may contain fixture input fields. Keep only fixed metadata.
        report["failure"] = type(exc).__name__
        report["failure_location"] = [{"function": frame.name, "line": frame.lineno}
            for frame in traceback.extract_tb(exc.__traceback__)
            if Path(frame.filename).resolve() == Path(__file__).resolve()]
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - start, 3)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    if not report["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
