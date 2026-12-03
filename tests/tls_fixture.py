"""Generate a short-lived local certificate without retaining private fixtures."""

from pathlib import Path
import subprocess


def certificate(directory):
    root = Path(directory)
    cert, key = root / "certificate.pem", root / "private-key.pem"
    result = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    if result.returncode:
        raise RuntimeError("local_certificate_generation_failed")
    key.chmod(0o600)
    return cert, key
