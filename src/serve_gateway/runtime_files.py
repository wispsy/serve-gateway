"""Atomic private runtime receipts shared by independently owned services."""

import json
import os
from pathlib import Path
import stat
from uuid import uuid4


def private_parent(path):
    info = Path(path).parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("runtime_directory_must_be_private")


def write_receipt(path, value):
    path = Path(path)
    private_parent(path)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("runtime_receipt_must_be_private")
    payload = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    if len(payload) > 4096:
        raise ValueError("runtime_receipt_too_large")
    temporary = path.with_name("." + path.name + "." + uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    info = path.stat()
    return info.st_dev, info.st_ino


def remove_receipts(owned):
    for path, identity in owned.items():
        try:
            info = Path(path).lstat()
            if (info.st_dev, info.st_ino) == identity:
                Path(path).unlink()
        except FileNotFoundError:
            pass
