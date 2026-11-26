"""The sidecar's private files: its DPoP key and the user's refresh token.

They live in a memory-backed emptyDir only the identity container mounts, so
a sidecar restart keeps the key and the session while nothing reaches a disk
or the user's volume. The files are 0600 regardless: the directory is the
boundary, the mode is the backstop.
"""

from __future__ import annotations

import os
from pathlib import Path

from allodium_kernel.dpop import ProofKey

KEY_FILE = "key.pem"
REFRESH_TOKEN_FILE = "refresh_token"
_MODE = 0o600


def read_private(path: Path) -> bytes | None:
    """The file's bytes, or None when it does not exist."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def write_private(path: Path, data: bytes) -> None:
    """Replace path with data atomically, so a crash never leaves half a key
    or token behind. The file is created 0600 and never has a wider mode."""
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _MODE)
    try:
        os.fchmod(fd, _MODE)  # the umask may only narrow the mode; make it exact
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def remove_private(path: Path) -> None:
    path.unlink(missing_ok=True)


def load_or_create_key(state_dir: Path) -> ProofKey:
    """The pod's DPoP key: the saved one, or a new one saved for the next
    start. A refresh token is bound to the key, so losing the key ends the
    session."""
    path = state_dir / KEY_FILE
    pem = read_private(path)
    if pem is not None:
        return ProofKey.from_pem(pem)
    key = ProofKey.generate()
    write_private(path, key.to_pem())
    return key
