from __future__ import annotations

import os
from typing import IO

# Policy dumps and Proxifier profiles list internal hosts, ranges and gateways.
# They are written for the operator who runs the client, not for every local
# account, so they must not inherit a world-readable umask.
PRIVATE_FILE_MODE = 0o600


def private_opener(path: str, flags: int) -> int:
    return os.open(path, flags, PRIVATE_FILE_MODE)


def open_private_text(path: str, *, mode: str = "w") -> IO[str]:
    """Open a text file that is created 0600 rather than umask-derived."""
    return open(path, mode, encoding="utf-8", opener=private_opener)


def harden_permissions(path: str) -> None:
    """Tighten a file an earlier run already created with looser permissions."""
    try:
        os.chmod(path, PRIVATE_FILE_MODE)
    except OSError:
        return
