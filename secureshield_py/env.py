from __future__ import annotations

import os
from typing import Optional


def getenv(key: str, default: Optional[str] = None) -> Optional[str]:
    """Read an environment variable, treating an empty or blank value as unset.

    systemd's EnvironmentFile sets ``KEY=`` to an empty string rather than
    leaving the variable unset; without this, an empty value shadows the
    caller's config/default fallback.
    """
    value = os.environ.get(key)
    if not value or not value.strip():
        return default
    return value
