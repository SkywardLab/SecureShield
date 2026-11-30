from __future__ import annotations

import json
import os
from typing import Any, Dict


def load_config(path: str) -> Dict[str, Any]:
    if not path:
        return {}
    try:
        os.stat(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        # e.g. unreadable parent directory: fail loudly but cleanly,
        # never with a raw traceback.
        raise RuntimeError(f"cannot read config: {path}: {exc.strerror}") from None
    try:
        f = open(path, "r", encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"cannot read config: {path}: {exc.strerror}") from None
    with f:
        try:
            raw = json.load(f)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"invalid config JSON: {path}: line {exc.lineno} column {exc.colno}: {exc.msg}"
            ) from None
    if not isinstance(raw, dict):
        raise RuntimeError(f"config must be a JSON object: {path}")
    return raw

