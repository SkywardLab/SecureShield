from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class ProxyConfig:
    listen_host: str
    listen_port: int
    verify_tls: bool
    cafile: Optional[str]
    certfile: Optional[str]
    keyfile: Optional[str]
    mode: str = "raw"
    target_index: Optional[int] = None
    target_host: Optional[str] = None
    destination_host: Optional[str] = None
    target_port: Optional[int] = None

    def __post_init__(self) -> None:
        if self.mode not in {"raw", "socks5"}:
            raise ValueError(f"mode must be raw or socks5: {self.mode}")
        if not str(self.listen_host or "").strip():
            raise ValueError("listen_host is required")
        self._validate_port("listen_port", self.listen_port, minimum=0)
        if self.target_port is not None:
            self._validate_port("target_port", self.target_port, minimum=1)
        if self.target_index is not None and self.target_index < 1:
            raise ValueError(f"target_index must be >= 1: {self.target_index}")

    @staticmethod
    def _validate_port(name: str, value: int, *, minimum: int) -> None:
        if value < minimum or value > 65535:
            raise ValueError(f"{name} must be in {minimum}..65535: {value}")
