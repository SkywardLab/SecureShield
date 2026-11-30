from __future__ import annotations

import asyncio
from typing import Tuple

from .gateway import GatewaySession
from .policy import Policy
from .proxy_config import ProxyConfig


class TunnelFactory:
    def __init__(self, config: ProxyConfig):
        self.config = config

    async def open(
        self,
        policy: Policy,
        destination_host: str,
        destination_port: int,
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await GatewaySession(
            policy,
            verify_tls=self.config.verify_tls,
            cafile=self.config.cafile,
            certfile=self.config.certfile,
            keyfile=self.config.keyfile,
            destination_host=destination_host,
            destination_port=destination_port,
        ).open()
