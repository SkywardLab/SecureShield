from __future__ import annotations

import asyncio
import logging
import os
import ssl
from typing import Any, Optional, Tuple

from .policy import Policy

LOG = logging.getLogger("secureshield")

# A gateway that accepts TCP but never completes the TLS handshake, or never sends
# the one-byte metadata ack, would otherwise hold the client handler open forever.
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_ACK_TIMEOUT = 15.0


def fixed64(value: Any) -> bytes:
    raw = str(value or "").encode("utf-8")[:64]
    return raw + (b"\x00" * (64 - len(raw)))


def build_legacy_metadata(destination_address: str, destination_port: int, username: str, device_id: str) -> bytes:
    return b"".join([
        fixed64(destination_address),
        fixed64(destination_port),
        fixed64(username),
        fixed64(device_id),
    ])


class GatewaySession:
    def __init__(self, policy: Policy, *, verify_tls: bool = True, cafile: Optional[str] = None, certfile: Optional[str] = None, keyfile: Optional[str] = None, destination_host: Optional[str] = None, destination_port: Optional[int] = None, connect_timeout: float = DEFAULT_CONNECT_TIMEOUT, ack_timeout: float = DEFAULT_ACK_TIMEOUT):
        self.policy = policy
        self.destination_host = destination_host or policy.target_host
        self.destination_port = destination_port or policy.resource_port
        self.connect_timeout = connect_timeout
        self.ack_timeout = ack_timeout
        self.ssl_context = ssl.create_default_context(cafile=cafile)
        if certfile and keyfile:
            self.ssl_context.load_cert_chain(certfile=certfile, keyfile=keyfile)
        if not verify_tls:
            self.ssl_context.check_hostname = False
            self.ssl_context.verify_mode = ssl.CERT_NONE

    async def open(self) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        LOG.debug("opening TLS tunnel to %s:%s for %s:%s", self.policy.gateway_host, self.policy.gateway_port, self.destination_host, self.destination_port)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.policy.gateway_host,
                    self.policy.gateway_port,
                    ssl=self.ssl_context,
                    server_hostname=self.policy.gateway_host,
                ),
                timeout=self.connect_timeout,
            )
        except asyncio.TimeoutError as exc:
            raise RuntimeError(
                f"timed out after {self.connect_timeout:g}s connecting to gateway "
                f"{self.policy.gateway_host}:{self.policy.gateway_port}"
            ) from exc

        # Decompiled UACore legacy RA metadata format:
        #   64 bytes DestinationAddress, NUL padded
        #   64 bytes DestinationPort as decimal ASCII, NUL padded
        #   64 bytes UserName, NUL padded
        #   64 bytes DeviceId, NUL padded
        # Gateway returns one byte; UACore treats ASCII '0' as failure and continues on other values.
        metadata = build_legacy_metadata(
            destination_address=self.destination_host,
            destination_port=self.destination_port,
            username=os.getenv("SECURE_ACCESS_USERNAME", ""),
            device_id=os.getenv("SECURE_ACCESS_DEVICE_ID", ""),
        )
        writer.write(metadata)
        await writer.drain()
        try:
            ack = await asyncio.wait_for(reader.readexactly(1), timeout=self.ack_timeout)
        except asyncio.TimeoutError as exc:
            writer.close()
            raise RuntimeError(
                f"timed out after {self.ack_timeout:g}s waiting for gateway metadata ack "
                f"from {self.policy.gateway_host}:{self.policy.gateway_port}"
            ) from exc
        except asyncio.IncompleteReadError as exc:
            writer.close()
            raise RuntimeError(
                f"gateway closed the connection before the metadata ack "
                f"({self.policy.gateway_host}:{self.policy.gateway_port})"
            ) from exc
        if ack == b"0":
            writer.close()
            raise RuntimeError(f"gateway rejected metadata, ack={ack!r}")
        LOG.debug("gateway accepted metadata, ack=%r", ack)
        return reader, writer
