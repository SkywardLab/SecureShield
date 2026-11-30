from __future__ import annotations

import asyncio
import logging
import ssl

from .policy_router import PolicyRouter
from .proxy_config import ProxyConfig
from .relay import close_writer_wait, relay
from .socks5 import socks5_handshake
from .tunnel_factory import TunnelFactory

LOG = logging.getLogger("secureshield")


SOCKS5_SUCCESS_RESPONSE = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
SOCKS5_FAILURE_RESPONSE = b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"

# An accepted socket that never sends a complete SOCKS5 greeting would keep its
# handler (and file descriptor) alive for the lifetime of the process.
SOCKS5_HANDSHAKE_TIMEOUT = 30.0

EXPECTED_CONNECTION_ERRORS = (
    RuntimeError,
    OSError,
    ConnectionError,
    asyncio.TimeoutError,
    ssl.SSLError,
    asyncio.IncompleteReadError,
)


def is_expected_connection_error(exc: Exception) -> bool:
    return isinstance(exc, EXPECTED_CONNECTION_ERRORS)


def log_connection_failure(message: str, exc: Exception) -> None:
    if is_expected_connection_error(exc):
        LOG.info("%s: %s", message, exc)
        return
    LOG.exception(message)


def format_peer(peer: object) -> str:
    if isinstance(peer, tuple) and len(peer) >= 2:
        return f"{peer[0]}:{peer[1]}"
    return str(peer)


class ConnectionHandler:
    def __init__(
        self,
        config: ProxyConfig,
        router: PolicyRouter,
        tunnel_factory: TunnelFactory,
    ):
        self.config = config
        self.router = router
        self.tunnel_factory = tunnel_factory

    async def handle_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        if self.config.mode == "socks5":
            await self.handle_socks5_client(client_reader, client_writer)
            return
        await self.handle_raw_client(client_reader, client_writer)

    async def handle_raw_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        peer = client_writer.get_extra_info("peername")
        policy = self.router.choose_default()
        host = self.router.destination_host(policy)
        port = self.router.destination_port(policy)
        LOG.info("raw %s -> %s:%s via %s:%s", format_peer(peer), host, port, policy.gateway_host, policy.gateway_port)
        gateway_writer = None
        abort_close = False
        try:
            gateway_reader, gateway_writer = await self.tunnel_factory.open(policy, host, port)
            await self._relay_bidirectional(client_reader, client_writer, gateway_reader, gateway_writer)
        except asyncio.CancelledError:
            abort_close = True
            raise
        except Exception as exc:
            log_connection_failure("connection failed", exc)
        finally:
            await close_writer_wait(client_writer, abort=abort_close, timeout=0.5 if abort_close else None)
            if gateway_writer:
                await close_writer_wait(gateway_writer, abort=abort_close, timeout=0.5 if abort_close else None)

    async def handle_socks5_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        peer = client_writer.get_extra_info("peername")
        gateway_writer = None
        abort_close = False
        try:
            host, port = await asyncio.wait_for(
                socks5_handshake(client_reader, client_writer),
                timeout=SOCKS5_HANDSHAKE_TIMEOUT,
            )
            policy = self.router.choose_for_request(host, port)
            destination_port = self.router.destination_port(policy, requested_port=port)
            LOG.info(
                "socks5 %s -> %s:%s via %s:%s",
                format_peer(peer),
                host,
                destination_port,
                policy.gateway_host,
                policy.gateway_port,
            )
            gateway_reader, gateway_writer = await self.tunnel_factory.open(policy, host, destination_port)
            client_writer.write(SOCKS5_SUCCESS_RESPONSE)
            await client_writer.drain()
            await self._relay_bidirectional(client_reader, client_writer, gateway_reader, gateway_writer)
        except asyncio.CancelledError:
            abort_close = True
            raise
        except Exception as exc:
            log_connection_failure("socks5 connection failed", exc)
            try:
                client_writer.write(SOCKS5_FAILURE_RESPONSE)
                await client_writer.drain()
            except Exception:
                pass
        finally:
            await close_writer_wait(client_writer, abort=abort_close, timeout=0.5 if abort_close else None)
            if gateway_writer:
                await close_writer_wait(gateway_writer, abort=abort_close, timeout=0.5 if abort_close else None)

    async def _relay_bidirectional(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        gateway_reader: asyncio.StreamReader,
        gateway_writer: asyncio.StreamWriter,
    ) -> None:
        tasks = [
            asyncio.create_task(relay(client_reader, gateway_writer, "client->gateway")),
            asyncio.create_task(relay(gateway_reader, client_writer, "gateway->client")),
        ]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
