from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import List, Optional, Set

from .policy import Policy
from .policy_router import PolicyRouter, format_policy_miss, looks_like_gateway_self_loop
from .proxy_config import ProxyConfig
from .proxy_connection import ConnectionHandler, format_peer
from .tunnel_factory import TunnelFactory

LOG = logging.getLogger("secureshield")

# The listener is unauthenticated, so cap how much of the process a local client
# can occupy: accepted sockets queue in the kernel backlog and each live handler
# holds a file descriptor and a gateway tunnel.
LISTEN_BACKLOG = 128
MAX_CONCURRENT_CLIENTS = 256


class LocalProxy:
    def __init__(
        self,
        policies: List[Policy],
        *,
        listen_host: str,
        listen_port: int,
        verify_tls: bool,
        cafile: Optional[str],
        certfile: Optional[str],
        keyfile: Optional[str],
        mode: str = "raw",
        target_index: Optional[int] = None,
        target_host: Optional[str] = None,
        destination_host: Optional[str] = None,
        target_port: Optional[int] = None,
    ):
        self.policies = policies
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.verify_tls = verify_tls
        self.cafile = cafile
        self.certfile = certfile
        self.keyfile = keyfile
        self.mode = mode
        self.target_index = target_index
        self.target_host = target_host
        self.destination_host_override = destination_host
        self.target_port = target_port
        self.config = ProxyConfig(
            listen_host=listen_host,
            listen_port=listen_port,
            verify_tls=verify_tls,
            cafile=cafile,
            certfile=certfile,
            keyfile=keyfile,
            mode=mode,
            target_index=target_index,
            target_host=target_host,
            destination_host=destination_host,
            target_port=target_port,
        )
        self.router = PolicyRouter(policies, self.config)
        self.tunnel_factory = TunnelFactory(self.config)
        self.connection_handler = ConnectionHandler(self.config, self.router, self.tunnel_factory)
        self._client_tasks: Set[asyncio.Task[None]] = set()
        self._server: Optional[asyncio.AbstractServer] = None

    def choose_policy(self) -> Policy:
        return self.router.choose_default()

    def choose_policy_for_host(self, host: str) -> Policy:
        return self.router.choose_for_host(host)

    def choose_policy_for_request(self, host: str, port: int) -> Policy:
        return self.router.choose_for_request(host, port)

    def destination_host(self, policy: Policy) -> str:
        return self.router.destination_host(policy)

    def destination_port(self, policy: Policy) -> int:
        return self.router.destination_port(policy)

    def _on_client_connected(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        if len(self._client_tasks) >= MAX_CONCURRENT_CLIENTS:
            LOG.warning(
                "rejecting client %s: %d connections already in flight (limit %d)",
                format_peer(client_writer.get_extra_info("peername")),
                len(self._client_tasks),
                MAX_CONCURRENT_CLIENTS,
            )
            client_writer.close()
            return
        task = asyncio.create_task(self.handle_client(client_reader, client_writer))
        self._client_tasks.add(task)
        task.add_done_callback(self._client_task_done)

    def _client_task_done(self, task: asyncio.Task[None]) -> None:
        self._client_tasks.discard(task)
        if task.cancelled():
            return
        with contextlib.suppress(asyncio.CancelledError):
            exc = task.exception()
            if exc:
                LOG.error("client handler crashed", exc_info=(type(exc), exc, exc.__traceback__))

    async def _cancel_client_tasks(self) -> None:
        tasks = [task for task in self._client_tasks if not task.done()]
        if not tasks:
            self._client_tasks.clear()
            return
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._client_tasks.difference_update(tasks)

    async def handle_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        await self.connection_handler.handle_client(client_reader, client_writer)

    async def handle_raw_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        await self.connection_handler.handle_raw_client(client_reader, client_writer)

    async def handle_socks5_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        await self.connection_handler.handle_socks5_client(client_reader, client_writer)

    async def _relay_bidirectional(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        gateway_reader: asyncio.StreamReader,
        gateway_writer: asyncio.StreamWriter,
    ) -> None:
        await self.connection_handler._relay_bidirectional(
            client_reader,
            client_writer,
            gateway_reader,
            gateway_writer,
        )

    async def serve(self, stop_event: Optional[asyncio.Event] = None) -> None:
        server = await asyncio.start_server(
            self._on_client_connected,
            self.listen_host,
            self.listen_port,
            backlog=LISTEN_BACKLOG,
        )
        self._server = server
        addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
        LOG.info("local proxy listening on %s", addrs)
        try:
            if stop_event is None:
                await server.serve_forever()
            else:
                await stop_event.wait()
        except asyncio.CancelledError:
            raise
        finally:
            server.close()
            with contextlib.suppress(RuntimeError, OSError, asyncio.CancelledError):
                await server.wait_closed()
            await self._cancel_client_tasks()
            self._server = None
