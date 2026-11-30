from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Optional

LOG = logging.getLogger("secureshield")


async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, name: str) -> None:
    try:
        while True:
            data = await reader.read(64 * 1024)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except asyncio.CancelledError:
        raise
    except (ConnectionResetError, BrokenPipeError, OSError) as exc:
        LOG.debug("relay reset: %s (%s)", name, exc)
    finally:
        LOG.debug("relay closed: %s", name)


def close_writer(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(RuntimeError, OSError):
        writer.close()


def abort_writer(writer: asyncio.StreamWriter) -> None:
    transport = getattr(writer, "transport", None)
    if transport is not None:
        with contextlib.suppress(RuntimeError, OSError):
            transport.abort()
        return
    close_writer(writer)


async def close_writer_wait(writer: asyncio.StreamWriter, *, abort: bool = False, timeout: Optional[float] = None) -> None:
    if abort:
        abort_writer(writer)
    else:
        close_writer(writer)
    try:
        wait_closed = writer.wait_closed()
        if timeout is None:
            await wait_closed
        else:
            await asyncio.wait_for(wait_closed, timeout=timeout)
    except (RuntimeError, OSError, ConnectionError, asyncio.TimeoutError):
        return
    except asyncio.CancelledError:
        if abort:
            return
        raise
