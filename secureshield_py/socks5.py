from __future__ import annotations

import asyncio
import ipaddress
from typing import Tuple


async def socks5_handshake(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> Tuple[str, int]:
    header = await reader.readexactly(2)
    version, nmethods = header[0], header[1]
    if version != 5:
        raise RuntimeError(f"unsupported SOCKS version: {version}")
    if nmethods == 0:
        # RFC 1928 requires at least one method; a zero-length list would leave the
        # greeting half-consumed and every later read misaligned.
        raise RuntimeError("socks5 client offered no authentication methods")
    await reader.readexactly(nmethods)
    writer.write(b"\x05\x00")
    await writer.drain()

    req = await reader.readexactly(4)
    version, cmd, _, atyp = req
    if version != 5 or cmd != 1:
        raise RuntimeError("unsupported SOCKS request")
    if atyp == 1:
        host = ".".join(str(b) for b in await reader.readexactly(4))
    elif atyp == 3:
        length = (await reader.readexactly(1))[0]
        if length == 0:
            raise RuntimeError("socks5 client sent an empty domain name")
        host = (await reader.readexactly(length)).decode("utf-8", errors="replace")
    elif atyp == 4:
        host = str(ipaddress.ip_address(await reader.readexactly(16)))
    else:
        raise RuntimeError(f"unsupported SOCKS address type: {atyp}")
    port = int.from_bytes(await reader.readexactly(2), "big")
    return host, port
