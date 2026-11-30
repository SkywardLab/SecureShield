from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import signal
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .controller import ControllerClient
from .env import getenv
from .policy import Policy, write_readable_policies
from .proxy import LocalProxy
from .proxifier import write_proxifier_profile
from .system_proxy import PAC_NAME, PacServer, apply_system_proxy, restore_system_proxy

LOG = logging.getLogger("secureshield")


def install_stop_signal_handlers(stop_event: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    stop_signal_count = 0

    def request_stop(sig: signal.Signals) -> None:
        nonlocal stop_signal_count
        stop_signal_count += 1
        if stop_signal_count == 1:
            LOG.info("stop requested; press Ctrl+C again to force quit")
            stop_event.set()
            return
        LOG.warning("force quitting after repeated stop signal")
        os._exit(128 + int(sig))

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda sig=sig: request_stop(sig))
        except (NotImplementedError, RuntimeError):
            pass


def resolve_runtime_path(path: str) -> str:
    candidate = Path(path)
    if candidate.exists() or candidate.is_absolute():
        return str(candidate)
    frozen_dir = getattr(sys, "_MEIPASS", None)
    if frozen_dir:
        bundled = Path(frozen_dir) / path
        if bundled.exists():
            return str(bundled)
    return path


def resolve_config_path(path: str, config_dir: Path) -> str:
    candidate = Path(path).expanduser()
    if candidate.is_absolute() or candidate.exists():
        return str(candidate)

    search_roots = [config_dir, config_dir.parent]
    frozen_dir = getattr(sys, "_MEIPASS", None)
    if frozen_dir:
        search_roots.append(Path(frozen_dir))
    search_roots.append(Path(__file__).resolve().parent.parent)

    for root in search_roots:
        resolved = (root / candidate).expanduser()
        if resolved.exists():
            return str(resolved)
    return str((search_roots[0] / candidate).expanduser())


def require_existing_file(path: Optional[str], label: str) -> Optional[str]:
    if not path:
        return path
    resolved = Path(path).expanduser()
    if not resolved.is_file():
        raise RuntimeError(f"{label} file missing: {resolved}")
    return str(resolved)


def resolve_output_path(path: Optional[str], config_dir: Path) -> Optional[str]:
    if not path:
        return path
    candidate = Path(path).expanduser()
    if candidate.is_absolute():
        return str(candidate)
    return str((config_dir / candidate).resolve())


def is_loopback_host(host: Optional[str]) -> bool:
    normalized = str(host or "").strip().strip("[]").lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def apply_env_defaults(config: Dict[str, Any], args: argparse.Namespace) -> None:
    env_map = {
        "SECURE_ACCESS_DEVICE_ADDRESS": config.get("device_address"),
        "SECURE_ACCESS_DEVICE_ID": config.get("device_id"),
        "SECURE_ACCESS_USERNAME": args.username,
        "SECURE_ACCESS_VERSION": config.get("version"),
        "SECURE_ACCESS_OS": config.get("os"),
        "SECURE_ACCESS_OS_TYPE": config.get("os_type"),
        "SECURE_ACCESS_IP_ADDRESS": config.get("ip_address"),
    }
    for key, value in env_map.items():
        if value is not None and getenv(key) is None:
            os.environ[key] = str(value)


async def load_policies(args: argparse.Namespace) -> List[Policy]:
    if args.policy_file:
        policy_file = resolve_runtime_path(args.policy_file)
        with open(policy_file, "r", encoding="utf-8") as f:
            raw = json.load(f)
        rows = raw.get("Policies", raw) if isinstance(raw, dict) else raw
        return [Policy.from_api(p) for p in rows]

    controller = ControllerClient(
        args.controller,
        verify_tls=not args.insecure,
        token=args.token,
        cafile=require_existing_file(getattr(args, "cafile", None), "cafile"),
    )
    if args.username and args.password:
        device_address = getenv("SECURE_ACCESS_DEVICE_ADDRESS", args.device_id or "")
        LOG.debug(
            "login request: controller=%s path=%s username=%s device_address=%s",
            args.controller,
            "/controller/api/user/login",
            args.username,
            device_address,
        )
        await controller.login(args.username, args.password, args.device_id)
    return await controller.fetch_policies()


async def run(args: argparse.Namespace) -> None:
    policies = await load_policies(args)

    LOG.info("loaded %d policies", len(policies))
    if args.show_policies or args.verbose:
        for idx, p in enumerate(policies, 1):
            LOG.info("policy %d: %s:%s -> %s:%s", idx, p.resource_host, p.resource_port, p.gateway_host, p.gateway_port)

    args.cafile = require_existing_file(args.cafile, "cafile")
    args.certfile = require_existing_file(args.certfile, "certfile")
    args.keyfile = require_existing_file(args.keyfile, "keyfile")

    if args.policies_out:
        write_readable_policies(args.policies_out, policies)
    if args.proxifier_out:
        write_proxifier_profile(
            args.proxifier_out,
            policies,
            proxy_host=args.listen_host,
            proxy_port=args.listen_port,
        )
        LOG.info("wrote Proxifier profile to %s", args.proxifier_out)

    proxy = LocalProxy(
        policies,
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        verify_tls=not args.insecure,
        cafile=args.cafile,
        certfile=args.certfile,
        keyfile=args.keyfile,
        mode=args.mode,
        target_index=args.target_index,
        target_host=args.target_host,
        destination_host=args.destination_host,
        target_port=args.target_port,
    )
    if args.mode == "socks5":
        LOG.info("%s:%s is SOCKS5 for authorized policy ranges", args.listen_host, args.listen_port)
    else:
        selected = proxy.choose_policy()
        LOG.info(
            "%s:%s forwards to %s:%s via %s:%s",
            args.listen_host,
            args.listen_port,
            proxy.destination_host(selected),
            proxy.destination_port(selected),
            selected.gateway_host,
            selected.gateway_port,
        )
    if args.mode == "socks5" and args.target_index is not None:
        LOG.warning(
            "ignoring --target-index %s in socks5 mode: every connection is matched against "
            "the loaded policies by the host it requests",
            args.target_index,
        )
    if not is_loopback_host(args.listen_host):
        LOG.warning(
            "listener %s:%s has no authentication and is bound beyond loopback: any client "
            "that can reach this port uses this process's tunneled access",
            args.listen_host,
            args.listen_port,
        )
    stop_event = asyncio.Event()
    install_stop_signal_handlers(stop_event)
    pac_server = None
    proxy_applied = False
    config_path = getattr(args, "config", None)
    config_dir = Path(config_path).resolve().parent if config_path else None
    if args.mode == "socks5" and getattr(args, "system_proxy", False) and config_dir:
        pac_server = PacServer(config_dir / PAC_NAME, args.listen_host, args.listen_port + 1)
        if pac_server.start():
            proxy_applied = apply_system_proxy(
                policies,
                args.listen_host,
                args.listen_port,
                config_dir,
                pac_url=pac_server.url(),
            )
            if not proxy_applied:
                LOG.info("system proxy not applied (unsupported desktop or settings backend)")
        else:
            LOG.info("system proxy not applied: no free port for the PAC server")
        if not proxy_applied and pac_server is not None:
            pac_server.stop()
            pac_server = None
    try:
        await proxy.serve(stop_event=stop_event)
    finally:
        if proxy_applied and config_dir:
            restore_system_proxy(config_dir)
        if pac_server is not None:
            pac_server.stop()
    LOG.info("stopped")
