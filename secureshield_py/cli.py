from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path

from .config import load_config
from .env import getenv
from .license import ensure_licensed
from .runtime import (
    apply_env_defaults,
    require_existing_file,
    resolve_config_path,
    resolve_output_path,
    resolve_runtime_path,
    run,
)
from .system_proxy import system_proxy_enabled
from .trust_store import default_cafile

LOG = logging.getLogger("secureshield")


def default_config_path() -> str:
    configured = getenv("SECURE_ACCESS_CONFIG")
    if configured:
        return configured
    return str(Path.home() / ".config" / "secureshield" / "config.json")


def parse_args() -> argparse.Namespace:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", default=default_config_path())
    pre_args, _ = pre.parse_known_args()
    config = load_config(pre_args.config)

    parser = argparse.ArgumentParser(description="Python secure access client skeleton")
    parser.add_argument("--config", default=pre_args.config, help="JSON config file")
    parser.add_argument("--controller", default=config.get("controller", "https://bacore.smartfren.com:443"))
    parser.add_argument("--username", default=config.get("username"))
    parser.add_argument("--password", default=getenv("SECURE_ACCESS_PASSWORD", config.get("password")))
    parser.add_argument("--license", default=getenv("SECURE_ACCESS_LICENSE", config.get("license")), help="hardware-signed offline license; sign with: python3 -m secureshield_py.license sign")
    parser.add_argument("--license-public-key", default=getenv("SECURE_ACCESS_LICENSE_PUBLIC_KEY", config.get("license_public_key")), help="hardware public key hex used to verify --license; generate with: python3 -m secureshield_py.license keygen")
    parser.add_argument("--token", default=getenv("SECURE_ACCESS_TOKEN", config.get("token")))
    parser.add_argument("--device-id", default=config.get("device_id"))
    parser.add_argument("--policy-file", help="JSON file containing Policies array; useful for offline testing")
    parser.add_argument("--policies-out", default=config.get("policies_out", "secureshield_policies.txt"), help="write readable policy list to this file")
    parser.add_argument("--proxifier-out", default=config.get("proxifier_out", "secureshield_proxifier.ppx"), help="write Proxifier profile to this file")
    parser.add_argument("--target-index", type=int, default=config.get("target_index"), help="policy index from --policies-out to forward all local 5050 traffic in raw mode; socks5 always matches the requested host against every policy")
    parser.add_argument("--target-host", default=config.get("target_host"), help="resourceHost/resourceIP/actualResourceIp to forward all local 5050 traffic")
    parser.add_argument("--destination-host", default=config.get("destination_host"), help="destination address sent in gateway metadata")
    parser.add_argument("--target-port", type=int, default=config.get("target_port"), help="destination port sent in gateway metadata, e.g. 443, 22, 3389")
    parser.add_argument("--mode", choices=("raw", "socks5"), default=config.get("mode", "raw"), help="raw forwards all traffic to one target; socks5 chooses target per connection")
    parser.add_argument("--listen-host", default=config.get("listen_host", "127.0.0.1"))
    parser.add_argument("--listen-port", type=int, default=config.get("listen_port", 5050))
    parser.add_argument("--cafile", default=config.get("cafile") or default_cafile(), help="CA bundle for controller and gateway TLS verification")
    parser.add_argument("--certfile", default=config.get("certfile"), help="UA client certificate PEM")
    parser.add_argument("--keyfile", default=config.get("keyfile"), help="UA private key PEM")
    parser.add_argument("--insecure", action="store_true", default=bool(config.get("insecure", False)), help="disable TLS verification for lab testing")
    parser.add_argument("--show-policies", action="store_true", default=bool(config.get("show_policies", False)), help="log every loaded policy during startup")
    parser.add_argument("-v", "--verbose", action="count", default=int(config.get("verbose", 0)))
    args = parser.parse_args()

    config_dir = Path(pre_args.config).resolve().parent
    for attr in ("cafile", "certfile", "keyfile", "policy_file"):
        value = getattr(args, attr, None)
        if value:
            setattr(args, attr, resolve_config_path(value, config_dir))
    for attr in ("policies_out", "proxifier_out"):
        value = getattr(args, attr, None)
        if value:
            setattr(args, attr, resolve_output_path(value, config_dir))

    args.system_proxy = system_proxy_enabled(config)
    apply_env_defaults(config, args)
    return args


def main() -> None:
    try:
        args = parse_args()
    except (RuntimeError, ValueError) as exc:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
        LOG.error("startup failed: %s", exc)
        raise SystemExit(1) from None
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        if not Path(args.config).is_file():
            LOG.warning(
                "config not found at %s; running on built-in defaults (pass --config <file>)",
                args.config,
            )
        ensure_licensed(args)
        asyncio.run(run(args))
    except KeyboardInterrupt:
        LOG.info("stopped")
    except (RuntimeError, ValueError, OSError) as exc:
        # Context values (username, device address, controller) are runtime
        # secrets in shared terminals; keep the ERROR line clean and put the
        # details behind -v (DEBUG).
        device_address = getenv("SECURE_ACCESS_DEVICE_ADDRESS", args.device_id or "")
        LOG.debug(
            "startup context: config=%s controller=%s username=%s device_address=%s",
            args.config,
            args.controller,
            args.username or "",
            device_address,
        )
        LOG.error("startup failed: %s", exc)
        raise SystemExit(1) from None
