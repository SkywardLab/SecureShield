# SecureShield Project Instructions

## Project map
- `secureshield_py/cli.py`: argument parsing, config loading, and command entrypoint
- `secureshield_py/runtime.py`: startup orchestration, runtime path resolution, env defaults, and policy loading
- `secureshield_py/controller.py`: controller login and policy fetch
- `secureshield_py/policy.py`: policy model and host matching
- `secureshield_py/policy_router.py`: policy selection, destination resolution, and routing diagnostics
- `secureshield_py/proxy_config.py`: typed local proxy runtime settings
- `secureshield_py/gateway.py`: TLS gateway session and legacy metadata
- `secureshield_py/tunnel_factory.py`: GatewaySession construction seam for proxy connection handling
- `secureshield_py/proxy_connection.py`: raw and SOCKS5 per-client connection flow
- `secureshield_py/proxy.py`: local proxy server lifecycle facade and compatibility methods
- `secureshield_py/relay.py`: stream relay and writer shutdown helpers
- `secureshield_py/proxifier.py`: Proxifier profile generation
- `secureshield_py/system_proxy.py`: policy PAC generation, loopback PAC HTTP server, desktop system-proxy apply/restore (state file 0600, stale-state recovery on startup); socks5 mode only, toggle via config `system_proxy` / env `SECURE_ACCESS_NO_SYSTEM_PROXY`
- `secureshield_py/private_io.py`: 0600 creation and permission tightening for generated output files
- `secureshield_py/trust_store.py`: default CA bundle discovery (controller + gateway TLS) for frozen builds without compiled-in OpenSSL paths
- `secureshield_py/signature module`: pure-stdlib digital signature (RFC 8032) signature primitives
- `secureshield_py/license.py`: hardware license gate (`ensure_licensed`), hardware-signed offline licenses, embedded public key (`EMBEDDED_LICENSE_PUBLIC_KEY` — update it on key rotation); keygen/sign/verify CLI via `python3 -m secureshield_py.license`
- `secureshield_py/device_identity.py`: local diagnostic and identity extraction helper; avoid touching it for main proxy flow changes
- `tests/`: offline unit tests for config, policy, proxy, runtime, and SOCKS5 parsing

## Default verification
- Run `python3 -m unittest discover -s tests` from the project root.

## Boundary notes
- Keep changes focused on the Python package and tests.
- Keep certificate, config, and policy paths local to the current machine.
- Keep startup logs concise and actionable.
- The local listener has no authentication, so a client-supplied destination is authorized only by matching a loaded policy (`Policy.contains_host`). A default policy, `target_index`, or `target_host` may choose where traffic goes, never whether the host is allowed.
- Generated artifacts that list internal topology (`*policies*.txt`, `*.ppx`) are written 0600 via `private_io`, not with a bare `open()`.
- Treat `license` like a secret: never log it. hardware licenses are the only gate: the client only ever holds the PUBLIC key (`license_public_key`); a license that is present but invalid is a hard error, never a silent fallback.
