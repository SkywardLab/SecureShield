# SecureShield Python Client User Manual

## Purpose

This client logs in to the SecureShield controller, downloads the access policies for the current user and device, and opens a local proxy on `127.0.0.1:5050`.

The client supports two modes:

- `socks5` mode lets each connection choose its own destination inside the authorized policy ranges.
- `raw` mode forwards all traffic on the local port to one selected destination.

## Project layout

```text
secureshield_py/__main__.py        `python3 -m secureshield_py` entrypoint
secureshield_py/client.py          Compatibility entrypoint
secureshield_py/cli.py             CLI parsing and startup orchestration
secureshield_py/signature module         Pure-stdlib digital signature (RFC 8032) for licenses
secureshield_py/license.py         hardware-signed offline licenses, hardware license gate, keygen CLI
secureshield_py/config.py          JSON config loading
secureshield_py/controller.py      Controller login and policy API client
secureshield_py/policy.py          Policy parsing, matching, and readable output
secureshield_py/policy_router.py   Policy selection and routing diagnostics
secureshield_py/proxy_config.py    Local proxy runtime settings
secureshield_py/gateway.py         TLS gateway session and metadata block
secureshield_py/tunnel_factory.py  Gateway tunnel factory and test seam
secureshield_py/proxy_connection.py Raw/SOCKS5 per-client connection handling
secureshield_py/proxy.py           Local proxy server lifecycle facade
secureshield_py/socks5.py          SOCKS5 handshake parser
secureshield_py/system_proxy.py    Policy PAC, loopback PAC server, system proxy apply/restore
secureshield_py/relay.py           Bidirectional stream relay helpers
secureshield_py/proxifier.py       Proxifier profile generation
secureshield_py/device_identity.py Certificate extraction helper
examples/                        Safe example config and policy files
tests/                             Offline unit tests
```

## One-command startup

Run the client from the project directory:

```bash
cd <repo-root>
python3 -m secureshield_py
```

The compatibility entrypoint also works:

```bash
python3 secureshield_py/client.py
```

The client reads its settings from:

```text
~/.config/secureshield/config.json
```

Use `SECURE_ACCESS_CONFIG` or `--config /path/to/config.json` to override this path.

## License gate

Builds enforce a hardware license gate before the client starts. Startup
requires an administrator-signed hardware license verified against the public
key embedded in the build; the client embeds nothing secret. The config only
needs the license itself. To rotate keys or run against a different keypair,
override the public key with config `license_public_key`,
`SECURE_ACCESS_LICENSE_PUBLIC_KEY`, or `--license-public-key`.

```bash
python3 -m secureshield_py.license keygen --out-dir ./license-admin
# -> license_private_key.hex (keep secret, 0600) + license_public_key.hex
```

The public key hex is embedded in the build (`EMBEDDED_LICENSE_PUBLIC_KEY`
in `secureshield_py/license.py`); update that constant when rotating keys.
Sign a license bound to the user's hardware ID:

```bash
python3 -m secureshield_py.license sign \
    --private-key ./license-admin/license_private_key.hex \
    --hw-id "<hardware-id>" [--expires 2031-12-31] [--feature vpn]
```

The user adds the license to the config — nothing else:

```json
{
  "license": "eyJhwq..."
}
```

A license that is present but invalid/tampered/expired is a hard startup
error. Verify a license locally: `python3 -m secureshield_py.license verify`.

Client startup without a valid license:

```text
Device not licensed or hardware signature changed!
Hardware ID: <hardware-id>
```

In an interactive terminal the client can accept a pasted license and save it
back into the config file (atomically, 0600). Non-interactive runs without a
valid license fail with a startup error instead of prompting.

The client records the current fingerprint as `hardware_id` in the config on
every startup, so users can copy it from there when requesting a license. The
value is recomputed each run, so editing it by hand has no effect; the field
is informational only and is written only when the config file already exists.

When startup succeeds, the log shows:

```text
loaded 48 policies
wrote readable policies to secureshield_policies.txt
127.0.0.1:5050 is SOCKS5 for authorized policy ranges
local proxy listening on ('127.0.0.1', 5050)
```

## Configuration

Create a local config from the safe example:

```bash
mkdir -p ~/.config/secureshield/certs
cp examples/config.example.json ~/.config/secureshield/config.json
vi ~/.config/secureshield/config.json
chmod 600 ~/.config/secureshield/config.json
```

Local config and PEM certificates stay under `~/.config/secureshield/`. Generated policy output is ignored by git because it contains environment-specific data.

Example:

```json
{
  "controller": "https://bacore.smartfren.com:443",
  "username": "your.username",
  "password": "your.password",
  "device_address": "your-device-address",
  "device_id": "your-device-address",
  "version": "3.4.2",
  "os": "Mac",
  "os_type": 1,
  "certfile": "~/.config/secureshield/certs/ua_embedded_cert.pem",
  "keyfile": "~/.config/secureshield/certs/ua_embedded_key.pem",
  "cafile": null,
  "insecure": true,
  "policies_out": "secureshield_policies.txt",
  "show_policies": false,
  "mode": "socks5",
  "listen_host": "127.0.0.1",
  "listen_port": 5050
}
```

## TLS trust

`cafile` is used for both the controller API and the gateway tunnel. When it is
empty, the client falls back to the first usable system bundle it can find
(`/etc/ssl/cert.pem` on macOS, `ca-certificates.crt` / `ca-bundle.crt` on Linux,
then the Homebrew OpenSSL paths), so a frozen build whose OpenSSL has no
compiled-in default paths still verifies certificates. `SSL_CERT_FILE` is left
to the `ssl` module and takes precedence; `REQUESTS_CA_BUNDLE` and
`CURL_CA_BUNDLE` are read as explicit bundle paths when the file exists,
because `ssl` ignores both of them and a machine that only sets one of them
would otherwise come up with an empty trust store.

`"insecure": true` disables verification for the lab profile only. A
`CERTIFICATE_VERIFY_FAILED` at startup is a trust-store problem, not a network
one: point `cafile` at a bundle that signs the controller certificate, or set
`insecure` for a lab deployment. A handshake alert or an EOF during the
handshake is reported as a plain failure instead, because those come from a
protocol mismatch or a middlebox rather than from the trust store.

Controller calls answer 502/503/504 when the load balancer in front of them
picks an unhealthy member, so they are retried up to 3 times with a 2s/4s
backoff inside a 45s budget per call. The first retry is logged at INFO, later
ones at DEBUG, and the failure that ends the call names the HTTP status and how
many attempts were made.

## Getting device and certificate values

Get the device address from the SecureShield user-agent log:

```bash
grep -a '"deviceAddress"' /usr/local/share/user_agent/.logs/UserAgent.log | tail -5
```

Use the same value for:

```text
device_address
device_id
```

Extract the embedded client certificate and key into the user config directory:

```bash
python3 secureshield_py/device_identity.py --extract-embedded ~/.config/secureshield/certs
```

The command creates:

```text
~/.config/secureshield/certs/ua_embedded_cert.pem
~/.config/secureshield/certs/ua_embedded_key.pem
```

## Offline validation

Run unit tests:

```bash
PYTHONPYCACHEPREFIX=/private/tmp/secureshield_pycache python3 -m unittest discover -s tests
```

Start from an example policy file without calling the controller:

```bash
python3 -m secureshield_py --policy-file examples/policies.example.json --mode raw --target-index 1 --listen-port 5050
```

SOCKS5 offline startup:

```bash
python3 -m secureshield_py --policy-file examples/policies.example.json --mode socks5 --listen-port 5050
```

Show policy detail logs during offline startup:

```bash
python3 -m secureshield_py --policy-file examples/policies.example.json --mode socks5 --listen-port 5050 --show-policies
```

## Logging

Default startup logs show a policy count instead of printing every policy. Print every policy during startup when needed:

```bash
python3 -m secureshield_py --show-policies
```

Verbose mode also prints policy details and tunnel debug logs:

```bash
python3 -m secureshield_py -v
```

Pressing `Ctrl+C` logs `stopped` and exits cleanly.

## Reading policies

After startup, open the policy file:

```bash
cat secureshield_policies.txt
```

Filter IP ranges and resource mappings:

```bash
grep -E "^\[|resource_ip|actual_resource_ip|ip_range" secureshield_policies.txt
```

Check the `10.16.185.x` range:

```bash
grep -n -A5 -B2 "10.16.185" secureshield_policies.txt
```

## SOCKS5 mode

SOCKS5 mode is the recommended mode for subnet access. Keep this in `config.json`:

```json
{
  "mode": "socks5",
  "listen_host": "127.0.0.1",
  "listen_port": 5050
}
```

Start the client:

```bash
python3 -m secureshield_py
```

Test SSH to a host inside the authorized range:

```bash
ssh -o ProxyCommand='nc -x 127.0.0.1:5050 -X 5 %h %p' zoms@10.16.185.214
```

Test an SSH banner:

```bash
nc -v -x 127.0.0.1:5050 -X 5 10.16.185.214 22
```

Use the same local SOCKS5 proxy for another host:

```bash
ssh -o ProxyCommand='nc -x 127.0.0.1:5050 -X 5 %h %p' user@10.16.185.118
```

## HTTPS through SOCKS5

Use curl with SOCKS5:

```bash
curl -vk --socks5-hostname 127.0.0.1:5050 https://crm.smartfren.com/
```

For a host that needs the original hostname in TLS SNI, use the hostname in the URL:

```bash
curl -vk --socks5-hostname 127.0.0.1:5050 https://sams.smartfren.com/passwordvault/
```

## Raw mode

Raw mode maps `127.0.0.1:5050` to one destination.

Example config:

```json
{
  "mode": "raw",
  "target_host": "10.16.185.214",
  "target_port": 22,
  "listen_host": "127.0.0.1",
  "listen_port": 5050
}
```

Start the client:

```bash
python3 -m secureshield_py
```

## Automatic routing (system proxy PAC)

In socks5 mode the client can point the desktop system proxy at a
policy-aware PAC file automatically, so browsers and other PAC-aware
applications need no manual proxy configuration:

- policy hosts (exact names, CIDR ranges, IP ranges) go through the
  local SOCKS5 proxy at `127.0.0.1:5050`;
- every other destination is `DIRECT`: the system connects to it
  itself and the client is not involved;
- the PAC is served over loopback HTTP next to the proxy port
  (`127.0.0.1:5051` by default, first free port upward) because macOS
  ignores `file://` PAC URLs.

The previous system settings are saved to `system_proxy_state.json`
(0600, next to the config) and restored on stop. If a previous run
ended uncleanly (crash, `kill -9`), the next startup restores the
saved settings before applying its own, so the desktop never keeps
pointing at a dead client.

Opt out with `"system_proxy": false` in the config or
`SECURE_ACCESS_NO_SYSTEM_PROXY=1` in the environment. Applications
that ignore the system proxy (database clients and similar) keep using
the generated Proxifier profile. This feature is desktop-only: on
servers use per-service environment variables as before. Raw mode has
no per-host semantics and never touches the system proxy.

Connect to the selected target through the local port:

```bash
ssh -p 5050 zoms@127.0.0.1
```

## Common log messages

Successful login and policy download:

```text
wrote readable policies to secureshield_policies.txt
```

SOCKS5 listener ready:

```text
127.0.0.1:5050 is SOCKS5 for authorized policy ranges
```

Raw listener ready:

```text
127.0.0.1:5050 forwards to <host>:<port> via bacore.smartfren.com:8443
```

Successful SOCKS5 routing:

```text
socks5 connection from ... mapped to 10.16.185.214:22 via bacore.smartfren.com:8443
```

Policy miss:

```text
socks5 connection failed: target host not found in policies: <ip>
```

When this appears, check whether the target IP exists in `secureshield_policies.txt`.

## Switching users

Each user or device should update these values:

```json
{
  "username": "new.username",
  "password": "new.password",
  "device_address": "new-device-address",
  "device_id": "new-device-address"
}
```

Each machine should extract its own certificate files:

```bash
python3 secureshield_py/device_identity.py --extract-embedded ~/.config/secureshield/certs
```

## Stopping the client

Press:

```text
Ctrl + C
```

Then start it again after changing the config.

## Single-file binary

Build a PyArmor-obfuscated single-file binary. The build must run on the
target platform (build the Linux binary on Linux, the macOS binary on macOS):

```bash
python3 -m pip install '.[binary]'
scripts/build_binary.sh
```

By default the package bytecode is encrypted with PyArmor before PyInstaller
packs it, so the distributed binary carries no readable source (verified with
`strings`: no source lines, no controller addresses). `OBFUSCATE=0
scripts/build_binary.sh` skips obfuscation for debug builds.

Notes:

- PyArmor's free trial has no expiry on generated output but excludes BCC/RFT
  modes and string mixing; a paid license strengthens protection further.
- The embedded license public key lives in
  `secureshield_py/license.py` (`EMBEDDED_LICENSE_PUBLIC_KEY`); rotate it
  there and rebuild.

The binary appears at:

```text
dist/secureshield
```

Run it with the user config file:

```bash
cp examples/config.example.json ~/.config/secureshield/config.json
vi ~/.config/secureshield/config.json
./dist/secureshield
```

Pass a custom config path when needed:

```bash
./dist/secureshield --config /path/to/config.json
```

Binary validation:

```bash
./dist/secureshield --policy-file examples/policies.example.json --mode socks5 --listen-port 5050
```
