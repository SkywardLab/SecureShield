# Running SecureShield as a systemd service

This directory installs the SecureShield local proxy client as a systemd
**system service** running under a dedicated unprivileged `secureshield` user.

Files:

- `secureshield.service`: the systemd unit
- `secureshield.env.example`: template for the secrets EnvironmentFile
- `install_service.sh`: root installer (installs the PyInstaller binary, user,
  directories, secrets template, and unit)
- `uninstall_service.sh`: root uninstaller (removes the unit and binary; `--purge`
  also deletes config, certs, secrets, state, and the service user)

## 1. Build the standalone binary

Install the optional binary-build dependency into the Python environment used
for the build:

```bash
python3 -m pip install --user '.[binary]'
```

For isolated builds, create and activate a virtual environment before
installing the dependency:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install '.[binary]'
```

Confirm that PyInstaller is available, then build the binary:

```bash
python3 -m PyInstaller --version
scripts/build_binary.sh
```

This creates `dist/secureshield`. Build it on a Linux system compatible with
the deployment host.

## 2. Run the installer

```bash
sudo ./deploy/install_service.sh
```

This creates:

- `/usr/local/bin/secureshield` from `dist/secureshield`
- system user `secureshield` (no login, no home)
- `/etc/secureshield/` (0750, root:secureshield) for config + secrets
- `/var/lib/secureshield/` (0750) for generated policy/proxifier output
- `/etc/systemd/system/secureshield.service`
- `/etc/secureshield/secureshield.env` (0600) from the template, only if
  one does not already exist, so re-running keeps real secrets intact

## 3. Provide config

Put the JSON config where the unit expects it, readable by the service group:

```bash
sudo install -m 0640 -o root -g secureshield examples/config.example.json /etc/secureshield/config.json
```

**Required:** point the generated output files (`policies_out`,
`proxifier_out`) at the state dir in `config.json`, using absolute paths:

```json
{
  "policies_out": "/var/lib/secureshield/secureshield_policies.txt",
  "proxifier_out": "/var/lib/secureshield/secureshield_proxifier.ppx"
}
```

The client writes these on every startup. `/var/lib/secureshield` is the only
writable path under the unit's hardening (`ProtectSystem=strict`), so a
relative or `/etc`-based path (including the CLI defaults, which resolve next
to `config.json` in `/etc/secureshield`) crashes the service on boot with
`OSError: [Errno 30] Read-only file system`. If you don't need these files,
set both to `""` to skip writing them entirely.

## 4. Fill in secrets

```bash
sudo sudoedit /etc/secureshield/secureshield.env
```

Set `SECURE_ACCESS_PASSWORD` or `SECURE_ACCESS_TOKEN`. Keep the file 0600.

## 5. Enable and start

```bash
sudo systemctl enable --now secureshield
```

## 6. Verify

```bash
systemctl status secureshield
journalctl -u secureshield -f
```

## Troubleshooting: TLS certificate verification failed

`CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate` at startup
means the service has no usable CA bundle, not that the controller is down —
the TCP connection and the TLS handshake both succeeded. The packaged binary
carries an OpenSSL whose compiled-in verify paths do not exist on the target
machine, so the client falls back to the platform bundle
(`/etc/ssl/certs/ca-certificates.crt` on Debian/Ubuntu,
`/etc/pki/tls/certs/ca-bundle.crt` on RHEL) and, failing that, honours
`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, or `CURL_CA_BUNDLE` from the service
environment.

Fix it in this order:

```bash
# 1. Check the bundle the service would pick up
sudo -u secureshield openssl verify /etc/ssl/certs/ca-certificates.crt >/dev/null && echo bundle-ok

# 2. Or pin one explicitly in /etc/secureshield/config.json
#    "cafile": "/etc/ssl/certs/ca-certificates.crt"
```

Only when the controller uses a private CA and no bundle is available, set
`"insecure": true` for that lab deployment. Note that a handshake alert or an
early EOF is reported as a plain connection failure rather than this hint —
those mean a protocol or middlebox problem, and `cafile` will not help.

## Troubleshooting: local SOCKS5 port is refused

`curl: (7) Failed to connect to 127.0.0.1 port 5050` means the service is
not listening. Check the journal first:

```bash
journalctl -u secureshield -n 50 --no-pager
```

This crash means generated policy output is pointing at `/etc/secureshield`,
which is read-only at runtime because the unit sets `ProtectSystem=strict`:

```text
OSError: [Errno 30] Read-only file system: '/etc/secureshield/secureshield_policies.txt'
```

Move generated output into `/var/lib/secureshield`, then restart:

```bash
sudoedit /etc/secureshield/config.json
sudo install -d -m 0750 -o secureshield -g secureshield /var/lib/secureshield
sudo systemctl restart secureshield
```

Use these config values, or set both fields to `""` to skip writing generated
files:

```json
{
  "policies_out": "/var/lib/secureshield/secureshield_policies.txt",
  "proxifier_out": "/var/lib/secureshield/secureshield_proxifier.ppx"
}
```

Verify the listener before testing traffic through the proxy:

```bash
systemctl status secureshield --no-pager
ss -ltnp | grep ':5050'
curl --socks5 127.0.0.1:5050 -vk https://198.51.100.43:25000/portal/
```

## Troubleshooting: SOCKS5 Permission denied

This log means the service process cannot read the configured client
certificate or key while opening the TLS gateway session:

```text
socks5 127.0.0.1:<port> -> 198.51.100.43:25000 via gateway.example.net:8443
socks5 connection failed: [Errno 13] Permission denied
curl: (97) cannot complete SOCKS5 connection
```

Confirm the service user and certificate permissions:

```bash
systemctl show secureshield -p User -p Group
sudo ls -la /etc/secureshield/certs
sudo -u secureshield test -r /etc/secureshield/certs/ua_cert.pem
sudo -u secureshield test -r /etc/secureshield/certs/ua_key.pem
```

Fix the permissions, reload systemd when the unit changed, and restart:

```bash
sudo chgrp secureshield /etc/secureshield/certs/ua_cert.pem /etc/secureshield/certs/ua_key.pem
sudo chmod 0640 /etc/secureshield/certs/ua_cert.pem /etc/secureshield/certs/ua_key.pem
if command -v restorecon >/dev/null 2>&1; then
  sudo restorecon -v /etc/secureshield/certs/ua_cert.pem /etc/secureshield/certs/ua_key.pem
fi
sudo systemctl daemon-reload
sudo systemctl restart secureshield
```

On SELinux enforcing hosts, certificate files copied from a user home can keep
the `user_home_t` label under `/etc/secureshield/certs`. `restorecon` relabels
them to the expected `/etc` context so the systemd service can read them. Ubuntu
and other AppArmor-based hosts often do not include `restorecon`.

Verify through the local SOCKS5 listener:

```bash
curl --socks5 127.0.0.1:5050 -vk https://198.51.100.43:25000/portal/
journalctl -u secureshield -n 50 --no-pager
```

## Updating

After editing the unit file, reload before restarting:

```bash
sudo systemctl daemon-reload
sudo systemctl restart secureshield
```

After rebuilding the binary, rerun the installer and restart:

```bash
scripts/build_binary.sh
sudo ./deploy/install_service.sh
sudo systemctl restart secureshield
```

## Uninstalling

Two ways: the script (recommended) or the manual steps. The script is
idempotent, so it is safe to re-run if a step was already done.

### Option A: uninstall script

Soft removal — stops and removes the service and binary, but keeps
`/etc/secureshield` (config, certs, secrets) and `/var/lib/secureshield`
(generated output) so a re-install keeps working without re-entering secrets:

```bash
sudo ./deploy/uninstall_service.sh
```

Full removal — also deletes the config, client certificates, secrets file,
generated output, and the `secureshield` system user. This asks for a typed
confirmation; add `--yes` for unattended runs:

```bash
sudo ./deploy/uninstall_service.sh --purge
```

What it does, in order:

1. `systemctl disable --now secureshield` (ignores "unit not loaded")
2. removes `/etc/systemd/system/secureshield.service`, then
   `daemon-reload` and `reset-failed`
3. removes `/usr/local/bin/secureshield`
4. with `--purge` only: removes `/etc/secureshield`,
   `/var/lib/secureshield`, and runs `userdel secureshield`

`--purge` deletes the client certificate and key, and the password/token in
`secureshield.env`. Copy them somewhere safe first if you plan to re-install
or move the host.

### Option B: manual removal

```bash
sudo systemctl disable --now secureshield
sudo rm -f /etc/systemd/system/secureshield.service
sudo systemctl daemon-reload
sudo systemctl reset-failed secureshield
sudo rm -f /usr/local/bin/secureshield
```

Then, only if you also want the config, certs, secrets, and generated output
gone:

```bash
sudo rm -rf /etc/secureshield /var/lib/secureshield
sudo userdel secureshield
```

### Verify and clean up leftovers

```bash
systemctl status secureshield      # expect "Unit secureshield.service could not be found"
ss -ltnp | grep ':5050'            # expect no output: the SOCKS5 listener is gone
id secureshield                    # expect "no such user" after --purge
```

Left untouched on purpose:

- **Journal history** — stays in the system journal; inspect with
  `journalctl -u secureshield`. It ages out under your normal journal rotation.
- **Proxifier profile** (`proxifier_out`, e.g.
  `/var/lib/secureshield/secureshield_proxifier.ppx`) — remove any copy you
  imported on client machines; the service only wrote the file.
- **`/usr/local/share/user_agent/.deviceId`** — belongs to the vendor agent,
  not to this service, so the uninstaller never deletes it.
- **Source checkout** — `dist/`, `build/`, and this `deploy/` directory are
  build artifacts of the repo; delete the clone if the host no longer needs it.

### Rollback before removing the binary

If you only want to take the proxy offline for a while, stop instead of
uninstalling, then start it again later:

```bash
sudo systemctl stop secureshield     # graceful: SIGINT, port 5050 closed
sudo systemctl start secureshield
```

## Notes

- The client handles `SIGINT` cleanly, so the unit sets `KillSignal=SIGINT`
  and `systemctl stop` shuts it down gracefully.
- The proxy listens on `127.0.0.1:5050` by default. Keep `listen_host` bound
  to localhost. Setting it to `0.0.0.0` exposes the tunnel to the network
  with no authentication on the listener.
