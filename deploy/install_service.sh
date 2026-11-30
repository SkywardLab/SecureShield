#!/usr/bin/env bash
# Install SecureShield as a systemd system service.
# Run as root on the target Linux host: sudo ./deploy/install_service.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root (sudo $0)" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BINARY_SOURCE="${ROOT}/dist/secureshield"
BINARY_DEST="/usr/local/bin/secureshield"
SERVICE_USER="secureshield"
CONF_DIR="/etc/secureshield"
STATE_DIR="/var/lib/secureshield"
UNIT_DEST="/etc/systemd/system/secureshield.service"

if [[ ! -f "${BINARY_SOURCE}" ]]; then
    echo "error: missing ${BINARY_SOURCE}; run scripts/build_binary.sh first" >&2
    exit 1
fi

# 1. Standalone PyInstaller binary used by the systemd unit.
install -m 0755 -o root -g root "${BINARY_SOURCE}" "${BINARY_DEST}"
echo "installed ${BINARY_DEST}"

# 2. Dedicated unprivileged system user (no login, no home).
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
    echo "created system user ${SERVICE_USER}"
fi

# 3. Config and state directories.
install -d -m 0750 -o root -g "${SERVICE_USER}" "${CONF_DIR}"
install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${STATE_DIR}"

# 4. Secrets EnvironmentFile: install the template only if none exists yet
#    (never overwrite real secrets on re-run).
if [[ ! -f "${CONF_DIR}/secureshield.env" ]]; then
    install -m 0600 -o root -g "${SERVICE_USER}" \
        "${SCRIPT_DIR}/secureshield.env.example" "${CONF_DIR}/secureshield.env"
    echo "installed secrets template at ${CONF_DIR}/secureshield.env (edit it, then chmod stays 600)"
else
    echo "kept existing ${CONF_DIR}/secureshield.env"
fi

# 5. Unit file.
install -m 0644 -o root -g root "${SCRIPT_DIR}/secureshield.service" "${UNIT_DEST}"

# 6. Reload and report next steps.
systemctl daemon-reload
echo
echo "Installed. Next steps:"
echo "  1. Put your config at ${CONF_DIR}/config.json (readable by group ${SERVICE_USER})."
echo "     Set policies_out/proxifier_out to absolute paths under ${STATE_DIR}"
echo "     (or \"\") — the default relative paths resolve into read-only ${CONF_DIR} and crash."
echo "  2. Fill in secrets: sudoedit ${CONF_DIR}/secureshield.env"
echo "  3. Enable and start: systemctl enable --now secureshield"
echo "  4. Check: systemctl status secureshield  /  journalctl -u secureshield -f"
echo
echo "To remove later: sudo ./deploy/uninstall_service.sh [--purge]"
