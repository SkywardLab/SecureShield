#!/usr/bin/env bash
# Uninstall the SecureShield systemd service installed by install_service.sh.
# Run as root on the target Linux host:
#   sudo ./deploy/uninstall_service.sh           # remove unit + binary, keep config/secrets/state
#   sudo ./deploy/uninstall_service.sh --purge   # also delete config, certs, secrets, state and user
set -euo pipefail

SERVICE_USER="secureshield"
CONF_DIR="/etc/secureshield"
STATE_DIR="/var/lib/secureshield"
UNIT_PATH="/etc/systemd/system/secureshield.service"
BINARY_PATH="/usr/local/bin/secureshield"

PURGE=0
ASSUME_YES=0
for arg in "$@"; do
    case "${arg}" in
        --purge) PURGE=1 ;;
        --yes|-y) ASSUME_YES=1 ;;
        -h|--help)
            sed -n '2,5p' "$0"
            exit 0
            ;;
        *)
            echo "error: unknown argument: ${arg}" >&2
            exit 2
            ;;
    esac
done

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root (sudo $0)" >&2
    exit 1
fi

if [[ "${PURGE}" -eq 1 && "${ASSUME_YES}" -ne 1 ]]; then
    echo "This permanently deletes:"
    echo "  ${CONF_DIR}   (config.json, client certs, secrets)"
    echo "  ${STATE_DIR}  (generated policy/proxifier output)"
    echo "  system user ${SERVICE_USER}"
    if [[ ! -t 0 ]]; then
        echo "error: no TTY for confirmation; re-run with --purge --yes" >&2
        exit 1
    fi
    read -r -p "Type 'purge' to continue: " reply
    if [[ "${reply}" != "purge" ]]; then
        echo "aborted; nothing was removed"
        exit 1
    fi
fi

# 1. Stop and disable the unit (tolerate "not loaded" on repeat runs).
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now secureshield 2>/dev/null || true
    echo "stopped and disabled secureshield.service"
else
    echo "warning: systemctl not found; stop the proxy process manually if it is running" >&2
fi

# 2. Unit file, then drop it from systemd's cache.
if [[ -f "${UNIT_PATH}" ]]; then
    rm -f -- "${UNIT_PATH}"
    echo "removed ${UNIT_PATH}"
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl reset-failed secureshield 2>/dev/null || true
fi

# 3. Binary.
if [[ -f "${BINARY_PATH}" ]]; then
    rm -f -- "${BINARY_PATH}"
    echo "removed ${BINARY_PATH}"
fi

# 4. Optional full purge: config, certs, secrets, state, service user.
if [[ "${PURGE}" -eq 1 ]]; then
    if [[ -d "${CONF_DIR}" ]]; then
        rm -rf -- "${CONF_DIR}"
        echo "removed ${CONF_DIR}"
    fi
    if [[ -d "${STATE_DIR}" ]]; then
        rm -rf -- "${STATE_DIR}"
        echo "removed ${STATE_DIR}"
    fi
    if id "${SERVICE_USER}" >/dev/null 2>&1; then
        if userdel "${SERVICE_USER}" 2>/dev/null; then
            echo "removed system user ${SERVICE_USER}"
        else
            echo "warning: could not delete user ${SERVICE_USER}; run: userdel ${SERVICE_USER}" >&2
        fi
    fi
else
    echo "kept ${CONF_DIR} and ${STATE_DIR} (re-run with --purge to delete them)"
fi

# 5. Report what is left to verify or clean up by hand.
echo
echo "Uninstalled. Verify the listener is gone:"
echo "  ss -ltnp | grep ':5050'   # expect no output"
echo "Not touched automatically:"
echo "  - journal history:        journalctl -u secureshield"
echo "  - Proxifier profile on client machines (proxifier_out) and the vendor agent's"
echo "    /usr/local/share/user_agent/.deviceId, which this service did not create."
