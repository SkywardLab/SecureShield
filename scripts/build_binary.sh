#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PYINSTALLER_CONFIG_DIR="${PYINSTALLER_CONFIG_DIR:-${TMPDIR:-/tmp}/secureshield_py_pyinstaller}"
mkdir -p "$PYINSTALLER_CONFIG_DIR"

if [[ "${OBFUSCATE:-1}" == "1" ]]; then
    # PyArmor-obfuscated build (default): bytecode is encrypted at rest, so
    # the distributed binary does not carry readable source.
    # PyArmor 9 ships a console script only; `python -m pyarmor` fails.
    rm -rf build/obf
    if command -v pyarmor >/dev/null 2>&1; then
        pyarmor gen --output build/obf secureshield_py
    else
        python3 -m pyarmor.cli.__main__ gen --output build/obf secureshield_py
    fi
    printf 'from secureshield_py.cli import main\n\nmain()\n' > build/obf/launch.py
    python3 -m PyInstaller --clean --noconfirm secureshield_obf.spec
else
    # Plain PyInstaller build: easier to debug, ships .pyc bytecode.
    python3 -m PyInstaller --clean --noconfirm secureshield.spec
fi
