# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for the PyArmor-obfuscated package.
#
# Prerequisite: `pyarmor gen --output build/obf secureshield_py`
# Obfuscated code objects are encrypted, so PyInstaller cannot see their
# imports: every package module must be listed in hiddenimports, and the
# entrypoint is a tiny top-level launcher that imports the package.
from pathlib import Path

ROOT = Path(SPECPATH).resolve()
OBF = ROOT / "build" / "obf"
PKG = OBF / "secureshield_py"

hidden = ["pyarmor_runtime_000000", "secureshield_py"]
hidden += sorted(f"secureshield_py.{p.stem}" for p in PKG.glob("*.py") if p.stem != "__main__")
# Obfuscated code hides its imports from static analysis: list the stdlib
# modules the package uses explicitly (winreg is Windows-only, resolved at
# runtime and absent on other platforms).
hidden += [
    "__future__",
    "argparse", "asyncio", "base64", "contextlib", "dataclasses", "datetime",
    "hashlib", "http.server", "ipaddress", "json", "logging", "pathlib",
    "platform", "re", "secrets", "shutil", "signal", "socket", "socketserver",
    "ssl", "subprocess", "threading", "typing", "uuid",
    "urllib.request", "urllib.error", "xml.etree.ElementTree",
]

datas = []
for source in ROOT.glob("examples/*.json"):
    datas.append((str(source), "examples"))


a = Analysis(
    [str(OBF / "launch.py")],
    pathex=[str(OBF)],
    binaries=[],
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data)
exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="secureshield",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
)
