#!/usr/bin/env python3
"""Helpers for SecureShield .deviceId identity storage.

Reverse-engineered facts from UACore 3.4.2:
- File path: /usr/local/share/user_agent/.deviceId
- File is JSON with short fields such as cc, dd, mm, xx, yy.
- Values are base64 text.
- UACore derives a 32-byte ASCII AES key as: rsa_unsealed_material +
  "01234567890123456789012345678901", truncated to 32 bytes.
- IV is fixed ASCII: "0123456789012345".
- Decryption routine at 0x10007a7b0 is used as SSLDecrypt for Id and CC.

This module avoids printing secret material. It exposes parsing and a local
OpenSSL-backed AES-CBC decrypt helper for authorized recovery.
"""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

DEVICE_ID_PATH = Path("/usr/local/share/user_agent/.deviceId")
KEY_PAD = b"01234567890123456789012345678901"
IV = b"0123456789012345"


@dataclass
class DeviceIdentityBlob:
    fields: Dict[str, bytes]

    @classmethod
    def load(cls, path: Path = DEVICE_ID_PATH) -> "DeviceIdentityBlob":
        raw = json.loads(path.read_text(encoding="utf-8"))
        fields: Dict[str, bytes] = {}
        for key, value in raw.items():
            if isinstance(value, str):
                fields[key] = base64.b64decode(value)
        return cls(fields)

    def summary(self) -> Dict[str, int]:
        return {k: len(v) for k, v in sorted(self.fields.items())}


def derive_aes_key(unsealed_material: bytes) -> bytes:
    return (unsealed_material + KEY_PAD)[:32]


def openssl_aes_256_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes = IV) -> bytes:
    proc = subprocess.run(
        [
            "openssl", "enc", "-aes-256-cbc", "-d", "-K", key.hex(), "-iv", iv.hex(),
            "-nosalt", "-nopad",
        ],
        input=ciphertext,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))
    return proc.stdout.rstrip(b"\x00")


def try_decrypt_field(blob: DeviceIdentityBlob, field: str, unsealed_material: bytes) -> Optional[bytes]:
    data = blob.fields.get(field)
    if data is None:
        return None
    return openssl_aes_256_cbc_decrypt(data, derive_aes_key(unsealed_material))


def extract_embedded_gateway_identity(binary_path: Path = Path("/Library/SecureShield/UACore.app/Contents/MacOS/UACore")) -> tuple[bytes, bytes]:
    """Extract the embedded UA certificate and RSA private key from UACore.

    UACore stores them as XOR-obfuscated blobs:
      - cert length 0x91a at VA 0x1002fdd70
      - key  length 0xcac at VA 0x1002fe690
      - 16-byte XOR table at VA 0x1002ff340
    """
    base = 0x100000000
    data = binary_path.read_bytes()
    table = data[0x1002ff340 - base:0x1002ff340 - base + 16]

    def decode(addr: int, size: int) -> bytes:
        obf = data[addr - base:addr - base + size]
        out = bytearray(size)
        i = 1
        while i < size:
            out[i - 1] = table[(i - 1) & 0x0E] ^ obf[i - 1]
            out[i] = table[i & 0x0F] ^ obf[i]
            i += 2
        return bytes(out).rstrip(b"\x00")

    cert = decode(0x1002FDD70, 0x91A)
    key = decode(0x1002FE690, 0xCAC)
    return cert, key


def write_embedded_gateway_identity(out_dir: Path, binary_path: Path = Path("/Library/SecureShield/UACore.app/Contents/MacOS/UACore")) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    cert, key = extract_embedded_gateway_identity(binary_path)
    cert_path = out_dir / "ua_embedded_cert.pem"
    key_path = out_dir / "ua_embedded_key.pem"
    cert_path.write_bytes(cert)
    key_path.write_bytes(key)
    key_path.chmod(0o600)
    return cert_path, key_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect SecureShield .deviceId without dumping secrets")
    parser.add_argument("--path", default=str(DEVICE_ID_PATH))
    parser.add_argument("--unsealed-hex", help="authorized RSA-unsealed material, hex encoded")
    parser.add_argument("--field", default="dd", help="field to decrypt when --unsealed-hex is provided")
    parser.add_argument("--print-secret", action="store_true", help="print decrypted field; otherwise only length is shown")
    parser.add_argument("--extract-embedded", help="directory to write embedded cert/key PEM from UACore")
    parser.add_argument("--uacore", default="/Library/SecureShield/UACore.app/Contents/MacOS/UACore")
    args = parser.parse_args()

    blob = DeviceIdentityBlob.load(Path(args.path))
    print("fields:", blob.summary())

    if args.extract_embedded:
        cert_path, key_path = write_embedded_gateway_identity(Path(args.extract_embedded), Path(args.uacore))
        print(f"wrote embedded cert: {cert_path}")
        print(f"wrote embedded key:  {key_path}")

    if args.unsealed_hex:
        plain = try_decrypt_field(blob, args.field, bytes.fromhex(args.unsealed_hex))
        if plain is None:
            print(f"field {args.field!r} missing")
        elif args.print_secret:
            print(plain.decode("utf-8", errors="replace"))
        else:
            print(f"decrypted {args.field}: {len(plain)} bytes")


if __name__ == "__main__":
    main()
