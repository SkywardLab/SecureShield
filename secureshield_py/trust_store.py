"""Locate a CA bundle for TLS verification without third-party packages.

Frozen builds (PyInstaller) ship an OpenSSL whose compiled-in default paths do
not exist on the target machine, so ``ssl.create_default_context()`` ends up
with an empty trust store and every HTTPS call fails with
``CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate``. Falling
back to the platform bundle on disk fixes that without bundling certifi.
"""

from __future__ import annotations

import os
import ssl
from pathlib import Path
from typing import Optional

# Ordered by platform; the first readable, non-empty file wins.
CANDIDATE_BUNDLES = (
    "/etc/ssl/cert.pem",  # macOS system bundle
    "/etc/ssl/certs/ca-certificates.crt",  # Debian / Ubuntu
    "/etc/pki/tls/certs/ca-bundle.crt",  # RHEL / CentOS
    "/etc/ssl/ca-bundle.pem",  # openSUSE
    "/opt/homebrew/etc/openssl@3/cert.pem",  # Homebrew, Apple silicon
    "/usr/local/etc/openssl@3/cert.pem",  # Homebrew, Intel
    "/usr/local/etc/openssl/cert.pem",
)

# ssl.create_default_context() honours SSL_CERT_FILE itself, so when it is set
# the detection below must stay out of the way and let the stdlib handle it.
SSL_HONOURED_ENV = ("SSL_CERT_FILE",)

# curl and requests read their own variables, which the ssl module ignores. On
# a machine that only sets one of these the trust store would otherwise stay
# empty, so honour them as explicit bundle paths instead of assuming the
# stdlib picked them up.
FALLBACK_ENV = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


def _usable(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    candidate = Path(path).expanduser()
    try:
        if candidate.is_file() and candidate.stat().st_size > 0:
            return str(candidate)
    except OSError:
        return None
    return None


def default_cafile() -> Optional[str]:
    """Return a CA bundle path to trust, or None to use the platform default."""
    for name in SSL_HONOURED_ENV:
        if os.environ.get(name):
            return None
    for name in FALLBACK_ENV:
        usable = _usable(os.environ.get(name))
        if usable:
            return usable
    paths = ssl.get_default_verify_paths()
    for candidate in (paths.cafile, *CANDIDATE_BUNDLES):
        usable = _usable(candidate)
        if usable:
            return usable
    return None
