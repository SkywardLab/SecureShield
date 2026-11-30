import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from secureshield_py import trust_store

NO_SYSTEM_BUNDLE = SimpleNamespace(cafile=None)


class DefaultCafileTest(unittest.TestCase):
    def setUp(self):
        self._env = patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for name in (*trust_store.SSL_HONOURED_ENV, *trust_store.FALLBACK_ENV):
            os.environ.pop(name, None)

    def tearDown(self):
        self._env.stop()

    def test_returns_first_readable_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.pem"
            empty.write_text("")
            good = Path(tmp) / "good.pem"
            good.write_text("-----BEGIN CERTIFICATE-----\n")
            with patch.object(trust_store, "CANDIDATE_BUNDLES", (str(empty), str(good))), \
                 patch.object(trust_store.ssl, "get_default_verify_paths", return_value=NO_SYSTEM_BUNDLE):
                self.assertEqual(trust_store.default_cafile(), str(good))

    def test_prefers_openssl_configured_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            configured = Path(tmp) / "configured.pem"
            configured.write_text("-----BEGIN CERTIFICATE-----\n")
            other = Path(tmp) / "other.pem"
            other.write_text("-----BEGIN CERTIFICATE-----\n")
            with patch.object(trust_store, "CANDIDATE_BUNDLES", (str(other),)), \
                 patch.object(trust_store.ssl, "get_default_verify_paths", return_value=SimpleNamespace(cafile=str(configured))):
                self.assertEqual(trust_store.default_cafile(), str(configured))

    def test_returns_none_when_env_override_is_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.pem"
            good.write_text("-----BEGIN CERTIFICATE-----\n")
            with patch.object(trust_store, "CANDIDATE_BUNDLES", (str(good),)), \
                 patch.dict(os.environ, {"SSL_CERT_FILE": str(good)}):
                self.assertIsNone(trust_store.default_cafile())

    def test_honours_curl_and_requests_bundle_variables(self):
        # ssl ignores these, so a machine that only sets one of them would keep
        # an empty trust store unless the detection reads them itself.
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.pem"
            good.write_text("-----BEGIN CERTIFICATE-----\n")
            for name in ("CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"):
                with patch.object(trust_store, "CANDIDATE_BUNDLES", ()), \
                     patch.object(trust_store.ssl, "get_default_verify_paths", return_value=NO_SYSTEM_BUNDLE), \
                     patch.dict(os.environ, {name: str(good)}):
                    self.assertEqual(trust_store.default_cafile(), str(good), name)

    def test_ignores_missing_curl_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.pem"
            good.write_text("-----BEGIN CERTIFICATE-----\n")
            with patch.object(trust_store, "CANDIDATE_BUNDLES", (str(good),)), \
                 patch.object(trust_store.ssl, "get_default_verify_paths", return_value=NO_SYSTEM_BUNDLE), \
                 patch.dict(os.environ, {"CURL_CA_BUNDLE": str(Path(tmp) / "missing.pem")}):
                self.assertEqual(trust_store.default_cafile(), str(good))

    def test_returns_none_when_nothing_is_usable(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(trust_store, "CANDIDATE_BUNDLES", (str(Path(tmp) / "missing.pem"),)), \
                 patch.object(trust_store.ssl, "get_default_verify_paths", return_value=NO_SYSTEM_BUNDLE):
                self.assertIsNone(trust_store.default_cafile())


if __name__ == "__main__":
    unittest.main()
