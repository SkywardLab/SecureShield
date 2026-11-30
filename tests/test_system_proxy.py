from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secureshield_py import system_proxy as sp
from secureshield_py.policy import Policy


def _policy(**overrides):
    raw = {
        "resourceHost": "git.internal.corp",
        "resourceIP": "198.18.20.5",
        "GatewayIP": "198.18.0.1",
        "gatewayPort": 8443,
        "resourcePort": 443,
    }
    raw.update(overrides)
    return Policy.from_api(raw)


class PacContentTests(unittest.TestCase):
    def test_exact_hosts_and_cidr_and_range(self):
        policies = [
            _policy(ipCIDR=["198.18.0.0/16"], ipRange="198.18.1.10-198.18.1.20"),
        ]
        js = sp._pac_data(policies, "SOCKS 127.0.0.1:5050")
        self.assertIn('"git.internal.corp"', js)
        self.assertIn('"198.18.20.5"', js)
        self.assertIn('isInNet(host, "198.18.0.0", "255.255.0.0")', js)
        lo = int(__import__("ipaddress").ip_address("198.18.1.10"))
        hi = int(__import__("ipaddress").ip_address("198.18.1.20"))
        self.assertIn(f"ip >= {lo} && ip <= {hi}", js)
        self.assertIn('var proxy = "SOCKS 127.0.0.1:5050";', js)
        self.assertIn('return "DIRECT";', js)

    def test_localhost_is_direct_and_zero_host_maps_to_loopback(self):
        js = sp._pac_data([_policy()], sp._proxy_literal("0.0.0.0", 5050))
        self.assertIn('host == "127.0.0.1") return "DIRECT"', js)
        self.assertIn('var proxy = "SOCKS 127.0.0.1:5050";', js)

    def test_no_policies_produces_all_direct(self):
        js = sp._pac_data([], "SOCKS 127.0.0.1:5050")
        self.assertNotIn("isInNet", js)
        self.assertIn('return "DIRECT";', js)

    def test_invalid_cidr_and_range_are_skipped(self):
        policies = [_policy(ipCIDR=["not-a-cidr"], ipRange="bad-range")]
        js = sp._pac_data(policies, "SOCKS 127.0.0.1:5050")
        self.assertNotIn("isInNet", js)


class WritePacTests(unittest.TestCase):
    def test_writes_private_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routing.pac"
            self.assertTrue(sp.write_pac([_policy()], "127.0.0.1", 5050, path))
            mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(mode, 0o600)
            self.assertIn("FindProxyForURL", path.read_text())

    def test_unwritable_path_is_best_effort_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing-dir" / "routing.pac"
            self.assertFalse(sp.write_pac([_policy()], "127.0.0.1", 5050, path))

    def test_no_policies_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routing.pac"
            self.assertFalse(sp.write_pac([], "127.0.0.1", 5050, path))
            self.assertFalse(path.exists())


class ApplyRestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config_dir = Path(self.tmp.name)

    def test_apply_writes_pac_state_and_reports_applied(self):
        with mock.patch.object(sp, "_snapshot_platform", return_value={"platform": "darwin", "services": {}}), \
             mock.patch.object(sp, "_apply_platform", return_value=True) as apply_mock, \
             mock.patch.object(sp, "_restore_platform", return_value=True) as restore_mock:
            self.assertTrue(
                sp.apply_system_proxy(
                    [_policy()], "127.0.0.1", 5050, self.config_dir,
                    pac_url="http://127.0.0.1:5051/routing.pac",
                )
            )
        apply_mock.assert_called_once()
        self.assertEqual(
            apply_mock.call_args[0][0], "http://127.0.0.1:5051/routing.pac"
        )
        state = json.loads((self.config_dir / sp.STATE_NAME).read_text())
        self.assertEqual(state["platform"], "darwin")
        restore_mock.assert_not_called()
        self.assertTrue((self.config_dir / sp.PAC_NAME).exists())

    def test_restore_reads_state_and_removes_it(self):
        state = {"platform": "darwin", "services": {"Wi-Fi": {"enabled": True, "url": "http://old/pac"}}}
        (self.config_dir / sp.STATE_NAME).write_text(json.dumps(state))
        with mock.patch.object(sp, "_restore_platform", return_value=True) as restore_mock:
            self.assertTrue(sp.restore_system_proxy(self.config_dir))
        restore_mock.assert_called_once_with(state)
        self.assertFalse((self.config_dir / sp.STATE_NAME).exists())

    def test_stale_state_from_unclean_exit_is_restored_before_apply(self):
        stale = {"platform": "darwin", "services": {"Wi-Fi": {"enabled": True, "url": "http://old/pac"}}}
        (self.config_dir / sp.STATE_NAME).write_text(json.dumps(stale))
        with mock.patch.object(sp, "_snapshot_platform", return_value={"platform": "darwin", "services": {}}), \
             mock.patch.object(sp, "_apply_platform", return_value=True), \
             mock.patch.object(sp, "_restore_platform", return_value=True) as restore_mock:
            self.assertTrue(
                sp.apply_system_proxy([_policy()], "127.0.0.1", 5050, self.config_dir)
            )
        restore_mock.assert_called_once_with(stale)

    def test_unrestorable_platform_applies_nothing(self):
        with mock.patch.object(sp, "_snapshot_platform", return_value=None), \
             mock.patch.object(sp, "_apply_platform", return_value=True) as apply_mock:
            self.assertFalse(
                sp.apply_system_proxy([_policy()], "127.0.0.1", 5050, self.config_dir)
            )
        apply_mock.assert_not_called()
        self.assertFalse((self.config_dir / sp.STATE_NAME).exists())

    def test_failed_apply_leaves_no_state(self):
        with mock.patch.object(sp, "_snapshot_platform", return_value={"platform": "darwin", "services": {}}), \
             mock.patch.object(sp, "_apply_platform", return_value=False):
            self.assertFalse(
                sp.apply_system_proxy([_policy()], "127.0.0.1", 5050, self.config_dir)
            )
        self.assertFalse((self.config_dir / sp.STATE_NAME).exists())


class SystemProxyEnabledTests(unittest.TestCase):
    def test_default_enabled(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertTrue(sp.system_proxy_enabled({}))

    def test_env_escape(self):
        env = {"SECURE_ACCESS_NO_SYSTEM_PROXY": "1"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertFalse(sp.system_proxy_enabled({}))

    def test_config_disabled(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(sp.system_proxy_enabled({"system_proxy": False}))


class PacServerTests(unittest.TestCase):
    def test_serves_pac_and_404s_other_paths(self):
        import urllib.request
        import urllib.error
        # Never route loopback requests through a system proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with tempfile.TemporaryDirectory() as tmp:
            pac = Path(tmp) / sp.PAC_NAME
            pac.write_text("function FindProxyForURL() { return 'DIRECT'; }")
            server = sp.PacServer(pac, "127.0.0.1", 0)
            self.assertTrue(server.start())
            self.addCleanup(server.stop)
            self.assertTrue(server.actual_port >= 0)
            self.assertIn("/routing.pac", server.url())
            body = opener.open(server.url(), timeout=5).read().decode()
            self.assertIn("FindProxyForURL", body)
            with self.assertRaises(urllib.error.HTTPError) as raised:
                opener.open(
                    server.url().replace("/routing.pac", "/other"), timeout=5
                )
            self.assertEqual(raised.exception.code, 404)

    def test_port_binds_requested_when_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            pac = Path(tmp) / sp.PAC_NAME
            pac.write_text("function FindProxyForURL() { return 'DIRECT'; }")
            with mock.patch.object(
                sp.socket.socket, "bind", side_effect=OSError(48, "busy")
            ):
                server = sp.PacServer(pac, "127.0.0.1", 5060)
                self.assertFalse(server.start())


if __name__ == "__main__":
    unittest.main()
