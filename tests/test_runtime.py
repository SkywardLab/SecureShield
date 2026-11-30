import asyncio
import os
import signal
import unittest
from argparse import Namespace
from unittest.mock import patch

from secureshield_py import runtime
from secureshield_py.env import getenv
from secureshield_py.policy import Policy


class RuntimeRunTest(unittest.IsolatedAsyncioTestCase):
    def test_getenv_treats_empty_and_blank_as_unset(self):
        with patch.dict(os.environ, {"EMPTY": "", "BLANK": "   ", "SET": "value"}, clear=True):
            self.assertIsNone(getenv("EMPTY"))
            self.assertIsNone(getenv("BLANK"))
            self.assertEqual(getenv("SET"), "value")
            self.assertEqual(getenv("MISSING", "default"), "default")
            self.assertEqual(getenv("EMPTY", "default"), "default")

    def test_apply_env_defaults_overrides_empty_string_env(self):
        config = {
            "device_address": "device-1",
            "device_id": "device-1",
            "version": "3.4.2",
            "os": "Mac",
            "os_type": 1,
            "ip_address": "10.0.0.1",
        }
        args = Namespace(username="alice")
        with patch.dict(os.environ, {"SECURE_ACCESS_DEVICE_ADDRESS": ""}, clear=True):
            runtime.apply_env_defaults(config, args)
            self.assertEqual(os.environ["SECURE_ACCESS_DEVICE_ADDRESS"], "device-1")
            self.assertEqual(os.environ["SECURE_ACCESS_USERNAME"], "alice")

    async def test_stop_signal_sets_event_then_repeated_signal_forces_exit(self):
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        callbacks = {}

        def add_signal_handler(sig, callback):
            callbacks[sig] = callback

        with patch.object(loop, "add_signal_handler", side_effect=add_signal_handler), \
             patch("secureshield_py.runtime.os._exit", side_effect=SystemExit) as force_exit:
            runtime.install_stop_signal_handlers(stop_event)

            callbacks[signal.SIGINT]()
            self.assertTrue(stop_event.is_set())

            with self.assertRaises(SystemExit):
                callbacks[signal.SIGINT]()

        force_exit.assert_called_once_with(128 + signal.SIGINT)

    async def test_run_writes_outputs_and_serves_proxy_with_current_args(self):
        policy = Policy.from_api({
            "resourceHost": "10.16.185.1-254",
            "GatewayIP": "bacore.smartfren.com",
            "gatewayPort": "8443",
            "resourcePort": "22",
            "ipRange": "10.16.185.1-10.16.185.254",
        })
        args = Namespace(
            policy_file=None,
            controller="https://controller.example.com:443",
            insecure=True,
            token=None,
            username=None,
            password=None,
            device_id=None,
            show_policies=False,
            verbose=0,
            cafile=None,
            certfile=None,
            keyfile=None,
            policies_out="/tmp/secureshield_policies.txt",
            proxifier_out="/tmp/secureshield_proxifier.ppx",
            listen_host="127.0.0.1",
            listen_port=5050,
            mode="socks5",
            target_index=None,
            target_host=None,
            destination_host=None,
            target_port=None,
        )
        created = {}

        class FakeProxy:
            def __init__(self, policies, **kwargs):
                created["policies"] = policies
                created["kwargs"] = kwargs

            async def serve(self, stop_event=None):
                created["stop_event"] = stop_event

            def choose_policy(self):
                return policy

            def destination_host(self, selected_policy):
                return selected_policy.target_host

            def destination_port(self, selected_policy):
                return selected_policy.resource_port

        with patch("secureshield_py.runtime.load_policies", return_value=[policy]) as load_policies, \
             patch("secureshield_py.runtime.write_readable_policies") as write_readable_policies, \
             patch("secureshield_py.runtime.write_proxifier_profile") as write_proxifier_profile, \
             patch("secureshield_py.runtime.install_stop_signal_handlers") as install_stop_signal_handlers, \
             patch("secureshield_py.runtime.LocalProxy", FakeProxy):
            await runtime.run(args)

        load_policies.assert_awaited_once_with(args)
        install_stop_signal_handlers.assert_called_once()
        write_readable_policies.assert_called_once_with("/tmp/secureshield_policies.txt", [policy])
        write_proxifier_profile.assert_called_once_with(
            "/tmp/secureshield_proxifier.ppx",
            [policy],
            proxy_host="127.0.0.1",
            proxy_port=5050,
        )
        self.assertEqual(created["policies"], [policy])
        self.assertEqual(created["kwargs"], {
            "listen_host": "127.0.0.1",
            "listen_port": 5050,
            "verify_tls": False,
            "cafile": None,
            "certfile": None,
            "keyfile": None,
            "mode": "socks5",
            "target_index": None,
            "target_host": None,
            "destination_host": None,
            "target_port": None,
        })
        self.assertIsNotNone(created["stop_event"])


if __name__ == "__main__":
    unittest.main()
