import unittest

from secureshield_py.policy import Policy
from secureshield_py.policy_router import PolicyRouter, format_policy_miss, looks_like_gateway_self_loop
from secureshield_py.proxy_config import ProxyConfig


def make_policy(**overrides):
    raw = {
        "resourceHost": "10.16.185.1-254",
        "resourceIP": "10.16.185.1",
        "actualResourceIp": "10.16.185.130",
        "GatewayIP": "bacore.smartfren.com",
        "gatewayPort": "8443",
        "resourcePort": "22",
        "ipRange": "10.16.185.1-10.16.185.254",
    }
    raw.update(overrides)
    return Policy.from_api(raw)


def make_config(**overrides):
    values = {
        "listen_host": "127.0.0.1",
        "listen_port": 5050,
        "verify_tls": False,
        "cafile": None,
        "certfile": None,
        "keyfile": None,
        "mode": "raw",
        "target_index": None,
        "target_host": None,
        "destination_host": None,
        "target_port": None,
    }
    values.update(overrides)
    return ProxyConfig(**values)


class ProxyConfigTest(unittest.TestCase):
    def test_defaults_match_existing_proxy_behavior(self):
        config = make_config()

        self.assertEqual(config.listen_host, "127.0.0.1")
        self.assertEqual(config.listen_port, 5050)
        self.assertFalse(config.verify_tls)
        self.assertEqual(config.mode, "raw")
        self.assertIsNone(config.target_index)
        self.assertIsNone(config.target_host)
        self.assertIsNone(config.destination_host)
        self.assertIsNone(config.target_port)


class PolicyRouterTest(unittest.TestCase):
    def test_choose_default_uses_first_policy(self):
        first = make_policy(resourceHost="first.example.com", actualResourceIp="10.16.185.10")
        second = make_policy(resourceHost="second.example.com", actualResourceIp="10.16.185.20")
        router = PolicyRouter([first, second], make_config())

        self.assertIs(router.choose_default(), first)

    def test_choose_default_uses_target_index(self):
        first = make_policy(resourceHost="first.example.com", actualResourceIp="10.16.185.10")
        second = make_policy(resourceHost="second.example.com", actualResourceIp="10.16.185.20")
        router = PolicyRouter([first, second], make_config(target_index=2))

        self.assertIs(router.choose_default(), second)

    def test_target_index_out_of_range_reports_index(self):
        router = PolicyRouter([make_policy()], make_config(target_index=5))

        with self.assertRaises(RuntimeError) as raised:
            router.choose_default()

        self.assertEqual(str(raised.exception), "target index out of range: 5")

    def test_empty_policy_list_reports_empty(self):
        router = PolicyRouter([], make_config())

        with self.assertRaises(RuntimeError) as raised:
            router.choose_default()

        self.assertEqual(str(raised.exception), "policy list is empty")

    def test_choose_for_host_matches_range(self):
        policy = make_policy()
        router = PolicyRouter([policy], make_config())

        self.assertIs(router.choose_for_host("10.16.185.214"), policy)

    def test_choose_for_host_ignores_pinned_target_index(self):
        first = make_policy(resourceHost="first.example.com", actualResourceIp="10.16.185.10", ipRange="10.16.185.1-10.16.185.15")
        second = make_policy(resourceHost="second.example.com", actualResourceIp="10.16.185.20", ipRange="10.16.185.16-10.16.185.254")
        router = PolicyRouter([first, second], make_config(target_index=2))

        with self.assertRaises(RuntimeError) as raised:
            router.choose_for_host("192.0.2.50")

        self.assertEqual(str(raised.exception), "target host not found in policies: 192.0.2.50")

    def test_choose_for_host_still_routes_to_the_policy_that_contains_the_host(self):
        first = make_policy(resourceHost="first.example.com", actualResourceIp="10.16.185.10", ipRange="10.16.185.1-10.16.185.15")
        second = make_policy(resourceHost="second.example.com", actualResourceIp="10.16.185.20", ipRange="10.16.185.16-10.16.185.254")
        router = PolicyRouter([first, second], make_config(target_index=2))

        self.assertIs(router.choose_for_host("10.16.185.10"), first)
        self.assertIs(router.choose_for_host("10.16.185.20"), second)

    def test_policy_miss_on_gateway_port_reports_self_loop(self):
        policy = make_policy()
        router = PolicyRouter([policy], make_config())

        with self.assertRaises(RuntimeError) as raised:
            router.choose_for_request("202.70.52.28", 8443)

        message = str(raised.exception)
        self.assertIn("possible Proxifier gateway self-loop", message)
        self.assertIn("bacore.smartfren.com:8443", message)

    def test_policy_miss_on_other_port_reports_plain_message(self):
        policy = make_policy()
        router = PolicyRouter([policy], make_config())

        with self.assertRaises(RuntimeError) as raised:
            router.choose_for_request("202.70.52.28", 22)

        self.assertEqual(str(raised.exception), "target host not found in policies: 202.70.52.28")

    def test_destination_host_uses_override_first(self):
        policy = make_policy()
        router = PolicyRouter([policy], make_config(destination_host="db.internal.example.com"))

        self.assertEqual(router.destination_host(policy), "db.internal.example.com")

    def test_destination_host_uses_target_host_when_policy_contains_target(self):
        policy = make_policy()
        router = PolicyRouter([policy], make_config(target_host="10.16.185.214"))

        self.assertEqual(router.destination_host(policy), "10.16.185.214")

    def test_destination_host_falls_back_to_policy_target_host(self):
        policy = make_policy()
        router = PolicyRouter([policy], make_config())

        self.assertEqual(router.destination_host(policy), "10.16.185.130")

    def test_destination_port_uses_override_requested_port_then_policy_port(self):
        policy = make_policy(resourcePort="443")

        override_router = PolicyRouter([policy], make_config(target_port=3389))
        self.assertEqual(override_router.destination_port(policy, requested_port=22), 3389)

        socks_router = PolicyRouter([policy], make_config())
        self.assertEqual(socks_router.destination_port(policy, requested_port=22), 22)

        raw_router = PolicyRouter([policy], make_config())
        self.assertEqual(raw_router.destination_port(policy), 443)


class PolicyMissHelpersTest(unittest.TestCase):
    def test_helper_functions_remain_available(self):
        policy = make_policy()

        self.assertTrue(looks_like_gateway_self_loop("202.70.52.28", 8443, [policy]))
        self.assertEqual(
            format_policy_miss("202.70.52.28", 22, [policy]),
            "target host not found in policies: 202.70.52.28",
        )


if __name__ == "__main__":
    unittest.main()
