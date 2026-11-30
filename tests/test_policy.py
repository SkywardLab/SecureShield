import unittest

from secureshield_py.policy import Policy


class PolicyTest(unittest.TestCase):
    def test_exact_and_actual_hosts_match(self):
        policy = Policy.from_api({
            "resourceHost": "app.example.com",
            "resourceIP": "192.168.1.10",
            "actualResourceIp": "10.0.0.10",
            "GatewayIP": "gateway.example.com",
            "gatewayPort": "8443",
            "resourcePort": "443",
        })

        self.assertTrue(policy.contains_host("app.example.com"))
        self.assertTrue(policy.contains_host("192.168.1.10"))
        self.assertTrue(policy.contains_host("10.0.0.10"))
        self.assertEqual(policy.target_host, "10.0.0.10")

    def test_cidr_match(self):
        policy = Policy.from_api({
            "resourceHost": "subnet",
            "GatewayIP": "gateway.example.com",
            "ipCIDR": ["10.16.185.0/24"],
        })

        self.assertTrue(policy.contains_host("10.16.185.214"))
        self.assertFalse(policy.contains_host("10.16.186.1"))

    def test_ip_range_match(self):
        policy = Policy.from_api({
            "resourceHost": "range",
            "GatewayIP": "gateway.example.com",
            "ipRange": "10.0.0.10-10.0.0.20",
        })

        self.assertTrue(policy.contains_host("10.0.0.15"))
        self.assertFalse(policy.contains_host("10.0.0.30"))


if __name__ == "__main__":
    unittest.main()
