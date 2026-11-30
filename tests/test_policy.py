import unittest

from secureshield_py.policy import Policy


class PolicyTest(unittest.TestCase):
    def test_exact_and_actual_hosts_match(self):
        policy = Policy.from_api({
            "resourceHost": "app.example.com",
            "resourceIP": "198.18.1.10",
            "actualResourceIp": "198.18.0.10",
            "GatewayIP": "gateway.example.com",
            "gatewayPort": "8443",
            "resourcePort": "443",
        })

        self.assertTrue(policy.contains_host("app.example.com"))
        self.assertTrue(policy.contains_host("198.18.1.10"))
        self.assertTrue(policy.contains_host("198.18.0.10"))
        self.assertEqual(policy.target_host, "198.18.0.10")

    def test_cidr_match(self):
        policy = Policy.from_api({
            "resourceHost": "subnet",
            "GatewayIP": "gateway.example.com",
            "ipCIDR": ["192.0.2.0/24"],
        })

        self.assertTrue(policy.contains_host("192.0.2.214"))
        self.assertFalse(policy.contains_host("198.19.0.1"))

    def test_ip_range_match(self):
        policy = Policy.from_api({
            "resourceHost": "range",
            "GatewayIP": "gateway.example.com",
            "ipRange": "198.18.0.10-198.18.0.20",
        })

        self.assertTrue(policy.contains_host("198.18.0.15"))
        self.assertFalse(policy.contains_host("198.18.0.30"))


if __name__ == "__main__":
    unittest.main()
