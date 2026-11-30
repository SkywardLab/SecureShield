import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from secureshield_py.policy import Policy
from secureshield_py.proxifier import policy_targets, sort_targets, write_proxifier_profile


class ProxifierTest(unittest.TestCase):
    def test_filters_targets_supported_by_proxifier(self):
        policy = Policy.from_api({
            "resourceHost": "bssv9-uat.example.com",
            "resourceIP": "198.51.100.1-45",
            "actualResourceIp": "198.51.100.46",
            "GatewayIP": "gateway.example.net",
            "ipRange": "198.51.100.1-198.51.100.45",
            "ipCIDR": ["198.51.100.0/25"],
        })

        self.assertEqual(policy_targets(policy), [
            "bssv9-uat.example.com",
            "198.51.100.46",
            "198.51.100.1-198.51.100.45",
        ])

    def test_sorts_domains_then_ips_then_ranges(self):
        targets = sort_targets([
            "198.51.100.1-198.51.100.45",
            "198.18.151.3",
            "crm.example.com",
            "198.18.148.10",
            "bssv9-uat.example.com",
        ])

        self.assertEqual(targets, [
            "bssv9-uat.example.com",
            "crm.example.com",
            "198.18.148.10",
            "198.18.151.3",
            "198.51.100.1-198.51.100.45",
        ])

    def test_writes_profile(self):
        policies = [Policy.from_api({
            "resourceHost": "crm.example.com",
            "resourceIP": "198.19.254.222",
            "actualResourceIp": "192.0.2.121",
            "GatewayIP": "gateway.example.net",
            "gatewayPort": 8443,
        })]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "secureshield_proxifier.ppx"
            write_proxifier_profile(output, policies, proxy_host="127.0.0.1", proxy_port=5050)
            root = ET.parse(output).getroot()

        self.assertEqual(root.tag, "ProxifierProfile")
        rules = root.find("RuleList")
        policy_rule = [rule for rule in rules if rule.findtext("Name") == "SecureShield Policies"][0]
        self.assertIn("crm.example.com", policy_rule.findtext("Targets"))
        self.assertEqual(
            policy_rule.findtext("Applications"),
            "com.vandyke.SecureCRT;com.luckymarmot.Paw;com.apple.Safari;com.dbeaver.product.ultimate;com.apple.python3;org.python.python;Taurus;com.install4j.8590-9381-8680-5625.23",
        )
        self.assertEqual(policy_rule.find("Action").attrib["type"], "Proxy")

        gateway_rule = [rule for rule in rules if rule.findtext("Name") == "SecureShield Gateway Direct"][0]
        self.assertEqual(gateway_rule.findtext("Applications"), "secureshield")


if __name__ == "__main__":
    unittest.main()
