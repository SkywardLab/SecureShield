import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from secureshield_py.policy import Policy
from secureshield_py.proxifier import policy_targets, sort_targets, write_proxifier_profile


class ProxifierTest(unittest.TestCase):
    def test_filters_targets_supported_by_proxifier(self):
        policy = Policy.from_api({
            "resourceHost": "bssv9-uat.smartfren.com",
            "resourceIP": "10.16.180.1-45",
            "actualResourceIp": "10.16.180.46",
            "GatewayIP": "bacore.smartfren.com",
            "ipRange": "10.16.180.1-10.16.180.45",
            "ipCIDR": ["10.16.180.0/25"],
        })

        self.assertEqual(policy_targets(policy), [
            "bssv9-uat.smartfren.com",
            "10.16.180.46",
            "10.16.180.1-10.16.180.45",
        ])

    def test_sorts_domains_then_ips_then_ranges(self):
        targets = sort_targets([
            "10.16.180.1-10.16.180.45",
            "10.0.151.3",
            "crm.smartfren.com",
            "10.0.148.10",
            "bssv9-uat.smartfren.com",
        ])

        self.assertEqual(targets, [
            "bssv9-uat.smartfren.com",
            "crm.smartfren.com",
            "10.0.148.10",
            "10.0.151.3",
            "10.16.180.1-10.16.180.45",
        ])

    def test_writes_profile(self):
        policies = [Policy.from_api({
            "resourceHost": "crm.smartfren.com",
            "resourceIP": "192.168.254.222",
            "actualResourceIp": "10.16.185.121",
            "GatewayIP": "bacore.smartfren.com",
            "gatewayPort": 8443,
        })]
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "secureshield_proxifier.ppx"
            write_proxifier_profile(output, policies, proxy_host="127.0.0.1", proxy_port=5050)
            root = ET.parse(output).getroot()

        self.assertEqual(root.tag, "ProxifierProfile")
        rules = root.find("RuleList")
        policy_rule = [rule for rule in rules if rule.findtext("Name") == "SecureShield Policies"][0]
        self.assertIn("crm.smartfren.com", policy_rule.findtext("Targets"))
        self.assertEqual(
            policy_rule.findtext("Applications"),
            "com.vandyke.SecureCRT;com.luckymarmot.Paw;com.apple.Safari;com.dbeaver.product.ultimate;com.apple.python3;org.python.python;Taurus;com.install4j.8590-9381-8680-5625.23",
        )
        self.assertEqual(policy_rule.find("Action").attrib["type"], "Proxy")

        gateway_rule = [rule for rule in rules if rule.findtext("Name") == "SecureShield Gateway Direct"][0]
        self.assertEqual(gateway_rule.findtext("Applications"), "secureshield")


if __name__ == "__main__":
    unittest.main()
