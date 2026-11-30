import unittest
from unittest.mock import patch

from secureshield_py.policy import Policy
from secureshield_py.proxy_config import ProxyConfig
from secureshield_py.tunnel_factory import TunnelFactory


class TunnelFactoryTest(unittest.IsolatedAsyncioTestCase):
    async def test_open_creates_gateway_session_with_config_and_destination(self):
        policy = Policy.from_api({
            "resourceHost": "app.example.com",
            "resourceIP": "198.18.1.10",
            "actualResourceIp": "198.18.0.10",
            "GatewayIP": "gateway.example.com",
            "gatewayPort": "8443",
            "resourcePort": "443",
        })
        config = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=5050,
            verify_tls=True,
            cafile="/tmp/ca.pem",
            certfile="/tmp/cert.pem",
            keyfile="/tmp/key.pem",
            mode="socks5",
        )
        created = {}

        class FakeGatewaySession:
            def __init__(self, *args, **kwargs):
                created["args"] = args
                created["kwargs"] = kwargs

            async def open(self):
                return "reader", "writer"

        with patch("secureshield_py.tunnel_factory.GatewaySession", FakeGatewaySession):
            reader, writer = await TunnelFactory(config).open(policy, "198.18.0.20", 8443)

        self.assertEqual((reader, writer), ("reader", "writer"))
        self.assertEqual(created["args"], (policy,))
        self.assertEqual(created["kwargs"], {
            "verify_tls": True,
            "cafile": "/tmp/ca.pem",
            "certfile": "/tmp/cert.pem",
            "keyfile": "/tmp/key.pem",
            "destination_host": "198.18.0.20",
            "destination_port": 8443,
        })


if __name__ == "__main__":
    unittest.main()
