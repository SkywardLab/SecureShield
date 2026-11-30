import unittest

from secureshield_py.proxy_config import ProxyConfig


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


class ProxyConfigValidationTest(unittest.TestCase):
    def test_accepts_valid_raw_and_socks5_configs(self):
        raw = make_config(mode="raw", listen_port=0)
        socks5 = make_config(mode="socks5", target_port=65535, target_index=1)

        self.assertEqual(raw.mode, "raw")
        self.assertEqual(raw.listen_port, 0)
        self.assertEqual(socks5.mode, "socks5")
        self.assertEqual(socks5.target_port, 65535)
        self.assertEqual(socks5.target_index, 1)

    def test_rejects_invalid_mode(self):
        with self.assertRaises(ValueError) as raised:
            make_config(mode="http")

        self.assertEqual(str(raised.exception), "mode must be raw or socks5: http")

    def test_rejects_blank_listen_host(self):
        with self.assertRaises(ValueError) as raised:
            make_config(listen_host="  ")

        self.assertEqual(str(raised.exception), "listen_host is required")

    def test_rejects_listen_port_outside_allowed_range(self):
        for value in (-1, 65536):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    make_config(listen_port=value)

                self.assertEqual(str(raised.exception), f"listen_port must be in 0..65535: {value}")

    def test_rejects_target_port_outside_allowed_range(self):
        for value in (0, 65536):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    make_config(target_port=value)

                self.assertEqual(str(raised.exception), f"target_port must be in 1..65535: {value}")

    def test_rejects_target_index_below_one(self):
        with self.assertRaises(ValueError) as raised:
            make_config(target_index=0)

        self.assertEqual(str(raised.exception), "target_index must be >= 1: 0")


if __name__ == "__main__":
    unittest.main()
