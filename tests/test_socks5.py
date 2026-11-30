import asyncio
import unittest

from secureshield_py.socks5 import socks5_handshake


class FakeWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None


class Socks5Test(unittest.TestCase):
    def run_handshake(self, payload):
        async def scenario():
            reader = asyncio.StreamReader()
            reader.feed_data(payload)
            reader.feed_eof()
            writer = FakeWriter()
            result = await socks5_handshake(reader, writer)
            return result, bytes(writer.data)

        return asyncio.run(scenario())

    def test_ipv4_request(self):
        payload = b"\x05\x01\x00" + b"\x05\x01\x00\x01" + bytes([10, 16, 185, 214]) + (22).to_bytes(2, "big")
        result, written = self.run_handshake(payload)

        self.assertEqual(result, ("10.16.185.214", 22))
        self.assertEqual(written, b"\x05\x00")

    def test_domain_request(self):
        host = b"app.example.com"
        payload = b"\x05\x01\x00" + b"\x05\x01\x00\x03" + bytes([len(host)]) + host + (443).to_bytes(2, "big")
        result, _ = self.run_handshake(payload)

        self.assertEqual(result, ("app.example.com", 443))

    def test_ipv6_request(self):
        payload = b"\x05\x01\x00" + b"\x05\x01\x00\x04" + bytes.fromhex("20010db8000000000000000000000001") + (8080).to_bytes(2, "big")
        result, _ = self.run_handshake(payload)

        self.assertEqual(result, ("2001:db8::1", 8080))


if __name__ == "__main__":
    unittest.main()
