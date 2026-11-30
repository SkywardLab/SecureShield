import asyncio
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

from secureshield_py import runtime
from secureshield_py.gateway import GatewaySession
from secureshield_py.policy import Policy, write_readable_policies
from secureshield_py.proxifier import write_proxifier_profile
from secureshield_py.proxy import MAX_CONCURRENT_CLIENTS, LocalProxy
from secureshield_py.socks5 import socks5_handshake


def make_policy():
    return Policy.from_api({
        "resourceHost": "app.example.com",
        "resourceIP": "192.168.1.10",
        "actualResourceIp": "10.0.0.10",
        "GatewayIP": "gateway.example.com",
        "gatewayPort": "8443",
        "resourcePort": "443",
    })


class FakeWriter:
    def __init__(self, peer=("127.0.0.1", 50123)):
        self.peer = peer
        self.data = bytearray()
        self.closed = False

    def get_extra_info(self, name):
        return self.peer if name == "peername" else None

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None

    def close(self):
        self.closed = True


class GatewayDeadlineTest(unittest.IsolatedAsyncioTestCase):
    async def test_connect_that_never_completes_raises_instead_of_hanging(self):
        async def never_connects(*args, **kwargs):
            await asyncio.sleep(30)

        session = GatewaySession(make_policy(), verify_tls=False, connect_timeout=0.01)
        with patch("secureshield_py.gateway.asyncio.open_connection", never_connects):
            with self.assertRaises(RuntimeError) as raised:
                await session.open()

        self.assertIn("timed out", str(raised.exception))
        self.assertIn("gateway.example.com:8443", str(raised.exception))

    async def test_gateway_that_never_acks_is_closed_and_reported(self):
        writer = FakeWriter()

        async def connects_without_ack(*args, **kwargs):
            return asyncio.StreamReader(), writer

        session = GatewaySession(make_policy(), verify_tls=False, ack_timeout=0.01)
        with patch("secureshield_py.gateway.asyncio.open_connection", connects_without_ack):
            with self.assertRaises(RuntimeError) as raised:
                await session.open()

        self.assertIn("metadata ack", str(raised.exception))
        self.assertTrue(writer.closed)

    async def test_gateway_that_closes_before_ack_is_reported(self):
        writer = FakeWriter()

        async def connects_then_eof(*args, **kwargs):
            reader = asyncio.StreamReader()
            reader.feed_eof()
            return reader, writer

        session = GatewaySession(make_policy(), verify_tls=False)
        with patch("secureshield_py.gateway.asyncio.open_connection", connects_then_eof):
            with self.assertRaises(RuntimeError) as raised:
                await session.open()

        self.assertIn("closed the connection", str(raised.exception))
        self.assertTrue(writer.closed)


class ListenerCapacityTest(unittest.IsolatedAsyncioTestCase):
    async def test_connection_over_the_cap_is_closed_without_starting_a_handler(self):
        proxy = LocalProxy(
            [make_policy()],
            listen_host="127.0.0.1",
            listen_port=0,
            verify_tls=False,
            cafile=None,
            certfile=None,
            keyfile=None,
            mode="socks5",
        )
        in_flight = [asyncio.create_task(asyncio.sleep(30)) for _ in range(MAX_CONCURRENT_CLIENTS)]
        proxy._client_tasks.update(in_flight)
        writer = FakeWriter()

        try:
            proxy._on_client_connected(asyncio.StreamReader(), writer)
            self.assertTrue(writer.closed)
            self.assertEqual(len(proxy._client_tasks), MAX_CONCURRENT_CLIENTS)
        finally:
            for task in in_flight:
                task.cancel()
            await asyncio.gather(*in_flight, return_exceptions=True)


class Socks5GreetingGuardTest(unittest.IsolatedAsyncioTestCase):
    async def handshake(self, payload):
        reader = asyncio.StreamReader()
        reader.feed_data(payload)
        reader.feed_eof()
        return await socks5_handshake(reader, FakeWriter())

    async def test_client_without_methods_is_rejected(self):
        with self.assertRaises(RuntimeError) as raised:
            await self.handshake(b"\x05\x00")

        self.assertIn("no authentication methods", str(raised.exception))

    async def test_empty_domain_name_is_rejected(self):
        with self.assertRaises(RuntimeError) as raised:
            await self.handshake(b"\x05\x01\x00" + b"\x05\x01\x00\x03" + b"\x00" + (443).to_bytes(2, "big"))

        self.assertIn("empty domain name", str(raised.exception))


class OutputPermissionTest(unittest.TestCase):
    def test_policy_and_proxifier_outputs_are_owner_only(self):
        policy = make_policy()
        with tempfile.TemporaryDirectory() as tmp:
            policies_path = os.path.join(tmp, "policies.txt")
            profile_path = os.path.join(tmp, "profile.ppx")

            write_readable_policies(policies_path, [policy])
            write_proxifier_profile(profile_path, [policy])

            self.assertEqual(stat.S_IMODE(os.stat(policies_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(profile_path).st_mode), 0o600)

    def test_existing_world_readable_output_is_tightened(self):
        policy = make_policy()
        with tempfile.TemporaryDirectory() as tmp:
            policies_path = os.path.join(tmp, "policies.txt")
            with open(policies_path, "w", encoding="utf-8") as handle:
                handle.write("stale\n")
            os.chmod(policies_path, 0o644)

            write_readable_policies(policies_path, [policy])

            self.assertEqual(stat.S_IMODE(os.stat(policies_path).st_mode), 0o600)


class LoopbackDetectionTest(unittest.TestCase):
    def test_loopback_forms_are_recognized(self):
        for host in ("127.0.0.1", "127.0.0.5", "::1", "[::1]", "localhost", "LOCALHOST"):
            with self.subTest(host=host):
                self.assertTrue(runtime.is_loopback_host(host))

    def test_published_addresses_are_not_loopback(self):
        for host in ("0.0.0.0", "::", "10.16.185.214", ""):
            with self.subTest(host=host):
                self.assertFalse(runtime.is_loopback_host(host))


if __name__ == "__main__":
    unittest.main()
