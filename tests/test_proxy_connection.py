import asyncio
import unittest
from unittest.mock import patch

from secureshield_py.policy import Policy
from secureshield_py.policy_router import PolicyRouter
from secureshield_py.proxy_config import ProxyConfig
from secureshield_py.proxy_connection import ConnectionHandler


def make_policy():
    return Policy.from_api({
        "resourceHost": "10.16.185.1-254",
        "GatewayIP": "bacore.smartfren.com",
        "gatewayPort": "8443",
        "resourcePort": "22",
        "ipRange": "10.16.185.1-10.16.185.254",
    })


def make_config(**overrides):
    values = {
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
    }
    values.update(overrides)
    return ProxyConfig(**values)


class FakeTransport:
    def __init__(self):
        self.aborted = False
        self.aborted_event = asyncio.Event()

    def abort(self):
        self.aborted = True
        self.aborted_event.set()


class FakeWriter:
    def __init__(self, peer=("127.0.0.1", 5050)):
        self.peer = peer
        self.data = bytearray()
        self.closed = False
        self.transport = FakeTransport()

    def get_extra_info(self, name):
        return self.peer if name == "peername" else None

    def write(self, data):
        self.data.extend(data)

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


class RecordingTunnelFactory:
    def __init__(self, gateway_writer=None):
        self.gateway_writer = gateway_writer or FakeWriter(peer=("gateway", 8443))
        self.calls = []
        self.opened_reader = None

    async def open(self, policy, destination_host, destination_port):
        gateway_reader = object()
        self.calls.append((policy, destination_host, destination_port))
        self.opened_reader = gateway_reader
        return gateway_reader, self.gateway_writer


class FailingTunnelFactory:
    def __init__(self, exc):
        self.exc = exc
        self.calls = []

    async def open(self, policy, destination_host, destination_port):
        self.calls.append((policy, destination_host, destination_port))
        raise self.exc


class ConnectionHandlerTest(unittest.IsolatedAsyncioTestCase):
    async def test_raw_success_opens_tunnel_and_relays(self):
        policy = make_policy()
        config = make_config(mode="raw", target_host="10.16.185.130", target_port=2222)
        router = PolicyRouter([policy], config)
        tunnel_factory = RecordingTunnelFactory()
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()
        relay_calls = []

        async def fake_relay_bidirectional(client_reader, client_writer_arg, gateway_reader, gateway_writer):
            relay_calls.append((client_reader, client_writer_arg, gateway_reader, gateway_writer))

        with patch.object(handler, "_relay_bidirectional", fake_relay_bidirectional):
            await handler.handle_raw_client("client-reader", client_writer)

        self.assertEqual(tunnel_factory.calls, [(policy, "10.16.185.130", 2222)])
        self.assertEqual(relay_calls, [("client-reader", client_writer, tunnel_factory.opened_reader, tunnel_factory.gateway_writer)])
        self.assertTrue(client_writer.closed)
        self.assertTrue(tunnel_factory.gateway_writer.closed)

    async def test_socks5_success_writes_success_response_before_relay(self):
        policy = make_policy()
        config = make_config(mode="socks5")
        router = PolicyRouter([policy], config)
        tunnel_factory = RecordingTunnelFactory()
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()
        relay_called = asyncio.Event()

        async def fake_socks5_handshake(reader, writer):
            return "10.16.185.214", 22

        async def fake_relay_bidirectional(client_reader, client_writer_arg, gateway_reader, gateway_writer):
            relay_called.set()

        with patch("secureshield_py.proxy_connection.socks5_handshake", fake_socks5_handshake), \
             patch.object(handler, "_relay_bidirectional", fake_relay_bidirectional):
            await handler.handle_socks5_client("client-reader", client_writer)

        self.assertEqual(tunnel_factory.calls, [(policy, "10.16.185.214", 22)])
        self.assertEqual(bytes(client_writer.data), b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertTrue(relay_called.is_set())
        self.assertTrue(client_writer.closed)
        self.assertTrue(tunnel_factory.gateway_writer.closed)

    async def test_socks5_policy_miss_writes_failure_response(self):
        policy = make_policy()
        config = make_config(mode="socks5")
        router = PolicyRouter([policy], config)
        tunnel_factory = RecordingTunnelFactory()
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()

        async def fake_socks5_handshake(reader, writer):
            return "10.99.0.10", 22

        with patch("secureshield_py.proxy_connection.socks5_handshake", fake_socks5_handshake):
            await handler.handle_socks5_client("client-reader", client_writer)

        self.assertEqual(tunnel_factory.calls, [])
        self.assertEqual(bytes(client_writer.data), b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertTrue(client_writer.closed)

    async def test_socks5_policy_miss_logs_concise_info(self):
        policy = make_policy()
        config = make_config(mode="socks5")
        router = PolicyRouter([policy], config)
        tunnel_factory = RecordingTunnelFactory()
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()

        async def fake_socks5_handshake(reader, writer):
            return "10.99.0.10", 22

        with patch("secureshield_py.proxy_connection.socks5_handshake", fake_socks5_handshake), \
             self.assertLogs("secureshield", level="INFO") as logs:
            await handler.handle_socks5_client("client-reader", client_writer)

        output = "\n".join(logs.output)
        self.assertIn("INFO:secureshield:socks5 connection failed: target host not found in policies: 10.99.0.10", output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(bytes(client_writer.data), b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")

    async def test_raw_gateway_open_failure_logs_concise_info(self):
        policy = make_policy()
        config = make_config(mode="raw")
        router = PolicyRouter([policy], config)
        tunnel_factory = FailingTunnelFactory(OSError("gateway unavailable"))
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()

        with self.assertLogs("secureshield", level="INFO") as logs:
            await handler.handle_raw_client("client-reader", client_writer)

        output = "\n".join(logs.output)
        self.assertIn("INFO:secureshield:connection failed: gateway unavailable", output)
        self.assertNotIn("Traceback", output)
        self.assertTrue(client_writer.closed)

    async def test_raw_unexpected_failure_logs_traceback(self):
        policy = make_policy()
        config = make_config(mode="raw")
        router = PolicyRouter([policy], config)
        tunnel_factory = FailingTunnelFactory(ValueError("boom"))
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()

        with self.assertLogs("secureshield", level="ERROR") as logs:
            await handler.handle_raw_client("client-reader", client_writer)

        output = "\n".join(logs.output)
        self.assertIn("ERROR:secureshield:connection failed", output)
        self.assertIn("ValueError: boom", output)
        self.assertTrue(client_writer.closed)

    async def test_socks5_unexpected_failure_logs_traceback_and_failure_response(self):
        policy = make_policy()
        config = make_config(mode="socks5")
        router = PolicyRouter([policy], config)
        tunnel_factory = RecordingTunnelFactory()
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()

        async def fake_socks5_handshake(reader, writer):
            raise ValueError("bad socks request")

        with patch("secureshield_py.proxy_connection.socks5_handshake", fake_socks5_handshake), \
             self.assertLogs("secureshield", level="ERROR") as logs:
            await handler.handle_socks5_client("client-reader", client_writer)

        output = "\n".join(logs.output)
        self.assertIn("ERROR:secureshield:socks5 connection failed", output)
        self.assertIn("ValueError: bad socks request", output)
        self.assertEqual(bytes(client_writer.data), b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertTrue(client_writer.closed)

    async def test_cancelled_socks5_handler_aborts_writers_and_relay_tasks(self):
        policy = make_policy()
        config = make_config(mode="socks5")
        router = PolicyRouter([policy], config)
        gateway_writer = FakeWriter(peer=("gateway", 8443))
        tunnel_factory = RecordingTunnelFactory(gateway_writer=gateway_writer)
        handler = ConnectionHandler(config, router, tunnel_factory)
        client_writer = FakeWriter()
        relay_started = 0
        relay_cleaned = 0
        both_relays_started = asyncio.Event()

        async def fake_socks5_handshake(reader, writer):
            return "10.16.185.130", 22

        async def fake_relay(reader, writer, name):
            nonlocal relay_started, relay_cleaned
            relay_started += 1
            if relay_started == 2:
                both_relays_started.set()
            try:
                await asyncio.Event().wait()
            finally:
                relay_cleaned += 1

        with patch("secureshield_py.proxy_connection.socks5_handshake", fake_socks5_handshake), \
             patch("secureshield_py.proxy_connection.relay", fake_relay):
            task = asyncio.create_task(handler.handle_socks5_client("client-reader", client_writer))
            await asyncio.wait_for(both_relays_started.wait(), timeout=1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=1)

        self.assertTrue(client_writer.transport.aborted)
        self.assertTrue(gateway_writer.transport.aborted)
        self.assertEqual(relay_cleaned, 2)


if __name__ == "__main__":
    unittest.main()
