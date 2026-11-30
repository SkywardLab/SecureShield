import asyncio
import gc
import unittest
from unittest.mock import patch

from secureshield_py.policy import Policy
from secureshield_py.proxy import LocalProxy, format_policy_miss, looks_like_gateway_self_loop


async def wait_until(predicate, timeout=1.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        value = predicate()
        if value:
            return value
        await asyncio.sleep(0.01)
    raise AssertionError("condition was not reached before timeout")


class ProxyPolicyMissTest(unittest.TestCase):
    def make_proxy(self):
        policy = Policy.from_api({
            "resourceHost": "192.0.2.1-254",
            "GatewayIP": "gateway.example.net",
            "gatewayPort": "8443",
            "resourcePort": "8443",
            "ipRange": "192.0.2.1-192.0.2.254",
        })
        return LocalProxy(
            [policy],
            listen_host="127.0.0.1",
            listen_port=0,
            verify_tls=False,
            cafile=None,
            certfile=None,
            keyfile=None,
            mode="socks5",
        )

    def test_gateway_ip_on_gateway_port_reports_proxifier_self_loop(self):
        proxy = self.make_proxy()

        with self.assertRaises(RuntimeError) as raised:
            proxy.choose_policy_for_request("gateway.example.net", 8443)

        message = str(raised.exception)
        self.assertIn("possible Proxifier gateway self-loop", message)
        self.assertIn("gateway.example.net:8443", message)

    def test_policy_miss_on_other_port_keeps_normal_policy_error(self):
        proxy = self.make_proxy()

        message = format_policy_miss("gateway.example.net", 22, proxy.policies)

        self.assertEqual(message, "target host not found in policies: gateway.example.net")
        self.assertFalse(looks_like_gateway_self_loop("gateway.example.net", 22, proxy.policies))


class LocalProxyRoutingDelegationTest(unittest.TestCase):
    def test_constructor_builds_proxy_config_from_existing_arguments(self):
        policy = Policy.from_api({
            "resourceHost": "app.example.com",
            "resourceIP": "198.18.1.10",
            "actualResourceIp": "198.18.0.10",
            "GatewayIP": "gateway.example.com",
            "gatewayPort": "8443",
            "resourcePort": "443",
        })

        proxy = LocalProxy(
            [policy],
            listen_host="127.0.0.1",
            listen_port=5050,
            verify_tls=True,
            cafile="/tmp/ca.pem",
            certfile="/tmp/cert.pem",
            keyfile="/tmp/key.pem",
            mode="socks5",
            target_index=1,
            target_host="198.18.0.10",
            destination_host="db.internal.example.com",
            target_port=3389,
        )

        self.assertEqual(proxy.config.listen_host, "127.0.0.1")
        self.assertEqual(proxy.config.listen_port, 5050)
        self.assertTrue(proxy.config.verify_tls)
        self.assertEqual(proxy.config.cafile, "/tmp/ca.pem")
        self.assertEqual(proxy.config.certfile, "/tmp/cert.pem")
        self.assertEqual(proxy.config.keyfile, "/tmp/key.pem")
        self.assertEqual(proxy.config.mode, "socks5")
        self.assertEqual(proxy.config.target_index, 1)
        self.assertEqual(proxy.config.target_host, "198.18.0.10")
        self.assertEqual(proxy.config.destination_host, "db.internal.example.com")
        self.assertEqual(proxy.config.target_port, 3389)
        self.assertIs(proxy.router.choose_default(), policy)

    def test_compatibility_routing_methods_delegate_to_policy_router(self):
        policy = Policy.from_api({
            "resourceHost": "192.0.2.1-254",
            "GatewayIP": "gateway.example.net",
            "gatewayPort": "8443",
            "resourcePort": "22",
            "ipRange": "192.0.2.1-192.0.2.254",
        })
        proxy = LocalProxy(
            [policy],
            listen_host="127.0.0.1",
            listen_port=0,
            verify_tls=False,
            cafile=None,
            certfile=None,
            keyfile=None,
            mode="socks5",
            target_host="192.0.2.130",
            target_port=2222,
        )

        self.assertIs(proxy.choose_policy(), policy)
        self.assertIs(proxy.choose_policy_for_host("192.0.2.214"), policy)
        self.assertIs(proxy.choose_policy_for_request("192.0.2.214", 22), policy)
        self.assertEqual(proxy.destination_host(policy), "192.0.2.130")
        self.assertEqual(proxy.destination_port(policy), 2222)


class LocalProxyTaskTrackingTest(unittest.IsolatedAsyncioTestCase):
    def make_proxy(self):
        return LocalProxy(
            [],
            listen_host="127.0.0.1",
            listen_port=0,
            verify_tls=False,
            cafile=None,
            certfile=None,
            keyfile=None,
        )

    async def test_client_callback_keeps_strong_reference_until_handler_finishes(self):
        proxy = self.make_proxy()
        started = asyncio.Event()
        finish = asyncio.Event()

        async def handle_client(reader, writer):
            started.set()
            await finish.wait()

        proxy.handle_client = handle_client
        proxy._on_client_connected(object(), object())

        await asyncio.wait_for(started.wait(), timeout=1)
        self.assertEqual(len(proxy._client_tasks), 1)

        gc.collect()
        self.assertEqual(len(proxy._client_tasks), 1)

        finish.set()
        await wait_until(lambda: len(proxy._client_tasks) == 0)

    async def test_cancel_client_tasks_cancels_active_handlers(self):
        proxy = self.make_proxy()
        started = asyncio.Event()
        cleaned_up = asyncio.Event()

        async def handle_client(reader, writer):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleaned_up.set()

        proxy.handle_client = handle_client
        proxy._on_client_connected(object(), object())

        await asyncio.wait_for(started.wait(), timeout=1)
        await proxy._cancel_client_tasks()

        self.assertEqual(len(proxy._client_tasks), 0)
        self.assertTrue(cleaned_up.is_set())

    async def test_cancel_client_tasks_ignores_already_finished_tasks(self):
        proxy = self.make_proxy()
        finished = asyncio.Event()

        async def handle_client(reader, writer):
            finished.set()

        proxy.handle_client = handle_client
        proxy._on_client_connected(object(), object())
        await asyncio.wait_for(finished.wait(), timeout=1)
        await asyncio.sleep(0)

        self.assertEqual(len(proxy._client_tasks), 0)
        await proxy._cancel_client_tasks()
        self.assertEqual(len(proxy._client_tasks), 0)

    async def test_serve_cleans_up_client_tasks_when_stopped(self):
        proxy = self.make_proxy()
        stop_event = asyncio.Event()
        started = asyncio.Event()
        cleaned_up = asyncio.Event()
        server_ready = asyncio.Event()

        class FakeSocket:
            def getsockname(self):
                return ("127.0.0.1", 5050)

        class FakeServer:
            sockets = [FakeSocket()]

            def __init__(self):
                self.closed = False
                self.waited = False

            async def serve_forever(self):
                server_ready.set()
                await asyncio.Event().wait()

            def close(self):
                self.closed = True

            async def wait_closed(self):
                self.waited = True

        fake_server = FakeServer()

        async def fake_start_server(callback, host, port, **kwargs):
            return fake_server

        async def handle_client(reader, writer):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cleaned_up.set()

        proxy.handle_client = handle_client
        with patch("secureshield_py.proxy.asyncio.start_server", fake_start_server):
            serve_task = asyncio.create_task(proxy.serve(stop_event=stop_event))
            await wait_until(lambda: proxy._server)
            proxy._on_client_connected(object(), object())
            await asyncio.wait_for(started.wait(), timeout=1)

            stop_event.set()
            await serve_task

        self.assertTrue(fake_server.closed)
        self.assertTrue(fake_server.waited)
        self.assertIsNone(proxy._server)
        self.assertEqual(len(proxy._client_tasks), 0)
        self.assertTrue(cleaned_up.is_set())

    async def test_handle_client_delegates_to_connection_handler(self):
        proxy = self.make_proxy()
        called = asyncio.Event()

        async def fake_handle_client(reader, writer):
            called.set()

        proxy.connection_handler.handle_client = fake_handle_client

        await proxy.handle_client(object(), object())

        self.assertTrue(called.is_set())

    async def test_cancelled_socks5_handler_aborts_writers_and_relay_tasks(self):
        policy = Policy.from_api({
            "resourceHost": "192.0.2.1-254",
            "GatewayIP": "gateway.example.net",
            "gatewayPort": "8443",
            "resourcePort": "22",
            "ipRange": "192.0.2.1-192.0.2.254",
        })
        proxy = LocalProxy(
            [policy],
            listen_host="127.0.0.1",
            listen_port=0,
            verify_tls=False,
            cafile=None,
            certfile=None,
            keyfile=None,
            mode="socks5",
        )
        relay_started = 0
        relay_cleaned = 0
        both_relays_started = asyncio.Event()

        class FakeTransport:
            def __init__(self):
                self.aborted = False
                self.aborted_event = asyncio.Event()

            def abort(self):
                self.aborted = True
                self.aborted_event.set()

        class FakeWriter:
            def __init__(self):
                self.transport = FakeTransport()

            def get_extra_info(self, name):
                return ("127.0.0.1", 5050) if name == "peername" else None

            def write(self, data):
                pass

            async def drain(self):
                pass

            def close(self):
                pass

            async def wait_closed(self):
                await self.transport.aborted_event.wait()

        async def fake_socks5_handshake(reader, writer):
            return "192.0.2.130", 22

        class FakeGatewaySession:
            def __init__(self, *args, **kwargs):
                pass

            async def open(self):
                return object(), gateway_writer

        async def fake_relay(reader, writer, name):
            nonlocal relay_started, relay_cleaned
            relay_started += 1
            if relay_started == 2:
                both_relays_started.set()
            try:
                await asyncio.Event().wait()
            finally:
                relay_cleaned += 1

        client_writer = FakeWriter()
        gateway_writer = FakeWriter()
        with patch("secureshield_py.proxy_connection.socks5_handshake", fake_socks5_handshake), \
             patch("secureshield_py.tunnel_factory.GatewaySession", FakeGatewaySession), \
             patch("secureshield_py.proxy_connection.relay", fake_relay):
            task = asyncio.create_task(proxy.handle_socks5_client(object(), client_writer))
            await asyncio.wait_for(both_relays_started.wait(), timeout=1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=1)

        self.assertTrue(client_writer.transport.aborted)
        self.assertTrue(gateway_writer.transport.aborted)
        self.assertEqual(relay_cleaned, 2)


if __name__ == "__main__":
    unittest.main()
