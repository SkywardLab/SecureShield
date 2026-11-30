import asyncio
import io
import json
import os
import contextlib
import ssl
import tempfile
import unittest
from pathlib import Path
from argparse import Namespace
from unittest.mock import MagicMock, patch

from secureshield_py import cli
from secureshield_py.cli import parse_args, require_existing_file, resolve_config_path, resolve_output_path, resolve_runtime_path
from secureshield_py.config import load_config
from secureshield_py.controller import ControllerClient
from urllib import error


@contextlib.contextmanager
def pushd(path):
    old_cwd = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old_cwd)


class ConfigTest(unittest.TestCase):
    def test_load_config_returns_empty_for_missing_path(self):
        self.assertEqual(load_config("/path/that/does/not/exist.json"), {})

    @unittest.skipIf(os.geteuid() == 0, "permission checks meaningless as root")
    def test_load_config_reports_permission_denied_as_runtime_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            guarded = Path(tmp) / "etc"
            guarded.mkdir()
            config_path = guarded / "config.json"
            config_path.write_text("{}")
            guarded.chmod(0o000)
            try:
                with self.assertRaises(RuntimeError) as raised:
                    load_config(str(config_path))
            finally:
                guarded.chmod(0o755)
        self.assertIn("cannot read config", str(raised.exception))
        self.assertIn("config.json", str(raised.exception))

    def test_load_config_reports_invalid_json_without_traceback_noise(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text('{"mode": "socks5",\n  "listen_port": 5050\n  "verbose": 0\n}')

            with self.assertRaises(RuntimeError) as raised:
                load_config(str(config_path))

        message = str(raised.exception)
        self.assertIn("invalid config JSON", message)
        self.assertIn(str(config_path), message)
        self.assertIn("line 3", message)

    def test_main_exits_cleanly_on_invalid_config_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text("{invalid json")

            with patch("sys.argv", ["prog", "--config", str(config_path)]), \
                 patch.dict(os.environ, {}, clear=True), \
                 self.assertLogs("secureshield", level="ERROR") as logs, \
                 self.assertRaises(SystemExit) as raised:
                cli.main()

        self.assertEqual(raised.exception.code, 1)
        output = "\n".join(logs.output)
        self.assertIn("startup failed:", output)
        self.assertIn("invalid config JSON", output)
        self.assertNotIn("Traceback", output)

    def test_default_config_path_prefers_user_config_directory(self):
        fake_home = Path("/tmp/secureshield-home")

        with patch.dict(os.environ, {}, clear=True), patch("secureshield_py.cli.Path.home", return_value=fake_home):
            self.assertEqual(
                cli.default_config_path(),
                str(fake_home / ".config" / "secureshield" / "config.json"),
            )

    def test_default_config_path_keeps_environment_override(self):
        with patch.dict(os.environ, {"SECURE_ACCESS_CONFIG": "/tmp/custom-secureshield.json"}, clear=True):
            self.assertEqual(cli.default_config_path(), "/tmp/custom-secureshield.json")

    def test_resolve_runtime_path_uses_bundled_asset_when_frozen(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as cwd:
            bundled = Path(tmp) / 'examples'
            bundled.mkdir(parents=True)
            policy_path = bundled / 'policies.example.json'
            policy_path.write_text('[]')
            with pushd(cwd), patch.object(__import__('sys'), 'frozen', True, create=True), patch.object(__import__('sys'), '_MEIPASS', tmp, create=True):
                self.assertEqual(resolve_runtime_path('examples/policies.example.json'), str(policy_path))




    def test_parse_args_resolves_output_paths_relative_to_config_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config_dir = root / "profile"
            config_dir.mkdir()
            config_path = config_dir / "config.json"
            config_path.write_text(json.dumps({
                "policies_out": "secureshield_policies.txt",
                "proxifier_out": "secureshield_proxifier.ppx",
            }))

            with patch.dict(os.environ, {}, clear=True), patch("sys.argv", ["prog", "--config", str(config_path)]):
                args = parse_args()

            self.assertEqual(Path(args.policies_out), (config_dir / "secureshield_policies.txt").resolve())
            self.assertEqual(Path(args.proxifier_out), (config_dir / "secureshield_proxifier.ppx").resolve())

    def test_resolve_output_path_keeps_absolute_path(self):
        self.assertEqual(resolve_output_path("/tmp/secureshield_proxifier.ppx", Path("/config")), "/tmp/secureshield_proxifier.ppx")

    def test_parse_args_resolves_cert_paths_relative_to_config_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vpn_dir = root / 'VPN'
            cert_dir = root / 'secureshield_py' / 'certs'
            cert_dir.mkdir(parents=True)
            vpn_dir.mkdir()
            cert_path = cert_dir / 'ua_embedded_cert.pem'
            key_path = cert_dir / 'ua_embedded_key.pem'
            cert_path.write_text('cert')
            key_path.write_text('key')
            config_path = vpn_dir / 'xlsmart.json'
            config_path.write_text(json.dumps({
                'controller': 'https://controller.example.com:443',
                'username': 'alice',
                'password': 'secret',
                'device_address': 'device-1',
                'device_id': 'device-1',
                'version': '3.4.2',
                'os': 'Mac',
                'os_type': 1,
                'certfile': 'secureshield_py/certs/ua_embedded_cert.pem',
                'keyfile': 'secureshield_py/certs/ua_embedded_key.pem',
                'mode': 'socks5',
            }))
            with pushd(vpn_dir), patch.dict(os.environ, {}, clear=True), patch('sys.argv', ['prog', '--config', 'xlsmart.json']):
                args = parse_args()

            self.assertEqual(Path(args.certfile), cert_path.resolve())
            self.assertEqual(Path(args.keyfile), key_path.resolve())

    def test_resolve_config_path_expands_home_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / 'home'
            cert_dir = fake_home / '.config' / 'secureshield_py' / 'certs'
            cert_dir.mkdir(parents=True)
            cert_path = cert_dir / 'ua_embedded_cert.pem'
            cert_path.write_text('cert')

            with patch.dict(os.environ, {'HOME': str(fake_home)}):
                resolved = resolve_config_path('~/.config/secureshield_py/certs/ua_embedded_cert.pem', Path('/tmp'))

            self.assertEqual(Path(resolved), cert_path)

    def test_require_existing_file_reports_missing_path(self):
        with self.assertRaises(RuntimeError) as raised:
            require_existing_file('/tmp/missing-secureshield-cert.pem', 'certfile')

        self.assertIn('certfile file missing: /tmp/missing-secureshield-cert.pem', str(raised.exception))

    def test_controller_url_error_becomes_runtime_error(self):
        client = ControllerClient('https://controller.example.com', verify_tls=False)
        with patch('secureshield_py.controller.request.urlopen', side_effect=error.URLError(OSError(22, 'Invalid argument'))):
            with self.assertRaises(RuntimeError) as raised:
                client._http_json('POST', '/controller/api/user/login', {'userName': 'alice'})

        self.assertIn('POST /controller/api/user/login failed:', str(raised.exception))
        self.assertIn('Invalid argument', str(raised.exception))

    def test_controller_client_uses_configured_cafile(self):
        with patch('secureshield_py.controller.ssl.create_default_context') as create_context:
            ControllerClient('https://controller.example.com', cafile='/tmp/ca.pem')

        create_context.assert_called_once_with(cafile='/tmp/ca.pem')

    def test_controller_certificate_error_names_cafile_and_insecure(self):
        client = ControllerClient('https://controller.example.com')
        reason = ssl.SSLCertVerificationError(
            1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate'
        )
        with patch('secureshield_py.controller.request.urlopen', side_effect=error.URLError(reason)):
            with self.assertRaises(RuntimeError) as raised:
                client._http_json('POST', '/controller/api/accessPolicy/list/getAccessServiceList', {})

        message = str(raised.exception)
        self.assertIn('TLS certificate verification failed', message)
        self.assertIn('cafile', message)
        self.assertIn('insecure', message)

    def test_controller_handshake_failure_is_not_reported_as_trust_problem(self):
        client = ControllerClient('https://controller.example.com')
        reason = ssl.SSLError(1, '[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure')
        with patch('secureshield_py.controller.request.urlopen', side_effect=error.URLError(reason)):
            with self.assertRaises(RuntimeError) as raised:
                client._http_json('GET', '/controller/api/agentHeartbeat/get')

        message = str(raised.exception)
        self.assertIn('GET /controller/api/agentHeartbeat/get failed:', message)
        self.assertNotIn('cafile', message)
        self.assertNotIn('insecure', message)

    def test_controller_stops_retrying_once_the_budget_is_spent(self):
        client = ControllerClient(
            'https://controller.example.com', verify_tls=False, retries=5, backoff=60, budget=2
        )
        unavailable = error.HTTPError(
            'https://controller.example.com/p', 503, 'Service Unavailable', {}, io.BytesIO(b'nginx 503')
        )
        with patch('secureshield_py.controller.request.urlopen', side_effect=[unavailable] * 5):
            with self.assertRaises(RuntimeError) as raised:
                client._http_json('POST', '/p', {})

        message = str(raised.exception)
        self.assertIn('HTTP 503', message)
        self.assertIn('gave up after 1 attempt(s)', message)
        self.assertIn('budget exhausted', message)

    def test_controller_retries_transient_503_then_succeeds(self):
        client = ControllerClient('https://controller.example.com', verify_tls=False, backoff=0)
        unavailable = error.HTTPError(
            'https://controller.example.com/p', 503, 'Service Unavailable', {}, io.BytesIO(b'nginx 503')
        )
        success = MagicMock()
        success.__enter__.return_value.read.return_value = b'{"payload": {"Policies": []}}'

        with patch('secureshield_py.controller.request.urlopen', side_effect=[unavailable, success]):
            result = client._http_json('POST', '/p', {})

        self.assertEqual(result, {'payload': {'Policies': []}})

    def test_controller_gives_up_after_retries_on_503(self):
        client = ControllerClient('https://controller.example.com', verify_tls=False, retries=2, backoff=0)
        unavailable = [
            error.HTTPError('https://controller.example.com/p', 503, 'Service Unavailable', {}, io.BytesIO(b'nginx 503'))
            for _ in range(2)
        ]

        with patch('secureshield_py.controller.request.urlopen', side_effect=unavailable):
            with self.assertRaises(RuntimeError) as raised:
                client._http_json('POST', '/p', {})

        self.assertIn('HTTP 503', str(raised.exception))

    def test_controller_login_posts_credentials_and_stores_token(self):
        client = ControllerClient('https://controller.example.com', verify_tls=False)
        with patch('secureshield_py.controller.request.urlopen') as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = b'{"token":"t-123"}'
            result = asyncio.run(client.login('alice', 'secret', 'device-1'))

        self.assertEqual(result, {'token': 't-123'})
        self.assertEqual(client.token, 't-123')
        self.assertEqual(client.username, 'alice')
        request_arg = urlopen.call_args[0][0]
        self.assertEqual(request_arg.full_url, 'https://controller.example.com/controller/api/user/login')
        self.assertEqual(json.loads(request_arg.data)['userName'], 'alice')

    def test_main_logs_runtime_error_without_traceback(self):
        args = Namespace(
            config='config.json',
            controller='https://controller.example.com:443',
            username='alice',
            device_id='device-1',
            verbose=0,
        )

        async def failing_run(_args):
            raise RuntimeError('HTTP 422 /controller/api/user/login: User does not exist.')

        with patch.object(cli, 'parse_args', return_value=args), patch.object(cli, 'run', failing_run), patch.object(cli, 'ensure_licensed'):
            with self.assertLogs('secureshield', level='DEBUG') as logs:
                with self.assertRaises(SystemExit) as raised:
                    cli.main()

        self.assertEqual(raised.exception.code, 1)
        error_lines = [record for record in logs.output if 'startup failed' in record]
        context_lines = [record for record in logs.output if 'startup context' in record]
        self.assertTrue(error_lines)
        self.assertTrue(context_lines)
        # The ERROR line stays clean; username/controller/device context is
        # only logged at DEBUG (visible with -v).
        self.assertIn('User does not exist.', '\n'.join(error_lines))
        self.assertNotIn('username=alice', '\n'.join(error_lines))
        self.assertIn('username=alice', '\n'.join(context_lines))
        self.assertIn('device_address=device-1', '\n'.join(context_lines))
        self.assertNotIn('Traceback', '\n'.join(logs.output))

    def test_main_logs_value_error_without_traceback(self):
        args = Namespace(
            config='config.json',
            controller='https://controller.example.com:443',
            username='alice',
            device_id='device-1',
            verbose=0,
        )

        async def failing_run(_args):
            raise ValueError('listen_port must be in 0..65535: 70000')

        with patch.object(cli, 'parse_args', return_value=args), patch.object(cli, 'run', failing_run), patch.object(cli, 'ensure_licensed'):
            with self.assertLogs('secureshield', level='DEBUG') as logs:
                with self.assertRaises(SystemExit) as raised:
                    cli.main()

        self.assertEqual(raised.exception.code, 1)
        error_lines = [record for record in logs.output if 'startup failed' in record]
        context_lines = [record for record in logs.output if 'startup context' in record]
        self.assertTrue(error_lines)
        self.assertTrue(context_lines)
        self.assertIn('listen_port must be in 0..65535: 70000', '\n'.join(error_lines))
        self.assertNotIn('username=alice', '\n'.join(error_lines))
        self.assertIn('username=alice', '\n'.join(context_lines))
        self.assertNotIn('Traceback', '\n'.join(logs.output))

    def test_main_logs_os_error_without_traceback(self):
        args = Namespace(
            config='config.json',
            controller='https://controller.example.com:443',
            username='alice',
            device_id='device-1',
            verbose=0,
        )

        async def failing_run(_args):
            raise OSError(30, 'Read-only file system')

        with patch.object(cli, 'parse_args', return_value=args), patch.object(cli, 'run', failing_run), patch.object(cli, 'ensure_licensed'):
            with self.assertLogs('secureshield', level='ERROR') as logs:
                with self.assertRaises(SystemExit) as raised:
                    cli.main()

        self.assertEqual(raised.exception.code, 1)
        output = '\n'.join(logs.output)
        self.assertIn('startup failed', output)
        self.assertIn('Read-only file system', output)
        self.assertNotIn('Traceback', output)

    def test_parse_args_config_sets_env_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(json.dumps({
                "controller": "https://controller.example.com:443",
                "username": "alice",
                "password": "secret",
                "device_address": "device-1",
                "device_id": "device-1",
                "version": "3.4.2",
                "os": "Mac",
                "os_type": 1,
                "mode": "socks5",
                "show_policies": True,
            }))
            with patch.dict(os.environ, {}, clear=True), patch("sys.argv", ["prog", "--config", str(config_path)]):
                args = parse_args()

                self.assertEqual(args.controller, "https://controller.example.com:443")
                self.assertTrue(args.show_policies)
                self.assertEqual(os.environ["SECURE_ACCESS_DEVICE_ADDRESS"], "device-1")
                self.assertEqual(os.environ["SECURE_ACCESS_USERNAME"], "alice")


if __name__ == "__main__":
    unittest.main()
