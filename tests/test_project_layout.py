import unittest
from pathlib import Path


def read_package_data_section():
    lines = Path("pyproject.toml").read_text(encoding="utf-8").splitlines()
    in_section = False
    values = {}
    for line in lines:
        stripped = line.strip()
        if stripped == "[tool.setuptools.package-data]":
            in_section = True
            continue
        if in_section and stripped.startswith("["):
            break
        if in_section and "=" in stripped:
            key, raw_value = stripped.split("=", 1)
            key = key.strip()
            value = [item.strip().strip('"') for item in raw_value.strip().strip("[]").split(",") if item.strip()]
            values[key] = value
    return values


class ProjectLayoutTest(unittest.TestCase):
    def test_examples_live_at_repo_root(self):
        self.assertTrue(Path("examples/config.example.json").is_file())
        self.assertTrue(Path("examples/policies.example.json").is_file())
        self.assertFalse(Path("secureshield_py/policies.example.json").exists())
        self.assertFalse(Path("secureshield_py/examples/config.example.json").exists())
        self.assertFalse(Path("secureshield_py/examples/policies.example.json").exists())

    def test_packaging_metadata_uses_root_examples_only_for_pyinstaller(self):
        package_data = read_package_data_section()
        spec = Path("secureshield.spec").read_text(encoding="utf-8")

        self.assertEqual(package_data["secureshield_py"], ["README.md"])
        self.assertIn('"examples/*.json"', spec)
        self.assertNotIn('"secureshield_py/examples/*.json"', spec)

    def test_readme_points_to_user_config_home_and_root_examples(self):
        readme = Path("secureshield_py/README.md").read_text(encoding="utf-8")

        self.assertIn("examples/config.example.json", readme)
        self.assertIn("examples/policies.example.json", readme)
        self.assertIn("~/.config/secureshield/config.json", readme)
        self.assertIn("~/.config/secureshield/certs/ua_embedded_cert.pem", readme)
        self.assertIn("~/.config/secureshield/certs/ua_embedded_key.pem", readme)
        self.assertNotIn("secureshield_py/examples/", readme)
        self.assertNotIn("secureshield_py/config.json", readme)
        self.assertNotIn("./certs/ua_embedded_cert.pem", readme)
        self.assertNotIn("./certs/ua_embedded_key.pem", readme)

    def test_service_installer_installs_pyinstaller_binary(self):
        installer = Path("deploy/install_service.sh").read_text(encoding="utf-8")
        deploy_readme = Path("deploy/README.md").read_text(encoding="utf-8")

        self.assertIn('BINARY_SOURCE="${ROOT}/dist/secureshield"', installer)
        self.assertIn('BINARY_DEST="/usr/local/bin/secureshield"', installer)
        self.assertIn('install -m 0755 -o root -g root "${BINARY_SOURCE}" "${BINARY_DEST}"', installer)
        self.assertIn('scripts/build_binary.sh', installer)
        self.assertIn("installs the PyInstaller binary", deploy_readme)


if __name__ == "__main__":
    unittest.main()
