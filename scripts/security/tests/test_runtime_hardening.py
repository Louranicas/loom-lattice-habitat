from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import tomllib
import unittest


SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import runtime_hardening as hardening  # noqa: E402


FIXTURE = """\
[environment]
name = "test"

[[services]]
id = "reasoning-memory"
name = "Reasoning Memory"
description = "memory"
working_dir = "/tmp"
command = "/home/test/.local/bin/reasoning-memory"
args = []
auto_start = true

[services.env]
PORT = "8130"

[[services]]
id = "orac-sidecar"
name = "ORAC"
description = "orac"
working_dir = "/tmp"
command = "/home/test/.local/bin/orac-sidecar"
args = []
auto_start = true

[services.env]
RUST_LOG = "info"
HABITAT_HMAC_KEY = "hmac-secret"

[[services]]
id = "habitat-telegram"
name = "Telegram"
description = "telegram"
working_dir = "/tmp"
command = "/home/test/.local/bin/habitat-telegram"
args = []
auto_start = true

[services.env]
RUST_LOG = "info"
TELEGRAM_BOT_TOKEN = "telegram-secret"
ANTHROPIC_API_KEY = "anthropic-secret"
"""


class RuntimeHardeningTests(unittest.TestCase):
    def test_transform_disables_supervised_reasoning_memory(self) -> None:
        transformed = hardening.transform_config(FIXTURE, Path("/home/test"))
        services = hardening.service_map(tomllib.loads(transformed))
        self.assertIs(services["reasoning-memory"]["auto_start"], False)

    def test_transform_removes_all_inline_secret_values(self) -> None:
        transformed = hardening.transform_config(FIXTURE, Path("/home/test"))
        self.assertNotIn("hmac-secret", transformed)
        self.assertNotIn("telegram-secret", transformed)
        self.assertNotIn("anthropic-secret", transformed)
        services = hardening.service_map(tomllib.loads(transformed))
        self.assertNotIn("HABITAT_HMAC_KEY", services["orac-sidecar"]["env"])
        self.assertNotIn("TELEGRAM_BOT_TOKEN", services["habitat-telegram"]["env"])
        self.assertNotIn("ANTHROPIC_API_KEY", services["habitat-telegram"]["env"])

    def test_transform_routes_each_secret_service_through_named_launcher(self) -> None:
        transformed = hardening.transform_config(FIXTURE, Path("/home/test"))
        services = hardening.service_map(tomllib.loads(transformed))
        self.assertEqual(
            services["orac-sidecar"]["command"],
            "/home/test/.local/libexec/loom-lattice/orac-sidecar",
        )
        self.assertIn("HABITAT_HMAC_KEY=/home/test/.config/habitat/hmac-key", services["orac-sidecar"]["args"])
        self.assertEqual(
            services["habitat-telegram"]["command"],
            "/home/test/.local/libexec/loom-lattice/habitat-telegram",
        )
        self.assertIn(
            "TELEGRAM_BOT_TOKEN=/home/test/.config/habitat/secrets/telegram-bot-token",
            services["habitat-telegram"]["args"],
        )

    def test_transform_preserves_existing_service_arguments(self) -> None:
        configured = FIXTURE.replace(
            'id = "orac-sidecar"\nname = "ORAC"\ndescription = "orac"\nworking_dir = "/tmp"\ncommand = "/home/test/.local/bin/orac-sidecar"\nargs = []',
            'id = "orac-sidecar"\nname = "ORAC"\ndescription = "orac"\nworking_dir = "/tmp"\ncommand = "/home/test/.local/bin/orac-sidecar"\nargs = ["--listen", "127.0.0.1"]',
        )
        transformed = hardening.transform_config(configured, Path("/home/test"))
        args = hardening.service_map(tomllib.loads(transformed))["orac-sidecar"]["args"]
        self.assertEqual(args[-3:], ["/home/test/.local/bin/orac-sidecar", "--listen", "127.0.0.1"])

    def test_transform_refuses_inline_table_secret_it_cannot_remove(self) -> None:
        configured = FIXTURE.replace(
            '[services.env]\nRUST_LOG = "info"\nHABITAT_HMAC_KEY = "hmac-secret"',
            'env = { RUST_LOG = "info", HABITAT_HMAC_KEY = "hmac-secret" }',
            1,
        )
        with self.assertRaisesRegex(hardening.HardeningError, "inline-table secrets"):
            hardening.transform_config(configured, Path("/home/test"))

    def test_transform_is_idempotent(self) -> None:
        once = hardening.transform_config(FIXTURE, Path("/home/test"))
        twice = hardening.transform_config(once, Path("/home/test"))
        self.assertEqual(twice, once)

    def test_transform_refuses_missing_required_service(self) -> None:
        incomplete = FIXTURE.split("[[services]]\nid = \"habitat-telegram\"", maxsplit=1)[0]
        with self.assertRaisesRegex(hardening.HardeningError, "missing required services"):
            hardening.transform_config(incomplete, Path("/home/test"))

    def test_persist_secret_creates_owner_only_file_without_echoing_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "token"
            hardening.persist_secret(path, "private-value")
            self.assertEqual(path.read_text(encoding="utf-8"), "private-value\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_persist_secret_refuses_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "token"
            path.write_text("old\n", encoding="utf-8")
            path.chmod(0o600)
            with self.assertRaisesRegex(hardening.HardeningError, "disagrees"):
                hardening.persist_secret(path, "new")

    def test_tighten_reasoning_memory_binary_removes_group_and_other_access(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            binary = home / ".local/bin/reasoning-memory"
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b"binary")
            binary.chmod(0o775)
            hardening.tighten_reasoning_memory_binary(home)
            self.assertEqual(binary.stat().st_mode & 0o777, 0o700)

    def test_tighten_secret_service_binaries_removes_group_and_other_access(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            for name in ("orac-sidecar", "habitat-telegram"):
                binary = home / ".local/bin" / name
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_bytes(b"binary")
                binary.chmod(0o775)
            hardening.tighten_secret_service_binaries(home)
            for name in ("orac-sidecar", "habitat-telegram"):
                self.assertEqual((home / ".local/bin" / name).stat().st_mode & 0o777, 0o700)

    def test_install_artifacts_includes_socket_activation_unit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            legacy = hardening.deployment_paths(home)["legacy_backend_unit"]
            legacy.parent.mkdir(parents=True)
            legacy.write_text("obsolete\n", encoding="utf-8")
            hardening.install_artifacts(home)
            installed = hardening.deployment_paths(home)["gateway_socket"]
            self.assertEqual(
                installed.read_bytes(),
                hardening.SOURCE_UNITS["reasoning-memory-gateway.socket"].read_bytes(),
            )
            self.assertEqual(installed.stat().st_mode & 0o777, 0o600)
            self.assertFalse(legacy.exists())

            expected_modes = {
                "gateway": 0o700,
                "orac_launcher": 0o700,
                "telegram_launcher": 0o700,
                "gateway_unit": 0o600,
                "gateway_socket": 0o600,
                "supervisor_dropin": 0o600,
            }
            paths = hardening.deployment_paths(home)
            for name, expected_mode in expected_modes.items():
                with self.subTest(name=name):
                    self.assertEqual(paths[name].stat().st_mode & 0o777, expected_mode)


if __name__ == "__main__":
    unittest.main()
