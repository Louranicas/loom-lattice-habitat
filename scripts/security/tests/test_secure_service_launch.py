from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest


SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import secure_service_launch as launcher  # noqa: E402


class SecureServiceLaunchTests(unittest.TestCase):
    def secret_file(self, directory: str, contents: bytes = b"secret\n", mode: int = 0o600) -> Path:
        path = Path(directory) / "secret"
        path.write_bytes(contents)
        path.chmod(mode)
        return path

    def test_owner_only_regular_secret_loads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.secret_file(directory)
            self.assertEqual(launcher.read_secret(path), "secret")

    def test_group_readable_secret_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.secret_file(directory, mode=0o640)
            with self.assertRaisesRegex(launcher.SecretError, "group/other"):
                launcher.read_secret(path)

    def test_symlink_secret_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            real = self.secret_file(directory)
            link = Path(directory) / "link"
            link.symlink_to(real)
            with self.assertRaisesRegex(launcher.SecretError, "securely open"):
                launcher.read_secret(link)

    def test_embedded_newline_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.secret_file(directory, contents=b"one\ntwo\n")
            with self.assertRaisesRegex(launcher.SecretError, "control byte"):
                launcher.read_secret(path)

    def test_empty_secret_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.secret_file(directory, contents=b"")
            with self.assertRaisesRegex(launcher.SecretError, "empty"):
                launcher.read_secret(path)

    def test_relative_path_specification_is_refused(self) -> None:
        with self.assertRaisesRegex(launcher.SecretError, "absolute"):
            launcher.parse_secret_spec("TOKEN=relative")

    def test_invalid_environment_name_is_refused(self) -> None:
        with self.assertRaisesRegex(launcher.SecretError, "NAME=/absolute/path"):
            launcher.parse_secret_spec("bad-name=/tmp/value")

    def test_duplicate_environment_name_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.secret_file(directory)
            spec = f"TOKEN={path}"
            with self.assertRaisesRegex(launcher.SecretError, "duplicate"):
                launcher.build_environment([spec, spec], base={})

    def test_environment_contains_secret_without_mutating_parent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.secret_file(directory)
            before = os.environ.get("TEST_SECURE_LAUNCH_TOKEN")
            environment = launcher.build_environment(
                [f"TEST_SECURE_LAUNCH_TOKEN={path}"],
                base={"PRESERVED": "yes"},
            )
            self.assertEqual(environment["TEST_SECURE_LAUNCH_TOKEN"], "secret")
            self.assertEqual(environment["PRESERVED"], "yes")
            self.assertEqual(os.environ.get("TEST_SECURE_LAUNCH_TOKEN"), before)

    def test_owner_only_absolute_command_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            command = Path(directory) / "service"
            command.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            command.chmod(0o700)
            self.assertEqual(launcher.validate_command([str(command)]), command)

    def test_group_writable_command_is_refused_before_secret_loading(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            command = Path(directory) / "service"
            command.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            command.chmod(0o720)
            with self.assertRaisesRegex(launcher.SecretError, "group/other writable"):
                launcher.validate_command([str(command)])

    def test_symlink_command_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            target.chmod(0o700)
            command = Path(directory) / "service"
            command.symlink_to(target)
            with self.assertRaisesRegex(launcher.SecretError, "real regular file"):
                launcher.validate_command([str(command)])


if __name__ == "__main__":
    unittest.main()
