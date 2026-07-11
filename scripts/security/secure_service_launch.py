#!/usr/bin/env python3
"""Load named secrets from owner-only files, then exec a service."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import stat
import sys


MAX_SECRET_BYTES = 64 * 1024
SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")


class SecretError(RuntimeError):
    pass


def parse_secret_spec(spec: str) -> tuple[str, Path]:
    name, separator, raw_path = spec.partition("=")
    if not separator or not SECRET_NAME.fullmatch(name) or not raw_path:
        raise SecretError("secret specification must be NAME=/absolute/path")
    path = Path(raw_path)
    if not path.is_absolute():
        raise SecretError(f"secret path for {name} must be absolute")
    return name, path


def read_secret(path: Path) -> str:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise SecretError(f"cannot securely open secret file {path}: {error.strerror}") from error
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise SecretError(f"secret file is not regular: {path}")
        if metadata.st_uid != os.getuid():
            raise SecretError(f"secret file is not owned by the service uid: {path}")
        if metadata.st_mode & 0o077:
            raise SecretError(f"secret file has group/other permissions: {path}")
        if metadata.st_size > MAX_SECRET_BYTES:
            raise SecretError(f"secret file exceeds {MAX_SECRET_BYTES} bytes: {path}")
        chunks: list[bytes] = []
        remaining = MAX_SECRET_BYTES + 1
        while remaining:
            chunk = os.read(fd, min(8192, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_SECRET_BYTES:
            raise SecretError(f"secret file exceeds {MAX_SECRET_BYTES} bytes: {path}")
    finally:
        os.close(fd)
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not raw or b"\x00" in raw or b"\r" in raw or b"\n" in raw:
        raise SecretError(f"secret file is empty or contains an invalid control byte: {path}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SecretError(f"secret file is not UTF-8: {path}") from error


def build_environment(specs: list[str], base: dict[str, str] | None = None) -> dict[str, str]:
    environment = dict(os.environ if base is None else base)
    seen: set[str] = set()
    for spec in specs:
        name, path = parse_secret_spec(spec)
        if name in seen:
            raise SecretError(f"duplicate secret environment name: {name}")
        seen.add(name)
        environment[name] = read_secret(path)
    return environment


def validate_command(command: list[str]) -> Path:
    target = Path(command[0])
    if not target.is_absolute():
        raise SecretError("service command must be absolute")
    try:
        metadata = target.lstat()
    except FileNotFoundError as error:
        raise SecretError(f"service command is missing: {target}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise SecretError(f"service command must be a real regular file: {target}")
    if metadata.st_uid != os.getuid():
        raise SecretError(f"service command is not owned by the service uid: {target}")
    if metadata.st_mode & 0o022:
        raise SecretError(f"service command is group/other writable: {target}")
    if not metadata.st_mode & stat.S_IXUSR:
        raise SecretError(f"service command is not owner-executable: {target}")
    return target


def parse_args(argv: list[str] | None = None) -> tuple[list[str], list[str]]:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secret", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not args.secret or not command:
        parser.error("at least one --secret and a command after -- are required")
    return list(args.secret), command


def main(argv: list[str] | None = None) -> int:
    try:
        specs, command = parse_args(argv)
        target = validate_command(command)
        environment = build_environment(specs)
        os.execve(target, command, environment)
    except SecretError as error:
        print(f"secure-service-launch: {error}", file=sys.stderr)
        return 78
    except OSError as error:
        print(f"secure-service-launch: exec failed: {error.strerror}", file=sys.stderr)
        return 126
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
