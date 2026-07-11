#!/usr/bin/env python3
"""Stage or verify the live LoomLattice runtime hardening deployment."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time
import tomllib


ROOT = Path(__file__).resolve().parents[2]
SOURCE_GATEWAY = ROOT / "scripts/security/reasoning_memory_gateway.py"
SOURCE_LAUNCHER = ROOT / "scripts/security/secure_service_launch.py"
SOURCE_UNITS = {
    "reasoning-memory-gateway.service": ROOT / "config/systemd/reasoning-memory-gateway.service",
    "reasoning-memory-gateway.socket": ROOT / "config/systemd/reasoning-memory-gateway.socket",
}
SOURCE_SUPERVISOR_DROPIN = ROOT / "config/systemd/habitat-supervisor.service.d/10-security-hardening.conf"

SENSITIVE_ENV = {
    "orac-sidecar": ("HABITAT_HMAC_KEY",),
    "habitat-telegram": ("TELEGRAM_BOT_TOKEN", "ANTHROPIC_API_KEY"),
}


class HardeningError(RuntimeError):
    pass


def sha256_bytes(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def ensure_real_regular(path: Path, expected_uid: int) -> os.stat_result:
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise HardeningError(f"required file is missing: {path}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise HardeningError(f"required path is not a real regular file: {path}")
    if metadata.st_uid != expected_uid:
        raise HardeningError(f"required file has the wrong owner: {path}")
    return metadata


def atomic_write(path: Path, contents: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise HardeningError(f"refusing to replace non-regular path: {path}")
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(temporary, flags, mode)
    try:
        offset = 0
        while offset < len(contents):
            offset += os.write(fd, contents[offset:])
        os.fsync(fd)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    os.chmod(path, mode, follow_symlinks=False)


def remove_owned_regular_file(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    ensure_real_regular(path, os.getuid())
    path.unlink()


def service_map(parsed: dict[str, object]) -> dict[str, dict[str, object]]:
    services = parsed.get("services", [])
    if not isinstance(services, list):
        raise HardeningError("devenv config services must be an array")
    mapped: dict[str, dict[str, object]] = {}
    for service in services:
        if not isinstance(service, dict) or not isinstance(service.get("id"), str):
            raise HardeningError("devenv config contains a malformed service")
        mapped[service["id"]] = service
    return mapped


def split_service_blocks(text: str) -> tuple[list[str], list[list[str]]]:
    lines = text.splitlines(keepends=True)
    starts = [index for index, line in enumerate(lines) if line.strip() == "[[services]]"]
    if not starts:
        raise HardeningError("devenv config contains no [[services]] blocks")
    preamble = lines[: starts[0]]
    blocks: list[list[str]] = []
    for offset, start in enumerate(starts):
        end = starts[offset + 1] if offset + 1 < len(starts) else len(lines)
        blocks.append(lines[start:end])
    return preamble, blocks


def block_id(block: list[str]) -> str:
    for line in block:
        match = re.fullmatch(r'\s*id\s*=\s*"([A-Za-z0-9_-]+)"\s*\n?', line)
        if match:
            return match.group(1)
    raise HardeningError("service block has no simple quoted id")


def replace_assignment(block: list[str], key: str, rendered_value: str) -> list[str]:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    matches = [index for index, line in enumerate(block) if pattern.match(line)]
    if len(matches) != 1:
        raise HardeningError(f"service block must contain exactly one {key} assignment")
    updated = list(block)
    updated[matches[0]] = f"{key} = {rendered_value}\n"
    return updated


def remove_assignments(block: list[str], keys: tuple[str, ...]) -> tuple[list[str], bool]:
    patterns = [re.compile(rf"^\s*{re.escape(key)}\s*=") for key in keys]
    removed = False
    kept: list[str] = []
    for line in block:
        if any(pattern.match(line) for pattern in patterns):
            removed = True
            continue
        kept.append(line)
    return kept, removed


def service_environment(service: dict[str, object], service_id: str) -> dict[str, object]:
    environment = service.get("env", {})
    if not isinstance(environment, dict):
        raise HardeningError(f"{service_id} env is malformed")
    return environment


def launcher_arguments(
    service: dict[str, object],
    service_id: str,
    launcher: Path,
    target: Path,
    secret_specs: list[str],
) -> list[str]:
    command = service.get("command")
    args = service.get("args")
    if not isinstance(command, str) or not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
        raise HardeningError(f"{service_id} command/args are malformed")
    prefix = [item for spec in secret_specs for item in ("--secret", spec)] + ["--", str(target)]
    if command == str(launcher):
        if args[: len(prefix)] != prefix:
            raise HardeningError(f"{service_id} secure launcher arguments are malformed")
        return args
    if command != str(target):
        raise HardeningError(f"{service_id} command is not the expected service binary")
    return prefix + args


def transform_config(text: str, home: Path) -> str:
    parsed_services = service_map(tomllib.loads(text))
    preamble, blocks = split_service_blocks(text)
    libexec = home / ".local/libexec/loom-lattice"
    hmac = home / ".config/habitat/hmac-key"
    telegram_token = home / ".config/habitat/secrets/telegram-bot-token"
    anthropic_key = home / ".config/habitat/secrets/anthropic-api-key"
    transformed: list[list[str]] = []
    seen: set[str] = set()

    for original in blocks:
        service_id = block_id(original)
        block = list(original)
        if service_id == "reasoning-memory":
            block = replace_assignment(block, "auto_start", "false")
            seen.add(service_id)
        elif service_id == "orac-sidecar":
            command = libexec / "orac-sidecar"
            service = parsed_services[service_id]
            secret_keys = SENSITIVE_ENV[service_id]
            environment = service_environment(service, service_id)
            args = launcher_arguments(
                service,
                service_id,
                command,
                home / ".local/bin/orac-sidecar",
                [f"HABITAT_HMAC_KEY={hmac}"],
            )
            block = replace_assignment(block, "command", json.dumps(str(command)))
            block = replace_assignment(block, "args", json.dumps(args))
            block, removed = remove_assignments(block, secret_keys)
            if any(key in environment for key in secret_keys) and not removed:
                raise HardeningError(f"{service_id} inline-table secrets cannot be migrated safely")
            seen.add(service_id)
        elif service_id == "habitat-telegram":
            command = libexec / "habitat-telegram"
            service = parsed_services[service_id]
            secret_keys = SENSITIVE_ENV[service_id]
            environment = service_environment(service, service_id)
            args = launcher_arguments(
                service,
                service_id,
                command,
                home / ".local/bin/habitat-telegram",
                [
                    f"TELEGRAM_BOT_TOKEN={telegram_token}",
                    f"ANTHROPIC_API_KEY={anthropic_key}",
                ],
            )
            block = replace_assignment(block, "command", json.dumps(str(command)))
            block = replace_assignment(block, "args", json.dumps(args))
            block, removed = remove_assignments(block, secret_keys)
            if any(key in environment for key in secret_keys) and not removed:
                raise HardeningError(f"{service_id} inline-table secrets cannot be migrated safely")
            seen.add(service_id)
        transformed.append(block)

    required = {"reasoning-memory", "orac-sidecar", "habitat-telegram"}
    if seen != required:
        raise HardeningError(f"devenv config is missing required services: {sorted(required - seen)}")
    rendered = "".join(preamble + [line for block in transformed for line in block])
    rendered_services = service_map(tomllib.loads(rendered))
    for service_id, keys in SENSITIVE_ENV.items():
        environment = service_environment(rendered_services[service_id], service_id)
        surviving = sorted(key for key in keys if key in environment)
        if surviving:
            raise HardeningError(f"{service_id} still contains inline secrets: {surviving}")
    return rendered


def secret_value(services: dict[str, dict[str, object]], service_id: str, key: str) -> str | None:
    environment = service_environment(services[service_id], service_id)
    value = environment.get(key)
    if value is not None and (not isinstance(value, str) or not value):
        raise HardeningError(f"{service_id}.{key} is empty or non-string")
    return value


def persist_secret(path: Path, active_value: str | None) -> None:
    if path.exists() or path.is_symlink():
        metadata = ensure_real_regular(path, os.getuid())
        if metadata.st_mode & 0o077:
            raise HardeningError(f"existing secret file is not owner-only: {path}")
        existing = path.read_text(encoding="utf-8").rstrip("\n")
        if active_value is not None and existing != active_value:
            raise HardeningError(f"existing secret file disagrees with active config: {path}")
        if not existing:
            raise HardeningError(f"existing secret file is empty: {path}")
        return
    if active_value is None:
        raise HardeningError(f"no active or persisted value is available for {path}")
    atomic_write(path, (active_value + "\n").encode("utf-8"), 0o600)


def tighten_reasoning_memory_state(home: Path) -> None:
    state_dir = home / ".local/share/reasoning-memory"
    if not state_dir.exists():
        state_dir.mkdir(parents=True, mode=0o700)
    metadata = state_dir.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise HardeningError(f"reasoning-memory state directory is unsafe: {state_dir}")
    os.chmod(state_dir, 0o700, follow_symlinks=False)
    for entry in state_dir.iterdir():
        entry_metadata = entry.lstat()
        if stat.S_ISLNK(entry_metadata.st_mode):
            raise HardeningError(f"refusing symlink in reasoning-memory state directory: {entry}")
        if stat.S_ISREG(entry_metadata.st_mode):
            if entry_metadata.st_uid != os.getuid():
                raise HardeningError(f"reasoning-memory state file has wrong owner: {entry}")
            os.chmod(entry, 0o600, follow_symlinks=False)


def tighten_owner_executable(binary: Path, label: str) -> None:
    metadata = ensure_real_regular(binary, os.getuid())
    if not metadata.st_mode & stat.S_IXUSR:
        raise HardeningError(f"{label} is not owner-executable: {binary}")
    os.chmod(binary, 0o700, follow_symlinks=False)


def tighten_reasoning_memory_binary(home: Path) -> None:
    tighten_owner_executable(home / ".local/bin/reasoning-memory", "reasoning-memory backend")


def tighten_secret_service_binaries(home: Path) -> None:
    for name in ("orac-sidecar", "habitat-telegram"):
        tighten_owner_executable(home / ".local/bin" / name, f"{name} service binary")


def deployment_paths(home: Path) -> dict[str, Path]:
    libexec = home / ".local/libexec/loom-lattice"
    systemd = home / ".config/systemd/user"
    return {
        "gateway": libexec / "reasoning-memory-gateway",
        "orac_launcher": libexec / "orac-sidecar",
        "telegram_launcher": libexec / "habitat-telegram",
        "legacy_backend_unit": systemd / "reasoning-memory-backend.service",
        "gateway_unit": systemd / "reasoning-memory-gateway.service",
        "gateway_socket": systemd / "reasoning-memory-gateway.socket",
        "supervisor_dropin": systemd / "habitat-supervisor.service.d/10-security-hardening.conf",
    }


def stage_deployment_manifest(home: Path, config_path: Path, transformed: bytes) -> Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    backup_dir = home / ".local/state/loom-lattice-hardening" / stamp
    backup_dir.mkdir(parents=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    paths = deployment_paths(home)
    prior = {
        name: sha256_file(path) if path.is_file() and not path.is_symlink() else None
        for name, path in paths.items()
    }
    manifest = {
        "schema": "loom-lattice.runtime-hardening-deployment.v1",
        "created_at": stamp,
        "active_config_path": str(config_path),
        "active_config_sha256_before": sha256_file(config_path),
        "active_config_sha256_after": sha256_bytes(transformed),
        "prior_artifact_sha256": prior,
        "note": "Hash-only audit record; it intentionally contains no secret or restorable config content.",
    }
    destination = backup_dir / "manifest.json"
    atomic_write(destination, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), 0o600)
    return destination


def install_artifacts(home: Path) -> None:
    paths = deployment_paths(home)
    atomic_write(paths["gateway"], SOURCE_GATEWAY.read_bytes(), 0o700)
    atomic_write(paths["orac_launcher"], SOURCE_LAUNCHER.read_bytes(), 0o700)
    atomic_write(paths["telegram_launcher"], SOURCE_LAUNCHER.read_bytes(), 0o700)
    remove_owned_regular_file(paths["legacy_backend_unit"])
    atomic_write(paths["gateway_unit"], SOURCE_UNITS["reasoning-memory-gateway.service"].read_bytes(), 0o600)
    atomic_write(paths["gateway_socket"], SOURCE_UNITS["reasoning-memory-gateway.socket"].read_bytes(), 0o600)
    atomic_write(paths["supervisor_dropin"], SOURCE_SUPERVISOR_DROPIN.read_bytes(), 0o600)


def apply(home: Path, config_path: Path) -> dict[str, object]:
    metadata = ensure_real_regular(config_path, os.getuid())
    if metadata.st_mode & 0o077:
        raise HardeningError(f"devenv config is not owner-only: {config_path}")
    original = config_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(original)
    services = service_map(parsed)
    for required in ("reasoning-memory", "orac-sidecar", "habitat-telegram"):
        if required not in services:
            raise HardeningError(f"devenv config is missing service {required}")

    active_hmac = secret_value(services, "orac-sidecar", "HABITAT_HMAC_KEY")
    active_telegram = secret_value(services, "habitat-telegram", "TELEGRAM_BOT_TOKEN")
    active_anthropic = secret_value(services, "habitat-telegram", "ANTHROPIC_API_KEY")
    transformed_text = transform_config(original, home)
    transformed = transformed_text.encode("utf-8")

    habitat_config = home / ".config/habitat"
    habitat_config.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(habitat_config, 0o700)
    secrets_dir = habitat_config / "secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(secrets_dir, 0o700)

    persist_secret(
        habitat_config / "hmac-key",
        active_hmac,
    )
    persist_secret(
        secrets_dir / "telegram-bot-token",
        active_telegram,
    )
    persist_secret(
        secrets_dir / "anthropic-api-key",
        active_anthropic,
    )
    tighten_reasoning_memory_binary(home)
    tighten_secret_service_binaries(home)
    tighten_reasoning_memory_state(home)

    manifest = stage_deployment_manifest(home, config_path, transformed)
    install_artifacts(home)
    atomic_write(config_path, transformed, 0o600)
    postcondition = check(home, config_path)
    if not postcondition["ok"]:
        failed = sorted(name for name, passed in postcondition["checks"].items() if not passed)
        raise HardeningError(f"runtime hardening postcondition failed: {failed}")
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    return {"applied": True, "deployment_manifest": str(manifest)}


def check(home: Path, config_path: Path) -> dict[str, object]:
    checks: dict[str, bool] = {}
    try:
        metadata = ensure_real_regular(config_path, os.getuid())
        checks["config_owner_only"] = not bool(metadata.st_mode & 0o077)
        parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
        services = service_map(parsed)
        checks["reasoning_memory_supervisor_disabled"] = services["reasoning-memory"].get("auto_start") is False
        checks["inline_hmac_absent"] = "HABITAT_HMAC_KEY" not in services["orac-sidecar"].get("env", {})
        telegram_env = services["habitat-telegram"].get("env", {})
        checks["inline_telegram_token_absent"] = "TELEGRAM_BOT_TOKEN" not in telegram_env
        checks["inline_anthropic_key_absent"] = "ANTHROPIC_API_KEY" not in telegram_env
        libexec = home / ".local/libexec/loom-lattice"
        orac_launcher = libexec / "orac-sidecar"
        telegram_launcher = libexec / "habitat-telegram"
        launcher_arguments(
            services["orac-sidecar"],
            "orac-sidecar",
            orac_launcher,
            home / ".local/bin/orac-sidecar",
            [f"HABITAT_HMAC_KEY={home / '.config/habitat/hmac-key'}"],
        )
        checks["orac_secure_launcher_configured"] = services["orac-sidecar"].get("command") == str(orac_launcher)
        launcher_arguments(
            services["habitat-telegram"],
            "habitat-telegram",
            telegram_launcher,
            home / ".local/bin/habitat-telegram",
            [
                f"TELEGRAM_BOT_TOKEN={home / '.config/habitat/secrets/telegram-bot-token'}",
                f"ANTHROPIC_API_KEY={home / '.config/habitat/secrets/anthropic-api-key'}",
            ],
        )
        checks["telegram_secure_launcher_configured"] = services["habitat-telegram"].get("command") == str(
            telegram_launcher
        )
    except (HardeningError, KeyError, OSError, tomllib.TOMLDecodeError, TypeError):
        checks["config_valid"] = False

    expected = {
        "gateway": (SOURCE_GATEWAY, 0o700),
        "orac_launcher": (SOURCE_LAUNCHER, 0o700),
        "telegram_launcher": (SOURCE_LAUNCHER, 0o700),
        "gateway_unit": (SOURCE_UNITS["reasoning-memory-gateway.service"], 0o600),
        "gateway_socket": (SOURCE_UNITS["reasoning-memory-gateway.socket"], 0o600),
        "supervisor_dropin": (SOURCE_SUPERVISOR_DROPIN, 0o600),
    }
    paths = deployment_paths(home)
    checks["legacy_backend_unit_absent"] = not paths["legacy_backend_unit"].exists() and not paths[
        "legacy_backend_unit"
    ].is_symlink()
    for name, (source, expected_mode) in expected.items():
        destination = paths[name]
        try:
            metadata = ensure_real_regular(destination, os.getuid())
            checks[f"{name}_installed_exactly"] = (
                stat.S_IMODE(metadata.st_mode) == expected_mode
                and sha256_file(destination) == sha256_file(source)
            )
        except HardeningError:
            checks[f"{name}_installed_exactly"] = False

    for name, path in {
        "hmac": home / ".config/habitat/hmac-key",
        "telegram_token": home / ".config/habitat/secrets/telegram-bot-token",
        "anthropic_key": home / ".config/habitat/secrets/anthropic-api-key",
    }.items():
        try:
            metadata = ensure_real_regular(path, os.getuid())
            checks[f"{name}_owner_only"] = not bool(metadata.st_mode & 0o077) and metadata.st_size > 0
        except HardeningError:
            checks[f"{name}_owner_only"] = False

    try:
        backend = home / ".local/bin/reasoning-memory"
        metadata = ensure_real_regular(backend, os.getuid())
        checks["reasoning_memory_binary_owner_only"] = (
            stat.S_IMODE(metadata.st_mode) == 0o700 and bool(metadata.st_mode & stat.S_IXUSR)
        )
    except HardeningError:
        checks["reasoning_memory_binary_owner_only"] = False

    for name in ("orac-sidecar", "habitat-telegram"):
        try:
            binary = home / ".local/bin" / name
            metadata = ensure_real_regular(binary, os.getuid())
            checks[f"{name.replace('-', '_')}_binary_owner_only"] = (
                stat.S_IMODE(metadata.st_mode) == 0o700 and bool(metadata.st_mode & stat.S_IXUSR)
            )
        except HardeningError:
            checks[f"{name.replace('-', '_')}_binary_owner_only"] = False

    ok = bool(checks) and all(checks.values())
    return {"ok": ok, "checks": checks}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("--config", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    home = Path.home().resolve()
    config_path = Path(os.path.abspath(args.config or home / ".config/devenv/devenv.toml"))
    try:
        result = apply(home, config_path) if args.apply else check(home, config_path)
    except (HardeningError, OSError, subprocess.CalledProcessError, tomllib.TOMLDecodeError) as error:
        print(json.dumps({"ok": False, "error": str(error)}, separators=(",", ":")))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
