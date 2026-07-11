# Runbook -- Reasoning Memory Hardening

This runbook operates the hardened Reasoning Memory deployment. The supported trust model is a
single-owner Linux host. Port `8130` is a loopback-only policy gateway; the binary backend listens
on port `18130` only inside the service's private network namespace.

## Architecture

`reasoning-memory-gateway.socket` is created by the user systemd manager in the host network
namespace at `127.0.0.1:8130`. Socket activation passes that listener into
`reasoning-memory-gateway.service`. The service enters a private network namespace, launches the
backend there, waits for `127.0.0.1:18130` to become ready, and then serves the inherited listener.

The gateway:

- allows only the documented read and write paths;
- rejects every browser `Origin`, cross-site fetch metadata, and non-local `Host` value;
- strips backend CORS headers, sanitizes the copied Content-Type value, and applies request/response
  size, stalled-client, and total backend-response deadline limits;
- exits if its managed backend exits, causing systemd to restart the complete pair.

The service has an empty home view. Only the gateway script, backend binary, and
`~/.local/share/reasoning-memory` state directory are mounted into it. It also has no host network,
no capabilities, no-new-privileges, a seccomp syscall allowlist, strict filesystem protection, and
restricted socket families and bind ports.

## Source and installed artifacts

Repository sources:

- `scripts/security/reasoning_memory_gateway.py`
- `scripts/security/secure_service_launch.py`
- `scripts/security/runtime_hardening.py`
- `config/systemd/reasoning-memory-gateway.service`
- `config/systemd/reasoning-memory-gateway.socket`
- `config/systemd/habitat-supervisor.service.d/10-security-hardening.conf`

Installed artifacts are owner-only under `~/.local/libexec/loom-lattice` and
`~/.config/systemd/user`. Long-lived service secrets are owner-only files under
`~/.config/habitat`; do not print their contents or copy them into logs, receipts, or deployment
manifests. The backend executable itself is owner-controlled at mode `0700`; a group/other-writable
backend is refused at gateway startup.

The ORAC and Telegram target binaries are also owner-controlled mode `0700`. Their named launchers
validate an absolute, real, owner-owned, non-group/other-writable, owner-executable target before
they read a secret file; execution uses the validated absolute path rather than `PATH` lookup.

## Apply or verify

Run from the `loom-lattice-habitat` repository root:

```bash
python3 scripts/security/runtime_hardening.py --apply
python3 scripts/security/runtime_hardening.py --check
systemd-analyze --user verify \
  ~/.config/systemd/user/reasoning-memory-gateway.service \
  ~/.config/systemd/user/reasoning-memory-gateway.socket
systemctl --user enable --now reasoning-memory-gateway.socket
systemctl --user restart reasoning-memory-gateway.service
curl --fail-with-body --silent --show-error http://127.0.0.1:8130/health
```

`--apply` is idempotent. It validates file ownership and modes, refuses symlinks and secret-value
mismatches, migrates supported inline secrets into owner-only files, disables the old supervisor
entry for Reasoning Memory, installs exact source artifacts, removes the obsolete standalone
backend unit, verifies every deployment postcondition, and reloads the user manager. A secret in
an unsupported inline-table layout is refused rather than copied without removal, and existing
validated service arguments are preserved. Each apply writes a hash-only deployment audit manifest
under `~/.local/state/loom-lattice-hardening`; it is not a backup, and secret values and restorable
configuration content are deliberately excluded.

When restarting the entire habitat, start `habitat-supervisor.service` while port `8130` is free,
then start `reasoning-memory-gateway.socket`. The supervisor's port preflight is intentionally
designed to clear stale listeners before it starts.

## Security verification

Expected host exposure:

```bash
ss -lntpH | rg ':(8130|18130)\b'
# exactly one host listener: 127.0.0.1:8130; no host listener on 18130

curl --noproxy '*' --max-time 3 http://127.0.0.1:18130/health
# connection refused

curl --include --header 'Origin: https://attacker.invalid' \
  http://127.0.0.1:8130/entries
# 403

curl --include --header 'Host: attacker.invalid' \
  http://127.0.0.1:8130/entries
# 421
```

Also probe the host's current LAN address on ports `8130` and `18130`; both connections must fail.
Do not rely on a historical address. `systemd-analyze --user security
reasoning-memory-gateway.service` should report the private network, syscall filter,
no-new-privileges, empty home, and empty capability set as active.

Regression tests:

```bash
PYTHONWARNINGS=error::ResourceWarning \
  python3 -m unittest discover -s scripts/security/tests -v
RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=./target \
  cargo test -p ll-daemon socket::tests
```

The socket suite must leave no `/tmp/ll-daemon-socket-test-*` directories behind.

## Recovery

First inspect the most recent hash-only deployment manifest under
`~/.local/state/loom-lattice-hardening` to identify the before/after hashes. It cannot restore the
prior config. Recovery must not restore inline secrets or re-enable the old `0.0.0.0:8130`
service. If the hardened service cannot start, keep the socket stopped, collect
`systemctl --user status` and `journalctl --user -u reasoning-memory-gateway.service`, then repair
the source artifact and re-run `--apply` and `--check`.

Never work around a failure by starting `~/.local/bin/reasoning-memory` directly. That bypasses
the private network, policy gateway, filesystem sandbox, and lifecycle monitor.

## Escalation

Treat any host listener on `18130`, any non-loopback listener on `8130`, a wildcard CORS response,
or visibility of unrelated home paths from the service mount namespace as a security incident.
Stop both gateway units, preserve the journal and `ss` evidence, and do not restart until the unit
source and installed hashes agree.
