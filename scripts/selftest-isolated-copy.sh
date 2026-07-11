#!/usr/bin/env bash
# Run receipt/state-mutating security self-tests only inside a disposable repo copy.

set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$#" -lt 1 ]; then
  printf 'selftest-isolated-copy: missing self-test path\n' >&2
  exit 2
fi

selftest_path="$1"
shift
case "$selftest_path" in
  scripts/security-gate-selftest.sh | scripts/seal-hermetic-selftest.sh | scripts/sho-verdict-import-selftest.sh) ;;
  *)
    printf 'selftest-isolated-copy: unsupported self-test path: %s\n' "$selftest_path" >&2
    exit 2
    ;;
esac

if ! command -v rsync >/dev/null 2>&1; then
  printf 'selftest-isolated-copy: BLOCKED: rsync is unavailable\n' >&2
  exit 2
fi

sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-selftest-root.XXXXXXXX" 2>/dev/null)"
if [ -z "$sandbox" ] || [ ! -d "$sandbox" ]; then
  printf 'selftest-isolated-copy: BLOCKED: mktemp failed\n' >&2
  exit 2
fi

cleanup() {
  rm -rf -- "$sandbox"
}
trap cleanup EXIT

if ! rsync -a \
  --no-perms \
  --exclude=target/ \
  --exclude=/.git \
  --exclude=/gates/receipts/gate-ll-8 \
  --exclude=/gates/receipts/gate-ll-9 \
  --exclude=/gates/receipts/gate-ll-seal \
  --exclude=/state/loomlattice \
  "$ROOT_DIR/" "$sandbox/"; then
  printf 'selftest-isolated-copy: BLOCKED: repository copy failed\n' >&2
  exit 2
fi

# rsync -a preserves the source root mode onto the destination. Restore the
# private boundary created by mktemp before executing anything from the copy.
chmod 700 "$sandbox"
if [ ! -O "$sandbox" ] || [ "$(stat -c '%a' "$sandbox" 2>/dev/null)" != "700" ]; then
  printf 'selftest-isolated-copy: BLOCKED: disposable root is not owner-private\n' >&2
  exit 2
fi

mkdir -p "$sandbox/state/loomlattice"
printf '%s\n' "$sandbox" >"$sandbox/state/.ll-selftest-isolated-root"
chmod 600 "$sandbox/state/.ll-selftest-isolated-root"

LL_SELFTEST_ISOLATED_ROOT="$sandbox" bash "$sandbox/$selftest_path" "$@"
