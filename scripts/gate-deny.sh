#!/usr/bin/env bash
# scripts/gate-deny.sh — the R2 supply-chain rung (conductor ruling R2). Backs the
# `cargo deny check bans licenses sources --offline` step of `just gate-stack` (hermetic lane).
# SAFETY-CLASS: build — writes only under CARGO_TARGET_DIR / a self-removing `mktemp -d` scratch
# dir (via the delegated `deny-selftest.sh`). No source mutation, no network (every `cargo deny`
# invocation below is `--offline`), no live zellij/habitat-service contact.
#
# Policy lives in `deny.toml` at the repo root (read its header first — it documents exactly how
# the `[licenses].allow` list was derived and why `allow-wildcard-paths = true` does not weaken the
# `wildcards = "deny"` check for genuine registry dependencies).
#
# This script checks bans+licenses+sources ONLY. `cargo deny check advisories` needs to reach the
# RustSec advisory database over the network and is deliberately NOT run here — it is wired into
# `scripts/gate-stack-live.sh` instead (the live lane), which is allowed to touch the network and
# reports HONEST-DEGRADED rather than fabricating green when it cannot. Running `advisories` inside
# the hermetic lane would either hang/fail on a fresh clone with no network, or silently depend on
# whatever happened to be cached from a previous run — neither is an acceptable hermetic-lane
# property.
#
# Also delegates to `scripts/deny-selftest.sh` (Goodhart guard): a rung that always reports green is
# indistinguishable from a rung that has silently stopped checking anything, so every invocation of
# this script also proves the checker still bites against a deliberately poisoned config copy
# before trusting the real config's own PASS. If the guard itself fails, this script fails even if
# the primary check happened to pass — an unproven "PASS" is not a PASS.
#
# Exit codes (this repo's established convention): 0 = PASS; 1 = FAIL (a real bans/licenses/sources
# violation, or the Goodhart guard proved the mechanism has gone toothless); 2 = BLOCKED (cargo-deny
# itself is not installed, or the guard could not run for lack of it — never conflated with a PASS).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 2
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

DENY_TOML="$ROOT_DIR/deny.toml"

if ! ll_have_cmd cargo-deny; then
  ll_log "gate-deny" "BLOCKED — cargo-deny not found on PATH (supply-chain rung cannot run)"
  exit 2
fi

if [ ! -f "$DENY_TOML" ]; then
  ll_log "gate-deny" "BLOCKED — ${DENY_TOML} missing"
  exit 2
fi

echo "-- gate-deny: primary rung (cargo deny --offline check bans licenses sources) --"
primary_out="$(cargo deny --offline check --config "$DENY_TOML" bans licenses sources 2>&1)"
primary_rc=$?
printf '%s\n' "$primary_out"
if [ "$primary_rc" -eq 0 ]; then
  ll_log "gate-deny" "PASS — bans+licenses+sources clean (rc=0)"
else
  ll_log "gate-deny" "FAIL — bans/licenses/sources reported a real finding (rc=${primary_rc}; see output above)"
fi

echo "-- gate-deny: Goodhart guard (scripts/deny-selftest.sh) --"
bash "$ROOT_DIR/scripts/deny-selftest.sh"
selftest_rc=$?
case "$selftest_rc" in
  0) ll_log "gate-deny" "PASS — Goodhart guard proved the rung still bites" ;;
  1) ll_log "gate-deny" "FAIL — Goodhart guard reports the rung has gone toothless or its wiring regressed (rc=1)" ;;
  *) ll_log "gate-deny" "BLOCKED — Goodhart guard could not run to completion (rc=${selftest_rc})" ;;
esac

# Combine: a FAIL from either side is a hard FAIL (1); absent that, a BLOCKED from either side is a
# BLOCKED (2); only PASS+PASS is a PASS (0). An unproven-clean primary result (guard blocked/failed)
# must never be reported as this script's own PASS.
if [ "$primary_rc" -ne 0 ] || [ "$selftest_rc" -eq 1 ]; then
  echo "== gate-deny: FAIL =="
  exit 1
elif [ "$selftest_rc" -eq 2 ]; then
  echo "== gate-deny: BLOCKED =="
  exit 2
else
  echo "== gate-deny: PASS =="
  exit 0
fi
