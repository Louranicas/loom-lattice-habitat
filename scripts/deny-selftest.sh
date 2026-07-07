#!/usr/bin/env bash
# scripts/deny-selftest.sh — Goodhart guard for the R2 supply-chain rung (`deny.toml` +
# `scripts/gate-deny.sh`). SAFETY-CLASS: observe+build — reads the real dependency graph, writes
# only under a `mktemp -d` scratch directory it creates and removes itself (via `trap ... EXIT`),
# and never touches CARGO_TARGET_DIR/target or any tracked file. No network (every `cargo deny` /
# `cargo metadata` call below is `--offline`); the wildcard-carveout check resolves a dependency
# from the *local* cargo registry cache only (the crate is already vendored on disk because the
# real workspace depends on it), never a fresh fetch.
#
# WHY THIS SCRIPT EXISTS (the Goodhart problem): a supply-chain rung that always reports green is
# indistinguishable from a supply-chain rung that has silently stopped checking anything — a
# misconfigured `deny.toml`, a cargo-deny upgrade that changes a default, or a typo in the CLI
# invocation could all produce a false PASS that nobody would notice, because "PASS" is also what a
# genuinely clean tree looks like. This script proves the mechanism actually bites by deliberately
# poisoning a *copy* of the policy (never the real `deny.toml`) with a ban on a crate independently
# verified present in the real graph, and asserting the poisoned config goes red for the *right*
# reason (the specific `error[banned]`/`error[wildcard]` diagnostic naming the seeded crate, not
# some unrelated parse error that would also happen to return non-zero and give a false sense of
# assurance). It also proves the `allow-wildcard-paths = true` carve-out in the real `deny.toml`
# does not accidentally blanket-disable wildcard detection for genuine (non-path) registry
# dependencies — see `chk_wildcard_carveout_still_bites` below.
#
# Exit codes (matches this repo's established gate-script convention, e.g.
# scripts/gate-mirror-readonly.sh): 0 = PASS (every check below either passed or was itself an
# honest, individually-reported PENDING that does not indict the mechanism); 1 = FAIL (a check
# proved the guard has gone toothless, or a structural regression in the wiring was found — a real
# defect); 2 = BLOCKED (cargo-deny itself is unavailable, so nothing here could be proven either way
# — never conflated with a PASS).
#
# Each `chk_*` function below is one independently meaningful, individually pass/fail-able
# verification check; `total_checks`/`failed_checks`/`blocked_checks` are tallied and printed in the
# summary so a caller (or a human) can see exactly how many real assertions ran.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 2
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

DENY_TOML="$ROOT_DIR/deny.toml"
SEEDED_BAN_CONFIG="$ROOT_DIR/scripts/deny-fixtures/seeded-ban.deny.toml"
GATE_DENY_SCRIPT="$ROOT_DIR/scripts/gate-deny.sh"
GATE_STACK_SCRIPT="$ROOT_DIR/scripts/gate-stack.sh"
GATE_STACK_LIVE_SCRIPT="$ROOT_DIR/scripts/gate-stack-live.sh"
SEED_CRATE="libc"

total_checks=0
failed_checks=0
blocked_checks=0

# report <name> <rc> <message>
# rc: 0 PASS, 1 FAIL, 2 BLOCKED. Tallies into the running counters and prints one greppable line.
report() {
  local name="$1" rc="$2" message="$3"
  total_checks=$((total_checks + 1))
  case "$rc" in
    0) ll_log "deny-selftest" "PASS  ${name} — ${message}" ;;
    1) ll_log "deny-selftest" "FAIL  ${name} — ${message}"; failed_checks=$((failed_checks + 1)) ;;
    *) ll_log "deny-selftest" "BLOCKED ${name} — ${message}"; blocked_checks=$((blocked_checks + 1)) ;;
  esac
}

# ── check 1: deny.toml present ──────────────────────────────────────────────────────────────────
chk_deny_config_present() {
  if [ -f "$DENY_TOML" ]; then
    report "deny_config_present" 0 "${DENY_TOML} exists"
  else
    report "deny_config_present" 2 "${DENY_TOML} missing"
  fi
}

# ── check 2: cargo-deny is on PATH ───────────────────────────────────────────────────────────────
chk_cargo_deny_installed() {
  if ll_have_cmd cargo-deny; then
    report "cargo_deny_installed" 0 "$(cargo deny --version 2>/dev/null)"
  else
    report "cargo_deny_installed" 2 "cargo-deny not found on PATH"
  fi
}

# ── check 3: the seeded-ban fixture config is present ───────────────────────────────────────────
chk_fixture_config_present() {
  if [ -f "$SEEDED_BAN_CONFIG" ]; then
    report "fixture_config_present" 0 "${SEEDED_BAN_CONFIG} exists"
  else
    report "fixture_config_present" 2 "${SEEDED_BAN_CONFIG} missing"
  fi
}

# ── check 4: cargo metadata resolves offline over the real workspace ───────────────────────────
chk_metadata_resolves_offline() {
  local meta
  meta="$(cargo metadata --offline --format-version 1 --no-deps 2>/dev/null)"
  if [ -n "$meta" ]; then
    report "metadata_resolves_offline" 0 "cargo metadata --offline returned non-empty JSON"
  else
    report "metadata_resolves_offline" 2 "cargo metadata --offline returned nothing (broken lockfile or missing registry cache)"
  fi
}

# ── check 5: the seed crate is actually present in the full dependency graph (positive control —
#      if it were absent, a seeded ban on it would vacuously "pass" for the wrong reason: nothing
#      to catch, not "the catcher works") ──────────────────────────────────────────────────────
chk_seed_crate_present() {
  local meta present
  meta="$(cargo metadata --offline --format-version 1 2>/dev/null)"
  if [ -z "$meta" ]; then
    report "seed_crate_present" 2 "cargo metadata --offline (full graph) returned nothing"
    return
  fi
  present="$(printf '%s' "$meta" | jq -r --arg n "$SEED_CRATE" '[.packages[] | select(.name == $n)] | length')"
  if [ "${present:-0}" -gt 0 ]; then
    report "seed_crate_present" 0 "'${SEED_CRATE}' appears ${present} time(s) in the real dependency graph"
  else
    report "seed_crate_present" 1 "'${SEED_CRATE}' is ABSENT from the real dependency graph — the seeded-ban fixture would prove nothing; re-seed against a crate that is actually present"
  fi
}

# ── check 6: the real policy does not already ban the seed crate (so a positive result on the
#      fixture is attributable to the SEEDED addition, not a pre-existing real ban) ─────────────
chk_real_config_not_already_banning_seed() {
  if grep -qE "crate[[:space:]]*=[[:space:]]*\"${SEED_CRATE}\"" "$DENY_TOML" 2>/dev/null; then
    report "real_config_not_already_banning_seed" 1 "${DENY_TOML} already bans '${SEED_CRATE}' — the fixture is no longer a genuine seeded addition; pick a different crate"
  else
    report "real_config_not_already_banning_seed" 0 "${DENY_TOML} does not already ban '${SEED_CRATE}'"
  fi
}

# ── check 7: the seeded-ban config actually fires (non-zero exit) against the real graph ───────
SEEDED_BAN_OUTPUT=""
chk_seeded_ban_fires() {
  if ! ll_have_cmd cargo-deny; then
    report "seeded_ban_fires" 2 "cargo-deny not installed, cannot run"
    return
  fi
  SEEDED_BAN_OUTPUT="$(cargo deny --offline check --config "$SEEDED_BAN_CONFIG" bans 2>&1)"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    report "seeded_ban_fires" 0 "seeded config exited rc=${rc} (non-zero — the ban fired)"
  else
    report "seeded_ban_fires" 1 "seeded config exited rc=0 despite banning a crate proven present (check 5) — THE MECHANISM HAS GONE TOOTHLESS"
  fi
}

# ── check 8: the non-zero exit above is attributable to the seeded ban itself, not some unrelated
#      parse/config error that would also happen to return non-zero (a Goodhart-trap in the guard
#      itself: a broken fixture config "passes" this whole self-test for the wrong reason) ──────
chk_seeded_ban_reason_correct() {
  if [ -z "$SEEDED_BAN_OUTPUT" ]; then
    report "seeded_ban_reason_correct" 2 "no captured output (seeded_ban_fires did not run)"
    return
  fi
  if printf '%s' "$SEEDED_BAN_OUTPUT" | grep -qE "error\[banned\]:.*'${SEED_CRATE}"; then
    report "seeded_ban_reason_correct" 0 "output names error[banned] for '${SEED_CRATE}' specifically"
  else
    report "seeded_ban_reason_correct" 1 "non-zero exit was NOT attributable to an error[banned] on '${SEED_CRATE}' — the fixture may be broken for an unrelated reason"
  fi
}

# ── check 9: the REAL policy (deny.toml) stays clean against the real graph, offline (the positive
#      path — this self-test proves both directions, not just "it fails when it should") ────────
chk_real_config_passes_clean() {
  if ! ll_have_cmd cargo-deny; then
    report "real_config_passes_clean" 2 "cargo-deny not installed, cannot run"
    return
  fi
  local out rc
  out="$(cargo deny --offline check --config "$DENY_TOML" bans licenses sources 2>&1)"
  rc=$?
  if [ "$rc" -eq 0 ]; then
    report "real_config_passes_clean" 0 "bans+licenses+sources clean against the real graph (rc=0)"
  else
    report "real_config_passes_clean" 1 "real deny.toml FAILED against the real graph (rc=${rc}) — a genuine supply-chain finding, see 'cargo deny check bans licenses sources' output"
  fi
}

# ── check 10+11: allow-wildcard-paths = true (real deny.toml) must not blanket-disable wildcard
#      detection for genuine (non-path/registry) dependencies. Builds a throwaway crate in a
#      mktemp dir with a real `crate = "*"` registry dependency (resolved from the LOCAL registry
#      cache only — the crate is already vendored because the real workspace depends on it — so
#      this stays offline) and asserts cargo-deny still catches it. Cleaned up unconditionally. ──
WILDCARD_FIXTURE_OUTPUT=""
chk_wildcard_carveout_still_bites() {
  if ! ll_have_cmd cargo-deny; then
    report "wildcard_carveout_still_bites" 2 "cargo-deny not installed, cannot run"
    report "wildcard_carveout_reason_correct" 2 "cargo-deny not installed, cannot run"
    return
  fi
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  # trap runs at script exit, not at end of this function, so nested cleanup on every return path
  # (including the early ones above) is guaranteed without duplicating rm calls everywhere.
  trap 'rm -rf "'"$tmp_dir"'"' EXIT
  mkdir -p "$tmp_dir/src"
  cat > "$tmp_dir/Cargo.toml" <<EOF
[package]
name = "ll-deny-wildcard-selftest-fixture"
version = "0.0.0"
edition = "2021"
publish = false

[dependencies]
${SEED_CRATE} = "*"
EOF
  printf 'pub fn noop() {}\n' > "$tmp_dir/src/lib.rs"
  cat > "$tmp_dir/deny.toml" <<'EOF'
[bans]
wildcards = "deny"
allow-wildcard-paths = true
EOF
  ( cd "$tmp_dir" && cargo metadata --offline --format-version 1 >/dev/null 2>&1 )
  local meta_rc=$?
  if [ "$meta_rc" -ne 0 ]; then
    report "wildcard_carveout_still_bites" 2 "fixture crate metadata could not resolve offline (rc=${meta_rc}); '${SEED_CRATE}' may not be cached locally"
    report "wildcard_carveout_reason_correct" 2 "prerequisite metadata resolution failed"
    return
  fi
  WILDCARD_FIXTURE_OUTPUT="$( cd "$tmp_dir" && cargo deny --offline check --config deny.toml bans 2>&1 )"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    report "wildcard_carveout_still_bites" 0 "genuine registry '${SEED_CRATE} = \"*\"' still caught (rc=${rc}) despite allow-wildcard-paths=true"
  else
    report "wildcard_carveout_still_bites" 1 "genuine registry wildcard was NOT caught — allow-wildcard-paths=true has over-widened past intra-workspace path deps"
  fi
  if printf '%s' "$WILDCARD_FIXTURE_OUTPUT" | grep -qE "error\[wildcard\]"; then
    report "wildcard_carveout_reason_correct" 0 "output names error[wildcard] specifically"
  else
    report "wildcard_carveout_reason_correct" 1 "non-zero exit (or zero) was not attributable to error[wildcard] — inspect fixture output"
  fi
}

# ── check 12: scripts/gate-stack.sh actually delegates to scripts/gate-deny.sh (structural wiring
#      check — protects against the hermetic rung being silently unwired by a future edit) ──────
chk_gate_stack_wiring_present() {
  if [ ! -f "$GATE_STACK_SCRIPT" ]; then
    report "gate_stack_wiring_present" 2 "${GATE_STACK_SCRIPT} missing"
    return
  fi
  if grep -qF "gate-deny.sh" "$GATE_STACK_SCRIPT"; then
    report "gate_stack_wiring_present" 0 "gate-stack.sh references gate-deny.sh"
  else
    report "gate_stack_wiring_present" 1 "gate-stack.sh no longer references gate-deny.sh — the hermetic supply-chain rung has been unwired"
  fi
}

# ── check 13: scripts/gate-stack-live.sh carries the advisories rung ────────────────────────────
chk_gate_stack_live_wiring_present() {
  if [ ! -f "$GATE_STACK_LIVE_SCRIPT" ]; then
    report "gate_stack_live_wiring_present" 2 "${GATE_STACK_LIVE_SCRIPT} missing"
    return
  fi
  if grep -qF "check advisories" "$GATE_STACK_LIVE_SCRIPT"; then
    report "gate_stack_live_wiring_present" 0 "gate-stack-live.sh references 'cargo deny check advisories'"
  else
    report "gate_stack_live_wiring_present" 1 "gate-stack-live.sh no longer references the advisories rung — it has been unwired"
  fi
}

# ── check 14: the shared toolchain defaults this script depends on are actually exported ───────
chk_toolchain_defaults_exported() {
  if [ -n "${RUSTUP_TOOLCHAIN:-}" ] && [ -n "${CARGO_TARGET_DIR:-}" ]; then
    report "toolchain_defaults_exported" 0 "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN} CARGO_TARGET_DIR=${CARGO_TARGET_DIR}"
  else
    report "toolchain_defaults_exported" 1 "RUSTUP_TOOLCHAIN/CARGO_TARGET_DIR not set after sourcing gate-common.sh"
  fi
}

echo "== deny-selftest (Goodhart guard, R2 supply-chain rung) =="

chk_deny_config_present
chk_cargo_deny_installed
chk_fixture_config_present
chk_metadata_resolves_offline
chk_seed_crate_present
chk_real_config_not_already_banning_seed
chk_seeded_ban_fires
chk_seeded_ban_reason_correct
chk_real_config_passes_clean
chk_wildcard_carveout_still_bites
chk_gate_stack_wiring_present
chk_gate_stack_live_wiring_present
chk_toolchain_defaults_exported

echo "== deny-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="

if [ "$failed_checks" -gt 0 ]; then
  echo "== deny-selftest: FAIL =="
  exit 1
elif [ "$blocked_checks" -gt 0 ]; then
  echo "== deny-selftest: BLOCKED =="
  exit 2
else
  echo "== deny-selftest: PASS =="
  exit 0
fi
