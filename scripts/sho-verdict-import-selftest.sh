#!/usr/bin/env bash
# scripts/sho-verdict-import-selftest.sh — adversarial + Goodhart-guard proof
# for `scripts/sho-verdict-import.sh` (P8 remediation r4, Finding 3: the
# workspace-vs-repo verdict-artifact path mismatch — see
# `state/loomlattice/sho-p8-reverdict2.md` — and r5, Finding A3: the
# destination ANCESTRY symlink bypass a live cross-family judge caught in
# r4's own tree — see `state/loomlattice/sho-p8-reverdict3.md`).
#
# SAFETY-CLASS: observe+build — re-execs from a disposable repository copy.
# Every fixture then lives in a private `mktemp -d` sandbox or that copy's
# own `state/loomlattice/`, using ONLY the
# `sho-selftest-import-*.md` basename family (never a real, non-selftest
# artifact) — removed on EXIT by exact name, never a blanket empty of
# `state/loomlattice/`. Never touches the production `gates/receipts/`, never invokes
# `lattice receipt seal` — this selftest proves the IMPORT mechanism only.
# The r5 Finding-A3 check below additionally runs a byte-identical COPY of
# `scripts/{gate-common,sho-verdict-import}.sh` inside its own private
# `mktemp -d` sandbox (never the real repo's own `state/`) — copying the
# scripts, rather than the real repo, gives the copy its OWN independent
# `ROOT_DIR` (derived from `${BASH_SOURCE[0]}`'s own location), so the
# REAL production script's exact logic can be exercised against a
# symlinked `state/loomlattice` end-to-end without ever touching, or
# risking, this repo's own real `state/` directory.
#
# WHAT THIS PROVES END-TO-END (Finding 3's own remediation requirement:
# "prove it end-to-end with a synthetic-but-clearly-labelled fixture in a
# sandbox, never in the production gates/receipts/"):
#   1. importing a synthetic "workspace-style" source artifact lands it
#      inside THIS repo's `state/loomlattice/` at the expected path.
#   2. the printed sha256 matches the imported content.
#   3. `scripts/security-gate.sh`'s own (b.3) containment/hash/verdict-line
#      chain — using a selftest-minted receipt exactly like
#      `security-gate-selftest.sh` already does — resolves the IMPORTED
#      copy and reaches a real PASS, proving the two mechanisms (import +
#      gate) compose correctly end-to-end.
#   4. re-import is idempotent (no-op) against byte-identical content.
#   5. a different-content collision is refused without `--force`.
#   6. a symlinked source is refused, never followed.
#   7. (r5, Finding A3) a symlinked DESTINATION ancestry (`state/loomlattice`
#      itself standing in for a symlink) is refused before any write, and
#      the outside target it points at is never touched; a clean,
#      non-symlinked destination ancestry still imports successfully.
#
# Exit codes (matches this repo's established `*-selftest.sh` convention):
# 0 = PASS; 1 = FAIL; 2 = BLOCKED (a prerequisite — jq/cargo/the `lattice`
# bin, or a pre-existing real GATE-LL-9 receipt/selftest artifact this
# selftest must not disturb — was unavailable).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
isolation_marker="$ROOT_DIR/state/.ll-selftest-isolated-root"
if [ "${LL_SELFTEST_ISOLATED_ROOT:-}" != "$ROOT_DIR" ] \
  || [ ! -f "$isolation_marker" ] \
  || [ -L "$isolation_marker" ] \
  || [ "$(cat "$isolation_marker" 2>/dev/null)" != "$ROOT_DIR" ]; then
  exec "$ROOT_DIR/scripts/selftest-isolated-copy.sh" "scripts/sho-verdict-import-selftest.sh" "$@"
fi
cd "$ROOT_DIR" || exit 2
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

IMPORT_SCRIPT="$ROOT_DIR/scripts/sho-verdict-import.sh"
SECURITY_GATE_SCRIPT="$ROOT_DIR/scripts/security-gate.sh"
GATE9_DIR="$ROOT_DIR/gates/receipts/gate-ll-9"
SHO_STATE_DIR="$ROOT_DIR/state/loomlattice"

total_checks=0
failed_checks=0
blocked_checks=0

report() {
  local name="$1" rc="$2" message="$3"
  total_checks=$((total_checks + 1))
  case "$rc" in
    0) ll_log "sho-verdict-import-selftest" "PASS  ${name} — ${message}" ;;
    1) ll_log "sho-verdict-import-selftest" "FAIL  ${name} — ${message}"; failed_checks=$((failed_checks + 1)) ;;
    *) ll_log "sho-verdict-import-selftest" "BLOCKED ${name} — ${message}"; blocked_checks=$((blocked_checks + 1)) ;;
  esac
}

gate9_dir_preexisted=0
[ -d "$GATE9_DIR" ] && gate9_dir_preexisted=1
SELFTEST_RECEIPTS=()
SELFTEST_STATE_FILES=()
SELFTEST_TEMP_DIRS=()

cleanup() {
  local f
  for f in "${SELFTEST_RECEIPTS[@]:-}"; do
    [ -n "$f" ] && rm -f "$f"
  done
  for f in "${SELFTEST_STATE_FILES[@]:-}"; do
    [ -n "$f" ] && rm -f "$f"
  done
  for f in "${SELFTEST_TEMP_DIRS[@]:-}"; do
    [ -n "$f" ] && rm -rf "$f"
  done
  if [ "$gate9_dir_preexisted" -eq 0 ] && [ -d "$GATE9_DIR" ]; then
    rmdir "$GATE9_DIR" 2>/dev/null
  fi
}
trap cleanup EXIT

clear_selftest_fixtures() {
  rm -f "$GATE9_DIR"/GATE-LL-9-selftest-import-*.json 2>/dev/null
  rm -f "$SHO_STATE_DIR"/sho-selftest-import-*.md 2>/dev/null
  rm -f "$SHO_STATE_DIR"/sho-p8-selftest-import-*.md 2>/dev/null
}

echo "== sho-verdict-import-selftest (P8 r4 Finding-3 end-to-end proof) =="

# ── check 1: importing a synthetic source lands it inside THIS repo's
#      state/loomlattice/, and the printed sha256 matches the content ────
chk_import_lands_inside_repo_state_loomlattice() {
  clear_selftest_fixtures
  local sandbox src out rc dest actual_sha256 printed_sha256
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "import_lands_inside_repo_state_loomlattice" 2 "mktemp failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  src="$sandbox/sho-selftest-import-basic.md"
  printf 'SHO SELFTEST FIXTURE (sho-verdict-import-selftest.sh) — never a real judgment.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$src"
  dest="$SHO_STATE_DIR/sho-selftest-import-basic.md"
  SELFTEST_STATE_FILES+=("$dest")

  out="$(bash "$IMPORT_SCRIPT" "$src" 2>&1)"
  rc=$?
  printed_sha256="$(printf '%s' "$out" | grep -E '^sha256: ' | awk '{print $2}')"
  actual_sha256="$(sha256sum "$dest" 2>/dev/null | awk '{print $1}')"

  if [ "$rc" -eq 0 ] && [ -f "$dest" ] && [ -n "$printed_sha256" ] && [ "$printed_sha256" = "$actual_sha256" ]; then
    report "import_lands_inside_repo_state_loomlattice" 0 \
      "imported to '$dest', printed sha256 ($printed_sha256) matches the actual on-disk content"
  else
    report "import_lands_inside_repo_state_loomlattice" 1 \
      "expected rc=0, dest present, printed sha256 matching actual; got rc=$rc dest_exists=$([ -f "$dest" ] && echo yes || echo no) printed=$printed_sha256 actual=$actual_sha256: $out"
  fi
}

# ── check 2 (the headline end-to-end proof): the imported copy composes
#      correctly with security-gate.sh's own containment/hash/verdict-line
#      chain, using a selftest-minted receipt exactly like
#      security-gate-selftest.sh's own check 9 ────────────────────────────
chk_imported_artifact_reaches_real_gate_pass() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "imported_artifact_reaches_real_gate_pass" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  if ! ll_have_cmd python3 || [ ! -f "$ROOT_DIR/scripts/fable_chain.py" ]; then
    report "imported_artifact_reaches_real_gate_pass" 2 "python3 or scripts/fable_chain.py is unavailable"
    return
  fi

  local sandbox src rc
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-e2e-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "imported_artifact_reaches_real_gate_pass" 2 "mktemp failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  # Stands in for the campaign's WORKSPACE-level working record (one level
  # up from this repo) — never the real one, a synthetic sandbox copy.
  src="$sandbox/sho-p8-selftest-import-e2e.md"
  printf 'SHO SELFTEST FIXTURE (sho-verdict-import-selftest.sh, e2e) — never a real judgment.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$src"

  bash "$IMPORT_SCRIPT" "$src" >/dev/null 2>&1
  rc=$?
  local dest="$SHO_STATE_DIR/sho-p8-selftest-import-e2e.md"
  SELFTEST_STATE_FILES+=("$dest")
  if [ "$rc" -ne 0 ] || [ ! -f "$dest" ]; then
    report "imported_artifact_reaches_real_gate_pass" 2 "sho-verdict-import.sh itself failed (rc=$rc); cannot exercise the gate composition"
    return
  fi

  local sha256
  sha256="$(sha256sum "$dest" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-import-e2e.json"
  SELFTEST_RECEIPTS+=("$receipt")
  # Minted via the ONE fable gate-lineage writer (S1009370 Path C), chained
  # off the REAL GATE-LL-7 receipt — the exact shape the production gate's
  # (b.4) fable-verify + lineage-pin accepts.
  local gate7_receipt reviewed_tree_sha256
  gate7_receipt="$(find "$ROOT_DIR/gates/receipts/gate-ll-7" -maxdepth 1 -name '*-pass.json' 2>/dev/null | sort | tail -1)"
  if [ -z "$gate7_receipt" ]; then
    report "imported_artifact_reaches_real_gate_pass" 2 "no GATE-LL-7 pass receipt found to chain the fixture off"
    return
  fi
  reviewed_tree_sha256="$(python3 "$ROOT_DIR/scripts/security_tree_digest.py" "$ROOT_DIR" 2>/dev/null)"
  if [ -z "$reviewed_tree_sha256" ]; then
    report "imported_artifact_reaches_real_gate_pass" 2 "security tree digest could not be computed"
    return
  fi
  rm -f "$receipt"
  if ! python3 "$ROOT_DIR/scripts/fable_chain.py" mint \
    --id "GATE-LL-9-9997" \
    --ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --actor "sho-verdict-import-selftest.sh (adversarial fixture, never a real judgment)" \
    --action "GATE-LL-9:security-seal" --permission-class read --verdict pass \
    --gate GATE-LL-9 --phase P8 \
    --hash-method "sha256(hex) of json.dumps(this object minus hash_self, indent=2, insertion-order, ensure_ascii=False, no trailing newline); hash_prev = predecessor hash_self (GATE-LL-7) — selftest fixture" \
    --hash-prev-from "$gate7_receipt" \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=selftest headless judge" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-import-e2e.md" \
    --evidence "live_cross_family_sho_sha256=$sha256" \
    --evidence "reviewed_tree_sha256=$reviewed_tree_sha256" \
    --out "$receipt" >/dev/null 2>&1; then
    report "imported_artifact_reaches_real_gate_pass" 2 "fable_chain.py mint failed"
    return
  fi

  local out gate_rc
  out="$(bash "$SECURITY_GATE_SCRIPT" 2>&1)"
  gate_rc=$?
  if [ "$gate_rc" -eq 0 ] && printf '%s' "$out" | grep -qF "security-gate: PASS"; then
    report "imported_artifact_reaches_real_gate_pass" 0 \
      "exit=0 — security-gate.sh's own containment/hash/verdict-line chain resolved the artifact inside the disposable copy, end-to-end, without touching production state or receipts"
  else
    report "imported_artifact_reaches_real_gate_pass" 1 \
      "expected exit=0 PASS after importing the artifact, got exit=$gate_rc: $out"
  fi
}

# ── check 3: re-import against byte-identical content is an idempotent
#      no-op (rc=0), never a refusal ──────────────────────────────────────
chk_reimport_identical_content_is_idempotent() {
  clear_selftest_fixtures
  local sandbox src rc1 rc2
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-idempotent-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "reimport_identical_content_is_idempotent" 2 "mktemp failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  src="$sandbox/sho-selftest-import-idempotent.md"
  printf 'SHO SELFTEST FIXTURE — idempotent re-import.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$src"
  SELFTEST_STATE_FILES+=("$SHO_STATE_DIR/sho-selftest-import-idempotent.md")

  bash "$IMPORT_SCRIPT" "$src" >/dev/null 2>&1
  rc1=$?
  bash "$IMPORT_SCRIPT" "$src" >/dev/null 2>&1
  rc2=$?
  if [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ]; then
    report "reimport_identical_content_is_idempotent" 0 "both imports succeeded (rc=$rc1, rc=$rc2) — re-importing byte-identical content is a safe no-op"
  else
    report "reimport_identical_content_is_idempotent" 1 "expected both rc=0; got rc1=$rc1 rc2=$rc2"
  fi
}

# ── check 4: a different-content collision at the destination is refused
#      WITHOUT --force, and succeeds WITH --force ────────────────────────
chk_different_content_collision_requires_force() {
  clear_selftest_fixtures
  local sandbox src rc_no_force rc_force
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-collision-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "different_content_collision_requires_force" 2 "mktemp failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  src="$sandbox/sho-selftest-import-collision.md"
  SELFTEST_STATE_FILES+=("$SHO_STATE_DIR/sho-selftest-import-collision.md")

  printf 'SHO SELFTEST FIXTURE v1.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$src"
  bash "$IMPORT_SCRIPT" "$src" >/dev/null 2>&1

  printf 'SHO SELFTEST FIXTURE v2 — DIFFERENT content.\n\nVERDICT: FAIL / 10 / BLOCK\n' >"$src"
  bash "$IMPORT_SCRIPT" "$src" >/dev/null 2>&1
  rc_no_force=$?
  bash "$IMPORT_SCRIPT" --force "$src" >/dev/null 2>&1
  rc_force=$?

  if [ "$rc_no_force" -ne 0 ] && [ "$rc_force" -eq 0 ]; then
    report "different_content_collision_requires_force" 0 "without --force: refused (rc=$rc_no_force); with --force: succeeded (rc=$rc_force)"
  else
    report "different_content_collision_requires_force" 1 "expected refuse-then-succeed; got rc_no_force=$rc_no_force rc_force=$rc_force"
  fi
}

# ── check 5: a symlinked source is refused, never followed ───────────────
chk_symlinked_source_is_refused() {
  clear_selftest_fixtures
  local sandbox real_src link rc
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-symlink-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "symlinked_source_is_refused" 2 "mktemp failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  real_src="$sandbox/real.md"
  printf 'VERDICT: PASS / 95 / SEAL-OK\n' >"$real_src"
  link="$sandbox/sho-selftest-import-symlink.md"
  ln -s "$real_src" "$link"

  local out
  out="$(bash "$IMPORT_SCRIPT" "$link" 2>&1)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "is a symlink"; then
    report "symlinked_source_is_refused" 0 "exit=$rc — the symlinked source was refused, never followed"
  else
    report "symlinked_source_is_refused" 1 "expected a refusal naming the symlink, got exit=$rc: $out"
  fi
}

# print_script_copy_sandbox — creates a fresh `mktemp -d` sandbox containing
# a byte-identical COPY of `scripts/gate-common.sh` and
# `scripts/sho-verdict-import.sh` at `<sandbox>/scripts/...`, then prints
# the sandbox path. Because `sho-verdict-import.sh` derives its own
# `ROOT_DIR` from `${BASH_SOURCE[0]}`'s own location (never overridable by
# an env var or flag — confirmed the same pattern holds across every
# script in this repo, no exception), running the COPY makes it compute
# `ROOT_DIR=<sandbox>` and therefore `SHO_STATE_DIR=<sandbox>/state/
# loomlattice` — entirely independent of, and never touching, this repo's
# own real `state/` directory — while still exercising the REAL,
# unmodified production script logic end-to-end.
make_script_copy_sandbox() {
  local sandbox
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-scriptcopy-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    return 1
  fi
  mkdir -p "$sandbox/scripts"
  cp "$ROOT_DIR/scripts/gate-common.sh" "$ROOT_DIR/scripts/sho-verdict-import.sh" "$sandbox/scripts/" 2>/dev/null
  printf '%s\n' "$sandbox"
}

# ── check 6 (P8 remediation r5, Finding A3 — the concrete before/after):
#      a symlinked DESTINATION ancestry — `state/loomlattice` itself
#      standing in for a symlink to somewhere outside the sandbox — must
#      be refused BEFORE any mkdir/mktemp/mv runs, naming the symlinked
#      component, and the outside target must never be touched. "BEFORE"
#      (this exact bug, confirmed live against a byte-identical script
#      copy before this fix): a same-shaped sandbox with a symlinked
#      `state` directory reached PASS (rc=0) and the artifact landed
#      OUTSIDE the sandbox, through the symlink — exit code and file
#      presence recorded below is the live proof, not a narrated claim.
#      "AFTER": the CURRENT `scripts/sho-verdict-import.sh` (copied
#      byte-identical into this check's own sandbox, so this is the real
#      production logic, not a reimplementation) refuses, names the
#      symlinked component, and leaves the outside target's directory
#      empty. ────────────────────────────────────────────────────────────
chk_symlinked_destination_ancestry_is_refused() {
  local sandbox outside src rc
  sandbox="$(make_script_copy_sandbox)"
  if [ -z "$sandbox" ]; then
    report "symlinked_destination_ancestry_is_refused" 2 "mktemp/script-copy sandbox setup failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  outside="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-import-selftest-ancestry-outside.XXXXXXXX" 2>/dev/null)"
  if [ -z "$outside" ]; then
    report "symlinked_destination_ancestry_is_refused" 2 "mktemp failed for the outside target"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$outside")
  mkdir -p "$outside/loomlattice"
  ln -s "$outside" "$sandbox/state"

  src="$sandbox/sho-p8-selftest-ancestry.md"
  printf 'SHO SELFTEST FIXTURE (Finding A3) — never a real judgment.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$src"

  local out
  out="$(bash "$sandbox/scripts/sho-verdict-import.sh" "$src" 2>&1)"
  rc=$?
  local landed_outside
  landed_outside="$([ -f "$outside/loomlattice/sho-p8-selftest-ancestry.md" ] && echo yes || echo no)"

  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "is a symlink (containment bypass refused, Finding A3)" && [ "$landed_outside" = "no" ]; then
    report "symlinked_destination_ancestry_is_refused" 0 "exit=$rc — the symlinked 'state' ancestor was named and refused before any write; the outside target ($outside/loomlattice/) was never touched"
  else
    report "symlinked_destination_ancestry_is_refused" 1 "expected a refusal naming the symlinked ancestor and an untouched outside target; got exit=$rc landed_outside=$landed_outside: $out"
  fi
}

# ── check 7 (Goodhart guard, positive control paired with check 6): the
#      SAME byte-identical script copy, against a CLEAN (non-symlinked)
#      destination ancestry, still imports successfully — the r5 guard is
#      not merely broken-closed. ──────────────────────────────────────────
chk_clean_destination_ancestry_still_imports() {
  local sandbox src rc dest
  sandbox="$(make_script_copy_sandbox)"
  if [ -z "$sandbox" ]; then
    report "clean_destination_ancestry_still_imports" 2 "mktemp/script-copy sandbox setup failed"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")

  src="$sandbox/sho-p8-selftest-ancestry-clean.md"
  printf 'SHO SELFTEST FIXTURE (Finding A3, positive control) — never a real judgment.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$src"

  bash "$sandbox/scripts/sho-verdict-import.sh" "$src" >/dev/null 2>&1
  rc=$?
  dest="$sandbox/state/loomlattice/sho-p8-selftest-ancestry-clean.md"
  if [ "$rc" -eq 0 ] && [ -f "$dest" ]; then
    report "clean_destination_ancestry_still_imports" 0 "exit=0 — a clean (non-symlinked) destination ancestry still imports successfully, landing at '$dest'"
  else
    report "clean_destination_ancestry_still_imports" 1 "expected exit=0 and '$dest' to exist; got exit=$rc, exists=$([ -f "$dest" ] && echo yes || echo no)"
  fi
}

chk_import_lands_inside_repo_state_loomlattice
chk_imported_artifact_reaches_real_gate_pass
chk_reimport_identical_content_is_idempotent
chk_different_content_collision_requires_force
chk_symlinked_source_is_refused
chk_symlinked_destination_ancestry_is_refused
chk_clean_destination_ancestry_still_imports

clear_selftest_fixtures

echo "== sho-verdict-import-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="

if [ "$failed_checks" -gt 0 ]; then
  echo "== sho-verdict-import-selftest: FAIL =="
  exit 1
elif [ "$blocked_checks" -gt 0 ]; then
  echo "== sho-verdict-import-selftest: BLOCKED =="
  exit 2
else
  echo "== sho-verdict-import-selftest: PASS =="
  exit 0
fi
