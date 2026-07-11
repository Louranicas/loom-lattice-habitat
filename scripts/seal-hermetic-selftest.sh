#!/usr/bin/env bash
# scripts/seal-hermetic-selftest.sh — adversarial proof for scripts/seal.sh's
# Finding 2 remediation (P8 remediation r2: a "hermetic working-tree copy"
# must never leak back to reading the SOURCE repo for any prerequisite
# check performed against the copy) AND Finding 3/4 remediation (P8
# remediation r3: that same "hermetic" copy must never silently ALIAS back
# to outside content through a preexisting symlinked load-bearing subtree
# either — see `scripts/seal.sh`'s own header for exactly what "hermetic"
# now mechanically guarantees).
#
# SAFETY-CLASS: observe+build — re-execs from a disposable repository copy,
# then makes its OWN nested working-tree copy (the exact
# `rsync -a --exclude=/target --exclude=/.git` command `scripts/seal.sh`
# step (a) uses) into a private `mktemp -d` scratch dir, mutates ONLY
# selftest-prefixed fixtures under the DISPOSABLE source copy's own
# `gates/receipts/gate-ll-9/` + `state/loomlattice/` (removed on EXIT by
# exact name, mirroring `scripts/security-gate-selftest.sh`'s own
# discipline — never a blanket `rm -rf` of either directory), removes its
# own copies on EXIT, and (checks 3/4, r3) additionally uses its own
# throwaway `mktemp -d` copies/dirs OUTSIDE the shared `copy_dir` (tracked
# in `MUTATION_COPY_DIRS`, `rm -rf` on EXIT) to inject a symlink WITHOUT
# ever risking the production `gates/receipts/` tree's P0-P7 seal receipts.
# Check 3 is an end-to-end `scripts/seal.sh` run against a briefly-symlinked
# `state/loomlattice/` inside the disposable source copy, safe because
# that directory is confirmed empty and non-symlinked first and is restored
# byte-for-byte. An ungraceful termination can leave only private `/tmp`
# copies. Still
# targets the EXACT leaks Finding 2/3 name, not a full, slow end-to-end
# `scripts/seal.sh` run through all 14 hermetic gates for every check.
#
# P8 remediation r4 (Finding 1): checks 4/5 below now exercise
# `ll_find_symlinks_under` (`scripts/gate-common.sh`), which replaced the
# prior six-name-allowlist `ll_find_load_bearing_symlinks` — see that
# helper's own doc comment and `scripts/seal.sh`'s header for the full
# rationale (the six-name list missed `.cargo/`/`Cargo.lock`/
# `rust-toolchain.toml`/`deny.toml`, every one of them a real cargo/
# toolchain/lint INPUT the copy's own `cargo build`/`test`/`run` subprocess
# reads). Check 6 (new) proves the concrete before/after: a symlinked
# `.cargo/` planted into a throwaway copy was invisible to the OLD
# six-name scope (reproduced inline, read-only, purely for this proof — the
# vulnerable function itself was removed from production, not kept around)
# and is caught by the NEW whole-tree scan.
#
# What this proves, concretely: (1) a receipt dropped into the SOURCE repo
# AFTER the copy is taken is filesystem-absent from the copy; (2) running
# `security-gate.sh` delegated to the copy (exactly as `scripts/seal.sh`
# step (e) now does) returns an IDENTICAL verdict before and after that
# same source-repo mutation, while running `security-gate.sh` DIRECTLY
# against the (now-mutated) source repo observes the mutation and flips to
# PASS — the positive control proving the mutation was real and
# load-bearing, not merely inert; (3) `scripts/seal.sh` itself refuses,
# fast, when the real `state/loomlattice/` subtree is a symlink; (4) the
# shared `ll_find_symlinks_under` scan (`scripts/gate-common.sh`)
# `scripts/seal.sh` step (a.1) calls detects a symlinked `gates/receipts`
# subtree planted into a throwaway copy; (5) that same scan does NOT flag
# the clean disposable copy — the mechanism is not merely broken-closed.
#
# Exit codes (matches this repo's established `*-selftest.sh` convention):
# 0 = PASS; 1 = FAIL (a Finding 2/3 leak is still present); 2 = BLOCKED (a
# prerequisite — rsync/jq/python3+fable_chain.py, or a pre-existing real
# GATE-LL-9 receipt this selftest must not disturb — was unavailable).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
isolation_marker="$ROOT_DIR/state/.ll-selftest-isolated-root"
if [ "${LL_SELFTEST_ISOLATED_ROOT:-}" != "$ROOT_DIR" ] \
  || [ ! -f "$isolation_marker" ] \
  || [ -L "$isolation_marker" ] \
  || [ "$(cat "$isolation_marker" 2>/dev/null)" != "$ROOT_DIR" ]; then
  exec "$ROOT_DIR/scripts/selftest-isolated-copy.sh" "scripts/seal-hermetic-selftest.sh" "$@"
fi
cd "$ROOT_DIR" || exit 2
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

GATE9_DIR="$ROOT_DIR/gates/receipts/gate-ll-9"
SHO_STATE_DIR="$ROOT_DIR/state/loomlattice"

total_checks=0
failed_checks=0
blocked_checks=0

report() {
  local name="$1" rc="$2" message="$3"
  total_checks=$((total_checks + 1))
  case "$rc" in
    0) ll_log "seal-hermetic-selftest" "PASS  ${name} — ${message}" ;;
    1) ll_log "seal-hermetic-selftest" "FAIL  ${name} — ${message}"; failed_checks=$((failed_checks + 1)) ;;
    *) ll_log "seal-hermetic-selftest" "BLOCKED ${name} — ${message}"; blocked_checks=$((blocked_checks + 1)) ;;
  esac
}

gate9_dir_preexisted=0
[ -d "$GATE9_DIR" ] && gate9_dir_preexisted=1
copy_dir=""
SELFTEST_FIXTURES=()
# P8 remediation r3 (Finding 3/4): throwaway `mktemp -d` copies some NEW
# checks below make entirely for THEMSELVES (never the shared `copy_dir`
# above, so they can never disturb checks 1/2's own assumptions about it),
# always `rm -rf` on EXIT.
MUTATION_COPY_DIRS=()
# P8 remediation r3 (Finding 4 item (b)): tracks whether the disposable
# source copy's `state/loomlattice/` has been temporarily swapped for a symlink
# by one specific new check below (which only ever does this to a
# directory it has first confirmed is real, empty, and non-symlinked), and
# where the original (empty) directory was moved to, so `cleanup` below can
# unconditionally restore it byte-for-byte even on an interrupted run — the
# check itself also restores it immediately after its own assertion, this
# is the fail-safe second layer.
state_loomlattice_swapped=0
state_loomlattice_backup=""

cleanup() {
  local f
  for f in "${SELFTEST_FIXTURES[@]:-}"; do
    [ -n "$f" ] && rm -f "$f"
  done
  if [ "$gate9_dir_preexisted" -eq 0 ] && [ -d "$GATE9_DIR" ]; then
    rmdir "$GATE9_DIR" 2>/dev/null
  fi
  if [ -n "$copy_dir" ]; then
    rm -rf "$copy_dir"
  fi
  for f in "${MUTATION_COPY_DIRS[@]:-}"; do
    [ -n "$f" ] && rm -rf "$f"
  done
  if [ "$state_loomlattice_swapped" -eq 1 ]; then
    rm -f "$SHO_STATE_DIR"
    if [ -n "$state_loomlattice_backup" ] && [ -d "$state_loomlattice_backup" ]; then
      mv "$state_loomlattice_backup" "$SHO_STATE_DIR"
    else
      mkdir -p "$SHO_STATE_DIR"
    fi
  fi
}
trap cleanup EXIT

echo "== seal-hermetic-selftest (Finding-2 adversarial proof) =="

if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
  report "prereq_gate9_dir_empty" 2 "gates/receipts/gate-ll-9/ already holds a real (non-selftest) receipt; this selftest requires it empty to observe a clean before/after — skipping"
  echo "== seal-hermetic-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="
  echo "== seal-hermetic-selftest: BLOCKED =="
  exit 2
fi
if ! ll_have_cmd rsync; then
  report "prereq_rsync" 2 "rsync not on PATH"
  echo "== seal-hermetic-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="
  echo "== seal-hermetic-selftest: BLOCKED =="
  exit 2
fi

# ── (a) take the SAME copy scripts/seal.sh's own step (a) takes ──────────
scratch_root="${TMPDIR:-/tmp}"
copy_dir="$(mktemp -d "$scratch_root/ll-seal-hermetic-selftest.XXXXXXXX" 2>/dev/null)"
if [ -z "$copy_dir" ] || [ ! -d "$copy_dir" ]; then
  report "copy_taken" 2 "mktemp failed under '$scratch_root'"
  echo "== seal-hermetic-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="
  echo "== seal-hermetic-selftest: BLOCKED =="
  exit 2
fi
if ! rsync -a --exclude=/target --exclude=/.git "$ROOT_DIR/" "$copy_dir/"; then
  report "copy_taken" 2 "rsync into '$copy_dir' failed"
  echo "== seal-hermetic-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="
  echo "== seal-hermetic-selftest: BLOCKED =="
  exit 2
fi
report "copy_taken" 0 "$ROOT_DIR -> $copy_dir (target/ + .git/ excluded, identical to scripts/seal.sh step (a))"

# ── check 1: filesystem-level — a receipt dropped into the SOURCE repo
#      AFTER the copy was taken must never appear inside the copy ────────
chk_post_copy_source_receipt_invisible_to_copy() {
  local marker="$GATE9_DIR/GATE-LL-9-selftest-hermetic-marker.json"
  mkdir -p "$GATE9_DIR"
  printf '{"marker":"selftest-should-never-appear-in-copy"}\n' >"$marker"
  SELFTEST_FIXTURES+=("$marker")
  if [ -f "$copy_dir/gates/receipts/gate-ll-9/GATE-LL-9-selftest-hermetic-marker.json" ]; then
    report "post_copy_source_receipt_invisible_to_copy" 1 \
      "a marker written to the SOURCE repo AFTER the copy was taken is visible inside the copy — the copy is not actually hermetic"
  else
    report "post_copy_source_receipt_invisible_to_copy" 0 \
      "a receipt dropped into the SOURCE repo after the copy was taken is absent from the copy, as required"
  fi
  rm -f "$marker"
}

# ── check 2 (the headline proof): security-gate.sh delegated to the copy
#      (exactly as scripts/seal.sh step (e) now does) is immune to a
#      source-repo mutation performed after the copy is taken, while a
#      direct run against the (now-mutated) source repo observes it ──────
chk_security_gate_delegated_to_copy_is_immune_to_source_mutation() {
  if ! ll_have_cmd python3 || [ ! -f "$ROOT_DIR/scripts/fable_chain.py" ]; then
    report "security_gate_delegated_to_copy_is_immune_to_source_mutation" 2 "python3 or scripts/fable_chain.py is unavailable"
    return
  fi

  local before before_rc
  before="$(
    cd "$copy_dir" || exit 2
    RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" CARGO_TARGET_DIR="$copy_dir/target" \
      bash "$copy_dir/scripts/security-gate.sh" 2>&1
  )"
  before_rc=$?

  # Mutate the SOURCE repo: a fully self-consistent, well-formed PASS
  # receipt + PASS verdict artifact — the exact shape that WOULD flip a
  # naive, ROOT_DIR-reading check from refuse to pass.
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-hermetic-mutation.md"
  mkdir -p "$SHO_STATE_DIR"
  printf 'SELFTEST FIXTURE (seal-hermetic-selftest.sh) — never a real judgment.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$artifact"
  SELFTEST_FIXTURES+=("$artifact")
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-hermetic-mutation.json"
  # Minted via the ONE fable gate-lineage writer (S1009370 Path C), chained
  # off the REAL GATE-LL-7 receipt — the exact shape the production gate's
  # (b.4) fable-verify + lineage-pin accepts, so the direct-against-source
  # positive control below genuinely flips to PASS.
  local gate7_receipt reviewed_tree_sha256
  gate7_receipt="$(find "$ROOT_DIR/gates/receipts/gate-ll-7" -maxdepth 1 -name '*-pass.json' 2>/dev/null | sort | tail -1)"
  if [ -z "$gate7_receipt" ]; then
    report "security_gate_delegated_to_copy_is_immune_to_source_mutation" 2 "no GATE-LL-7 pass receipt found to chain the fixture off"
    return
  fi
  reviewed_tree_sha256="$(python3 "$ROOT_DIR/scripts/security_tree_digest.py" "$ROOT_DIR" 2>/dev/null)"
  if [ -z "$reviewed_tree_sha256" ]; then
    report "security_gate_delegated_to_copy_is_immune_to_source_mutation" 2 "security tree digest could not be computed"
    return
  fi
  rm -f "$receipt"
  if ! python3 "$ROOT_DIR/scripts/fable_chain.py" mint \
    --id "GATE-LL-9-9998" \
    --ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --actor "seal-hermetic-selftest.sh (adversarial fixture, never a real judgment)" \
    --action "GATE-LL-9:security-seal" --permission-class read --verdict pass \
    --gate GATE-LL-9 --phase P8 \
    --hash-method "sha256(hex) of json.dumps(this object minus hash_self, indent=2, insertion-order, ensure_ascii=False, no trailing newline); hash_prev = predecessor hash_self (GATE-LL-7) — selftest fixture" \
    --hash-prev-from "$gate7_receipt" \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=selftest headless judge" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-hermetic-mutation.md" \
    --evidence "live_cross_family_sho_sha256=$sha256" \
    --evidence "reviewed_tree_sha256=$reviewed_tree_sha256" \
    --out "$receipt" >/dev/null 2>&1; then
    report "security_gate_delegated_to_copy_is_immune_to_source_mutation" 2 "fable_chain.py mint failed"
    return
  fi
  SELFTEST_FIXTURES+=("$receipt")

  # Positive control: run DIRECTLY against the now-mutated SOURCE repo —
  # this MUST observe the mutation (proves it is real and load-bearing,
  # not inert).
  local direct_rc
  bash "$ROOT_DIR/scripts/security-gate.sh" >/dev/null 2>&1
  direct_rc=$?

  # The actual guarantee: run again against the COPY — unchanged since
  # step (a) above, never re-synced — and require it byte-identical to
  # $before.
  local after after_rc
  after="$(
    cd "$copy_dir" || exit 2
    RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" CARGO_TARGET_DIR="$copy_dir/target" \
      bash "$copy_dir/scripts/security-gate.sh" 2>&1
  )"
  after_rc=$?

  if [ "$direct_rc" -eq 0 ] && [ "$before_rc" -ne 0 ] && [ "$after_rc" -eq "$before_rc" ] && [ "$after" = "$before" ]; then
    report "security_gate_delegated_to_copy_is_immune_to_source_mutation" 0 \
      "direct-against-source run observed the mutation (exit=0 PASS); the copy-delegated run stayed byte-identical before/after (exit=$before_rc, unchanged) — the copy is immune to post-copy source mutation"
  else
    report "security_gate_delegated_to_copy_is_immune_to_source_mutation" 1 \
      "expected direct_rc=0 (mutation observed directly against source) and before_rc==after_rc with identical output (copy unaffected); got direct_rc=$direct_rc before_rc=$before_rc after_rc=$after_rc"
  fi
}

# ── check 3 (P8 remediation r3, Finding 4 item (b), headline end-to-end
#      proof): `scripts/seal.sh` ITSELF refuses, fast (before ever reaching
#      the 14-gate hermetic stack), when the SOURCE repo's own
#      `state/loomlattice/` subtree is itself a symlink — the exact
#      ancestor `security-gate.sh`'s own source-pointer resolution walks,
#      and the exact shape confirmed live against this repo before this
#      fix (the rsync'd copy silently preserved the symlink, still pointing
#      outside; `security-gate.sh` delegated to that copy then reached a
#      real PASS on a forged, outside artifact). Runs against the disposable
#      `$ROOT_DIR/state/loomlattice/` — safe because that directory is
#      required to be a real, EMPTY, non-symlink directory before this
#      check ever swaps it (checked below, BLOCKED rather than assumed),
#      and is restored byte-for-byte immediately after this check's own
#      assertion, with the shared `cleanup` trap as a second, unconditional
#      restore layer even on an interrupted run. ───────────────────────────
chk_seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree() {
  if [ -L "$SHO_STATE_DIR" ] || [ ! -d "$SHO_STATE_DIR" ]; then
    report "seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree" 2 \
      "state/loomlattice/ is not a plain, real directory right now (already a symlink, or missing) — refusing to swap it for this check"
    return
  fi
  if [ -n "$(find "$SHO_STATE_DIR" -mindepth 1 2>/dev/null)" ]; then
    report "seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree" 2 \
      "state/loomlattice/ is not empty right now — refusing to swap it for this check (this selftest only ever swaps an EMPTY directory, to keep the backup/restore trivial and risk-free)"
    return
  fi

  local outside_dir
  outside_dir="$(mktemp -d "$scratch_root/ll-seal-hermetic-selftest-outside.XXXXXXXX" 2>/dev/null)"
  if [ -z "$outside_dir" ]; then
    report "seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree" 2 "mktemp failed"
    return
  fi
  MUTATION_COPY_DIRS+=("$outside_dir")
  printf 'FORGED — outside repo, seal-hermetic-selftest.sh Finding-3 proof.\n' >"$outside_dir/marker.md"

  state_loomlattice_backup="$(mktemp -d "$scratch_root/ll-seal-hermetic-selftest-state-backup.XXXXXXXX" 2>/dev/null)"
  if [ -z "$state_loomlattice_backup" ]; then
    report "seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree" 2 "mktemp failed for the restore backup"
    return
  fi
  rmdir "$state_loomlattice_backup"
  mv "$SHO_STATE_DIR" "$state_loomlattice_backup"
  ln -s "$outside_dir" "$SHO_STATE_DIR"
  state_loomlattice_swapped=1

  local out rc
  out="$(RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" CARGO_TARGET_DIR="$ROOT_DIR/target" bash "$ROOT_DIR/scripts/seal.sh" 2>&1)"
  rc=$?

  # Restore immediately — not only relying on the EXIT trap — so every
  # later check in this same run sees the real directory back in place.
  rm -f "$SHO_STATE_DIR"
  mv "$state_loomlattice_backup" "$SHO_STATE_DIR"
  state_loomlattice_swapped=0
  state_loomlattice_backup=""

  if [ "$rc" -eq 2 ] && printf '%s' "$out" | grep -qF "hermetic-copy symlink sanitization" && printf '%s' "$out" | grep -qF "state/loomlattice"; then
    report "seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree" 0 \
      "scripts/seal.sh exit=$rc, refused at step (a.1) naming the symlinked state/loomlattice subtree, before ever reaching the 14-gate hermetic stack"
  else
    report "seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree" 1 \
      "expected exit=2 naming state/loomlattice's symlink at step (a.1), got exit=$rc: $out"
  fi
}

# ── check 4 (P8 remediation r3, Finding 4 item (a)): a symlinked
#      `gates/receipts` subtree PLANTED INTO A THROWAWAY COPY (never the
#      disposable source copy's `gates/receipts/`, which mirrors the P0-P7 seal
#      receipt — swapping that live directory the way check 3 safely swaps
#      the EMPTY `state/loomlattice/` would risk far more for no additional
#      proof) is detected by `ll_find_symlinks_under`
#      (`scripts/gate-common.sh`) — the EXACT function `scripts/seal.sh`'s
#      own step (a.1) calls against its copy, applied here to a copy built
#      by the IDENTICAL `rsync -a --exclude=/target --exclude=/.git`
#      invocation. Proving the shared function catches the injected symlink
#      here is proving step (a.1) would have refused via the byte-identical
#      code path, without ever touching the real receipts tree. ──────────
chk_hermetic_copy_symlinked_gates_receipts_subtree_is_detected() {
  local mutation_copy
  mutation_copy="$(mktemp -d "$scratch_root/ll-seal-hermetic-selftest-mutation.XXXXXXXX" 2>/dev/null)"
  if [ -z "$mutation_copy" ]; then
    report "hermetic_copy_symlinked_gates_receipts_subtree_is_detected" 2 "mktemp failed"
    return
  fi
  MUTATION_COPY_DIRS+=("$mutation_copy")
  if ! rsync -a --exclude=/target --exclude=/.git "$ROOT_DIR/" "$mutation_copy/"; then
    report "hermetic_copy_symlinked_gates_receipts_subtree_is_detected" 2 "rsync into '$mutation_copy' failed"
    return
  fi
  # Mutate the COPY only — never the source.
  rm -rf "$mutation_copy/gates/receipts"
  ln -s /etc "$mutation_copy/gates/receipts"

  local hits
  hits="$(ll_find_symlinks_under "$mutation_copy")"
  if printf '%s' "$hits" | grep -qF "$mutation_copy/gates/receipts ->"; then
    report "hermetic_copy_symlinked_gates_receipts_subtree_is_detected" 0 \
      "the symlinked gates/receipts subtree planted into the COPY was detected and named — the exact scan scripts/seal.sh step (a.1) runs; before this fix it would have gone through unnoticed"
  else
    report "hermetic_copy_symlinked_gates_receipts_subtree_is_detected" 1 \
      "expected a hit naming '$mutation_copy/gates/receipts', got: '$hits'"
  fi
}

# ── check 5 (Goodhart guard, positive control paired with checks 3/4/6): the
#      REAL, clean copy already taken above (this script's own step (a),
#      identical to scripts/seal.sh's own step (a)) carries no symlink
#      anywhere — the mechanism does not over-refuse a genuinely clean
#      tree. ─────────────────────────────────────────────────────────────
chk_clean_copy_has_no_load_bearing_symlinks() {
  local hits
  hits="$(ll_find_symlinks_under "$copy_dir")"
  if [ -z "$hits" ]; then
    report "clean_copy_has_no_load_bearing_symlinks" 0 \
      "no symlink found anywhere in the clean disposable rsync copy — scripts/seal.sh's own step (a.1) would pass this same copy through to step (b)"
  else
    report "clean_copy_has_no_load_bearing_symlinks" 1 "expected no hits in the clean copy, got: '$hits'"
  fi
}

# ── check 6 (P8 remediation r4, Finding 1 — the concrete before/after
#      proof this remediation exists to demonstrate): a symlinked
#      `.cargo/` subtree PLANTED INTO A THROWAWAY COPY (never the real
#      `.cargo/` at the repo root, whose real `config.toml` is P8-r1
#      load-bearing for the whole workspace test suite — see that file's
#      own header) — a real cargo-INPUT surface `seal.sh`'s own `cargo
#      build`/`test`/`run` subprocess reads from inside the copy.
#      "BEFORE" (`ll_load_bearing_paths_pre_r4_reproduction`, a read-only
#      REPRODUCTION of the exact six-name list the real
#      `ll_load_bearing_paths` used to return before P8 r4 removed it —
#      never re-added to production, defined here ONLY for this
#      comparison): `.cargo` is not one of the six names and is not nested
#      under any of them, so the OLD scan (reproduced inline against the
#      SAME fixture below) reports NOTHING for this exact symlink — the
#      bypass this finding names, concretely reproduced. "AFTER": the
#      REAL, current `ll_find_symlinks_under` (`scripts/gate-common.sh`)
#      scans the whole copy and reports it. ──────────────────────────────
ll_load_bearing_paths_pre_r4_reproduction() {
  printf '%s\n' gates scripts state crates justfile Cargo.toml
}

chk_hermetic_copy_symlinked_dot_cargo_is_detected() {
  local mutation_copy
  mutation_copy="$(mktemp -d "$scratch_root/ll-seal-hermetic-selftest-dotcargo.XXXXXXXX" 2>/dev/null)"
  if [ -z "$mutation_copy" ]; then
    report "hermetic_copy_symlinked_dot_cargo_is_detected" 2 "mktemp failed"
    return
  fi
  MUTATION_COPY_DIRS+=("$mutation_copy")
  if ! rsync -a --exclude=/target --exclude=/.git "$ROOT_DIR/" "$mutation_copy/"; then
    report "hermetic_copy_symlinked_dot_cargo_is_detected" 2 "rsync into '$mutation_copy' failed"
    return
  fi
  # Mutate the COPY only — never the source. `.cargo/config.toml`'s own
  # `[env] RUST_TEST_THREADS` demonstrably steers gate behavior (that
  # file's own header); a symlinked `.cargo/` pointed at attacker-chosen
  # content is exactly the shape Finding 1 names.
  rm -rf "$mutation_copy/.cargo"
  ln -s /etc "$mutation_copy/.cargo"

  # BEFORE: reproduce the OLD, six-name-scoped scan inline against this
  # SAME fixture and confirm it reports NOTHING for the injected symlink —
  # `.cargo` is provably outside its six-name list.
  local pre_r4_hits post_r4_hits
  local lb lb_path
  pre_r4_hits=""
  while IFS= read -r lb; do
    lb_path="$mutation_copy/$lb"
    [ -e "$lb_path" ] || [ -L "$lb_path" ] || continue
    if [ -L "$lb_path" ]; then
      pre_r4_hits="$pre_r4_hits$lb_path -> $(readlink "$lb_path")"$'\n'
    fi
  done < <(ll_load_bearing_paths_pre_r4_reproduction)

  # AFTER: the REAL, current, production scan.
  post_r4_hits="$(ll_find_symlinks_under "$mutation_copy")"

  if [ -z "$pre_r4_hits" ] && printf '%s' "$post_r4_hits" | grep -qF "$mutation_copy/.cargo ->"; then
    report "hermetic_copy_symlinked_dot_cargo_is_detected" 0 \
      "BEFORE (six-name scope, reproduced inline): 0 hits for the injected .cargo symlink (the exact Finding-1 bypass); AFTER (ll_find_symlinks_under, current production code): hit reported and named — the fix closes the gap"
  else
    report "hermetic_copy_symlinked_dot_cargo_is_detected" 1 \
      "expected pre-r4-reproduction to miss it (0 hits) and the current scan to catch it; got pre='$pre_r4_hits' post='$post_r4_hits'"
  fi
}

# NOTE ON ORDER: check 3 below swaps the disposable `state/loomlattice/` for a
# symlink and requires it EMPTY first — it MUST run before check 2, which
# leaves its own fixture inside `state/loomlattice/` until this script's
# EXIT trap (by design: check 2 is testing that a source mutation PERSISTS
# unread by the copy, so it cannot clean up eagerly the way check 1 does).
chk_post_copy_source_receipt_invisible_to_copy
chk_seal_refuses_when_source_state_loomlattice_is_a_symlinked_subtree
chk_security_gate_delegated_to_copy_is_immune_to_source_mutation
chk_hermetic_copy_symlinked_gates_receipts_subtree_is_detected
chk_hermetic_copy_symlinked_dot_cargo_is_detected
chk_clean_copy_has_no_load_bearing_symlinks

# CHECK: `at_seal_test_count` must SUM every crate's `test result:` line, not
#        report the last one.
#
#   BEFORE (r5 follow-up, reproduced inline): the shipped shape was
#     `... | grep -oE '[0-9]+ passed' | tail -1 | grep -oE '^[0-9]+'`
#   which, on a real 18-crate workspace run, recorded 146 (the last crate) as
#   the seal's test count while 6975 tests actually passed — a receipt field
#   wrong by ~48x, in the very field whose comment claimed to close the P5
#   receipt-vs-tree-drift scar. Caught in the main loop before seal.sh had ever
#   minted a receipt.
#
#   AFTER: an awk summation over every `test result:` line.
#
# Asserted BEHAVIOURALLY (both shapes run against one synthetic multi-crate
# transcript, so the BEFORE shape demonstrably lies) and STRUCTURALLY (seal.sh's
# source must no longer carry the `tail -1` shape), so a silent revert fails
# this check rather than quietly re-minting a false count.
chk_at_seal_test_count_sums_all_crates() {
  local fixture before after
  fixture="$(
    cat <<'TRANSCRIPT'
     Running unittests src/lib.rs (target/debug/deps/ll_core-aaaaaaaa)

running 100 tests
test result: ok. 100 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s

     Running unittests src/lib.rs (target/debug/deps/ll_gate-bbbbbbbb)

running 6729 tests
test result: ok. 6729 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 1.20s

     Running unittests src/lib.rs (target/debug/deps/ll_evolution-cccccccc)

running 146 tests
test result: ok. 146 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.30s
TRANSCRIPT
  )"

  # BEFORE: the exact pre-fix pipeline, reproduced inline.
  before="$(printf '%s\n' "$fixture" | grep -oE '[0-9]+ passed' | tail -1 | grep -oE '^[0-9]+')"
  # AFTER: the exact production summation now in scripts/seal.sh.
  after="$(printf '%s\n' "$fixture" |
    awk '$1 == "test" && $2 == "result:" { passed += $4; seen += 1 } END { if (seen > 0) print passed }')"

  if [ "$before" != "146" ]; then
    report "at_seal_test_count_sums_all_crates" 2 \
      "could not reproduce the pre-fix shape against the fixture (got '$before', expected the last crate's 146) — fixture drifted"
    return
  fi
  if [ "$after" != "6975" ]; then
    report "at_seal_test_count_sums_all_crates" 1 \
      "the production summation returned '$after', not the true workspace total 6975 (100 + 6729 + 146)"
    return
  fi
  # Structural pins run against a CODE-ONLY view: full-line comments are
  # stripped first. Without this, seal.sh's own comment documenting the
  # pre-fix `tail -1` shape trips the very pin that forbids it — an honest
  # write-up of a bug necessarily contains that bug's signature. (Observed
  # live: this check failed on its first run for exactly that reason, which
  # is also the proof that the pin is non-vacuous.)
  local seal_code
  seal_code="$(grep -vE '^[[:space:]]*#' "$ROOT_DIR/scripts/seal.sh")"

  if printf '%s\n' "$seal_code" | grep -qF "grep -oE '[0-9]+ passed' | tail -1"; then
    report "at_seal_test_count_sums_all_crates" 1 \
      "scripts/seal.sh still carries the last-crate-only 'tail -1' shape in CODE — the fix was reverted"
    return
  fi
  if ! printf '%s\n' "$seal_code" | grep -qF 'passed += $4; seen += 1'; then
    report "at_seal_test_count_sums_all_crates" 1 \
      "scripts/seal.sh no longer carries the awk summation over 'test result:' lines"
    return
  fi
  report "at_seal_test_count_sums_all_crates" 0 \
    "BEFORE (pre-fix shape, reproduced inline): reported 146, the last crate alone; AFTER (current production summation): 6975 across 3 crates — and scripts/seal.sh carries the summation, not the 'tail -1' shape"
}

chk_at_seal_test_count_sums_all_crates

# CHECK: a failing `cargo test` at seal time must REFUSE the seal, never yield a
#        plausible count. The pre-fix shape piped cargo into grep, so `$?`
#        belonged to the last pipe stage and cargo's failure was discarded.
#        Asserted structurally: the count must be captured by a bare command
#        substitution whose status IS cargo's, and that status must be checked.
chk_at_seal_test_count_is_fail_closed() {
  # Code-only view, for the same reason documented in the check above.
  local seal_code
  seal_code="$(grep -vE '^[[:space:]]*#' "$ROOT_DIR/scripts/seal.sh")"

  if printf '%s\n' "$seal_code" | grep -qE 'cargo test --workspace --lib 2>/dev/null \| grep'; then
    report "at_seal_test_count_is_fail_closed" 1 \
      "scripts/seal.sh still pipes 'cargo test' into grep in CODE, so a failing test run cannot be detected (\$? belongs to the pipe's last stage)"
    return
  fi
  if ! printf '%s\n' "$seal_code" | grep -qF 'at_seal_test_rc=$?'; then
    report "at_seal_test_count_is_fail_closed" 1 \
      "scripts/seal.sh does not capture the exit status of its 'cargo test --workspace --lib' run"
    return
  fi
  if ! printf '%s\n' "$seal_code" | grep -qF 'SealRefused — step (f) at_seal_test_count'; then
    report "at_seal_test_count_is_fail_closed" 1 \
      "scripts/seal.sh captures the cargo exit status but does not SealRefuse on a non-zero one"
    return
  fi
  report "at_seal_test_count_is_fail_closed" 0 \
    "the count is captured by a bare command substitution (status == cargo's), the status is checked, and a non-zero exit is SealRefused"
}

chk_at_seal_test_count_is_fail_closed

echo "== seal-hermetic-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="

if [ "$failed_checks" -gt 0 ]; then
  echo "== seal-hermetic-selftest: FAIL =="
  exit 1
elif [ "$blocked_checks" -gt 0 ]; then
  echo "== seal-hermetic-selftest: BLOCKED =="
  exit 2
else
  echo "== seal-hermetic-selftest: PASS =="
  exit 0
fi
