#!/usr/bin/env bash
# scripts/seal.sh — GATE-LL-SEAL assembler (P8-3), filling the W-shared skeleton.
# SAFETY-CLASS: build — a REAL (non-`--check`) run copies this repo's current
# working tree into a fresh scratch directory (never `git clone`: HEAD stays
# pinned per CONDUCT amendment A2 — this dirty tree has no commit to clone
# from) and runs the hermetic gate stack inside that copy with its OWN
# `CARGO_TARGET_DIR`, never touching this repo's own `./target`. It never
# contacts a live habitat service, never touches devenv/zellij, and never
# writes `factory.authorize.*` (read-never-write).
#
# Finding 2 remediation (P8 r2): EVERY prerequisite check below — the
# per-gate receipt-presence glob, the `lattice receipt verify --chain` loop,
# and the GATE-LL-9 `security-gate.sh` delegation — resolves its receipts
# tree and its `security-gate.sh` invocation relative to `$copy_dir`, never
# `$ROOT_DIR`, once the copy exists. The prior shape read `$ROOT_DIR`'s own
# `gates/receipts/` and invoked `$ROOT_DIR/scripts/security-gate.sh`
# directly from ALL THREE steps even while nominally "inside the copy",
# which meant a host-side mutation of the SOURCE repo made AFTER the copy
# was taken (e.g. dropping a receipt in, or editing
# `state/loomlattice/sho-p8-*.md`) could satisfy a prerequisite the sealed
# copy itself never actually contained — defeating the entire point of
# copying the tree in the first place. `scripts/seal-hermetic-selftest.sh`
# proves this structurally: it mutates the SOURCE repo mid-run (after the
# copy is taken, before the assembler reads that prerequisite) and asserts
# the run's outcome is unaffected by that mutation.
#
# Finding 3 remediation (P8 r3): "hermetic" mechanically guarantees ONE MORE
# thing as of this fix — step (a.1) below scans the FRESH copy for a
# symlink and REFUSES (exit 2, `SealRefused`, naming the offending link and
# its target) before step (b) even runs, let alone (c)/(d)/(e). `rsync -a`
# (never `--copy-links`/`-L`, which would silently DEREFERENCE a hostile
# symlink into real file content and hide the attack entirely — this
# script never does that) PRESERVES symlinks as symlinks in the copy, so
# WITHOUT step (a.1) a pre-existing symlinked subtree in the SOURCE repo
# (e.g. a symlinked `gates/receipts` or `state/loomlattice`) would make the
# "hermetic" copy an ALIAS back to outside content for every one of steps
# (c)/(d)/(e)'s reads — defeating the Finding-2 remediation above just as
# thoroughly as the original leak did, just one layer earlier. Verified
# live against this exact repo before this fix (a symlinked
# `state/loomlattice` survived the rsync into the copy unchanged, still
# pointing outside) and confirmed closed after it
# (`scripts/seal-hermetic-selftest.sh`'s own checks).
#
# P8 remediation r4 (Finding 1): step (a.1) originally scoped its scan to
# six named repo-root paths (`ll_load_bearing_paths`, since removed) on the
# theory that "nothing outside these six is read by
# security-gate.sh/seal.sh's own gate/receipt/verdict logic" — true of
# those two SCRIPTS' own direct reads, false of the `cargo build`/`test`/
# `run` SUBPROCESS step (c)/(d)/(e) below invoke INSIDE the very same copy:
# cargo itself reads `.cargo/config.toml`, `Cargo.lock`, and
# `rust-toolchain.toml`, and `deny.toml` feeds `just gate`'s cargo-deny
# rung — none of which were in the six-name list, so a symlinked
# `.cargo/`/`Cargo.lock`/`rust-toolchain.toml`/`deny.toml` could still
# steer the "hermetic" copy's own build/test/lint behavior entirely
# unscanned. Step (a.1) now calls `ll_find_symlinks_under` instead
# (`scripts/gate-common.sh`), which scans the WHOLE copy for ANY symlink —
# the only things pruned from the scan are `target/` and `.git/`, which
# `rsync`'s own `--exclude=/target --exclude=/.git` above already keeps
# out of the copy entirely and which cannot themselves be gate/build INPUTS
# (`target/` is build OUTPUT, written after this scan runs; `.git/` is
# never copied at all) — so nothing that can influence a verdict is left
# unscanned, and no per-input allowlist is left to silently rot the next
# time cargo/rustup grows a new config surface this script has not been
# told about.
#
# Real shape (SPEC_p6-p8-completion-and-seal_LL20260707.md §3, P8-3): in the
# copy, run (1) every entry of `gates/gate-map.snapshot.toml`'s
# `[mvp].hermetic_gates` (14 gates, each individually invocable — see the
# `GATE_IDS`/`gate_receipts_glob`/`gate_test_filter` table below), (2)
# `scripts/fable_chain.py verify` over the campaign's fable gate lineage
# (S1009370 Path C, Luke @ 0.A: the canonical P0-P8 gate seals are ONE
# hand-minted `fable.receipt.v1` hash forest — never the separate
# `lattice.receipt.v1` runtime system, whose binary verifier refuses every
# P0-P7 receipt on this tree by schema), (3) confirm a GATE-LL-9 security
# verdict receipt is present and PASS (delegated to
# `scripts/security-gate.sh` — this script never grades security itself), then
# (4) mint exactly one GATE-LL-SEAL receipt through `scripts/fable_chain.py
# mint` (the ONE fable gate-lineage writer, chained off the real GATE-LL-8
# receipt's hash_self; never a second, hand-rolled hash-chaining mechanism).
# ANY step failing exits 2 (`SealRefused`), naming exactly which step
# failed — never a fabricated pass.
#
# Usage: scripts/seal.sh [--check | --dry-run] [--help]
#   --check     Preflight ONLY: confirms every tool this script needs is on
#               PATH and the fixed inputs it reads (the gate-map snapshot, the
#               receipts tree) exist and are sane. Makes NO working-tree copy,
#               runs NO cargo command, mints NOTHING. Exit 0 = ready to attempt
#               a real run; non-zero names the missing precondition.
#   --dry-run   Runs the working-tree copy and every hermetic-lane step
#               through the chain-verify and security-verdict checks, prints
#               exactly what WOULD be minted (gate id, action, verdict, the
#               A2 honesty-field evidence), then exits 0 WITHOUT ever invoking
#               `lattice receipt seal`.
#   (default)   The full assembler: every step above, including the mint.
#   --help      Print this message and exit 0.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

SNAPSHOT="$ROOT_DIR/gates/gate-map.snapshot.toml"
RECEIPTS_ROOT="$ROOT_DIR/gates/receipts"
SEAL_RECEIPTS_DIR="$RECEIPTS_ROOT/gate-ll-seal"
SEAL_GATE_ID="GATE-LL-SEAL"

usage() {
  cat <<'EOF'
scripts/seal.sh [--check | --dry-run] [--help]

  --check     Preflight only (tools + fixed inputs present); no tree copy,
              no cargo run, mints nothing.
  --dry-run   Runs the full hermetic stack + chain-verify + security-verdict
              check in a working-tree copy, prints the WOULD-mint receipt,
              never calls `fable_chain.py mint`.
  (default)   The full assembler, including the mint.
  --help      Print this message and exit 0.
EOF
}

mode="run"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check)
      mode="check"
      shift
      ;;
    --dry-run)
      mode="dry-run"
      shift
      ;;
    --help)
      usage
      exit 0
      ;;
    *)
      ll_log "seal" "FAIL — unrecognized argument '$1' (see --help)"
      usage
      exit 2
      ;;
  esac
done

# ── The [mvp].hermetic_gates inventory (gates/gate-map.snapshot.toml), in the
#    order that file declares them. Every real run walks exactly this list —
#    adding/removing a gate here without a matching snapshot edit is exactly
#    the drift `scripts/seal-reconcile.sh` (P8-8) exists to catch. ──────────
GATE_IDS=(
  "GATE-LL-0" "GATE-LL-SPIKE" "GATE-LL-1" "GATE-LL-2" "GATE-LL-3" "GATE-LL-4"
  "GATE-LL-OPS" "GATE-LL-NAV" "GATE-LL-6" "GATE-LL-7" "GATE-LL-8" "GATE-LL-9"
  "GATE-LL-RECEPTION" "GATE-LL-SEAL"
)

# gate_receipts_glob <gate-id>
# The mechanical, per-gate distinguishing signal this script can check
# WITHOUT re-deriving each gate's fixture/property-test breakdown by hand: has
# an earlier phase's seal already minted at least one `*-pass.json` (or, for
# the fixture-only GATE-LL-SPIKE, its capability receipts) under this gate's
# own `gates/receipts/**` subdirectory? Prints an empty string for an unknown
# id (never guesses a path).
gate_receipts_glob() {
  case "$1" in
    GATE-LL-0) printf '%s' "$RECEIPTS_ROOT/gate-ll-0/*-pass.json" ;;
    GATE-LL-SPIKE) printf '%s' "$RECEIPTS_ROOT/spike/*.receipt.json" ;;
    GATE-LL-1) printf '%s' "$RECEIPTS_ROOT/gate-ll-1/*-pass.json" ;;
    GATE-LL-2) printf '%s' "$RECEIPTS_ROOT/gate-ll-2/*-pass.json" ;;
    GATE-LL-3) printf '%s' "$RECEIPTS_ROOT/gate-ll-3/*-pass.json" ;;
    GATE-LL-4) printf '%s' "$RECEIPTS_ROOT/gate-ll-4/*-pass.json" ;;
    GATE-LL-OPS) printf '%s' "$RECEIPTS_ROOT/gate-ll-ops/*-pass.json" ;;
    GATE-LL-NAV) printf '%s' "$RECEIPTS_ROOT/gate-ll-nav/*-pass.json" ;;
    GATE-LL-6) printf '%s' "$RECEIPTS_ROOT/gate-ll-6/*-pass.json" ;;
    GATE-LL-7) printf '%s' "$RECEIPTS_ROOT/gate-ll-7/*-pass.json" ;;
    GATE-LL-8) printf '%s' "$RECEIPTS_ROOT/gate-ll-8/*-pass.json" ;;
    GATE-LL-9) printf '%s' "$RECEIPTS_ROOT/gate-ll-9/*-pass.json" ;;
    GATE-LL-RECEPTION) printf '%s' "$RECEIPTS_ROOT/gate-ll-reception/*-pass.json" ;;
    GATE-LL-SEAL) printf '%s' "$SEAL_RECEIPTS_DIR/*-pass.json" ;; # this run mints it
    *) printf '' ;;
  esac
}

# gate_test_filter <gate-id>
# The nearest concrete, individually-invocable check for a gate's owning
# crate(s) — a good-faith mapping from `gate-map.snapshot.toml`'s
# `hermetic_criteria` prose to what a `cargo test`/script invocation in THIS
# tree can run today, disclosed as exactly that: not a claim that every named
# criterion has its own isolated command (T8.4's own job, per the spec, is to
# refine this further). Prints an empty string for a gate with no standalone
# command of its own (its coverage rides GATE-LL-SEAL's own `just gate-stack`
# prerequisite step instead, per that row's comment).
gate_test_filter() {
  case "$1" in
    GATE-LL-0) printf '%s' "bash gates/gate-ll-0.sh" ;;
    GATE-LL-SPIKE) printf '' ;; # fixture-only; receipts glob above is the sole check
    GATE-LL-1) printf '%s' "cargo test -p ll-glass" ;;
    GATE-LL-2) printf '%s' "cargo test -p ll-loom -p ll-daemon" ;;
    GATE-LL-3) printf '%s' "cargo test -p ll-agent" ;;
    GATE-LL-4) printf '%s' "cargo test -p ll-comms" ;;
    GATE-LL-OPS) printf '%s' "cargo test -p ll-just -p ll-runbook -p ll-fabric" ;;
    GATE-LL-NAV) printf '%s' "cargo test -p ll-navigator -p ll-agent -p ll-cli" ;;
    GATE-LL-6) printf '%s' "cargo test -p ll-memory" ;;
    GATE-LL-7) printf '%s' "cargo test -p ll-router" ;;
    GATE-LL-8) printf '%s' "cargo test -p ll-daemon -p ll-cli" ;;
    GATE-LL-9) printf '%s' "cargo test -p ll-gate" ;;
    GATE-LL-RECEPTION) printf '%s' "cargo test -p ll-comms --test reception_hermetic" ;;
    # GATE-LL-SEAL's OWN row is the one that runs the full hermetic lane once
    # (4-stage cargo gate + GATE-LL-0 census + schema presence + mirror-
    # readonly + R2 deny) — every other gate above rides the SAME
    # `cargo test --workspace` this invokes, since they are all one fixture
    # suite; this row is what actually exercises it.
    GATE-LL-SEAL) printf '%s' "just gate-stack" ;;
    *) printf '' ;;
  esac
}

# ── --check: preflight only, no tree copy, no cargo, mints nothing ─────────
if [ "$mode" = "check" ]; then
  fail=0
  for tool in git rsync sha256sum cargo jq python3; do
    if ll_have_cmd "$tool"; then
      ll_log "seal" "PASS --check — '$tool' on PATH"
    else
      ll_log "seal" "FAIL --check — '$tool' not on PATH"
      fail=1
    fi
  done
  if [ -f "$SNAPSHOT" ]; then
    ll_log "seal" "PASS --check — gates/gate-map.snapshot.toml present"
  else
    ll_log "seal" "FAIL --check — gates/gate-map.snapshot.toml missing"
    fail=1
  fi
  if [ -d "$RECEIPTS_ROOT" ]; then
    ll_log "seal" "PASS --check — gates/receipts/ present"
  else
    ll_log "seal" "FAIL --check — gates/receipts/ missing"
    fail=1
  fi
  if [ ! -e "$SEAL_RECEIPTS_DIR" ] || [ -d "$SEAL_RECEIPTS_DIR" ]; then
    ll_log "seal" "PASS --check — gates/receipts/gate-ll-seal/ absent-or-a-directory (never a stray file)"
  else
    ll_log "seal" "FAIL --check — gates/receipts/gate-ll-seal/ exists but is not a directory"
    fail=1
  fi
  if [ "$fail" -ne 0 ]; then
    echo "== seal --check: FAIL =="
    exit 2
  fi
  echo "== seal --check: PASS (ready for a real run) =="
  exit 0
fi

# ── (a) working-tree copy (CONDUCT amendment A2: never `git clone` — HEAD is
#        pinned uncommitted, so there is no commit to clone from) ──────────
scratch_root="${TMPDIR:-/tmp}"
copy_dir="$(mktemp -d "$scratch_root/ll-seal.XXXXXXXX" 2>/dev/null)"
if [ -z "$copy_dir" ] || [ ! -d "$copy_dir" ]; then
  ll_log "seal" "SealRefused — step (a) working-tree-copy: mktemp failed under '$scratch_root'"
  exit 2
fi
cleanup_copy() {
  rm -rf "$copy_dir"
}
trap cleanup_copy EXIT

if ! rsync -a --exclude=/target --exclude=/.git "$ROOT_DIR/" "$copy_dir/"; then
  ll_log "seal" "SealRefused — step (a) working-tree-copy: rsync into '$copy_dir' failed"
  exit 2
fi
ll_log "seal" "PASS (a) working-tree-copy — $ROOT_DIR -> $copy_dir (target/ + .git/ excluded)"

# ── (a.1) Finding 3 (P8 r3) + Finding 1 (P8 r4) remediation: sanitize the
#        WHOLE copy for any symlink anywhere BEFORE any check below ever
#        reads it — see this script's own header for the full rationale and
#        exactly what "hermetic" now guarantees. ───────────────────────────
copy_symlinks="$(ll_find_symlinks_under "$copy_dir")"
if [ -n "$copy_symlinks" ]; then
  ll_log "seal" "SealRefused — step (a.1) hermetic-copy symlink sanitization: the copy carries a symlink, refused by design (never followed):"
  printf '%s\n' "$copy_symlinks" | sed 's/^/    /'
  exit 2
fi
ll_log "seal" "PASS (a.1) hermetic-copy symlink sanitization — no symlink found anywhere in $copy_dir (target/ + .git/ excluded)"

# ── (b) base HEAD (against the ORIGINAL repo's .git — the copy has none,
#        that is the point of (a) above) + tree digest (Finding 4
#        remediation, P8 r2: over the ACTUAL sealed content, $copy_dir,
#        not a git-derived view of $ROOT_DIR) ──────────────────────────────
base_head="$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null)"
if [ -z "$base_head" ]; then
  base_head="unknown"
fi

# The prior mechanism (`git stash create`, falling back to a
# tracked+untracked `git ls-files` manifest only when `stash create`
# returned empty) had a real gap: `git stash create` builds its
# stash-shaped commit from TRACKED modifications only — it silently
# EXCLUDES untracked files — and it only falls through to the inclusive
# fallback when there is NOTHING tracked-and-modified to stash. A worktree
# that carries BOTH `M` (tracked, modified) and `??` (untracked) entries at
# once — this repo's own real state throughout P5-P8 — makes `stash create`
# succeed (non-empty sha), so the digest silently covered only the tracked
# half of the tree, never the untracked P5-P8 work sitting alongside it.
#
# Fix: hash the mechanism actually gated, deterministically — every regular
# file under `$copy_dir` (RELATIVE paths, so the digest is stable across
# runs regardless of `mktemp`'s random suffix), excluding `target/` and
# `.git/` (the copy never has the latter; the former does not exist yet at
# this point in the script — this step runs BEFORE step (c) below builds
# anything into `$copy_dir/target`, so no explicit post-hoc filtering of
# build byproducts is needed, though the exclusion is still asserted
# defensively). The `sha256-copy-manifest:` prefix on the recorded value
# discloses exactly which mechanism produced it, carried straight into the
# minted receipt's own `tree_digest` evidence entry below (step (f)) — never
# a bare hash with no indication of its own provenance.
#
# Symlink handling (P8 remediation r4, Finding 1 follow-up): `find ...
# -type f` matches ONLY entries whose own type (never `-L`-followed) is a
# regular file — a symlink is `-type l`, so this manifest never includes
# one, whether hashed as the link itself or dereferenced to its target's
# content; it is silently OMITTED, not silently hashed as a target. This is
# safe here specifically because step (a.1) above already scans the WHOLE
# copy and REFUSES before this line ever runs if any symlink exists
# anywhere in it — by the time this manifest is built, `$copy_dir` is
# already proven symlink-free, so "omitted" and "provably absent" coincide.
tree_digest="unavailable"
copy_manifest="$(
  cd "$copy_dir" 2>/dev/null &&
    find . \( -path ./target -o -path ./.git \) -prune -o -type f -print0 2>/dev/null |
    sort -z |
    xargs -0 sha256sum 2>/dev/null
)"
if [ -n "$copy_manifest" ]; then
  tree_digest="sha256-copy-manifest:$(printf '%s' "$copy_manifest" | sha256sum | awk '{print $1}')"
fi
ll_log "seal" "PASS (b) provenance — base_head=$base_head tree_digest=$tree_digest"

# ── (c) the hermetic stack, per [mvp].hermetic_gates entry, INSIDE the copy
#        with its OWN CARGO_TARGET_DIR ──────────────────────────────────────
# Finding 2 remediation: `RECEIPTS_ROOT` is reassigned to the COPY's own
# `gates/receipts/` for the lifetime of this subshell ONLY (a `(...)`
# subshell is a forked child process — this reassignment can never leak
# back to the parent script's own `$RECEIPTS_ROOT`, which step (f) below
# still correctly uses to mint the real, durable seal receipt into
# `$ROOT_DIR/gates/receipts/gate-ll-seal/`, never into the throwaway copy).
# `gate_receipts_glob` reads `$RECEIPTS_ROOT` as a plain (non-`local`) shell
# variable, so this reassignment is exactly what makes it — and every other
# check in this subshell — resolve against the copy instead of the source
# repo, closing the leak a host-side mutation after the copy could
# otherwise exploit.
(
  cd "$copy_dir" || exit 2
  export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
  export CARGO_TARGET_DIR="$copy_dir/target"
  RECEIPTS_ROOT="$copy_dir/gates/receipts"
  gate_step_rc=0
  for gate_id in "${GATE_IDS[@]}"; do
    filter="$(gate_test_filter "$gate_id")"
    if [ -n "$filter" ]; then
      if $filter >/dev/null 2>&1; then
        ll_log "seal" "PASS (c) $gate_id — '$filter'"
      else
        ll_log "seal" "SealRefused (c) $gate_id — '$filter' failed"
        gate_step_rc=2
      fi
    fi
    glob="$(gate_receipts_glob "$gate_id")"
    if [ "$gate_id" != "GATE-LL-SEAL" ] && [ -n "$glob" ]; then
      # shellcheck disable=SC2086 # $glob is an intentional glob pattern, not a quoted literal
      if ! compgen -G $glob >/dev/null 2>&1; then
        ll_log "seal" "SealRefused (c) $gate_id — no receipt matching '$glob' (this gate is not sealed yet)"
        gate_step_rc=2
      else
        ll_log "seal" "PASS (c) $gate_id — receipt present ('$glob')"
      fi
    fi
  done
  exit "$gate_step_rc"
)
hermetic_rc=$?
if [ "$hermetic_rc" -ne 0 ]; then
  ll_log "seal" "SealRefused — step (c) hermetic stack reported a failing gate (see above)"
  exit 2
fi

# ── (d) fable chain verification over the campaign gate lineage ────────────
# S1009370 Path C (Luke @ 0.A): the canonical gate seals are ONE hand-minted
# `fable.receipt.v1` hash FOREST — main spine genesis→G2→G3→G4→G-OPS→G-NAV→
# G6→G7→G9→G8→SEAL, with GATE-LL-0 and the spike carrying their own
# genesis-rooted sub-chains and GATE-LL-RECEPTION branching off G3 — never
# the separate `lattice.receipt.v1` runtime system, whose `lattice receipt
# verify --chain` parses only its own schema and refuses every P0-P7
# receipt on this tree (the pre-Path-C shape of this step did exactly that,
# so it could never have passed against the real receipts; the schema-split
# unknown, now resolved). `scripts/fable_chain.py verify` recomputes every
# receipt's hash_self over the documented canonical bytes AND requires
# every hash_prev to resolve to genesis or a real receipt — tamper-evidence
# + linkage closure over the whole forest, in one call (validated 40/40
# against the live P0-P7 tree before this step ever shipped).
# Finding 2 remediation preserved: both the helper AND every receipt it
# reads are the COPY's own ($copy_dir/scripts/fable_chain.py over
# $copy_dir/gates/receipts), never the source repo's.
if ! (
  cd "$copy_dir" || exit 2
  python3 "$copy_dir/scripts/fable_chain.py" verify "$copy_dir/gates/receipts"
); then
  ll_log "seal" "SealRefused — step (d) fable chain verification reported a failure (see above)"
  exit 2
fi
ll_log "seal" "PASS (d) fable chain verification — every gate-seal receipt in the copy recomputes and links (whole-forest, fable_chain.py)"

# ── (e) GATE-LL-9 security verdict (delegated to security-gate.sh — this
#        script never grades security itself, per P8-5's own law) ─────────
# Captured inside `copy_dir` (this script's own mktemp -d 0700 private scratch
# dir, step (a) above, already trap-cleaned on EXIT) rather than a
# PID-guessable literal `/tmp/...$$` path: a fixed/predictable shared-/tmp name
# is pre-placeable by any local attacker (a symlink planted at that exact path
# before this script runs would have this redirect write straight through it —
# the same class Finding 3 flags for THIS exact line). `mktemp` under the
# already-private, randomly-suffixed `copy_dir` closes that off by
# construction: the name is unguessable AND the directory itself is
# owner-only.
#
# P8 remediation r4 (Finding 3 — a DIFFERENT, later-round finding than the
# "Finding 3" named two paragraphs above, which is r2/r3-era): the copy's
# own `security-gate.sh` invoked here resolves its `sho-p8-*.md` artifact
# against `$copy_dir/state/loomlattice/`, i.e. THIS REPO's own copy of that
# directory, never the campaign's workspace-level working record one level
# up — see `scripts/security-gate.sh`'s own header for the full convention
# and `scripts/sho-verdict-import.sh` for the tool that populates it. If
# nobody has run that import for the current phase's verdict yet, this
# step honestly refuses (or reports HONEST-DEGRADED via (a) alone),
# exactly as it should — this script never fabricates a PASS to work
# around a verdict artifact that has not actually been made available yet.
#
# Finding 2 remediation: this invokes the COPY's OWN
# `$copy_dir/scripts/security-gate.sh` (rsync'd verbatim by step (a)),
# never `$ROOT_DIR/scripts/security-gate.sh`. `security-gate.sh` derives
# its own `ROOT_DIR` from `${BASH_SOURCE[0]}`'s own location — invoking the
# copy's script means its `ROOT_DIR`, `GATE9_DIR`, and `SHO_STATE_DIR` all
# resolve to `$copy_dir`'s own tree by construction, so a GATE-LL-9 receipt
# or `state/loomlattice/sho-p8-*.md` artifact mutated in the SOURCE repo
# AFTER the copy was taken can never be read by this check — it did not
# exist in the copy at copy-time, and the copy is never re-synced. Run
# inside a `cd "$copy_dir"` subshell with its own `CARGO_TARGET_DIR`, same
# as steps (c)/(d), so any cargo invocation `security-gate.sh` itself makes
# (`lattice receipt verify --chain`, b.4) also stays hermetic to the copy.
security_gate_log="$(mktemp "$copy_dir/security-gate.XXXXXXXX.log")"
if ! (
  cd "$copy_dir" || exit 2
  export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
  export CARGO_TARGET_DIR="$copy_dir/target"
  bash "$copy_dir/scripts/security-gate.sh"
) >"$security_gate_log" 2>&1; then
  ll_log "seal" "SealRefused — step (e) security-gate.sh refused (see detail below)"
  sed 's/^/    /' "$security_gate_log"
  rm -f "$security_gate_log"
  exit 2
fi
sed 's/^/    /' "$security_gate_log"
rm -f "$security_gate_log"
ll_log "seal" "PASS (e) GATE-LL-9 security verdict — the copy's own security-gate.sh confirmed"

# at_seal_test_count: derived from THIS run's OWN `cargo test --workspace --lib`
# execution inside the hermetic copy — never copy-pasted from a prior phase's
# STATUS.md (the P5 receipt-vs-tree-drift scar,
# `memory/feedback_stale_verdict_and_session_collision.md`).
#
# Scope: `--lib` covers lib targets only. That is deliberately NARROWER than
# the 4-stage gate's `cargo test --workspace`, so this field and the gate's
# total are expected to differ; do not reconcile them.
#
# Two defects were caught in the main loop before this script had ever minted a
# receipt (P8 r5 follow-up), and both are fixed here:
#   1. `grep -oE '[0-9]+ passed' | tail -1` recorded only the LAST crate's
#      count, not the workspace total — measured live as 146 vs a true 6975
#      across 18 crates, a receipt field wrong by ~48x. That would have
#      re-instantiated the very scar the comment claimed to close. The count is
#      now SUMMED across every `test result:` line.
#   2. `cargo ... 2>/dev/null | grep ...` made `$?` belong to the last pipe
#      stage, so a FAILING test run still yielded a plausible number. The run is
#      now a bare command substitution, whose status IS cargo's, and a non-zero
#      exit is SealRefused: a tree whose tests do not pass must never be sealed.
at_seal_test_raw="$(
  cd "$copy_dir" 2>/dev/null &&
    RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}" CARGO_TARGET_DIR="$copy_dir/target" \
      cargo test --workspace --lib 2>/dev/null
)"
at_seal_test_rc=$?
if [ "$at_seal_test_rc" -ne 0 ]; then
  ll_log "seal" "SealRefused — step (f) at_seal_test_count: 'cargo test --workspace --lib' exited ${at_seal_test_rc} inside the hermetic copy; a tree whose tests do not pass must never be sealed"
  exit 2
fi
at_seal_test_count="$(
  printf '%s\n' "$at_seal_test_raw" |
    awk '$1 == "test" && $2 == "result:" { passed += $4; seen += 1 } END { if (seen > 0) print passed }'
)"
if [ -z "$at_seal_test_count" ]; then
  at_seal_test_count="unavailable"
fi

# The A2 honesty fields are DERIVED from the live tree state, never hardcoded
# (the pre-push shape hardcoded "fresh_clone=false … uncommitted P5-P8", which
# became FALSE the moment the tree was committed — S1009370 door-1 follow-up).
# A copy of a CLEAN committed tree is byte-identical to a fresh clone of that
# commit, and the receipt says exactly that; any dirt reverts to the honest
# pre-push wording with the live entry count.
dirty_entries="$(git -C "$ROOT_DIR" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
if [ "$base_head" != "unknown" ] && [ "$dirty_entries" = "0" ]; then
  fresh_clone_evidence="true-equivalent (clean committed tree: the sealed copy is byte-identical to a fresh clone of $base_head)"
  mechanism_evidence="working-tree-copy of a CLEAN committed tree (HEAD $base_head, 0 uncommitted entries)"
else
  fresh_clone_evidence="false"
  mechanism_evidence="working-tree-copy (HEAD-pinned $base_head, $dirty_entries uncommitted entries)"
fi
evidence=(
  "--evidence" "fresh_clone=$fresh_clone_evidence"
  "--evidence" "mechanism=$mechanism_evidence"
  "--evidence" "base_head=$base_head"
  "--evidence" "tree_digest=$tree_digest"
  "--evidence" "at_seal_test_count=$at_seal_test_count"
)

if [ "$mode" = "dry-run" ]; then
  ll_log "seal" "DRY-RUN — would mint $SEAL_GATE_ID:seal-mint verdict=pass ${evidence[*]}"
  echo "== seal --dry-run: PASS (would mint; fable_chain.py mint was NOT invoked) =="
  exit 0
fi

# ── (f) mint exactly one GATE-LL-SEAL receipt through the ONE fable
#        gate-lineage writer (`scripts/fable_chain.py mint`), chained off
#        the real GATE-LL-8 receipt's hash_self (the P8 lineage is
#        G7→G9→G8→SEAL, Path C) — never a second, hand-rolled hash-chaining
#        mechanism. The durable receipt lands in $ROOT_DIR (the throwaway
#        copy already proved the tree; the mint is the one persistent write
#        this script makes), and its predecessor is read from $ROOT_DIR's
#        own receipts for the same reason. `fable_chain.py mint` itself
#        refuses to overwrite an existing receipt, verifies the predecessor
#        recomputes before chaining onto it, and round-trip-recomputes the
#        freshly-written receipt before reporting success. ────────────────
gate8_pred="$(find "$RECEIPTS_ROOT/gate-ll-8" -maxdepth 1 -name '*-pass.json' 2>/dev/null | sort | tail -1)"
if [ -z "$gate8_pred" ]; then
  ll_log "seal" "SealRefused — step (f) mint: no GATE-LL-8 pass receipt found to chain the seal off (the P8 lineage is G7→G9→G8→SEAL)"
  exit 2
fi
mkdir -p "$SEAL_RECEIPTS_DIR"
existing_count=$(find "$SEAL_RECEIPTS_DIR" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
seq=$((existing_count + 1))
out_file="$SEAL_RECEIPTS_DIR/$(printf '%s-%04d-pass.json' "$SEAL_GATE_ID" "$seq")"

mint_ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
minted_hash="$(
  python3 "$ROOT_DIR/scripts/fable_chain.py" mint \
    --id "$(printf '%s-%04d' "$SEAL_GATE_ID" "$seq")" \
    --ts "$mint_ts" \
    --actor "scripts/seal.sh (P8-3 GATE-LL-SEAL assembler)" \
    --action "seal-mint" --permission-class read --verdict pass \
    --gate "$SEAL_GATE_ID" --phase "P8" \
    --hash-method "sha256(hex) of json.dumps(this object minus hash_self, indent=2, insertion-order, ensure_ascii=False, no trailing newline); hash_prev = predecessor hash_self (GATE-LL-8). Same documented, mechanically-reproducible method as every P0-P7 gate receipt; lineage preserved (Path C, S1009370)." \
    --hash-prev-from "$gate8_pred" \
    "${evidence[@]}" \
    --link "predecessor=gates/receipts/gate-ll-8/$(basename "$gate8_pred")" \
    --link "ledger=state/loomlattice/campaign-ledger.md" \
    --out "$out_file"
)"
if [ -z "$minted_hash" ] || [ ! -f "$out_file" ]; then
  ll_log "seal" "SealRefused — step (f) mint: 'fable_chain.py mint' did not produce a receipt"
  exit 2
fi
# Whole-forest re-verify AFTER the mint: the new receipt must recompute AND
# link into the real lineage alongside every prior receipt, or it is removed.
if ! python3 "$ROOT_DIR/scripts/fable_chain.py" verify "$RECEIPTS_ROOT" >/dev/null 2>&1; then
  ll_log "seal" "SealRefused — step (f) mint: the receipts tree fails fable verification after the mint (receipt removed)"
  rm -f "$out_file"
  exit 2
fi

ll_log "seal" "PASS (f) minted $out_file (hash_self=$minted_hash, chained off $(basename "$gate8_pred"))"
echo "== seal: PASS — GATE-LL-SEAL minted ($out_file) =="
exit 0
