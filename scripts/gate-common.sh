#!/usr/bin/env bash
# scripts/gate-common.sh — shared helpers for the LoomLattice Habitat root justfile.
# LL-GENESIS-20260705 · T0.2 (F3 justfile fiber, sole owner of `justfile` + `scripts/gate-*.sh`).
#
# SAFETY-CLASS: library — this file is `source`d only; no `just` recipe calls it directly and it
# never itself invokes `exit`. It only defines environment defaults and small helper functions.
#
# LL-GENESIS BUILD LAW: NEVER `set -e` here or in any caller. `rg`/`fd`/`curl` returning exit 1 on
# "no match" is a VALID outcome, not an error — every helper below documents its own exit-code
# contract so callers can branch explicitly instead of trusting a bare `$?`.

# ── Toolchain (DESIGN_P0.md section 1 proof) ────────────────────────────────────────────────────
# The pinned 1.95.0 named rustup toolchain is not installed as a distinct toolchain at genesis
# (network fetches are forbidden); host `stable` is byte-identical rustc/cargo 1.95.0. Respect an
# already-exported override (e.g. once `rustup toolchain install 1.95.0` has been run for real).
: "${RUSTUP_TOOLCHAIN:=stable}"
export RUSTUP_TOOLCHAIN
: "${CARGO_TARGET_DIR:=./target}"
export CARGO_TARGET_DIR

# ll_log <tag> <message>
# One greppable status line on stdout. Never writes to stderr so callers can capture cleanly.
ll_log() {
  printf '[%s] %s\n' "$1" "$2"
}

# ll_have_cmd <name>
# Returns 0 if <name> resolves on PATH, 1 otherwise. Use this before invoking any optional tool
# (zellij, fd, ...) so their absence is an explicit branch, never a crash.
ll_have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

# ll_cargo_metadata
# Prints `cargo metadata --no-deps` JSON on stdout. Prints nothing and returns 1 on any cargo
# failure (e.g. a broken workspace Cargo.toml mid-edit by a concurrent fiber) — callers MUST check
# for an empty string, never assume the JSON parsed.
ll_cargo_metadata() {
  cargo metadata --format-version 1 --no-deps 2>/dev/null
}

# ll_have_bin_target <package> <bin-name>
# Returns 0 if `cargo metadata` currently reports a `bin` target named <bin-name> inside package
# <package>, 1 otherwise (package/bin absent, or metadata itself failed). This is the mechanism
# every "front door" recipe (bay-validate, runbook-index, graph-export, ...) uses to decide whether
# to delegate to `ll-cli` or fall back to an honest PENDING report — the recipes stay correct
# regardless of which build-order the parallel fibers land their crates in.
ll_have_bin_target() {
  local pkg="$1" bin="$2" meta
  meta="$(ll_cargo_metadata)"
  if [ -z "$meta" ]; then
    return 1
  fi
  printf '%s' "$meta" | jq -e --arg pkg "$pkg" --arg bin "$bin" \
    'any(.packages[]; .name == $pkg and (.targets[] | .name == $bin and (.kind | index("bin")) != null))' \
    >/dev/null 2>&1
}

# ll_pkg_present <package>
# Returns 0 if <package> is a member of the current cargo-metadata package set, 1 otherwise.
ll_pkg_present() {
  local pkg="$1" meta
  meta="$(ll_cargo_metadata)"
  if [ -z "$meta" ]; then
    return 1
  fi
  printf '%s' "$meta" | jq -e --arg pkg "$pkg" 'any(.packages[]; .name == $pkg)' >/dev/null 2>&1
}

# ll_repo_root
# Prints the absolute path of the repo root (parent of this file's directory), so scripts remain
# correct even if a human runs them directly instead of through `just` (which already cwd's here).
ll_repo_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

# The genesis `lattice` bin (crates/ll-cli/src/bin/lattice.rs) is a literal placeholder that
# prints this exact line and exits 0 for EVERY invocation, regardless of subcommand — its own
# doc-comment says so ("placeholder, replaced before this fiber seals"). A bare
# `ll_have_bin_target ll-cli lattice` check is therefore NOT enough to decide whether a subcommand
# is real: the bin target exists from genesis, long before any subcommand is wired. Every front
# door below additionally checks the ACTUAL output for this marker before trusting a "PASS".
LL_SCAFFOLD_MARKER="lattice: scaffold"

# Once real `clap` parsing lands (T2.3/T0.5), the bin correctly answers SOME subcommands (e.g.
# `bay`) long before others (e.g. `fabric`/`runbook`/`graph`, which are P5/P7 scope). clap's own
# "this subcommand is not wired yet" signal is a top-level parse error, not a business-logic
# failure — treating it as a hard FAIL would regress the honest PENDING reporting this front door
# exists for. Recognize clap's literal wording so an unimplemented subcommand still falls through
# to the interim/PENDING path instead of surfacing a raw parser error as this recipe's outcome.
LL_CLAP_UNRECOGNIZED_MARKER="error: unrecognized subcommand"

# ll_try_lattice <args...>
# Attempts to delegate to the real `lattice` bin (ll-cli), forwarding <args...>. On return:
#   - returns 0 and sets LL_DELEGATE_RC to the bin's own exit code, having already printed its
#     output, when the bin target exists AND its output is neither the genesis placeholder marker
#     nor a clap "unrecognized subcommand" parse error (i.e. a real subcommand actually ran) — the
#     caller should `exit "$LL_DELEGATE_RC"`.
#   - returns 1 and prints nothing when the bin target does not exist yet, or exists but the
#     targeted subcommand is not wired yet (placeholder marker or clap parse-level rejection) — the
#     caller should fall through to its own honest PENDING/interim behaviour instead of fabricating
#     a pass from the scaffold's exit 0, or a hard fail from clap's parse error.
ll_try_lattice() {
  if ! ll_have_bin_target "ll-cli" "lattice"; then
    return 1
  fi
  local out rc
  out="$(cargo run --quiet -p ll-cli --bin lattice -- "$@" 2>&1)"
  rc=$?
  if printf '%s' "$out" | grep -qF "$LL_SCAFFOLD_MARKER"; then
    return 1
  fi
  if printf '%s' "$out" | grep -qF "$LL_CLAP_UNRECOGNIZED_MARKER"; then
    return 1
  fi
  printf '%s\n' "$out"
  # shellcheck disable=SC2034  # consumed by every caller after `ll_try_lattice` returns 0
  LL_DELEGATE_RC="$rc"
  return 0
}
