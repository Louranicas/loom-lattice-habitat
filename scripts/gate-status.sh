#!/usr/bin/env bash
# scripts/gate-status.sh — backs `just status`.
# SAFETY-CLASS: observe — read-only. Touches no source file, no service, no network, no git write.
#
# Reports a fast, honest snapshot of the P0 genesis build: git identity, toolchain, workspace
# member count vs the (possibly not-yet-landed) F1 census, and presence flags for the artifact
# directories other parallel fibers own. Never fabricates a PASS for a not-yet-landed fiber's
# output — absence is reported as "PENDING", not silently skipped and not treated as failure.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

overall_rc=0

echo "== LoomLattice Habitat — status (LL-GENESIS-20260705) =="

# ── git identity (read-only) ─────────────────────────────────────────────────────────────────
if ll_have_cmd git && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null)"
  sha="$(git rev-parse --short HEAD 2>/dev/null)"
  dirty="clean"
  if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
    dirty="dirty"
  fi
  ll_log "git" "branch=${branch:-unknown} sha=${sha:-unknown} tree=${dirty}"
else
  ll_log "git" "DEGRADED — not inside a git work tree (or git missing)"
fi

# ── toolchain ─────────────────────────────────────────────────────────────────────────────────
if ll_have_cmd rustc && ll_have_cmd cargo; then
  ll_log "toolchain" "rustc=$(rustc --version 2>/dev/null) cargo=$(cargo --version 2>/dev/null) RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN}"
else
  ll_log "toolchain" "FAIL — rustc/cargo not found on PATH"
  overall_rc=1
fi

# ── workspace member census ──────────────────────────────────────────────────────────────────
meta="$(ll_cargo_metadata)"
if [ -z "$meta" ]; then
  ll_log "workspace" "FAIL — cargo metadata did not return valid JSON (broken Cargo.toml?)"
  overall_rc=1
else
  member_count="$(printf '%s' "$meta" | jq -r '.packages | length')"
  ll_log "workspace" "cargo-metadata reports ${member_count} packages"
  if [ -f "gates/member-manifest.toml" ] && [ -f "gates/members.txt" ]; then
    diff_out="$(printf '%s' "$meta" | jq -r '.packages[].name' | sort | diff - gates/members.txt 2>&1)"
    if [ -z "$diff_out" ]; then
      ll_log "census (GATE-LL-0)" "PASS — byte-exact match against gates/members.txt"
    else
      ll_log "census (GATE-LL-0)" "FAIL — cargo-metadata package set diverges from gates/members.txt"
      printf '%s\n' "$diff_out"
      overall_rc=1
    fi
  else
    ll_log "census (GATE-LL-0)" "PENDING — gates/member-manifest.toml + gates/members.txt not yet landed (F1, T0.0)"
  fi
fi

# ── presence flags for other fibers' artifact directories (read-only) ───────────────────────
for entry in \
  "schemas:vendored contracts (F1/F4/F6, R-8)" \
  "gates:census + gate receipts (F1)" \
  "bays:bay manifests (F6, T0.5)" \
  "docs/api:protocol schema export (F5, T0.4)" \
  "docs/dag:crate DAG acyclic proof (F2, T0.1 residue)" \
  "spike:substrate-capability spike scratch crate (F8, T0.7, out-of-workspace)"
do
  path="${entry%%:*}"
  note="${entry#*:}"
  if [ -e "$path" ]; then
    count="$(find "$path" -type f 2>/dev/null | wc -l | tr -d ' ')"
    ll_log "present" "${path}/ (${count} files) — ${note}"
  else
    ll_log "pending" "${path}/ not yet created — ${note}"
  fi
done

echo "== status: $( [ "$overall_rc" -eq 0 ] && echo OK || echo DEGRADED-OR-FAIL ) =="
exit "$overall_rc"
