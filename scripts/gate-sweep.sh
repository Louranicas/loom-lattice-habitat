#!/usr/bin/env bash
# scripts/gate-sweep.sh — backs `just sweep`.
# SAFETY-CLASS: observe — read-only text scan. Never edits, never runs cargo, never touches network.
#
# A FAST pre-check ahead of the heavy `just gate` (4-stage cargo gate + the real ll-gate Rust
# scanner, T0.6). This is deliberately NOT a replacement for ll-gate's scanner: it only catches the
# handful of anti-patterns that are mechanically detectable as banned SUBSTRINGS in actual source
# (`crates/`, `justfile`) in milliseconds — the compiler/clippy lint wall already denies
# unwrap()/expect() outside tests at the type-checked level, and `scripts/` is intentionally
# excluded from the substring scan below (this file and its siblings legitimately name the banned
# terms in their own prose/doc-comments, e.g. this very sentence — scanning `scripts/` here would
# be a guaranteed self-match false positive; the authoritative, comment-aware scan lives in ll-gate).
#
# rg exit-code contract respected literally (habitat scar: rg exit 1 on no-match is VALID, not an
# error): for each pattern below, rg exit 0 means "found" (BAD — anti-pattern present), rg exit 1
# means "clean" (GOOD), rg exit >=2 means a real tool error (reported, non-fatal to the other
# checks, but flips the overall verdict to DEGRADED so it is never silently swallowed).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

if ! ll_have_cmd rg; then
  ll_log "sweep" "FAIL — ripgrep (rg) not found on PATH; cannot run the textual pre-check"
  exit 1
fi

bad_found=0
tool_error=0

# scan_target <label> <rg-pattern> <path...>
# rc==0: pattern found (bad) -> prints matches, sets bad_found=1
# rc==1: no match (clean, per the rg scar convention)
# rc>=2: rg itself errored -> prints rg's own message, sets tool_error=1 (never silently ignored)
scan_target() {
  local label="$1" pattern="$2" out rc
  shift 2
  out="$(rg -n --no-config -e "$pattern" "$@" 2>&1)"
  rc=$?
  if [ "$rc" -eq 0 ]; then
    ll_log "sweep" "FOUND ${label}:"
    printf '%s\n' "$out"
    bad_found=1
  elif [ "$rc" -eq 1 ]; then
    ll_log "sweep" "clean: ${label}"
  else
    ll_log "sweep" "TOOL-ERROR scanning ${label} (rg rc=${rc}): ${out}"
    tool_error=1
  fi
}

echo "== LoomLattice Habitat — sweep (fast textual pre-check) =="

# 1. banned CLI surface: `focus-next-pane` (framework section 8: "Banned from the surface").
#    `crates/ll-gate` is excluded on purpose: its own anti-pattern-scanner test suite (T0.6)
#    legitimately embeds these exact banned strings as seeded-violation fixture data inside
#    `#[cfg(test)]` string literals — that is the scanner testing itself, not a live occurrence.
scan_target "focus-next-pane usage in crates/ or justfile" 'focus-next-pane' \
  --glob '!crates/ll-gate/**' crates justfile

# 2. `curl -sf` (charter B-table: curl -sf|jq -> curl -s|jq — the `-f` swallows the body on error).
#    Same `crates/ll-gate` fixture exclusion as above.
scan_target "curl -sf usage in crates/ or justfile" 'curl[[:space:]]+-sf' \
  --glob '!crates/ll-gate/**' crates justfile

# 3. `set -e` / `set -euo pipefail` at the START of a line inside any shell script this repo ships
#    under scripts/ (fleet-script scar: rg/fd/curl legitimately exit 1 on no-match; `set -e` aborts
#    a valid branch). This IS scoped to scripts/ deliberately — it is a real syntactic check, not a
#    substring-in-prose check, and none of this fiber's own scripts trip it.
if [ -d scripts ]; then
  scan_target "set -e / set -euo pipefail in scripts/*.sh" '^\s*set\s+-[a-zA-Z]*e' scripts
fi

# 4. `|| true` swallowing the exit code of the command right before it, inside scripts/ (heuristic
#    hint only — ll-gate T0.6 does the authoritative Rust-level swallow scan across
#    `.ok()`/`let _ =`/`unwrap_or(success)` in crate source).
if [ -d scripts ]; then
  scan_target "'|| true' silent-swallow idiom in scripts/*.sh" '\|\|\s*true\s*$' scripts
fi

echo "== sweep: $( [ "$bad_found" -eq 0 ] && [ "$tool_error" -eq 0 ] && echo CLEAN || echo SEE-ABOVE ) =="

if [ "$bad_found" -ne 0 ]; then
  exit 1
fi
if [ "$tool_error" -ne 0 ]; then
  exit 2
fi
exit 0
