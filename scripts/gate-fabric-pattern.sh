#!/usr/bin/env bash
# scripts/gate-fabric-pattern.sh — backs `just fabric-pattern [pattern] [input]`.
# SAFETY-CLASS: observe (default) — read-only. This recipe NEVER auto-executes a live fabric
# pattern (that would itself be the "unpinned-fabric-pattern" anti-pattern ll-gate scans for,
# T0.6) and NEVER makes a network call — a live fabric run is an LLM API call, which the
# LL-GENESIS BUILD LAW forbids from this build's own tooling. Real pattern execution is
# `ll-fabric`'s job (P5, T5.4: "content-hash pinning + dry-run runner"), always dry-run-by-default
# there too per the spine's own acceptance text.
#
# Usage mirrors spine T5.5's worked example: `just fabric-pattern summarize README.md` means
# "the fabric pattern named 'summarize', with input file README.md" — NOT a `just` sub-recipe
# named "summarize". `just fabric-pattern` alone (pattern="status") reports front-door status.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

pattern="${1:-status}"
input="${2:-}"

if [ "$pattern" = "status" ]; then
  if ll_try_lattice fabric status; then
    exit "$LL_DELEGATE_RC"
  fi
  ll_log "fabric-pattern" "PENDING — ll-fabric (pattern inventory + content-hash pinning + dry-run runner) lands at P5 (T5.4)"
  if [ -d ".lattice/fabric/patterns" ]; then
    n="$(find .lattice/fabric/patterns -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')"
    ll_log "fabric-pattern" ".lattice/fabric/patterns/ present with ${n} entr(y/ies)"
  else
    ll_log "fabric-pattern" ".lattice/fabric/patterns/ not yet created (custom pattern dir, lands with ll-fabric)"
  fi
  exit 0
fi

# A specific pattern name was given. Delegate if the real subcommand exists; otherwise perform an
# honest, side-effect-free, DRY-RUN-ONLY interim check: does the named pattern have a pinned entry
# on disk, and does the input file (if given) actually exist? Nothing is ever executed here.
if ll_try_lattice fabric run "$pattern" --input "$input" --dry-run; then
  exit "$LL_DELEGATE_RC"
fi

ll_log "fabric-pattern" "PENDING — ll-fabric dry-run runner lands at P5 (T5.4); performing a DRY, no-execution interim check for pattern='${pattern}' input='${input}' instead"

pin_file=".lattice/fabric/patterns/${pattern}.hash"
if [ -f "$pin_file" ]; then
  ll_log "fabric-pattern" "PASS — pinned entry found: ${pin_file}"
else
  ll_log "fabric-pattern" "PENDING — no pinned entry ${pin_file} yet; an unpinned live run would be a scanner defect once ll-gate/ll-fabric land (T0.6/T5.4)"
fi

if [ -n "$input" ]; then
  if [ -f "$input" ]; then
    ll_log "fabric-pattern" "PASS — input file exists: ${input}"
  else
    ll_log "fabric-pattern" "FAIL — input file does not exist: ${input}"
    exit 1
  fi
fi

exit 0
