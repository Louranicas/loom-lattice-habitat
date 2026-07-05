#!/usr/bin/env bash
# scripts/gate-loom-plan.sh — backs `just loom-plan <sub> [arg]`.
# SAFETY-CLASS: observe — every subcommand below is read-only (cargo test / cargo metadata /
# filesystem existence checks only); no source mutation, no network, no service mutation. The one
# thing this recipe front-doors — `lattice loom run` — is itself FORBIDDEN-TRANSITION-by-design
# (arc-gate, T5.3) until armed+contract-valid+receipt-schema-valid, so there is nothing here that
# could accidentally dispatch a live loom.
#
# Front door for the Loom workflow-gating surface (T5.3: "plan/draft read-only; `lattice loom run`
# FORBIDDEN-TRANSITION unless armed+contract-valid+receipt-schema-valid (arc-gate); registry probe
# of habitat loom surfaces"). Subcommands:
#   status (default) — report whether ll-loom's gating logic has landed yet
#   gate             — run the arc-gate test suite (`cargo test -p ll-loom gating`)
#   probe            — READ-ONLY filesystem probe of the parent habitat's loom surfaces
#                      (bin/loom-*, loom-dependencies/) — honest-degraded when absent (e.g. a
#                      fresh clone with no sibling habitat checkout)
#
# Usage: `just loom-plan gate` (matches spine T5.5's own worked example verbatim).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

sub="${1:-status}"
if [ "$#" -gt 0 ]; then
  shift
fi

case "$sub" in
  status)
    if ll_pkg_present "ll-loom"; then
      if [ -f "crates/ll-loom/src/lib.rs" ] && grep -q "fn " "crates/ll-loom/src/lib.rs" 2>/dev/null; then
        ll_log "loom-plan" "ll-loom has real function bodies on disk (build_phase P2, T5.3 gating not yet confirmed — run 'just loom-plan gate')"
      else
        ll_log "loom-plan" "ll-loom is present but still the P0 skeleton (build_phase P2 per member-manifest.toml)"
      fi
    else
      ll_log "loom-plan" "FAIL — ll-loom package not present in cargo metadata"
      exit 1
    fi
    exit 0
    ;;
  gate)
    if ! ll_pkg_present "ll-loom"; then
      ll_log "loom-plan" "FAIL — ll-loom package not present in cargo metadata"
      exit 1
    fi
    cargo test -p ll-loom gating --release
    rc=$?
    if [ "$rc" -eq 0 ]; then
      ll_log "loom-plan" "gate: PASS (or PENDING — 0 tests collected is a legitimate P0/P1 state; the arc-gate suite lands at T5.3)"
    else
      ll_log "loom-plan" "gate: FAIL (rc=${rc})"
    fi
    exit "$rc"
    ;;
  probe)
    ll_log "loom-plan" "registry probe of habitat loom surfaces (read-only, filesystem only, no service calls):"
    found_any=0
    parent_bin="../bin"
    if [ -d "$parent_bin" ]; then
      n="$(find "$parent_bin" -maxdepth 1 -type f -name 'loom-*' 2>/dev/null | wc -l | tr -d ' ')"
      if [ "$n" -gt 0 ]; then
        ll_log "loom-plan" "LIVE — ${n} bin/loom-* front-door script(s) found under ${parent_bin}"
        found_any=1
      else
        ll_log "loom-plan" "HONEST-DEGRADED — ${parent_bin} exists but no loom-* scripts found"
      fi
    else
      ll_log "loom-plan" "HONEST-DEGRADED — ${parent_bin} not present (expected off-habitat / fresh clone)"
    fi
    if [ -d "../loom-dependencies" ]; then
      ll_log "loom-plan" "LIVE — ../loom-dependencies present"
      found_any=1
    else
      ll_log "loom-plan" "HONEST-DEGRADED — ../loom-dependencies not present (expected off-habitat / fresh clone)"
    fi
    ll_log "loom-plan" "TIERWRIGHT (:8201) registry probe is service-reachability, not filesystem — use 'just gate-stack-live' with LL_LIVE_PROBE_SERVICES=1 for that"
    if [ "$found_any" -eq 0 ]; then
      ll_log "loom-plan" "probe summary: fully off-habitat (fresh clone) — this is a valid, honest outcome, not a failure"
    fi
    exit 0
    ;;
  *)
    ll_log "loom-plan" "FAIL — unknown subcommand '${sub}' (expected: status|gate|probe)"
    exit 1
    ;;
esac
