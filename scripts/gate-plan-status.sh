#!/usr/bin/env bash
# scripts/gate-plan-status.sh — backs `just plan-status`.
# SAFETY-CLASS: observe — read-only. Reads this repo's own crate tree plus the SIBLING planning
# corpus (`../loom-lattice/`, our own PLANWRIGHT authority docs — NOT Herdr source, reading it is
# explicitly authorized, see justfile header/DESIGN_P0.md G6) to report build progress. Never
# mutates either tree, never writes a gate receipt itself (that is ll-core/ll-gate's job once they
# land) and never fabricates a phase as sealed.
#
# Reports, per P0 crate, whether it is still the genesis skeleton (doc-comment-only, `#![forbid...]`
# and nothing else) or has real function bodies on disk — a lightweight, honest heuristic signal,
# explicitly NOT a substitute for the real GATE-LL-* receipts that ll-core (T0.3+) will mint.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

echo "== plan-status — P0 crate landing signals (heuristic, not a gate receipt) =="

meta="$(ll_cargo_metadata)"
if [ -z "$meta" ]; then
  ll_log "plan-status" "FAIL — cargo metadata did not return valid JSON"
  exit 1
fi

declare -a crates=()
while IFS= read -r name; do
  crates+=("$name")
done < <(printf '%s' "$meta" | jq -r '.packages[].name' | sort)

skeleton_count=0
implemented_count=0
for name in "${crates[@]}"; do
  src_lib="crates/${name}/src/lib.rs"
  if [ -f "$src_lib" ]; then
    # grep -c always prints a count on stdout (0 on no match, exit 1) — command substitution
    # captures stdout regardless of the inner command's exit status, so no `|| true` is needed.
    fn_count="$(grep -c 'fn ' "$src_lib" 2>/dev/null)"
    fn_count="${fn_count:-0}"
    if [ "$fn_count" -gt 0 ]; then
      implemented_count=$((implemented_count + 1))
      ll_log "plan-status" "${name}: IMPLEMENTED (${fn_count} 'fn ' occurrences in src/lib.rs)"
    else
      skeleton_count=$((skeleton_count + 1))
      ll_log "plan-status" "${name}: SKELETON (doc-comment-only src/lib.rs)"
    fi
  else
    ll_log "plan-status" "${name}: no src/lib.rs (bin-only package, e.g. a WASM plugin — checked separately)"
  fi
done

ll_log "plan-status" "summary: ${implemented_count} implemented / ${skeleton_count} skeleton / $(( ${#crates[@]} - implemented_count - skeleton_count )) bin-only, out of ${#crates[@]} total members"

# ── sibling planning corpus back-reference (read-only) ──────────────────────────────────────
sibling="../loom-lattice/PLAN_loomlattice-habitat_20260705.md"
if [ -f "$sibling" ]; then
  ll_log "plan-status" "spine present: ${sibling}"
else
  ll_log "plan-status" "HONEST-DEGRADED — sibling spine not found at ${sibling} (expected off-habitat / fresh clone away from the planning corpus)"
fi

gate_map="../loom-lattice/gates/gate-map.toml"
if [ -f "$gate_map" ]; then
  ll_log "plan-status" "gates SSOT present: ${gate_map}"
else
  ll_log "plan-status" "HONEST-DEGRADED — gates SSOT not found at ${gate_map}"
fi

exit 0
