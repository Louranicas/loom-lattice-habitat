#!/usr/bin/env bash
# scripts/gate-stack.sh — backs `just gate-stack`.
# SAFETY-CLASS: build — writes only under CARGO_TARGET_DIR (./target). No source mutation, no
# network, no live zellij/habitat-service contact (that is the live lane, `gate-stack-live`).
#
# Implements the HERMETIC lane defined in `../loom-lattice/gates/gate-map.toml` [lanes.hermetic]:
# "Fresh-clone, headless, no live zellij session, no habitat services." At P0 this is: the full
# `just gate` (4-stage cargo gate + ll-gate scanner) PLUS the GATE-LL-0 census byte-match PLUS the
# R-8 vendored-schema presence check. Later phases' hermetic criteria (fixture/property/snapshot
# tests, receipt-chain validation, ...) already ride `cargo test` as those crates land — this
# script's own explicit checks are exactly the ones GATE-LL-0 needs that are NOT just "a cargo test
# passed": a byte-diff against an external manifest file, and file-presence checks.
#
# Explicit exit-code branching (LL-GENESIS BUILD LAW: NEVER `set -e`). Checks that legitimately
# cannot run yet because a sibling fiber has not landed its artifact are reported PENDING and do
# NOT fail this script — they are neither fabricated green nor silently skipped (their absence is
# printed, loudly, every run) — see gate-map.toml's own "never fabricated green, never silently
# skipped" law, applied here to the hermetic lane's own P0-in-progress reality.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

overall_rc=0
degraded=0

echo "== gate-stack (hermetic lane) =="

# ── 1. the full 4-stage cargo gate + ll-gate scanner ─────────────────────────────────────────
bash "$ROOT_DIR/scripts/gate-run.sh"
gate_rc=$?
if [ "$gate_rc" -ne 0 ]; then
  ll_log "gate-stack" "FAIL — just gate reported rc=${gate_rc}"
  overall_rc=1
else
  ll_log "gate-stack" "PASS — just gate"
fi

# ── 2. GATE-LL-0 census byte-match (P0 assembly wiring: delegate to F1's canonical
#        receipt-minting script, gates/gate-ll-0.sh, exactly as its own header recommends —
#        no logic duplication. gate-common.sh (sourced above) has already exported the
#        RUSTUP_TOOLCHAIN=stable fallback + CARGO_TARGET_DIR, which the script inherits.
#        Exit contract: 0 = PASS, 1 = census mismatch (FAIL), 2 = BLOCKED (tooling) — both
#        non-zero outcomes fail the hermetic lane; a receipt is minted either way by F1. ) ──
if [ -f "gates/gate-ll-0.sh" ]; then
  bash "gates/gate-ll-0.sh"
  census_rc=$?
  if [ "$census_rc" -eq 0 ]; then
    ll_log "gate-stack" "PASS — GATE-LL-0 census byte-exact (receipt minted by gates/gate-ll-0.sh)"
  elif [ "$census_rc" -eq 1 ]; then
    ll_log "gate-stack" "FAIL — GATE-LL-0 census diverges (rc=1; see diff above, receipt minted)"
    overall_rc=1
  else
    ll_log "gate-stack" "FAIL — GATE-LL-0 BLOCKED (rc=${census_rc}; tooling problem, see message above)"
    overall_rc=1
  fi
else
  ll_log "gate-stack" "PENDING — gates/gate-ll-0.sh not yet landed (F1, T0.0); becomes a hard requirement the moment the census fiber seals"
  degraded=1
fi

# ── 3. R-8 vendored schema presence (fable.receipt.v1 base is the only one settled at genesis;
#        bay-manifest/autolock schemas are F1/F6 scope per DESIGN_P0.md section 5 honesty ledger) ──
if [ -f "schemas/fable-receipt.schema.json" ]; then
  ll_log "gate-stack" "PASS — schemas/fable-receipt.schema.json present"
else
  ll_log "gate-stack" "FAIL — schemas/fable-receipt.schema.json missing (R-8 vendoring)"
  overall_rc=1
fi

for extra_schema in "bay-manifest" "autolock"; do
  found="$(find schemas -maxdepth 1 -type f -iname "*${extra_schema}*" 2>/dev/null | head -1)"
  if [ -n "$found" ]; then
    ll_log "gate-stack" "PASS — schemas/*${extra_schema}* present (${found})"
  else
    ll_log "gate-stack" "PENDING — schemas/*${extra_schema}* not yet vendored (F1/F6 scope, honesty ledger DESIGN_P0.md section 5)"
    degraded=1
  fi
done

# ── 4. GATE-mirror-readonly: mechanical import grep-gate on the T1.7 stellar-bee mirror
#        (`crates/ll-daemon/src/mirror.rs`, P2 tester-minors work item t2.t). Delegates all logic
#        to gate-mirror-readonly.sh (no duplication) — exit 0 = structurally read-only (PASS), 1 =
#        a control-path import/call-site was found (real defect, FAIL), 2 = the mirror file itself
#        is missing (BLOCKED — an anomaly at P2, since T1.7 sealed at P1). ──
if [ -f "scripts/gate-mirror-readonly.sh" ]; then
  bash "scripts/gate-mirror-readonly.sh"
  mirror_rc=$?
  if [ "$mirror_rc" -eq 0 ]; then
    ll_log "gate-stack" "PASS — GATE-mirror-readonly (mirror.rs structurally read-only)"
  elif [ "$mirror_rc" -eq 1 ]; then
    ll_log "gate-stack" "FAIL — GATE-mirror-readonly found a control-path import/call-site (rc=1; see message above)"
    overall_rc=1
  else
    ll_log "gate-stack" "FAIL — GATE-mirror-readonly BLOCKED (rc=${mirror_rc}; see message above)"
    overall_rc=1
  fi
else
  ll_log "gate-stack" "PENDING — scripts/gate-mirror-readonly.sh not yet landed"
  degraded=1
fi

# ── 5. R2 supply-chain rung (conductor ruling R2): `cargo deny check bans licenses sources
#        --offline`, delegated to gate-deny.sh (no logic duplication — see its own header for the
#        full lane contract, the Goodhart-guard self-test it runs, and why `advisories` is
#        deliberately excluded here and lives in gate-stack-live.sh instead). Exit contract: 0 =
#        PASS, 1 = FAIL (a real bans/licenses/sources finding, or the Goodhart guard proved the
#        rung has gone toothless — both are real defects), 2 = BLOCKED (cargo-deny not installed).
#        Unlike gate-mirror-readonly's BLOCKED (an anomaly, since that file must already exist),
#        cargo-deny's absence is an environment condition, not a code regression — treated as
#        DEGRADED here, matching this script's own "if cargo-deny is installed" conditional. ──
if [ -f "scripts/gate-deny.sh" ]; then
  bash "scripts/gate-deny.sh"
  deny_rc=$?
  if [ "$deny_rc" -eq 0 ]; then
    ll_log "gate-stack" "PASS — R2 supply-chain rung (cargo-deny bans+licenses+sources, Goodhart guard proven)"
  elif [ "$deny_rc" -eq 1 ]; then
    ll_log "gate-stack" "FAIL — R2 supply-chain rung reported a real finding or a toothless guard (rc=1; see message above)"
    overall_rc=1
  else
    ll_log "gate-stack" "DEGRADED — R2 supply-chain rung BLOCKED (rc=${deny_rc}; cargo-deny likely not installed in this environment)"
    degraded=1
  fi
else
  ll_log "gate-stack" "PENDING — scripts/gate-deny.sh not yet landed (R2)"
  degraded=1
fi

if [ "$overall_rc" -ne 0 ]; then
  echo "== gate-stack: FAIL =="
  exit 2
elif [ "$degraded" -ne 0 ]; then
  echo "== gate-stack: DEGRADED (all executable checks passed; some P0 artifacts pending from parallel fibers) =="
  exit 0
else
  echo "== gate-stack: PASS =="
  exit 0
fi
