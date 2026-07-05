#!/usr/bin/env bash
# scripts/gate-stack-live.sh — backs `just gate-stack-live` (R-7, gates/gate-map.toml [lanes.live]).
# SAFETY-CLASS: build+probe-optional — the hermetic sub-run writes only under CARGO_TARGET_DIR;
# the live probes below are READ-ONLY (session/process presence, optional local health endpoints)
# and are OFF by default. This script never touches devenv, never mutates a service, never
# installs anything, never fetches over the network unless a human has explicitly opted in via
# LL_LIVE_PROBE_SERVICES=1 (default unset) — per LL-GENESIS BUILD LAW ("never touch
# services/devenv", "no network fetches").
#
# gate-map.toml: "Everything the hermetic lane runs PLUS live-session and live-substrate criteria.
# Off-habitat: live criteria report HONEST-DEGRADED — never fabricated green, never silently
# skipped." This script runs the hermetic lane first (gate-stack.sh); its own rc becomes the floor.
# Live checks below can only add DEGRADED annotations on top of a passing hermetic run — they never
# themselves cause the overall exit code to regress from PASS/DEGRADED into FAIL, because at P0
# GATE-LL-0's own live_criteria list is empty (gate-map.toml) and no live criteria are yet due.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

echo "== gate-stack-live (live lane; hermetic lane runs first) =="

bash "$ROOT_DIR/scripts/gate-stack.sh"
hermetic_rc=$?
if [ "$hermetic_rc" -ne 0 ]; then
  ll_log "gate-stack-live" "FAIL — hermetic lane (gate-stack) reported rc=${hermetic_rc}; live checks not attempted"
  echo "== gate-stack-live: FAIL =="
  exit "$hermetic_rc"
fi

# ── live check 1: zellij burn-in session presence (read-only) ───────────────────────────────
if ll_have_cmd zellij; then
  if [ -n "${ZELLIJ:-}" ]; then
    ll_log "gate-stack-live" "LIVE — running inside an active zellij session (ZELLIJ=${ZELLIJ})"
  elif zellij list-sessions >/dev/null 2>&1; then
    ll_log "gate-stack-live" "LIVE — at least one zellij session is running (list-sessions succeeded)"
  else
    ll_log "gate-stack-live" "HONEST-DEGRADED — zellij present but no session detected (expected pre-P1/off-habitat; GATE-LL-1 is where a burn-in session becomes REQUIRED)"
  fi
else
  ll_log "gate-stack-live" "HONEST-DEGRADED — zellij not found on PATH (expected off-habitat)"
fi

# ── live check 2: habitat service reachability (opt-in only, read-only HTTP GET if it runs) ─
if [ "${LL_LIVE_PROBE_SERVICES:-0}" = "1" ]; then
  if ll_have_cmd curl; then
    probed=0
    reachable=0
    for hp in "TIERWRIGHT:8201" "WFE2:8143"; do
      name="${hp%%:*}"
      port="${hp##*:}"
      probed=$((probed + 1))
      code="$(curl -s -o /dev/null -w '%{http_code}' -m 1 "http://localhost:${port}/health" 2>/dev/null || echo 000)"
      if [ "$code" = "200" ]; then
        reachable=$((reachable + 1))
        ll_log "gate-stack-live" "LIVE — ${name} :${port}/health -> 200"
      else
        ll_log "gate-stack-live" "HONEST-DEGRADED — ${name} :${port}/health -> ${code} (not reachable)"
      fi
    done
    ll_log "gate-stack-live" "service probe summary: ${reachable}/${probed} reachable"
  else
    ll_log "gate-stack-live" "HONEST-DEGRADED — LL_LIVE_PROBE_SERVICES=1 but curl not found on PATH"
  fi
else
  ll_log "gate-stack-live" "HONEST-DEGRADED — service probes disabled by default (set LL_LIVE_PROBE_SERVICES=1 to opt in to read-only :PORT/health checks)"
fi

echo "== gate-stack-live: PASS (hermetic lane green; live criteria reported honestly above, none block P0) =="
exit 0
