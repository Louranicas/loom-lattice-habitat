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
#
# ONE NAMED EXCEPTION (R2 supply-chain rung, live check 3 below): `cargo deny check advisories`
# needs the network-fetched RustSec advisory database, so it cannot live in the hermetic lane — but
# unlike the zellij-session/service-reachability probes above, when it DOES successfully reach the
# network and reports a real, non-degraded advisory finding, "never fabricate green" means this
# script's own exit code must reflect that finding rather than being unconditionally floored at the
# hermetic lane's rc. Network-unreachable still reports HONEST-DEGRADED (rc unaffected) exactly like
# every other live check here; only a genuine, successfully-fetched advisory result can move this
# script's exit code off 0.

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

# ── live check 3: R2 supply-chain advisory scan (`cargo deny check advisories`, network) ────────
# Needs to reach the RustSec advisory database (git/HTTPS). Bounded with `timeout` so an
# unreachable network degrades honestly instead of hanging this script forever. A network-failure
# heuristic distinguishes "could not check" (HONEST-DEGRADED, never fails this script) from "did
# check, found something" (a real finding — see the header note above for why this one case is
# allowed to move this script's own exit code).
advisories_finding_rc=0
if ll_have_cmd cargo-deny; then
  advisories_out="$(timeout 25 cargo deny check --config "$ROOT_DIR/deny.toml" advisories 2>&1)"
  advisories_rc=$?
  if [ "$advisories_rc" -eq 124 ]; then
    ll_log "gate-stack-live" "HONEST-DEGRADED — cargo deny check advisories timed out after 25s (treated as network-unreachable, not a finding)"
  elif printf '%s' "$advisories_out" | grep -qiE 'could not resolve host|network is unreachable|connection timed out|temporary failure in name resolution|failed to fetch|unable to connect|could not connect|no route to host|ssl handshake|transport error|could not find a ready-to-use socket'; then
    ll_log "gate-stack-live" "HONEST-DEGRADED — cargo deny check advisories could not reach the network (see message below), reason not a real finding"
    printf '%s\n' "$advisories_out" | tail -5
  elif [ "$advisories_rc" -eq 0 ]; then
    ll_log "gate-stack-live" "LIVE — cargo deny check advisories: 0 findings against the current RustSec snapshot"
  else
    finding_count="$(printf '%s' "$advisories_out" | grep -cE '^error\[(vulnerability|unmaintained|unsound|yanked)\]')"
    ll_log "gate-stack-live" "LIVE-FAIL — cargo deny check advisories reported ${finding_count} real finding(s) (rc=${advisories_rc}); this is a true positive, not fabricated green — see 'cargo deny check advisories' for the full report"
    advisories_finding_rc=1
  fi
else
  ll_log "gate-stack-live" "HONEST-DEGRADED — cargo-deny not found on PATH (R2 advisory scan cannot run)"
fi

if [ "$advisories_finding_rc" -ne 0 ]; then
  echo "== gate-stack-live: FAIL (live advisories scan found a real, network-confirmed finding — see above) =="
  exit 1
fi

# ── live check 4: R-15 receipt-coverage fixture drift vs the live gate-map.toml ─
# `crates/ll-comms/src/receipt_coverage/expected.rs`'s `GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`
# is a hermetic, hand-vendored SNAPSHOT of `../loom-lattice/gates/gate-map.toml` — that
# module's own docs say it is deliberately never re-read live inside `cargo test
# --workspace` (filesystem-hermetic lane). Left alone, a live gate-map.toml edit could
# drift from the vendored copy while the hermetic tests keep reporting green (P4 MEDIUM,
# twice-confirmed by a live cross-family security judge). This rung is the honest,
# non-hermetic tripwire for exactly that gap: it runs the crate's own `#[ignore]`d
# `live_gate_map_toml_has_not_drifted_from_the_vendored_fixture` test (never executed by
# the hermetic gate or a bare `cargo test`), which re-parses the live file with the same
# grammar and diffs it against the vendored fixture. An absent live file (off-habitat, or
# the design-corpus path moved) is reported HONEST-DEGRADED, never silently skipped and
# never treated as a failure; a real mismatch reddens this script's exit code.
receipt_drift_rc=0
if ll_have_cmd cargo; then
  drift_out="$(cargo test -p ll-comms --test receipt_coverage -- --ignored --exact \
    live_gate_map_toml_has_not_drifted_from_the_vendored_fixture --nocapture 2>&1)"
  drift_rc=$?
  if printf '%s' "$drift_out" | grep -qF "HONEST-DEGRADED"; then
    ll_log "gate-stack-live" "HONEST-DEGRADED — live gate-map.toml not found (off-habitat or the design-corpus path moved); receipt-coverage drift check skipped, not silently passed"
    # Sibling re-parse fallback (P8 seal-machinery amendment): the live rung
    # above needs the out-of-repo `../loom-lattice/gates/gate-map.toml` and
    # cannot proceed without it — but this repo's OWN self-contained pair
    # (`gates/gate-map.snapshot.toml` and this same
    # `GATE_MAP_REQUIRED_RECEIPTS_FIXTURE`) is still checkable with zero
    # sibling dependency (`scripts/seal-reconcile.sh`'s leg 1/2 — never a
    # second, unrelated drift mechanism, the exact same fixture/grammar this
    # rung already names above). A real leg-1 mismatch is NOT a sibling-
    # absence artifact — it is locally, mechanically provable regardless of
    # the sibling, so it still reddens this script's exit code; leg 1
    # passing only ever softens the log line to name the fallback that ran,
    # never promotes this rung's own verdict past HONEST-DEGRADED (the true
    # live source — the corpus's current edits — was still never read).
    if [ -x "$ROOT_DIR/scripts/seal-reconcile.sh" ]; then
      if reconcile_out="$("$ROOT_DIR/scripts/seal-reconcile.sh" 2>&1)"; then
        ll_log "gate-stack-live" "HONEST-DEGRADED (vendored snapshot) — sibling absent, but the self-contained fallback (gate-map.snapshot.toml vs the vendored receipt-coverage fixture) reports 0 drift"
      else
        ll_log "gate-stack-live" "LIVE-FAIL (vendored snapshot) — sibling absent AND the self-contained fallback (gate-map.snapshot.toml vs the vendored receipt-coverage fixture) itself reports drift; see 'scripts/seal-reconcile.sh' output below"
        printf '%s\n' "$reconcile_out" | tail -20
        receipt_drift_rc=1
      fi
    else
      ll_log "gate-stack-live" "HONEST-DEGRADED (vendored snapshot) — scripts/seal-reconcile.sh not found or not executable; sibling-absent fallback could not run either"
    fi
  elif [ "$drift_rc" -eq 0 ]; then
    ll_log "gate-stack-live" "LIVE — vendored receipt-coverage fixture matches the live gate-map.toml (0 drift)"
  else
    ll_log "gate-stack-live" "LIVE-FAIL — GATE_MAP_REQUIRED_RECEIPTS_FIXTURE has drifted from the live gate-map.toml; re-vendor crates/ll-comms/src/receipt_coverage/expected.rs (see that file's own module docs). Reproduce: cargo test -p ll-comms --test receipt_coverage -- --ignored --exact live_gate_map_toml_has_not_drifted_from_the_vendored_fixture --nocapture"
    printf '%s\n' "$drift_out" | tail -20
    receipt_drift_rc=1
  fi
else
  ll_log "gate-stack-live" "HONEST-DEGRADED — cargo not found on PATH (receipt-coverage drift check cannot run)"
fi

if [ "$receipt_drift_rc" -ne 0 ]; then
  echo "== gate-stack-live: FAIL (receipt-coverage fixture has drifted from the live gate-map.toml — see above) =="
  exit 1
fi

echo "== gate-stack-live: PASS (hermetic lane green; live criteria reported honestly above, none block P0) =="
exit 0
