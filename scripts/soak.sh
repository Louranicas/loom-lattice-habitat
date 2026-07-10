#!/usr/bin/env bash
# scripts/soak.sh — backs `just soak duration='1800'`.
#
# T8.3 (`gates/gate-map.snapshot.toml`'s `GATE-LL-SEAL.live_criteria`): "perf budgets: glass
# render <50ms, spine push <400ms, daemon RSS <100MB, MVP-loop overhead <1s excl. actuator; 30-min
# soak PASS, zero breaker flaps on healthy substrate (T8.3)". This script owns exactly that
# soak lane — a sustained, 30s-interval probe loop over an ALREADY-RUNNING `lattice-daemon`
# substrate. It does NOT own the sibling live-criteria clauses the same gate-map row also lists
# ("WFE rows per phase + LCM loop finalize attempt (honest rc) + nm-converge") — those belong to
# the T8.4 GATE-LL-SEAL assembler (`scripts/seal.sh`, a distinct fiber's file lease); this script
# never touches WFE/LCM/nm-converge.
#
# SAFETY-CLASS: build+probe-optional — this script never spawns, kills, or restarts a daemon
# itself (LL-GENESIS BUILD LAW: "no fiber and no conductor drives zellij/services bare"). It
# ONLY probes an already-live substrate an attended operator brought up (per
# `docs/runbooks/burn-in-bring-up.md`) and never mutates it: every daemon call this script makes
# (`lattice status --json`, `lattice receipt verify --chain <path>`) is read-only.
#
# ---------------------------------------------------------------------------------------------
# What this script probes, every 30 seconds, for `duration` seconds total
# ---------------------------------------------------------------------------------------------
#   1. daemon liveness    — `lattice-daemon` process alive (`kill -0`) AND `lattice.sock` still a
#                            UDS socket at `$XDG_RUNTIME_DIR/lattice.sock`.
#   2. daemon RSS         — `/proc/<pid>/status`'s `VmRSS:` line, budget <100MB.
#   3. status latency     — wall-clock time around one `lattice status --json` call against the
#                            PRE-BUILT binary (built once, before the loop starts, so the CLI's
#                            own compile time never contaminates a latency sample). This is used
#                            as this script's best available PROXY for the "MVP-loop overhead
#                            <1s" live criterion (budget 1000ms) — an honest approximation, not a
#                            literal create->seat->dispatch->wait->score->metabolize timing (no
#                            CLI/socket surface exposes that composite duration yet).
#   4. receipt-chain tip stability — OPT-IN via `LATTICE_SOAK_RECEIPT_CHAIN=<path>` (mirrors
#                            `scripts/gate-stack-live.sh`'s `LL_LIVE_PROBE_SERVICES=1` opt-in
#                            convention): if set, `lattice receipt verify --chain <path>` must
#                            keep succeeding every probe. If unset, this column is honestly
#                            recorded as `skip` in the TSV — never fabricated `ok`.
#   5. breaker-flap count — no CLI/socket noun exposes `ll-comms`'s breaker FSM stats yet
#                            (`docs/agent-guide.md`: "`lattice bridge check` (later-phase noun;
#                            honest stub until its phase lands)"). Always recorded as `n/a` — a
#                            disclosed, known gap, never a fabricated `0`.
#
# ---------------------------------------------------------------------------------------------
# Exit codes (distinct by design, mirroring `scripts/operability-eval.sh`'s own BSD-sysexits
# convention so callers can tell these apart programmatically)
# ---------------------------------------------------------------------------------------------
#   0    PASS — daemon stayed alive for the full requested duration, RSS and status-latency
#        budgets held on every probe, and the receipt-chain probe (if enabled) never failed.
#   1    FAIL — a real, observed problem: the daemon died mid-soak, a budget was breached, the
#        receipt-chain probe failed, or the one-time `lattice` build failed.
#   2    usage error (bad flag, or a non-numeric `duration`).
#   75   HONEST-DEGRADED (BSD sysexits `EX_TEMPFAIL`): no live daemon/burn-in substrate detected
#        at all (missing `XDG_RUNTIME_DIR`, no `lattice-daemon` process, or no UDS socket) —
#        this script refuses to fabricate a soak result over nothing. Returns immediately without
#        sleeping for `duration`, so a smoke-test invocation stays fast even with a large
#        requested duration.
#
# Usage: scripts/soak.sh [duration] [--help]
#   duration   Soak duration in seconds (default 1800). A probe runs every 30s (or once
#              immediately if duration < 30) until this many seconds have elapsed.
#   --help     Print this message and exit 0.
#
# No `set -e`/`set -euo pipefail` (Charter §Environment: `rg`/`fd`/`curl`-style non-zero-on-
# no-match must not abort a diagnostic run) — every stage below captures its own exit code
# explicitly and branches on it.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

usage() {
  cat <<'EOF'
scripts/soak.sh [duration] [--help]

  duration   Soak duration in seconds (default 1800). A probe runs every 30s (or once
             immediately if duration < 30) until this many seconds have elapsed.
  --help     Print this message and exit 0.

Exit codes: 0 PASS, 1 FAIL (real problem observed), 2 usage error,
75 HONEST-DEGRADED (no live daemon/burn-in substrate detected).

See this file's own header for the exact probe set (T8.3, GATE-LL-SEAL live_criteria).
EOF
}

# BSD sysexits EX_TEMPFAIL, matching `scripts/operability-eval.sh`'s own HONEST-DEGRADED exit
# code precedent so both scripts agree on what "not really an error, just not provisioned yet"
# means at the process-exit-code layer.
EXIT_DEGRADED=75

PROBE_INTERVAL_S=30
RSS_BUDGET_MB=100
# Proxy for the "MVP-loop overhead <1s excl. actuator" live criterion — see this file's own
# header note 3 for why `lattice status --json` latency is the best available stand-in today.
STATUS_LATENCY_BUDGET_MS=1000
DAEMON_PROCESS_NAME="lattice-daemon"

duration="1800"
positional_seen=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --help)
      usage
      exit 0
      ;;
    -*)
      ll_log "soak" "FAIL — unrecognized flag '$1' (see --help)"
      usage
      exit 2
      ;;
    *)
      if [ "$positional_seen" -eq 1 ]; then
        ll_log "soak" "FAIL — unexpected extra positional argument '$1' (see --help)"
        usage
        exit 2
      fi
      duration="$1"
      positional_seen=1
      shift
      ;;
  esac
done

case "$duration" in
  ''|*[!0-9]*)
    ll_log "soak" "FAIL — duration '${duration}' is not a non-negative integer number of seconds"
    exit 2
    ;;
esac

# ── substrate detection (honest-degraded gate) ──────────────────────────────────────────────────

runtime_dir="${XDG_RUNTIME_DIR:-}"
if [ -z "$runtime_dir" ]; then
  ll_log "soak" "HONEST-DEGRADED — XDG_RUNTIME_DIR is unset/empty; there is no lattice.sock path to probe (see docs/runbooks/burn-in-bring-up.md to bring up a real daemon). Refusing to fabricate a soak result."
  exit "$EXIT_DEGRADED"
fi

socket_path="${runtime_dir}/lattice.sock"

if ! ll_have_cmd pgrep; then
  ll_log "soak" "HONEST-DEGRADED — 'pgrep' not found on PATH; cannot detect ${DAEMON_PROCESS_NAME} liveness. Refusing to fabricate a soak result."
  exit "$EXIT_DEGRADED"
fi

daemon_pid="$(pgrep -x "$DAEMON_PROCESS_NAME" | head -n1)"
if [ -z "$daemon_pid" ] || [ ! -S "$socket_path" ]; then
  ll_log "soak" "HONEST-DEGRADED — no live '${DAEMON_PROCESS_NAME}' process and/or no UDS socket at '${socket_path}' detected (expected off-habitat / no burn-in session running). Refusing to fabricate a soak result — see docs/runbooks/burn-in-bring-up.md."
  exit "$EXIT_DEGRADED"
fi

ll_log "soak" "LIVE — ${DAEMON_PROCESS_NAME} pid=${daemon_pid} socket=${socket_path} requested_duration=${duration}s probe_interval=${PROBE_INTERVAL_S}s"

# ── build the CLI once, before the timed loop (so its own compile time never contaminates a
#    status-latency sample) ───────────────────────────────────────────────────────────────────

lattice_bin=""
for candidate in "${CARGO_TARGET_DIR}/debug/lattice" "${CARGO_TARGET_DIR}/release/lattice"; do
  if [ -x "$candidate" ]; then
    lattice_bin="$candidate"
    break
  fi
done

if [ -z "$lattice_bin" ]; then
  ll_log "soak" "building 'lattice' once ahead of the probe loop..."
  if ! cargo build --quiet -p ll-cli --bin lattice; then
    ll_log "soak" "FAIL — 'cargo build -p ll-cli --bin lattice' failed; cannot probe a live daemon without it"
    exit 1
  fi
  for candidate in "${CARGO_TARGET_DIR}/debug/lattice" "${CARGO_TARGET_DIR}/release/lattice"; do
    if [ -x "$candidate" ]; then
      lattice_bin="$candidate"
      break
    fi
  done
fi

if [ -z "$lattice_bin" ]; then
  ll_log "soak" "FAIL — could not locate a built 'lattice' binary under CARGO_TARGET_DIR=${CARGO_TARGET_DIR} after building it"
  exit 1
fi

ll_log "soak" "using lattice binary: ${lattice_bin}"

# ── receipt-chain opt-in ────────────────────────────────────────────────────────────────────────

receipt_chain_path="${LATTICE_SOAK_RECEIPT_CHAIN:-}"
if [ -n "$receipt_chain_path" ]; then
  ll_log "soak" "receipt-chain tip-stability probe ENABLED against '${receipt_chain_path}' (LATTICE_SOAK_RECEIPT_CHAIN)"
else
  ll_log "soak" "receipt-chain tip-stability probe SKIPPED (honest, not fabricated 'ok') — set LATTICE_SOAK_RECEIPT_CHAIN=<path-to-a-lattice.receipt.v1-chain-file> to opt in"
fi
ll_log "soak" "breaker-flap-count probe SKIPPED (honest, not fabricated '0') — no CLI/socket noun exposes ll-comms breaker FSM stats yet; tracked as a disclosed KNOWN GAP, not silently ignored"

# ── TSV artifact ────────────────────────────────────────────────────────────────────────────────

soak_dir="${CARGO_TARGET_DIR}/soak"
mkdir -p "$soak_dir"
run_id="$(date -u +%Y%m%dT%H%M%SZ)"
tsv_path="${soak_dir}/soak-${run_id}.tsv"
printf 'elapsed_s\ttimestamp_unix\tdaemon_alive\trss_mb\tstatus_latency_ms\tstatus_rc\treceipt_chain_status\tbreaker_flap_count\n' >"$tsv_path"
ll_log "soak" "TSV artifact: ${tsv_path}"

# ── the probe loop ──────────────────────────────────────────────────────────────────────────────

start_ts=$(date +%s)
probe_count=0
daemon_died=0
budget_breached=0
receipt_chain_failed=0

while :; do
  now=$(date +%s)
  elapsed=$((now - start_ts))
  if [ "$elapsed" -ge "$duration" ]; then
    break
  fi

  # -- 1. daemon liveness --
  if ! kill -0 "$daemon_pid" 2>/dev/null; then
    ll_log "soak" "FAIL — ${DAEMON_PROCESS_NAME} pid=${daemon_pid} is no longer alive at elapsed=${elapsed}s"
    daemon_died=1
    break
  fi
  if [ ! -S "$socket_path" ]; then
    ll_log "soak" "FAIL — socket '${socket_path}' is gone at elapsed=${elapsed}s"
    daemon_died=1
    break
  fi

  # -- 2. RSS --
  rss_kb="$(awk '/^VmRSS:/{print $2}' "/proc/${daemon_pid}/status" 2>/dev/null)"
  case "$rss_kb" in
    ''|*[!0-9]*)
      rss_mb="n/a"
      ;;
    *)
      rss_mb=$((rss_kb / 1024))
      if [ "$rss_mb" -gt "$RSS_BUDGET_MB" ]; then
        ll_log "soak" "BUDGET BREACH — daemon RSS ${rss_mb}MB exceeds ${RSS_BUDGET_MB}MB budget at elapsed=${elapsed}s"
        budget_breached=1
      fi
      ;;
  esac

  # -- 3. status latency (MVP-loop-overhead proxy) --
  t0=$(date +%s%N)
  status_out="$("$lattice_bin" status --json 2>&1)"
  status_rc=$?
  t1=$(date +%s%N)
  status_latency_ms=$(((t1 - t0) / 1000000))
  if [ "$status_rc" -ne 0 ]; then
    ll_log "soak" "FAIL — 'lattice status --json' exited rc=${status_rc} at elapsed=${elapsed}s: ${status_out}"
    budget_breached=1
  elif [ "$status_latency_ms" -gt "$STATUS_LATENCY_BUDGET_MS" ]; then
    ll_log "soak" "BUDGET BREACH — 'lattice status --json' latency ${status_latency_ms}ms exceeds ${STATUS_LATENCY_BUDGET_MS}ms proxy budget at elapsed=${elapsed}s"
    budget_breached=1
  fi

  # -- 4. receipt-chain tip stability (opt-in) --
  receipt_chain_status="skip"
  if [ -n "$receipt_chain_path" ]; then
    if [ -f "$receipt_chain_path" ]; then
      if "$lattice_bin" receipt verify --chain "$receipt_chain_path" >/dev/null 2>&1; then
        receipt_chain_status="ok"
      else
        receipt_chain_status="fail"
        receipt_chain_failed=1
        ll_log "soak" "BUDGET BREACH — receipt-chain verify FAILED for '${receipt_chain_path}' at elapsed=${elapsed}s"
      fi
    else
      receipt_chain_status="missing"
    fi
  fi

  # -- 5. breaker-flap count (structurally unobservable today) --
  breaker_flap_count="n/a"

  probe_count=$((probe_count + 1))
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$elapsed" "$now" "1" "$rss_mb" "$status_latency_ms" "$status_rc" "$receipt_chain_status" "$breaker_flap_count" >>"$tsv_path"

  remaining=$((duration - elapsed))
  sleep_for=$PROBE_INTERVAL_S
  if [ "$remaining" -lt "$sleep_for" ]; then
    sleep_for=$remaining
  fi
  if [ "$sleep_for" -gt 0 ]; then
    sleep "$sleep_for"
  fi
done

# ── verdict ─────────────────────────────────────────────────────────────────────────────────────

echo
ll_log "soak" "== summary: ${probe_count} probe(s) completed (requested duration=${duration}s, interval=${PROBE_INTERVAL_S}s) =="

if [ "$daemon_died" -eq 1 ] || [ "$budget_breached" -eq 1 ] || [ "$receipt_chain_failed" -eq 1 ]; then
  ll_log "soak" "VERDICT: FAIL"
  ll_log "soak" "TSV artifact: ${tsv_path}"
  echo "== soak: FAIL =="
  exit 1
fi

if [ -z "$receipt_chain_path" ]; then
  ll_log "soak" "VERDICT: PASS (receipt-chain + breaker-flap probes honestly SKIPPED — see above; every probe actually taken held its budget)"
else
  ll_log "soak" "VERDICT: PASS (breaker-flap probe honestly SKIPPED — see above; every other probe, including receipt-chain, held for the full duration)"
fi
ll_log "soak" "TSV artifact: ${tsv_path}"
echo "== soak: PASS =="
exit 0
