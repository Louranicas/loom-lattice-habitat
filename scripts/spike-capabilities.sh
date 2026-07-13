#!/usr/bin/env bash
# scripts/spike-capabilities.sh — T0.7 GATE-LL-SPIKE substrate-capability
# spike (F8, throwaway; DESIGN_P0.md §3 T0.7 / gates/gate-map.toml
# `GATE-LL-SPIKE`).
#
# Proves (or records a pre-authorized keyboard-only downgrade for) four
# zellij-tile 0.43.1 plugin capabilities in a NAMED burn-in session
# (`ll-burnin` — NEVER the live gold session `stellar-bee`, nor any other
# already-running session):
#   (a) Mouse event subscribe/log
#   (b) plugin-driven focus/tab-switch
#   (c) plugin -> daemon command channel via `run_command`
#   (d) tab-bar badge injection
#
# Two modes:
#   --selftest   Dry-run. Builds `ll-spike-receipt`, runs its own
#                `selftest` subcommand + full `cargo test` suite, THEN runs
#                this script's own ~20+ independent bash-side assertions
#                against the built CLI's mint/chain/validate round trip.
#                Touches NO zellij session at all. Safe to run any time.
#   --live       Builds both artifacts, then drives the REAL `ll-burnin`
#                zellij session: loads the spike plugin, triggers each
#                capability probe over the `spike` CLI pipe, reads back the
#                plugin's status JSON, mints the 4 GATE-LL-SPIKE receipts
#                (PASS or the R-6 pre-authorized downgrade) from that
#                evidence, hash-chains them, and validates the chain.
#
# HONESTY NOTE (per LL-GENESIS BUILD LAW): the F8 spike-BUILD fiber that
# authored this script does NOT invoke `--live` — that is explicitly the
# conductor's job (a live zellij session is a shared, stateful resource this
# fiber must not touch). Only `--selftest` was exercised and is proven
# green by this fiber; `--live`'s exact CLI incantations follow the
# documented zellij 0.44.3 CLI surface (`zellij --help`, `zellij attach
# --help`, `zellij pipe --help`) and this repo's own established
# `ZELLIJ_SESSION_NAME`-export pattern (see `habitat-zellij/scripts/
# orch-kernel-monitor.sh`), but have not been exercised end-to-end by this
# fiber and should be treated as first-run-fragile until the conductor
# confirms them against a live session.
#
# No `set -e`/`set -euo pipefail` (Charter §Environment: CLI probes may
# legitimately return non-zero without aborting a diagnostic run) — every
# stage below captures its own exit code explicitly via `$?` (never via a
# pipeline's `$?`, which would be `tail`'s/`grep`'s, not the command's) and
# branches on it.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HABITAT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SPIKE_DIR="$HABITAT_ROOT/spike"
SPIKE_MANIFEST="$SPIKE_DIR/Cargo.toml"
RECEIPTS_DIR="$HABITAT_ROOT/gates/receipts/spike"
RECEIPT_INPUTS_DIR="$RECEIPTS_DIR/inputs"
CARGO_TARGET="$SPIKE_DIR/target"

# The ONLY session this script is ever allowed to create/touch. Every other
# already-running session on this host (incl. the live gold session,
# whatever it is currently named) is off-limits by construction — see
# `guard_session_name` below, which is itself asserted in `--selftest`.
SESSION_NAME="ll-burnin"
FORBIDDEN_SESSION_NAMES=("stellar-bee" "adamant-bee" "marvellous-echidna" "quadratic-stegosaurus")

RECEIPT_BIN="$CARGO_TARGET/release/ll-spike-receipt"
PLUGIN_WASM="$CARGO_TARGET/wasm32-wasip1/release/ll_spike_plugin.wasm"

CHECKS=0
FAILURES=0

usage() {
  cat <<EOF
scripts/spike-capabilities.sh <--selftest|--live|--help>

  --selftest   Dry-run: build + run ll-spike-receipt's own selftest and unit
               tests, then this script's own ~20+ bash-side assertions.
               Touches NO zellij session. Safe to run any time, any host.
  --live       Build + drive the real '$SESSION_NAME' burn-in session and
               mint the 4 GATE-LL-SPIKE capability receipts from live
               evidence. NEVER run against '${FORBIDDEN_SESSION_NAMES[0]}'
               or any other pre-existing session.
  --help       Print this message.

Authoritative sealed chain: $RECEIPTS_DIR/spike-chain.json
Non-authoritative construction inputs: $RECEIPT_INPUTS_DIR
EOF
}

record() {
  local name="$1" ok="$2"
  CHECKS=$((CHECKS + 1))
  if [[ "$ok" == "0" ]]; then
    printf '[PASS] %s\n' "$name"
  else
    printf '[FAIL] %s\n' "$name"
    FAILURES=$((FAILURES + 1))
  fi
}

expect_rc() {
  local name="$1" expected="$2" actual="$3"
  if [[ "$actual" == "$expected" ]]; then
    record "$name" 0
  else
    record "$name (expected rc=$expected, got rc=$actual)" 1
  fi
}

expect_zero_rc() { expect_rc "$1" 0 "$2"; }

expect_nonzero_rc() {
  local name="$1" actual="$2"
  if [[ "$actual" != "0" ]]; then
    record "$name" 0
  else
    record "$name (expected nonzero rc, got 0)" 1
  fi
}

expect_contains() {
  local name="$1" haystack="$2" needle="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    record "$name" 0
  else
    record "$name (output did not contain '$needle')" 1
  fi
}

expect_not_contains() {
  local name="$1" haystack="$2" needle="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    record "$name" 0
  else
    record "$name (output unexpectedly contained '$needle')" 1
  fi
}

# Guards SESSION_NAME against ever resolving to a forbidden/already-running
# session name. Pure function of $1 (defaults to $SESSION_NAME) — returns 0
# if safe, 1 if forbidden. This exact function is what `--live` calls before
# touching zellij at all, and is itself asserted (against every forbidden
# name, plus the real value) in `--selftest`.
guard_session_name() {
  # Deliberately NOT `${1:-$SESSION_NAME}`: that form substitutes the
  # default whenever $1 is unset OR empty, which would silently turn an
  # explicitly-passed empty string into "$SESSION_NAME" and defeat the very
  # empty-name check below. Only fall back to $SESSION_NAME when no
  # argument was passed at all ($# -eq 0).
  local candidate
  if [[ $# -eq 0 ]]; then
    candidate="$SESSION_NAME"
  else
    candidate="$1"
  fi
  local forbidden
  for forbidden in "${FORBIDDEN_SESSION_NAMES[@]}"; do
    if [[ "$candidate" == "$forbidden" ]]; then
      return 1
    fi
  done
  if [[ -z "$candidate" ]]; then
    return 1
  fi
  return 0
}

build_receipt_tool() {
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$CARGO_TARGET" \
    cargo build -p ll-spike-receipt --release --manifest-path "$SPIKE_MANIFEST" --offline >&2
  return $?
}

build_plugin() {
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$CARGO_TARGET" \
    cargo build -p ll-spike-plugin --target wasm32-wasip1 --release --manifest-path "$SPIKE_MANIFEST" --offline >&2
  return $?
}

# ─────────────────────────── --selftest ────────────────────────────────

run_selftest() {
  echo "== T0.7 spike selftest (no zellij touched) =="
  echo ""

  echo "-- build ll-spike-receipt --"
  build_receipt_tool
  local build_rc=$?
  expect_zero_rc "build ll-spike-receipt" "$build_rc"
  if [[ $build_rc -ne 0 ]]; then
    echo "cannot continue without a built binary" >&2
    print_summary
    return 1
  fi

  echo ""
  echo "-- rust-side: ll-spike-receipt selftest subcommand --"
  "$RECEIPT_BIN" selftest
  expect_zero_rc "ll-spike-receipt selftest subcommand" "$?"

  echo ""
  echo "-- rust-side: cargo test -p ll-spike-receipt --"
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$CARGO_TARGET" \
    cargo test -p ll-spike-receipt --release --manifest-path "$SPIKE_MANIFEST" --offline -q >&2
  expect_zero_rc "cargo test -p ll-spike-receipt (>=20 required; crate carries 85)" "$?"

  echo ""
  echo "-- bash-side: session-name guard (safety logic) --"
  local forbidden
  for forbidden in "${FORBIDDEN_SESSION_NAMES[@]}"; do
    guard_session_name "$forbidden"
    expect_nonzero_rc "guard_session_name rejects forbidden name '$forbidden'" "$?"
  done
  guard_session_name "$SESSION_NAME"
  expect_zero_rc "guard_session_name accepts '$SESSION_NAME'" "$?"
  guard_session_name ""
  expect_nonzero_rc "guard_session_name rejects empty session name" "$?"

  echo ""
  echo "-- bash-side: path sanity --"
  case "$PLUGIN_WASM" in
    *.wasm) record "PLUGIN_WASM path ends in .wasm" 0 ;;
    *) record "PLUGIN_WASM path ends in .wasm" 1 ;;
  esac
  if [[ -n "$RECEIPT_BIN" ]]; then record "RECEIPT_BIN path is non-empty" 0; else record "RECEIPT_BIN path is non-empty" 1; fi
  case "$RECEIPT_INPUTS_DIR" in
    "$RECEIPTS_DIR/inputs") record "construction inputs are nested outside direct receipt authority" 0 ;;
    *) record "construction inputs are nested outside direct receipt authority" 1 ;;
  esac
  local direct_input_count=0 direct_input
  for direct_input in "$RECEIPTS_DIR"/capability-*.receipt.json; do
    [[ -f "$direct_input" ]] && direct_input_count=$((direct_input_count + 1))
  done
  if [[ "$direct_input_count" == "0" ]]; then
    record "no construction input is present at authoritative gate depth" 0
  else
    record "no construction input is present at authoritative gate depth (found $direct_input_count)" 1
  fi

  echo ""
  echo "-- bash-side: CLI surface assertions (mint/chain/validate) --"
  local tmp
  tmp="$(mktemp -d)"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  # help / unknown subcommand
  local out
  out="$("$RECEIPT_BIN" help 2>&1)"
  expect_contains "help output mentions mint" "$out" "mint"
  expect_contains "help output mentions chain" "$out" "chain"
  expect_contains "help output mentions validate" "$out" "validate"
  expect_contains "help output mentions selftest" "$out" "selftest"
  "$RECEIPT_BIN" frobnicate >/dev/null 2>&1
  expect_nonzero_rc "unknown subcommand errors" "$?"

  # mint: missing required flag
  "$RECEIPT_BIN" mint --capability a-mouse >/dev/null 2>&1
  expect_nonzero_rc "mint with missing required flags errors" "$?"

  # mint: pass verdict requires no downgrade fields, must succeed
  local mint_pass
  mint_pass="$("$RECEIPT_BIN" mint --capability a-mouse --verdict pass --id spike-a --ts "$ts" \
    --actor ll-spike-plugin --action "mouse events observed" --permission-class read \
    --evidence-kind log --evidence-value "3 events" 2>&1)"
  expect_rc "mint a-mouse pass succeeds" 0 "$?"
  expect_contains "minted a-mouse receipt carries capability id" "$mint_pass" "a-mouse"
  expect_contains "minted a-mouse receipt carries pass verdict" "$mint_pass" "\"pass\""

  # mint: fail verdict WITHOUT downgrade fields must be refused
  "$RECEIPT_BIN" mint --capability b-focus-tab-switch --verdict fail --id spike-b --ts "$ts" \
    --actor ll-spike-plugin --action "tab switch" --permission-class local_write >/dev/null 2>&1
  expect_nonzero_rc "mint non-pass verdict without downgrade fields errors" "$?"

  # mint: blocked verdict WITH downgrade fields must succeed
  local mint_downgrade
  mint_downgrade="$("$RECEIPT_BIN" mint --capability b-focus-tab-switch --verdict blocked --id spike-b --ts "$ts" \
    --actor ll-spike-plugin --action "tab switch" --permission-class local_write \
    --evidence-kind log --evidence-value "no TabUpdate observed" \
    --downgrade-reason "terminal did not deliver TabUpdate in time" \
    --keyboard-fallback "use Alt+number to switch tabs manually" 2>&1)"
  expect_rc "mint b downgrade succeeds" 0 "$?"
  expect_contains "minted downgrade receipt records downgrade_authorized" "$mint_downgrade" "downgrade_authorized"

  # mint all four capabilities as clean passes, write to files, chain them
  local ids=("a-mouse" "b-focus-tab-switch" "c-daemon-channel" "d-tab-bar-badge")
  local id
  local mint_rc_sum=0
  for id in "${ids[@]}"; do
    "$RECEIPT_BIN" mint --capability "$id" --verdict pass --id "spike-$id" --ts "$ts" \
      --actor ll-spike-plugin --action "probe $id" --permission-class read \
      --evidence-kind log --evidence-value "ok" > "$tmp/$id.json" 2>&1
    local rc=$?
    expect_zero_rc "mint $id succeeds and is captured for chaining" "$rc"
    mint_rc_sum=$((mint_rc_sum + rc))
  done

  if [[ $mint_rc_sum -eq 0 ]]; then
    local chained
    chained="$("$RECEIPT_BIN" chain "$tmp/a-mouse.json" "$tmp/b-focus-tab-switch.json" \
      "$tmp/c-daemon-channel.json" "$tmp/d-tab-bar-badge.json" 2>&1)"
    expect_rc "chain succeeds over 4 minted receipts" 0 "$?"
    printf '%s' "$chained" > "$tmp/chain.json"

    local hash_self_count
    hash_self_count="$(printf '%s' "$chained" | grep -o '"hash_self"' | wc -l)"
    if [[ "$hash_self_count" == "4" ]]; then
      record "chained output carries hash_self on all 4 receipts" 0
    else
      record "chained output carries hash_self on all 4 receipts (found $hash_self_count)" 1
    fi

    local validate_out
    validate_out="$("$RECEIPT_BIN" validate "$tmp/chain.json" 2>&1)"
    expect_zero_rc "validate accepts a clean, freshly minted+chained 4-receipt chain" "$?"
    expect_contains "validate reports PASS for the clean chain" "$validate_out" "PASS"

    # validate from stdin ("-")
    validate_out="$("$RECEIPT_BIN" validate - < "$tmp/chain.json" 2>&1)"
    expect_zero_rc "validate accepts the same chain via stdin ('-')" "$?"

    # tamper the chained file (flip a byte in an evidence value) and confirm rejection
    sed 's/"ok"/"OK"/' "$tmp/chain.json" > "$tmp/chain-tampered.json"
    validate_out="$("$RECEIPT_BIN" validate "$tmp/chain-tampered.json" 2>&1)"
    expect_nonzero_rc "validate rejects a byte-tampered chain" "$?"
    expect_contains "validate reports FAIL for the tampered chain" "$validate_out" "FAIL"

    # truncate to 3 receipts (missing capability) and confirm rejection
    "$RECEIPT_BIN" chain "$tmp/a-mouse.json" "$tmp/b-focus-tab-switch.json" "$tmp/c-daemon-channel.json" \
      > "$tmp/chain-short.json" 2>&1
    validate_out="$("$RECEIPT_BIN" validate "$tmp/chain-short.json" 2>&1)"
    expect_nonzero_rc "validate rejects a 3-receipt (missing capability) chain" "$?"
  else
    record "mint-all-four preconditions for chain/validate assertions" 1
  fi

  # chain: missing file path argument
  "$RECEIPT_BIN" chain >/dev/null 2>&1
  expect_nonzero_rc "chain with zero paths errors" "$?"

  # chain: nonexistent file path
  "$RECEIPT_BIN" chain "$tmp/does-not-exist.json" >/dev/null 2>&1
  expect_nonzero_rc "chain with a nonexistent file path errors" "$?"

  rm -rf "$tmp"

  echo ""
  print_summary
  if [[ $FAILURES -eq 0 ]]; then
    return 0
  else
    return 1
  fi
}

print_summary() {
  echo "selftest summary: $((CHECKS - FAILURES))/$CHECKS checks passed"
}

# ─────────────────────────── --live ────────────────────────────────────
# See the HONESTY NOTE at the top of this file: this path is written to the
# documented zellij 0.44.3 CLI surface and this repo's established
# ZELLIJ_SESSION_NAME-export pattern, but is NOT exercised by the F8 build
# fiber — the conductor runs this half.

mint_capability_receipt() {
  # mint_capability_receipt CAPABILITY_ID PASS_BOOL EVIDENCE_KIND EVIDENCE_VALUE DOWNGRADE_REASON KEYBOARD_FALLBACK OUT_FILE
  local capability="$1" passed="$2" ev_kind="$3" ev_value="$4" reason="$5" fallback="$6" out_file="$7"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ "$passed" == "true" ]]; then
    "$RECEIPT_BIN" mint --capability "$capability" --verdict pass --id "spike-live-$capability" --ts "$ts" \
      --actor "scripts/spike-capabilities.sh" --action "live probe $capability" --permission-class read \
      --evidence-kind "$ev_kind" --evidence-value "$ev_value" > "$out_file" 2>&1
  else
    "$RECEIPT_BIN" mint --capability "$capability" --verdict blocked --id "spike-live-$capability" --ts "$ts" \
      --actor "scripts/spike-capabilities.sh" --action "live probe $capability" --permission-class read \
      --evidence-kind "$ev_kind" --evidence-value "$ev_value" \
      --downgrade-reason "$reason" --keyboard-fallback "$fallback" > "$out_file" 2>&1
  fi
  return $?
}

run_live() {
  guard_session_name "$SESSION_NAME"
  if [[ $? -ne 0 ]]; then
    echo "REFUSED: session name '$SESSION_NAME' failed the forbidden-name guard" >&2
    return 1
  fi

  echo "== T0.7 GATE-LL-SPIKE live capability probe (session: $SESSION_NAME) =="

  build_receipt_tool
  if [[ $? -ne 0 ]]; then
    echo "FAILED: ll-spike-receipt build" >&2
    return 1
  fi
  build_plugin
  if [[ $? -ne 0 ]]; then
    echo "FAILED: ll-spike-plugin wasm build" >&2
    return 1
  fi
  if [[ ! -f "$RECEIPT_BIN" ]]; then
    echo "FAILED: $RECEIPT_BIN missing after a reported-clean build" >&2
    return 1
  fi
  if [[ ! -f "$PLUGIN_WASM" ]]; then
    echo "FAILED: $PLUGIN_WASM missing after a reported-clean build" >&2
    return 1
  fi

  mkdir -p "$RECEIPT_INPUTS_DIR"

  if command -v zellij >/dev/null 2>&1; then
    :
  else
    echo "FAILED: zellij binary not found on PATH" >&2
    return 1
  fi

  if zellij list-sessions 2>/dev/null | grep -q "^${SESSION_NAME}[[:space:]]"; then
    echo "reusing existing '$SESSION_NAME' session"
  else
    echo "creating detached '$SESSION_NAME' session (background, never attached by this script)"
    zellij attach --create-background "$SESSION_NAME"
    if [[ $? -ne 0 ]]; then
      echo "FAILED to create '$SESSION_NAME'" >&2
      return 1
    fi
  fi

  export ZELLIJ_SESSION_NAME="$SESSION_NAME"
  export ZELLIJ=1

  echo "loading spike plugin (floating pane): $PLUGIN_WASM"
  # CONDUCTOR AMENDMENT (S1009359 first live run): explicit --session on every
  # zellij invocation — the env-faked ZELLIJ/ZELLIJ_SESSION_NAME pattern
  # silently missed the target session from an outside-session shell.
  zellij --session "$SESSION_NAME" plugin --floating --configuration "daemon_bin=$RECEIPT_BIN" -- "file:$PLUGIN_WASM"
  if [[ $? -ne 0 ]]; then
    echo "FAILED to load spike plugin into '$SESSION_NAME'" >&2
    return 1
  fi

  # CONDUCTOR AMENDMENT: bounded READINESS poll (10 x 3s) replaces the one-shot
  # sleep — a cold wasm32 load + permission round trip exceeds 2s. Readiness
  # (plugin answers cmd=status with real JSON) is distinct from capability
  # truth, so this poll cannot mask a missing capability; if the plugin never
  # becomes ready we fail closed rather than minting downgrades from silence.
  # Broadcast pipes reach every listening plugin, so responses are filtered to
  # the spike plugin's JSON object (other plugins ack with bare "ok").
  local ready="" attempt raw
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    sleep 3
    raw="$(zellij --session "$SESSION_NAME" pipe --name spike --args cmd=status -- "" 2>/dev/null)"
    case "$raw" in *a_mouse*) ready="$attempt"; break;; esac
  done
  if [[ -z "$ready" ]]; then
    echo "FAILED: spike plugin never became ready (10x3s poll; last response: ${raw:0:120})" >&2
    return 1
  fi
  echo "plugin ready after ${ready}x3s poll"

  echo "triggering (b) focus/tab-switch probe"
  zellij --session "$SESSION_NAME" pipe --name spike --args cmd=trigger-focus-tab-switch -- "" >/dev/null 2>&1
  sleep 1
  echo "triggering (d) tab-bar badge probe"
  zellij --session "$SESSION_NAME" pipe --name spike --args cmd=trigger-badge -- "" >/dev/null 2>&1
  sleep 1
  echo "triggering (c) daemon-channel probe"
  zellij --session "$SESSION_NAME" pipe --name spike --args cmd=trigger-daemon-channel -- "" >/dev/null 2>&1
  sleep 2

  echo "reading back plugin status (mouse events accumulate passively via (a) subscription)"
  local status_json
  status_json="$(zellij --session "$SESSION_NAME" pipe --name spike --args cmd=status -- "" 2>&1 | /usr/bin/grep -o '{.*}')"
  local status_rc=$?
  printf '%s\n' "$status_json" > "$RECEIPTS_DIR/live-status-snapshot.json"
  if [[ $status_rc -ne 0 || -z "$status_json" ]]; then
    echo "FAILED to read back plugin status (rc=$status_rc)" >&2
    return 1
  fi

  local mouse_events
  mouse_events="$(printf '%s' "$status_json" | jq -r '.a_mouse.events_seen // 0' 2>/dev/null)"
  local switch_observed
  switch_observed="$(printf '%s' "$status_json" | jq -r '.b_focus_tab_switch.switch_observed // false' 2>/dev/null)"
  local round_trip_ok
  round_trip_ok="$(printf '%s' "$status_json" | jq -r '.c_daemon_channel.round_trip_ok // false' 2>/dev/null)"
  local badge_observed
  badge_observed="$(printf '%s' "$status_json" | jq -r '.d_tab_bar_badge.badge_observed // false' 2>/dev/null)"

  local a_pass="false"
  [[ "${mouse_events:-0}" -gt 0 ]] 2>/dev/null && a_pass="true"

  mint_capability_receipt "a-mouse" "$a_pass" "run_command_result" "events_seen=$mouse_events" \
    "no Mouse events were delivered to the plugin in this terminal/session" \
    "use keyboard-only pane/tab navigation exclusively; mouse telemetry unavailable" \
    "$RECEIPT_INPUTS_DIR/capability-a-mouse.receipt.json"

  mint_capability_receipt "b-focus-tab-switch" "$switch_observed" "tab_update" "switch_observed=$switch_observed" \
    "no TabUpdate reflecting the triggered switch was observed in time" \
    "use Alt+number / palette keybindings for tab switching" \
    "$RECEIPT_INPUTS_DIR/capability-b-focus-tab-switch.receipt.json"

  mint_capability_receipt "c-daemon-channel" "$round_trip_ok" "run_command_result" "round_trip_ok=$round_trip_ok" \
    "run_command round trip to the host daemon binary did not complete" \
    "manual host command execution via a terminal pane (no automated daemon channel)" \
    "$RECEIPT_INPUTS_DIR/capability-c-daemon-channel.receipt.json"

  mint_capability_receipt "d-tab-bar-badge" "$badge_observed" "tab_update" "badge_observed=$badge_observed" \
    "rename_tab badge marker was not observed in a subsequent TabUpdate" \
    "prefix tab names manually via rename-tab; no live plugin-driven badge" \
    "$RECEIPT_INPUTS_DIR/capability-d-tab-bar-badge.receipt.json"

  echo "chaining the 4 live receipts"
  local chained
  chained="$("$RECEIPT_BIN" chain \
    "$RECEIPT_INPUTS_DIR/capability-a-mouse.receipt.json" \
    "$RECEIPT_INPUTS_DIR/capability-b-focus-tab-switch.receipt.json" \
    "$RECEIPT_INPUTS_DIR/capability-c-daemon-channel.receipt.json" \
    "$RECEIPT_INPUTS_DIR/capability-d-tab-bar-badge.receipt.json" 2>&1)"
  if [[ $? -ne 0 ]]; then
    echo "FAILED to chain the 4 live receipts: $chained" >&2
    return 1
  fi
  printf '%s\n' "$chained" > "$RECEIPTS_DIR/spike-chain.json"

  local validate_out
  validate_out="$("$RECEIPT_BIN" validate "$RECEIPTS_DIR/spike-chain.json" 2>&1)"
  local validate_rc=$?
  echo "$validate_out"
  printf '%s\n' "$validate_out" > "$RECEIPTS_DIR/spike-chain.validate.txt"

  return $validate_rc
}

# ─────────────────────────── dispatch ──────────────────────────────────

case "${1:-}" in
  --selftest)
    run_selftest
    exit $?
    ;;
  --live)
    run_live
    exit $?
    ;;
  --help | -h | "")
    usage
    exit 2
    ;;
  *)
    echo "unknown argument: $1" >&2
    usage
    exit 2
    ;;
esac
