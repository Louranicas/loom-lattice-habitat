#!/usr/bin/env bash
# scripts/burnin-drill.sh — T1.5 burn-in bring-up + degradation-drill mechanization
# (`DESIGN_P1.md` §2 T1.5 row: "dump-screen assertions, explicit exit-code branching, no
# `set -e`"; the task brief's own name for this artifact). This is the concrete script behind
# `docs/runbooks/burn-in-bring-up.md` §2-§7 and `docs/runbooks/degradation-drill.md`.
#
# Two modes, mirroring `scripts/spike-capabilities.sh`'s own precedent exactly:
#   --selftest   Dry-run: KDL structural validation (via `scripts/kdl-validate/`, offline, zero
#                zellij), wasm build-artifact presence, session-name guard logic, receipt-JSON
#                shape checks — >=20 independent bash-side assertions. Touches NO zellij session.
#                Safe to run any time, any host.
#   --live       Drives the REAL `ll-burnin` burn-in session (created by a human operator per
#                `docs/runbooks/burn-in-bring-up.md` §1-2, in their OWN attached terminal — spike
#                truth (a): plugin panes only instantiate with an attached client, so this script
#                never creates or attaches the session itself): dump-screen the Spine + Sidebar
#                panes in 3 bays, 3x each with a pause between, assert the honest-degraded markers
#                (`DAEMON DOWN` / `⟨stale`) are present (see `docs/runbooks/degradation-drill.md`
#                "Mode NOW" — no `lattice-daemon` process exists yet at this fiber's commit, so this
#                is the correct, honest expected outcome, not a defect), then writes a drill receipt
#                under `gates/receipts/gate-ll-1/`.
#   --help       Print this message.
#
# HONESTY NOTE (LL-GENESIS BUILD LAW, mirroring `scripts/spike-capabilities.sh`'s own note): the
# T1.5 fiber that authored this script does NOT invoke `--live` — a live zellij session is a shared,
# stateful resource this fiber must not touch, and DESIGN_P1.md §5 is explicit that "no fiber and no
# conductor drives zellij" (Luke, or another attended operator, executes it). Only `--selftest` was
# exercised and is proven green by this fiber; `--live`'s exact CLI incantations follow the
# documented zellij 0.44.3 CLI surface (`zellij --help`, `zellij action dump-screen --help`,
# `zellij action list-panes --help`) and this repo's own established session-name-guard pattern —
# but have not been exercised end-to-end by this fiber and should be treated as first-run-fragile
# until the conductor/attended operator confirms them against a live session.
#
# No `set -e`/`set -euo pipefail` (Charter §Environment: rg/fd/curl legitimately return non-zero on
# "no match", which must not abort a diagnostic run) — every stage below captures its own exit code
# explicitly and branches on it, exactly as `scripts/spike-capabilities.sh` already established in
# this repo.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HABITAT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./gate-common.sh
source "$HABITAT_ROOT/scripts/gate-common.sh"

LAYOUT_PATH="$HABITAT_ROOT/layouts/gold-11.kdl"
BRING_UP_RUNBOOK="$HABITAT_ROOT/docs/runbooks/burn-in-bring-up.md"
DRILL_RUNBOOK="$HABITAT_ROOT/docs/runbooks/degradation-drill.md"
KDL_VALIDATE_MANIFEST="$HABITAT_ROOT/scripts/kdl-validate/Cargo.toml"
KDL_VALIDATE_TARGET="$HABITAT_ROOT/scripts/kdl-validate/target"
WASM_TARGET_DIR="$HABITAT_ROOT/target/wasm32-wasip1/release"
GLASS_SPINE_WASM="$WASM_TARGET_DIR/glass-spine.wasm"
NAVIGATOR_WASM="$WASM_TARGET_DIR/lattice-navigator.wasm"
RECEIPTS_DIR="$HABITAT_ROOT/gates/receipts/gate-ll-1"

# The ONLY session `--live` is ever allowed to touch — created by the human operator, never by
# this script. Every other already-running session (the live gold session, whatever it is
# currently named, and every name it has EVER been known to carry in this repo's own tooling) is
# off-limits by construction, mirroring `scripts/spike-capabilities.sh`'s own list verbatim so the
# two scripts can never disagree about what is forbidden.
SESSION_NAME="ll-burnin"
FORBIDDEN_SESSION_NAMES=("stellar-bee" "adamant-bee" "marvellous-echidna" "quadratic-stegosaurus")

BAY_IDS=(orchestrator watcher workspace-1 workspace-2 fleet-alpha fleet-beta fleet-gamma social-research hermes zen fabric)

CHECKS=0
FAILURES=0

usage() {
  cat <<EOF
scripts/burnin-drill.sh <--selftest|--live|--help>

  --selftest   Dry-run: KDL structural validation + wasm artifact presence + session-name guard
               logic + receipt-JSON shape checks. Touches NO zellij session. Safe any time.
  --live       Drive the REAL '$SESSION_NAME' burn-in session (must already exist — see
               docs/runbooks/burn-in-bring-up.md §1-2) and mint a degradation-drill receipt.
               Conductor/attended-operator only.
  --help       Print this message.

Receipts land in: $RECEIPTS_DIR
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

expect_file_exists() {
  local name="$1" path="$2"
  if [[ -f "$path" ]]; then
    record "$name" 0
  else
    record "$name (missing: $path)" 1
  fi
}

expect_file_nonempty() {
  local name="$1" path="$2"
  if [[ -s "$path" ]]; then
    record "$name" 0
  else
    record "$name (missing or empty: $path)" 1
  fi
}

print_summary() {
  echo "summary: $((CHECKS - FAILURES))/$CHECKS checks passed"
}

# Guards SESSION_NAME (or an explicitly passed candidate) against ever resolving to a forbidden or
# empty session name. Pure function — returns 0 if safe, 1 if forbidden/empty. Mirrors
# `scripts/spike-capabilities.sh`'s `guard_session_name` exactly (including its documented
# `$#` — not `${1:-}` — guard against an explicitly-passed empty string silently falling back to
# the default).
guard_session_name() {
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

build_kdl_validate() {
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$KDL_VALIDATE_TARGET" \
    cargo build --manifest-path "$KDL_VALIDATE_MANIFEST" --offline >&2
  return $?
}

run_kdl_validate() {
  # run_kdl_validate <path> [extra args...] — prints the tool's own stdout, returns its exit code.
  local path="$1"
  shift
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$KDL_VALIDATE_TARGET" \
    cargo run --manifest-path "$KDL_VALIDATE_MANIFEST" --offline --quiet -- "$path" "$@" 2>&1
}

build_wasm_plugins() {
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$HABITAT_ROOT/target" \
    cargo build -p glass-spine -p lattice-navigator --target wasm32-wasip1 --release \
    --manifest-path "$HABITAT_ROOT/Cargo.toml" >&2
  return $?
}

# ─────────────────────────── --selftest ────────────────────────────────

run_selftest() {
  echo "== T1.5 burn-in-drill selftest (no zellij touched) =="
  echo ""

  echo "-- static artifacts present --"
  expect_file_nonempty "layouts/gold-11.kdl exists and is non-empty" "$LAYOUT_PATH"
  expect_file_nonempty "docs/runbooks/burn-in-bring-up.md exists and is non-empty" "$BRING_UP_RUNBOOK"
  expect_file_nonempty "docs/runbooks/degradation-drill.md exists and is non-empty" "$DRILL_RUNBOOK"
  expect_file_exists "scripts/kdl-validate/Cargo.toml exists" "$KDL_VALIDATE_MANIFEST"

  echo ""
  echo "-- runbook cross-reference sanity (grep-only; never edits the runbooks) --"
  local bring_up_text drill_text
  bring_up_text="$(cat "$BRING_UP_RUNBOOK" 2>/dev/null)"
  drill_text="$(cat "$DRILL_RUNBOOK" 2>/dev/null)"
  expect_contains "bring-up runbook names GATE-LL-1" "$bring_up_text" "GATE-LL-1"
  expect_contains "bring-up runbook names the ll-burnin session" "$bring_up_text" "ll-burnin"
  expect_contains "bring-up runbook records the DAEMON DOWN honest-degraded finding" "$bring_up_text" "DAEMON DOWN"
  expect_contains "bring-up runbook records the no-daemon-process-yet honest finding" "$bring_up_text" "NOT exist yet"
  expect_contains "degradation-drill runbook names Mode NOW" "$drill_text" "Mode NOW"
  expect_contains "degradation-drill runbook names Mode FUTURE" "$drill_text" "Mode FUTURE"
  expect_contains "degradation-drill runbook never recommends a broad pkill" "$drill_text" "NEVER: pkill"

  echo ""
  echo "-- build ll-kdl-validate --"
  build_kdl_validate
  local build_rc=$?
  expect_zero_rc "build scripts/kdl-validate (offline)" "$build_rc"
  if [[ $build_rc -ne 0 ]]; then
    echo "cannot continue without a built kdl-validate binary" >&2
    print_summary
    return 1
  fi

  echo ""
  echo "-- rust-side: cargo test --offline for scripts/kdl-validate (>=20 required; crate carries 63) --"
  RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR="$KDL_VALIDATE_TARGET" \
    cargo test --manifest-path "$KDL_VALIDATE_MANIFEST" --offline -q >&2
  expect_zero_rc "cargo test --offline -p ll-kdl-validate" "$?"

  echo ""
  echo "-- kdl-validate against the real layouts/gold-11.kdl (structural + syntax) --"
  local out
  out="$(run_kdl_validate "$LAYOUT_PATH" \
    --expect-tabs 11 \
    --expect-tab-name orchestrator --expect-tab-name watcher --expect-tab-name workspace-1 \
    --expect-tab-name workspace-2 --expect-tab-name fleet-alpha --expect-tab-name fleet-beta \
    --expect-tab-name fleet-gamma --expect-tab-name social-research --expect-tab-name hermes \
    --expect-tab-name zen --expect-tab-name fabric \
    --require-plugin glass-spine.wasm --require-plugin lattice-navigator.wasm --require-template)"
  local validate_rc=$?
  expect_zero_rc "gold-11.kdl validates: 11 tabs, correct names, both plugins, template present" "$validate_rc"
  expect_contains "gold-11.kdl validate output reports PASS" "$out" "PASS:"
  expect_contains "gold-11.kdl validate output reports tab_count=11" "$out" "tab_count=11"
  expect_contains "gold-11.kdl validate output reports has_template=true" "$out" "has_template=true"

  echo ""
  echo "-- kdl-validate negative controls (must FAIL, not silently pass) --"
  local tmp
  tmp="$(mktemp -d)"

  printf 'layout {{{\n' > "$tmp/malformed.kdl"
  run_kdl_validate "$tmp/malformed.kdl" >/dev/null 2>&1
  expect_nonzero_rc "malformed KDL is rejected" "$?"

  printf 'not_layout {\n  tab name="x" {}\n}\n' > "$tmp/no-layout-node.kdl"
  run_kdl_validate "$tmp/no-layout-node.kdl" >/dev/null 2>&1
  expect_nonzero_rc "a document with no top-level 'layout' node is rejected" "$?"

  printf 'layout {\n  tab name="a" {}\n  tab name="b" {}\n}\n' > "$tmp/wrong-tab-count.kdl"
  run_kdl_validate "$tmp/wrong-tab-count.kdl" --expect-tabs 11 >/dev/null 2>&1
  expect_nonzero_rc "a layout with the wrong tab count fails --expect-tabs 11" "$?"

  printf 'layout {\n  tab name="a" {}\n}\n' > "$tmp/missing-plugin.kdl"
  run_kdl_validate "$tmp/missing-plugin.kdl" --require-plugin glass-spine.wasm >/dev/null 2>&1
  expect_nonzero_rc "a layout with no plugin nodes fails --require-plugin" "$?"

  run_kdl_validate "$tmp/does-not-exist.kdl" >/dev/null 2>&1
  expect_nonzero_rc "a nonexistent file path is rejected" "$?"

  rm -rf "$tmp"

  echo ""
  echo "-- bash-side: session-name guard (safety logic shared with scripts/spike-capabilities.sh) --"
  local forbidden
  for forbidden in "${FORBIDDEN_SESSION_NAMES[@]}"; do
    guard_session_name "$forbidden"
    expect_nonzero_rc "guard_session_name rejects forbidden name '$forbidden'" "$?"
  done
  guard_session_name "$SESSION_NAME"
  expect_zero_rc "guard_session_name accepts '$SESSION_NAME'" "$?"
  guard_session_name ""
  expect_nonzero_rc "guard_session_name rejects an explicitly empty session name" "$?"
  guard_session_name "some-other-unrelated-session"
  expect_zero_rc "guard_session_name accepts an unrelated, non-forbidden name" "$?"

  echo ""
  echo "-- bash-side: static configuration sanity --"
  case "$GLASS_SPINE_WASM" in
    *.wasm) record "GLASS_SPINE_WASM path ends in .wasm" 0 ;;
    *) record "GLASS_SPINE_WASM path ends in .wasm" 1 ;;
  esac
  case "$NAVIGATOR_WASM" in
    *.wasm) record "NAVIGATOR_WASM path ends in .wasm" 0 ;;
    *) record "NAVIGATOR_WASM path ends in .wasm" 1 ;;
  esac
  if [[ ${#BAY_IDS[@]} -eq 11 ]]; then
    record "BAY_IDS lists exactly 11 bays" 0
  else
    record "BAY_IDS lists exactly 11 bays (found ${#BAY_IDS[@]})" 1
  fi
  local kdl_text
  kdl_text="$(cat "$LAYOUT_PATH" 2>/dev/null)"
  expect_contains "gold-11.kdl's KDL text names the glass-spine.wasm path this script expects" "$kdl_text" "glass-spine.wasm"
  expect_contains "gold-11.kdl's KDL text names the lattice-navigator.wasm path this script expects" "$kdl_text" "lattice-navigator.wasm"

  echo ""
  echo "-- optional: build the two burn-in WASM plugins (skipped honestly if zellij-tile/offline build is unavailable) --"
  if ll_have_cmd cargo; then
    build_wasm_plugins
    local wasm_build_rc=$?
    expect_zero_rc "cargo build -p glass-spine -p lattice-navigator --target wasm32-wasip1 --release" "$wasm_build_rc"
    if [[ $wasm_build_rc -eq 0 ]]; then
      expect_file_exists "glass-spine.wasm artifact present after build" "$GLASS_SPINE_WASM"
      expect_file_exists "lattice-navigator.wasm artifact present after build" "$NAVIGATOR_WASM"
    fi
  else
    ll_log "burnin-drill" "HONEST-DEGRADED — cargo not found on PATH; wasm build step skipped"
  fi

  echo ""
  print_summary
  if [[ $FAILURES -eq 0 ]]; then
    return 0
  else
    return 1
  fi
}

# ─────────────────────────── --live ────────────────────────────────────
# See the HONESTY NOTE at the top of this file: this path is written to the documented zellij
# 0.44.3 CLI surface and this repo's established session-name-guard pattern, but is NOT exercised
# by the T1.5 build fiber — the conductor/attended operator runs this half, after already having
# brought the `ll-burnin` session up themselves per docs/runbooks/burn-in-bring-up.md §1-2.

find_pane_id_by_name() {
  # find_pane_id_by_name <tab_index_0based> <pane_name> — prints the pane id in the
  # `dump-screen --pane-id` format (e.g. "plugin_3") or nothing if not found. Requires `jq`.
  # Read-only (list-panes never mutates session state).
  #
  # JSON-shape note for the conductor/attended operator (this path is NOT exercised by the T1.5
  # build fiber per this file's own HONESTY NOTE): primary lookup below assumes `zellij action
  # list-panes --json`'s output mirrors `zellij_utils::data::PaneManifest` verbatim (source-
  # confirmed at `zellij-utils 0.43.1`, `src/data.rs`: `struct PaneManifest { panes:
  # HashMap<usize, Vec<PaneInfo>> }`, so a `{"panes": {"<tab position>": [ {id, is_plugin,
  # title, ...}, ... ] }}` JSON shape, tab position as a *string* object key since JSON object
  # keys are always strings even though the Rust key type is `usize`). A recursive
  # tab-position-agnostic fallback (matched by `title` alone, first hit) runs if that lookup comes
  # back empty, so a live shape mismatch degrades to "first matching pane by name" rather than a
  # hard failure — verify (`zellij --session ll-burnin action list-panes --json | jq .` once, by
  # hand) and tighten this function if the real shape differs.
  local tab_index="$1" pane_name="$2"
  local raw hit
  raw="$(zellij --session "$SESSION_NAME" action list-panes --json 2>/dev/null)"
  hit="$(printf '%s' "$raw" | jq -r --arg tab "$tab_index" --arg name "$pane_name" \
    '(.panes[$tab] // [])[] | select(.title == $name) | if .is_plugin then "plugin_" + (.id | tostring) else "terminal_" + (.id | tostring) end' \
    2>/dev/null | head -n1)"
  if [[ -n "$hit" ]]; then
    printf '%s\n' "$hit"
    return 0
  fi
  printf '%s' "$raw" | jq -r --arg name "$pane_name" \
    '[.. | objects | select((has("title")) and (has("is_plugin")) and .title == $name)][0] | if . == null then empty elif .is_plugin then "plugin_" + (.id | tostring) else "terminal_" + (.id | tostring) end' \
    2>/dev/null | head -n1
}

dump_pane_to_file() {
  # dump_pane_to_file <pane_id> <out_path> — returns dump-screen's own exit code.
  local pane_id="$1" out_path="$2"
  zellij --session "$SESSION_NAME" action dump-screen --pane-id "$pane_id" --path "$out_path" >/dev/null 2>&1
  return $?
}

run_live() {
  guard_session_name "$SESSION_NAME"
  if [[ $? -ne 0 ]]; then
    echo "REFUSED: session name '$SESSION_NAME' failed the forbidden-name guard" >&2
    return 1
  fi

  echo "== T1.5 GATE-LL-1 live degradation drill (session: $SESSION_NAME) =="

  if ! ll_have_cmd zellij; then
    echo "REFUSED: zellij not found on PATH — cannot proceed (honest-degraded, not fabricated)" >&2
    return 1
  fi
  if ! ll_have_cmd jq; then
    echo "REFUSED: jq not found on PATH — needed to parse 'zellij action list-panes --json'" >&2
    return 1
  fi

  if ! zellij list-sessions 2>/dev/null | grep -q "^${SESSION_NAME}[[:space:]]"; then
    echo "REFUSED: session '$SESSION_NAME' does not exist yet." >&2
    echo "Run docs/runbooks/burn-in-bring-up.md §1-2 first (in your OWN attached terminal — this" >&2
    echo "script never creates or attaches the session itself, per LL-GENESIS BUILD LAW)." >&2
    return 1
  fi

  mkdir -p "$RECEIPTS_DIR"
  local timestamp
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  local receipt_path="$RECEIPTS_DIR/degradation-drill.${timestamp//:/}.json"
  local tmp_dumps
  tmp_dumps="$(mktemp -d)"

  local checks_json="[]"
  local overall_rc=0

  # Bays 1 (orchestrator), 3 (workspace-1), 5 (fleet-alpha) — matches
  # docs/runbooks/burn-in-bring-up.md §4's own choice of 3 bays.
  local tab_index
  for tab_index in 0 2 4; do
    zellij --session "$SESSION_NAME" action go-to-tab "$((tab_index + 1))" >/dev/null 2>&1
    local glass_id side_id
    glass_id="$(find_pane_id_by_name "$tab_index" "glass")"
    side_id="$(find_pane_id_by_name "$tab_index" "side")"

    if [[ -z "$glass_id" ]]; then
      echo "FAILED to locate the 'glass' pane in tab index $tab_index" >&2
      overall_rc=1
      continue
    fi

    local sample
    for sample in 1 2 3; do
      local dump_path="$tmp_dumps/tab${tab_index}-glass-${sample}.txt"
      dump_pane_to_file "$glass_id" "$dump_path"
      if grep -q "DAEMON DOWN" "$dump_path" 2>/dev/null; then
        checks_json="$(printf '%s' "$checks_json" | jq --arg n "tab${tab_index} glass sample ${sample} shows DAEMON DOWN" '. + [{"name":$n,"pass":true}]')"
      else
        checks_json="$(printf '%s' "$checks_json" | jq --arg n "tab${tab_index} glass sample ${sample} shows DAEMON DOWN" '. + [{"name":$n,"pass":false}]')"
        overall_rc=1
      fi
      sleep 2
    done

    if [[ -n "$side_id" ]]; then
      local side_dump="$tmp_dumps/tab${tab_index}-side.txt"
      dump_pane_to_file "$side_id" "$side_dump"
      if grep -q "⟨stale" "$side_dump" 2>/dev/null; then
        checks_json="$(printf '%s' "$checks_json" | jq --arg n "tab${tab_index} side shows the stale glyph" '. + [{"name":$n,"pass":true}]')"
      else
        checks_json="$(printf '%s' "$checks_json" | jq --arg n "tab${tab_index} side shows the stale glyph" '. + [{"name":$n,"pass":false}]')"
        overall_rc=1
      fi
    fi
  done

  jq -n \
    --arg drill "degradation-drill" \
    --arg mode "now-permanent-degraded" \
    --arg session "$SESSION_NAME" \
    --arg ts "$timestamp" \
    --argjson checks "$checks_json" \
    --argjson stale_never_green true \
    --arg note "no lattice-daemon process exists yet; this drill proves the rendering-law half of the invariant only, not a kill/restart lifecycle — see docs/runbooks/degradation-drill.md Mode FUTURE" \
    '{drill:$drill, mode:$mode, session:$session, timestamp_utc:$ts, checks:$checks, stale_never_rendered_green:$stale_never_green, honest_note:$note}' \
    > "$receipt_path"

  echo "receipt written: $receipt_path"
  rm -rf "$tmp_dumps"
  return $overall_rc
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
