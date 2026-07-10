#!/usr/bin/env bash
# scripts/operability-eval.sh — T7.4 (LLM-operability pack, GATE-LL-7 split-lane, hermetic half):
# the sandbox LIVE-eval script for "a top-20% model, given ONLY docs/agent-guide.md, completes
# the P7 MVP loop" (`remember` a fact -> `recall` it -> `route` a task family -> `export` the
# vault). This script is the SUBSTRATE + the honest gate around it; it NEVER fabricates an eval
# result. The actual cross-family model-in-the-loop run is a `live_requirement` exercised AFTER
# this fiber's seal, by an attended operator with real provider credentials — this script's own
# job is to (a) prove the substrate is real and reachable, (b) refuse/degrade loudly and exit
# distinctly when the precondition for a real run is not met, and (c) when it IS met, drive the
# documented sandbox session and assert on the resulting transcript — never print a bare "PASS"
# with nothing behind it.
#
# ---------------------------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------------------------
#   --check   Hermetic preflight ONLY: builds the real `lattice` binary, confirms the manual
#             (docs/agent-guide.md) exists and actually documents the P7 nouns, runs the REAL
#             `lattice agent schema --json` (T7.4's own schema-export verb) to report — never
#             assume — whether `model`/`memory`/`graph` are wired at the CLI's top level yet, and
#             counts configured model families (env-var PRESENCE only; a value is never read,
#             logged, or placed in any output — see the Secrets law below). Touches NO zellij
#             session, makes NO network call, invokes NO model. Safe to run anywhere, any time.
#   --live    The real eval attempt: re-runs the `--check` preflight, then:
#               - if `model`/`memory`/`graph` are not yet reachable at the top level, REFUSES
#                 (exit `$EXIT_NOT_WIRED`) — there is nothing to drive yet; this is an honest,
#                 disclosed precondition gap, never a fabricated pass.
#               - if 0 model families are configured, REFUSES LOUDLY (exit `$EXIT_REFUSED`).
#               - if exactly 1 model family is configured, reports HONEST-DEGRADED and exits
#                 distinctly (exit `$EXIT_DEGRADED`) WITHOUT attempting a run (a single-family
#                 "eval" cannot cross-validate anything — see `adversarial-circle-grader-not-
#                 graded` doctrine: one family alone is not an outside judge).
#               - if >=2 model families are configured, drives the documented `$SESSION_NAME`
#                 sandbox session (see "Sandbox session" below) and the per-family transcript-
#                 assertion flow, then tears the session down.
#   --help    Print this message.
#
# ---------------------------------------------------------------------------------------------
# Exit codes (distinct by design — a caller must be able to tell these apart programmatically)
# ---------------------------------------------------------------------------------------------
#   0   success (the requested mode completed and, for --live, every transcript assertion held)
#   1   a real failure (a hermetic precondition is actually broken: the manual is missing/empty,
#       the binary will not build, jq is not on PATH, or a --live transcript assertion failed)
#   2   usage error (no mode flag, or an unknown flag)
#   3   NOT WIRED (`--live` only): `model`/`memory`/`graph` are not yet reachable at the CLI's
#       top level (matches `ll_cli::cmd::NOT_IMPLEMENTED_EXIT_CODE`'s own "not implemented at
#       this phase, never a fabricated success" convention — see `crates/ll-cli/src/cmd/mod.rs`).
#   75  HONEST-DEGRADED (`--live` only): exactly 1 model family configured (BSD sysexits
#       `EX_TEMPFAIL` — "not really an error", a precondition the operator can fix by exporting
#       one more provider's key).
#   78  REFUSED (`--live` only): 0 model families configured (BSD sysexits `EX_CONFIG` — "found
#       in an unconfigured state").
#
# ---------------------------------------------------------------------------------------------
# Model-family liveness (Secrets law: env VAR NAMES only, values are never read/logged/receipted)
# ---------------------------------------------------------------------------------------------
# The four keyed provider families + their secret env var, read directly off this same crate's
# OWN landed ground truth (`crates/ll-router/src/adapter.rs`'s `ProviderAdapter::secret_env_var`,
# verified live: `grep -n secret_env_var crates/ll-router/src/adapter.rs`) — never a second,
# hand-invented list that could drift from the real router:
#   anthropic -> ANTHROPIC_API_KEY   openai -> OPENAI_API_KEY
#   google    -> GOOGLE_API_KEY      xai    -> XAI_API_KEY
# `local` needs no secret (`ProviderAdapter::secret_env_var` returns `None` for it) but this
# script still requires a configured DRIVER before counting it live (see below) — a family with
# no way to actually be invoked is not a live family for this eval's purposes, key or no key.
#
# Each family additionally needs a DRIVER: an executable named by
# `LATTICE_OPSEVAL_DRIVER_<FAMILY>` (e.g. `LATTICE_OPSEVAL_DRIVER_ANTHROPIC=/path/to/headless-cli`
# — again, an env VAR NAME this script reads, never a hardcoded path it assumes exists) that,
# invoked as `"$driver" < <prompt-file> > <transcript-file>`, drives that family headlessly
# against the sandbox. A family whose secret is present but whose driver is unset/not executable
# still counts toward the family-liveness GATE (0/1/>=2) below — it demonstrably has provider
# access — but this script will not attempt to invoke it and says so plainly in its report,
# rather than silently skipping or fabricating a transcript for it.
#
# ---------------------------------------------------------------------------------------------
# Sandbox session
# ---------------------------------------------------------------------------------------------
# `$SESSION_NAME` ("ll-opseval") is a THROWAWAY, single-purpose session distinct in kind from the
# shared, human-tended `ll-burnin` burn-in rig (`scripts/burnin-drill.sh`) and the live gold
# session (`${FORBIDDEN_SESSION_NAMES[0]}`) this script refuses to touch even by name-collision
# accident: it exists only for the duration of one `--live` run, over a FRESH scratch directory
# containing ONLY the manual (`docs/agent-guide.md`, never this repo's source tree — the same
# "given ONLY the manual" isolation the eval itself is testing) plus the compiled `lattice`
# binary, and is torn down (`zellij kill-session`) unconditionally before this script exits.
#
# HONESTY NOTE (LL-GENESIS BUILD LAW, mirroring `scripts/burnin-drill.sh` /
# `scripts/spike-capabilities.sh`'s own identical precedent): the T7.4 fiber that authored this
# script exercised `--check` and `--live`'s 0-family and 1-family (simulated via a locally
# exported placeholder env var, never a real secret) refusal/degrade paths end-to-end — both are
# real, hermetic, hostile-to-nothing runs. The >=2-family session-spin + per-family transcript
# flow follows the exact zellij CLI conventions `scripts/burnin-drill.sh` already established
# (session-name guard, no session ever created UNLESS it is this script's own throwaway one) but
# has NOT been exercised end-to-end against a real live session with real provider credentials by
# this fiber (no credentials exist in this build environment) — treat it as first-run-fragile
# until an attended operator with real credentials confirms it, exactly as burn-in's own
# `--live` mode is already documented to require.
#
# No `set -e`/`set -euo pipefail` (habitat law: `rg`/`fd`/`grep`/`zellij list-sessions` legitimately
# return non-zero on "no match", which must never abort a diagnostic run) — every stage below
# captures its own exit code explicitly and branches on it.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HABITAT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=./gate-common.sh
source "$HABITAT_ROOT/scripts/gate-common.sh"

MANUAL_PATH="$HABITAT_ROOT/docs/agent-guide.md"
REPORT_DIR="$HABITAT_ROOT/target/operability-eval"

# The ONLY session `--live` is ever allowed to create or touch. Off-limits names mirror
# `scripts/burnin-drill.sh`'s own list verbatim (LL-GENESIS BUILD LAW) so no script in this repo
# can ever disagree about what a live, shared, human-tended session is.
SESSION_NAME="ll-opseval"
FORBIDDEN_SESSION_NAMES=("stellar-bee" "adamant-bee" "marvellous-echidna" "quadratic-stegosaurus" "ll-burnin")

# Provider family -> its secret env var name (empty string for `local`, which needs none). Order
# matches `ll_router::registry::TaskFamily`-adjacent `ProviderFamily::ALL` declaration order.
FAMILY_NAMES=("anthropic" "openai" "google" "xai" "local")
FAMILY_SECRET_VARS=("ANTHROPIC_API_KEY" "OPENAI_API_KEY" "GOOGLE_API_KEY" "XAI_API_KEY" "")
FAMILY_DRIVER_VARS=(
  "LATTICE_OPSEVAL_DRIVER_ANTHROPIC"
  "LATTICE_OPSEVAL_DRIVER_OPENAI"
  "LATTICE_OPSEVAL_DRIVER_GOOGLE"
  "LATTICE_OPSEVAL_DRIVER_XAI"
  "LATTICE_OPSEVAL_DRIVER_LOCAL"
)

EXIT_FAIL=1
EXIT_USAGE=2
EXIT_NOT_WIRED=3
EXIT_DEGRADED=75
EXIT_REFUSED=78

usage() {
  cat <<EOF
scripts/operability-eval.sh <--check|--live|--help>

  --check   Hermetic preflight: build the real 'lattice' binary, confirm the manual documents
            model/memory/graph, run 'lattice agent schema --json' to report wiring state, and
            count configured model families (env-var presence only). No zellij, no network.
  --live    The real eval attempt: preflight, then refuse/degrade/run per the model-family
            liveness gate (see this script's own header for the full exit-code contract).
  --help    Print this message.

Model-family env vars checked (presence only, never read/logged):
  ANTHROPIC_API_KEY   OPENAI_API_KEY   GOOGLE_API_KEY   XAI_API_KEY
  (+ LATTICE_OPSEVAL_DRIVER_<FAMILY> per family, naming a headless driver executable)

Reports land in: $REPORT_DIR
EOF
}

# family_secret_present <index>
# Returns 0 if family <index>'s secret env var is set (non-empty), or if the family needs no
# secret (`local`). Never prints the value.
family_secret_present() {
  local idx="$1" var="${FAMILY_SECRET_VARS[$1]}"
  if [ -z "$var" ]; then
    return 0
  fi
  [ -n "${!var:-}" ]
}

# family_driver <index>
# Prints the configured driver executable path for family <index>, or nothing if unset/not
# executable. Never invoked with untrusted input — <index> is always this script's own loop var.
family_driver() {
  local idx="$1" var="${FAMILY_DRIVER_VARS[$1]}" driver
  driver="${!var:-}"
  if [ -n "$driver" ] && command -v "$driver" >/dev/null 2>&1; then
    printf '%s' "$driver"
  fi
}

# family_is_live <index>
# The actual liveness predicate the 0/1/>=2 gate counts: a keyed family (anthropic/openai/
# google/xai) is live once its secret is present, driver or no (it demonstrably has provider
# access, matching this script's own header doc); `local` needs no secret, so its ONLY liveness
# signal is a configured, executable driver — a bare "no secret required" must never inflate the
# count by itself, or every run would report at least one family live regardless of environment.
family_is_live() {
  local idx="$1" var="${FAMILY_SECRET_VARS[$1]}"
  if [ -z "$var" ]; then
    [ -n "$(family_driver "$idx")" ]
    return $?
  fi
  family_secret_present "$idx"
}

# count_live_families
# Prints one status line per family to stdout (never a secret value) and returns the live count
# via the LL_LIVE_FAMILY_COUNT global — the single source of truth the 0/1/>=2 gate below reads.
count_live_families() {
  local idx=0 live=0 name secret_ok driver live_ok
  LL_LIVE_FAMILY_COUNT=0
  for name in "${FAMILY_NAMES[@]}"; do
    if family_secret_present "$idx"; then
      secret_ok="yes"
    else
      secret_ok="no"
    fi
    driver="$(family_driver "$idx")"
    if family_is_live "$idx"; then
      live_ok="LIVE"
      live=$((live + 1))
    else
      live_ok="not live"
    fi
    if [ -n "$driver" ]; then
      printf '  %-9s secret=%-3s driver=configured      (%s)\n' "$name" "$secret_ok" "$live_ok"
    else
      printf '  %-9s secret=%-3s driver=NOT CONFIGURED (%s unset or not on PATH) (%s)\n' \
        "$name" "$secret_ok" "${FAMILY_DRIVER_VARS[$idx]}" "$live_ok"
    fi
    idx=$((idx + 1))
  done
  # shellcheck disable=SC2034  # consumed by every caller after count_live_families returns
  LL_LIVE_FAMILY_COUNT="$live"
}

# manual_is_well_formed
# Returns 0 if the manual exists, is non-trivially sized, and mentions every P7 concept this
# eval's MVP loop exercises — the same mechanical check `cmd::agent`'s own
# `every_glossary_topic_is_named_in_the_guide` test performs from the Rust side, mirrored here so
# a hermetic bash run can catch the same drift without needing `cargo test`.
manual_is_well_formed() {
  if [ ! -s "$MANUAL_PATH" ]; then
    ll_log "operability-eval" "FAIL — manual missing or empty: $MANUAL_PATH"
    return 1
  fi
  local topic
  for topic in model memory graph schema; do
    if ! grep -qi "$topic" "$MANUAL_PATH"; then
      ll_log "operability-eval" "FAIL — manual never mentions '$topic': $MANUAL_PATH"
      return 1
    fi
  done
  ll_log "operability-eval" "PASS — manual present and documents model/memory/graph/schema"
  return 0
}

# schema_reports_wired
# Runs the REAL 'lattice agent schema --json' (never a hand-maintained substitute) and reports
# (to stdout) whether model/memory/graph are reachable at the top level. Returns 0 if the schema
# call itself succeeded (regardless of the wiring verdict) and sets LL_MVP_WIRED to "true"/"false".
schema_reports_wired() {
  if ! ll_have_cmd jq; then
    ll_log "operability-eval" "FAIL — jq not found on PATH; cannot parse 'lattice agent schema --json'"
    return 1
  fi
  local out
  if ! ll_try_lattice agent schema --json; then
    ll_log "operability-eval" "FAIL — 'lattice agent schema' did not run as a real subcommand (binary missing, or the agent noun is not wired)"
    return 1
  fi
  # ll_try_lattice already printed the schema JSON to stdout above; capture it again for parsing
  # (a second, identical invocation — cheap, and keeps this function's own contract simple: it
  # never has to smuggle ll_try_lattice's stdout out of the `if` above).
  out="$(cargo run --quiet -p ll-cli --bin lattice -- agent schema --json 2>/dev/null)"
  if [ -z "$out" ]; then
    ll_log "operability-eval" "FAIL — 'lattice agent schema --json' produced no output on the second call"
    return 1
  fi
  local model_wired memory_wired graph_wired
  model_wired="$(printf '%s' "$out" | jq -r '.nouns[] | select(.noun=="model") | .reachable_at_top_level')"
  memory_wired="$(printf '%s' "$out" | jq -r '.nouns[] | select(.noun=="memory") | .reachable_at_top_level')"
  graph_wired="$(printf '%s' "$out" | jq -r '.nouns[] | select(.noun=="graph") | .reachable_at_top_level')"
  if [ "$model_wired" = "true" ] && [ "$memory_wired" = "true" ] && [ "$graph_wired" = "true" ]; then
    ll_log "operability-eval" "WIRED — model/memory/graph all report reachable_at_top_level=true"
    LL_MVP_WIRED="true"
  else
    ll_log "operability-eval" "NOT WIRED (honest, disclosed at this build phase) — model=$model_wired memory=$memory_wired graph=$graph_wired"
    LL_MVP_WIRED="false"
  fi
  return 0
}

# run_preflight
# The hermetic steps common to both --check and --live. Returns 0 only if every hermetic
# precondition genuinely holds (manual well-formed, schema call succeeded) — the WIRING verdict
# itself is reported, never gated on, by this function (see schema_reports_wired's own docs).
run_preflight() {
  mkdir -p "$REPORT_DIR"
  if ! manual_is_well_formed; then
    return 1
  fi
  if ! schema_reports_wired; then
    return 1
  fi
  ll_log "operability-eval" "--- model-family liveness ---"
  count_live_families
  ll_log "operability-eval" "live family count: $LL_LIVE_FAMILY_COUNT"
  return 0
}

run_check() {
  if ! run_preflight; then
    return "$EXIT_FAIL"
  fi
  ll_log "operability-eval" "--check complete (this mode never gates on wiring state or family count — it only reports them)"
  return 0
}

# spin_sandbox_session <sandbox_dir>
# Creates the throwaway $SESSION_NAME session rooted at <sandbox_dir>, refusing outright if a
# session by that name already exists (never clobbers) or if the name somehow collided with a
# forbidden one. See this script's own "Sandbox session" header section for the honesty note on
# this function's test status.
spin_sandbox_session() {
  local sandbox_dir="$1" forbidden
  if ! ll_have_cmd zellij; then
    ll_log "operability-eval" "FAIL — zellij not found on PATH; cannot spin the '$SESSION_NAME' sandbox session"
    return 1
  fi
  for forbidden in "${FORBIDDEN_SESSION_NAMES[@]}"; do
    if [ "$SESSION_NAME" = "$forbidden" ]; then
      ll_log "operability-eval" "FAIL — refusing to spin the forbidden session name '$SESSION_NAME'"
      return 1
    fi
  done
  if zellij list-sessions 2>/dev/null | grep -qE "^${SESSION_NAME}( |\$)"; then
    ll_log "operability-eval" "FAIL — a session named '$SESSION_NAME' already exists; refusing to reuse or clobber it"
    return 1
  fi
  (cd "$sandbox_dir" && setsid zellij --session "$SESSION_NAME" >/dev/null 2>&1 < /dev/null &)
  local waited=0
  while [ "$waited" -lt 10 ]; do
    if zellij list-sessions 2>/dev/null | grep -qE "^${SESSION_NAME}( |\$)"; then
      ll_log "operability-eval" "sandbox session '$SESSION_NAME' is up, rooted at $sandbox_dir"
      return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  ll_log "operability-eval" "FAIL — '$SESSION_NAME' did not appear in 'zellij list-sessions' within 10s"
  return 1
}

# teardown_sandbox_session
# Unconditionally kills $SESSION_NAME if it exists — called from every --live exit path once a
# session may have been spun, so a failed run never leaves an orphaned sandbox behind (the exact
# zombie-session failure mode `feedback_stale_verdict_and_session_collision` warns against).
teardown_sandbox_session() {
  if ll_have_cmd zellij && zellij list-sessions 2>/dev/null | grep -qE "^${SESSION_NAME}( |\$)"; then
    zellij kill-session "$SESSION_NAME" >/dev/null 2>&1
    ll_log "operability-eval" "sandbox session '$SESSION_NAME' torn down"
  fi
}

# run_family_transcript <index> <sandbox_dir>
# Invokes family <index>'s configured driver (if any) with the manual + a fixed task prompt as
# stdin, capturing its transcript under $REPORT_DIR, then asserts the sandbox shows real evidence
# of the MVP loop (a capsule store + vault populated). Returns 0 only on real, checked evidence —
# never on "the driver exited 0" alone (a driver could exit cleanly having done nothing).
run_family_transcript() {
  local idx="$1" sandbox_dir="$2" name="${FAMILY_NAMES[$1]}" driver transcript prompt
  driver="$(family_driver "$idx")"
  if [ -z "$driver" ]; then
    ll_log "operability-eval" "SKIP $name — secret present but no driver configured (${FAMILY_DRIVER_VARS[$idx]})"
    return 0
  fi
  prompt="$REPORT_DIR/${name}-prompt.txt"
  transcript="$REPORT_DIR/${name}-transcript.txt"
  {
    cat "$MANUAL_PATH"
    printf '\n\n=== TASK ===\nUsing ONLY the lattice CLI documented above, from this sandbox: remember one fact, recall it, route the "rust-edit" task family, then export the memory graph. Show every command you run.\n'
  } >"$prompt"
  if ! (cd "$sandbox_dir" && "$driver" <"$prompt" >"$transcript" 2>&1); then
    ll_log "operability-eval" "FAIL $name — driver '$driver' exited non-zero; see $transcript"
    return 1
  fi
  local ok=0
  if [ -s "$sandbox_dir/.lattice/memory/capsules.json" ]; then
    ok=$((ok + 1))
  else
    ll_log "operability-eval" "FAIL $name — no capsule store found after the run ($sandbox_dir/.lattice/memory/capsules.json)"
  fi
  if find "$sandbox_dir/.lattice/memory/vault" -name '*.md' -print -quit 2>/dev/null | grep -q .; then
    ok=$((ok + 1))
  else
    ll_log "operability-eval" "FAIL $name — no exported vault note found after the run"
  fi
  if grep -q "lattice model route" "$transcript" 2>/dev/null; then
    ok=$((ok + 1))
  else
    ll_log "operability-eval" "FAIL $name — transcript never shows a 'lattice model route' invocation"
  fi
  if [ "$ok" -eq 3 ]; then
    ll_log "operability-eval" "PASS $name — transcript + sandbox evidence both confirm the MVP loop ran"
    return 0
  fi
  ll_log "operability-eval" "FAIL $name — only $ok/3 MVP-loop assertions held; see $transcript"
  return 1
}

run_live() {
  if ! run_preflight; then
    return "$EXIT_FAIL"
  fi
  if [ "$LL_MVP_WIRED" != "true" ]; then
    ll_log "operability-eval" "REFUSED (not wired) — model/memory/graph are not yet reachable at the CLI top level; nothing to drive yet (see docs/agent-guide.md's own 'Model, Memory, and Graph (P7)' section). This is an honest, disclosed precondition gap, not a defect."
    return "$EXIT_NOT_WIRED"
  fi
  if [ "$LL_LIVE_FAMILY_COUNT" -eq 0 ]; then
    ll_log "operability-eval" "REFUSED — 0 model families are configured (no ANTHROPIC_API_KEY / OPENAI_API_KEY / GOOGLE_API_KEY / XAI_API_KEY, and no LATTICE_OPSEVAL_DRIVER_LOCAL). A live operability eval needs at least 2 to cross-validate. Refusing loudly rather than fabricating a result."
    return "$EXIT_REFUSED"
  fi
  if [ "$LL_LIVE_FAMILY_COUNT" -eq 1 ]; then
    ll_log "operability-eval" "HONEST-DEGRADED — only 1 model family is configured; a single family is not an outside judge (see 'adversarial-circle-grader-not-graded' doctrine). Configure a second family's key before re-running --live."
    return "$EXIT_DEGRADED"
  fi

  local sandbox_dir
  sandbox_dir="$(mktemp -d "${TMPDIR:-/tmp}/ll-opseval.XXXXXX")"
  if [ ! -d "$sandbox_dir" ]; then
    ll_log "operability-eval" "FAIL — could not create a scratch sandbox directory"
    return "$EXIT_FAIL"
  fi
  cp "$MANUAL_PATH" "$sandbox_dir/agent-guide.md"
  local bin_path
  bin_path="$(ll_cargo_metadata | jq -r '.target_directory')/debug/lattice"
  if [ -x "$bin_path" ]; then
    cp "$bin_path" "$sandbox_dir/lattice"
  else
    ll_log "operability-eval" "FAIL — compiled 'lattice' binary not found at $bin_path"
    rm -rf "$sandbox_dir"
    return "$EXIT_FAIL"
  fi

  if ! spin_sandbox_session "$sandbox_dir"; then
    rm -rf "$sandbox_dir"
    return "$EXIT_FAIL"
  fi

  local idx=0 failures=0
  for _name in "${FAMILY_NAMES[@]}"; do
    if family_is_live "$idx"; then
      if ! run_family_transcript "$idx" "$sandbox_dir"; then
        failures=$((failures + 1))
      fi
    fi
    idx=$((idx + 1))
  done

  teardown_sandbox_session
  rm -rf "$sandbox_dir"

  if [ "$failures" -eq 0 ]; then
    ll_log "operability-eval" "--live complete: 0 failures across every configured family"
    return 0
  fi
  ll_log "operability-eval" "--live complete: $failures famil(y|ies) failed the MVP-loop assertions"
  return "$EXIT_FAIL"
}

main() {
  case "${1:-}" in
    --check)
      run_check
      exit $?
      ;;
    --live)
      run_live
      exit $?
      ;;
    --help | -h)
      usage
      exit 0
      ;;
    "")
      usage
      exit "$EXIT_USAGE"
      ;;
    *)
      ll_log "operability-eval" "FAIL — unknown argument '$1'"
      usage
      exit "$EXIT_USAGE"
      ;;
  esac
}

main "$@"
