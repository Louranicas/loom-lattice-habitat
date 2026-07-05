#!/usr/bin/env bash
# scripts/gate-run.sh — backs `just gate`.
# SAFETY-CLASS: build — writes only under CARGO_TARGET_DIR (./target, gitignored). No source
# mutation, no network, no service/devenv contact, no `cargo install`.
#
# The LL-GENESIS 4-stage cargo gate (check -> clippy -D -> clippy -D pedantic -> test) PLUS an
# explicit fifth stage that runs the `ll-gate` anti-pattern-scanner crate's own test suite by name
# (T0.6: "as failing tests wired into `just gate`"). Stage 5 already rides inside stage 4's
# workspace-wide `cargo test` too — it is repeated here, alone, so a scanner regression shows up as
# its own clearly labelled line instead of being buried in the full workspace test tally.
#
# Explicit exit-code branching everywhere (LL-GENESIS BUILD LAW: NEVER `set -e`). No output is
# piped through `tail` here (the PIPESTATUS scar this workspace has been bitten by before) — full
# raw cargo output is preserved and the exit code checked directly off each command, in order.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

if ! ll_have_cmd cargo; then
  ll_log "gate" "FAIL — cargo not found on PATH"
  exit 1
fi

declare -a stage_names=()
declare -a stage_rcs=()

run_stage() {
  local name="$1"
  shift
  echo "-- gate stage: ${name} --"
  "$@"
  local rc=$?
  stage_names+=("$name")
  stage_rcs+=("$rc")
  if [ "$rc" -eq 0 ]; then
    ll_log "gate" "${name}: PASS"
  else
    ll_log "gate" "${name}: FAIL (rc=${rc})"
  fi
  return "$rc"
}

overall_rc=0

if ! run_stage "check" cargo check --workspace --all-targets; then
  overall_rc=1
fi

if ! run_stage "clippy" cargo clippy --workspace --all-targets -- -D warnings; then
  overall_rc=1
fi

if ! run_stage "pedantic" cargo clippy --workspace --all-targets -- -D warnings -W clippy::pedantic; then
  overall_rc=1
fi

if ! run_stage "test-lib" cargo test --workspace --lib --release; then
  overall_rc=1
fi

if ! run_stage "test-integration" cargo test --workspace --tests --release; then
  overall_rc=1
fi

# Stage 5: ll-gate anti-pattern scanner (T0.6), named explicitly. If the crate has not yet landed
# any tests (P0 in progress, F7's fiber may not have sealed yet) `cargo test -p ll-gate` legitimately
# reports "0 tests, ok" — that is NOT a failure of this gate, it is an honest reflection of build
# order; a seeded-violation test failing IS a failure and propagates below unchanged.
if ll_pkg_present "ll-gate"; then
  if ! run_stage "anti-pattern-scanner(ll-gate)" cargo test -p ll-gate --release; then
    overall_rc=1
  fi
else
  ll_log "gate" "anti-pattern-scanner(ll-gate): PENDING — ll-gate package not present in cargo metadata"
  overall_rc=1
fi

echo "== gate summary =="
i=0
while [ "$i" -lt "${#stage_names[@]}" ]; do
  printf '  %-28s %s\n' "${stage_names[$i]}" "$( [ "${stage_rcs[$i]}" -eq 0 ] && echo PASS || echo "FAIL(${stage_rcs[$i]})" )"
  i=$((i + 1))
done
echo "== gate: $( [ "$overall_rc" -eq 0 ] && echo PASS || echo FAIL ) =="

exit "$overall_rc"
