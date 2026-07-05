#!/usr/bin/env bash
# scripts/gate-bay-validate.sh — backs `just bay-validate [bay]`.
# SAFETY-CLASS: observe — read-only validation (or delegates to the real `lattice bay validate`,
# which T0.5's own acceptance defines as read-only: "11/11 valid; invalid fixture rejected with
# actionable error"). No source mutation, no network.
#
# Wires the front door to `ll-cli`'s bay-validate module (T0.5, owned by F6). This script's job is
# ONLY the wiring: probe whether the real subcommand has landed and, if so, run it and propagate
# its exit code exactly; the bay-manifest schema + the 11 gold bays + the validator logic itself
# are F6's crate content, not this justfile fiber's.
#
# Usage: `just bay-validate` (defaults to --all) or `just bay-validate <bay-name>`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

bay="${1:---all}"

if ll_try_lattice bay validate "$bay"; then
  exit "$LL_DELEGATE_RC"
fi

ll_log "bay-validate" "PENDING — ll-cli bay-validate module lands at P0 (T0.5, F6's parallel fiber); this recipe will activate automatically once 'lattice bay validate' answers for real"

if [ -d "bays" ]; then
  n="$(find bays -maxdepth 1 -type f -name '*.toml' 2>/dev/null | wc -l | tr -d ' ')"
  ll_log "bay-validate" "bays/ present with ${n} *.toml manifest(s) on disk (unvalidated — real schema validation lands with T0.5)"
else
  ll_log "bay-validate" "bays/ not yet created (F6 owns bays/**; the 11 gold bay manifests land at T0.5)"
fi

exit 0
