#!/usr/bin/env bash
# scripts/gate-runbook-index.sh — backs `just runbook-index`.
# SAFETY-CLASS: observe (until ll-runbook/ll-cli land the real subcommand, P5/T5.2) — read-only file
# listing only; no source mutation, no network, no service contact.
#
# Front door for `lattice runbook index --roots <R>` (ll-runbook, P5/T5.2). Delegates to the real
# `lattice` bin the moment it answers for real (see gate-common.sh: ll_try_lattice, which is aware
# of and rejects the genesis placeholder output so this never fabricates a pass). Until then, this
# performs an honest interim listing of any `runbooks/**/*.toml` files already present on disk —
# real, useful output, not a stub — and reports PENDING for the FSM parse/validate/index step
# itself, which is ll-runbook's job.
#
# Usage: `just runbook-index` (roots default to `runbooks`) or `just runbook-index other-dir`.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

roots="${1:-runbooks}"

if ll_try_lattice runbook index --roots "$roots"; then
  exit "$LL_DELEGATE_RC"
fi

ll_log "runbook-index" "PENDING — ll-runbook FSM parser/indexer lands at P5 (T5.2); listing ${roots}/*.toml on disk instead"

if [ ! -d "$roots" ]; then
  ll_log "runbook-index" "${roots}/ does not exist yet (created at P5, seed runbooks: stack-recover, glass-degraded, daemon-restart, burn-in-swap)"
  exit 0
fi

count=0
while IFS= read -r -d '' f; do
  count=$((count + 1))
  ll_log "runbook-index" "found: ${f}"
done < <(find "$roots" -type f -name '*.toml' -print0 2>/dev/null)

ll_log "runbook-index" "${count} runbook TOML file(s) found under ${roots}/ (unvalidated — real FSM validation lands with ll-runbook)"
exit 0
