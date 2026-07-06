#!/usr/bin/env bash
# scripts/gate-mirror-readonly.sh — mechanical import grep-gate on
# crates/ll-daemon/src/mirror.rs (LL-GENESIS P2 tester-minors work item, t2.t).
# SAFETY-CLASS: observe — read-only. Greps one source file; no source mutation, no network, no
# cargo invocation, no live zellij/habitat-service contact.
#
# `mirror.rs` (T1.7, `DESIGN_P1.md`) is the read-only `stellar-bee` afferent mirror: its own
# module doc asserts a "zero control path back" law — it must never import `crate::publisher` or
# `crate::socket` (the daemon's own emit/dispatch surfaces) or reference any write/command/action/
# dispatch/run_command path. That assertion is prose today; this script is the mechanical proof
# that keeps it true as the file changes, run every `gate-stack` (hermetic lane) invocation.
#
# COMMENT-LINE EXCLUSION (the reason a naive whole-file grep would false-trip): mirror.rs's own
# module doc (`//!`) and item docs (`///`) *mention* `crate::publisher`/`crate::socket` in prose,
# precisely because the module is explaining why it avoids them. This script drops any line whose
# trimmed content starts with `//` (covers `//!`, `///`, and plain `//` line comments) before it
# greps anything at all, so only real `use` statements and call-site expressions are ever checked.
#
# PATH-SEGMENT MATCHING (the reason this does not just grep the bare words "write"/"command"/
# "action"/"dispatch"): the forbidden verbs are matched only as a genuine `::`-prefixed path
# segment (e.g. `crate::write`, `zellij_tile::prelude::run_command`), never as a bare identifier —
# this module legitimately carries a receipt field literally named `action`
# (`pub action: String`) and a constant `DENSITY_FLOOR_RECEIPT_ACTION`, neither of which is a
# control path back to anything, and a bare-word grep would have wrongly flagged both.
#
# Exit codes: 0 = PASS (structurally read-only; no forbidden import/call-site found); 1 = FAIL (a
# control-path import/call-site was found — a real defect); 2 = BLOCKED (mirror.rs itself is
# missing, which is itself an anomaly at P2 — T1.7 sealed at P1 and this file must already exist by
# the time this gate runs).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 2
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

MIRROR_FILE="crates/ll-daemon/src/mirror.rs"

if [ ! -f "$MIRROR_FILE" ]; then
  ll_log "gate-mirror-readonly" "BLOCKED — ${MIRROR_FILE} not found (T1.7 sealed at P1; this file must exist by P2)"
  exit 2
fi

# Real code lines only: drop any line whose trimmed content starts with `//` — see header note.
code_lines="$(awk '{ t = $0; sub(/^[ \t]+/, "", t); if (t !~ /^\/\//) print }' "$MIRROR_FILE")"

# The forbidden shapes (DESIGN_P1.md T1.7 "zero control path back" law):
#   - crate::publisher / crate::socket: the daemon's own emit/dispatch surfaces — substring match
#     on the real path, whether reached via a `use` import or a fully-qualified call-site.
#   - ::write / ::command / ::action / ::dispatch / ::run_command as a genuine path segment (the
#     verb immediately preceded by `::`), so a legitimate field/constant merely named after one of
#     these words (this module's own `action`/`DENSITY_FLOOR_RECEIPT_ACTION` receipt fields) never
#     false-trips the gate — only see the header note above.
found="$(printf '%s\n' "$code_lines" | grep -nE 'crate::publisher|crate::socket|::(write|command|action|dispatch|run_command)\b')"

if [ -n "$found" ]; then
  ll_log "gate-mirror-readonly" "FAIL — control-path import/call-site found in ${MIRROR_FILE}:"
  printf '%s\n' "$found"
  exit 1
fi

ll_log "gate-mirror-readonly" "PASS — ${MIRROR_FILE} carries no crate::publisher/crate::socket import and no write/command/action/dispatch/run_command path segment (structurally read-only)"
exit 0
