#!/usr/bin/env bash
# scripts/seal-reconcile.sh — backs `just seal-reconcile` (P8-8 + CONDUCT
# amendment A3 single-lineage), filling the W-shared skeleton.
# SAFETY-CLASS: observe — read-only by design, even for real: a drift finding
# is reported, never auto-repaired, never fabricated green.
#
# Reconcile law A3 holds THREE representations of the gates SSOT to a single
# truth:
#   (1) the corpus SSOT `../loom-lattice/gates/gate-map.toml` — present only
#       when the sibling `loom-lattice/` checkout exists alongside this
#       standalone repo.
#   (2) the vendored, byte-identical-body copy `gates/gate-map.snapshot.toml`
#       (this repo, self-contained for a fresh *standalone* clone).
#   (3) the hand-transcribed partial copy
#       `crates/ll-comms/src/receipt_coverage/expected.rs`'s
#       `GATE_MAP_REQUIRED_RECEIPTS_FIXTURE` (id + required_receipts only,
#       read-only — this script never edits it, only reads it).
#
# A fresh standalone clone (sibling absent) verifies (2) against (3) only,
# self-contained, and reports the sibling's absence HONESTLY (never silently
# skipped, never treated as a failure). When the sibling IS present, this
# script ALSO re-diffs (1) against (2)'s body (modulo (2)'s own 3-line vendor
# header) — mirroring `scripts/gate-stack-live.sh`'s existing live check 4
# pattern (re-parse the live corpus file and compare, never inventing a
# second, unrelated drift-detection mechanism for that leg).
#
# Comparison unit for (2) vs (3): gate-id inventory + each gate's
# `required_receipts` list (extracted as the set of quoted strings following
# `required_receipts =`, tolerant of the single-line/multi-line array shapes
# both files use) — "not bytes", exactly as this fiber's own contract states,
# since (3) intentionally carries none of (2)'s other fields.
#
# Usage: scripts/seal-reconcile.sh [--help]
#   --help   Print this message and exit 0.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

usage() {
  cat <<'EOF'
scripts/seal-reconcile.sh [--help]

  --help   Print this message and exit 0.
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --help)
      usage
      exit 0
      ;;
    *)
      ll_log "seal-reconcile" "FAIL — unrecognized argument '$1' (see --help)"
      usage
      exit 2
      ;;
  esac
done

SNAPSHOT="$ROOT_DIR/gates/gate-map.snapshot.toml"
CORPUS="$ROOT_DIR/../loom-lattice/gates/gate-map.toml"
EXPECTED_RS="$ROOT_DIR/crates/ll-comms/src/receipt_coverage/expected.rs"
SNAPSHOT_VENDOR_HEADER_LINES=3

if [ ! -f "$SNAPSHOT" ]; then
  ll_log "seal-reconcile" "FAIL — $SNAPSHOT missing (this repo's own vendored snapshot must always exist)"
  exit 2
fi
if [ ! -f "$EXPECTED_RS" ]; then
  ll_log "seal-reconcile" "FAIL — $EXPECTED_RS missing (this repo's own receipt-coverage fixture must always exist)"
  exit 2
fi

overall_rc=0

# ── awk state-machine: for a TOML-shaped `[[gates]]` inventory (either the
#    real gate-map's full form, or `expected.rs`'s id+required_receipts-only
#    fixture), emit one `<id>\x01<raw-required-receipts-text>` row per gate,
#    tolerant of both the single-line and multi-line array shapes. ─────────
GATE_ROW_AWK='
BEGIN { id=""; buf=""; in_rr=0 }
/^\[\[gates\]\]/ {
  if (id != "") { printf "%s\x01%s\n", id, buf }
  id=""; buf=""; in_rr=0; next
}
!in_rr && /^id[[:space:]]*=/ {
  line=$0
  sub(/^id[[:space:]]*=[[:space:]]*"/, "", line)
  sub(/".*$/, "", line)
  id=line
  next
}
!in_rr && /^required_receipts[[:space:]]*=/ {
  line=$0
  sub(/^required_receipts[[:space:]]*=[[:space:]]*/, "", line)
  if (line ~ /\][[:space:]]*$/) {
    buf = line
  } else {
    in_rr = 1
    buf = line
  }
  next
}
in_rr {
  buf = buf " " $0
  if ($0 ~ /\]/) { in_rr = 0 }
  next
}
END { if (id != "") printf "%s\x01%s\n", id, buf }
'

# gate_rows <file> — emits normalized `<id>\t<quoted-strings joined by RS>`
# rows, one per `[[gates]]` table in <file>, in declaration order.
gate_rows() {
  local file="$1"
  awk "$GATE_ROW_AWK" "$file" | while IFS=$'\x01' read -r gid buf; do
    local quoted
    quoted="$(printf '%s' "$buf" | grep -oE '"([^"\\]|\\.)*"' | tr '\n' '\036')"
    printf '%s\t%s\n' "$gid" "$quoted"
  done
}

# ── Leg 1: (2) snapshot vs (3) expected.rs fixture — ALWAYS runs, no sibling
#    needed. ─────────────────────────────────────────────────────────────
fixture_body="$(mktemp "${TMPDIR:-/tmp}/ll-seal-reconcile.XXXXXXXX.toml")"
awk '
  /pub const GATE_MAP_REQUIRED_RECEIPTS_FIXTURE.*r#"/ { infix=1; next }
  infix && /^"#;/ { infix=0; next }
  infix { print }
' "$EXPECTED_RS" >"$fixture_body"

snapshot_rows="$(gate_rows "$SNAPSHOT")"
fixture_rows="$(gate_rows "$fixture_body")"
rm -f "$fixture_body"

if [ "$snapshot_rows" = "$fixture_rows" ]; then
  gate_count="$(printf '%s\n' "$snapshot_rows" | grep -c .)"
  ll_log "seal-reconcile" "PASS leg 1/2 — gates/gate-map.snapshot.toml == ll-comms receipt_coverage expected.rs (${gate_count} gates, id + required_receipts)"
else
  ll_log "seal-reconcile" "FAIL leg 1/2 — gates/gate-map.snapshot.toml DIFFERS from ll-comms receipt_coverage expected.rs; diff (snapshot < / fixture >):"
  diff <(printf '%s\n' "$snapshot_rows") <(printf '%s\n' "$fixture_rows") | sed 's/^/    /'
  overall_rc=1
fi

# ── Leg 2: (1) corpus vs (2) snapshot body — only when the sibling checkout
#    exists; honest sibling-absent note + exit 0 for this leg otherwise. ───
if [ -f "$CORPUS" ]; then
  if diff -q <(tail -n "+$((SNAPSHOT_VENDOR_HEADER_LINES + 1))" "$SNAPSHOT") "$CORPUS" >/dev/null 2>&1; then
    ll_log "seal-reconcile" "PASS leg 2/2 — gates/gate-map.snapshot.toml body (modulo the ${SNAPSHOT_VENDOR_HEADER_LINES}-line vendor header) == ../loom-lattice/gates/gate-map.toml"
  else
    ll_log "seal-reconcile" "FAIL leg 2/2 — gates/gate-map.snapshot.toml body DIFFERS from ../loom-lattice/gates/gate-map.toml; diff (snapshot-body < / corpus >):"
    diff <(tail -n "+$((SNAPSHOT_VENDOR_HEADER_LINES + 1))" "$SNAPSHOT") "$CORPUS" | sed 's/^/    /'
    overall_rc=1
  fi
else
  ll_log "seal-reconcile" "HONEST-DEGRADED leg 2/2 — sibling-absent (fresh copy): ../loom-lattice/gates/gate-map.toml not found; this leg is self-contained-only for a standalone clone, never silently skipped, never a failure"
fi

if [ "$overall_rc" -ne 0 ]; then
  echo "== seal-reconcile: FAIL (drift found — see above) =="
  exit 1
fi
echo "== seal-reconcile: PASS (no drift; leg 2/2 honest-degraded when the sibling checkout is absent) =="
exit 0
