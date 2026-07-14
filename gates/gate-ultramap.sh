#!/usr/bin/env bash
# gates/gate-ultramap.sh — GATE-ULTRAMAP (P0 STUB) assert + receipt mint
# ULTRAMAP · loom-ultramap · S1009375 · asserts 1, 2, 6 (framework §12(a))
#
# SCOPE (D-GATE / G-9): GATE-ULTRAMAP is **post-MVP armed-only** (GATE-LL-10
# precedent). It gets its OWN chain segment (gates/receipts/gate-ultramap/) and
# is NEVER added to [mvp].hermetic_gates in gate-map.toml. At P0 it is a STUB:
# it asserts only the three properties the P0 build can actually prove —
#
#   assert 1 · zero dangling anchors      (audit_dangling)
#   assert 2 · full bidirectional reciprocity (audit_reciprocity)
#   assert 6 · correct churn/break classification (U-17 derived tombstones)
#
# Asserts 3 (drift SLA), 4 (cache coherence) and 5 (no ML on an actuation path)
# are NOT stubbed green here — they are structurally absent at P0 (no drift
# model, no cache, no ML) and land at P1/P3. A gate must never report green on a
# property it did not evaluate: this script reports them `not_evaluated` in the
# receipt, and `not_evaluated` is not `pass`.
#
# GATE PATH = SNAPSHOT (U-07 hybrid): the audit runs over the COMMITTED
# snapshot — surface state pinned to HEAD's own objects via committed-only
# extraction; a tracked derivation input edited in the working tree is a
# fail-closed refusal (`verify_audit_snapshot`), never a silent re-read —
# hermetic, deterministic, zero service-liveness coupling (G-12). The LIVE
# query path is a separate concern (`lattice ultramap resolve`, working-tree)
# and is not what this gate audits.
#
# GOODHART GUARD: this script never edits the grader. It consumes the audit's
# own summary; `is_green` is recomputed by ll-ultramap from its findings on
# every call (AuditReport has no settable green field), so a receipt cannot
# claim green while the findings disagree.
#
# Exit codes: 0 = asserts hold (PASS); 1 = a real audit finding (FAIL);
#             2 = could not evaluate (BLOCKED — tooling/build problem, which is
#                 explicitly NOT a pass).

set -u
set -o pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

RECEIPTS_DIR="gates/receipts/gate-ultramap"
SNAPSHOT_DIR="state/ultramap"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-./target}"
export CARGO_TARGET_DIR
# rust-toolchain.toml pins a named 1.95.0 toolchain whose cargo component is
# absent locally; stable resolves to byte-identical rustc 1.95.0 per that
# file's own note (proven equivalent in S1009361 door-4).
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"

summary_json=""

mint_receipt() {
    local verdict="$1"
    local detail="$2"
    local ts seq existing_count receipt_id prev_hash latest_prev found_prev
    local unsealed_json hash_self sealed_json out_file

    mkdir -p "$RECEIPTS_DIR"

    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    existing_count=$(find "$RECEIPTS_DIR" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
    seq=$((existing_count + 1))
    receipt_id=$(printf 'GATE-ULTRAMAP-%04d' "$seq")

    # Own chain segment: chains only against GATE-ULTRAMAP receipts, never
    # against the GATE-LL-* MVP chain (D-GATE: post-MVP, separate segment).
    prev_hash="genesis"
    latest_prev="$(find "$RECEIPTS_DIR" -maxdepth 1 -name '*.json' 2>/dev/null | sort | tail -n 1)"
    if [ -n "$latest_prev" ] && [ -f "$latest_prev" ]; then
        found_prev="$(jq -r '.hash_self // empty' "$latest_prev" 2>/dev/null)"
        if [ -n "$found_prev" ]; then
            prev_hash="$found_prev"
        fi
    fi

    unsealed_json="$(jq -n \
        --arg schema "fable.receipt.v1" \
        --arg id "$receipt_id" \
        --arg ts "$ts" \
        --arg actor "gates/gate-ultramap.sh (ULTRAMAP P0 stub)" \
        --arg action "GATE-ULTRAMAP:audit-assert" \
        --arg perm "read" \
        --arg verdict "$verdict" \
        --arg detail "$detail" \
        --arg summary "$summary_json" \
        --arg head "$(git rev-parse HEAD 2>/dev/null || echo unknown)" \
        --arg prev "$prev_hash" \
        '{
            schema: $schema,
            id: $id,
            ts: $ts,
            actor: $actor,
            action: $action,
            permission_class: $perm,
            verdict: $verdict,
            gate: "GATE-ULTRAMAP",
            phase: "P0",
            evidence: [
                {kind: "validation_cmd", value: "lattice ultramap audit --json"},
                {kind: "gate_path", value: "snapshot (U-07 hybrid; HEAD-pinned committed objects via committed-only extraction)"},
                {kind: "assert_1_zero_dangling", value: "evaluated"},
                {kind: "assert_2_reciprocity", value: "evaluated"},
                {kind: "assert_6_churn_break", value: "evaluated"},
                {kind: "assert_7_wire_vocabulary", value: "evaluated (NG-1: no undifferentiated all-clear in the emittable freshness wire vocabulary)"},
                {kind: "assert_3_drift_sla", value: "not_evaluated (no drift model at P0 — lands P2)"},
                {kind: "assert_4_cache_coherence", value: "not_evaluated (no cache at P0 — lands P1)"},
                {kind: "assert_5_no_ml_actuation", value: "not_evaluated (no ML at P0 — lands P3)"},
                {kind: "audit_summary", value: $summary},
                {kind: "head", value: $head},
                {kind: "detail", value: $detail}
            ],
            links: [],
            hash_prev: $prev
        }' 2>/dev/null)"

    if [ -z "$unsealed_json" ]; then
        echo "GATE-ULTRAMAP: WARN — receipt JSON assembly failed (jq unavailable?), skipping mint" >&2
        return 1
    fi

    hash_self="$(printf '%s' "$unsealed_json" | sha256sum | awk '{print $1}')"
    sealed_json="$(printf '%s' "$unsealed_json" | jq --arg h "$hash_self" '. + {hash_self: $h}')"
    out_file="$RECEIPTS_DIR/${receipt_id}-${verdict}.json"
    printf '%s\n' "$sealed_json" > "$out_file"
    echo "GATE-ULTRAMAP: receipt minted -> $out_file"
    return 0
}

fail_blocked() {
    echo "GATE-ULTRAMAP: BLOCKED — $1" >&2
    mint_receipt "blocked" "$1"
    exit 2
}

command -v jq >/dev/null 2>&1 || fail_blocked "jq not found on PATH"
command -v cargo >/dev/null 2>&1 || fail_blocked "cargo not found on PATH"

# ── Goodhart guard, made mechanical: the kill-test oracle is md5-frozen ──
# ULTRAMAP_KILL_TEST_PROTOCOL_20260711.md §2: "any post-hoc edit to §1-§2
# invalidates the kill-test (the graded never edits the grader)". This pin
# turns that prose freeze into a machine check: any edit to kill_test.rs
# BLOCKS this gate until the hash below is re-pinned in the same adjudicated
# change that edited the oracle.
KILL_TEST_FILE="crates/ll-ultramap/tests/kill_test.rs"
KILL_TEST_MD5_FROZEN="bd5340690411a579000cb1512c9b3738"
kill_test_md5="$(md5sum "$KILL_TEST_FILE" 2>/dev/null | awk '{print $1}')"
if [ -z "$kill_test_md5" ]; then
    fail_blocked "could not hash $KILL_TEST_FILE (frozen kill-test oracle missing?)"
fi
if [ "$kill_test_md5" != "$KILL_TEST_MD5_FROZEN" ]; then
    fail_blocked "frozen kill-test oracle drifted: md5($KILL_TEST_FILE)=$kill_test_md5, pinned=$KILL_TEST_MD5_FROZEN — an unadjudicated edit to the grader invalidates the kill-test (Goodhart guard)"
fi

# ── assert 7 · NG-1: no bare "fresh" in the emittable wire vocabulary (grill r23) ──
# Ratified by Luke @ 0.A (S1009378-B, mechanism M2 of the ratification package). The
# property is compile-time-static — the crate's own red-proof test IS the check, so this
# gate runs it: a deleted / renamed / #[ignore]'d test ⇒ BLOCKED (rc=2), never a silent
# pass. The module path is verified to select all four ng1_* tests (a substring filter,
# NOT --exact, which would select zero).
ng1_out="$(mktemp)"
if ! cargo test --quiet -p ll-ultramap --lib \
        resolve::tests::freshness::ng1_wire_vocabulary -- --nocapture \
        >"$ng1_out" 2>&1; then
    ng1_err="$(head -c 2000 "$ng1_out")"
    rm -f "$ng1_out"
    fail_blocked "NG-1 wire-vocabulary assertion did not pass (grill r23): $ng1_err"
fi
if ! grep -Eq 'test result: ok\. [1-9]' "$ng1_out"; then
    rm -f "$ng1_out"
    fail_blocked "NG-1 wire-vocabulary test matched 0 cases (renamed/ignored/removed?) — an empty run is NOT a pass"
fi
rm -f "$ng1_out"

mkdir -p "$SNAPSHOT_DIR"

# ── the U-17 diff window is an INPUT, never one the auditor picks for itself ──
# A too-narrow window silently downgrades a RedBreak to "unexplained"; a too-wide
# one lets unrelated churn launder a real break. The caller states it out loud.
# `--verify --quiet` is load-bearing: a bare `git rev-parse HEAD~1` echoes the
# LITERAL string "HEAD~1" on stdout when the ref cannot resolve (rc=128), so a
# `-z` check on it can never fire and the diagnostic below would be unreachable.
since="$(git rev-parse --verify --quiet 'HEAD~1^{commit}')" || since=""
if [ -z "$since" ]; then
    fail_blocked "could not resolve HEAD~1 for the U-17 diff window (shallow clone / root commit?)"
fi

# ── run the audit through the crate's own verb; never re-implement it here ──
# Exit contract (owned by the verb): 0 = green · 1 = ran, NOT green (a real
# finding) · >=2 = could not run (BLOCKED). Conflating 1 and 2 is how a broken
# toolchain gets misread as a clean map, so they branch separately here.
audit_err="$(mktemp)"
summary_json="$(cargo run --quiet -p ll-cli --bin lattice -- ultramap audit --since "$since" --json 2>"$audit_err")"
audit_rc=$?
if [ "$audit_rc" -ge 2 ]; then
    err_detail="$(head -c 2000 "$audit_err" 2>/dev/null)"
    rm -f "$audit_err"
    summary_json=""
    fail_blocked "lattice ultramap audit could not run (rc=$audit_rc) — stderr: $err_detail"
fi
rm -f "$audit_err"

if [ -z "$summary_json" ]; then
    fail_blocked "lattice ultramap audit produced no output (an empty audit is NOT a pass)"
fi

# NOTE: `.is_green // empty` is WRONG here — jq's `//` treats a literal `false`
# exactly like `null`, so a legitimate RED audit (is_green:false) would be
# misread as a malformed summary. Test for the KEY's presence, never the value's
# truthiness. (Caught on this gate's first live run against the real repo.)
is_green="$(printf '%s' "$summary_json" | jq -r 'if has("is_green") then (.is_green | tostring) else "" end' 2>/dev/null)"
if [ -z "$is_green" ]; then
    fail_blocked "audit summary carried no is_green field (malformed: $(printf '%s' "$summary_json" | head -c 300))"
fi

reciprocal="$(printf '%s' "$summary_json" | jq -r '.reciprocal')"
edges_checked="$(printf '%s' "$summary_json" | jq -r '.edges_checked')"
dangling_total="$(printf '%s' "$summary_json" | jq -r '.dangling_total')"
tombstones_total="$(printf '%s' "$summary_json" | jq -r '.tombstones_total')"
green_churn="$(printf '%s' "$summary_json" | jq -r '.green_churn')"
red_break="$(printf '%s' "$summary_json" | jq -r '.red_break')"

echo "GATE-ULTRAMAP: reciprocal=$reciprocal edges_checked=$edges_checked dangling=$dangling_total tombstones=$tombstones_total churn=$green_churn break=$red_break"

if [ "$is_green" = "true" ]; then
    detail="asserts 1,2,6 hold (reciprocal=$reciprocal edges=$edges_checked dangling=$dangling_total explained=$tombstones_total churn=$green_churn break=$red_break)"
    echo "GATE-ULTRAMAP: PASS — $detail"
    mint_receipt "pass" "$detail"
    exit 0
else
    detail="audit not green (reciprocal=$reciprocal dangling=$dangling_total explained=$tombstones_total red_break=$red_break) — an unexplained gap or a red break is a real finding, never a warning"
    echo "GATE-ULTRAMAP: FAIL — $detail" >&2
    mint_receipt "fail" "$detail"
    exit 1
fi
