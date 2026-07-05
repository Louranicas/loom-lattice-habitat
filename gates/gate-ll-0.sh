#!/usr/bin/env bash
# gates/gate-ll-0.sh — GATE-LL-0 (SCAFFOLD) census assert + receipt mint
# LoomLattice Habitat · LL-GENESIS-20260705 · owned by F1 census fiber (T0.0)
#
# OWNERSHIP NOTE (collision discipline, per DESIGN_P0.md fiber-ownership map):
# `scripts/gate-*.sh` is F3's exclusive path (T0.2, justfile fiber) — this
# repo's `gates/**` is F1's exclusive path, so the census-assert *logic*
# lives HERE instead of at `scripts/gate-ll-0.sh`. Recommended wiring for
# F3/T0.2's justfile (a one-line proxy, no logic duplication):
#
#   gate-ll-0:
#       bash gates/gate-ll-0.sh
#
# validation_cmd (spine T0.0, byte-for-byte, runnable standalone too):
#   cargo metadata --format-version 1 --no-deps | jq -r '.packages[].name' \
#     | sort | diff - gates/members.txt
#
# This script wraps that exact command with: (a) explicit exit-code branching
# (no `set -e` — CLAUDE.md fleet-script law: a real finding from diff/jq must
# not abort the script before it can report), (b) a GATE-LL-0 receipt mint
# into gates/receipts/gate-ll-0/ conforming to the vendored
# schemas/fable-receipt.schema.json (fable.receipt.v1) base — the
# LATTICE-specific extension (lattice.receipt.v1, hash-chain writer/validator)
# is ll-core's job (T0.3/F4, not yet landed at genesis); this script mints a
# schema-valid fable.receipt.v1 record today and hash-chains receipts of its
# own gate id by hand (hash_prev/hash_self) so the ledger is never empty while
# waiting on F4. Exit codes: 0 = census matches (PASS); 1 = census mismatch
# (FAIL, real defect); 2 = could not evaluate (BLOCKED — missing tool /
# toolchain problem, distinct from a real census failure).

set -u
set -o pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

MEMBERS_FILE="gates/members.txt"
RECEIPTS_DIR="gates/receipts/gate-ll-0"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-./target}"
export CARGO_TARGET_DIR

actual_count="unknown"
expected_count="unknown"

# mint_receipt <verdict> <detail> <diff_text> — always defined before any
# caller runs (fail_blocked included); never assume ordering by call-site.
mint_receipt() {
    local verdict="$1"
    local detail="$2"
    local diff_text="$3"
    local ts seq existing_count receipt_id prev_hash latest_prev found_prev
    local unsealed_json hash_self sealed_json out_file

    mkdir -p "$RECEIPTS_DIR"

    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    existing_count=$(find "$RECEIPTS_DIR" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l)
    seq=$((existing_count + 1))
    receipt_id=$(printf 'GATE-LL-0-%04d' "$seq")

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
        --arg actor "gates/gate-ll-0.sh (F1 census fiber, T0.0)" \
        --arg action "GATE-LL-0:census-assert" \
        --arg perm "read" \
        --arg verdict "$verdict" \
        --arg detail "$detail" \
        --arg diff "$diff_text" \
        --arg expected "$expected_count" \
        --arg actual "$actual_count" \
        --arg prev "$prev_hash" \
        '{
            schema: $schema,
            id: $id,
            ts: $ts,
            actor: $actor,
            action: $action,
            permission_class: $perm,
            verdict: $verdict,
            gate: "GATE-LL-0",
            phase: "P0",
            evidence: [
                {kind: "validation_cmd", value: "cargo metadata --format-version 1 --no-deps | jq -r .packages[].name | sort | diff - gates/members.txt"},
                {kind: "expected_member_count", value: $expected},
                {kind: "actual_member_count", value: $actual},
                {kind: "detail", value: $detail},
                {kind: "diff", value: $diff}
            ],
            links: [],
            hash_prev: $prev
        }' 2>/dev/null)"

    if [ -z "$unsealed_json" ]; then
        echo "GATE-LL-0: WARN — receipt JSON assembly failed (jq unavailable at mint time?), skipping mint" >&2
        return 1
    fi

    hash_self="$(printf '%s' "$unsealed_json" | sha256sum | awk '{print $1}')"
    sealed_json="$(printf '%s' "$unsealed_json" | jq --arg h "$hash_self" '. + {hash_self: $h}')"
    out_file="$RECEIPTS_DIR/${receipt_id}-${verdict}.json"
    printf '%s\n' "$sealed_json" > "$out_file"
    echo "GATE-LL-0: receipt minted -> $out_file"
    return 0
}

fail_blocked() {
    echo "GATE-LL-0: BLOCKED — $1" >&2
    mint_receipt "blocked" "$1" ""
    exit 2
}

if ! command -v jq >/dev/null 2>&1; then
    fail_blocked "jq not found on PATH"
fi

if ! command -v cargo >/dev/null 2>&1; then
    fail_blocked "cargo not found on PATH"
fi

if [ ! -f "$MEMBERS_FILE" ]; then
    fail_blocked "$MEMBERS_FILE missing (F1/T0.0 must mint it before this gate can run)"
fi

# ── the exact spine T0.0 validation_cmd, decomposed for explicit exit codes ──
metadata_err_file="$(mktemp)"
metadata_json="$(cargo metadata --format-version 1 --no-deps 2>"$metadata_err_file")"
metadata_rc=$?
if [ "$metadata_rc" -ne 0 ]; then
    hint=""
    if grep -q "cargo' binary" "$metadata_err_file" 2>/dev/null; then
        hint=" (rust-toolchain.toml pins a named 1.95.0 toolchain missing its cargo component locally — retry with RUSTUP_TOOLCHAIN=stable, which resolves to byte-identical rustc 1.95.0 per that file's own note)"
    fi
    err_detail="$(cat "$metadata_err_file" 2>/dev/null)"
    rm -f "$metadata_err_file"
    fail_blocked "cargo metadata failed (rc=$metadata_rc)$hint — stderr: $err_detail"
fi
rm -f "$metadata_err_file"

actual_sorted="$(printf '%s' "$metadata_json" | jq -r '.packages[].name' | sort)"
jq_rc=$?
if [ "$jq_rc" -ne 0 ]; then
    fail_blocked "jq failed to parse cargo metadata output (rc=$jq_rc)"
fi

expected_sorted="$(sort "$MEMBERS_FILE")"

diff_output="$(diff <(printf '%s\n' "$actual_sorted") <(printf '%s\n' "$expected_sorted"))"
diff_rc=$?

actual_count=$(printf '%s\n' "$actual_sorted" | grep -c .)
expected_count=$(printf '%s\n' "$expected_sorted" | grep -c .)

if [ "$diff_rc" -eq 0 ]; then
    echo "GATE-LL-0: PASS — cargo metadata package set == gates/members.txt byte-exact ($actual_count members)"
    mint_receipt "pass" "census byte-exact ($actual_count == $expected_count)" ""
    exit 0
else
    echo "GATE-LL-0: FAIL — census mismatch (actual vs gates/members.txt):" >&2
    echo "$diff_output" >&2
    mint_receipt "fail" "census mismatch (actual=$actual_count expected=$expected_count)" "$diff_output"
    exit 1
fi
