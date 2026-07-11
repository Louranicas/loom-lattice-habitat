#!/usr/bin/env bash
# scripts/security-gate-selftest.sh — Goodhart guard + adversarial proof for
# `scripts/security-gate.sh` (GATE-LL-9's front door), P8 remediation r2
# (Finding 1), r3 (Findings 1 + 2: the multiplicity bypass and the
# directory-symlink containment bypass a LIVE cross-family judge caught in
# r2's own tree — see `state/loomlattice/sho-p8-reverdict.md`), r4
# (Finding 2: the hash/verdict-line TOCTOU two-separate-opens gap, and
# Finding 4: the anywhere-match same-family false-refuse — see
# `state/loomlattice/sho-p8-reverdict2.md`), and r5 (Finding A2: r4's own
# TOCTOU fix moved the race onto its own snapshot file rather than closing
# it; Finding A4: r4's own false-refuse fix reopened multiplicity INSIDE a
# single value — see `state/loomlattice/sho-p8-reverdict3.md`). r5 DISSOLVES
# the r3/r4 classifier tension rather than re-patching it (see
# `classify_sho_provenance`'s own doc, `scripts/gate-common.sh`): the
# r3/r4-era anchored-prefix checks below are RETIRED, not extended — the
# checks that named an r4 rule the current classifier no longer implements
# are removed, and new checks assert the r5 exact-match + separate-detail-
# kind contract instead. SAFETY-CLASS: observe+build — re-execs from a
# disposable repository copy before any fixture write. Receipts and state
# artifacts exist only in that copy and use `*-selftest-*` names, plus
# (checks 12/13 r3, 14/15 r4, and the two new
# r5 `ll_read_file_once_b64` checks) a handful of fully isolated
# `mktemp -d` sandbox directories OUTSIDE this repo entirely (tracked in
# `SELFTEST_TEMP_DIRS`, `rm -rf` on EXIT) used to unit-test a helper
# function without ever restructuring this repo's own real `state/`
# directory into a symlink. The outer isolation runner removes the entire
# private copy on EXIT; an ungraceful termination can leave only a private
# `/tmp` copy, never a gate-acceptable artifact in the production tree.
#
# WHY THIS SCRIPT EXISTS (the Goodhart problem, mirroring
# `scripts/deny-selftest.sh`'s own rationale): `security-gate.sh` always
# refusing (its current, honest, real state — no GATE-LL-9 receipt has ever
# been minted) is indistinguishable from a gate that has silently gone
# toothless in the OTHER direction — one that would ALSO refuse a
# genuinely well-formed, honest, cross-family PASS. This self-test proves
# both directions: that every attack shape (Finding 1's four r2-era shapes,
# r3's multiplicity-bypass and symlinked-ancestor-containment-bypass, r4's
# hash/verdict-line desync race, and r5's relocated-not-closed TOCTOU plus
# the two live judge-proof classifier bypass strings) is refused for the
# RIGHT, specific reason; that a legitimate cross-family value is never
# false-refused merely because its SEPARATE detail entry happens to contain
# the word "same-family" (r5's structural closure of the r4 Finding-4
# false-refuse); and that a fully legitimate receipt+artifact pair still
# reaches a real PASS — the mechanism bites and it is not merely
# broken-closed.
#
# Exit codes (matches `scripts/deny-selftest.sh`'s own convention): 0 = PASS
# (every check passed or was an honest, individually-reported BLOCKED that
# does not indict the mechanism); 1 = FAIL (a check proved the gate has
# gone toothless in either direction, or a structural regression); 2 =
# BLOCKED (a prerequisite — jq/cargo/the `lattice` bin — was unavailable,
# so nothing here could be proven either way).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
isolation_marker="$ROOT_DIR/state/.ll-selftest-isolated-root"
if [ "${LL_SELFTEST_ISOLATED_ROOT:-}" != "$ROOT_DIR" ] \
  || [ ! -f "$isolation_marker" ] \
  || [ -L "$isolation_marker" ] \
  || [ "$(cat "$isolation_marker" 2>/dev/null)" != "$ROOT_DIR" ]; then
  exec "$ROOT_DIR/scripts/selftest-isolated-copy.sh" "scripts/security-gate-selftest.sh" "$@"
fi
cd "$ROOT_DIR" || exit 2
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

SECURITY_GATE_SCRIPT="$ROOT_DIR/scripts/security-gate.sh"
GATE9_DIR="$ROOT_DIR/gates/receipts/gate-ll-9"
SHO_STATE_DIR="$ROOT_DIR/state/loomlattice"
OUTSIDE_DIR="$ROOT_DIR/crates/ll-cli"

total_checks=0
failed_checks=0
blocked_checks=0

report() {
  local name="$1" rc="$2" message="$3"
  total_checks=$((total_checks + 1))
  case "$rc" in
    0) ll_log "security-gate-selftest" "PASS  ${name} — ${message}" ;;
    1) ll_log "security-gate-selftest" "FAIL  ${name} — ${message}"; failed_checks=$((failed_checks + 1)) ;;
    *) ll_log "security-gate-selftest" "BLOCKED ${name} — ${message}"; blocked_checks=$((blocked_checks + 1)) ;;
  esac
}

# ── selftest-owned artifact tracking, so cleanup is by EXACT name only ────
gate9_dir_preexisted=0
[ -d "$GATE9_DIR" ] && gate9_dir_preexisted=1
SELFTEST_RECEIPTS=()
SELFTEST_ARTIFACTS=()
# P8 remediation r3 (Finding 2's own check): private `mktemp -d` sandbox
# directories some NEW checks below create entirely OUTSIDE this repo (to
# unit-test `ll_path_has_symlinked_component` without ever restructuring
# this repo's own real `state/` directory) — always `rm -rf` on EXIT, never
# left behind, but NEVER touching a real repo path (these dirs are never
# named `$GATE9_DIR`/`$SHO_STATE_DIR` — they are independent mktemp trees).
SELFTEST_TEMP_DIRS=()

cleanup() {
  local f
  for f in "${SELFTEST_RECEIPTS[@]:-}"; do
    [ -n "$f" ] && rm -f "$f"
  done
  for f in "${SELFTEST_ARTIFACTS[@]:-}"; do
    [ -n "$f" ] && rm -f "$f"
  done
  for f in "${SELFTEST_TEMP_DIRS[@]:-}"; do
    [ -n "$f" ] && rm -rf "$f"
  done
  if [ "$gate9_dir_preexisted" -eq 0 ] && [ -d "$GATE9_DIR" ]; then
    rmdir "$GATE9_DIR" 2>/dev/null
  fi
}
trap cleanup EXIT

clear_selftest_fixtures() {
  # Removes every FIXTURE this script itself may have left from an earlier
  # (e.g. interrupted) run, matched by the exact `*-selftest-*` naming
  # convention — never a blanket empty of either directory.
  rm -f "$GATE9_DIR"/GATE-LL-9-selftest-*.json 2>/dev/null
  rm -f "$SHO_STATE_DIR"/sho-p8-selftest-*.md 2>/dev/null
  rm -f "$OUTSIDE_DIR"/sho-p8-selftest-*.md 2>/dev/null
}

# mint_receipt <out-file> <verdict> <evidence-flags-array-name...>
# Mints one receipt via the ONE fable gate-lineage writer
# (`scripts/fable_chain.py mint`, S1009370 Path C) and chains it off the
# REAL on-disk GATE-LL-7 receipt — so every fixture carries exactly the
# schema + hash_prev a genuine P8 receipt would, and the production gate's
# (b.4) fable-verify + lineage-pin path is what each check exercises,
# never a shape (b.4) would refuse for an unrelated reason.
mint_receipt() {
  local out_file="$1" verdict="$2"
  shift 2
  local -a evidence_args=("$@")
  local gate7_receipt receipt_id reviewed_tree_sha256
  gate7_receipt="$(find "$ROOT_DIR/gates/receipts/gate-ll-7" -maxdepth 1 -name '*-pass.json' 2>/dev/null | sort | tail -1)"
  if [ -z "$gate7_receipt" ]; then
    return 1
  fi
  receipt_id="${SELFTEST_RECEIPT_ID:-GATE-LL-9-9999}"
  reviewed_tree_sha256="$(python3 "$ROOT_DIR/scripts/security_tree_digest.py" "$ROOT_DIR" 2>/dev/null)"
  if [ -z "$reviewed_tree_sha256" ]; then
    return 1
  fi
  evidence_args+=(--evidence "reviewed_tree_sha256=$reviewed_tree_sha256")
  # fable_chain.py refuses to overwrite (a production law); fixtures are
  # this script's own throwaway files, so clear the exact path first.
  rm -f "$out_file"
  if ! python3 "$ROOT_DIR/scripts/fable_chain.py" mint \
    --id "$receipt_id" \
    --ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --actor "security-gate-selftest.sh (adversarial fixture, never a real judgment)" \
    --action "${SELFTEST_RECEIPT_ACTION:-GATE-LL-9:security-seal}" --permission-class read --verdict "$verdict" \
    --gate GATE-LL-9 --phase P8 \
    --hash-method "sha256(hex) of json.dumps(this object minus hash_self, indent=2, insertion-order, ensure_ascii=False, no trailing newline); hash_prev = predecessor hash_self (GATE-LL-7) — selftest fixture" \
    --hash-prev-from "$gate7_receipt" \
    "${evidence_args[@]}" \
    --out "$out_file" >/dev/null 2>&1; then
    return 1
  fi
  SELFTEST_RECEIPTS+=("$out_file")
  return 0
}

write_artifact() {
  local path="$1" body="$2"
  mkdir -p "$(dirname "$path")"
  printf '%s\n' "$body" >"$path"
  SELFTEST_ARTIFACTS+=("$path")
}

run_security_gate() {
  bash "$SECURITY_GATE_SCRIPT" 2>&1
}

# ── P8 remediation r5 (Finding A4) classifier checks — replaces the r3/r4
#      anchoring-era checks above (both retired, not merely extended: the
#      r4 anchored-leading-token rule those checks proved is no longer
#      production behavior at all, and asserting it would itself be a
#      false positive). The r5 contract is EXACT equality, after
#      trim+lowercase, against exactly one of the four bare family tokens
#      — see `classify_sho_provenance`'s own doc comment
#      (`scripts/gate-common.sh`) for the full r3→r4→r5 history. ────────

# ── check: the two LIVE judge-proof bypass strings that defeated r4's
#      leading-token anchor — confirmed working (misclassified
#      'cross-family') against this exact repo before this fix; both must
#      now classify 'unknown' (refused), since neither is EXACTLY one bare
#      token. ─────────────────────────────────────────────────────────────
chk_classifier_r4_judge_bypass_strings_are_now_unknown() {
  local got1 got2
  got1="$(classify_sho_provenance "cross-family same-family")"
  got2="$(classify_sho_provenance "cross-family: same-family internal QA")"
  if [ "$got1" = "unknown" ] && [ "$got2" = "unknown" ]; then
    report "classifier_r4_judge_bypass_strings_are_now_unknown" 0 \
      "both live judge-proof strings ('cross-family same-family' => $got1, 'cross-family: same-family internal QA' => $got2) now classify unknown, not cross-family — the exact r4 regression the live cross-family SHO caught"
  else
    report "classifier_r4_judge_bypass_strings_are_now_unknown" 1 \
      "expected both 'unknown'; got '$got1' and '$got2'"
  fi
}

# ── check (Goodhart guard, positive control paired with the above): a bare
#      'cross-family' token, with nothing else in the value, still
#      classifies cross-family — the exact-match rewrite is not merely
#      broken-closed. ─────────────────────────────────────────────────────
chk_classifier_bare_cross_family_token_classifies_cross_family() {
  local got
  got="$(classify_sho_provenance "cross-family")"
  if [ "$got" = "cross-family" ]; then
    report "classifier_bare_cross_family_token_classifies_cross_family" 0 "got: $got"
  else
    report "classifier_bare_cross_family_token_classifies_cross_family" 1 "expected 'cross-family', got '$got'"
  fi
}

# ── check: comparison is case- and whitespace-insensitive (trim both
#      ends + lowercase), so a human pasting the token with incidental
#      capitalization/padding is not false-refused. ──────────────────────
chk_classifier_bare_token_is_case_and_whitespace_insensitive() {
  local got
  got="$(classify_sho_provenance "  Cross-Family  ")"
  if [ "$got" = "cross-family" ]; then
    report "classifier_bare_token_is_case_and_whitespace_insensitive" 0 \
      "'  Cross-Family  ' (mixed case, leading+trailing whitespace) classifies cross-family (got: $got)"
  else
    report "classifier_bare_token_is_case_and_whitespace_insensitive" 1 "expected 'cross-family', got '$got'"
  fi
}

# ── check: the three same-family-class bare tokens each classify
#      same-family. ────────────────────────────────────────────────────────
chk_classifier_bare_same_family_class_tokens_classify_same_family() {
  local got_same got_single got_degraded
  got_same="$(classify_sho_provenance "same-family")"
  got_single="$(classify_sho_provenance "single-family")"
  got_degraded="$(classify_sho_provenance "honest-degraded")"
  if [ "$got_same" = "same-family" ] && [ "$got_single" = "same-family" ] && [ "$got_degraded" = "same-family" ]; then
    report "classifier_bare_same_family_class_tokens_classify_same_family" 0 \
      "same-family=>$got_same, single-family=>$got_single, honest-degraded=>$got_degraded"
  else
    report "classifier_bare_same_family_class_tokens_classify_same_family" 1 \
      "expected all three to classify 'same-family'; got same=$got_same single=$got_single degraded=$got_degraded"
  fi
}

chk_classifier_unrelated_text_is_unknown() {
  local got
  got="$(classify_sho_provenance "the quarterly review went fine")"
  if [ "$got" = "unknown" ]; then
    report "classifier_unrelated_text_is_unknown" 0 "got: $got"
  else
    report "classifier_unrelated_text_is_unknown" 1 "expected 'unknown', got '$got'"
  fi
}

# ── check (end-to-end, the migration-honesty proof this finding names):
#      the OLD legit shape — a family token followed by inline free-form
#      detail, e.g. "cross-family: headless pi 0.80.3 / gpt" — is now
#      REFUSED, with a message directing the operator to the new, separate
#      `live_cross_family_sho_detail` evidence kind. This is deliberate,
#      not a regression: r5 dissolves the r3/r4 tension by removing detail
#      from this value's grammar entirely, so a value that still carries
#      inline detail no longer round-trips. ────────────────────────────────
chk_old_inline_detail_shape_is_now_refused_with_migration_message() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "old_inline_detail_shape_is_now_refused_with_migration_message" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-old-shape.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — a fully well-formed PASS artifact.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-old-shape.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family: headless pi 0.80.3 / gpt" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-old-shape.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "old_inline_detail_shape_is_now_refused_with_migration_message" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "move any free-form detail text to a separate 'live_cross_family_sho_detail'"; then
    report "old_inline_detail_shape_is_now_refused_with_migration_message" 0 "exit=$rc — the OLD 'token: detail' inline shape is refused, naming the live_cross_family_sho_detail migration path"
  else
    report "old_inline_detail_shape_is_now_refused_with_migration_message" 1 "expected a refusal naming the live_cross_family_sho_detail migration, got exit=$rc: $out"
  fi
}

# ── check (end-to-end, the false-refuse-removed proof this finding names):
#      a bare 'cross-family' token PLUS a SEPARATE live_cross_family_sho_detail
#      entry whose own free text contains the word "same-family" reaches a
#      real PASS — detail content can never influence classification,
#      closing the r3 false-refuse permanently rather than by ordering. ───
chk_legit_token_plus_separate_detail_containing_same_family_word_reaches_pass() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "legit_token_plus_separate_detail_containing_same_family_word_reaches_pass" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  if ! ll_have_cmd python3 || [ ! -f "$ROOT_DIR/scripts/fable_chain.py" ]; then
    report "legit_token_plus_separate_detail_containing_same_family_word_reaches_pass" 2 "python3 or scripts/fable_chain.py is unavailable"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-detail-kind.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — a fully well-formed, honestly cross-family PASS artifact.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-detail-kind.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=report at https://example.com/same-family-diff (headless pi 0.80.3 / gpt)" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-detail-kind.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "legit_token_plus_separate_detail_containing_same_family_word_reaches_pass" 2 "mint_receipt failed"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qF "security-gate: PASS"; then
    report "legit_token_plus_separate_detail_containing_same_family_word_reaches_pass" 0 "exit=0 — a bare 'cross-family' token plus a separate detail entry whose own text contains 'same-family' still reaches PASS (detail is echoed, never classified)"
  else
    report "legit_token_plus_separate_detail_containing_same_family_word_reaches_pass" 1 "expected exit=0 PASS, got exit=$rc: $out"
  fi
}

# ── check (P8 remediation r5, Finding A4's own multiplicity extension): a
#      receipt carrying TWO entries under the new, optional
#      live_cross_family_sho_detail kind is refused for that kind's OWN
#      multiplicity — the r3 exactly-one-entry-per-kind law was extended to
#      cover this NEW kind too, not left uncovered. ───────────────────────
chk_duplicate_detail_evidence_entry_is_refused() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "duplicate_detail_evidence_entry_is_refused" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-duplicate-detail.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — a fully well-formed PASS artifact.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-duplicate-detail.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=headless pi 0.80.3 / gpt" \
    --evidence "live_cross_family_sho_detail=a second, contradicting detail entry" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-duplicate-detail.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "duplicate_detail_evidence_entry_is_refused" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "evidence kind 'live_cross_family_sho_detail' has 2 entries"; then
    report "duplicate_detail_evidence_entry_is_refused" 0 "exit=$rc — the new live_cross_family_sho_detail kind is covered by the same per-kind multiplicity law as the other three"
  else
    report "duplicate_detail_evidence_entry_is_refused" 1 "expected a refusal naming the live_cross_family_sho_detail multiplicity, got exit=$rc: $out"
  fi
}

# ── check 4: baseline — with no GATE-LL-9 receipt minted (the real,
#      current, honest state of this repo), security-gate.sh refuses,
#      naming the missing receipt, never a pass ─────────────────────────
chk_missing_receipt_is_honest_refusal() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "missing_receipt_is_honest_refusal" 2 "gates/receipts/gate-ll-9/ already holds a real (non-selftest) receipt; skipping to avoid a false read on this repo's real state"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -eq 1 ] && printf '%s' "$out" | grep -qF "does not exist yet"; then
    report "missing_receipt_is_honest_refusal" 0 "exit=$rc, named the missing GATE-LL-9 receipt"
  else
    report "missing_receipt_is_honest_refusal" 1 "expected exit=1 naming the missing receipt, got exit=$rc: $out"
  fi
}

# ── check 5 (Finding 1b): a source pointer with a directory component,
#      resolving OUTSIDE state/loomlattice/, must be refused — the exact
#      "any repo file whose basename matches" bypass ──────────────────────
chk_source_outside_state_loomlattice_is_refused() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "source_outside_state_loomlattice_is_refused" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local outside_artifact="$OUTSIDE_DIR/sho-p8-selftest-outside.md"
  write_artifact "$outside_artifact" "FORGED — attacker-controlled content, not a real SHO transcript

VERDICT: PASS / 100 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$outside_artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-outside.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_source=crates/ll-cli/sho-p8-selftest-outside.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "source_outside_state_loomlattice_is_refused" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "does not resolve to a real, existing state/loomlattice/sho-p8-*.md artifact"; then
    report "source_outside_state_loomlattice_is_refused" 0 "exit=$rc — the directory component was discarded and no such file exists inside state/loomlattice/, so the forged outside file was never reached"
  else
    report "source_outside_state_loomlattice_is_refused" 1 "expected a refusal naming the containment failure, got exit=$rc: $out"
  fi
}

# ── check 6 (Finding 1b, headline case): pointing at a REAL, unmodified
#      verdict artifact that itself says FAIL must be refused, even though
#      the receipt self-declares --verdict pass and cross-family ──────────
chk_real_fail_verdict_cannot_be_laundered_to_pass() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "real_fail_verdict_cannot_be_laundered_to_pass" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-fail.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — mirrors the real sho-p8-verdict.md shape.

VERDICT: FAIL / 41 / BLOCK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-fail.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-fail.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "real_fail_verdict_cannot_be_laundered_to_pass" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "own terminal verdict line is NOT PASS/SEAL-OK"; then
    report "real_fail_verdict_cannot_be_laundered_to_pass" 0 "exit=$rc — the artifact's own FAIL/BLOCK content overrode the receipt's self-declared --verdict pass"
  else
    report "real_fail_verdict_cannot_be_laundered_to_pass" 1 "expected a refusal naming the FAIL content mismatch, got exit=$rc: $out"
  fi
}

# ── check 7 (Finding 1a, updated for P8 r5's new two-kind evidence shape):
#      an honestly-disclosed same-family receipt must exit HONEST-DEGRADED
#      (75), never 0, even with a perfectly self-consistent
#      artifact+hash+verdict-content AND even when its SEPARATE, never-
#      classified detail entry happens to mention the word "cross-family"
#      — proving the r3-era Finding-1a property (a same-family disclosure
#      can never be rescued by a coincidental cross-family mention) still
#      holds under the new shape, structurally rather than by ordering:
#      the detail entry is never even passed to the classifier. ──────────
chk_same_family_disclosure_is_honest_degraded_never_pass() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "same_family_disclosure_is_honest_degraded_never_pass" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-degraded.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — a fully well-formed PASS artifact.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-degraded.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=same-family" \
    --evidence "live_cross_family_sho_detail=judge (explicitly NOT cross-family; internal QA pass)" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-degraded.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "same_family_disclosure_is_honest_degraded_never_pass" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -eq 75 ]; then
    report "same_family_disclosure_is_honest_degraded_never_pass" 0 "exit=75 HONEST-DEGRADED despite an otherwise-perfect artifact/hash/verdict-content match — the SEPARATE detail entry's mention of 'cross-family' never rescued it, because detail is never classified"
  else
    report "same_family_disclosure_is_honest_degraded_never_pass" 1 "expected exit=75, got exit=$rc: $out"
  fi
}

# ── check 8: a symlinked source pointer is refused, never followed ───────
chk_symlink_source_is_refused() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "symlink_source_is_refused" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local real_artifact="$SHO_STATE_DIR/sho-p8-selftest-symlink-target.md"
  write_artifact "$real_artifact" "SHO SELFTEST FIXTURE — symlink target.

VERDICT: PASS / 95 / SEAL-OK"
  local link="$SHO_STATE_DIR/sho-p8-selftest-symlink.md"
  ln -s "$real_artifact" "$link"
  SELFTEST_ARTIFACTS+=("$link")
  local sha256
  sha256="$(sha256sum "$real_artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-symlink.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-symlink.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "symlink_source_is_refused" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "is a symlink"; then
    report "symlink_source_is_refused" 0 "exit=$rc — the symlinked source pointer was refused, never followed"
  else
    report "symlink_source_is_refused" 1 "expected a refusal naming the symlink, got exit=$rc: $out"
  fi
}

# ── check 9 (positive control, Goodhart guard): a fully legitimate,
#      internally-consistent cross-family receipt DOES reach a real PASS —
#      the mechanism is not merely broken-closed in the other direction ──
chk_fully_legitimate_receipt_reaches_real_pass() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "fully_legitimate_receipt_reaches_real_pass" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  if ! ll_have_cmd python3 || [ ! -f "$ROOT_DIR/scripts/fable_chain.py" ]; then
    report "fully_legitimate_receipt_reaches_real_pass" 2 "python3 or scripts/fable_chain.py is unavailable"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-legit.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — a fully well-formed, honestly cross-family PASS artifact.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-legit.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=selftest headless judge" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-legit.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "fully_legitimate_receipt_reaches_real_pass" 2 "mint_receipt failed"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qF "security-gate: PASS"; then
    report "fully_legitimate_receipt_reaches_real_pass" 0 "exit=0 — a genuinely self-consistent cross-family receipt+artifact pair reaches PASS (fable-verified + lineage-pinned to the real GATE-LL-7 tip)"
  else
    report "fully_legitimate_receipt_reaches_real_pass" 1 "expected exit=0 PASS, got exit=$rc: $out"
  fi
}

# A fixture explicitly labelled as a self-test must never authorize release,
# even when every digest, verdict, provenance, and lineage field is coherent.
chk_selftest_action_is_never_release_evidence() {
  clear_selftest_fixtures
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-action.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — action must be refused.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256 receipt out rc
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  receipt="$GATE9_DIR/GATE-LL-9-selftest-action.json"
  if ! SELFTEST_RECEIPT_ACTION=selftest mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=selftest headless judge" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-action.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "selftest_action_is_never_release_evidence" 2 "mint_receipt failed"
    return
  fi
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "self-test receipts are never release evidence"; then
    report "selftest_action_is_never_release_evidence" 0 \
      "exit=$rc — an otherwise valid action=selftest receipt was explicitly refused"
  else
    report "selftest_action_is_never_release_evidence" 1 \
      "expected an action-specific refusal, got exit=$rc: $out"
  fi
}

chk_selftest_id_is_never_release_evidence() {
  clear_selftest_fixtures
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-id.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — id must be refused.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256 receipt out rc
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  receipt="$GATE9_DIR/GATE-LL-9-selftest-id.json"
  if ! SELFTEST_RECEIPT_ID=GATE-LL-9-selftest-id mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_detail=selftest headless judge" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-id.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "selftest_id_is_never_release_evidence" 2 "mint_receipt failed"
    return
  fi
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "not the production GATE-LL-9-NNNN shape"; then
    report "selftest_id_is_never_release_evidence" 0 \
      "exit=$rc — an otherwise valid selftest-shaped id was explicitly refused"
  else
    report "selftest_id_is_never_release_evidence" 1 \
      "expected an id-specific refusal, got exit=$rc: $out"
  fi
}

# ── check 10: hash mismatch (TOCTOU-style tamper) is still refused ───────
chk_hash_mismatch_is_refused() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "hash_mismatch_is_refused" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-hashmismatch.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE.

VERDICT: PASS / 95 / SEAL-OK"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-hashmismatch.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-hashmismatch.md" \
    --evidence "live_cross_family_sho_sha256=0000000000000000000000000000000000000000000000000000000000000000"; then
    report "hash_mismatch_is_refused" 2 "mint_receipt failed"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "does not match the recomputed sha256"; then
    report "hash_mismatch_is_refused" 0 "exit=$rc — a tampered/mismatched hash claim is refused"
  else
    report "hash_mismatch_is_refused" 1 "expected a refusal naming the hash mismatch, got exit=$rc: $out"
  fi
}

# ── check 11 (P8 remediation r3, Finding 1): a receipt carrying TWO entries
#      under the SAME `live_cross_family_sho` evidence kind — one disclosing
#      cross-family, one disclosing same-family, cross-family FIRST — is
#      refused for its OWN multiplicity, never silently `join(" | ")`'d and
#      classified from whichever clause happened to lead. This is the exact
#      shape confirmed live against this repo before this remediation: the
#      prior script accepted it and reached a real PASS (exit=0) precisely
#      because entry ORDER decided the winner. `--evidence` is genuinely
#      repeatable and never deduplicated by the writer
#      (`crates/ll-cli/src/cmd/receipt.rs`'s own
#      `parse_evidence_args_does_not_deduplicate_repeated_kinds` test), so
#      this mints via the REAL `lattice receipt seal` CLI, end-to-end,
#      exactly like every other check in this file — no reimplementation. ──
chk_duplicate_evidence_entry_both_families_is_refused() {
  clear_selftest_fixtures
  if [ -d "$GATE9_DIR" ] && [ -n "$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null)" ]; then
    report "duplicate_evidence_entry_both_families_is_refused" 2 "a real receipt already occupies gates/receipts/gate-ll-9/; skipping"
    return
  fi
  local artifact="$SHO_STATE_DIR/sho-p8-selftest-duplicate-evidence.md"
  write_artifact "$artifact" "SHO SELFTEST FIXTURE — a fully well-formed PASS artifact.

VERDICT: PASS / 95 / SEAL-OK"
  local sha256
  sha256="$(sha256sum "$artifact" | awk '{print $1}')"
  mkdir -p "$GATE9_DIR"
  local receipt="$GATE9_DIR/GATE-LL-9-selftest-duplicate-evidence.json"
  if ! mint_receipt "$receipt" pass \
    --evidence "critical_high_count=critical=0, high=0" \
    --evidence "live_cross_family_sho=cross-family" \
    --evidence "live_cross_family_sho=same-family" \
    --evidence "live_cross_family_sho_source=sho-p8-selftest-duplicate-evidence.md" \
    --evidence "live_cross_family_sho_sha256=$sha256"; then
    report "duplicate_evidence_entry_both_families_is_refused" 2 "mint_receipt failed (lattice bin unavailable?)"
    return
  fi
  local out rc
  out="$(run_security_gate)"
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "evidence kind 'live_cross_family_sho' has 2 entries"; then
    report "duplicate_evidence_entry_both_families_is_refused" 0 "exit=$rc — the duplicate-entry multiplicity was refused by name and count, never resolved by entry ordering (the exact Finding-1 bypass this closes: cross-family-first + same-family-second previously reached a real PASS)"
  else
    report "duplicate_evidence_entry_both_families_is_refused" 1 "expected a refusal naming the 'live_cross_family_sho' multiplicity, got exit=$rc: $out"
  fi
}

# ── check 12 (P8 remediation r3, Finding 2): a symlinked ANCESTOR of the
#      security-gate source-pointer path (not merely a symlinked leaf file)
#      is detected by `ll_path_has_symlinked_component`
#      (`scripts/gate-common.sh`) — the exact function `security-gate.sh`'s
#      own (b.3) containment check now calls. This unit-tests the function
#      directly, in a private, fully isolated `mktemp -d` sandbox mirroring
#      this repo's own `$ROOT_DIR/state/loomlattice/sho-p8-*.md` shape
#      (`sandbox/state` standing in for `$ROOT_DIR/state`, itself made a
#      symlink), DELIBERATELY never by restructuring this repo's own real
#      `state/` directory into a symlink: every other check in this file
#      only ever creates/removes individually-named FILES under the real
#      `gates/receipts/gate-ll-9/`+`state/loomlattice/` (this script's own
#      header safety-class discipline) and never once replaces either
#      directory itself with a symlink — doing that live, even
#      trap-guarded, would risk leaving the real repo's `state/` directory
#      structurally altered if this process were killed mid-check. The
#      sandbox proves the IDENTICAL code path `security-gate.sh` calls
#      with IDENTICAL inputs shaped the same way, with zero risk to the
#      real tree. (`scripts/seal-hermetic-selftest.sh` carries the
#      companion proof for the SAME symlinked-`state`-subtree shape inside
#      an actual rsync'd hermetic copy, per Finding 3/4.) ──
chk_symlinked_state_loomlattice_ancestor_is_refused() {
  local sandbox outside hit
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-sandbox.XXXXXXXX" 2>/dev/null)"
  outside="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-outside.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ] || [ -z "$outside" ]; then
    report "symlinked_state_loomlattice_ancestor_is_refused" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox" "$outside")
  mkdir -p "$outside/loomlattice"
  printf 'FORGED — outside the sandbox entirely.\n\nVERDICT: PASS / 95 / SEAL-OK\n' >"$outside/loomlattice/sho-p8-sandbox-target.md"
  ln -s "$outside" "$sandbox/state"
  local target="$sandbox/state/loomlattice/sho-p8-sandbox-target.md"
  hit="$(ll_path_has_symlinked_component "$sandbox" "$target")"
  if [ "$hit" = "$sandbox/state" ]; then
    report "symlinked_state_loomlattice_ancestor_is_refused" 0 "the symlinked ancestor '$sandbox/state' (standing in for a symlinked real state/ directory) was detected and named, exactly as scripts/security-gate.sh's own (b.3) containment check now requires before ever trusting a candidate path"
  else
    report "symlinked_state_loomlattice_ancestor_is_refused" 1 "expected ll_path_has_symlinked_component to report '$sandbox/state', got: '$hit'"
  fi
}

# ── check 13 (Goodhart guard, positive control paired with check 12): a
#      target path with NO symlinked component anywhere along it is
#      reported clean — the mechanism is not merely broken-closed ─────────
chk_clean_ancestor_path_has_no_symlinked_component() {
  local sandbox hit
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-clean-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "clean_ancestor_path_has_no_symlinked_component" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  mkdir -p "$sandbox/state/loomlattice"
  printf 'a real, non-symlinked artifact.\n' >"$sandbox/state/loomlattice/sho-p8-clean.md"
  hit="$(ll_path_has_symlinked_component "$sandbox" "$sandbox/state/loomlattice/sho-p8-clean.md")"
  if [ -z "$hit" ]; then
    report "clean_ancestor_path_has_no_symlinked_component" 0 "no symlinked component reported for a fully real, non-symlinked path — the mechanism does not over-refuse"
  else
    report "clean_ancestor_path_has_no_symlinked_component" 1 "expected no hit for a clean path, got: '$hit'"
  fi
}

# ── check 14 (P8 remediation r4, Finding 2 — the concrete before/after):
#      `ll_snapshot_file_once` (`scripts/gate-common.sh`) pins a file's
#      bytes at the moment of ONE open, into a private snapshot; a later
#      write to the ORIGINAL path must never be visible through the
#      snapshot. This is what makes the hash-check and the verdict-line
#      check in `scripts/security-gate.sh`'s (b.3) arm structurally agree
#      with EACH OTHER — both now read the SAME snapshot, never the live
#      path twice. "BEFORE" (reproduced inline, read-only, purely for this
#      comparison — the vulnerable two-separate-pathname-opens shape was
#      never re-added to production): two sequential, independent
#      `cat "$path"` reads of the SAME mutable path CAN observe different
#      content if the path is rewritten between them — trivially true of
#      any two pathname-based reads and reproduced concretely below.
#      "AFTER": a single `ll_snapshot_file_once` pin, taken once, then
#      read twice (mimicking the hash-check-then-verdict-line-check
#      shape) — both reads see the version pinned at snapshot time,
#      never the swapped-in version, by construction. Runs entirely
#      inside a private `mktemp -d` sandbox, never touching the real repo
#      tree. ────────────────────────────────────────────────────────────
chk_snapshot_pin_is_immune_to_post_snapshot_swap() {
  local sandbox
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-snapshot-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "snapshot_pin_is_immune_to_post_snapshot_swap" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")

  local live="$sandbox/live-verdict.md"
  printf 'VERDICT: PASS / 95 / SEAL-OK\n' >"$live"

  # BEFORE: two separate, sequential, pathname-based reads of the SAME
  # mutable path — the exact shape `scripts/security-gate.sh` used before
  # this remediation (`sha256sum "$verdict_artifact"` ... later
  # `grep ... "$verdict_artifact"`), reproduced here with two plain `cat`
  # reads standing in for those two checks.
  local pre_r4_first
  pre_r4_first="$(cat "$live")"
  printf 'VERDICT: FAIL / 10 / BLOCK\n' >"$live"
  local pre_r4_second
  pre_r4_second="$(cat "$live")"

  # Reset the live file for the AFTER half of this same check.
  printf 'VERDICT: PASS / 95 / SEAL-OK\n' >"$live"

  # AFTER: snapshot ONCE via the real, current `ll_snapshot_file_once`,
  # THEN swap the live file, THEN read the snapshot twice (mimicking the
  # hash-check-then-verdict-line-check shape) — both reads must see the
  # PRE-swap content, never the post-swap content.
  local snapshot="$sandbox/snapshot.md"
  if ! ll_snapshot_file_once "$live" "$snapshot"; then
    report "snapshot_pin_is_immune_to_post_snapshot_swap" 2 "ll_snapshot_file_once itself failed against a real, readable source file"
    return
  fi
  printf 'VERDICT: FAIL / 10 / BLOCK\n' >"$live"
  local post_r4_first post_r4_second
  post_r4_first="$(cat "$snapshot")"
  post_r4_second="$(cat "$snapshot")"

  if [ "$pre_r4_first" != "$pre_r4_second" ] &&
    [ "$post_r4_first" = "$post_r4_second" ] &&
    [ "$post_r4_first" = "VERDICT: PASS / 95 / SEAL-OK" ]; then
    report "snapshot_pin_is_immune_to_post_snapshot_swap" 0 \
      "BEFORE (two separate pathname reads, reproduced inline): diverged across the swap ('$pre_r4_first' vs '$pre_r4_second') — the exact Finding-2 race; AFTER (ll_snapshot_file_once pin, current production helper): both reads of the pinned snapshot agree and reflect the PRE-swap content, immune to the later write"
  else
    report "snapshot_pin_is_immune_to_post_snapshot_swap" 1 \
      "expected the pre-r4 reproduction to diverge and the post-r4 snapshot reads to agree on the pre-swap content; got pre=('$pre_r4_first','$pre_r4_second') post=('$post_r4_first','$post_r4_second')"
  fi
}

# ── check 15 (Goodhart guard, positive control paired with check 14):
#      `ll_snapshot_file_once` against an absent source fails cleanly (rc
#      1) and leaves no partial destination file behind — the mechanism is
#      not merely broken-closed against a real, readable source (check 14
#      already proves the positive path) and does not silently succeed
#      against a source it could not actually read. ───────────────────────
chk_snapshot_pin_absent_source_fails_cleanly() {
  local sandbox
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-snapshot-absent-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "snapshot_pin_absent_source_fails_cleanly" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  local dst="$sandbox/dst.md" rc
  ll_snapshot_file_once "$sandbox/does-not-exist.md" "$dst"
  rc=$?
  if [ "$rc" -ne 0 ] && [ ! -e "$dst" ]; then
    report "snapshot_pin_absent_source_fails_cleanly" 0 "rc=$rc, no partial destination left behind"
  else
    report "snapshot_pin_absent_source_fails_cleanly" 1 "expected a non-zero rc and no destination file; got rc=$rc, dst exists=$([ -e "$dst" ] && echo yes || echo no)"
  fi
}

# ── check (P8 remediation r5, Finding A2 — the concrete before/after this
#      finding names): r4's OWN fix (`ll_snapshot_file_once`) closed the
#      race against the ORIGINAL artifact, but this repo's actual (b.3)
#      code then read the resulting SNAPSHOT via two separate, later,
#      pathname-based opens (`sha256sum "$snapshot"`, then
#      `grep ... "$snapshot"`) — moving the two-open race onto the
#      snapshot file, not removing it. "BEFORE" (reproduced inline,
#      read-only, purely for this comparison — the vulnerable
#      two-pathname-opens-of-the-snapshot shape was never re-added to
#      production): snapshot once via `ll_snapshot_file_once`, THEN swap
#      the SNAPSHOT FILE ITSELF (standing in for a same-UID actor racing
#      the private scratch dir between the hash check and the
#      verdict-line check), THEN read it twice by pathname — the two reads
#      diverge. "AFTER": `ll_read_file_once_b64` (`scripts/gate-common.sh`)
#      reads the artifact ONCE into an in-memory base64 variable; swap the
#      ORIGINAL live file afterward (a strictly HARDER attack than
#      swapping a snapshot, since there is no snapshot file left to race
#      against at all), then decode the SAME variable twice — both
#      decodes agree and reflect the pre-swap content, by construction.
#      Runs entirely inside a private `mktemp -d` sandbox, never touching
#      the real repo tree. ─────────────────────────────────────────────────
chk_read_once_b64_immune_to_post_read_swap() {
  local sandbox
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-readonce-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "read_once_b64_immune_to_post_read_swap" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")

  local live="$sandbox/live-verdict.md"
  printf 'VERDICT: PASS / 95 / SEAL-OK\n' >"$live"

  # BEFORE: r4's real production shape — ll_snapshot_file_once pins the
  # ARTIFACT correctly, but the (b.3) code then read the resulting
  # SNAPSHOT via two separate, later, pathname-based opens. Reproduced
  # here with sha256sum + grep standing in for those two real checks.
  local snapshot="$sandbox/pre-r5-snapshot.md"
  if ! ll_snapshot_file_once "$live" "$snapshot"; then
    report "read_once_b64_immune_to_post_read_swap" 2 "ll_snapshot_file_once itself failed against a real, readable source file"
    return
  fi
  local pre_r5_hash
  pre_r5_hash="$(sha256sum "$snapshot" | awk '{print $1}')"
  # Simulate a same-UID actor racing the private scratch dir: swap the
  # SNAPSHOT itself (not the live file) between the two reads.
  printf 'VERDICT: FAIL / 10 / BLOCK\n' >"$snapshot"
  local pre_r5_verdict_line
  pre_r5_verdict_line="$(grep -E '^VERDICT:' "$snapshot" | tail -1)"

  # Reset the live file for the AFTER half of this same check.
  printf 'VERDICT: PASS / 95 / SEAL-OK\n' >"$live"

  # AFTER: ll_read_file_once_b64 reads $live ONCE into memory; swap $live
  # itself afterward (harder than swapping a snapshot — there is no
  # snapshot file at all to race against here), then decode the SAME
  # in-memory variable twice.
  local b64
  if ! b64="$(ll_read_file_once_b64 "$live")"; then
    report "read_once_b64_immune_to_post_read_swap" 2 "ll_read_file_once_b64 itself failed against a real, readable source file"
    return
  fi
  printf 'VERDICT: FAIL / 10 / BLOCK\n' >"$live"
  local post_r5_hash post_r5_verdict_line
  post_r5_hash="$(printf '%s' "$b64" | base64 -d | sha256sum | awk '{print $1}')"
  post_r5_verdict_line="$(printf '%s' "$b64" | base64 -d | grep -E '^VERDICT:' | tail -1)"
  local expected_hash
  expected_hash="$(printf 'VERDICT: PASS / 95 / SEAL-OK\n' | sha256sum | awk '{print $1}')"

  # BEFORE is a desync, not a mere difference: pre_r5_hash was computed
  # BEFORE the snapshot swap (so it correctly hashes the PASS content —
  # equals $expected_hash), while pre_r5_verdict_line was read AFTER the
  # swap (so it reads the FAIL line) — a hash-check result that vouches for
  # the PASS artifact, PAIRED WITH a verdict-line result that says FAIL,
  # is exactly the internally-inconsistent pairing this finding names.
  # AFTER, both derived facts must agree WITH EACH OTHER and both must
  # reflect the pre-swap PASS content, despite the live file being swapped
  # after the single read.
  if [ "$pre_r5_hash" = "$expected_hash" ] &&
    [ "$pre_r5_verdict_line" = "VERDICT: FAIL / 10 / BLOCK" ] &&
    [ "$post_r5_hash" = "$expected_hash" ] &&
    [ "$post_r5_verdict_line" = "VERDICT: PASS / 95 / SEAL-OK" ]; then
    report "read_once_b64_immune_to_post_read_swap" 0 \
      "BEFORE (r4's real shape — snapshot once, then read the snapshot twice by pathname): the hash check vouches for the PASS artifact ('$pre_r5_hash', pinned pre-swap) while the verdict-line check reads FAIL ('$pre_r5_verdict_line', read post-swap) — an internally-inconsistent pairing, the exact Finding-A2 race now confirmed on the SNAPSHOT, not just the original artifact; AFTER (ll_read_file_once_b64, current production helper): hash ($post_r5_hash) and verdict-line ($post_r5_verdict_line) both agree with each other and reflect the pre-swap PASS content despite swapping the ORIGINAL file afterward — immune by construction, no file left to race"
  else
    report "read_once_b64_immune_to_post_read_swap" 1 \
      "expected the BEFORE pair to desync (hash=PASS, line=FAIL) and the AFTER pair to agree on pre-swap PASS content; got pre_hash=$pre_r5_hash pre_line='$pre_r5_verdict_line' post_hash=$post_r5_hash post_line='$post_r5_verdict_line' expected_hash=$expected_hash"
  fi
}

# ── check (Goodhart guard, positive control paired with the above):
#      `ll_read_file_once_b64` against an absent source fails cleanly
#      (rc 1, empty stdout) — the mechanism is not merely broken-closed
#      against a real, readable source (the check above already proves
#      the positive path) and does not silently succeed against a source
#      it could not actually read. ─────────────────────────────────────────
chk_read_once_b64_absent_source_fails_cleanly() {
  local sandbox out rc
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-readonce-absent-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "read_once_b64_absent_source_fails_cleanly" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  out="$(ll_read_file_once_b64 "$sandbox/does-not-exist.md")"
  rc=$?
  if [ "$rc" -ne 0 ] && [ -z "$out" ]; then
    report "read_once_b64_absent_source_fails_cleanly" 0 "rc=$rc, no output"
  else
    report "read_once_b64_absent_source_fails_cleanly" 1 "expected a non-zero rc and empty output; got rc=$rc, out='$out'"
  fi
}

# ── check (Goodhart guard, positive control): byte fidelity is preserved
#      for BOTH a trailing-newline and a no-trailing-newline artifact — the
#      recomputed sha256 via ll_read_file_once_b64 + base64 -d must match
#      exactly what a direct `sha256sum <file>` prints over the SAME
#      bytes, proving the base64 round-trip never silently strips or adds
#      a byte the way a `$(cat …)` substitution would. ────────────────────
chk_read_once_b64_preserves_byte_fidelity_with_and_without_trailing_newline() {
  local sandbox
  sandbox="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate-selftest-readonce-fidelity-sandbox.XXXXXXXX" 2>/dev/null)"
  if [ -z "$sandbox" ]; then
    report "read_once_b64_preserves_byte_fidelity_with_and_without_trailing_newline" 2 "mktemp failed to create the sandbox"
    return
  fi
  SELFTEST_TEMP_DIRS+=("$sandbox")
  local with_nl="$sandbox/with-nl.md" without_nl="$sandbox/without-nl.md"
  printf 'VERDICT: PASS / 95 / SEAL-OK\n' >"$with_nl"
  printf 'VERDICT: PASS / 95 / SEAL-OK' >"$without_nl"

  local direct_with direct_without derived_with derived_without b64_with b64_without
  direct_with="$(sha256sum "$with_nl" | awk '{print $1}')"
  direct_without="$(sha256sum "$without_nl" | awk '{print $1}')"
  b64_with="$(ll_read_file_once_b64 "$with_nl")"
  b64_without="$(ll_read_file_once_b64 "$without_nl")"
  derived_with="$(printf '%s' "$b64_with" | base64 -d | sha256sum | awk '{print $1}')"
  derived_without="$(printf '%s' "$b64_without" | base64 -d | sha256sum | awk '{print $1}')"

  if [ "$direct_with" = "$derived_with" ] && [ "$direct_without" = "$derived_without" ] && [ "$direct_with" != "$direct_without" ]; then
    report "read_once_b64_preserves_byte_fidelity_with_and_without_trailing_newline" 0 \
      "trailing-newline sha256 matches ($direct_with) and no-trailing-newline sha256 matches ($direct_without), and the two are distinct from each other (proving the trailing newline is not silently dropped either way)"
  else
    report "read_once_b64_preserves_byte_fidelity_with_and_without_trailing_newline" 1 \
      "expected direct==derived for both shapes and the two shapes to differ from each other; got direct_with=$direct_with derived_with=$derived_with direct_without=$direct_without derived_without=$derived_without"
  fi
}

echo "== security-gate-selftest (Goodhart guard + Finding-1 adversarial proof) =="

chk_classifier_r4_judge_bypass_strings_are_now_unknown
chk_classifier_bare_cross_family_token_classifies_cross_family
chk_classifier_bare_token_is_case_and_whitespace_insensitive
chk_classifier_bare_same_family_class_tokens_classify_same_family
chk_classifier_unrelated_text_is_unknown
# chk_missing_receipt_is_honest_refusal MUST run before any check below
# that mkdir -p's $GATE9_DIR — its own "does not exist yet" assertion is
# only true while gates/receipts/gate-ll-9/ has never been created this
# run; clear_selftest_fixtures only removes *-selftest-*.json files, never
# the directory itself (that only happens in the EXIT trap), so an
# end-to-end check running first would leave it present-but-empty and
# this check would (correctly, but for a DIFFERENT reason) observe "exists
# but holds no *.json receipt" instead.
chk_missing_receipt_is_honest_refusal
chk_old_inline_detail_shape_is_now_refused_with_migration_message
chk_legit_token_plus_separate_detail_containing_same_family_word_reaches_pass
chk_duplicate_detail_evidence_entry_is_refused
chk_source_outside_state_loomlattice_is_refused
chk_real_fail_verdict_cannot_be_laundered_to_pass
chk_same_family_disclosure_is_honest_degraded_never_pass
chk_symlink_source_is_refused
chk_fully_legitimate_receipt_reaches_real_pass
chk_selftest_action_is_never_release_evidence
chk_selftest_id_is_never_release_evidence
chk_hash_mismatch_is_refused
chk_duplicate_evidence_entry_both_families_is_refused
chk_symlinked_state_loomlattice_ancestor_is_refused
chk_clean_ancestor_path_has_no_symlinked_component
chk_snapshot_pin_is_immune_to_post_snapshot_swap
chk_snapshot_pin_absent_source_fails_cleanly
chk_read_once_b64_immune_to_post_read_swap
chk_read_once_b64_absent_source_fails_cleanly
chk_read_once_b64_preserves_byte_fidelity_with_and_without_trailing_newline

# CHECK: the receipt's free-form `live_cross_family_sho_detail` value cannot
#        inject a forged line into the security-gate's own log stream.
#
#   BEFORE: `security-gate.sh` interpolated `$provenance_detail` raw into
#   `ll_log`. Because `ll_log` emits one `\n`-terminated line and `seal.sh`
#   re-prints the captured log into the human-read seal transcript, a `detail`
#   value carrying an embedded newline could forge a line byte-identical to the
#   gate's real `[security-gate] PASS (b.3.hash) ...` success message, or emit
#   ANSI escapes to overwrite text already printed.
#
#   AFTER: `ll_sanitize_for_log` drops every non-printable byte and truncates.
#
# Severity is LOW / defence-in-depth and is recorded as such in
# docs/risk-register.md: no machine decision consumes this log (seal.sh gates on
# security-gate.sh's EXIT CODE), and writing `detail` presupposes the ability to
# write the receipt under verification. Pinned anyway — a forged PASS line in a
# transcript a human trusts is exactly the shortcut-over-ground-truth class.
chk_detail_cannot_inject_a_forged_log_line() {
  local attack before_forged after_forged after_lines
  attack="$(printf 'cross-family\n[security-gate] PASS (b.3.hash) receipt sha256 verified\n\033[2Kforged')"

  # BEFORE: the pre-fix raw interpolation, reproduced inline.
  before_forged="$(printf '[%s] %s\n' "security-gate" "INFO (b.3.detail) x: $attack" |
    grep -cE '^\[security-gate\] PASS')"
  # AFTER: the current production shape.
  after_forged="$(ll_log "security-gate" "INFO (b.3.detail) x: $(ll_sanitize_for_log "$attack")" |
    grep -cE '^\[security-gate\] PASS')"
  after_lines="$(ll_log "security-gate" "x: $(ll_sanitize_for_log "$attack")" | wc -l)"

  if [ "$before_forged" -ne 1 ]; then
    report "detail_cannot_inject_a_forged_log_line" 2 \
      "could not reproduce the pre-fix injection against the fixture (forged lines=$before_forged, expected 1) — fixture drifted"
    return
  fi
  if [ "$after_forged" -ne 0 ]; then
    report "detail_cannot_inject_a_forged_log_line" 1 \
      "a crafted 'detail' value still forges $after_forged '[security-gate] PASS' line(s) in the gate's own log"
    return
  fi
  if [ "$after_lines" -ne 1 ]; then
    report "detail_cannot_inject_a_forged_log_line" 1 \
      "a crafted 'detail' value still spans $after_lines log lines; ll_log must emit exactly 1"
    return
  fi
  if printf '%s' "$(ll_sanitize_for_log "$attack")" | grep -q "$(printf '\033')"; then
    report "detail_cannot_inject_a_forged_log_line" 1 \
      "ll_sanitize_for_log left an ESC byte in place; ANSI escape injection is still possible"
    return
  fi
  report "detail_cannot_inject_a_forged_log_line" 0 \
    "BEFORE (raw interpolation, reproduced inline): forged 1 line byte-identical to the gate's real '[security-gate] PASS (b.3.hash)' success message; AFTER (ll_sanitize_for_log): 0 forged lines, exactly 1 log line, no ESC byte"
}

chk_detail_cannot_inject_a_forged_log_line

# CHECK (class-level, not instance-level): NO receipt-sourced or
#        filesystem-sourced value may be interpolated raw into an `ll_log` sink.
#
# Rationale: RISK-002 was found at one sink (`live_cross_family_sho_detail`).
# A twin hunt then found the same class still open one `case` arm away, at the
# `unknown` arm's `$provenance_value` echo — the value there is arbitrary
# attacker-shaped text *by definition*, since it matched no recognized token.
# `$claimed_sha256_norm` was a second twin: its `tr -d '[:space:]'` strips
# newlines but leaves ESC, and nothing validates its hex shape. `$verdict_artifact`
# is a third: a filename may itself contain a newline.
#
# Fixing instances leaves twins (the campaign's most-repeated lesson: r1 fixed
# `run_stride_pass` and missed its twin `run_secrets_scan`). So this pin forbids
# the SHAPE, over a code-only view of the file.
chk_no_raw_receipt_values_in_log_sinks() {
  local code offenders
  code="$(grep -vE '^[[:space:]]*#' "$ROOT_DIR/scripts/security-gate.sh")"

  # An `ll_log` line mentioning one of these vars WITHOUT `ll_sanitize_for_log`
  # and WITHOUT the `_log`-suffixed pre-sanitized variant is an offender.
  offenders="$(printf '%s\n' "$code" |
    grep -E 'll_log ' |
    grep -E '\$(provenance_value|provenance_detail|claimed_sha256_norm|verdict_artifact|verdict_line|receipt_action|receipt_id)([^_a-zA-Z]|$)' |
    grep -v 'll_sanitize_for_log')"

  if [ -n "$offenders" ]; then
    report "no_raw_receipt_values_in_log_sinks" 1 \
      "raw receipt/filesystem-sourced value(s) reach an ll_log sink unsanitized: $(printf '%s' "$offenders" | head -2 | tr '\n' ' ')"
    return
  fi

  # And the helper must still exist and still strip ESC + newlines.
  if ! printf '%s\n' "$(ll_sanitize_for_log "$(printf 'a\nb')")" | grep -qx 'ab'; then
    report "no_raw_receipt_values_in_log_sinks" 1 \
      "ll_sanitize_for_log no longer collapses an embedded newline"
    return
  fi

  report "no_raw_receipt_values_in_log_sinks" 0 \
    "every ll_log interpolation of provenance_value / provenance_detail / claimed_sha256_norm / verdict_artifact / verdict_line goes through ll_sanitize_for_log (or a pre-sanitized *_log variant) — the class is closed, not just the two instances that were found"
}

chk_no_raw_receipt_values_in_log_sinks

# CHECK: table-driven attack suite against `classify_sho_provenance`.
#
# These are the exact vectors the P8 cross-family SHO was asked to attack in the
# round-5 brief. Every one is pinned here so a future re-slice of the classifier
# (this is already its THIRD rewrite — r3 anchored a prefix, r4 anchored the
# leading clause, r5 requires exact equality) cannot silently reopen a closed
# bypass.
#
# Direction matters more than the verdict on any single row: a token that fails
# to classify is a FALSE REFUSE (fail-closed, safe); a non-token that classifies
# as `cross-family` is a BYPASS (fail-open, fatal). Only the latter is a defect.
#
# Note on `cross-family\r`: it MUST classify as cross-family. `\r` is in POSIX
# `[[:space:]]`, so the trim tolerates a CRLF-authored receipt. That is lenience
# on trailing whitespace, not multiplicity — `cross-family\rsame-family` has no
# trailing-only whitespace to trim and still refuses (asserted below).
chk_classifier_attack_suite() {
  local failures=0 detail=""
  # Rows are: <expected>|<description>|<value>
  local rows=(
    "cross-family|bare token|cross-family"
    "cross-family|case + surrounding spaces|  Cross-Family  "
    "cross-family|trailing CRLF carriage return (intended lenience)|cross-family$(printf '\r')"
    "same-family|bare same-family|same-family"
    "same-family|bare honest-degraded|honest-degraded"
    "unknown|r4 live bypass #1: two tokens, space-separated|cross-family same-family"
    "unknown|r4 live bypass #2: token + colon + contradicting detail|cross-family: same-family internal QA"
    "unknown|CR does NOT separate tokens|cross-family$(printf '\r')same-family"
    "unknown|newline does NOT separate tokens|cross-family$(printf '\n')same-family"
    "unknown|pipe anywhere|cross-family|same-family"
    "unknown|NBSP U+00A0 is not POSIX space (fails closed)|cross-family$(printf '\xc2\xa0')"
    "unknown|U+2011 non-breaking hyphen homoglyph|$(printf 'cross\xe2\x80\x91family')"
    "unknown|literal 'unknown'|unknown"
    "unknown|empty value|"
    "unknown|no dash|crossfamily"
    "unknown|trailing junk word|cross-family x"
    "unknown|old r4-era shape, now refused with a migration message|cross-family: headless pi 0.80.3 / gpt"
  )
  local row expected desc value got
  for row in "${rows[@]}"; do
    expected="${row%%|*}"
    desc="${row#*|}"
    # A value may itself contain '|', so split description off by the FIRST '|'
    # after the expectation and treat the remainder as the value verbatim.
    value="${desc#*|}"
    desc="${desc%%|*}"
    got="$(classify_sho_provenance "$value")"
    if [ "$got" != "$expected" ]; then
      failures=$((failures + 1))
      detail="${detail} [${desc}: expected ${expected}, got ${got}]"
    fi
  done

  # The one row that is fatal rather than merely wrong: no attack may classify
  # as cross-family. Re-assert that invariant directly.
  local bypass
  for bypass in "cross-family same-family" "cross-family: same-family internal QA" "cross-family|same-family"; do
    if [ "$(classify_sho_provenance "$bypass")" = "cross-family" ]; then
      report "classifier_attack_suite" 1 \
        "FAIL-OPEN BYPASS: '$bypass' classifies as cross-family"
      return
    fi
  done

  if [ "$failures" -gt 0 ]; then
    report "classifier_attack_suite" 1 "${failures} row(s) misclassified:${detail}"
    return
  fi
  report "classifier_attack_suite" 0 \
    "${#rows[@]}/${#rows[@]} rows classify as expected: both r4 live bypasses refuse, CR/newline/pipe never separate tokens, homoglyphs and NBSP fail CLOSED, and no attack string reaches cross-family"
}

chk_classifier_attack_suite

clear_selftest_fixtures

echo "== security-gate-selftest summary: ${total_checks} checks, ${failed_checks} failed, ${blocked_checks} blocked =="

if [ "$failed_checks" -gt 0 ]; then
  echo "== security-gate-selftest: FAIL =="
  exit 1
elif [ "$blocked_checks" -gt 0 ]; then
  echo "== security-gate-selftest: BLOCKED =="
  exit 2
else
  echo "== security-gate-selftest: PASS =="
  exit 0
fi
