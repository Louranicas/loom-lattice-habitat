#!/usr/bin/env bash
# scripts/security-gate.sh — GATE-LL-9 security-gate front door (P8-5),
# filling the W-shared skeleton.
# SAFETY-CLASS: observe — this script NEVER grades security itself (P8-5's
# own law, `SPEC_p6-p8-completion-and-seal_LL20260707.md` §3: "GATE-LL-9
# security is a judge-seat gate, not a script"). The verdict CONTENT stays a
# human/headless cross-family model step
# (`@security-hardening-orchestrator`, headless `pi`/GPT — law 14, never a
# same-family self-grade); this script only checks MECHANICAL preconditions
# and never fabricates a verdict.
#
# Grounding (what this repo actually exposes today for this check —
# `ll-glass`'s own `judge_liveness` module, R-16/NA-6,
# `crates/ll-glass/src/modules/review/judge_liveness.rs`, is a LIBRARY
# seal-decision gate with no CLI-exposed front door at this build phase, so
# this script cannot invoke it directly): the two REAL, on-disk artifacts
# this corpus's own P2-P7 phases already used for exactly this purpose —
# `state/loomlattice/sho-p8-*.md` (the newest cross-family SHO verdict prose
# for THIS phase) and `gates/receipts/gate-ll-9/*.json` (the mechanical
# GATE-LL-9 receipt `gates/gate-map.snapshot.toml`'s own `required_receipts`
# names) — rather than inventing a third mechanism.
#
# `state/loomlattice/` here is THIS REPO'S OWN copy, deliberately — NOT the
# campaign's workspace-level working record one level up
# (`<workspace-root>/state/loomlattice/sho-p8-*.md`, where every real SHO
# verdict for this phase is actually authored and archived). A fresh clone
# of this standalone repo must be able to verify a GATE-LL-9 seal on its
# own, so the artifact `live_cross_family_sho_source` names has to live
# INSIDE the repo, not only in the outer campaign workspace that a fresh
# clone would never have. P8 remediation r4 (Finding 3) names the resulting
# gap honestly: at the time that finding was raised, this repo's own
# `state/loomlattice/` was empty while the real verdicts only ever existed
# one level up, so no honest GATE-LL-9 receipt could be minted yet. The
# fix is `scripts/sho-verdict-import.sh` (`just sho-verdict-import
# path=...`): run it ONCE, pointed at the campaign's authored
# `sho-p8-*.md` verdict, BEFORE minting the GATE-LL-9 receipt (fable, via
# `scripts/fable_chain.py mint`, chained off GATE-LL-7) — it copies
# the artifact (never symlinks it) into this repo's own
# `state/loomlattice/`, byte-for-byte via a single pinned read, and prints
# the exact `--evidence live_cross_family_sho_source=.../ _sha256=...`
# flags to paste into the mint. This script's own containment/hash/
# verdict-line logic below is otherwise UNCHANGED by that fix — it was
# already correct in principle; it simply had nothing to resolve yet.
#
# Asserts:
#   (a) cross-family judge-seat evidence is live/fresh for this phase (a
#       `state/loomlattice/sho-p8-*.md` file exists) — HONEST-DEGRADED
#       (never a hard failure on its own) when absent, since the receipt in
#       (b) is the authoritative artifact and this is supporting evidence.
#   (b) a GATE-LL-9 verdict receipt is present under
#       `gates/receipts/gate-ll-9/`, it is a `fable.receipt.v1` receipt in
#       the campaign's OWN gate lineage (S1009370 Path C ruling, Luke @ 0.A:
#       the canonical P0-P8 gate seals are the hand-minted fable hash chain,
#       NOT the separate `lattice.receipt.v1` runtime system), it verifies
#       under `scripts/fable_chain.py` (hash_self recomputes over the
#       documented canonical bytes AND every hash_prev in the receipts tree
#       resolves — tamper-evidence + linkage closure), its id matches the
#       production `GATE-LL-9-NNNN` shape and its action is exactly
#       `GATE-LL-9:security-seal` (self-test fixtures are never release
#       evidence), AND its own
#       `hash_prev` equals the REAL on-disk GATE-LL-7 receipt's `hash_self`
#       (the lineage pin: a genesis-rooted or off-lineage receipt can never
#       satisfy this gate, so P8's security seal provably CONTINUES the
#       P0-P7 chain rather than starting a fresh one), `verdict ==
#       "pass"`, its evidence explicitly states a Critical/High count of
#       zero (never inferred from `verdict == "pass"` alone — the whole
#       point of this gate is that exact count), and its evidence carries a
#       STRUCTURED `live_cross_family_sho` provenance entry (b.3) that this
#       script CLASSIFIES exactly once, before attempting any acceptance
#       path (`classify_sho_provenance`, `scripts/gate-common.sh`). P8
#       remediation r5 (Finding A4) is the current, load-bearing contract:
#       the value MUST BE EXACTLY ONE of `cross-family`/`same-family`/
#       `single-family`/`honest-degraded` (case/whitespace-insensitive after
#       trim) — no anchors, no substrings, no `|` special-casing needed.
#       Free-form detail (a judge name, a URL, a timestamp) belongs in the
#       SEPARATE, optional `live_cross_family_sho_detail` evidence kind,
#       which this script echoes (log line + `--json`) but never classifies
#       and which can never influence acceptance. This is the third and
#       terminating rewrite of this classification rule, replacing two
#       rounds that each closed one bypass by re-slicing the SAME value
#       between machine-checked classification and human detail, and each
#       reopened the other's failure mode — see `classify_sho_provenance`'s
#       own doc comment in `scripts/gate-common.sh` for the full r3→r4→r5
#       history and the two concrete live-proof strings ("cross-family
#       same-family", "cross-family: same-family internal QA") that r4 still
#       let through. Only the `cross-family` classification may proceed
#       further; `same-family` and `unknown` are structurally incapable of
#       reaching PASS — the resolve/hash/content-verdict sub-checks below
#       live exclusively inside the `cross-family` arm, so there is no
#       remaining code path by which either of those two classifications
#       could still land on PASS. The `cross-family` arm then (i) resolves the receipt's
#       `live_cross_family_sho_source` pointer by CONTENT + LOCATION, never
#       by basename alone (Finding 1b): only the bare filename is honored
#       (any directory component is discarded), the candidate must resolve,
#       after `pwd -P` realpath canonicalization, to a file living literally
#       inside this repo's OWN `state/loomlattice/` directory, and it must
#       not itself be a symlink — never an unrestricted repo-relative path,
#       which any self-minting author with write access to ANY file in the
#       tree could otherwise point at; (ii) cross-references the receipt's
#       claimed `live_cross_family_sho_sha256` against this script's OWN,
#       independently recomputed `sha256sum` of that artifact's current
#       content; and (iii), the terminating fix, independently PARSES the
#       resolved artifact's OWN terminal `VERDICT: <PASS|FAIL> / <score> /
#       <SEAL-OK|BLOCK>` line and requires it to read PASS/SEAL-OK — a
#       receipt's own self-declared `--verdict pass` can never launder a
#       REAL, unmodified verdict artifact that itself says FAIL into a gate
#       PASS. When the provenance entry discloses SAME-family (or
#       single-family/honest-degraded) authorship, PASS is structurally
#       impossible — this script exits distinctly HONEST-DEGRADED (see exit
#       codes below), never 0, no matter how every other sub-check scored.
#
# ── Mechanically proven vs. process-trust (law 14 — content stays the SHO's;
#    this script never fabricates a verdict) ────────────────────────────────
# What THIS SCRIPT mechanically proves: the receipt is chain-valid (untampered
# since minting); it carries the required structured fields (not merely
# free text anywhere); its claimed verdict-source pointer resolves, by
# content and location (never basename alone), to a REAL file living inside
# this repo's own `state/loomlattice/` directory right now, which is not
# itself a symlink; its claimed sha256 of that file's content matches what
# this script independently recomputes over the SAME file; and that file's
# OWN terminal `VERDICT:` line independently reads PASS/SEAL-OK — i.e. the
# receipt and the on-disk artifact are INTERNALLY self-consistent, AND the
# artifact's own content (not merely the receipt's self-declared verdict)
# is what this script requires to say PASS. The hash check and the
# verdict-line check are both derived from ONE single-open, in-memory read
# of the artifact (`ll_read_file_once_b64`, scripts/gate-common.sh, P8
# remediation r5, Finding A2) — never two separate pathname-based opens of
# either the artifact or of any snapshot file made from it — so nothing on
# this local machine can desync what the hash check saw from what the
# verdict-line check saw.
# What remains PROCESS-TRUST, mechanically unprovable by any script: whether
# the named provider identity is truly a different model family than the one
# that authored the surrounding corpus, and whether the verdict artifact's
# CONTENT is a genuine, unedited transcript of a real cross-family judging
# session rather than prose fabricated to match. A local actor who holds
# write access to BOTH this repo's receipt chain AND its
# `state/loomlattice/` directory can still fabricate an internally
# consistent artifact+receipt pair that says whatever they want — that
# residual is explicitly OUTSIDE this gate's threat model, disclosed here,
# never silently treated as closed. What this remediation closes is the
# narrower, previously-real hole: fabricating a receipt WITHOUT also having
# to fabricate a matching, well-formed, PASS-reading verdict artifact in the
# one restricted location this script trusts; the ordering bug that let an
# honest same-family disclosure be overridden by a coincidental substring
# match; and (r5) the two-separate-opens race on the verdict artifact's own
# hash/verdict-line derivation, and the multiplicity bypass hiding inside a
# single classified value once free-form detail was moved to its own field.
#
# Exits non-zero (refuses) unless every (b) sub-check explicitly passes; see
# "Exit codes" below for the distinct HONEST-DEGRADED code.
#
# Usage: scripts/security-gate.sh [--json] [--help]
#   --json   Machine-readable summary of every sub-check on stdout.
#   --help   Print this message and exit 0.
#
# Exit codes (distinct by design, matching this corpus's own
# `scripts/operability-eval.sh`/`scripts/soak.sh` convention):
#   0    PASS — every (b) sub-check passed AND provenance is cross-family.
#   1    SealRefused — a load-bearing (b) sub-check failed.
#   2    usage error (unrecognized argument).
#   75   HONEST-DEGRADED (BSD sysexits `EX_TEMPFAIL`) — the receipt's own
#        provenance entry explicitly discloses same-family/single-family
#        authorship; PASS is impossible by design, regardless of every
#        other sub-check's outcome.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

usage() {
  cat <<'EOF'
scripts/security-gate.sh [--json] [--help]

  --json   Machine-readable summary of every sub-check on stdout.
  --help   Print this message and exit 0.
EOF
}

json=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --json)
      json=1
      shift
      ;;
    --help)
      usage
      exit 0
      ;;
    *)
      ll_log "security-gate" "FAIL — unrecognized argument '$1' (see --help)"
      usage
      exit 2
      ;;
  esac
done

GATE9_DIR="$ROOT_DIR/gates/receipts/gate-ll-9"
SHO_STATE_DIR="$ROOT_DIR/state/loomlattice"
SHO_GLOB="$SHO_STATE_DIR/sho-p8-"'*'".md"

# A private, `mktemp -d`-created, owner-only (0700 by construction) scratch
# dir for every temp artifact this script creates (Finding 3's "no
# predictable /tmp names" sweep) — never a fixed or PID-guessable literal
# path directly under the shared `${TMPDIR:-/tmp}`.
SCRATCH_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ll-security-gate.XXXXXXXX")"
if [ -z "$SCRATCH_DIR" ] || [ ! -d "$SCRATCH_DIR" ]; then
  ll_log "security-gate" "SealRefused — mktemp failed to create a private scratch dir"
  exit 1
fi
cleanup_scratch() {
  rm -rf "$SCRATCH_DIR"
}
trap cleanup_scratch EXIT

json_seat_status="absent"
json_seat_path=""
json_receipt_status="absent"
json_receipt_path=""
json_reasons=()
# P8 remediation r5 (Finding A4): the optional, echoed-only, never-
# classified `live_cross_family_sho_detail` value, if the receipt carries
# one — empty string when absent.
json_provenance_detail=""
json_tree_digest_status="unchecked"
degraded=0
degraded_reason=""

# ── (a) cross-family judge-seat evidence: supporting, never load-bearing on
#        its own ─────────────────────────────────────────────────────────
newest_sho=""
if compgen -G "$SHO_GLOB" >/dev/null 2>&1; then
  newest_sho="$(find "$SHO_STATE_DIR" -maxdepth 1 -name 'sho-p8-*.md' -printf '%T@ %p\n' 2>/dev/null |
    sort -rn | head -1 | cut -d' ' -f2-)"
fi
if [ -n "$newest_sho" ]; then
  json_seat_status="present"
  json_seat_path="$newest_sho"
  ll_log "security-gate" "PASS (a) judge-seat evidence — newest verdict file: $newest_sho"
else
  ll_log "security-gate" "HONEST-DEGRADED (a) judge-seat evidence — no state/loomlattice/sho-p8-*.md found (no live cross-family judging pass recorded for this phase yet); the receipt in (b) is the authoritative artifact, so this alone does not refuse"
  json_reasons+=("no sho-p8-*.md verdict file found")
fi

# ── (b) the GATE-LL-9 receipt itself: load-bearing ─────────────────────────
refuse=0

if [ ! -d "$GATE9_DIR" ]; then
  ll_log "security-gate" "SealRefused (b) GATE-LL-9 receipt — gates/receipts/gate-ll-9/ does not exist yet: no GATE-LL-9 receipt has been minted"
  json_reasons+=("gates/receipts/gate-ll-9/ does not exist")
  refuse=1
else
  receipt_file="$(find "$GATE9_DIR" -maxdepth 1 -name '*.json' 2>/dev/null | sort | tail -1)"
  if [ -z "$receipt_file" ]; then
    ll_log "security-gate" "SealRefused (b) GATE-LL-9 receipt — gates/receipts/gate-ll-9/ exists but holds no *.json receipt"
    json_reasons+=("gates/receipts/gate-ll-9/ holds no *.json receipt")
    refuse=1
  else
    json_receipt_status="present"
    json_receipt_path="$receipt_file"

    if ! ll_have_cmd jq; then
      ll_log "security-gate" "SealRefused (b) GATE-LL-9 receipt — 'jq' not on PATH; cannot inspect $receipt_file"
      json_reasons+=("jq not on PATH")
      refuse=1
    else
      receipt_action="$(jq -r '.action // empty' "$receipt_file" 2>/dev/null)"
      receipt_action_log="$(ll_sanitize_for_log "$receipt_action")"
      if [ "$receipt_action" != "GATE-LL-9:security-seal" ]; then
        ll_log "security-gate" "SealRefused (b.0) GATE-LL-9 receipt — action is '${receipt_action_log:-<missing>}', not 'GATE-LL-9:security-seal' (self-test receipts are never release evidence)"
        json_reasons+=("action is '${receipt_action:-<missing>}', not GATE-LL-9:security-seal")
        refuse=1
      else
        ll_log "security-gate" "PASS (b.0) GATE-LL-9 receipt action is GATE-LL-9:security-seal"
      fi

      receipt_id="$(jq -r '.id // empty' "$receipt_file" 2>/dev/null)"
      receipt_id_log="$(ll_sanitize_for_log "$receipt_id")"
      if [[ ! "$receipt_id" =~ ^GATE-LL-9-[0-9]{4}$ ]]; then
        ll_log "security-gate" "SealRefused (b.0) GATE-LL-9 receipt — id is '${receipt_id_log:-<missing>}', not the production GATE-LL-9-NNNN shape"
        json_reasons+=("id is '${receipt_id:-<missing>}', not the production GATE-LL-9-NNNN shape")
        refuse=1
      else
        ll_log "security-gate" "PASS (b.0) GATE-LL-9 receipt id has the production GATE-LL-9-NNNN shape"
      fi

      verdict="$(jq -r '.verdict // empty' "$receipt_file" 2>/dev/null)"
      if [ "$verdict" != "pass" ]; then
        ll_log "security-gate" "SealRefused (b) GATE-LL-9 receipt — verdict is '${verdict:-<missing>}', not 'pass'"
        json_reasons+=("verdict is '${verdict:-<missing>}', not pass")
        refuse=1
      else
        ll_log "security-gate" "PASS (b.1) GATE-LL-9 receipt verdict == pass ($receipt_file)"
      fi

      # An explicit Critical/High == 0 statement, never inferred from
      # verdict == pass alone. Looked for as either a `kind` naming a count
      # directly, or free-text evidence stating both counts are zero
      # (this corpus's own receipts favor prose evidence — see
      # `gates/receipts/gate-ll-4/GATE-LL-4-0001-pass.json`'s
      # `risk_register` entry — over a fixed structured schema).
      counts_evidence="$(jq -r '
        [.evidence[]? |
          select(
            (.kind | test("critical|high|block_count"; "i")) or
            (.value | test("critical.{0,12}=?\\s*0.*high.{0,12}=?\\s*0|high.{0,12}=?\\s*0.*critical.{0,12}=?\\s*0"; "i"))
          ) | .value
        ] | join(" | ")' "$receipt_file" 2>/dev/null)"
      if [ -n "$counts_evidence" ] && printf '%s' "$counts_evidence" | grep -qiE 'critical.{0,12}=?\s*0' && printf '%s' "$counts_evidence" | grep -qiE 'high.{0,12}=?\s*0'; then
        ll_log "security-gate" "PASS (b.2) GATE-LL-9 receipt states Critical=0/High=0 explicitly"
      else
        ll_log "security-gate" "SealRefused (b.2) GATE-LL-9 receipt — no evidence entry explicitly states Critical=0 AND High=0 (never inferred from verdict alone)"
        json_reasons+=("no evidence entry explicitly states Critical=0 and High=0")
        refuse=1
      fi

      # (b.3) STRUCTURAL provenance — MULTIPLICITY is checked FIRST, per
      # kind, before any value is even read (P8 remediation r3, Finding 1):
      # each of the three `live_cross_family_sho*` evidence kinds must have
      # EXACTLY ONE entry. The prior shape used `jq '[...] | join(" | ")'`,
      # which silently accepted 0, 1, 2, or more entries under the SAME
      # kind and glued them into one string — so a receipt author could
      # plant BOTH a `cross-family: ...` entry AND a `same-family: ...`
      # entry under `live_cross_family_sho` and let ENTRY ORDERING decide
      # the winner (`cross-family | same-family ...` still classified
      # `cross-family`, since the joined string's own leading clause
      # matched it — confirmed live against this exact repo before this
      # fix). 0 entries is the pre-existing "missing" refusal below; >1 is
      # this NEW, distinct refusal, naming the offending kind and its exact
      # count; only exactly 1 entry per kind proceeds to classification —
      # `ll_json_evidence_single_value` (`scripts/gate-common.sh`) never
      # joins multiple values, so `classify_sho_provenance` only ever sees
      # ONE receipt-author-supplied value per kind, never a synthetic
      # concatenation of several.
      # P8 remediation r5 (Finding A4): `live_cross_family_sho_detail` — the
      # NEW, separate, never-classified free-text kind detail now lives
      # under — is OPTIONAL (0 entries is fine, nothing to echo), but is
      # still subject to the SAME multiplicity law as the other three
      # kinds: >1 entry is its own distinct refusal, never silently
      # `join(" | ")`'d, exactly like the classified kinds above it. This
      # is a structural, count-only check (it never reads a detail VALUE to
      # decide this), so it cannot itself become a new way for detail
      # CONTENT to influence the verdict.
      multiplicity_refused=0
      for sho_kind in live_cross_family_sho live_cross_family_sho_source live_cross_family_sho_sha256 live_cross_family_sho_detail reviewed_tree_sha256; do
        sho_kind_count="$(ll_json_evidence_count "$receipt_file" "$sho_kind")"
        if [ "$sho_kind_count" -gt 1 ]; then
          ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — evidence kind '$sho_kind' has $sho_kind_count entries, expected exactly 1 (multiplicity bypass refused, Finding 1)"
          json_reasons+=("evidence kind '$sho_kind' has $sho_kind_count entries, expected exactly 1")
          refuse=1
          multiplicity_refused=1
        fi
      done

      reviewed_tree_sha256="$(ll_json_evidence_single_value "$receipt_file" "reviewed_tree_sha256")"
      if [ -z "$reviewed_tree_sha256" ]; then
        ll_log "security-gate" "SealRefused (b.2.tree) GATE-LL-9 receipt — no reviewed_tree_sha256 evidence binds this verdict to the reviewed source tree"
        json_reasons+=("no reviewed_tree_sha256 evidence entry")
        json_tree_digest_status="missing"
        refuse=1
      elif ! printf '%s' "$reviewed_tree_sha256" | grep -qE '^[0-9a-f]{64}$'; then
        ll_log "security-gate" "SealRefused (b.2.tree) GATE-LL-9 receipt — reviewed_tree_sha256 is not 64 lowercase hex characters"
        json_reasons+=("reviewed_tree_sha256 is malformed")
        json_tree_digest_status="malformed"
        refuse=1
      elif ! ll_have_cmd python3 || [ ! -f "$ROOT_DIR/scripts/security_tree_digest.py" ]; then
        ll_log "security-gate" "SealRefused (b.2.tree) — security tree digest helper is unavailable"
        json_reasons+=("security tree digest helper unavailable")
        json_tree_digest_status="unavailable"
        refuse=1
      else
        current_tree_sha256="$(python3 "$ROOT_DIR/scripts/security_tree_digest.py" "$ROOT_DIR" 2>/dev/null)"
        if [ -n "$current_tree_sha256" ] && [ "$current_tree_sha256" = "$reviewed_tree_sha256" ]; then
          ll_log "security-gate" "PASS (b.2.tree) receipt is bound to the current security-relevant source tree ($current_tree_sha256)"
          json_tree_digest_status="match"
        else
          ll_log "security-gate" "SealRefused (b.2.tree) — reviewed tree digest does not match the current source tree"
          json_reasons+=("reviewed_tree_sha256 does not match current security tree")
          json_tree_digest_status="mismatch"
          refuse=1
        fi
      fi

      # STRUCTURAL provenance — classification happens FIRST and EXACTLY
      # ONCE (`classify_sho_provenance`, `scripts/gate-common.sh`), before
      # any acceptance path is even attempted. `same-family` and `unknown`
      # are structurally incapable of reaching PASS: the resolve/hash/
      # content-verdict sub-checks below live EXCLUSIVELY inside the
      # `cross-family` arm of the `case` below.
      #
      # P8 remediation r5 (Finding A4): `live_cross_family_sho`'s value must
      # now be EXACTLY one of the four allowed family tokens — see
      # `classify_sho_provenance`'s own doc comment for the full r3→r4→r5
      # history of why an anchored-prefix/anywhere-substring rule on a
      # value that ALSO carried free-form detail kept trading one bypass
      # for another. All free-form detail (a judge name, a URL, a
      # timestamp, the OLD "cross-family: headless pi 0.80.3 / gpt" shape's
      # trailing clause) now lives in the SEPARATE, OPTIONAL
      # `live_cross_family_sho_detail` evidence kind, read below and
      # echoed (logged + carried in `--json` output) for a human reviewer's
      # benefit, but NEVER passed to `classify_sho_provenance` and NEVER
      # able to influence `refuse`/`degraded` on its own — only its
      # MULTIPLICITY (via the shared per-kind count loop above) is a
      # structural fact this script checks about it.
      #
      # Requires the classified kind (`live_cross_family_sho`) plus
      # `live_cross_family_sho_source` / `live_cross_family_sho_sha256`,
      # then independently cross-references them against a REAL on-disk
      # artifact, its content hash, AND — the terminating fix — that
      # artifact's OWN terminal verdict line. Deliberately evidence-only,
      # never `links[]`: `{kind,value}` evidence entries are the ONE
      # machine-checked surface this gate reads (identical shape across
      # every fable gate-ll-{0..7} receipt on disk), while `links[]` stays
      # an informational, human-facing convention — an entry there can
      # never influence classification or acceptance, so moving a pointer
      # into `links[]` can never bypass the multiplicity/containment laws
      # enforced on evidence above.
      if [ "$multiplicity_refused" -eq 1 ]; then
        # A multiplicity violation on ANY of the four kinds already refused
        # above; skip straight past classification rather than ALSO
        # emitting a misleading "no structured entry" reason for a kind
        # that in fact had entries — just too many of them.
        provenance_value=""
      else
      provenance_value="$(ll_json_evidence_single_value "$receipt_file" "live_cross_family_sho")"
      source_pointer="$(ll_json_evidence_single_value "$receipt_file" "live_cross_family_sho_source")"
      claimed_sha256="$(ll_json_evidence_single_value "$receipt_file" "live_cross_family_sho_sha256")"
      # Optional, echoed-only, never classified (see the r5 doc block
      # above) — an absent entry is simply an empty string here, never a
      # refusal on its own.
      provenance_detail="$(ll_json_evidence_single_value "$receipt_file" "live_cross_family_sho_detail")"
      # RAW on the JSON path (jq --arg escapes it); SANITIZED on the log path,
      # which is a line-oriented stream a human reads via seal.sh's transcript.
      # See `ll_sanitize_for_log` in scripts/gate-common.sh.
      json_provenance_detail="$provenance_detail"
      if [ -n "$provenance_detail" ]; then
        ll_log "security-gate" "INFO (b.3.detail) live_cross_family_sho_detail (echoed only, never classified): $(ll_sanitize_for_log "$provenance_detail")"
      fi

      if [ -z "$provenance_value" ]; then
        ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — no structured 'live_cross_family_sho' evidence entry found (a free-text 'cross-family' substring anywhere else does not count)"
        json_reasons+=("no structured live_cross_family_sho evidence entry")
        refuse=1
      else
        # Log-safe rendering of the receipt's raw provenance value. Needed on
        # the `unknown` arm below, where the value is arbitrary attacker-shaped
        # text by definition (it matched no recognized token) and was otherwise
        # echoed raw into a line-oriented stream — the RISK-002 class, one arm
        # away from where RISK-002 itself was found. The `same-family` arm is
        # reachable only when the value equals a bare token, so it is already
        # safe; it is sanitized too, so that safety does not silently depend on
        # `classify_sho_provenance` never loosening. Raw values still flow to
        # `json_reasons`/`degraded_reason`, where `jq --arg` escapes correctly.
        provenance_value_log="$(ll_sanitize_for_log "$provenance_value")"
        sho_family="$(classify_sho_provenance "$provenance_value")"
        case "$sho_family" in
          same-family)
            # (c): a disclosed same-family/single-family/honest-degraded
            # provenance means PASS is impossible, no matter how every
            # other sub-check above scored — never silently folded into the
            # ordinary refuse/pass binary, and (Finding 1a) never
            # re-litigated by a later cross-family substring check: no
            # resolve/hash/content-verdict sub-check runs for this arm at
            # all.
            degraded=1
            degraded_reason="live_cross_family_sho evidence discloses same-family/single-family provenance: $provenance_value"
            ll_log "security-gate" "HONEST-DEGRADED (b.3) GATE-LL-9 receipt discloses same-family provenance — PASS is impossible by design: $provenance_value_log"
            ;;
          unknown)
            ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — live_cross_family_sho value '$provenance_value_log' is not EXACTLY one of cross-family/same-family/single-family/honest-degraded (case/whitespace-insensitive, P8 r5); move any free-form detail text to a separate 'live_cross_family_sho_detail' evidence entry and set this value to the bare token alone"
            json_reasons+=("live_cross_family_sho value is not exactly one recognized family token; move detail text to live_cross_family_sho_detail")
            refuse=1
            ;;
          cross-family)
            ll_log "security-gate" "PASS (b.3.classify) GATE-LL-9 receipt's live_cross_family_sho entry claims cross-family provenance"

            # Resolve the claimed verdict-source pointer by CONTENT +
            # LOCATION, never by basename alone (Finding 1b): only the bare
            # filename portion of $source_pointer is ever honored (any
            # directory component the receipt author supplied is
            # discarded — closes the "any repo file whose basename
            # matches" bypass), the candidate must live literally inside
            # this repo's OWN state/loomlattice/ directory after `pwd -P`
            # realpath canonicalization, and NO path component from
            # $ROOT_DIR down to the candidate — including $SHO_STATE_DIR
            # itself and every ancestor between it and $ROOT_DIR, not just
            # the leaf file — may be a symlink (P8 remediation r3, Finding
            # 2: the prior shape refused only a symlinked LEAF file, so a
            # symlinked `state/loomlattice` directory itself made
            # `resolved_dir`/`expected_dir` realpath to the SAME outside
            # target and containment silently passed — confirmed live
            # against this exact repo before this fix, with `state` swapped
            # for a symlink and immediately restored).
            # `ll_path_has_symlinked_component` (`scripts/gate-common.sh`)
            # walks every component from $ROOT_DIR to the candidate and
            # reports the FIRST one found to be a symlink; the realpath
            # containment check below is kept as a second, independent
            # layer (defense-in-depth), not a replacement for it.
            verdict_artifact=""
            if [ -z "$source_pointer" ]; then
              ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — no 'live_cross_family_sho_source' evidence entry naming a verdict-source pointer"
              json_reasons+=("no live_cross_family_sho_source evidence entry")
              refuse=1
            else
              sho_basename="$(basename -- "$source_pointer")"
              candidate="$SHO_STATE_DIR/$sho_basename"
              case "$sho_basename" in
                sho-p8-*.md)
                  symlinked_component="$(ll_path_has_symlinked_component "$ROOT_DIR" "$candidate")"
                  if [ -n "$symlinked_component" ]; then
                    ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — 'live_cross_family_sho_source' path component '$symlinked_component' is a symlink (containment bypass refused, Finding 2)"
                    json_reasons+=("live_cross_family_sho_source path component '$symlinked_component' is a symlink")
                    refuse=1
                  elif [ -f "$candidate" ]; then
                    resolved_dir="$(cd "$(dirname "$candidate")" 2>/dev/null && pwd -P)"
                    expected_dir="$(cd "$SHO_STATE_DIR" 2>/dev/null && pwd -P)"
                    if [ -n "$resolved_dir" ] && [ -n "$expected_dir" ] && [ "$resolved_dir" = "$expected_dir" ]; then
                      verdict_artifact="$candidate"
                    else
                      ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — 'live_cross_family_sho_source' escapes state/loomlattice/ containment after realpath canonicalization"
                      json_reasons+=("live_cross_family_sho_source escapes state/loomlattice containment")
                      refuse=1
                    fi
                  fi
                  ;;
              esac
              if [ -z "$verdict_artifact" ] && [ "$refuse" -eq 0 ]; then
                ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — 'live_cross_family_sho_source' ($source_pointer) does not resolve to a real, existing state/loomlattice/sho-p8-*.md artifact"
                json_reasons+=("live_cross_family_sho_source does not resolve to a real on-disk artifact")
                refuse=1
              fi
            fi

            if [ -n "$verdict_artifact" ]; then
              if [ -z "$claimed_sha256" ]; then
                ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — no 'live_cross_family_sho_sha256' evidence entry to cross-reference against $(ll_sanitize_for_log "$verdict_artifact")"
                json_reasons+=("no live_cross_family_sho_sha256 evidence entry")
                refuse=1
              else
                # (b.3.pin) P8 remediation r5 (Finding A2) — the TOCTOU
                # moved, not closed, one file over: r4's `ll_snapshot_file_
                # once` correctly pinned $verdict_artifact's bytes into a
                # private $verdict_snapshot file, but then this script read
                # THAT snapshot via two separate, later, pathname-based
                # opens (`sha256sum "$verdict_snapshot"` here, `grep ...
                # "$verdict_snapshot"` further down) — nothing bound those
                # two reads to the same underlying file instance, so a
                # same-UID local actor able to write into this script's own
                # private 0700 $SCRATCH_DIR between them could still make
                # the hash check observe different bytes than the
                # verdict-line check. Fix: read $verdict_artifact's bytes
                # via ONE fd-pinned open (`ll_read_file_once_b64`,
                # scripts/gate-common.sh) into an IN-MEMORY,
                # base64-encoded bash variable — never a second on-disk
                # file at all — and derive BOTH the sha256 and the
                # `VERDICT:` line by decoding THAT SAME variable a second
                # time. Since the variable already holds the complete
                # content, decoding it again cannot observe different
                # bytes than the first decode: there is no pathname left
                # for anything to race against between the two
                # derivations, closing the class rather than relocating it
                # to a new file. Byte fidelity (trailing newline, no
                # trailing newline) is preserved end to end by base64 —
                # verified against a direct `sha256sum <file>` over both
                # shapes, never a `$(cat …)` substitution, which would
                # silently strip a trailing newline and desync the two.
                verdict_b64=""
                if ! verdict_b64="$(ll_read_file_once_b64 "$verdict_artifact")"; then
                  ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — could not read $(ll_sanitize_for_log "$verdict_artifact") for hash/verdict-line verification"
                  json_reasons+=("could not read verdict artifact")
                  refuse=1
                else
                actual_sha256="$(printf '%s' "$verdict_b64" | base64 -d 2>/dev/null | sha256sum | awk '{print $1}')"
                claimed_sha256_norm="$(printf '%s' "$claimed_sha256" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
                if [ -n "$actual_sha256" ] && [ "$actual_sha256" = "$claimed_sha256_norm" ]; then
                  ll_log "security-gate" "PASS (b.3.hash) receipt's claimed sha256 matches the real content of $(ll_sanitize_for_log "$verdict_artifact") (single in-memory read)"
                else
                  ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — claimed sha256 ($(ll_sanitize_for_log "$claimed_sha256_norm")) does not match the recomputed sha256 ($actual_sha256) of $(ll_sanitize_for_log "$verdict_artifact") (single in-memory read)"
                  json_reasons+=("claimed sha256 does not match the recomputed sha256 of the verdict artifact")
                  refuse=1
                fi

                # (b.3.verdict-content) Finding 1b's terminating fix: the
                # RECEIPT's own self-declared verdict/provenance is never
                # trusted alone — the ARTIFACT's own content must
                # independently carry the judge's terminal verdict line,
                # and that line itself must say PASS/SEAL-OK. Pointing at a
                # REAL, unmodified, genuinely cross-family artifact that
                # itself says FAIL (e.g. a prior phase's actual BLOCK
                # verdict) can never be laundered into a gate PASS merely
                # by a receipt's own `--verdict pass` flag. Decoded from
                # the SAME in-memory buffer as the hash check immediately
                # above (P8 remediation r5, Finding A2) — never any open of
                # $verdict_artifact, or of any file at all, a second time.
                verdict_line="$(printf '%s' "$verdict_b64" | base64 -d 2>/dev/null | grep -E '^VERDICT: (PASS|FAIL) / [0-9]+ / (SEAL-OK|BLOCK)[[:space:]]*$' | tail -1)"
                if [ -z "$verdict_line" ]; then
                  ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — $(ll_sanitize_for_log "$verdict_artifact") carries no terminal 'VERDICT: <PASS|FAIL> / <score> / <SEAL-OK|BLOCK>' line to independently check"
                  json_reasons+=("verdict artifact has no terminal VERDICT line")
                  refuse=1
                elif printf '%s' "$verdict_line" | grep -qE '^VERDICT: PASS / [0-9]+ / SEAL-OK[[:space:]]*$'; then
                  ll_log "security-gate" "PASS (b.3.verdict-content) $(ll_sanitize_for_log "$verdict_artifact")'s own terminal verdict line reads: $(ll_sanitize_for_log "$verdict_line")"
                else
                  ll_log "security-gate" "SealRefused (b.3) GATE-LL-9 receipt — $(ll_sanitize_for_log "$verdict_artifact")'s own terminal verdict line is NOT PASS/SEAL-OK: $(ll_sanitize_for_log "$verdict_line")"
                  json_reasons+=("verdict artifact's own terminal verdict line is not PASS/SEAL-OK")
                  refuse=1
                fi
                fi
              fi
            fi
            ;;
        esac
      fi
      fi

      # (b.4) chain-of-custody, fable lineage (S1009370 Path C): the receipt
      # must (i) declare `schema == "fable.receipt.v1"` (the campaign's
      # gate-seal schema, matching every P0-P7 receipt on disk — never the
      # separate `lattice.receipt.v1` runtime system); (ii) survive
      # `scripts/fable_chain.py verify` over this repo's WHOLE receipts
      # tree — its `hash_self` recomputes over the documented canonical
      # bytes and every `hash_prev` in the tree resolves to genesis or a
      # real receipt (tamper-evidence + linkage closure, validated 40/40
      # against the live P0-P7 forest before this gate ever ran); and
      # (iii) carry `hash_prev` EQUAL to the real on-disk GATE-LL-7
      # receipt's own `hash_self` — the LINEAGE PIN. A fable hash is
      # hand-computable by construction (that IS the P0-P7 convention), so
      # unlike the retired lattice-binary check this step makes NO
      # writer-authentication claim; what it mechanically proves is that
      # the receipt is untampered AND provably CONTINUES the P0-P7 chain
      # (a genesis-rooted or off-lineage receipt refuses here). Who
      # authored it remains process-trust, exactly as the header's law-14
      # disclosure already concedes for the artifact itself.
      receipt_schema="$(jq -r '.schema // empty' "$receipt_file" 2>/dev/null)"
      if [ "$receipt_schema" != "fable.receipt.v1" ]; then
        ll_log "security-gate" "SealRefused (b.4) GATE-LL-9 receipt — schema is '$(ll_sanitize_for_log "${receipt_schema:-<missing>}")', not 'fable.receipt.v1' (the campaign gate lineage; Path C ruling)"
        json_reasons+=("receipt schema is not fable.receipt.v1")
        refuse=1
      elif ! ll_have_cmd python3; then
        ll_log "security-gate" "SealRefused (b.4) GATE-LL-9 receipt — 'python3' not on PATH, so fable chain-validity could not be confirmed (never fabricated as verified)"
        json_reasons+=("python3 unavailable; fable chain-validity unconfirmed")
        refuse=1
      elif ! python3 "$ROOT_DIR/scripts/fable_chain.py" verify "$ROOT_DIR/gates/receipts" >/dev/null 2>&1; then
        ll_log "security-gate" "SealRefused (b.4) GATE-LL-9 receipt — fable chain verification failed over gates/receipts (hash_self recompute or hash_prev linkage broken; run scripts/fable_chain.py verify gates/receipts for the named defect)"
        json_reasons+=("receipts tree failed fable_chain.py verify")
        refuse=1
      else
        gate7_receipt="$(find "$ROOT_DIR/gates/receipts/gate-ll-7" -maxdepth 1 -name '*-pass.json' 2>/dev/null | sort | tail -1)"
        gate7_tip="$(jq -r '.hash_self // empty' "$gate7_receipt" 2>/dev/null)"
        receipt_hash_prev="$(jq -r '.hash_prev // empty' "$receipt_file" 2>/dev/null)"
        if [ -z "$gate7_tip" ]; then
          ll_log "security-gate" "SealRefused (b.4) GATE-LL-9 receipt — no GATE-LL-7 pass receipt with a hash_self found to pin the lineage against"
          json_reasons+=("no GATE-LL-7 predecessor hash_self found for the lineage pin")
          refuse=1
        elif [ "$receipt_hash_prev" != "$gate7_tip" ]; then
          ll_log "security-gate" "SealRefused (b.4) GATE-LL-9 receipt — hash_prev '$(ll_sanitize_for_log "$receipt_hash_prev")' does not equal GATE-LL-7's hash_self '${gate7_tip}' (lineage pin: the P8 security seal must CONTINUE the P0-P7 chain, never root a new one)"
          json_reasons+=("receipt hash_prev does not equal GATE-LL-7's hash_self (lineage pin)")
          refuse=1
        else
          ll_log "security-gate" "PASS (b.4) GATE-LL-9 receipt — fable.receipt.v1, tree-wide fable verify clean, hash_prev pinned to GATE-LL-7 ($gate7_tip)"
        fi
      fi
    fi
  fi
fi

if [ "$json" -eq 1 ]; then
  reasons_json="$(printf '%s\n' "${json_reasons[@]:-}" | jq -R -s -c 'split("\n") | map(select(length > 0))' 2>/dev/null)"
  if [ -z "$reasons_json" ]; then
    reasons_json="[]"
  fi
  if [ -n "$degraded_reason" ]; then
    degraded_reason_json="$(printf '%s' "$degraded_reason" | jq -R -s -c '.' 2>/dev/null)"
  else
    degraded_reason_json="null"
  fi
  # P8 remediation r5 (Finding A4): echo the optional, never-classified
  # live_cross_family_sho_detail (empty string, never null, when absent —
  # matches this field's own "echoed only" contract: an absent detail is
  # not an error, so it is not distinguished from an empty one here).
  provenance_detail_json="$(printf '%s' "$json_provenance_detail" | jq -R -s -c '.' 2>/dev/null)"
  if [ -z "$provenance_detail_json" ]; then
    provenance_detail_json='""'
  fi
  printf '{"seat_status":"%s","seat_path":"%s","receipt_status":"%s","receipt_path":"%s","tree_digest_status":"%s","refused":%s,"degraded":%s,"degraded_reason":%s,"reasons":%s,"provenance_detail":%s}\n' \
    "$json_seat_status" "$json_seat_path" "$json_receipt_status" "$json_receipt_path" \
    "$json_tree_digest_status" \
    "$([ "$refuse" -eq 1 ] && echo true || echo false)" \
    "$([ "$degraded" -eq 1 ] && echo true || echo false)" \
    "$degraded_reason_json" "$reasons_json" "$provenance_detail_json"
fi

# Priority: an actual mechanical failure (refuse) is strictly worse than a
# structurally-sound-but-same-family disclosure (degraded) — a broken chain
# or a missing/mismatched hash means something is actually wrong, not just
# insufficiently independent, so it is reported as SealRefused even if a
# same-family disclosure was ALSO present.
if [ "$refuse" -ne 0 ]; then
  echo "== security-gate: SealRefused (GATE-LL-9 not yet satisfied — see above) =="
  exit 1
fi
if [ "$degraded" -ne 0 ]; then
  echo "== security-gate: HONEST-DEGRADED (GATE-LL-9 provenance discloses same-family authorship — PASS is impossible by design: $degraded_reason) =="
  exit 75
fi
echo "== security-gate: PASS (GATE-LL-9 verdict receipt present, chain-valid, pass, crit=0/high=0, cross-family seat confirmed + hash-cross-referenced) =="
exit 0
