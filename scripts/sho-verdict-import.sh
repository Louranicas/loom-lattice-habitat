#!/usr/bin/env bash
# scripts/sho-verdict-import.sh — the honest convention this remediation
# introduces for P8 remediation r4 (Finding 3): a fresh clone must be able
# to verify a GATE-LL-9 seal, which means the SHO verdict artifact
# `scripts/security-gate.sh`'s (b.3) containment check resolves against
# must live INSIDE this repo's own `state/loomlattice/` directory, never
# only in the campaign's WORKSPACE-level working record
# (`<workspace-root>/state/loomlattice/sho-p8-*.md`, one level up from this
# standalone repo's own checkout). `security-gate.sh`'s own containment
# logic was already correct in principle (repo-relative, symlink-refusing,
# fresh-clone-verifiable) — the gap this closes is procedural: nothing
# copied the campaign's authored verdict INTO this repo before someone
# tried to mint a GATE-LL-9 receipt pointing at it, so the mint would find
# nothing (confirmed: this repo's own `state/loomlattice/` was empty at the
# time Finding 3 was raised, while the real `sho-p8-*.md` verdicts only
# ever existed one level up, at the workspace root).
#
# SAFETY-CLASS: build — writes exactly one new file, under this repo's own
# `state/loomlattice/`, and NOTHING else: never touches `gates/receipts/`,
# never invokes `fable_chain.py mint`, never mints or fabricates a
# verdict. This script's entire job is making the ARTIFACT available where
# the gate can honestly find it; judging its content is categorically a
# cross-family SHO's job, never this script's (mirrors
# `scripts/security-gate.sh`'s own "never grades security itself" law).
#
# What this script mechanically guarantees:
#   - the SOURCE must be a real, existing, plain regular file — never a
#     symlink (fail-closed, refused rather than followed, matching every
#     other symlink-facing check in this corpus) and never a directory.
#   - the source is read via ONE file-descriptor-pinned snapshot
#     (`ll_snapshot_file_once`, `scripts/gate-common.sh` — the same P8 r4
#     Finding-2 helper `security-gate.sh` uses), so the sha256 this script
#     prints and the bytes actually written to the destination are
#     provably the same content, never two independent re-reads of a
#     path that could have changed between them.
#   - the destination is this repo's own `state/loomlattice/<basename>`
#     (never anywhere else — no caller-supplied destination override);
#     written via a same-directory `mktemp` + atomic `mv` (never an
#     in-place overwrite, and never through a destination path that is
#     itself currently a symlink — refused, not followed).
#   - idempotent: re-running against a destination that already holds
#     BYTE-IDENTICAL content (same sha256) is a no-op PASS, not a refusal —
#     re-importing the same artifact twice must not itself become an
#     error. A destination that already exists with DIFFERENT content is
#     refused unless `--force` is given, so this script can never silently
#     clobber a previously-imported artifact a receipt may already
#     reference by its old hash.
#
# What this script deliberately does NOT do: decide whether the imported
# artifact is a genuine cross-family transcript, decide the basename
# matches the CURRENT phase's expected pattern beyond a basic sanity check
# (that judgment call belongs to whoever next runs
# `scripts/security-gate.sh` and reads its own hardcoded
# `sho-p8-*.md` case, per-phase, by design), or touch `gates/receipts/` in
# any way.
#
# Usage: scripts/sho-verdict-import.sh [--force] <source-path>
#   --force   Overwrite an existing, DIFFERENT-content destination file.
#             Never needed for a byte-identical re-import (that already
#             succeeds as a no-op).
#   --help    Print this message and exit 0.
#
# On success, prints:
#   imported: <repo-relative destination path>
#   sha256: <sha256 of the imported content>
#   evidence: --evidence live_cross_family_sho_source=<basename> --evidence live_cross_family_sho_sha256=<sha256>
#   evidence (supply yourself — this script never classifies): --evidence
#     live_cross_family_sho=<cross-family|same-family|single-family|honest-degraded>
#     [--evidence live_cross_family_sho_detail=<free-form detail>]
# ready to paste straight into a real `fable_chain.py mint` invocation
# (the ONE fable gate-lineage writer, S1009370 Path C). P8
# remediation r5 (Finding A4): `live_cross_family_sho`'s value must be
# EXACTLY one bare family token — nothing else. Any free-form detail (a
# judge name, a URL, a timestamp — the OLD "cross-family: headless pi
# 0.80.3 / gpt" shape's trailing clause) goes in the separate
# `live_cross_family_sho_detail` evidence kind instead, never appended to
# the token value (see `scripts/gate-common.sh`'s own
# `classify_sho_provenance` doc for why).
#
# Exit codes:
#   0   imported (or already present, byte-identical — idempotent no-op).
#   1   refused — a real problem (missing/symlinked/non-regular source,
#       destination collision without --force, snapshot failure).
#   2   usage error.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 1
# shellcheck source=./gate-common.sh
source "$ROOT_DIR/scripts/gate-common.sh"

SHO_STATE_DIR="$ROOT_DIR/state/loomlattice"

# print_evidence_hint <basename> <sha256>
# The single, shared printer for this script's "ready-to-paste --evidence
# flags" output (used by both the idempotent no-op success path and the
# fresh-import success path, so the two can never drift). P8 remediation
# r5 (Finding A4): this script only ever imports the ARTIFACT and prints
# the two flags it can compute on its own (`_source`/`_sha256`) — it never
# classifies provenance, so it cannot print a `live_cross_family_sho` value
# for the operator. What it CAN do, and now does, is remind the operator of
# the current, load-bearing evidence-value contract (exactly one bare
# family token, free-form detail in the separate `_detail` kind) so the
# receipt they go on to mint with `fable_chain.py mint` is shaped
# correctly the first time, rather than reproducing the OLD, now-refused
# "token: detail" inline shape.
print_evidence_hint() {
  local basename="$1" sha="$2"
  printf 'imported: state/loomlattice/%s\n' "$basename"
  printf 'sha256: %s\n' "$sha"
  printf 'evidence: --evidence live_cross_family_sho_source=%s --evidence live_cross_family_sho_sha256=%s\n' "$basename" "$sha"
  printf 'evidence (supply yourself — this script never classifies): --evidence live_cross_family_sho=<cross-family|same-family|single-family|honest-degraded> [--evidence live_cross_family_sho_detail=<free-form detail — never classified>]\n'
}

usage() {
  cat <<'EOF'
scripts/sho-verdict-import.sh [--force] <source-path>

  --force   Overwrite an existing, DIFFERENT-content destination file.
  --help    Print this message and exit 0.
EOF
}

force=0
source_path=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --force)
      force=1
      shift
      ;;
    --help)
      usage
      exit 0
      ;;
    -*)
      ll_log "sho-verdict-import" "FAIL — unrecognized argument '$1' (see --help)"
      usage
      exit 2
      ;;
    *)
      if [ -n "$source_path" ]; then
        ll_log "sho-verdict-import" "FAIL — unexpected extra argument '$1' (see --help)"
        usage
        exit 2
      fi
      source_path="$1"
      shift
      ;;
  esac
done

if [ -z "$source_path" ]; then
  ll_log "sho-verdict-import" "FAIL — missing <source-path> (see --help)"
  usage
  exit 2
fi

if [ -L "$source_path" ]; then
  ll_log "sho-verdict-import" "SealRefused — source '$source_path' is a symlink (refused, never followed)"
  exit 1
fi
if [ ! -e "$source_path" ]; then
  ll_log "sho-verdict-import" "SealRefused — source '$source_path' does not exist"
  exit 1
fi
if [ ! -f "$source_path" ]; then
  ll_log "sho-verdict-import" "SealRefused — source '$source_path' is not a plain regular file"
  exit 1
fi

sho_basename="$(basename -- "$source_path")"
case "$sho_basename" in
  sho-*.md) : ;;
  *)
    ll_log "sho-verdict-import" "SealRefused — basename '$sho_basename' does not match the 'sho-*.md' verdict-artifact naming convention"
    exit 1
    ;;
esac

# P8 remediation r5 (Finding A3): the SOURCE basename cannot escape
# (constrained above to the literal `sho-*.md` pattern, no directory
# component honored), but nothing previously verified that
# `state/loomlattice` ITSELF, or any of its own ancestors between it and
# `$ROOT_DIR`, is a real directory rather than a symlink — so `mktemp`+`mv`
# below would still write THROUGH a symlinked `state/loomlattice`,
# landing outside this repo's own boundary entirely (confirmed live: a
# byte-identical copy of this script, pointed at a sandbox whose `state`
# was a symlink to an outside directory, imported straight through it and
# reported success). `ll_path_has_symlinked_component`
# (`scripts/gate-common.sh`) was built in r3 for exactly this shape
# (`scripts/security-gate.sh`'s own source-pointer containment check) and
# is reused here, unmodified, checked BEFORE any mkdir/mktemp/mv runs —
# the ironic gap this closes: the helper already existed for exactly this
# purpose and was simply never called from this script.
symlinked_component="$(ll_path_has_symlinked_component "$ROOT_DIR" "$SHO_STATE_DIR")"
if [ -n "$symlinked_component" ]; then
  ll_log "sho-verdict-import" "SealRefused — destination ancestry path component '$symlinked_component' is a symlink (containment bypass refused, Finding A3); the real state/loomlattice/ was never touched"
  exit 1
fi
if [ -e "$SHO_STATE_DIR" ] && [ ! -d "$SHO_STATE_DIR" ]; then
  ll_log "sho-verdict-import" "SealRefused — '$SHO_STATE_DIR' exists but is not a directory"
  exit 1
fi

# Only reached once every ancestor from $ROOT_DIR down to $SHO_STATE_DIR is
# confirmed to be a real (non-symlink) directory or safely absent — mkdir -p
# is what creates it, never before that confirmation.
mkdir -p "$SHO_STATE_DIR"
dest="$SHO_STATE_DIR/$sho_basename"

if [ -L "$dest" ]; then
  ll_log "sho-verdict-import" "SealRefused — destination '$dest' already exists AS A SYMLINK (refused, never overwritten-through)"
  exit 1
fi

SCRATCH_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ll-sho-verdict-import.XXXXXXXX")"
if [ -z "$SCRATCH_DIR" ] || [ ! -d "$SCRATCH_DIR" ]; then
  ll_log "sho-verdict-import" "SealRefused — mktemp failed to create a private scratch dir"
  exit 1
fi
cleanup_scratch() {
  rm -rf "$SCRATCH_DIR"
}
trap cleanup_scratch EXIT

snapshot="$SCRATCH_DIR/$sho_basename"
if ! ll_snapshot_file_once "$source_path" "$snapshot"; then
  ll_log "sho-verdict-import" "SealRefused — could not snapshot '$source_path' (unreadable?)"
  exit 1
fi
sha256="$(sha256sum "$snapshot" 2>/dev/null | awk '{print $1}')"
if [ -z "$sha256" ]; then
  ll_log "sho-verdict-import" "SealRefused — sha256sum failed over the snapshot"
  exit 1
fi

if [ -f "$dest" ]; then
  existing_sha256="$(sha256sum "$dest" 2>/dev/null | awk '{print $1}')"
  if [ "$existing_sha256" = "$sha256" ]; then
    ll_log "sho-verdict-import" "PASS — '$dest' already holds byte-identical content (sha256=$sha256); no-op"
    print_evidence_hint "$sho_basename" "$sha256"
    exit 0
  fi
  if [ "$force" -ne 1 ]; then
    ll_log "sho-verdict-import" "SealRefused — '$dest' already exists with DIFFERENT content (existing sha256=$existing_sha256, new sha256=$sha256); pass --force to overwrite"
    exit 1
  fi
  ll_log "sho-verdict-import" "PASS --force — overwriting '$dest' (existing sha256=$existing_sha256 -> new sha256=$sha256)"
fi

# Atomic same-directory write: mktemp inside $SHO_STATE_DIR itself (so the
# final `mv` is a same-filesystem rename, never a cross-device copy that
# could leave a partial file on failure), then `mv` into place.
tmp_dest="$(mktemp "$SHO_STATE_DIR/.${sho_basename}.import.XXXXXXXX" 2>/dev/null)"
if [ -z "$tmp_dest" ]; then
  ll_log "sho-verdict-import" "SealRefused — mktemp failed inside '$SHO_STATE_DIR'"
  exit 1
fi
if ! cp -- "$snapshot" "$tmp_dest" 2>/dev/null; then
  ll_log "sho-verdict-import" "SealRefused — could not stage the snapshot into '$tmp_dest'"
  rm -f "$tmp_dest"
  exit 1
fi
if ! mv -f -- "$tmp_dest" "$dest" 2>/dev/null; then
  ll_log "sho-verdict-import" "SealRefused — atomic rename '$tmp_dest' -> '$dest' failed"
  rm -f "$tmp_dest"
  exit 1
fi

ll_log "sho-verdict-import" "PASS — imported '$source_path' -> '$dest' (sha256=$sha256)"
print_evidence_hint "$sho_basename" "$sha256"
exit 0
