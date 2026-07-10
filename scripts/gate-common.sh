#!/usr/bin/env bash
# scripts/gate-common.sh — shared helpers for the LoomLattice Habitat root justfile.
# LL-GENESIS-20260705 · T0.2 (F3 justfile fiber, sole owner of `justfile` + `scripts/gate-*.sh`).
#
# SAFETY-CLASS: library — this file is `source`d only; no `just` recipe calls it directly and it
# never itself invokes `exit`. It only defines environment defaults and small helper functions.
#
# LL-GENESIS BUILD LAW: NEVER `set -e` here or in any caller. `rg`/`fd`/`curl` returning exit 1 on
# "no match" is a VALID outcome, not an error — every helper below documents its own exit-code
# contract so callers can branch explicitly instead of trusting a bare `$?`.

# ── Toolchain (DESIGN_P0.md section 1 proof) ────────────────────────────────────────────────────
# The pinned 1.95.0 named rustup toolchain is not installed as a distinct toolchain at genesis
# (network fetches are forbidden); host `stable` is byte-identical rustc/cargo 1.95.0. Respect an
# already-exported override (e.g. once `rustup toolchain install 1.95.0` has been run for real).
: "${RUSTUP_TOOLCHAIN:=stable}"
export RUSTUP_TOOLCHAIN
: "${CARGO_TARGET_DIR:=./target}"
export CARGO_TARGET_DIR

# ll_log <tag> <message>
# One greppable status line on stdout. Never writes to stderr so callers can capture cleanly.
ll_log() {
  printf '[%s] %s\n' "$1" "$2"
}

# ll_sanitize_for_log <string>
# Renders <string> safe to interpolate into a single `ll_log` line. Drops every
# non-printable byte (newline, CR, NUL, and the ESC that begins an ANSI escape
# sequence) and truncates to 200 characters.
#
# Why: `ll_log` writes one `\n`-terminated line per call, and `scripts/seal.sh`
# captures the security-gate's log and re-prints it indented into the seal
# transcript a human reads. Any attacker-influenced text echoed into that
# stream — notably the receipt's `live_cross_family_sho_detail` value, which is
# free-form by design — could otherwise embed a newline and forge a convincing
# `[security-gate] PASS (b.3.hash) ...` line, or emit ANSI escapes to overwrite
# what was already printed.
#
# Severity note (P8, main loop): this is DEFENCE-IN-DEPTH, not a blocker. No
# machine decision reads this log — `seal.sh` gates on security-gate.sh's EXIT
# CODE and only `sed`-indents the text for a human — and writing the `detail`
# field already presupposes the ability to write the receipt being verified.
# Sanitize at the SINK only: the raw value must stay raw on the JSON path,
# where `jq --arg` escapes it correctly. Sanitizing at the source would corrupt
# the receipt's own recorded content.
ll_sanitize_for_log() {
  printf '%s' "$1" | LC_ALL=C tr -cd '[:print:]' | cut -c1-200
}

# ll_have_cmd <name>
# Returns 0 if <name> resolves on PATH, 1 otherwise. Use this before invoking any optional tool
# (zellij, fd, ...) so their absence is an explicit branch, never a crash.
ll_have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

# ll_cargo_metadata
# Prints `cargo metadata --no-deps` JSON on stdout. Prints nothing and returns 1 on any cargo
# failure (e.g. a broken workspace Cargo.toml mid-edit by a concurrent fiber) — callers MUST check
# for an empty string, never assume the JSON parsed.
ll_cargo_metadata() {
  cargo metadata --format-version 1 --no-deps 2>/dev/null
}

# ll_have_bin_target <package> <bin-name>
# Returns 0 if `cargo metadata` currently reports a `bin` target named <bin-name> inside package
# <package>, 1 otherwise (package/bin absent, or metadata itself failed). This is the mechanism
# every "front door" recipe (bay-validate, runbook-index, graph-export, ...) uses to decide whether
# to delegate to `ll-cli` or fall back to an honest PENDING report — the recipes stay correct
# regardless of which build-order the parallel fibers land their crates in.
ll_have_bin_target() {
  local pkg="$1" bin="$2" meta
  meta="$(ll_cargo_metadata)"
  if [ -z "$meta" ]; then
    return 1
  fi
  printf '%s' "$meta" | jq -e --arg pkg "$pkg" --arg bin "$bin" \
    'any(.packages[]; .name == $pkg and (.targets[] | .name == $bin and (.kind | index("bin")) != null))' \
    >/dev/null 2>&1
}

# ll_pkg_present <package>
# Returns 0 if <package> is a member of the current cargo-metadata package set, 1 otherwise.
ll_pkg_present() {
  local pkg="$1" meta
  meta="$(ll_cargo_metadata)"
  if [ -z "$meta" ]; then
    return 1
  fi
  printf '%s' "$meta" | jq -e --arg pkg "$pkg" 'any(.packages[]; .name == $pkg)' >/dev/null 2>&1
}

# ll_repo_root
# Prints the absolute path of the repo root (parent of this file's directory), so scripts remain
# correct even if a human runs them directly instead of through `just` (which already cwd's here).
ll_repo_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

# The genesis `lattice` bin (crates/ll-cli/src/bin/lattice.rs) is a literal placeholder that
# prints this exact line and exits 0 for EVERY invocation, regardless of subcommand — its own
# doc-comment says so ("placeholder, replaced before this fiber seals"). A bare
# `ll_have_bin_target ll-cli lattice` check is therefore NOT enough to decide whether a subcommand
# is real: the bin target exists from genesis, long before any subcommand is wired. Every front
# door below additionally checks the ACTUAL output for this marker before trusting a "PASS".
LL_SCAFFOLD_MARKER="lattice: scaffold"

# Once real `clap` parsing lands (T2.3/T0.5), the bin correctly answers SOME subcommands (e.g.
# `bay`) long before others (e.g. `fabric`/`runbook`/`graph`, which are P5/P7 scope). clap's own
# "this subcommand is not wired yet" signal is a top-level parse error, not a business-logic
# failure — treating it as a hard FAIL would regress the honest PENDING reporting this front door
# exists for. Recognize clap's literal wording so an unimplemented subcommand still falls through
# to the interim/PENDING path instead of surfacing a raw parser error as this recipe's outcome.
LL_CLAP_UNRECOGNIZED_MARKER="error: unrecognized subcommand"

# classify_sho_provenance <value>
# Shared by `scripts/security-gate.sh` (GATE-LL-9's `live_cross_family_sho`
# provenance check, Finding 1a remediation) and its own selftest, so the
# selftest can unit-test the classifier directly without running the whole
# imperative script body. Prints exactly one of: cross-family | same-family
# | unknown.
#
# P8 remediation r3 (Finding 1, multiplicity bypass) hardening: the caller
# is REQUIRED to have already confirmed exactly one `live_cross_family_sho`
# evidence entry exists (`ll_json_evidence_count` below) before this
# function ever sees a value — a receipt with 0 or >1 entries under that
# kind is refused by the caller BEFORE classification is attempted at all
# (still true, unchanged by r5 below).
#
# P8 remediation r5 (Finding A4) — DISSOLVING the r3/r4 tension rather than
# continuing to patch it: r3 and r4 each closed one real bug by re-slicing
# the SAME single value between a machine-checked classification and
# free-form human detail, and each fix reopened the other's failure mode:
#   r3 rejected same-family tokens ANYWHERE in the value (not anchored),
#   closing the "cross-family ... same-family ..." join-artifact bypass —
#   but then FALSE-REFUSED a genuinely cross-family value whose own detail
#   text/URL/path merely happened to contain the substring "same-family"
#   (e.g. a URL ending in "/same-family-diff"), because the unanchored
#   same-family scan ran first and matched before the cross-family check
#   ever got a chance.
#   r4 anchored every token to the value's own LEADING clause instead,
#   closing that false-refuse (a coincidental later substring can no
#   longer win) — but reopened MULTIPLICITY inside a single value: only the
#   leading token was ever checked, so anything typed after it, including a
#   second, contradicting family token, was silently ignored. Confirmed
#   live against this exact repo before this fix:
#     classify_sho_provenance 'cross-family same-family'                 => cross-family   (WRONG)
#     classify_sho_provenance 'cross-family: same-family internal QA'    => cross-family   (WRONG)
# The root cause both rounds kept re-encountering: this ONE value was being
# asked to carry BOTH a classification AND free-form detail at the same
# time — every anchoring/ordering/substring rule is a way of resolving that
# ambiguity, and each resolution opens a different crack. r5 removes the
# ambiguity instead of resolving it again: the `live_cross_family_sho`
# value MUST NOW BE EXACTLY ONE of the four family tokens — `cross-family`,
# `same-family`, `single-family`, `honest-degraded` — compared by EXACT
# equality after trim (leading AND trailing whitespace) + lowercase; no
# prefixes, no anchors, no substrings, no `|` special-casing (the r3/r4
# `|`-anywhere red-flag check is removed below — exact equality against a
# single-token allowlist already makes any `|`-bearing value classify
# `unknown` on its own, with no separate case needed). ANYTHING else —
# extra words, punctuation, more than one token, an empty string — is
# `unknown`, which (like `same-family`) can never reach PASS. Free-form
# detail (a judge name, a URL, a timestamp, the OLD "cross-family: headless
# pi 0.80.3 / gpt" shape's trailing clause, ...) now belongs in the
# SEPARATE `live_cross_family_sho_detail` evidence kind
# (`scripts/security-gate.sh`'s own (b.3) handling), which is
# recorded/echoed but never classified and can never influence this
# function's return value — there is no longer any "later in the value"
# for a second token to hide in (removing r4's multiplicity re-opening) and
# no detail text left inside THIS value for a coincidental substring to
# collide with (removing r3's false-refuse), at the same time, because
# there is nothing left in this value's grammar but the one token.
classify_sho_provenance() {
  local raw="$1" value_lc
  value_lc="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
  # Trim BOTH ends: the whole (lowercased) value must equal a bare token,
  # so trailing whitespace matters now, not just leading (r3/r4 only ever
  # trimmed leading whitespace, since only the leading clause was ever
  # anchored).
  value_lc="$(printf '%s' "$value_lc" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  case "$value_lc" in
    cross-family)
      printf 'cross-family\n'
      ;;
    same-family | single-family | honest-degraded)
      printf 'same-family\n'
      ;;
    *)
      printf 'unknown\n'
      ;;
  esac
}

# ll_json_evidence_count <receipt-file> <kind>
# Prints the number of `.evidence[]` entries in <receipt-file> whose `.kind`
# equals <kind> (0 on any jq/parse failure — never guesses). P8 remediation
# r3 (Finding 1): the multiplicity check every caller MUST run, per evidence
# kind, BEFORE reading a value at all — 0 is the pre-existing "missing"
# refusal each caller already had; >1 is Finding 1's own bypass shape (two
# entries under the SAME kind, previously silently `join(" | ")`'d into one
# string) and must now be its own distinct refusal, naming the count.
ll_json_evidence_count() {
  local file="$1" kind="$2" count
  count="$(jq -r --arg k "$kind" '[.evidence[]? | select(.kind == $k)] | length' "$file" 2>/dev/null)"
  if [ -z "$count" ]; then
    count=0
  fi
  printf '%s\n' "$count"
}

# ll_json_evidence_single_value <receipt-file> <kind>
# Prints the lone `.value` for the SOLE `.evidence[]` entry in <receipt-file>
# whose `.kind` equals <kind> (empty string if none exist). The caller MUST
# have already confirmed via `ll_json_evidence_count` that exactly one such
# entry exists — this helper does not re-check multiplicity itself
# (single-responsibility: counting is the caller's job, since the caller
# decides how to word a multiplicity refusal); if multiplicity is not
# checked first, this always resolves to the FIRST entry, silently
# discarding the others, which is exactly the shape Finding 1 exists to
# forbid — never call this without a preceding count check.
ll_json_evidence_single_value() {
  local file="$1" kind="$2"
  jq -r --arg k "$kind" '[.evidence[]? | select(.kind == $k) | .value][0] // empty' "$file" 2>/dev/null
}

# ll_find_symlinks_under <root-dir>
# Scans the ENTIRE tree at <root-dir> for a symlink anywhere in it (never
# follows a discovered symlink to look for MORE symlinks past it — each hit
# is reported once). `target/` and `.git/` are pruned FROM THE SCAN
# defensively (never actually present in a `scripts/seal.sh` hermetic copy —
# its own rsync already excludes both — but pruning them here too keeps
# this helper safe to point directly at a live, un-copied `$ROOT_DIR`, e.g.
# for a one-off audit, without walking a potentially-huge `target/`). For
# each hit, prints one "<absolute-path> -> <link-target>" line. Prints
# nothing when the scan is clean.
#
# P8 remediation r4 (Finding 1): replaces the prior `ll_load_bearing_paths`
# + `ll_find_load_bearing_symlinks` pair, which scoped the scan to six
# repo-root names (`gates`, `scripts`, `state`, `crates`, `justfile`,
# `Cargo.toml`) reasoned about as "nothing outside these six is read by
# security-gate.sh/seal.sh's own gate/receipt/verdict logic" — TRUE of those
# two SCRIPTS' own direct file reads, FALSE of the `cargo build`/`test`/
# `run` SUBPROCESS `seal.sh` invokes inside the very same copy those six
# names were meant to protect: cargo itself reads `.cargo/config.toml`
# (this repo's own sets `RUST_TEST_THREADS=1` and demonstrably steers gate
# behavior — see that file's own header), `Cargo.lock`, `rust-toolchain.toml`
# (the `[toolchain]` pin cargo/rustup respect), and `deny.toml` (read by the
# `cargo deny` invocation `just gate`'s R2 rung runs) — NONE of which were
# in the six-name list, so a symlinked `.cargo/`/`Cargo.lock`/
# `rust-toolchain.toml`/`deny.toml` could steer the "hermetic" copy's own
# build/test/lint behavior entirely unscanned.
#
# Rather than growing the six-name list into a seven-, eight-, N-name list
# that silently rots the next time a new cargo/toolchain/lint input is
# added (the exact failure mode this replaces), this scans the WHOLE copied
# tree. Enumerated this repo's OWN real top-level tree before this fix
# (`find "$ROOT_DIR" -maxdepth 1` for a same-UID top-level symlink, plus a
# fresh `rsync -a --exclude=/target --exclude=/.git` copy scanned with
# `find <copy> -type l`) and found it carries NO symlink anywhere, so this
# widened scope costs nothing today and closes the gap for every future
# cargo/toolchain/lint input without needing its own dedicated allowlist
# entry.
ll_find_symlinks_under() {
  local root="$1" link
  while IFS= read -r -d '' link; do
    printf '%s -> %s\n' "$link" "$(readlink "$link")"
  done < <(find "$root" \( -path "$root/target" -o -path "$root/.git" \) -prune -o -type l -print0 2>/dev/null)
}

# ll_path_has_symlinked_component <root-dir> <target-path>
# Walks every path component from <root-dir> down to <target-path>
# (inclusive of <target-path> itself), textually — <target-path> MUST be
# `<root-dir>/...` for this to check anything; a <target-path> outside
# <root-dir> prints nothing and returns 1 (the caller's own containment
# check is responsible for refusing that shape separately). Prints the
# FIRST component found to be a symlink and returns 0 as soon as one is
# found (never follows it to keep checking further components — the first
# hit is reported and checking stops there); prints nothing and returns 1
# if no component is a symlink. P8 remediation r3 (Finding 2): the prior
# containment check in `scripts/security-gate.sh` refused only a symlinked
# LEAF file — if an ANCESTOR directory (e.g. `state/loomlattice` itself) was
# a symlink, both the candidate's resolved directory and the expected
# directory realpath'd to the SAME outside target, so containment silently
# passed. This helper closes that by checking every component, not just the
# leaf.
ll_path_has_symlinked_component() {
  local root="$1" target="$2" rel partial component
  case "$target" in
    "$root"/*) rel="${target#"$root"/}" ;;
    *) return 1 ;;
  esac
  partial="$root"
  local IFS='/'
  # shellcheck disable=SC2086 # word-splitting on IFS='/' is intentional: rel is a path
  for component in $rel; do
    partial="$partial/$component"
    if [ -L "$partial" ]; then
      printf '%s\n' "$partial"
      return 0
    fi
  done
  return 1
}

# ll_snapshot_file_once <source-path> <dest-path>
# Opens <source-path> via ONE file-descriptor redirection (`3<"$src"`,
# scoped to a single `{ ...; }` command group) and drains every byte it can
# read, right now, into <dest-path> — byte-for-byte, including any trailing
# newline (never through a `$(...)` command substitution, which would
# silently strip trailing newlines and desync the snapshot's own sha256 from
# whatever `sha256sum <source-path>` would have produced over the same
# content). <dest-path> is therefore a pin of exactly what <source-path>
# contained at the moment this ONE open happened. Returns 0 and leaves
# <dest-path> written on success; returns 1 and removes any partial
# <dest-path> on failure (source unreadable, dest directory absent, etc).
#
# P8 remediation r4 (Finding 2): the caller MUST derive every downstream
# check (a content hash, a line-parse, both) from <dest-path> ONLY, never
# by re-opening <source-path> a second time by pathname. The vulnerability
# this closes: `scripts/security-gate.sh`'s prior shape called
# `sha256sum "$verdict_artifact"` and, later, `grep ... "$verdict_artifact"`
# as TWO SEPARATE, pathname-based opens of the same file — nothing bound
# those two reads to the same underlying file instance, so a local actor
# racing a write against that path between the two commands could make the
# hash check observe one version of the file's bytes while the verdict-line
# check observed a DIFFERENT version, entirely independently of each other.
# Snapshotting once, up front, and requiring every subsequent check to read
# the snapshot instead removes that race by construction: both checks now
# necessarily agree with EACH OTHER (they read the identical bytes), even
# though <source-path> itself may still change on disk after this call
# returns — a later change to <source-path> can no longer desync the two
# checks from each other, because neither of them looks at <source-path>
# again.
ll_snapshot_file_once() {
  local src="$1" dst="$2"
  # Redirection order matters: 2>/dev/null is listed BEFORE 3<"$src" so
  # stderr is already silenced by the time the fd-3 open is attempted —
  # bash applies a compound command's own redirections left-to-right and
  # reports an open failure via whatever stderr is current AT THAT POINT;
  # listing them the other way around would let a missing/unreadable
  # <source-path> print a raw "No such file or directory" diagnostic past
  # this function's own clean, caller-controlled error handling below.
  if {
    cat <&3 >"$dst" 2>/dev/null
  } 2>/dev/null 3<"$src"; then
    if [ -f "$dst" ]; then
      return 0
    fi
  fi
  rm -f "$dst" 2>/dev/null
  return 1
}

# ll_read_file_once_b64 <path>
# Opens <path> via ONE file-descriptor redirection (`3<"$path"`, the same
# single-open discipline as `ll_snapshot_file_once` above) and prints its
# ENTIRE content, base64-encoded, on stdout — never a second file written to
# disk at all. Returns 0 (even when the encoded output is the empty string,
# for a genuinely empty, readable <path>) on success; returns 1 and prints
# nothing on any open/read failure (missing file, directory, permission
# denied, `base64` unavailable).
#
# P8 remediation r5 (Finding A2): `ll_snapshot_file_once` closed the race
# against the ORIGINAL artifact by pinning its bytes into a private
# snapshot FILE — but a caller that then derives two separate checks (a
# content hash, a line-parse) by reading that snapshot FILE twice, BY
# PATHNAME, has only moved the two-open race one file over, not closed it:
# a same-UID local actor able to write into the caller's own private
# `mktemp -d` scratch directory between those two later reads can still
# desync them from each other (confirmed live: `scripts/security-gate.sh`'s
# prior (r4) shape called `sha256sum "$verdict_snapshot"` and, later,
# `grep ... "$verdict_snapshot"` — two independent, pathname-based opens of
# the SAME snapshot file). This helper removes the class of bug entirely
# rather than relocating it: the caller keeps the ENTIRE content in ONE
# bash variable (base64-encoded, since a raw byte stream may contain NULs a
# bash variable cannot hold faithfully) and derives every downstream check
# by decoding THAT SAME in-memory variable again, as many times as needed —
# there is no path left for anything to race against between two
# derivations, because neither derivation ever opens a path a second time;
# they both re-read a value bash already holds in memory. Byte fidelity
# (trailing newline, no trailing newline, CRLF, NUL) is preserved end to
# end: base64 encodes/decodes every byte losslessly, unlike a `$(...)`
# command substitution over raw content, which would silently strip
# trailing newlines and desync the derived sha256 from what a direct
# `sha256sum <path>` would print over the same bytes.
ll_read_file_once_b64() {
  local path="$1" out rc
  if ! ll_have_cmd base64; then
    return 1
  fi
  # Redirection order matters here too, for the same reason documented on
  # `ll_snapshot_file_once` above: 2>/dev/null before 3<"$path" so a
  # missing/unreadable <path> never prints a raw diagnostic past this
  # function's own error handling.
  out="$(
    {
      base64 -w0 <&3
    } 2>/dev/null 3<"$path"
  )"
  rc=$?
  if [ "$rc" -ne 0 ]; then
    return 1
  fi
  printf '%s' "$out"
  return 0
}

# ll_try_lattice <args...>
# Attempts to delegate to the real `lattice` bin (ll-cli), forwarding <args...>. On return:
#   - returns 0 and sets LL_DELEGATE_RC to the bin's own exit code, having already printed its
#     output, when the bin target exists AND its output is neither the genesis placeholder marker
#     nor a clap "unrecognized subcommand" parse error (i.e. a real subcommand actually ran) — the
#     caller should `exit "$LL_DELEGATE_RC"`.
#   - returns 1 and prints nothing when the bin target does not exist yet, or exists but the
#     targeted subcommand is not wired yet (placeholder marker or clap parse-level rejection) — the
#     caller should fall through to its own honest PENDING/interim behaviour instead of fabricating
#     a pass from the scaffold's exit 0, or a hard fail from clap's parse error.
ll_try_lattice() {
  if ! ll_have_bin_target "ll-cli" "lattice"; then
    return 1
  fi
  local out rc
  out="$(cargo run --quiet -p ll-cli --bin lattice -- "$@" 2>&1)"
  rc=$?
  if printf '%s' "$out" | grep -qF "$LL_SCAFFOLD_MARKER"; then
    return 1
  fi
  if printf '%s' "$out" | grep -qF "$LL_CLAP_UNRECOGNIZED_MARKER"; then
    return 1
  fi
  printf '%s\n' "$out"
  # shellcheck disable=SC2034  # consumed by every caller after `ll_try_lattice` returns 0
  LL_DELEGATE_RC="$rc"
  return 0
}
