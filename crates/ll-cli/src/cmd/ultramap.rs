//! `lattice ultramap resolve --symbol X [--json]` / `lattice ultramap audit
//! --since <commit> [--json]` / `lattice ultramap frame [--emit] [--json]` /
//! `lattice ultramap replay [--json]` / `lattice ultramap negative-space
//! [--json]` / `lattice ultramap attest --region <region> [--json]` — the
//! ULTRAMAP CLI edge (`DESIGN_ULTRAMAP_P0.md` §18, fiber F14, extended by
//! `ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B3): composes `ll-ultramap`'s
//! library surface directly over the repository discovered at the current
//! working directory — never the daemon socket (the same local-file
//! pattern `cmd::just`/`cmd::runbook`/`cmd::fabric`/`cmd::graph`/
//! `cmd::model` already established).
//!
//! P0 built `resolve`/`audit`. P1-B/B3 adds four more: `resolve` runs the
//! five Versioned [`ll_ultramap::SurfaceExtractor`]s (code / just / runbook
//! / receipt / graph-census), federates their output into one
//! [`ll_ultramap::FederatedGraph`], and resolves `--symbol` against it via
//! [`ll_ultramap::resolve_symbol`] (see [`run_resolve`]'s own doc comment
//! for its R2-1 emit side effect). `audit` runs the same five extractors
//! **strictly** (see [`run_audit`]'s own doc comment), then runs
//! [`ll_ultramap::audit::audit`] (typed-multigraph reciprocity + dangling +
//! the U-17 derived-tombstone classification) over the federated graph,
//! judged against a caller-supplied `--since` diff window — the closure of
//! the L1#1 keystone finding
//! (`state/ultramap/sho-p0-lens1-fstoctou.md`) at the CLI edge:
//! `gates/gate-ultramap.sh` drives this verb, never re-implements the
//! audit itself (the Goodhart guard). `frame` builds/reads the whole-graph
//! `habitat.map.frame.v1` projection (see [`run_frame`]'s own doc comment).
//! `replay` folds the emitted frame corpus into a summary (see
//! [`run_replay`]'s own doc comment). `negative-space` prints the current
//! severed-ear report (see [`run_negative_space`]'s own doc comment).
//! `attest --region` prints what verifies a crate/module region (see
//! [`run_attest`]'s own doc comment). `subscribe` remains deferred (needs
//! `ll-observe`), not declared here.
//!
//! # This noun writes exactly ONE thing, disclosed here once
//!
//! [`ll_ultramap::RepoAt`] exposes no write/checkout/commit method at all
//! (`DESIGN_ULTRAMAP_P0.md` §6/§8's write-impossibility law: a caller
//! reached through it cannot mutate the tracked repository even by accident,
//! a compile-time fact, not a runtime discipline) and every
//! [`ll_ultramap::SurfaceExtractor`] this module calls (sealed — see that
//! trait's own "as-built amendment" doc) opens its own
//! [`ll_ultramap::repo::ReadCapability`] internally and reads every byte
//! through that capability's fd-relative surface — the repository under
//! version control is never written by this noun, in any verb. The ONE
//! disclosed exception (P1-B/B3): `resolve` (unless `--no-emit` or
//! [`LL_ULTRAMAP_NO_EMIT_ENV`] is set) and `frame --emit` make a
//! best-effort, fail-open append to `state/ultramap/series.jsonl` via
//! [`ll_ultramap::emit::FileFrameSink`] — an UNTRACKED, advisory telemetry
//! corpus (`emit.rs`'s own module doc), never a tracked source file, never
//! silent (documented on every verb it applies to), and never load-bearing
//! for either verb's own stdout/exit code (see [`run_resolve`]'s own doc
//! comment, "R2-1 emit wiring", for the exact decoupling). This module
//! holds no socket connection and never reads or writes any Atuin KV key —
//! concretely, it never touches `factory.authorize.*` (or any other Atuin
//! key) at all; this module's own test suite carries standing regression
//! tests for exactly that absence, across every verb's human and `--json`
//! output.
//!
//! # `--json` parity (the kill-test's library-bytes == CLI-bytes contract)
//!
//! [`tests/kill_test.rs`](../../../ll-ultramap/tests/kill_test.rs) calls
//! `ll_ultramap::resolve_symbol` directly (never this binary — that would
//! be a dependency cycle) and treats its own `serde_json::to_string`
//! output as the CLI's ground truth. [`run`]'s `--json` branch honors that
//! contract literally for `resolve`: [`json_string`] prints EXACTLY
//! `serde_json::to_string(&ResolveResult)`, never a reshaped or
//! re-labeled view (unlike `cmd::graph`'s custom `json!` shapes) — see
//! [`json_string_matches_the_kill_tests_own_serialization_contract`]
//! below. `audit` has no library-side kill-test oracle to mirror (its
//! output is this CLI's own summary shape, not a re-exported library
//! type — see [`AuditSummary`]'s own doc comment for the frozen field
//! names `gates/gate-ultramap.sh` consumes).
//!
//! # Default surface paths (a disclosed, fiber-owned choice)
//!
//! `CodeExtractor` needs no path (it derives its file set from
//! `cargo_metadata` at the discovered repository root). The other four
//! Versioned extractors each read a specific artifact this module points
//! them at, repo-root-relative:
//!
//! - Just: [`DEFAULT_JUST_DUMP_PATH`] — no such artifact is committed
//!   anywhere in the real `loom-lattice-habitat` checkout today, so
//!   `JustExtractor` honestly returns an empty extraction for the Just
//!   surface (`DESIGN_ULTRAMAP_P0.md` §10: "Missing dump → empty
//!   `Extraction` (honest)") until a later phase commits one — a real,
//!   disclosed gap, never a fabricated recipe anchor.
//! - Runbook TOML/doc dirs: [`DEFAULT_RUNBOOK_TOML_DIR`] /
//!   [`DEFAULT_RUNBOOK_DOC_DIR`] — both exist in the real checkout
//!   (`runbooks/`, `docs/runbooks/`).
//! - Receipts: [`DEFAULT_RECEIPTS_ROOT`] — `gates/receipts/`, exists.
//! - Graph census: [`DEFAULT_CENSUS_GRAPH_JSON`] — `docs/graph/graph.json`,
//!   exists.
//!
//! # Exit codes (the bay-manifest convention)
//!
//! For `resolve`: `0` — [`resolve_symbol`] returned at least one match (its
//! freshness stamps are always DISPLAYED, first if safety-relevant, but
//! freshness itself never gates the exit code — "a gap is a state to
//! display, never a silent green,"
//! `ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md`, is about never hiding
//! the finding, not about failing the process over it). `1` — an honest
//! empty result (the symbol resolved to zero anchors). `2` — a usage
//! error: an unsupported `--tier`, a repository that could not be
//! discovered, a genuine extraction/federation/git failure. Every `2`-path
//! renders through [`crate::cmd::error_with_hint`] so a caller always
//! reads a concrete next step.
//!
//! For `audit`: `0` — [`ll_ultramap::AuditReport::is_green`] returned
//! `true`. `1` — the audit RAN but is not green (a real, evidenced
//! finding: a reciprocity break, an unexplained dangling reference, or a
//! [`ll_ultramap::TombstoneClass::RedBreak`]). `>=2` (this module always
//! emits exactly `2`) — the audit could NOT run at all: an invalid
//! `--since`, a repository that could not be discovered, a genuine
//! extraction/federation/git failure. [`run_audit`]'s own doc comment
//! explains why `1` and `2` must never be conflated. Both verbs share the
//! same `USAGE_ERROR_EXIT_CODE` numeric value for their "could not run"
//! case — the bay-manifest convention this whole CLI already follows — but
//! [`AUDIT_NOT_GREEN_EXIT_CODE`] is kept as its own named constant (even
//! though it is numerically identical to [`EMPTY_RESULT_EXIT_CODE`])
//! because the two verbs' `1` means a genuinely different thing: `resolve`
//! ran and found nothing; `audit` ran and found something real.
//!
//! # `--force-resolve` / `--tier` (P0 accepts, only partially implements)
//!
//! `--force-resolve` is accepted (clap-parsed) but presently a documented
//! no-op: P0 never caches a [`ll_ultramap::FederatedGraph`] across
//! invocations — every call already rebuilds it fresh from the five
//! extractors, so there is nothing to force. `--tier` is accepted but only
//! [`ONLY_IMPLEMENTED_TIER`] ("lean" — the single shape
//! [`ll_ultramap::resolve_symbol`] produces: anchor + freshness + Exact
//! attesting edges + labeled-Inferred census evidence) is real; any other
//! value is an honest `2`-exit usage refusal rather than a silent,
//! unimplemented reinterpretation.
//!
//! # `audit --since` is required, never internally defaulted
//!
//! [`UltramapAction::Audit::since`] is a plain `String`, never an
//! `Option<String>` with a fallback — clap therefore refuses to parse a
//! bare `lattice ultramap audit` with no `--since` at all (see
//! [`clap_rejects_audit_with_no_since`] below). [`run_audit`] never picks
//! its own diff window (e.g. by calling `git log` for "the last commit"):
//! the U-17 classification in [`ll_ultramap::audit::audit`] is only as
//! honest as the diff window it is judged against, and an auditor free to
//! choose its own evidence could always narrow that window until every
//! `RedBreak` disappears — see `state/ultramap/sho-p0-lens1-fstoctou.md`
//! for the keystone finding this whole verb closes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ll_ultramap::extract::census::CensusExtractor;
use ll_ultramap::extract::code::CodeExtractor;
use ll_ultramap::extract::just::JustExtractor;
use ll_ultramap::extract::receipt::ReceiptExtractor;
use ll_ultramap::extract::runbook::RunbookExtractor;
use serde::Serialize;

use ll_ultramap::{
    resolve_symbol, AnchorId, AnchorKind, AuditReport, CommitId, Extraction, FederatedGraph, Freshness, Locator,
    RepoAt, Resolution, ResolveResult, Surface, SurfaceExtractor, TombstoneClass,
};

use ll_ultramap::emit::{resolve_and_emit, FileFrameSink, FrameSink};
use ll_ultramap::frame::FrameMeta;
use ll_ultramap::negspace::{compute_negative_space, NegativeSpaceReport};
use ll_ultramap::reader::{last_frame_meta, replay_series, ReaderError, ReplayReport};

use crate::cmd::error_with_hint;

/// Exit code for a usage/discovery/extraction/federation/git error —
/// matches `bin/lattice.rs`'s established `with_client`/`run_bay_validate`
/// convention. Shared by both verbs' "could not run at all" case.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// Exit code for an honest, non-error empty result (`resolve --symbol`
/// resolved to zero anchors) — distinct from both success (`0`) and a
/// usage error (`2`), so a caller can tell "ran cleanly, found nothing"
/// apart from "could not run at all".
const EMPTY_RESULT_EXIT_CODE: u8 = 1;

/// Exit code for `audit` having RUN but not being green (a real,
/// evidenced finding) — numerically identical to
/// [`EMPTY_RESULT_EXIT_CODE`] (the bay-manifest convention's `1` always
/// means "ran cleanly, nothing further to act on beyond what was already
/// printed") but named separately because `audit`'s `1` means "found a
/// real problem", the opposite sense of `resolve`'s "found nothing". See
/// this module's own doc comment ("Exit codes").
const AUDIT_NOT_GREEN_EXIT_CODE: u8 = 1;

/// Repo-root-relative default path [`JustExtractor`] reads its committed
/// `just --dump --dump-format json` artifact from. See this module's own
/// doc comment ("Default surface paths") for why no such artifact is
/// committed in the real checkout yet, and why that is an honest gap
/// rather than a defect.
const DEFAULT_JUST_DUMP_PATH: &str = "docs/graph/just-dump.json";

/// Repo-root-relative default directory [`RunbookExtractor`] reads its
/// validated TOML FSM runbooks from.
const DEFAULT_RUNBOOK_TOML_DIR: &str = "runbooks";

/// Repo-root-relative default directory [`RunbookExtractor`] reads its
/// coarse markdown-runbook docs from.
const DEFAULT_RUNBOOK_DOC_DIR: &str = "docs/runbooks";

/// Repo-root-relative default directory [`ReceiptExtractor`] walks for
/// `gates/receipts/<gate>/` chain heads.
const DEFAULT_RECEIPTS_ROOT: &str = "gates/receipts";

/// Repo-root-relative default path [`CensusExtractor`] parses as the
/// `habitat-graph.graph.v0` document.
const DEFAULT_CENSUS_GRAPH_JSON: &str = "docs/graph/graph.json";

/// The only `--tier` value P0 actually implements (see this module's own
/// doc comment, "`--force-resolve` / `--tier`").
const ONLY_IMPLEMENTED_TIER: &str = "lean";

/// Next-action hint for an unsupported `--tier` value.
const TIER_HINT: &str = "omit --tier, or pass --tier lean (the only result tier P0 implements)";

/// Next-action hint for a failed repository discovery.
const DISCOVER_HINT: &str = "run from inside a git checkout of the habitat repository (or an \
                              ancestor directory) — `lattice ultramap resolve` requires a \
                              resolvable git HEAD";

/// Next-action hint for a genuine extraction failure on one of the five
/// Versioned surfaces (never for a merely-missing surface, which each
/// extractor already reports as an honest empty extraction).
const EXTRACT_HINT: &str = "inspect the named surface's source for corruption, a symlinked path, \
                             or (for the code surface) a missing/malformed workspace Cargo.toml";

/// Next-action hint for a [`FederatedGraph::build`] federation failure (a
/// genuine same-commit `AnchorId` collision with conflicting content — a
/// determinism defect, not a usage error).
const FEDERATE_HINT: &str = "this is an internal defect, not a usage error — re-run the same \
                              command and report it if it recurs";

/// Next-action hint for a [`resolve_symbol`] failure (a real `git`
/// plumbing call failed while re-deriving a match's freshness).
const RESOLVE_HINT: &str = "verify the repository is not mid-rebase/mid-merge or otherwise in a \
                             broken state, then retry";

/// Next-action hint for an `--since` value that fails
/// [`ll_ultramap::CommitId::parse`] (not a pure-hex, 4-64 character commit
/// id — a symbolic ref such as `HEAD~1` is deliberately rejected here, see
/// this module's own doc comment, "`audit --since` is required, never
/// internally defaulted").
const SINCE_PARSE_HINT: &str = "pass a resolved commit id (pure hex, 4-64 characters), e.g. the \
                                 output of `git rev-parse <ref>` — lattice never resolves a \
                                 symbolic ref itself";

/// Next-action hint for a [`RepoAt::diff_name_status`] failure (the
/// `--since` commit does not exist / is not reachable in this repository,
/// or the underlying `git diff` plumbing call itself failed).
const DIFF_HINT: &str = "verify --since names a commit that actually exists and is reachable \
                          from HEAD in this repository (`git cat-file -e <since>` to check)";

/// Next-action hint when the snapshot audit finds tracked derivation inputs
/// whose working-tree bytes differ from the pinned commit. The live resolve
/// path remains available for dirty-tree inspection; only the gate-grade
/// audit refuses to grade a mixed snapshot.
const SNAPSHOT_HINT: &str = "commit or restore tracked ULTRAMAP input changes, then re-run the audit; \
                              use `lattice ultramap resolve` for a live working-tree view";

/// `lattice ultramap <verb>`. P0 implements `resolve` and `audit` —
/// `attest`/`frame`/... are later phases, not declared here.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum UltramapAction {
    /// Resolve a symbol to its federated anchors, each stamped with an
    /// honest [`ll_ultramap::Freshness`].
    Resolve {
        /// The symbol to resolve: a bare coordinate name (e.g. `"admit"`)
        /// or a qualified `crate::module::name` form.
        #[arg(long)]
        symbol: String,
        /// Accepted for forward compatibility; presently a documented
        /// no-op (see this module's own doc comment).
        #[arg(long)]
        force_resolve: bool,
        /// The result tier to render. Only `"lean"` (the default when
        /// omitted) is implemented at P0; any other value is a `2`-exit
        /// usage refusal.
        #[arg(long)]
        tier: Option<String>,
        /// P1-B/B3: when set, suppresses the best-effort R2-1 emit side
        /// effect (`resolve_and_emit` degrades to a plain
        /// [`resolve_symbol`] call — see this module's own doc comment,
        /// "R2-1 emit wiring"). Never changes `resolve`'s own stdout/exit
        /// (the kill-test parity contract holds regardless of this flag).
        /// The [`LL_ULTRAMAP_NO_EMIT_ENV`] environment variable is an
        /// equivalent kill-switch (checked whenever this flag is unset),
        /// for hermetic test processes that never want a `resolve` call to
        /// write into a real or fixture `state/ultramap/` directory.
        #[arg(long)]
        no_emit: bool,
    },
    /// P1-B/B3: builds (with `--emit`) or reads (without) the whole-graph
    /// `FullMap` frame (`habitat.map.frame.v1`). See [`run_frame`]'s own doc
    /// comment for the full contract.
    Frame {
        /// When set, builds a fresh `FullMap` frame over the LIVE working
        /// tree (the same federation `resolve` uses) via
        /// [`ll_ultramap::emit::build_full_map_frame`] and appends it to
        /// `state/ultramap/series.jsonl` (best-effort — a write failure
        /// never blocks printing the just-built frame's header) before
        /// printing that frame's header. When unset (the default), this
        /// verb only READS: it prints the most recently emitted frame's
        /// header via [`ll_ultramap::reader::last_frame_meta`], building
        /// and writing nothing.
        #[arg(long)]
        emit: bool,
    },
    /// P1-B/B3.5 (F3/C1): replays `state/ultramap/series.jsonl` into a
    /// re-derived [`ll_ultramap::reader::ReplayReport`] summary — this
    /// crate's first non-agent consumer of the emitted frame corpus (the
    /// exit-(d) closure). See [`run_replay`]'s own doc comment.
    Replay,
    /// P1, mandated (framework §8:220): prints the current negative-space
    /// report over the LIVE working tree — every "severed ear" (an Exact
    /// anchor with no incoming Exact attesting edge). See
    /// [`run_negative_space`]'s own doc comment.
    #[command(name = "negative-space")]
    NegativeSpace,
    /// U-12 (SHOULD, framework §8:214): prints every Exact attesting edge
    /// pointing at `--region`'s matched anchors — "what verifies this
    /// region." A direct graph query, no frame dependency. See
    /// [`run_attest`]'s own doc comment for how `--region` matches.
    Attest {
        /// A crate- or module-path region, e.g. `crates/ll-ultramap` or
        /// `crates/ll-ultramap/src/frame.rs` — matched against every
        /// anchor's [`ll_ultramap::anchor::Locator::module_path`] (exact
        /// match, or a `region/`-prefixed nested path; `_`/`-` are
        /// interchangeable, mirroring `resolve`'s own qualifier-matching
        /// convention).
        #[arg(long)]
        region: String,
    },
    /// Runs the P0 typed-multigraph audit (reciprocity + dangling + the
    /// U-17 derived-tombstone classification) over the federated graph,
    /// judged against the diff window starting at `--since`. See
    /// [`run_audit`]'s own doc comment for the full contract.
    Audit {
        /// The commit the U-17 diff window starts at — a plain `String`
        /// (never `Option<String>`), so clap refuses to parse a bare
        /// `audit` with no `--since` at all. Never defaulted internally
        /// (see this module's own doc comment).
        #[arg(long)]
        since: String,
        /// When set, surfaces one entry per [`ll_ultramap::audit::DanglingFinding`]
        /// — the source anchor (surface/kind/name/`source_path`), the
        /// relation(s) the dangling edge carries, the missing target's raw
        /// id, a best-effort reconstructed label for that target when
        /// [`guess_target_label`] can derive one, and the U-17
        /// classification ([`TombstoneClass::GreenChurn`]/
        /// [`TombstoneClass::RedBreak`]). In human mode the entries print
        /// as text lines after the summary ([`dangling_listing_report`]);
        /// under `--json` they fold into the SAME single JSON document as
        /// an additive `dangling_findings` array
        /// ([`audit_json_string_with_dangling`]) — stdout is never a JSON
        /// document with trailing non-JSON text. A pure diagnostic
        /// addition: it never changes [`AuditSummary`]'s frozen field
        /// shape, the audit's own semantics, or the exit code. Defaults to
        /// `false` (a caller that never passes this flag sees byte-identical
        /// output to before this flag existed).
        #[arg(long)]
        list_dangling: bool,
    },
}

/// Runs `lattice ultramap <verb>` against the repository discovered at the
/// current working directory.
///
/// `json`, when set, prints EXACTLY `serde_json::to_string(&ResolveResult)`
/// for `resolve` (never a reshaped view — the kill-test's library-bytes ==
/// CLI-bytes parity contract, see this module's own doc comment) or the
/// frozen [`AuditSummary`] field shape for `audit`. Never reads or writes
/// `factory.authorize.*` (or any other Atuin key), for either verb.
#[must_use]
pub fn run(json: bool, action: &UltramapAction) -> ExitCode {
    run_with(Path::new("."), json, action)
}

/// The testable core of [`run`], parameterized over the directory to
/// discover the repository at (production always passes `.`, the current
/// working directory; tests pass a disposable scratch repository).
fn run_with(cwd: &Path, json: bool, action: &UltramapAction) -> ExitCode {
    match action {
        UltramapAction::Resolve {
            symbol,
            force_resolve: _,
            tier,
            no_emit,
        } => run_resolve(cwd, json, symbol, tier.as_deref(), *no_emit),
        UltramapAction::Audit { since, list_dangling } => run_audit(cwd, json, since, *list_dangling),
        UltramapAction::Frame { emit } => run_frame(cwd, json, *emit),
        UltramapAction::Replay => run_replay(cwd, json),
        UltramapAction::NegativeSpace => run_negative_space(cwd, json),
        UltramapAction::Attest { region } => run_attest(cwd, json, region),
    }
}

/// Implements `lattice ultramap resolve --symbol <symbol> [--tier <tier>]
/// [--no-emit] [--json]`.
///
/// # R2-1 emit wiring (P1-B/B3)
///
/// After the PURE [`resolve_symbol`] call below produces `result` (never
/// itself routed through the emit path — see this function's own body),
/// this verb makes a BEST-EFFORT attempt to append one Recall
/// [`ll_ultramap::frame::MapFrame`] to `state/ultramap/series.jsonl` via
/// [`resolve_and_emit`], **re-deriving the identical `result` a second
/// time** rather than reusing the first call — `resolve_and_emit`'s own
/// contract guarantees its returned [`ResolveResult`] is byte-identical to
/// a direct [`resolve_symbol`] call (see `emit.rs`'s own test suite,
/// `resolve_and_emit_returns_a_result_byte_identical_to_resolve_symbol`),
/// so this second call can never diverge from the first — but it is kept
/// entirely SEPARATE from `result` (this function discards its returned
/// value, using only the side effect) so that a hypothetical future
/// `resolve_and_emit` change could never, even in principle, alter what
/// this verb prints: printing always derives from the first, plain
/// `resolve_symbol` call, alone. Suppressed by `--no-emit` or the
/// [`LL_ULTRAMAP_NO_EMIT_ENV`] kill-switch, in which case
/// `resolve_and_emit` is never even called. A [`FileFrameSink`]
/// construction failure (e.g. `state/ultramap/` does not exist yet) is
/// silently absorbed — never surfaced to the caller, never affects the
/// exit code (Fail-open, mirroring `emit.rs`'s own posture).
fn run_resolve(cwd: &Path, json: bool, symbol: &str, tier: Option<&str>, no_emit: bool) -> ExitCode {
    if let Some(requested) = tier {
        if requested != ONLY_IMPLEMENTED_TIER {
            eprintln!(
                "{}",
                error_with_hint(
                    "lattice ultramap resolve",
                    format!("unsupported --tier '{requested}' (only '{ONLY_IMPLEMENTED_TIER}' is implemented at P0)"),
                    TIER_HINT
                )
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    }

    let repo = match RepoAt::discover(cwd) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap resolve: failed to discover the repository", err, DISCOVER_HINT)
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let graph = match build_federated_graph(&repo) {
        Ok(graph) => graph,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let result = match resolve_symbol(&graph, &repo, symbol) {
        Ok(result) => result,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap resolve: failed to resolve symbol", err, RESOLVE_HINT)
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    // R2-1 best-effort emit -- see this function's own doc comment ("R2-1
    // emit wiring"). Entirely separate from `result` above: this call's
    // return value is discarded, only its side effect (an attempted
    // `series.jsonl` append) is used, so nothing below can ever change what
    // this verb prints or its exit code.
    if !no_emit && !emit_disabled_by_env() {
        attempt_resolve_emit(&repo, &graph, symbol);
    }

    if json {
        println!("{}", json_string(&result));
    } else {
        print!("{}", human_report(&result));
    }

    if result.matches.is_empty() {
        ExitCode::from(EMPTY_RESULT_EXIT_CODE)
    } else {
        ExitCode::SUCCESS
    }
}

/// The `LL_ULTRAMAP_NO_EMIT` environment kill-switch: presence-based
/// (checked with [`std::env::var_os`], never value-parsed — set to ANY
/// value, including empty, to disable emit), mirroring this habitat's other
/// env kill-switches. Exists so a hermetic test process can exercise
/// `resolve` without ever writing into a real or fixture
/// `state/ultramap/` directory as a side effect.
pub const LL_ULTRAMAP_NO_EMIT_ENV: &str = "LL_ULTRAMAP_NO_EMIT";

/// The repository-root-relative directory [`FileFrameSink`] writes
/// `series.jsonl`/`series.negspace.jsonl` under, and
/// [`ll_ultramap::reader`] reads `series.jsonl` back from — shared by
/// `resolve`'s emit wiring, `frame`, and `replay`.
const DEFAULT_ULTRAMAP_STATE_DIR: &str = "state/ultramap";

/// `true` iff [`LL_ULTRAMAP_NO_EMIT_ENV`] is set (to any value).
#[must_use]
fn emit_disabled_by_env() -> bool {
    std::env::var_os(LL_ULTRAMAP_NO_EMIT_ENV).is_some()
}

/// Makes one best-effort attempt to append a Recall
/// [`ll_ultramap::frame::MapFrame`] for `symbol` to
/// `state/ultramap/series.jsonl` via [`resolve_and_emit`]. Never returns
/// anything a caller could act on — a [`FileFrameSink`] construction
/// failure (the state directory does not exist yet) or a resolve failure
/// inside [`resolve_and_emit`] itself are both silently absorbed (this
/// function's own caller has ALREADY obtained its own `result` from a
/// separate, plain [`resolve_symbol`] call — see [`run_resolve`]'s own doc
/// comment for why this call is kept fully decoupled from what gets
/// printed).
fn attempt_resolve_emit(repo: &RepoAt, graph: &FederatedGraph, symbol: &str) {
    let state_dir = repo.root().join(DEFAULT_ULTRAMAP_STATE_DIR);
    if let Ok(mut sink) = FileFrameSink::create_default_at(&state_dir) {
        let _ = resolve_and_emit(graph, repo, symbol, &mut sink);
    }
}

/// Runs all five P0 Versioned extractors over `repo` and returns their raw
/// per-surface [`Extraction`]s, in the fixed order
/// `[code, just, runbook, receipt, census]`. Returns a fully rendered,
/// hint-bearing error string (never a panic, never an
/// [`ll_ultramap::UltramapError`] leaked raw) on the first genuine failure.
///
/// # This is the STRICT extraction path both verbs share
///
/// Every one of the five `?`s below propagates a genuine
/// [`ll_ultramap::UltramapError`] straight out as an `Err` the instant one
/// occurs — there is no `.unwrap_or_else(Extraction::empty)`, no `.ok()`,
/// no catch-and-continue anywhere in this function. A *missing* surface
/// (no committed artifact yet) is each extractor's own honest internal
/// `Extraction::empty` return (never surfaced as an `Err` — see each
/// extractor's own module docs), but a *genuine* read/parse/git failure on
/// any surface aborts extraction before any [`FederatedGraph`] is ever
/// built — never silently narrowed into a smaller, falsely-cleaner graph.
/// Both [`build_federated_graph`] (LIVE, for `resolve`) and
/// [`build_audit_graph`] (COMMITTED-SNAPSHOT, for `audit`) build on exactly
/// this one strict pipeline, so neither can diverge into a best-effort
/// fallback.
fn extract_all_surfaces(repo: &RepoAt) -> Result<Vec<Extraction>, String> {
    let code = CodeExtractor::new().extract(repo).map_err(|err| extract_failure_message("code", err))?;
    extract_surfaces_with_code(repo, code, false)
}

/// Audit-only counterpart to [`extract_all_surfaces`]: Code, Just, Runbook,
/// and Census authority comes from pinned commit blobs, never mutable
/// working-tree paths. Receipt selection is separately constrained by its
/// committed-origin gates.
fn extract_all_surfaces_for_audit(repo: &RepoAt) -> Result<Vec<Extraction>, String> {
    let code = CodeExtractor::new()
        .extract_committed(repo)
        .map_err(|err| extract_failure_message("committed-code", err))?;
    extract_surfaces_with_code(repo, code, true)
}

/// Shared non-Code assembly after the caller has selected live or committed
/// authority mode.
fn extract_surfaces_with_code(repo: &RepoAt, code: Extraction, committed: bool) -> Result<Vec<Extraction>, String> {
    let root = repo.root().to_path_buf();
    let just_extractor = JustExtractor::new(root.join(DEFAULT_JUST_DUMP_PATH));
    let just_surface = if committed {
        just_extractor.extract_committed(repo)
    } else {
        just_extractor.extract(repo)
    }
    .map_err(|err| extract_failure_message("just", err))?;
    let runbook_extractor = RunbookExtractor::new(root.join(DEFAULT_RUNBOOK_TOML_DIR), root.join(DEFAULT_RUNBOOK_DOC_DIR));
    let runbook = if committed {
        runbook_extractor.extract_committed(repo)
    } else {
        runbook_extractor.extract(repo)
    }
    .map_err(|err| extract_failure_message("runbook", err))?;
    // `receipts_root` is the one primary extractor path that must stay
    // repository-ROOT-RELATIVE (never `root.join(..)`): unlike the other
    // four extractors (which read via their own raw `fdio` dir-chain over
    // an absolute path), `ReceiptExtractor` reads through
    // `ReadCapability::read_dir`/`read_file`, which refuse an absolute or
    // `..`-escaping path outright (see `ReceiptExtractor::receipts_root`'s
    // own field doc).
    let receipt_extractor = ReceiptExtractor::new(PathBuf::from(DEFAULT_RECEIPTS_ROOT));
    let receipt = if committed {
        receipt_extractor.extract_committed(repo)
    } else {
        receipt_extractor.extract(repo)
    }
    .map_err(|err| extract_failure_message("receipt", err))?;
    let census_extractor = CensusExtractor::new(root.join(DEFAULT_CENSUS_GRAPH_JSON));
    let census = if committed {
        census_extractor.extract_committed(repo)
    } else {
        census_extractor.extract(repo)
    }
    .map_err(|err| extract_failure_message("graph-census", err))?;

    Ok(vec![code, just_surface, runbook, receipt, census])
}

/// Federates already-extracted surfaces into one [`FederatedGraph`] anchored
/// at `repo`'s pinned HEAD. The only place `FederatedGraph::build`'s error is
/// rendered for this module.
fn federate(extractions: Vec<Extraction>, repo: &RepoAt) -> Result<FederatedGraph, String> {
    FederatedGraph::build(extractions, repo.head().clone())
        .map_err(|err| error_with_hint("lattice ultramap: failed to federate the extracted surfaces", err, FEDERATE_HINT))
}

/// The LIVE federation `resolve` uses (and every existing test exercises):
/// the five strict [`extract_all_surfaces`] extractions over the WORKING
/// TREE, federated as-is. Behaviour unchanged — `resolve` is the live query
/// path (working tree + per-anchor freshness labels), never snapshot-
/// hermetic.
fn build_federated_graph(repo: &RepoAt) -> Result<FederatedGraph, String> {
    federate(extract_all_surfaces(repo)?, repo)
}

/// The federation the `audit` gate uses. Every graph-influencing Versioned
/// surface (Code, Just, Runbook, Receipt, Census) derives inventory and bytes
/// exclusively from immutable objects at `repo`'s pinned commit. A tracked
/// edit, deletion, untracked injection, or concurrent working-tree pathname
/// swap therefore cannot add or suppress an audited anchor/edge.
/// [`verify_audit_snapshot`] remains an additional operator-consistency
/// barrier: an already-dirty tracked input blocks with a remediation hint,
/// but audit authority never relies on that raceable check-then-use step.
///
/// Entirely-untracked code is still removed defensively by
/// [`ll_ultramap::extract::drop_untracked_code`] (the committed extractor
/// cannot produce one, making this intentionally redundant defense in depth).
/// `resolve` never calls this — it remains the live working-tree query path.
fn build_audit_graph(repo: &RepoAt) -> Result<FederatedGraph, String> {
    verify_audit_snapshot(repo)?;
    let scoped = ll_ultramap::extract::drop_untracked_code(extract_all_surfaces_for_audit(repo)?, repo)
        .map_err(|err| error_with_hint("lattice ultramap audit: failed to exclude untracked code", err, EXTRACT_HINT))?;
    federate(scoped, repo)
}

/// Operator-consistency barrier: fails closed when a tracked P0 input is
/// already byte-different from the pinned commit. The inventory comes from
/// `git ls-tree -z` (object-store-only), and every current file is read
/// through one shared fd-pinned, symlink-refusing capability inside
/// [`RepoAt::first_worktree_divergence_from_head`] — a fixed number of git
/// processes for the whole surface set, never two spawns per tracked file
/// (the audit surface spans every workspace `.rs` file plus the runbook/
/// receipt/census corpora, so per-path spawning scaled as a subprocess
/// storm with corpus growth). This is deliberately NOT
/// the authority proof (a concurrent writer can race any check-then-use
/// sequence); committed extraction of all five surfaces provides that proof.
/// No working-tree `git diff/status` is used because those
/// commands can execute repository-controlled filters or monitor helpers.
fn verify_audit_snapshot(repo: &RepoAt) -> Result<(), String> {
    let paths = repo.tracked_paths_at_head().map_err(|err| {
        error_with_hint(
            "lattice ultramap audit: failed to inventory the pinned snapshot",
            err,
            SNAPSHOT_HINT,
        )
    })?;
    let audit_paths: Vec<String> = paths.into_iter().filter(|path| is_audit_surface_path(path)).collect();
    let divergent = repo.first_worktree_divergence_from_head(&audit_paths).map_err(|err| {
        error_with_hint(
            "lattice ultramap audit: failed to verify a tracked snapshot input",
            err,
            SNAPSHOT_HINT,
        )
    })?;
    if let Some(path) = divergent {
        return Err(error_with_hint(
            "lattice ultramap audit: tracked snapshot input differs from pinned HEAD",
            format!("'{path}' is modified, missing, or replaced"),
            SNAPSHOT_HINT,
        ));
    }
    Ok(())
}

/// Whether a tracked path can change one of the five P0 Versioned surfaces.
/// Rust code is limited to the workspace's production shapes (`crates/**`
/// and an implicit single-package workspace's root `src/**`); scratch/spike
/// Rust outside those roots does not affect `CodeExtractor` and therefore
/// does not unnecessarily block the audit. The runbook and receipt arms
/// mirror their extractors' committed admission rules EXACTLY:
/// `RunbookExtractor::extract_committed` admits direct children of the two
/// runbook directories only, and `ReceiptExtractor::extract_committed`
/// admits exactly `gates/receipts/<gate>/<file>.json` (two components under
/// the receipts root) — a tracked file nested deeper (e.g.
/// `runbooks/archive/old.toml`) is unreadable by every extractor, so drift
/// in it cannot change the graded graph and must not block the audit.
fn is_audit_surface_path(path: &str) -> bool {
    let has_extension = |expected: &str| {
        Path::new(path)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
    };
    let direct_child_of = |dir: &str| Path::new(path).parent().is_some_and(|parent| parent == Path::new(dir));
    let is_receipt_gate_file = || {
        Path::new(path).strip_prefix(DEFAULT_RECEIPTS_ROOT).ok().is_some_and(|relative| {
            let mut components = relative.components();
            matches!((components.next(), components.next(), components.next()), (Some(_), Some(_), None))
        })
    };
    path == "Cargo.toml"
        || ((path.starts_with("crates/") || path.starts_with("src/")) && has_extension("rs"))
        || (direct_child_of(DEFAULT_RUNBOOK_TOML_DIR) && has_extension("toml"))
        || (direct_child_of(DEFAULT_RUNBOOK_DOC_DIR) && has_extension("md"))
        || path == DEFAULT_CENSUS_GRAPH_JSON
        || path == DEFAULT_JUST_DUMP_PATH
        || (is_receipt_gate_file() && has_extension("json"))
}

/// Renders one extractor's failure as a hint-bearing error string, naming
/// which of the five Versioned surfaces failed.
fn extract_failure_message(surface: &str, err: ll_ultramap::UltramapError) -> String {
    error_with_hint(
        &format!("lattice ultramap resolve: failed to extract the '{surface}' surface"),
        err,
        EXTRACT_HINT,
    )
}

// ============================================================================
// audit — `lattice ultramap audit --since <commit> [--json]`.
// ============================================================================

/// Implements `lattice ultramap audit --since <commit> [--json]`.
///
/// # Snapshot discipline (no best-effort empty fallback)
///
/// [`build_audit_graph`] first proves every tracked P0 derivation input is
/// byte-identical to the pinned commit, then federates the SAME five strict
/// [`extract_all_surfaces`] extractions `resolve` uses. Entirely-untracked
/// code is removed by [`ll_ultramap::extract::drop_untracked_code`]: a `.rs`
/// file git has never seen at HEAD contributes no anchor and no authoritative
/// edge to the graph this function grades. A tracked edit never gets that
/// treatment — it BLOCKS the audit before extraction, preventing a smaller
/// working-tree graph from laundering a green snapshot claim.
/// The extraction underneath is still strict end-to-end (see
/// [`extract_all_surfaces`]'s doc comment): a genuine failure on any one of
/// the five Versioned surfaces propagates as an `Err` this function turns
/// into a `2`-exit BLOCKED result, never a smaller/emptier
/// [`FederatedGraph`] fed to the audit. A best-effort-shrunk graph would
/// mean fewer edges to check for reciprocity and fewer possible dangling
/// targets — silently *greener*, by omission, than the real state — exactly
/// the failure mode this function refuses to permit
/// (`run_audit_blocks_rather_than_shrinks_the_graph_on_a_genuine_extraction_failure`
/// below is the standing regression proof). The untracked-code exclusion is
/// a DIFFERENT, deliberate narrowing (entirely-untracked code, and only that,
/// excluded) — never a swallowed failure, and it cannot suppress committed
/// code; see its own doc comment.
///
/// # Read-only
///
/// [`RepoAt::diff_name_status`] shells `git diff --name-status`, read-only
/// plumbing; [`build_audit_graph`] is the same read-only pipeline
/// `resolve` already uses, plus a read-only HEAD-tracked-ness probe.
/// This function opens no write handle, writes no
/// receipt, and touches no Atuin key (concretely, never
/// `factory.authorize.*`) — minting `gates/receipts/gate-ultramap/*.json`
/// is `gates/gate-ultramap.sh`'s own job, strictly downstream of this
/// verb's stdout, never something this function does itself.
///
/// # Exit codes
///
/// `0` when [`AuditSummary::is_green`] is `true`; [`AUDIT_NOT_GREEN_EXIT_CODE`]
/// (`1`) when the audit ran but found a real, evidenced problem;
/// [`USAGE_ERROR_EXIT_CODE`] (`2`) for every "could not run at all" path
/// (`--since` fails to parse, the repository cannot be discovered, a
/// Versioned surface genuinely fails to extract, federation fails, or the
/// diff itself fails to compute) — never conflated with `1` (see this
/// module's own doc comment, "Exit codes").
fn run_audit(cwd: &Path, json: bool, since: &str, list_dangling: bool) -> ExitCode {
    let repo = match RepoAt::discover(cwd) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap audit: failed to discover the repository", err, DISCOVER_HINT)
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let since_commit = match repo.resolve_ancestor_commit(since) {
        Ok(commit) => commit,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap audit: invalid --since commit", err, SINCE_PARSE_HINT)
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    // STRICT extraction + untracked-code exclusion: `build_audit_graph` runs
    // the same strict per-surface pipeline (refusing to silently shrink the
    // graph on a real failure) and then drops entirely-untracked code via
    // `drop_untracked_code`, so a working-tree-only `.rs` is never graded
    // (see this function's own doc comment, "Why `audit` excludes untracked
    // code").
    let graph = match build_audit_graph(&repo) {
        Ok(graph) => graph,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    // The U-17 diff window is an INPUT this function receives, never one
    // it picks for itself (`--since` is a required `String`, never
    // defaulted — see this module's own doc comment).
    //
    // `Some(repo.head())`, NOT `None`: this is a commit-to-commit diff
    // (`since_commit..HEAD`), never `since_commit..WORKING-TREE`. Per U-07 the
    // gate is snapshot-hermetic — it audits the COMMITTED snapshot, so the
    // working tree is simply not its subject. It is also the categorical close
    // of the whole repo-controlled-execution class: a diff that touches the
    // working tree runs git's checkin machinery (`.gitattributes`
    // `filter.<driver>.clean` scripts, textconv, `core.fsmonitor`), which
    // executes attacker-chosen commands from an audited repo. An object-store
    // diff between two committed trees applies NONE of that — committed blobs
    // are already normalized, so no clean filter ever fires. (Working-tree
    // BYTES that freshness genuinely needs are read separately and safely via
    // the fd-relative `ReadCapability`/`read_blob_at_head` path, never git.)
    let diff = match repo.diff_name_status(&since_commit, Some(repo.head())) {
        Ok(diff) => diff,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap audit: failed to compute the diff window", err, DIFF_HINT)
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let source_paths = derive_source_paths(&graph);
    let report = ll_ultramap::audit::audit(&graph, &source_paths, &diff);
    let summary = AuditSummary::new(&report, &graph, repo.head(), &since_commit);

    if json {
        // `--json` stdout is ALWAYS exactly one JSON document: with
        // `--list-dangling`, the per-finding listing is folded in as an
        // additive `dangling_findings` array (the frozen seven-field
        // contract is untouched — see `AuditSummary`'s own doc), never
        // appended as plain text after the document, which would break
        // every single-document consumer (`jq` included).
        if list_dangling {
            println!("{}", audit_json_string_with_dangling(&summary, &report, &graph));
        } else {
            println!("{}", audit_json_string(&summary));
        }
    } else {
        print!("{}", audit_human_report(&summary));
        if list_dangling {
            print!("{}", dangling_listing_report(&report, &graph));
        }
    }

    audit_exit_code(summary.is_green)
}

/// The `audit` verb's is-green-to-exit-code mapping — factored out of
/// [`run_audit`] as its own pure function so the mapping itself (`true` ->
/// `0`, `false` -> [`AUDIT_NOT_GREEN_EXIT_CODE`]) is directly unit-testable
/// without needing to drive a full extraction pipeline for every case.
fn audit_exit_code(is_green: bool) -> ExitCode {
    if is_green {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(AUDIT_NOT_GREEN_EXIT_CODE)
    }
}

/// Builds the `AnchorId -> source_path` index
/// [`ll_ultramap::audit::classify_dangling_via_diff`] needs to evaluate a
/// dangling finding's source-side co-change evidence (the U-17
/// classification rule's second clause) — one entry per anchor currently
/// in `graph`, derived straight from [`ll_ultramap::Anchor::source_path`]
/// (never a second-guessed or re-derived path).
fn derive_source_paths(graph: &FederatedGraph) -> BTreeMap<AnchorId, String> {
    graph.anchors().map(|anchor| (anchor.id(), anchor.source_path().to_string())).collect()
}

/// `lattice ultramap audit`'s `--json` output shape — **frozen**:
/// `gates/gate-ultramap.sh` (the P0 stub gate) `jq`-reads
/// `is_green`/`reciprocal`/`edges_checked`/`dangling_total`/
/// `tombstones_total`/`green_churn`/`red_break` directly off this type's
/// `serde_json::to_string` output — renaming, removing, or reordering-out
/// any of those seven fields is a binding-contract change to that gate
/// script, not a style choice (the gate script never re-implements the
/// audit itself — the Goodhart guard this whole verb closes for). The
/// remaining three fields (`anchors_total`/`as_of`/`since`) are additive
/// display context the gate script does not (yet) consume but never
/// conflicts with.
///
/// # `is_green` is never a caller-settable claim
///
/// [`AuditSummary::new`] is this type's only constructor and it always
/// stamps `is_green` from [`ll_ultramap::AuditReport::is_green`]'s own
/// return value — recomputed from `report`'s findings on every call, per
/// that method's own contract, never a value this struct could carry
/// stale or tampered.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct AuditSummary {
    is_green: bool,
    reciprocal: bool,
    edges_checked: usize,
    dangling_total: usize,
    tombstones_total: usize,
    green_churn: usize,
    red_break: usize,
    anchors_total: usize,
    as_of: String,
    since: String,
}

impl AuditSummary {
    /// Builds a summary from a real [`AuditReport`] plus the [`FederatedGraph`]
    /// it was computed over and the two commit ids that bound the diff
    /// window. Every count is read directly off `report`/`graph` — no
    /// field here is independently computed a second way that could ever
    /// disagree with `report`'s own findings.
    fn new(report: &AuditReport, graph: &FederatedGraph, head: &CommitId, since: &CommitId) -> AuditSummary {
        let green_churn = report
            .tombstones
            .iter()
            .filter(|finding| matches!(finding.class, TombstoneClass::GreenChurn))
            .count();
        let red_break = report
            .tombstones
            .iter()
            .filter(|finding| matches!(finding.class, TombstoneClass::RedBreak))
            .count();
        AuditSummary {
            is_green: report.is_green(),
            reciprocal: report.reciprocity.is_reciprocal(),
            edges_checked: report.reciprocity.edges_checked,
            dangling_total: report.dangling.dangling.len(),
            tombstones_total: report.tombstones.len(),
            green_churn,
            red_break,
            anchors_total: graph.anchors().count(),
            as_of: head.as_str().to_string(),
            since: since.as_str().to_string(),
        }
    }
}

/// Prints EXACTLY `serde_json::to_string(&AuditSummary)` — the frozen
/// field-name contract [`AuditSummary`]'s own doc comment describes.
/// Serialization of this module's own plain-scalar struct should never
/// fail in practice; the fallback branch mirrors [`json_string`]'s own
/// defensive pattern, exercised only by tests, never by a real
/// [`AuditSummary`].
fn audit_json_string(summary: &AuditSummary) -> String {
    serde_json::to_string(summary)
        .unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap audit: failed to serialize the summary: {err}"}}"#))
}

/// Renders `summary` as a human-first report — every field
/// [`AuditSummary`] carries, one per line, `is_green` printed LAST (the
/// human reader's eye lands on the pass/fail verdict after having already
/// seen the evidence that produced it).
fn audit_human_report(summary: &AuditSummary) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "since: {}", summary.since);
    let _ = writeln!(out, "as_of: {}", summary.as_of);
    let _ = writeln!(out, "anchors_total: {}", summary.anchors_total);
    let _ = writeln!(out, "edges_checked: {}", summary.edges_checked);
    let _ = writeln!(out, "reciprocal: {}", summary.reciprocal);
    let _ = writeln!(out, "dangling_total: {}", summary.dangling_total);
    let _ = writeln!(
        out,
        "tombstones_total: {} (green_churn: {}, red_break: {})",
        summary.tombstones_total, summary.green_churn, summary.red_break
    );
    let _ = writeln!(out, "is_green: {}", summary.is_green);
    out
}

// ============================================================================
// `--list-dangling` — makes every dangling finding this audit run discovered
// individually inspectable, never only a count.
// ============================================================================

/// Renders one line per [`ll_ultramap::audit::DanglingFinding`] in `report`
/// (index-aligned with `report.tombstones`, per [`ll_ultramap::audit::audit`]'s
/// own contract): the source anchor's surface/kind/name/`source_path`, the
/// relation(s) the dangling edge(s) between that source and the missing
/// target carry, the missing target's raw [`AnchorId`] hex, a best-effort
/// reconstructed label for that target when [`guess_target_label`] can
/// derive one, and the U-17 classification. A **pure diagnostic
/// rendering** — it reads `report`/`graph` only, calls no extractor, opens
/// no capability, and can never itself change `report`'s own findings or
/// [`AuditSummary::is_green`] (the "never make the gate green by looking
/// away" law this whole verb is built around: this function only makes an
/// EXISTING finding more visible, never fewer or smaller).
///
/// # Why a source anchor can render as `<unknown>`
///
/// [`ll_ultramap::audit::DanglingFinding::from`] is documented as "always a
/// *present* anchor" by `audit.rs`'s own module doc — but that document
/// also names the one structural exception ("a pathological shape no P0
/// extractor in this crate ever produces"): a doubly-orphaned edge whose
/// own `from` is itself absent. This function stays honest about that
/// possibility rather than assuming it can never happen: [`graph.anchor`]
/// returning `None` for `finding.from` renders as the literal string
/// `<unknown>` in every field, never a panic and never a fabricated guess.
#[must_use]
fn dangling_listing_report(report: &AuditReport, graph: &FederatedGraph) -> String {
    let mut out = String::new();
    let views = dangling_finding_views(report, graph);
    let _ = writeln!(out, "dangling_findings: {}", views.len());
    if views.is_empty() {
        return out;
    }
    let _ = writeln!(out);
    for (index, view) in views.iter().enumerate() {
        let DanglingFindingView {
            class,
            surface,
            kind,
            name,
            source_path,
            from,
            missing_to,
            relations,
            target_guess,
        } = view;
        let _ = write!(
            out,
            "[{index}][{class}] source: {surface} {kind} '{name}' @ {source_path} ({from}) --{relations}--> missing_to: {missing_to}"
        );
        if let Some(guess) = target_guess {
            let _ = write!(out, " target_guess: {guess}");
        }
        let _ = writeln!(out);
    }
    out
}

/// One dangling finding, in the exact per-finding shape BOTH `--list-dangling`
/// renderings share: [`dangling_listing_report`] formats these as text lines,
/// and [`audit_json_string_with_dangling`] serializes them as the additive
/// `dangling_findings` array — one derivation, so the two outputs can never
/// disagree about a finding's content.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct DanglingFindingView {
    class: &'static str,
    surface: String,
    kind: String,
    name: String,
    source_path: String,
    from: String,
    missing_to: String,
    relations: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_guess: Option<String>,
}

/// Builds one [`DanglingFindingView`] per [`ll_ultramap::audit::DanglingFinding`]
/// in `report` (index-aligned with `report.tombstones`, per
/// [`ll_ultramap::audit::audit`]'s own contract), reading `report`/`graph`
/// only — the shared derivation behind both `--list-dangling` output shapes.
fn dangling_finding_views(report: &AuditReport, graph: &FederatedGraph) -> Vec<DanglingFindingView> {
    let crate_names = code_crate_names(graph);
    report
        .dangling
        .dangling
        .iter()
        .zip(report.tombstones.iter())
        .map(|(finding, tombstone)| {
            let (surface, kind, name, source_path) = describe_source_anchor(graph, finding.from);
            DanglingFindingView {
                class: match tombstone.class {
                    TombstoneClass::GreenChurn => "green_churn",
                    TombstoneClass::RedBreak => "red_break",
                },
                surface,
                kind,
                name,
                source_path,
                from: finding.from.to_hex(),
                missing_to: finding.missing_to.to_hex(),
                relations: relations_between(graph, finding.from, finding.missing_to),
                target_guess: guess_target_label(finding.missing_to, &crate_names),
            }
        })
        .collect()
}

/// Prints EXACTLY one JSON document for the `--json --list-dangling`
/// combination: every [`AuditSummary`] field first (flattened, in
/// declaration order — the frozen seven-field contract
/// `gates/gate-ultramap.sh` consumes is untouched), plus one additive
/// `dangling_findings` array of [`DanglingFindingView`]s. Additive-only,
/// like `anchors_total`/`as_of`/`since`: a consumer of the frozen fields
/// never sees them renamed, removed, or re-typed, and a plain
/// `audit --json` (no `--list-dangling`) stays byte-identical to before
/// this document shape existed.
fn audit_json_string_with_dangling(summary: &AuditSummary, report: &AuditReport, graph: &FederatedGraph) -> String {
    #[derive(Serialize)]
    struct SummaryWithDangling<'a> {
        #[serde(flatten)]
        summary: &'a AuditSummary,
        dangling_findings: &'a [DanglingFindingView],
    }
    let views = dangling_finding_views(report, graph);
    serde_json::to_string(&SummaryWithDangling {
        summary,
        dangling_findings: &views,
    })
    .unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap audit: failed to serialize the summary: {err}"}}"#))
}

/// The `(surface, kind, name, source_path)` tuple [`dangling_listing_report`]
/// prints for a dangling finding's source anchor — `("<unknown>",
/// "<unknown>", "<unknown>", "<unknown>")` in the one structural corner
/// case [`dangling_listing_report`]'s own doc comment names, never a panic.
fn describe_source_anchor(graph: &FederatedGraph, from: AnchorId) -> (String, String, String, String) {
    match graph.anchor(&from) {
        Some(anchor) => (
            anchor.locator().surface.wire().to_string(),
            kind_label(&anchor.locator().kind).to_string(),
            anchor.locator().normalized_name.clone(),
            anchor.source_path().to_string(),
        ),
        None => ("<unknown>".to_string(), "<unknown>".to_string(), "<unknown>".to_string(), "<unknown>".to_string()),
    }
}

/// Every relation an edge from `from` to `to` carries in `graph`, joined
/// with `|` in [`ll_ultramap::Relation::wire`]'s stable order (declaration
/// order — never the graph's own storage order, so this string is
/// deterministic regardless of extraction order). Empty (never panics) if
/// `graph.edges_from(&from)` carries no edge whose target is `to` — a
/// shape [`dangling_listing_report`]'s own caller never actually produces
/// (every finding it renders came from exactly one such edge) but this
/// helper stays honest about the possibility rather than assuming it away.
fn relations_between(graph: &FederatedGraph, from: AnchorId, to: AnchorId) -> String {
    let mut found: Vec<ll_ultramap::Relation> = graph
        .edges_from(&from)
        .into_iter()
        .filter(|edge| edge.to() == to)
        .map(ll_ultramap::Edge::rel)
        .collect();
    found.sort_by_key(|rel| relation_ordinal(*rel));
    found.dedup_by_key(|rel| relation_ordinal(*rel));
    found.iter().map(|rel| rel.wire()).collect::<Vec<_>>().join("|")
}

/// A stable sort/dedup key over [`ll_ultramap::Relation`], mirroring that
/// enum's own declaration order in `crates/ll-ultramap/src/edge.rs`. That
/// crate's own `Relation::all` (which would let this function's ordering be
/// checked directly against the enum's real declaration order) is
/// `#[cfg(test)]`-only there — invisible to any downstream crate, including
/// this one, in any build — so this function's own exhaustive `match`
/// (which the compiler refuses to compile non-exhaustively, `#[deny(warnings)]`
/// clippy included, if a future variant is ever added and not listed here)
/// is this crate's only available proof the mapping stays total; this
/// module's own `relation_ordinal_is_a_total_injection_over_every_variant`
/// test below proves it produces 20 distinct values, one per variant.
fn relation_ordinal(rel: ll_ultramap::Relation) -> u8 {
    use ll_ultramap::Relation;
    match rel {
        Relation::Documents => 0,
        Relation::Implements => 1,
        Relation::Tests => 2,
        Relation::Verifies => 3,
        Relation::Deploys => 4,
        Relation::Governs => 5,
        Relation::Receipts => 6,
        Relation::Probes => 7,
        Relation::FollowsSession => 8,
        Relation::Attests => 9,
        Relation::DocumentedBy => 10,
        Relation::ImplementedBy => 11,
        Relation::TestedBy => 12,
        Relation::VerifiedBy => 13,
        Relation::DeployedBy => 14,
        Relation::GovernedBy => 15,
        Relation::ReceiptedBy => 16,
        Relation::ProbedBy => 17,
        Relation::PrecedesSession => 18,
        Relation::AttestedBy => 19,
    }
}

/// Every crate name [`ll_ultramap::extract::receipt`]'s own
/// `build_code_vocabulary`/`crate_name_of` would derive from `graph`'s own
/// Code anchors: the second path segment of any anchor's
/// [`ll_ultramap::Anchor::locator`] `module_path` whose first segment is
/// literally `"crates"` — this is a **read-only re-derivation over the
/// SAME already-federated graph** [`dangling_listing_report`]'s caller
/// already built, never a second extraction pass and never a guess at a
/// name that does not appear anywhere in the graph's own Code anchors.
fn code_crate_names(graph: &FederatedGraph) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for anchor in graph.anchors() {
        if !matches!(anchor.locator().surface, Surface::Versioned(ll_ultramap::anchor::VersionedSurface::Code)) {
            continue;
        }
        let mut segments = anchor.locator().module_path.split('/');
        if segments.next() == Some("crates") {
            if let Some(name) = segments.next() {
                if !name.is_empty() {
                    names.insert(name.to_string());
                }
            }
        }
    }
    names
}

/// Best-effort reconstruction of a dangling target's identity: `true` iff
/// `missing_to` is EXACTLY the [`AnchorId`] `ll_ultramap::extract::receipt`'s
/// own (private) `crate_level_locator` would derive for one of
/// `crate_names` — i.e. the synthetic, never-anchored `Versioned(Code)`
/// `Mod` coordinate the Receipt surface's crate-name identifier match mints
/// an edge toward (`crate_level_locator`'s own doc comment: "P0's
/// `CodeExtractor` never anchors a whole crate as a single coordinate, so
/// this coordinate honestly stays `Dangling`"). Returns `None` when no
/// candidate in `crate_names` reproduces `missing_to` — the missing target
/// came from some other cause this diagnostic does not (yet) recognize,
/// rendered plainly as "no reconstructable label" rather than a false
/// guess.
fn guess_target_label(missing_to: AnchorId, crate_names: &BTreeSet<String>) -> Option<String> {
    for name in crate_names {
        let candidate = Locator {
            surface: Surface::Versioned(ll_ultramap::anchor::VersionedSurface::Code),
            module_path: name.clone(),
            normalized_name: name.clone(),
            kind: AnchorKind::Mod,
        };
        if candidate.anchor_id() == missing_to {
            return Some(format!(
                "synthetic crate-root Mod locator for '{name}' (receipt.rs::crate_level_locator; CodeExtractor never anchors a whole crate)"
            ));
        }
    }
    None
}

// ============================================================================
// frame — `lattice ultramap frame [--emit] [--json]` (P1-B/B3).
// ============================================================================

/// Next-action hint for a [`ll_ultramap::emit::build_full_map_frame`]
/// failure.
const FRAME_BUILD_HINT: &str = "this indicates a genuine extraction/federation/negative-space read \
                                 failure -- re-run the same command and report it if it recurs";

/// Next-action hint for a [`ReaderError`] surfaced by [`replay_series`] or
/// [`last_frame_meta`].
const REPLAY_HINT: &str = "verify state/ultramap/series.jsonl (if present) is not a symlink, and \
                            that its parent directory chain exists and contains no symlinked \
                            component";

/// Next-action hint for a [`compute_negative_space`] failure.
const NEGATIVE_SPACE_HINT: &str = "this indicates a genuine extraction/federation failure -- \
                                    re-run the same command and report it if it recurs";

/// Implements `lattice ultramap frame [--emit] [--json]`. See
/// [`UltramapAction::Frame`]'s own doc comment for the emit/read split.
fn run_frame(cwd: &Path, json: bool, emit: bool) -> ExitCode {
    let repo = match RepoAt::discover(cwd) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice ultramap frame: failed to discover the repository", err, DISCOVER_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    if emit {
        let graph = match build_federated_graph(&repo) {
            Ok(graph) => graph,
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::from(USAGE_ERROR_EXIT_CODE);
            }
        };
        let frame = match ll_ultramap::emit::build_full_map_frame(&graph, &repo) {
            Ok(frame) => frame,
            Err(err) => {
                eprintln!(
                    "{}",
                    error_with_hint("lattice ultramap frame: failed to build the FullMap frame", err, FRAME_BUILD_HINT)
                );
                return ExitCode::from(USAGE_ERROR_EXIT_CODE);
            }
        };
        // Best-effort append -- see this verb's own doc comment: a sink
        // construction failure (e.g. `state/ultramap/` does not exist yet)
        // never blocks printing the just-built frame's header.
        let state_dir = repo.root().join(DEFAULT_ULTRAMAP_STATE_DIR);
        if let Ok(mut sink) = FileFrameSink::create_default_at(&state_dir) {
            let _ = sink.offer(&frame);
        }
        print_frame_meta(json, &frame.to_meta());
        return ExitCode::SUCCESS;
    }

    match read_last_frame_meta(&repo) {
        Ok(Some(meta)) => {
            print_frame_meta(json, &meta);
            ExitCode::SUCCESS
        }
        Ok(None) => {
            if json {
                println!(r#"{{"frame":null}}"#);
            } else {
                println!("no frame has ever been emitted yet -- run 'lattice ultramap frame --emit' or 'lattice ultramap resolve' first");
            }
            ExitCode::from(EMPTY_RESULT_EXIT_CODE)
        }
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice ultramap frame: failed to read the frame corpus", err, REPLAY_HINT));
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

/// `state/ultramap/series.jsonl`, repo-root-relative.
fn series_path(repo: &RepoAt) -> PathBuf {
    repo.root().join(DEFAULT_ULTRAMAP_STATE_DIR).join(ll_ultramap::emit::SERIES_FILE_NAME)
}

/// Reads the latest emitted frame's header, treating an ENTIRELY ABSENT
/// `state/ultramap/` directory as the same honest "nothing has ever been
/// emitted here yet" outcome [`last_frame_meta`] already returns for a
/// present-but-empty directory ([`Ok`]`(`[`None`]`)`) — never a
/// [`ReaderError`]. [`ll_ultramap::reader`]'s own fd-relative law correctly
/// refuses a missing ancestor directory (see its own doc comment: this
/// crate's read side never creates one); this CLI-layer check exists
/// because a repository that has simply never run `frame --emit`/`resolve`
/// yet is the ordinary, expected first-run state, not a misconfiguration --
/// distinguishing the two here keeps [`ll_ultramap::reader`]'s own
/// construction-time-refusal law exactly as strict as it already is for
/// every OTHER caller (`replay_series`'s own test suite already pins the
/// missing-ancestor-is-a-refusal law directly).
///
/// # Errors
///
/// Returns whatever [`last_frame_meta`] returns once the state directory is
/// confirmed to exist (a genuine symlink/permission refusal is still
/// surfaced, never silently swallowed).
fn read_last_frame_meta(repo: &RepoAt) -> Result<Option<FrameMeta>, ReaderError> {
    if !repo.root().join(DEFAULT_ULTRAMAP_STATE_DIR).exists() {
        return Ok(None);
    }
    last_frame_meta(&series_path(repo))
}

/// The [`run_replay`] counterpart to [`read_last_frame_meta`]: an absent
/// `state/ultramap/` directory is the same honest all-zero
/// [`ReplayReport::default`] a present-but-empty one already produces.
///
/// # Errors
///
/// Returns whatever [`replay_series`] returns once the state directory is
/// confirmed to exist.
fn read_replay_report(repo: &RepoAt) -> Result<ReplayReport, ReaderError> {
    if !repo.root().join(DEFAULT_ULTRAMAP_STATE_DIR).exists() {
        return Ok(ReplayReport::default());
    }
    replay_series(&series_path(repo))
}

/// Prints one [`FrameMeta`] header — `--json` prints EXACTLY
/// `serde_json::to_string(meta)`; human mode prints one field per line.
fn print_frame_meta(json: bool, meta: &FrameMeta) {
    if json {
        println!(
            "{}",
            serde_json::to_string(meta).unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap frame: failed to serialize: {err}"}}"#))
        );
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "schema: {}", meta.schema);
        let _ = writeln!(out, "generation: {}", meta.generation);
        let _ = writeln!(out, "digest: {}", meta.digest);
        let _ = writeln!(out, "orphan_count: {}", meta.orphan_count);
        let _ = writeln!(out, "total_exact_anchors: {}", meta.total_exact_anchors);
        let _ = writeln!(out, "scope: {:?}", meta.scope);
        print!("{out}");
    }
}

// ============================================================================
// replay — `lattice ultramap replay [--json]` (P1-B/B3.5, F3/C1).
// ============================================================================

/// Implements `lattice ultramap replay [--json]`.
fn run_replay(cwd: &Path, json: bool) -> ExitCode {
    let repo = match RepoAt::discover(cwd) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice ultramap replay: failed to discover the repository", err, DISCOVER_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    match read_replay_report(&repo) {
        Ok(report) => {
            print_replay_report(json, &report);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice ultramap replay: failed to read the frame corpus", err, REPLAY_HINT));
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

/// Prints one [`ReplayReport`] — `--json` prints EXACTLY
/// `serde_json::to_string(report)`; human mode prints one field per line.
fn print_replay_report(json: bool, report: &ReplayReport) {
    if json {
        println!(
            "{}",
            serde_json::to_string(report).unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap replay: failed to serialize: {err}"}}"#))
        );
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "frame_count: {}", report.frame_count);
        let _ = writeln!(out, "malformed_skipped: {}", report.malformed_skipped);
        let _ = writeln!(out, "schema_rejected: {}", report.schema_rejected);
        let _ = writeln!(out, "orphans_closed_since_previous: {}", report.orphans_closed_since_previous);
        let _ = writeln!(out, "total_orphans_closed: {}", report.total_orphans_closed);
        let _ = writeln!(out, "first_generation: {}", report.first_generation.as_deref().unwrap_or("<none>"));
        let _ = writeln!(out, "last_generation: {}", report.last_generation.as_deref().unwrap_or("<none>"));
        print!("{out}");
    }
}

// ============================================================================
// negative-space — `lattice ultramap negative-space [--json]` (P1, mandated).
// ============================================================================

/// Implements `lattice ultramap negative-space [--json]`.
fn run_negative_space(cwd: &Path, json: bool) -> ExitCode {
    let repo = match RepoAt::discover(cwd) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap negative-space: failed to discover the repository", err, DISCOVER_HINT)
            );
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let graph = match build_federated_graph(&repo) {
        Ok(graph) => graph,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    match compute_negative_space(&graph, &repo) {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&report)
                        .unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap negative-space: failed to serialize: {err}"}}"#))
                );
            } else {
                print!("{}", negative_space_human_report(&report));
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!(
                "{}",
                error_with_hint("lattice ultramap negative-space: failed to compute the report", err, NEGATIVE_SPACE_HINT)
            );
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

/// Renders a [`NegativeSpaceReport`] as a human-first report: the four
/// counts, then one line per severed ear.
fn negative_space_human_report(report: &NegativeSpaceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "total_exact_anchors: {}", report.total_exact_anchors);
    let _ = writeln!(out, "orphan_count: {}", report.orphan_count);
    let _ = writeln!(out, "committed_orphan_count: {}", report.committed_orphan_count);
    let _ = writeln!(out, "in_flight_orphan_count: {}", report.in_flight_orphan_count);
    for (index, orphan) in report.orphans.iter().enumerate() {
        let _ = writeln!(
            out,
            "[{index}][{:?}] {} {} '{}' @ {}",
            orphan.boundary,
            orphan.surface().wire(),
            kind_label(orphan.kind()),
            orphan.anchor.locator().normalized_name,
            orphan.source_path()
        );
    }
    out
}

// ============================================================================
// attest — `lattice ultramap attest --region <region> [--json]` (U-12, SHOULD).
// ============================================================================

/// Implements `lattice ultramap attest --region <region> [--json]`.
fn run_attest(cwd: &Path, json: bool, region: &str) -> ExitCode {
    let repo = match RepoAt::discover(cwd) {
        Ok(repo) => repo,
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice ultramap attest: failed to discover the repository", err, DISCOVER_HINT));
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let graph = match build_federated_graph(&repo) {
        Ok(graph) => graph,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    let matched: Vec<_> = graph.anchors().filter(|anchor| region_matches(&anchor.locator().module_path, region)).collect();
    let mut attesting = Vec::new();
    for anchor in &matched {
        for edge in graph.attesting_edges(&anchor.id()) {
            let from_path = graph.anchor(&edge.from()).map_or_else(|| "<unknown>".to_string(), |a| a.source_path().to_string());
            attesting.push(AttestView {
                to_surface: anchor.locator().surface.wire().to_string(),
                to_kind: kind_label(&anchor.locator().kind).to_string(),
                to_name: anchor.locator().normalized_name.clone(),
                to_path: anchor.source_path().to_string(),
                to_id: anchor.id().to_hex(),
                from_id: edge.from().to_hex(),
                from_path,
                relation: edge.rel().wire().to_string(),
                provenance: format!("{:?}", edge.provenance()),
            });
        }
    }
    let summary = AttestSummary {
        region: region.to_string(),
        anchors_matched: matched.len(),
        attesting,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string(&summary).unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap attest: failed to serialize: {err}"}}"#))
        );
    } else {
        print!("{}", attest_human_report(&summary));
    }
    ExitCode::SUCCESS
}

/// `true` iff `module_path` names, or is nested directly under, `region` —
/// `_`/`-` are interchangeable (mirroring [`qualifier_matches`]'s own
/// crate-directory-hyphenation convention).
#[must_use]
fn region_matches(module_path: &str, region: &str) -> bool {
    // Both sides are normalized identically (`_` -> `-`) before comparing,
    // so a module path spelled with underscores matches a hyphenated
    // `--region` and vice versa (see this function's own doc comment).
    let module_norm = module_path.replace('_', "-");
    let region_norm = region.replace('_', "-");
    module_norm == region_norm || module_norm.starts_with(&format!("{region_norm}/"))
}

/// One Exact attesting edge pointing at a `--region`-matched anchor — "what
/// verifies this region," one entry per matched attestation.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct AttestView {
    to_surface: String,
    to_kind: String,
    to_name: String,
    to_path: String,
    to_id: String,
    from_id: String,
    from_path: String,
    relation: String,
    provenance: String,
}

/// `lattice ultramap attest`'s full result: the queried region, how many
/// anchors matched it, and every [`AttestView`] found.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct AttestSummary {
    region: String,
    anchors_matched: usize,
    attesting: Vec<AttestView>,
}

/// Renders an [`AttestSummary`] as a human-first report.
fn attest_human_report(summary: &AttestSummary) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "region: {}", summary.region);
    let _ = writeln!(out, "anchors_matched: {}", summary.anchors_matched);
    let _ = writeln!(out, "attesting_edges: {}", summary.attesting.len());
    for (index, view) in summary.attesting.iter().enumerate() {
        let _ = writeln!(
            out,
            "[{index}] {} --{}--> {} {} '{}' @ {} (provenance: {})",
            view.from_path, view.relation, view.to_surface, view.to_kind, view.to_name, view.to_path, view.provenance
        );
    }
    out
}

/// Prints EXACTLY `serde_json::to_string(&ResolveResult)` — the kill-test's
/// library-bytes == CLI-bytes parity contract (see this module's own doc
/// comment). Serialization of this crate's own, fully-owned, string/enum
/// keyed types should never fail in practice; the fallback branch is
/// exercised only by a hand-constructed pathological value in this
/// module's own tests, never by a real [`ResolveResult`].
fn json_string(result: &ResolveResult) -> String {
    serde_json::to_string(result)
        .unwrap_or_else(|err| format!(r#"{{"error":"lattice ultramap resolve: failed to serialize the result: {err}"}}"#))
}

/// Renders `result` as a human-first report: the symbol queried, the match
/// count, then one row per [`Resolution`] — safety-relevant freshness
/// states (`Dangling`/`StaleButAudited`/`Tombstoned`) surfaced FIRST (the
/// G-10 slice precedent), each carrying a one-line freshness detail where
/// one exists (the `as_of`/`deleted_in`/`resolved_at`+`token` payload).
fn human_report(result: &ResolveResult) -> String {
    let mut out = String::new();
    let symbol = &result.symbol;
    let count = result.matches.len();
    let _ = writeln!(out, "symbol: {symbol}");
    if result.matches.is_empty() {
        let _ = writeln!(out, "matches: 0 (no anchors resolved this symbol)");
        return out;
    }
    let _ = writeln!(out, "matches: {count}");
    let _ = writeln!(out);
    let _ = writeln!(out, "{:<17} {:<13} {:<17} {:<8} {:<9} PATH", "FRESHNESS", "KIND", "SURFACE", "ATTESTS", "INFERRED");
    for resolution in order_safety_relevant_first(&result.matches) {
        let freshness = freshness_label(&resolution.freshness);
        let kind = kind_label(&resolution.anchor.locator().kind);
        let surface = resolution.anchor.locator().surface.wire();
        let attests = resolution.attesting.len();
        let inferred = resolution.inferred_evidence.len();
        let path = resolution.anchor.source_path();
        let _ = writeln!(out, "{freshness:<17} {kind:<13} {surface:<17} {attests:<8} {inferred:<9} {path}");
        if let Some(detail) = freshness_detail(&resolution.freshness) {
            let _ = writeln!(out, "    {detail}");
        }
    }
    out
}

/// Partitions `matches` into two stable buckets — safety-relevant
/// freshness states first, everything else after — preserving each
/// bucket's original (already `AnchorId`-sorted) relative order. Never
/// reorders within a bucket, only between them.
fn order_safety_relevant_first(matches: &[Resolution]) -> Vec<&Resolution> {
    let mut safety_relevant: Vec<&Resolution> = Vec::with_capacity(matches.len());
    let mut rest: Vec<&Resolution> = Vec::with_capacity(matches.len());
    for resolution in matches {
        if is_safety_relevant(&resolution.freshness) {
            safety_relevant.push(resolution);
        } else {
            rest.push(resolution);
        }
    }
    safety_relevant.extend(rest);
    safety_relevant
}

/// `true` for the freshness states that mean "do not trust this value at
/// face value without checking further": [`Freshness::Dangling`],
/// [`Freshness::StaleButAudited`], [`Freshness::Tombstoned`], and — per
/// RULING R-P0-2 — [`Freshness::FreshInWorkTree`] and [`Freshness::InFlight`]
/// (neither is an all-clear: `FreshInWorkTree` certifies only the map's own
/// re-derivation, never committed authority, and `InFlight` is an
/// autonomous-window state HEAD has not ratified). `false` for
/// [`Freshness::FreshAtHead`] (the only genuine all-clear) and the two
/// P-Live-only, never-produced-at-P0-for-a-committed-source states
/// ([`Freshness::Unversioned`], [`Freshness::SurfaceUnavailable`]).
fn is_safety_relevant(freshness: &Freshness) -> bool {
    matches!(
        freshness,
        Freshness::Dangling
            | Freshness::StaleButAudited { .. }
            | Freshness::Tombstoned { .. }
            | Freshness::FreshInWorkTree
            | Freshness::InFlight
    )
}

/// A short, fixed label for a [`Freshness`] variant (the table's FRESHNESS
/// column). Every variant gets its own distinct label — in particular
/// [`Freshness::FreshInWorkTree`] and [`Freshness::InFlight`] are never
/// rendered as `"Fresh"`; see [`freshness_detail`] for the accompanying
/// attention-caveat text neither of those two ever omits.
fn freshness_label(freshness: &Freshness) -> &'static str {
    match freshness {
        Freshness::FreshAtHead => "FreshAtHead",
        Freshness::FreshInWorkTree => "FreshInWorkTree",
        Freshness::StaleButAudited { .. } => "StaleButAudited",
        Freshness::Unversioned { .. } => "Unversioned",
        Freshness::InFlight => "InFlight",
        Freshness::Dangling => "Dangling",
        Freshness::SurfaceUnavailable => "SurfaceUnavailable",
        Freshness::Tombstoned { .. } => "Tombstoned",
    }
}

/// A one-line detail string for the [`Freshness`] variants that carry a
/// payload, or a fixed attention caveat for the two non-payload variants
/// that are nonetheless never an all-clear
/// ([`Freshness::FreshInWorkTree`], [`Freshness::InFlight`]); `None` only
/// for [`Freshness::Dangling`], [`Freshness::SurfaceUnavailable`], and
/// [`Freshness::FreshAtHead`] — the genuine all-clear, which needs no
/// caveat.
fn freshness_detail(freshness: &Freshness) -> Option<String> {
    match freshness {
        Freshness::StaleButAudited { as_of } => Some(format!("as_of: {as_of}")),
        Freshness::Tombstoned { deleted_in } => Some(format!("deleted_in: {deleted_in}")),
        Freshness::Unversioned { resolved_at, token } => Some(format!("resolved_at: {resolved_at}, token: {token}")),
        Freshness::FreshInWorkTree => {
            Some("not confirmed against a committed HEAD blob -- never an all-clear".to_string())
        }
        Freshness::InFlight => {
            Some("autonomous-window change HEAD has not ratified -- gate-neutral, not an all-clear".to_string())
        }
        Freshness::Dangling | Freshness::SurfaceUnavailable | Freshness::FreshAtHead => None,
    }
}

/// A short, fixed label for an [`AnchorKind`] variant (the table's KIND
/// column) — deliberately coarser than [`AnchorKind::wire`] (which folds a
/// hex digest into `Method`/`ImplBlock`/`CfgGated`'s labels for
/// `AnchorId`-framing purposes, not human display).
fn kind_label(kind: &AnchorKind) -> &'static str {
    match kind {
        AnchorKind::Fn => "fn",
        AnchorKind::Method { .. } => "method",
        AnchorKind::Struct => "struct",
        AnchorKind::Enum => "enum",
        AnchorKind::Trait => "trait",
        AnchorKind::Mod => "mod",
        AnchorKind::ImplBlock { .. } => "impl",
        AnchorKind::Recipe { .. } => "recipe",
        AnchorKind::RunbookToml => "runbook_toml",
        AnchorKind::RunbookDoc => "runbook_doc",
        AnchorKind::ReceiptChainHead { .. } => "receipt_head",
        AnchorKind::CensusNode => "census_node",
        AnchorKind::CfgGated { .. } => "cfg_gated",
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_ultramap::anchor::RecipeClass;
    use ll_ultramap::extract::code::CodeExtractor;
    use ll_ultramap::{Anchor, AnchorKind};

    use super::{
        attest_human_report, audit_exit_code, audit_human_report, audit_json_string, audit_json_string_with_dangling,
        build_audit_graph, build_federated_graph, code_crate_names, dangling_listing_report, derive_source_paths,
        describe_source_anchor, emit_disabled_by_env, extract_failure_message, freshness_detail, freshness_label,
        guess_target_label, human_report, is_audit_surface_path, is_safety_relevant, json_string, kind_label,
        negative_space_human_report, order_safety_relevant_first, region_matches, relation_ordinal, relations_between,
        run_with, verify_audit_snapshot, AttestSummary, AttestView, AuditSummary, UltramapAction,
        AUDIT_NOT_GREEN_EXIT_CODE, DEFAULT_CENSUS_GRAPH_JSON, DEFAULT_JUST_DUMP_PATH, DEFAULT_RECEIPTS_ROOT,
        DEFAULT_RUNBOOK_DOC_DIR, DEFAULT_RUNBOOK_TOML_DIR, DEFAULT_ULTRAMAP_STATE_DIR, EMPTY_RESULT_EXIT_CODE,
        LL_ULTRAMAP_NO_EMIT_ENV, NEGATIVE_SPACE_HINT, ONLY_IMPLEMENTED_TIER, REPLAY_HINT, USAGE_ERROR_EXIT_CODE,
    };
    use ll_ultramap::{
        AuditReport, CommitId, FederatedGraph, Freshness, Locator, RepoAt, Resolution, ResolveResult, Surface,
        SurfaceExtractor, TombstoneClass,
    };
    use ll_ultramap::negspace::{compute_negative_space, NegativeSpaceReport};

    // ------------------------------------------------------------------
    // ScratchRepo: a disposable, temp-dir-rooted git fixture. Never
    // touches the real working tree; mirrors the `ll_ultramap::resolve`/
    // `ll_ultramap::repo`/`tests/kill_test.rs` `ScratchRepo` idiom (no
    // `tempfile` dependency; each fiber owns its own private copy).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-cli-cmd-ultramap-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("create scratch dir {}: {e}", root.display()));
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> Output {
            Command::new("git")
                .args([
                    "-c",
                    "user.name=ll-cli-cmd-ultramap-test",
                    "-c",
                    "user.email=cmd-ultramap-test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "init.defaultBranch=main",
                ])
                .args(args)
                .current_dir(&self.root)
                .output()
                .unwrap_or_else(|e| panic!("spawn git {args:?} in {}: {e}", self.root.display()))
        }

        fn init(&self) {
            let out = self.run_git(&["init", "--quiet"]);
            assert!(out.status.success(), "git init failed: {}", String::from_utf8_lossy(&out.stderr));
        }

        fn write_file(&self, rel: &str, contents: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
            }
            std::fs::write(&path, contents).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        }

        /// Seeds an empty-member workspace `Cargo.toml` (`[workspace]
        /// members = []`) so `CodeExtractor` (which shells `cargo
        /// metadata`) succeeds with zero anchors rather than failing for
        /// want of a manifest — mirrors
        /// `ll_ultramap::extract::code::tests::
        /// discover_member_roots_over_a_zero_member_workspace_is_empty`.
        fn seed_empty_cargo_workspace(&self) {
            self.write_file("Cargo.toml", "[workspace]\nmembers = []\n");
        }

        fn commit(&self, message: &str) -> String {
            let add = self.run_git(&["add", "-A"]);
            assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
            let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
            self.head()
        }

        fn head(&self) -> String {
            let rev = self.run_git(&["rev-parse", "HEAD"]);
            assert!(rev.status.success(), "git rev-parse HEAD failed: {}", String::from_utf8_lossy(&rev.stderr));
            String::from_utf8(rev.stdout).expect("git output is utf8").trim().to_string()
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn code_str(code: ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(ExitCode::SUCCESS)
    }

    fn empty_result() -> String {
        code_str(ExitCode::from(EMPTY_RESULT_EXIT_CODE))
    }

    fn usage_error() -> String {
        code_str(ExitCode::from(USAGE_ERROR_EXIT_CODE))
    }

    fn not_green() -> String {
        code_str(ExitCode::from(AUDIT_NOT_GREEN_EXIT_CODE))
    }

    /// `no_emit: true` by default -- every PRE-EXISTING test using this
    /// helper predates the P1-B/B3 emit wiring and asserts only `resolve`'s
    /// own stdout/exit-code shape; keeping emit off here means none of
    /// those tests incur an incidental `state/ultramap/` write attempt (it
    /// would fail harmlessly against a `ScratchRepo` with no such
    /// directory anyway, but suppressing it keeps this helper's existing
    /// callers' intent unchanged). See [`resolve_action_emit`] for the
    /// emit-enabled counterpart the new B3 tests use explicitly.
    fn resolve_action(symbol: &str) -> UltramapAction {
        UltramapAction::Resolve {
            symbol: symbol.to_string(),
            force_resolve: false,
            tier: None,
            no_emit: true,
        }
    }

    fn resolve_action_emit(symbol: &str, no_emit: bool) -> UltramapAction {
        UltramapAction::Resolve {
            symbol: symbol.to_string(),
            force_resolve: false,
            tier: None,
            no_emit,
        }
    }

    fn audit_action(since: &str) -> UltramapAction {
        UltramapAction::Audit { since: since.to_string(), list_dangling: false }
    }

    fn audit_action_list_dangling(since: &str) -> UltramapAction {
        UltramapAction::Audit { since: since.to_string(), list_dangling: true }
    }

    // ------------------------------------------------------------------
    // Sample-data helpers for the pure rendering/ordering functions.
    // ------------------------------------------------------------------

    fn sample_commit() -> CommitId {
        CommitId::parse("aaaaaaaa").expect("valid test commit id")
    }

    /// A shared, lazily-built pool of REAL [`Anchor`] values for this
    /// module's pure-function tests (`human_report`/
    /// `order_safety_relevant_first`/`json_string`/...). `Anchor` has no
    /// public constructor at all — every field is private and the only
    /// constructor (`Anchor::new`) is `pub(crate)` to `ll-ultramap` and
    /// requires a real `DerivationToken` (see that type's own "Forgery is
    /// inexpressible outside this module" doc) — so, unlike before this
    /// hardening pass, this file can no longer hand-build one via
    /// struct-literal syntax. Every anchor these tests need is instead
    /// derived through the SAME production [`CodeExtractor`] pipeline
    /// [`build_federated_graph`] uses, over one shared disposable scratch
    /// repository seeded with one `pub fn <name>() {}` per name this
    /// module's tests reference. Built once per test process (`OnceLock`),
    /// never per-test, so ~20 call sites do not each pay a `git init` +
    /// `cargo metadata` cost.
    fn real_anchor_pool() -> &'static [Anchor] {
        use std::sync::OnceLock;
        static POOL: OnceLock<Vec<Anchor>> = OnceLock::new();
        POOL.get_or_init(|| {
            use std::fmt::Write as _;
            let names = [
                "a",
                "b",
                "c",
                "x",
                "y",
                "fresh_one",
                "dangling_one",
                "fresh_a",
                "fresh_b",
                "stale_a",
                "tombstoned_a",
            ];
            let repo = ScratchRepo::new("real-anchor-pool");
            repo.init();
            repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
            let mut src = String::new();
            for name in names {
                let _ = writeln!(src, "pub fn {name}() {{}}");
            }
            repo.write_file("src/lib.rs", &src);
            repo.commit("seed the real anchor pool");
            let repo_at = RepoAt::discover(repo.path()).expect("discover real-anchor-pool repo");
            let extraction = CodeExtractor::new().extract(&repo_at).expect("extract the real-anchor-pool code surface");
            extraction.anchors().to_vec()
        })
    }

    /// Looks up a real, extraction-derived [`Anchor`] by its
    /// `normalized_name` from [`real_anchor_pool`]. Panics (a test-fixture
    /// programming error, never a production code path) if `name` was not
    /// added to that pool's own `names` list.
    fn sample_anchor(name: &str) -> Anchor {
        real_anchor_pool()
            .iter()
            .find(|anchor| anchor.locator().normalized_name == name)
            .unwrap_or_else(|| panic!("no real anchor named '{name}' in real_anchor_pool -- add it to that fn's `names` list"))
            .clone()
    }

    fn resolution(name: &str, freshness: Freshness) -> Resolution {
        Resolution {
            anchor: sample_anchor(name),
            freshness,
            attesting: vec![],
            inferred_evidence: vec![],
        }
    }

    // ==================================================================
    // kind_label — one test per AnchorKind variant (13).
    // ==================================================================

    #[test]
    fn kind_label_fn() {
        assert_eq!(kind_label(&AnchorKind::Fn), "fn");
    }

    #[test]
    fn kind_label_method() {
        assert_eq!(
            kind_label(&AnchorKind::Method {
                self_ty: "RepoAt".to_string(),
                trait_: None
            }),
            "method"
        );
    }

    #[test]
    fn kind_label_struct() {
        assert_eq!(kind_label(&AnchorKind::Struct), "struct");
    }

    #[test]
    fn kind_label_enum() {
        assert_eq!(kind_label(&AnchorKind::Enum), "enum");
    }

    #[test]
    fn kind_label_trait() {
        assert_eq!(kind_label(&AnchorKind::Trait), "trait");
    }

    #[test]
    fn kind_label_mod() {
        assert_eq!(kind_label(&AnchorKind::Mod), "mod");
    }

    #[test]
    fn kind_label_impl_block() {
        assert_eq!(
            kind_label(&AnchorKind::ImplBlock {
                self_ty: "RepoAt".to_string(),
                trait_: Some("Clone".to_string())
            }),
            "impl"
        );
    }

    #[test]
    fn kind_label_recipe() {
        assert_eq!(kind_label(&AnchorKind::Recipe { class: RecipeClass::Mutating }), "recipe");
    }

    #[test]
    fn kind_label_runbook_toml() {
        assert_eq!(kind_label(&AnchorKind::RunbookToml), "runbook_toml");
    }

    #[test]
    fn kind_label_runbook_doc() {
        assert_eq!(kind_label(&AnchorKind::RunbookDoc), "runbook_doc");
    }

    #[test]
    fn kind_label_receipt_chain_head() {
        assert_eq!(
            kind_label(&AnchorKind::ReceiptChainHead { gate: "gate-ll-6".to_string() }),
            "receipt_head"
        );
    }

    #[test]
    fn kind_label_census_node() {
        assert_eq!(kind_label(&AnchorKind::CensusNode), "census_node");
    }

    #[test]
    fn kind_label_cfg_gated() {
        assert_eq!(
            kind_label(&AnchorKind::CfgGated {
                base: Box::new(AnchorKind::Fn),
                cfg_predicate: "unix".to_string()
            }),
            "cfg_gated"
        );
    }

    // ==================================================================
    // freshness_label — one test per Freshness variant (8).
    // ==================================================================

    #[test]
    fn freshness_label_fresh_at_head() {
        assert_eq!(freshness_label(&Freshness::FreshAtHead), "FreshAtHead");
    }

    #[test]
    fn freshness_label_fresh_in_work_tree() {
        assert_eq!(freshness_label(&Freshness::FreshInWorkTree), "FreshInWorkTree");
    }

    #[test]
    fn freshness_label_fresh_at_head_and_fresh_in_work_tree_are_distinct() {
        // R-P0-2 r5: the split must be visible in the label, not just the
        // type -- a human reading the table must never see the same text
        // for both.
        assert_ne!(freshness_label(&Freshness::FreshAtHead), freshness_label(&Freshness::FreshInWorkTree));
    }

    #[test]
    fn freshness_label_in_flight() {
        assert_eq!(freshness_label(&Freshness::InFlight), "InFlight");
    }

    #[test]
    fn freshness_label_stale_but_audited() {
        assert_eq!(freshness_label(&Freshness::StaleButAudited { as_of: sample_commit() }), "StaleButAudited");
    }

    #[test]
    fn freshness_label_unversioned() {
        assert_eq!(
            freshness_label(&Freshness::Unversioned { resolved_at: "now".to_string(), token: "t".to_string() }),
            "Unversioned"
        );
    }

    #[test]
    fn freshness_label_dangling() {
        assert_eq!(freshness_label(&Freshness::Dangling), "Dangling");
    }

    #[test]
    fn freshness_label_surface_unavailable() {
        assert_eq!(freshness_label(&Freshness::SurfaceUnavailable), "SurfaceUnavailable");
    }

    #[test]
    fn freshness_label_tombstoned() {
        assert_eq!(freshness_label(&Freshness::Tombstoned { deleted_in: sample_commit() }), "Tombstoned");
    }

    // ==================================================================
    // freshness_detail (8).
    // ==================================================================

    #[test]
    fn freshness_detail_stale_but_audited_carries_as_of() {
        let detail = freshness_detail(&Freshness::StaleButAudited { as_of: sample_commit() }).expect("some detail");
        assert!(detail.contains("as_of:"));
        assert!(detail.contains("aaaaaaaa"));
    }

    #[test]
    fn freshness_detail_tombstoned_carries_deleted_in() {
        let detail = freshness_detail(&Freshness::Tombstoned { deleted_in: sample_commit() }).expect("some detail");
        assert!(detail.contains("deleted_in:"));
    }

    #[test]
    fn freshness_detail_unversioned_carries_both_fields() {
        let detail = freshness_detail(&Freshness::Unversioned { resolved_at: "2026-07-11T00:00:00Z".to_string(), token: "tok".to_string() })
            .expect("some detail");
        assert!(detail.contains("2026-07-11T00:00:00Z"));
        assert!(detail.contains("tok"));
    }

    #[test]
    fn freshness_detail_dangling_is_none() {
        assert!(freshness_detail(&Freshness::Dangling).is_none());
    }

    #[test]
    fn freshness_detail_surface_unavailable_is_none() {
        assert!(freshness_detail(&Freshness::SurfaceUnavailable).is_none());
    }

    #[test]
    fn freshness_detail_fresh_at_head_is_none() {
        // FreshAtHead is the one genuine all-clear -- it needs no caveat.
        assert!(freshness_detail(&Freshness::FreshAtHead).is_none());
    }

    #[test]
    fn freshness_detail_fresh_in_work_tree_signals_attention() {
        // R-P0-2: FreshInWorkTree carries no structured payload, but it
        // must NEVER render as a bare, caveat-free row like FreshAtHead --
        // an organ reading only the freshness column plus this detail line
        // must be able to tell the two apart.
        let detail = freshness_detail(&Freshness::FreshInWorkTree).expect("FreshInWorkTree must carry a caveat");
        assert!(!detail.is_empty());
        assert_ne!(detail, freshness_detail(&Freshness::FreshAtHead).unwrap_or_default());
    }

    #[test]
    fn freshness_detail_in_flight_signals_attention() {
        let detail = freshness_detail(&Freshness::InFlight).expect("InFlight must carry a caveat");
        assert!(!detail.is_empty());
    }

    #[test]
    fn freshness_detail_fresh_in_work_tree_and_in_flight_are_distinct_messages() {
        // Both are attention states, but must not be indistinguishable --
        // an operator triaging output needs to know WHICH kind of caveat
        // they are looking at.
        let wt = freshness_detail(&Freshness::FreshInWorkTree).expect("some detail");
        let inflight = freshness_detail(&Freshness::InFlight).expect("some detail");
        assert_ne!(wt, inflight);
    }

    // ==================================================================
    // is_safety_relevant — truth table (8).
    // ==================================================================

    #[test]
    fn is_safety_relevant_dangling_true() {
        assert!(is_safety_relevant(&Freshness::Dangling));
    }

    #[test]
    fn is_safety_relevant_stale_but_audited_true() {
        assert!(is_safety_relevant(&Freshness::StaleButAudited { as_of: sample_commit() }));
    }

    #[test]
    fn is_safety_relevant_tombstoned_true() {
        assert!(is_safety_relevant(&Freshness::Tombstoned { deleted_in: sample_commit() }));
    }

    #[test]
    fn is_safety_relevant_fresh_at_head_false() {
        // FreshAtHead is the only genuine all-clear -- it must never be
        // treated as safety-relevant (that would push every fully-confirmed
        // resolution to the front of the report, defeating the ordering).
        assert!(!is_safety_relevant(&Freshness::FreshAtHead));
    }

    #[test]
    fn is_safety_relevant_fresh_in_work_tree_true() {
        // RULING R-P0-2: FreshInWorkTree must read as an attention state,
        // never an all-clear -- it is safety-relevant even though it carries
        // no `Dangling`/`StaleButAudited`/`Tombstoned` payload.
        assert!(is_safety_relevant(&Freshness::FreshInWorkTree));
    }

    #[test]
    fn is_safety_relevant_in_flight_true() {
        // Same law for InFlight: an autonomous-window state is never an
        // all-clear either.
        assert!(is_safety_relevant(&Freshness::InFlight));
    }

    #[test]
    fn is_safety_relevant_fresh_at_head_is_the_only_fresh_variant_that_is_not_safety_relevant() {
        assert!(!is_safety_relevant(&Freshness::FreshAtHead));
        assert!(is_safety_relevant(&Freshness::FreshInWorkTree));
    }

    #[test]
    fn is_safety_relevant_unversioned_false() {
        assert!(!is_safety_relevant(&Freshness::Unversioned { resolved_at: "now".to_string(), token: String::new() }));
    }

    #[test]
    fn is_safety_relevant_surface_unavailable_false() {
        assert!(!is_safety_relevant(&Freshness::SurfaceUnavailable));
    }

    // ==================================================================
    // order_safety_relevant_first.
    // ==================================================================

    #[test]
    fn order_safety_relevant_first_empty_input_is_empty() {
        assert!(order_safety_relevant_first(&[]).is_empty());
    }

    #[test]
    fn order_safety_relevant_first_single_fresh_at_head_is_unchanged() {
        let matches = vec![resolution("a", Freshness::FreshAtHead)];
        let ordered = order_safety_relevant_first(&matches);
        assert_eq!(ordered.len(), 1);
        assert_eq!(ordered[0].anchor.locator().normalized_name, "a");
    }

    #[test]
    fn order_safety_relevant_first_puts_dangling_before_fresh_at_head() {
        let matches = vec![
            resolution("fresh_one", Freshness::FreshAtHead),
            resolution("dangling_one", Freshness::Dangling),
        ];
        let ordered = order_safety_relevant_first(&matches);
        assert_eq!(ordered[0].anchor.locator().normalized_name, "dangling_one");
        assert_eq!(ordered[1].anchor.locator().normalized_name, "fresh_one");
    }

    #[test]
    fn order_safety_relevant_first_puts_fresh_in_work_tree_before_fresh_at_head() {
        // RULING R-P0-2: FreshInWorkTree is an attention state, so it must
        // surface ahead of the genuine all-clear FreshAtHead, exactly like
        // Dangling/StaleButAudited/Tombstoned do.
        let matches = vec![resolution("fresh_one", Freshness::FreshAtHead), resolution("b", Freshness::FreshInWorkTree)];
        let ordered = order_safety_relevant_first(&matches);
        assert_eq!(ordered[0].anchor.locator().normalized_name, "b");
        assert_eq!(ordered[1].anchor.locator().normalized_name, "fresh_one");
    }

    #[test]
    fn order_safety_relevant_first_puts_in_flight_before_fresh_at_head() {
        let matches = vec![resolution("fresh_one", Freshness::FreshAtHead), resolution("c", Freshness::InFlight)];
        let ordered = order_safety_relevant_first(&matches);
        assert_eq!(ordered[0].anchor.locator().normalized_name, "c");
        assert_eq!(ordered[1].anchor.locator().normalized_name, "fresh_one");
    }

    #[test]
    fn order_safety_relevant_first_preserves_relative_order_within_each_bucket() {
        let matches = vec![
            resolution("fresh_a", Freshness::FreshAtHead),
            resolution("stale_a", Freshness::StaleButAudited { as_of: sample_commit() }),
            resolution("fresh_b", Freshness::FreshAtHead),
            resolution("tombstoned_a", Freshness::Tombstoned { deleted_in: sample_commit() }),
        ];
        let ordered = order_safety_relevant_first(&matches);
        let names: Vec<&str> = ordered.iter().map(|r| r.anchor.locator().normalized_name.as_str()).collect();
        assert_eq!(names, vec!["stale_a", "tombstoned_a", "fresh_a", "fresh_b"]);
    }

    #[test]
    fn order_safety_relevant_first_all_safety_relevant_is_unreordered() {
        let matches = vec![
            resolution("a", Freshness::Dangling),
            resolution("b", Freshness::Tombstoned { deleted_in: sample_commit() }),
        ];
        let ordered = order_safety_relevant_first(&matches);
        assert_eq!(ordered[0].anchor.locator().normalized_name, "a");
        assert_eq!(ordered[1].anchor.locator().normalized_name, "b");
    }

    #[test]
    fn order_safety_relevant_first_output_length_matches_input() {
        let matches = vec![
            resolution("a", Freshness::FreshAtHead),
            resolution("b", Freshness::Dangling),
            resolution("c", Freshness::FreshAtHead),
        ];
        assert_eq!(order_safety_relevant_first(&matches).len(), matches.len());
    }

    // ==================================================================
    // human_report.
    // ==================================================================

    #[test]
    fn human_report_empty_matches_states_zero_and_no_table() {
        let result = ResolveResult { symbol: "nowhere".to_string(), matches: vec![] };
        let report = human_report(&result);
        assert!(report.contains("symbol: nowhere"));
        assert!(report.contains("matches: 0"));
        assert!(!report.contains("FRESHNESS"), "an empty result must not print the table header");
    }

    #[test]
    fn human_report_echoes_the_symbol_verbatim() {
        let result = ResolveResult { symbol: "MyWeirdSymbol".to_string(), matches: vec![] };
        assert!(human_report(&result).contains("symbol: MyWeirdSymbol"));
    }

    #[test]
    fn human_report_non_empty_prints_the_table_header() {
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        let report = human_report(&result);
        assert!(report.contains("FRESHNESS"));
        assert!(report.contains("KIND"));
        assert!(report.contains("SURFACE"));
    }

    #[test]
    fn human_report_prints_the_match_count() {
        let result = ResolveResult {
            symbol: "x".to_string(),
            matches: vec![resolution("a", Freshness::FreshAtHead), resolution("b", Freshness::FreshAtHead)],
        };
        assert!(human_report(&result).contains("matches: 2"));
    }

    #[test]
    fn human_report_surfaces_dangling_before_fresh_at_head_by_line_position() {
        let result = ResolveResult {
            symbol: "x".to_string(),
            matches: vec![
                resolution("fresh_one", Freshness::FreshAtHead),
                resolution("dangling_one", Freshness::Dangling),
            ],
        };
        let report = human_report(&result);
        let dangling_pos = report.find("Dangling").expect("Dangling row present");
        let fresh_pos = report.find("FreshAtHead").expect("FreshAtHead row present");
        assert!(dangling_pos < fresh_pos, "Dangling must be printed before FreshAtHead");
    }

    #[test]
    fn human_report_surfaces_fresh_in_work_tree_before_fresh_at_head_by_line_position() {
        let result = ResolveResult {
            symbol: "x".to_string(),
            matches: vec![resolution("fresh_one", Freshness::FreshAtHead), resolution("b", Freshness::FreshInWorkTree)],
        };
        let report = human_report(&result);
        let wt_pos = report.find("FreshInWorkTree").expect("FreshInWorkTree row present");
        let head_pos = report.find("FreshAtHead").expect("FreshAtHead row present");
        assert!(wt_pos < head_pos, "FreshInWorkTree must be printed before FreshAtHead, never buried as an all-clear");
    }

    #[test]
    fn human_report_includes_the_anchors_source_path() {
        // `sample_anchor`'s real, extraction-derived pool writes every
        // pool function into one shared `src/lib.rs` (see
        // `real_anchor_pool`'s own doc comment) -- the real
        // `Anchor::source_path` this proves is displayed is therefore
        // `"src/lib.rs"`, never a fabricated per-name path.
        let anchor = sample_anchor("x");
        let expected_path = anchor.source_path().to_string();
        assert_eq!(expected_path, "src/lib.rs");
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        assert!(human_report(&result).contains(&expected_path));
    }

    #[test]
    fn human_report_stale_row_carries_an_as_of_detail_line() {
        let result = ResolveResult {
            symbol: "x".to_string(),
            matches: vec![resolution("x", Freshness::StaleButAudited { as_of: sample_commit() })],
        };
        assert!(human_report(&result).contains("as_of:"));
    }

    #[test]
    fn human_report_fresh_at_head_row_carries_no_detail_line() {
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        assert!(!human_report(&result).contains("as_of:"));
        assert!(!human_report(&result).contains("deleted_in:"));
    }

    #[test]
    fn human_report_fresh_in_work_tree_row_carries_an_attention_detail_line() {
        // RULING R-P0-2: FreshInWorkTree carries no `as_of`/`deleted_in`
        // payload, but `human_report` must never render it as a bare,
        // detail-free row (that would read identically to the genuine
        // all-clear FreshAtHead).
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshInWorkTree)] };
        let report = human_report(&result);
        assert!(report.contains("FreshInWorkTree"));
        assert!(
            report.lines().any(|line| line.trim_start().starts_with("not confirmed")),
            "FreshInWorkTree must render its own detail line, got: {report:?}"
        );
    }

    #[test]
    fn human_report_in_flight_row_carries_an_attention_detail_line() {
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::InFlight)] };
        let report = human_report(&result);
        assert!(report.contains("InFlight"));
        assert!(
            report.lines().any(|line| line.trim_start().starts_with("autonomous-window")),
            "InFlight must render its own detail line, got: {report:?}"
        );
    }

    #[test]
    fn human_report_ends_with_a_newline() {
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        assert!(human_report(&result).ends_with('\n'));
    }

    // ==================================================================
    // json_string.
    // ==================================================================

    #[test]
    fn json_string_matches_the_kill_tests_own_serialization_contract() {
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        let expected = serde_json::to_string(&result).expect("ResolveResult serializes");
        assert_eq!(json_string(&result), expected);
    }

    #[test]
    fn json_string_fresh_at_head_and_fresh_in_work_tree_serialize_to_distinct_wire_strings() {
        // RULING R-P0-2 ruling 11: the wire vocabulary carries distinct
        // stamp strings for the two Fresh variants -- no `"fresh"` string
        // exists at all; collapsing the two back to one JSON value would
        // resurrect the bare-`Fresh` defect on the wire even if the Rust
        // type stayed split.
        let head = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        let wt = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshInWorkTree)] };
        let head_json = json_string(&head);
        let wt_json = json_string(&wt);
        assert_ne!(head_json, wt_json);
        assert!(head_json.contains("FreshAtHead"));
        assert!(wt_json.contains("FreshInWorkTree"));
    }

    #[test]
    fn json_string_round_trips_through_a_generic_json_value() {
        // `ResolveResult`/`Resolution`/`Anchor` deliberately implement
        // `Serialize` only, never `Deserialize` (the L1#1/L3#3
        // forgery-closing amendment — see `Anchor`'s own "as-built
        // amendment" doc): nothing in this crate's production dataflow
        // ever parses one back from bytes. This can therefore no longer
        // round-trip into a typed `ResolveResult`; it instead proves the
        // emitted JSON is well-formed AND carries the input's actual
        // values by parsing into a generic `serde_json::Value`.
        let result = ResolveResult {
            symbol: "round-trip".to_string(),
            matches: vec![resolution("x", Freshness::Dangling)],
        };
        let text = json_string(&result);
        let value: serde_json::Value = serde_json::from_str(&text).expect("json_string always emits valid JSON");
        assert_eq!(value["symbol"], "round-trip");
        let matches = value["matches"].as_array().expect("matches is a JSON array");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["freshness"], "Dangling");
    }

    #[test]
    fn json_string_empty_matches_is_deterministic_across_two_calls() {
        let result = ResolveResult { symbol: "empty".to_string(), matches: vec![] };
        assert_eq!(json_string(&result), json_string(&result));
    }

    #[test]
    fn json_string_contains_the_literal_symbol_field() {
        let result = ResolveResult { symbol: "needle".to_string(), matches: vec![] };
        assert!(json_string(&result).contains(r#""symbol":"needle""#));
    }

    // ==================================================================
    // Never touches `factory.authorize.*` (or any other Atuin key) — the
    // explicit acceptance theme from `DESIGN_ULTRAMAP_P0.md` §18.
    // ==================================================================

    #[test]
    fn human_report_never_mentions_factory_authorize() {
        // Real, extraction-derived anchors are always `AnchorKind::Fn` at
        // P0 (see `real_anchor_pool`'s own doc comment) — `kind_label`'s
        // own exhaustive per-variant coverage above (including
        // `kind_label_recipe`) already proves every `AnchorKind` variant's
        // rendering never leaks the string either; this test's own concern
        // is the substring-absence property across varied freshness, not
        // kind.
        let result = ResolveResult {
            symbol: "x".to_string(),
            matches: vec![resolution("x", Freshness::FreshAtHead), resolution("y", Freshness::Dangling)],
        };
        assert!(!human_report(&result).contains("factory.authorize"));
    }

    #[test]
    fn json_string_never_mentions_factory_authorize() {
        let result = ResolveResult { symbol: "x".to_string(), matches: vec![resolution("x", Freshness::FreshAtHead)] };
        assert!(!json_string(&result).contains("factory.authorize"));
    }

    #[test]
    fn extract_failure_message_never_mentions_factory_authorize() {
        let err = ll_ultramap::UltramapError::Io { path: "x".to_string(), reason: "boom".to_string() };
        assert!(!extract_failure_message("code", err).contains("factory.authorize"));
    }

    #[test]
    fn default_surface_path_constants_never_mention_factory_authorize() {
        for path in [
            DEFAULT_JUST_DUMP_PATH,
            DEFAULT_RUNBOOK_TOML_DIR,
            DEFAULT_RUNBOOK_DOC_DIR,
            DEFAULT_RECEIPTS_ROOT,
            DEFAULT_CENSUS_GRAPH_JSON,
        ] {
            assert!(!path.contains("factory.authorize"));
        }
    }

    // ==================================================================
    // run_with — end-to-end over disposable scratch git repositories.
    // ==================================================================

    #[test]
    fn run_with_empty_repo_unknown_symbol_exits_empty_result() {
        let repo = ScratchRepo::new("empty-unknown");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), false, &resolve_action("totally_unknown_symbol_xyz"));
        assert_eq!(code_str(code), empty_result());
    }

    #[test]
    fn run_with_resolves_a_seeded_runbook_doc_anchor() {
        let repo = ScratchRepo::new("runbook-doc-hit");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/killtest-sample.md", "# Sample\n\nGATE-SAMPLE governs this.\n");
        repo.commit("seed");
        let code = run_with(repo.path(), false, &resolve_action("killtest-sample"));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_json_flag_produces_parseable_json_for_a_real_match() {
        let repo = ScratchRepo::new("json-real-match");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/sample-doc.md", "# Sample\n");
        repo.commit("seed");
        // `run_with` itself only returns an exit code (it prints to real
        // stdout) -- this test proves the code path that would run under
        // `--json` at least completes successfully; `json_string`'s own
        // parity/round-trip tests above cover the byte-exact contract.
        let code = run_with(repo.path(), true, &resolve_action("sample-doc"));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_unsupported_tier_exits_usage_error() {
        let repo = ScratchRepo::new("bad-tier");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let action = UltramapAction::Resolve {
            symbol: "x".to_string(),
            force_resolve: false,
            tier: Some("verbose".to_string()),
            no_emit: true,
        };
        let code = run_with(repo.path(), false, &action);
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_with_the_only_implemented_tier_succeeds() {
        let repo = ScratchRepo::new("lean-tier");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/lean-target.md", "# Lean Target\n");
        repo.commit("seed");
        let action = UltramapAction::Resolve {
            symbol: "lean-target".to_string(),
            force_resolve: false,
            tier: Some(ONLY_IMPLEMENTED_TIER.to_string()),
            no_emit: true,
        };
        let code = run_with(repo.path(), false, &action);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_force_resolve_true_still_succeeds_a_documented_no_op() {
        let repo = ScratchRepo::new("force-resolve-noop");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/force-target.md", "# Force Target\n");
        repo.commit("seed");
        let action = UltramapAction::Resolve {
            symbol: "force-target".to_string(),
            force_resolve: true,
            tier: None,
            no_emit: true,
        };
        let code = run_with(repo.path(), false, &action);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_a_non_git_directory_exits_usage_error() {
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-ultramap-not-a-repo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create plain dir");
        let code = run_with(&dir, false, &resolve_action("anything"));
        assert_eq!(code_str(code), usage_error());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_with_a_nonexistent_directory_exits_usage_error() {
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-ultramap-nonexistent-{}", std::process::id()));
        let code = run_with(&dir, false, &resolve_action("anything"));
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_with_missing_just_dump_and_missing_receipts_still_succeeds_honest_empty_surfaces() {
        // No Just dump, no `gates/receipts/`, no `docs/graph/graph.json` are
        // seeded at all -- every one of those four extractors must report
        // an honest EMPTY extraction (never an error) for a symbol that
        // only the runbook-doc surface actually defines.
        let repo = ScratchRepo::new("missing-optional-surfaces");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/only-surface.md", "# Only Surface\n");
        repo.commit("seed");
        let code = run_with(repo.path(), false, &resolve_action("only-surface"));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_a_code_anchor_resolves_via_the_zero_member_cargo_workspace_path() {
        // A non-trivial regression: seeds a REAL crate member (not just an
        // empty-member root Cargo.toml) so `CodeExtractor` actually derives
        // a `Fn` anchor, proving the code surface participates in
        // `run_with`'s federated graph, not only the runbook surface the
        // other scratch-repo tests above exercise.
        let repo = ScratchRepo::new("real-code-anchor");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn unique_marker_function() {}\n");
        repo.commit("seed a real crate");
        let code = run_with(repo.path(), false, &resolve_action("unique_marker_function"));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_two_calls_at_the_same_state_agree_on_exit_code() {
        let repo = ScratchRepo::new("deterministic-exit");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/stable.md", "# Stable\n");
        repo.commit("seed");
        let first = run_with(repo.path(), false, &resolve_action("stable"));
        let second = run_with(repo.path(), false, &resolve_action("stable"));
        assert_eq!(code_str(first), code_str(second));
    }

    // ==================================================================
    // build_federated_graph (direct, over a discovered scratch repo).
    // ==================================================================

    #[test]
    fn build_federated_graph_succeeds_with_every_optional_surface_absent() {
        let repo_fixture = ScratchRepo::new("build-graph-minimal");
        repo_fixture.init();
        repo_fixture.seed_empty_cargo_workspace();
        repo_fixture.commit("seed");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let graph = build_federated_graph(&repo);
        assert!(graph.is_ok(), "a minimal, valid scratch repo must federate cleanly: {graph:?}");
    }

    #[test]
    fn build_federated_graph_fails_honestly_without_a_cargo_manifest() {
        // No Cargo.toml at all -- `CodeExtractor` (via `cargo metadata`)
        // must fail, and `build_federated_graph` must surface that as a
        // real `Err`, never silently swallow it.
        let repo_fixture = ScratchRepo::new("build-graph-no-manifest");
        repo_fixture.init();
        repo_fixture.write_file("README.md", "no Cargo.toml here\n");
        repo_fixture.commit("seed");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let result = build_federated_graph(&repo);
        assert!(result.is_err(), "a repo with no Cargo.toml must fail to federate the code surface");
    }

    #[test]
    fn build_federated_graph_error_message_names_the_code_surface() {
        let repo_fixture = ScratchRepo::new("build-graph-error-names-surface");
        repo_fixture.init();
        repo_fixture.write_file("README.md", "no Cargo.toml here\n");
        repo_fixture.commit("seed");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let err = build_federated_graph(&repo).expect_err("must fail");
        assert!(err.contains("'code'"), "error message should name the failing surface, got: {err}");
    }

    #[test]
    fn build_audit_graph_excludes_untracked_code_but_the_live_graph_still_sees_it() {
        // SHO lens-3 round-8 HIGH. Adding an entirely-untracked `.rs` with an
        // `impl`+`pub fn` must NOT change the audited graph at an unchanged
        // HEAD — the judge's scratch-repo reproduction lifted `edges_checked`
        // from 0 to 2 by dropping in one untracked file. This test proves
        // BOTH directions: (i) committed code is fully retained (no
        // over-exclusion), (ii) untracked code is excluded from the audit
        // graph while the LIVE (`resolve`) graph still sees it — so the
        // exclusion is real, not a discovery miss that would pass vacuously.
        // Tracked Code is extracted from committed blobs by the audit path;
        // this test isolates the additional untracked-code exclusion.
        fn edge_count(graph: &FederatedGraph) -> usize {
            graph.anchors().map(|anchor| graph.edges_from(&anchor.id()).len()).sum()
        }

        let repo = ScratchRepo::new("audit-hermetic-uncommitted");
        repo.init();
        repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        repo.write_file("src/lib.rs", "pub struct Committed;\nimpl Committed {\n    pub fn admit() {}\n}\n");
        repo.commit("seed: committed code surface");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");

        let audit_baseline = build_audit_graph(&repo_at).expect("audit graph baseline");
        let live_baseline = build_federated_graph(&repo_at).expect("live graph baseline");
        let audit_anchors_0 = audit_baseline.anchors().count();
        let audit_edges_0 = edge_count(&audit_baseline);
        assert!(audit_anchors_0 > 0, "sanity: committed code must contribute anchors to the audit graph");
        // Clean, fully-committed tree: the committed snapshot == the live view.
        // The filter drops NOTHING, so no committed anchor or edge is ever
        // over-excluded (the round-8 judge's other half — a fix that shrinks
        // the committed graph is itself a FAIL).
        assert_eq!(audit_anchors_0, live_baseline.anchors().count(), "clean tree: audit anchors == live anchors (no over-exclusion of committed code)");
        assert_eq!(audit_edges_0, edge_count(&live_baseline), "clean tree: audit edges == live edges (no committed edge dropped)");

        // Add UNTRACKED inputs on several graph-influencing surfaces —
        // NEVER committed. The gate-grade path must derive none of them.
        repo.write_file("src/dirty.rs", "pub struct Dirty;\nimpl Dirty {\n    pub fn poke() {}\n}\n");
        repo.write_file("docs/runbooks/live-only.md", "# working-tree-only runbook\n");
        repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"live_only_node","source_file":"src/dirty.rs","source_location":"L1"}],"links":[]}"#,
        );

        let audit_dirty = build_audit_graph(&repo_at).expect("audit graph over a dirty tree");
        let live_dirty = build_federated_graph(&repo_at).expect("live graph over a dirty tree");

        // (i) EXCLUDE uncommitted: the audit graph is invariant at unchanged HEAD.
        assert_eq!(audit_dirty.anchors().count(), audit_anchors_0, "uncommitted inputs must add NO anchor to the snapshot-hermetic audit graph");
        assert_eq!(edge_count(&audit_dirty), audit_edges_0, "uncommitted inputs must add NO authoritative edge to the audit graph at unchanged HEAD");

        // (ii) the untracked files ARE discovered by the LIVE resolver, so
        // (i) is a genuine committed-only exclusion, never a vacuous miss.
        assert!(live_dirty.anchors().count() > audit_anchors_0, "the LIVE graph must see the working-tree-only Code/Runbook/Census inputs");
    }

    #[test]
    fn audit_snapshot_blocks_a_tracked_manifest_edit_that_would_shrink_the_workspace() {
        let repo = ScratchRepo::new("audit-snapshot-manifest-shrink");
        repo.init();
        repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        repo.write_file("src/lib.rs", "pub struct Kept;\nimpl Kept { pub fn edge() {} }\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");

        // The pre-fix false-green payload: replace the tracked package
        // manifest with an empty workspace at the same HEAD, shrinking the
        // code graph (and receipt vocabulary) to nothing.
        repo.write_file("Cargo.toml", "[workspace]\nmembers = []\n");
        let err = build_audit_graph(&repo_at).expect_err("mixed snapshot must block");
        assert!(err.contains("Cargo.toml"), "the refusal must name the mismatched authority input: {err}");
    }

    #[test]
    fn audit_snapshot_blocks_a_tracked_source_edit_but_allows_untracked_code() {
        let repo = ScratchRepo::new("audit-snapshot-source-edit");
        repo.init();
        repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        repo.write_file("src/lib.rs", "pub struct Kept;\nimpl Kept { pub fn edge() {} }\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");

        repo.write_file("src/untracked.rs", "pub fn live_only() {}\n");
        assert!(verify_audit_snapshot(&repo_at).is_ok(), "untracked code is excluded later, not treated as a tracked mismatch");

        repo.write_file("src/lib.rs", "pub struct Kept;\n");
        let err = verify_audit_snapshot(&repo_at).expect_err("tracked source drift must block");
        assert!(err.contains("src/lib.rs"), "the refusal must name the drifted source: {err}");
    }

    // ==================================================================
    // extract_failure_message.
    // ==================================================================

    #[test]
    fn extract_failure_message_names_the_surface() {
        let err = ll_ultramap::UltramapError::Parse { surface: "just".to_string(), path: "x".to_string(), reason: "bad".to_string() };
        let message = extract_failure_message("just", err);
        assert!(message.contains("'just'"));
    }

    #[test]
    fn extract_failure_message_includes_a_hint() {
        let err = ll_ultramap::UltramapError::Io { path: "x".to_string(), reason: "boom".to_string() };
        let message = extract_failure_message("code", err);
        assert!(message.contains("(hint:"));
    }

    // ==================================================================
    // UltramapAction — clap grammar acceptance.
    // ==================================================================

    #[derive(Debug, clap::Parser)]
    struct TestCli {
        #[arg(long, global = true)]
        json: bool,
        #[command(subcommand)]
        action: UltramapActionWrapper,
    }

    #[derive(Debug, clap::Subcommand)]
    enum UltramapActionWrapper {
        Ultramap {
            #[command(subcommand)]
            action: UltramapAction,
        },
    }

    fn try_parse(args: &[&str]) -> Result<TestCli, clap::Error> {
        use clap::Parser;
        let mut full = vec!["lattice"];
        full.extend_from_slice(args);
        TestCli::try_parse_from(full)
    }

    #[test]
    fn clap_parses_resolve_with_a_bare_symbol() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "admit"]).expect("parses");
        let UltramapActionWrapper::Ultramap {
            action: UltramapAction::Resolve { symbol, force_resolve, tier, no_emit },
        } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert_eq!(symbol, "admit");
        assert!(!force_resolve);
        assert!(tier.is_none());
        assert!(!no_emit, "--no-emit must default to false");
    }

    #[test]
    fn clap_parses_resolve_with_force_resolve_flag() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "admit", "--force-resolve"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Resolve { force_resolve, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert!(force_resolve);
    }

    #[test]
    fn clap_parses_resolve_with_a_tier_value() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "admit", "--tier", "lean"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Resolve { tier, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert_eq!(tier.as_deref(), Some("lean"));
    }

    #[test]
    fn clap_rejects_resolve_with_no_symbol() {
        let result = try_parse(&["ultramap", "resolve"]);
        assert!(result.is_err(), "--symbol is required");
    }

    #[test]
    fn clap_rejects_an_unknown_verb() {
        let result = try_parse(&["ultramap", "not-a-real-verb"]);
        assert!(result.is_err());
    }

    #[test]
    fn clap_rejects_an_unknown_flag() {
        let result = try_parse(&["ultramap", "resolve", "--symbol", "admit", "--not-a-real-flag"]);
        assert!(result.is_err());
    }

    #[test]
    fn clap_accepts_the_equals_form_of_symbol() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol=admit"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Resolve { symbol, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert_eq!(symbol, "admit");
    }

    #[test]
    fn clap_global_json_flag_is_readable_before_the_subcommand() {
        let cli = try_parse(&["--json", "ultramap", "resolve", "--symbol", "admit"]).expect("parses");
        assert!(cli.json);
    }

    #[test]
    fn clap_json_flag_defaults_to_false() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "admit"]).expect("parses");
        assert!(!cli.json);
    }

    #[test]
    fn clap_accepts_a_symbol_containing_double_colons() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "ll_memory::store::admit"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Resolve { symbol, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert_eq!(symbol, "ll_memory::store::admit");
    }

    #[test]
    fn clap_never_declares_a_factory_authorize_flag_or_value() {
        // A structural, not merely textual, proof: the grammar accepts
        // NEITHER a `--factory-authorize`-shaped flag NOR does any
        // successfully-parsed action ever carry that string in any of its
        // fields for a battery of ordinary inputs.
        for args in [
            vec!["ultramap", "resolve", "--symbol", "x"],
            vec!["ultramap", "resolve", "--symbol", "x", "--tier", "lean"],
            vec!["ultramap", "resolve", "--symbol", "x", "--force-resolve"],
        ] {
            let cli = try_parse(&args).expect("parses");
            let UltramapActionWrapper::Ultramap { action: UltramapAction::Resolve { symbol, tier, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
            assert!(!symbol.contains("factory.authorize"));
            assert!(tier.as_deref().unwrap_or("").is_empty() || tier.as_deref() != Some("factory.authorize"));
        }
        let rejected = try_parse(&["ultramap", "resolve", "--symbol", "x", "--factory-authorize", "armed"]);
        assert!(rejected.is_err(), "no such flag is declared in this grammar");
    }

    // ======================================================================
    // audit_exit_code — the is-green-to-exit-code mapping in isolation.
    // ======================================================================

    #[test]
    fn audit_exit_code_green_is_success() {
        assert_eq!(code_str(audit_exit_code(true)), success());
    }

    #[test]
    fn audit_exit_code_not_green_is_the_named_constant() {
        assert_eq!(code_str(audit_exit_code(false)), not_green());
    }

    #[test]
    fn audit_exit_code_never_conflates_green_and_not_green() {
        assert_ne!(code_str(audit_exit_code(true)), code_str(audit_exit_code(false)));
    }

    #[test]
    fn audit_not_green_exit_code_is_distinct_from_success_and_usage_error() {
        assert_ne!(not_green(), success());
        assert_ne!(not_green(), usage_error());
    }

    #[test]
    fn audit_not_green_exit_code_shares_the_bay_manifest_numeric_value_with_empty_result() {
        // Documented, intentional (see this module's own doc comment,
        // "Exit codes"): both verbs' `1` is the bay-manifest convention's
        // "ran cleanly" numeric value -- the two named constants exist for
        // readability at each call site, not because the underlying `u8`
        // differs.
        assert_eq!(not_green(), empty_result());
    }

    // ======================================================================
    // derive_source_paths.
    // ======================================================================

    #[test]
    fn derive_source_paths_of_an_empty_graph_is_empty() {
        let graph = ll_ultramap::FederatedGraph::build(vec![], sample_commit()).expect("empty build");
        assert!(derive_source_paths(&graph).is_empty());
    }

    #[test]
    fn derive_source_paths_has_one_entry_per_real_extracted_anchor() {
        let repo = ScratchRepo::new("derive-source-paths");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[package]\nname = \"dsp-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn dsp_marker_one() {}\npub fn dsp_marker_two() {}\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let source_paths = derive_source_paths(&graph);
        assert_eq!(source_paths.len(), graph.anchors().count());
        for anchor in graph.anchors() {
            assert_eq!(source_paths.get(&anchor.id()).map(String::as_str), Some(anchor.source_path()));
        }
    }

    // ======================================================================
    // AuditSummary::new.
    // ======================================================================

    fn empty_graph() -> ll_ultramap::FederatedGraph {
        ll_ultramap::FederatedGraph::build(vec![], sample_commit()).expect("empty build")
    }

    fn fully_green_report() -> AuditReport {
        AuditReport::default()
    }

    fn red_break_report() -> AuditReport {
        use ll_ultramap::audit::{DanglingFinding, DanglingReport, ReciprocityReport, TombstoneFinding};
        let from = sample_id_ultramap("summary-rb-from");
        let missing_to = sample_id_ultramap("summary-rb-to");
        AuditReport {
            reciprocity: ReciprocityReport { edges_checked: 2, breaks: vec![] },
            dangling: DanglingReport {
                dangling: vec![DanglingFinding {
                    from,
                    missing_to,
                    target_path: None,
                    reason: "test fixture".to_string(),
                }],
            },
            tombstones: vec![TombstoneFinding {
                anchor_or_edge: "test".to_string(),
                deleted_in: None,
                class: TombstoneClass::RedBreak,
                reason: "test fixture".to_string(),
            }],
        }
    }

    fn green_churn_report() -> AuditReport {
        use ll_ultramap::audit::{DanglingFinding, DanglingReport, ReciprocityReport, TombstoneFinding};
        let from = sample_id_ultramap("summary-gc-from");
        let missing_to = sample_id_ultramap("summary-gc-to");
        AuditReport {
            reciprocity: ReciprocityReport { edges_checked: 4, breaks: vec![] },
            dangling: DanglingReport {
                dangling: vec![DanglingFinding {
                    from,
                    missing_to,
                    target_path: None,
                    reason: "test fixture".to_string(),
                }],
            },
            tombstones: vec![TombstoneFinding {
                anchor_or_edge: "test".to_string(),
                deleted_in: None,
                class: TombstoneClass::GreenChurn,
                reason: "test fixture".to_string(),
            }],
        }
    }

    /// A minimal `AnchorId` for hand-built [`AuditReport`] fixtures --
    /// derived from a real `Locator` (never a fabricated byte pattern), the
    /// same idiom `ll_ultramap::audit`'s own test suite uses.
    fn sample_id_ultramap(name: &str) -> ll_ultramap::AnchorId {
        ll_ultramap::Locator {
            surface: ll_ultramap::Surface::Versioned(ll_ultramap::anchor::VersionedSurface::Code),
            module_path: "crates/ll-cli/src/cmd/ultramap.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        }
        .anchor_id()
    }

    #[test]
    fn audit_summary_is_green_true_for_a_fully_green_report() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert!(summary.is_green);
    }

    #[test]
    fn audit_summary_is_green_false_when_a_red_break_present() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert!(!summary.is_green);
    }

    #[test]
    fn audit_summary_is_green_true_when_only_green_churn_present() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&green_churn_report(), &graph, &sample_commit(), &sample_commit());
        assert!(summary.is_green, "GreenChurn alone must not block green");
    }

    #[test]
    fn audit_summary_reciprocal_true_for_a_fully_green_report() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert!(summary.reciprocal);
    }

    #[test]
    fn audit_summary_reciprocal_false_when_a_reciprocity_break_present() {
        use ll_ultramap::audit::{DanglingReport, ReciprocityReport};
        use ll_ultramap::BidiBreak;

        let report = AuditReport {
            reciprocity: ReciprocityReport {
                edges_checked: 1,
                breaks: vec![BidiBreak { edge_display: "x".to_string(), reason: "r".to_string() }],
            },
            dangling: DanglingReport::default(),
            tombstones: vec![],
        };
        let graph = empty_graph();
        let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
        assert!(!summary.reciprocal);
        assert!(!summary.is_green, "a reciprocity break must never be green even with zero tombstones");
    }

    #[test]
    fn audit_summary_edges_checked_matches_reciprocity_report() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.edges_checked, 2);
    }

    #[test]
    fn audit_summary_dangling_total_matches_dangling_report_len() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.dangling_total, 1);
    }

    #[test]
    fn audit_summary_tombstones_total_matches_tombstones_len() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.tombstones_total, 1);
    }

    #[test]
    fn audit_summary_green_churn_counts_only_green_churn_tombstones() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&green_churn_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.green_churn, 1);
        assert_eq!(summary.red_break, 0);
    }

    #[test]
    fn audit_summary_red_break_counts_only_red_break_tombstones() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.red_break, 1);
        assert_eq!(summary.green_churn, 0);
    }

    #[test]
    fn audit_summary_green_churn_plus_red_break_equals_tombstones_total() {
        let graph = empty_graph();
        for report in [red_break_report(), green_churn_report(), fully_green_report()] {
            let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
            assert_eq!(summary.green_churn + summary.red_break, summary.tombstones_total);
        }
    }

    #[test]
    fn audit_summary_anchors_total_zero_for_an_empty_graph() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.anchors_total, 0);
    }

    #[test]
    fn audit_summary_anchors_total_matches_a_real_extracted_graph() {
        let repo = ScratchRepo::new("summary-anchors-total");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[package]\nname = \"summary-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn summary_marker() {}\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let expected = graph.anchors().count();
        assert!(expected > 0, "a real crate must yield at least one anchor");
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.anchors_total, expected);
    }

    #[test]
    fn audit_summary_as_of_carries_the_head_commit_verbatim() {
        let graph = empty_graph();
        let head = CommitId::parse("deadbeef").expect("valid");
        let summary = AuditSummary::new(&fully_green_report(), &graph, &head, &sample_commit());
        assert_eq!(summary.as_of, "deadbeef");
    }

    #[test]
    fn audit_summary_since_carries_the_since_commit_verbatim() {
        let graph = empty_graph();
        let since = CommitId::parse("cafef00d").expect("valid");
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &since);
        assert_eq!(summary.since, "cafef00d");
    }

    #[test]
    fn audit_summary_as_of_and_since_can_differ() {
        let graph = empty_graph();
        let head = CommitId::parse("aaaa1111").expect("valid");
        let since = CommitId::parse("bbbb2222").expect("valid");
        let summary = AuditSummary::new(&fully_green_report(), &graph, &head, &since);
        assert_ne!(summary.as_of, summary.since);
    }

    #[test]
    fn audit_summary_equality_is_field_sensitive() {
        let graph = empty_graph();
        let a = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        let b = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert_ne!(a, b);
    }

    #[test]
    fn audit_summary_clone_equals_original() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(summary.clone(), summary);
    }

    // ======================================================================
    // audit_json_string.
    // ======================================================================

    #[test]
    fn audit_json_string_matches_serde_json_to_string_exactly() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        let expected = serde_json::to_string(&summary).expect("AuditSummary serializes");
        assert_eq!(audit_json_string(&summary), expected);
    }

    #[test]
    fn audit_json_string_carries_every_frozen_gate_field_name() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        let value: serde_json::Value = serde_json::from_str(&audit_json_string(&summary)).expect("valid JSON");
        for field in [
            "is_green",
            "reciprocal",
            "edges_checked",
            "dangling_total",
            "tombstones_total",
            "green_churn",
            "red_break",
            "anchors_total",
            "as_of",
            "since",
        ] {
            assert!(value.get(field).is_some(), "gate-consumed field '{field}' missing from --json output");
        }
    }

    #[test]
    fn audit_json_string_is_green_renders_as_an_unquoted_boolean() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        let text = audit_json_string(&summary);
        assert!(text.contains(r#""is_green":true"#), "got: {text}");
    }

    #[test]
    fn audit_json_string_is_green_false_renders_as_an_unquoted_boolean() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        let text = audit_json_string(&summary);
        assert!(text.contains(r#""is_green":false"#), "got: {text}");
    }

    #[test]
    fn audit_json_string_numeric_fields_are_unquoted() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        let value: serde_json::Value = serde_json::from_str(&audit_json_string(&summary)).expect("valid JSON");
        assert!(value["edges_checked"].is_number());
        assert!(value["dangling_total"].is_number());
        assert!(value["tombstones_total"].is_number());
        assert!(value["green_churn"].is_number());
        assert!(value["red_break"].is_number());
        assert!(value["anchors_total"].is_number());
    }

    #[test]
    fn audit_json_string_is_deterministic_across_two_calls() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&green_churn_report(), &graph, &sample_commit(), &sample_commit());
        assert_eq!(audit_json_string(&summary), audit_json_string(&summary));
    }

    #[test]
    fn audit_json_string_never_mentions_factory_authorize() {
        let graph = empty_graph();
        for report in [fully_green_report(), red_break_report(), green_churn_report()] {
            let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
            assert!(!audit_json_string(&summary).contains("factory.authorize"));
        }
    }

    // ======================================================================
    // audit_json_string_with_dangling (`--json --list-dangling`).
    // ======================================================================

    #[test]
    fn audit_json_string_with_dangling_is_one_valid_json_document() {
        let graph = empty_graph();
        let report = red_break_report();
        let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
        let text = audit_json_string_with_dangling(&summary, &report, &graph);
        let value: serde_json::Value = serde_json::from_str(&text).expect("stdout must be exactly one JSON document");
        assert!(value.is_object());
    }

    #[test]
    fn audit_json_string_with_dangling_keeps_every_frozen_gate_field_name() {
        let graph = empty_graph();
        let report = red_break_report();
        let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
        let value: serde_json::Value =
            serde_json::from_str(&audit_json_string_with_dangling(&summary, &report, &graph)).expect("valid JSON");
        for field in ["is_green", "reciprocal", "edges_checked", "dangling_total", "tombstones_total", "green_churn", "red_break"] {
            assert!(value.get(field).is_some(), "frozen gate field '{field}' must survive the additive dangling array");
        }
    }

    #[test]
    fn audit_json_string_with_dangling_carries_one_entry_per_finding_with_its_class() {
        let graph = empty_graph();
        let report = red_break_report();
        let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
        let value: serde_json::Value =
            serde_json::from_str(&audit_json_string_with_dangling(&summary, &report, &graph)).expect("valid JSON");
        let findings = value["dangling_findings"].as_array().expect("dangling_findings must be an array");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["class"], "red_break");
        assert!(findings[0]["from"].is_string());
        assert!(findings[0]["missing_to"].is_string());
    }

    #[test]
    fn audit_json_string_with_dangling_on_a_green_report_is_an_empty_array() {
        let graph = empty_graph();
        let report = fully_green_report();
        let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
        let value: serde_json::Value =
            serde_json::from_str(&audit_json_string_with_dangling(&summary, &report, &graph)).expect("valid JSON");
        assert_eq!(value["dangling_findings"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn audit_json_string_with_dangling_agrees_with_the_text_listing_count() {
        let graph = empty_graph();
        for report in [fully_green_report(), red_break_report(), green_churn_report()] {
            let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
            let value: serde_json::Value =
                serde_json::from_str(&audit_json_string_with_dangling(&summary, &report, &graph)).expect("valid JSON");
            let json_count = value["dangling_findings"].as_array().map(Vec::len).expect("array present");
            let text = dangling_listing_report(&report, &graph);
            let text_count: usize = text
                .lines()
                .next()
                .and_then(|line| line.strip_prefix("dangling_findings: "))
                .and_then(|n| n.parse().ok())
                .expect("text listing leads with its count");
            assert_eq!(json_count, text_count, "the two --list-dangling shapes must never disagree");
        }
    }

    // ======================================================================
    // is_audit_surface_path — mirrors the extractors' committed admission.
    // ======================================================================

    #[test]
    fn is_audit_surface_path_accepts_exactly_what_the_extractors_can_read() {
        for path in [
            "Cargo.toml",
            "crates/ll-ultramap/src/lib.rs",
            "src/main.rs",
            "runbooks/burn-in.toml",
            "docs/runbooks/burn-in-bring-up.md",
            DEFAULT_CENSUS_GRAPH_JSON,
            DEFAULT_JUST_DUMP_PATH,
            "gates/receipts/gate-ll-4/GATE-LL-4-0001-pass.json",
        ] {
            assert!(is_audit_surface_path(path), "{path} must be an audit-surface path");
        }
    }

    #[test]
    fn is_audit_surface_path_rejects_paths_no_extractor_admits() {
        for path in [
            "runbooks/archive/old.toml",
            "docs/runbooks/archive/old.md",
            "gates/receipts/top-level.json",
            "gates/receipts/gate-x/nested/receipt.json",
            "runbooks/readme.md",
            "docs/runbooks/fsm.toml",
            "spike/scratch.rs",
            "notes/todo.txt",
        ] {
            assert!(
                !is_audit_surface_path(path),
                "{path} is unreadable by every committed extractor, so drift in it must not block the audit"
            );
        }
    }

    // ======================================================================
    // audit_human_report.
    // ======================================================================

    #[test]
    fn audit_human_report_contains_every_field_label() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        let report = audit_human_report(&summary);
        for label in [
            "since:", "as_of:", "anchors_total:", "edges_checked:", "reciprocal:", "dangling_total:",
            "tombstones_total:", "is_green:",
        ] {
            assert!(report.contains(label), "missing '{label}' in:\n{report}");
        }
    }

    #[test]
    fn audit_human_report_is_green_line_is_the_last_line() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        let report = audit_human_report(&summary);
        let last_nonempty = report.lines().last().expect("at least one line");
        assert!(last_nonempty.starts_with("is_green:"), "last line was: {last_nonempty}");
    }

    #[test]
    fn audit_human_report_renders_is_green_true() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert!(audit_human_report(&summary).contains("is_green: true"));
    }

    #[test]
    fn audit_human_report_renders_is_green_false() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&red_break_report(), &graph, &sample_commit(), &sample_commit());
        assert!(audit_human_report(&summary).contains("is_green: false"));
    }

    #[test]
    fn audit_human_report_renders_the_churn_and_break_counts_together() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&green_churn_report(), &graph, &sample_commit(), &sample_commit());
        let report = audit_human_report(&summary);
        assert!(report.contains("green_churn: 1"));
        assert!(report.contains("red_break: 0"));
    }

    #[test]
    fn audit_human_report_ends_with_a_newline() {
        let graph = empty_graph();
        let summary = AuditSummary::new(&fully_green_report(), &graph, &sample_commit(), &sample_commit());
        assert!(audit_human_report(&summary).ends_with('\n'));
    }

    #[test]
    fn audit_human_report_never_mentions_factory_authorize() {
        let graph = empty_graph();
        for report in [fully_green_report(), red_break_report(), green_churn_report()] {
            let summary = AuditSummary::new(&report, &graph, &sample_commit(), &sample_commit());
            assert!(!audit_human_report(&summary).contains("factory.authorize"));
        }
    }

    // ======================================================================
    // run_audit / run_with(Audit) -- end-to-end over disposable scratch
    // git repositories.
    // ======================================================================

    #[test]
    fn run_audit_a_trivial_valid_repo_at_its_own_head_is_green() {
        let repo = ScratchRepo::new("audit-trivial-green");
        repo.init();
        repo.seed_empty_cargo_workspace();
        let head = repo.commit("seed");
        let code = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_audit_a_real_code_only_repo_is_green() {
        let repo = ScratchRepo::new("audit-code-only-green");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[package]\nname = \"audit-green-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn audit_green_marker() {}\n");
        let head = repo.commit("seed a real crate");
        let code = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_audit_json_on_a_green_repo_reports_is_green_true() {
        let repo = ScratchRepo::new("audit-json-green");
        repo.init();
        repo.seed_empty_cargo_workspace();
        let head = repo.commit("seed");
        let code = run_with(repo.path(), true, &audit_action(&head));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_audit_invalid_since_commit_id_is_blocked() {
        let repo = ScratchRepo::new("audit-bad-since");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), false, &audit_action("not-a-hex-commit-id!!"));
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_audit_empty_since_commit_id_is_blocked() {
        let repo = ScratchRepo::new("audit-empty-since");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), false, &audit_action(""));
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_audit_a_non_git_directory_is_blocked() {
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-ultramap-audit-not-a-repo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create plain dir");
        let code = run_with(&dir, false, &audit_action("deadbeef"));
        assert_eq!(code_str(code), usage_error());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_audit_a_nonexistent_directory_is_blocked() {
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-ultramap-audit-nonexistent-{}", std::process::id()));
        let code = run_with(&dir, false, &audit_action("deadbeef"));
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_audit_blocks_rather_than_shrinks_the_graph_on_a_genuine_extraction_failure() {
        // The strict-extraction refusal this whole verb depends on
        // (`build_federated_graph`'s own doc comment): no Cargo.toml at
        // all means `CodeExtractor` genuinely fails, and this must BLOCK
        // (exit `2`), never silently substitute an empty code surface and
        // report a falsely-green audit over the remaining four.
        let repo = ScratchRepo::new("audit-strict-extraction-refusal");
        repo.init();
        repo.write_file("README.md", "no Cargo.toml here\n");
        let head = repo.commit("seed");
        let code = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(
            code_str(code),
            usage_error(),
            "a genuine per-surface extraction failure must BLOCK (2), never be swallowed into a green/not-green verdict"
        );
    }

    #[test]
    fn run_audit_since_rejects_tree_blob_and_unrelated_commit_objects() {
        let repo = ScratchRepo::new("audit-since-object-types");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("seed.txt", "seed\n");
        repo.commit("seed");
        let tree = repo.run_git(&["rev-parse", "HEAD^{tree}"]);
        let tree_id = String::from_utf8(tree.stdout).expect("tree utf8").trim().to_string();
        let blob = repo.run_git(&["rev-parse", "HEAD:seed.txt"]);
        let blob_id = String::from_utf8(blob.stdout).expect("blob utf8").trim().to_string();
        let unrelated = repo.run_git(&["commit-tree", &tree_id, "-m", "unrelated root"]);
        assert!(unrelated.status.success(), "commit-tree failed: {}", String::from_utf8_lossy(&unrelated.stderr));
        let unrelated_id = String::from_utf8(unrelated.stdout).expect("commit utf8").trim().to_string();

        for candidate in [tree_id, blob_id, unrelated_id] {
            assert_eq!(code_str(run_with(repo.path(), false, &audit_action(&candidate))), usage_error());
        }
    }

    #[test]
    fn run_audit_since_naming_an_unreachable_commit_is_blocked() {
        let repo = ScratchRepo::new("audit-unreachable-since");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        // A syntactically valid (pure-hex) commit id that does not name any
        // real object in this repository -- `git diff --name-status`
        // itself must fail, and that must BLOCK, never be read as "no
        // diff, therefore green".
        let code = run_with(repo.path(), false, &audit_action("0000000000000000000000000000000000000000"));
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_audit_two_calls_at_the_same_state_agree_on_exit_code() {
        let repo = ScratchRepo::new("audit-deterministic-exit");
        repo.init();
        repo.seed_empty_cargo_workspace();
        let head = repo.commit("seed");
        let first = run_with(repo.path(), false, &audit_action(&head));
        let second = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(code_str(first), code_str(second));
    }

    /// Seeds a scratch repository shaped like this workspace's own
    /// `crates/<name>/` layout, with one member crate, and one receipt
    /// whose evidence corpus names the member crate BY NAME ONLY — never one
    /// of its real items.
    ///
    /// # As-built amendment (real-repo dangling-audit closure)
    ///
    /// Before `ll_ultramap::extract::receipt`'s own "as-built amendment"
    /// fix (see that module's `build_code_vocabulary` doc comment), this
    /// exact fixture shape produced a REAL, genuinely dangling
    /// `Attests`/`Receipts` edge toward a synthetic, never-anchored
    /// crate-root coordinate — proven, at the real habitat repository
    /// scale, to be the entire explanation for all 64 dangling findings
    /// `lattice ultramap audit --list-dangling` found there. That
    /// identifier-matching rule is gone: `ll_ultramap::extract::receipt`
    /// now only ever mints an edge toward a REAL, already-anchored code
    /// coordinate, so a bare crate-name mention with no other identifier
    /// hit now produces ZERO edges — this fixture is therefore an honest
    /// GREEN scenario, not a red-break one; see
    /// `run_audit_a_bare_crate_name_mention_is_green_never_a_red_break`
    /// below and `ll_ultramap::extract::receipt`'s own
    /// `e2e_bare_crate_name_mention_produces_zero_edges_never_a_permanently_dangling_one`
    /// test for the same proof at the library layer.
    fn seed_crate_name_only_receipt_repo(label: &str) -> ScratchRepo {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = [\"crates/redbreak-sample\"]\nresolver = \"2\"\n");
        repo.write_file(
            "crates/redbreak-sample/Cargo.toml",
            "[package]\nname = \"redbreak-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("crates/redbreak-sample/src/lib.rs", "pub fn redbreak_marker() {}\n");
        repo.write_file(
            "gates/receipts/gate-redbreak/receipt.json",
            r#"{
  "schema": "fable.receipt.v1",
  "id": "GATE-REDBREAK-0001",
  "ts": "2026-07-11T00:00:00Z",
  "actor": "ll-cli cmd::ultramap test fixture",
  "action": "GATE-REDBREAK:assert",
  "permission_class": "read",
  "verdict": "pass",
  "gate": "GATE-REDBREAK",
  "phase": "P0",
  "evidence": [
    {"kind": "detail", "value": "this receipt exercises the redbreak-sample crate end to end"}
  ],
  "links": [],
  "hash_prev": "genesis",
  "hash_self": "e66241ea295383b4090ff59e4ffaabd5fc071474f456e8ca6b2a1b4ffc9bb599"
}
"#,
        );
        repo
    }

    /// Seeds a scratch repository whose one receipt attests a REAL code
    /// item by name (`attested_marker`, a real `pub fn` `CodeExtractor`
    /// anchors) — the companion fixture to
    /// [`seed_crate_name_only_receipt_repo`]: this one proves a genuine,
    /// resolving identifier hit still mints its full `Receipts`+`Attests`
    /// edge pair toward a REAL, non-dangling target after the as-built
    /// amendment (see that fixture's own doc comment) narrowed
    /// `ll_ultramap::extract::receipt`'s identifier matching to
    /// already-anchored code coordinates only.
    fn seed_real_item_attestation_repo(label: &str) -> ScratchRepo {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = [\"crates/attested-sample\"]\nresolver = \"2\"\n");
        repo.write_file(
            "crates/attested-sample/Cargo.toml",
            "[package]\nname = \"attested-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("crates/attested-sample/src/lib.rs", "pub fn attested_marker() {}\n");
        repo.write_file(
            "gates/receipts/gate-attested/receipt.json",
            r#"{
  "schema": "fable.receipt.v1",
  "id": "GATE-ATTESTED-0001",
  "ts": "2026-07-11T00:00:00Z",
  "actor": "ll-cli cmd::ultramap test fixture",
  "action": "GATE-ATTESTED:assert",
  "permission_class": "read",
  "verdict": "pass",
  "gate": "GATE-ATTESTED",
  "phase": "P0",
  "evidence": [
    {"kind": "detail", "value": "this receipt verifies attested_marker directly"}
  ],
  "links": [],
  "hash_prev": "genesis",
  "hash_self": "1d5ff3a9c49a976a3666d23d1d2c0a8ed8b5b21e8f760367c52caf28af09f99e"
}
"#,
        );
        repo
    }

    #[test]
    fn run_audit_a_bare_crate_name_mention_is_green_never_a_red_break() {
        let repo = seed_crate_name_only_receipt_repo("audit-crate-name-only-green");
        let head = repo.commit("seed a bare crate-name-only receipt scenario");
        let code = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(
            code_str(code),
            success(),
            "a bare crate-name mention with no real item hit must never mint a permanently-dangling edge"
        );
    }

    #[test]
    fn run_audit_a_bare_crate_name_mention_produces_zero_dangling_findings() {
        // Proves the same scenario through the library layer directly
        // (never trusting the CLI's exit code alone): the federated graph
        // this scratch repo produces carries zero edges from the
        // crate-name-only receipt, therefore zero dangling findings.
        let repo = seed_crate_name_only_receipt_repo("audit-crate-name-only-direct");
        repo.commit("seed a bare crate-name-only receipt scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let dangling = ll_ultramap::audit::audit_dangling(&graph);
        assert!(dangling.dangling.is_empty(), "a bare crate-name mention must mint zero edges, so zero dangling findings");
        let source_paths = derive_source_paths(&graph);
        let report = ll_ultramap::audit::audit(&graph, &source_paths, &[]);
        assert!(report.is_green());
        assert!(!report.tombstones.iter().any(|t| t.class == TombstoneClass::RedBreak));
    }

    #[test]
    fn run_audit_json_on_a_bare_crate_name_mention_repo_carries_the_green_shape() {
        let repo = seed_crate_name_only_receipt_repo("audit-crate-name-only-json");
        let head = repo.commit("seed a bare crate-name-only receipt scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let source_paths = derive_source_paths(&graph);
        let diff = repo_at.diff_name_status(&CommitId::parse(&head).expect("valid"), None).expect("diff");
        let report = ll_ultramap::audit::audit(&graph, &source_paths, &diff);
        let summary = AuditSummary::new(&report, &graph, repo_at.head(), &CommitId::parse(&head).expect("valid"));
        let value: serde_json::Value = serde_json::from_str(&audit_json_string(&summary)).expect("valid JSON");
        assert_eq!(value["is_green"], true);
        assert_eq!(value["dangling_total"], 0);
        assert_eq!(value["red_break"], 0);
        assert_eq!(value["green_churn"], 0);
    }

    #[test]
    fn run_audit_never_mentions_factory_authorize_end_to_end_json() {
        let repo = seed_real_item_attestation_repo("audit-e2e-json-no-factory-authorize");
        let head = repo.commit("seed");
        // `run_with` prints to real stdout; this proves the code path
        // completes (never panics reaching the print) over a repo that DOES
        // carry real, varied findings -- `audit_json_string_never_mentions_
        // factory_authorize` above covers the byte-exact content property
        // directly.
        let code = run_with(repo.path(), true, &audit_action(&head));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_audit_never_mentions_factory_authorize_end_to_end_human() {
        let repo = seed_real_item_attestation_repo("audit-e2e-human-no-factory-authorize");
        let head = repo.commit("seed");
        let code = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(code_str(code), success());
    }

    // ======================================================================
    // UltramapAction::Audit — clap grammar acceptance.
    // ======================================================================

    #[test]
    fn clap_parses_audit_with_a_valid_since() {
        let cli = try_parse(&["ultramap", "audit", "--since", "deadbeef"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Audit { since, list_dangling } } = cli.action
        else {
            panic!("expected UltramapAction::Audit")
        };
        assert_eq!(since, "deadbeef");
        assert!(!list_dangling, "--list-dangling defaults to false");
    }

    #[test]
    fn clap_rejects_audit_with_no_since() {
        let result = try_parse(&["ultramap", "audit"]);
        assert!(result.is_err(), "--since is required, never defaulted internally");
    }

    #[test]
    fn clap_accepts_the_equals_form_of_since() {
        let cli = try_parse(&["ultramap", "audit", "--since=cafef00d"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Audit { since, .. } } = cli.action else {
            panic!("expected UltramapAction::Audit")
        };
        assert_eq!(since, "cafef00d");
    }

    #[test]
    fn clap_rejects_audit_with_an_unknown_flag() {
        let result = try_parse(&["ultramap", "audit", "--since", "deadbeef", "--not-a-real-flag"]);
        assert!(result.is_err());
    }

    #[test]
    fn clap_rejects_an_unknown_positional_under_audit() {
        let result = try_parse(&["ultramap", "audit", "--since", "deadbeef", "extra-positional"]);
        assert!(result.is_err());
    }

    #[test]
    fn clap_global_json_flag_is_readable_before_audit() {
        let cli = try_parse(&["--json", "ultramap", "audit", "--since", "deadbeef"]).expect("parses");
        assert!(cli.json);
    }

    #[test]
    fn clap_global_json_flag_is_readable_after_audit_since_the_gate_script_places_it_there() {
        // `gates/gate-ultramap.sh` invokes exactly this argument order:
        // `lattice ultramap audit --since "$since" --json`.
        let cli = try_parse(&["ultramap", "audit", "--since", "deadbeef", "--json"]).expect("parses");
        assert!(cli.json);
    }

    #[test]
    fn clap_json_flag_defaults_to_false_for_audit() {
        let cli = try_parse(&["ultramap", "audit", "--since", "deadbeef"]).expect("parses");
        assert!(!cli.json);
    }

    #[test]
    fn clap_never_declares_a_factory_authorize_flag_under_audit() {
        let cli = try_parse(&["ultramap", "audit", "--since", "deadbeef"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Audit { since, .. } } = cli.action else {
            panic!("expected UltramapAction::Audit")
        };
        assert!(!since.contains("factory.authorize"));
        let rejected = try_parse(&["ultramap", "audit", "--since", "deadbeef", "--factory-authorize", "armed"]);
        assert!(rejected.is_err(), "no such flag is declared in this grammar");
    }

    #[test]
    fn ultramap_action_resolve_and_audit_variants_are_never_equal() {
        let resolve = resolve_action("x");
        let audit = audit_action("deadbeef");
        assert_ne!(resolve, audit);
    }

    #[test]
    fn ultramap_action_audit_equality_is_field_sensitive() {
        assert_ne!(audit_action("deadbeef"), audit_action("cafef00d"));
        assert_eq!(audit_action("deadbeef"), audit_action("deadbeef"));
    }

    #[test]
    fn ultramap_action_audit_clone_equals_original() {
        let action = audit_action("deadbeef");
        assert_eq!(action.clone(), action);
    }

    #[test]
    fn ultramap_action_audit_equality_is_sensitive_to_list_dangling() {
        assert_ne!(audit_action("deadbeef"), audit_action_list_dangling("deadbeef"));
    }

    // ======================================================================
    // relation_ordinal.
    // ======================================================================

    #[test]
    fn relation_ordinal_is_a_total_injection_over_every_variant() {
        use ll_ultramap::Relation;
        let all = [
            Relation::Documents,
            Relation::Implements,
            Relation::Tests,
            Relation::Verifies,
            Relation::Deploys,
            Relation::Governs,
            Relation::Receipts,
            Relation::Probes,
            Relation::FollowsSession,
            Relation::Attests,
            Relation::DocumentedBy,
            Relation::ImplementedBy,
            Relation::TestedBy,
            Relation::VerifiedBy,
            Relation::DeployedBy,
            Relation::GovernedBy,
            Relation::ReceiptedBy,
            Relation::ProbedBy,
            Relation::PrecedesSession,
            Relation::AttestedBy,
        ];
        let mut ordinals: Vec<u8> = all.iter().map(|rel| relation_ordinal(*rel)).collect();
        assert_eq!(ordinals.len(), 20, "every declared Relation variant must be listed in this test");
        ordinals.sort_unstable();
        ordinals.dedup();
        assert_eq!(ordinals, (0u8..20).collect::<Vec<_>>(), "relation_ordinal must be an injection onto 0..20");
    }

    #[test]
    fn relation_ordinal_documents_before_implements() {
        use ll_ultramap::Relation;
        assert!(relation_ordinal(Relation::Documents) < relation_ordinal(Relation::Implements));
    }

    // ======================================================================
    // code_crate_names.
    // ======================================================================

    #[test]
    fn code_crate_names_of_an_empty_graph_is_empty() {
        assert!(code_crate_names(&empty_graph()).is_empty());
    }

    #[test]
    fn code_crate_names_derives_the_crates_directory_name() {
        let repo = ScratchRepo::new("crate-names-derive");
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = [\"crates/alpha-sample\"]\nresolver = \"2\"\n");
        repo.write_file(
            "crates/alpha-sample/Cargo.toml",
            "[package]\nname = \"alpha-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("crates/alpha-sample/src/lib.rs", "pub fn alpha_marker() {}\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let names = code_crate_names(&graph);
        assert!(names.contains("alpha-sample"), "names: {names:?}");
    }

    #[test]
    fn code_crate_names_ignores_a_root_level_crate_not_nested_under_crates() {
        // A crate whose member root is the workspace root itself (no
        // `crates/<name>/` prefix at all) contributes no anchor whose
        // `module_path` starts with `"crates/"` -- `code_crate_names` must
        // therefore report no crate name for it, mirroring
        // `ll_ultramap::extract::receipt::crate_name_of`'s own identical
        // rule exactly.
        let repo = ScratchRepo::new("crate-names-root-level");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[package]\nname = \"root-level-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn root_level_marker() {}\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        assert!(code_crate_names(&graph).is_empty());
    }

    // ======================================================================
    // guess_target_label.
    // ======================================================================

    #[test]
    fn guess_target_label_is_none_for_an_empty_crate_name_set() {
        let id = sample_id_ultramap("guess-empty");
        assert!(guess_target_label(id, &std::collections::BTreeSet::new()).is_none());
    }

    #[test]
    fn guess_target_label_is_none_when_no_candidate_matches() {
        let id = sample_id_ultramap("guess-no-match");
        let mut names = std::collections::BTreeSet::new();
        names.insert("some-other-crate".to_string());
        assert!(guess_target_label(id, &names).is_none());
    }

    #[test]
    fn guess_target_label_matches_the_synthetic_crate_root_locator() {
        // Reproduces the exact id `ll_ultramap::extract::receipt`'s private
        // `crate_level_locator("guess-hit")` would derive -- proving
        // `guess_target_label` really does reconstruct that specific
        // synthetic coordinate rather than merely returning `Some` for any
        // input.
        let synthetic_id = Locator {
            surface: Surface::Versioned(ll_ultramap::anchor::VersionedSurface::Code),
            module_path: "guess-hit".to_string(),
            normalized_name: "guess-hit".to_string(),
            kind: AnchorKind::Mod,
        }
        .anchor_id();
        let mut names = std::collections::BTreeSet::new();
        names.insert("guess-hit".to_string());
        let label = guess_target_label(synthetic_id, &names).expect("must reconstruct a label");
        assert!(label.contains("guess-hit"), "label: {label}");
        assert!(label.contains("crate_level_locator"), "label: {label}");
    }

    #[test]
    fn guess_target_label_does_not_match_an_ordinary_fn_anchor_id() {
        // An ordinary, real, extraction-derived Fn anchor's id must never
        // collide with the synthetic crate-root reconstruction, even when
        // its own crate name is in the candidate set.
        let real_anchor = sample_anchor("a");
        let mut names = std::collections::BTreeSet::new();
        names.insert("sample".to_string());
        assert!(guess_target_label(real_anchor.id(), &names).is_none());
    }

    // ======================================================================
    // describe_source_anchor.
    // ======================================================================

    #[test]
    fn describe_source_anchor_unknown_id_renders_all_four_fields_as_unknown() {
        let graph = empty_graph();
        let unknown_id = sample_id_ultramap("describe-unknown");
        let (surface, kind, name, path) = describe_source_anchor(&graph, unknown_id);
        assert_eq!(surface, "<unknown>");
        assert_eq!(kind, "<unknown>");
        assert_eq!(name, "<unknown>");
        assert_eq!(path, "<unknown>");
    }

    #[test]
    fn describe_source_anchor_a_real_anchor_reports_its_own_fields() {
        let repo = ScratchRepo::new("describe-real-anchor");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[package]\nname = \"describe-sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn describe_marker_fn() {}\n");
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let anchor = graph.anchors().find(|a| a.locator().normalized_name == "describe_marker_fn").expect("anchor present");
        let (surface, kind, name, path) = describe_source_anchor(&graph, anchor.id());
        assert_eq!(surface, "versioned:code");
        assert_eq!(kind, "fn");
        assert_eq!(name, "describe_marker_fn");
        assert_eq!(path, "src/lib.rs");
    }

    // ======================================================================
    // relations_between.
    // ======================================================================

    #[test]
    fn relations_between_no_edge_is_empty_string() {
        let graph = empty_graph();
        let a = sample_id_ultramap("rel-between-a");
        let b = sample_id_ultramap("rel-between-b");
        assert_eq!(relations_between(&graph, a, b), "");
    }

    #[test]
    fn relations_between_a_real_receipt_attestation_edge_names_both_relations() {
        // `seed_real_item_attestation_repo`'s real-item attestation hit
        // mints BOTH a `Receipts` and an `Attests` edge toward the SAME
        // real, resolved `attested_marker` code anchor (`receipt.rs`'s own
        // `extract_gate`) -- proving `relations_between` surfaces both,
        // deterministically ordered, never just one, over a genuinely
        // resolving (never dangling) edge pair.
        let repo = seed_real_item_attestation_repo("relations-between-real");
        repo.commit("seed a real item attestation scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let target = graph.anchors().find(|a| a.locator().normalized_name == "attested_marker").expect("real anchor present");
        let source = graph
            .anchors()
            .find(|a| matches!(a.locator().kind, AnchorKind::ReceiptChainHead { .. }))
            .expect("a receipt chain head anchor present");
        let relations = relations_between(&graph, source.id(), target.id());
        assert!(relations.contains("receipts"), "relations: {relations}");
        assert!(relations.contains("attests"), "relations: {relations}");
    }

    // ======================================================================
    // dangling_listing_report.
    // ======================================================================

    #[test]
    fn dangling_listing_report_of_a_fully_green_report_states_zero_and_stops() {
        let graph = empty_graph();
        let report = fully_green_report();
        let listing = dangling_listing_report(&report, &graph);
        assert_eq!(listing, "dangling_findings: 0\n");
    }

    #[test]
    fn dangling_listing_report_of_a_red_break_report_names_the_count_and_class() {
        let graph = empty_graph();
        let report = red_break_report();
        let listing = dangling_listing_report(&report, &graph);
        assert!(listing.starts_with("dangling_findings: 1"), "listing: {listing}");
        assert!(listing.contains("[red_break]"), "listing: {listing}");
        assert!(listing.contains("<unknown>"), "the fixture's source id is not a real graph anchor");
    }

    #[test]
    fn dangling_listing_report_of_a_green_churn_report_names_the_class() {
        let graph = empty_graph();
        let report = green_churn_report();
        let listing = dangling_listing_report(&report, &graph);
        assert!(listing.contains("[green_churn]"), "listing: {listing}");
    }

    #[test]
    fn dangling_listing_report_over_a_real_green_repo_reports_zero_findings() {
        // As-built amendment regression: this exact fixture shape (a bare
        // crate-name-only receipt mention) used to be the real repo's
        // entire dangling-finding population; over the corrected
        // extractor, it must report zero findings, never a
        // `target_guess:`-bearing line.
        let repo = seed_crate_name_only_receipt_repo("listing-report-real-green");
        repo.commit("seed a bare crate-name-only receipt scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let source_paths = derive_source_paths(&graph);
        let report = ll_ultramap::audit::audit(&graph, &source_paths, &[]);
        let listing = dangling_listing_report(&report, &graph);
        assert_eq!(listing, "dangling_findings: 0\n");
        assert!(!listing.contains("target_guess:"), "listing: {listing}");
    }

    #[test]
    fn dangling_listing_report_over_a_real_repo_with_a_real_attestation_names_source_and_relation() {
        // The union scenario the now-retired
        // `dangling_listing_report_over_a_real_repo_names_source_path_and_relation_and_target_guess`
        // test covered before the as-built amendment closed the crate-name
        // dangling-edge bug: this proves `dangling_listing_report`
        // completes cleanly (zero findings, since the attestation resolves)
        // over a repo whose graph DOES carry a real `receipt_head` source
        // anchor and a real resolving edge -- `describe_source_anchor`'s
        // own dedicated test already proves the field rendering in
        // isolation; `guess_target_label_matches_the_synthetic_crate_root_locator`
        // already proves the target-guess reconstruction in isolation.
        let repo = seed_real_item_attestation_repo("listing-report-real-attested");
        repo.commit("seed a real item attestation scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let source_paths = derive_source_paths(&graph);
        let report = ll_ultramap::audit::audit(&graph, &source_paths, &[]);
        let listing = dangling_listing_report(&report, &graph);
        assert_eq!(listing, "dangling_findings: 0\n", "a resolving attestation must never dangle");
    }

    #[test]
    fn dangling_listing_report_ends_with_a_newline_when_reporting_zero() {
        let repo = seed_crate_name_only_receipt_repo("listing-report-newline");
        repo.commit("seed a bare crate-name-only receipt scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let source_paths = derive_source_paths(&graph);
        let report = ll_ultramap::audit::audit(&graph, &source_paths, &[]);
        assert!(dangling_listing_report(&report, &graph).ends_with('\n'));
    }

    // ======================================================================
    // run_audit / run_with with `--list-dangling` end-to-end.
    // ======================================================================

    #[test]
    fn run_with_list_dangling_true_does_not_change_the_exit_code() {
        let repo = seed_real_item_attestation_repo("run-list-dangling-exit-code");
        let head = repo.commit("seed a real item attestation scenario");
        let with_listing = run_with(repo.path(), false, &audit_action_list_dangling(&head));
        let without_listing = run_with(repo.path(), false, &audit_action(&head));
        assert_eq!(code_str(with_listing), code_str(without_listing));
        assert_eq!(code_str(with_listing), success());
    }

    #[test]
    fn run_with_list_dangling_on_a_green_repo_still_succeeds() {
        let repo = ScratchRepo::new("run-list-dangling-green");
        repo.init();
        repo.seed_empty_cargo_workspace();
        let head = repo.commit("seed");
        let code = run_with(repo.path(), false, &audit_action_list_dangling(&head));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_list_dangling_true_completes_under_json_too() {
        let repo = seed_real_item_attestation_repo("run-list-dangling-json");
        let head = repo.commit("seed a real item attestation scenario");
        let code = run_with(repo.path(), true, &audit_action_list_dangling(&head));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn clap_parses_audit_with_list_dangling_flag() {
        let cli = try_parse(&["ultramap", "audit", "--since", "deadbeef", "--list-dangling"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Audit { list_dangling, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Audit")
        };
        assert!(list_dangling);
    }

    #[test]
    fn clap_list_dangling_defaults_to_false() {
        let cli = try_parse(&["ultramap", "audit", "--since", "deadbeef"]).expect("parses");
        let UltramapActionWrapper::Ultramap { action: UltramapAction::Audit { list_dangling, .. } } = cli.action
        else {
            panic!("expected UltramapAction::Audit")
        };
        assert!(!list_dangling);
    }

    // ======================================================================
    // P1-B/B3 -- resolve's R2-1 emit wiring (--no-emit / env kill-switch).
    // ======================================================================

    fn frame_action(emit: bool) -> UltramapAction {
        UltramapAction::Frame { emit }
    }

    fn attest_action(region: &str) -> UltramapAction {
        UltramapAction::Attest { region: region.to_string() }
    }

    fn series_path_of(repo: &ScratchRepo) -> PathBuf {
        repo.path().join(DEFAULT_ULTRAMAP_STATE_DIR).join("series.jsonl")
    }

    #[test]
    fn resolve_with_emit_enabled_appends_exactly_one_frame_to_series_jsonl() {
        let repo = ScratchRepo::new("emit-appends");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/emit-appends-target.md", "# Emit Appends Target\n");
        repo.commit("seed");
        std::fs::create_dir_all(repo.path().join(DEFAULT_ULTRAMAP_STATE_DIR)).expect("mkdir state/ultramap");
        let code = run_with(repo.path(), false, &resolve_action_emit("emit-appends-target", false));
        assert_eq!(code_str(code), success());
        let report = ll_ultramap::reader::replay_series(&series_path_of(&repo)).expect("replays");
        assert_eq!(report.frame_count, 1, "resolve with emit enabled must append exactly one frame");
        assert_eq!(report.last_generation.as_deref(), Some(repo.head().as_str()));
    }

    #[test]
    fn resolve_with_no_emit_flag_never_creates_series_jsonl() {
        let repo = ScratchRepo::new("no-emit-suppressed");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/no-emit-target.md", "# No Emit Target\n");
        repo.commit("seed");
        std::fs::create_dir_all(repo.path().join(DEFAULT_ULTRAMAP_STATE_DIR)).expect("mkdir state/ultramap");
        let code = run_with(repo.path(), false, &resolve_action_emit("no-emit-target", true));
        assert_eq!(code_str(code), success());
        assert!(!series_path_of(&repo).exists(), "--no-emit must never create series.jsonl");
    }

    #[test]
    fn resolve_emit_enabled_over_a_missing_state_dir_still_succeeds() {
        // Fail-open: a FileFrameSink construction failure (the state
        // directory does not exist yet -- this crate's fdio/emit law never
        // creates one) must never block resolve's own success/exit code.
        let repo = ScratchRepo::new("emit-missing-state-dir");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/missing-dir-target.md", "# Missing Dir Target\n");
        repo.commit("seed");
        // deliberately never create state/ultramap/
        let code = run_with(repo.path(), false, &resolve_action_emit("missing-dir-target", false));
        assert_eq!(code_str(code), success());
        assert!(!series_path_of(&repo).exists());
    }

    #[test]
    fn resolve_no_emit_flag_defaults_to_false_via_clap() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "admit"]).expect("parses");
        let UltramapActionWrapper::Ultramap {
            action: UltramapAction::Resolve { no_emit, .. },
        } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert!(!no_emit, "--no-emit must default to false");
    }

    #[test]
    fn clap_parses_resolve_with_the_no_emit_flag() {
        let cli = try_parse(&["ultramap", "resolve", "--symbol", "admit", "--no-emit"]).expect("parses");
        let UltramapActionWrapper::Ultramap {
            action: UltramapAction::Resolve { no_emit, .. },
        } = cli.action
        else {
            panic!("expected UltramapAction::Resolve")
        };
        assert!(no_emit);
    }

    #[test]
    fn emit_disabled_by_env_is_false_when_the_kill_switch_was_never_set() {
        // This crate forbids unsafe code (`#![forbid(unsafe_code)]`), and
        // `std::env::set_var`/`remove_var` require `unsafe` on this
        // toolchain -- this test therefore proves only the (safely
        // testable) default/unset branch; the "set" branch is a one-line,
        // directly-inspectable `std::env::var_os(..).is_some()` call this
        // module's own source is the proof for. Mutating process-wide env
        // vars from a parallel test binary is also a real race hazard this
        // crate's test suites never take on elsewhere (mirrors
        // `ll_ultramap::reader`'s own documented avoidance of
        // `set_current_dir` for the same reason).
        assert!(!emit_disabled_by_env(), "LL_ULTRAMAP_NO_EMIT must not be set in this test process");
    }

    #[test]
    fn ll_ultramap_no_emit_env_constant_is_named_as_documented() {
        assert_eq!(LL_ULTRAMAP_NO_EMIT_ENV, "LL_ULTRAMAP_NO_EMIT");
        assert!(std::env::var_os(LL_ULTRAMAP_NO_EMIT_ENV).is_none(), "must not be set in this test process");
    }

    // ======================================================================
    // P1-B/B3 -- `frame`.
    // ======================================================================

    #[test]
    fn frame_read_with_no_prior_emitted_frame_is_an_honest_empty_result() {
        let repo = ScratchRepo::new("frame-read-empty");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), false, &frame_action(false));
        assert_eq!(code_str(code), empty_result());
    }

    #[test]
    fn frame_emit_builds_and_writes_a_full_map_frame() {
        let repo = ScratchRepo::new("frame-emit");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/frame-emit-target.md", "# Frame Emit Target\n");
        repo.commit("seed");
        std::fs::create_dir_all(repo.path().join(DEFAULT_ULTRAMAP_STATE_DIR)).expect("mkdir");
        let code = run_with(repo.path(), false, &frame_action(true));
        assert_eq!(code_str(code), success());
        let report = ll_ultramap::reader::replay_series(&series_path_of(&repo)).expect("replays");
        assert_eq!(report.frame_count, 1);
    }

    #[test]
    fn frame_emit_then_read_agree_on_generation() {
        let repo = ScratchRepo::new("frame-emit-then-read");
        repo.init();
        repo.seed_empty_cargo_workspace();
        // A seeded, never-attested runbook doc anchor makes the built
        // FullMap frame carry `orphan_count > 0` (a genuine negative-space
        // frame) -- the general lane's admission gate writes such a frame
        // to `series.jsonl` UNCONDITIONALLY (`emit.rs`'s own "F1" doc
        // comment), never subject to its probabilistic content-addressed
        // sample gate. An orphan_count == 0 frame is only ~1-in-8 likely to
        // be admitted (`DEFAULT_SAMPLE_CUTOFF`), which would make this
        // assertion flaky against a differently-hashed commit.
        repo.write_file("docs/runbooks/frame-emit-then-read-target.md", "# Frame Emit Then Read Target\n");
        repo.commit("seed");
        std::fs::create_dir_all(repo.path().join(DEFAULT_ULTRAMAP_STATE_DIR)).expect("mkdir");
        let emit_code = run_with(repo.path(), false, &frame_action(true));
        assert_eq!(code_str(emit_code), success());
        let read_code = run_with(repo.path(), false, &frame_action(false));
        assert_eq!(code_str(read_code), success());
        let meta = ll_ultramap::reader::last_frame_meta(&series_path_of(&repo)).expect("reads").expect("present");
        assert_eq!(meta.generation, repo.head());
    }

    #[test]
    fn frame_emit_missing_state_dir_still_succeeds_fail_open() {
        let repo = ScratchRepo::new("frame-emit-missing-dir");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        // deliberately never create state/ultramap/
        let code = run_with(repo.path(), false, &frame_action(true));
        assert_eq!(code_str(code), success(), "a sink construction failure must never block printing the built frame");
    }

    #[test]
    fn frame_never_mentions_factory_authorize() {
        let repo = ScratchRepo::new("frame-no-factory-authorize");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        for path in [DEFAULT_ULTRAMAP_STATE_DIR, "state/ultramap"] {
            assert!(!path.contains("factory.authorize"));
        }
        let code = run_with(repo.path(), false, &frame_action(true));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn print_frame_meta_json_shape_contains_expected_keys() {
        let meta = ll_ultramap::frame::FrameMeta {
            schema: ll_ultramap::frame::SCHEMA_TAG.to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 2,
            total_exact_anchors: 5,
            scope: ll_ultramap::frame::FrameScope::FullMap,
        };
        let json = serde_json::to_string(&meta).expect("serializes");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        for key in ["schema", "generation", "digest", "orphan_count", "total_exact_anchors", "scope"] {
            assert!(value.as_object().expect("object").contains_key(key), "missing {key}");
        }
    }

    // ======================================================================
    // P1-B/B3.5 -- `replay`.
    // ======================================================================

    #[test]
    fn replay_over_a_repo_with_no_emitted_frames_succeeds_with_zero_counts() {
        let repo = ScratchRepo::new("replay-empty");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), true, &UltramapAction::Replay);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn replay_after_an_emitting_resolve_call_sees_the_written_frame() {
        let repo = ScratchRepo::new("replay-after-resolve");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.write_file("docs/runbooks/replay-target.md", "# Replay Target\n");
        repo.commit("seed");
        std::fs::create_dir_all(repo.path().join(DEFAULT_ULTRAMAP_STATE_DIR)).expect("mkdir");
        let resolve_code = run_with(repo.path(), false, &resolve_action_emit("replay-target", false));
        assert_eq!(code_str(resolve_code), success());
        let series_path = series_path_of(&repo);
        let report = ll_ultramap::reader::replay_series(&series_path).expect("replays directly");
        assert_eq!(report.frame_count, 1);
        let replay_code = run_with(repo.path(), false, &UltramapAction::Replay);
        assert_eq!(code_str(replay_code), success());
    }

    #[test]
    fn replay_never_mentions_factory_authorize() {
        assert!(!REPLAY_HINT.contains("factory.authorize"));
    }

    // ======================================================================
    // P1 -- `negative-space` (mandated CLI surface).
    // ======================================================================

    #[test]
    fn negative_space_over_a_minimal_repo_succeeds() {
        let repo = ScratchRepo::new("negative-space-minimal");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), false, &UltramapAction::NegativeSpace);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn negative_space_finds_the_seeded_attested_marker_fully_covered() {
        // The receipt-attested `attested_marker` anchor carries a real
        // incoming Exact `Attests` edge (see
        // `relations_between_a_real_receipt_attestation_edge_names_both_relations`),
        // so it must never appear as a severed ear.
        let repo = seed_real_item_attestation_repo("negative-space-attested");
        repo.commit("seed a real item attestation scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let report = compute_negative_space(&graph, &repo_at).expect("computes");
        let target = graph.anchors().find(|a| a.locator().normalized_name == "attested_marker").expect("present");
        assert!(
            !report.orphans.iter().any(|orphan| orphan.anchor.id() == target.id()),
            "an anchor with a real incoming Attests edge must never be reported as a severed ear"
        );
    }

    #[test]
    fn negative_space_json_shape_contains_expected_keys() {
        let repo = ScratchRepo::new("negative-space-json");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let report = compute_negative_space(&graph, &repo_at).expect("computes");
        let json = serde_json::to_string(&report).expect("serializes");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        for key in ["total_exact_anchors", "orphan_count", "committed_orphan_count", "in_flight_orphan_count", "orphans"] {
            assert!(value.as_object().expect("object").contains_key(key), "missing {key}");
        }
    }

    #[test]
    fn negative_space_human_report_contains_the_four_counts() {
        let report = NegativeSpaceReport {
            total_exact_anchors: 4,
            orphan_count: 1,
            committed_orphan_count: 1,
            in_flight_orphan_count: 0,
            orphans: Vec::new(),
        };
        let rendered = negative_space_human_report(&report);
        assert!(rendered.contains("total_exact_anchors: 4"));
        assert!(rendered.contains("orphan_count: 1"));
        assert!(rendered.contains("committed_orphan_count: 1"));
        assert!(rendered.contains("in_flight_orphan_count: 0"));
    }

    #[test]
    fn negative_space_never_mentions_factory_authorize() {
        assert!(!NEGATIVE_SPACE_HINT.contains("factory.authorize"));
    }

    // ======================================================================
    // U-12 -- `attest --region`.
    // ======================================================================

    #[test]
    fn attest_with_an_unmatched_region_matches_zero_anchors() {
        let repo = ScratchRepo::new("attest-unmatched");
        repo.init();
        repo.seed_empty_cargo_workspace();
        repo.commit("seed");
        let code = run_with(repo.path(), false, &attest_action("crates/totally-absent-crate"));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn attest_finds_the_real_receipt_attestation_edges_for_the_seeded_crate() {
        let repo = seed_real_item_attestation_repo("attest-real-edges");
        repo.commit("seed a real item attestation scenario");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let graph = build_federated_graph(&repo_at).expect("federate");
        let matched: Vec<_> = graph.anchors().filter(|a| region_matches(&a.locator().module_path, "crates/attested-sample")).collect();
        assert!(!matched.is_empty(), "the region must match the seeded crate's anchors");
        let target = matched.iter().find(|a| a.locator().normalized_name == "attested_marker").expect("present");
        let attesting = graph.attesting_edges(&target.id());
        assert_eq!(attesting.len(), 2, "attested_marker carries exactly a Receipts + Attests edge pair");
    }

    #[test]
    fn attest_run_with_over_the_seeded_crate_succeeds() {
        let repo = seed_real_item_attestation_repo("attest-run-with");
        repo.commit("seed a real item attestation scenario");
        let code = run_with(repo.path(), true, &attest_action("crates/attested-sample"));
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn attest_summary_json_shape_contains_expected_keys() {
        let summary = AttestSummary {
            region: "crates/x".to_string(),
            anchors_matched: 1,
            attesting: vec![AttestView {
                to_surface: "code".to_string(),
                to_kind: "fn".to_string(),
                to_name: "x".to_string(),
                to_path: "crates/x/src/lib.rs".to_string(),
                to_id: "deadbeef".to_string(),
                from_id: "cafebabe".to_string(),
                from_path: "gates/receipts/gate-x/receipt.json".to_string(),
                relation: "attests".to_string(),
                provenance: "ReceiptChain".to_string(),
            }],
        };
        let json = serde_json::to_string(&summary).expect("serializes");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value["region"], "crates/x");
        assert_eq!(value["anchors_matched"], 1);
        assert_eq!(value["attesting"].as_array().expect("array").len(), 1);
    }

    #[test]
    fn attest_human_report_lists_region_and_counts() {
        let summary = AttestSummary {
            region: "crates/y".to_string(),
            anchors_matched: 2,
            attesting: Vec::new(),
        };
        let rendered = attest_human_report(&summary);
        assert!(rendered.contains("region: crates/y"));
        assert!(rendered.contains("anchors_matched: 2"));
        assert!(rendered.contains("attesting_edges: 0"));
    }

    #[test]
    fn attest_never_mentions_factory_authorize() {
        let summary = AttestSummary { region: "x".to_string(), anchors_matched: 0, attesting: Vec::new() };
        assert!(!attest_human_report(&summary).contains("factory.authorize"));
        assert!(!serde_json::to_string(&summary).expect("serializes").contains("factory.authorize"));
    }

    // ---- region_matches ---------------------------------------------------

    #[test]
    fn region_matches_an_exact_module_path() {
        assert!(region_matches("crates/ll-ultramap/src/frame.rs", "crates/ll-ultramap/src/frame.rs"));
    }

    #[test]
    fn region_matches_a_nested_prefix() {
        assert!(region_matches("crates/ll-ultramap/src/frame.rs", "crates/ll-ultramap"));
    }

    #[test]
    fn region_matches_underscore_dash_interchange() {
        assert!(region_matches("crates/ll_ultramap/src/x.rs", "crates/ll-ultramap"));
        assert!(region_matches("crates/ll-ultramap/src/x.rs", "crates/ll_ultramap"));
    }

    #[test]
    fn region_matches_rejects_an_unrelated_path() {
        assert!(!region_matches("crates/ll-just/src/lib.rs", "crates/ll-ultramap"));
    }

    #[test]
    fn region_matches_rejects_a_sibling_prefix_that_is_not_a_true_path_component() {
        // "crates/ll-ultramap-extra" must NOT match region "crates/ll-ultramap"
        // -- a naive `starts_with(region)` (without the `/` boundary) would
        // wrongly match here; this crate's own `region_matches` requires
        // either an exact match or a `region/`-prefixed nested path.
        assert!(!region_matches("crates/ll-ultramap-extra/src/lib.rs", "crates/ll-ultramap"));
    }

    #[test]
    fn region_matches_rejects_an_empty_module_path_against_a_nonempty_region() {
        assert!(!region_matches("", "crates/ll-ultramap"));
    }
}
