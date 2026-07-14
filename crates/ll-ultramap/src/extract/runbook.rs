//! `ll_runbook` FSM parsing plus coarse markdown-runbook anchors — the
//! Runbook surface (`DESIGN_ULTRAMAP_P0.md` §11).
//!
//! [`RunbookExtractor`] has two branches, both `Surface::Versioned(
//! VersionedSurface::Runbook)`, git-commit-fresh:
//!
//! - **TOML branch:** every `*.toml` file directly under its `toml_dir`
//!   (e.g. the repo's `runbooks/` directory) is delegated whole to
//!   [`ll_runbook::parse_runbook_toml`] — the same validated FSM parser
//!   `ll-runbook` itself uses — and a structurally valid document becomes
//!   one [`AnchorKind::RunbookToml`] anchor keyed by the runbook's own
//!   `id`. A document `ll_runbook` reports as missing/blank a required
//!   field is a real defect, never silently turned into a finding-bearing
//!   anchor: it surfaces as [`UltramapError::Parse`], exactly like a TOML
//!   syntax error would.
//! - **Doc branch:** every `*.md` file directly under its `doc_dir` (e.g.
//!   the repo's `docs/runbooks/` directory) — a markdown runbook doc that
//!   lives entirely outside the TOML FSM surface — becomes one
//!   [`AnchorKind::RunbookDoc`] anchor keyed by the file's stem (e.g.
//!   `burn-in-bring-up` for `burn-in-bring-up.md`), so a
//!   `docs/runbooks/*.md`-shaped resolution target is reachable even
//!   though it never touches `ll_runbook`'s FSM parser at all. (A prior
//!   revision additionally coarse-parsed a leading `# ` heading and any
//!   `GATE-*` tokens purely to fold them into `content_digest`; see this
//!   file's own "As-built amendment (2026-07-12" doc, below, for why that
//!   was removed.)
//!
//! Neither branch emits an [`crate::edge::Edge`] at P0 — a `Governs` edge
//! from a runbook to the recipe/daemon it actuates is P1 scope
//! (`DESIGN_ULTRAMAP_P0.md` §11's "Optional `Governs` edges ... are P1, not
//! P0"). [`crate::extract::Extraction::edges`] and
//! [`crate::extract::Extraction::inferred`] are therefore always empty for
//! this extractor.
//!
//! # Read-only, D-STORE-honest
//!
//! Every byte this module reads flows exclusively through the
//! [`crate::extract::snapshot_source::SnapshotSource`] seam (see this
//! module's own "as-built amendment (P1 pattern step..." doc below) — never
//! a raw path-based check-then-use (the P6/P7 TOCTOU scar `crate::fdio`'s
//! own docs describe, which the seam's two implementors close on this
//! module's behalf). No [`crate::anchor::Anchor`] this module builds stores
//! the region's content: only [`crate::anchor::Anchor::content_digest`], a
//! BLAKE3 fingerprint, is cached (D-STORE). A directory that does not exist
//! yet is not an error — it contributes zero anchors from that branch,
//! matching every other P0 extractor's "missing surface -> empty
//! [`crate::extract::Extraction`]" law.
//!
//! Campaign fiber F10 owns this file (the F10 brief's explicit assignment;
//! `DESIGN_ULTRAMAP_P0.md` §10 itself labels `extract/just.rs` "F10" and
//! this file "F11" — the campaign brief that leased this exact path
//! supersedes that numbering, the §11 contract text itself is unchanged).
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! Unlike Census/Just, neither Runbook branch ever had a
//! `source_path`-vs-digest-source mismatch: both already set
//! [`crate::anchor::Anchor::source_path`] to the *exact* file whose bytes
//! form [`crate::anchor::Anchor::content_digest`] (the TOML/markdown file
//! itself) — the "Code/Runbook control case" `tests/freshness_seed.rs`
//! documents. [`crate::anchor::Anchor::derivation_path`] simply mirrors that
//! same, already-correct coordinate.
//!
//! What the live cross-family security review (`state/ultramap/sho-p0-
//! lens1-fstoctou.md`, finding L1#5) found instead was a **post-read
//! TOCTOU** in the module's OLD path-rendering helper, `repo_relative_
//! display` (since removed — see the "P1 pattern step" amendment below):
//! after reading a directory entry's bytes through the pinned fd chain, the
//! OLD implementation fell back to **two raw `std::fs::canonicalize`
//! calls** — re-touching the filesystem by PATH, after the read had already
//! completed — to retry the repo-relative strip when the first (purely
//! lexical) attempt failed. A local attacker who swaps the just-read leaf
//! (or an ancestor) for a symlink in the window between the read and that
//! canonicalize retry could make the computed `source_path`/`module_path`
//! name a DIFFERENT real file than the one whose bytes were actually
//! hashed. The fix at the time made `repo_relative_display` purely
//! lexical, reusing [`crate::extract::census::repo_relative_string`], the
//! shared lexical-strip primitive `census.rs`/`just.rs` also use.
//!
//! **This entire mechanism is superseded by the P1 `SnapshotSource`
//! migration below.** `repo_relative_display` no longer exists in this
//! file at all — not merely fixed, but removed: the module-path coordinate
//! every anchor now carries is the exact repo-relative string
//! [`crate::extract::snapshot_source::SnapshotSource::enumerate`] itself
//! already returned, so there is no display-path *derivation* step left to
//! close a TOCTOU inside. The TOCTOU class this section describes cannot
//! recur because there is no post-read filesystem access anywhere in this
//! file any more.
//!
//! # As-built amendment (2026-07-12, positive-control keystone remediation)
//!
//! This branch used to also give the file a coarse structural parse
//! (leading `# ` heading + `GATE-*` tokens: `extract_title`/
//! `extract_gate_tokens`/`normalize_doc_text`, since removed) and fold
//! those THREE decoded fields into `content_digest` via a length-framed
//! digest (R2-2). That formula could never be reproduced by
//! `resolve.rs::stamp_freshness`'s raw-byte re-derivation (a genuine drift
//! detector needs to be able to reproduce the value from bytes alone) —
//! unlike this module's OWN TOML branch (always the crate's control case),
//! which already hashed raw bytes directly. The live main-loop
//! positive-control finding
//! (`tests/freshness_seed.rs`'s
//! `seed_unmutated_anchor_at_same_head_is_fresh_for_runbook`)
//! proved the consequence: an UNMUTATED `RunbookDoc` anchor could never
//! stamp `Fresh` either. `content_digest` is now
//! [`crate::anchor::content_digest_of_region`] over the file's raw bytes
//! (`derivation_span = None`, matching the TOML branch's own convention) —
//! see that function's own doc for the accepted, deliberate consequence
//! (a purely cosmetic whitespace/line-ending edit, which the removed
//! `normalize_doc_text` used to absorb, now marks the anchor stale too;
//! conservative, never a false `Fresh`). `extract_title`/
//! `extract_gate_tokens`/`is_gate_token`/`normalize_doc_text` had no other
//! consumer in this crate, so they were removed rather than left computing
//! values nothing reads.
//!
//! # As-built amendment (P1 pattern step: the `SnapshotSource` seam bridge)
//!
//! [`SurfaceExtractor::extract`] and [`RunbookExtractor::extract_committed`]
//! now share one pure core, [`extract_runbook_core`], that differs only in
//! which [`crate::extract::snapshot_source::SnapshotSource`] it reads
//! through — [`crate::extract::snapshot_source::WorkTreeSource`] (working
//! tree, fd-relative, `O_NOFOLLOW`) for `extract`, or
//! [`crate::extract::snapshot_source::HeadSource`] (the pinned `HEAD`
//! commit, via `git cat-file`/`git ls-tree`) for `extract_committed` —
//! mirroring `census.rs`'s/`just.rs`'s own `extract_*_core` bridges
//! exactly. `repo: &`[`crate::repo::RepoAt`] is used only for `repo.root()`
//! (to compute the two repo-relative directory coordinates the seam
//! requires) and, inside [`extract_runbook_core`],
//! `repo.open_read_capability()` for `cap.head()`/`cap.derivation_token()`
//! (`as_of` stamping and [`crate::anchor::Anchor`] construction authority)
//! — never to read any runbook file's own bytes, so it stays orthogonal to
//! `source`.
//!
//! **This is the FIRST P0 extractor to consume
//! [`crate::extract::snapshot_source::SnapshotSource::enumerate`]** — every
//! prior migration (`census.rs`, `just.rs`) only ever needed
//! [`crate::extract::snapshot_source::SnapshotSource::read`] against one
//! already-known file path. [`extract_runbook_core`] calls `source.enumerate`
//! once per configured directory (`toml_dir`/`doc_dir`), which — per the
//! seam's own contract — lists every path beneath it **recursively**, not
//! merely the directory's direct children; [`extract_toml_branch_core`]/
//! [`extract_doc_branch_core`] then re-apply the SAME "direct child,
//! matching extension" admission rule the pre-migration flat directory
//! listing always enforced ([`direct_children_with_extension`]), so a file
//! nested inside a subdirectory of `toml_dir`/`doc_dir` is filtered back
//! out exactly as before — never mistakenly admitted.
//!
//! **Four disclosed, deliberately fail-closed-only deltas** (1-2 mirror
//! `census.rs`'s/`just.rs`'s own two deltas of the same shape; 3-4 are new
//! to this fiber, since it is the first to route BOTH branches' resource
//! budget through one shared core and the first to enumerate rather than
//! merely read a single known path):
//!
//! 1. *Live path, unscoped-to-repo:* the LIVE path previously opened
//!    `toml_dir`/`doc_dir` through a raw, repo-independent `fdio` chain
//!    (absolute-or-cwd-relative, symlink-safe but otherwise unscoped).
//!    Routing `extract` through
//!    [`crate::extract::snapshot_source::WorkTreeSource`] means the live
//!    path now requires the same repo-root-relative coordinate the
//!    committed path already required for an absolute input, so a
//!    configured directory outside the repo root is now refused
//!    ([`UltramapError::Io`]) rather than silently read via an ambient
//!    filesystem or cwd-relative path.
//! 2. *Committed path, already-relative input:* the pre-reroute
//!    `committed_relative_dir` helper accepted an already-repo-relative
//!    directory verbatim as a bare `git` pathspec, with **no** repo-root
//!    verification at all for a relative input (only an absolute one was
//!    ever checked). Now `extract_committed` — like `extract` — resolves
//!    both directories through
//!    [`crate::extract::census::repo_relative_string`] against
//!    `repo.root()`, so a bare-relative directory (one that does not
//!    lexically resolve from an absolute, in-repo coordinate the caller
//!    actually supplied) is now refused with the same [`UltramapError::Io`]
//!    rather than accepted unverified as a pathspec.
//! 3. *Both paths, the aggregate resource budget:* [`MAX_COMMITTED_RUNBOOK_FILES`]/
//!    [`MAX_COMMITTED_RUNBOOK_BYTES`] (enforced via
//!    [`admit_committed_runbook_size`]) previously bounded ONLY
//!    [`RunbookExtractor::extract_committed`]; the live path instead had
//!    its own, separate, byte-budget-free directory-cardinality cap (the
//!    now-removed `MAX_LIVE_RUNBOOK_DIR_ENTRIES`). Because
//!    [`extract_runbook_core`] is now the ONE core both paths fund
//!    through, BOTH now share this same aggregate files/bytes ceiling — a
//!    real, disclosed *tightening* of the live path (previously
//!    effectively unbounded in aggregate bytes; the ceiling constants
//!    themselves are unchanged). The live-path cardinality-DoS concern the
//!    removed constant used to guard is now the seam's own responsibility:
//!    [`crate::extract::snapshot_source::WorkTreeSource::enumerate`]
//!    carries its own per-directory/aggregate-path caps, exhaustively
//!    tested by that module's own suite. [`crate::extract::snapshot_source::HeadSource::enumerate`]
//!    only bounds the underlying git TREE listing — it carries no opinion
//!    about THIS surface's own files/bytes ceiling at all, so re-applying
//!    [`admit_committed_runbook_size`] explicitly inside
//!    [`extract_toml_branch_core`]/[`extract_doc_branch_core`] is
//!    load-bearing, not redundant: without it, the committed path would
//!    have silently lost its own resource ceiling the moment it stopped
//!    calling [`crate::repo::RepoAt::read_blob_at_head`] directly.
//! 4. *Both paths, a directory whose own name matches the target
//!    extension:* previously, the live path's raw per-name read refused a
//!    name like `runbooks/weird.toml` that actually resolves to a
//!    DIRECTORY with [`UltramapError::UnsafeTarget`] — an accidental
//!    consequence of a flat, open-and-read-every-candidate-name design,
//!    never a deliberate check for this shape specifically.
//!    [`crate::extract::snapshot_source::SnapshotSource::enumerate`]
//!    recurses transparently into every real subdirectory it finds and
//!    never itself lists a subdirectory's OWN name as an entry (only the
//!    LEAF files beneath it), so such a directory can no longer even be
//!    distinguished from any other, ordinarily-named subdirectory this
//!    extractor has always silently ignored. A genuine attacker-controlled
//!    symlink anywhere in the walk is still refused exactly as before —
//!    this delta narrows only an incidental, non-security-relevant
//!    refusal.
//!
//! Every production caller (`ll-cli`'s `root.join(DEFAULT_RUNBOOK_TOML_DIR)`/
//! `root.join(DEFAULT_RUNBOOK_DOC_DIR)`) always supplies an absolute,
//! in-repo path to BOTH `extract` and `extract_committed`, so deltas 1-2
//! are unobservable in production; delta 3 is pinned by this module's own
//! `tests::extract_runbook_core_shares_one_aggregate_file_budget_across_both_branches`/
//! `tests::extract_toml_branch_core_enforces_the_committed_byte_budget_regardless_of_source`
//! tests, and delta 4 by
//! `tests::extract_ignores_a_subdirectory_whose_own_name_has_the_runbook_extension`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use ll_runbook::{parse_runbook_toml, MissingFieldFinding, ParseOutcome};

use crate::anchor::{content_digest_of_region, Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
use crate::edge::Provenance;
use crate::error::UltramapError;
use crate::extract::census::repo_relative_string;
use crate::extract::private::Sealed;
use crate::extract::snapshot_source::{HeadSource, SnapshotSource, WorkTreeSource};
use crate::extract::{Extraction, SurfaceExtractor};
use crate::repo::{CommitId, DerivationToken, RepoAt};

/// Surface-wide Runbook work ceilings shared by BOTH the live and committed
/// paths (see this module's own "as-built amendment (P1 pattern step..."
/// doc, delta 3, for why they are now applied uniformly via the shared
/// [`extract_runbook_core`] rather than only on the committed path).
/// These supplement the Git tree/blob bounds and the seam's own
/// enumeration caps with limits appropriate to parser and anchor
/// allocation.
const MAX_COMMITTED_RUNBOOK_FILES: usize = 4096;
const MAX_COMMITTED_RUNBOOK_BYTES: u64 = 64 * 1024 * 1024;

// ============================================================================
// RunbookExtractor.
// ============================================================================

/// Consumes `ll_runbook`'s public API over `<toml_dir>/*.toml` (the FSM
/// runbook surface) plus a coarse structural parse of `<doc_dir>/*.md`
/// (markdown runbook docs outside the TOML FSM surface) — the Runbook
/// surface's [`SurfaceExtractor`] (`DESIGN_ULTRAMAP_P0.md` §11). See this
/// module's own docs for the two branches' exact contract.
#[derive(Debug, Clone)]
pub struct RunbookExtractor {
    /// The directory [`SurfaceExtractor::extract`] scans for `*.toml` FSM
    /// runbooks (e.g. the repo's `runbooks/` directory).
    toml_dir: PathBuf,
    /// The directory [`SurfaceExtractor::extract`] scans for `*.md` coarse
    /// markdown runbook docs (e.g. the repo's `docs/runbooks/` directory).
    doc_dir: PathBuf,
}

impl RunbookExtractor {
    /// Builds an extractor that will scan `toml_dir` for `*.toml` FSM
    /// runbooks and `doc_dir` for `*.md` coarse markdown runbook docs once
    /// [`SurfaceExtractor::extract`] is called. Neither directory is read
    /// at construction time — a directory that does not yet exist is not
    /// an error (see [`SurfaceExtractor::extract`]'s own docs below). The
    /// repository root used to resolve each directory to the
    /// [`crate::extract::snapshot_source::SnapshotSource`] coordinate it
    /// needs is derived fresh from `extract`'s own `repo` parameter —
    /// never stored here.
    #[must_use]
    pub fn new(toml_dir: PathBuf, doc_dir: PathBuf) -> RunbookExtractor {
        RunbookExtractor { toml_dir, doc_dir }
    }

    /// Extracts both runbook branches exclusively from blobs in the pinned
    /// commit, via [`crate::extract::snapshot_source::HeadSource`] (see
    /// this module's own "as-built amendment (P1 pattern step..." doc).
    /// Only direct children with the expected extension are admitted;
    /// working-tree and untracked files are never inspected.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError`] for a directory input that does not
    /// resolve to a coordinate inside the pinned repository root, failed
    /// object-store reads, or malformed committed runbook content.
    pub fn extract_committed(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        extract_runbook_core(repo, &self.toml_dir, &self.doc_dir, &HeadSource::new(repo))
    }
}

impl Sealed for RunbookExtractor {}

impl SurfaceExtractor for RunbookExtractor {
    fn surface(&self) -> Surface {
        Surface::Versioned(VersionedSurface::Runbook)
    }

    /// Runs both branches (TOML then doc) exclusively through
    /// [`crate::extract::snapshot_source::WorkTreeSource`] (see this
    /// module's own "as-built amendment (P1 pattern step..." doc) and
    /// merges their anchors into one canonicalized [`Extraction`].
    /// `edges`/`inferred` are always empty — this extractor emits no
    /// relations at P0.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Parse`] if a `*.toml` file fails
    /// [`ll_runbook::parse_runbook_toml`] (malformed TOML syntax, or a
    /// structurally valid document missing/blank a required field), or if
    /// the committed/live runbook corpus exceeds
    /// [`MAX_COMMITTED_RUNBOOK_FILES`]/[`MAX_COMMITTED_RUNBOOK_BYTES`].
    /// Returns [`UltramapError::UnsafeTarget`] if any path component or
    /// leaf under either directory is a symlink, or [`UltramapError::Io`]
    /// for a directory input outside the pinned repository root or any
    /// other genuine read failure (including a single file's content
    /// exceeding [`crate::fdio::DEFAULT_MAX_READ_BYTES`]). Neither
    /// `toml_dir` nor `doc_dir` failing to exist is an error — a missing
    /// directory simply contributes zero anchors from that branch.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        extract_runbook_core(repo, &self.toml_dir, &self.doc_dir, &WorkTreeSource::new(&cap))
    }
}

// ============================================================================
// extract_runbook_core — the shared live/committed bridge.
// ============================================================================

/// Shared core for both [`SurfaceExtractor::extract`] (working tree, via
/// [`crate::extract::snapshot_source::WorkTreeSource`]) and
/// [`RunbookExtractor::extract_committed`] (pinned `HEAD`, via
/// [`crate::extract::snapshot_source::HeadSource`]): resolves both
/// configured directories to repository-root-relative coordinates, then
/// funnels a single shared [`MAX_COMMITTED_RUNBOOK_FILES`]/
/// [`MAX_COMMITTED_RUNBOOK_BYTES`] budget through
/// [`extract_toml_branch_core`] then [`extract_doc_branch_core`]. `source`
/// is the ONLY thing that differs between the two call paths — see this
/// module's own "as-built amendment (P1 pattern step..." doc.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if either directory does not resolve to a
/// coordinate inside `repo`'s root; otherwise propagates whatever
/// `source.enumerate`/`source.read` or the two branch functions return.
fn extract_runbook_core(repo: &RepoAt, toml_dir: &Path, doc_dir: &Path, source: &dyn SnapshotSource) -> Result<Extraction, UltramapError> {
    let cap = repo.open_read_capability()?;
    let as_of = cap.head().clone();
    let token = cap.derivation_token();
    let toml_relative = repo_relative_runbook_dir(toml_dir, repo.root(), "toml_dir")?;
    let doc_relative = repo_relative_runbook_dir(doc_dir, repo.root(), "doc_dir")?;

    let mut total_files = 0_usize;
    let mut total_bytes = 0_u64;
    let mut anchors = extract_toml_branch_core(&toml_relative, source, &as_of, &token, &mut total_files, &mut total_bytes)?;
    anchors.extend(extract_doc_branch_core(&doc_relative, source, &as_of, &token, &mut total_files, &mut total_bytes)?);

    let mut extraction = Extraction::new(anchors, Vec::new(), Vec::new(), as_of);
    extraction.canonicalize();
    Ok(extraction)
}

/// Resolves an extractor-configured directory (`toml_dir`/`doc_dir`) to the
/// repository-root-relative coordinate
/// [`crate::extract::snapshot_source::SnapshotSource::enumerate`] requires.
/// `label` (`"toml_dir"`/`"doc_dir"`) is folded into the refusal reason only
/// — it carries no other behavior. See this module's own "as-built
/// amendment (P1 pattern step..." doc, deltas 1-2, for the two disclosed
/// behavior changes this closes relative to the pre-migration
/// `committed_relative_dir` helper.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `dir` does not lexically resolve to an
/// absolute coordinate inside `repo_root` (never touches the filesystem
/// itself — a genuinely missing directory still resolves here and is
/// handled honestly by [`crate::extract::snapshot_source::SnapshotSource::enumerate`]'s
/// own "missing -> empty" contract).
fn repo_relative_runbook_dir(dir: &Path, repo_root: &Path, label: &str) -> Result<String, UltramapError> {
    repo_relative_string(dir, repo_root).ok_or_else(|| UltramapError::Io {
        path: dir.display().to_string(),
        reason: format!("runbook {label} input must be inside the pinned repository root"),
    })
}

// ============================================================================
// TOML branch.
// ============================================================================

/// The TOML branch: every `*.toml` file directly under `dir_relative`,
/// parsed via [`ll_runbook::parse_runbook_toml`], becomes one
/// [`AnchorKind::RunbookToml`] anchor keyed by the runbook's own `id`.
/// Entries are processed in the order [`SnapshotSource::enumerate`] already
/// returns them (ascending — the caller,
/// [`SurfaceExtractor::extract`]/[`RunbookExtractor::extract_committed`],
/// canonicalizes the merged result regardless). `total_files`/`total_bytes`
/// are threaded in by reference so [`extract_runbook_core`] can share ONE
/// [`MAX_COMMITTED_RUNBOOK_FILES`]/[`MAX_COMMITTED_RUNBOOK_BYTES`] budget
/// across this branch AND the doc branch (see this module's own "as-built
/// amendment (P1 pattern step..." doc, delta 3).
///
/// # Errors
///
/// Returns whatever `source.enumerate`/`source.read` returns, plus
/// [`UltramapError::Parse`] for a malformed/incomplete `*.toml` document or
/// an exceeded resource budget.
// `token` is a zero-sized capability-proof marker (see
// `crate::repo::DerivationToken`'s own doc) conventionally passed by
// reference throughout this crate's extractor call chains — a deliberate,
// crate-wide idiom, not a performance-sensitive path.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_toml_branch_core(
    dir_relative: &str,
    source: &dyn SnapshotSource,
    as_of: &CommitId,
    token: &DerivationToken,
    total_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<Vec<Anchor>, UltramapError> {
    let entries = source.enumerate(dir_relative)?;
    let dir_path = Path::new(dir_relative);
    let mut anchors = Vec::new();
    for entry in direct_children_with_extension(&entries, dir_path, "toml") {
        let bytes = read_listed_entry(source, entry)?;
        admit_committed_runbook_size(total_files, total_bytes, bytes.len(), entry)?;
        anchors.push(toml_anchor_from_bytes(entry, &bytes, as_of, token)?);
    }
    Ok(anchors)
}

/// Parses one TOML runbook blob and derives its anchor.
// See `extract_toml_branch_core`'s own `#[allow]` comment above.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn toml_anchor_from_bytes(module_path: &str, bytes: &[u8], as_of: &CommitId, token: &DerivationToken) -> Result<Anchor, UltramapError> {
    let text = std::str::from_utf8(bytes).map_err(|err| UltramapError::Parse {
        surface: "runbook".to_string(),
        path: module_path.to_string(),
        reason: format!("invalid utf-8: {err}"),
    })?;
    let outcome = parse_runbook_toml(module_path.to_string(), text).map_err(|err| UltramapError::Parse {
        surface: "runbook".to_string(),
        path: module_path.to_string(),
        reason: err.to_string(),
    })?;
    let runbook = match outcome {
        ParseOutcome::Valid(runbook) => runbook,
        ParseOutcome::Invalid(findings) => {
            return Err(UltramapError::Parse {
                surface: "runbook".to_string(),
                path: module_path.to_string(),
                reason: describe_missing_fields(&findings),
            });
        }
    };
    let locator = Locator {
        surface: Surface::Versioned(VersionedSurface::Runbook),
        module_path: module_path.to_string(),
        normalized_name: runbook.id,
        kind: AnchorKind::RunbookToml,
    };
    Ok(Anchor::new(
        locator,
        Confidence::Exact,
        module_path.to_string(),
        None,
        content_digest_of_region(bytes, None),
        as_of.clone(),
        Provenance::RunbookFsm,
        module_path.to_string(),
        None,
        token,
    ))
}

/// Derives one markdown runbook anchor from committed or live bytes.
// See `extract_toml_branch_core`'s own `#[allow]` comment above.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn doc_anchor_from_bytes(module_path: &str, name: &OsStr, bytes: &[u8], as_of: &CommitId, token: &DerivationToken) -> Anchor {
    let locator = Locator {
        surface: Surface::Versioned(VersionedSurface::Runbook),
        module_path: module_path.to_string(),
        normalized_name: file_stem_string(name),
        kind: AnchorKind::RunbookDoc,
    };
    Anchor::new(
        locator,
        Confidence::Exact,
        module_path.to_string(),
        None,
        content_digest_of_region(bytes, None),
        as_of.clone(),
        Provenance::RunbookFsm,
        module_path.to_string(),
        None,
        token,
    )
}

/// Accounts for one committed OR live runbook before parser/anchor
/// allocation — the same budget now applies to both paths (see this
/// module's own "as-built amendment (P1 pattern step..." doc, delta 3).
fn admit_committed_runbook_size(total_files: &mut usize, total_bytes: &mut u64, incoming_bytes: usize, path: &str) -> Result<(), UltramapError> {
    let next_files = total_files.saturating_add(1);
    let next_bytes = total_bytes.saturating_add(u64::try_from(incoming_bytes).unwrap_or(u64::MAX));
    if next_files > MAX_COMMITTED_RUNBOOK_FILES || next_bytes > MAX_COMMITTED_RUNBOOK_BYTES {
        return Err(UltramapError::Parse {
            surface: "runbook".to_string(),
            path: path.to_string(),
            reason: format!(
                "committed runbook corpus exceeds aggregate ceilings ({MAX_COMMITTED_RUNBOOK_FILES} files / {MAX_COMMITTED_RUNBOOK_BYTES} bytes)"
            ),
        });
    }
    *total_files = next_files;
    *total_bytes = next_bytes;
    Ok(())
}

/// Renders a batch of [`MissingFieldFinding`]s into one human-readable
/// [`UltramapError::Parse`] reason: a count plus every finding's own
/// [`Display`](std::fmt::Display) rendering, joined with `"; "`.
fn describe_missing_fields(findings: &[MissingFieldFinding]) -> String {
    let rendered: Vec<String> = findings.iter().map(ToString::to_string).collect();
    format!("{} required field(s) missing or blank: {}", findings.len(), rendered.join("; "))
}

// ============================================================================
// Doc branch.
// ============================================================================

/// The doc branch: every `*.md` file directly under `dir_relative` becomes
/// one [`AnchorKind::RunbookDoc`] anchor keyed by the file's stem. See
/// [`extract_toml_branch_core`]'s own doc for the shared-budget contract
/// `total_files`/`total_bytes` implement.
///
/// # Errors
///
/// Returns whatever `source.enumerate`/`source.read` returns, plus
/// [`UltramapError::Parse`] for an exceeded resource budget (this branch
/// never itself parses/validates a document's structure — every `*.md`
/// file directly under `dir_relative` produces an anchor unconditionally).
// See `extract_toml_branch_core`'s own `#[allow]` comment above.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_doc_branch_core(
    dir_relative: &str,
    source: &dyn SnapshotSource,
    as_of: &CommitId,
    token: &DerivationToken,
    total_files: &mut usize,
    total_bytes: &mut u64,
) -> Result<Vec<Anchor>, UltramapError> {
    let entries = source.enumerate(dir_relative)?;
    let dir_path = Path::new(dir_relative);
    let mut anchors = Vec::new();
    for entry in direct_children_with_extension(&entries, dir_path, "md") {
        let bytes = read_listed_entry(source, entry)?;
        admit_committed_runbook_size(total_files, total_bytes, bytes.len(), entry)?;
        let name = Path::new(entry).file_name().unwrap_or_else(|| OsStr::new(entry));
        anchors.push(doc_anchor_from_bytes(entry, name, &bytes, as_of, token));
    }
    Ok(anchors)
}

// ============================================================================
// Shared helpers (entry filtering, reads, extension/stem rendering).
// ============================================================================

/// Filters `entries` (as [`SnapshotSource::enumerate`] returned them —
/// recursive, repository-root-relative, sorted ascending) down to the
/// DIRECT children of `dir` whose extension is exactly `ext`: the "one
/// branch, one directory, one extension" admission rule both runbook
/// branches share (`DESIGN_ULTRAMAP_P0.md` §11). A file nested inside a
/// subdirectory of `dir` — whose parent is therefore something other than
/// `dir` itself — is excluded, exactly as the pre-migration flat directory
/// listing already excluded it. Filtering preserves `entries`' own
/// ascending order.
fn direct_children_with_extension<'a>(entries: &'a [String], dir: &Path, ext: &str) -> Vec<&'a str> {
    entries
        .iter()
        .filter(|entry| {
            let path = Path::new(entry.as_str());
            path.parent() == Some(dir) && path.file_name().is_some_and(|name| has_extension(name, ext))
        })
        .map(String::as_str)
        .collect()
}

/// Reads one entry [`SnapshotSource::enumerate`] just listed. A listed
/// entry [`SnapshotSource::read`] cannot find (`Ok(None)`) is treated as a
/// hard [`UltramapError::Io`] refusal rather than a silent skip: the seam
/// offers no way for this extractor to distinguish "a benign filesystem
/// race" from "the entry was removed between the listing and the read to
/// hide it", and this crate's derive-never-store discipline never silently
/// shrinks a surface it has already discovered content for. This is
/// strictly stricter than the pre-migration live path (which silently
/// skipped a vanished entry) and identical in spirit to the pre-migration
/// committed path (which hard-errored on a git-listed-but-unreadable
/// blob) — see this module's own "as-built amendment (P1 pattern step..."
/// doc, delta 3's sibling discussion.
///
/// # Errors
///
/// Propagates a genuine `source.read` failure verbatim; returns
/// [`UltramapError::Io`] if `source.read` reports `Ok(None)` for `entry`.
fn read_listed_entry(source: &dyn SnapshotSource, entry: &str) -> Result<Vec<u8>, UltramapError> {
    source.read(entry)?.ok_or_else(|| UltramapError::Io {
        path: entry.to_string(),
        reason: "listed by the snapshot source's own enumeration but vanished before it could be read".to_string(),
    })
}

/// `true` iff `name`'s file extension (per [`Path::extension`]) equals
/// `ext` exactly (case-sensitive, no leading `.`).
#[must_use]
fn has_extension(name: &OsStr, ext: &str) -> bool {
    Path::new(name).extension().and_then(OsStr::to_str) == Some(ext)
}

/// The file-stem portion of `name` (per [`Path::file_stem`]), falling back
/// to `name` itself verbatim if it has no stem at all (never observed for a
/// name that already passed [`has_extension`]; kept total rather than
/// partial).
#[must_use]
fn file_stem_string(name: &OsStr) -> String {
    Path::new(name).file_stem().map_or_else(|| name.to_string_lossy().into_owned(), |stem| stem.to_string_lossy().into_owned())
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        admit_committed_runbook_size, describe_missing_fields, direct_children_with_extension, extract_doc_branch_core,
        extract_runbook_core, extract_toml_branch_core, file_stem_string, has_extension, read_listed_entry,
        repo_relative_runbook_dir, RunbookExtractor, MAX_COMMITTED_RUNBOOK_BYTES, MAX_COMMITTED_RUNBOOK_FILES,
    };
    use crate::anchor::{content_digest_of_region, Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::Provenance;
    use crate::error::UltramapError;
    use crate::extract::snapshot_source::{SnapshotSource, WorkTreeSource};
    use crate::extract::SurfaceExtractor;
    use crate::repo::{CommitId, DerivationToken, RepoAt};
    use ll_runbook::MissingFieldFinding;

    const SAMPLE_TOML: &str = include_str!("../../tests/fixtures/f10/sample-runbook.toml");
    const MALFORMED_TOML: &str = include_str!("../../tests/fixtures/f10/malformed-runbook.toml");
    const INCOMPLETE_TOML: &str = include_str!("../../tests/fixtures/f10/incomplete-runbook.toml");
    const SAMPLE_DOC: &str = include_str!("../../tests/fixtures/f10/sample-doc.md");

    fn commit(s: &str) -> CommitId {
        CommitId::parse(s).expect("valid test commit id")
    }

    // ------------------------------------------------------------------
    // Scratch git repo fixture: a disposable, temp-dir-rooted repository.
    // Never touches the real `loom-lattice-habitat` checkout. Mirrors the
    // `repo.rs`/`extract/mod.rs`/`tests/kill_test.rs` `ScratchRepo` idiom
    // (own, private copy — no cross-file coupling; each fiber owns its own
    // fixtures).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-runbook-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).expect("create scratch dir");
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> std::process::Output {
            Command::new("git")
                .args(["-c", "user.name=ll-ultramap-runbook-test", "-c", "user.email=runbook-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
                .args(args)
                .current_dir(&self.root)
                .output()
                .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"))
        }

        fn init(&self) {
            let out = self.run_git(&["init", "--quiet"]);
            assert!(out.status.success(), "git init failed: {}", String::from_utf8_lossy(&out.stderr));
        }

        fn write_file(&self, rel: &str, contents: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("mkdir parent");
            }
            std::fs::write(&path, contents).expect("write file");
        }

        fn commit(&self, message: &str) {
            let add = self.run_git(&["add", "-A"]);
            assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
            let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("seed.txt", "seed content");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        (repo, handle)
    }

    /// Runs `RunbookExtractor::new(toml_dir, doc_dir).extract(handle)` — the
    /// one place every full-pipeline test below funnels `extract()`
    /// through. `repo_root` is no longer threaded to the extractor directly
    /// (it derives its own repository root from `handle.root()`); every
    /// call site below already passes a `repo_root` equal to `handle`'s own
    /// root, so this parameter stays only to avoid rewriting every call
    /// site below and is intentionally unused.
    fn extract_over(handle: &RepoAt, toml_dir: PathBuf, doc_dir: PathBuf, _repo_root: PathBuf) -> Result<crate::extract::Extraction, UltramapError> {
        RunbookExtractor::new(toml_dir, doc_dir).extract(handle)
    }

    /// Runs ONLY the TOML branch over `handle`'s working tree — the
    /// low-level entry point this module's own branch-focused tests funnel
    /// through (mirrors `just.rs`'s own `seeded_dump_path`-style test
    /// adapter, adjusted for this fiber's two-directory, enumerate-based
    /// shape). Uses a FRESH, call-local budget: these tests exercise ONE
    /// branch in isolation, never the cross-branch sharing
    /// `extract_runbook_core` itself performs (see
    /// `extract_runbook_core_shares_one_aggregate_file_budget_across_both_branches`
    /// below for that).
    fn toml_branch_over(handle: &RepoAt, toml_dir: &Path) -> Result<Vec<Anchor>, UltramapError> {
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let relative = repo_relative_runbook_dir(toml_dir, handle.root(), "toml_dir").expect("toml_dir resolves inside the repo root");
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        extract_toml_branch_core(&relative, &source, handle.head(), &DerivationToken::for_test(), &mut files, &mut bytes)
    }

    /// The doc-branch counterpart of [`toml_branch_over`].
    fn doc_branch_over(handle: &RepoAt, doc_dir: &Path) -> Result<Vec<Anchor>, UltramapError> {
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let relative = repo_relative_runbook_dir(doc_dir, handle.root(), "doc_dir").expect("doc_dir resolves inside the repo root");
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        extract_doc_branch_core(&relative, &source, handle.head(), &DerivationToken::for_test(), &mut files, &mut bytes)
    }

    fn single_toml_anchor(label: &str) -> (ScratchRepo, RepoAt, Anchor) {
        let (repo_fixture, handle) = seeded_repo(label);
        repo_fixture.write_file("runbooks/sample-runbook.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let mut anchors = toml_branch_over(&handle, &toml_dir).expect("extract toml");
        assert_eq!(anchors.len(), 1, "fixture setup must produce exactly one toml anchor");
        let anchor = anchors.remove(0);
        (repo_fixture, handle, anchor)
    }

    fn single_doc_anchor(label: &str) -> (ScratchRepo, RepoAt, Anchor) {
        let (repo_fixture, handle) = seeded_repo(label);
        repo_fixture.write_file("docs/runbooks/burn-in-bring-up.md", SAMPLE_DOC);
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let mut anchors = doc_branch_over(&handle, &doc_dir).expect("extract doc");
        assert_eq!(anchors.len(), 1, "fixture setup must produce exactly one doc anchor");
        let anchor = anchors.remove(0);
        (repo_fixture, handle, anchor)
    }

    #[test]
    fn committed_runbook_budget_accepts_exact_boundary_then_refuses() {
        let mut files = MAX_COMMITTED_RUNBOOK_FILES - 1;
        let mut bytes = MAX_COMMITTED_RUNBOOK_BYTES - 1;
        admit_committed_runbook_size(&mut files, &mut bytes, 1, "runbooks/final.toml")
            .expect("exact aggregate boundaries are accepted");
        assert_eq!(files, MAX_COMMITTED_RUNBOOK_FILES);
        assert_eq!(bytes, MAX_COMMITTED_RUNBOOK_BYTES);
        assert!(admit_committed_runbook_size(&mut files, &mut bytes, 0, "runbooks/overflow.toml").is_err());
    }

    // ======================================================================
    // Constructor / surface / trait-object usage.
    // ======================================================================

    #[test]
    fn new_surface_reports_versioned_runbook() {
        let extractor = RunbookExtractor::new(PathBuf::from("runbooks"), PathBuf::from("docs/runbooks"));
        assert_eq!(extractor.surface(), Surface::Versioned(VersionedSurface::Runbook));
    }

    #[test]
    fn runbook_extractor_is_usable_as_a_trait_object() {
        let (repo_fixture, handle) = seeded_repo("trait-object");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("absent-toml"), repo_fixture.path().join("absent-doc"));
        let as_dyn: &dyn SurfaceExtractor = &extractor;
        let extraction = as_dyn.extract(&handle).expect("extract via trait object");
        assert!(extraction.is_empty());
    }

    // ======================================================================
    // Missing directories: the "missing surface -> empty extraction" law.
    // ======================================================================

    #[test]
    fn extract_with_both_directories_missing_yields_empty_extraction() {
        let (repo_fixture, handle) = seeded_repo("both-missing");
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("absent-runbooks"),
            repo_fixture.path().join("absent-docs"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_with_toml_dir_missing_but_doc_dir_present() {
        let (repo_fixture, handle) = seeded_repo("toml-missing-doc-present");
        repo_fixture.write_file("docs/runbooks/one.md", SAMPLE_DOC);
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("absent-runbooks"),
            repo_fixture.path().join("docs/runbooks"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract");
        assert_eq!(extraction.anchors().len(), 1);
        assert!(matches!(extraction.anchors()[0].locator().kind, AnchorKind::RunbookDoc));
    }

    #[test]
    fn extract_with_doc_dir_missing_but_toml_dir_present() {
        let (repo_fixture, handle) = seeded_repo("doc-missing-toml-present");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("runbooks"),
            repo_fixture.path().join("absent-docs"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract");
        assert_eq!(extraction.anchors().len(), 1);
        assert!(matches!(extraction.anchors()[0].locator().kind, AnchorKind::RunbookToml));
    }

    #[test]
    fn extract_toml_branch_returns_empty_vec_for_missing_dir() {
        let (repo_fixture, handle) = seeded_repo("toml-branch-missing");
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("absent")).expect("extract");
        assert!(anchors.is_empty());
    }

    #[test]
    fn extract_doc_branch_returns_empty_vec_for_missing_dir() {
        let (repo_fixture, handle) = seeded_repo("doc-branch-missing");
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("absent")).expect("extract");
        assert!(anchors.is_empty());
    }

    // ======================================================================
    // SnapshotSource error propagation — synthetic mock sources. Replaces
    // the pre-migration injectable-cardinality-cap tests: the cardinality
    // DoS guard itself now lives entirely in
    // `crate::extract::snapshot_source` (`WorkTreeSource`'s own
    // `MAX_ENUMERATE_ENTRIES_PER_DIR`/`MAX_ENUMERATE_TOTAL_PATHS`,
    // exhaustively tested by that module's own suite). These tests instead
    // prove THIS module correctly propagates whatever `source.enumerate`/
    // `source.read` report, using a synthetic `SnapshotSource` implemented
    // directly in this test module (legal since `SnapshotSource` is
    // `pub(crate)`, and this module is a descendant of `crate::extract`).
    // ======================================================================

    struct FailingEnumerateSource;

    impl SnapshotSource for FailingEnumerateSource {
        fn enumerate(&self, _rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            Err(UltramapError::Io {
                path: "synthetic".to_string(),
                reason: "synthetic enumerate failure".to_string(),
            })
        }

        fn read(&self, _rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            panic!("read must never be called once enumerate has already failed");
        }
    }

    #[test]
    fn extract_toml_branch_core_propagates_an_enumerate_failure() {
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        let err = extract_toml_branch_core("runbooks", &FailingEnumerateSource, &commit("abcd1234"), &DerivationToken::for_test(), &mut files, &mut bytes)
            .expect_err("an enumerate() failure must propagate, never be swallowed");
        match err {
            UltramapError::Io { reason, .. } => assert!(reason.contains("synthetic")),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn extract_doc_branch_core_propagates_an_enumerate_failure() {
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        let err = extract_doc_branch_core("docs/runbooks", &FailingEnumerateSource, &commit("abcd1234"), &DerivationToken::for_test(), &mut files, &mut bytes)
            .expect_err("an enumerate() failure must propagate, never be swallowed");
        match err {
            UltramapError::Io { reason, .. } => assert!(reason.contains("synthetic")),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    struct ListsButVanishesSource {
        listed: Vec<String>,
    }

    impl SnapshotSource for ListsButVanishesSource {
        fn enumerate(&self, _rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            Ok(self.listed.clone())
        }

        fn read(&self, _rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            Ok(None)
        }
    }

    #[test]
    fn extract_toml_branch_core_hard_errors_on_an_entry_that_vanishes_between_enumerate_and_read() {
        let source = ListsButVanishesSource {
            listed: vec!["runbooks/ghost.toml".to_string()],
        };
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        let err = extract_toml_branch_core("runbooks", &source, &commit("abcd1234"), &DerivationToken::for_test(), &mut files, &mut bytes)
            .expect_err("a listed-but-unreadable entry must be a hard error, never a silent skip");
        assert!(matches!(err, UltramapError::Io { .. }), "expected Io, got {err:?}");
    }

    #[test]
    fn extract_doc_branch_core_hard_errors_on_an_entry_that_vanishes_between_enumerate_and_read() {
        let source = ListsButVanishesSource {
            listed: vec!["docs/runbooks/ghost.md".to_string()],
        };
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        let err = extract_doc_branch_core("docs/runbooks", &source, &commit("abcd1234"), &DerivationToken::for_test(), &mut files, &mut bytes)
            .expect_err("a listed-but-unreadable entry must be a hard error, never a silent skip");
        assert!(matches!(err, UltramapError::Io { .. }), "expected Io, got {err:?}");
    }

    /// A dedicated always-`Some` mock proving [`read_listed_entry`]'s
    /// success path (`ListsButVanishesSource::read` above always answers
    /// `None` regardless of input, so it cannot exercise this branch).
    struct AlwaysPresentSource;

    impl SnapshotSource for AlwaysPresentSource {
        fn enumerate(&self, _rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            Ok(Vec::new())
        }

        fn read(&self, _rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            Ok(Some(b"present".to_vec()))
        }
    }

    #[test]
    fn read_listed_entry_returns_bytes_when_the_source_has_them() {
        let bytes = read_listed_entry(&AlwaysPresentSource, "runbooks/anything.toml").expect("present entry reads");
        assert_eq!(bytes, b"present");
    }

    struct HugeEntrySource {
        dir: &'static str,
        entry: &'static str,
        size: usize,
    }

    impl SnapshotSource for HugeEntrySource {
        fn enumerate(&self, rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            if rel_dir == self.dir {
                Ok(vec![self.entry.to_string()])
            } else {
                Ok(Vec::new())
            }
        }

        fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            if rel_path == self.entry {
                Ok(Some(vec![b'x'; self.size]))
            } else {
                Ok(None)
            }
        }
    }

    #[test]
    fn extract_toml_branch_core_enforces_the_committed_byte_budget_regardless_of_source() {
        // Delta 3 (see this module's own "as-built amendment (P1 pattern
        // step..." doc): a `source: &dyn SnapshotSource` mock proves the
        // aggregate budget fires through `extract_toml_branch_core`
        // regardless of WHICH concrete SnapshotSource is behind it -- a
        // single, one-entry payload one byte over
        // `MAX_COMMITTED_RUNBOOK_BYTES` errors before any TOML parse is
        // attempted (the size check runs first), so this test needs no
        // valid runbook content at all.
        let oversized = usize::try_from(MAX_COMMITTED_RUNBOOK_BYTES).expect("fits usize on this platform") + 1;
        let source = HugeEntrySource {
            dir: "runbooks",
            entry: "runbooks/huge.toml",
            size: oversized,
        };
        let mut files = 0_usize;
        let mut bytes = 0_u64;
        let err = extract_toml_branch_core("runbooks", &source, &commit("abcd1234"), &DerivationToken::for_test(), &mut files, &mut bytes)
            .expect_err("a single entry over the aggregate byte budget must be refused");
        match err {
            UltramapError::Parse { reason, .. } => assert!(reason.contains("aggregate ceilings")),
            other => panic!("expected Parse (admit_committed_runbook_size's own error shape), got {other:?}"),
        }
    }

    struct SharedBudgetSource {
        toml_count: usize,
        doc_count: usize,
    }

    impl SnapshotSource for SharedBudgetSource {
        fn enumerate(&self, rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            match rel_dir {
                "runbooks" => Ok((0..self.toml_count).map(|n| format!("runbooks/r{n:04}.toml")).collect()),
                "docs/runbooks" => Ok((0..self.doc_count).map(|n| format!("docs/runbooks/d{n:04}.md")).collect()),
                _ => Ok(Vec::new()),
            }
        }

        fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            if rel_path.starts_with("runbooks/") {
                Ok(Some(SAMPLE_TOML.as_bytes().to_vec()))
            } else if rel_path.starts_with("docs/runbooks/") {
                Ok(Some(b"# doc\n".to_vec()))
            } else {
                Ok(None)
            }
        }
    }

    #[test]
    fn extract_runbook_core_shares_one_aggregate_file_budget_across_both_branches() {
        // The pre-migration budget was already SHARED across toml+doc
        // within one `extract_committed` call (one pair of
        // `total_files`/`total_bytes` locals threaded through both loops);
        // `extract_runbook_core` preserves that sharing while ALSO, per
        // delta 3, applying it to the live path. The toml branch alone
        // reaches EXACTLY the file-count ceiling (still accepted); the doc
        // branch's own single, parse-free entry is what tips the shared
        // counter over -- proving the two branches genuinely accumulate
        // into ONE counter, not two independent ones.
        let (repo_fixture, handle) = seeded_repo("shared-budget-across-branches");
        let source = SharedBudgetSource {
            toml_count: MAX_COMMITTED_RUNBOOK_FILES,
            doc_count: 1,
        };
        let err = extract_runbook_core(&handle, &repo_fixture.path().join("runbooks"), &repo_fixture.path().join("docs/runbooks"), &source)
            .expect_err("the doc branch's entry must push the SHARED counter over the file-count ceiling");
        match err {
            UltramapError::Parse { path, .. } => assert!(path.starts_with("docs/runbooks/"), "expected the doc branch's entry to be the one refused, got {path}"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    // ======================================================================
    // TOML branch: valid single-runbook shape.
    // ======================================================================

    #[test]
    fn extract_toml_branch_produces_exactly_one_anchor_for_a_single_valid_runbook() {
        let (repo_fixture, handle) = seeded_repo("toml-one-anchor");
        repo_fixture.write_file("runbooks/sample-runbook.toml", SAMPLE_TOML);
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    #[test]
    fn toml_anchor_kind_is_runbook_toml() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-kind");
        assert!(matches!(anchor.locator().kind, AnchorKind::RunbookToml));
    }

    #[test]
    fn toml_anchor_normalized_name_is_the_runbook_id() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-name");
        assert_eq!(anchor.locator().normalized_name, "sample-runbook");
    }

    #[test]
    fn toml_anchor_confidence_is_exact() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-confidence");
        assert_eq!(anchor.confidence(), Confidence::Exact);
    }

    #[test]
    fn toml_anchor_provenance_is_runbook_fsm() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-provenance");
        assert_eq!(anchor.provenance(), Provenance::RunbookFsm);
    }

    #[test]
    fn toml_anchor_source_span_is_none() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-span");
        assert!(anchor.source_span().is_none());
    }

    #[test]
    fn toml_anchor_as_of_matches_repo_head() {
        let (_repo, handle, anchor) = single_toml_anchor("toml-as-of");
        assert_eq!(anchor.as_of(), handle.head());
    }

    #[test]
    fn toml_anchor_content_digest_is_blake3_of_raw_bytes() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-digest");
        let expected = *blake3::hash(SAMPLE_TOML.as_bytes()).as_bytes();
        assert_eq!(anchor.content_digest(), &expected);
    }

    #[test]
    fn toml_anchor_module_path_and_source_path_are_repo_relative_and_agree() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-module-path");
        assert_eq!(anchor.locator().module_path, anchor.source_path());
        assert!(anchor.source_path().ends_with("runbooks/sample-runbook.toml"), "got {}", anchor.source_path());
    }

    #[test]
    fn toml_anchor_id_matches_locator_anchor_id() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-id-invariant");
        assert_eq!(anchor.id(), anchor.locator().anchor_id());
    }

    // ======================================================================
    // TOML branch: derivation_path — control case (never had the L1#1
    // mismatch); it must mirror source_path exactly.
    // ======================================================================

    #[test]
    fn toml_anchor_derivation_path_equals_source_path() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-derivation-equals-source");
        assert_eq!(anchor.derivation_path(), anchor.source_path());
    }

    #[test]
    fn toml_anchor_derivation_path_equals_the_exact_file_that_formed_its_digest() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-derivation-exact-file");
        assert!(anchor.derivation_path().ends_with("runbooks/sample-runbook.toml"), "got {}", anchor.derivation_path());
    }

    #[test]
    fn toml_anchor_derivation_span_is_none() {
        let (_repo, _handle, anchor) = single_toml_anchor("toml-derivation-span-none");
        assert!(anchor.derivation_span().is_none());
    }

    // ======================================================================
    // TOML branch: multiple runbooks, extension/subdirectory filtering.
    // ======================================================================

    #[test]
    fn extract_toml_branch_produces_multiple_anchors_sorted_by_file_name() {
        let (repo_fixture, handle) = seeded_repo("toml-multi");
        repo_fixture.write_file("runbooks/zeta.toml", &SAMPLE_TOML.replace("sample-runbook", "zeta-runbook"));
        repo_fixture.write_file("runbooks/alpha.toml", &SAMPLE_TOML.replace("sample-runbook", "alpha-runbook"));
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect("extract");
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0].locator().normalized_name, "alpha-runbook");
        assert_eq!(anchors[1].locator().normalized_name, "zeta-runbook");
    }

    #[test]
    fn extract_ignores_non_toml_files_in_toml_dir() {
        let (repo_fixture, handle) = seeded_repo("toml-ignore-other");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.write_file("runbooks/README.md", "# not a toml runbook");
        repo_fixture.write_file("runbooks/notes.txt", "plain notes");
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    #[test]
    fn extract_ignores_subdirectories_in_toml_dir() {
        let (repo_fixture, handle) = seeded_repo("toml-ignore-subdir");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        std::fs::create_dir_all(repo_fixture.path().join("runbooks/nested")).expect("mkdir nested");
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    #[test]
    fn extract_ignores_a_nested_file_that_shares_the_toml_extension() {
        let (repo_fixture, handle) = seeded_repo("toml-ignore-nested-file");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.write_file("runbooks/nested/deep.toml", &SAMPLE_TOML.replace("sample-runbook", "deep-runbook"));
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect("extract");
        assert_eq!(anchors.len(), 1, "a *.toml file nested inside a subdirectory of toml_dir must never be admitted as a direct child");
        assert_eq!(anchors[0].locator().normalized_name, "sample-runbook");
    }

    #[test]
    fn extract_ignores_a_subdirectory_whose_own_name_has_the_runbook_extension() {
        // Delta 4 (see this module's own "as-built amendment (P1 pattern
        // step..." doc): SnapshotSource::enumerate recurses transparently
        // into real subdirectories and never lists a subdirectory's own
        // name as an entry, so a directory literally named `weird.toml`
        // can no longer be distinguished from any other ordinarily-named,
        // ignored subdirectory -- it contributes zero anchors rather than
        // the pre-migration hard UnsafeTarget refusal.
        let (repo_fixture, handle) = seeded_repo("toml-dir-named-toml");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        std::fs::create_dir_all(repo_fixture.path().join("runbooks/weird.toml")).expect("mkdir weird.toml");
        let anchors = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect("extract must not error over an extension-named subdirectory");
        assert_eq!(anchors.len(), 1, "only the genuine sample.toml file, never the directory literally named weird.toml");
    }

    // ======================================================================
    // TOML branch: malformed / incomplete documents.
    // ======================================================================

    #[test]
    fn extract_toml_branch_malformed_syntax_yields_parse_error() {
        let (repo_fixture, handle) = seeded_repo("malformed-toml");
        repo_fixture.write_file("runbooks/broken.toml", MALFORMED_TOML);
        let err = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect_err("must fail to parse malformed toml");
        match err {
            UltramapError::Parse { surface, .. } => assert_eq!(surface, "runbook"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn extract_toml_branch_incomplete_document_yields_parse_error_mentioning_missing_fields() {
        let (repo_fixture, handle) = seeded_repo("incomplete-toml");
        repo_fixture.write_file("runbooks/incomplete.toml", INCOMPLETE_TOML);
        let err = toml_branch_over(&handle, &repo_fixture.path().join("runbooks")).expect_err("must fail on missing required fields");
        match err {
            UltramapError::Parse { surface, reason, .. } => {
                assert_eq!(surface, "runbook");
                assert!(reason.contains("missing"), "expected the reason to mention missing fields, got {reason}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn describe_missing_fields_includes_count_and_finding_text() {
        let findings = vec![MissingFieldFinding::new("f.toml", "root", "id"), MissingFieldFinding::new("f.toml", "authority", "who")];
        let text = describe_missing_fields(&findings);
        assert!(text.contains('2'));
        assert!(text.contains("id"));
        assert!(text.contains("who"));
    }

    // ======================================================================
    // Symlink refusal (fd-relative, never path-based check-then-use).
    // ======================================================================

    #[test]
    fn extract_toml_branch_refuses_a_symlinked_toml_file() {
        let (repo_fixture, handle) = seeded_repo("toml-symlink-leaf");
        let outside = ScratchRepo::new("toml-symlink-leaf-outside");
        outside.write_file("decoy.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        std::fs::create_dir_all(&toml_dir).expect("mkdir runbooks");
        std::os::unix::fs::symlink(outside.path().join("decoy.toml"), toml_dir.join("evil.toml")).expect("seed symlink");
        let err = toml_branch_over(&handle, &toml_dir).expect_err("must refuse a symlinked toml leaf");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn extract_refuses_a_symlinked_ancestor_directory() {
        let (repo_fixture, handle) = seeded_repo("ancestor-symlink");
        let outside = ScratchRepo::new("ancestor-symlink-outside");
        let linked = repo_fixture.path().join("linked-runbooks");
        std::os::unix::fs::symlink(outside.path(), &linked).expect("seed symlink ancestor");
        let toml_dir = linked.join("nested");
        let err = toml_branch_over(&handle, &toml_dir).expect_err("must refuse symlinked ancestor");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    // ======================================================================
    // Doc branch: valid single-doc shape.
    // ======================================================================

    #[test]
    fn extract_doc_branch_produces_exactly_one_anchor_for_a_single_markdown_doc() {
        let (repo_fixture, handle) = seeded_repo("doc-one-anchor");
        repo_fixture.write_file("docs/runbooks/burn-in-bring-up.md", SAMPLE_DOC);
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("docs/runbooks")).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    #[test]
    fn doc_anchor_kind_is_runbook_doc() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-kind");
        assert!(matches!(anchor.locator().kind, AnchorKind::RunbookDoc));
    }

    #[test]
    fn doc_anchor_normalized_name_is_the_file_stem() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-stem");
        assert_eq!(anchor.locator().normalized_name, "burn-in-bring-up");
    }

    #[test]
    fn doc_anchor_confidence_is_exact() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-confidence");
        assert_eq!(anchor.confidence(), Confidence::Exact);
    }

    #[test]
    fn doc_anchor_provenance_is_runbook_fsm() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-provenance");
        assert_eq!(anchor.provenance(), Provenance::RunbookFsm);
    }

    #[test]
    fn doc_anchor_source_span_is_none() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-span");
        assert!(anchor.source_span().is_none());
    }

    #[test]
    fn doc_anchor_as_of_matches_repo_head() {
        let (_repo, handle, anchor) = single_doc_anchor("doc-as-of");
        assert_eq!(anchor.as_of(), handle.head());
    }

    #[test]
    fn doc_anchor_source_path_matches_kt2_shaped_target() {
        // KT-2 (ULTRAMAP_KILL_TEST_PROTOCOL_20260711.md): "what runbook
        // governs the burn-in bring-up" must resolve a
        // docs/runbooks/burn-in-bring-up.md-shaped anchor.
        let (_repo, _handle, anchor) = single_doc_anchor("doc-kt2-shape");
        assert_eq!(anchor.locator().module_path, anchor.source_path());
        assert!(anchor.source_path().ends_with("docs/runbooks/burn-in-bring-up.md"), "got {}", anchor.source_path());
    }

    #[test]
    fn doc_anchor_id_matches_locator_anchor_id() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-id-invariant");
        assert_eq!(anchor.id(), anchor.locator().anchor_id());
    }

    // ======================================================================
    // Doc branch: derivation_path — control case; must mirror source_path.
    // ======================================================================

    #[test]
    fn doc_anchor_derivation_path_equals_source_path() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-derivation-equals-source");
        assert_eq!(anchor.derivation_path(), anchor.source_path());
    }

    #[test]
    fn doc_anchor_derivation_path_equals_the_exact_file_that_formed_its_digest() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-derivation-exact-file");
        assert!(anchor.derivation_path().ends_with("docs/runbooks/burn-in-bring-up.md"), "got {}", anchor.derivation_path());
    }

    #[test]
    fn doc_anchor_derivation_span_is_none() {
        let (_repo, _handle, anchor) = single_doc_anchor("doc-derivation-span-none");
        assert!(anchor.derivation_span().is_none());
    }

    // ======================================================================
    // Doc branch: multiple docs, extension filtering.
    // ======================================================================

    #[test]
    fn extract_doc_branch_produces_multiple_anchors_sorted_by_file_name() {
        let (repo_fixture, handle) = seeded_repo("doc-multi");
        repo_fixture.write_file("docs/runbooks/zeta.md", "# Zeta\n");
        repo_fixture.write_file("docs/runbooks/alpha.md", "# Alpha\n");
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("docs/runbooks")).expect("extract");
        assert_eq!(anchors.len(), 2);
        assert_eq!(anchors[0].locator().normalized_name, "alpha");
        assert_eq!(anchors[1].locator().normalized_name, "zeta");
    }

    #[test]
    fn extract_ignores_non_markdown_files_in_doc_dir() {
        let (repo_fixture, handle) = seeded_repo("doc-ignore-other");
        repo_fixture.write_file("docs/runbooks/one.md", SAMPLE_DOC);
        repo_fixture.write_file("docs/runbooks/notes.txt", "plain notes");
        repo_fixture.write_file("docs/runbooks/config.toml", "id = \"not-a-runbook-doc\"");
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("docs/runbooks")).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    // ======================================================================
    // Kind-collision prevention (RunbookToml vs RunbookDoc never collide).
    // ======================================================================

    #[test]
    fn runbook_toml_and_runbook_doc_locators_never_collide_on_id_even_with_identical_module_path_and_name() {
        let toml_locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Runbook),
            module_path: "runbooks/shared.toml".to_string(),
            normalized_name: "shared".to_string(),
            kind: AnchorKind::RunbookToml,
        };
        let doc_locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Runbook),
            module_path: "runbooks/shared.toml".to_string(),
            normalized_name: "shared".to_string(),
            kind: AnchorKind::RunbookDoc,
        };
        assert_ne!(toml_locator.anchor_id(), doc_locator.anchor_id());
    }

    #[test]
    fn toml_and_doc_anchors_with_the_same_stem_never_collide_on_id_end_to_end() {
        let (repo_fixture, handle) = seeded_repo("kind-collision-e2e");
        let shared_name = "shared-name";
        repo_fixture.write_file("runbooks/shared-name.toml", &SAMPLE_TOML.replace("sample-runbook", shared_name));
        repo_fixture.write_file("docs/runbooks/shared-name.md", SAMPLE_DOC);
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("runbooks"),
            repo_fixture.path().join("docs/runbooks"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract");
        assert_eq!(extraction.anchors().len(), 2);
        assert_ne!(extraction.anchors()[0].id(), extraction.anchors()[1].id());
    }

    // ======================================================================
    // content_digest behavior (doc branch).
    // ======================================================================

    #[test]
    fn doc_content_digest_changes_when_title_changes() {
        let (repo_fixture, handle) = seeded_repo("digest-title");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title A\n\nGATE-X-1 body");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors_a = doc_branch_over(&handle, &doc_dir).expect("extract a");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title B\n\nGATE-X-1 body");
        let anchors_b = doc_branch_over(&handle, &doc_dir).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_changes_when_gate_tokens_change() {
        let (repo_fixture, handle) = seeded_repo("digest-tokens");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nGATE-X-1 body");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors_a = doc_branch_over(&handle, &doc_dir).expect("extract a");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nGATE-X-2 body");
        let anchors_b = doc_branch_over(&handle, &doc_dir).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_changes_when_body_changes() {
        let (repo_fixture, handle) = seeded_repo("digest-body");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nfirst body");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors_a = doc_branch_over(&handle, &doc_dir).expect("extract a");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nsecond body");
        let anchors_b = doc_branch_over(&handle, &doc_dir).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_differs_across_crlf_vs_lf_equivalent_content() {
        // As-built amendment (2026-07-12): the doc branch no longer
        // normalizes CRLF/trailing-whitespace before digesting (that
        // normalization was part of the removed structural digest formula,
        // `normalize_doc_text`) -- content_digest is now a PLAIN raw-bytes
        // hash of the file, so a purely cosmetic line-ending difference
        // legitimately changes it.
        let (repo_fixture_a, handle_a) = seeded_repo("digest-crlf-a");
        repo_fixture_a.write_file("docs/runbooks/one.md", "# Title\r\n\r\nbody line\r\n");
        let anchors_a = doc_branch_over(&handle_a, &repo_fixture_a.path().join("docs/runbooks")).expect("extract a");

        let (repo_fixture_b, handle_b) = seeded_repo("digest-crlf-b");
        repo_fixture_b.write_file("docs/runbooks/one.md", "# Title\n\nbody line\n");
        let anchors_b = doc_branch_over(&handle_b, &repo_fixture_b.path().join("docs/runbooks")).expect("extract b");

        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_is_a_hash_never_the_raw_body_bytes() {
        let (repo_fixture, handle) = seeded_repo("digest-not-raw");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nbody");
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("docs/runbooks")).expect("extract");
        assert_ne!(&anchors[0].content_digest()[..], b"# Title\n\nbody");
    }

    #[test]
    fn doc_content_digest_matches_the_crate_wide_whole_file_raw_bytes_formula() {
        let (repo_fixture, handle) = seeded_repo("digest-matches-formula");
        let body = "# Title\n\nGATE-X-1 body";
        repo_fixture.write_file("docs/runbooks/one.md", body);
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("docs/runbooks")).expect("extract");
        assert_eq!(*anchors[0].content_digest(), content_digest_of_region(body.as_bytes(), None));
    }

    #[test]
    fn doc_content_digest_derivation_span_is_none_matching_the_whole_file_convention() {
        let (repo_fixture, handle) = seeded_repo("digest-span-none-doc-branch");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nbody");
        let anchors = doc_branch_over(&handle, &repo_fixture.path().join("docs/runbooks")).expect("extract");
        assert!(anchors[0].derivation_span().is_none());
    }

    #[test]
    fn toml_content_digest_changes_when_file_content_changes() {
        let (repo_fixture, handle) = seeded_repo("toml-digest-change");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors_a = toml_branch_over(&handle, &toml_dir).expect("extract a");
        let modified = SAMPLE_TOML.replace("fixture step", "fixture step, modified");
        repo_fixture.write_file("runbooks/sample.toml", &modified);
        let anchors_b = toml_branch_over(&handle, &toml_dir).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn toml_content_digest_is_deterministic_for_identical_bytes() {
        let (repo_fixture, handle) = seeded_repo("toml-digest-stable");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors_a = toml_branch_over(&handle, &toml_dir).expect("extract a");
        let anchors_b = toml_branch_over(&handle, &toml_dir).expect("extract b");
        assert_eq!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    // ======================================================================
    // has_extension / file_stem_string / direct_children_with_extension.
    // ======================================================================

    #[test]
    fn has_extension_matches_toml() {
        assert!(has_extension(OsStr::new("stack-recover.toml"), "toml"));
    }

    #[test]
    fn has_extension_rejects_mismatched_extension() {
        assert!(!has_extension(OsStr::new("notes.txt"), "toml"));
    }

    #[test]
    fn has_extension_rejects_a_file_with_no_extension() {
        assert!(!has_extension(OsStr::new("README"), "md"));
    }

    #[test]
    fn file_stem_string_strips_extension() {
        assert_eq!(file_stem_string(OsStr::new("burn-in-bring-up.md")), "burn-in-bring-up");
    }

    #[test]
    fn file_stem_string_handles_dotfile_with_no_further_dot() {
        assert_eq!(file_stem_string(OsStr::new(".gitkeep")), ".gitkeep");
    }

    #[test]
    fn file_stem_string_handles_a_name_with_multiple_dots() {
        assert_eq!(file_stem_string(OsStr::new("archive.tar.gz")), "archive.tar");
    }

    #[test]
    fn direct_children_with_extension_excludes_a_nested_entry() {
        let entries = vec!["runbooks/a.toml".to_string(), "runbooks/nested/b.toml".to_string()];
        let kept = direct_children_with_extension(&entries, Path::new("runbooks"), "toml");
        assert_eq!(kept, vec!["runbooks/a.toml"]);
    }

    #[test]
    fn direct_children_with_extension_excludes_a_mismatched_extension() {
        let entries = vec!["runbooks/a.toml".to_string(), "runbooks/b.md".to_string()];
        let kept = direct_children_with_extension(&entries, Path::new("runbooks"), "toml");
        assert_eq!(kept, vec!["runbooks/a.toml"]);
    }

    #[test]
    fn direct_children_with_extension_preserves_input_order() {
        let entries = vec!["runbooks/alpha.toml".to_string(), "runbooks/zeta.toml".to_string()];
        let kept = direct_children_with_extension(&entries, Path::new("runbooks"), "toml");
        assert_eq!(kept, vec!["runbooks/alpha.toml", "runbooks/zeta.toml"]);
    }

    // ======================================================================
    // Full pipeline: determinism, order-independence, edges/inferred empty.
    // ======================================================================

    #[test]
    fn extract_is_deterministic_across_two_calls_on_the_same_commit() {
        let (repo_fixture, handle) = seeded_repo("full-determinism");
        repo_fixture.write_file("runbooks/a.toml", &SAMPLE_TOML.replace("sample-runbook", "runbook-a"));
        repo_fixture.write_file("runbooks/b.toml", &SAMPLE_TOML.replace("sample-runbook", "runbook-b"));
        repo_fixture.write_file("docs/runbooks/one.md", SAMPLE_DOC);
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let first = extractor.extract(&handle).expect("first extract");
        let second = extractor.extract(&handle).expect("second extract");
        assert_eq!(first, second);
    }

    #[test]
    fn extract_order_is_independent_of_directory_listing_order() {
        let (repo_fixture_a, handle_a) = seeded_repo("order-a");
        repo_fixture_a.write_file("runbooks/a.toml", &SAMPLE_TOML.replace("sample-runbook", "alpha"));
        repo_fixture_a.write_file("runbooks/b.toml", &SAMPLE_TOML.replace("sample-runbook", "beta"));
        let extraction_a = extract_over(
            &handle_a,
            repo_fixture_a.path().join("runbooks"),
            repo_fixture_a.path().join("docs/runbooks"),
            repo_fixture_a.path().to_path_buf(),
        )
        .expect("extract a");

        let (repo_fixture_b, handle_b) = seeded_repo("order-b");
        repo_fixture_b.write_file("runbooks/b.toml", &SAMPLE_TOML.replace("sample-runbook", "beta"));
        repo_fixture_b.write_file("runbooks/a.toml", &SAMPLE_TOML.replace("sample-runbook", "alpha"));
        let extraction_b = extract_over(
            &handle_b,
            repo_fixture_b.path().join("runbooks"),
            repo_fixture_b.path().join("docs/runbooks"),
            repo_fixture_b.path().to_path_buf(),
        )
        .expect("extract b");

        let names_a: Vec<&str> = extraction_a.anchors().iter().map(|a| a.locator().normalized_name.as_str()).collect();
        let names_b: Vec<&str> = extraction_b.anchors().iter().map(|a| a.locator().normalized_name.as_str()).collect();
        assert_eq!(names_a, names_b);
    }

    #[test]
    fn extract_edges_and_inferred_are_always_empty() {
        let (repo_fixture, handle) = seeded_repo("edges-empty");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.write_file("docs/runbooks/one.md", SAMPLE_DOC);
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("runbooks"),
            repo_fixture.path().join("docs/runbooks"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract");
        assert!(extraction.edges().is_empty());
        assert!(extraction.inferred().is_empty());
    }

    #[test]
    fn extract_over_real_fixture_files_matches_sample_toml_and_doc_shapes() {
        let (repo_fixture, handle) = seeded_repo("fixture-files");
        repo_fixture.write_file("runbooks/sample-runbook.toml", SAMPLE_TOML);
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("runbooks"),
            repo_fixture.path().join("docs/runbooks"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract fixture files");
        assert_eq!(extraction.anchors().len(), 2);
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "sample-runbook" && matches!(a.locator().kind, AnchorKind::RunbookToml)));
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "sample-doc" && matches!(a.locator().kind, AnchorKind::RunbookDoc)));
    }

    #[test]
    fn extract_over_real_fixture_files_every_anchor_derivation_path_equals_its_source_path() {
        let (repo_fixture, handle) = seeded_repo("fixture-files-derivation-parity");
        repo_fixture.write_file("runbooks/sample-runbook.toml", SAMPLE_TOML);
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        let extraction = extract_over(
            &handle,
            repo_fixture.path().join("runbooks"),
            repo_fixture.path().join("docs/runbooks"),
            repo_fixture.path().to_path_buf(),
        )
        .expect("extract fixture files");
        for anchor in extraction.anchors() {
            assert_eq!(
                anchor.derivation_path(),
                anchor.source_path(),
                "Runbook is a control case (never had the L1#1 mismatch): derivation_path must mirror source_path"
            );
        }
    }

    // ======================================================================
    // Hermeticity — extract_committed vs extract (mirrors census.rs's/
    // just.rs's own INV-style suite).
    // ======================================================================

    #[test]
    fn committed_reads_head_not_worktree_after_a_tracked_edit_toml() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-committed-tracked-edit-toml");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.commit("seed sample toml");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let committed_before = extractor.extract_committed(&handle).expect("extract committed before edit");
        assert_eq!(committed_before.anchors().len(), 1);
        let edited = SAMPLE_TOML.replace("fixture step", "fixture step, edited on disk only");
        repo_fixture.write_file("runbooks/sample.toml", &edited);
        let committed_after = extractor.extract_committed(&handle).expect("extract committed after edit");
        assert_eq!(
            committed_before.anchors()[0].content_digest(),
            committed_after.anchors()[0].content_digest(),
            "extract_committed must reflect the pinned HEAD blob, never a subsequent uncommitted working-tree edit"
        );
        let live = extractor.extract(&handle).expect("extract live after edit");
        assert_ne!(
            live.anchors()[0].content_digest(),
            committed_after.anchors()[0].content_digest(),
            "extract (live) must observe the uncommitted edit, diverging from the committed digest"
        );
    }

    #[test]
    fn committed_reads_head_not_worktree_after_a_tracked_edit_doc() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-committed-tracked-edit-doc");
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        repo_fixture.commit("seed sample doc");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let committed_before = extractor.extract_committed(&handle).expect("extract committed before edit");
        assert_eq!(committed_before.anchors().len(), 1);
        repo_fixture.write_file("docs/runbooks/sample-doc.md", "# Edited Only On Disk\n\nnever committed\n");
        let committed_after = extractor.extract_committed(&handle).expect("extract committed after edit");
        assert_eq!(committed_before.anchors()[0].content_digest(), committed_after.anchors()[0].content_digest());
        let live = extractor.extract(&handle).expect("extract live after edit");
        assert_ne!(live.anchors()[0].content_digest(), committed_after.anchors()[0].content_digest());
    }

    #[test]
    fn committed_ignores_an_untracked_toml_injection() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-untracked-toml-injection");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.commit("seed sample toml");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let committed_before = extractor.extract_committed(&handle).expect("extract committed before injection");
        repo_fixture.write_file("runbooks/injected.toml", &SAMPLE_TOML.replace("sample-runbook", "injected-runbook"));
        let committed_after = extractor.extract_committed(&handle).expect("extract committed after injection");
        assert_eq!(committed_before.anchors().len(), committed_after.anchors().len(), "an untracked new file must never appear via extract_committed");
        let live = extractor.extract(&handle).expect("extract live after injection");
        assert_eq!(live.anchors().len(), committed_after.anchors().len() + 1, "extract (live) must see the untracked injection");
    }

    #[test]
    fn committed_ignores_an_untracked_doc_injection() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-untracked-doc-injection");
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        repo_fixture.commit("seed sample doc");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let committed_before = extractor.extract_committed(&handle).expect("extract committed before injection");
        repo_fixture.write_file("docs/runbooks/injected.md", "# Injected\n\nnever committed\n");
        let committed_after = extractor.extract_committed(&handle).expect("extract committed after injection");
        assert_eq!(committed_before.anchors().len(), committed_after.anchors().len());
        let live = extractor.extract(&handle).expect("extract live after injection");
        assert_eq!(live.anchors().len(), committed_after.anchors().len() + 1);
    }

    #[test]
    fn committed_still_sees_a_worktree_deleted_toml_file() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-worktree-deleted-toml");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.commit("seed sample toml");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        std::fs::remove_file(repo_fixture.path().join("runbooks/sample.toml")).expect("remove the tracked file from the working tree");
        let committed = extractor.extract_committed(&handle).expect("extract committed after worktree deletion");
        assert_eq!(committed.anchors().len(), 1, "extract_committed must still see a file committed at HEAD even after it is deleted from the working tree");
        let live = extractor.extract(&handle).expect("extract live after worktree deletion");
        assert!(live.anchors().is_empty(), "extract (live) must never see a file that no longer exists in the working tree");
    }

    #[test]
    fn committed_still_sees_a_worktree_deleted_doc_file() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-worktree-deleted-doc");
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        repo_fixture.commit("seed sample doc");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        std::fs::remove_file(repo_fixture.path().join("docs/runbooks/sample-doc.md")).expect("remove the tracked file from the working tree");
        let committed = extractor.extract_committed(&handle).expect("extract committed after worktree deletion");
        assert_eq!(committed.anchors().len(), 1);
        let live = extractor.extract(&handle).expect("extract live after worktree deletion");
        assert!(live.anchors().is_empty());
    }

    #[test]
    fn committed_never_touches_the_worktree_path_toml_poison() {
        // INV (poison variant, parity with census/just): even when a committed
        // toml's worktree path is replaced by a SYMLINK that WorkTreeSource/fdio
        // hard-refuses, extract_committed must still succeed with the committed
        // anchor -- proof the committed path reads HEAD blobs and never opens the
        // worktree path at all, while the live path refuses the poison.
        let (repo_fixture, _handle) = seeded_repo("hermetic-never-touches-worktree-toml");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.commit("seed sample toml");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));

        let tracked = repo_fixture.path().join("runbooks/sample.toml");
        std::fs::remove_file(&tracked).expect("remove the tracked worktree copy");
        let outside = ScratchRepo::new("hermetic-never-touches-worktree-toml-decoy");
        outside.write_file("runbooks/decoy.toml", &SAMPLE_TOML.replace("sample-runbook", "decoy-must-never-appear"));
        std::os::unix::fs::symlink(outside.path().join("runbooks/decoy.toml"), &tracked)
            .expect("poison the worktree path with a symlink WorkTreeSource would refuse");

        let committed = extractor
            .extract_committed(&handle)
            .expect("extract_committed must succeed though the worktree path is now a refused symlink -- it never opens it");
        assert_eq!(committed.anchors().len(), 1, "must be the committed toml anchor");
        assert!(
            committed.anchors()[0].locator().normalized_name.contains("sample-runbook"),
            "must be the committed node, never the symlinked decoy's"
        );

        let live_err = extractor
            .extract(&handle)
            .expect_err("extract (live) must refuse the poisoned symlink, not read the decoy");
        assert!(matches!(live_err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {live_err:?}");
    }

    #[test]
    fn committed_toml_content_digest_equals_an_independent_direct_blob_recompute() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-independent-recompute-toml");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.commit("seed sample toml");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let committed = extractor.extract_committed(&handle).expect("extract committed");
        let blob = handle.read_blob_at_head("runbooks/sample.toml").expect("read blob").expect("blob present at head");
        let expected = content_digest_of_region(&blob, None);
        assert_eq!(*committed.anchors()[0].content_digest(), expected);
    }

    #[test]
    fn committed_doc_content_digest_equals_an_independent_direct_blob_recompute() {
        let (repo_fixture, _handle) = seeded_repo("hermetic-independent-recompute-doc");
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        repo_fixture.commit("seed sample doc");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let committed = extractor.extract_committed(&handle).expect("extract committed");
        let blob = handle.read_blob_at_head("docs/runbooks/sample-doc.md").expect("read blob").expect("blob present at head");
        let expected = content_digest_of_region(&blob, None);
        assert_eq!(*committed.anchors()[0].content_digest(), expected);
    }

    #[test]
    fn both_paths_agree_on_extraction_content_for_a_freshly_committed_clean_tree() {
        let (repo_fixture, _handle) = seeded_repo("clean-tree-parity");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        repo_fixture.write_file("docs/runbooks/sample-doc.md", SAMPLE_DOC);
        repo_fixture.commit("seed runbook + doc");
        let handle = RepoAt::discover(repo_fixture.path()).expect("re-discover at new head");
        let extractor = RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
        let live = extractor.extract(&handle).expect("extract live");
        let committed = extractor.extract_committed(&handle).expect("extract committed");
        assert_eq!(live, committed, "on a clean, fully-committed tree both extraction paths must agree byte-for-byte after canonicalize()");
    }

    #[test]
    fn extract_and_extract_committed_both_refuse_a_toml_dir_outside_the_repo_root() {
        let (_repo_fixture, handle) = seeded_repo("outside-root-refusal");
        let outside = ScratchRepo::new("outside-root-refusal-outside");
        let toml_dir = outside.path().join("runbooks");
        let doc_dir = outside.path().join("docs/runbooks");
        let extractor = RunbookExtractor::new(toml_dir.clone(), doc_dir);
        let live_err = extractor.extract(&handle).expect_err("extract must refuse an out-of-repo toml_dir");
        let committed_err = extractor.extract_committed(&handle).expect_err("extract_committed must refuse an out-of-repo toml_dir");
        for err in [live_err, committed_err] {
            match err {
                UltramapError::Io { path, reason } => {
                    assert_eq!(path, toml_dir.display().to_string());
                    assert!(reason.contains("pinned repository root"), "unexpected reason: {reason}");
                }
                other => panic!("expected Io, got {other:?}"),
            }
        }
    }
}
