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
//!   file's own "As-built amendment (2026-07-12" doc, on
//!   [`extract_doc_branch`], for why that was removed.)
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
//! Every file this module reads goes through [`crate::fdio`]'s fd-relative,
//! `O_NOFOLLOW`-guarded primitives — never a path-based check-then-use (the
//! P6/P7 TOCTOU scar `crate::fdio`'s own docs describe). No [`crate::anchor::Anchor`]
//! this module builds stores the region's content: only
//! [`crate::anchor::Anchor::content_digest`], a BLAKE3 fingerprint, is
//! cached (D-STORE). A directory that does not exist yet is not an error —
//! it contributes zero anchors from that branch, matching every other P0
//! extractor's "missing surface -> empty [`crate::extract::Extraction`]"
//! law.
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
//! TOCTOU** in [`repo_relative_display`]: after reading a directory entry's
//! bytes through the pinned fd chain, the OLD implementation fell back to
//! **two raw `std::fs::canonicalize` calls** — re-touching the filesystem
//! by PATH, after the read had already completed — to retry the
//! repo-relative strip when the first (purely lexical) attempt failed. A
//! local attacker who swaps the just-read leaf (or an ancestor) for a
//! symlink in the window between the read and that canonicalize retry can
//! make the computed `source_path`/`module_path` name a DIFFERENT real file
//! than the one whose bytes were actually hashed. The fix:
//! **[`repo_relative_display`] is now purely lexical** — it derives the
//! repo-relative coordinate from `dir`/`name` (already known, already
//! validated by the pinned fd chain that performed the read) and `repo_root`
//! (supplied once at construction, see below) via string operations alone,
//! **never** re-touching the filesystem after a read. A caller-supplied
//! `..`/absolute-escaping remainder is rejected (falls back to the raw
//! absolute display, never a misleadingly "repo-relative-looking" string
//! that could actually escape `repo_root`) rather than silently
//! resolved — see [`crate::extract::census::repo_relative_string`], the
//! shared lexical-strip primitive this module now reuses.
//!
//! The repository root [`repo_relative_display`] needs is derived fresh
//! from `extract`'s own `repo: &`[`crate::repo::RepoAt`] parameter
//! (`repo.root()`) on every call — never stored on [`RunbookExtractor`]
//! itself (the P0 keystone oracle contract; see `crate::extract`'s own
//! "as-built amendment" doc).

use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use ll_runbook::{parse_runbook_toml, MissingFieldFinding, ParseOutcome};

use crate::anchor::{content_digest_of_region, Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
use crate::edge::Provenance;
use crate::error::UltramapError;
use crate::extract::census::repo_relative_string;
use crate::extract::private::Sealed;
use crate::extract::{map_fdio_err, Extraction, SurfaceExtractor};
use crate::fdio::{self, read_dir_names_capped, read_file_no_follow};
use crate::repo::{CommitId, DerivationToken, RepoAt};

/// Surface-wide committed Runbook work ceilings. These supplement the Git
/// tree/blob bounds with limits appropriate to parser and anchor allocation.
const MAX_COMMITTED_RUNBOOK_FILES: usize = 4096;
const MAX_COMMITTED_RUNBOOK_BYTES: u64 = 64 * 1024 * 1024;

/// Cardinality ceiling on the LIVE runbook branches' raw directory
/// enumeration (A4 F1 fix). The live `toml_dir`/`doc_dir` are
/// attacker-influenceable exactly like any other surface this crate reads;
/// before this cap, both live branches called the uncapped
/// [`fdio::read_dir_names`] and materialized the ENTIRE directory listing
/// into a `Vec<OsString>` before any extension filter or per-file cap ever
/// ran — so a directory carrying millions of entries exhausted memory
/// building that one `Vec`. The listing is now refused during enumeration at
/// the `(max + 1)`th real entry. Matches `extract::snapshot_source`'s own
/// `MAX_ENUMERATE_ENTRIES_PER_DIR`; far above any legitimate runbook
/// directory (the committed branch admits at most
/// [`MAX_COMMITTED_RUNBOOK_FILES`] `= 4096` post-filter files).
const MAX_LIVE_RUNBOOK_DIR_ENTRIES: usize = 100_000;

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
    /// repository root used to render `source_path`/`derivation_path`
    /// repo-relative is derived fresh from `extract`'s own `repo`
    /// parameter — never stored here.
    #[must_use]
    pub fn new(toml_dir: PathBuf, doc_dir: PathBuf) -> RunbookExtractor {
        RunbookExtractor { toml_dir, doc_dir }
    }

    /// Extracts both runbook branches exclusively from blobs in the pinned
    /// commit. Only direct children with the expected extension are admitted;
    /// working-tree and untracked files are never inspected. The inventory
    /// comes from two git-pathspec-scoped [`RepoAt::list_tree_at_head`]
    /// listings (one per configured directory), never a whole-repository
    /// tracked-path walk — the tree listing is already restricted to the two
    /// small directories the direct-child admission rule below can ever
    /// accept from.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError`] for unsafe configured directories, failed
    /// object-store reads, or malformed committed runbook content.
    pub fn extract_committed(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        let as_of = cap.head().clone();
        let token = cap.derivation_token();
        let toml_dir = committed_relative_dir(&self.toml_dir, repo.root())?;
        let doc_dir = committed_relative_dir(&self.doc_dir, repo.root())?;
        let mut anchors = Vec::new();
        let mut total_files = 0_usize;
        let mut total_bytes = 0_u64;
        for tracked in repo.list_tree_at_head(&toml_dir.to_string_lossy())? {
            let path = Path::new(&tracked);
            let Some(parent) = path.parent() else { continue };
            let Some(name) = path.file_name() else { continue };
            if parent == toml_dir && has_extension(name, "toml") {
                let bytes = repo.read_blob_at_head(&tracked)?.ok_or_else(|| UltramapError::Git {
                    op: "cat-file".to_string(),
                    reason: format!("tracked runbook '{tracked}' vanished from the pinned commit"),
                })?;
                admit_committed_runbook_size(&mut total_files, &mut total_bytes, bytes.len(), &tracked)?;
                anchors.push(toml_anchor_from_bytes(&tracked, &bytes, &as_of, &token)?);
            }
        }
        for tracked in repo.list_tree_at_head(&doc_dir.to_string_lossy())? {
            let path = Path::new(&tracked);
            let Some(parent) = path.parent() else { continue };
            let Some(name) = path.file_name() else { continue };
            if parent == doc_dir && has_extension(name, "md") {
                let bytes = repo.read_blob_at_head(&tracked)?.ok_or_else(|| UltramapError::Git {
                    op: "cat-file".to_string(),
                    reason: format!("tracked runbook doc '{tracked}' vanished from the pinned commit"),
                })?;
                admit_committed_runbook_size(&mut total_files, &mut total_bytes, bytes.len(), &tracked)?;
                anchors.push(doc_anchor_from_bytes(&tracked, name, &bytes, &as_of, &token));
            }
        }
        let mut extraction = Extraction::new(anchors, Vec::new(), Vec::new(), as_of);
        extraction.canonicalize();
        Ok(extraction)
    }
}

impl Sealed for RunbookExtractor {}

impl SurfaceExtractor for RunbookExtractor {
    fn surface(&self) -> Surface {
        Surface::Versioned(VersionedSurface::Runbook)
    }

    /// Runs both branches (TOML then doc) and merges their anchors into one
    /// canonicalized [`Extraction`]. `edges`/`inferred` are always empty —
    /// this extractor emits no relations at P0.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Parse`] if a `*.toml` file fails
    /// [`ll_runbook::parse_runbook_toml`] (malformed TOML syntax, or a
    /// structurally valid document missing/blank a required field),
    /// [`UltramapError::UnsafeTarget`] if any path component or leaf under
    /// either directory is a symlink, or [`UltramapError::Io`] for any
    /// other genuine read failure (including the content exceeding
    /// [`crate::fdio::DEFAULT_MAX_READ_BYTES`]). Neither `toml_dir` nor
    /// `doc_dir` failing to exist is an error — a missing directory simply
    /// contributes zero anchors from that branch.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        let repo_root = repo.root();
        let as_of = cap.head().clone();
        let token = cap.derivation_token();
        let mut anchors = extract_toml_branch(&self.toml_dir, repo_root, &as_of, &token)?;
        anchors.extend(extract_doc_branch(&self.doc_dir, repo_root, &as_of, &token)?);
        let mut extraction = Extraction::new(anchors, Vec::new(), Vec::new(), as_of);
        extraction.canonicalize();
        Ok(extraction)
    }
}

// ============================================================================
// TOML branch.
// ============================================================================

/// The TOML branch: every `*.toml` file directly under `toml_dir`, parsed
/// via [`ll_runbook::parse_runbook_toml`], becomes one
/// [`AnchorKind::RunbookToml`] anchor keyed by the runbook's own `id`.
/// Files are processed in file-name order (not yet id-sorted — the caller,
/// [`SurfaceExtractor::extract`], canonicalizes the merged result).
// `token` is a zero-sized capability-proof marker (see
// `crate::repo::DerivationToken`'s own doc) conventionally passed by
// reference throughout this crate's extractor call chains — a deliberate,
// crate-wide idiom, not a performance-sensitive path.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_toml_branch(toml_dir: &Path, repo_root: &Path, as_of: &CommitId, token: &DerivationToken) -> Result<Vec<Anchor>, UltramapError> {
    extract_toml_branch_capped(toml_dir, repo_root, as_of, token, MAX_LIVE_RUNBOOK_DIR_ENTRIES)
}

// The `max_dir_entries` cardinality cap (A4 F1) is threaded as a parameter so a
// regression can drive the exact production refusal path through the whole
// branch body — filter, per-file read, parse and all — against a tiny cap,
// without having to materialize `MAX_LIVE_RUNBOOK_DIR_ENTRIES` real files. The
// public wrapper above always passes the real constant; only this inner fn's
// callers can vary it, and the only caller that does is the reachability test.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_toml_branch_capped(
    toml_dir: &Path,
    repo_root: &Path,
    as_of: &CommitId,
    token: &DerivationToken,
    max_dir_entries: usize,
) -> Result<Vec<Anchor>, UltramapError> {
    let mut anchors = Vec::new();
    let Some(dir_fd) = open_dir_or_empty(toml_dir)? else {
        return Ok(anchors);
    };
    let names = read_dir_names_capped(&dir_fd, toml_dir, max_dir_entries).map_err(map_fdio_err)?;
    let mut toml_names: Vec<OsString> = names.into_iter().filter(|name| has_extension(name, "toml")).collect();
    toml_names.sort();

    for name in toml_names {
        let display_path = toml_dir.join(&name);
        let read_result = read_file_no_follow(&dir_fd, &name, &display_path, fdio::DEFAULT_MAX_READ_BYTES).map_err(map_fdio_err)?;
        let Some(bytes) = read_result else {
            continue;
        };
        let module_path = repo_relative_display(toml_dir, &name, repo_root);
        anchors.push(toml_anchor_from_bytes(&module_path, &bytes, as_of, token)?);
    }
    Ok(anchors)
}

/// Parses one TOML runbook blob and derives its anchor.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn toml_anchor_from_bytes(
    module_path: &str,
    bytes: &[u8],
    as_of: &CommitId,
    token: &DerivationToken,
) -> Result<Anchor, UltramapError> {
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

/// Accounts for one committed runbook before parser/anchor allocation.
fn admit_committed_runbook_size(
    total_files: &mut usize,
    total_bytes: &mut u64,
    incoming_bytes: usize,
    path: &str,
) -> Result<(), UltramapError> {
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

/// Converts an extractor directory to a safe repository-relative path.
fn committed_relative_dir(dir: &Path, repo_root: &Path) -> Result<PathBuf, UltramapError> {
    let relative = if dir.is_absolute() {
        repo_relative_string(dir, repo_root).map(PathBuf::from)
    } else {
        Some(dir.to_path_buf())
    };
    let relative = relative.ok_or_else(|| UltramapError::Io {
        path: dir.display().to_string(),
        reason: "committed runbook directory must be inside the pinned repository root".to_string(),
    })?;
    if relative.as_os_str().is_empty()
        || relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(UltramapError::Io {
            path: dir.display().to_string(),
            reason: "committed runbook directory must be a non-empty safe repository-relative path".to_string(),
        });
    }
    Ok(relative)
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

/// The doc branch: every `*.md` file directly under `doc_dir` becomes one
/// [`AnchorKind::RunbookDoc`] anchor keyed by the file's stem.
///
/// # As-built amendment (2026-07-12, positive-control keystone remediation)
///
/// This branch used to also give the file a coarse structural parse
/// (leading `# ` heading + `GATE-*` tokens: `extract_title`/
/// `extract_gate_tokens`/`normalize_doc_text`, since removed) and fold
/// those THREE decoded fields into `content_digest` via a length-framed
/// digest (R2-2). That formula could never be reproduced by
/// `resolve.rs::stamp_freshness`'s raw-byte re-derivation (a genuine drift
/// detector needs to be able to reproduce the value from bytes alone) —
/// unlike this module's OWN TOML branch (`extract_toml_branch`, always the
/// crate's control case), which already hashed raw bytes directly. The
/// live main-loop positive-control finding
/// (`tests/freshness_seed.rs`'s `seed_unmutated_anchor_at_same_head_is_fresh_for_runbook`)
/// proved the consequence: an UNMUTATED `RunbookDoc` anchor could never
/// stamp `Fresh` either. `content_digest` is now
/// [`crate::anchor::content_digest_of_region`] over the file's raw bytes
/// (`derivation_span = None`, matching the TOML branch's own convention) —
/// see that function's own doc for the accepted, deliberate consequence
/// (a purely cosmetic whitespace/line-ending edit, which the removed
/// `normalize_doc_text` used to absorb, now marks the anchor stale too;
/// conservative, never a false `Fresh`). `extract_title`/
/// `extract_gate_tokens`/`is_gate_token`/`normalize_doc_text` had no other
/// consumer in this crate, so they were removed rather than left computing
/// values nothing reads.
// `token` is a zero-sized capability-proof marker conventionally passed by
// reference throughout this crate's extractor call chains — see
// `extract_toml_branch`'s own `#[allow]` comment above.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_doc_branch(doc_dir: &Path, repo_root: &Path, as_of: &CommitId, token: &DerivationToken) -> Result<Vec<Anchor>, UltramapError> {
    extract_doc_branch_capped(doc_dir, repo_root, as_of, token, MAX_LIVE_RUNBOOK_DIR_ENTRIES)
}

// See `extract_toml_branch_capped` — the same A4 F1 cardinality cap, threaded
// as a parameter for the same reachability-regression reason.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_doc_branch_capped(
    doc_dir: &Path,
    repo_root: &Path,
    as_of: &CommitId,
    token: &DerivationToken,
    max_dir_entries: usize,
) -> Result<Vec<Anchor>, UltramapError> {
    let mut anchors = Vec::new();
    let Some(dir_fd) = open_dir_or_empty(doc_dir)? else {
        return Ok(anchors);
    };
    let names = read_dir_names_capped(&dir_fd, doc_dir, max_dir_entries).map_err(map_fdio_err)?;
    let mut doc_names: Vec<OsString> = names.into_iter().filter(|name| has_extension(name, "md")).collect();
    doc_names.sort();

    for name in doc_names {
        let display_path = doc_dir.join(&name);
        let read_result = read_file_no_follow(&dir_fd, &name, &display_path, fdio::DEFAULT_MAX_READ_BYTES).map_err(map_fdio_err)?;
        let Some(bytes) = read_result else {
            continue;
        };

        let module_path = repo_relative_display(doc_dir, &name, repo_root);
        anchors.push(doc_anchor_from_bytes(&module_path, &name, &bytes, as_of, token));
    }
    Ok(anchors)
}

// ============================================================================
// Shared helpers (directory/file access, path rendering, error mapping).
// ============================================================================

/// Opens `dir` via [`fdio::open_existing_dir_chain`] (non-creating, never
/// writes), collapsing a genuinely-missing directory to `Ok(None)` — the
/// "missing surface -> empty extraction" law both branches share. Any other
/// failure (a symlinked component, a permission error, ...) propagates as a
/// real [`UltramapError`].
fn open_dir_or_empty(dir: &Path) -> Result<Option<OwnedFd>, UltramapError> {
    match fdio::open_existing_dir_chain(dir) {
        Ok(fd) => Ok(Some(fd)),
        Err(err) => {
            if err.is_not_found() {
                Ok(None)
            } else {
                Err(map_fdio_err(err))
            }
        }
    }
}

/// `true` iff `name`'s file extension (per [`Path::extension`]) equals
/// `ext` exactly (case-sensitive, no leading `.`).
fn has_extension(name: &OsStr, ext: &str) -> bool {
    Path::new(name).extension().and_then(OsStr::to_str) == Some(ext)
}

/// The file-stem portion of `name` (per [`Path::file_stem`]), falling back
/// to `name` itself verbatim if it has no stem at all (never observed for a
/// name that already passed [`has_extension`]; kept total rather than
/// partial).
fn file_stem_string(name: &OsStr) -> String {
    Path::new(name).file_stem().map_or_else(|| name.to_string_lossy().into_owned(), |stem| stem.to_string_lossy().into_owned())
}

/// Renders `dir.join(name)` as a stable location string: repo-root-relative
/// (POSIX `/`-joined) when the file lexically resolves under `repo_root`
/// (matching [`crate::anchor::Locator::module_path`]'s illustrative shape,
/// e.g. `"docs/runbooks/burn-in-bring-up.md"`), or the given path's own
/// display form when it does not (e.g. a disposable test fixture rooted
/// outside the discovered repository) — never fabricated, always a real,
/// derived location.
///
/// # L1#5 fix: purely lexical, never re-touches the filesystem
///
/// This is a pure string operation over `dir`/`name`/`repo_root` — it
/// performs **no filesystem access of any kind** (no `canonicalize`, no
/// re-open, no re-stat). `dir`/`name` are already known-safe: `name` came
/// from [`read_dir_names`] listing an already-pinned directory fd, and the
/// caller has already read `name`'s bytes through that same pinned fd
/// chain before this function is ever called. Deriving the locator this way
/// — lexically, from coordinates already established by the read that just
/// happened — closes the post-read canonicalize TOCTOU the OLD
/// implementation had (see this module's own "as-built amendment" doc):
/// there is no window here in which a filesystem mutation could change this
/// function's answer, because it never asks the filesystem anything.
#[must_use]
fn repo_relative_display(dir: &Path, name: &OsStr, repo_root: &Path) -> String {
    let absolute = dir.join(name);
    repo_relative_string(&absolute, repo_root).unwrap_or_else(|| absolute.display().to_string())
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
        admit_committed_runbook_size, describe_missing_fields, extract_doc_branch, extract_doc_branch_capped, extract_toml_branch,
        extract_toml_branch_capped, file_stem_string, has_extension, open_dir_or_empty, repo_relative_display, RunbookExtractor,
        MAX_COMMITTED_RUNBOOK_BYTES, MAX_COMMITTED_RUNBOOK_FILES,
    };
    use crate::anchor::{content_digest_of_region, Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::Provenance;
    use crate::error::UltramapError;
    use crate::extract::SurfaceExtractor;
    use crate::repo::{DerivationToken, RepoAt};
    use ll_runbook::MissingFieldFinding;

    const SAMPLE_TOML: &str = include_str!("../../tests/fixtures/f10/sample-runbook.toml");
    const MALFORMED_TOML: &str = include_str!("../../tests/fixtures/f10/malformed-runbook.toml");
    const INCOMPLETE_TOML: &str = include_str!("../../tests/fixtures/f10/incomplete-runbook.toml");
    const SAMPLE_DOC: &str = include_str!("../../tests/fixtures/f10/sample-doc.md");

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
    /// (it derives its own repository root from `handle.root()` — see this
    /// module's own "as-built amendment" doc); every call site below
    /// already passes a `repo_root` equal to `handle`'s own root, so this
    /// parameter stays only to avoid rewriting every call site below and is
    /// intentionally unused.
    fn extract_over(handle: &RepoAt, toml_dir: PathBuf, doc_dir: PathBuf, _repo_root: PathBuf) -> Result<crate::extract::Extraction, UltramapError> {
        RunbookExtractor::new(toml_dir, doc_dir).extract(handle)
    }

    fn single_toml_anchor(label: &str) -> (ScratchRepo, RepoAt, Anchor) {
        let (repo_fixture, handle) = seeded_repo(label);
        repo_fixture.write_file("runbooks/sample-runbook.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let mut anchors = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract toml");
        assert_eq!(anchors.len(), 1, "fixture setup must produce exactly one toml anchor");
        let anchor = anchors.remove(0);
        (repo_fixture, handle, anchor)
    }

    fn single_doc_anchor(label: &str) -> (ScratchRepo, RepoAt, Anchor) {
        let (repo_fixture, handle) = seeded_repo(label);
        repo_fixture.write_file("docs/runbooks/burn-in-bring-up.md", SAMPLE_DOC);
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let mut anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract doc");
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
    fn open_dir_or_empty_returns_none_for_a_missing_directory() {
        let dir = std::env::temp_dir().join(format!("ll-ultramap-runbook-open-missing-{}", std::process::id()));
        let result = open_dir_or_empty(&dir).expect("must not error on a missing directory");
        assert!(result.is_none());
    }

    #[test]
    fn open_dir_or_empty_returns_some_for_an_existing_directory() {
        let (repo_fixture, _handle) = seeded_repo("open-existing");
        let result = open_dir_or_empty(repo_fixture.path()).expect("must succeed on an existing directory");
        assert!(result.is_some());
    }

    #[test]
    fn extract_toml_branch_returns_empty_vec_for_missing_dir() {
        let (repo_fixture, handle) = seeded_repo("toml-branch-missing");
        let anchors = extract_toml_branch(&repo_fixture.path().join("absent"), repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert!(anchors.is_empty());
    }

    #[test]
    fn extract_doc_branch_returns_empty_vec_for_missing_dir() {
        let (repo_fixture, handle) = seeded_repo("doc-branch-missing");
        let anchors = extract_doc_branch(&repo_fixture.path().join("absent"), repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert!(anchors.is_empty());
    }

    // ======================================================================
    // A4 F1 — the LIVE runbook branches enforce a directory-cardinality cap.
    //
    // Before this fix both live branches called the UNCAPPED
    // `fdio::read_dir_names`, fully materializing a hostile directory's entire
    // listing into a `Vec<OsString>` before any extension filter ran — an
    // unbounded-alloc DoS reachable through `lattice ultramap resolve`. These
    // regressions drive the *production* branch bodies (`*_capped`, which the
    // public `extract_*_branch` wrappers call with `MAX_LIVE_RUNBOOK_DIR_ENTRIES`)
    // against a tiny injected cap, so a future refactor that silently reverted
    // either branch to the uncapped primitive fails here — even though every
    // `fdio` cap test would still pass. The cap value is injected only to avoid
    // materializing 100_000 real files; the code path under test is identical.
    // ======================================================================

    #[test]
    fn extract_toml_branch_refuses_a_directory_that_exceeds_the_cardinality_cap() {
        let (repo_fixture, handle) = seeded_repo("toml-branch-cardinality-cap");
        // Four entries against a cap of two: refused during enumeration, before
        // the whole listing is materialized (the DoS guard), not silently
        // truncated to a smaller-looking listing.
        for i in 0..4 {
            repo_fixture.write_file(&format!("runbooks/r{i}.toml"), SAMPLE_TOML);
        }
        let toml_dir = repo_fixture.path().join("runbooks");
        let err = extract_toml_branch_capped(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test(), 2)
            .expect_err("a directory over the cardinality cap must be refused, never listed unbounded");
        match err {
            UltramapError::Io { reason, .. } => assert!(
                reason.contains("cardinality") || reason.contains('2'),
                "expected the cardinality-cap refusal reason, got {reason:?}"
            ),
            other => panic!("expected an Io cardinality refusal, got {other:?}"),
        }
    }

    #[test]
    fn extract_doc_branch_refuses_a_directory_that_exceeds_the_cardinality_cap() {
        let (repo_fixture, handle) = seeded_repo("doc-branch-cardinality-cap");
        for i in 0..4 {
            repo_fixture.write_file(&format!("docs/d{i}.md"), SAMPLE_DOC);
        }
        let doc_dir = repo_fixture.path().join("docs");
        let err = extract_doc_branch_capped(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test(), 2)
            .expect_err("a directory over the cardinality cap must be refused, never listed unbounded");
        match err {
            UltramapError::Io { reason, .. } => assert!(
                reason.contains("cardinality") || reason.contains('2'),
                "expected the cardinality-cap refusal reason, got {reason:?}"
            ),
            other => panic!("expected an Io cardinality refusal, got {other:?}"),
        }
    }

    #[test]
    fn extract_toml_branch_admits_a_directory_exactly_at_the_cardinality_cap() {
        // The cap must refuse hostile floods WITHOUT rejecting a legitimate,
        // bounded directory: three `.toml` files under a cap of three succeed.
        let (repo_fixture, handle) = seeded_repo("toml-branch-cardinality-at-cap");
        for i in 0..3 {
            repo_fixture.write_file(&format!("runbooks/r{i}.toml"), SAMPLE_TOML);
        }
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors = extract_toml_branch_capped(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test(), 3)
            .expect("a directory exactly at the cardinality cap must still be admitted");
        assert_eq!(anchors.len(), 3, "each of the three valid runbooks must produce one anchor");
    }

    // ======================================================================
    // TOML branch: valid single-runbook shape.
    // ======================================================================

    #[test]
    fn extract_toml_branch_produces_exactly_one_anchor_for_a_single_valid_runbook() {
        let (repo_fixture, handle) = seeded_repo("toml-one-anchor");
        repo_fixture.write_file("runbooks/sample-runbook.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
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
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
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
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    #[test]
    fn extract_ignores_subdirectories_in_toml_dir() {
        let (repo_fixture, handle) = seeded_repo("toml-ignore-subdir");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        std::fs::create_dir_all(repo_fixture.path().join("runbooks/nested")).expect("mkdir nested");
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert_eq!(anchors.len(), 1);
    }

    #[test]
    fn extract_toml_branch_errors_on_a_directory_with_toml_extension() {
        // Round-3 fdio hardening: a directory is refused as a non-regular
        // file object (UnsafeTarget), no longer a later EISDIR Io error.
        let (repo_fixture, handle) = seeded_repo("toml-dir-named-toml");
        std::fs::create_dir_all(repo_fixture.path().join("runbooks/weird.toml")).expect("mkdir weird.toml");
        let toml_dir = repo_fixture.path().join("runbooks");
        let err = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect_err("must fail reading a directory as a file");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    // ======================================================================
    // TOML branch: malformed / incomplete documents.
    // ======================================================================

    #[test]
    fn extract_toml_branch_malformed_syntax_yields_parse_error() {
        let (repo_fixture, handle) = seeded_repo("malformed-toml");
        repo_fixture.write_file("runbooks/broken.toml", MALFORMED_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let err = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect_err("must fail to parse malformed toml");
        match err {
            UltramapError::Parse { surface, .. } => assert_eq!(surface, "runbook"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn extract_toml_branch_incomplete_document_yields_parse_error_mentioning_missing_fields() {
        let (repo_fixture, handle) = seeded_repo("incomplete-toml");
        repo_fixture.write_file("runbooks/incomplete.toml", INCOMPLETE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let err = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect_err("must fail on missing required fields");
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
        let err = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect_err("must refuse a symlinked toml leaf");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn extract_refuses_a_symlinked_ancestor_directory() {
        let (repo_fixture, handle) = seeded_repo("ancestor-symlink");
        let outside = ScratchRepo::new("ancestor-symlink-outside");
        let linked = repo_fixture.path().join("linked-runbooks");
        std::os::unix::fs::symlink(outside.path(), &linked).expect("seed symlink ancestor");
        let toml_dir = linked.join("nested");
        let err = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect_err("must refuse symlinked ancestor");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    // ======================================================================
    // Doc branch: valid single-doc shape.
    // ======================================================================

    #[test]
    fn extract_doc_branch_produces_exactly_one_anchor_for_a_single_markdown_doc() {
        let (repo_fixture, handle) = seeded_repo("doc-one-anchor");
        repo_fixture.write_file("docs/runbooks/burn-in-bring-up.md", SAMPLE_DOC);
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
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
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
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
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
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
        let anchors_a = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract a");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title B\n\nGATE-X-1 body");
        let anchors_b = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_changes_when_gate_tokens_change() {
        let (repo_fixture, handle) = seeded_repo("digest-tokens");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nGATE-X-1 body");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors_a = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract a");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nGATE-X-2 body");
        let anchors_b = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_changes_when_body_changes() {
        let (repo_fixture, handle) = seeded_repo("digest-body");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nfirst body");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors_a = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract a");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nsecond body");
        let anchors_b = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_differs_across_crlf_vs_lf_equivalent_content() {
        // As-built amendment (2026-07-12): the doc branch no longer
        // normalizes CRLF/trailing-whitespace before digesting (that
        // normalization was part of the removed structural digest formula,
        // `normalize_doc_text`) -- content_digest is now a PLAIN raw-bytes
        // hash of the file, so a purely cosmetic line-ending difference
        // legitimately changes it. This is the accepted, conservative
        // over-reporting direction (see `crate::anchor::content_digest_of_region`'s
        // own doc) -- the opposite of what this test asserted before the
        // amendment.
        let (repo_fixture_a, handle_a) = seeded_repo("digest-crlf-a");
        repo_fixture_a.write_file("docs/runbooks/one.md", "# Title\r\n\r\nbody line\r\n");
        let doc_dir_a = repo_fixture_a.path().join("docs/runbooks");
        let anchors_a = extract_doc_branch(&doc_dir_a, repo_fixture_a.path(), handle_a.head(), &DerivationToken::for_test()).expect("extract a");

        let (repo_fixture_b, handle_b) = seeded_repo("digest-crlf-b");
        repo_fixture_b.write_file("docs/runbooks/one.md", "# Title\n\nbody line\n");
        let doc_dir_b = repo_fixture_b.path().join("docs/runbooks");
        let anchors_b = extract_doc_branch(&doc_dir_b, repo_fixture_b.path(), handle_b.head(), &DerivationToken::for_test()).expect("extract b");

        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn doc_content_digest_is_a_hash_never_the_raw_body_bytes() {
        let (repo_fixture, handle) = seeded_repo("digest-not-raw");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nbody");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert_ne!(&anchors[0].content_digest()[..], b"# Title\n\nbody");
    }

    #[test]
    fn doc_content_digest_matches_the_crate_wide_whole_file_raw_bytes_formula() {
        let (repo_fixture, handle) = seeded_repo("digest-matches-formula");
        let body = "# Title\n\nGATE-X-1 body";
        repo_fixture.write_file("docs/runbooks/one.md", body);
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert_eq!(*anchors[0].content_digest(), content_digest_of_region(body.as_bytes(), None));
    }

    #[test]
    fn doc_content_digest_derivation_span_is_none_matching_the_whole_file_convention() {
        let (repo_fixture, handle) = seeded_repo("digest-span-none-doc-branch");
        repo_fixture.write_file("docs/runbooks/one.md", "# Title\n\nbody");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let anchors = extract_doc_branch(&doc_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract");
        assert!(anchors[0].derivation_span().is_none());
    }

    #[test]
    fn toml_content_digest_changes_when_file_content_changes() {
        let (repo_fixture, handle) = seeded_repo("toml-digest-change");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors_a = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract a");
        let modified = SAMPLE_TOML.replace("fixture step", "fixture step, modified");
        repo_fixture.write_file("runbooks/sample.toml", &modified);
        let anchors_b = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract b");
        assert_ne!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    #[test]
    fn toml_content_digest_is_deterministic_for_identical_bytes() {
        let (repo_fixture, handle) = seeded_repo("toml-digest-stable");
        repo_fixture.write_file("runbooks/sample.toml", SAMPLE_TOML);
        let toml_dir = repo_fixture.path().join("runbooks");
        let anchors_a = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract a");
        let anchors_b = extract_toml_branch(&toml_dir, repo_fixture.path(), handle.head(), &DerivationToken::for_test()).expect("extract b");
        assert_eq!(anchors_a[0].content_digest(), anchors_b[0].content_digest());
    }

    // ======================================================================
    // repo_relative_display — purely lexical (L1#5 fix).
    // ======================================================================

    #[test]
    fn repo_relative_display_via_a_real_discovered_repo_ends_with_the_relative_suffix() {
        let (repo_fixture, _handle) = seeded_repo("relative-display");
        repo_fixture.write_file("docs/runbooks/example.md", "# Example\n");
        let doc_dir = repo_fixture.path().join("docs/runbooks");
        let name = OsStr::new("example.md");
        let display = repo_relative_display(&doc_dir, name, repo_fixture.path());
        assert_eq!(display, "docs/runbooks/example.md");
    }

    #[test]
    fn repo_relative_display_falls_back_to_a_non_empty_string_when_outside_repo_root() {
        let (repo_fixture, _handle) = seeded_repo("relative-outside");
        let outside_dir = std::env::temp_dir().join(format!("ll-ultramap-runbook-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");
        let name = OsStr::new("orphan.md");
        let display = repo_relative_display(&outside_dir, name, repo_fixture.path());
        assert!(!display.is_empty());
        assert_eq!(display, outside_dir.join("orphan.md").display().to_string());
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn repo_relative_display_is_a_pure_function_of_its_three_arguments() {
        // No filesystem access at all -- neither `dir` nor `repo_root` need
        // to exist on disk for this to return a deterministic answer (the
        // L1#5 fix's own discipline).
        let dir = Path::new("/does/not/exist/docs/runbooks");
        let root = Path::new("/does/not/exist");
        let name = OsStr::new("phantom.md");
        assert_eq!(repo_relative_display(dir, name, root), "docs/runbooks/phantom.md");
        assert_eq!(repo_relative_display(dir, name, root), repo_relative_display(dir, name, root));
    }

    #[test]
    fn repo_relative_display_rejects_an_escaping_remainder_falls_back_to_absolute() {
        // A `dir` containing a literal ".." component after the matched
        // `repo_root` prefix must never produce a "repo-relative-looking"
        // string that could actually escape `repo_root` -- it degrades
        // honestly to the raw absolute display instead.
        let root = Path::new("/repo/root");
        let dir = Path::new("/repo/root/foo/../escape");
        let name = OsStr::new("evil.md");
        let display = repo_relative_display(dir, name, root);
        assert_eq!(display, dir.join(name).display().to_string());
    }

    // ======================================================================
    // has_extension / file_stem_string.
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
}
