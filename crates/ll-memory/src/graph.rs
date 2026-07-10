//! `ll-memory::graph` — vault-style markdown export of the capsule chain
//! with bidirectional (prev/next) links, plus a staleness/reciprocity audit
//! over an already-exported vault (P7-1/P7-6, the NA-1 metabolism gate:
//! `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2).
//!
//! ## What "export" produces
//!
//! [`export_vault`] walks `store`'s capsules in chain order and writes one
//! markdown note per capsule to `vault_dir` (created if missing): a small
//! frontmatter block (`id`/`index`/`source`/`authority`/`prev`/`next`),
//! the capsule's content rendered as a JSON code fence, then a `## Links`
//! section spelling out the Obsidian-style `[[wikilink]]` to the previous
//! and next capsule's note. "Bidirectional links" here means the append-
//! only capsule CHAIN rendered as a doubly-linked vault — not an arbitrary
//! graph: every note (except the genesis capsule) names the note that
//! points forward to it, and every note (except the tip) names the note it
//! points forward to.
//!
//! Each note's frontmatter `source` field records the capsule's
//! `content_hash` AT EXPORT TIME — the "names the capsule a note derives
//! from" provenance link `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2
//! (P7-6) calls for. This is a DIFFERENT thing from
//! `ll_cli::cmd::graph::GraphAction::Audit::source`, a CLI flag overriding
//! which ON-DISK capsule store path to audit against — the same English
//! word, two distinct, non-conflicting uses (see that module's own docs).
//!
//! ## What "audit" checks
//!
//! [`audit_staleness`] re-derives, for every capsule currently in `store`,
//! what its note SHOULD say (`content_hash`) and compares that against
//! what the note on disk ACTUALLY says (or "missing", if no note exists yet
//! for that index) — a note whose recorded `source` no longer matches the
//! live store (the store gained capsules after the last export, or a note
//! file was hand-edited/corrupted) surfaces as a [`StaleFinding`].
//! [`audit_bidi`] separately re-parses every note already on disk and
//! checks that every forward (`next`) link is reciprocated by a backward
//! (`prev`) link on the target note, and vice versa — pure structural
//! link-reciprocity, independent of the live store.
//!
//! Neither audit function mutates anything on disk. [`export_vault`] is
//! also `--reconcile`'s entire implementation: re-deriving and overwriting
//! the whole vault fresh from the store is always a safe, idempotent fix
//! for any staleness [`audit_staleness`] finds (see `ll_cli::cmd::graph`'s
//! `--reconcile` wiring).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::capsule::Capsule;
use crate::fdio::{self, FdIoError};
use crate::store::CapsuleStore;

/// The single error type returned by every fallible vault export/audit
/// operation in this module.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GraphError {
    /// Creating the vault directory failed.
    #[error("failed to create vault directory '{path}': {reason}")]
    CreateDir {
        /// The vault directory path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// Reading a note (or listing the vault directory) failed.
    #[error("failed to read '{path}': {reason}")]
    Read {
        /// The path that could not be read.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// Writing a note failed.
    #[error("failed to write '{path}': {reason}")]
    Write {
        /// The note path that could not be written.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// A note on disk could not be parsed (missing or malformed
    /// frontmatter).
    #[error("note '{path}' has malformed frontmatter: {reason}")]
    MalformedNote {
        /// The malformed note's path.
        path: String,
        /// A human-readable parse-failure reason.
        reason: String,
    },
    /// `vault_dir` (or one of its ancestor directories, or an individual
    /// note's path) exists as a symlink rather than a plain directory/file.
    /// Refused rather than followed: a hostile actor with local write
    /// access to `vault_dir`'s ancestor chain (or a pre-placed symlink at a
    /// note's predictable `capsule-NNNNNN.md` name) could redirect
    /// [`export_vault`]'s write onto an arbitrary file outside the intended
    /// vault (the same defect class `ll_cli::profiles::store` closed for
    /// `.lattice/keymap/`; see `crate::fdio`'s module doc for the
    /// fd-relative design that closes it here too).
    #[error("refusing to write under '{path}': a symlink was found where a plain directory/file was required")]
    UnsafeTarget {
        /// The path (for display only) whose entry was refused.
        path: String,
    },
}

/// Maps an [`FdIoError`] into a write-context [`GraphError`]: a symlink
/// refusal becomes [`GraphError::UnsafeTarget`]; any other I/O failure
/// pinning `vault_dir` becomes [`GraphError::CreateDir`], and any other I/O
/// failure writing an individual note becomes [`GraphError::Write`].
fn graph_create_dir_error(err: FdIoError) -> GraphError {
    match err {
        FdIoError::UnsafeTarget { path } => GraphError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => GraphError::CreateDir { path, reason },
    }
}

fn graph_write_error(err: FdIoError) -> GraphError {
    match err {
        FdIoError::UnsafeTarget { path } => GraphError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => GraphError::Write { path, reason },
    }
}

/// Maps an [`FdIoError`] into a read-context [`GraphError`]: a symlink
/// refusal becomes [`GraphError::UnsafeTarget`]; any other I/O failure
/// listing or reading under `vault_dir` becomes [`GraphError::Read`]. The
/// read-side mirror of [`graph_write_error`], used by [`audit_staleness`]/
/// [`audit_bidi`]'s fd-relative reads.
fn graph_read_error(err: FdIoError) -> GraphError {
    match err {
        FdIoError::UnsafeTarget { path } => GraphError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => GraphError::Read { path, reason },
    }
}

/// One markdown note [`export_vault`] wrote for a single capsule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedNote {
    /// This note's id (`capsule-000000`, ...).
    pub id: String,
    /// The capsule's chain-order index this note derives from.
    pub index: usize,
    /// The capsule's `content_hash` at export time — this note's recorded
    /// provenance (the frontmatter `source` field).
    pub source_content_hash: String,
    /// The previous capsule's note id, or `None` for the chain genesis.
    pub prev_id: Option<String>,
    /// The next capsule's note id, or `None` for the current chain tip.
    pub next_id: Option<String>,
}

/// One note re-parsed from disk (by [`audit_staleness`]/[`audit_bidi`]) —
/// structurally similar to [`ExportedNote`] but deliberately a SEPARATE
/// type: an [`ExportedNote`] is this module's own claim about what it just
/// wrote; a [`ParsedNote`] is a claim about what is ACTUALLY on disk right
/// now (which may have drifted, or been hand-edited, or never matched an
/// export at all) — the two must never be silently conflated. Every field
/// except `id` is optional because a hand-corrupted or partial note may be
/// missing any of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNote {
    /// This note's id, as recorded in its own frontmatter.
    pub id: String,
    /// This note's recorded capsule index, if present and well-formed.
    pub index: Option<usize>,
    /// This note's recorded `source` (capsule `content_hash`), if present.
    pub source_content_hash: Option<String>,
    /// This note's recorded `prev` link, if present.
    pub prev_id: Option<String>,
    /// This note's recorded `next` link, if present.
    pub next_id: Option<String>,
}

/// Formats the note id for the capsule at `index`: `capsule-000000`,
/// `capsule-000001`, ... — zero-padded to 6 digits so filenames sort
/// lexicographically in chain order.
#[must_use]
pub fn note_id(index: usize) -> String {
    format!("capsule-{index:06}")
}

fn note_path(vault_dir: &Path, index: usize) -> PathBuf {
    vault_dir.join(format!("{}.md", note_id(index)))
}

fn render_note(capsule: &Capsule, index: usize, prev_id: Option<&str>, next_id: Option<&str>) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    out.push_str("---\n");
    let _ = writeln!(out, "id: {}", note_id(index));
    let _ = writeln!(out, "index: {index}");
    let _ = writeln!(out, "source: {}", capsule.content_hash);
    let _ = writeln!(out, "authority: {}", capsule.authority.as_str());
    if let Some(p) = prev_id {
        let _ = writeln!(out, "prev: {p}");
    }
    if let Some(n) = next_id {
        let _ = writeln!(out, "next: {n}");
    }
    out.push_str("---\n\n");
    let _ = writeln!(out, "# {}\n", note_id(index));
    out.push_str("## Content\n\n```json\n");
    out.push_str(&serde_json::to_string_pretty(&capsule.content).unwrap_or_default());
    out.push_str("\n```\n\n## Links\n\n");
    match prev_id {
        Some(p) => {
            let _ = writeln!(out, "- prev: [[{p}]]");
        }
        None => out.push_str("- prev: (none -- chain genesis)\n"),
    }
    match next_id {
        Some(n) => {
            let _ = writeln!(out, "- next: [[{n}]]");
        }
        None => out.push_str("- next: (none -- chain tip)\n"),
    }
    out
}

/// Extracts the text between the first and second `---` delimiter lines
/// (the frontmatter block [`render_note`] writes), or `None` if the text
/// does not open with one, or the opening delimiter is never closed.
fn extract_frontmatter(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix("---\n")?;
    let end = rest.find("\n---\n")?;
    Some(&rest[..end])
}

/// Parses a [`ParsedNote`] from already-read note content (`raw`) — this
/// function itself performs NO I/O. [`audit_staleness`]/[`audit_bidi`]
/// obtain `raw` via a fd-relative read (see `crate::fdio`'s module doc)
/// before calling this, so a symlinked note is refused by THAT read before
/// ever reaching here; `display_path` is used only for error-message
/// context, never re-resolved.
fn parse_note_str(raw: &str, display_path: &Path) -> Result<ParsedNote, GraphError> {
    let frontmatter = extract_frontmatter(raw).ok_or_else(|| GraphError::MalformedNote {
        path: display_path.display().to_string(),
        reason: "no '---'-delimited frontmatter block found".to_string(),
    })?;
    let mut id = None;
    let mut index = None;
    let mut source = None;
    let mut prev = None;
    let mut next = None;
    for line in frontmatter.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "id" => id = Some(value.to_string()),
            "index" => index = value.parse::<usize>().ok(),
            "source" => source = Some(value.to_string()),
            "prev" => prev = Some(value.to_string()),
            "next" => next = Some(value.to_string()),
            _ => {}
        }
    }
    let id = id.ok_or_else(|| GraphError::MalformedNote {
        path: display_path.display().to_string(),
        reason: "frontmatter missing 'id'".to_string(),
    })?;
    Ok(ParsedNote {
        id,
        index,
        source_content_hash: source,
        prev_id: prev,
        next_id: next,
    })
}

/// Test-only convenience: reads `path` directly (plain, non-fd-relative —
/// deliberately confined to `#[cfg(test)]` fixtures with test-controlled
/// paths, never a production call path) then parses it via
/// [`parse_note_str`]. Production code never reads a note this way; see
/// [`audit_staleness`]/[`audit_bidi`] for the fd-relative reads that
/// replaced this as this module's own production entry point (the P7 SHO
/// LOW residual this closes).
#[cfg(test)]
fn parse_note(path: &Path) -> Result<ParsedNote, GraphError> {
    let raw = std::fs::read_to_string(path).map_err(|e| GraphError::Read {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;
    parse_note_str(&raw, path)
}

/// Exports every capsule in `store` (in chain order) as one markdown note
/// under `vault_dir` (created if missing), overwriting any note already
/// there — this is also `--reconcile`'s entire implementation.
///
/// # Security (fd-relative, closes the ancestor/leaf-swap TOCTOU)
///
/// `vault_dir` is pinned ONCE, at the very start of this call, as a single
/// owned directory file descriptor via [`fdio::open_dir_chain`] — every
/// ancestor component is opened `O_NOFOLLOW`-guarded (a symlink anywhere in
/// the chain is refused as [`GraphError::UnsafeTarget`] rather than
/// followed), creating any missing component along the way (the
/// fd-relative equivalent of the `fs::create_dir_all` this replaced). Every
/// note write below is then resolved by the kernel relative to that ONE
/// pinned directory inode via [`fdio::write_file_exclusive`] (a
/// same-directory `O_EXCL` temp file + fd-relative `renameat`), never by
/// re-joining `vault_dir`'s path string — so a hostile actor swapping
/// `vault_dir` (or any ancestor) for a symlink, or pre-placing one at a
/// note's predictable `capsule-NNNNNN.md` name, cannot redirect any write
/// this call performs, whether the swap happens before this call pins the
/// fd or after (see `crate::fdio`'s module doc for the full finding this
/// closes).
///
/// # Errors
///
/// Returns [`GraphError::CreateDir`] if `vault_dir` cannot be created,
/// [`GraphError::UnsafeTarget`] if `vault_dir` (or an ancestor, or an
/// individual note's target name) is a symlink, or [`GraphError::Write`] if
/// writing any individual note fails.
pub fn export_vault(store: &CapsuleStore, vault_dir: &Path) -> Result<Vec<ExportedNote>, GraphError> {
    let vault_fd = fdio::open_dir_chain(vault_dir, true).map_err(graph_create_dir_error)?;
    let capsules = store.capsules();
    let mut exported = Vec::with_capacity(capsules.len());
    for (index, capsule) in capsules.iter().enumerate() {
        let prev_id = (index > 0).then(|| note_id(index - 1));
        let next_id = (index + 1 < capsules.len()).then(|| note_id(index + 1));
        let rendered = render_note(capsule, index, prev_id.as_deref(), next_id.as_deref());
        let filename = format!("{}.md", note_id(index));
        let path = note_path(vault_dir, index);
        fdio::write_file_exclusive(&vault_fd, &filename, &path, rendered.as_bytes()).map_err(graph_write_error)?;
        exported.push(ExportedNote {
            id: note_id(index),
            index,
            source_content_hash: capsule.content_hash.clone(),
            prev_id,
            next_id,
        });
    }
    Ok(exported)
}

/// One capsule whose exported note has drifted from the live store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleFinding {
    /// The concerned capsule's chain-order index.
    pub capsule_index: usize,
    /// The concerned note's id.
    pub note_id: String,
    /// A human-readable description of the drift found.
    pub reason: String,
}

/// The result of [`audit_staleness`]: how many capsules were checked, and
/// every drift finding among them (empty = the vault fully reflects the
/// live store).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StaleReport {
    /// How many of `store`'s capsules were checked.
    pub capsules_checked: usize,
    /// Every staleness finding, in capsule-index order.
    pub findings: Vec<StaleFinding>,
}

impl StaleReport {
    /// Returns `true` if no staleness was found.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Builds the "no exported note found for this capsule" [`StaleFinding`]
/// [`audit_staleness`] pushes whenever a note is absent — whether because
/// `vault_dir` itself has never been created yet, or because this specific
/// note's file does not exist within an otherwise-existing vault. Kept as
/// its own function (rather than inlined twice) so both call sites stay
/// byte-identical.
fn missing_note_finding(index: usize) -> StaleFinding {
    StaleFinding {
        capsule_index: index,
        note_id: note_id(index),
        reason: "no exported note found for this capsule (never exported, or the vault is behind)".to_string(),
    }
}

/// Compares `vault_dir`'s exported notes against `store`'s LIVE capsules:
/// for every capsule currently in `store`, the note at that index must
/// exist, parse, record a `source` matching the capsule's actual
/// `content_hash`, AND byte-match a fresh [`render_note`] of the capsule —
/// anything else (a missing note, a malformed note, a `source` mismatch,
/// or a rendered body/links drift under an intact frontmatter) is a
/// [`StaleFinding`]. A store with MORE capsules than the vault has notes
/// for (the common case: capsules admitted after the last export) surfaces
/// as one "missing" finding per un-exported capsule; a vault with notes at
/// indexes BEYOND the store's length (a store rolled back or replaced
/// out-of-band) surfaces as one "orphan" finding per extra note — this is
/// what backs `graph audit --fail-on-stale`.
///
/// A GENUINELY MISSING `vault_dir` is not an error: every capsule simply
/// reports "missing" (nothing has ever been exported yet). An
/// EXISTING-but-UNREADABLE `vault_dir` (a permissions failure, or any other
/// I/O error distinct from "not found") is a real [`GraphError::Read`] --
/// the P7 SHO r3 finding this distinction closes: previously BOTH cases
/// collapsed to the same benign "missing" outcome, so an unreadable vault
/// silently audited as "every capsule missing" rather than surfacing the
/// read failure it actually hit.
///
/// # Security (fd-relative, closes the read-outside-the-vault finding)
///
/// `vault_dir` is pinned ONCE (if it already exists) as a single owned
/// directory fd via [`fdio::open_dir_chain`], and every note is then read
/// fd-relative via [`fdio::read_file_no_follow`] rather than the plain
/// `path.exists()` + `fs::read_to_string` this replaced — so a symlinked
/// `vault_dir` (or ancestor), or an individual note swapped in at its
/// predictable `capsule-NNNNNN.md` name, is refused outright rather than
/// followed into reading whatever it points at (see `crate::fdio`'s module
/// doc for the identical finding [`export_vault`] already closed on the
/// write side).
///
/// # Errors
///
/// Returns [`GraphError::UnsafeTarget`] if `vault_dir` (or an ancestor, or
/// an individual note's target name) is a symlink, or [`GraphError::Read`]
/// if `vault_dir` exists but cannot even be opened/listed (a permissions
/// failure — distinct from "missing", handled above) or for any other I/O
/// failure reading an existing note.
pub fn audit_staleness(store: &CapsuleStore, vault_dir: &Path) -> Result<StaleReport, GraphError> {
    let capsules = store.capsules();
    let dir_fd = match fdio::open_dir_chain(vault_dir, false) {
        Ok(fd) => Some(fd),
        Err(FdIoError::UnsafeTarget { path }) => return Err(GraphError::UnsafeTarget { path }),
        // A GENUINELY MISSING vault directory (ENOENT) means "nothing has
        // ever been exported yet" -- every capsule below simply reports
        // "missing", exactly as `!path.exists()` did before this
        // fd-relative rewrite.
        Err(err) if err.is_not_found() => None,
        // Any OTHER I/O failure (permission denied, a plain file blocking
        // the vault path, ...) means the vault EXISTS but could not
        // actually be checked -- a real error, never a silent "everything
        // missing" green.
        Err(err) => return Err(graph_read_error(err)),
    };
    let mut findings = Vec::new();
    for (index, capsule) in capsules.iter().enumerate() {
        let path = note_path(vault_dir, index);
        let Some(dir_fd) = dir_fd.as_ref() else {
            findings.push(missing_note_finding(index));
            continue;
        };
        let filename = format!("{}.md", note_id(index));
        let bytes = match fdio::read_file_no_follow(dir_fd, OsStr::new(&filename), &path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                findings.push(missing_note_finding(index));
                continue;
            }
            Err(err) => return Err(graph_read_error(err)),
        };
        match String::from_utf8(bytes) {
            Ok(raw) => match parse_note_str(&raw, &path) {
                Ok(parsed) => {
                    let matches = parsed.source_content_hash.as_deref() == Some(capsule.content_hash.as_str());
                    if matches {
                        // A matching 'source' line proves only that the
                        // FRONTMATTER still cites the right hash — it says
                        // nothing about the rendered body beneath it, which
                        // a hand edit can falsify while leaving the
                        // frontmatter intact. `render_note` is a pure
                        // function of the capsule and its chain neighbors,
                        // so the strongest honest check is a byte-compare
                        // against a fresh re-render: any drift (a tampered
                        // `## Content` block, or link topology left behind
                        // by capsules admitted after the last export) is
                        // staleness, never GREEN.
                        let prev_id = (index > 0).then(|| note_id(index - 1));
                        let next_id = (index + 1 < capsules.len()).then(|| note_id(index + 1));
                        let expected_render = render_note(capsule, index, prev_id.as_deref(), next_id.as_deref());
                        if raw != expected_render {
                            findings.push(StaleFinding {
                                capsule_index: index,
                                note_id: note_id(index),
                                reason: "note bytes do not match a re-render of the live capsule (rendered body or links drifted under an intact 'source' frontmatter)".to_string(),
                            });
                        }
                    } else {
                        findings.push(StaleFinding {
                            capsule_index: index,
                            note_id: note_id(index),
                            reason: format!(
                                "note 'source' ({:?}) does not match the live capsule's content_hash ({})",
                                parsed.source_content_hash, capsule.content_hash
                            ),
                        });
                    }
                }
                Err(err) => findings.push(StaleFinding {
                    capsule_index: index,
                    note_id: note_id(index),
                    reason: format!("note failed to parse: {err}"),
                }),
            },
            Err(err) => findings.push(StaleFinding {
                capsule_index: index,
                note_id: note_id(index),
                reason: format!("note failed to parse: not valid UTF-8 ({err})"),
            }),
        }
    }
    // Orphan scan: the loop above walks only the LIVE capsules, so a vault
    // holding `capsule-NNNNNN.md` notes at indexes the store no longer has
    // (a store rolled back or replaced out-of-band with a valid shorter
    // chain) would otherwise audit GREEN while exposing capsules the store
    // no longer contains. Every such orphan is a staleness finding.
    if let Some(dir_fd) = dir_fd.as_ref() {
        let names = fdio::read_dir_names(dir_fd, vault_dir).map_err(graph_read_error)?;
        let mut orphans: Vec<usize> = names
            .iter()
            .filter_map(|name| name.to_str())
            .filter_map(|name| orphan_note_index(name, capsules.len()))
            .collect();
        orphans.sort_unstable();
        for index in orphans {
            findings.push(StaleFinding {
                capsule_index: index,
                note_id: note_id(index),
                reason: format!(
                    "orphan note: the vault holds a note at capsule index {index} but the live store has only {} capsule(s) (store rolled back or replaced out-of-band)",
                    capsules.len()
                ),
            });
        }
    }
    Ok(StaleReport {
        capsules_checked: capsules.len(),
        findings,
    })
}

/// Returns `Some(index)` if `name` is a `capsule-NNNNNN.md` note filename
/// whose index falls at or beyond `store_len` (an orphan: the live store
/// has no capsule for it), `None` for live-range notes and for any file
/// that does not follow [`note_id`]'s naming scheme (foreign files are not
/// this audit's concern — [`audit_bidi`] covers structural link integrity
/// for everything else).
fn orphan_note_index(name: &str, store_len: usize) -> Option<usize> {
    let digits = name.strip_prefix("capsule-")?.strip_suffix(".md")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index = digits.parse::<usize>().ok()?;
    (index >= store_len).then_some(index)
}

/// One broken bidirectional-link expectation [`audit_bidi`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidiBreak {
    /// The note whose link is not reciprocated.
    pub note_id: String,
    /// A human-readable description of the break.
    pub reason: String,
}

/// The result of [`audit_bidi`]: how many notes on disk were checked, and
/// every reciprocity break among them (empty = fully bidirectional).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BidiReport {
    /// How many notes on disk were checked.
    pub notes_checked: usize,
    /// Every reciprocity break found.
    pub breaks: Vec<BidiBreak>,
}

impl BidiReport {
    /// Returns `true` if every forward/backward link on disk is
    /// reciprocated.
    #[must_use]
    pub fn is_reciprocal(&self) -> bool {
        self.breaks.is_empty()
    }
}

/// Re-parses every `*.md` note already on disk under `vault_dir` and
/// verifies bidirectional-link reciprocity: if note A's `next` points at
/// note B, B's `prev` must point back at A (and symmetrically for `prev`).
/// This check is entirely disk-local — it never consults the live capsule
/// store, so it catches a hand-edited/corrupted note even when
/// [`audit_staleness`] would report the store side clean. Two notes
/// declaring the same frontmatter `id` are always a [`BidiBreak`] (the
/// collision makes that id's reciprocity ambiguous), and the directory
/// listing is sorted before processing so the report is deterministic
/// regardless of filesystem iteration order.
///
/// A GENUINELY MISSING (never-exported) `vault_dir` (ENOENT) reports zero
/// notes checked, not an error. An EXISTING-but-UNREADABLE `vault_dir` (a
/// permissions failure, or any other I/O error distinct from "not found")
/// is a real [`GraphError::Read`] -- the P7 SHO r3 finding this distinction
/// closes: previously BOTH cases collapsed to the same empty/GREEN report,
/// so an unreadable vault silently audited as "fully reciprocal" (zero
/// checked, zero breaks) rather than surfacing the read failure it
/// actually hit.
///
/// # Security (fd-relative, closes the same read-outside-the-vault finding
/// [`audit_staleness`] closes)
///
/// `vault_dir` is pinned ONCE as a single owned directory fd via
/// [`fdio::open_dir_chain`]; entries are then listed fd-relative via
/// [`fdio::read_dir_names`] (never re-opening `vault_dir`'s path string to
/// list it), and each candidate note is read fd-relative via
/// [`fdio::read_file_no_follow`] rather than the plain `fs::read_dir` +
/// `fs::read_to_string` this replaced — so a symlinked `vault_dir` (or
/// ancestor), or an individual note swapped for a symlink, is refused
/// outright rather than followed into listing/reading whatever it points
/// at.
///
/// # Errors
///
/// Returns [`GraphError::UnsafeTarget`] if `vault_dir` (or an ancestor, or
/// an individual note) is a symlink, [`GraphError::Read`] if `vault_dir`
/// exists but cannot even be listed/read (a permissions failure — distinct
/// from "missing", handled above), or a [`GraphError::MalformedNote`]
/// propagated from parsing any note.
pub fn audit_bidi(vault_dir: &Path) -> Result<BidiReport, GraphError> {
    let dir_fd = match fdio::open_dir_chain(vault_dir, false) {
        Ok(fd) => fd,
        Err(FdIoError::UnsafeTarget { path }) => return Err(GraphError::UnsafeTarget { path }),
        // A GENUINELY MISSING vault directory (ENOENT) means "nothing has
        // ever been exported yet" -- reported as zero notes checked, not
        // an error.
        Err(err) if err.is_not_found() => return Ok(BidiReport::default()),
        // Any OTHER I/O failure (permission denied, a plain file blocking
        // the vault path, ...) means the vault EXISTS but could not
        // actually be listed -- a real error, never a silent empty/GREEN
        // report.
        Err(err) => return Err(graph_read_error(err)),
    };
    let mut names = fdio::read_dir_names(&dir_fd, vault_dir).map_err(graph_read_error)?;
    // Directory listing order is filesystem-dependent; sort so that every
    // step below (including which note survives a duplicate-id collision)
    // is deterministic across runs and machines on identical bytes.
    names.sort_unstable();
    let mut notes: BTreeMap<String, ParsedNote> = BTreeMap::new();
    let mut breaks = Vec::new();
    for name in names {
        if Path::new(&name).extension().and_then(OsStr::to_str) != Some("md") {
            continue;
        }
        let display_path = vault_dir.join(&name);
        let bytes = match fdio::read_file_no_follow(&dir_fd, &name, &display_path) {
            Ok(Some(bytes)) => bytes,
            // Vanished between listing and reading -- a benign concurrent
            // deletion race, not a finding (mirrors `audit_staleness`'s own
            // "missing means nothing exported yet" posture, applied to a
            // single note rather than the whole vault).
            Ok(None) => continue,
            Err(err) => return Err(graph_read_error(err)),
        };
        let raw = String::from_utf8(bytes).map_err(|err| GraphError::MalformedNote {
            path: display_path.display().to_string(),
            reason: format!("not valid UTF-8: {err}"),
        })?;
        let parsed = parse_note_str(&raw, &display_path)?;
        if let Some(displaced) = notes.insert(parsed.id.clone(), parsed) {
            // Two .md files declaring the same frontmatter id: whichever
            // one the map keeps, reciprocity for that id is ambiguous, so
            // the collision itself is always a break — silently letting
            // the last file win would make the report depend on which
            // note's links happened to survive.
            breaks.push(BidiBreak {
                note_id: displaced.id.clone(),
                reason: format!(
                    "duplicate note id '{}': more than one .md file under the vault declares it, so its link reciprocity is ambiguous",
                    displaced.id
                ),
            });
        }
    }
    for note in notes.values() {
        if let Some(next_id) = &note.next_id {
            match notes.get(next_id) {
                Some(target) if target.prev_id.as_deref() == Some(note.id.as_str()) => {}
                Some(_) => breaks.push(BidiBreak {
                    note_id: note.id.clone(),
                    reason: format!("'{}' links next to '{next_id}', but '{next_id}' does not link prev back", note.id),
                }),
                None => breaks.push(BidiBreak {
                    note_id: note.id.clone(),
                    reason: format!("'{}' links next to '{next_id}', which does not exist", note.id),
                }),
            }
        }
        if let Some(prev_id) = &note.prev_id {
            match notes.get(prev_id) {
                Some(target) if target.next_id.as_deref() == Some(note.id.as_str()) => {}
                Some(_) => breaks.push(BidiBreak {
                    note_id: note.id.clone(),
                    reason: format!("'{}' links prev to '{prev_id}', but '{prev_id}' does not link next back", note.id),
                }),
                None => breaks.push(BidiBreak {
                    note_id: note.id.clone(),
                    reason: format!("'{}' links prev to '{prev_id}', which does not exist", note.id),
                }),
            }
        }
    }
    Ok(BidiReport {
        notes_checked: notes.len(),
        breaks,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::{
        audit_bidi, audit_staleness, export_vault, extract_frontmatter, note_id, parse_note,
        GraphError,
    };
    use crate::capsule::Capsule;
    use crate::store::CapsuleStore;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir(label: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-memory-graph-test-{}-{label}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn store_with(dir: &std::path::Path, contents: &[serde_json::Value]) -> CapsuleStore {
        let mut store = CapsuleStore::open(&dir.join("capsules.json")).expect("opens");
        for content in contents {
            let tip = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(content.clone(), tip).expect("valid"))
                .expect("admits");
        }
        store
    }

    // ---- note_id ------------------------------------------------------------

    #[test]
    fn note_id_zero_pads_to_six_digits() {
        assert_eq!(note_id(0), "capsule-000000");
        assert_eq!(note_id(7), "capsule-000007");
        assert_eq!(note_id(123_456), "capsule-123456");
    }

    #[test]
    fn note_id_is_deterministic() {
        assert_eq!(note_id(42), note_id(42));
    }

    #[test]
    fn note_id_differs_for_different_indices() {
        assert_ne!(note_id(1), note_id(2));
    }

    // ---- extract_frontmatter --------------------------------------------------

    #[test]
    fn extract_frontmatter_finds_the_block_between_delimiters() {
        let raw = "---\nid: x\nindex: 0\n---\n\nbody";
        assert_eq!(extract_frontmatter(raw), Some("id: x\nindex: 0"));
    }

    #[test]
    fn extract_frontmatter_returns_none_without_a_leading_delimiter() {
        assert_eq!(extract_frontmatter("no frontmatter here"), None);
    }

    #[test]
    fn extract_frontmatter_returns_none_when_never_closed() {
        assert_eq!(extract_frontmatter("---\nid: x\nunterminated"), None);
    }

    #[test]
    fn extract_frontmatter_of_an_empty_block() {
        assert_eq!(extract_frontmatter("---\n\n---\nbody"), Some(""));
    }

    #[test]
    fn extract_frontmatter_requires_a_newline_immediately_before_the_closing_delimiter() {
        // "---\n---\nbody" has no blank line between the two delimiters, so
        // the closing "\n---\n" pattern is never found within the (empty)
        // remainder -- an honest, documented edge of the simple delimiter
        // scan, not a silent false-positive.
        assert_eq!(extract_frontmatter("---\n---\nbody"), None);
    }

    // ---- export_vault: basic shape --------------------------------------------

    #[test]
    fn export_vault_creates_the_vault_directory() {
        let dir = unique_test_dir("export-creates-dir");
        let store = store_with(&dir, &[json!("hello")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        assert!(vault_dir.is_dir());
        cleanup(&dir);
    }

    #[test]
    fn export_vault_writes_one_note_per_capsule() {
        let dir = unique_test_dir("export-one-per-capsule");
        let store = store_with(&dir, &[json!("a"), json!("b"), json!("c")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported.len(), 3);
        for i in 0..3 {
            assert!(vault_dir.join(format!("{}.md", note_id(i))).exists());
        }
        cleanup(&dir);
    }

    #[test]
    fn export_vault_over_an_empty_store_writes_nothing() {
        let dir = unique_test_dir("export-empty-store");
        let store = store_with(&dir, &[]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert!(exported.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn export_vault_records_each_notes_source_content_hash() {
        let dir = unique_test_dir("export-source-hash");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported[0].source_content_hash, store.capsules()[0].content_hash);
        cleanup(&dir);
    }

    #[test]
    fn export_vault_genesis_note_has_no_prev_id() {
        let dir = unique_test_dir("export-genesis-no-prev");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported[0].prev_id, None);
        cleanup(&dir);
    }

    #[test]
    fn export_vault_tip_note_has_no_next_id() {
        let dir = unique_test_dir("export-tip-no-next");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported[1].next_id, None);
        cleanup(&dir);
    }

    #[test]
    fn export_vault_middle_notes_link_both_directions() {
        let dir = unique_test_dir("export-middle-both-directions");
        let store = store_with(&dir, &[json!("a"), json!("b"), json!("c")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported[1].prev_id.as_deref(), Some(note_id(0).as_str()));
        assert_eq!(exported[1].next_id.as_deref(), Some(note_id(2).as_str()));
        cleanup(&dir);
    }

    #[test]
    fn export_vault_single_capsule_has_neither_prev_nor_next() {
        let dir = unique_test_dir("export-single-no-links");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported[0].prev_id, None);
        assert_eq!(exported[0].next_id, None);
        cleanup(&dir);
    }

    #[test]
    fn export_vault_is_idempotent_and_overwrites_stale_notes() {
        let dir = unique_test_dir("export-overwrites");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports once");
        std::fs::write(vault_dir.join(format!("{}.md", note_id(0))), "corrupted").expect("corrupt");
        export_vault(&store, &vault_dir).expect("exports again");
        let raw = std::fs::read_to_string(vault_dir.join(format!("{}.md", note_id(0)))).expect("reads back");
        assert!(raw.contains("source:"));
        cleanup(&dir);
    }

    #[test]
    fn export_vault_rendered_note_contains_the_content_json() {
        let dir = unique_test_dir("export-note-content");
        let store = store_with(&dir, &[json!({"finding": "green"})]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let raw = std::fs::read_to_string(vault_dir.join(format!("{}.md", note_id(0)))).expect("reads back");
        assert!(raw.contains("finding"));
        assert!(raw.contains("green"));
        cleanup(&dir);
    }

    #[test]
    fn export_vault_rendered_note_names_the_authority() {
        let dir = unique_test_dir("export-note-authority");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let raw = std::fs::read_to_string(vault_dir.join(format!("{}.md", note_id(0)))).expect("reads back");
        assert!(raw.contains("authority: authoritative"));
        cleanup(&dir);
    }

    // ---- parse_note -----------------------------------------------------------

    #[test]
    fn parse_note_round_trips_an_exported_note() {
        let dir = unique_test_dir("parse-round-trip");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        let parsed = parse_note(&vault_dir.join(format!("{}.md", note_id(0)))).expect("parses");
        assert_eq!(parsed.id, exported[0].id);
        assert_eq!(parsed.index, Some(0));
        assert_eq!(parsed.source_content_hash, Some(exported[0].source_content_hash.clone()));
        assert_eq!(parsed.next_id, exported[0].next_id);
        cleanup(&dir);
    }

    #[test]
    fn parse_note_fails_on_missing_file() {
        let dir = unique_test_dir("parse-missing-file");
        let err = parse_note(&dir.join("does-not-exist.md")).expect_err("must fail");
        assert!(matches!(err, GraphError::Read { .. }));
        cleanup(&dir);
    }

    #[test]
    fn parse_note_fails_on_no_frontmatter() {
        let dir = unique_test_dir("parse-no-frontmatter");
        let path = dir.join("bad.md");
        std::fs::write(&path, "just some text").expect("writes");
        let err = parse_note(&path).expect_err("must fail");
        assert!(matches!(err, GraphError::MalformedNote { .. }));
        cleanup(&dir);
    }

    #[test]
    fn parse_note_fails_when_id_is_missing() {
        let dir = unique_test_dir("parse-missing-id");
        let path = dir.join("bad.md");
        std::fs::write(&path, "---\nsource: abc\n---\n\nbody").expect("writes");
        let err = parse_note(&path).expect_err("must fail");
        assert!(matches!(err, GraphError::MalformedNote { .. }));
        cleanup(&dir);
    }

    #[test]
    fn parse_note_tolerates_unknown_frontmatter_keys() {
        let dir = unique_test_dir("parse-unknown-keys");
        let path = dir.join("ok.md");
        std::fs::write(&path, "---\nid: capsule-000000\nunknown: whatever\n---\n\nbody").expect("writes");
        let parsed = parse_note(&path).expect("parses");
        assert_eq!(parsed.id, "capsule-000000");
        cleanup(&dir);
    }

    // ---- audit_staleness: clean vault -----------------------------------------

    #[test]
    fn audit_staleness_immediately_after_export_is_fresh() {
        let dir = unique_test_dir("audit-fresh-after-export");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(report.is_fresh());
        assert_eq!(report.capsules_checked, 2);
        cleanup(&dir);
    }

    #[test]
    fn audit_staleness_over_an_empty_store_and_missing_vault_is_fresh() {
        let dir = unique_test_dir("audit-empty-store");
        let store = store_with(&dir, &[]);
        let vault_dir = dir.join("vault-never-created");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(report.is_fresh());
        assert_eq!(report.capsules_checked, 0);
        cleanup(&dir);
    }

    // ---- audit_staleness / audit_bidi: P7 SHO r3 -- existing-but-unreadable ------
    // vault must be a real GraphError::Read, never the same benign outcome a
    // genuinely MISSING vault gets (the false-green this campaign closes).

    #[test]
    fn audit_staleness_over_an_existing_but_unreadable_vault_is_a_read_error_not_a_false_fresh() {
        let dir = unique_test_dir("audit-staleness-unreadable-vault");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("create vault dir");
        std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o000)).expect("lock down vault dir");

        let result = audit_staleness(&store, &vault_dir);

        // Restore perms before cleanup regardless of outcome, or
        // `remove_dir_all` cannot even list the now-empty directory to
        // remove it.
        std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o700)).expect("restore perms for cleanup");

        let err = result.expect_err("an existing-but-unreadable vault must be a real error, not a silent 'everything missing' fresh report");
        assert!(matches!(err, GraphError::Read { .. }), "expected GraphError::Read, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_over_an_existing_but_unreadable_vault_is_a_read_error_not_a_false_green() {
        let dir = unique_test_dir("audit-bidi-unreadable-vault");
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("create vault dir");
        std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o000)).expect("lock down vault dir");

        let result = audit_bidi(&vault_dir);

        // Restore perms before cleanup regardless of outcome, or
        // `remove_dir_all` cannot even list the now-empty directory to
        // remove it.
        std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o700)).expect("restore perms for cleanup");

        let err = result.expect_err("an existing-but-unreadable vault must be a real error, not a silent empty/reciprocal false-green");
        assert!(matches!(err, GraphError::Read { .. }), "expected GraphError::Read, got {err:?}");
        cleanup(&dir);
    }

    // ---- audit_staleness: seeded stale (never exported / missing notes) ------------

    #[test]
    fn audit_staleness_reddens_when_the_vault_was_never_exported() {
        let dir = unique_test_dir("audit-never-exported");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault-absent");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(!report.is_fresh(), "an un-exported non-empty store must redden");
        assert_eq!(report.findings.len(), 1);
        cleanup(&dir);
    }

    #[test]
    fn audit_staleness_reddens_when_a_capsule_was_admitted_after_the_last_export() {
        let dir = unique_test_dir("audit-admitted-after-export");
        let mut store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let tip = store.expected_next_prev_hash();
        store
            .admit(Capsule::chained(json!("b"), tip).expect("valid"))
            .expect("admits");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(!report.is_fresh(), "a new capsule admitted after export must redden the audit");
        // The un-exported capsule surfaces as missing…
        assert!(report
            .findings
            .iter()
            .any(|f| f.capsule_index == 1 && f.reason.contains("no exported note")));
        // …and the previously-exported tip is stale too: its rendered
        // `next` link still claims chain-tip, which the re-render
        // byte-compare reports as drift.
        assert!(report.findings.iter().any(|f| f.capsule_index == 0 && f.reason.contains("re-render")));
        cleanup(&dir);
    }

    // ---- audit_staleness: seeded drift (hand-edited note) ----------------------------

    #[test]
    fn audit_staleness_reddens_on_a_hand_edited_source_field() {
        let dir = unique_test_dir("audit-hand-edited-source");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        let raw = std::fs::read_to_string(&note_path).expect("reads back");
        let drifted = raw.replacen(&store.capsules()[0].content_hash, &"f".repeat(64), 1);
        std::fs::write(&note_path, drifted).expect("writes drifted note");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(!report.is_fresh(), "a hand-edited source hash must redden the audit");
        cleanup(&dir);
    }

    #[test]
    fn audit_staleness_reddens_on_a_corrupted_unparseable_note() {
        let dir = unique_test_dir("audit-corrupted-note");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        std::fs::write(vault_dir.join(format!("{}.md", note_id(0))), "not a note at all").expect("corrupt");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(!report.is_fresh());
        assert!(report.findings[0].reason.contains("failed to parse"));
        cleanup(&dir);
    }

    #[test]
    fn audit_staleness_reddens_on_a_body_tamper_under_an_intact_frontmatter() {
        let dir = unique_test_dir("audit-body-tamper");
        let store = store_with(&dir, &[json!({"finding": "green"})]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        let raw = std::fs::read_to_string(&note_path).expect("reads back");
        // Falsify the rendered `## Content` body while leaving the
        // frontmatter (including its correct `source:` hash) untouched --
        // the drift class a source-line-only audit waves through GREEN.
        let tampered = raw.replace("\"finding\": \"green\"", "\"finding\": \"RED\"");
        assert_ne!(tampered, raw, "the fixture must actually change the body");
        std::fs::write(&note_path, tampered).expect("writes tampered note");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(!report.is_fresh(), "a falsified body under an intact frontmatter must redden the audit");
        assert!(report.findings[0].reason.contains("re-render"));
        cleanup(&dir);
    }

    #[test]
    fn audit_staleness_reddens_on_orphan_notes_beyond_the_store_length() {
        let dir = unique_test_dir("audit-orphan-notes");
        let big_store = store_with(&dir, &[json!("a"), json!("b"), json!("c")]);
        let vault_dir = dir.join("vault");
        export_vault(&big_store, &vault_dir).expect("exports all three");
        // A store rolled back / replaced out-of-band with a valid shorter
        // chain: audit against a 1-capsule store while the vault still
        // holds notes for indexes 1 and 2.
        let short_dir = dir.join("short");
        std::fs::create_dir_all(&short_dir).expect("creates the short store's directory");
        let short_store = store_with(&short_dir, &[json!("a")]);
        let report = audit_staleness(&short_store, &vault_dir).expect("audits");
        assert!(!report.is_fresh(), "orphan notes must redden the audit");
        let orphan_indexes: Vec<usize> = report
            .findings
            .iter()
            .filter(|f| f.reason.contains("orphan note"))
            .map(|f| f.capsule_index)
            .collect();
        assert_eq!(orphan_indexes, vec![1, 2]);
        cleanup(&dir);
    }

    #[test]
    fn audit_staleness_ignores_foreign_files_when_scanning_for_orphans() {
        let dir = unique_test_dir("audit-orphan-foreign");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        std::fs::write(vault_dir.join("README.md"), "not a capsule note").expect("writes foreign file");
        std::fs::write(vault_dir.join("capsule-notanumber.md"), "также not a note").expect("writes near-miss name");
        let report = audit_staleness(&store, &vault_dir).expect("audits");
        assert!(report.is_fresh(), "foreign files are not orphans: {:?}", report.findings);
        cleanup(&dir);
    }

    // ---- reconcile (== export_vault) closes the seeded staleness -------------------

    #[test]
    fn reconcile_greens_a_vault_that_missed_new_capsules() {
        let dir = unique_test_dir("reconcile-greens-missing");
        let mut store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("first export");
        let tip = store.expected_next_prev_hash();
        store
            .admit(Capsule::chained(json!("b"), tip).expect("valid"))
            .expect("admits");
        assert!(!audit_staleness(&store, &vault_dir).expect("audits").is_fresh());
        export_vault(&store, &vault_dir).expect("reconcile == export_vault");
        assert!(audit_staleness(&store, &vault_dir).expect("re-audits").is_fresh());
        cleanup(&dir);
    }

    #[test]
    fn reconcile_greens_a_hand_edited_note() {
        let dir = unique_test_dir("reconcile-greens-edited");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("first export");
        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        std::fs::write(&note_path, "corrupted beyond recognition").expect("corrupt");
        assert!(!audit_staleness(&store, &vault_dir).expect("audits").is_fresh());
        export_vault(&store, &vault_dir).expect("reconcile");
        assert!(audit_staleness(&store, &vault_dir).expect("re-audits").is_fresh());
        cleanup(&dir);
    }

    // ---- audit_bidi: clean vault -----------------------------------------------

    #[test]
    fn audit_bidi_over_a_freshly_exported_vault_is_reciprocal() {
        let dir = unique_test_dir("bidi-fresh");
        let store = store_with(&dir, &[json!("a"), json!("b"), json!("c")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let report = audit_bidi(&vault_dir).expect("audits");
        assert!(report.is_reciprocal());
        assert_eq!(report.notes_checked, 3);
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_always_breaks_on_a_duplicate_note_id() {
        let dir = unique_test_dir("bidi-duplicate-id");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        // A second .md file declaring an id the vault already has: which
        // note survives the map insert must never decide whether the audit
        // reports a defect -- the collision itself is always a break,
        // independent of filesystem iteration order.
        std::fs::write(
            vault_dir.join("dup.md"),
            format!("---\nid: {}\n---\n\nimpostor\n", note_id(0)),
        )
        .expect("writes duplicate-id note");
        let report = audit_bidi(&vault_dir).expect("audits");
        assert!(!report.is_reciprocal(), "a duplicate id must always break the audit");
        assert!(report
            .breaks
            .iter()
            .any(|b| b.reason.contains("duplicate note id") && b.note_id == note_id(0)));
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_over_a_missing_vault_dir_reports_zero_checked() {
        let dir = unique_test_dir("bidi-missing-vault");
        let report = audit_bidi(&dir.join("never-created")).expect("audits");
        assert_eq!(report.notes_checked, 0);
        assert!(report.is_reciprocal());
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_over_a_single_capsule_vault_is_reciprocal() {
        let dir = unique_test_dir("bidi-single");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        assert!(audit_bidi(&vault_dir).expect("audits").is_reciprocal());
        cleanup(&dir);
    }

    // ---- audit_bidi: seeded breaks ------------------------------------------------

    #[test]
    fn audit_bidi_detects_a_next_link_pointing_to_a_nonexistent_note() {
        let dir = unique_test_dir("bidi-next-nonexistent");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        let raw = std::fs::read_to_string(&note_path).expect("reads back");
        let broken = raw.replace("---\n\n", "next: capsule-999999\n---\n\n");
        std::fs::write(&note_path, broken).expect("writes broken note");
        let report = audit_bidi(&vault_dir).expect("audits");
        assert!(!report.is_reciprocal());
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_detects_a_one_sided_forward_link() {
        let dir = unique_test_dir("bidi-one-sided-forward");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        // Break note 1's prev link back to note 0 (note 0 still claims next
        // -> note 1, but note 1 no longer claims prev -> note 0).
        let note1_path = vault_dir.join(format!("{}.md", note_id(1)));
        let raw = std::fs::read_to_string(&note1_path).expect("reads back");
        let broken = raw.replace(&format!("prev: {}\n", note_id(0)), "");
        std::fs::write(&note1_path, broken).expect("writes broken note");
        let report = audit_bidi(&vault_dir).expect("audits");
        assert!(!report.is_reciprocal());
        assert!(report.breaks.iter().any(|b| b.note_id == note_id(0)));
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_detects_a_prev_link_pointing_to_a_nonexistent_note() {
        let dir = unique_test_dir("bidi-prev-nonexistent");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let note1_path = vault_dir.join(format!("{}.md", note_id(1)));
        let raw = std::fs::read_to_string(&note1_path).expect("reads back");
        let broken = raw.replace(&format!("prev: {}\n", note_id(0)), "prev: capsule-777777\n");
        std::fs::write(&note1_path, broken).expect("writes broken note");
        let report = audit_bidi(&vault_dir).expect("audits");
        assert!(!report.is_reciprocal());
        cleanup(&dir);
    }

    #[test]
    fn audit_bidi_ignores_non_markdown_files_in_the_vault_directory() {
        let dir = unique_test_dir("bidi-ignores-non-md");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        std::fs::write(vault_dir.join("README.txt"), "not a note").expect("writes stray file");
        let report = audit_bidi(&vault_dir).expect("audits");
        assert_eq!(report.notes_checked, 1);
        cleanup(&dir);
    }

    // ---- StaleReport / BidiReport ----------------------------------------------

    #[test]
    fn stale_report_default_is_fresh() {
        assert!(super::StaleReport::default().is_fresh());
    }

    #[test]
    fn bidi_report_default_is_reciprocal() {
        assert!(super::BidiReport::default().is_reciprocal());
    }

    // ---- GraphError Display / equality -----------------------------------------

    #[test]
    fn graph_error_create_dir_message_includes_path_and_reason() {
        let err = GraphError::CreateDir {
            path: "/tmp/x".to_string(),
            reason: "denied".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("/tmp/x"));
        assert!(msg.contains("denied"));
    }

    #[test]
    fn graph_error_malformed_note_message_includes_path_and_reason() {
        let err = GraphError::MalformedNote {
            path: "note.md".to_string(),
            reason: "missing id".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("note.md"));
        assert!(msg.contains("missing id"));
    }

    #[test]
    fn graph_errors_of_distinct_variants_are_not_equal() {
        let a = GraphError::Read {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = GraphError::Write {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn graph_error_debug_format_does_not_panic() {
        let err = GraphError::Read {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        assert!(!format!("{err:?}").is_empty());
    }

    // ---- larger chain end-to-end -------------------------------------------------

    #[test]
    fn export_then_audit_over_a_ten_capsule_chain_is_fully_clean() {
        let dir = unique_test_dir("ten-capsule-chain");
        let contents: Vec<serde_json::Value> = (0..10).map(|i| json!(format!("fact {i}"))).collect();
        let store = store_with(&dir, &contents);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported.len(), 10);
        assert!(audit_staleness(&store, &vault_dir).expect("audits").is_fresh());
        assert!(audit_bidi(&vault_dir).expect("audits").is_reciprocal());
        cleanup(&dir);
    }

    #[test]
    fn export_then_parse_every_note_has_a_consistent_chain_of_prev_next_ids() {
        let dir = unique_test_dir("chain-consistency");
        let contents: Vec<serde_json::Value> = (0..5).map(|i| json!(format!("fact {i}"))).collect();
        let store = store_with(&dir, &contents);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        for i in 0..5 {
            let parsed = parse_note(&vault_dir.join(format!("{}.md", note_id(i)))).expect("parses");
            assert_eq!(parsed.index, Some(i));
            if i > 0 {
                assert_eq!(parsed.prev_id.as_deref(), Some(note_id(i - 1).as_str()));
            }
            if i < 4 {
                assert_eq!(parsed.next_id.as_deref(), Some(note_id(i + 1).as_str()));
            }
        }
        cleanup(&dir);
    }

    // ---- ExportedNote / ParsedNote / StaleFinding / BidiBreak plumbing --------------

    #[test]
    fn exported_note_is_clonable_and_equality_comparable() {
        let dir = unique_test_dir("exported-note-equality");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        let cloned = exported[0].clone();
        assert_eq!(cloned, exported[0]);
        assert!(format!("{:?}", exported[0]).contains("ExportedNote"));
        cleanup(&dir);
    }

    #[test]
    fn parsed_note_is_clonable_and_equality_comparable() {
        let dir = unique_test_dir("parsed-note-equality");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let parsed = parse_note(&vault_dir.join(format!("{}.md", note_id(0)))).expect("parses");
        let cloned = parsed.clone();
        assert_eq!(cloned, parsed);
        assert!(format!("{parsed:?}").contains("ParsedNote"));
        cleanup(&dir);
    }

    #[test]
    fn stale_finding_is_clonable_and_equality_comparable() {
        let a = super::StaleFinding {
            capsule_index: 0,
            note_id: note_id(0),
            reason: "missing".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
        assert!(format!("{a:?}").contains("StaleFinding"));
    }

    #[test]
    fn bidi_break_is_clonable_and_equality_comparable() {
        let a = super::BidiBreak {
            note_id: note_id(1),
            reason: "broken".to_string(),
        };
        let b = a.clone();
        assert_eq!(a, b);
        assert!(format!("{a:?}").contains("BidiBreak"));
    }

    #[test]
    fn distinct_stale_findings_are_not_equal() {
        let a = super::StaleFinding {
            capsule_index: 0,
            note_id: note_id(0),
            reason: "missing".to_string(),
        };
        let b = super::StaleFinding {
            capsule_index: 1,
            note_id: note_id(1),
            reason: "missing".to_string(),
        };
        assert_ne!(a, b);
    }

    // ---- render_note / advisory authority --------------------------------------

    #[test]
    fn export_vault_rendered_note_names_advisory_authority_when_set() {
        let dir = unique_test_dir("export-note-advisory-authority");
        let path = dir.join("capsules.json");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let capsule = Capsule::genesis(json!("a"))
            .expect("valid")
            .with_authority(crate::capsule::CapsuleAuthority::Advisory);
        store.admit(capsule).expect("admits");
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let raw = std::fs::read_to_string(vault_dir.join(format!("{}.md", note_id(0)))).expect("reads back");
        assert!(raw.contains("authority: advisory"));
        cleanup(&dir);
    }

    #[test]
    fn export_vault_rendered_note_links_section_names_genesis_and_tip_explicitly() {
        let dir = unique_test_dir("export-note-links-text");
        let store = store_with(&dir, &[json!("only")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let raw = std::fs::read_to_string(vault_dir.join(format!("{}.md", note_id(0)))).expect("reads back");
        assert!(raw.contains("chain genesis"));
        assert!(raw.contains("chain tip"));
        cleanup(&dir);
    }

    // ---- GraphError additional coverage -----------------------------------------

    #[test]
    fn graph_error_write_variant_message_includes_path_and_reason() {
        let err = GraphError::Write {
            path: "note.md".to_string(),
            reason: "disk full".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("note.md"));
        assert!(msg.contains("disk full"));
    }

    #[test]
    fn graph_errors_of_the_same_variant_with_different_reasons_are_not_equal() {
        let a = GraphError::Read {
            path: "p".to_string(),
            reason: "one".to_string(),
        };
        let b = GraphError::Read {
            path: "p".to_string(),
            reason: "two".to_string(),
        };
        assert_ne!(a, b);
    }

    // ---- P7 SHO remediation: export_vault fd-relative symlink hardening -----------
    // (live cross-family SHO HIGH finding: `export_vault` previously did
    // `fs::create_dir_all(vault_dir)` then `fs::write(&note_path(...))` per
    // note -- a hostile pre-placed symlink at a predictable
    // `capsule-NNNNNN.md` name, or at `vault_dir`/one of its ancestors,
    // followed the symlink and clobbered an arbitrary user-writable file.
    // See `crate::fdio`'s module doc for the fd-relative design that closes
    // it, mirrored from the identically-shaped, already-judged
    // `ll_cli::profiles::store` precedent.)

    #[test]
    fn export_vault_refuses_a_preexisting_symlinked_note_and_leaves_the_target_untouched() {
        let dir = unique_test_dir("export-symlink-note");
        let outside = unique_test_dir("export-symlink-note-outside");
        let decoy = outside.join("decoy.md");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("mkdir vault");
        std::os::unix::fs::symlink(&decoy, vault_dir.join(format!("{}.md", note_id(0)))).expect("seed attacker symlink");

        let err = export_vault(&store, &vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn export_vault_refuses_when_the_vault_dir_itself_is_a_symlink() {
        let dir = unique_test_dir("export-symlink-vault-dir");
        let outside = unique_test_dir("export-symlink-vault-dir-outside");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        std::os::unix::fs::symlink(&outside, &vault_dir).expect("seed attacker symlink");

        let err = export_vault(&store, &vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(
            !outside.join(format!("{}.md", note_id(0))).exists(),
            "must never write through the symlinked vault directory"
        );
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn export_vault_refuses_when_an_ancestor_of_the_vault_dir_is_a_symlink() {
        let dir = unique_test_dir("export-symlink-vault-ancestor");
        let outside = unique_test_dir("export-symlink-vault-ancestor-outside");
        let store = store_with(&dir, &[json!("a")]);
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed attacker ancestor symlink");
        let vault_dir = linked.join("vault");

        let err = export_vault(&store, &vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(
            !outside.join("vault").join(format!("{}.md", note_id(0))).exists(),
            "must never traverse through the symlinked ancestor"
        );
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn export_vault_round_trips_normally_after_the_fd_relative_hardening() {
        let dir = unique_test_dir("export-round-trip-post-hardening");
        let store = store_with(&dir, &[json!("a"), json!("b"), json!("c")]);
        let vault_dir = dir.join("vault");
        let exported = export_vault(&store, &vault_dir).expect("exports");
        assert_eq!(exported.len(), 3);
        assert!(audit_staleness(&store, &vault_dir).expect("audits").is_fresh());
        assert!(audit_bidi(&vault_dir).expect("audits").is_reciprocal());
        cleanup(&dir);
    }

    // ---- P7 SHO remediation r2: audit_staleness/audit_bidi read hardening ---------
    // (live cross-family SHO MED/LOW finding: `parse_note`/`audit_staleness`/
    // `audit_bidi` previously used plain `fs::read_to_string`/`fs::read_dir`
    // on a caller-supplied vault directory -- a symlinked vault dir, ancestor,
    // or an individual note swapped for a symlink could make `audit` READ
    // outside the intended vault. See `crate::fdio`'s module doc for the
    // fd-relative design that closes it, mirrored from `export_vault`'s own
    // write-side precedent above.)

    #[test]
    fn audit_staleness_refuses_when_the_vault_dir_itself_is_a_symlink() {
        let dir = unique_test_dir("audit-staleness-symlink-vault-dir");
        let outside = unique_test_dir("audit-staleness-symlink-vault-dir-outside");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        std::os::unix::fs::symlink(&outside, &vault_dir).expect("seed attacker symlink");

        let err = audit_staleness(&store, &vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn audit_staleness_refuses_when_an_ancestor_of_the_vault_dir_is_a_symlink() {
        let dir = unique_test_dir("audit-staleness-symlink-ancestor");
        let outside = unique_test_dir("audit-staleness-symlink-ancestor-outside");
        let store = store_with(&dir, &[json!("a")]);
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed attacker ancestor symlink");
        let vault_dir = linked.join("vault");

        let err = audit_staleness(&store, &vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn audit_bidi_refuses_when_the_vault_dir_itself_is_a_symlink() {
        let dir = unique_test_dir("audit-bidi-symlink-vault-dir");
        let outside = unique_test_dir("audit-bidi-symlink-vault-dir-outside");
        std::fs::write(outside.join("secret.md"), "---\nid: capsule-000099\n---\n\nattacker content").expect("seed decoy note");
        let vault_dir = dir.join("vault");
        std::os::unix::fs::symlink(&outside, &vault_dir).expect("seed attacker symlink");

        let err = audit_bidi(&vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn audit_bidi_refuses_when_an_ancestor_of_the_vault_dir_is_a_symlink() {
        let dir = unique_test_dir("audit-bidi-symlink-ancestor");
        let outside = unique_test_dir("audit-bidi-symlink-ancestor-outside");
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed attacker ancestor symlink");
        let vault_dir = linked.join("vault");

        let err = audit_bidi(&vault_dir).expect_err("must refuse");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn audit_staleness_refuses_a_symlinked_note_and_never_reads_the_target() {
        let dir = unique_test_dir("audit-staleness-symlink-note");
        let outside = unique_test_dir("audit-staleness-symlink-note-outside");
        let decoy = outside.join("decoy.md");
        std::fs::write(&decoy, "top-secret-attacker-payload").expect("seed decoy");
        let store = store_with(&dir, &[json!("a")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        std::fs::remove_file(&note_path).expect("remove the legitimate note");
        std::os::unix::fs::symlink(&decoy, &note_path).expect("attacker swaps the note for a symlink pointing outside the vault");

        let err = audit_staleness(&store, &vault_dir).expect_err("must refuse rather than read the decoy");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        let rendered = err.to_string();
        assert!(
            !rendered.contains("top-secret-attacker-payload"),
            "the victim file's content must never be read into the report: {rendered}"
        );

        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable, unmodified");
        assert_eq!(on_disk, "top-secret-attacker-payload", "the decoy itself must remain untouched by the refused audit");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- THE MARQUEE TEST: audit against a symlinked note refuses without reading it ----
    // (per the P7 SHO brief: "audit against a symlinked note points outside
    // the vault => typed refusal, victim file not read into the report".)

    #[test]
    fn audit_bidi_refuses_a_symlinked_note_pointing_outside_the_vault_and_never_reads_the_target() {
        let dir = unique_test_dir("audit-bidi-symlink-note-marquee");
        let outside = unique_test_dir("audit-bidi-symlink-note-marquee-outside");
        let decoy = outside.join("decoy.md");
        std::fs::write(&decoy, "top-secret-attacker-payload").expect("seed decoy");
        let store = store_with(&dir, &[json!("a"), json!("b")]);
        let vault_dir = dir.join("vault");
        export_vault(&store, &vault_dir).expect("exports");
        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        std::fs::remove_file(&note_path).expect("remove the legitimate note");
        std::os::unix::fs::symlink(&decoy, &note_path).expect("attacker swaps the note for a symlink pointing outside the vault");

        let err = audit_bidi(&vault_dir).expect_err("must refuse rather than read outside the vault");
        assert!(matches!(err, GraphError::UnsafeTarget { .. }), "expected typed UnsafeTarget refusal, got {err:?}");
        let rendered = err.to_string();
        assert!(
            !rendered.contains("top-secret-attacker-payload"),
            "the victim file's content must never be read into the report: {rendered}"
        );

        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable, unmodified");
        assert_eq!(on_disk, "top-secret-attacker-payload", "the decoy itself must remain untouched by the refused audit");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- MARQUEE: swap-after-pin race is closed (the P6 marquee-test shape) -------
    // Exercises the exact fd-pin-then-write composition `export_vault`
    // itself performs (`crate::fdio::open_dir_chain` then
    // `crate::fdio::write_file_exclusive`) to prove the race is closed at
    // THIS call site, not merely in `crate::fdio`'s own unit tests.

    #[test]
    fn export_vault_write_through_an_already_pinned_fd_is_immune_to_a_post_open_vault_dir_swap() {
        let dir = unique_test_dir("export-swap-after-pin");
        let outside = unique_test_dir("export-swap-after-pin-outside");
        let vault_dir = dir.join("vault");
        let moved_original = vault_dir.with_extension("moved-original");

        // Pin vault_dir's fd exactly the way `export_vault` does internally
        // -- BEFORE the attacker's swap below.
        let vault_fd = crate::fdio::open_dir_chain(&vault_dir, true).expect("pins vault dir");

        // Attacker: rename the real vault dir aside (a rename never
        // invalidates an already-open fd to it) and replace vault_dir's
        // ORIGINAL path with a symlink to `outside`, strictly AFTER the fd
        // above was already pinned.
        std::fs::rename(&vault_dir, &moved_original).expect("attacker renames vault dir out of the way");
        std::os::unix::fs::symlink(&outside, &vault_dir).expect("attacker replaces vault dir with a symlink");

        let note_path = vault_dir.join(format!("{}.md", note_id(0)));
        crate::fdio::write_file_exclusive(&vault_fd, &format!("{}.md", note_id(0)), &note_path, b"note contents")
            .expect("write through the already-pinned fd must still succeed");

        assert!(
            moved_original.join(format!("{}.md", note_id(0))).exists(),
            "the write must land wherever vault_fd was pinned, now only reachable via moved_original"
        );
        assert!(
            !outside.join(format!("{}.md", note_id(0))).exists(),
            "the write must never follow the post-pin symlink swap"
        );

        let _ = std::fs::remove_file(&vault_dir);
        cleanup(&dir);
        cleanup(&moved_original);
        cleanup(&outside);
    }
}
