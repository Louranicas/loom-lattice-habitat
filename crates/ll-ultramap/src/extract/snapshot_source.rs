//! The `SnapshotSource` seam skeleton (RULING R-P0-2, grill R2 rounds
//! r9/r10) — a single, narrow abstraction over "enumerate/read this
//! surface's files", implemented once against the **working tree**
//! ([`WorkTreeSource`], wrapping the existing fd-pinned
//! [`crate::repo::ReadCapability`]) and once against the **pinned `HEAD`
//! commit** ([`HeadSource`], wrapping [`crate::repo::RepoAt`] via the new
//! [`crate::repo::RepoAt::list_tree_at_head`]/[`crate::repo::
//! RepoAt::read_blob_at_head`] pair).
//!
//! # RB-3 origin: skeleton only, no extractor reroute in that tranche
//!
//! This module was originally built purely to stand up the seam's *shape*:
//! the [`SnapshotSource`] trait plus its two implementors, with nothing
//! consuming them yet — every concrete extractor (`code`/`just`/`runbook`/
//! `receipt`/`census`) kept reading exactly as it had before this file
//! existed, via its own direct [`crate::repo::ReadCapability`] calls. That
//! boundary is now P1's own ground: `census`/`just`/`runbook`/`receipt`
//! were rerouted through this seam in earlier P1-A steps, and
//! [`crate::extract::code::CodeExtractor::extract`] (the live worktree
//! path) now routes its own `.rs` file discovery through
//! [`WorkTreeSource::enumerate_pruned`] as of the amendment immediately
//! below — see that method's own doc for why a THIRD, pruning-aware
//! enumeration method exists beside `enumerate`/`read`.
//! [`crate::extract::code::CodeExtractor::extract_committed`] (the
//! committed-audit path) deliberately does NOT consume [`HeadSource`] —
//! see that function's own doc for why (the `F2b` member-vs-tracked-path
//! work budget lives in a purpose-built matcher this generic seam has no
//! equivalent for; rerouting it would silently drop that budget).
//!
//! # P1-A worktree seam conversion amendment — `enumerate_pruned`
//!
//! [`crate::extract::code`]'s OWN pre-seam `.rs`-discovery walk pruned
//! build-artifact/VCS-tooling directories (`target/`, `node_modules/`, any
//! dotdir) BEFORE ever descending into them, so a symlink living inside one
//! of those directories (a gitignored `target/` build directory routinely
//! contains exactly this) was never encountered at all. This module's own
//! [`SnapshotSource::enumerate`]/[`WorkTreeSource::enumerate`] descend
//! EVERYWHERE except `.git`, so pointing `code`'s member-root walk at plain
//! `enumerate` would have hard-refused on that same symlink instead of
//! silently skipping the directory containing it — a real, security-
//! relevant regression (`tests/kill_test.rs` catches exactly this shape
//! over the real habitat checkout's own `target/`). [`SnapshotSource::
//! enumerate_pruned`] closes that gap: a default, enumerate-then-filter
//! method safe for any source whose plain `enumerate` never errors on a
//! prunable entry (a committed git tree, or a synthetic mock), and a
//! [`WorkTreeSource`]-specific override that prunes DURING descent instead
//! — see [`WorkTreeSource`]'s own `enumerate_pruned` doc for the exact
//! mechanism, and this module's own "`enumerate_pruned` —" test section for
//! the marquee regression proof (a symlink living inside a pruned directory
//! is never touched, while one living OUTSIDE any pruned directory is still
//! refused exactly as before).
//!
//! # Why the seam exists: the asymmetry is the whole point
//!
//! A file committed at `HEAD` but since deleted from the working tree is
//! visible through [`HeadSource`] and invisible through [`WorkTreeSource`];
//! symmetrically, a brand-new file created in the working tree but never
//! committed is visible through [`WorkTreeSource`] and invisible through
//! [`HeadSource`]. Neither behavior is a bug in the other — they are two
//! different, both honest, answers to "what does this surface's file set
//! look like right now" depending on which snapshot "right now" means. A
//! future Live resolution path needs the working-tree answer; the
//! existing Versioned resolution path (`resolve.rs`'s committed-digest
//! condition, RULING R-P0-2 r5/H3) needs the `HEAD` answer. This module's
//! own test suite proves the asymmetry directly rather than merely
//! asserting it in prose (see the "cross-source parity" test section).
//!
//! # Contract every implementor honors identically
//!
//! - [`SnapshotSource::enumerate`] lists every path under `rel_dir`
//!   (repository-root-relative), **recursively**, sorted ascending. A
//!   missing or (from the source's own perspective) empty `rel_dir`
//!   yields `Ok(Vec::new())`, never an error — see
//!   [`crate::repo::RepoAt::list_tree_at_head`]'s own doc for the
//!   `HeadSource` side of this and this module's `WorkTreeSource`
//!   implementation for the working-tree side.
//! - [`SnapshotSource::read`] reads one path's raw bytes, returning
//!   `Ok(None)` for a genuinely missing path — never an error.
//! - Both methods refuse (as a hard [`UltramapError::UnsafeTarget`] or
//!   [`UltramapError::Io`] error, **never** a silent skip) a symlink, an
//!   unsafe (`..`-escaping or absolute) path, or a genuine read failure —
//!   this seam never launders an anomaly into an empty result the way
//!   "missing" legitimately is one.

// RB-3 origin note: every item below is real, complete, and directly
// exercised by this file's own `#[cfg(test)]` suite (69 tests, as of the
// `enumerate_pruned` addition — see the "P1-A worktree seam conversion"
// amendment above). Both implementors are now genuinely production-
// reachable from a plain, non-`--cfg test` build: `WorkTreeSource` via
// `extract::code::CodeExtractor::extract` (`WorkTreeSource::
// enumerate_pruned`, this tranche's own addition), and `HeadSource` via
// `extract::{census,just,runbook,receipt}`'s own `extract_committed`
// methods (wired in earlier P1-A steps, predating this tranche). The RB-3
// tranche's own `#[allow(dead_code)]` this comment used to justify is no
// longer needed at all — verified empirically (removing it produces zero
// warnings from a plain `cargo check -p ll-ultramap --lib`, both before and
// after this tranche's own edits) rather than merely assumed stale, so it
// is removed here instead of carried forward as unexplained dead weight.

use std::path::Path;

use crate::error::UltramapError;
use crate::fdio::DEFAULT_MAX_READ_BYTES;
use crate::repo::{ReadCapability, RepoAt};

/// Per-directory entry-count ceiling [`enumerate_worktree_dir`] passes to
/// every [`ReadCapability::read_dir`] call it makes. `ReadCapability::
/// read_dir` requires an explicit cap on every call (it has no
/// unconditional/unbounded listing method at all); 100,000 is generous for
/// any directory this seam is realistically pointed at while still
/// refusing, rather than silently truncating, a pathological flood.
const MAX_ENUMERATE_ENTRIES_PER_DIR: usize = 100_000;

/// Directory-recursion depth ceiling [`enumerate_worktree_dir`] enforces
/// (mirroring `extract::code`'s own `MAX_CODE_DIR_DEPTH` law for the same
/// reason: this recursion is not stack-safe against unbounded depth, so a
/// pathologically deep working-tree chain must be a typed refusal rather
/// than a stack overflow). 64 levels comfortably covers every real
/// directory shape in this habitat while still bounding the recursion.
const MAX_ENUMERATE_DEPTH: usize = 64;

/// Aggregate path-count ceiling across an entire [`WorkTreeSource::
/// enumerate`] walk, independent of [`MAX_ENUMERATE_ENTRIES_PER_DIR`] (a
/// wide *tree* of many small directories could stay under the per-directory
/// cap at every single level while still producing an unbounded total).
/// Matches `repo::MAX_TREE_ENTRIES`'s order of magnitude, since both
/// represent the same kind of quantity: the total tracked/enumerable path
/// count under one commit or working tree.
const MAX_ENUMERATE_TOTAL_PATHS: usize = 200_000;

/// A single, narrow read-only view over "this surface's files right now"
/// — implemented once against the working tree ([`WorkTreeSource`]) and
/// once against a pinned `HEAD` commit ([`HeadSource`]). See this module's
/// own doc comment for the full contract both implementors honor
/// identically, and for why the two implementors' answers legitimately
/// diverge on a dirty tree.
pub(crate) trait SnapshotSource {
    /// Lists every path under `rel_dir` (repository-root-relative),
    /// recursively, sorted ascending. `rel_dir` empty (`""`) means "the
    /// whole tree this source observes". A missing directory, or one
    /// this source considers to have no entries beneath it, is
    /// `Ok(Vec::new())` — never an error.
    ///
    /// # Errors
    ///
    /// Returns an [`UltramapError`] for a genuine read failure: an unsafe
    /// path (absolute, `..`-escaping, or option-like), a symlink
    /// encountered while descending, or an underlying I/O/git failure —
    /// never for a path this source simply cannot find.
    fn enumerate(&self, rel_dir: &str) -> Result<Vec<String>, UltramapError>;

    /// Reads `rel_path`'s raw bytes as this source currently observes
    /// them. `Ok(None)` means `rel_path` does not exist from this
    /// source's own point of view — never an error.
    ///
    /// # Errors
    ///
    /// Returns an [`UltramapError`] for a genuine read failure: an unsafe
    /// path, a symlinked target, or an underlying I/O/git failure — never
    /// for a path this source simply cannot find.
    fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError>;

    /// Like [`SnapshotSource::enumerate`], but drops every path that has a
    /// component `c` for which `skip_dir(c)` is `true` — the pruned
    /// enumeration a caller walking one directory tree wants when it must
    /// never even attempt to look inside a named subtree (build artifacts,
    /// VCS/tooling internals, ...) restoring the "prune BEFORE descending"
    /// discipline a plain `enumerate`-then-filter can only approximate
    /// AFTER the fact.
    ///
    /// The DEFAULT body given here is exactly that after-the-fact
    /// approximation — `enumerate` first, `retain` second — and is only
    /// SAFE for a source whose [`SnapshotSource::enumerate`] never errors on
    /// an entry that `skip_dir` would have pruned (a committed git tree, or
    /// a synthetic in-memory mock, neither of which can encounter a
    /// filesystem anomaly `enumerate` cannot already tolerate).
    /// [`WorkTreeSource`] overrides this method instead of inheriting the
    /// default: pruning AFTER a full unpruned [`SnapshotSource::enumerate`]
    /// would be actively unsafe there — an unpruned working-tree walk can
    /// hard-refuse (as [`UltramapError::UnsafeTarget`]) on a symlink living
    /// inside a directory `skip_dir` would have pruned (a gitignored
    /// `target/` build directory routinely contains such symlinks) BEFORE
    /// this method's own `retain` step would ever have had a chance to drop
    /// it. See [`WorkTreeSource`]'s own `enumerate_pruned` override doc for
    /// the exact fix.
    ///
    /// # Errors
    ///
    /// See [`SnapshotSource::enumerate`].
    fn enumerate_pruned(&self, rel_dir: &str, skip_dir: &dyn Fn(&str) -> bool) -> Result<Vec<String>, UltramapError> {
        let mut listed = self.enumerate(rel_dir)?;
        listed.retain(|path| !Path::new(path).components().any(|c| c.as_os_str().to_str().is_some_and(&skip_dir)));
        Ok(listed)
    }
}

// ============================================================================
// WorkTreeSource — the working-tree-backed implementor.
// ============================================================================

/// [`SnapshotSource`] backed by the current working tree, via an existing,
/// already fd-pinned [`ReadCapability`] — never a raw
/// `std::fs`/`std::path` walk of its own. [`WorkTreeSource::enumerate`]
/// recursively descends using exactly the same two `ReadCapability`
/// primitives every other reader in this crate uses
/// ([`ReadCapability::read_dir`]/[`ReadCapability::read_file`]), and never
/// descends into the repository's own `.git` metadata directory (see
/// [`GIT_METADATA_DIR_NAME`]) — this is a
/// deliberate choice, not an incidental one — inventing a second,
/// parallel filesystem-walking mechanism here would reopen the exact
/// symlink/TOCTOU surface `fdio.rs`'s fd-relative, `O_NOFOLLOW` discipline
/// exists to close everywhere else in this crate.
pub(crate) struct WorkTreeSource<'a> {
    capability: &'a ReadCapability,
}

impl<'a> WorkTreeSource<'a> {
    /// Wraps an already-opened [`ReadCapability`]. Borrows rather than
    /// takes ownership: `ReadCapability` holds a raw directory file
    /// descriptor with no `Clone` impl, and a caller (a future P1
    /// extractor) legitimately needs to keep using the same capability for
    /// its own reads alongside this wrapper.
    #[must_use]
    pub(crate) fn new(capability: &'a ReadCapability) -> WorkTreeSource<'a> {
        WorkTreeSource { capability }
    }
}

impl SnapshotSource for WorkTreeSource<'_> {
    /// See [`SnapshotSource::enumerate`]. Descends via
    /// [`enumerate_worktree_dir`]; a symlink encountered anywhere in the
    /// walk (whether it would have been a subdirectory or a leaf file) is
    /// refused as a hard [`UltramapError::UnsafeTarget`] — this seam never
    /// silently drops an entry it declines to follow.
    ///
    /// # Errors
    ///
    /// See [`SnapshotSource::enumerate`] and [`enumerate_worktree_dir`].
    fn enumerate(&self, rel_dir: &str) -> Result<Vec<String>, UltramapError> {
        let mut out = Vec::new();
        enumerate_worktree_dir(self.capability, rel_dir, &mut out, 0, &|_| false)?;
        out.sort();
        Ok(out)
    }

    /// See [`SnapshotSource::read`]. A direct pass-through to
    /// [`ReadCapability::read_file`], bounded to
    /// [`crate::fdio::DEFAULT_MAX_READ_BYTES`] — the same ceiling every
    /// other production caller of that method already uses
    /// (`resolve.rs`'s `stamp_freshness`).
    ///
    /// # Errors
    ///
    /// See [`SnapshotSource::read`].
    fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
        self.capability.read_file(Path::new(rel_path), DEFAULT_MAX_READ_BYTES)
    }

    /// Overrides [`SnapshotSource::enumerate_pruned`]'s default (rather than
    /// inheriting it): a working-tree walk must prune a named entry BEFORE
    /// ever touching it, not merely filter it out of an already-complete
    /// [`WorkTreeSource::enumerate`] result. [`WorkTreeSource::enumerate`]
    /// alone would hard-refuse the instant it encountered a symlink living
    /// inside a directory `skip_dir` would have pruned (a gitignored
    /// `target/` build directory routinely contains exactly this — a
    /// dependency's build script symlinking an artifact) — by the time the
    /// default's own post-hoc `retain` ran, [`SnapshotSource::enumerate`]
    /// would already have propagated that refusal as an
    /// [`UltramapError::UnsafeTarget`], never reaching the filter at all.
    /// This override instead threads `skip_dir` all the way down into
    /// [`enumerate_worktree_dir`]'s own recursion, so a pruned entry's name
    /// is checked, and the whole entry skipped, at the exact point in the
    /// descent immediately BEFORE this walk ever probes whether it is a
    /// directory or a leaf (see [`enumerate_worktree_dir`]'s own doc for
    /// that exact insertion point) — a pruned entry is therefore never
    /// opened, never descended, never stat'd, and in particular never
    /// checked for being a symlink at all, so it can neither be followed
    /// nor trigger a refusal.
    ///
    /// # Security invariant (unchanged from [`WorkTreeSource::enumerate`])
    ///
    /// A symlink OUTSIDE every pruned directory is still refused as a hard
    /// [`UltramapError::UnsafeTarget`], exactly as
    /// [`WorkTreeSource::enumerate`] — this override only ever skips NAMED
    /// entries before touching them; it never follows a symlink and never
    /// relaxes the refusal for any entry `skip_dir` does not name. The net
    /// symlink-handling surface only ever shrinks (fewer entries examined at
    /// all), never admits a previously-refused symlink.
    ///
    /// # Errors
    ///
    /// See [`SnapshotSource::enumerate`] and [`enumerate_worktree_dir`].
    fn enumerate_pruned(&self, rel_dir: &str, skip_dir: &dyn Fn(&str) -> bool) -> Result<Vec<String>, UltramapError> {
        let mut out = Vec::new();
        enumerate_worktree_dir(self.capability, rel_dir, &mut out, 0, skip_dir)?;
        out.sort();
        Ok(out)
    }
}

/// The recursive descent [`WorkTreeSource::enumerate`] delegates to.
/// `dir_str` is a repository-root-relative directory (possibly `""`, the
/// root). Builds every discovered path as a plain `String` (never a
/// `PathBuf`) precisely so no infallible-but-unrepresentable
/// `Path::to_str()` conversion is ever needed: every path pushed into
/// `out` is built by joining onto `dir_str`, which is itself always
/// already-valid UTF-8 (this function's own `&str` parameter, ultimately
/// [`SnapshotSource::enumerate`]'s caller-supplied `rel_dir`), with a
/// `name_str` this function validates as UTF-8 *before* ever joining it.
///
/// The exact, case-sensitive directory entry name this walk never
/// descends into, at any depth: the repository's own git metadata
/// directory. `git` itself never tracks anything named `.git` inside a
/// tree (it is structurally impossible — a working tree's `.git` is the
/// repository's own control directory, never an object git can `ls-tree`),
/// so admitting its contents here would be the one case where
/// [`WorkTreeSource::enumerate("")`](WorkTreeSource::enumerate) and
/// [`HeadSource::enumerate("")`](HeadSource::enumerate) could never agree
/// on a clean tree even in principle — not a legitimate divergence like
/// the dirty-tree asymmetry this module's doc comment describes, just a
/// category error (repository plumbing is not a repository *surface*).
/// Deliberately narrower than a general "skip every dot-prefixed name"
/// rule: `.gitignore`, `.github/`, and similar dotfiles are ordinary
/// tracked content a real surface may legitimately care about, and `git
/// ls-tree` itself lists them without exception — only the one literal
/// name `.git` is structurally exempt.
const GIT_METADATA_DIR_NAME: &str = ".git";

/// For each entry `child_str` [`ReadCapability::read_dir`] lists under
/// `dir_str`: the repository's own [`GIT_METADATA_DIR_NAME`] is skipped
/// outright, and so is any entry whose raw name `skip_dir` reports `true`
/// for (the [`WorkTreeSource::enumerate_pruned`] pruning hook — every
/// caller reaching this function via plain [`WorkTreeSource::enumerate`]
/// passes `&|_| false`, pruning nothing, which is exactly why this one
/// function safely serves both callers rather than needing a parallel
/// pruned copy of itself). Both checks run BEFORE this function ever
/// attempts to open, list, read, or otherwise classify the entry — a
/// pruned name is therefore never descended into, never read as a leaf,
/// and in particular never even probed for being a symlink, so pruning can
/// only ever SHRINK the set of entries this walk touches, never relax the
/// symlink refusal below for any entry that is not itself named by
/// `skip_dir`. Every other name is resolved by attempting
/// [`ReadCapability::read_dir`] on `child_str` itself as this function's
/// own directory-or-leaf test —
/// succeeding (even with zero entries) means `child_str` is a real,
/// traversable directory (recurse); failing with
/// [`UltramapError::UnsafeTarget`] means `child_str` is *not* a directory
/// (either a plain file or a symlink — `ReadCapability`'s own
/// `O_NOFOLLOW`+`O_DIRECTORY` descent reports both identically, since a
/// refused symlink and a plain file blocking a directory component are
/// indistinguishable `ENOTDIR` outcomes at the syscall level), in which
/// case [`ReadCapability::read_file`] is tried next to settle which: a
/// genuine regular file is admitted into `out`; a symlink (which
/// `ReadCapability::read_file` refuses identically) surfaces as the same
/// [`UltramapError::UnsafeTarget`] this function propagates rather than
/// silently drops. Any other error from either call (a genuine I/O
/// failure) is propagated immediately.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `dir_str`'s recursion depth exceeds
/// [`MAX_ENUMERATE_DEPTH`], the aggregate path count exceeds
/// [`MAX_ENUMERATE_TOTAL_PATHS`], or a directory entry's name is not valid
/// UTF-8; returns [`UltramapError::UnsafeTarget`] for a symlink
/// encountered anywhere in the descent; returns [`UltramapError::Io`] for
/// any other genuine read failure.
fn enumerate_worktree_dir(cap: &ReadCapability, dir_str: &str, out: &mut Vec<String>, depth: usize, skip_dir: &dyn Fn(&str) -> bool) -> Result<(), UltramapError> {
    if depth > MAX_ENUMERATE_DEPTH {
        return Err(UltramapError::Io {
            path: dir_str.to_string(),
            reason: format!("working-tree directory recursion reached depth {depth}, exceeding the maximum supported {MAX_ENUMERATE_DEPTH}"),
        });
    }

    let names = cap.read_dir(Path::new(dir_str), MAX_ENUMERATE_ENTRIES_PER_DIR)?;
    for name in names {
        let name_str = name.to_str().ok_or_else(|| UltramapError::Io {
            path: format!("{dir_str}/<non-utf8-entry>"),
            reason: "working-tree directory entry name is not valid UTF-8".to_string(),
        })?;
        if name_str == GIT_METADATA_DIR_NAME || skip_dir(name_str) {
            continue;
        }
        let child_str = if dir_str.is_empty() { name_str.to_string() } else { format!("{dir_str}/{name_str}") };

        match cap.read_dir(Path::new(&child_str), MAX_ENUMERATE_ENTRIES_PER_DIR) {
            Ok(_) => enumerate_worktree_dir(cap, &child_str, out, depth + 1, skip_dir)?,
            Err(UltramapError::UnsafeTarget { .. }) => match cap.read_file(Path::new(&child_str), DEFAULT_MAX_READ_BYTES) {
                Ok(Some(_)) => {
                    if out.len() >= MAX_ENUMERATE_TOTAL_PATHS {
                        return Err(UltramapError::Io {
                            path: child_str,
                            reason: format!("working-tree enumeration exceeded the maximum supported {MAX_ENUMERATE_TOTAL_PATHS} paths"),
                        });
                    }
                    out.push(child_str);
                }
                Ok(None) => {} // vanished between listing and reading: a benign race, not an error
                Err(err) => return Err(err),
            },
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

// ============================================================================
// HeadSource — the pinned-HEAD-backed implementor.
// ============================================================================

/// [`SnapshotSource`] backed by this handle's pinned `HEAD` commit — never
/// the working tree, regardless of what it currently contains.
pub(crate) struct HeadSource<'a> {
    repo: &'a RepoAt,
}

impl<'a> HeadSource<'a> {
    /// Wraps an already-discovered [`RepoAt`]. Borrows rather than takes
    /// ownership, mirroring [`WorkTreeSource::new`] — a caller (a future
    /// P1 extractor) legitimately needs the same `RepoAt` for its own
    /// `HEAD`/root-path bookkeeping alongside this wrapper.
    #[must_use]
    pub(crate) fn new(repo: &'a RepoAt) -> HeadSource<'a> {
        HeadSource { repo }
    }
}

impl SnapshotSource for HeadSource<'_> {
    /// See [`SnapshotSource::enumerate`]. A direct pass-through to
    /// [`RepoAt::list_tree_at_head`] — see that method's own doc comment
    /// for the exact `git ls-tree` plumbing, the pinned-commit-hex
    /// discipline, and the `rel_dir`-empty-means-whole-tree convention.
    ///
    /// # Errors
    ///
    /// See [`RepoAt::list_tree_at_head`].
    fn enumerate(&self, rel_dir: &str) -> Result<Vec<String>, UltramapError> {
        self.repo.list_tree_at_head(rel_dir)
    }

    /// See [`SnapshotSource::read`]. A direct pass-through to
    /// [`RepoAt::read_blob_at_head`] — the committed bytes at this
    /// handle's pinned commit, independent of whatever the working tree
    /// currently holds.
    ///
    /// # Errors
    ///
    /// See [`RepoAt::read_blob_at_head`].
    fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
        self.repo.read_blob_at_head(rel_path)
    }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{HeadSource, SnapshotSource, WorkTreeSource};
    use crate::error::UltramapError;
    use crate::repo::{ReadCapability, RepoAt};

    // ------------------------------------------------------------------
    // Scratch git repo fixture: a disposable, temp-dir-rooted repository.
    // Never touches the real `loom-lattice-habitat` checkout. Mirrors the
    // `repo.rs`/`extract/mod.rs` `ScratchRepo` idiom (own, private copy —
    // no cross-file coupling; each fiber owns its own fixtures).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-snapshot-source-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).expect("create scratch dir");
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> std::process::Output {
            Command::new("git")
                .args([
                    "-c",
                    "user.name=ll-ultramap-snapshot-source-test",
                    "-c",
                    "user.email=snapshot-source-test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "init.defaultBranch=main",
                ])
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

        fn write_file_bytes(&self, rel: &str, contents: &[u8]) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("mkdir parent");
            }
            std::fs::write(&path, contents).expect("write file");
        }

        fn remove_file(&self, rel: &str) {
            std::fs::remove_file(self.root.join(rel)).expect("remove file");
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

    /// Builds a fresh scratch repo with one seed commit and discovers a
    /// [`RepoAt`] handle plus a [`ReadCapability`] over it.
    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt, ReadCapability) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("seed.txt", "seed content");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let cap = handle.open_read_capability().expect("open capability");
        (repo, handle, cap)
    }

    // ======================================================================
    // Trait object / construction sanity.
    // ======================================================================

    #[test]
    fn work_tree_source_used_as_a_trait_object() {
        let (_repo, _handle, cap) = seeded_repo("trait-object-worktree");
        let source: &dyn SnapshotSource = &WorkTreeSource::new(&cap);
        assert!(source.read("seed.txt").expect("reads").is_some());
    }

    #[test]
    fn head_source_used_as_a_trait_object() {
        let (_repo, handle, _cap) = seeded_repo("trait-object-head");
        let source: &dyn SnapshotSource = &HeadSource::new(&handle);
        assert!(source.read("seed.txt").expect("reads").is_some());
    }

    #[test]
    fn a_vec_of_boxed_snapshot_sources_can_hold_both_implementors() {
        let (_repo, handle, cap) = seeded_repo("trait-object-vec");
        let sources: Vec<Box<dyn SnapshotSource>> = vec![Box::new(WorkTreeSource::new(&cap)), Box::new(HeadSource::new(&handle))];
        for source in &sources {
            assert_eq!(source.enumerate("").expect("lists"), ["seed.txt"]);
        }
    }

    #[test]
    fn work_tree_source_new_constructs_a_usable_instance() {
        let (_repo, _handle, cap) = seeded_repo("worktree-new");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("").expect("lists"), ["seed.txt"]);
    }

    #[test]
    fn head_source_new_constructs_a_usable_instance() {
        let (_repo, handle, _cap) = seeded_repo("head-new");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("").expect("lists"), ["seed.txt"]);
    }

    // ======================================================================
    // WorkTreeSource::enumerate
    // ======================================================================

    #[test]
    fn worktree_enumerate_lists_a_single_file_directly_in_the_requested_directory() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-single");
        repo.write_file("dir/only.txt", "only");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/only.txt"]);
    }

    #[test]
    fn worktree_enumerate_lists_nested_files_recursively_across_multiple_levels() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-nested");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/nested/b.txt", "b");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/a.txt", "dir/nested/b.txt"]);
    }

    #[test]
    fn worktree_enumerate_results_are_sorted_ascending() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-sorted");
        repo.write_file("dir/zeta.txt", "z");
        repo.write_file("dir/alpha.txt", "a");
        repo.write_file("dir/mid.txt", "m");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate("dir").expect("lists");
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted);
        assert_eq!(listed, ["dir/alpha.txt", "dir/mid.txt", "dir/zeta.txt"]);
    }

    #[test]
    fn worktree_enumerate_results_are_deterministic_across_repeated_calls() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-deterministic");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/b.txt", "b");
        let source = WorkTreeSource::new(&cap);
        let first = source.enumerate("dir").expect("first");
        let second = source.enumerate("dir").expect("second");
        assert_eq!(first, second);
    }

    #[test]
    fn worktree_enumerate_never_descends_into_the_git_metadata_directory() {
        // `.git` is repository plumbing, never a tracked surface; admitting
        // its contents would be the one case where WorkTreeSource and
        // HeadSource could never agree on a clean tree even in principle.
        let (_repo, _handle, cap) = seeded_repo("wt-enum-git-metadata-excluded");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate("").expect("lists");
        assert_eq!(listed, ["seed.txt"]);
        assert!(!listed.iter().any(|p| p.starts_with(".git")), "must never include .git internals: {listed:?}");
    }

    #[test]
    fn worktree_enumerate_missing_directory_returns_empty_vec_not_error() {
        let (_repo, _handle, cap) = seeded_repo("wt-enum-missing");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("does/not/exist").expect("never an error"), Vec::<String>::new());
    }

    #[test]
    fn worktree_enumerate_empty_rel_dir_lists_the_entire_working_tree() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-root");
        repo.write_file("a/nested.txt", "a");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("").expect("lists"), ["a/nested.txt", "seed.txt"]);
    }

    #[test]
    fn worktree_enumerate_scopes_strictly_to_the_requested_subdirectory() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-scoped");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("sibling/c.txt", "c");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate("dir").expect("lists");
        assert_eq!(listed, ["dir/a.txt"]);
        assert!(!listed.iter().any(|p| p.starts_with("sibling")));
    }

    #[test]
    fn worktree_enumerate_sees_a_newly_created_uncommitted_file_immediately() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-new-uncommitted");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("").expect("before"), ["seed.txt"]);
        repo.write_file("brand-new.txt", "never committed");
        assert_eq!(source.enumerate("").expect("after"), ["brand-new.txt", "seed.txt"]);
    }

    #[test]
    fn worktree_enumerate_does_not_see_a_file_removed_from_the_working_tree() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-removed");
        repo.write_file("dir/keep.txt", "keep");
        repo.write_file("dir/gone.txt", "gone");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("dir").expect("before"), ["dir/gone.txt", "dir/keep.txt"]);
        repo.remove_file("dir/gone.txt");
        assert_eq!(source.enumerate("dir").expect("after"), ["dir/keep.txt"]);
    }

    #[test]
    fn worktree_enumerate_refuses_a_symlinked_subdirectory_with_unsafe_target() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-symlink-dir");
        repo.write_file("real-dir/inner.txt", "inner");
        std::fs::create_dir_all(repo.path().join("dir")).expect("mkdir dir");
        symlink(repo.path().join("real-dir"), repo.path().join("dir").join("linked")).expect("symlink directory");
        let source = WorkTreeSource::new(&cap);
        let err = source.enumerate("dir").expect_err("a symlinked subdirectory must refuse, not silently skip");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
    }

    #[test]
    fn worktree_enumerate_refuses_a_symlinked_file_leaf_with_unsafe_target() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-symlink-file");
        repo.write_file("real.txt", "real content");
        std::fs::create_dir_all(repo.path().join("dir")).expect("mkdir dir");
        symlink(repo.path().join("real.txt"), repo.path().join("dir").join("linked.txt")).expect("symlink file");
        let source = WorkTreeSource::new(&cap);
        let err = source.enumerate("dir").expect_err("a symlinked file leaf must refuse, not silently skip");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
    }

    #[test]
    fn worktree_enumerate_an_empty_real_directory_on_disk_yields_an_empty_vec() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-empty-real-dir");
        std::fs::create_dir_all(repo.path().join("truly-empty")).expect("mkdir");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("truly-empty").expect("lists"), Vec::<String>::new());
    }

    #[test]
    fn worktree_enumerate_rejects_an_absolute_rel_dir_via_the_underlying_capability() {
        let (_repo, _handle, cap) = seeded_repo("wt-enum-absolute");
        let source = WorkTreeSource::new(&cap);
        let err = source.enumerate("/etc").expect_err("an absolute rel_dir must be refused");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    // ======================================================================
    // WorkTreeSource::read
    // ======================================================================

    #[test]
    fn worktree_read_reads_the_current_bytes_of_an_existing_file() {
        let (repo, _handle, cap) = seeded_repo("wt-read-basic");
        repo.write_file("a.txt", "current bytes");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.read("a.txt").expect("reads").expect("present"), b"current bytes");
    }

    #[test]
    fn worktree_read_missing_file_returns_none_not_error() {
        let (_repo, _handle, cap) = seeded_repo("wt-read-missing");
        let source = WorkTreeSource::new(&cap);
        assert!(source.read("absent.txt").expect("no error").is_none());
    }

    #[test]
    fn worktree_read_refuses_a_symlinked_file() {
        let (repo, _handle, cap) = seeded_repo("wt-read-symlink");
        repo.write_file("real.txt", "real content");
        symlink(repo.path().join("real.txt"), repo.path().join("linked.txt")).expect("symlink");
        let source = WorkTreeSource::new(&cap);
        let err = source.read("linked.txt").expect_err("a symlinked leaf must refuse");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
    }

    #[test]
    fn worktree_read_reads_binary_content_containing_null_bytes() {
        let (repo, _handle, cap) = seeded_repo("wt-read-binary");
        repo.write_file_bytes("blob.bin", &[0, 1, 2, 0, 255, 0]);
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.read("blob.bin").expect("reads").expect("present"), vec![0, 1, 2, 0, 255, 0]);
    }

    #[test]
    fn worktree_read_reads_updated_bytes_after_a_local_edit_without_a_commit() {
        let (repo, _handle, cap) = seeded_repo("wt-read-edited");
        repo.write_file("a.txt", "original");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.read("a.txt").expect("reads").expect("present"), b"original");
        repo.write_file("a.txt", "edited, never committed");
        assert_eq!(source.read("a.txt").expect("reads").expect("present"), b"edited, never committed");
    }

    // ======================================================================
    // HeadSource::enumerate
    // ======================================================================

    #[test]
    fn head_enumerate_lists_nested_files_recursively_at_head() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-nested");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/nested/b.txt", "b");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at new head");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/a.txt", "dir/nested/b.txt"]);
    }

    #[test]
    fn head_enumerate_results_are_sorted_ascending_at_head() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-sorted");
        repo.write_file("dir/zeta.txt", "z");
        repo.write_file("dir/alpha.txt", "a");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/alpha.txt", "dir/zeta.txt"]);
    }

    #[test]
    fn head_enumerate_missing_directory_at_head_returns_empty_vec_not_error() {
        let (_repo, handle, _cap) = seeded_repo("head-enum-missing");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("does/not/exist").expect("never an error"), Vec::<String>::new());
    }

    #[test]
    fn head_enumerate_empty_rel_dir_lists_the_entire_tracked_tree() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-root");
        repo.write_file("a/nested.txt", "a");
        repo.commit("add a");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("").expect("lists"), ["a/nested.txt", "seed.txt"]);
    }

    #[test]
    fn head_enumerate_scopes_strictly_to_the_requested_subdirectory_at_head() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-scoped");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("sibling/c.txt", "c");
        repo.commit("add dirs");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        let listed = source.enumerate("dir").expect("lists");
        assert_eq!(listed, ["dir/a.txt"]);
    }

    #[test]
    fn head_enumerate_does_not_see_an_untracked_working_tree_only_file() {
        let (repo, handle, _cap) = seeded_repo("head-enum-untracked");
        let source = HeadSource::new(&handle);
        repo.write_file("uncommitted.txt", "never committed");
        assert_eq!(source.enumerate("").expect("lists"), ["seed.txt"], "an untracked file must never appear via HeadSource");
    }

    #[test]
    fn head_enumerate_sees_a_file_since_deleted_from_the_working_tree() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-deleted");
        repo.write_file("dir/gone.txt", "gone");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        repo.remove_file("dir/gone.txt");
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/gone.txt"], "HeadSource must still see a committed file after it is removed from the working tree");
    }

    #[test]
    fn head_enumerate_pinned_commit_still_enumerates_the_old_tree_after_a_later_commit() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-pinned");
        repo.write_file("dir/v1.txt", "v1");
        repo.commit("seed v1");
        let old_pin = RepoAt::discover(repo.path()).expect("discover at commit 1");
        repo.write_file("dir/v2.txt", "v2");
        repo.commit("add v2");
        let source = HeadSource::new(&old_pin);
        assert_eq!(source.enumerate("dir").expect("lists the OLD pinned tree"), ["dir/v1.txt"]);
    }

    #[test]
    fn head_enumerate_rejects_an_absolute_rel_dir() {
        let (_repo, handle, _cap) = seeded_repo("head-enum-absolute");
        let source = HeadSource::new(&handle);
        let err = source.enumerate("/etc/passwd").expect_err("must refuse");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn head_enumerate_rejects_a_parent_dir_escaping_rel_dir() {
        let (_repo, handle, _cap) = seeded_repo("head-enum-parent-escape");
        let source = HeadSource::new(&handle);
        let err = source.enumerate("../outside").expect_err("must refuse");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    // ======================================================================
    // HeadSource::read
    // ======================================================================

    #[test]
    fn head_read_reads_committed_bytes_of_an_existing_tracked_file() {
        let (_repo, handle, _cap) = seeded_repo("head-read-basic");
        let source = HeadSource::new(&handle);
        assert_eq!(source.read("seed.txt").expect("reads").expect("present"), b"seed content");
    }

    #[test]
    fn head_read_missing_at_head_returns_none_not_error() {
        let (_repo, handle, _cap) = seeded_repo("head-read-missing");
        let source = HeadSource::new(&handle);
        assert!(source.read("never-existed.txt").expect("no error").is_none());
    }

    #[test]
    fn head_read_reads_bytes_unaffected_by_an_uncommitted_local_edit() {
        let (repo, handle, _cap) = seeded_repo("head-read-edited");
        let source = HeadSource::new(&handle);
        repo.write_file("seed.txt", "locally edited, never committed");
        assert_eq!(source.read("seed.txt").expect("reads").expect("present"), b"seed content", "HeadSource must read the COMMITTED bytes, never the dirty working tree");
    }

    #[test]
    fn head_read_reading_a_directory_path_at_head_is_an_error_not_a_silent_none() {
        let (repo, _handle, _cap) = seeded_repo("head-read-directory");
        repo.write_file("dir/a.txt", "a");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        let err = source.read("dir").expect_err("a directory path must error, never silently report None");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn head_read_reads_are_stable_across_repeated_calls() {
        let (_repo, handle, _cap) = seeded_repo("head-read-stable");
        let source = HeadSource::new(&handle);
        let first = source.read("seed.txt").expect("first");
        let second = source.read("seed.txt").expect("second");
        assert_eq!(first, second);
    }

    #[test]
    fn head_read_reads_binary_content_containing_null_bytes_at_head() {
        let (repo, _handle, _cap) = seeded_repo("head-read-binary");
        repo.write_file_bytes("blob.bin", &[0, 10, 0, 250, 0]);
        repo.commit("add binary blob");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        assert_eq!(source.read("blob.bin").expect("reads").expect("present"), vec![0, 10, 0, 250, 0]);
    }

    // ======================================================================
    // Cross-source parity — the seam's central, defining property.
    // ======================================================================

    #[test]
    fn deleted_in_worktree_but_present_at_head_is_visible_via_head_source_but_not_work_tree_source() {
        let (repo, _handle, _cap) = seeded_repo("parity-deleted-in-worktree");
        repo.write_file("dir/keep.txt", "keep");
        repo.write_file("dir/gone.txt", "gone");
        repo.commit("seed dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let cap = handle.open_read_capability().expect("re-open capability");
        repo.remove_file("dir/gone.txt");

        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);

        assert_eq!(
            head_source.enumerate("dir").expect("HeadSource lists"),
            ["dir/gone.txt", "dir/keep.txt"],
            "HeadSource must still see a file committed at HEAD even after it is deleted from the working tree"
        );
        assert_eq!(
            worktree_source.enumerate("dir").expect("WorkTreeSource lists"),
            ["dir/keep.txt"],
            "WorkTreeSource must never see a file that no longer exists in the working tree, regardless of HEAD"
        );
    }

    #[test]
    fn new_untracked_worktree_file_is_visible_via_work_tree_source_but_not_head_source() {
        let (repo, handle, cap) = seeded_repo("parity-new-untracked");
        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);

        repo.write_file("brand-new.txt", "never committed");

        assert_eq!(worktree_source.enumerate("").expect("WorkTreeSource lists"), ["brand-new.txt", "seed.txt"], "WorkTreeSource must see a brand-new uncommitted file immediately");
        assert_eq!(head_source.enumerate("").expect("HeadSource lists"), ["seed.txt"], "HeadSource must never see a file that was never committed");
    }

    #[test]
    fn both_sources_agree_on_enumerate_for_a_freshly_committed_clean_tree() {
        let (repo, _handle, _cap) = seeded_repo("parity-clean-tree");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/b.txt", "b");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let cap = handle.open_read_capability().expect("re-open capability");

        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);
        assert_eq!(head_source.enumerate("dir").expect("head lists"), worktree_source.enumerate("dir").expect("worktree lists"), "on a clean, fully-committed tree both sources must agree");
    }

    #[test]
    fn both_sources_agree_on_read_bytes_for_an_unmodified_tracked_file() {
        let (_repo, handle, cap) = seeded_repo("parity-read-agree");
        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);
        assert_eq!(head_source.read("seed.txt").expect("head reads"), worktree_source.read("seed.txt").expect("worktree reads"));
    }

    #[test]
    fn sources_disagree_on_read_bytes_after_a_local_edit() {
        let (repo, handle, cap) = seeded_repo("parity-read-disagree");
        repo.write_file("seed.txt", "dirtied, never committed");
        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);
        assert_ne!(head_source.read("seed.txt").expect("head reads"), worktree_source.read("seed.txt").expect("worktree reads"), "a local edit must make the two sources disagree — this is the seam's whole point, not a defect");
    }

    #[test]
    fn enumerate_is_self_consistent_across_repeated_calls_for_both_source_kinds() {
        let (repo, handle, cap) = seeded_repo("parity-self-consistent");
        repo.write_file("dir/a.txt", "a");
        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);
        assert_eq!(worktree_source.enumerate("dir").expect("first"), worktree_source.enumerate("dir").expect("second"));
        assert_eq!(head_source.enumerate("").expect("first"), head_source.enumerate("").expect("second"));
    }

    // ======================================================================
    // Deeper structural coverage.
    // ======================================================================

    #[test]
    fn head_enumerate_lists_files_across_three_or_more_nesting_levels_at_head() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-deep");
        repo.write_file("dir/l1/l2/l3/deep.txt", "deep");
        repo.commit("add deep file");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/l1/l2/l3/deep.txt"]);
    }

    #[test]
    fn worktree_enumerate_a_directory_of_only_subdirectories_still_enumerates_every_deep_leaf() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-deep-only-dirs");
        repo.write_file("dir/one/two/three/leaf-a.txt", "a");
        repo.write_file("dir/one/two/leaf-b.txt", "b");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("dir").expect("lists"), ["dir/one/two/leaf-b.txt", "dir/one/two/three/leaf-a.txt"]);
    }

    #[test]
    fn worktree_enumerate_non_utf8_named_worktree_entry_is_refused_with_an_honest_error() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-non-utf8");
        std::fs::create_dir_all(repo.path().join("dir")).expect("mkdir dir");
        let raw_name = OsStr::from_bytes(b"bad-\xffname.txt");
        std::fs::write(repo.path().join("dir").join(raw_name), b"payload").expect("write non-utf8-named file");
        let source = WorkTreeSource::new(&cap);
        let err = source.enumerate("dir").expect_err("a non-UTF-8 entry name must be refused honestly, never silently skipped or lossily rewritten");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn head_enumerate_of_a_single_file_path_matches_just_that_file() {
        let (repo, _handle, _cap) = seeded_repo("head-enum-single-file-pathspec");
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/b.txt", "b");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        assert_eq!(source.enumerate("dir/a.txt").expect("lists"), ["dir/a.txt"]);
    }

    #[test]
    fn worktree_enumerate_ordinary_five_level_nesting_does_not_hit_the_depth_ceiling() {
        let (repo, _handle, cap) = seeded_repo("wt-enum-five-levels");
        repo.write_file("dir/a/b/c/d/leaf.txt", "leaf");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate("dir").expect("an ordinary 5-level nesting must never hit the depth ceiling"), ["dir/a/b/c/d/leaf.txt"]);
    }

    // ======================================================================
    // `enumerate_pruned` — WorkTreeSource's override (prune BEFORE
    // descending) and HeadSource's inherited default (enumerate-then-drop).
    // ======================================================================

    /// `true` for `"target"`/`"node_modules"`/any dot-prefixed name — a
    /// self-contained test double of `extract::code`'s own
    /// `should_skip_dir_name`, deliberately NOT imported from that module
    /// (this file owns its own fixtures; see its module doc).
    fn skip_target_and_dotdirs(name: &str) -> bool {
        name == "target" || name == "node_modules" || name.starts_with('.')
    }

    #[test]
    fn worktree_enumerate_pruned_drops_a_top_level_pruned_directory_before_descending() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-top-level");
        repo.write_file("keep.rs", "keep");
        repo.write_file("target/debug/build.rs", "built");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate_pruned("", &skip_target_and_dotdirs).expect("prunes");
        assert_eq!(listed, ["keep.rs", "seed.txt"]);
        assert!(!listed.iter().any(|p| p.starts_with("target")), "target/ must be pruned: {listed:?}");
    }

    #[test]
    fn worktree_enumerate_pruned_drops_a_nested_pruned_directory_at_any_depth() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-nested-depth");
        repo.write_file("crates/a/keep.rs", "keep");
        repo.write_file("crates/a/target/debug/generated.rs", "generated");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate_pruned("crates/a", &skip_target_and_dotdirs).expect("prunes");
        assert_eq!(listed, ["crates/a/keep.rs"]);
    }

    #[test]
    fn worktree_enumerate_pruned_prunes_multiple_distinct_names_from_one_predicate() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-multiple-names");
        repo.write_file("crates/a/keep.rs", "keep");
        repo.write_file("crates/a/target/generated.rs", "generated");
        repo.write_file("crates/a/node_modules/pkg/index.js", "js");
        repo.write_file("crates/a/.cache/entry", "cache");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate_pruned("crates/a", &skip_target_and_dotdirs).expect("prunes");
        assert_eq!(listed, ["crates/a/keep.rs"]);
    }

    #[test]
    fn worktree_enumerate_pruned_prunes_a_leaf_file_whose_bare_name_matches_the_predicate_too() {
        // The skip decision is made on the RAW entry name before this walk
        // ever learns whether the entry is a directory or a leaf file --
        // mirroring `extract::code`'s own pre-seam `should_skip_dir_name`
        // check, which is applied identically to both shapes.
        let (repo, _handle, cap) = seeded_repo("wt-pruned-leaf-name-match");
        repo.write_file("dir/keep.rs", "keep");
        std::fs::write(repo.path().join("dir").join("target"), "not a directory, just a file literally named target").expect("seed a plain-file leaf named 'target'");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate_pruned("dir", &skip_target_and_dotdirs).expect("prunes");
        assert_eq!(listed, ["dir/keep.rs"], "a leaf file whose bare name matches skip_dir must be pruned exactly like a directory would be");
    }

    #[test]
    fn worktree_enumerate_pruned_still_refuses_a_symlinked_subdirectory_outside_any_pruned_dir() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-symlink-dir-outside");
        repo.write_file("real-dir/inner.txt", "inner");
        std::fs::create_dir_all(repo.path().join("dir")).expect("mkdir dir");
        symlink(repo.path().join("real-dir"), repo.path().join("dir").join("linked")).expect("symlink directory");
        let source = WorkTreeSource::new(&cap);
        // skip_dir names only "target" -- nothing here matches, so the
        // symlink must still be refused exactly as plain `enumerate` does.
        let err = source
            .enumerate_pruned("dir", &skip_target_and_dotdirs)
            .expect_err("a symlinked subdirectory outside any pruned dir must still refuse, not silently skip");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
    }

    #[test]
    fn worktree_enumerate_pruned_still_refuses_a_symlinked_file_leaf_outside_any_pruned_dir() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-symlink-file-outside");
        repo.write_file("real.txt", "real content");
        std::fs::create_dir_all(repo.path().join("dir")).expect("mkdir dir");
        symlink(repo.path().join("real.txt"), repo.path().join("dir").join("linked.txt")).expect("symlink file");
        let source = WorkTreeSource::new(&cap);
        let err = source
            .enumerate_pruned("dir", &skip_target_and_dotdirs)
            .expect_err("a symlinked file leaf outside any pruned dir must still refuse, not silently skip");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }));
    }

    #[test]
    fn worktree_enumerate_pruned_never_touches_a_symlink_living_inside_a_pruned_directory() {
        // THE marquee regression this method exists to fix: a `target/`
        // build directory routinely contains a symlink (a build script's
        // generated artifact). Plain `enumerate` would hard-refuse the
        // instant it reached that symlink; `enumerate_pruned` must never
        // even look inside `target/` at all, so it succeeds.
        let (repo, _handle, cap) = seeded_repo("wt-pruned-symlink-inside-pruned-dir");
        repo.write_file("keep.rs", "keep");
        repo.write_file("real-artifact.txt", "artifact");
        std::fs::create_dir_all(repo.path().join("target").join("debug")).expect("mkdir target/debug");
        symlink(repo.path().join("real-artifact.txt"), repo.path().join("target").join("debug").join("linked-artifact")).expect("seed a symlink INSIDE target/");

        let source = WorkTreeSource::new(&cap);

        // Contrast: plain `enumerate` over the same tree hard-refuses.
        let unpruned_err = source.enumerate("").expect_err("plain enumerate must hit the symlink inside target/ and refuse");
        assert!(matches!(unpruned_err, UltramapError::UnsafeTarget { .. }));

        // `enumerate_pruned` with `target` named in `skip_dir` never
        // touches it at all, and succeeds.
        let listed = source
            .enumerate_pruned("", &skip_target_and_dotdirs)
            .expect("enumerate_pruned must never touch the symlink living inside a pruned target/ directory");
        assert_eq!(listed, ["keep.rs", "real-artifact.txt", "seed.txt"]);
        assert!(!listed.iter().any(|p| p.starts_with("target")), "nothing under target/ may appear: {listed:?}");
    }

    #[test]
    fn worktree_enumerate_pruned_never_touches_a_symlinked_directory_living_inside_a_pruned_directory() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-symlinked-dir-inside-pruned-dir");
        repo.write_file("keep.rs", "keep");
        repo.write_file("real-dir/inner.txt", "inner");
        std::fs::create_dir_all(repo.path().join("target")).expect("mkdir target");
        symlink(repo.path().join("real-dir"), repo.path().join("target").join("linked-dir")).expect("seed a symlinked DIRECTORY inside target/");

        let source = WorkTreeSource::new(&cap);
        let listed = source
            .enumerate_pruned("", &skip_target_and_dotdirs)
            .expect("enumerate_pruned must never descend into target/ at all, even to find a symlinked subdirectory");
        assert_eq!(listed, ["keep.rs", "real-dir/inner.txt", "seed.txt"]);
    }

    #[test]
    fn worktree_enumerate_pruned_admits_a_symlink_free_tree_identically_to_enumerate() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-parity-no-symlinks");
        repo.write_file("dir/a.rs", "a");
        repo.write_file("dir/nested/b.rs", "b");
        let source = WorkTreeSource::new(&cap);
        let pruned = source.enumerate_pruned("dir", &skip_target_and_dotdirs).expect("prunes (nothing to prune here)");
        let plain = source.enumerate("dir").expect("plain enumerate");
        assert_eq!(pruned, plain, "with no pruned-name entries present anywhere, enumerate_pruned must admit exactly what enumerate admits");
    }

    #[test]
    fn worktree_enumerate_pruned_results_are_sorted_ascending() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-sorted");
        repo.write_file("dir/zeta.rs", "z");
        repo.write_file("dir/alpha.rs", "a");
        repo.write_file("dir/target/mid.rs", "m");
        let source = WorkTreeSource::new(&cap);
        let listed = source.enumerate_pruned("dir", &skip_target_and_dotdirs).expect("prunes");
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted);
        assert_eq!(listed, ["dir/alpha.rs", "dir/zeta.rs"]);
    }

    #[test]
    fn worktree_enumerate_pruned_missing_directory_returns_empty_vec_not_error() {
        let (_repo, _handle, cap) = seeded_repo("wt-pruned-missing");
        let source = WorkTreeSource::new(&cap);
        assert_eq!(source.enumerate_pruned("does/not/exist", &skip_target_and_dotdirs).expect("never an error"), Vec::<String>::new());
    }

    #[test]
    fn worktree_enumerate_pruned_never_admits_the_git_metadata_directory_even_when_skip_dir_never_names_it() {
        let (_repo, _handle, cap) = seeded_repo("wt-pruned-git-metadata-still-excluded");
        let source = WorkTreeSource::new(&cap);
        // A permissive predicate that prunes NOTHING -- `.git` must still
        // never appear, since that guard is unconditional, independent of
        // `skip_dir`.
        let listed = source.enumerate_pruned("", &|_| false).expect("prunes");
        assert_eq!(listed, ["seed.txt"]);
    }

    #[test]
    fn worktree_enumerate_pruned_used_as_a_trait_object() {
        let (repo, _handle, cap) = seeded_repo("wt-pruned-trait-object");
        repo.write_file("target/generated.rs", "generated");
        repo.write_file("keep.rs", "keep");
        let source: &dyn SnapshotSource = &WorkTreeSource::new(&cap);
        let listed = source.enumerate_pruned("", &skip_target_and_dotdirs).expect("prunes via trait object");
        assert_eq!(listed, ["keep.rs", "seed.txt"]);
    }

    #[test]
    fn head_enumerate_pruned_default_drops_a_matching_top_level_directory() {
        let (repo, _handle, _cap) = seeded_repo("head-pruned-default-top-level");
        repo.write_file("keep.rs", "keep");
        repo.write_file("target/generated.rs", "generated");
        repo.commit("add keep + target");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        let listed = source.enumerate_pruned("", &skip_target_and_dotdirs).expect("prunes via the inherited default");
        assert_eq!(listed, ["keep.rs", "seed.txt"]);
    }

    #[test]
    fn head_enumerate_pruned_default_drops_a_matching_nested_directory() {
        let (repo, _handle, _cap) = seeded_repo("head-pruned-default-nested");
        repo.write_file("crates/a/keep.rs", "keep");
        repo.write_file("crates/a/target/generated.rs", "generated");
        repo.commit("add nested target");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        let listed = source.enumerate_pruned("crates/a", &skip_target_and_dotdirs).expect("prunes via the inherited default");
        assert_eq!(listed, ["crates/a/keep.rs"]);
    }

    #[test]
    fn head_enumerate_pruned_default_with_a_never_matching_predicate_equals_plain_enumerate() {
        let (repo, _handle, _cap) = seeded_repo("head-pruned-default-parity");
        repo.write_file("dir/a.rs", "a");
        repo.write_file("dir/nested/b.rs", "b");
        repo.commit("add dir");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source = HeadSource::new(&handle);
        let pruned = source.enumerate_pruned("dir", &|_| false).expect("prunes (nothing to prune)");
        let plain = source.enumerate("dir").expect("plain enumerate");
        assert_eq!(pruned, plain);
    }

    #[test]
    fn head_enumerate_pruned_default_propagates_an_absolute_rel_dir_refusal() {
        let (_repo, handle, _cap) = seeded_repo("head-pruned-default-absolute-refused");
        let source = HeadSource::new(&handle);
        let err = source.enumerate_pruned("/etc/passwd", &skip_target_and_dotdirs).expect_err("must refuse, mirroring plain enumerate");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn both_sources_agree_on_enumerate_pruned_for_a_clean_tree_containing_a_prunable_directory() {
        let (repo, _handle, _cap) = seeded_repo("pruned-parity-clean-tree");
        repo.write_file("dir/a.rs", "a");
        repo.write_file("dir/target/generated.rs", "generated");
        repo.commit("add dir with a committed target/ subtree");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let cap = handle.open_read_capability().expect("re-open capability");

        let head_source = HeadSource::new(&handle);
        let worktree_source = WorkTreeSource::new(&cap);
        assert_eq!(
            head_source.enumerate_pruned("dir", &skip_target_and_dotdirs).expect("head prunes"),
            worktree_source.enumerate_pruned("dir", &skip_target_and_dotdirs).expect("worktree prunes"),
            "on a clean, fully-committed tree both sources' enumerate_pruned must agree"
        );
    }
}
