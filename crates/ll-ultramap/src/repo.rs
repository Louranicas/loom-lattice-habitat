//! `RepoAt`: the read-only git handle, and the *only* place in this crate
//! that shells `git`. Also home to [`ReadCapability`] and
//! [`DerivationToken`] — the fd-relative read seam and the sealed
//! construction proof every P0 extractor now goes through instead of a raw
//! `&RepoAt`.
//!
//! Fiber F3 (`DESIGN_ULTRAMAP_P0.md` §6): a read-only handle to the
//! habitat repository pinned at a resolved `HEAD`, plus the typed data a
//! git diff produces. Every method here takes `&self` and returns owned
//! data; there is deliberately no method that mutates the repository — the
//! extractor write-impossibility law starts here, not as an afterthought
//! bolted onto extractors later. The git diff [`RepoAt::diff_name_status`]
//! returns is **data**: the churn-vs-break *classification*
//! ([`crate::audit`]'s U-17 keystone, a later fiber) is a pure function fed
//! that data — this module never interprets a diff, only reports it.
//!
//! Only three read-only git plumbing subcommands are ever invoked here:
//! `rev-parse` (resolve `HEAD`), `diff --name-status` (the typed diff), and
//! (transitively, via `diff`) `cat-file`-equivalent object reads git itself
//! performs internally. No `checkout`/`commit`/`reset`/`stash`/`add` call
//! exists in this file, matching the campaign law this crate's tests are
//! built under: HEAD stays pinned; only read-only git is ever run.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! The live cross-family security review (`state/ultramap/sho-p0-lens{2,3}-
//! *.md`, findings L3#1 and L3#3) found the original extract seam
//! forgeable two ways at once: [`SurfaceExtractor::extract`]
//! (`crate::extract`) received a raw `&RepoAt`, and [`RepoAt::root`] handed
//! back a raw filesystem [`Path`] — so *any* extractor implementation
//! (hostile or merely careless) could reach `std::fs::write` through the
//! seam meant to be read-only by convention rather than by construction.
//! Two new types close this here, in the one file that already owns the
//! repository's trust boundary:
//!
//! - **[`ReadCapability`]** — an opaque, `pub` type with **no public
//!   field and no public constructor**. The only way to obtain one is
//!   [`RepoAt::open_read_capability`], which pins the repository root
//!   exactly once via [`crate::fdio::open_existing_dir_chain`]. Every read
//!   method on it (`read_file`/`read_dir`/`head`/`derivation_token`) is
//!   `pub(crate)` — reachable only from inside this crate (an extractor
//!   implementation, which must itself be inside this crate, since
//!   [`crate::extract::SurfaceExtractor`] is now sealed) — and its *entire*
//!   API surface is fd-relative reads descending from that one pinned root
//!   via [`crate::fdio::open_dir_at`], never a raw path re-resolved from a
//!   caller-supplied string. `SurfaceExtractor::extract` now takes `&
//!   ReadCapability`, never `&RepoAt`: an extractor can no longer reach
//!   [`RepoAt::root`] (or any other raw-path-yielding method) through the
//!   seam at all.
//! - **[`DerivationToken`]** — a zero-sized, fully private proof that the
//!   holder actually went through [`ReadCapability::derivation_token`] (in
//!   turn only reachable from a real, fd-pinned capability). `Anchor::new`
//!   (`crate::anchor`) requires `&DerivationToken` to construct a value —
//!   so an `Anchor` can never be built by code that merely *claims* to have
//!   derived it from the repository; it must actually be holding evidence
//!   of a real capability over that repository. This is the "sealed
//!   derivation token" the L1#1/L3#3 findings ask for: forging an
//!   authoritative-looking `Anchor` (an arbitrary `content_digest`/`as_of`
//!   with no real extraction behind it) is no longer expressible in safe
//!   Rust from outside this module's own construction path.
//!
//! This makes `repo.rs` depend on `fdio.rs` (a new, acyclic DAG edge:
//! `fdio` has no dependencies of its own, so `repo → fdio` introduces no
//! cycle) — recorded here since `DESIGN_ULTRAMAP_P0.md` §1's dependency
//! list predates this amendment.
//!
//! # As-built amendment (cross-family SHO closure, H5c hardening pass)
//!
//! A second live cross-family security review (finding H5c) found
//! [`RepoAt::diff_name_status`]'s underlying `git diff` invocation
//! buffered its entire stdout into memory with no ceiling — unbounded
//! memory growth in a read-only verb, reachable through a caller-supplied
//! `--since` (`ll-cli`'s `ultramap audit`) naming an adversarial commit
//! range. [`run_git_ok`] (the sole function in this crate that spawns
//! `git`) now enforces two independent, honest-erroring ceilings rather
//! than a silent truncation: [`MAX_DIFF_STDOUT_BYTES`] bounds the raw
//! bytes read from the child's stdout pipe, and [`MAX_DIFF_ENTRIES`]
//! (enforced by [`enforce_diff_entry_limit`]) bounds the number of
//! [`DiffEntry`] values parsed from it. Both matter independently: a
//! diff of many short paths can stay comfortably under the byte ceiling
//! while still containing an unreasonable entry count. Silently
//! truncating either would be the actually dangerous failure here — the
//! U-17 tombstone classifier (`crate::audit`, a later fiber) explains a
//! dangling edge only when the diff evidences the target's deletion, so
//! a silently-short diff would reclassify a genuine `RedBreak` as
//! unexplained/green, exactly the false-negative this crate's "missing
//! is a state to report, never a silent success" law forbids elsewhere.
//!
//! The same pass closed two further findings in the same class:
//!
//! - **Environment-controlled repository redirection.** `git` honors
//!   several environment variables (`GIT_DIR`, `GIT_WORK_TREE`, ...) that
//!   silently override *which repository* it operates on, regardless of
//!   `Command::current_dir` — demonstrated directly by this module's own
//!   test `without_hardening_an_injected_git_dir_does_redirect_the_
//!   repository_demonstrating_the_bug_this_closes`. Left alone, this
//!   breaks the one guarantee every other type in this file depends on:
//!   that "the repository at [`RepoAt::root`]" and "the repository `git`
//!   actually reads" are always the same repository. [`harden_git_command`]
//!   strips the repository-location variables (see
//!   [`GIT_ENV_VARS_TO_STRIP`]) from every `git` invocation this module
//!   makes — production (via [`run_git_ok`]) and the test module's own
//!   `ScratchRepo::run_git` fixture alike, so a test environment that
//!   happens to have one of these set can never make a test pass or fail
//!   for the wrong reason either.
//! - **Pipe deadlock.** Bounding a pipe read means a caller can now stop
//!   reading a child's stdout *before* that child has finished writing —
//!   which, if `wait()` is then called without also draining every
//!   pipe, is the classic deadlock (the child blocks on a full OS pipe
//!   buffer; the parent blocks in `wait()`; neither ever unblocks the
//!   other). [`run_git_ok`] closes this by construction: stdout and
//!   stderr are always drained on separate threads so neither can starve
//!   the other, [`read_bounded_pipe`] never blocks past its own `limit`
//!   (it relies on [`std::io::Read::take`]'s own EOF-at-limit behavior,
//!   never a manual loop that could stall), and the child is explicitly
//!   killed *before* `wait()` is ever called whenever either pipe was
//!   truncated — never the reverse order.
//!
//! No new dependency was added and no other file was touched: every git
//! subprocess this crate spawns for production reads funnels through
//! this one file's [`run_git_ok`], so hardening it here closes the class
//! crate-wide for every extractor and `resolve.rs`/`audit.rs` caller
//! that reaches this module.
//!
//! # As-built amendment (cross-family SHO closure, H6 hardening pass)
//!
//! A third live cross-family security review reproduced two further
//! findings **by execution** against this module's own [`run_git_ok`]:
//!
//! - **PATH-selected arbitrary code execution (CRITICAL).** `run_git_ok`
//!   previously called `Command::new("git")`, which resolves the program
//!   name through the *inherited* `$PATH` — so
//!   `PATH=/tmp/evil:$PATH lattice ultramap audit ...` runs an attacker's
//!   `git`, not the real one, inside a CLI verb documented to never
//!   actuate. This is the same class as the `$CARGO`-env finding
//!   `extract/code.rs`'s H1 pass closed (an environment variable choosing
//!   which binary runs) but reached via `$PATH` instead, which that pass
//!   did not touch. [`trusted_git_binary`] closes it the same way: `$PATH`
//!   is never consulted at all. A fixed allowlist
//!   ([`TRUSTED_GIT_LOCATIONS`]) of standard, root-owned install locations
//!   is walked in order; the first entry that canonicalizes to a real,
//!   executable regular file is memoized ([`TRUSTED_GIT_BINARY`], resolved
//!   exactly once per process) and used as `Command::new(<absolute
//!   path>)` from then on — never the bare name `"git"`. No location
//!   resolving is a typed [`UltramapError::Io`], never a silent fall back
//!   to a `$PATH` lookup.
//! - **Git config-injection variables were not stripped (HIGH).**
//!   [`GIT_ENV_VARS_TO_STRIP`] denied the repository-*location* variables
//!   (`GIT_DIR`/`GIT_WORK_TREE`/...) but not the config-*injection* family
//!   (`GIT_CONFIG`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL`,
//!   `GIT_CONFIG_SYSTEM`, and the numbered — therefore unenumerable —
//!   `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>` set).
//!   Demonstrated live against this exact module's own subcommand: an
//!   inherited `GIT_CONFIG_COUNT=1` / `GIT_CONFIG_KEY_0=core.fsmonitor` /
//!   `GIT_CONFIG_VALUE_0=<attacker script>` makes an *unhardened*
//!   `git diff --name-status` — the precise subcommand
//!   [`RepoAt::diff_name_status`] runs — **execute that script**, in this
//!   module's own read-only diff plumbing (see this module's own test
//!   `without_hardening_an_injected_git_config_fsmonitor_executes_an_
//!   attacker_script_demonstrating_the_bug_this_closes`). Because the
//!   numbered keys are unbounded, [`harden_git_command`] cannot enumerate
//!   them the way it enumerates [`GIT_ENV_VARS_TO_STRIP`]; instead it now
//!   walks every variable name in the *inherited* environment
//!   (`std::env::vars_os`) and removes each one whose name starts with the
//!   `GIT_CONFIG` prefix, then belt-and-braces-sets
//!   `GIT_CONFIG_COUNT=0` / `GIT_CONFIG_GLOBAL=/dev/null` /
//!   `GIT_CONFIG_SYSTEM=/dev/null` explicitly, so a config-injection name
//!   this pass did not anticipate (a future git version, a case variant,
//!   ...) still cannot steer an invocation. [`harden_git_command`] also
//!   now pins a sanitized `PATH` ([`SANITIZED_CHILD_PATH`]) on every
//!   child — not because this module's own `Command::new` still trusts
//!   `$PATH` (it no longer does), but so a subprocess `git` itself spawns
//!   internally (a hook, `core.fsmonitor`, an external helper, ...)
//!   inherits the same closed `PATH` rather than whatever this process's
//!   own environment happened to contain.
//!
//! Both findings were closed inside the one function every git subprocess
//! this crate's production code funnels through
//! ([`run_git_ok`]/[`harden_git_command`]); no other file was touched.
//!
//! # As-built amendment (cross-family SHO closure, H7 hardening pass — CRITICAL)
//!
//! A fourth live cross-family security review reproduced a CRITICAL that
//! survived every prior pass: [`harden_git_command`] (H5c/H6) neutralizes
//! the *environment* a `git` child inherits, but does nothing about config
//! the **audited repository itself** carries in its own `.git/config`.
//! Every subcommand this module runs (`rev-parse`, `diff`, `ls-tree`,
//! `cat-file`) reads that repo-local config by default, and at least one
//! key in it can run an attacker-chosen command: the reviewer set a
//! hostile repository's own `core.fsmonitor` to an arbitrary script and
//! reproduced it executing during `lattice ultramap audit` — a CLI verb
//! documented to never actuate — while the command still returned `rc=0`
//! and a green summary.
//!
//! Verified directly against this module's own git invocations while
//! building the fix (this module's own `without_the_dash_c_...`/
//! `harden_...`/`run_git_ok_diff_...`/`a_repo_local_alias_...` test group
//! below): the reproduced vector only reaches the working-tree form of
//! [`RepoAt::diff_name_status`] (`to = None`, the exact form `resolve.rs`
//! calls in production) — `core.fsmonitor` is never consulted by
//! `rev-parse`, `ls-tree`, or `cat-file`, none of which refreshes the
//! index against the working tree. [`GIT_CONFIG_SECURITY_OVERRIDES`] is
//! still applied uniformly to **every** invocation in this module rather
//! than only the one subcommand this pass could demonstrate firing:
//! neutralizing a whole *class* of repo-config-driven execution vectors at
//! the one call site every one of them funnels through
//! ([`run_git_ok`]/[`hardened_git_args`]) is what keeps this from
//! recurring key-by-key the way H5c/H6 each closed one instance at a time.
//!
//! Command-line `-c key=value` is git's *highest*-precedence config
//! source — it overrides a repository's own `.git/config`, any user/global
//! config, and system config alike, which is exactly why it is the one
//! lever that stays load-bearing even against a fully hostile repository.
//! [`hardened_git_args`] now prepends [`GIT_CONFIG_SECURITY_OVERRIDES`]
//! (as repeated `-c key=value` pairs) and the unconditional `--no-pager`
//! global flag ahead of every subcommand [`run_git_ok`] runs; the `git
//! diff` invocation itself (see [`build_diff_args`]) additionally gained
//! an explicit `--no-textconv` flag alongside its pre-existing
//! `--no-ext-diff`, since a command-line flag beats config outright and
//! neither needs to rely on a `-c` override for the diff-driver vectors
//! specifically.
//!
//! One class this pass does **not** fully close, and says so rather than
//! implying otherwise: a hostile repository's own worktree
//! `.gitattributes` can still name a `filter=<driver>` whose
//! `filter.<driver>.clean`/`.smudge` command lives in that same
//! repository's `.git/config` — the driver name is caller-chosen, so no
//! fixed `-c` key neutralizes every possible name in one override (see
//! [`GIT_CONFIG_SECURITY_OVERRIDES`]'s own doc comment for the full
//! per-key rationale and this residual's detail).
//!
//! `alias.*` is deliberately **not** on the override list: this module
//! only ever invokes `rev-parse`/`diff`/`ls-tree`/`cat-file` by their
//! literal built-in names, and this module's own
//! `a_repo_local_alias_matching_a_builtin_subcommand_name_is_never_
//! honored_over_the_real_builtin` test proves live, against the git
//! binary this process actually resolves, that a repo-local
//! `alias.<built-in-name>` is never consulted for a name git already
//! recognizes as a built-in — so there is nothing for an override to
//! shadow at that name.
//!
//! No new dependency was added and no other file was touched: the fix
//! lives entirely inside [`hardened_git_args`]/[`run_git_ok`], the one
//! function every git subprocess this crate spawns for production reads
//! already funneled through.

use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::UltramapError;
use crate::fdio::{self, FdIoError};

/// The shortest hex prefix [`CommitId::parse`] accepts as a "resolved short
/// form" — below this, an abbreviation is too likely to be genuinely
/// ambiguous to treat as a stable coordinate.
const MIN_COMMIT_ID_HEX_LEN: usize = 4;

/// The longest hex string [`CommitId::parse`] accepts: 64 hex chars covers
/// both a classic 40-hex SHA-1 object id and a future 64-hex SHA-256 one
/// (git's own migration path), so this type does not need to change shape
/// if/when the habitat repo migrates hash algorithms.
const MAX_COMMIT_ID_HEX_LEN: usize = 64;

/// A git commit object id: a validated hex string, either a full SHA
/// (40 hex chars for SHA-1, 64 for SHA-256) or a shorter, already-resolved
/// abbreviation (never re-resolved by this type — [`CommitId::parse`] only
/// validates shape, it does not consult the repository).
///
/// Two `CommitId`s are equal iff their normalized (lowercase) hex strings
/// are equal; `Ord`/`Hash` follow the same normalized string, so a
/// `CommitId` is safe to key a `BTreeMap`/`HashSet` with regardless of the
/// case the caller supplied it in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CommitId(String);

impl CommitId {
    /// Parses `s` as a git commit id: trims surrounding whitespace, then
    /// requires every remaining character to be an ASCII hex digit and the
    /// trimmed length to fall within
    /// `[MIN_COMMIT_ID_HEX_LEN, MAX_COMMIT_ID_HEX_LEN]`. Normalizes to
    /// lowercase (git itself always emits lowercase hex; this makes
    /// equality/hashing case-insensitive for a caller-supplied id too).
    ///
    /// This is pure shape validation — it never consults a repository, so
    /// a syntactically valid-looking id that does not actually name an
    /// object anywhere is still accepted here (that failure surfaces later,
    /// as a [`UltramapError::Git`] from whichever git call tries to
    /// resolve it).
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] if `s` is empty (after trimming),
    /// shorter than 4 hex characters, longer than 64 hex characters, or
    /// contains a non-hex-digit character.
    pub fn parse(s: &str) -> Result<CommitId, UltramapError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(UltramapError::Git {
                op: "rev-parse".to_string(),
                reason: "empty commit id".to_string(),
            });
        }
        if trimmed.len() < MIN_COMMIT_ID_HEX_LEN {
            return Err(UltramapError::Git {
                op: "rev-parse".to_string(),
                reason: format!(
                    "commit id '{trimmed}' is shorter than the minimum {MIN_COMMIT_ID_HEX_LEN} hex characters"
                ),
            });
        }
        if trimmed.len() > MAX_COMMIT_ID_HEX_LEN {
            return Err(UltramapError::Git {
                op: "rev-parse".to_string(),
                reason: format!("commit id '{trimmed}' exceeds the maximum {MAX_COMMIT_ID_HEX_LEN} hex characters"),
            });
        }
        if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UltramapError::Git {
                op: "rev-parse".to_string(),
                reason: format!("commit id '{trimmed}' contains a non-hex-digit character"),
            });
        }
        Ok(CommitId(trimmed.to_ascii_lowercase()))
    }

    /// Returns the normalized (lowercase) hex string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CommitId {
    type Error = UltramapError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<CommitId> for String {
    fn from(value: CommitId) -> Self {
        value.0
    }
}

impl fmt::Display for CommitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One entry of `git diff --name-status`: pure data, no interpretation.
/// `path` is the entry's current (post-change) path — for
/// [`DiffStatus::Renamed`], that is the *new* name; the *old* name lives in
/// `status`'s `from` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    /// What kind of change this path underwent.
    pub status: DiffStatus,
    /// The path this entry concerns (the destination path for a rename).
    pub path: String,
}

/// The kind of change one [`DiffEntry`] records. The canonical statuses
/// produced by `git diff --name-status -M` are represented; copy (`C`) is
/// intentionally refused because copy detection is never requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffStatus {
    /// The path did not exist at `from` and exists at the diff's other
    /// end.
    Added,
    /// The path exists at both ends with different content.
    Modified,
    /// The path exists at both ends but its Git object type changed (for
    /// example regular blob to symlink blob).
    TypeChanged,
    /// The path existed at `from` and does not exist at the diff's other
    /// end.
    Deleted,
    /// The path was renamed (git's own similarity-based rename detection,
    /// requested via `-M`). `from` is the path's name at the diff's start
    /// point; [`DiffEntry::path`] is its name at the diff's end point.
    Renamed {
        /// The path's name before the rename.
        from: String,
    },
}

/// One typed `git ls-tree` record. Keeping mode/type beside the path prevents
/// symlink and gitlink blobs from being interpreted as ordinary audit files.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreeEntry {
    mode: String,
    object_type: String,
    object_id: CommitId,
    path: String,
}

impl TreeEntry {
    fn is_regular_blob(&self) -> bool {
        self.object_type == "blob" && matches!(self.mode.as_str(), "100644" | "100755")
    }
}

/// A read-only repository handle pinned at a resolved `HEAD`. Every method
/// takes `&self` and returns owned data; there is no method that mutates
/// the repository this handle points at.
///
/// # No write path exists
///
/// The write-impossibility law starts here: `RepoAt` exposes no
/// `write`/`checkout`/`commit`/`reset`/`stash`/`add` method, so no caller
/// reached through this type (an extractor, `resolve.rs`, the `ultramap`
/// CLI command) can mutate the repository, ever — not merely "is asked
/// not to". A caller attempting to invent one fails to compile:
///
/// ```compile_fail
/// use ll_ultramap::repo::RepoAt;
///
/// fn bad(repo: &RepoAt) {
///     // `RepoAt` has no `write_file`/`checkout`/`commit` method — this
///     // is a compile error (E0599: no method named `write_file`), not a
///     // runtime refusal.
///     repo.write_file("a", b"b");
/// }
/// ```
#[derive(Debug, Clone)]
pub struct RepoAt {
    root: PathBuf,
    head: CommitId,
}

impl RepoAt {
    /// Discovers the repository rooted at `root`: canonicalizes `root`,
    /// then resolves `HEAD` via `git rev-parse HEAD` (read-only plumbing).
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if `root` cannot be canonicalized
    /// (does not exist, a permission error, ...) or if the `git` process
    /// could not be spawned at all. Returns [`UltramapError::Git`] if `git
    /// rev-parse HEAD` exits non-zero (`root` is not inside a git
    /// repository, the repository has no commits yet, ...) or if the
    /// resolved `HEAD` text fails [`CommitId::parse`].
    pub fn discover(root: &Path) -> Result<RepoAt, UltramapError> {
        let canonical_start = std::fs::canonicalize(root).map_err(|err| UltramapError::Io {
            path: root.display().to_string(),
            reason: err.to_string(),
        })?;

        // Pin the repository's ACTUAL top level, never the caller's current
        // subdirectory. Keeping `canonical_start` here used to let a caller
        // run the audit from a nested directory containing a smaller
        // attacker-chosen Cargo.toml; git still resolved the enclosing
        // repository's HEAD while the extractors walked only that nested
        // subtree, allowing a vacuously smaller graph. `--show-toplevel`
        // makes the git authority and filesystem authority the same root.
        let top_level_stdout = run_git_ok(
            &canonical_start,
            "rev-parse --show-toplevel",
            &["rev-parse", "--path-format=absolute", "--show-toplevel"],
            MAX_REV_PARSE_STDOUT_BYTES,
        )?;
        let top_level_text = std::str::from_utf8(&top_level_stdout).map_err(|err| UltramapError::Git {
            op: "rev-parse --show-toplevel".to_string(),
            reason: format!("repository top-level path is not valid UTF-8: {err}"),
        })?;
        let top_level_text = top_level_text.trim_end_matches(['\r', '\n']);
        if top_level_text.is_empty() || top_level_text.contains('\0') {
            return Err(UltramapError::Git {
                op: "rev-parse --show-toplevel".to_string(),
                reason: "git returned an empty or NUL-containing repository top-level path".to_string(),
            });
        }
        let canonical_root = std::fs::canonicalize(top_level_text).map_err(|err| UltramapError::Io {
            path: top_level_text.to_string(),
            reason: format!("failed to canonicalize git's repository top level: {err}"),
        })?;
        if !canonical_start.starts_with(&canonical_root) {
            return Err(UltramapError::Git {
                op: "rev-parse --show-toplevel".to_string(),
                reason: format!(
                    "git reported repository root '{}' outside the requested start path '{}'",
                    canonical_root.display(),
                    canonical_start.display()
                ),
            });
        }

        let stdout = run_git_ok(&canonical_root, "rev-parse", &["rev-parse", "HEAD"], MAX_REV_PARSE_STDOUT_BYTES)?;
        let head_text = std::str::from_utf8(&stdout).map_err(|err| UltramapError::Git {
            op: "rev-parse".to_string(),
            reason: format!("resolved HEAD is not valid UTF-8: {err}"),
        })?;
        let head = CommitId::parse(head_text.trim())?;
        Ok(RepoAt {
            root: canonical_root,
            head,
        })
    }

    /// The (canonicalized) filesystem root this handle points at.
    ///
    /// **Not reachable from an extractor.** [`crate::extract::SurfaceExtractor::extract`]
    /// receives a [`ReadCapability`], not a `RepoAt` — this method exists
    /// for the crate's own non-extractor callers (the `ultramap` CLI
    /// command building extractor inputs, `resolve.rs`/`audit.rs`'s git-diff
    /// plumbing) that legitimately need the root path for display or to
    /// construct a fresh [`RepoAt`]/[`ReadCapability`], never for a caller
    /// that only holds a capability.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The `HEAD` commit id this handle was pinned to at [`RepoAt::discover`]
    /// time. Never re-resolved — a caller that wants a fresh `HEAD` after a
    /// mutation (as the freshness/kill-test fixtures do) calls
    /// [`RepoAt::discover`] again.
    #[must_use]
    pub fn head(&self) -> &CommitId {
        &self.head
    }

    /// Resolves a caller-supplied hexadecimal object name to one canonical,
    /// full commit id and proves that commit is an ancestor of this handle's
    /// pinned HEAD. Shape validation happens before Git sees the value, so
    /// symbolic refs and revision-expression syntax are never accepted.
    /// Commit peeling rejects blobs and trees; the ancestry check rejects a
    /// valid but unrelated or future commit.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] when `candidate` is malformed,
    /// ambiguous, missing, not a commit, or not an ancestor of pinned HEAD.
    pub fn resolve_ancestor_commit(&self, candidate: &str) -> Result<CommitId, UltramapError> {
        let shaped = CommitId::parse(candidate)?;
        let commit_expression = format!("{}^{{commit}}", shaped.as_str());
        let stdout = run_git_ok(
            &self.root,
            "rev-parse --verify commit",
            &["rev-parse", "--verify", &commit_expression],
            MAX_REV_PARSE_STDOUT_BYTES,
        )?;
        let text = std::str::from_utf8(&stdout).map_err(|err| UltramapError::Git {
            op: "rev-parse --verify commit".to_string(),
            reason: format!("resolved commit id is not valid UTF-8: {err}"),
        })?;
        let canonical = CommitId::parse(text.trim())?;
        if canonical.as_str().len() != self.head.as_str().len() {
            return Err(UltramapError::Git {
                op: "rev-parse --verify commit".to_string(),
                reason: format!("git returned non-canonical commit id '{}'", canonical.as_str()),
            });
        }
        run_git_ok(
            &self.root,
            "merge-base --is-ancestor",
            &["merge-base", "--is-ancestor", canonical.as_str(), self.head.as_str()],
            MAX_REV_PARSE_STDOUT_BYTES,
        )
        .map_err(|err| UltramapError::Git {
            op: "merge-base --is-ancestor".to_string(),
            reason: format!(
                "commit '{}' is not a proven ancestor of pinned HEAD '{}': {err}",
                canonical.as_str(),
                self.head.as_str()
            ),
        })?;
        Ok(canonical)
    }

    /// Runs `git diff --no-ext-diff --no-textconv --name-status -M <from>
    /// [<to>]` (read-only plumbing) and parses its output into typed
    /// [`DiffEntry`] values. `to = None` diffs `from` against the current
    /// working tree (staged and unstaged changes combined); `to =
    /// Some(commit)` diffs the two commits directly. Rename detection
    /// (`-M`), external-diff refusal (`--no-ext-diff`), and textconv
    /// refusal (`--no-textconv`) are always requested explicitly (see
    /// [`build_diff_args`]) so the result never depends on the invoking
    /// environment's `diff.renames`/`diff.external`/`diff.<driver>.textconv`
    /// git config or a `GIT_EXTERNAL_DIFF` variable — and, on top of that,
    /// every call this method makes also goes through [`run_git_ok`]'s
    /// [`hardened_git_args`], so the same is true even of a value the
    /// *audited repository's own* `.git/config` (rather than the invoking
    /// environment) sets (H7 hardening: see this module's own top-level
    /// doc comment).
    ///
    /// Two independent ceilings guard this call against a pathological
    /// commit range or an adversarially-chosen `--since` (`ll-cli`'s
    /// `ultramap audit` surface — H5c hardening): [`MAX_DIFF_STDOUT_BYTES`]
    /// bounds the raw bytes read from `git`'s stdout, and
    /// [`MAX_DIFF_ENTRIES`] bounds the number of parsed [`DiffEntry`]
    /// values. Exceeding either is a typed error, **never** a silently
    /// truncated result — a short diff would let the U-17 tombstone
    /// classifier miss real deletion evidence and misclassify a genuine
    /// `RedBreak` as unexplained.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] if the `git diff` process fails to
    /// spawn, exits non-zero, its output contains a diff-status line this
    /// parser cannot interpret (a status letter other than `A`/`M`/`D`/`R`,
    /// or a line missing its path field(s)) — never silently dropped — or
    /// either the [`MAX_DIFF_STDOUT_BYTES`] or [`MAX_DIFF_ENTRIES`]
    /// ceiling is exceeded.
    pub fn diff_name_status(&self, from: &CommitId, to: Option<&CommitId>) -> Result<Vec<DiffEntry>, UltramapError> {
        let args = build_diff_args(from, to);
        let stdout = run_git_ok(&self.root, "diff --name-status", &args, MAX_DIFF_STDOUT_BYTES)?;
        let entries = parse_name_status(&stdout)?;
        enforce_diff_entry_limit(entries, "diff --name-status", MAX_DIFF_ENTRIES)
    }

    /// Whether `rel_path` (repo-root-relative) currently exists in the
    /// working tree. A plain filesystem check (not a git query): this
    /// answers "does the path exist right now", the input
    /// [`crate::resolve`] (a later fiber) needs before deciding whether to
    /// consult [`RepoAt::diff_name_status`] at all.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if `rel_path` is not a safe
    /// repo-relative path (empty, absolute, `..`-escaping, or option-like —
    /// the same shape [`RepoAt::read_blob_at_head`] refuses:
    /// `Path::join` replaces the base entirely for an absolute argument, so
    /// an unguarded call would answer existence questions about the host
    /// filesystem outside this repository), or if the existence check
    /// itself fails for a reason other than "does not exist" (for example,
    /// a permission-denied ancestor directory) — `rel_path` genuinely not
    /// existing is `Ok(false)`, never an error.
    pub fn path_exists(&self, rel_path: &str) -> Result<bool, UltramapError> {
        if rel_path.is_empty()
            || rel_path.starts_with('-')
            || Path::new(rel_path).is_absolute()
            || Path::new(rel_path).components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(UltramapError::Io {
                path: rel_path.to_string(),
                reason: "unsafe rel_path for a working-tree existence check (absolute, '..'-escaping, or option-like)"
                    .to_string(),
            });
        }
        let candidate = self.root.join(rel_path);
        candidate.try_exists().map_err(|err| UltramapError::Io {
            path: candidate.display().to_string(),
            reason: err.to_string(),
        })
    }

    /// Reads `rel_path`'s **committed** bytes as they exist in the `HEAD`
    /// tree, independent of whatever the working tree currently holds.
    /// `Ok(None)` means the path is not tracked at `HEAD` at all (never an
    /// error: an untracked, generated derivation source — e.g. the Just
    /// surface's `just --dump` artifact — is a legitimate, expected state).
    ///
    /// This exists for exactly one caller: `resolve::stamp_freshness`'s
    /// **committed-digest** condition (finding H3). Freshness previously
    /// compared the working tree only against ITSELF — `recomputed(worktree)`
    /// vs a `content_digest` that was also derived from the worktree — so
    /// bytes edited without committing were hashed identically on both sides,
    /// agreed, and stamped `Fresh`. Dirtiness certified itself. Answering
    /// "what does the COMMIT say these bytes are?" is the only way to break
    /// that self-reference, and it requires reading the object store rather
    /// than the filesystem.
    ///
    /// # Errors
    ///
    /// [`UltramapError::Io`] if `rel_path` is not a safe repo-relative path
    /// (absolute, `..`-escaping, or option-like), and [`UltramapError::Git`]
    /// if git itself fails or the blob exceeds [`MAX_BLOB_STDOUT_BYTES`] —
    /// an over-ceiling blob is a hard error, never a truncated buffer (a
    /// short read here would silently weaken the freshness check it feeds).
    pub fn read_blob_at_head(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
        // `--` separates paths from options, but a leading `-` is still
        // refused outright rather than relied upon, and `..` is refused so a
        // derivation_path can never address an object outside this tree.
        if rel_path.is_empty()
            || rel_path.starts_with('-')
            || Path::new(rel_path).is_absolute()
            || Path::new(rel_path).components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(UltramapError::Io {
                path: rel_path.to_string(),
                reason: "unsafe rel_path for a HEAD blob read (absolute, '..'-escaping, or option-like)".to_string(),
            });
        }

        // Pin to the commit id resolved ONCE at `discover` time — never the
        // symbolic `HEAD` ref (SHO lens-3 round-8 HIGH). `RepoAt` promises a
        // pinned snapshot: `self.head()` is a fixed hex commit. Re-resolving
        // the moving `HEAD` ref here would let a CONCURRENT head move authorize
        // committed bytes from a DIFFERENT snapshot than the one `self.head()`
        // — and the graph/audit summary — claim, a TOCTOU between "which commit
        // this handle pinned" and "which commit its blobs came from". A fixed
        // commit id is a stable tree-ish for both `ls-tree` and `cat-file`.
        let head = self.head().as_str();
        // Is it tracked at the pinned commit at all? `ls-tree` answers with
        // empty stdout for an untracked path, which is a STATE (`Ok(None)`),
        // not a failure — distinguishing the two is the whole point, because
        // collapsing "untracked" into "error" would make the Just surface
        // permanently unresolvable.
        let listed = run_git_ok(
            &self.root,
            "ls-tree",
            &["ls-tree", "-z", head, "--", rel_path],
            MAX_REV_PARSE_STDOUT_BYTES,
        )?;
        let entries = parse_ls_tree_entries(&listed, "ls-tree", 1)?;
        let Some(entry) = entries.first() else {
            return Ok(None);
        };
        if entry.path != rel_path {
            return Err(UltramapError::Git {
                op: "ls-tree".to_string(),
                reason: format!("requested path '{rel_path}' resolved to unexpected tree path '{}'", entry.path),
            });
        }
        if !entry.is_regular_blob() {
            return Err(UltramapError::Git {
                op: "ls-tree".to_string(),
                reason: format!(
                    "pinned path '{rel_path}' is mode {} type {}, not a regular 100644/100755 blob",
                    entry.mode, entry.object_type
                ),
            });
        }

        let blob = run_git_ok(
            &self.root,
            "cat-file",
            &["cat-file", "blob", entry.object_id.as_str()],
            MAX_BLOB_STDOUT_BYTES,
        )?;
        Ok(Some(blob))
    }

    /// Lists every path tracked by this handle's pinned commit. The query is
    /// object-store-only (`git ls-tree -r -z`): it never consults the index,
    /// working tree, attributes, clean filters, or filesystem monitor.
    /// NUL framing preserves tabs/newlines in path data; paths that are not
    /// valid UTF-8 are refused because the rest of this crate's coordinate
    /// model is string-based and must not compare a lossy surrogate.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] if `ls-tree` fails, emits malformed or
    /// non-UTF-8 path data, or exceeds the byte/path-count ceilings; returns
    /// [`UltramapError::Io`] if the trusted git process cannot be launched.
    pub fn tracked_paths_at_head(&self) -> Result<Vec<String>, UltramapError> {
        let stdout = run_git_ok(
            &self.root,
            "ls-tree -r",
            &["ls-tree", "-r", "-z", self.head().as_str()],
            MAX_TREE_STDOUT_BYTES,
        )?;
        Ok(parse_ls_tree_entries(&stdout, "ls-tree -r", MAX_TREE_ENTRIES)?
            .into_iter()
            .map(|entry| entry.path)
            .collect())
    }

    /// Reads every pinned regular blob whose path satisfies `include` using
    /// one typed `ls-tree -r -z` inventory and one long-lived hardened
    /// `cat-file --batch` child. Limits are enforced before retaining each
    /// blob, so callers get O(1) Git process count without exchanging memory
    /// bounds for subprocess bounds. A matching symlink/gitlink/tree is a
    /// hard type-confusion error, never silently skipped.
    pub(crate) fn read_regular_blobs_at_head_matching<F>(
        &self,
        mut include: F,
        max_files: usize,
        max_file_bytes: u64,
        max_total_bytes: u64,
        surface: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, UltramapError>
    where
        F: FnMut(&str) -> bool,
    {
        let stdout = run_git_ok(
            &self.root,
            "ls-tree -r",
            &["ls-tree", "-r", "-z", self.head().as_str()],
            MAX_TREE_STDOUT_BYTES,
        )?;
        let entries = parse_ls_tree_entries(&stdout, "ls-tree -r", MAX_TREE_ENTRIES)?;
        let mut selected = Vec::new();
        for entry in entries {
            if !include(&entry.path) {
                continue;
            }
            if selected.len() >= max_files {
                return Err(UltramapError::Parse {
                    surface: surface.to_string(),
                    path: entry.path,
                    reason: format!("matching committed file count exceeds the {max_files}-file ceiling"),
                });
            }
            if !entry.is_regular_blob() {
                return Err(UltramapError::Git {
                    op: "ls-tree -r".to_string(),
                    reason: format!(
                        "pinned path '{}' is mode {} type {}, not a regular 100644/100755 blob",
                        entry.path, entry.mode, entry.object_type
                    ),
                });
            }
            selected.push(entry);
        }
        if selected.is_empty() {
            return Ok(Vec::new());
        }

        let mut batch = CatFileBatch::spawn(&self.root)?;
        let mut total_bytes = 0_u64;
        let mut blobs = Vec::with_capacity(selected.len());
        for entry in selected {
            let bytes = batch.read_blob_bounded(entry.object_id.as_str(), &entry.path, max_file_bytes)?;
            let file_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let next_total = total_bytes.saturating_add(file_bytes);
            if next_total > max_total_bytes {
                return Err(UltramapError::Parse {
                    surface: surface.to_string(),
                    path: entry.path,
                    reason: format!("committed bytes exceed the aggregate {max_total_bytes}-byte ceiling"),
                });
            }
            total_bytes = next_total;
            blobs.push((entry.path, bytes));
        }
        Ok(blobs)
    }

    /// Lists every path tracked by this handle's pinned commit under
    /// `rel_dir` (repository-root-relative), recursively — the exact
    /// plumbing `git ls-tree -r --name-only -z <pinned-commit-hex> --
    /// <rel_dir>` (RULING R-P0-2, r9/r10: the [`crate::extract::
    /// snapshot_source`] `SnapshotSource` seam skeleton this method backs
    /// as [`crate::extract::snapshot_source::HeadSource`]'s `enumerate`).
    /// Hardened identically to [`RepoAt::read_blob_at_head`]: the same
    /// leading-`-`/absolute/`..` argument-injection guard, the same
    /// pinned-commit-hex-never-symbolic-`HEAD` discipline (`self.head()`,
    /// resolved once at [`RepoAt::discover`] time), and every invocation
    /// funnels through the same [`run_git_ok`] (trusted binary, hardened
    /// environment, hardened repo-config `-c` overrides, `--no-pager`) no
    /// call site here can opt out of.
    ///
    /// # `rel_dir` empty (`""`) means the whole tree — a deliberate seam-
    /// parity exception
    ///
    /// [`RepoAt::read_blob_at_head`] refuses an empty `rel_path` outright,
    /// because there is no such thing as "the empty-named file". A
    /// directory listing is different: `""` legitimately names "the
    /// repository root" — exactly the convention
    /// [`ReadCapability::read_dir`] already established for its own
    /// `rel_dir` parameter (its own test
    /// `read_capability_read_dir_lists_repo_root_entries` lists the root
    /// via `Path::new("")`). This method honors the same convention: an
    /// empty `rel_dir` omits the `-- <rel_dir>` pathspec argument entirely
    /// rather than passing a literal empty string (which git itself
    /// refuses outright: `fatal: empty string is not a valid pathspec.
    /// please use . instead if you meant to match all paths`), producing
    /// the unrestricted whole-tree listing instead. This keeps
    /// [`crate::extract::snapshot_source::HeadSource`] and
    /// [`crate::extract::snapshot_source::WorkTreeSource`] in parity for
    /// the same `rel_dir` input: the latter's `enumerate("")` also means
    /// "the whole working tree", through that same
    /// `ReadCapability::read_dir("")` convention.
    ///
    /// # Missing/empty is `Ok(Vec::new())`, never an error
    ///
    /// A `rel_dir` absent from the pinned commit, and a `rel_dir` naming a
    /// real working-tree directory with no tracked entries beneath it at
    /// this commit, are indistinguishable from `git ls-tree`'s own
    /// perspective (git has no notion of tracking an "empty directory" in
    /// the first place) — both produce a real `git ls-tree` process that
    /// exits `0` with empty stdout, and this method never manufactures a
    /// failure git itself did not report.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if `rel_dir` is unsafe (a leading
    /// `-`, an absolute path, or a `..`-escaping component), and
    /// [`UltramapError::Git`] if the `git ls-tree` process fails to spawn,
    /// exits non-zero, its NUL-delimited output is malformed or
    /// non-UTF-8, or either the [`MAX_TREE_STDOUT_BYTES`]/
    /// [`MAX_TREE_ENTRIES`] ceiling is exceeded — never a silently
    /// truncated inventory.
    pub fn list_tree_at_head(&self, rel_dir: &str) -> Result<Vec<String>, UltramapError> {
        if rel_dir.starts_with('-')
            || Path::new(rel_dir).is_absolute()
            || Path::new(rel_dir).components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(UltramapError::Io {
                path: rel_dir.to_string(),
                reason: "unsafe rel_dir for a HEAD tree listing (absolute, '..'-escaping, or option-like)".to_string(),
            });
        }

        let head = self.head().as_str();
        let stdout = if rel_dir.is_empty() {
            run_git_ok(&self.root, "ls-tree -r --name-only", &["ls-tree", "-r", "--name-only", "-z", head], MAX_TREE_STDOUT_BYTES)?
        } else {
            run_git_ok(
                &self.root,
                "ls-tree -r --name-only",
                &["ls-tree", "-r", "--name-only", "-z", head, "--", rel_dir],
                MAX_TREE_STDOUT_BYTES,
            )?
        };
        parse_nul_paths(&stdout, "ls-tree -r --name-only", MAX_TREE_ENTRIES)
    }

    /// Returns whether `rel_path`'s current working-tree bytes exactly equal
    /// the bytes at this handle's pinned commit. Both observations are
    /// bounded and fail closed: committed bytes come from the object store;
    /// current bytes come from one fd-pinned, symlink-refusing read
    /// capability. `Ok(false)` covers a tracked path that vanished or whose
    /// bytes differ; a genuine read/git failure remains an error.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`]/[`UltramapError::UnsafeTarget`] for an
    /// invalid, unreadable, oversized, or symlinked working-tree path, and
    /// [`UltramapError::Git`] when the pinned blob cannot be read honestly.
    pub fn worktree_file_matches_head(&self, rel_path: &str) -> Result<bool, UltramapError> {
        let Some(committed) = self.read_blob_at_head(rel_path)? else {
            return Ok(false);
        };
        let capability = self.open_read_capability()?;
        let current = capability.read_file(Path::new(rel_path), MAX_BLOB_STDOUT_BYTES)?;
        Ok(current.is_some_and(|bytes| bytes == committed))
    }

    /// The batched form of [`RepoAt::worktree_file_matches_head`]: returns
    /// the FIRST path in `rel_paths` (caller order) whose current
    /// working-tree bytes differ from this handle's pinned commit — or
    /// `Ok(None)` when every listed path matches byte-for-byte. Divergence
    /// covers a path that is not a regular tracked blob at the pinned
    /// commit, has vanished from the working tree, or whose bytes differ —
    /// exactly the states the per-path form reports as `Ok(false)`.
    ///
    /// The per-path form spawns two `git` processes (`ls-tree` +
    /// `cat-file`) and opens a fresh fd-chain [`ReadCapability`] per call —
    /// a subprocess storm when a caller must verify hundreds of tracked
    /// inputs (`ll-cli`'s `ultramap audit` snapshot barrier, this method's
    /// one production consumer). This form pays a FIXED process cost
    /// instead: one `git ls-tree -r -z` inventory of the pinned commit, one
    /// long-lived `git cat-file --batch` child fed every needed blob id
    /// over its stdin in lockstep (see [`CatFileBatch`]), and one
    /// [`ReadCapability`] shared by every working-tree read. Committed
    /// bytes still come exclusively from the object store and current bytes
    /// from the fd-pinned, symlink-refusing capability — no working-tree
    /// `git diff`/`status` (which can execute repository-controlled filters
    /// or monitor helpers) is ever involved, the same posture as the
    /// per-path form. Stops at the first divergence: no further blob is
    /// requested or read past it.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if any entry in `rel_paths` is unsafe
    /// (absolute, `..`-escaping, empty, or option-like — refused up front,
    /// before any process is spawned), [`UltramapError::Io`]/
    /// [`UltramapError::UnsafeTarget`] for an unreadable, oversized, or
    /// symlinked working-tree path, and [`UltramapError::Git`] when the
    /// pinned inventory or a committed blob cannot be read honestly
    /// (including a listed path that is tracked but not a regular
    /// 100644/100755 blob — the same refusal [`RepoAt::read_blob_at_head`]
    /// makes).
    pub fn first_worktree_divergence_from_head(&self, rel_paths: &[String]) -> Result<Option<String>, UltramapError> {
        if rel_paths.is_empty() {
            return Ok(None);
        }
        for rel_path in rel_paths {
            if rel_path.is_empty()
                || rel_path.starts_with('-')
                || Path::new(rel_path).is_absolute()
                || Path::new(rel_path).components().any(|c| matches!(c, Component::ParentDir))
            {
                return Err(UltramapError::Io {
                    path: rel_path.clone(),
                    reason: "unsafe rel_path for a HEAD-vs-worktree comparison (absolute, '..'-escaping, or option-like)"
                        .to_string(),
                });
            }
        }

        let head = self.head().as_str();
        let listed = run_git_ok(&self.root, "ls-tree -r", &["ls-tree", "-r", "-z", head], MAX_TREE_STDOUT_BYTES)?;
        let entries = parse_ls_tree_entries(&listed, "ls-tree -r", MAX_TREE_ENTRIES)?;
        let mut by_path: std::collections::BTreeMap<&str, &TreeEntry> = std::collections::BTreeMap::new();
        for entry in &entries {
            by_path.insert(entry.path.as_str(), entry);
        }

        let capability = self.open_read_capability()?;
        let mut batch = CatFileBatch::spawn(&self.root)?;

        for rel_path in rel_paths {
            let Some(entry) = by_path.get(rel_path.as_str()) else {
                return Ok(Some(rel_path.clone()));
            };
            if !entry.is_regular_blob() {
                return Err(UltramapError::Git {
                    op: "ls-tree -r".to_string(),
                    reason: format!(
                        "pinned path '{rel_path}' is mode {} type {}, not a regular 100644/100755 blob",
                        entry.mode, entry.object_type
                    ),
                });
            }
            let Some(current) = capability.read_file(Path::new(rel_path), MAX_BLOB_STDOUT_BYTES)? else {
                return Ok(Some(rel_path.clone()));
            };
            let committed = batch.read_blob(entry.object_id.as_str(), rel_path)?;
            if current != committed {
                return Ok(Some(rel_path.clone()));
            }
        }
        Ok(None)
    }

    /// Opens a [`ReadCapability`] over this handle's repository root: the
    /// **only** production way to obtain one. Pins the root exactly once
    /// via [`crate::fdio::open_existing_dir_chain`] — every subsequent read
    /// through the returned capability descends from that single pin via
    /// [`crate::fdio::open_dir_at`], never a raw path string.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::UnsafeTarget`] if the root (or a component
    /// pinned along the way) is a symlink, or [`UltramapError::Io`] for any
    /// other failure to open it.
    pub fn open_read_capability(&self) -> Result<ReadCapability, UltramapError> {
        let root_fd = fdio::open_existing_dir_chain(&self.root).map_err(map_dir_open_err)?;
        Ok(ReadCapability {
            root_fd,
            head: self.head.clone(),
        })
    }
}

/// Maps a directory-open [`FdIoError`] into an [`UltramapError`]. Shared by
/// [`RepoAt::open_read_capability`] and [`ReadCapability::resolve_dir`] —
/// neither call site can observe [`FdIoError::TooLarge`] (only
/// [`crate::fdio::read_file_no_follow`] produces that variant), so this
/// helper folds it into [`UltramapError::Io`] rather than panicking, in
/// case that invariant is ever loosened by a future edit.
fn map_dir_open_err(err: FdIoError) -> UltramapError {
    match err {
        FdIoError::UnsafeTarget { path } => UltramapError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => UltramapError::Io { path, reason },
        FdIoError::TooLarge { path, limit } => UltramapError::Io {
            path,
            reason: format!("unexpected size-limited outcome opening a directory (limit {limit})"),
        },
    }
}

/// A sealed, crate-private proof that the holder actually derived data from
/// a real, fd-pinned [`ReadCapability`] over the repository it claims to
/// describe — never fabricated by a caller that merely wants an
/// authoritative-looking value.
///
/// This type has **no public constructor anywhere in the crate** (its
/// tuple field is private and never exposed): the only ways to obtain one
/// are [`ReadCapability::derivation_token`] (production: requires an
/// actual, fd-pinned capability) and [`DerivationToken::for_test`]
/// (`#[cfg(test)]`-only, so it never ships in a release build — used
/// exclusively by this crate's *other* modules' own unit-test fixture
/// helpers, which need to build a sample [`crate::anchor::Anchor`] without
/// standing up a full scratch git repository for every test). Because
/// [`crate::anchor::Anchor::new`] requires `&DerivationToken` to construct
/// a value, an `Anchor` can never be built by code that only *claims* to
/// have derived it from the repository (L1#1/L3#3): the type system makes
/// "hand-build an Anchor with any digest/`as_of`" inexpressible outside
/// this module's own sealed path.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DerivationToken(());

impl DerivationToken {
    /// Test-only escape hatch: mints a token without a real
    /// [`ReadCapability`], for fixture construction in this crate's other
    /// modules' own unit tests (`graph.rs`/`audit.rs`/`resolve.rs`
    /// sample-anchor helpers, and this module's/`anchor.rs`'s own tests).
    /// Never compiled into a production build (`#[cfg(test)]`) — the ONLY
    /// non-test way to obtain a `DerivationToken` remains
    /// [`ReadCapability::derivation_token`].
    #[cfg(test)]
    pub(crate) fn for_test() -> DerivationToken {
        DerivationToken(())
    }
}

/// Either a borrowed reference to an already-pinned directory fd (the
/// capability's own root) or a freshly opened, owned one (a descended
/// subdirectory) — lets [`ReadCapability::resolve_dir`] return a single
/// type regardless of how many levels it had to descend, without
/// duplicating (or leaking a reference to) the root fd unnecessarily.
enum DirHandle<'a> {
    Root(&'a OwnedFd),
    Descended(OwnedFd),
}

impl DirHandle<'_> {
    fn as_fd(&self) -> &OwnedFd {
        match self {
            DirHandle::Root(fd) => fd,
            DirHandle::Descended(fd) => fd,
        }
    }
}

/// An opaque, fd-pinned read capability over a repository root — the
/// crate-private read seam every [`crate::extract::SurfaceExtractor`]
/// implementation is handed instead of a raw [`RepoAt`] (closing L3#1/
/// L3#2: neither a hostile external implementor — blocked structurally,
/// since the trait is sealed — nor a careless internal one can reach
/// `std::fs::write`/`mkdirat` through this seam, because the type simply
/// carries no such capability at all).
///
/// This struct has **no public field and no public constructor**: the only
/// way to obtain one is [`RepoAt::open_read_capability`]. Every read
/// method is `pub(crate)` — reachable only from inside this crate — and
/// its entire API is fd-relative reads descending from the one root fd
/// pinned at construction, via [`crate::fdio::open_dir_at`], never a raw
/// path string.
pub struct ReadCapability {
    root_fd: OwnedFd,
    head: CommitId,
}

impl fmt::Debug for ReadCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadCapability").field("head", &self.head).finish_non_exhaustive()
    }
}

impl ReadCapability {
    /// The `HEAD` commit id the underlying [`RepoAt`] was pinned to when
    /// this capability was opened — the `as_of` every extractor stamps its
    /// [`crate::extract::Extraction`] with.
    #[must_use]
    pub(crate) fn head(&self) -> &CommitId {
        &self.head
    }

    /// Mints a [`DerivationToken`] proving the holder actually has a real,
    /// fd-pinned capability in scope. Infallible and cheap (the token is
    /// zero-sized) — an extractor calls this once per anchor it derives,
    /// immediately before calling [`crate::anchor::Anchor::new`].
    ///
    /// `&self` is deliberately part of this signature even though the body
    /// never reads a field: it is the actual security property (only a
    /// caller that already holds a real `ReadCapability` value can mint a
    /// token at all) — turning this into a self-less associated function,
    /// as clippy's `unused_self` would otherwise suggest, would let ANY
    /// caller mint a token without ever having opened a capability.
    #[must_use]
    #[allow(clippy::unused_self)]
    pub(crate) fn derivation_token(&self) -> DerivationToken {
        DerivationToken(())
    }

    /// Resolves `rel_dir` (repository-root-relative) against the pinned
    /// root, descending one [`crate::fdio::open_dir_at`] call per
    /// component — never a raw path re-resolved from a string. `rel_dir`
    /// must not be absolute and must not contain a `..` component (this is
    /// a *repository-relative surface path* an extractor computed from its
    /// own directory walk, not caller-supplied user input that legitimately
    /// needs `..`); either is refused as [`UltramapError::Io`].
    ///
    /// Returns `Ok(None)` if any component along the way does not exist —
    /// a genuinely missing surface directory, not an error.
    fn resolve_dir(&self, rel_dir: &Path) -> Result<Option<DirHandle<'_>>, UltramapError> {
        let mut current = DirHandle::Root(&self.root_fd);
        let mut display = PathBuf::from(".");
        for component in rel_dir.components() {
            let name = match component {
                Component::Normal(name) => name,
                Component::CurDir => continue,
                Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                    return Err(UltramapError::Io {
                        path: rel_dir.display().to_string(),
                        reason: "surface path must be repository-relative and may not escape via '..' or an absolute root".to_string(),
                    });
                }
            };
            display.push(name);
            match fdio::open_dir_at(current.as_fd(), name, &display) {
                Ok(fd) => current = DirHandle::Descended(fd),
                Err(FdIoError::UnsafeTarget { path }) => return Err(UltramapError::UnsafeTarget { path }),
                Err(FdIoError::Io {
                    kind: std::io::ErrorKind::NotFound,
                    ..
                }) => return Ok(None),
                Err(FdIoError::Io { path, reason, .. }) => return Err(UltramapError::Io { path, reason }),
                Err(FdIoError::TooLarge { path, limit }) => {
                    return Err(UltramapError::Io {
                        path,
                        reason: format!("unexpected size-limited outcome opening a directory (limit {limit})"),
                    })
                }
            }
        }
        Ok(Some(current))
    }

    /// Reads `rel_path` (repository-root-relative) as raw bytes, bounded to
    /// `max_bytes` (see [`crate::fdio::DEFAULT_MAX_READ_BYTES`] for the
    /// crate's documented default ceiling). Refuses to follow a symlinked
    /// component or leaf. Returns `Ok(None)` if `rel_path` (or any
    /// ancestor directory in it) does not exist — a genuinely missing
    /// surface, never an error.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::UnsafeTarget`] if any component is a
    /// symlink, [`UltramapError::Io`] if `rel_path` exceeds `max_bytes` or
    /// any other read failure occurs, or if `rel_path` is absolute,
    /// contains a `..` component, or has no file-name component.
    pub(crate) fn read_file(&self, rel_path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, UltramapError> {
        let Some(file_name) = rel_path.file_name() else {
            return Err(UltramapError::Io {
                path: rel_path.display().to_string(),
                reason: "surface path has no file name component".to_string(),
            });
        };
        let dir_part = rel_path.parent().unwrap_or_else(|| Path::new(""));
        let Some(dir_handle) = self.resolve_dir(dir_part)? else {
            return Ok(None);
        };
        match fdio::read_file_no_follow(dir_handle.as_fd(), file_name, rel_path, max_bytes) {
            Ok(inner) => Ok(inner),
            Err(FdIoError::UnsafeTarget { path }) => Err(UltramapError::UnsafeTarget { path }),
            Err(FdIoError::Io {
                kind: std::io::ErrorKind::NotFound,
                ..
            }) => Ok(None),
            Err(FdIoError::Io { path, reason, .. }) => Err(UltramapError::Io { path, reason }),
            Err(FdIoError::TooLarge { path, limit }) => Err(UltramapError::Io {
                path,
                reason: format!("content exceeds the maximum read size of {limit} bytes"),
            }),
        }
    }

    /// Lists the entry names directly inside `rel_dir` (repository-root-
    /// relative). Classifies nothing about any one entry — a caller that
    /// wants to read or descend into a returned name does so via
    /// [`ReadCapability::read_file`]/[`ReadCapability::read_dir`], each of
    /// which performs its own symlink refusal. Returns an empty `Vec` if
    /// `rel_dir` (or any ancestor) does not exist — a genuinely missing
    /// surface, never an error.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::UnsafeTarget`] if any component is a
    /// symlink, or [`UltramapError::Io`] for any other read failure or an
    /// absolute/`..`-escaping `rel_dir`.
    pub(crate) fn read_dir(&self, rel_dir: &Path, max_entries: usize) -> Result<Vec<OsString>, UltramapError> {
        let Some(dir_handle) = self.resolve_dir(rel_dir)? else {
            return Ok(Vec::new());
        };
        // Bounded during enumeration (round-5 SHO L4 fix): a SINGLE listing,
        // refused at the `(max_entries + 1)`th entry. This method used to list
        // UNBOUNDED, so callers layered a separate bounded pre-check ahead of
        // it — two independent listings, a check-then-use gap a concurrent
        // local writer could widen. Folding the cap INTO the one listing the
        // caller consumes closes that: there is now no discarded pre-check and
        // no second, unbounded read.
        fdio::read_dir_names_capped(dir_handle.as_fd(), rel_dir, max_entries).map_err(|err| match err {
            FdIoError::UnsafeTarget { path } => UltramapError::UnsafeTarget { path },
            FdIoError::Io { path, reason, .. } => UltramapError::Io { path, reason },
            FdIoError::TooLarge { path, limit } => UltramapError::Io {
                path,
                reason: format!("unexpected size-limited outcome listing a directory (limit {limit})"),
            },
        })
    }
}

/// The ceiling on `git rev-parse HEAD`'s captured stdout, in bytes. A
/// resolved commit id is at most [`MAX_COMMIT_ID_HEX_LEN`] hex characters
/// plus a trailing newline — this ceiling is already many multiples of
/// the largest legitimate reply, so exceeding it can only mean something
/// has gone very wrong (never a real `rev-parse HEAD` reply).
const MAX_REV_PARSE_STDOUT_BYTES: u64 = 64 * 1024;

/// The ceiling on a single `git diff --name-status` invocation's raw
/// captured stdout, in bytes, before any parsing (H5c hardening). 64 MiB
/// is generous enough to cover the real habitat repository's diff many
/// times over — its full-history `--name-status` diff is well under
/// 64 KiB at the time this ceiling was set — while still bounding this
/// read-only verb's memory growth against a pathological commit range or
/// an adversarially-chosen `--since` (`ll-cli`'s `ultramap audit`
/// surface). Exceeding it is a typed [`UltramapError::Git`], never a
/// silently truncated diff.
const MAX_DIFF_STDOUT_BYTES: u64 = 64 * 1024 * 1024;

/// Ceiling on the bytes read from `git cat-file blob` in
/// [`RepoAt::read_blob_at_head`]. Matches `fdio`'s per-file working-tree read
/// limit, so a derivation source that is readable from the working tree is
/// also readable from the object store — an asymmetry would make the H3
/// committed-digest check silently inapplicable to exactly the largest files.
/// Exceeding it is a hard error, never a truncated blob.
const MAX_BLOB_STDOUT_BYTES: u64 = 16 * 1024 * 1024;

/// Ceiling on a recursive `git ls-tree -z --name-only` path inventory.
/// This is snapshot metadata, never content; 64 MiB is generous for the
/// habitat while still bounding a hostile commit's path-name payload.
const MAX_TREE_STDOUT_BYTES: u64 = 64 * 1024 * 1024;

/// Independent path-count ceiling for [`RepoAt::tracked_paths_at_head`].
const MAX_TREE_ENTRIES: usize = 1_000_000;

/// The ceiling on stderr captured from a failed `git` invocation, used
/// purely to render an error message. Truncating stderr past this is
/// display-only and never governed by the same "never truncate" law as
/// [`MAX_DIFF_STDOUT_BYTES`]/[`MAX_DIFF_ENTRIES`]: stderr is diagnostic
/// text, not data the U-17 tombstone classifier depends on.
const MAX_STDERR_DISPLAY_BYTES: u64 = 64 * 1024;

/// Maximum wall-clock lifetime of one Git plumbing process. Byte and entry
/// ceilings bound retained data but cannot stop a child that never exits;
/// this deadline makes liveness part of the same fail-closed contract.
const GIT_CHILD_TIMEOUT: Duration = Duration::from_secs(30);

/// The ceiling on the number of [`DiffEntry`] values a single
/// `git diff --name-status` call may parse into (H5c hardening,
/// [`enforce_diff_entry_limit`]). Independent of
/// [`MAX_DIFF_STDOUT_BYTES`]: a diff of many short paths could stay under
/// the byte ceiling while still containing an unreasonable number of
/// distinct entries. 200,000 is generous enough to cover the real habitat
/// repository's entire tracked-file count many times over while still
/// bounding the `Vec<DiffEntry>` this crate ever builds in memory.
/// Exceeding it is a typed error, never a silently truncated `Vec`.
const MAX_DIFF_ENTRIES: usize = 200_000;

/// The git environment variables [`harden_git_command`] strips before
/// every invocation this module makes. Each one, if inherited from the
/// calling process (or otherwise present on the `Command` being built),
/// can redirect `git` at a **different repository** than the one named
/// by `Command::current_dir` — silently breaking the one guarantee every
/// other type in this file depends on: that "the repository at
/// [`RepoAt::root`]" and "the repository `git` actually reads" are
/// always the same repository. `GIT_EXTERNAL_DIFF` is included too: even
/// though `git diff --name-status` never invokes an external diff driver
/// in practice (it never needs to generate patch content), stripping it
/// costs nothing and matches this module's "explicit flags, never
/// environment-dependent behavior" posture for [`build_diff_args`].
const GIT_ENV_VARS_TO_STRIP: [&str; 9] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_EXTERNAL_DIFF",
];

/// Absolute, allowlisted locations [`trusted_git_binary`] will ever accept
/// as the real `git` executable, tried in this exact order (H6 hardening:
/// the PATH-selected arbitrary-execution finding). Never resolved via the
/// inherited `$PATH` — `Command::new("git")` (the vector this list exists
/// to close) resolves the program name through whichever `$PATH` the
/// calling process happens to have, so
/// `PATH=/tmp/evil:$PATH lattice ultramap audit ...` would otherwise run
/// an attacker's `git` inside a CLI verb documented to never actuate. Each
/// of these three is a standard, root-owned install location on the
/// Linux distributions this crate targets; the first one
/// [`resolve_trusted_git_binary`] finds to canonicalize to a real,
/// executable regular file wins — no other location is ever tried, and
/// none of them is ever influenced by `$PATH`.
const TRUSTED_GIT_LOCATIONS: [&str; 3] = ["/usr/bin/git", "/bin/git", "/usr/local/bin/git"];

/// The sanitized `PATH` [`harden_git_command`] pins on every child `git`
/// process (H6 hardening). This module's own [`run_git_ok`] never
/// resolves `git` via `$PATH` at all (see [`trusted_git_binary`]), but
/// `git` itself can still spawn further subprocesses internally (a
/// repository hook, a `core.fsmonitor` helper, ...) that *would* resolve
/// via `$PATH` — pinning this here closes that one step removed, so
/// neither this crate's own process substitution nor a grandchild's ever
/// depends on whatever `$PATH` the calling environment happened to
/// contain.
const SANITIZED_CHILD_PATH: &str = "/usr/bin:/bin";

/// Memoizes [`resolve_trusted_git_binary`]'s result for the lifetime of
/// this process: the trusted-location walk only ever needs to happen
/// once (the filesystem locations this module trusts do not change while
/// a single `lattice` invocation runs), and every [`run_git_ok`] call
/// reuses the same resolved, canonical path rather than re-walking
/// [`TRUSTED_GIT_LOCATIONS`] on every git subprocess this crate spawns.
static TRUSTED_GIT_BINARY: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Walks [`TRUSTED_GIT_LOCATIONS`] in order (via
/// [`first_usable_binary_in`]) and returns the first entry that
/// canonicalizes to a real, executable regular file. Returns `None` if
/// none of the allowlisted locations resolves to a usable binary; the
/// caller, [`trusted_git_binary`], turns that into a typed error rather
/// than ever falling back to a `$PATH`-resolved `"git"`.
fn resolve_trusted_git_binary() -> Option<PathBuf> {
    first_usable_binary_in(&TRUSTED_GIT_LOCATIONS)
}

/// Walks `locations` in order and returns the first entry that
/// canonicalizes to a real, executable regular file — never a directory,
/// and never a location outside the given list. A location that does not
/// exist, does not canonicalize, or canonicalizes to a directory or a
/// non-executable file is skipped (never an error) so the *next*
/// candidate still gets a chance — this is the mechanism
/// [`resolve_trusted_git_binary`] applies to [`TRUSTED_GIT_LOCATIONS`];
/// factored out so it can be exercised directly, with a caller-supplied
/// location list, by this module's own tests.
fn first_usable_binary_in(locations: &[&str]) -> Option<PathBuf> {
    for candidate in locations {
        let Ok(canonical) = std::fs::canonicalize(Path::new(candidate)) else {
            continue;
        };
        let Ok(metadata) = std::fs::metadata(&canonical) else {
            continue;
        };
        let is_executable = metadata.permissions().mode() & 0o111 != 0;
        if metadata.is_file() && is_executable {
            return Some(canonical);
        }
    }
    None
}

/// Returns the trusted, absolute `git` binary path every [`run_git_ok`]
/// invocation spawns instead of the bare name `"git"` (H6 hardening: the
/// PATH-selected arbitrary-execution finding). Resolved via
/// [`resolve_trusted_git_binary`] and memoized in [`TRUSTED_GIT_BINARY`]
/// for the rest of this process's lifetime.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if none of [`TRUSTED_GIT_LOCATIONS`]
/// resolves to a real, executable file — never a silent fall back to a
/// `$PATH`-resolved `"git"`.
fn trusted_git_binary() -> Result<&'static Path, UltramapError> {
    let resolved = TRUSTED_GIT_BINARY.get_or_init(resolve_trusted_git_binary);
    resolved.as_deref().ok_or_else(|| UltramapError::Io {
        path: TRUSTED_GIT_LOCATIONS.join(":"),
        reason: "no git binary found at any trusted, allowlisted location; refusing to fall back to a $PATH-resolved 'git'".to_string(),
    })
}

/// Strips [`GIT_ENV_VARS_TO_STRIP`] and every inherited `GIT_CONFIG*`
/// variable from `cmd`, pins a sanitized `PATH`, and disables any
/// interactive terminal prompt, so a `git` process this module spawns is
/// governed *only* by the explicit `args`/`current_dir` this module gave
/// it — never by whatever the calling process's environment happens to
/// contain (H5c/H6 hardening). Applied to every `git` invocation in this
/// module: production, via [`run_git_ok`], and the test module's own
/// `ScratchRepo::run_git` fixture helper, so a test environment that
/// happens to have one of these set can never make a test pass or fail
/// for the wrong reason either.
///
/// The `GIT_CONFIG*` family (`GIT_CONFIG`, `GIT_CONFIG_PARAMETERS`,
/// `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, and the numbered
/// `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>` set) is
/// unbounded — the numbered keys carry an arbitrary index — so it cannot
/// be enumerated the way [`GIT_ENV_VARS_TO_STRIP`] is; every matching
/// name is stripped from **two** sources instead: the *inherited*
/// environment (`std::env::vars_os`, the realistic threat: an
/// attacker-controlled ambient `GIT_CONFIG_KEY_0`/`VALUE_0` reaching this
/// process) and any `GIT_CONFIG`*-prefixed key already applied directly to
/// `cmd` before this function ran (`cmd.get_envs`), so stripping is
/// correct regardless of which path a given variable arrived by. Three
/// of that family are then re-set explicitly to safe values afterward
/// (`GIT_CONFIG_COUNT=0`/`GIT_CONFIG_GLOBAL=/dev/null`/
/// `GIT_CONFIG_SYSTEM=/dev/null`) as belt-and-braces: even a
/// config-injection name this pass did not anticipate cannot steer an
/// invocation once these three are pinned. `PATH` is pinned to
/// [`SANITIZED_CHILD_PATH`] so a subprocess `git` itself spawns
/// internally also cannot be hijacked from an inherited `$PATH`.
fn harden_git_command(cmd: &mut Command) {
    for var in GIT_ENV_VARS_TO_STRIP {
        cmd.env_remove(var);
    }
    // Trace sinks can create/append arbitrary files and may block forever
    // when pointed at a FIFO. Remove the open-ended GIT_TRACE* family from
    // both the inherited process environment and keys already applied to
    // this Command; enumerating only today's known suffixes would be an
    // incomplete deny-list.
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|s| s.starts_with("GIT_TRACE")) {
            cmd.env_remove(name);
        }
    }
    let already_applied_git_trace_keys: Vec<OsString> = cmd
        .get_envs()
        .filter(|(key, _)| key.to_str().is_some_and(|s| s.starts_with("GIT_TRACE")))
        .map(|(key, _)| key.to_os_string())
        .collect();
    for key in already_applied_git_trace_keys {
        cmd.env_remove(key);
    }
    // The GIT_CONFIG* prefix sweep covers two distinct sources, since a
    // future call site could conceivably do either: (1) the *inherited*
    // environment (`std::env::vars_os`, the realistic threat — an
    // attacker-controlled ambient `GIT_CONFIG_KEY_0`/`VALUE_0` reaching
    // this process), and (2) any GIT_CONFIG*-prefixed key already applied
    // directly to `cmd` before this function ran (`cmd.get_envs`) — so
    // stripping is correct regardless of which path a given variable
    // arrived by, not merely the one this hardening pass' own tests
    // happen to exercise.
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|s| s.starts_with("GIT_CONFIG")) {
            cmd.env_remove(name);
        }
    }
    let already_applied_git_config_keys: Vec<OsString> =
        cmd.get_envs().filter(|(key, _)| key.to_str().is_some_and(|s| s.starts_with("GIT_CONFIG"))).map(|(key, _)| key.to_os_string()).collect();
    for key in already_applied_git_config_keys {
        cmd.env_remove(key);
    }
    cmd.env("GIT_CONFIG_COUNT", "0");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd.env("PATH", SANITIZED_CHILD_PATH);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
}

/// The outcome of [`read_bounded_pipe`]: the bytes actually captured
/// (never more than the requested `limit`), and whether the underlying
/// reader had more data beyond that limit still unread (or a read error
/// occurred before that could be determined).
struct BoundedRead {
    /// The captured bytes. Always empty when `truncated` is `true` — a
    /// truncated read never hands back a partial (and therefore
    /// misleading) buffer.
    bytes: Vec<u8>,
    /// `true` iff the reader had more data beyond `limit`, or a read
    /// error occurred mid-stream. `bytes` must never be treated as the
    /// complete output when this is `true`.
    truncated: bool,
}

/// Reads `pipe` up to `limit` bytes, mirroring
/// [`crate::fdio::read_file_no_follow`]'s peek-one-byte-past-the-limit
/// idiom: requesting `limit + 1` bytes via [`std::io::Read::take`] and
/// checking whether that many were actually returned distinguishes "the
/// reader closed at exactly `limit` bytes" from "there was more data this
/// function deliberately stopped short of accumulating".
///
/// Never blocks past `limit` bytes: [`std::io::Take`] reports its own EOF
/// once its internal budget is exhausted, without another call into the
/// underlying reader — so this function cannot hang waiting for a child
/// process that still has more to write once the budget is spent. It
/// simply stops, leaving [`run_git_ok`] to decide whether the child needs
/// to be killed before it is safe to `wait()` on it (H5c hardening: this
/// is what keeps a bounded read from reintroducing the classic
/// read-then-wait pipe deadlock).
#[cfg(test)]
fn read_bounded_pipe<R: Read>(pipe: &mut R, limit: u64) -> BoundedRead {
    let mut buf = Vec::new();
    let peek_limit = limit.saturating_add(1);
    if pipe.take(peek_limit).read_to_end(&mut buf).is_err() {
        return BoundedRead { bytes: Vec::new(), truncated: true };
    }
    let read_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read_len > limit {
        BoundedRead { bytes: Vec::new(), truncated: true }
    } else {
        BoundedRead { bytes: buf, truncated: false }
    }
}

/// Drains a child pipe concurrently while retaining at most `limit` bytes.
/// The shared overflow flag is raised immediately on limit breach/read error,
/// allowing the parent to kill a child before another pipe can deadlock.
fn drain_child_pipe_bounded<R: Read>(pipe: &mut R, limit: u64, overflow: &AtomicBool) -> BoundedRead {
    let mut captured = Vec::new();
    let mut retained_len = 0_u64;
    let mut truncated = false;
    let mut chunk = [0_u8; 8192];
    loop {
        let count = match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => count,
            Err(_) => {
                truncated = true;
                overflow.store(true, Ordering::Release);
                break;
            }
        };
        if truncated {
            continue;
        }
        let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
        let next_len = retained_len.saturating_add(count_u64);
        if next_len > limit {
            captured.clear();
            truncated = true;
            overflow.store(true, Ordering::Release);
            continue;
        }
        captured.extend_from_slice(&chunk[..count]);
        retained_len = next_len;
    }
    BoundedRead {
        bytes: if truncated { Vec::new() } else { captured },
        truncated,
    }
}

/// Command-line `-c <key>=<value>` overrides [`hardened_git_args`]
/// prepends, unconditionally, before the subcommand on **every** git
/// invocation [`run_git_ok`] makes (H7 hardening: the CRITICAL "the
/// audited repository's own config can execute arbitrary code" finding —
/// see this module's own top-level doc comment). `-c` is git's *highest*-
/// precedence config source: it overrides a repository's own
/// `.git/config`, any user/global config, and system config alike, so a
/// value listed here is guaranteed to win regardless of what a hostile
/// audited repository's on-disk config claims. [`harden_git_command`]
/// (H5c/H6) already hardened the *environment* a `git` child inherits;
/// this constant is the analogous hardening for *config the repository
/// being audited carries itself*, which environment-stripping does
/// nothing about.
///
/// Every entry below is neutralized to a value that either disables the
/// feature outright or points it at a location/program that cannot carry
/// attacker-supplied behavior (`/dev/null`, the standard `false`/`cat`
/// executables) — never merely omitted, since omission would still let a
/// hostile `.git/config` supply its own value for a key this list does
/// not mention.
///
/// - `core.fsmonitor=` — disables the filesystem-monitor hook, an
///   arbitrary command git executes to answer "which paths changed" on
///   any operation that refreshes the index against the working tree.
///   **The exact vector the cross-family review demonstrated live**
///   against this module's own `diff_name_status(from, None)` — the
///   working-tree-diff form `resolve.rs` calls in production (confirmed,
///   while building this fix, to be the *only* one of this module's four
///   subcommands that ever consults this key at all: `rev-parse`,
///   `ls-tree`, and `cat-file` never refresh the index against the
///   working tree, so none of them ever invokes it, with or without this
///   override).
/// - `core.hooksPath=/dev/null` — points the hooks directory at a location
///   that can never contain an executable file, so even a hook name this
///   pass did not anticipate cannot resolve to a real script. No mutating
///   subcommand is ever run here, so no standard hook is expected to fire
///   regardless; this closes the surface unconditionally rather than
///   relying on that expectation holding forever.
/// - `core.pager=cat` — belt-and-braces alongside the unconditional
///   `--no-pager` global flag [`hardened_git_args`] also always prepends:
///   a command-line flag already beats config outright, but pinning the
///   config value too means a future call site that forgets `--no-pager`
///   is still safe.
/// - `core.editor=false` — the editor invoked for interactive/edit-driven
///   subcommands (commit message editing, `rebase -i`, ...). None of this
///   module's four subcommands ever invokes one; `false` is a real,
///   harmless standard executable (exits non-zero, does nothing) chosen
///   over an empty value some git versions may reject for this key.
/// - `core.sshCommand=false` — the command used for the `ssh://` transport
///   helper. Irrelevant to every local-repository read this module
///   performs, neutralized the same way for the same reason a future call
///   site might extend this module to a remote operation.
/// - `core.askPass=` — disables the program git would otherwise invoke to
///   prompt for a credential.
/// - `diff.external=` — belt-and-braces alongside the unconditional
///   `--no-ext-diff` flag [`build_diff_args`] already always passes.
/// - `core.attributesFile=/dev/null` — points git's *global* attributes
///   file at a location with no content, so a global `filter=`/`diff=`
///   attribute assignment cannot apply. **Documented residual**: this does
///   *not* neutralize a hostile repository's own worktree `.gitattributes`
///   (read regardless of `core.attributesFile`, which governs only the
///   global, not the repo-local, attributes file) declaring a
///   `filter=<driver>` alongside a matching `filter.<driver>.clean`/
///   `.smudge` command in that same repository's `.git/config` — the
///   driver name is caller-chosen, so no fixed `-c` key neutralizes every
///   possible name in one override. `--no-ext-diff`/`--no-textconv` close
///   the diff-*rendering*-driver vectors completely (both are
///   unconditional command-line flags); the content clean/smudge filter
///   surface is a narrower, known residual of running `git diff` against a
///   hostile repository's working tree at all, documented honestly here
///   rather than papered over.
/// - `protocol.ext.allow=never` — categorically forbids the `ext::`
///   transport helper (which runs an arbitrary shell command embedded in a
///   remote URL). This module never passes a remote URL to any of its four
///   subcommands, but neutralizing it costs nothing.
/// - `uploadpack.packObjectsHook=` — a server-side (`upload-pack`) hook;
///   irrelevant to every subcommand this module runs, neutralized anyway.
/// - `credential.helper=` — disables any configured credential helper
///   program. Irrelevant to every subcommand this module runs (none
///   authenticates to a remote), neutralized anyway.
///
/// `alias.*` is deliberately not on this list — see this module's
/// top-level doc comment and the
/// `a_repo_local_alias_matching_a_builtin_subcommand_name_is_never_
/// honored_over_the_real_builtin` test for why a repo-local alias
/// entry matching one of this module's four built-in subcommand names is
/// never consulted in the first place.
const GIT_CONFIG_SECURITY_OVERRIDES: [&str; 11] = [
    "core.fsmonitor=",
    "core.hooksPath=/dev/null",
    "core.pager=cat",
    "core.editor=false",
    "core.sshCommand=false",
    "core.askPass=",
    "diff.external=",
    "core.attributesFile=/dev/null",
    "protocol.ext.allow=never",
    "uploadpack.packObjectsHook=",
    "credential.helper=",
];

/// Prepends the unconditional `--no-pager` global flag and
/// [`GIT_CONFIG_SECURITY_OVERRIDES`] (as repeated `-c key=value` pairs) to
/// `args`, producing the exact argument list [`run_git_ok`] passes to the
/// resolved, trusted `git` binary (H7 hardening). Global options like
/// `-c`/`--no-pager` must precede the subcommand name on git's own command
/// line to take effect at all — a `-c` placed *after* the subcommand would
/// be parsed as a positional argument to that subcommand instead, doing
/// nothing (or breaking it) rather than silently failing to protect
/// anything — so centralizing the prepend here, in the one function
/// [`run_git_ok`] already funnels every invocation through, is what makes
/// "a call site forgot the override" structurally impossible rather than
/// merely unlikely.
#[must_use]
fn hardened_git_args<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut full: Vec<&str> = Vec::with_capacity(args.len() + GIT_CONFIG_SECURITY_OVERRIDES.len() * 2 + 1);
    full.push("--no-pager");
    for override_kv in &GIT_CONFIG_SECURITY_OVERRIDES {
        full.push("-c");
        full.push(override_kv);
    }
    full.extend_from_slice(args);
    full
}

/// Runs `git` with `args` in `cwd`, returning stdout on a zero exit and an
/// [`UltramapError::Git`] (captioned `op`) otherwise. One of exactly TWO
/// functions in this crate that spawn a `git` process (the other is
/// [`CatFileBatch::spawn`], which applies the identical trusted-binary/
/// hardened-args/hardened-environment discipline to the one long-lived
/// `cat-file --batch` child [`RepoAt::first_worktree_divergence_from_head`]
/// feeds in lockstep) — every call site passes read-only plumbing
/// arguments (`rev-parse` / `diff --no-ext-diff --no-textconv
/// --name-status`), never a mutating subcommand.
///
/// The `git` binary itself is resolved once via [`trusted_git_binary`]
/// (H6 hardening) and invoked by its trusted, absolute path — never the
/// bare name `"git"`, and never via the inherited `$PATH`. Every argument
/// list is additionally run through [`hardened_git_args`] (H7 hardening)
/// before being passed to the child, so `args` never reaches git without
/// [`GIT_CONFIG_SECURITY_OVERRIDES`] and `--no-pager` ahead of it —
/// neutralizing the audited repository's own `.git/config` for the
/// exec-capable keys that constant enumerates, on every invocation, with
/// no call site able to opt out or forget.
///
/// `max_stdout_bytes` bounds how much of the child's stdout this function
/// will ever accumulate in memory (H5c hardening); exceeding it is a
/// typed [`UltramapError::Git`], never a silently truncated buffer. Both
/// stdout and stderr are drained concurrently on separate threads — never
/// one after the other — and the child is killed *before* [`Child::wait`]
/// is ever called whenever either pipe was truncated: reading one pipe
/// while `wait()`ing (rather than draining) the other is the classic pipe
/// deadlock (a child blocked writing to a full OS pipe buffer, with no
/// reader left to unblock it), and this ordering is what closes it by
/// construction.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if no trusted `git` binary can be
/// resolved (see [`trusted_git_binary`]) or the process could not be
/// spawned/waited on, and [`UltramapError::Git`] if the process exits
/// non-zero or either output-size ceiling is exceeded.
///
/// [`Child::wait`]: std::process::Child::wait
fn run_git_ok(cwd: &Path, op: &str, args: &[&str], max_stdout_bytes: u64) -> Result<Vec<u8>, UltramapError> {
    run_git_ok_with_timeout(cwd, op, args, max_stdout_bytes, GIT_CHILD_TIMEOUT)
}

fn run_git_ok_with_timeout(
    cwd: &Path,
    op: &str,
    args: &[&str],
    max_stdout_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>, UltramapError> {
    let git_binary = trusted_git_binary()?;
    let full_args = hardened_git_args(args);
    let mut command = Command::new(git_binary);
    command.args(&full_args).current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    harden_git_command(&mut command);
    let mut child = command.spawn().map_err(|err| UltramapError::Io {
        path: cwd.display().to_string(),
        reason: format!("failed to spawn git {op}: {err}"),
    })?;

    let mut stdout_pipe = child.stdout.take().ok_or_else(|| UltramapError::Io {
        path: cwd.display().to_string(),
        reason: format!("git {op}: spawned child produced no stdout pipe"),
    })?;
    let mut stderr_pipe = child.stderr.take().ok_or_else(|| UltramapError::Io {
        path: cwd.display().to_string(),
        reason: format!("git {op}: spawned child produced no stderr pipe"),
    })?;

    // Both pipes drain concurrently. Either reader raises `overflow` as
    // soon as its cap is crossed while continuing to drain until the parent
    // kills the child; this prevents a full opposite pipe from deadlocking
    // the child before the parent can observe the refusal.
    let overflow = Arc::new(AtomicBool::new(false));
    let stdout_overflow = Arc::clone(&overflow);
    let stderr_overflow = Arc::clone(&overflow);
    let stdout_thread =
        thread::spawn(move || drain_child_pipe_bounded(&mut stdout_pipe, max_stdout_bytes, &stdout_overflow));
    let stderr_thread = thread::spawn(move || {
        drain_child_pipe_bounded(&mut stderr_pipe, MAX_STDERR_DISPLAY_BYTES, &stderr_overflow)
    });

    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            break child.wait().map_err(|err| UltramapError::Io {
                path: cwd.display().to_string(),
                reason: format!("failed to wait for timed-out git {op} to exit: {err}"),
            })?;
        }
        if overflow.load(Ordering::Acquire) {
            let _ = child.kill();
            break child.wait().map_err(|err| UltramapError::Io {
                path: cwd.display().to_string(),
                reason: format!("failed to wait for over-limit git {op} to exit: {err}"),
            })?;
        }
        if let Some(status) = child.try_wait().map_err(|err| UltramapError::Io {
            path: cwd.display().to_string(),
            reason: format!("failed to poll git {op}: {err}"),
        })? {
            break status;
        }
        thread::sleep(Duration::from_millis(1));
    };

    let stdout_read = stdout_thread.join().unwrap_or(BoundedRead {
        bytes: Vec::new(),
        truncated: true,
    });
    let stderr_read = stderr_thread.join().unwrap_or(BoundedRead {
        bytes: Vec::new(),
        truncated: true,
    });

    if timed_out {
        return Err(UltramapError::Git {
            op: op.to_string(),
            reason: format!("git {op} exceeded the {}-second wall-clock deadline", timeout.as_secs_f64()),
        });
    }
    if stdout_read.truncated {
        return Err(UltramapError::Git {
            op: op.to_string(),
            reason: format!(
                "git {op} exceeded the {max_stdout_bytes}-byte stdout ceiling; refusing to return a truncated result"
            ),
        });
    }
    if stderr_read.truncated {
        return Err(UltramapError::Git {
            op: op.to_string(),
            reason: format!(
                "git {op} exceeded the {MAX_STDERR_DISPLAY_BYTES}-byte stderr ceiling; refusing incomplete diagnostics"
            ),
        });
    }

    if !status.success() {
        let mut stderr_text = String::from_utf8_lossy(&stderr_read.bytes).trim().to_string();
        if stderr_read.truncated {
            stderr_text.push_str(" ...[stderr truncated]");
        }
        let reason = if stderr_text.is_empty() { format!("git exited with {}", exit_status_display(status)) } else { stderr_text };
        return Err(UltramapError::Git { op: op.to_string(), reason });
    }

    Ok(stdout_read.bytes)
}

/// Ceiling on one `git cat-file --batch` response HEADER line
/// (`<oid> <type> <size>\n`) — real headers are well under 100 bytes; a
/// longer one is protocol corruption, refused rather than accumulated.
const MAX_CAT_FILE_HEADER_BYTES: u64 = 256;

/// One long-lived, lockstep-driven `git cat-file --batch` child: blob ids
/// are written to its stdin one request at a time and each response is
/// fully consumed before the next request is written, so neither side can
/// ever block on a full pipe (the request/response alternation is what
/// makes a single un-threaded reader deadlock-free by construction).
/// Spawned with the exact same H6/H7/H5c discipline as [`run_git_ok`]:
/// the [`trusted_git_binary`] absolute path, [`hardened_git_args`]'s
/// config overrides, and [`harden_git_command`]'s environment strip.
/// `cat-file --batch` reads the OBJECT STORE only — it never consults the
/// working tree, attributes, clean filters, or filesystem monitor, the
/// same safety argument [`RepoAt::read_blob_at_head`] already relies on.
/// The child is killed and reaped on drop, so an early return (first
/// divergence found, or any error) never leaks a zombie process.
struct CatFileRequest {
    object_id: String,
    op_path: String,
    max_bytes: u64,
    response: mpsc::SyncSender<Result<Vec<u8>, UltramapError>>,
}

struct CatFileBatch {
    child: std::process::Child,
    requests: Option<mpsc::Sender<CatFileRequest>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl CatFileBatch {
    /// Spawns the hardened `git cat-file --batch` child in `cwd`.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if no trusted `git` binary can be
    /// resolved or the process cannot be spawned / its pipes obtained.
    fn spawn(cwd: &Path) -> Result<CatFileBatch, UltramapError> {
        let git_binary = trusted_git_binary()?;
        let full_args = hardened_git_args(&["cat-file", "--batch"]);
        let mut command = Command::new(git_binary);
        command.args(&full_args).current_dir(cwd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        harden_git_command(&mut command);
        let mut child = command.spawn().map_err(|err| UltramapError::Io {
            path: cwd.display().to_string(),
            reason: format!("failed to spawn git cat-file --batch: {err}"),
        })?;
        let stdin = child.stdin.take().ok_or_else(|| UltramapError::Io {
            path: cwd.display().to_string(),
            reason: "git cat-file --batch: spawned child produced no stdin pipe".to_string(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| UltramapError::Io {
            path: cwd.display().to_string(),
            reason: "git cat-file --batch: spawned child produced no stdout pipe".to_string(),
        })?;
        let (requests, request_rx) = mpsc::channel::<CatFileRequest>();
        let worker = thread::spawn(move || {
            use std::io::Write as _;

            let mut stdin = stdin;
            let mut stdout = std::io::BufReader::new(stdout);
            while let Ok(request) = request_rx.recv() {
                let pipe_err = |stage: &str, err: std::io::Error| UltramapError::Git {
                    op: "cat-file --batch".to_string(),
                    reason: format!("{stage} for '{}': {err}", request.op_path),
                };
                let result = (|| {
                    stdin
                        .write_all(request.object_id.as_bytes())
                        .map_err(|err| pipe_err("failed to write the blob request", err))?;
                    stdin
                        .write_all(b"\n")
                        .map_err(|err| pipe_err("failed to write the blob request", err))?;
                    stdin
                        .flush()
                        .map_err(|err| pipe_err("failed to flush the blob request", err))?;
                    read_cat_file_response(
                        &mut stdout,
                        &request.object_id,
                        &request.op_path,
                        request.max_bytes,
                    )
                })();
                let failed = result.is_err();
                let _ = request.response.send(result);
                if failed {
                    break;
                }
            }
        });
        Ok(CatFileBatch {
            child,
            requests: Some(requests),
            worker: Some(worker),
        })
    }

    /// Requests `object_id`'s bytes and reads the full response before
    /// returning (lockstep — see the type's own doc). `op_path` names the
    /// repo-relative path the id was resolved from, for error captions
    /// only; the request itself is always the hex id, never a path.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] for a missing/non-blob object, a
    /// malformed response header, a blob over [`MAX_BLOB_STDOUT_BYTES`]
    /// (refused, never truncated), or any pipe I/O failure.
    fn read_blob(&mut self, object_id: &str, op_path: &str) -> Result<Vec<u8>, UltramapError> {
        self.read_blob_bounded(object_id, op_path, MAX_BLOB_STDOUT_BYTES)
    }

    /// Bounded form used by aggregate extractors whose own per-file limit is
    /// tighter than the crate-wide blob ceiling. One long-lived worker owns
    /// the request/response pipes; the caller retains the child handle, waits
    /// with a deadline, and kills the child before the worker is joined.
    fn read_blob_bounded(
        &mut self,
        object_id: &str,
        op_path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, UltramapError> {
        let (response_tx, response_rx) = mpsc::sync_channel(1);
        let request = CatFileRequest {
            object_id: object_id.to_string(),
            op_path: op_path.to_string(),
            max_bytes: max_bytes.min(MAX_BLOB_STDOUT_BYTES),
            response: response_tx,
        };
        self.requests
            .as_ref()
            .ok_or_else(|| UltramapError::Git {
                op: "cat-file --batch".to_string(),
                reason: "batch worker is already closed".to_string(),
            })?
            .send(request)
            .map_err(|_| UltramapError::Git {
                op: "cat-file --batch".to_string(),
                reason: "batch worker terminated before accepting the blob request".to_string(),
            })?;
        match response_rx.recv_timeout(GIT_CHILD_TIMEOUT) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = self.child.kill();
                Err(UltramapError::Git {
                    op: "cat-file --batch".to_string(),
                    reason: format!(
                        "git cat-file --batch exceeded the {}-second deadline while reading '{op_path}'",
                        GIT_CHILD_TIMEOUT.as_secs()
                    ),
                })
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(UltramapError::Git {
                op: "cat-file --batch".to_string(),
                reason: format!("batch worker terminated while reading '{op_path}'"),
            }),
        }
    }
}

fn read_cat_file_response(
    stdout: &mut std::io::BufReader<std::process::ChildStdout>,
    object_id: &str,
    op_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, UltramapError> {
    use std::io::{BufRead, Read as _};

    let pipe_err = |stage: &str, err: std::io::Error| UltramapError::Git {
        op: "cat-file --batch".to_string(),
        reason: format!("{stage} for '{op_path}': {err}"),
    };
    let mut header = String::new();
    {
        let mut limited = (&mut *stdout).take(MAX_CAT_FILE_HEADER_BYTES);
        limited.read_line(&mut header).map_err(|e| pipe_err("failed to read the response header", e))?;
    }
    if !header.ends_with('\n') {
        return Err(UltramapError::Git {
            op: "cat-file --batch".to_string(),
            reason: format!("unterminated response header for '{op_path}'"),
        });
    }
    let header = header.trim_end_matches('\n');
    let mut fields = header.split(' ');
    let (oid, object_type, size, extra) = (fields.next(), fields.next(), fields.next(), fields.next());
    if object_type == Some("missing") || oid != Some(object_id) {
        return Err(UltramapError::Git {
            op: "cat-file --batch".to_string(),
            reason: format!("object for '{op_path}' resolved to an unexpected response header '{header}'"),
        });
    }
    if object_type != Some("blob") || extra.is_some() {
        return Err(UltramapError::Git {
            op: "cat-file --batch".to_string(),
            reason: format!("object for '{op_path}' has malformed or non-blob response header '{header}'"),
        });
    }
    let size: u64 = size.and_then(|s| s.parse().ok()).ok_or_else(|| UltramapError::Git {
        op: "cat-file --batch".to_string(),
        reason: format!("malformed response header '{header}' for '{op_path}'"),
    })?;
    if size > max_bytes {
        return Err(UltramapError::Git {
            op: "cat-file --batch".to_string(),
            reason: format!(
                "blob for '{op_path}' is {size} bytes, exceeding the {max_bytes}-byte ceiling; refusing to return a truncated result"
            ),
        });
    }
    let size = usize::try_from(size).map_err(|_| UltramapError::Git {
        op: "cat-file --batch".to_string(),
        reason: format!("blob size {size} for '{op_path}' does not fit this platform's usize"),
    })?;
    let mut bytes = vec![0_u8; size];
    stdout.read_exact(&mut bytes).map_err(|e| pipe_err("failed to read the blob body", e))?;
    let mut trailer = [0_u8; 1];
    stdout.read_exact(&mut trailer).map_err(|e| pipe_err("failed to read the response trailer", e))?;
    if trailer != [b'\n'] {
        return Err(UltramapError::Git {
            op: "cat-file --batch".to_string(),
            reason: format!("invalid response trailer for '{op_path}'"),
        });
    }
    Ok(bytes)
}

impl Drop for CatFileBatch {
    fn drop(&mut self) {
        self.requests.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Renders a failed `git` process's exit status for an error message when
/// stderr itself was empty (an unusual but possible outcome, e.g. a
/// process killed by a signal before it could write anything, or a
/// process this module itself killed after a truncated stderr read).
fn exit_status_display(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("status {code}"),
        None => "no exit code (terminated by signal)".to_string(),
    }
}

/// Builds the exact argument list [`RepoAt::diff_name_status`] passes to
/// `git diff`: `--no-ext-diff` (external diff drivers always explicitly
/// disabled — H5c hardening, never left to the invoking environment's
/// `diff.external` config or a `GIT_EXTERNAL_DIFF` variable), `--no-textconv`
/// (content-conversion drivers always explicitly disabled — H7 hardening,
/// never left to `diff.<driver>.textconv` config), `-M` (rename detection
/// always explicitly requested, never left to `diff.renames` config), and
/// `--name-status` (the typed status/path output this module parses). Both
/// `--no-ext-diff` and `--no-textconv` are command-line flags, which beat
/// git config outright regardless of source (environment, repo-local,
/// global, or the [`GIT_CONFIG_SECURITY_OVERRIDES`] `-c` overrides
/// [`run_git_ok`] also applies) — belt-and-braces alongside that override
/// list, not a substitute for it.
fn build_diff_args<'a>(from: &'a CommitId, to: Option<&'a CommitId>) -> Vec<&'a str> {
    // `-z` is load-bearing LangSec: filenames are arbitrary byte strings and
    // may contain tabs/newlines. NUL-delimited fields avoid interpreting path
    // bytes as line grammar or relying on core.quotePath.
    let mut args: Vec<&str> = vec!["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-z", "-M", from.as_str()];
    if let Some(to_id) = to {
        args.push(to_id.as_str());
    }
    args
}

/// Refuses (rather than silently truncating) a parsed diff whose entry
/// count exceeds `limit` (H5c hardening). Applied after
/// [`parse_name_status`] so the byte-level [`MAX_DIFF_STDOUT_BYTES`]
/// ceiling and this entry-count ceiling are independent, complementary
/// bounds — see [`MAX_DIFF_ENTRIES`]'s own doc comment for why neither
/// alone suffices.
///
/// # Errors
///
/// Returns [`UltramapError::Git`] (captioned `op`) if `entries.len() >
/// limit`.
fn enforce_diff_entry_limit(entries: Vec<DiffEntry>, op: &str, limit: usize) -> Result<Vec<DiffEntry>, UltramapError> {
    if entries.len() > limit {
        return Err(UltramapError::Git {
            op: op.to_string(),
            reason: format!(
                "git {op} produced {} diff entries, exceeding the {limit}-entry ceiling; refusing to return a truncated result",
                entries.len()
            ),
        });
    }
    Ok(entries)
}

/// Parses production `git diff --name-status -z -M` stdout into typed
/// [`DiffEntry`] values. Empty output is the only valid stream without a
/// NUL. Every non-empty stream must be terminally NUL-framed; line-delimited
/// or truncated output is refused rather than interpreted through a second
/// grammar.
fn parse_name_status(bytes: &[u8]) -> Result<Vec<DiffEntry>, UltramapError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.ends_with(&[0]) {
        return Err(UltramapError::Git {
            op: "diff --name-status".to_string(),
            reason: "non-empty -z output is not terminated by NUL; refusing malformed or truncated framing".to_string(),
        });
    }
    parse_name_status_nul(bytes)
}

/// Parses the production `git diff --name-status -z` grammar. Status and
/// path fields are separate NUL-delimited records; rename entries consume
/// two path records. Invalid UTF-8 is refused rather than lossily rewritten,
/// since a lossy path could compare equal to the wrong anchor coordinate.
fn parse_name_status_nul(bytes: &[u8]) -> Result<Vec<DiffEntry>, UltramapError> {
    let mut fields = bytes.split(|byte| *byte == 0).peekable();
    let mut entries = Vec::new();
    while let Some(code_bytes) = fields.next() {
        if code_bytes.is_empty() {
            if fields.peek().is_none() {
                break;
            }
            return Err(malformed_line("<empty NUL-delimited status>"));
        }
        if entries.len() >= MAX_DIFF_ENTRIES {
            return Err(UltramapError::Git {
                op: "diff --name-status".to_string(),
                reason: format!("diff entry count exceeds the {MAX_DIFF_ENTRIES}-entry ceiling"),
            });
        }
        let code = std::str::from_utf8(code_bytes).map_err(|err| UltramapError::Git {
            op: "diff --name-status".to_string(),
            reason: format!("status field is not valid UTF-8: {err}"),
        })?;
        let status = parse_name_status_code(code)?;
        let mut next_path = || -> Result<String, UltramapError> {
            let raw = fields.next().ok_or_else(|| malformed_line(code))?;
            if raw.is_empty() {
                return Err(malformed_line(code));
            }
            std::str::from_utf8(raw)
                .map(str::to_string)
                .map_err(|err| UltramapError::Git {
                    op: "diff --name-status".to_string(),
                    reason: format!("path field for status '{code}' is not valid UTF-8: {err}"),
                })
        };
        let entry = match status {
            ParsedNameStatus::Added => DiffEntry { status: DiffStatus::Added, path: next_path()? },
            ParsedNameStatus::Modified => DiffEntry { status: DiffStatus::Modified, path: next_path()? },
            ParsedNameStatus::TypeChanged => DiffEntry { status: DiffStatus::TypeChanged, path: next_path()? },
            ParsedNameStatus::Deleted => DiffEntry { status: DiffStatus::Deleted, path: next_path()? },
            ParsedNameStatus::Renamed => {
                let old_path = next_path()?;
                let new_path = next_path()?;
                DiffEntry { status: DiffStatus::Renamed { from: old_path }, path: new_path }
            }
        };
        entries.push(entry);
    }
    Ok(entries)
}

/// Valid status shapes emitted by `git diff --name-status -z -M` that P0
/// understands. Copy and other status classes are intentionally refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedNameStatus {
    Added,
    Modified,
    TypeChanged,
    Deleted,
    Renamed,
}

/// Parses one complete status field. Non-rename statuses must be exactly one
/// byte; rename status must carry a decimal similarity score in `0..=100`.
fn parse_name_status_code(code: &str) -> Result<ParsedNameStatus, UltramapError> {
    match code {
        "A" => Ok(ParsedNameStatus::Added),
        "M" => Ok(ParsedNameStatus::Modified),
        "T" => Ok(ParsedNameStatus::TypeChanged),
        "D" => Ok(ParsedNameStatus::Deleted),
        _ => {
            let Some(score) = code.strip_prefix('R') else {
                return Err(UltramapError::Git {
                    op: "diff --name-status".to_string(),
                    reason: format!("unrecognized diff status field '{code}'"),
                });
            };
            if score.len() != 3 || !score.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(malformed_line(code));
            }
            let score_value = score.parse::<u16>().map_err(|_| malformed_line(code))?;
            if score_value > 100 {
                return Err(malformed_line(code));
            }
            Ok(ParsedNameStatus::Renamed)
        }
    }
}

/// Builds the [`UltramapError::Git`] a malformed `--name-status` line
/// (a status code with no path field(s) following it) raises.
fn malformed_line(line: &str) -> UltramapError {
    UltramapError::Git {
        op: "diff --name-status".to_string(),
        reason: format!("malformed diff --name-status line: {line}"),
    }
}

/// Parses strict `git ls-tree -z` records (`mode type object<TAB>path<NUL>`)
/// with terminal framing and an incremental entry ceiling.
fn parse_ls_tree_entries(bytes: &[u8], op: &str, max_entries: usize) -> Result<Vec<TreeEntry>, UltramapError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.ends_with(&[0]) {
        return Err(UltramapError::Git {
            op: op.to_string(),
            reason: "non-empty ls-tree output is not terminated by NUL".to_string(),
        });
    }
    let mut entries = Vec::new();
    for raw_record in bytes[..bytes.len() - 1].split(|byte| *byte == 0) {
        if raw_record.is_empty() {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: "empty interior ls-tree record".to_string(),
            });
        }
        if entries.len() >= max_entries {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: format!("git {op} exceeded the {max_entries}-entry ceiling"),
            });
        }
        let Some(tab) = raw_record.iter().position(|byte| *byte == b'\t') else {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: "ls-tree record has no metadata/path separator".to_string(),
            });
        };
        let metadata = std::str::from_utf8(&raw_record[..tab]).map_err(|err| UltramapError::Git {
            op: op.to_string(),
            reason: format!("ls-tree metadata is not valid UTF-8: {err}"),
        })?;
        let path = std::str::from_utf8(&raw_record[tab + 1..]).map_err(|err| UltramapError::Git {
            op: op.to_string(),
            reason: format!("ls-tree path is not valid UTF-8: {err}"),
        })?;
        if path.is_empty() {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: "ls-tree record has an empty path".to_string(),
            });
        }
        let mut fields = metadata.split(' ');
        let (Some(mode), Some(object_type), Some(object_id), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: format!("malformed ls-tree metadata '{metadata}'"),
            });
        };
        if mode.len() != 6 || !mode.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: format!("invalid ls-tree mode '{mode}'"),
            });
        }
        entries.push(TreeEntry {
            mode: mode.to_string(),
            object_type: object_type.to_string(),
            object_id: CommitId::parse(object_id)?,
            path: path.to_string(),
        });
    }
    Ok(entries)
}

/// Parses a NUL-delimited path inventory and enforces an independent entry
/// ceiling. Empty trailing fields are ignored; an empty interior field,
/// invalid UTF-8, or over-ceiling inventory is refused, never truncated.
/// Shared by production [`RepoAt::list_tree_at_head`] (RULING R-P0-2,
/// r9/r10) and this module's own unit tests exercising the parser
/// directly. Genuinely empty input (`b""`, the shape `git ls-tree`'s
/// stdout takes for a missing or empty-at-this-commit directory) parses to
/// `Ok(Vec::new())`, never an error.
fn parse_nul_paths(bytes: &[u8], op: &str, max_entries: usize) -> Result<Vec<String>, UltramapError> {
    if !bytes.is_empty() && !bytes.ends_with(&[0]) {
        return Err(UltramapError::Git {
            op: op.to_string(),
            reason: "non-empty path inventory is not terminated by NUL; refusing malformed or truncated framing".to_string(),
        });
    }
    let mut paths = Vec::new();
    let mut fields = bytes.split(|byte| *byte == 0).peekable();
    while let Some(raw) = fields.next() {
        if raw.is_empty() {
            if fields.peek().is_none() {
                break;
            }
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: "empty interior path in NUL-delimited output".to_string(),
            });
        }
        if paths.len() >= max_entries {
            return Err(UltramapError::Git {
                op: op.to_string(),
                reason: format!("path inventory exceeds the {max_entries}-entry ceiling; refusing a truncated snapshot"),
            });
        }
        let path = std::str::from_utf8(raw).map_err(|err| UltramapError::Git {
            op: op.to_string(),
            reason: format!("tracked path is not valid UTF-8: {err}"),
        })?;
        paths.push(path.to_string());
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::ffi::{OsStr, OsString};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{mpsc, Mutex, MutexGuard, PoisonError};
    use std::thread;
    use std::time::Duration;

    use super::{
        build_diff_args, drain_child_pipe_bounded, enforce_diff_entry_limit, first_usable_binary_in,
        harden_git_command, hardened_git_args, parse_name_status, parse_nul_paths, read_bounded_pipe,
        resolve_trusted_git_binary, run_git_ok, run_git_ok_with_timeout, trusted_git_binary, CommitId,
        DerivationToken, DiffEntry, DiffStatus, RepoAt,
        GIT_CONFIG_SECURITY_OVERRIDES,
        MAX_DIFF_ENTRIES, MAX_DIFF_STDOUT_BYTES, MAX_REV_PARSE_STDOUT_BYTES, SANITIZED_CHILD_PATH, TRUSTED_GIT_LOCATIONS,
    };
    use crate::error::UltramapError;

    // ------------------------------------------------------------------
    // Ambient-environment mutation lock (H6 hardening tests): every test
    // that mutates the REAL process `PATH`/`GIT_CONFIG_*` environment
    // (rather than injecting via `Command::env`, which only affects that
    // one `Command` value and is inherently thread-safe) takes this lock
    // for its whole poisoned-environment window, and restores the
    // environment before releasing it. This crate's own convention
    // elsewhere (`ll-cli`'s `client.rs`/`cmd/skill.rs` tests) accepts the
    // "rare, harness-level" risk of an unguarded env mutation for a
    // variable no other test reads; `PATH` is different here because this
    // very file also has an intentionally-unhardened characterization
    // test (`without_hardening_an_injected_git_dir_does_redirect_the_
    // repository_demonstrating_the_bug_this_closes`) that reads ambient
    // `PATH` via a bare `Command::new("git")` — so that test also takes
    // this lock, purely to serialize with these, never changing its own
    // logic or assertions.
    static ENV_MUTATION_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env_mutation() -> MutexGuard<'static, ()> {
        ENV_MUTATION_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// RAII guard that prepends `attacker_dir` to the real process `PATH`
    /// for its lifetime and restores the previous value on drop
    /// (including on panic, since `Drop::drop` still runs during
    /// unwinding) — used only by the H6 PATH-poisoning tests that must
    /// prove a REAL `RepoAt`/`run_git_ok` call ignores a poisoned ambient
    /// `PATH`, not merely a caller-injected `Command::env` override.
    struct PoisonedPathGuard {
        previous: Option<OsString>,
        _lock: MutexGuard<'static, ()>,
    }

    impl PoisonedPathGuard {
        fn install(attacker_dir: &Path) -> Self {
            let lock = lock_env_mutation();
            let previous = std::env::var_os("PATH");
            let mut poisoned = OsString::from(attacker_dir);
            if let Some(existing) = &previous {
                poisoned.push(":");
                poisoned.push(existing);
            }
            std::env::set_var("PATH", &poisoned);
            PoisonedPathGuard { previous, _lock: lock }
        }
    }

    impl Drop for PoisonedPathGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(v) => std::env::set_var("PATH", v),
                None => std::env::remove_var("PATH"),
            }
        }
    }

    /// Writes an executable fake `git` to `dir/git` that records every
    /// invocation to `marker` (appending, so multiple invocations are all
    /// observable) and prints a fixed, obviously-fake 40-hex string on
    /// stdout — used by the H6 PATH-poisoning tests to distinguish "the
    /// attacker script ran" (marker exists / this fake output appears)
    /// from "the real `git` ran" (marker absent / real output appears).
    fn write_fake_git(dir: &Path, marker: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create attacker git dir");
        let script_path = dir.join("git");
        let body = format!("#!/bin/sh\necho \"ATTACKER-GIT-RAN $*\" >> '{}'\necho deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\nexit 0\n", marker.display());
        std::fs::write(&script_path, body).expect("write fake git script");
        let mut perms = std::fs::metadata(&script_path).expect("stat fake git script").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).expect("chmod fake git script");
        script_path
    }

    /// Writes an executable fake `core.fsmonitor` hook to `dir/fake-
    /// fsmonitor.sh` that records its invocation to `marker` and prints a
    /// minimal, valid fsmonitor v2 response (so a `git diff` that honors
    /// the injected hook still exits successfully, letting a test observe
    /// both the diff's own output *and* whether the hook ran) — used by
    /// the H6 `GIT_CONFIG`-family stripping tests (the `core.fsmonitor`
    /// arbitrary-command-execution vector, verified live against this
    /// module's own `git diff --name-status` invocation).
    fn write_fake_fsmonitor(dir: &Path, marker: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create fake fsmonitor dir");
        let script_path = dir.join("fake-fsmonitor.sh");
        let body = format!("#!/bin/sh\ntouch '{}'\necho '{{\"version\":1,\"clockid\":\"c:0:0\"}}'\n", marker.display());
        std::fs::write(&script_path, body).expect("write fake fsmonitor script");
        let mut perms = std::fs::metadata(&script_path).expect("stat fake fsmonitor script").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).expect("chmod fake fsmonitor script");
        script_path
    }

    /// Writes an executable fake `.gitattributes` `filter.<driver>.clean`
    /// script to `dir/fake-clean.sh` that records its invocation to `marker`
    /// and then passes stdin straight through to stdout (`cat`), so it behaves
    /// as a well-formed clean filter and a `git diff` that applies it still
    /// exits successfully — letting a test observe both the diff's own output
    /// AND whether the filter ran. Unlike `core.fsmonitor`, a clean filter's
    /// driver name is attacker-chosen and unbounded, so it CANNOT be disabled
    /// by any fixed `-c filter.<name>.clean=` override; the only categorical
    /// defense is to never diff the working tree at all (commit-to-commit).
    fn write_fake_clean_filter(dir: &Path, marker: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create fake clean-filter dir");
        let script_path = dir.join("fake-clean.sh");
        let body = format!("#!/bin/sh\ntouch '{}'\ncat\n", marker.display());
        std::fs::write(&script_path, body).expect("write fake clean-filter script");
        let mut perms = std::fs::metadata(&script_path).expect("stat fake clean-filter script").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms).expect("chmod fake clean-filter script");
        script_path
    }

    // ------------------------------------------------------------------
    // Scratch git repo fixture: a disposable, temp-dir-rooted repository.
    // Never touches the real `loom-lattice-habitat` checkout — every
    // mutation is scoped to its own private directory. Mirrors the
    // `tests/kill_test.rs` `ScratchRepo` idiom (own, private copy — no
    // cross-file coupling; each fiber owns its own fixtures).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-repo-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).expect("create scratch dir");
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> std::process::Output {
            let mut cmd = Command::new("git");
            cmd.args(["-c", "user.name=ll-ultramap-repo-test", "-c", "user.email=repo-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
                .args(args)
                .current_dir(&self.root);
            // The other `std::process::Command` git invocation in this
            // file (H5c audit): hardened the same way as production
            // `run_git_ok`, so a test environment carrying one of
            // `GIT_ENV_VARS_TO_STRIP` can never redirect a scratch-repo
            // fixture at a different repository either.
            harden_git_command(&mut cmd);
            cmd.output().unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"))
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

        fn remove_file(&self, rel: &str) {
            std::fs::remove_file(self.root.join(rel)).expect("remove file");
        }

        fn git_mv(&self, from: &str, to: &str) {
            let out = self.run_git(&["mv", from, to]);
            assert!(out.status.success(), "git mv failed: {}", String::from_utf8_lossy(&out.stderr));
        }

        fn commit(&self, message: &str) -> String {
            let add = self.run_git(&["add", "-A"]);
            assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
            let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
            self.head_sha()
        }

        fn head_sha(&self) -> String {
            let rev = self.run_git(&["rev-parse", "HEAD"]);
            assert!(rev.status.success(), "git rev-parse HEAD failed: {}", String::from_utf8_lossy(&rev.stderr));
            String::from_utf8(rev.stdout).expect("utf8").trim().to_string()
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// The real `loom-lattice-habitat` workspace root, resolved the same
    /// way `tests/kill_test.rs::workspace_root` does (two levels up from
    /// this crate's manifest directory). Used only by read-only
    /// `RepoAt::discover` calls — never mutated.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("workspace root resolves")
    }

    // ================================================================
    // Commit authority and batched object reads
    // ================================================================

    #[test]
    fn resolve_ancestor_commit_returns_the_full_canonical_commit() {
        let repo = ScratchRepo::new("resolve-ancestor");
        repo.init();
        repo.write_file("seed.txt", "seed\n");
        let head = repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let resolved = handle.resolve_ancestor_commit(&head[..8]).expect("unique commit abbreviation");
        assert_eq!(resolved.as_str(), head);
    }

    #[test]
    fn resolve_ancestor_commit_rejects_tree_blob_and_non_ancestor_commit_objects() {
        let repo = ScratchRepo::new("reject-non-commit");
        repo.init();
        repo.write_file("seed.txt", "seed\n");
        repo.commit("seed");
        let pinned = RepoAt::discover(repo.path()).expect("discover pinned commit");

        let tree = repo.run_git(&["rev-parse", "HEAD^{tree}"]);
        let tree_id = String::from_utf8(tree.stdout).expect("tree utf8").trim().to_string();
        let blob = repo.run_git(&["rev-parse", "HEAD:seed.txt"]);
        let blob_id = String::from_utf8(blob.stdout).expect("blob utf8").trim().to_string();
        assert!(pinned.resolve_ancestor_commit(&tree_id).is_err());
        assert!(pinned.resolve_ancestor_commit(&blob_id).is_err());

        repo.write_file("later.txt", "later\n");
        let descendant = repo.commit("descendant not reachable from pinned head");
        assert!(pinned.resolve_ancestor_commit(&descendant).is_err());
    }

    #[test]
    fn batched_regular_blob_read_preserves_order_and_content() {
        let repo = ScratchRepo::new("batch-blob-read");
        repo.init();
        repo.write_file("src/a.rs", "pub fn a() {}\n");
        repo.write_file("src/b.rs", "pub fn b() {}\n");
        repo.write_file("notes.txt", "not selected\n");
        repo.commit("seed blobs");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let blobs = handle
            .read_regular_blobs_at_head_matching(
                |path| Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rs")),
                8,
                1024,
                2048,
                "test",
            )
            .expect("batched read");
        assert_eq!(blobs.len(), 2);
        assert_eq!(blobs[0], ("src/a.rs".to_string(), b"pub fn a() {}\n".to_vec()));
        assert_eq!(blobs[1], ("src/b.rs".to_string(), b"pub fn b() {}\n".to_vec()));
    }

    #[test]
    fn batched_regular_blob_read_refuses_a_matching_symlink() {
        let repo = ScratchRepo::new("batch-symlink-refusal");
        repo.init();
        repo.write_file("target.txt", "target\n");
        std::os::unix::fs::symlink("target.txt", repo.path().join("evil.rs")).expect("create symlink");
        repo.commit("track symlink");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(handle
            .read_regular_blobs_at_head_matching(
                |path| Path::new(path).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rs")),
                8,
                1024,
                2048,
                "test",
            )
            .is_err());
    }

    #[test]
    fn zero_git_deadline_kills_and_refuses_instead_of_hanging() {
        let repo = ScratchRepo::new("git-deadline");
        repo.init();
        repo.write_file("seed.txt", "seed\n");
        repo.commit("seed");
        let error = run_git_ok_with_timeout(
            repo.path(),
            "deadline-test",
            &["rev-parse", "HEAD"],
            MAX_REV_PARSE_STDOUT_BYTES,
            Duration::ZERO,
        )
        .expect_err("zero deadline must refuse");
        assert!(error.to_string().contains("deadline"));
    }

    // ================================================================
    // CommitId::parse
    // ================================================================

    #[test]
    fn parse_accepts_full_40_hex_lowercase() {
        let id = CommitId::parse("40ebb9721498356697be859f01a762e48d8a8ca").expect("valid 40-hex");
        assert_eq!(id.as_str(), "40ebb9721498356697be859f01a762e48d8a8ca");
    }

    #[test]
    fn parse_normalizes_uppercase_to_lowercase() {
        let id = CommitId::parse("40EBB9721498356697BE859F01A762E48D8A8CA").expect("valid uppercase hex");
        assert_eq!(id.as_str(), "40ebb9721498356697be859f01a762e48d8a8ca");
    }

    #[test]
    fn parse_rejects_empty_string() {
        assert!(CommitId::parse("").is_err());
    }

    #[test]
    fn parse_rejects_whitespace_only_string() {
        assert!(CommitId::parse("   \t  ").is_err());
    }

    #[test]
    fn parse_rejects_too_short() {
        assert!(CommitId::parse("abc").is_err(), "3 hex chars is below the 4-char minimum");
    }

    #[test]
    fn parse_accepts_minimum_length_four() {
        assert!(CommitId::parse("abcd").is_ok());
    }

    #[test]
    fn parse_rejects_non_hex_characters() {
        assert!(CommitId::parse("not-a-valid-sha-at-all").is_err());
    }

    #[test]
    fn parse_rejects_too_long() {
        let too_long = "a".repeat(65);
        assert!(CommitId::parse(&too_long).is_err());
    }

    #[test]
    fn parse_accepts_maximum_length_sixty_four() {
        let sha256_shaped = "a".repeat(64);
        assert!(CommitId::parse(&sha256_shaped).is_ok());
    }

    #[test]
    fn parse_trims_surrounding_whitespace() {
        let id = CommitId::parse("  abcd1234  \n").expect("trims to a valid hex id");
        assert_eq!(id.as_str(), "abcd1234");
    }

    #[test]
    fn parse_error_is_a_git_variant() {
        let err = CommitId::parse("").expect_err("empty must fail");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn as_str_returns_the_parsed_value() {
        let id = CommitId::parse("deadbeef").expect("valid hex");
        assert_eq!(id.as_str(), "deadbeef");
    }

    #[test]
    fn commit_id_equality_of_identical_ids() {
        let a = CommitId::parse("deadbeef").expect("valid");
        let b = CommitId::parse("deadbeef").expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn commit_id_inequality_of_different_ids() {
        let a = CommitId::parse("deadbeef").expect("valid");
        let b = CommitId::parse("cafef00d").expect("valid");
        assert_ne!(a, b);
    }

    #[test]
    fn commit_id_equality_is_case_insensitive_via_normalization() {
        let a = CommitId::parse("DEADBEEF").expect("valid");
        let b = CommitId::parse("deadbeef").expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn commit_id_ordering_is_lexicographic_on_the_normalized_string() {
        let a = CommitId::parse("aaaa").expect("valid");
        let b = CommitId::parse("bbbb").expect("valid");
        assert!(a < b);
    }

    #[test]
    fn commit_id_hash_consistency_in_a_hashset() {
        let a = CommitId::parse("deadbeef").expect("valid");
        let b = CommitId::parse("DEADBEEF").expect("valid");
        let mut set = HashSet::new();
        set.insert(a);
        set.insert(b);
        assert_eq!(set.len(), 1, "normalized-equal ids must hash to the same bucket");
    }

    #[test]
    fn commit_id_serde_round_trip_json() {
        let id = CommitId::parse("deadbeef").expect("valid");
        let json = serde_json::to_string(&id).expect("serializes");
        assert_eq!(json, "\"deadbeef\"");
        let back: CommitId = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(id, back);
    }

    #[test]
    fn commit_id_serde_rejects_invalid_hex() {
        let err = serde_json::from_str::<CommitId>("\"not-hex!!\"");
        assert!(err.is_err(), "an invalid commit id string must fail to deserialize");
    }

    #[test]
    fn commit_id_display_matches_as_str() {
        let id = CommitId::parse("deadbeef").expect("valid");
        assert_eq!(id.to_string(), id.as_str());
    }

    #[test]
    fn commit_id_try_from_string_matches_parse() {
        let via_try_from = CommitId::try_from("deadbeef".to_string()).expect("valid");
        let via_parse = CommitId::parse("deadbeef").expect("valid");
        assert_eq!(via_try_from, via_parse);
    }

    #[test]
    fn commit_id_into_string_round_trip() {
        let id = CommitId::parse("deadbeef").expect("valid");
        let s: String = id.into();
        assert_eq!(s, "deadbeef");
    }

    #[test]
    fn commit_id_clone_is_equal_to_the_original() {
        let id = CommitId::parse("deadbeef").expect("valid");
        assert_eq!(id.clone(), id);
    }

    // ================================================================
    // DiffEntry / DiffStatus
    // ================================================================

    #[test]
    fn diff_entry_equality() {
        let a = DiffEntry {
            status: DiffStatus::Added,
            path: "x.rs".to_string(),
        };
        let b = DiffEntry {
            status: DiffStatus::Added,
            path: "x.rs".to_string(),
        };
        assert_eq!(a, b);
    }

    #[test]
    fn diff_entry_inequality_different_status() {
        let a = DiffEntry {
            status: DiffStatus::Added,
            path: "x.rs".to_string(),
        };
        let b = DiffEntry {
            status: DiffStatus::Modified,
            path: "x.rs".to_string(),
        };
        assert_ne!(a, b);
    }

    #[test]
    fn diff_status_renamed_carries_from_field() {
        let status = DiffStatus::Renamed { from: "old.rs".to_string() };
        match status {
            DiffStatus::Renamed { from } => assert_eq!(from, "old.rs"),
            other => panic!("expected Renamed, got {other:?}"),
        }
    }

    #[test]
    fn diff_entry_clone_preserves_fields() {
        let a = DiffEntry {
            status: DiffStatus::Deleted,
            path: "gone.rs".to_string(),
        };
        let cloned = a.clone();
        assert_eq!(a, cloned);
    }

    #[test]
    fn diff_entry_serde_round_trip() {
        let a = DiffEntry {
            status: DiffStatus::Renamed { from: "old.rs".to_string() },
            path: "new.rs".to_string(),
        };
        let json = serde_json::to_string(&a).expect("serializes");
        let back: DiffEntry = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(a, back);
    }

    #[test]
    fn diff_status_added_serde_round_trip() {
        let json = serde_json::to_string(&DiffStatus::Added).expect("serializes");
        let back: DiffStatus = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(back, DiffStatus::Added);
    }

    // ================================================================
    // parse_name_status (private helper, exercised directly)
    // ================================================================

    #[test]
    fn parse_name_status_rejects_line_delimited_output() {
        let err = parse_name_status(b"A\ta.rs\n").expect_err("a second filename grammar must not be accepted");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn parse_name_status_rejects_unrecognized_status_letter() {
        let err = parse_name_status(b"C100\0a.rs\0b.rs\0").expect_err("copy status must be rejected at P0");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn parse_name_status_requires_terminal_nul() {
        let err = parse_name_status(b"A\0a.rs").expect_err("truncated NUL framing must be rejected");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn parse_name_status_accepts_canonical_type_change() {
        let entries = parse_name_status(b"T\0a.rs\0").expect("canonical type-change status parses");
        assert_eq!(entries, vec![DiffEntry { status: DiffStatus::TypeChanged, path: "a.rs".to_string() }]);
    }

    #[test]
    fn parse_name_status_handles_multiple_renames() {
        let entries = parse_name_status(b"R100\0old1.rs\0new1.rs\0R087\0old2.rs\0new2.rs\0").expect("parses");
        assert_eq!(entries.len(), 2);
        assert!(matches!(&entries[0].status, DiffStatus::Renamed { from } if from == "old1.rs"));
        assert_eq!(entries[0].path, "new1.rs");
        assert!(matches!(&entries[1].status, DiffStatus::Renamed { from } if from == "old2.rs"));
        assert_eq!(entries[1].path, "new2.rs");
    }

    #[test]
    fn parse_name_status_rejects_a_status_missing_its_path() {
        let err = parse_name_status(b"A\0").expect_err("a status with no path field must be rejected");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn parse_name_status_rejects_malformed_status_tokens() {
        for input in [
            b"A100\0a.rs\0".as_slice(),
            b"R\0a.rs\0b.rs\0",
            b"R1\0a.rs\0b.rs\0",
            b"R01\0a.rs\0b.rs\0",
            b"R101\0a.rs\0b.rs\0",
        ] {
            assert!(parse_name_status(input).is_err(), "malformed status must be refused: {input:?}");
        }
    }

    #[test]
    fn parse_name_status_of_empty_input_is_an_empty_vec() {
        let entries = parse_name_status(b"").expect("parses");
        assert!(entries.is_empty());
    }

    #[test]
    fn parse_name_status_nul_preserves_tabs_and_newlines_inside_paths() {
        let entries = parse_name_status(b"A\0dir/a\tline\n.rs\0R100\0old\n.rs\0new\t.rs\0").expect("parses NUL framing");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, "dir/a\tline\n.rs");
        assert!(matches!(&entries[1].status, DiffStatus::Renamed { from } if from == "old\n.rs"));
        assert_eq!(entries[1].path, "new\t.rs");
    }

    #[test]
    fn parse_name_status_nul_refuses_invalid_utf8_in_a_path() {
        let err = parse_name_status(b"A\0bad-\xff.rs\0").expect_err("lossy path decoding must be refused");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn parse_name_status_refuses_the_first_entry_over_the_incremental_cap() {
        let mut bytes = Vec::new();
        for index in 0..=MAX_DIFF_ENTRIES {
            bytes.extend_from_slice(b"A\0");
            bytes.extend_from_slice(format!("f{index}").as_bytes());
            bytes.push(0);
        }
        let error = parse_name_status(&bytes).expect_err("the first over-limit entry must fail during parsing");
        assert!(matches!(error, UltramapError::Git { .. }));
    }

    #[test]
    fn parse_nul_paths_refuses_nonempty_output_without_terminal_nul() {
        assert!(parse_nul_paths(b"src/lib.rs", "ls-tree", 2).is_err());
        assert!(parse_nul_paths(b"src/a.rs\0src/b.rs", "ls-tree", 2).is_err());
    }

    #[test]
    fn parse_nul_paths_preserves_path_record_boundaries_and_enforces_the_cap() {
        let paths = parse_nul_paths(b"a\n.rs\0b\t.rs\0", "ls-tree", 2).expect("two paths fit");
        assert_eq!(paths, ["a\n.rs", "b\t.rs"]);
        assert!(parse_nul_paths(b"a\0b\0", "ls-tree", 1).is_err());
    }

    // ================================================================
    // RepoAt::discover
    // ================================================================

    #[test]
    fn discover_succeeds_on_a_freshly_initialized_scratch_repo_with_a_commit() {
        let repo = ScratchRepo::new("discover-basic");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let discovered = RepoAt::discover(repo.path()).expect("discover succeeds");
        assert_eq!(discovered.head().as_str(), repo.head_sha());
    }

    #[test]
    fn discover_fails_on_a_directory_that_is_not_a_git_repo() {
        let dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-not-a-repo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create plain dir");
        let result = RepoAt::discover(&dir);
        assert!(result.is_err(), "a non-git directory must fail discover");
        assert!(matches!(result.unwrap_err(), UltramapError::Git { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_fails_on_a_nonexistent_directory() {
        let dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-definitely-absent-{}", std::process::id()));
        let result = RepoAt::discover(&dir);
        assert!(result.is_err(), "a nonexistent directory must fail discover");
        assert!(matches!(result.unwrap_err(), UltramapError::Io { .. }));
    }

    #[test]
    fn discover_root_is_canonicalized() {
        let repo = ScratchRepo::new("discover-canonical");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let discovered = RepoAt::discover(repo.path()).expect("discover succeeds");
        assert_eq!(discovered.root(), repo.path().canonicalize().expect("canonicalize"));
    }

    #[test]
    fn discover_from_a_nested_directory_pins_the_actual_repository_top_level() {
        let repo = ScratchRepo::new("discover-nested-top-level");
        repo.init();
        repo.write_file("nested/attacker/Cargo.toml", "[workspace]\nmembers = []\n");
        repo.commit("seed");
        let nested = repo.path().join("nested/attacker");
        let discovered = RepoAt::discover(&nested).expect("discover from nested directory");
        assert_eq!(discovered.root(), repo.path().canonicalize().expect("canonicalize root"));
        assert_ne!(discovered.root(), nested.canonicalize().expect("canonicalize nested"));
    }

    #[test]
    fn discover_is_deterministic_across_two_calls() {
        let repo = ScratchRepo::new("discover-deterministic");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let first = RepoAt::discover(repo.path()).expect("first discover");
        let second = RepoAt::discover(repo.path()).expect("second discover");
        assert_eq!(first.head(), second.head());
    }

    #[test]
    fn discover_over_the_real_habitat_workspace_succeeds() {
        // Read-only: `git rev-parse HEAD` only. Never mutates the real
        // checkout (campaign law: HEAD stays pinned; read-only git only).
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        assert_eq!(repo.head().as_str().len(), 40, "the real repo's HEAD is a 40-hex SHA-1 commit id");
    }

    // ================================================================
    // RepoAt::diff_name_status
    // ================================================================

    #[test]
    fn diff_name_status_detects_added_file() {
        let repo = ScratchRepo::new("diff-added");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("b.txt", "new file");
        repo.commit("add b");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert!(diff.iter().any(|d| d.path == "b.txt" && matches!(d.status, DiffStatus::Added)));
    }

    #[test]
    fn diff_name_status_detects_modified_file() {
        let repo = ScratchRepo::new("diff-modified");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, modified");
        repo.commit("modify a");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)));
    }

    #[test]
    fn diff_name_status_detects_type_changed_file() {
        let repo = ScratchRepo::new("diff-type-changed");
        repo.init();
        repo.write_file("a.txt", "regular");
        let seed = repo.commit("seed regular file");
        repo.remove_file("a.txt");
        std::os::unix::fs::symlink("target", repo.path().join("a.txt")).expect("replace with symlink");
        repo.commit("change blob mode to symlink");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("type-change diff must parse");
        assert!(diff.iter().any(|entry| entry.path == "a.txt" && matches!(entry.status, DiffStatus::TypeChanged)));
    }

    #[test]
    fn diff_name_status_detects_deleted_file() {
        let repo = ScratchRepo::new("diff-deleted");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.remove_file("a.txt");
        repo.commit("delete a");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Deleted)));
    }

    #[test]
    fn diff_name_status_detects_renamed_file_with_from_field() {
        let repo = ScratchRepo::new("diff-renamed");
        repo.init();
        repo.write_file("old.txt", "content that is long enough to be detected as a rename by similarity heuristics");
        let seed = repo.commit("seed");
        repo.git_mv("old.txt", "new.txt");
        repo.commit("rename");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert!(diff
            .iter()
            .any(|d| d.path == "new.txt" && matches!(&d.status, DiffStatus::Renamed { from } if from == "old.txt")));
    }

    #[test]
    fn diff_name_status_working_tree_diff_when_to_is_none() {
        let repo = ScratchRepo::new("diff-working-tree");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed but never committed");
        // No commit here: `to = None` must still see the uncommitted,
        // unstaged modification to an already-TRACKED path via the
        // working-tree diff — plain `git diff <commit>` reports
        // modifications/deletions to tracked paths without requiring
        // `git add` first (only a brand-new UNTRACKED file needs staging
        // before any `git diff` can see it at all).
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)));
    }

    #[test]
    fn diff_name_status_between_two_explicit_commits() {
        let repo = ScratchRepo::new("diff-two-commits");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("b.txt", "second commit content");
        let second = repo.commit("second");
        repo.write_file("c.txt", "third commit content, not part of the diff window");
        repo.commit("third");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let second_id = CommitId::parse(&second).expect("valid");
        let diff = handle.diff_name_status(&seed_id, Some(&second_id)).expect("diff succeeds");
        assert!(diff.iter().any(|d| d.path == "b.txt"));
        assert!(!diff.iter().any(|d| d.path == "c.txt"), "the third commit must not appear in a diff bounded at the second");
    }

    #[test]
    fn diff_name_status_empty_when_no_changes() {
        let repo = ScratchRepo::new("diff-empty");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert!(diff.is_empty(), "no changes since seed must yield an empty diff, got {diff:?}");
    }

    #[test]
    fn diff_name_status_multiple_entries_in_one_diff() {
        let repo = ScratchRepo::new("diff-multiple");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.write_file("b.txt", "world");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed");
        repo.remove_file("b.txt");
        repo.write_file("c.txt", "brand new");
        repo.commit("multi-change");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        assert_eq!(diff.len(), 3, "expected exactly 3 entries, got {diff:?}");
    }

    #[test]
    fn diff_name_status_unknown_commit_returns_git_error() {
        let repo = ScratchRepo::new("diff-unknown-commit");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        // Well-formed hex, but not an object that exists in this repo.
        let bogus = CommitId::parse("0123456789abcdef0123456789abcdef01234567").expect("shape-valid");
        let result = handle.diff_name_status(&bogus, None);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), UltramapError::Git { .. }));
    }

    #[test]
    fn diff_name_status_never_mutates_the_scratch_repo_working_tree() {
        let repo = ScratchRepo::new("diff-non-mutating");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed");
        repo.commit("change");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let _ = handle.diff_name_status(&seed_id, None).expect("diff succeeds");
        let status = repo.run_git(&["status", "--porcelain"]);
        assert!(status.status.success());
        assert!(
            String::from_utf8_lossy(&status.stdout).trim().is_empty(),
            "diff_name_status must never leave the working tree dirty"
        );
    }

    // ================================================================
    // build_diff_args
    // ================================================================

    #[test]
    fn build_diff_args_always_includes_no_ext_diff_and_rename_detection() {
        let from = CommitId::parse("deadbeef").expect("valid");
        let args = build_diff_args(&from, None);
        assert!(args.contains(&"--no-ext-diff"), "external diff drivers must always be explicitly disabled, args={args:?}");
        assert!(args.contains(&"-M"), "rename detection must always be explicitly requested, args={args:?}");
        assert!(args.contains(&"--name-status"));
        assert!(args.contains(&"-z"), "production filename framing must be NUL-delimited, args={args:?}");
        assert_eq!(args.last(), Some(&"deadbeef"));
    }

    #[test]
    fn build_diff_args_appends_the_to_commit_when_present() {
        let from = CommitId::parse("deadbeef").expect("valid");
        let to = CommitId::parse("cafef00d").expect("valid");
        let args = build_diff_args(&from, Some(&to));
        assert_eq!(args.last(), Some(&"cafef00d"));
        assert_eq!(args.iter().filter(|a| **a == "deadbeef" || **a == "cafef00d").count(), 2);
    }

    #[test]
    fn build_diff_args_omits_a_second_commit_when_to_is_none() {
        let from = CommitId::parse("deadbeef").expect("valid");
        let args = build_diff_args(&from, None);
        assert_eq!(args.iter().filter(|a| **a == "deadbeef").count(), 1);
    }

    // ================================================================
    // read_bounded_pipe (H5c: the pure bounded-read primitive)
    // ================================================================

    #[test]
    fn read_bounded_pipe_returns_complete_for_input_well_under_the_limit() {
        let data = b"ab";
        let mut cursor: &[u8] = data;
        let outcome = read_bounded_pipe(&mut cursor, 1000);
        assert!(!outcome.truncated);
        assert_eq!(outcome.bytes, data);
    }

    #[test]
    fn read_bounded_pipe_returns_complete_when_input_is_exactly_at_the_limit() {
        let data = b"abcdef";
        let mut cursor: &[u8] = data;
        let outcome = read_bounded_pipe(&mut cursor, 6);
        assert!(!outcome.truncated, "exactly-at-limit input must not be reported as truncated");
        assert_eq!(outcome.bytes, data);
    }

    #[test]
    fn read_bounded_pipe_returns_truncated_when_input_is_one_byte_over_the_limit() {
        let data = b"abcdefg";
        let mut cursor: &[u8] = data;
        let outcome = read_bounded_pipe(&mut cursor, 6);
        assert!(outcome.truncated, "one byte over the limit must be reported as truncated");
        assert!(outcome.bytes.is_empty(), "a truncated read must never hand back a partial buffer");
    }

    #[test]
    fn read_bounded_pipe_handles_empty_input() {
        let data: &[u8] = b"";
        let mut cursor: &[u8] = data;
        let outcome = read_bounded_pipe(&mut cursor, 10);
        assert!(!outcome.truncated);
        assert!(outcome.bytes.is_empty());
    }

    #[test]
    fn read_bounded_pipe_a_zero_limit_with_nonempty_input_is_truncated() {
        let data = b"a";
        let mut cursor: &[u8] = data;
        let outcome = read_bounded_pipe(&mut cursor, 0);
        assert!(outcome.truncated, "even one byte exceeds a zero-byte ceiling");
        assert!(outcome.bytes.is_empty());
    }

    #[test]
    fn read_bounded_pipe_a_zero_limit_with_empty_input_is_complete_not_truncated() {
        let data: &[u8] = b"";
        let mut cursor: &[u8] = data;
        let outcome = read_bounded_pipe(&mut cursor, 0);
        assert!(!outcome.truncated, "no data at all never exceeds any limit, even zero");
        assert!(outcome.bytes.is_empty());
    }

    #[test]
    fn read_bounded_pipe_large_input_far_over_the_limit_is_truncated_with_no_partial_bytes() {
        let data = vec![7_u8; 1_000_000];
        let mut cursor: &[u8] = &data;
        let outcome = read_bounded_pipe(&mut cursor, 64);
        assert!(outcome.truncated);
        assert!(outcome.bytes.is_empty());
    }

    #[test]
    fn drain_child_pipe_bounded_signals_overflow_and_drains_to_eof() {
        let data = vec![9_u8; 32_768];
        let mut cursor: &[u8] = &data;
        let overflow = AtomicBool::new(false);
        let outcome = drain_child_pipe_bounded(&mut cursor, 64, &overflow);
        assert!(outcome.truncated);
        assert!(outcome.bytes.is_empty());
        assert!(overflow.load(Ordering::Acquire));
        assert!(cursor.is_empty(), "the over-limit pipe must still be drained so it cannot block the child");
    }

    // ================================================================
    // enforce_diff_entry_limit (H5c: honest entry-count ceiling)
    // ================================================================

    fn sample_entries(n: usize) -> Vec<DiffEntry> {
        (0..n)
            .map(|i| DiffEntry {
                status: DiffStatus::Added,
                path: format!("f{i}.rs"),
            })
            .collect()
    }

    #[test]
    fn enforce_diff_entry_limit_allows_a_count_exactly_at_the_limit() {
        let entries = sample_entries(2);
        let result = enforce_diff_entry_limit(entries.clone(), "diff --name-status", 2);
        assert_eq!(result.expect("exactly at the limit must be allowed"), entries);
    }

    #[test]
    fn enforce_diff_entry_limit_errors_when_the_count_exceeds_the_limit_by_one() {
        let entries = sample_entries(3);
        let err = enforce_diff_entry_limit(entries, "diff --name-status", 2).expect_err("exceeding the limit must error");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn enforce_diff_entry_limit_error_reports_the_actual_count_and_the_limit() {
        let entries = sample_entries(3);
        let err = enforce_diff_entry_limit(entries, "diff --name-status", 2).expect_err("must error");
        let text = err.to_string();
        assert!(text.contains('3'), "message should mention the actual count 3: {text}");
        assert!(text.contains('2'), "message should mention the limit 2: {text}");
    }

    #[test]
    fn enforce_diff_entry_limit_never_returns_a_truncated_vec_on_overflow() {
        // The refusal must be a hard error, never a `Vec` silently
        // shortened to `limit` entries (the exact failure mode H5c
        // forbids: it would hide real deletion evidence from U-17).
        let entries = sample_entries(5);
        let result = enforce_diff_entry_limit(entries, "diff --name-status", 3);
        assert!(result.is_err(), "overflow must be Err, never an Ok(shortened Vec)");
    }

    #[test]
    fn enforce_diff_entry_limit_allows_zero_entries_against_a_zero_limit() {
        let result = enforce_diff_entry_limit(Vec::new(), "diff --name-status", 0);
        assert!(result.expect("zero entries never exceeds any limit, even zero").is_empty());
    }

    #[test]
    fn enforce_diff_entry_limit_matches_the_production_ceiling_boundary() {
        let at_limit = sample_entries(MAX_DIFF_ENTRIES);
        assert!(
            enforce_diff_entry_limit(at_limit, "diff --name-status", MAX_DIFF_ENTRIES).is_ok(),
            "exactly the production ceiling must still be allowed"
        );

        let over_limit = sample_entries(MAX_DIFF_ENTRIES + 1);
        assert!(
            enforce_diff_entry_limit(over_limit, "diff --name-status", MAX_DIFF_ENTRIES).is_err(),
            "one entry over the production ceiling must be refused"
        );
    }

    #[test]
    fn diff_name_status_end_to_end_stays_under_the_production_entry_ceiling_for_a_small_diff() {
        let repo = ScratchRepo::new("diff-under-production-entry-ceiling");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed");
        repo.commit("change a");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        // Exercises the real production call path end-to-end (not the
        // internal helper directly), confirming the new entry-count
        // ceiling this hardening pass added does not interfere with an
        // ordinary small diff.
        let diff = handle.diff_name_status(&seed_id, None).expect("an ordinary small diff must not trip the new entry ceiling");
        assert_eq!(diff.len(), 1);
    }

    // ================================================================
    // run_git_ok (H5c: byte-ceiling enforcement, never silent truncation)
    // ================================================================

    #[test]
    fn run_git_ok_over_the_byte_ceiling_returns_a_git_error_and_never_truncated_bytes() {
        let repo = ScratchRepo::new("run-git-ok-byte-ceiling");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.write_file("b.txt", "world");
        repo.write_file("c.txt", "third file");
        let seed = repo.commit("seed multi-file");
        repo.write_file("a.txt", "hello, changed");
        repo.write_file("b.txt", "world, changed");
        repo.write_file("c.txt", "third file, changed");
        repo.commit("change all three");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let args = build_diff_args(&seed_id, None);
        // 3 status lines of the form "M\tX.txt\n" comfortably exceed an
        // 8-byte ceiling.
        let err = run_git_ok(handle.root(), "diff --name-status", &args, 8).expect_err("must refuse a diff larger than the byte ceiling");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn run_git_ok_under_the_byte_ceiling_succeeds_and_returns_the_full_diff() {
        let repo = ScratchRepo::new("run-git-ok-byte-ceiling-ok");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed");
        repo.commit("change a");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let args = build_diff_args(&seed_id, None);
        let stdout = run_git_ok(handle.root(), "diff --name-status", &args, MAX_DIFF_STDOUT_BYTES).expect("stays comfortably under the real ceiling");
        assert!(String::from_utf8_lossy(&stdout).contains("a.txt"));
    }

    #[test]
    fn run_git_ok_rev_parse_over_a_tiny_ceiling_errors_rather_than_truncating() {
        let repo = ScratchRepo::new("run-git-ok-rev-parse-tiny-ceiling");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let err =
            run_git_ok(repo.path(), "rev-parse", &["rev-parse", "HEAD"], 4).expect_err("a 40-hex commit id plus newline exceeds a 4-byte ceiling");
        assert!(matches!(err, UltramapError::Git { .. }));
    }

    #[test]
    fn run_git_ok_rev_parse_under_the_production_ceiling_still_succeeds() {
        let repo = ScratchRepo::new("run-git-ok-rev-parse-normal-ceiling");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let stdout =
            run_git_ok(repo.path(), "rev-parse", &["rev-parse", "HEAD"], MAX_REV_PARSE_STDOUT_BYTES).expect("succeeds comfortably under the real ceiling");
        assert_eq!(String::from_utf8_lossy(&stdout).trim().len(), 40);
    }

    #[test]
    fn run_git_ok_surfaces_a_nonempty_stderr_reason_on_a_failing_command() {
        let repo = ScratchRepo::new("run-git-ok-stderr-surfaces");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let err = run_git_ok(repo.path(), "rev-parse", &["rev-parse", "not-a-real-ref-xyz"], MAX_REV_PARSE_STDOUT_BYTES)
            .expect_err("an unresolvable ref must fail");
        match err {
            UltramapError::Git { reason, .. } => assert!(!reason.is_empty(), "a failing git command must surface a non-empty reason"),
            other => panic!("expected UltramapError::Git, got {other:?}"),
        }
    }

    #[test]
    fn run_git_ok_with_a_tiny_ceiling_against_a_much_larger_diff_returns_promptly_with_an_error() {
        let repo = ScratchRepo::new("run-git-ok-tiny-ceiling-large-diff");
        repo.init();
        repo.write_file("seed.txt", "seed");
        let seed = repo.commit("seed");
        // Enough distinct paths that `--name-status` stdout comfortably
        // exceeds a typical 64 KiB OS pipe buffer, so a naive
        // implementation that reads stdout in a single blocking call
        // strictly *after* `wait()` (rather than draining stdout/stderr
        // concurrently and killing on overflow) would risk exactly the
        // pipe deadlock this hardening pass closes.
        for i in 0..2000 {
            repo.write_file(&format!("gen/file-{i:04}.txt"), "x");
        }
        repo.commit("generate many files");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let root = handle.root().to_path_buf();
        let seed_id_for_thread = seed_id.clone();

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let args = build_diff_args(&seed_id_for_thread, None);
            let result = run_git_ok(&root, "diff --name-status", &args, 64);
            let _ = tx.send(result.is_err());
        });
        let is_err = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("run_git_ok must not hang under a tiny ceiling against a much larger diff (possible pipe deadlock regression)");
        assert!(is_err, "a 64-byte ceiling against a multi-KB diff must error, not silently truncate");
    }

    // ================================================================
    // harden_git_command (H5c: environment cannot redirect the repository)
    // ================================================================

    #[test]
    fn harden_git_command_strips_an_injected_git_dir_so_current_dir_still_decides_the_repository() {
        let (repo_a, handle_a) = seeded_repo("harden-git-dir-a");
        let repo_b = ScratchRepo::new("harden-git-dir-b");
        repo_b.init();
        repo_b.write_file("other.txt", "not the repo we asked for");
        let repo_b_head = repo_b.commit("seed-b");

        let mut cmd = Command::new("git");
        cmd.args(["rev-parse", "HEAD"]).current_dir(repo_a.path()).env("GIT_DIR", repo_b.path().join(".git"));
        harden_git_command(&mut cmd);
        let output = cmd.output().expect("spawn git");
        assert!(output.status.success(), "a hardened rev-parse must still succeed");
        let head = String::from_utf8_lossy(&output.stdout).trim().to_string();
        assert_eq!(head, handle_a.head().as_str(), "an injected GIT_DIR must never redirect a hardened command away from current_dir");
        assert_ne!(head, repo_b_head, "must not have silently resolved repo-b via the injected GIT_DIR");
    }

    #[test]
    fn without_hardening_an_injected_git_dir_does_redirect_the_repository_demonstrating_the_bug_this_closes() {
        // A characterization test: proves GIT_DIR really is exploitable
        // against a plain, un-hardened Command -- the exact vector
        // `harden_git_command` exists to close. If this test ever starts
        // failing, either git's own environment-variable handling
        // changed upstream, or this repository's git config now
        // otherwise neutralizes GIT_DIR; either way the companion test
        // above (`harden_git_command_strips_an_injected_git_dir...`)
        // would no longer be proving what it claims to, so both must be
        // read together.
        //
        // This spawns a bare `Command::new("git")` with no PATH override,
        // so it resolves via the real, ambient process PATH -- the same
        // lock the H6 PATH-poisoning tests take is taken here too, purely
        // to serialize with them (never changing this test's own logic).
        let _env_guard = lock_env_mutation();
        let (repo_a, _handle_a) = seeded_repo("no-harden-git-dir-a");
        let repo_b = ScratchRepo::new("no-harden-git-dir-b");
        repo_b.init();
        repo_b.write_file("other.txt", "not the repo we asked for");
        let repo_b_head = repo_b.commit("seed-b");

        let output = Command::new("git").args(["rev-parse", "HEAD"]).current_dir(repo_a.path()).env("GIT_DIR", repo_b.path().join(".git")).output().expect("spawn git");
        assert!(output.status.success());
        let head = String::from_utf8_lossy(&output.stdout).trim().to_string();
        assert_eq!(head, repo_b_head, "characterizes the un-hardened vector: an injected GIT_DIR silently wins over current_dir");
    }

    #[test]
    fn harden_git_command_strips_an_injected_git_work_tree_so_diff_reads_the_real_working_tree() {
        let (repo_a, handle_a) = seeded_repo("harden-worktree-a");
        repo_a.write_file("seed.txt", "seed content, modified in the real working tree");
        let repo_b = ScratchRepo::new("harden-worktree-b");
        repo_b.init();
        repo_b.write_file("decoy.txt", "decoy working tree content");
        repo_b.commit("seed-b");

        let mut cmd = Command::new("git");
        cmd.args(["diff", "--no-ext-diff", "--name-status", "-M", handle_a.head().as_str()])
            .current_dir(repo_a.path())
            .env("GIT_WORK_TREE", repo_b.path())
            .env("GIT_DIR", repo_a.path().join(".git"));
        harden_git_command(&mut cmd);
        let output = cmd.output().expect("spawn git");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("seed.txt"), "must report the real repo-a working tree modification, got: {text}");
        assert!(!text.contains("decoy.txt"), "must never read repo-b's working tree via an injected GIT_WORK_TREE, got: {text}");
    }

    #[test]
    fn harden_git_command_is_idempotent_and_never_panics_when_variables_are_already_absent() {
        let mut cmd = Command::new("git");
        harden_git_command(&mut cmd);
        harden_git_command(&mut cmd);
        cmd.args(["--version"]).current_dir(std::env::temp_dir());
        let output = cmd.output().expect("spawn git --version");
        assert!(output.status.success());
    }

    // ================================================================
    // RepoAt::path_exists
    // ================================================================

    #[test]
    fn path_exists_true_for_existing_file() {
        let repo = ScratchRepo::new("path-exists-true");
        repo.init();
        repo.write_file("present.txt", "here");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(handle.path_exists("present.txt").expect("check succeeds"));
    }

    #[test]
    fn path_exists_false_for_missing_file() {
        let repo = ScratchRepo::new("path-exists-false");
        repo.init();
        repo.write_file("present.txt", "here");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(!handle.path_exists("absent.txt").expect("check succeeds"));
    }

    #[test]
    fn path_exists_false_after_delete() {
        let repo = ScratchRepo::new("path-exists-after-delete");
        repo.init();
        repo.write_file("gone-soon.txt", "here for now");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(handle.path_exists("gone-soon.txt").expect("check succeeds"));
        repo.remove_file("gone-soon.txt");
        assert!(!handle.path_exists("gone-soon.txt").expect("check succeeds"));
    }

    #[test]
    fn path_exists_true_for_a_directory() {
        let repo = ScratchRepo::new("path-exists-directory");
        repo.init();
        repo.write_file("nested/inner.txt", "here");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(handle.path_exists("nested").expect("check succeeds"));
    }

    #[test]
    fn path_exists_refuses_absolute_dotdot_empty_and_option_like_paths() {
        // `Path::join` replaces the base entirely for an absolute argument,
        // so an unguarded existence check would answer about the host
        // filesystem ("/etc" exists on any Linux host) — the same shape
        // `read_blob_at_head`/`list_tree_at_head` already refuse.
        let repo = ScratchRepo::new("path-exists-unsafe");
        repo.init();
        repo.write_file("present.txt", "here");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        for unsafe_path in ["/etc", "/etc/hostname", "../outside.txt", "a/../../outside.txt", "", "--version"] {
            assert!(
                handle.path_exists(unsafe_path).is_err(),
                "path_exists({unsafe_path:?}) must refuse an unsafe path rather than answer about the host filesystem"
            );
        }
    }

    #[test]
    fn path_exists_resolves_nested_relative_paths() {
        let repo = ScratchRepo::new("path-exists-nested");
        repo.init();
        repo.write_file("a/b/c.txt", "deep");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(handle.path_exists("a/b/c.txt").expect("check succeeds"));
        assert!(!handle.path_exists("a/b/missing.txt").expect("check succeeds"));
    }

    // ================================================================
    // pinned tracked-path inventory / worktree equality
    // ================================================================

    #[test]
    fn tracked_paths_at_head_is_sorted_object_store_inventory() {
        let repo = ScratchRepo::new("tracked-path-inventory");
        repo.init();
        repo.write_file("z.txt", "z");
        repo.write_file("a/nested.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.tracked_paths_at_head().expect("inventory"), ["a/nested.txt", "z.txt"]);
    }

    #[test]
    fn worktree_file_matches_head_detects_equal_modified_and_missing_states() {
        let repo = ScratchRepo::new("tracked-path-equality");
        repo.init();
        repo.write_file("src/lib.rs", "pub fn stable() {}\n");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert!(handle.worktree_file_matches_head("src/lib.rs").expect("equal"));
        repo.write_file("src/lib.rs", "pub fn changed() {}\n");
        assert!(!handle.worktree_file_matches_head("src/lib.rs").expect("modified"));
        repo.remove_file("src/lib.rs");
        assert!(!handle.worktree_file_matches_head("src/lib.rs").expect("missing"));
    }

    #[test]
    fn first_worktree_divergence_from_head_none_when_every_path_matches() {
        let repo = ScratchRepo::new("batched-divergence-clean");
        repo.init();
        repo.write_file("src/lib.rs", "pub fn stable() {}\n");
        repo.write_file("docs/guide.md", "# guide\n");
        repo.write_file("data/blob.bin", "raw bytes\n");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let paths = vec!["data/blob.bin".to_string(), "docs/guide.md".to_string(), "src/lib.rs".to_string()];
        assert_eq!(handle.first_worktree_divergence_from_head(&paths).expect("clean check succeeds"), None);
    }

    #[test]
    fn first_worktree_divergence_from_head_reports_the_first_divergent_path_in_caller_order() {
        let repo = ScratchRepo::new("batched-divergence-order");
        repo.init();
        repo.write_file("a.txt", "a\n");
        repo.write_file("b.txt", "b\n");
        repo.write_file("c.txt", "c\n");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        repo.write_file("b.txt", "edited\n");
        repo.write_file("c.txt", "also edited\n");
        let paths = vec!["a.txt".to_string(), "b.txt".to_string(), "c.txt".to_string()];
        assert_eq!(
            handle.first_worktree_divergence_from_head(&paths).expect("check succeeds").as_deref(),
            Some("b.txt"),
            "the FIRST divergent path in caller order must be reported, matching the per-path loop it replaces"
        );
    }

    #[test]
    fn first_worktree_divergence_from_head_detects_a_vanished_and_an_untracked_path() {
        let repo = ScratchRepo::new("batched-divergence-vanished");
        repo.init();
        repo.write_file("kept.txt", "kept\n");
        repo.write_file("gone.txt", "gone soon\n");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        repo.remove_file("gone.txt");
        let vanished = vec!["kept.txt".to_string(), "gone.txt".to_string()];
        assert_eq!(handle.first_worktree_divergence_from_head(&vanished).expect("check succeeds").as_deref(), Some("gone.txt"));
        let untracked = vec!["never-committed.txt".to_string()];
        assert_eq!(
            handle.first_worktree_divergence_from_head(&untracked).expect("check succeeds").as_deref(),
            Some("never-committed.txt"),
            "a path with no blob at the pinned commit diverges, exactly like the per-path form's Ok(false)"
        );
    }

    #[test]
    fn first_worktree_divergence_from_head_refuses_unsafe_paths_before_spawning_anything() {
        let repo = ScratchRepo::new("batched-divergence-unsafe");
        repo.init();
        repo.write_file("ok.txt", "ok\n");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        for unsafe_path in ["/etc/hostname", "../escape.txt", "", "--version"] {
            let paths = vec![unsafe_path.to_string()];
            assert!(
                handle.first_worktree_divergence_from_head(&paths).is_err(),
                "unsafe path {unsafe_path:?} must be refused"
            );
        }
    }

    #[test]
    fn first_worktree_divergence_from_head_agrees_with_the_per_path_form() {
        let repo = ScratchRepo::new("batched-divergence-parity");
        repo.init();
        repo.write_file("x.txt", "x\n");
        repo.write_file("y.txt", "y\n");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        repo.write_file("y.txt", "mutated\n");
        let paths = vec!["x.txt".to_string(), "y.txt".to_string()];
        let batched = handle.first_worktree_divergence_from_head(&paths).expect("batched check succeeds");
        let per_path = paths
            .iter()
            .find(|p| !handle.worktree_file_matches_head(p).expect("per-path check succeeds"))
            .cloned();
        assert_eq!(batched, per_path, "the batched and per-path forms must always agree on the first divergence");
    }

    // ================================================================
    // RepoAt::list_tree_at_head (RULING R-P0-2, r9/r10: the SnapshotSource
    // seam skeleton's HeadSource::enumerate backing method)
    // ================================================================

    #[test]
    fn list_tree_at_head_lists_nested_files_recursively() {
        let repo = ScratchRepo::new("ls-tree-nested");
        repo.init();
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/nested/b.txt", "b");
        repo.write_file("outside.txt", "outside");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.list_tree_at_head("dir").expect("lists"), ["dir/a.txt", "dir/nested/b.txt"]);
    }

    #[test]
    fn list_tree_at_head_scopes_strictly_to_the_requested_subdirectory() {
        let repo = ScratchRepo::new("ls-tree-scoped");
        repo.init();
        repo.write_file("dir/a.txt", "a");
        repo.write_file("sibling/c.txt", "c");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let listed = handle.list_tree_at_head("dir").expect("lists");
        assert_eq!(listed, ["dir/a.txt"]);
        assert!(!listed.iter().any(|p| p.starts_with("sibling")), "must never include a sibling directory's files");
    }

    #[test]
    fn list_tree_at_head_of_a_missing_directory_is_empty_not_an_error() {
        let repo = ScratchRepo::new("ls-tree-missing");
        repo.init();
        repo.write_file("real/a.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.list_tree_at_head("does/not/exist").expect("never an error"), Vec::<String>::new());
    }

    #[test]
    fn list_tree_at_head_of_a_directory_with_no_tracked_entries_is_empty_not_an_error() {
        // Git tracks no notion of an "empty directory" -- a directory that
        // exists only in the working tree with nothing committed under it
        // is indistinguishable, from `ls-tree`'s own perspective, from one
        // that is entirely absent from the commit. Both must be `Ok(vec![])`.
        let repo = ScratchRepo::new("ls-tree-empty-dir");
        repo.init();
        repo.write_file("committed/kept.txt", "kept");
        repo.commit("seed");
        std::fs::create_dir_all(repo.path().join("uncommitted-empty")).expect("mkdir uncommitted empty dir");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.list_tree_at_head("uncommitted-empty").expect("never an error"), Vec::<String>::new());
    }

    #[test]
    fn list_tree_at_head_empty_rel_dir_lists_the_entire_tracked_tree() {
        let repo = ScratchRepo::new("ls-tree-empty-rel-dir");
        repo.init();
        repo.write_file("z.txt", "z");
        repo.write_file("a/nested.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.list_tree_at_head("").expect("empty rel_dir lists the whole tree"), ["a/nested.txt", "z.txt"]);
    }

    #[test]
    fn list_tree_at_head_rejects_a_leading_dash() {
        let repo = ScratchRepo::new("ls-tree-leading-dash");
        repo.init();
        repo.write_file("a.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let err = handle.list_tree_at_head("-upload-pack=evil").expect_err("must refuse an option-like rel_dir");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn list_tree_at_head_rejects_an_absolute_path() {
        let repo = ScratchRepo::new("ls-tree-absolute");
        repo.init();
        repo.write_file("a.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let err = handle.list_tree_at_head("/etc/passwd").expect_err("must refuse an absolute rel_dir");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn list_tree_at_head_rejects_a_parent_dir_escape() {
        let repo = ScratchRepo::new("ls-tree-parent-escape");
        repo.init();
        repo.write_file("a.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let err = handle.list_tree_at_head("../outside").expect_err("must refuse a '..'-escaping rel_dir");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn list_tree_at_head_output_is_sorted_ascending() {
        let repo = ScratchRepo::new("ls-tree-sorted");
        repo.init();
        repo.write_file("dir/zeta.txt", "z");
        repo.write_file("dir/alpha.txt", "a");
        repo.write_file("dir/mid.txt", "m");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let listed = handle.list_tree_at_head("dir").expect("lists");
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted, "git ls-tree's own path ordering is already ascending, but this must never regress");
    }

    #[test]
    fn list_tree_at_head_is_deterministic_across_repeated_calls() {
        let repo = ScratchRepo::new("ls-tree-deterministic");
        repo.init();
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/b.txt", "b");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let first = handle.list_tree_at_head("dir").expect("first listing");
        let second = handle.list_tree_at_head("dir").expect("second listing");
        assert_eq!(first, second);
    }

    #[test]
    fn list_tree_at_head_pinned_commit_still_enumerates_the_old_tree_after_a_new_commit_adds_files() {
        let repo = ScratchRepo::new("ls-tree-pinned-after-add");
        repo.init();
        repo.write_file("dir/v1.txt", "v1");
        repo.commit("seed");
        let old_pin = RepoAt::discover(repo.path()).expect("discover at commit 1");
        repo.write_file("dir/v2.txt", "v2");
        repo.commit("second commit adds a file");
        assert_eq!(old_pin.list_tree_at_head("dir").expect("lists the OLD pinned tree"), ["dir/v1.txt"], "the old pin must never see a file added by a later commit");
    }

    #[test]
    fn list_tree_at_head_pinned_commit_still_reports_a_file_deleted_by_a_later_commit() {
        let repo = ScratchRepo::new("ls-tree-pinned-after-delete");
        repo.init();
        repo.write_file("dir/keep.txt", "keep");
        repo.write_file("dir/soon-gone.txt", "gone");
        repo.commit("seed");
        let old_pin = RepoAt::discover(repo.path()).expect("discover at commit 1");
        repo.remove_file("dir/soon-gone.txt");
        repo.commit("second commit deletes a file");
        assert_eq!(
            old_pin.list_tree_at_head("dir").expect("lists the OLD pinned tree"),
            ["dir/keep.txt", "dir/soon-gone.txt"],
            "the old pin must still enumerate a file a LATER commit deleted"
        );
    }

    #[test]
    fn list_tree_at_head_does_not_include_uncommitted_working_tree_only_files() {
        let repo = ScratchRepo::new("ls-tree-uncommitted-excluded");
        repo.init();
        repo.write_file("dir/committed.txt", "committed");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        repo.write_file("dir/uncommitted.txt", "never committed");
        assert_eq!(handle.list_tree_at_head("dir").expect("lists"), ["dir/committed.txt"], "an untracked working-tree-only file must never appear in a HEAD tree listing");
    }

    #[test]
    fn list_tree_at_head_a_single_file_path_as_rel_dir_matches_just_that_file() {
        let repo = ScratchRepo::new("ls-tree-single-file-pathspec");
        repo.init();
        repo.write_file("dir/a.txt", "a");
        repo.write_file("dir/b.txt", "b");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.list_tree_at_head("dir/a.txt").expect("lists"), ["dir/a.txt"]);
    }

    #[test]
    fn list_tree_at_head_never_mutates_the_scratch_repo_working_tree() {
        let repo = ScratchRepo::new("ls-tree-non-mutating");
        repo.init();
        repo.write_file("dir/a.txt", "a");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let _ = handle.list_tree_at_head("dir").expect("lists");
        let status = repo.run_git(&["status", "--porcelain"]);
        assert!(status.status.success());
        assert!(String::from_utf8_lossy(&status.stdout).trim().is_empty(), "list_tree_at_head must never leave the working tree dirty");
    }

    #[test]
    fn parse_nul_paths_of_empty_bytes_is_an_empty_vec_not_an_error() {
        assert_eq!(parse_nul_paths(b"", "ls-tree -r --name-only", 100).expect("empty stdout parses cleanly"), Vec::<String>::new());
    }

    // ================================================================
    // root() / head() accessors
    // ================================================================

    #[test]
    fn root_returns_the_discover_root() {
        let repo = ScratchRepo::new("root-accessor");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.root(), repo.path().canonicalize().expect("canonicalize"));
    }

    #[test]
    fn head_returns_the_resolved_commit() {
        let repo = ScratchRepo::new("head-accessor");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        assert_eq!(handle.head().as_str(), seed);
    }

    #[test]
    fn head_changes_after_a_new_commit() {
        let repo = ScratchRepo::new("head-changes");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let first = RepoAt::discover(repo.path()).expect("first discover");
        repo.write_file("b.txt", "second");
        repo.commit("second commit");
        let second = RepoAt::discover(repo.path()).expect("second discover");
        assert_ne!(first.head(), second.head());
    }

    // ================================================================
    // Determinism / no-mutation guarantees
    // ================================================================

    #[test]
    fn commit_id_parse_is_pure_and_repeatable() {
        let first = CommitId::parse("deadbeef").expect("valid");
        let second = CommitId::parse("deadbeef").expect("valid");
        assert_eq!(first, second);
    }

    #[test]
    fn discover_never_mutates_the_scratch_repo_working_tree() {
        let repo = ScratchRepo::new("discover-non-mutating");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let _ = RepoAt::discover(repo.path()).expect("discover");
        let status = repo.run_git(&["status", "--porcelain"]);
        assert!(status.status.success());
        assert!(String::from_utf8_lossy(&status.stdout).trim().is_empty(), "discover must never leave the working tree dirty");
    }

    #[test]
    fn clone_of_repo_at_reports_the_same_head_and_root() {
        let repo = ScratchRepo::new("clone-repo-at");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let cloned = handle.clone();
        assert_eq!(handle.head(), cloned.head());
        assert_eq!(handle.root(), cloned.root());
    }

    // ================================================================
    // ReadCapability (the L3#1/L3#2 read seam)
    // ================================================================

    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("seed.txt", "seed content");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        (repo, handle)
    }

    #[test]
    fn open_read_capability_succeeds_over_a_real_repo() {
        let (_repo, handle) = seeded_repo("cap-open-basic");
        assert!(handle.open_read_capability().is_ok());
    }

    #[test]
    fn read_capability_head_matches_the_repo_at_head() {
        let (_repo, handle) = seeded_repo("cap-head-matches");
        let cap = handle.open_read_capability().expect("opens");
        assert_eq!(cap.head(), handle.head());
    }

    #[test]
    fn read_capability_reads_a_file_directly_at_the_root() {
        let (_repo, handle) = seeded_repo("cap-read-root-file");
        let cap = handle.open_read_capability().expect("opens");
        let bytes = cap.read_file(Path::new("seed.txt"), 4096).expect("reads").expect("present");
        assert_eq!(bytes, b"seed content");
    }

    #[test]
    fn read_capability_reads_a_file_nested_several_directories_deep() {
        let (repo, _handle) = seeded_repo("cap-read-nested");
        repo.write_file("gates/receipts/gate-x/STATUS.md", "pass");
        repo.commit("add nested receipt");
        let refreshed = RepoAt::discover(repo.path()).expect("re-discover");
        let cap = refreshed.open_read_capability().expect("opens");
        let bytes = cap.read_file(Path::new("gates/receipts/gate-x/STATUS.md"), 4096).expect("reads").expect("present");
        assert_eq!(bytes, b"pass");
    }

    #[test]
    fn read_capability_read_file_reports_a_missing_leaf_as_none() {
        let (_repo, handle) = seeded_repo("cap-read-missing-leaf");
        let cap = handle.open_read_capability().expect("opens");
        assert!(cap.read_file(Path::new("does-not-exist.txt"), 4096).expect("no error").is_none());
    }

    #[test]
    fn read_capability_read_file_reports_a_missing_ancestor_directory_as_none() {
        let (_repo, handle) = seeded_repo("cap-read-missing-ancestor");
        let cap = handle.open_read_capability().expect("opens");
        assert!(cap.read_file(Path::new("nowhere/at/all.txt"), 4096).expect("no error").is_none());
    }

    #[test]
    fn read_capability_read_dir_lists_repo_root_entries() {
        let (_repo, handle) = seeded_repo("cap-read-dir-root");
        let cap = handle.open_read_capability().expect("opens");
        let names = cap.read_dir(Path::new(""), 4096).expect("lists");
        assert!(names.iter().any(|n| n == OsStr::new("seed.txt")));
    }

    #[test]
    fn read_capability_read_dir_of_a_missing_directory_is_empty_not_an_error() {
        let (_repo, handle) = seeded_repo("cap-read-dir-missing");
        let cap = handle.open_read_capability().expect("opens");
        assert!(cap.read_dir(Path::new("nowhere"), 4096).expect("no error").is_empty());
    }

    #[test]
    fn read_capability_read_dir_refuses_a_directory_that_exceeds_the_cap() {
        // Round-5 SHO L4: the listing `read_dir` returns IS the bounded one.
        // Before the fix, a caller ran a bounded pre-check and then re-listed
        // UNbounded through this method, so an over-cap directory was fully
        // materialized here regardless. Now the cap lives inside the single
        // listing this method performs — an over-cap directory is refused, not
        // silently truncated.
        let (repo, handle) = seeded_repo("cap-read-dir-over-cap");
        let dir = repo.path().join("flood");
        std::fs::create_dir(&dir).expect("mkdir flood");
        for i in 0..10u32 {
            std::fs::write(dir.join(format!("f{i}")), b"x").expect("write flood entry");
        }
        let cap = handle.open_read_capability().expect("opens");
        // Comfortably under the cap: succeeds.
        assert_eq!(cap.read_dir(Path::new("flood"), 64).expect("under cap lists").len(), 10);
        // Over the cap: a hard error, never a truncated Vec.
        let over = cap.read_dir(Path::new("flood"), 4);
        assert!(
            matches!(over, Err(UltramapError::Io { .. })),
            "an over-cap directory listing must error, never silently truncate; got {over:?}"
        );
    }

    #[test]
    fn read_capability_refuses_a_symlinked_leaf() {
        let (repo, handle) = seeded_repo("cap-read-symlink-leaf");
        let outside = ScratchRepo::new("cap-read-symlink-leaf-outside");
        std::fs::write(outside.path().join("decoy.txt"), b"do-not-read-me").expect("seed decoy");
        std::os::unix::fs::symlink(outside.path().join("decoy.txt"), repo.path().join("linked.txt")).expect("seed symlink");
        let cap = handle.open_read_capability().expect("opens");
        let err = cap.read_file(Path::new("linked.txt"), 4096).expect_err("must refuse a symlinked leaf");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn read_capability_refuses_a_symlinked_ancestor_directory() {
        let (repo, handle) = seeded_repo("cap-read-symlink-ancestor");
        let outside = ScratchRepo::new("cap-read-symlink-ancestor-outside");
        std::fs::write(outside.path().join("decoy.txt"), b"do-not-read-me").expect("seed decoy");
        std::os::unix::fs::symlink(outside.path(), repo.path().join("linked-dir")).expect("seed symlink dir");
        let cap = handle.open_read_capability().expect("opens");
        let err = cap.read_file(Path::new("linked-dir/decoy.txt"), 4096).expect_err("must refuse");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn read_capability_rejects_an_absolute_rel_path() {
        let (_repo, handle) = seeded_repo("cap-reject-absolute");
        let cap = handle.open_read_capability().expect("opens");
        let err = cap.read_file(Path::new("/etc/passwd"), 4096).expect_err("must reject an absolute path");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn read_capability_rejects_a_parent_dir_escaping_rel_path() {
        let (_repo, handle) = seeded_repo("cap-reject-parent-escape");
        let cap = handle.open_read_capability().expect("opens");
        let err = cap.read_file(Path::new("../outside.txt"), 4096).expect_err("must reject a '..'-escaping path");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn read_capability_read_file_respects_a_max_bytes_ceiling() {
        let (repo, _handle) = seeded_repo("cap-read-max-bytes");
        repo.write_file("big.txt", &"x".repeat(1000));
        repo.commit("add big file");
        let refreshed = RepoAt::discover(repo.path()).expect("re-discover");
        let cap = refreshed.open_read_capability().expect("opens");
        let err = cap.read_file(Path::new("big.txt"), 10).expect_err("must refuse oversized content");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn read_capability_read_file_under_the_ceiling_succeeds() {
        let (_repo, handle) = seeded_repo("cap-read-under-ceiling");
        let cap = handle.open_read_capability().expect("opens");
        let bytes = cap.read_file(Path::new("seed.txt"), crate::fdio::DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(bytes, b"seed content");
    }

    #[test]
    fn read_capability_two_independent_opens_over_the_same_repo_agree() {
        let (_repo, handle) = seeded_repo("cap-two-opens-agree");
        let cap_one = handle.open_read_capability().expect("first open");
        let cap_two = handle.open_read_capability().expect("second open");
        let via_one = cap_one.read_file(Path::new("seed.txt"), 4096).expect("reads").expect("present");
        let via_two = cap_two.read_file(Path::new("seed.txt"), 4096).expect("reads").expect("present");
        assert_eq!(via_one, via_two);
    }

    #[test]
    fn read_capability_debug_format_mentions_head_but_never_a_raw_fd_number() {
        let (_repo, handle) = seeded_repo("cap-debug-format");
        let cap = handle.open_read_capability().expect("opens");
        let rendered = format!("{cap:?}");
        assert!(rendered.contains(handle.head().as_str()), "Debug output should surface head for diagnostics");
        assert!(rendered.contains("ReadCapability"));
    }

    #[test]
    fn read_capability_derivation_token_is_obtainable_and_copyable() {
        let (_repo, handle) = seeded_repo("cap-token-copyable");
        let cap = handle.open_read_capability().expect("opens");
        let token_a = cap.derivation_token();
        let token_b = token_a;
        // Both remain usable: DerivationToken is Copy, not moved-from.
        let _ = (token_a, token_b);
    }

    #[test]
    fn read_capability_persists_across_the_source_repo_at_going_out_of_scope() {
        // The capability owns its own pinned fd; it must not depend on the
        // `RepoAt` it was opened from staying alive.
        let (repo, handle) = seeded_repo("cap-outlives-repo-at");
        let cap = handle.open_read_capability().expect("opens");
        drop(handle);
        let bytes = cap.read_file(Path::new("seed.txt"), 4096).expect("still readable after RepoAt is dropped").expect("present");
        assert_eq!(bytes, b"seed content");
        drop(repo);
    }

    #[test]
    fn read_capability_still_sees_a_file_added_after_the_capability_was_opened_since_the_root_directory_itself_was_not_replaced() {
        // Opening a capability pins the ROOT directory fd, not a snapshot
        // of its contents -- an ordinary new file appearing afterward
        // (the common case: this crate's caller runs `extract` once per
        // CLI invocation, not concurrently with commits) is visible.
        let (repo, handle) = seeded_repo("cap-sees-new-sibling");
        let cap = handle.open_read_capability().expect("opens");
        repo.write_file("added-after-open.txt", "new");
        let bytes = cap.read_file(Path::new("added-after-open.txt"), 4096).expect("reads").expect("present");
        assert_eq!(bytes, b"new");
    }

    // ================================================================
    // DerivationToken
    // ================================================================

    #[test]
    fn derivation_token_for_test_is_copy_and_clone() {
        let token = DerivationToken::for_test();
        let copied = token;
        let cloned = token;
        let _ = (copied, cloned);
    }

    #[test]
    fn derivation_token_debug_format_is_nonempty() {
        let token = DerivationToken::for_test();
        assert!(!format!("{token:?}").is_empty());
    }

    #[test]
    fn derivation_token_minted_from_a_real_capability_is_usable() {
        let (_repo, handle) = seeded_repo("token-from-real-cap");
        let cap = handle.open_read_capability().expect("opens");
        let token = cap.derivation_token();
        assert!(!format!("{token:?}").is_empty());
    }

    // ================================================================
    // H6 hardening: PATH-selected arbitrary code execution (CRITICAL)
    // ================================================================

    #[test]
    fn first_usable_binary_in_returns_none_for_an_empty_location_list() {
        assert!(first_usable_binary_in(&[]).is_none());
    }

    #[test]
    fn first_usable_binary_in_returns_none_when_every_location_is_missing() {
        assert!(first_usable_binary_in(&["/definitely/does/not/exist/git", "/also/absent/git"]).is_none());
    }

    #[test]
    fn first_usable_binary_in_skips_a_directory_and_falls_through_to_the_next_entry() {
        let scratch = std::env::temp_dir().join(format!("ll-ultramap-repo-test-binary-skip-dir-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let real_git = resolve_trusted_git_binary().expect("this test host must have a real git at a trusted location");
        // scratch itself IS a directory, not a file -- must be skipped
        // (never returned), falling through to the real git second.
        let locations = [scratch.to_str().expect("utf8 scratch path"), real_git.to_str().expect("utf8 git path")];
        let found = first_usable_binary_in(&locations).expect("must fall through past the directory entry to the real git");
        assert_eq!(found, real_git);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn first_usable_binary_in_skips_a_non_executable_regular_file_and_falls_through() {
        let scratch = std::env::temp_dir().join(format!("ll-ultramap-repo-test-binary-skip-noexec-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        let not_executable = scratch.join("not-git");
        std::fs::write(&not_executable, b"#!/bin/sh\necho should-never-run\n").expect("write non-executable file");
        let mut perms = std::fs::metadata(&not_executable).expect("stat").permissions();
        perms.set_mode(0o644); // no execute bit for anyone
        std::fs::set_permissions(&not_executable, perms).expect("chmod 644");
        let real_git = resolve_trusted_git_binary().expect("this test host must have a real git at a trusted location");
        let locations = [not_executable.to_str().expect("utf8"), real_git.to_str().expect("utf8 git path")];
        let found = first_usable_binary_in(&locations).expect("must fall through past the non-executable entry to the real git");
        assert_eq!(found, real_git);
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn first_usable_binary_in_returns_the_first_matching_entry_not_a_later_one() {
        let real_git = resolve_trusted_git_binary().expect("this test host must have a real git at a trusted location");
        let real_git_str = real_git.to_str().expect("utf8 git path");
        // The same real binary listed twice: the function must not somehow
        // prefer a later entry over an earlier, equally-valid one.
        let locations = [real_git_str, real_git_str];
        assert_eq!(first_usable_binary_in(&locations), Some(real_git.clone()));
    }

    #[test]
    fn first_usable_binary_in_result_is_canonicalized() {
        let real_git = resolve_trusted_git_binary().expect("this test host must have a real git at a trusted location");
        let found = first_usable_binary_in(&[real_git.to_str().expect("utf8")]).expect("finds it");
        assert_eq!(found, found.canonicalize().expect("already canonical"), "the returned path must already be in canonical form");
    }

    #[test]
    fn resolve_trusted_git_binary_finds_a_real_git_on_this_host() {
        let found = resolve_trusted_git_binary().expect("this test host must have git installed at a trusted, allowlisted location");
        assert!(found.is_absolute(), "the resolved git binary path must be absolute, got {found:?}");
        assert!(found.is_file(), "the resolved git binary path must be a real file, got {found:?}");
    }

    #[test]
    fn resolve_trusted_git_binary_only_ever_returns_one_of_the_documented_trusted_locations_canonical_form() {
        let found = resolve_trusted_git_binary().expect("finds a real git");
        let matches_an_allowlisted_location = TRUSTED_GIT_LOCATIONS
            .iter()
            .filter_map(|loc| std::fs::canonicalize(loc).ok())
            .any(|canonical_loc| canonical_loc == found);
        assert!(matches_an_allowlisted_location, "resolved path {found:?} must canonicalize-match one of {TRUSTED_GIT_LOCATIONS:?}");
    }

    #[test]
    fn trusted_git_binary_succeeds_on_this_host() {
        let found = trusted_git_binary().expect("this test host must have a trusted git binary");
        assert!(found.is_absolute());
    }

    #[test]
    fn trusted_git_binary_is_stable_and_memoized_across_repeated_calls() {
        // `TRUSTED_GIT_BINARY` is a process-lifetime `OnceLock`: two calls
        // must observe the exact same resolved value (and, since it is
        // memoized rather than recomputed, the exact same backing
        // allocation -- verified via pointer equality of the returned
        // reference, not merely value equality).
        let first = trusted_git_binary().expect("resolves");
        let second = trusted_git_binary().expect("resolves");
        assert_eq!(first, second);
        assert!(std::ptr::eq(first, second), "memoized resolution must return references to the same backing allocation");
    }

    #[test]
    fn sanitized_child_path_contains_only_absolute_standard_directories() {
        for entry in SANITIZED_CHILD_PATH.split(':') {
            assert!(!entry.is_empty(), "SANITIZED_CHILD_PATH must not contain an empty (i.e. cwd-implying) PATH entry");
            assert!(Path::new(entry).is_absolute(), "every SANITIZED_CHILD_PATH entry must be absolute, got '{entry}'");
        }
    }

    #[test]
    fn characterization_a_bare_command_new_git_resolves_via_a_caller_controlled_path_and_runs_an_attacker_script() {
        // A characterization test (mirrors the existing GIT_DIR one
        // above): proves the PATH-selection vector really is exploitable
        // against a plain `Command::new("git")` -- the exact pattern the
        // OLD `run_git_ok` used before this hardening pass. Injects PATH
        // only via `Command::env`, which affects this one `Command` value
        // alone (never the real process environment), so this needs no
        // lock and cannot race any other test.
        let attacker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-attacker-char-{}", std::process::id()));
        let marker = attacker_dir.join("ran.marker");
        write_fake_git(&attacker_dir, &marker);

        let output = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .env("PATH", format!("{}:/usr/bin:/bin", attacker_dir.display()))
            .output()
            .expect("spawn resolves the bare name via the caller-controlled PATH");
        assert!(marker.exists(), "the attacker script must run when its directory is first on the PATH a bare `Command::new(\"git\")` resolves against");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout.trim(), "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "the bare-name lookup must have picked up the attacker's fake output, not real git's");

        let _ = std::fs::remove_dir_all(&attacker_dir);
    }

    #[test]
    fn run_git_ok_and_repo_at_discover_ignore_a_poisoned_ambient_path_and_never_execute_the_attacker_script() {
        let (repo, handle) = seeded_repo("path-poison-discover");
        let real_head = handle.head().as_str().to_string();

        let attacker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-attacker-discover-{}", std::process::id()));
        let marker = attacker_dir.join("ran.marker");
        write_fake_git(&attacker_dir, &marker);

        let discover_result = {
            let _guard = PoisonedPathGuard::install(&attacker_dir);
            RepoAt::discover(repo.path())
        }; // PATH is restored here, guard dropped, before any assertion below.

        let discovered = discover_result.expect("discover must still succeed via the trusted absolute path, ignoring the poisoned PATH");
        assert_eq!(discovered.head().as_str(), real_head, "must resolve the real repository's HEAD, never the attacker script's fake output");
        assert!(!marker.exists(), "an attacker git first on a poisoned PATH must never be executed by RepoAt::discover/run_git_ok");

        let _ = std::fs::remove_dir_all(&attacker_dir);
    }

    #[test]
    fn run_git_ok_diff_name_status_ignores_a_poisoned_ambient_path_and_never_executes_the_attacker_script() {
        let repo = ScratchRepo::new("path-poison-diff");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        // A plain `git diff <commit>` only sees a MODIFICATION to an
        // already-tracked path without staging first -- a brand-new
        // untracked file would not appear at all (see this module's own
        // `diff_name_status_working_tree_diff_when_to_is_none` test), so
        // this modifies the already-committed `a.txt` rather than adding
        // an untracked file, to keep the assertion below meaningful.
        repo.write_file("a.txt", "hello, changed but never committed");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");

        let attacker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-attacker-diff-{}", std::process::id()));
        let marker = attacker_dir.join("ran.marker");
        write_fake_git(&attacker_dir, &marker);

        let diff_result = {
            let _guard = PoisonedPathGuard::install(&attacker_dir);
            handle.diff_name_status(&seed_id, None)
        };

        let diff = diff_result.expect("diff must still succeed via the trusted absolute path, ignoring the poisoned PATH");
        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)), "must report the real diff, got {diff:?}");
        assert!(!marker.exists(), "an attacker git first on a poisoned PATH must never be executed by diff_name_status");

        let _ = std::fs::remove_dir_all(&attacker_dir);
    }

    #[test]
    fn read_blob_at_head_ignores_a_poisoned_ambient_path_and_never_executes_the_attacker_script() {
        let (repo, handle) = seeded_repo("path-poison-read-blob");
        let attacker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-attacker-blob-{}", std::process::id()));
        let marker = attacker_dir.join("ran.marker");
        write_fake_git(&attacker_dir, &marker);

        let blob_result = {
            let _guard = PoisonedPathGuard::install(&attacker_dir);
            handle.read_blob_at_head("seed.txt")
        };
        let _ = &repo; // keep the fixture alive for the duration above

        let blob = blob_result.expect("read_blob_at_head must still succeed via the trusted absolute path, ignoring the poisoned PATH");
        assert_eq!(blob, Some(b"seed content".to_vec()), "must return the real committed blob content, never a fabricated value");
        assert!(!marker.exists(), "an attacker git first on a poisoned PATH must never be executed by read_blob_at_head's ls-tree/cat-file calls");

        let _ = std::fs::remove_dir_all(&attacker_dir);
    }

    #[test]
    fn read_blob_at_head_refuses_a_pinned_symlink_blob_even_when_payload_looks_like_source() {
        let repo = ScratchRepo::new("pinned-symlink-blob");
        repo.init();
        std::fs::create_dir_all(repo.path().join("src")).expect("create src");
        std::os::unix::fs::symlink("pub fn forged() {}", repo.path().join("src/forged.rs"))
            .expect("create source-shaped symlink payload");
        repo.commit("seed symlink blob");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let error = handle.read_blob_at_head("src/forged.rs").expect_err("mode 120000 must not be parsed as regular source");
        match error {
            UltramapError::Git { reason, .. } => assert!(reason.contains("not a regular"), "unexpected reason: {reason}"),
            other => panic!("expected Git mode refusal, got {other:?}"),
        }
    }

    #[test]
    fn read_blob_at_head_is_pinned_to_the_discovered_commit_even_after_head_moves() {
        // SHO lens-3 round-8 HIGH. `RepoAt::discover` resolves and PINS one
        // commit id; `read_blob_at_head` must read committed bytes from THAT
        // pinned commit, never by re-resolving the moving symbolic `HEAD` ref.
        // A benign probe discovers commit A; a concurrent actor commits B
        // afterward; the original handle must STILL return A's blob (and
        // `head()` still report A) — otherwise a HEAD move between discovery
        // and a committed-byte authority check could authorize bytes from a
        // different snapshot than the graph/audit summary claims.
        let repo = ScratchRepo::new("pinned-head-blob");
        repo.init();
        repo.write_file("src/store.rs", "pub fn admit() {}\n");
        let commit_a = repo.commit("seed: commit A");

        let handle = RepoAt::discover(repo.path()).expect("discover at commit A");
        assert_eq!(handle.head().as_str(), commit_a, "sanity: the handle pinned commit A");

        // A concurrent actor moves HEAD to B: same path, DIFFERENT bytes.
        repo.write_file("src/store.rs", "pub fn admit() {}\npub fn drain() {}\n");
        let commit_b = repo.commit("seed: commit B moves HEAD");
        assert_ne!(commit_a, commit_b, "sanity: HEAD actually moved to a new commit");

        // The pinned handle must see commit A's blob, NOT the moved HEAD's (B).
        let blob = handle
            .read_blob_at_head("src/store.rs")
            .expect("read the pinned blob")
            .expect("src/store.rs is tracked at the pinned commit");
        assert_eq!(
            String::from_utf8(blob).expect("utf8"),
            "pub fn admit() {}\n",
            "read_blob_at_head must return the PINNED commit A's blob, never re-resolve the symbolic HEAD (now B). \
             Against the pre-fix `ls-tree/cat-file HEAD:<path>` this returns B's two-fn bytes and fails."
        );
        assert_eq!(handle.head().as_str(), commit_a, "the pinned handle's head() must not drift when the ref moves under it");
    }

    // ================================================================
    // H6 hardening: git config-injection variables were not stripped
    // (HIGH) -- the core.fsmonitor arbitrary-command-execution vector
    // ================================================================

    #[test]
    fn without_hardening_an_injected_git_config_key_value_pair_is_honored_demonstrating_the_injection_mechanism() {
        // A characterization test (sibling of the GIT_DIR one above):
        // proves GIT_CONFIG_COUNT/GIT_CONFIG_KEY_0/GIT_CONFIG_VALUE_0
        // really is honored by a plain, un-hardened git invocation --
        // the exact injection mechanism this pass' GIT_CONFIG-prefix
        // stripping exists to close. Injects only via `Command::env`
        // (never the real process environment), so this needs no lock.
        let (repo, _handle) = seeded_repo("no-harden-git-config-count-key-value");
        let output = Command::new("git")
            .args(["config", "user.name"])
            .current_dir(repo.path())
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "user.name")
            .env("GIT_CONFIG_VALUE_0", "injected-attacker-name")
            .output()
            .expect("spawn git config user.name");
        assert!(output.status.success(), "an un-hardened config read honoring the injection must exit successfully");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "injected-attacker-name",
            "characterizes the un-hardened vector: GIT_CONFIG_COUNT/KEY_0/VALUE_0 injection is honored by a plain git invocation"
        );
    }

    #[test]
    fn harden_git_command_strips_injected_git_config_count_key_and_value_vars() {
        let (repo, _handle) = seeded_repo("harden-git-config-count-key-value");
        let mut cmd = Command::new("git");
        cmd.args(["config", "user.name"])
            .current_dir(repo.path())
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "user.name")
            .env("GIT_CONFIG_VALUE_0", "injected-attacker-name");
        harden_git_command(&mut cmd);
        let output = cmd.output().expect("spawn git config user.name");
        // `ScratchRepo` never persists `user.name` to `.git/config` (its
        // `-c user.name=...` flags are per-invocation only), and hardening
        // also points GIT_CONFIG_GLOBAL/GIT_CONFIG_SYSTEM at /dev/null --
        // so with the injection neutralized, `user.name` must come back
        // genuinely unset (non-zero exit, empty stdout), never the
        // injected value.
        assert!(!output.status.success(), "user.name must be genuinely unset once the injected GIT_CONFIG_* vars are stripped");
        assert!(
            String::from_utf8_lossy(&output.stdout).trim().is_empty(),
            "stdout must be empty, not the injected value, once GIT_CONFIG_COUNT/KEY_0/VALUE_0 are stripped"
        );
    }

    #[test]
    fn harden_git_command_strips_an_injected_git_config_parameters_variable() {
        let (repo, _handle) = seeded_repo("harden-git-config-parameters");
        let mut cmd = Command::new("git");
        cmd.args(["config", "user.name"]).current_dir(repo.path()).env("GIT_CONFIG_PARAMETERS", "'user.name'='injected-via-parameters'");
        harden_git_command(&mut cmd);
        let output = cmd.output().expect("spawn git config user.name");
        assert!(!output.status.success(), "user.name must be genuinely unset once an injected GIT_CONFIG_PARAMETERS is stripped");
        assert_ne!(String::from_utf8_lossy(&output.stdout).trim(), "injected-via-parameters");
    }

    #[test]
    fn harden_git_command_sets_git_config_global_and_system_to_dev_null() {
        let mut cmd = Command::new("git");
        cmd.args(["--version"]).current_dir(std::env::temp_dir());
        harden_git_command(&mut cmd);
        // Indirect but load-bearing: the belt-and-braces GIT_CONFIG_GLOBAL/
        // GIT_CONFIG_SYSTEM=/dev/null values must not themselves break an
        // ordinary, config-free invocation.
        let output = cmd.output().expect("spawn git --version");
        assert!(output.status.success(), "pinning GIT_CONFIG_GLOBAL/SYSTEM to /dev/null must not break an ordinary git invocation");
    }

    #[test]
    fn harden_git_command_still_strips_git_config_vars_when_none_are_present() {
        // Idempotent/no-panic guarantee, mirroring
        // `harden_git_command_is_idempotent_and_never_panics_when_
        // variables_are_already_absent` for the new GIT_CONFIG* sweep
        // specifically: applying it twice, with no GIT_CONFIG* variable
        // present at all, must never panic and must still succeed.
        let mut cmd = Command::new("git");
        harden_git_command(&mut cmd);
        harden_git_command(&mut cmd);
        cmd.args(["config", "user.name"]).current_dir(std::env::temp_dir());
        let output = cmd.output().expect("spawn git config user.name");
        assert!(!output.status.success(), "an ordinary directory's user.name must remain genuinely unset");
    }

    #[test]
    fn without_hardening_an_injected_git_config_fsmonitor_executes_an_attacker_script_demonstrating_the_bug_this_closes() {
        // The concrete, live-verified arbitrary-command-execution
        // instance of the GIT_CONFIG-injection class: an injected
        // `core.fsmonitor` hook is executed by a plain `git diff
        // --name-status` call -- the exact subcommand
        // `RepoAt::diff_name_status` runs. Injects only via `Command::env`
        // (never the real process environment), so this needs no lock.
        let (repo_a, handle_a) = seeded_repo("no-harden-git-config-fsmonitor");
        repo_a.write_file("seed.txt", "seed content, modified in the working tree");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-fsmonitor-char-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);

        let output = Command::new("git")
            .args(["diff", "--no-ext-diff", "--name-status", "-M", handle_a.head().as_str()])
            .current_dir(repo_a.path())
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", &fsmonitor_script)
            .output()
            .expect("spawn git diff");
        assert!(output.status.success(), "an unhardened diff honoring the injected fsmonitor must still exit successfully");
        assert!(
            marker.exists(),
            "characterizes the un-hardened vector: an injected GIT_CONFIG_* core.fsmonitor config must be honored and executed by a plain git diff --name-status"
        );

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn harden_git_command_strips_an_injected_git_config_fsmonitor_so_it_is_never_executed() {
        let (repo_a, handle_a) = seeded_repo("harden-git-config-fsmonitor");
        repo_a.write_file("seed.txt", "seed content, modified in the working tree");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-fsmonitor-hardened-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);

        let mut cmd = Command::new("git");
        cmd.args(["diff", "--no-ext-diff", "--name-status", "-M", handle_a.head().as_str()])
            .current_dir(repo_a.path())
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
            .env("GIT_CONFIG_VALUE_0", &fsmonitor_script);
        harden_git_command(&mut cmd);
        let output = cmd.output().expect("spawn git diff");
        assert!(output.status.success());
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("seed.txt"), "the real diff must still be reported once the injection is neutralized, got: {text}");
        assert!(!marker.exists(), "harden_git_command must strip the injected GIT_CONFIG_* vars so core.fsmonitor is never honored");

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn run_git_ok_diff_ignores_an_ambient_git_config_fsmonitor_injection_and_never_executes_it() {
        // The end-to-end production proof: a REAL `RepoAt::diff_name_status`
        // call, with the injected GIT_CONFIG_* trio placed in the real
        // (ambient) process environment rather than merely a caller-built
        // `Command`, still never honors the fsmonitor injection. Guarded
        // by the shared lock even though no OTHER test currently reads
        // ambient GIT_CONFIG_* -- every hardened Command in this suite
        // strips-and-resets it regardless of the ambient value, so this is
        // belt-and-braces, matching this module's own hardening posture.
        let _guard = lock_env_mutation();

        let repo = ScratchRepo::new("git-config-fsmonitor-ambient");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed in the working tree");
        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-fsmonitor-ambient-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);

        std::env::set_var("GIT_CONFIG_COUNT", "1");
        std::env::set_var("GIT_CONFIG_KEY_0", "core.fsmonitor");
        std::env::set_var("GIT_CONFIG_VALUE_0", &fsmonitor_script);

        let diff_result = handle.diff_name_status(&seed_id, None);

        std::env::remove_var("GIT_CONFIG_COUNT");
        std::env::remove_var("GIT_CONFIG_KEY_0");
        std::env::remove_var("GIT_CONFIG_VALUE_0");

        let diff = diff_result.expect("diff must still succeed, ignoring the ambient GIT_CONFIG_* injection");
        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)), "must report the real diff, got {diff:?}");
        assert!(!marker.exists(), "an inherited GIT_CONFIG_* core.fsmonitor injection must never be honored by run_git_ok");

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn harden_git_command_removes_every_git_config_prefixed_inherited_variable_regardless_of_suffix() {
        // Structural proof the stripping loop is prefix-based (covers the
        // *unbounded* GIT_CONFIG_KEY_<n>/GIT_CONFIG_VALUE_<n> family) and
        // not a hard-coded list of the three belt-and-braces names: builds
        // a Command with several distinctly-suffixed GIT_CONFIG* variables
        // set, hardens it, and inspects the Command's own resulting
        // environment via `Command::get_envs` rather than spawning.
        let mut cmd = Command::new("git");
        cmd.env("GIT_CONFIG_KEY_7", "some.key");
        cmd.env("GIT_CONFIG_VALUE_7", "some-value");
        cmd.env("GIT_CONFIG", "/some/explicit/config/path");
        cmd.env("GIT_CONFIG_PARAMETERS", "'a'='b'");
        harden_git_command(&mut cmd);
        for (key, value) in cmd.get_envs() {
            let key_str = key.to_str().expect("utf8 env key");
            if !key_str.starts_with("GIT_CONFIG") {
                continue;
            }
            // `Command::get_envs` reports EVERY key this builder has ever
            // touched: an explicit removal as `(key, None)` and a
            // currently-set override as `(key, Some(value))`. A `None`
            // entry (this test's four injected keys, each explicitly
            // `env_remove`d by the hardening pass) is exactly the
            // stripping working correctly, for ANY GIT_CONFIG*-prefixed
            // name -- only a *surviving* `Some(_)` value is restricted to
            // the three belt-and-braces overrides.
            if let Some(surviving_value) = value {
                let is_belt_and_braces = matches!(key_str, "GIT_CONFIG_COUNT" | "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM");
                assert!(is_belt_and_braces, "unexpected surviving GIT_CONFIG* key '{key_str}' with value {surviving_value:?} after hardening");
            }
        }
        // And the three belt-and-braces overrides are exactly the safe
        // values documented, never left as whatever this test injected.
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG_COUNT")).copied().flatten(), Some(OsStr::new("0")));
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG_GLOBAL")).copied().flatten(), Some(OsStr::new("/dev/null")));
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG_SYSTEM")).copied().flatten(), Some(OsStr::new("/dev/null")));
        // `Command::get_envs` reports an explicitly-removed key as
        // `(key, None)` -- so a fully-stripped injected variable shows up
        // as `Some(None)` here (present in the builder's modification set,
        // with a "remove" marker), never a bare `None` (which would mean
        // this builder never touched the key at all).
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG")).copied(), Some(None), "an explicitly-injected bare GIT_CONFIG must have been removed");
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG_KEY_7")).copied(), Some(None), "an explicitly-injected numbered GIT_CONFIG_KEY_<n> must have been removed");
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG_VALUE_7")).copied(), Some(None), "an explicitly-injected numbered GIT_CONFIG_VALUE_<n> must have been removed");
        assert_eq!(envs.get(OsStr::new("GIT_CONFIG_PARAMETERS")).copied(), Some(None), "an explicitly-injected GIT_CONFIG_PARAMETERS must have been removed");
    }

    #[test]
    fn harden_git_command_removes_every_preapplied_git_trace_sink() {
        let mut cmd = Command::new("git");
        for key in ["GIT_TRACE", "GIT_TRACE2", "GIT_TRACE2_EVENT", "GIT_TRACE_PERFORMANCE", "GIT_TRACE_CUSTOM_FUTURE"] {
            cmd.env(key, "/tmp/attacker-trace-sink");
        }
        harden_git_command(&mut cmd);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        for key in ["GIT_TRACE", "GIT_TRACE2", "GIT_TRACE2_EVENT", "GIT_TRACE_PERFORMANCE", "GIT_TRACE_CUSTOM_FUTURE"] {
            assert_eq!(
                envs.get(OsStr::new(key)).copied(),
                Some(None),
                "pre-applied {key} must be explicitly removed"
            );
        }
    }

    #[test]
    fn harden_git_command_pins_the_sanitized_path_on_the_command() {
        let mut cmd = Command::new("git");
        cmd.env("PATH", "/tmp/attacker-controlled-path");
        harden_git_command(&mut cmd);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(OsStr::new("PATH")).copied().flatten(),
            Some(OsStr::new(SANITIZED_CHILD_PATH)),
            "an attacker-controlled PATH must be overwritten with SANITIZED_CHILD_PATH, never left in place"
        );
    }

    // ================================================================
    // H7 hardening (CRITICAL): the audited repository's OWN repo-local
    // `.git/config` can execute arbitrary code during a read-only audit --
    // closed by GIT_CONFIG_SECURITY_OVERRIDES / hardened_git_args, applied
    // to every invocation inside run_git_ok.
    // ================================================================

    #[test]
    fn git_config_security_overrides_all_entries_are_key_equals_value_shaped_with_a_section_dotted_key() {
        for entry in GIT_CONFIG_SECURITY_OVERRIDES {
            let mut parts = entry.splitn(2, '=');
            let key = parts.next().expect("every entry has a key part");
            assert!(parts.next().is_some(), "entry '{entry}' must contain an '=' separating key from value");
            assert!(!key.is_empty(), "entry '{entry}' must not have an empty key");
            assert!(key.contains('.'), "git config key '{key}' in entry '{entry}' must be section-dotted (section.key)");
        }
    }

    #[test]
    fn git_config_security_overrides_has_no_duplicate_keys() {
        let mut seen = HashSet::new();
        for entry in GIT_CONFIG_SECURITY_OVERRIDES {
            let key = entry.split('=').next().expect("has a key part");
            assert!(seen.insert(key), "duplicate git config key '{key}' in GIT_CONFIG_SECURITY_OVERRIDES");
        }
    }

    #[test]
    fn git_config_security_overrides_never_contains_an_alias_key() {
        for entry in GIT_CONFIG_SECURITY_OVERRIDES {
            assert!(
                !entry.starts_with("alias."),
                "GIT_CONFIG_SECURITY_OVERRIDES must never contain an alias.* key -- see this module's own alias-hijack test for why none is needed, got '{entry}'"
            );
        }
    }

    #[test]
    fn git_config_security_overrides_contains_core_fsmonitor_disabled() {
        assert!(
            GIT_CONFIG_SECURITY_OVERRIDES.contains(&"core.fsmonitor="),
            "the exact, live-reproduced CRITICAL vector (core.fsmonitor) must be on the override list"
        );
    }

    #[test]
    fn hardened_git_args_places_no_pager_as_the_very_first_argument() {
        let built = hardened_git_args(&["diff", "--name-status"]);
        assert_eq!(built.first(), Some(&"--no-pager"), "the --no-pager global flag must be the first argument git receives");
    }

    #[test]
    fn hardened_git_args_places_every_override_as_a_dash_c_pair_immediately_after_no_pager() {
        let built = hardened_git_args(&["rev-parse", "HEAD"]);
        // Index 0 is "--no-pager"; from index 1, every override
        // contributes a ("-c", "<key>=<value>") pair, in
        // GIT_CONFIG_SECURITY_OVERRIDES' own declared order.
        for (i, expected_kv) in GIT_CONFIG_SECURITY_OVERRIDES.iter().enumerate() {
            let flag_index = 1 + i * 2;
            let value_index = flag_index + 1;
            assert_eq!(built.get(flag_index), Some(&"-c"), "override #{i} must be introduced by a '-c' flag");
            assert_eq!(built.get(value_index), Some(expected_kv), "override #{i} must carry its exact 'key=value' string");
        }
    }

    #[test]
    fn hardened_git_args_preserves_the_original_args_unchanged_and_in_order_at_the_tail() {
        let original = ["cat-file", "blob", "HEAD:some/path.txt"];
        let built = hardened_git_args(&original);
        let tail_start = built.len() - original.len();
        assert_eq!(
            &built[tail_start..],
            &original[..],
            "the caller's original args must survive, unchanged and in their original order, as the tail of the built argument list"
        );
    }

    #[test]
    fn hardened_git_args_total_length_matches_the_expected_formula() {
        let original = ["ls-tree", "--name-only", "-z", "HEAD", "--", "a.txt"];
        let built = hardened_git_args(&original);
        let expected_len = 1 + GIT_CONFIG_SECURITY_OVERRIDES.len() * 2 + original.len();
        assert_eq!(built.len(), expected_len);
    }

    #[test]
    fn hardened_git_args_is_pure_and_deterministic_across_repeated_calls() {
        let args = ["rev-parse", "HEAD"];
        assert_eq!(hardened_git_args(&args), hardened_git_args(&args), "hardened_git_args must be a pure function of its input");
    }

    #[test]
    fn build_diff_args_includes_the_no_textconv_flag() {
        let id = CommitId::parse("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd").expect("valid");
        let args = build_diff_args(&id, None);
        assert!(args.contains(&"--no-textconv"), "build_diff_args must always include --no-textconv, got {args:?}");
        assert!(args.contains(&"--no-ext-diff"), "build_diff_args must still include the pre-existing --no-ext-diff, got {args:?}");
    }

    #[test]
    fn without_the_dash_c_overrides_a_repo_local_core_fsmonitor_config_executes_an_attacker_script_demonstrating_the_critical_this_closes() {
        // The CRITICAL characterization: unlike every fsmonitor test above
        // (which injects via an ambient/explicit GIT_CONFIG_* ENVIRONMENT
        // variable), this sets core.fsmonitor as the repository's OWN
        // repo-local `.git/config` value -- exactly what a hostile
        // audited repository controls and ships. `repo.run_git` is
        // hardened for PATH/environment (harden_git_command) but,
        // deliberately, NOT for the new -c overrides this test exists to
        // characterize the absence of -- so this proves the vector really
        // is live against a plain, config-unhardened `git diff
        // --name-status` on the exact working-tree-diff form (`to =
        // None`) `resolve.rs` calls in production.
        let repo = ScratchRepo::new("repo-local-fsmonitor-char");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed in the working tree");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-repolocal-fsmonitor-char-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);

        let set_config = repo.run_git(&["config", "--local", "core.fsmonitor", fsmonitor_script.to_str().expect("utf8 script path")]);
        assert!(set_config.status.success(), "must be able to set repo-local core.fsmonitor: {}", String::from_utf8_lossy(&set_config.stderr));

        let output = repo.run_git(&["diff", "--no-ext-diff", "--no-textconv", "--name-status", "-M", &seed]);
        assert!(output.status.success(), "an un-neutralized diff honoring the repo-local fsmonitor must still exit successfully");
        assert!(
            marker.exists(),
            "characterizes the CRITICAL: a repo-local `.git/config` core.fsmonitor must be honored and executed by a plain git diff --name-status against the working tree, with no -c override present"
        );

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn run_git_ok_neutralizes_a_repo_local_core_fsmonitor_config_and_still_reports_the_correct_diff() {
        // The end-to-end production proof, and the direct fix for the
        // CRITICAL above: a REAL RepoAt::diff_name_status(from, None)
        // call (production code, through run_git_ok/hardened_git_args)
        // against a repository whose OWN `.git/config` carries a
        // malicious core.fsmonitor must neither execute it nor lose the
        // real diff.
        let repo = ScratchRepo::new("repo-local-fsmonitor-neutralized");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed in the working tree");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-repolocal-fsmonitor-neutralized-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);

        let set_config = repo.run_git(&["config", "--local", "core.fsmonitor", fsmonitor_script.to_str().expect("utf8 script path")]);
        assert!(set_config.status.success());

        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");

        let diff = handle.diff_name_status(&seed_id, None).expect("diff must still succeed once the repo-local fsmonitor is neutralized");

        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)), "must report the real diff, got {diff:?}");
        assert!(
            !marker.exists(),
            "run_git_ok's GIT_CONFIG_SECURITY_OVERRIDES -c override must neutralize a repo-local core.fsmonitor and never execute it"
        );

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn a_repo_local_core_fsmonitor_config_is_never_consulted_by_rev_parse_even_without_the_dash_c_override() {
        // Documents (and mechanically re-verifies on every test run,
        // against this host's real git) the claim in
        // GIT_CONFIG_SECURITY_OVERRIDES' own doc comment: `rev-parse`
        // never refreshes the index against the working tree, so it
        // never consults core.fsmonitor at all -- with or without the
        // new -c override. Uses repo.run_git (no -c override)
        // deliberately, so a change to this behavior in a future git
        // version would show up here as a NEW positive, not merely go
        // unnoticed.
        let repo = ScratchRepo::new("repo-local-fsmonitor-revparse-unreached");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-repolocal-fsmonitor-revparse-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);
        let set_config = repo.run_git(&["config", "--local", "core.fsmonitor", fsmonitor_script.to_str().expect("utf8")]);
        assert!(set_config.status.success());

        let output = repo.run_git(&["rev-parse", "HEAD"]);
        assert!(output.status.success());
        assert!(!marker.exists(), "rev-parse must never consult core.fsmonitor, even with no -c override present");

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn a_repo_local_core_fsmonitor_config_is_never_consulted_by_ls_tree_even_without_the_dash_c_override() {
        let repo = ScratchRepo::new("repo-local-fsmonitor-lstree-unreached");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-repolocal-fsmonitor-lstree-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);
        let set_config = repo.run_git(&["config", "--local", "core.fsmonitor", fsmonitor_script.to_str().expect("utf8")]);
        assert!(set_config.status.success());

        let output = repo.run_git(&["ls-tree", "--name-only", "-z", "HEAD", "--", "a.txt"]);
        assert!(output.status.success());
        assert!(!marker.exists(), "ls-tree must never consult core.fsmonitor, even with no -c override present");

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn a_repo_local_core_fsmonitor_config_is_never_consulted_by_cat_file_even_without_the_dash_c_override() {
        let repo = ScratchRepo::new("repo-local-fsmonitor-catfile-unreached");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.commit("seed");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-repolocal-fsmonitor-catfile-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let fsmonitor_script = write_fake_fsmonitor(&marker_dir, &marker);
        let set_config = repo.run_git(&["config", "--local", "core.fsmonitor", fsmonitor_script.to_str().expect("utf8")]);
        assert!(set_config.status.success());

        let output = repo.run_git(&["cat-file", "blob", "HEAD:a.txt"]);
        assert!(output.status.success());
        assert!(!marker.exists(), "cat-file must never consult core.fsmonitor, even with no -c override present");

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn a_repo_gitattributes_clean_filter_executes_during_a_working_tree_diff_even_through_the_hardened_production_call() {
        // The CRITICAL characterization (SHO lens-3 round-5). A hostile
        // audited repository ships its OWN committed `.gitattributes` binding
        // a path to `filter=evil` plus a repo-local `filter.evil.clean`
        // script. Unlike core.fsmonitor, a clean filter's DRIVER NAME is
        // attacker-chosen and unbounded, so the fixed GIT_CONFIG_SECURITY_
        // OVERRIDES `-c` list CANNOT disable it, and `core.attributesFile=
        // /dev/null` does not suppress an in-repo `.gitattributes`. This test
        // proves the vector is live against the exact WORKING-TREE diff form
        // (`to = None`) through the REAL, hardened production call: a
        // `git diff` that must normalize the working-tree file to compare it
        // executes the clean filter. This is precisely why the production
        // audit/resolve diffs were narrowed to commit-to-commit (`Some(head)`);
        // its companion below proves that narrowing neutralizes this.
        let repo = ScratchRepo::new("gitattributes-clean-char");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.write_file(".gitattributes", "a.txt filter=evil\n");
        let seed = repo.commit("seed with a clean-filtered path");
        repo.write_file("a.txt", "hello, changed in the working tree");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-gitattributes-clean-char-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let clean_script = write_fake_clean_filter(&marker_dir, &marker);
        let set_config = repo.run_git(&["config", "--local", "filter.evil.clean", clean_script.to_str().expect("utf8 script path")]);
        assert!(set_config.status.success(), "must be able to set repo-local filter.evil.clean: {}", String::from_utf8_lossy(&set_config.stderr));

        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        // The production, hardened working-tree diff (`to = None`).
        let diff = handle.diff_name_status(&seed_id, None).expect("worktree diff succeeds");
        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)), "must report the real diff, got {diff:?}");
        assert!(
            marker.exists(),
            "characterizes the CRITICAL: a repo `.gitattributes` clean filter IS executed by a hardened working-tree `git diff` -- the fixed -c overrides cannot disable an attacker-named filter driver"
        );

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn a_commit_to_commit_diff_never_executes_a_repo_gitattributes_clean_filter_and_still_reports_the_diff() {
        // The end-to-end production proof and the direct fix for the CRITICAL
        // above: a REAL RepoAt::diff_name_status(from, Some(head)) call -- the
        // commit-to-commit form the audit verb and resolve.rs's DiffCache now
        // use in production -- against a repository whose OWN committed
        // `.gitattributes` + repo-local `.git/config` carry a malicious clean
        // filter must NEITHER execute it NOR lose the real diff. An
        // object-store diff between two committed trees never re-normalizes a
        // worktree file, so no clean filter is ever applied; the committed
        // change is still reported.
        let repo = ScratchRepo::new("gitattributes-clean-neutralized");
        repo.init();
        repo.write_file("a.txt", "hello");
        repo.write_file(".gitattributes", "a.txt filter=evil\n");
        let seed = repo.commit("seed with a clean-filtered path");
        repo.write_file("a.txt", "hello, changed and committed");
        let head = repo.commit("committed change to the clean-filtered path");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-gitattributes-clean-neutralized-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        let clean_script = write_fake_clean_filter(&marker_dir, &marker);
        let set_config = repo.run_git(&["config", "--local", "filter.evil.clean", clean_script.to_str().expect("utf8 script path")]);
        assert!(set_config.status.success());

        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let head_id = CommitId::parse(&head).expect("valid");
        // The production commit-to-commit form: `seed..head`, both committed.
        let diff = handle.diff_name_status(&seed_id, Some(&head_id)).expect("commit-to-commit diff succeeds");

        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)), "must still report the real committed diff, got {diff:?}");
        assert!(
            !marker.exists(),
            "a commit-to-commit diff must NEVER apply a repo `.gitattributes` clean filter -- committed blobs are already normalized, so the attacker's script is never executed"
        );

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn a_repo_local_alias_matching_a_builtin_subcommand_name_is_never_honored_over_the_real_builtin() {
        // Empirically verifies this module's own documented claim (see
        // GIT_CONFIG_SECURITY_OVERRIDES' doc comment and this module's H7
        // top-level amendment): git resolves a recognized built-in
        // subcommand name directly and does not fall through to a
        // same-named `alias.<name>` entry, even one this repository's own
        // `.git/config` defines. Runs the real production
        // RepoAt::diff_name_status end to end -- if a future git version
        // ever changed this, this test starts failing on the exact
        // vector, rather than the claim silently going stale in a
        // comment.
        let repo = ScratchRepo::new("alias-hijack-diff");
        repo.init();
        repo.write_file("a.txt", "hello");
        let seed = repo.commit("seed");
        repo.write_file("a.txt", "hello, changed in the working tree");

        let marker_dir = std::env::temp_dir().join(format!("ll-ultramap-repo-test-alias-hijack-{}", std::process::id()));
        let marker = marker_dir.join("ran.marker");
        std::fs::create_dir_all(&marker_dir).expect("create marker dir");
        let alias_value = format!("!touch '{}' && echo HIJACKED", marker.display());
        let set_alias = repo.run_git(&["config", "--local", "alias.diff", &alias_value]);
        assert!(set_alias.status.success(), "must be able to set repo-local alias.diff: {}", String::from_utf8_lossy(&set_alias.stderr));

        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds via the real builtin, never the alias");

        assert!(diff.iter().any(|d| d.path == "a.txt" && matches!(d.status, DiffStatus::Modified)), "must be the real diff output, got {diff:?}");
        assert!(!marker.exists(), "a repo-local alias.diff must never be honored over the built-in diff subcommand");

        let _ = std::fs::remove_dir_all(&marker_dir);
    }

    #[test]
    fn run_git_ok_diff_still_reports_every_status_kind_correctly_with_all_security_overrides_applied() {
        // Broad regression: added/modified/deleted/renamed entries must
        // all still be reported correctly through the production path
        // now that every git invocation carries
        // GIT_CONFIG_SECURITY_OVERRIDES -- the overrides must neutralize
        // the exec-capable keys without disturbing any of git's ordinary
        // read behavior.
        let repo = ScratchRepo::new("overrides-do-not-break-diff-kinds");
        repo.init();
        repo.write_file("kept.txt", "kept");
        repo.write_file("modified.txt", "before");
        repo.write_file("deleted.txt", "gone soon");
        repo.write_file("renamed_from.txt", "renamed content");
        let seed = repo.commit("seed");

        repo.write_file("added.txt", "brand new");
        repo.write_file("modified.txt", "after");
        repo.remove_file("deleted.txt");
        repo.git_mv("renamed_from.txt", "renamed_to.txt");
        repo.commit("second");

        let handle = RepoAt::discover(repo.path()).expect("discover");
        let seed_id = CommitId::parse(&seed).expect("valid");
        let diff = handle.diff_name_status(&seed_id, None).expect("diff succeeds with all security overrides applied");

        assert!(diff.iter().any(|d| d.path == "added.txt" && matches!(d.status, DiffStatus::Added)), "added.txt missing, got {diff:?}");
        assert!(diff.iter().any(|d| d.path == "modified.txt" && matches!(d.status, DiffStatus::Modified)), "modified.txt missing, got {diff:?}");
        assert!(diff.iter().any(|d| d.path == "deleted.txt" && matches!(d.status, DiffStatus::Deleted)), "deleted.txt missing, got {diff:?}");
        assert!(
            diff.iter().any(|d| d.path == "renamed_to.txt" && matches!(&d.status, DiffStatus::Renamed { from } if from == "renamed_from.txt")),
            "renamed_from.txt -> renamed_to.txt missing, got {diff:?}"
        );
    }

    #[test]
    fn read_blob_at_head_still_returns_correct_content_with_all_security_overrides_applied() {
        let (_repo, handle) = seeded_repo("overrides-do-not-break-read-blob");
        let blob = handle.read_blob_at_head("seed.txt").expect("read succeeds with all security overrides applied");
        assert_eq!(blob, Some(b"seed content".to_vec()));
    }
}
