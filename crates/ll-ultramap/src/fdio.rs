//! Net-new read-side fd-relative I/O.
//!
//! # Why this exists (the P6/P7 TOCTOU scar this crate refuses to repeat)
//!
//! Two prior LoomLattice phases (P6 `ll-cli::profiles::store`, P7
//! `ll-memory::fdio`) each shipped a naive design first: resolve a
//! caller-supplied directory/file PATH STRING fresh at every `fs::read_*`/
//! `fs::write` call. Both were later found, by a live cross-family security
//! judge, to be a classic check-then-use race: an attacker with local write
//! access to the path's ancestor chain (or the final leaf name) can swap a
//! plain component for a symlink in the window between "the path looked
//! safe" and "the read/write actually happened", redirecting the operation
//! onto an arbitrary file the caller never intended to touch. Both closed
//! the class the same way — pin every directory component ONCE via an
//! `openat(O_DIRECTORY | O_NOFOLLOW, ..)` chain, then resolve every
//! subsequent read against the already-open directory *file descriptor*
//! (an inode reference, immune to any later path-string swap), refusing a
//! symlink outright rather than following it.
//!
//! `ll-ultramap` extracts from the SAME habitat those two phases hardened
//! (source files, `just --dump` artifacts, runbook TOML/markdown, receipt
//! JSON, `docs/graph/graph.json`), so it inherits the identical trust
//! boundary and MUST inherit the identical discipline. This module is a
//! **net-new pattern-copy of the READ side only** of `ll-memory/src/fdio.rs`
//! (§7 of `DESIGN_ULTRAMAP_P0.md`): the mechanism is deliberately the same
//! shape, but every line here is authored fresh in this crate — `ll-memory`
//! stays frozen and untouched, its items are `pub(crate)` to itself so a
//! cross-crate `use` is impossible anyway, and this crate carries no
//! `ll-memory` dependency at all (see `Cargo.toml`).
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! Two findings from the live cross-family security review
//! (`state/ultramap/sho-p0-lens{1,3,4}-*.md`) landed here directly:
//!
//! - **No write syscall at all (L3#2).** The original draft retained a
//!   `create_missing: bool` parameter on the directory-chain opener,
//!   reaching `mkdirat` when set, "because P1's write-side extension might
//!   want to share the shape." Every P0 call site always passed `false`
//!   (documented as "P0 never writes"), but that was **convention, not
//!   impossibility** — a single flipped argument, or a careless new
//!   extractor, could actuate a mapped surface. `create_missing`/`mkdirat`
//!   are **deleted** below, not merely defaulted off:
//!   [`open_existing_dir_chain`] refuses a missing directory outright. P1's
//!   write side, if it ever lands, gets its own explicit, separately-leased
//!   creating primitive rather than inheriting a write path this crate
//!   never exercises.
//! - **Recursion by re-opened pathname (L1#3), fixed at its root cause.**
//!   [`open_dir_at`] is a new, `pub(crate)` single-component primitive:
//!   given an *already-open* parent directory fd and a child name, it opens
//!   exactly that child via `openat`, `O_NOFOLLOW`-guarded — never by
//!   reconstructing and re-walking a path string from a trusted anchor. A
//!   caller that needs to walk N levels chains N calls to this function,
//!   threading the previous level's [`OwnedFd`] forward, so a symlink
//!   swapped in for any already-visited ancestor after that ancestor was
//!   opened can never be traversed through on a later step. [`crate::repo`]'s
//!   `ReadCapability` (the read seam every P0 extractor now goes through)
//!   is built entirely on this primitive: it pins the repository root
//!   exactly once via [`open_existing_dir_chain`], then descends every
//!   subsequent repo-relative surface path one [`open_dir_at`] call at a
//!   time from that pinned root — the *same* discipline the P6/P7 scar this
//!   module's own header already describes, now applied to the multi-level
//!   descent case those two phases did not have to solve.
//! - **Bounded reads (L4#4).** [`read_file_no_follow`] previously called
//!   `read_to_end` with no cap: a single tracked multi-gigabyte file could
//!   exhaust process memory before any parse error fired. It now takes an
//!   explicit `max_bytes` ceiling and reads at most `max_bytes + 1` bytes
//!   (the classic "peek one byte past the limit" pattern): reading strictly
//!   more than `max_bytes` fails with [`FdIoError::TooLarge`] before the
//!   caller ever sees a fully-buffered oversized payload.
//! [`crate::repo::ReadCapability`] (a later fiber's extension of this
//! module's own `repo.rs` sibling) is the only production caller of every
//! primitive below; each of the five P0 extractors reaches these functions
//! exclusively through that capability, never a raw path.
//!
//! # Design
//!
//! [`open_existing_dir_chain`] walks a directory path component-by-component
//! from a trusted anchor (`/` for an absolute path, the process's current
//! directory for a relative one), threading one [`OwnedFd`] forward via
//! [`open_dir_at`] at every step; a symlink at any component — or a plain
//! file blocking a directory component, which the kernel reports with the
//! identical errno once `O_NOFOLLOW` is in play — is refused
//! ([`FdIoError::UnsafeTarget`]) rather than traversed. Once that chain is
//! pinned, [`read_file_no_follow`] and [`read_dir_names`] resolve every
//! subsequent leaf against the already-open directory fd, so an attacker
//! swapping the directory (or any ancestor) for a symlink AFTER the fd was
//! pinned cannot redirect anything already open. [`read_file_no_follow`]
//! reports a missing leaf as `Ok(None)` (a genuinely absent target is a
//! normal outcome, not an error the caller must handle specially) and
//! refuses a symlinked leaf outright. [`read_dir_names`] lists a
//! directory's entries by name only — it classifies nothing about any one
//! entry (a plain file, a subdirectory, and a symlinked leaf are all
//! returned identically); a caller that goes on to read one of those names
//! does so through [`read_file_no_follow`], which performs its own
//! refusal.
//!
//! # Cardinality DoS hardening: [`read_dir_names_capped`] (post-P0 pass)
//!
//! A live cross-family security review found a DoS class this module's own
//! [`read_dir_names`] left open: it pushes EVERY directory entry into an
//! unbounded `Vec<OsString>` until the directory itself is exhausted, with
//! no ceiling of its own -- every caller-side count check
//! (`crate::extract::receipt`'s per-gate `MAX_RECEIPT_FILES_PER_GATE` and
//! per-root `MAX_RECEIPT_GATES` ceilings, `crate::extract::code`'s
//! `MAX_TOTAL_CODE_FILES` ceiling) previously ran only AFTER
//! [`read_dir_names`] had already fully materialized the listing. A
//! directory carrying millions of entries -- attacker-controlled in
//! exactly the same way any other surface this crate reads is -- therefore
//! exhausts memory building that one `Vec` before any downstream cap ever
//! fires, identical in shape to the bytes-not-yet-bounded gap
//! [`read_file_no_follow`]'s own `max_bytes` ceiling (L4#4, described
//! above) already closed for file CONTENT. [`read_dir_names_capped`]
//! closes the same class for directory CARDINALITY: it stops enumerating
//! and refuses the INSTANT a `(max_entries + 1)`th real entry (excluding
//! `.`/`..`) is observed -- at most `max_entries` names are ever held in
//! memory at once (tighter even than [`read_file_no_follow`]'s own "peek
//! one unit past the limit" idiom, which buffers `max_bytes + 1` bytes
//! before refusing) -- never a silently truncated `Vec` capped at
//! `max_entries`: a truncated listing is indistinguishable from a
//! genuinely small one to every downstream caller, exactly the dangerous
//! outcome this crate's derive-never-store discipline forbids elsewhere (a
//! smaller result must never look like a clean one).
//!
//! [`read_dir_names`] itself is left completely unchanged --
//! [`crate::repo::ReadCapability::read_dir`] (`repo.rs`, a separate
//! fiber's frozen, out-of-lease surface for this hardening pass) still
//! calls it internally and cannot be edited here to grow a `max_entries`
//! parameter of its own. Every ll-ultramap directory enumeration over an
//! attacker-influenced path instead reaches [`read_dir_names_capped`]
//! DIRECTLY as its real security gate, in one of two shapes depending on
//! the caller: `crate::extract::code`'s and `crate::extract::runbook`'s own
//! fd-threaded listings use [`read_dir_names_capped`] as their ONLY listing
//! (the A4 F1 fix folded `runbook`'s two live-branch listings onto the capped
//! primitive; previously they were the ONE attacker-influenced ll-ultramap
//! enumeration that still reached the uncapped [`read_dir_names`]) (a full bypass of
//! `ReadCapability::read_dir`, mirroring that module's own pre-existing
//! fd-relative-only design — see that module's own top-of-file doc);
//! `crate::extract::receipt` instead runs [`read_dir_names_capped`] as a
//! bounded PRE-CHECK ahead of an unchanged `ReadCapability::read_dir` call
//! (a hostile, huge directory is refused at the pre-check, before
//! `read_dir` is ever reached; a legitimate, bounded one falls through to
//! `read_dir` for the actual listing, preserving that module's own
//! invariant that every datum it admits is read through the ONE sealed
//! `ReadCapability` surface — see that module's own "H5b-cardinality
//! hardening" doc section for the full rationale). `fdio.rs` exposes no
//! write path either way, so calling it directly carries no capability
//! risk `ReadCapability` itself does not already carry.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{open, openat, Dir, Mode, OFlags};
use rustix::io::Errno;

/// The default per-file read ceiling [`crate::repo::ReadCapability`] passes
/// to [`read_file_no_follow`] unless a caller has a documented reason to
/// pick a narrower one: 16 MiB comfortably covers any legitimate P0 surface
/// (a single Rust source file, a `just --dump` JSON artifact, a runbook
/// TOML/markdown document, a receipt JSON/`STATUS.md`, or
/// `docs/graph/graph.json`) while still bounding a single read's worst-case
/// memory footprint (L4#4).
pub(crate) const DEFAULT_MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

/// The single error type every fd-relative read in this module returns.
/// Deliberately narrower than [`crate::UltramapError`] — every extractor
/// maps this into its own public error variant (`Io`/`UnsafeTarget`) via a
/// small `match`, never a blanket `From`, so this module stays a pure
/// mechanism rather than a policy surface.
#[derive(Debug)]
pub(crate) enum FdIoError {
    /// A symlink was found where a plain directory/file was required and
    /// was refused rather than followed (see this module's own docs).
    UnsafeTarget {
        /// The path (for display only) whose entry was refused.
        path: String,
    },
    /// Any other read failure: a missing ancestor, permission denied, a
    /// plain file blocking a directory component that the kernel reported
    /// some other way, disk/device errors, ...
    Io {
        /// The path (for display only) the failing operation concerned.
        path: String,
        /// A human-readable reason rendered from the underlying `Errno`.
        reason: String,
        /// The underlying failure's [`std::io::ErrorKind`], kept alongside
        /// `reason` so a caller can distinguish "the target does not exist"
        /// (`ErrorKind::NotFound`, i.e. `ENOENT`, via [`FdIoError::is_not_found`])
        /// from every OTHER read failure without re-parsing the rendered
        /// string. This is the same P7-SHO-r3-shaped distinction
        /// `ll_memory::fdio::FdIoError::is_not_found` closes: an
        /// existing-but-unreadable surface must never be silently folded
        /// into the same benign "missing" outcome a genuinely absent one
        /// produces.
        kind: std::io::ErrorKind,
    },
    /// A leaf's content exceeds the caller-supplied `max_bytes` ceiling
    /// (L4#4) — refused before the oversized payload is fully buffered,
    /// never silently truncated.
    TooLarge {
        /// The path (for display only) whose content was refused.
        path: String,
        /// The `max_bytes` ceiling that was exceeded.
        limit: u64,
    },
}

impl FdIoError {
    /// Returns `true` for an [`FdIoError::Io`] failure whose underlying
    /// errno was `ENOENT` (`std::io::ErrorKind::NotFound`) — the
    /// genuinely-missing-target case an extractor may treat as "nothing to
    /// derive here" (an empty [`crate::extract::Extraction`]), as opposed
    /// to every other read failure, which must surface as a real
    /// [`crate::UltramapError`] rather than collapse into the same silent
    /// "missing" outcome. `false` for [`FdIoError::TooLarge`] — an
    /// oversized leaf is not a missing one.
    #[must_use]
    pub(crate) fn is_not_found(&self) -> bool {
        matches!(self, FdIoError::Io { kind, .. } if *kind == std::io::ErrorKind::NotFound)
    }
}

/// Renders an `Errno` into the same human-readable string `std::io::Error`
/// would produce, without allocating an intermediate `std::io::Error` at
/// every call site.
fn io_reason(errno: Errno) -> String {
    std::io::Error::from(errno).to_string()
}

/// The [`std::io::ErrorKind`] a raw `Errno` maps to, used to populate
/// [`FdIoError::Io::kind`] so [`FdIoError::is_not_found`] never has to
/// re-parse a rendered reason string.
fn io_kind(errno: Errno) -> std::io::ErrorKind {
    std::io::Error::from(errno).kind()
}

/// Opens `dir` as a single, owned, **read-only** directory file descriptor,
/// pinning every path component from a trusted anchor (`/` for an absolute
/// path, the process's current directory for a relative one) so nothing
/// past this call re-resolves `dir`'s path string. A symlink at any
/// component — or a plain file blocking a directory component, which the
/// kernel reports identically once `O_NOFOLLOW` and `O_DIRECTORY` both
/// apply — is refused as [`FdIoError::UnsafeTarget`] rather than traversed.
///
/// This crate contains no write syscall at all (L3#2 — the deleted
/// `create_missing`/`mkdirat` path this module's header documents): a
/// missing component anywhere in the chain is refused, never created.
///
/// # Errors
///
/// Returns [`FdIoError::UnsafeTarget`] if any component is (or is blocked
/// by) a symlink, or [`FdIoError::Io`] if a component is missing or any
/// other open failure occurs.
pub(crate) fn open_existing_dir_chain(dir: &Path) -> Result<OwnedFd, FdIoError> {
    let mut components = dir.components().peekable();
    let mut display = PathBuf::new();
    let mut fd = if matches!(components.peek(), Some(Component::RootDir)) {
        components.next();
        display.push("/");
        open_anchor(Path::new("/"))?
    } else {
        display.push(".");
        open_anchor(Path::new("."))?
    };
    for component in components {
        let name: &OsStr = match component {
            Component::Normal(name) => name,
            Component::ParentDir => OsStr::new(".."),
            Component::CurDir | Component::RootDir | Component::Prefix(_) => continue,
        };
        display.push(name);
        fd = open_dir_at(&fd, name, &display)?;
    }
    Ok(fd)
}

/// Opens the anchor directory (`/` for an absolute path, `.` for a
/// relative one) a fresh [`open_existing_dir_chain`] call starts from. The
/// anchor is trusted to already exist; it is never created here.
fn open_anchor(anchor: &Path) -> Result<OwnedFd, FdIoError> {
    open(anchor, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| FdIoError::Io {
        path: anchor.display().to_string(),
        reason: io_reason(errno),
        kind: io_kind(errno),
    })
}

/// Opens `name` as a subdirectory of the already-open `parent_fd`,
/// `O_NOFOLLOW`-guarded so a symlink at `name` is refused rather than
/// traversed. **Never reconstructs or re-walks a path string** — every
/// caller that needs to descend multiple levels chains repeated calls to
/// this function, threading the previous level's [`OwnedFd`] forward
/// (L1#3): a symlink swapped in for an already-visited ancestor AFTER that
/// ancestor's fd was pinned can never redirect a later step, because later
/// steps resolve against the pinned fd, never the ancestor's path string
/// again.
///
/// With `O_NOFOLLOW` alone, opening a symlink fails `ELOOP`; combined with
/// `O_DIRECTORY`, the kernel instead reports `ENOTDIR` (the refused
/// symlink is, correctly, "not a directory" once not followed) — the same
/// `ENOTDIR` a plain, non-symlink file blocking the same component also
/// reports, so both are treated as the same refusal here.
///
/// # Errors
///
/// Returns [`FdIoError::UnsafeTarget`] if `name` is (or is blocked by) a
/// symlink, or [`FdIoError::Io`] if `name` is missing or any other open
/// failure occurs. Never creates `name`.
pub(crate) fn open_dir_at(parent_fd: &OwnedFd, name: &OsStr, display_path: &Path) -> Result<OwnedFd, FdIoError> {
    let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent_fd, name, oflags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(FdIoError::UnsafeTarget {
            path: display_path.display().to_string(),
        }),
        Err(errno) => Err(FdIoError::Io {
            path: display_path.display().to_string(),
            reason: io_reason(errno),
            kind: io_kind(errno),
        }),
    }
}

/// Reads `filename` (relative to the already-pinned `dir_fd`) as raw bytes,
/// refusing to follow a symlinked target and refusing to buffer more than
/// `max_bytes` (L4#4 — reads at most `max_bytes + 1` bytes so an oversized
/// leaf is refused before it is fully materialized in memory). Returns
/// `Ok(None)` if `filename` does not exist — a genuinely absent surface
/// leaf is a normal outcome an extractor turns into an empty
/// [`crate::extract::Extraction`], never an error.
///
/// # Errors
///
/// Returns [`FdIoError::UnsafeTarget`] if `filename` is a symlink or any
/// non-regular file (FIFO, socket, device — Session-B round-3 SHO finding
/// 2: a FIFO named like a receipt would otherwise BLOCK the opener at
/// `open(2)` forever, before any byte cap could apply. `O_NONBLOCK` makes
/// the open itself non-blocking and the post-open `fstat` refuses the
/// object; `O_NONBLOCK` has no effect on subsequent regular-file reads),
/// [`FdIoError::TooLarge`] if its content exceeds `max_bytes`, or
/// [`FdIoError::Io`] for any other read failure (permission denied, the
/// name resolving to a directory rather than a regular file, ...).
pub(crate) fn read_file_no_follow(dir_fd: &OwnedFd, filename: &OsStr, display_path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, FdIoError> {
    let oflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let owned_fd = match openat(dir_fd, filename, oflags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(FdIoError::UnsafeTarget {
                path: display_path.display().to_string(),
            })
        }
        Err(errno) => {
            return Err(FdIoError::Io {
                path: display_path.display().to_string(),
                reason: io_reason(errno),
                kind: io_kind(errno),
            })
        }
    };
    let file = File::from(owned_fd);
    let file_type = file
        .metadata()
        .map_err(|err| FdIoError::Io {
            path: display_path.display().to_string(),
            reason: err.to_string(),
            kind: err.kind(),
        })?
        .file_type();
    if !file_type.is_file() {
        return Err(FdIoError::UnsafeTarget {
            path: display_path.display().to_string(),
        });
    }
    let mut buf = Vec::new();
    let peek_limit = max_bytes.saturating_add(1);
    (&file).take(peek_limit).read_to_end(&mut buf).map_err(|err| FdIoError::Io {
        path: display_path.display().to_string(),
        reason: err.to_string(),
        kind: err.kind(),
    })?;
    let read_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read_len > max_bytes {
        return Err(FdIoError::TooLarge {
            path: display_path.display().to_string(),
            limit: max_bytes,
        });
    }
    Ok(Some(buf))
}

/// Lists every directory entry's file name directly inside an already-pinned
/// directory fd (skipping `.`/`..`). Internally reopens an INDEPENDENT
/// descriptor via `openat(dir_fd, ".", ..)`, resolved relative to the
/// already-pinned `dir_fd` rather than by re-walking `display_path`'s
/// string, so a symlink swapped in for the directory (or any ancestor)
/// after [`open_existing_dir_chain`] pinned it cannot redirect what gets
/// listed. This function classifies nothing about any one entry — a
/// subdirectory or a symlinked leaf is returned exactly like a plain file;
/// a caller that reads one of those names on afterward refuses a
/// symlinked leaf itself via [`read_file_no_follow`], or descends into a
/// symlinked subdirectory itself via [`open_dir_at`].
///
/// # Errors
///
/// Returns [`FdIoError::Io`] if the directory cannot be re-opened for
/// listing, or if reading any single entry fails.
///
/// # No production caller by design (A4 F1)
///
/// This uncapped enumerator has NO production caller: every ll-ultramap path
/// that lists an attacker-influenced directory uses [`read_dir_names_capped`]
/// instead (the last one, `crate::extract::runbook`'s live branches, was folded
/// over in the A4 F1 fix). It is retained only as the bounded variant's
/// unbounded reference implementation — exercised by this module's own tests,
/// including the equivalence test that pins
/// [`read_dir_names_capped`]'s content to this function's when comfortably under
/// the cap. `#[cfg_attr(not(test), allow(dead_code))]` records exactly that: it
/// is dead in the production build (by design, so no NEW caller can reintroduce
/// the unbounded-alloc class) and live in the test build.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn read_dir_names(dir_fd: &OwnedFd, display_path: &Path) -> Result<Vec<OsString>, FdIoError> {
    let io_err = |errno: Errno| FdIoError::Io {
        path: display_path.display().to_string(),
        reason: io_reason(errno),
        kind: io_kind(errno),
    };
    let mut dir = Dir::read_from(dir_fd).map_err(io_err)?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(io_err)?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        names.push(OsStr::from_bytes(raw_name).to_os_string());
    }
    Ok(names)
}

/// The bounded counterpart of [`read_dir_names`] (see this module's own
/// "Cardinality `DoS` hardening" doc section): lists every directory entry's
/// file name directly inside an already-pinned directory fd (skipping `.`/
/// `..`), refusing with [`FdIoError::Io`] the INSTANT a `(max_entries +
/// 1)`th real entry is observed rather than continuing to enumerate. At
/// most `max_entries` names are ever buffered in `names` before a refusal
/// — a hostile directory carrying far more entries than `max_entries`
/// therefore never causes this function to hold more than `max_entries`
/// `OsString`s in memory at once, regardless of how many entries the
/// underlying directory actually contains.
///
/// Internally reopens an INDEPENDENT descriptor via `openat(dir_fd, ".",
/// ..)`, resolved relative to the already-pinned `dir_fd` rather than by
/// re-walking `display_path`'s string — exactly like [`read_dir_names`]
/// (see that function's own doc for why this makes both functions immune
/// to a post-pin directory swap). This function classifies nothing about
/// any one entry, identically to [`read_dir_names`]: a caller that reads or
/// descends into a returned name performs its own refusal via
/// [`read_file_no_follow`]/[`open_dir_at`].
///
/// # Errors
///
/// Returns [`FdIoError::Io`] if the directory cannot be re-opened for
/// listing, if reading any single entry fails, or if more than
/// `max_entries` real entries (excluding `.`/`..`) are present — never a
/// silently truncated `Vec` capped at `max_entries` (see this module's own
/// "Cardinality `DoS` hardening" doc section for why a truncated listing is
/// exactly the outcome this function refuses to produce).
pub(crate) fn read_dir_names_capped(dir_fd: &OwnedFd, display_path: &Path, max_entries: usize) -> Result<Vec<OsString>, FdIoError> {
    let io_err = |errno: Errno| FdIoError::Io {
        path: display_path.display().to_string(),
        reason: io_reason(errno),
        kind: io_kind(errno),
    };
    let mut dir = Dir::read_from(dir_fd).map_err(io_err)?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(io_err)?;
        let raw_name = entry.file_name().to_bytes();
        if raw_name == b"." || raw_name == b".." {
            continue;
        }
        if names.len() >= max_entries {
            // Refused the instant the (max_entries + 1)th real entry is
            // observed -- `names` never grows past `max_entries` itself,
            // and enumeration stops here rather than continuing to drain
            // (and discard) the rest of a hostile, far-larger directory.
            return Err(FdIoError::Io {
                path: display_path.display().to_string(),
                reason: format!(
                    "directory listing exceeds the maximum supported entry count of {max_entries} entries -- \
                     refused during enumeration, before the listing was ever fully materialized (cardinality DoS guard)"
                ),
                kind: std::io::ErrorKind::Other,
            });
        }
        names.push(OsStr::from_bytes(raw_name).to_os_string());
    }
    Ok(names)
}

/// Returns `path`'s parent directory for [`open_existing_dir_chain`] to
/// pin, or `.` (the process's current directory) if `path` has no parent
/// component (a bare filename, or the filesystem root).
#[must_use]
pub(crate) fn parent_dir_or_cwd(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{open_dir_at, open_existing_dir_chain, parent_dir_or_cwd, read_dir_names, read_dir_names_capped, read_file_no_follow, FdIoError, DEFAULT_MAX_READ_BYTES};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A fresh, process- and call-unique scratch directory under the OS
    /// temp dir, created eagerly (mirrors `ll_memory::fdio`'s own test
    /// posture — no `tempfile` dependency, per the crate's `Cargo.toml`
    /// boundary note).
    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-ultramap-fdio-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    // ==== Group A: open_existing_dir_chain =============================

    #[test]
    fn open_existing_dir_chain_fails_on_a_missing_directory() {
        let dir = scratch_dir("missing");
        let target = dir.join("absent");
        let err = open_existing_dir_chain(&target).expect_err("must fail");
        assert!(matches!(err, FdIoError::Io { .. }));
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_fails_without_creating_any_level() {
        let dir = scratch_dir("no-partial-create");
        let target = dir.join("x").join("y").join("z");
        let err = open_existing_dir_chain(&target).expect_err("must fail");
        assert!(matches!(err, FdIoError::Io { .. }));
        assert!(!dir.join("x").exists(), "must never create any intermediate level — no write syscall exists in this module (L3#2)");
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_succeeds_on_an_existing_directory() {
        let dir = scratch_dir("existing");
        assert!(open_existing_dir_chain(&dir).is_ok());
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_succeeds_on_a_multi_level_existing_directory() {
        let dir = scratch_dir("multi-level-existing");
        let target = dir.join("a").join("b").join("c");
        std::fs::create_dir_all(&target).expect("pre-create target via std::fs (test-only, never this module)");
        assert!(open_existing_dir_chain(&target).is_ok());
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_refuses_a_symlinked_leaf_directory() {
        let dir = scratch_dir("symlink-leaf");
        let outside = scratch_dir("symlink-leaf-outside");
        let target = dir.join("surface");
        std::os::unix::fs::symlink(&outside, &target).expect("seed symlink");
        let err = open_existing_dir_chain(&target).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn open_existing_dir_chain_refuses_a_dangling_symlinked_leaf_whose_target_does_not_exist() {
        let dir = scratch_dir("symlink-dangling");
        let target = dir.join("surface");
        std::os::unix::fs::symlink(dir.join("does-not-exist"), &target).expect("seed dangling symlink");
        let err = open_existing_dir_chain(&target).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_refuses_a_symlinked_ancestor_directory_and_never_traverses_through_it() {
        let dir = scratch_dir("symlink-ancestor");
        let outside = scratch_dir("symlink-ancestor-outside");
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed symlink");
        let target = linked.join("surface");
        let err = open_existing_dir_chain(&target).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(!outside.join("surface").exists(), "must never traverse through the symlinked ancestor");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn open_existing_dir_chain_refuses_when_a_plain_file_blocks_a_directory_component() {
        let dir = scratch_dir("blocked-by-file");
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, b"i am a file, not a directory").expect("seed blocking file");
        let target = blocker.join("surface");
        let err = open_existing_dir_chain(&target).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "a plain file blocking a component reports the same refusal as a symlink, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_resolves_a_parent_dir_component_within_the_chain() {
        let dir = scratch_dir("parent-component");
        let a = dir.join("a");
        let b = a.join("b");
        std::fs::create_dir_all(&b).expect("seed a/b");
        std::fs::write(b.join("marker.txt"), b"present").expect("seed marker");
        let via_parent = a.join("b").join("..").join("b");
        let fd = open_existing_dir_chain(&via_parent).expect("resolves a/b/../b back to a/b");
        let names = read_dir_names(&fd, &via_parent).expect("lists");
        assert!(names.iter().any(|n| n == "marker.txt"), "must resolve to the same a/b directory, got {names:?}");
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_on_the_bare_current_directory_opens_the_process_cwd() {
        // No fixture, no side effect: `.` always resolves and is readable.
        assert!(open_existing_dir_chain(Path::new(".")).is_ok());
    }

    #[test]
    fn open_existing_dir_chain_on_an_empty_relative_path_opens_the_process_cwd() {
        assert!(open_existing_dir_chain(Path::new("")).is_ok());
    }

    #[test]
    fn open_existing_dir_chain_on_a_path_with_a_trailing_separator_still_pins_the_directory() {
        let dir = scratch_dir("trailing-sep");
        let with_trailing = PathBuf::from(format!("{}/", dir.display()));
        assert!(open_existing_dir_chain(&with_trailing).is_ok());
        cleanup(&dir);
    }

    #[test]
    fn two_independent_pins_of_the_same_directory_both_observe_the_same_contents() {
        let dir = scratch_dir("independent-pins");
        std::fs::write(dir.join("shared.txt"), b"visible-to-both").expect("seed file");
        let fd_one = open_existing_dir_chain(&dir).expect("first pin");
        let fd_two = open_existing_dir_chain(&dir).expect("second pin");
        let names_one = read_dir_names(&fd_one, &dir).expect("list via first");
        let names_two = read_dir_names(&fd_two, &dir).expect("list via second");
        assert_eq!(names_one, names_two);
        cleanup(&dir);
    }

    // ==== Group A2: open_dir_at (the L1#3 single-component primitive) ===

    #[test]
    fn open_dir_at_opens_an_existing_child_relative_to_a_pinned_parent() {
        let dir = scratch_dir("open-dir-at-basic");
        std::fs::create_dir_all(dir.join("child")).expect("seed child");
        let parent_fd = open_existing_dir_chain(&dir).expect("pins parent");
        let child_fd = open_dir_at(&parent_fd, OsStr::new("child"), &dir.join("child")).expect("opens child");
        let names = read_dir_names(&child_fd, &dir.join("child")).expect("lists child (empty)");
        assert!(names.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn open_dir_at_refuses_a_missing_child() {
        let dir = scratch_dir("open-dir-at-missing");
        let parent_fd = open_existing_dir_chain(&dir).expect("pins parent");
        let err = open_dir_at(&parent_fd, OsStr::new("absent"), &dir.join("absent")).expect_err("must fail");
        assert!(matches!(err, FdIoError::Io { .. }));
        cleanup(&dir);
    }

    #[test]
    fn open_dir_at_refuses_a_symlinked_child() {
        let dir = scratch_dir("open-dir-at-symlink");
        let outside = scratch_dir("open-dir-at-symlink-outside");
        std::os::unix::fs::symlink(&outside, dir.join("link")).expect("seed symlink child");
        let parent_fd = open_existing_dir_chain(&dir).expect("pins parent");
        let err = open_dir_at(&parent_fd, OsStr::new("link"), &dir.join("link")).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn open_dir_at_refuses_a_plain_file_child() {
        let dir = scratch_dir("open-dir-at-file");
        std::fs::write(dir.join("leaf.txt"), b"not a dir").expect("seed plain file");
        let parent_fd = open_existing_dir_chain(&dir).expect("pins parent");
        let err = open_dir_at(&parent_fd, OsStr::new("leaf.txt"), &dir.join("leaf.txt")).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "a plain file blocking a directory open reports the same refusal as a symlink, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn open_dir_at_chains_across_two_levels_without_reopening_a_pathname() {
        let dir = scratch_dir("open-dir-at-chain");
        std::fs::create_dir_all(dir.join("a").join("b")).expect("seed a/b");
        std::fs::write(dir.join("a").join("b").join("marker.txt"), b"here").expect("seed marker");
        let root_fd = open_existing_dir_chain(&dir).expect("pins root");
        let a_fd = open_dir_at(&root_fd, OsStr::new("a"), &dir.join("a")).expect("opens a");
        let b_fd = open_dir_at(&a_fd, OsStr::new("b"), &dir.join("a").join("b")).expect("opens b via a's fd, never a raw path");
        let names = read_dir_names(&b_fd, &dir.join("a").join("b")).expect("lists");
        assert_eq!(names, vec![OsString::from("marker.txt")]);
        cleanup(&dir);
    }

    #[test]
    fn open_dir_at_is_immune_to_a_post_open_swap_of_a_previously_visited_ancestor() {
        // The L1#3 marquee test: open level "a" once, THEN an attacker
        // replaces "a" with a symlink to an attacker-controlled directory
        // containing its own "b" -- descending into "b" via the ALREADY
        // OPEN "a" fd must still resolve the ORIGINAL "a/b", never the
        // attacker's swapped-in decoy.
        let dir = scratch_dir("open-dir-at-marquee");
        let outside = scratch_dir("open-dir-at-marquee-outside");
        std::fs::create_dir_all(dir.join("a").join("b")).expect("seed original a/b");
        std::fs::write(dir.join("a").join("b").join("real.txt"), b"real").expect("seed real marker");
        std::fs::create_dir_all(outside.join("b")).expect("seed decoy b");
        std::fs::write(outside.join("b").join("decoy.txt"), b"decoy").expect("seed decoy marker");

        let root_fd = open_existing_dir_chain(&dir).expect("pins root");
        let a_fd = open_dir_at(&root_fd, OsStr::new("a"), &dir.join("a")).expect("opens original a");

        // Attacker swaps "a" for a symlink to "outside" AFTER a_fd was
        // pinned. The original "a" (and its "b" child) is RENAMED out of
        // the way rather than deleted -- a_fd's inode stays fully intact
        // and reachable regardless of what path now refers to it; deleting
        // through the path would destroy the very "b" child this test
        // needs to still be reachable via the pinned fd.
        let moved_original = dir.join("a-moved-original");
        std::fs::rename(dir.join("a"), &moved_original).expect("attacker renames original a out of the way");
        std::os::unix::fs::symlink(&outside, dir.join("a")).expect("attacker replaces a with a symlink");

        let b_fd = open_dir_at(&a_fd, OsStr::new("b"), &dir.join("a").join("b")).expect("descend via the PINNED a_fd, not the swapped path");
        let names = read_dir_names(&b_fd, &dir.join("a").join("b")).expect("lists");
        assert_eq!(names, vec![OsString::from("real.txt")], "must observe the ORIGINAL a/b, never the attacker's swapped-in decoy");
        let _ = std::fs::remove_file(dir.join("a"));
        cleanup(&moved_original);
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn open_dir_at_two_independent_opens_of_the_same_child_agree() {
        let dir = scratch_dir("open-dir-at-two-opens");
        std::fs::create_dir_all(dir.join("child")).expect("seed child");
        std::fs::write(dir.join("child").join("f.txt"), b"x").expect("seed file");
        let parent_fd = open_existing_dir_chain(&dir).expect("pins parent");
        let child_fd_one = open_dir_at(&parent_fd, OsStr::new("child"), &dir.join("child")).expect("first open");
        let child_fd_two = open_dir_at(&parent_fd, OsStr::new("child"), &dir.join("child")).expect("second open");
        let names_one = read_dir_names(&child_fd_one, &dir.join("child")).expect("lists via first");
        let names_two = read_dir_names(&child_fd_two, &dir.join("child")).expect("lists via second");
        assert_eq!(names_one, names_two);
        cleanup(&dir);
    }

    // ==== Group B: read_file_no_follow ================================

    #[test]
    fn read_file_no_follow_round_trips_bytes_written_via_std_fs() {
        let dir = scratch_dir("read-round-trip");
        std::fs::write(dir.join("note.txt"), b"hello ultramap").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("note.txt"), &dir.join("note.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(bytes, b"hello ultramap");
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_reports_a_missing_leaf_as_none_not_an_error() {
        let dir = scratch_dir("read-missing-leaf");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let result = read_file_no_follow(&dir_fd, OsStr::new("absent.txt"), &dir.join("absent.txt"), DEFAULT_MAX_READ_BYTES).expect("no error for absent");
        assert!(result.is_none());
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_refuses_a_symlinked_leaf_and_does_not_read_through_it() {
        let dir = scratch_dir("read-symlink-leaf");
        let outside = scratch_dir("read-symlink-leaf-outside");
        let decoy = outside.join("decoy.txt");
        std::fs::write(&decoy, b"do-not-read-me").expect("seed decoy");
        let leaf = dir.join("note.txt");
        std::os::unix::fs::symlink(&decoy, &leaf).expect("seed attacker symlink");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_file_no_follow(&dir_fd, OsStr::new("note.txt"), &leaf, DEFAULT_MAX_READ_BYTES).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn read_file_no_follow_reads_an_empty_file_as_some_empty_vec() {
        let dir = scratch_dir("read-empty-file");
        std::fs::write(dir.join("empty.txt"), b"").expect("seed empty file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("empty.txt"), &dir.join("empty.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present, empty");
        assert!(bytes.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_reads_binary_content_containing_null_bytes() {
        let dir = scratch_dir("read-binary");
        let payload: Vec<u8> = vec![0, 1, 2, 0, 255, 0, 128, 7];
        std::fs::write(dir.join("blob.bin"), &payload).expect("seed binary file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("blob.bin"), &dir.join("blob.bin"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(bytes, payload);
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_reads_content_larger_than_a_single_read_call_would_return() {
        let dir = scratch_dir("read-large");
        let payload: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
        std::fs::write(dir.join("large.bin"), &payload).expect("seed large file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("large.bin"), &dir.join("large.bin"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(bytes.len(), payload.len());
        assert_eq!(bytes, payload);
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_through_an_already_pinned_fd_still_refuses_a_leaf_swapped_to_a_symlink_after_pinning() {
        // The marquee TOCTOU test: pin the fd FIRST, THEN an attacker swaps
        // the leaf for a symlink -- a path-based check-then-use design
        // would already have "checked" and moved on by this point.
        let dir = scratch_dir("marquee-read-swap-after-pin");
        let outside = scratch_dir("marquee-read-swap-after-pin-outside");
        let decoy = outside.join("decoy.txt");
        std::fs::write(&decoy, b"do-not-read-me").expect("seed decoy");
        std::fs::write(dir.join("note.txt"), b"original").expect("seed original leaf");

        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");

        let leaf = dir.join("note.txt");
        std::fs::remove_file(&leaf).expect("attacker removes the original leaf");
        std::os::unix::fs::symlink(&decoy, &leaf).expect("attacker swaps leaf for a symlink post-pin");

        let err = read_file_no_follow(&dir_fd, OsStr::new("note.txt"), &leaf, DEFAULT_MAX_READ_BYTES).expect_err("must refuse, not follow");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn read_file_no_follow_reading_a_directory_name_reports_unsafe_target_not_none() {
        // Round-3 hardening reclassified this: a directory is a NON-REGULAR
        // file object, refused by the same post-open fstat gate that
        // refuses FIFOs/sockets/devices — UnsafeTarget, no longer a later
        // EISDIR read error dressed as Io.
        let dir = scratch_dir("read-directory-as-file");
        std::fs::create_dir_all(dir.join("subdir")).expect("seed subdir");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let result = read_file_no_follow(&dir_fd, OsStr::new("subdir"), &dir.join("subdir"), DEFAULT_MAX_READ_BYTES);
        match result {
            Err(FdIoError::UnsafeTarget { .. }) => {}
            other => panic!("expected UnsafeTarget for a directory entry, got {other:?}"),
        }
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_refuses_a_fifo_without_blocking() {
        // Session-B round-3 SHO finding 2, verbatim vector: a FIFO named
        // like a receipt must be REFUSED promptly (UnsafeTarget), never
        // block the opener at open(2)/read(2) waiting for a writer that
        // will never come. O_NONBLOCK makes the open return immediately;
        // the post-open fstat refuses the non-regular object. The test
        // itself is the no-hang proof: with the old blocking open it would
        // never return.
        let dir = scratch_dir("read-fifo-refused");
        let fifo = dir.join("GATE-ULTRAMAP-forged.json");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo must succeed to seed the fixture");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let result = read_file_no_follow(&dir_fd, OsStr::new("GATE-ULTRAMAP-forged.json"), &fifo, DEFAULT_MAX_READ_BYTES);
        match result {
            Err(FdIoError::UnsafeTarget { .. }) => {}
            other => panic!("expected UnsafeTarget for a FIFO entry, got {other:?}"),
        }
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_round_trips_a_non_utf8_named_file() {
        let dir = scratch_dir("read-non-utf8-name");
        let raw_name = OsStr::from_bytes(b"fo\xffo.bin");
        std::fs::write(dir.join(raw_name), b"non-utf8-name-payload").expect("seed non-utf8-named file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, raw_name, &dir.join(raw_name), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(bytes, b"non-utf8-name-payload");
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_is_deterministic_across_repeated_reads_of_an_unmodified_file() {
        let dir = scratch_dir("read-deterministic");
        std::fs::write(dir.join("stable.txt"), b"same-every-time").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let first = read_file_no_follow(&dir_fd, OsStr::new("stable.txt"), &dir.join("stable.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        let second = read_file_no_follow(&dir_fd, OsStr::new("stable.txt"), &dir.join("stable.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(first, second);
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_via_two_independent_pins_of_the_same_directory_agree() {
        let dir = scratch_dir("read-two-pins-agree");
        std::fs::write(dir.join("shared.txt"), b"agreed-content").expect("seed file");
        let dir_fd_one = open_existing_dir_chain(&dir).expect("first pin");
        let dir_fd_two = open_existing_dir_chain(&dir).expect("second pin");
        let via_one = read_file_no_follow(&dir_fd_one, OsStr::new("shared.txt"), &dir.join("shared.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        let via_two = read_file_no_follow(&dir_fd_two, OsStr::new("shared.txt"), &dir.join("shared.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(via_one, via_two);
        cleanup(&dir);
    }

    // ==== Group B2: read_file_no_follow bounded-read ceiling (L4#4) ====

    #[test]
    fn read_file_no_follow_accepts_content_exactly_at_the_max_bytes_ceiling() {
        let dir = scratch_dir("read-exactly-at-cap");
        let payload = vec![b'x'; 100];
        std::fs::write(dir.join("f.bin"), &payload).expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("f.bin"), &dir.join("f.bin"), 100).expect("reads").expect("present");
        assert_eq!(bytes.len(), 100);
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_refuses_content_one_byte_over_the_max_bytes_ceiling() {
        let dir = scratch_dir("read-one-over-cap");
        let payload = vec![b'x'; 101];
        std::fs::write(dir.join("f.bin"), &payload).expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_file_no_follow(&dir_fd, OsStr::new("f.bin"), &dir.join("f.bin"), 100).expect_err("must refuse content over the cap");
        match err {
            FdIoError::TooLarge { limit, .. } => assert_eq!(limit, 100),
            other => panic!("expected TooLarge, got {other:?}"),
        }
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_refuses_content_far_over_the_max_bytes_ceiling_without_buffering_all_of_it() {
        let dir = scratch_dir("read-far-over-cap");
        let payload = vec![b'y'; 10_000];
        std::fs::write(dir.join("f.bin"), &payload).expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_file_no_follow(&dir_fd, OsStr::new("f.bin"), &dir.join("f.bin"), 16).expect_err("must refuse");
        assert!(matches!(err, FdIoError::TooLarge { .. }), "expected TooLarge, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_accepts_content_well_under_the_max_bytes_ceiling() {
        let dir = scratch_dir("read-under-cap");
        std::fs::write(dir.join("small.txt"), b"tiny").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("small.txt"), &dir.join("small.txt"), 4096).expect("reads").expect("present");
        assert_eq!(bytes, b"tiny");
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_a_zero_byte_max_bytes_ceiling_refuses_any_nonempty_content() {
        let dir = scratch_dir("read-zero-cap");
        std::fs::write(dir.join("f.txt"), b"a").expect("seed one-byte file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_file_no_follow(&dir_fd, OsStr::new("f.txt"), &dir.join("f.txt"), 0).expect_err("must refuse");
        assert!(matches!(err, FdIoError::TooLarge { limit: 0, .. }), "expected TooLarge{{limit: 0}}, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_a_zero_byte_max_bytes_ceiling_accepts_an_empty_file() {
        let dir = scratch_dir("read-zero-cap-empty-file");
        std::fs::write(dir.join("f.txt"), b"").expect("seed empty file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("f.txt"), &dir.join("f.txt"), 0).expect("reads").expect("present, empty");
        assert!(bytes.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn too_large_is_not_reported_as_not_found() {
        let err = FdIoError::TooLarge {
            path: "x".to_string(),
            limit: 16,
        };
        assert!(!err.is_not_found());
    }

    #[test]
    fn too_large_debug_format_mentions_the_offending_path_and_limit() {
        let err = FdIoError::TooLarge {
            path: "surface/big.bin".to_string(),
            limit: 4096,
        };
        let rendered = format!("{err:?}");
        assert!(rendered.contains("surface/big.bin"));
        assert!(rendered.contains("4096"));
    }

    #[test]
    fn default_max_read_bytes_is_a_positive_generous_ceiling() {
        const {
            assert!(DEFAULT_MAX_READ_BYTES > 1_000_000, "the default ceiling must comfortably cover ordinary source/JSON/markdown surfaces");
        }
    }

    // ==== Group C: read_dir_names ======================================

    #[test]
    fn read_dir_names_lists_every_plain_file_directly_inside() {
        let dir = scratch_dir("dirnames-basic");
        std::fs::write(dir.join("a.txt"), b"a").expect("seed a");
        std::fs::write(dir.join("b.txt"), b"b").expect("seed b");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["a.txt".to_string(), "b.txt".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_of_an_empty_directory_is_empty() {
        let dir = scratch_dir("dirnames-empty");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names = read_dir_names(&dir_fd, &dir).expect("lists");
        assert!(names.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_never_reports_dot_or_dotdot() {
        let dir = scratch_dir("dirnames-dotfiles");
        std::fs::write(dir.join("note.txt"), b"x").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert!(!names.iter().any(|n| n == "." || n == ".."));
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_lists_subdirectories_alongside_plain_files() {
        let dir = scratch_dir("dirnames-subdirs");
        std::fs::create_dir_all(dir.join("child")).expect("seed subdir");
        std::fs::write(dir.join("leaf.txt"), b"x").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["child".to_string(), "leaf.txt".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_lists_a_symlinked_entry_without_refusing_it() {
        let dir = scratch_dir("dirnames-symlink-entry");
        let outside = scratch_dir("dirnames-symlink-entry-outside");
        std::fs::write(outside.join("target.txt"), b"x").expect("seed target");
        std::os::unix::fs::symlink(outside.join("target.txt"), dir.join("link.txt")).expect("seed symlink entry");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["link.txt".to_string()], "listing must not classify or refuse a symlinked entry");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn read_dir_names_through_an_already_pinned_fd_is_immune_to_a_post_pin_directory_swap() {
        let dir = scratch_dir("dirnames-marquee-swap");
        let outside = scratch_dir("dirnames-marquee-swap-outside");
        std::fs::write(outside.join("decoy.txt"), b"attacker file").expect("seed decoy");
        std::fs::write(dir.join("real.txt"), b"real").expect("seed real file");

        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");

        let moved_original = dir.with_extension("moved-original");
        std::fs::rename(&dir, &moved_original).expect("attacker renames dir out of the way");
        std::os::unix::fs::symlink(&outside, &dir).expect("attacker replaces dir with a symlink to outside");

        let names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists through the pinned fd").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["real.txt".to_string()], "must list the ORIGINAL pinned directory, not the swapped-in decoy dir");

        let _ = std::fs::remove_file(&dir);
        cleanup(&moved_original);
        cleanup(&outside);
    }

    #[test]
    fn read_dir_names_lists_a_large_number_of_entries_correctly() {
        let dir = scratch_dir("dirnames-many");
        let expected: Vec<String> = (0..40).map(|n| format!("file-{n:03}.txt")).collect();
        for name in &expected {
            std::fs::write(dir.join(name), b"x").expect("seed file");
        }
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        names.sort();
        let mut expected_sorted = expected;
        expected_sorted.sort();
        assert_eq!(names, expected_sorted);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_lists_names_with_spaces_and_unicode() {
        let dir = scratch_dir("dirnames-unicode");
        std::fs::write(dir.join("with space.txt"), b"x").expect("seed spaced name");
        std::fs::write(dir.join("caf\u{e9}.txt"), b"x").expect("seed unicode name");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["caf\u{e9}.txt".to_string(), "with space.txt".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_lists_entries_that_start_with_a_dot_but_are_not_dot_or_dotdot() {
        let dir = scratch_dir("dirnames-hidden");
        std::fs::write(dir.join(".hidden"), b"x").expect("seed hidden file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec![".hidden".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_is_deterministic_as_a_set_across_repeated_calls() {
        let dir = scratch_dir("dirnames-deterministic");
        std::fs::write(dir.join("a.txt"), b"a").expect("seed a");
        std::fs::write(dir.join("b.txt"), b"b").expect("seed b");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut first: Vec<String> = read_dir_names(&dir_fd, &dir).expect("first list").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        let mut second: Vec<String> = read_dir_names(&dir_fd, &dir).expect("second list").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        first.sort();
        second.sort();
        assert_eq!(first, second);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_lists_a_non_utf8_named_entry() {
        let dir = scratch_dir("dirnames-non-utf8");
        let raw_name = OsStr::from_bytes(b"weird-\xffname.bin");
        std::fs::write(dir.join(raw_name), b"x").expect("seed non-utf8-named file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names = read_dir_names(&dir_fd, &dir).expect("lists");
        assert!(names.iter().any(|n| n.as_os_str() == raw_name), "expected the non-UTF8 name to survive listing, got {names:?}");
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_via_two_independent_pins_agree_on_contents() {
        let dir = scratch_dir("dirnames-two-pins-agree");
        std::fs::write(dir.join("shared.txt"), b"x").expect("seed file");
        let dir_fd_one = open_existing_dir_chain(&dir).expect("first pin");
        let dir_fd_two = open_existing_dir_chain(&dir).expect("second pin");
        let mut via_one: Vec<String> = read_dir_names(&dir_fd_one, &dir).expect("lists via first").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        let mut via_two: Vec<String> = read_dir_names(&dir_fd_two, &dir).expect("lists via second").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        via_one.sort();
        via_two.sort();
        assert_eq!(via_one, via_two);
        cleanup(&dir);
    }

    // ==== Group C2: read_dir_names_capped (cardinality DoS guard) ======

    #[test]
    fn read_dir_names_capped_accepts_exactly_max_entries() {
        let dir = scratch_dir("capped-exact");
        for i in 0..10 {
            std::fs::write(dir.join(format!("f{i:02}.txt")), b"x").expect("seed file");
        }
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names = read_dir_names_capped(&dir_fd, &dir, 10).expect("exactly-at-cap listing must succeed");
        assert_eq!(names.len(), 10);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_refuses_one_entry_over_the_cap() {
        let dir = scratch_dir("capped-one-over");
        for i in 0..11 {
            std::fs::write(dir.join(format!("f{i:02}.txt")), b"x").expect("seed file");
        }
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_dir_names_capped(&dir_fd, &dir, 10).expect_err("one entry over the cap must be refused");
        assert!(matches!(err, FdIoError::Io { .. }), "expected Io, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_refuses_far_over_the_cap_without_silently_truncating() {
        let dir = scratch_dir("capped-far-over");
        for i in 0..200 {
            std::fs::write(dir.join(format!("f{i:03}.txt")), b"x").expect("seed file");
        }
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        // A truncated `Ok(Vec)` capped at 5 would be indistinguishable from
        // a genuinely five-entry directory to a caller -- this must be a
        // real, disclosed refusal instead.
        let err = read_dir_names_capped(&dir_fd, &dir, 5).expect_err("must refuse rather than silently truncate");
        assert!(matches!(err, FdIoError::Io { .. }), "expected Io, got {err:?}");
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_error_reason_names_the_configured_cap() {
        let dir = scratch_dir("capped-reason-mentions-cap");
        for i in 0..5 {
            std::fs::write(dir.join(format!("f{i}.txt")), b"x").expect("seed file");
        }
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_dir_names_capped(&dir_fd, &dir, 2).expect_err("must refuse");
        match err {
            FdIoError::Io { reason, .. } => assert!(reason.contains('2'), "expected the configured cap (2) in the reason, got {reason:?}"),
            other => panic!("expected Io, got {other:?}"),
        }
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_of_an_empty_directory_succeeds_regardless_of_a_zero_cap() {
        let dir = scratch_dir("capped-empty-zero-cap");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names = read_dir_names_capped(&dir_fd, &dir, 0).expect("an empty directory never trips even a zero cap");
        assert!(names.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_with_zero_cap_refuses_a_directory_with_one_entry() {
        let dir = scratch_dir("capped-zero-cap-one-entry");
        std::fs::write(dir.join("only.txt"), b"x").expect("seed one file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let err = read_dir_names_capped(&dir_fd, &dir, 0).expect_err("a single entry must trip a zero cap");
        assert!(matches!(err, FdIoError::Io { .. }));
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_never_reports_dot_or_dotdot() {
        let dir = scratch_dir("capped-no-dotfiles");
        std::fs::write(dir.join("note.txt"), b"x").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names: Vec<String> = read_dir_names_capped(&dir_fd, &dir, 100).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert!(!names.iter().any(|n| n == "." || n == ".."));
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_matches_read_dir_names_content_when_comfortably_under_the_cap() {
        let dir = scratch_dir("capped-matches-unbounded");
        std::fs::write(dir.join("a.txt"), b"a").expect("seed a");
        std::fs::write(dir.join("b.txt"), b"b").expect("seed b");
        std::fs::create_dir_all(dir.join("child")).expect("seed subdir");
        let dir_fd_one = open_existing_dir_chain(&dir).expect("first pin");
        let dir_fd_two = open_existing_dir_chain(&dir).expect("second pin");
        let mut capped: Vec<String> = read_dir_names_capped(&dir_fd_one, &dir, 4096).expect("capped lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        let mut unbounded: Vec<String> = read_dir_names(&dir_fd_two, &dir).expect("unbounded lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        capped.sort();
        unbounded.sort();
        assert_eq!(capped, unbounded, "a generous cap must never change WHICH entries are listed, only whether the count is bounded");
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_lists_a_symlinked_entry_without_refusing_it_when_under_the_cap() {
        let dir = scratch_dir("capped-symlink-entry");
        let outside = scratch_dir("capped-symlink-entry-outside");
        std::fs::write(outside.join("target.txt"), b"x").expect("seed target");
        std::os::unix::fs::symlink(outside.join("target.txt"), dir.join("link.txt")).expect("seed symlink entry");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let names: Vec<String> = read_dir_names_capped(&dir_fd, &dir, 10).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["link.txt".to_string()], "listing must not classify or refuse a symlinked entry");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn read_dir_names_capped_through_an_already_pinned_fd_is_immune_to_a_post_pin_directory_swap() {
        let dir = scratch_dir("capped-marquee-swap");
        let outside = scratch_dir("capped-marquee-swap-outside");
        std::fs::write(outside.join("decoy.txt"), b"attacker file").expect("seed decoy");
        std::fs::write(dir.join("real.txt"), b"real").expect("seed real file");

        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");

        let moved_original = dir.with_extension("moved-original");
        std::fs::rename(&dir, &moved_original).expect("attacker renames dir out of the way");
        std::os::unix::fs::symlink(&outside, &dir).expect("attacker replaces dir with a symlink to outside");

        let names: Vec<String> = read_dir_names_capped(&dir_fd, &dir, 10).expect("lists through the pinned fd").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["real.txt".to_string()], "must list the ORIGINAL pinned directory, not the swapped-in decoy dir");

        let _ = std::fs::remove_file(&dir);
        cleanup(&moved_original);
        cleanup(&outside);
    }

    #[test]
    fn read_dir_names_capped_is_deterministic_as_a_set_across_repeated_calls() {
        let dir = scratch_dir("capped-deterministic");
        std::fs::write(dir.join("a.txt"), b"a").expect("seed a");
        std::fs::write(dir.join("b.txt"), b"b").expect("seed b");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut first: Vec<String> = read_dir_names_capped(&dir_fd, &dir, 100).expect("first list").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        let mut second: Vec<String> = read_dir_names_capped(&dir_fd, &dir, 100).expect("second list").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        first.sort();
        second.sort();
        assert_eq!(first, second);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_capped_never_buffers_more_than_max_entries_before_refusing() {
        // A directory MANY multiples larger than the cap still refuses
        // promptly (proves this is a per-entry check, not a
        // read-everything-then-count check) -- a slow/hanging test here
        // would itself be evidence the guard is not actually enforced
        // during enumeration.
        let dir = scratch_dir("capped-large-multiple");
        for i in 0..2000 {
            std::fs::write(dir.join(format!("f{i:04}.txt")), b"x").expect("seed file");
        }
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let started = std::time::Instant::now();
        let err = read_dir_names_capped(&dir_fd, &dir, 16).expect_err("must refuse a directory 100x+ the cap");
        assert!(matches!(err, FdIoError::Io { .. }));
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "refusal must be prompt, not merely eventual");
        cleanup(&dir);
    }

    // ==== Group D: parent_dir_or_cwd ===================================

    #[test]
    fn parent_dir_or_cwd_returns_the_actual_parent_for_a_nested_path() {
        let dir = scratch_dir("parent-actual");
        let path = dir.join("file.txt");
        assert_eq!(parent_dir_or_cwd(&path), dir);
        cleanup(&dir);
    }

    #[test]
    fn parent_dir_or_cwd_falls_back_to_cwd_for_a_bare_filename() {
        assert_eq!(parent_dir_or_cwd(Path::new("file.txt")), PathBuf::from("."));
    }

    #[test]
    fn parent_dir_or_cwd_falls_back_to_cwd_for_the_filesystem_root() {
        assert_eq!(parent_dir_or_cwd(Path::new("/")), PathBuf::from("."));
    }

    #[test]
    fn parent_dir_or_cwd_of_a_dot_relative_path_is_dot() {
        assert_eq!(parent_dir_or_cwd(Path::new("./file.txt")), PathBuf::from("."));
    }

    #[test]
    fn parent_dir_or_cwd_normalizes_a_trailing_separator_before_taking_the_parent() {
        let dir = scratch_dir("parent-trailing-sep");
        let with_trailing = PathBuf::from(format!("{}/", dir.display()));
        // A trailing-slash path's own "parent" is the same directory's
        // parent -- `Path` normalizes the trailing separator away.
        assert_eq!(parent_dir_or_cwd(&with_trailing), parent_dir_or_cwd(&dir));
        cleanup(&dir);
    }

    #[test]
    fn parent_dir_or_cwd_of_a_multi_level_nested_path_returns_only_the_immediate_parent() {
        let dir = scratch_dir("parent-multi-level");
        let deep = dir.join("a").join("b").join("c.txt");
        assert_eq!(parent_dir_or_cwd(&deep), dir.join("a").join("b"));
        cleanup(&dir);
    }

    #[test]
    fn parent_dir_or_cwd_falls_back_to_cwd_for_a_single_relative_component() {
        assert_eq!(parent_dir_or_cwd(Path::new("just-a-name")), PathBuf::from("."));
    }

    // ==== Group E: FdIoError / is_not_found ============================

    #[test]
    fn is_not_found_is_true_for_a_notfound_io_error() {
        let err = FdIoError::Io {
            path: "x".to_string(),
            reason: "no such file or directory".to_string(),
            kind: std::io::ErrorKind::NotFound,
        };
        assert!(err.is_not_found());
    }

    #[test]
    fn is_not_found_is_false_for_a_permission_denied_io_error() {
        let err = FdIoError::Io {
            path: "x".to_string(),
            reason: "permission denied".to_string(),
            kind: std::io::ErrorKind::PermissionDenied,
        };
        assert!(!err.is_not_found());
    }

    #[test]
    fn is_not_found_is_false_for_an_other_kind_io_error() {
        let err = FdIoError::Io {
            path: "x".to_string(),
            reason: "is a directory".to_string(),
            kind: std::io::ErrorKind::Other,
        };
        assert!(!err.is_not_found());
    }

    #[test]
    fn is_not_found_is_false_for_an_unsafe_target() {
        let err = FdIoError::UnsafeTarget { path: "x".to_string() };
        assert!(!err.is_not_found());
    }

    #[test]
    fn debug_format_of_unsafe_target_mentions_the_offending_path() {
        let err = FdIoError::UnsafeTarget { path: "surface/leaf".to_string() };
        let rendered = format!("{err:?}");
        assert!(rendered.contains("surface/leaf"), "expected the path in the Debug rendering, got {rendered}");
    }

    #[test]
    fn debug_format_of_io_mentions_the_reason() {
        let err = FdIoError::Io {
            path: "surface/leaf".to_string(),
            reason: "disk exploded".to_string(),
            kind: std::io::ErrorKind::Other,
        };
        let rendered = format!("{err:?}");
        assert!(rendered.contains("disk exploded"), "expected the reason in the Debug rendering, got {rendered}");
    }

    // ==== Group F: end-to-end workflows =================================

    #[test]
    fn open_existing_dir_chain_then_read_file_no_follow_end_to_end() {
        let dir = scratch_dir("e2e-read-file");
        std::fs::write(dir.join("surface.txt"), b"end-to-end").expect("seed file");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let bytes = read_file_no_follow(&dir_fd, OsStr::new("surface.txt"), &dir.join("surface.txt"), DEFAULT_MAX_READ_BYTES).expect("reads").expect("present");
        assert_eq!(bytes, b"end-to-end");
        cleanup(&dir);
    }

    #[test]
    fn open_existing_dir_chain_then_read_dir_names_end_to_end() {
        let dir = scratch_dir("e2e-list-dir");
        std::fs::write(dir.join("one.txt"), b"1").expect("seed one");
        std::fs::write(dir.join("two.txt"), b"2").expect("seed two");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        let mut names: Vec<String> = read_dir_names(&dir_fd, &dir).expect("lists").into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["one.txt".to_string(), "two.txt".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_missing_leaf_stays_none_after_unrelated_siblings_are_added() {
        let dir = scratch_dir("e2e-missing-stays-none");
        let dir_fd = open_existing_dir_chain(&dir).expect("pins dir");
        assert!(read_file_no_follow(&dir_fd, OsStr::new("absent.txt"), &dir.join("absent.txt"), DEFAULT_MAX_READ_BYTES).expect("no error").is_none());
        std::fs::write(dir.join("sibling.txt"), b"unrelated").expect("seed unrelated sibling");
        let dir_fd_again = open_existing_dir_chain(&dir).expect("re-pins dir");
        assert!(read_file_no_follow(&dir_fd_again, OsStr::new("absent.txt"), &dir.join("absent.txt"), DEFAULT_MAX_READ_BYTES).expect("no error").is_none());
        cleanup(&dir);
    }

    #[test]
    fn end_to_end_multi_level_descent_via_open_dir_at_then_bounded_read() {
        let dir = scratch_dir("e2e-multi-level-bounded-read");
        std::fs::create_dir_all(dir.join("gates").join("receipts").join("gate-x")).expect("seed nested dirs");
        std::fs::write(dir.join("gates").join("receipts").join("gate-x").join("STATUS.md"), b"pass").expect("seed leaf");
        let root_fd = open_existing_dir_chain(&dir).expect("pins root");
        let gates_fd = open_dir_at(&root_fd, OsStr::new("gates"), &dir.join("gates")).expect("opens gates");
        let receipts_fd = open_dir_at(&gates_fd, OsStr::new("receipts"), &dir.join("gates").join("receipts")).expect("opens receipts");
        let gate_x_fd = open_dir_at(&receipts_fd, OsStr::new("gate-x"), &dir.join("gates").join("receipts").join("gate-x")).expect("opens gate-x");
        let bytes = read_file_no_follow(&gate_x_fd, OsStr::new("STATUS.md"), &dir.join("gates").join("receipts").join("gate-x").join("STATUS.md"), DEFAULT_MAX_READ_BYTES)
            .expect("reads")
            .expect("present");
        assert_eq!(bytes, b"pass");
        cleanup(&dir);
    }
}
