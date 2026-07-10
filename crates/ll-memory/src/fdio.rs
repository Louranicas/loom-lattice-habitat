//! Fd-relative directory/file primitives shared by [`crate::graph`]'s
//! `export_vault` and [`crate::store`]'s `CapsuleStore::open`/`persist`.
//!
//! # Security background (the P7 SHO finding this module closes)
//!
//! Both call sites previously resolved a caller-supplied directory/file
//! PATH STRING fresh at every `fs::create_dir_all`/`fs::write`/
//! `fs::read_to_string` call. A hostile actor with local write access to
//! that path's ancestor chain (or a pre-placed symlink at the final
//! filename itself) could redirect any of those calls onto an arbitrary,
//! attacker-chosen file the moment the check (if any) and the actual I/O
//! call raced apart — a classic TOCTOU symlink-follow. This is the
//! identical defect class `ll_cli::profiles::store` closed for
//! `.lattice/keymap/{active,prior}.toml` after three live cross-family
//! security-judge rounds rejected every PATH-BASED mitigation
//! (canonicalize plus `starts_with`, or `symlink_metadata` before the
//! call) as still racy; only an fd-relative design closed it there, so
//! this module mirrors that design rather than re-inventing a weaker one.
//!
//! # Design: pin every ancestor directory ONCE, never re-resolve a path
//!
//! [`open_dir_chain`] opens every path component of a directory from a
//! trusted anchor (`/` for an absolute path, the process's current
//! directory for a relative one — the same trust boundary
//! `ll_cli::profiles::store::open_keymap_dir` grants its own `base_dir`)
//! through to the target directory, threading one [`OwnedFd`] forward via
//! `openat(O_DIRECTORY | O_NOFOLLOW, ..)` at every step. Once that chain is
//! pinned, every subsequent read/write/rename callers perform is resolved
//! by the kernel relative to an already-open directory *inode*, never by
//! re-walking the path string — so an attacker swapping any ancestor
//! component for a symlink AFTER the chain was pinned cannot redirect
//! anything already opened against it. A symlink encountered while pinning
//! (or found at the final leaf name) is refused outright
//! ([`FdIoError::UnsafeTarget`]) rather than followed.
//!
//! [`write_file_exclusive`] then publishes a file atomically within an
//! already-pinned directory fd: it refuses an existing symlink at the
//! target name, opens a same-directory temp file `O_EXCL | O_NOFOLLOW` (so
//! a pre-placed symlink at the predictable temp name is refused rather than
//! written through), writes+syncs it, and `renameat`s it onto the final
//! name — an atomic, fd-relative publish that replaces whatever directory
//! ENTRY currently sits there without ever dereferencing it.
//! [`read_file_no_follow`] is the read-side mirror: `openat(.., O_NOFOLLOW)`
//! refuses a symlinked leaf rather than reading through it, and reports a
//! missing leaf as `Ok(None)` rather than an error (the caller decides what
//! "absent" means).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{mkdirat, open, openat, renameat, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

/// The single error type every fd-relative operation in this module
/// returns. Deliberately narrower than [`crate::graph::GraphError`]/
/// [`crate::store::StoreError`] — each caller maps this into its own public
/// error type (via a small `From`/match, not a blanket conversion) so this
/// module stays a pure mechanism, never a policy surface.
#[derive(Debug)]
pub(crate) enum FdIoError {
    /// A symlink was found where a plain directory/file was required —
    /// refused rather than followed (see this module's own docs for why).
    UnsafeTarget {
        /// The path (for display only) whose entry was refused.
        path: String,
    },
    /// Any other I/O failure (missing ancestor when none may be created,
    /// permission denied, a plain file blocking a directory component,
    /// disk-full on write, ...).
    Io {
        /// The path (for display only) the failing operation concerned.
        path: String,
        /// A human-readable reason, rendered from the underlying `Errno`/
        /// `io::Error`.
        reason: String,
        /// The underlying failure's [`std::io::ErrorKind`] — kept
        /// alongside `reason` (rather than only the rendered string) so a
        /// caller can distinguish "the target does not exist yet"
        /// (`ErrorKind::NotFound`, i.e. `ENOENT`) from every OTHER I/O
        /// failure (permission denied, a plain file blocking a directory
        /// component, disk-full, ...) via [`FdIoError::is_not_found`]
        /// without re-parsing the rendered reason string. This is the P7
        /// SHO r3 finding this field closes: `crate::graph::audit_bidi`/
        /// `audit_staleness` previously collapsed BOTH cases to the same
        /// benign "vault missing" outcome, so an existing-but-unreadable
        /// vault silently audited as an empty/all-missing GREEN report
        /// instead of surfacing `GraphError::Read`.
        kind: std::io::ErrorKind,
    },
}

impl FdIoError {
    /// Returns `true` if this is an [`FdIoError::Io`] failure whose
    /// underlying errno was `ENOENT` (`std::io::ErrorKind::NotFound`) — the
    /// genuinely-missing-target case a caller may treat as benign, as
    /// opposed to every OTHER I/O failure (permission denied, a plain file
    /// blocking a directory component, ...), which is a real error a caller
    /// must not silently swallow into the same "missing" outcome.
    #[must_use]
    pub(crate) fn is_not_found(&self) -> bool {
        matches!(self, FdIoError::Io { kind, .. } if *kind == std::io::ErrorKind::NotFound)
    }
}

fn io_reason(errno: Errno) -> String {
    std::io::Error::from(errno).to_string()
}

fn io_kind(errno: Errno) -> std::io::ErrorKind {
    std::io::Error::from(errno).kind()
}

/// Opens `dir` as a single, owned directory file descriptor, pinning every
/// path component from a trusted anchor (see this module's own docs) so
/// nothing past this call re-resolves `dir`'s path string. If
/// `create_missing` is set, a missing component at any level is created
/// (`mkdirat`, tolerating a concurrent creator's `EEXIST`) rather than
/// refused — the fd-relative equivalent of `fs::create_dir_all`; if unset,
/// a missing component is reported as [`FdIoError::Io`] (the caller
/// decides whether "missing" means "nothing to open yet" or a hard
/// failure).
///
/// A symlink at any component (or a plain file blocking a directory
/// component — indistinguishable from a refused symlink once
/// `O_NOFOLLOW` and `O_DIRECTORY` both apply, see
/// [`open_dir_component`]'s own doc) is refused as
/// [`FdIoError::UnsafeTarget`] rather than traversed.
pub(crate) fn open_dir_chain(dir: &Path, create_missing: bool) -> Result<OwnedFd, FdIoError> {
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
        fd = open_dir_component(&fd, name, &display, create_missing)?;
    }
    Ok(fd)
}

/// Opens the anchor directory (`/` for an absolute path, `.` for a
/// relative one) a fresh [`open_dir_chain`] call starts from. This anchor
/// is trusted the same way `ll_cli::profiles::store::open_keymap_dir`
/// trusts its own `base_dir`: it must already exist, and is never created
/// here.
fn open_anchor(anchor: &Path) -> Result<OwnedFd, FdIoError> {
    open(anchor, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| FdIoError::Io {
        path: anchor.display().to_string(),
        reason: io_reason(errno),
        kind: io_kind(errno),
    })
}

/// Opens (or, if `create_missing` and absent, creates then opens) `name` as
/// a subdirectory of `parent_fd`, `O_NOFOLLOW`-guarded so a symlink at
/// `name` is refused rather than traversed.
///
/// # A Linux `O_DIRECTORY | O_NOFOLLOW` errno nuance
///
/// With `O_NOFOLLOW` alone, `open`ing a symlink fails `ELOOP`; combined
/// with `O_DIRECTORY`, the kernel instead reports `ENOTDIR` (the refused
/// symlink is, correctly, "not a directory" once not followed). The same
/// `ENOTDIR` is also what a plain, non-symlink file blocking the same
/// component reports — the two are indistinguishable from the errno alone,
/// so (matching `ll_cli::profiles::store::open_dir_component`'s own,
/// already-judged precedent) both are treated as the same refusal here.
fn open_dir_component(parent_fd: &OwnedFd, name: &OsStr, display_path: &Path, create_missing: bool) -> Result<OwnedFd, FdIoError> {
    let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent_fd, name, oflags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(FdIoError::UnsafeTarget {
            path: display_path.display().to_string(),
        }),
        Err(Errno::NOENT) if create_missing => {
            match mkdirat(parent_fd, name, Mode::from(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(errno) => {
                    return Err(FdIoError::Io {
                        path: display_path.display().to_string(),
                        reason: io_reason(errno),
                        kind: io_kind(errno),
                    })
                }
            }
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
        Err(errno) => Err(FdIoError::Io {
            path: display_path.display().to_string(),
            reason: io_reason(errno),
            kind: io_kind(errno),
        }),
    }
}

/// Reads `filename` (relative to the already-pinned `dir_fd`) as raw
/// bytes, refusing to follow a symlinked target. Returns `Ok(None)` if
/// `filename` does not exist — the caller decides what "absent" means,
/// mirroring `ll_cli::profiles::store::read_toml`'s own convention.
pub(crate) fn read_file_no_follow(dir_fd: &OwnedFd, filename: &OsStr, display_path: &Path) -> Result<Option<Vec<u8>>, FdIoError> {
    let oflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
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
    let mut file = File::from(owned_fd);
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|err| FdIoError::Io {
        path: display_path.display().to_string(),
        reason: err.to_string(),
        kind: err.kind(),
    })?;
    Ok(Some(buf))
}

/// Lists every directory entry's file name directly inside an
/// already-pinned directory fd (skipping `.`/`..`), the fd-relative
/// mirror of [`read_file_no_follow`] for LISTING rather than reading a
/// single leaf — the P7 SHO MED/LOW residual this closes: `crate::graph`'s
/// `audit_bidi` previously called `fs::read_dir(vault_dir)` on the caller-
/// supplied PATH STRING, which both follows a symlinked `vault_dir` itself
/// (`opendir` dereferences its final path component) and re-resolves that
/// string fresh at call time.
///
/// Internally, [`Dir::read_from`] opens an INDEPENDENT descriptor via
/// `openat(dir_fd, ".", ..)` — resolved relative to the already-pinned
/// `dir_fd`, never by re-walking `display_path`'s string — so a symlink
/// swapped in for the directory (or any ancestor) after [`open_dir_chain`]
/// pinned it cannot redirect what gets listed. This function classifies
/// nothing about each entry (a subdirectory or a symlinked leaf is
/// returned exactly like a plain file); callers refuse a symlinked LEAF
/// themselves when they subsequently read it via [`read_file_no_follow`].
///
/// # Errors
///
/// Returns [`FdIoError::Io`] if the directory cannot be re-opened for
/// listing, or if reading any single entry fails.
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

/// The process-local monotonic counter [`tmp_name_for`] draws from —
/// module-scoped (mirroring `ll_cli::profiles::store::TMP_NAME_COUNTER`)
/// so concurrent callers (and repeated calls within one process) never
/// collide on the same temp name, and so a `#[cfg(test)]`-only peek can
/// lower-bound its next value without incrementing it.
static TMP_NAME_COUNTER: AtomicU64 = AtomicU64::new(0);

fn tmp_name_for(filename: &str) -> String {
    let n = TMP_NAME_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("{filename}.tmp-{pid}-{n}")
}

/// Reads [`TMP_NAME_COUNTER`]'s current value WITHOUT incrementing it —
/// test-only, mirroring `ll_cli::profiles::store::peek_tmp_counter`'s own
/// doc for why a test needs this to pre-place a decoy at a future temp
/// name.
#[cfg(test)]
pub(crate) fn peek_tmp_counter() -> u64 {
    TMP_NAME_COUNTER.load(Ordering::Relaxed)
}

/// Bounded attempts [`create_temp_exclusive`] makes at finding a fresh temp
/// name before giving up — see `ll_cli::profiles::store::MAX_TEMP_ATTEMPTS`
/// for why a handful of retries is enough against a persistent attacker
/// without looping unboundedly.
const MAX_TEMP_ATTEMPTS: u8 = 8;

fn create_temp_exclusive(dir_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(String, File), FdIoError> {
    let oflags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let tmp_name = tmp_name_for(filename);
        match openat(dir_fd, tmp_name.as_str(), oflags, Mode::from(0o600)) {
            Ok(fd) => return Ok((tmp_name, File::from(fd))),
            Err(Errno::EXIST) => {}
            Err(errno) => {
                return Err(FdIoError::Io {
                    path: display_path.display().to_string(),
                    reason: io_reason(errno),
                    kind: io_kind(errno),
                })
            }
        }
    }
    Err(FdIoError::UnsafeTarget {
        path: display_path.display().to_string(),
    })
}

/// Best-effort removal of a leftover temp file after a failed write/rename
/// — deliberately never replaces the ORIGINAL failure the caller already
/// knows about (see `ll_cli::profiles::store::remove_temp_best_effort`'s
/// own doc for why), but an unexpected cleanup failure (anything but the
/// temp file already being gone) is still surfaced on `stderr` so it stays
/// observable rather than silently disappearing.
fn remove_temp_best_effort(dir_fd: &OwnedFd, tmp_name: &str, context: &str) {
    if let Err(errno) = unlinkat(dir_fd, tmp_name, AtFlags::empty()) {
        if errno != Errno::NOENT {
            eprintln!("ll-memory: warning: failed to clean up temp file '{tmp_name}' ({context}): {}", io_reason(errno));
        }
    }
}

/// Refuses `filename` (relative to `dir_fd`) if it currently exists as a
/// symlink, via `statat(.., SYMLINK_NOFOLLOW)` (never follows the link
/// itself). Not itself what closes the write-through race — the
/// fd-relative `renameat` in [`write_file_exclusive`] does that by
/// construction, since `rename` always replaces the target directory ENTRY
/// without ever following it — this is a policy refusal so a caller gets a
/// typed [`FdIoError::UnsafeTarget`] rather than silently clobbering a
/// foreign symlink's directory entry.
fn refuse_if_symlink(dir_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(), FdIoError> {
    match statat(dir_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => Err(FdIoError::UnsafeTarget {
            path: display_path.display().to_string(),
        }),
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(FdIoError::Io {
            path: display_path.display().to_string(),
            reason: io_reason(errno),
            kind: io_kind(errno),
        }),
    }
}

/// Writes `contents` to `filename` (relative to the already-pinned
/// `dir_fd`), refusing an existing symlink at that name and publishing
/// atomically via a same-directory `O_EXCL` temp file + fd-relative
/// `renameat` — the identical publish shape
/// `ll_cli::profiles::store::write_toml` uses, generalized from TOML text
/// to raw bytes so both [`crate::store::CapsuleStore::persist`] (JSON) and
/// [`crate::graph::export_vault`] (markdown) can share it.
///
/// The temp file is removed (best-effort) on any failure past its
/// creation, so a failed write never leaves a `.tmp-*` file behind.
pub(crate) fn write_file_exclusive(dir_fd: &OwnedFd, filename: &str, display_path: &Path, contents: &[u8]) -> Result<(), FdIoError> {
    refuse_if_symlink(dir_fd, filename, display_path)?;

    let (tmp_name, mut file) = create_temp_exclusive(dir_fd, filename, display_path)?;
    let write_result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_result {
        remove_temp_best_effort(dir_fd, &tmp_name, "temp-file write failed");
        return Err(FdIoError::Io {
            path: display_path.display().to_string(),
            reason: err.to_string(),
            kind: err.kind(),
        });
    }
    renameat(dir_fd, tmp_name.as_str(), dir_fd, filename).map_err(|errno| {
        remove_temp_best_effort(dir_fd, &tmp_name, "rename failed after temp-file write");
        FdIoError::Io {
            path: display_path.display().to_string(),
            reason: io_reason(errno),
            kind: io_kind(errno),
        }
    })
}

/// Returns `path`'s parent directory for [`open_dir_chain`] to pin, or `.`
/// if `path` has no parent component (a bare filename) — the same
/// cwd-relative fallback `ll_cli::profiles::store` grants its own
/// `base_dir` default.
pub(crate) fn parent_dir_or_cwd(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{open_dir_chain, parent_dir_or_cwd, read_file_no_follow, write_file_exclusive, FdIoError};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-memory-fdio-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- open_dir_chain: create_missing = true (mkdir -p semantics) ---------------

    #[test]
    fn open_dir_chain_creates_a_missing_single_level() {
        let dir = scratch_dir("create-single");
        let target = dir.join("vault");
        assert!(open_dir_chain(&target, true).is_ok());
        assert!(target.is_dir());
        cleanup(&dir);
    }

    #[test]
    fn open_dir_chain_creates_multiple_missing_levels() {
        let dir = scratch_dir("create-multi");
        let target = dir.join("a").join("b").join("c");
        assert!(open_dir_chain(&target, true).is_ok());
        assert!(target.is_dir());
        cleanup(&dir);
    }

    #[test]
    fn open_dir_chain_create_missing_is_idempotent() {
        let dir = scratch_dir("create-idempotent");
        let target = dir.join("vault");
        assert!(open_dir_chain(&target, true).is_ok());
        assert!(open_dir_chain(&target, true).is_ok());
        cleanup(&dir);
    }

    #[test]
    fn open_dir_chain_non_creating_fails_on_missing() {
        let dir = scratch_dir("non-creating-missing");
        let target = dir.join("absent");
        let err = open_dir_chain(&target, false).expect_err("must fail");
        assert!(matches!(err, FdIoError::Io { .. }));
        cleanup(&dir);
    }

    #[test]
    fn open_dir_chain_non_creating_succeeds_on_existing() {
        let dir = scratch_dir("non-creating-existing");
        assert!(open_dir_chain(&dir, false).is_ok());
        cleanup(&dir);
    }

    // ---- open_dir_chain: symlink refusal at any component --------------------------

    #[test]
    fn open_dir_chain_refuses_a_symlinked_leaf_directory() {
        let dir = scratch_dir("symlink-leaf");
        let outside = scratch_dir("symlink-leaf-outside");
        let target = dir.join("vault");
        std::os::unix::fs::symlink(&outside, &target).expect("seed symlink");
        let err = open_dir_chain(&target, true).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn open_dir_chain_refuses_a_symlinked_ancestor_directory() {
        let dir = scratch_dir("symlink-ancestor");
        let outside = scratch_dir("symlink-ancestor-outside");
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("seed symlink");
        let target = linked.join("vault");
        let err = open_dir_chain(&target, true).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(!outside.join("vault").exists(), "must never traverse through the symlinked ancestor");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- write_file_exclusive / read_file_no_follow: round trip -------------------

    #[test]
    fn write_then_read_round_trips() {
        let dir = scratch_dir("write-read-round-trip");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"hello").expect("writes");
        let read_back = read_file_no_follow(&dir_fd, std::ffi::OsStr::new("note.md"), &dir.join("note.md"))
            .expect("reads")
            .expect("present");
        assert_eq!(read_back, b"hello");
        cleanup(&dir);
    }

    #[test]
    fn write_file_exclusive_overwrites_an_existing_regular_file() {
        let dir = scratch_dir("overwrite-regular");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"first").expect("writes");
        write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"second").expect("overwrites");
        let read_back = read_file_no_follow(&dir_fd, std::ffi::OsStr::new("note.md"), &dir.join("note.md"))
            .expect("reads")
            .expect("present");
        assert_eq!(read_back, b"second");
        cleanup(&dir);
    }

    #[test]
    fn read_file_no_follow_reports_a_missing_leaf_as_none() {
        let dir = scratch_dir("read-missing-leaf");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        let result = read_file_no_follow(&dir_fd, std::ffi::OsStr::new("absent.md"), &dir.join("absent.md")).expect("no error for absent");
        assert!(result.is_none());
        cleanup(&dir);
    }

    #[test]
    fn write_leaves_no_leftover_tmp_file_behind() {
        let dir = scratch_dir("no-leftover-tmp");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"hello").expect("writes");
        let leftover: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover.is_empty(), "found leftover temp files: {leftover:?}");
        cleanup(&dir);
    }

    // ---- write_file_exclusive: symlink refusal (leaf + predictable temp name) -----

    #[test]
    fn write_refuses_a_preexisting_symlinked_leaf_and_leaves_the_target_untouched() {
        let dir = scratch_dir("write-symlink-leaf");
        let outside = scratch_dir("write-symlink-leaf-outside");
        let decoy = outside.join("decoy.md");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");
        let leaf = dir.join("note.md");
        std::os::unix::fs::symlink(&decoy, &leaf).expect("seed attacker symlink");

        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        let err = write_file_exclusive(&dir_fd, "note.md", &leaf, b"attacker payload").expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn write_refuses_when_the_temp_file_name_is_preempted_by_a_symlink() {
        let dir = scratch_dir("write-symlink-temp-name");
        let outside = scratch_dir("write-symlink-temp-name-outside");
        let decoy = outside.join("decoy.md");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");

        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        let pid = std::process::id();
        let window = super::peek_tmp_counter()..super::peek_tmp_counter() + 500;
        for n in window {
            let tmp_name = format!("note.md.tmp-{pid}-{n}");
            std::os::unix::fs::symlink(&decoy, dir.join(&tmp_name)).expect("seed decoy symlink");
        }

        let err = write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"attacker payload").expect_err("must refuse eventually");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- THE MARQUEE TEST: open the dir fd, THEN swap a component for a symlink ---
    // (proves the pin-then-use race is closed, not just the pre-existing case)

    #[test]
    fn write_through_an_already_pinned_fd_lands_inside_the_original_dir_even_after_the_leaf_is_swapped_for_a_symlink() {
        let dir = scratch_dir("marquee-swap-after-pin");
        let outside = scratch_dir("marquee-swap-after-pin-outside");
        let decoy = outside.join("decoy.md");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");

        // Pin the directory fd FIRST -- this is the moment a path-based
        // check-then-use design would have already "checked" and moved on.
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");

        // NOW an attacker swaps the leaf name for a symlink pointing
        // outside `dir`, entirely after the fd was pinned.
        let leaf = dir.join("note.md");
        std::os::unix::fs::symlink(&decoy, &leaf).expect("attacker swaps leaf for a symlink post-pin");

        // The write-through-the-held-fd must still refuse (refuse_if_symlink
        // checks fd-relative, and even if it didn't, renameat never follows).
        let err = write_file_exclusive(&dir_fd, "note.md", &leaf, b"attacker payload").expect_err("must refuse, not follow");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch", "the swap-after-pin race must never write through the symlink");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn write_through_an_already_pinned_fd_still_lands_in_the_original_dir_when_the_ancestor_is_swapped_for_a_symlink_after_pinning() {
        let dir = scratch_dir("marquee-ancestor-swap-after-pin");
        let outside = scratch_dir("marquee-ancestor-swap-after-pin-outside");
        let moved_original = dir.with_extension("moved-original");

        // Pin the directory fd FIRST -- this is the moment a path-based
        // check-then-use design would have already "checked" and moved on.
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");

        // NOW an attacker renames `dir` out of the way (a directory rename
        // never invalidates an already-open fd to it -- unlike `rmdir`,
        // which orphans the directory and refuses further child creation
        // through any fd, a genuine filesystem restriction unrelated to
        // this race) and replaces `dir`'s ORIGINAL path with a symlink to
        // `outside`. The ALREADY-PINNED `dir_fd` still refers to the SAME
        // underlying directory inode -- there is no path left for this
        // swap to redirect.
        std::fs::rename(&dir, &moved_original).expect("attacker renames dir out of the way");
        std::os::unix::fs::symlink(&outside, &dir).expect("attacker replaces dir's original path with a symlink");

        write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"still safe").expect("write through the pinned fd must still succeed, unaffected by the swap");
        assert!(!outside.join("note.md").exists(), "the write must never land through the new symlink");
        assert!(
            moved_original.join("note.md").exists(),
            "the write must land wherever dir_fd was pinned, now only reachable via moved_original"
        );

        // Clean up the symlink dirent itself (not its target) before
        // `cleanup` recurses.
        let _ = std::fs::remove_file(&dir);
        cleanup(&moved_original);
        cleanup(&outside);
    }

    // ---- read_dir_names ---------------------------------------------------------------

    #[test]
    fn read_dir_names_lists_every_plain_file_directly_inside() {
        let dir = scratch_dir("read-dir-names-basic");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        write_file_exclusive(&dir_fd, "a.md", &dir.join("a.md"), b"a").expect("writes a");
        write_file_exclusive(&dir_fd, "b.md", &dir.join("b.md"), b"b").expect("writes b");
        let mut names: Vec<String> = super::read_dir_names(&dir_fd, &dir)
            .expect("lists")
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["a.md".to_string(), "b.md".to_string()]);
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_of_an_empty_directory_is_empty() {
        let dir = scratch_dir("read-dir-names-empty");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        let names = super::read_dir_names(&dir_fd, &dir).expect("lists");
        assert!(names.is_empty());
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_never_reports_dot_or_dotdot() {
        let dir = scratch_dir("read-dir-names-dotfiles");
        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        write_file_exclusive(&dir_fd, "note.md", &dir.join("note.md"), b"x").expect("writes");
        let names: Vec<String> = super::read_dir_names(&dir_fd, &dir)
            .expect("lists")
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n == "." || n == ".."));
        cleanup(&dir);
    }

    #[test]
    fn read_dir_names_through_an_already_pinned_fd_is_immune_to_a_post_pin_directory_swap() {
        // The read-side mirror of this module's own write-side marquee test:
        // pin the dir fd FIRST, THEN have an attacker rename the real
        // directory aside and replace its original path with a symlink to
        // an outside directory holding a decoy file -- listing through the
        // already-pinned fd must still enumerate the ORIGINAL directory's
        // entries, never the decoy's.
        let dir = scratch_dir("read-dir-names-marquee-swap");
        let outside = scratch_dir("read-dir-names-marquee-swap-outside");
        std::fs::write(outside.join("decoy.md"), "attacker file").expect("seed decoy");

        let dir_fd = open_dir_chain(&dir, false).expect("pins dir");
        write_file_exclusive(&dir_fd, "real.md", &dir.join("real.md"), b"real").expect("writes real note");

        let moved_original = dir.with_extension("moved-original");
        std::fs::rename(&dir, &moved_original).expect("attacker renames dir out of the way");
        std::os::unix::fs::symlink(&outside, &dir).expect("attacker replaces dir with a symlink to outside");

        let names: Vec<String> = super::read_dir_names(&dir_fd, &dir)
            .expect("lists through the pinned fd")
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["real.md".to_string()], "must list the ORIGINAL pinned directory, not the swapped-in decoy dir");

        let _ = std::fs::remove_file(&dir);
        cleanup(&moved_original);
        cleanup(&outside);
    }

    // ---- parent_dir_or_cwd -----------------------------------------------------------

    #[test]
    fn parent_dir_or_cwd_returns_the_actual_parent() {
        let dir = scratch_dir("parent-actual");
        let path = dir.join("file.txt");
        assert_eq!(parent_dir_or_cwd(&path), dir);
        cleanup(&dir);
    }

    #[test]
    fn parent_dir_or_cwd_falls_back_to_cwd_for_a_bare_filename() {
        assert_eq!(parent_dir_or_cwd(std::path::Path::new("file.txt")), PathBuf::from("."));
    }
}
