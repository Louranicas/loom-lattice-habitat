//! Fd-relative directory/file primitives for [`super::snapshot`]'s on-disk
//! session-snapshot writer/reader — T8.2's own, independent reimplementation
//! of the fd-relative TOCTOU-closing design the frozen `ll_memory::fdio`
//! (studied, never imported across the crate boundary per this build's G6/
//! security law) and `ll_cli::profiles::store` already ship.
//!
//! # Why fd-relative, not a re-checked path string
//!
//! A caller-influenceable directory (this crate's own
//! `persist::snapshot::DEFAULT_SNAPSHOT_DIR`, `.lattice/daemon/`, is exactly
//! such a path) resolved fresh at every `fs::write`/`fs::read_to_string`
//! call is racy: a symlink placed at any ancestor component, or at the
//! final filename itself, between a check and the actual I/O call can
//! redirect that call onto an attacker-chosen file. [`pin_directory`] closes
//! this by opening every path component ONCE, from a trusted anchor,
//! threading a single [`OwnedFd`] forward via `openat(O_DIRECTORY |
//! O_NOFOLLOW, ..)` — every later read/write this module performs resolves
//! against that already-open directory *inode*, never by re-walking the
//! path string, so a swap performed after pinning cannot redirect anything.
//! A symlink encountered while pinning (or at the final leaf name) is
//! refused outright ([`FdIoError::UnsafeTarget`]) rather than followed.
//!
//! [`write_exclusive`] then publishes a file atomically within an
//! already-pinned directory fd: refuses an existing symlink at the target
//! name, opens a same-directory temp file `O_EXCL | O_NOFOLLOW` (a
//! pre-placed symlink at the predictable temp name is refused, not written
//! through), writes and syncs it, then `renameat`s it onto the final name —
//! `rename` always replaces the target directory ENTRY without ever
//! dereferencing it. [`read_no_follow`] is the read-side mirror:
//! `openat(.., O_NOFOLLOW)` refuses a symlinked leaf, and reports a missing
//! leaf as `Ok(None)` rather than an error (the caller decides what
//! "absent" means).

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{mkdirat, open, openat, renameat, statat, unlinkat, AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

/// Every fallible outcome this module's fd-relative primitives can produce.
/// Deliberately narrower than [`super::snapshot::PersistError`] — that type
/// maps this one into its own public error surface via a small, explicit
/// match, so this module stays a pure I/O mechanism, never a policy layer.
#[derive(Debug)]
pub(crate) enum FdIoError {
    /// A symlink (or any non-directory blocking a directory component) was
    /// found where a plain directory/file was required — refused rather
    /// than followed or overwritten through.
    UnsafeTarget {
        /// The path (display-only) whose entry was refused.
        path: String,
    },
    /// Any other I/O failure: a missing ancestor when none may be created,
    /// permission denied, disk-full, or similar.
    Io {
        /// The path (display-only) the failing operation concerned.
        path: String,
        /// A human-readable rendering of the underlying failure.
        reason: String,
        /// The underlying failure's [`std::io::ErrorKind`] — kept alongside
        /// `reason` so a caller can distinguish "the target does not exist
        /// yet" from every OTHER I/O failure without re-parsing `reason`.
        kind: std::io::ErrorKind,
    },
}

impl FdIoError {
    /// Returns `true` for an [`FdIoError::Io`] failure whose underlying
    /// errno was `ENOENT` — the genuinely-missing-target case a caller may
    /// treat as benign, distinct from every other I/O failure (permission
    /// denied, a blocking plain file, disk-full, ...), which must never be
    /// silently collapsed into the same "missing" outcome.
    pub(crate) fn is_not_found(&self) -> bool {
        matches!(self, FdIoError::Io { kind, .. } if *kind == std::io::ErrorKind::NotFound)
    }
}

fn describe(errno: Errno) -> (String, std::io::ErrorKind) {
    let io_err = std::io::Error::from(errno);
    (io_err.to_string(), io_err.kind())
}

fn io_error_at(display_path: &Path, errno: Errno) -> FdIoError {
    let (reason, kind) = describe(errno);
    FdIoError::Io {
        path: display_path.display().to_string(),
        reason,
        kind,
    }
}

fn unsafe_target_at(display_path: &Path) -> FdIoError {
    FdIoError::UnsafeTarget {
        path: display_path.display().to_string(),
    }
}

/// Opens the trusted starting point a fresh [`pin_directory`] call anchors
/// from: `/` for an absolute path, `.` (the process cwd) for a relative
/// one. This anchor is trusted by construction (it must already exist) and
/// is never itself created.
fn open_anchor(anchor: &Path) -> Result<OwnedFd, FdIoError> {
    open(anchor, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
        .map_err(|errno| io_error_at(anchor, errno))
}

/// Opens (creating first, if `create_missing`, tolerating a concurrent
/// creator's `EEXIST`) `name` as a subdirectory of `parent_fd`,
/// `O_NOFOLLOW`-guarded so a symlink at `name` is refused rather than
/// traversed. On Linux, `O_DIRECTORY | O_NOFOLLOW` against a symlink
/// reports `ENOTDIR` (the same errno a plain, non-symlink file blocking the
/// component would report) — both are indistinguishable from the errno
/// alone, so both are treated as the same refusal here.
fn open_or_create_component(parent_fd: &OwnedFd, name: &OsStr, display_path: &Path, create_missing: bool) -> Result<OwnedFd, FdIoError> {
    let open_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent_fd, name, open_flags, Mode::empty()) {
        Ok(fd) => return Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => return Err(unsafe_target_at(display_path)),
        Err(Errno::NOENT) if !create_missing => return Err(io_error_at(display_path, Errno::NOENT)),
        Err(Errno::NOENT) => {}
        Err(errno) => return Err(io_error_at(display_path, errno)),
    }
    match mkdirat(parent_fd, name, Mode::from(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(errno) => return Err(io_error_at(display_path, errno)),
    }
    match openat(parent_fd, name, open_flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(unsafe_target_at(display_path)),
        Err(errno) => Err(io_error_at(display_path, errno)),
    }
}

/// Pins `dir` as a single, owned directory file descriptor, resolving every
/// path component from a trusted anchor exactly once (see this module's own
/// docs). If `create_missing` is set, a missing component at any level is
/// created (`mkdirat`, the fd-relative equivalent of `mkdir -p`); if unset,
/// a missing component is reported as [`FdIoError::Io`] (not-found).
///
/// # Errors
///
/// Returns [`FdIoError::UnsafeTarget`] if any component (or the leaf) is a
/// symlink (or a plain file blocking a directory component); returns
/// [`FdIoError::Io`] for any other failure to open/create a component.
pub(crate) fn pin_directory(dir: &Path, create_missing: bool) -> Result<OwnedFd, FdIoError> {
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
        fd = open_or_create_component(&fd, name, &display, create_missing)?;
    }
    Ok(fd)
}

/// Reads `filename` (relative to the already-pinned `dir_fd`) as raw bytes,
/// refusing to follow a symlinked target. Returns `Ok(None)` if `filename`
/// does not exist at all — the caller decides what "absent" means.
///
/// # Errors
///
/// Returns [`FdIoError::UnsafeTarget`] if `filename` names a symlink, or
/// [`FdIoError::Io`] for any other open/read failure.
pub(crate) fn read_no_follow(dir_fd: &OwnedFd, filename: &OsStr, display_path: &Path) -> Result<Option<Vec<u8>>, FdIoError> {
    let open_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let owned_fd = match openat(dir_fd, filename, open_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(unsafe_target_at(display_path)),
        Err(errno) => return Err(io_error_at(display_path, errno)),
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

/// Reads one regular file relative to a pinned directory without following
/// the leaf and without allocating more than `max_bytes + 1`. FIFOs,
/// devices, directories, symlinks, and files exceeding the bound are
/// refused.
pub(crate) fn read_bounded_no_follow(
    dir_fd: &OwnedFd,
    filename: &OsStr,
    display_path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, FdIoError> {
    let open_flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let owned_fd = match openat(dir_fd, filename, open_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(unsafe_target_at(display_path)),
        Err(errno) => return Err(io_error_at(display_path, errno)),
    };
    let stat = rustix::fs::fstat(&owned_fd).map_err(|errno| io_error_at(display_path, errno))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(unsafe_target_at(display_path));
    }
    if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > max_bytes as u64 {
        return Err(FdIoError::Io {
            path: display_path.display().to_string(),
            reason: format!("file exceeds the {max_bytes}-byte limit"),
            kind: std::io::ErrorKind::InvalidData,
        });
    }
    let file = File::from(owned_fd);
    let mut limited = file.take(max_bytes as u64 + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).map_err(|err| FdIoError::Io {
        path: display_path.display().to_string(),
        reason: err.to_string(),
        kind: err.kind(),
    })?;
    if buf.len() > max_bytes {
        return Err(FdIoError::Io {
            path: display_path.display().to_string(),
            reason: format!("file exceeds the {max_bytes}-byte limit"),
            kind: std::io::ErrorKind::InvalidData,
        });
    }
    Ok(Some(buf))
}

/// Lists direct children of an already-pinned directory without resolving
/// the caller's path string a second time.
pub(crate) fn read_dir_names(dir_fd: &OwnedFd, display_path: &Path) -> Result<Vec<OsString>, FdIoError> {
    let mut dir = Dir::read_from(dir_fd).map_err(|errno| io_error_at(display_path, errno))?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|errno| io_error_at(display_path, errno))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    Ok(names)
}

/// The process-local monotonic counter [`temp_name_for`] draws from, so
/// concurrent callers (and repeated calls within one process) never collide
/// on the same temp filename.
static TEMP_NAME_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_name_for(filename: &str) -> String {
    let n = TEMP_NAME_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("{filename}.tmp-{pid}-{n}")
}

/// Reads [`TEMP_NAME_COUNTER`]'s current value WITHOUT incrementing it —
/// test-only, so a test can pre-place a decoy at a future temp name.
#[cfg(test)]
pub(crate) fn peek_temp_counter() -> u64 {
    TEMP_NAME_COUNTER.load(Ordering::Relaxed)
}

/// Bounded attempts [`create_temp_exclusive`] makes at finding a fresh temp
/// name before giving up — enough retries to survive a persistent attacker
/// without looping unboundedly.
const MAX_TEMP_ATTEMPTS: u8 = 8;

fn create_temp_exclusive(dir_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(String, File), FdIoError> {
    let open_flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let tmp_name = temp_name_for(filename);
        match openat(dir_fd, tmp_name.as_str(), open_flags, Mode::from(0o600)) {
            Ok(fd) => return Ok((tmp_name, File::from(fd))),
            Err(Errno::EXIST) => {}
            Err(errno) => return Err(io_error_at(display_path, errno)),
        }
    }
    Err(unsafe_target_at(display_path))
}

/// Best-effort removal of a leftover temp file after a failed write/rename —
/// never replaces the ORIGINAL failure the caller already knows about, but
/// an unexpected cleanup failure (anything but the temp file already being
/// gone) is still surfaced so it stays observable rather than vanishing.
fn remove_temp_best_effort(dir_fd: &OwnedFd, tmp_name: &str, context: &str) {
    if let Err(errno) = unlinkat(dir_fd, tmp_name, AtFlags::empty()) {
        if errno != Errno::NOENT {
            let (reason, _) = describe(errno);
            eprintln!("ll-daemon: persist: warning: failed to clean up temp file '{tmp_name}' ({context}): {reason}");
        }
    }
}

/// Refuses `filename` (relative to `dir_fd`) if it currently exists as a
/// symlink, via `statat(.., SYMLINK_NOFOLLOW)` (never follows the link
/// itself). The atomic `renameat` in [`write_exclusive`] is what actually
/// closes the write-through race (`rename` replaces the target directory
/// ENTRY without ever dereferencing it) — this check exists so a caller
/// gets a typed [`FdIoError::UnsafeTarget`] refusal rather than silently
/// clobbering a foreign symlink's directory entry.
fn refuse_if_symlink(dir_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(), FdIoError> {
    match statat(dir_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => Err(unsafe_target_at(display_path)),
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(io_error_at(display_path, errno)),
    }
}

/// Writes `contents` to `filename` (relative to the already-pinned
/// `dir_fd`), refusing an existing symlink at that name, publishing
/// atomically via a same-directory `O_EXCL` temp file plus a fd-relative
/// `renameat`. The temp file is removed (best-effort) on any failure past
/// its creation, so a failed write never leaves a `.tmp-*` file behind.
///
/// # Errors
///
/// Returns [`FdIoError::UnsafeTarget`] if `filename` (or every attempted
/// temp name) is a pre-placed symlink; [`FdIoError::Io`] for any other
/// write/rename failure.
pub(crate) fn write_exclusive(dir_fd: &OwnedFd, filename: &str, display_path: &Path, contents: &[u8]) -> Result<(), FdIoError> {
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
        io_error_at(display_path, errno)
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{pin_directory, read_no_follow, write_exclusive, FdIoError};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-daemon-persist-fdio-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("create scratch dir: {err}"));
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- pin_directory: create_missing = true --------------------------------

    #[test]
    fn persist_remote_fdio_pin_directory_creates_a_missing_single_level() {
        let dir = scratch_dir("create-single");
        let target = dir.join("snap");
        assert!(pin_directory(&target, true).is_ok());
        assert!(target.is_dir());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_pin_directory_creates_multiple_missing_levels() {
        let dir = scratch_dir("create-multi");
        let target = dir.join("a").join("b").join("c");
        assert!(pin_directory(&target, true).is_ok());
        assert!(target.is_dir());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_pin_directory_create_missing_is_idempotent() {
        let dir = scratch_dir("create-idempotent");
        let target = dir.join("snap");
        assert!(pin_directory(&target, true).is_ok());
        assert!(pin_directory(&target, true).is_ok());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_pin_directory_non_creating_fails_on_missing() {
        let dir = scratch_dir("non-creating-missing");
        let target = dir.join("absent");
        let err = pin_directory(&target, false).expect_err("must fail");
        assert!(matches!(err, FdIoError::Io { .. }));
        assert!(err.is_not_found());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_pin_directory_non_creating_succeeds_on_existing() {
        let dir = scratch_dir("non-creating-existing");
        assert!(pin_directory(&dir, false).is_ok());
        cleanup(&dir);
    }

    // ---- pin_directory: symlink refusal ---------------------------------------

    #[test]
    fn persist_remote_fdio_pin_directory_refuses_a_symlinked_leaf() {
        let dir = scratch_dir("symlink-leaf");
        let outside = scratch_dir("symlink-leaf-outside");
        let target = dir.join("snap");
        std::os::unix::fs::symlink(&outside, &target).unwrap_or_else(|err| panic!("seed symlink: {err}"));
        let err = pin_directory(&target, true).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn persist_remote_fdio_pin_directory_refuses_a_symlinked_ancestor() {
        let dir = scratch_dir("symlink-ancestor");
        let outside = scratch_dir("symlink-ancestor-outside");
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).unwrap_or_else(|err| panic!("seed symlink: {err}"));
        let target = linked.join("snap");
        let err = pin_directory(&target, true).expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(!outside.join("snap").exists(), "must never traverse through the symlinked ancestor");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- write_exclusive / read_no_follow: round trip -------------------------

    #[test]
    fn persist_remote_fdio_write_then_read_round_trips() {
        let dir = scratch_dir("write-read-round-trip");
        let dir_fd = pin_directory(&dir, false).expect("pins dir");
        write_exclusive(&dir_fd, "snapshot.json", &dir.join("snapshot.json"), b"hello").expect("writes");
        let read_back = read_no_follow(&dir_fd, std::ffi::OsStr::new("snapshot.json"), &dir.join("snapshot.json"))
            .expect("reads")
            .expect("present");
        assert_eq!(read_back, b"hello");
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_write_exclusive_overwrites_an_existing_regular_file() {
        let dir = scratch_dir("overwrite-regular");
        let dir_fd = pin_directory(&dir, false).expect("pins dir");
        write_exclusive(&dir_fd, "snapshot.json", &dir.join("snapshot.json"), b"first").expect("writes");
        write_exclusive(&dir_fd, "snapshot.json", &dir.join("snapshot.json"), b"second").expect("overwrites");
        let read_back = read_no_follow(&dir_fd, std::ffi::OsStr::new("snapshot.json"), &dir.join("snapshot.json"))
            .expect("reads")
            .expect("present");
        assert_eq!(read_back, b"second");
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_read_no_follow_reports_a_missing_leaf_as_none() {
        let dir = scratch_dir("read-missing-leaf");
        let dir_fd = pin_directory(&dir, false).expect("pins dir");
        let result = read_no_follow(&dir_fd, std::ffi::OsStr::new("absent.json"), &dir.join("absent.json")).expect("no error for absent");
        assert!(result.is_none());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_write_leaves_no_leftover_tmp_file_behind() {
        let dir = scratch_dir("no-leftover-tmp");
        let dir_fd = pin_directory(&dir, false).expect("pins dir");
        write_exclusive(&dir_fd, "snapshot.json", &dir.join("snapshot.json"), b"hello").expect("writes");
        let leftover: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover.is_empty(), "found leftover temp files: {leftover:?}");
        cleanup(&dir);
    }

    // ---- write_exclusive: symlink refusal (leaf + predictable temp name) ------

    #[test]
    fn persist_remote_fdio_write_refuses_a_preexisting_symlinked_leaf_and_leaves_the_target_untouched() {
        let dir = scratch_dir("write-symlink-leaf");
        let outside = scratch_dir("write-symlink-leaf-outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");
        let leaf = dir.join("snapshot.json");
        std::os::unix::fs::symlink(&decoy, &leaf).unwrap_or_else(|err| panic!("seed attacker symlink: {err}"));

        let dir_fd = pin_directory(&dir, false).expect("pins dir");
        let err = write_exclusive(&dir_fd, "snapshot.json", &leaf, b"attacker payload").expect_err("must refuse");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn persist_remote_fdio_write_refuses_when_the_temp_file_name_is_preempted_by_a_symlink() {
        let dir = scratch_dir("write-symlink-temp-name");
        let outside = scratch_dir("write-symlink-temp-name-outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");

        let dir_fd = pin_directory(&dir, false).expect("pins dir");
        let pid = std::process::id();
        let window = super::peek_temp_counter()..super::peek_temp_counter() + 500;
        for n in window {
            let tmp_name = format!("snapshot.json.tmp-{pid}-{n}");
            std::os::unix::fs::symlink(&decoy, dir.join(&tmp_name)).unwrap_or_else(|err| panic!("seed decoy symlink: {err}"));
        }

        let err = write_exclusive(&dir_fd, "snapshot.json", &dir.join("snapshot.json"), b"attacker payload").expect_err("must refuse eventually");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch");
        cleanup(&dir);
        cleanup(&outside);
    }

    // ---- THE MARQUEE TEST: pin the dir fd, THEN swap the leaf for a symlink ---

    #[test]
    fn persist_remote_fdio_write_through_an_already_pinned_fd_refuses_a_leaf_swapped_for_a_symlink_after_pinning() {
        let dir = scratch_dir("marquee-swap-after-pin");
        let outside = scratch_dir("marquee-swap-after-pin-outside");
        let decoy = outside.join("decoy.json");
        std::fs::write(&decoy, "do-not-touch").expect("seed decoy");

        // Pin the directory fd FIRST -- this is the moment a path-based
        // check-then-use design would have already "checked" and moved on.
        let dir_fd = pin_directory(&dir, false).expect("pins dir");

        // NOW an attacker swaps the leaf name for a symlink pointing
        // outside `dir`, entirely after the fd was pinned.
        let leaf = dir.join("snapshot.json");
        std::os::unix::fs::symlink(&decoy, &leaf).unwrap_or_else(|err| panic!("attacker swaps leaf for a symlink post-pin: {err}"));

        let err = write_exclusive(&dir_fd, "snapshot.json", &leaf, b"attacker payload").expect_err("must refuse, not follow");
        assert!(matches!(err, FdIoError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch", "the swap-after-pin race must never write through the symlink");
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn persist_remote_fdio_write_through_an_already_pinned_fd_still_lands_in_the_original_dir_when_the_ancestor_is_swapped_after_pinning() {
        let dir = scratch_dir("marquee-ancestor-swap-after-pin");
        let outside = scratch_dir("marquee-ancestor-swap-after-pin-outside");
        let moved_original = dir.with_extension("moved-original");

        let dir_fd = pin_directory(&dir, false).expect("pins dir");

        // An attacker renames `dir` out of the way (a directory rename
        // never invalidates an already-open fd to it) and replaces its
        // original path with a symlink to `outside`. The ALREADY-PINNED
        // `dir_fd` still refers to the same underlying directory inode.
        std::fs::rename(&dir, &moved_original).expect("attacker renames dir out of the way");
        std::os::unix::fs::symlink(&outside, &dir).unwrap_or_else(|err| panic!("attacker replaces dir's original path with a symlink: {err}"));

        write_exclusive(&dir_fd, "snapshot.json", &dir.join("snapshot.json"), b"still safe").expect("write through the pinned fd must still succeed");
        assert!(!outside.join("snapshot.json").exists(), "the write must never land through the new symlink");
        assert!(
            moved_original.join("snapshot.json").exists(),
            "the write must land wherever dir_fd was pinned, now only reachable via moved_original"
        );

        let _ = std::fs::remove_file(&dir);
        cleanup(&moved_original);
        cleanup(&outside);
    }

    // ---- is_not_found ----------------------------------------------------------

    #[test]
    fn persist_remote_fdio_is_not_found_is_true_only_for_a_genuinely_missing_target() {
        let dir = scratch_dir("is-not-found-true");
        let err = pin_directory(&dir.join("absent"), false).expect_err("missing");
        assert!(err.is_not_found());
        cleanup(&dir);
    }

    #[test]
    fn persist_remote_fdio_is_not_found_is_false_for_an_unsafe_target() {
        let dir = scratch_dir("is-not-found-false-unsafe");
        let outside = scratch_dir("is-not-found-false-unsafe-outside");
        let target = dir.join("snap");
        std::os::unix::fs::symlink(&outside, &target).unwrap_or_else(|err| panic!("seed symlink: {err}"));
        let err = pin_directory(&target, true).expect_err("refused");
        assert!(!err.is_not_found());
        cleanup(&dir);
        cleanup(&outside);
    }

    #[test]
    fn persist_remote_fdio_write_exclusive_rejects_a_permission_denied_directory() {
        let dir = scratch_dir("write-permission-denied");
        let sub = dir.join("locked");
        std::fs::create_dir_all(&sub).expect("create sub");
        let dir_fd = pin_directory(&sub, false).expect("pins dir");
        let mut perms = std::fs::metadata(&sub).expect("stat").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o500);
        std::fs::set_permissions(&sub, perms).expect("chmod read-only");
        let result = write_exclusive(&dir_fd, "snapshot.json", &sub.join("snapshot.json"), b"x");
        // Restore permissions before cleanup regardless of outcome.
        let mut restore = std::fs::metadata(&sub).expect("stat").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut restore, 0o700);
        std::fs::set_permissions(&sub, restore).expect("chmod restore");
        assert!(result.is_err(), "a read-only directory must refuse a create");
        cleanup(&dir);
    }
}
