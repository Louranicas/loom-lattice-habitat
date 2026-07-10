//! `CapsuleStore` (T2.4): on-disk, append-only, hash-chain-verified capsule
//! persistence.
//!
//! [`CapsuleStore::open`] re-reads and re-verifies the *entire* chain from
//! disk on every call — this is the restart-survival primitive
//! `ll_loom::metabolize`'s fresh-process test drives (see that crate's
//! `tests/metabolize.rs`): re-opening the same path in a brand-new
//! `CapsuleStore` instance (standing in for "a fresh process", per the T2.4
//! contract's note that re-opening in a new state instance is the primary,
//! no-stray-processes way to prove this) either reconstructs the identical,
//! independently-re-verified chain, or refuses. A single flipped byte
//! anywhere in a persisted capsule's `content`/`content_hash`/`prev_hash`
//! is refused at the next [`CapsuleStore::open`], because
//! [`Capsule::validate`] recomputes every capsule's hash from its own
//! stored content rather than trusting the on-disk value at face value.
//!
//! ## Boundary
//!
//! `ll-memory`'s boundary law ("no live service control") permits ordinary
//! file persistence — unlike `ll-core` (no IO at all), this crate is exactly
//! where the lattice's durable memory-capsule storage belongs.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags};
use thiserror::Error;

use crate::capsule::{Capsule, CapsuleError};
use crate::fdio::{self, FdIoError};

/// A cross-capsule chain-integrity defect found by
/// [`CapsuleStore::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TamperError {
    /// A capsule's own content hash does not recompute correctly
    /// (isolated-capsule tamper — see [`Capsule::verify_self`]).
    #[error("capsule at index {index} fails self-hash verification: {source}")]
    SelfHashBroken {
        /// The offending capsule's index in the store.
        index: usize,
        /// The underlying self-hash mismatch.
        #[source]
        source: CapsuleError,
    },
    /// A capsule's `prev_hash` does not equal the previous capsule's
    /// `content_hash` (or [`ll_core::genesis_hash`] for the first capsule).
    #[error(
        "capsule chain broken at index {index}: expected prev_hash '{expected}', found '{found}'"
    )]
    ChainLinkBroken {
        /// The offending capsule's index in the store.
        index: usize,
        /// The expected `prev_hash` value.
        expected: String,
        /// The `prev_hash` value actually found.
        found: String,
    },
}

/// The single error type returned by every fallible [`CapsuleStore`]
/// operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// Reading the store file failed (permissions, missing parent
    /// directory, ...).
    #[error("failed to read capsule store '{path}': {reason}")]
    Read {
        /// The store file path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// Writing the store file failed.
    #[error("failed to write capsule store '{path}': {reason}")]
    Write {
        /// The store file path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// The store file's contents were not a well-formed JSON array of
    /// capsules.
    #[error("capsule store '{path}' contains malformed JSON: {reason}")]
    Corrupt {
        /// The store file path.
        path: String,
        /// A human-readable parse-failure reason.
        reason: String,
    },
    /// A loaded (or newly admitted) capsule failed [`Capsule::validate`] —
    /// the byte-flip tamper-refusal trip wire.
    #[error("capsule at index {index} failed validation: {source}")]
    InvalidCapsule {
        /// The offending capsule's index in the store.
        index: usize,
        /// The validation failure.
        #[source]
        source: CapsuleError,
    },
    /// The store's chain failed cross-capsule linkage verification.
    #[error("capsule chain tamper detected: {0}")]
    Tamper(#[from] TamperError),
    /// [`CapsuleStore::admit`] was given a capsule whose `prev_hash` does
    /// not chain onto the store's current tip.
    #[error(
        "capsule prev_hash '{found}' does not chain onto the store tip (expected '{expected}')"
    )]
    ChainMismatch {
        /// The expected `prev_hash` (the store's current tip
        /// `content_hash`, or [`ll_core::genesis_hash`] if the store is
        /// empty).
        expected: String,
        /// The `prev_hash` actually found on the offered capsule.
        found: String,
    },
    /// The on-disk store advanced (or was replaced) after this handle
    /// loaded it: another writer admitted a capsule concurrently, or the
    /// file was swapped out-of-band. Surfaced as an honest error instead of
    /// blind-replacing the file with this handle's stale snapshot (which
    /// would silently drop the other writer's capsule while both callers
    /// report success). Re-open the store and re-chain the new capsule onto
    /// the fresh tip.
    #[error(
        "capsule store '{path}' was modified concurrently: on-disk tip '{found}' no longer matches this handle's tip '{expected}'"
    )]
    ConcurrentModification {
        /// The store file path.
        path: String,
        /// The tip `content_hash` this handle loaded (or
        /// [`ll_core::genesis_hash`] for an empty handle).
        expected: String,
        /// The tip `content_hash` actually on disk now (or
        /// [`ll_core::genesis_hash`] if the file is now empty/missing).
        found: String,
    },
    /// The store file (or one of its ancestor directories) exists as a
    /// symlink rather than a regular file/directory. Refused rather than
    /// followed: a hostile actor with local write access to the store's
    /// parent directory could pre-place the symlink to redirect
    /// [`CapsuleStore::open`]/[`CapsuleStore::admit`]'s read or write onto
    /// an arbitrary file outside the intended store path (the same defect
    /// class `ll_cli::profiles::store` closed for `.lattice/keymap/`; see
    /// `crate::fdio`'s module doc for the fd-relative design that closes it
    /// here too).
    #[error("refusing to access '{path}': a symlink was found where a plain directory/file was required")]
    UnsafeTarget {
        /// The path (for display only) whose entry was refused.
        path: String,
    },
}

/// Maps an [`FdIoError`] into a read-context [`StoreError`]: a symlink
/// refusal stays [`StoreError::UnsafeTarget`] regardless of context, but a
/// plain I/O failure becomes [`StoreError::Read`] here (as opposed to
/// [`store_write_error`]'s [`StoreError::Write`]).
fn store_read_error(err: FdIoError) -> StoreError {
    match err {
        FdIoError::UnsafeTarget { path } => StoreError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => StoreError::Read { path, reason },
    }
}

/// Maps an [`FdIoError`] into a write-context [`StoreError`]: a symlink
/// refusal stays [`StoreError::UnsafeTarget`] regardless of context, but a
/// plain I/O failure becomes [`StoreError::Write`] here (as opposed to
/// [`store_read_error`]'s [`StoreError::Read`]).
fn store_write_error(err: FdIoError) -> StoreError {
    match err {
        FdIoError::UnsafeTarget { path } => StoreError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => StoreError::Write { path, reason },
    }
}

/// Ensures `dir` exists as a plain directory, ready for a [`CapsuleStore`]
/// to be opened/persisted underneath it — the fd-relative, symlink-
/// refusing counterpart of a caller's own `fs::create_dir_all(dir)` (the
/// P7 SHO MED residual this closes: `ll_cli::cmd::graph`/
/// `ll_cli::cmd::memory`'s own `open_store` helpers previously called
/// `std::fs::create_dir_all` directly on a caller-influenceable path
/// BEFORE ever reaching [`CapsuleStore::open`], so a hostile actor with
/// local write access to that path's ancestor chain could redirect the
/// mkdir itself onto an attacker-chosen location the moment any ancestor
/// component was swapped for a symlink).
///
/// Internally this pins every path component from a trusted anchor via
/// [`fdio::open_dir_chain`] with `create_missing = true` (see
/// `crate::fdio`'s module doc) — the identical fd-relative chain
/// [`CapsuleStore::persist`] itself walks (with `create_missing = false`,
/// since by the time `persist` runs this function has already ensured the
/// parent exists) — refusing any symlinked component outright rather than
/// traversing or `mkdir`-ing through it.
///
/// This function performs ONLY directory creation/pinning — it never
/// touches a store file itself, so callers go on to call
/// [`CapsuleStore::open`] exactly as before.
///
/// # Errors
///
/// Returns [`StoreError::UnsafeTarget`] if `dir` (or any ancestor) is a
/// symlink, or [`StoreError::Write`] for any other I/O failure creating it.
pub fn ensure_dir_no_symlink(dir: &Path) -> Result<(), StoreError> {
    fdio::open_dir_chain(dir, true).map(|_dir_fd| ()).map_err(store_write_error)
}

/// An on-disk, append-only, hash-chain-verified sequence of [`Capsule`]s.
///
/// Every mutating operation ([`Self::admit`]) persists to disk and
/// re-verifies the full chain before returning, so a caller can never
/// observe a persisted-but-unverified state; every constructor
/// ([`Self::open`]) re-verifies from disk before returning a usable handle.
#[derive(Debug, Clone)]
pub struct CapsuleStore {
    path: PathBuf,
    capsules: Vec<Capsule>,
}

impl CapsuleStore {
    /// Opens the capsule store at `path`.
    ///
    /// If `path` does not exist, creates a new, empty store there
    /// (persisted immediately, so a subsequent [`Self::open`] of the same
    /// path finds a real, verifiable empty-array file rather than "missing"
    /// being ambiguous with "empty"). If `path` exists, loads it, validates
    /// every capsule ([`Capsule::validate`]), and verifies the full chain
    /// ([`Self::verify_chain`]) before returning.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Read`]/[`StoreError::Write`] if the underlying
    /// filesystem operation fails, [`StoreError::Corrupt`] if the file's
    /// contents are not a well-formed JSON array of capsules,
    /// [`StoreError::InvalidCapsule`] if any loaded capsule fails
    /// [`Capsule::validate`], or [`StoreError::Tamper`] if the loaded
    /// capsules fail cross-capsule chain-linkage verification.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let Some(capsules) = Self::read_existing(path)? else {
            let store = Self {
                path: path.to_path_buf(),
                capsules: Vec::new(),
            };
            store.persist()?;
            return Ok(store);
        };
        for (index, capsule) in capsules.iter().enumerate() {
            capsule
                .validate()
                .map_err(|source| StoreError::InvalidCapsule { index, source })?;
        }
        let store = Self {
            path: path.to_path_buf(),
            capsules,
        };
        store.verify_chain()?;
        Ok(store)
    }

    /// Reads `path`'s existing contents fd-relative through a freshly
    /// pinned parent-directory descriptor (see `crate::fdio`'s module doc),
    /// refusing to follow a symlinked ancestor or leaf rather than
    /// re-resolving `path`'s string at read time the way `fs::read_to_string`
    /// would.
    ///
    /// Returns `Ok(None)` if the store does not yet exist -- an absent
    /// ancestor directory, or an existing parent chain with no leaf file at
    /// `path`'s final component -- leaving [`Self::open`]'s "not exists"
    /// branch (which itself calls [`Self::persist`], and so surfaces the
    /// definitive error if even the parent directory cannot be created) to
    /// decide what "missing" means, exactly as `path.exists()` being `false`
    /// did before this fd-relative rewrite.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::UnsafeTarget`] if any ancestor directory or the
    /// leaf itself is a symlink, [`StoreError::Read`] for any other I/O
    /// failure reading an EXISTING leaf (a permissions error, or `path`
    /// itself naming a directory rather than a regular file), or
    /// [`StoreError::Corrupt`] if the bytes read are not valid UTF-8 or not
    /// a well-formed JSON array of capsules.
    fn read_existing(path: &Path) -> Result<Option<Vec<Capsule>>, StoreError> {
        let parent = fdio::parent_dir_or_cwd(path);
        let Some(filename) = path.file_name() else {
            return Err(StoreError::Read {
                path: path.display().to_string(),
                reason: "store path has no file name".to_string(),
            });
        };
        let dir_fd = match fdio::open_dir_chain(&parent, false) {
            Ok(fd) => fd,
            Err(FdIoError::UnsafeTarget { path }) => return Err(StoreError::UnsafeTarget { path }),
            // A missing (or otherwise unopenable) ancestor directory means
            // "this store has never been persisted yet" -- `Self::persist`
            // (via `Self::open`'s `None` branch) re-attempts the identical
            // pin and surfaces the definitive `StoreError::Write` if the
            // parent genuinely cannot be created either.
            Err(FdIoError::Io { .. }) => return Ok(None),
        };
        let Some(bytes) = fdio::read_file_no_follow(&dir_fd, filename, path).map_err(store_read_error)? else {
            return Ok(None);
        };
        let raw = String::from_utf8(bytes).map_err(|err| StoreError::Read {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        let capsules: Vec<Capsule> = serde_json::from_str(&raw).map_err(|e| StoreError::Corrupt {
            path: path.display().to_string(),
            reason: e.to_string(),
        })?;
        Ok(Some(capsules))
    }

    /// Returns the number of capsules currently in this store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.capsules.len()
    }

    /// Returns `true` if this store holds no capsules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.capsules.is_empty()
    }

    /// Returns this store's capsules, in chain order.
    #[must_use]
    pub fn capsules(&self) -> &[Capsule] {
        &self.capsules
    }

    /// Returns the path this store persists to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the `content_hash` a new capsule must chain onto to admit
    /// cleanly: the current tip's `content_hash`, or
    /// [`ll_core::genesis_hash`] if the store is empty.
    #[must_use]
    pub fn expected_next_prev_hash(&self) -> String {
        self.capsules
            .last()
            .map_or_else(ll_core::genesis_hash, |c| c.content_hash.clone())
    }

    /// Admits `capsule` into this store: checks it structurally validates
    /// and chains onto the current tip, takes the store's exclusive
    /// advisory write lock, re-checks the tip against what is actually on
    /// disk, appends it, persists the store to disk, and re-verifies the
    /// full chain.
    ///
    /// # Concurrency (the lost-update guard)
    ///
    /// Two handles opened on the same path each hold their own in-memory
    /// snapshot; without a guard, both could admit "successfully" and the
    /// second persist would silently replace the first's capsule while both
    /// callers report success. Admission therefore (a) serializes writers
    /// on an exclusive advisory `flock` over a sibling `<store>.lock` file
    /// (released automatically when this call returns — the kernel drops it
    /// with the descriptor even on panic or process death), and (b) under
    /// that lock re-reads the on-disk tip and refuses with an honest
    /// [`StoreError::ConcurrentModification`] if it no longer matches this
    /// handle's tip. The lock file itself carries no data and is left in
    /// place between calls.
    ///
    /// # Failure atomicity
    ///
    /// A failed persist must not leave this handle dirty: without rollback,
    /// a capsule whose `admit` returned `Err` would silently become the
    /// in-memory tip and turn durable on the NEXT successful admit. Every
    /// error path below therefore restores `self.capsules` to its
    /// pre-admission state before returning.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidCapsule`] if `capsule` fails
    /// [`Capsule::validate`], [`StoreError::ChainMismatch`] if `capsule`'s
    /// `prev_hash` does not equal [`Self::expected_next_prev_hash`],
    /// [`StoreError::ConcurrentModification`] if the on-disk store no
    /// longer matches this handle's loaded tip, or
    /// [`StoreError::Write`]/[`StoreError::Tamper`] if locking, persisting,
    /// or re-verifying afterwards fails.
    pub fn admit(&mut self, capsule: Capsule) -> Result<(), StoreError> {
        let index = self.capsules.len();
        capsule
            .validate()
            .map_err(|source| StoreError::InvalidCapsule { index, source })?;
        let expected = self.expected_next_prev_hash();
        if capsule.prev_hash != expected {
            return Err(StoreError::ChainMismatch {
                expected,
                found: capsule.prev_hash.clone(),
            });
        }
        // Held (RAII) until this function returns: closing the descriptor
        // releases the flock, so every return path below unlocks.
        let _write_lock = self.acquire_write_lock()?;
        let disk_tip = Self::read_existing(&self.path)?
            .and_then(|on_disk| on_disk.last().map(|tip| tip.content_hash.clone()))
            .unwrap_or_else(ll_core::genesis_hash);
        if disk_tip != expected {
            return Err(StoreError::ConcurrentModification {
                path: self.path.display().to_string(),
                expected,
                found: disk_tip,
            });
        }
        self.capsules.push(capsule);
        if let Err(err) = self.persist() {
            self.capsules.truncate(index);
            return Err(err);
        }
        if let Err(tamper) = self.verify_chain() {
            // Unreachable in practice (validate + the tip checks above
            // guarantee the appended chain re-verifies), but if it ever
            // fires: roll back memory AND restore the prior durable state,
            // so the rejected capsule can never be laundered by a later
            // successful admit.
            self.capsules.truncate(index);
            self.persist()?;
            return Err(tamper.into());
        }
        Ok(())
    }

    /// Opens (creating if missing) the sibling `<store-file>.lock` file in
    /// the store's parent directory and takes a blocking exclusive advisory
    /// `flock` on it, returning the locked descriptor. Dropping the
    /// returned [`OwnedFd`] releases the lock. The lock file is opened
    /// fd-relative to the pinned parent directory with `O_NOFOLLOW`
    /// (a symlink squatting on the lock name is refused, matching
    /// `crate::fdio`'s posture), and is never deleted — a stale empty
    /// `.lock` file is harmless, while unlink-on-release would race fresh
    /// lockers onto a dead inode.
    fn acquire_write_lock(&self) -> Result<OwnedFd, StoreError> {
        let parent = fdio::parent_dir_or_cwd(&self.path);
        let Some(filename) = self.path.file_name().and_then(|name| name.to_str()) else {
            return Err(StoreError::Write {
                path: self.path.display().to_string(),
                reason: "store path has no valid UTF-8 file name".to_string(),
            });
        };
        let dir_fd = fdio::open_dir_chain(&parent, false).map_err(store_write_error)?;
        let lock_name = format!("{filename}.lock");
        let lock_display = || parent.join(&lock_name).display().to_string();
        let oflags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let lock_fd = openat(&dir_fd, lock_name.as_str(), oflags, Mode::from(0o600)).map_err(|errno| {
            StoreError::Write {
                path: lock_display(),
                reason: format!("failed to open store lock file: {errno}"),
            }
        })?;
        flock(&lock_fd, FlockOperation::LockExclusive).map_err(|errno| StoreError::Write {
            path: lock_display(),
            reason: format!("failed to lock store lock file: {errno}"),
        })?;
        Ok(lock_fd)
    }

    /// Verifies this store's in-memory chain from genesis: every capsule's
    /// stated `prev_hash` matches the previous capsule's `content_hash` (or
    /// [`ll_core::genesis_hash`] for the first), and every capsule's own
    /// `content_hash` recomputes correctly ([`Capsule::verify_self`]).
    ///
    /// # Errors
    ///
    /// Returns the first [`TamperError`] found, in chain order. An empty
    /// store trivially verifies (`Ok(())`) — there is nothing to have been
    /// tampered with.
    pub fn verify_chain(&self) -> Result<(), TamperError> {
        let mut expected_prev = ll_core::genesis_hash();
        for (index, capsule) in self.capsules.iter().enumerate() {
            if capsule.prev_hash != expected_prev {
                return Err(TamperError::ChainLinkBroken {
                    index,
                    expected: expected_prev,
                    found: capsule.prev_hash.clone(),
                });
            }
            capsule
                .verify_self()
                .map_err(|source| TamperError::SelfHashBroken { index, source })?;
            expected_prev.clone_from(&capsule.content_hash);
        }
        Ok(())
    }

    /// Persists this store's capsules to `self.path`, fd-relative through a
    /// freshly pinned parent-directory descriptor (see `crate::fdio`'s
    /// module doc) and published atomically (same-directory `O_EXCL` temp
    /// file + `renameat`) rather than the plain, symlink-following
    /// `fs::write` this replaced.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Write`] if the JSON serialization fails, if
    /// `self.path`'s parent directory cannot be pinned (missing, a plain
    /// file blocking a component, or any other I/O failure), or if the
    /// atomic write/rename itself fails; [`StoreError::UnsafeTarget`] if
    /// any ancestor directory or the leaf itself is a symlink.
    fn persist(&self) -> Result<(), StoreError> {
        let json = serde_json::to_string_pretty(&self.capsules).map_err(|e| StoreError::Write {
            path: self.path.display().to_string(),
            reason: e.to_string(),
        })?;
        let parent = fdio::parent_dir_or_cwd(&self.path);
        let Some(filename) = self.path.file_name().and_then(|name| name.to_str()) else {
            return Err(StoreError::Write {
                path: self.path.display().to_string(),
                reason: "store path has no valid UTF-8 file name".to_string(),
            });
        };
        let dir_fd = fdio::open_dir_chain(&parent, false).map_err(store_write_error)?;
        fdio::write_file_exclusive(&dir_fd, filename, &self.path, json.as_bytes()).map_err(store_write_error)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use serde_json::json;

    use super::{ensure_dir_no_symlink, CapsuleStore, StoreError, TamperError};
    use crate::capsule::{Capsule, CapsuleError};

    // The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6, mirrored from
    // `ll_daemon::socket`'s test module): every store test gets its own
    // scratch directory so parallel `cargo test` runs never collide on the
    // same file path.
    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_path(label: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-memory-store-test-{}-{label}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir.join("capsules.json")
    }

    fn cleanup(path: &std::path::Path) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    // ---- open() on a missing path ---------------------------------------

    #[test]
    fn open_creates_an_empty_store_when_path_is_missing() {
        let path = unique_test_path("missing");
        let store = CapsuleStore::open(&path).expect("opens");
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert!(path.exists(), "open must persist the fresh empty store");
        cleanup(&path);
    }

    #[test]
    fn open_on_missing_path_persists_a_valid_empty_json_array() {
        let path = unique_test_path("missing-array");
        let _store = CapsuleStore::open(&path).expect("opens");
        let raw = std::fs::read_to_string(&path).expect("reads back");
        let parsed: Vec<Capsule> = serde_json::from_str(&raw).expect("valid json array");
        assert!(parsed.is_empty());
        cleanup(&path);
    }

    #[test]
    fn open_returns_the_supplied_path() {
        let path = unique_test_path("path-accessor");
        let store = CapsuleStore::open(&path).expect("opens");
        assert_eq!(store.path(), path.as_path());
        cleanup(&path);
    }

    // ---- admit() ----------------------------------------------------------

    #[test]
    fn admit_appends_a_genesis_capsule_to_an_empty_store() {
        let path = unique_test_path("admit-genesis");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
        store.admit(capsule).expect("admits");
        assert_eq!(store.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn admit_rejects_a_capsule_that_does_not_chain_onto_the_tip() {
        let path = unique_test_path("admit-mismatch");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let wrong_prev = Capsule::chained(json!(1), "c".repeat(64)).expect("valid");
        let err = store.admit(wrong_prev).expect_err("must fail");
        assert!(matches!(err, StoreError::ChainMismatch { .. }));
        assert!(
            store.is_empty(),
            "a rejected admit must not mutate the store"
        );
        cleanup(&path);
    }

    #[test]
    fn admit_chains_a_second_capsule_onto_the_first() {
        let path = unique_test_path("admit-chain-two");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        let first_hash = first.content_hash.clone();
        store.admit(first).expect("admits first");
        let second = Capsule::chained(json!({"seq": 2}), first_hash).expect("valid");
        store.admit(second).expect("admits second");
        assert_eq!(store.len(), 2);
        assert!(store.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_rejects_a_second_capsule_chained_onto_the_wrong_tip() {
        let path = unique_test_path("admit-wrong-tip");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        store.admit(first).expect("admits first");
        // Chained onto genesis instead of the first capsule's content_hash.
        let bad_second = Capsule::genesis(json!({"seq": 2})).expect("valid");
        let err = store.admit(bad_second).expect_err("must fail");
        assert!(matches!(err, StoreError::ChainMismatch { .. }));
        assert_eq!(store.len(), 1, "the failed admit must not append");
        cleanup(&path);
    }

    #[test]
    fn admit_persists_to_disk_immediately() {
        let path = unique_test_path("admit-persist");
        let mut store = CapsuleStore::open(&path).expect("opens");
        store
            .admit(Capsule::genesis(json!(1)).expect("valid"))
            .expect("admits");
        let raw = std::fs::read_to_string(&path).expect("reads back");
        let parsed: Vec<Capsule> = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn expected_next_prev_hash_is_genesis_hash_for_empty_store() {
        let path = unique_test_path("expected-empty");
        let store = CapsuleStore::open(&path).expect("opens");
        assert_eq!(store.expected_next_prev_hash(), ll_core::genesis_hash());
        cleanup(&path);
    }

    #[test]
    fn expected_next_prev_hash_tracks_the_tip_after_admit() {
        let path = unique_test_path("expected-tracks-tip");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let first = Capsule::genesis(json!(1)).expect("valid");
        let first_hash = first.content_hash.clone();
        store.admit(first).expect("admits");
        assert_eq!(store.expected_next_prev_hash(), first_hash);
        cleanup(&path);
    }

    // ---- restart survival: fresh CapsuleStore instance over the same path -

    #[test]
    fn restart_survival_reopening_in_a_fresh_instance_reconstructs_the_chain() {
        let path = unique_test_path("restart-survival");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
            let first_hash = first.content_hash.clone();
            store.admit(first).expect("admits first");
            let second = Capsule::chained(json!({"seq": 2}), first_hash).expect("valid");
            store.admit(second).expect("admits second");
        } // `store` dropped — the ONLY surviving state is the file on disk.

        // A brand-new `CapsuleStore` instance stands in for a fresh process
        // re-attaching to the same durable store (T2.4 contract note: this
        // is the primary, no-stray-processes restart-survival proof).
        let reopened = CapsuleStore::open(&path).expect("reopens in a fresh instance");
        let restart_survived = reopened.len() == 2 && reopened.verify_chain().is_ok();
        assert!(
            restart_survived,
            "capsules and chain integrity must survive a fresh re-open"
        );
        assert_eq!(reopened.capsules()[0].content, json!({"seq": 1}));
        assert_eq!(reopened.capsules()[1].content, json!({"seq": 2}));
        cleanup(&path);
    }

    #[test]
    fn restart_survival_holds_across_three_sequential_fresh_reopens() {
        let path = unique_test_path("restart-survival-thrice");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            store
                .admit(Capsule::genesis(json!(1)).expect("valid"))
                .expect("admits");
        }
        for _ in 0..3 {
            let reopened = CapsuleStore::open(&path).expect("reopens");
            assert_eq!(reopened.len(), 1);
            assert!(reopened.verify_chain().is_ok());
        }
        cleanup(&path);
    }

    #[test]
    fn restart_survival_reopened_store_can_admit_further_capsules() {
        let path = unique_test_path("restart-survival-append-after");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            store
                .admit(Capsule::genesis(json!({"seq": 1})).expect("valid"))
                .expect("admits");
        }
        let mut reopened = CapsuleStore::open(&path).expect("reopens");
        let tip = reopened.expected_next_prev_hash();
        reopened
            .admit(Capsule::chained(json!({"seq": 2}), tip).expect("valid"))
            .expect("admits after reopen");
        assert_eq!(reopened.len(), 2);
        cleanup(&path);
    }

    // ---- byte-flip tamper refusal ---------------------------------------

    /// Flips a single ASCII hex digit inside the first occurrence of
    /// `needle` in `raw`, returning the mutated text. Simulates a real
    /// on-disk byte-flip (as opposed to a structurally different rewrite).
    fn flip_one_hex_char(raw: &str, needle: &str) -> String {
        let pos = raw.find(needle).expect("needle present in raw text");
        flip_hex_char_at(raw, pos)
    }

    /// As [`flip_one_hex_char`], but targets the LAST occurrence of `needle`
    /// — used when a hash value legitimately appears twice in the raw text
    /// (e.g. capsule N's `content_hash` and capsule N+1's `prev_hash` are
    /// the same string) and the test specifically wants the second one.
    fn flip_last_hex_char(raw: &str, needle: &str) -> String {
        let pos = raw.rfind(needle).expect("needle present in raw text");
        flip_hex_char_at(raw, pos)
    }

    fn flip_hex_char_at(raw: &str, pos: usize) -> String {
        let mut bytes = raw.as_bytes().to_vec();
        let target = pos + 2; // second hex character within the value
        bytes[target] = if bytes[target] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).expect("still valid utf8 (ascii hex flip)")
    }

    #[test]
    fn byte_flip_in_content_hash_is_refused_on_reopen() {
        let path = unique_test_path("tamper-content-hash");
        let capsule;
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
            store.admit(capsule.clone()).expect("admits");
        }
        let raw = std::fs::read_to_string(&path).expect("reads back");
        let tampered = flip_one_hex_char(&raw, &capsule.content_hash);
        std::fs::write(&path, tampered).expect("writes tampered file");

        let result = CapsuleStore::open(&path);
        assert!(
            result.is_err(),
            "byte-flip tamper in content_hash must be REFUSED"
        );
        match result {
            Err(StoreError::InvalidCapsule {
                source: CapsuleError::ContentHashMismatch { .. },
                ..
            }) => {}
            other => panic!("expected InvalidCapsule/ContentHashMismatch, got {other:?}"),
        }
        cleanup(&path);
    }

    #[test]
    fn byte_flip_in_content_field_is_refused_on_reopen() {
        let path = unique_test_path("tamper-content-field");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            store
                .admit(Capsule::genesis(json!({"score": 100})).expect("valid"))
                .expect("admits");
        }
        let raw = std::fs::read_to_string(&path).expect("reads back");
        // Flip the numeric score itself (structurally still valid JSON, but
        // the content no longer matches the sealed content_hash).
        let tampered = raw.replace("100", "999");
        std::fs::write(&path, tampered).expect("writes tampered file");

        let result = CapsuleStore::open(&path);
        assert!(
            result.is_err(),
            "byte-flip tamper in content must be REFUSED"
        );
        cleanup(&path);
    }

    #[test]
    fn byte_flip_in_prev_hash_of_second_capsule_is_refused_on_reopen() {
        let path = unique_test_path("tamper-prev-hash");
        let first_hash;
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
            first_hash = first.content_hash.clone();
            store.admit(first).expect("admits first");
            store
                .admit(Capsule::chained(json!({"seq": 2}), first_hash.clone()).expect("valid"))
                .expect("admits second");
        }
        let raw = std::fs::read_to_string(&path).expect("reads back");
        // `first_hash` legitimately appears twice (the first capsule's own
        // `content_hash`, and the second capsule's `prev_hash`) — target
        // the LAST occurrence, which is the second capsule's `prev_hash`.
        let tampered = flip_last_hex_char(&raw, &first_hash);
        std::fs::write(&path, tampered).expect("writes tampered file");

        let result = CapsuleStore::open(&path);
        assert!(
            result.is_err(),
            "byte-flip tamper in a chain-link must be REFUSED"
        );
        // Specifically: the second capsule's OWN self-hash is now broken
        // (its content_hash was computed over the original prev_hash), so
        // this surfaces as an isolated-capsule InvalidCapsule at index 1,
        // not merely a cross-capsule ChainLinkBroken.
        match result {
            Err(StoreError::InvalidCapsule { index, .. }) => assert_eq!(index, 1),
            other => panic!("expected InvalidCapsule at index 1, got {other:?}"),
        }
        cleanup(&path);
    }

    #[test]
    fn byte_flip_tamper_is_refused_even_after_a_prior_successful_reopen() {
        // Guards against a design where verification only ever runs once at
        // the very first `open` and is cached thereafter.
        let path = unique_test_path("tamper-after-reopen");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            store
                .admit(Capsule::genesis(json!(1)).expect("valid"))
                .expect("admits");
        }
        assert!(
            CapsuleStore::open(&path).is_ok(),
            "first reopen must succeed untampered"
        );

        let raw = std::fs::read_to_string(&path).expect("reads back");
        let tampered = raw.replace('1', "2");
        std::fs::write(&path, tampered).expect("writes tampered file");

        assert!(
            CapsuleStore::open(&path).is_err(),
            "a SECOND reopen after tampering must still be refused"
        );
        cleanup(&path);
    }

    #[test]
    fn truncated_file_is_refused_as_corrupt() {
        let path = unique_test_path("tamper-truncated");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            store
                .admit(Capsule::genesis(json!(1)).expect("valid"))
                .expect("admits");
        }
        let raw = std::fs::read_to_string(&path).expect("reads back");
        let truncated = &raw[..raw.len() / 2];
        std::fs::write(&path, truncated).expect("writes truncated file");

        let result = CapsuleStore::open(&path);
        assert!(matches!(result, Err(StoreError::Corrupt { .. })));
        cleanup(&path);
    }

    #[test]
    fn non_json_garbage_file_is_refused_as_corrupt() {
        let path = unique_test_path("tamper-garbage");
        std::fs::write(&path, "not json at all").expect("writes garbage");
        let result = CapsuleStore::open(&path);
        assert!(matches!(result, Err(StoreError::Corrupt { .. })));
        cleanup(&path);
    }

    // ---- verify_chain() ---------------------------------------------------

    #[test]
    fn verify_chain_passes_for_empty_store() {
        let path = unique_test_path("verify-empty");
        let store = CapsuleStore::open(&path).expect("opens");
        assert!(store.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn verify_chain_passes_for_untampered_multi_capsule_chain() {
        let path = unique_test_path("verify-multi");
        let mut store = CapsuleStore::open(&path).expect("opens");
        for seq in 0..5u32 {
            let prev = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                .expect("admits");
        }
        assert!(store.verify_chain().is_ok());
        assert_eq!(store.len(), 5);
        cleanup(&path);
    }

    #[test]
    fn verify_chain_reports_the_correct_index_on_a_broken_link() {
        // Two independently well-formed capsules (BOTH individually valid —
        // both chain onto `genesis_hash`), written directly as a raw
        // 2-element array so their sequence never actually links. This
        // isolates `ChainLinkBroken` from `SelfHashBroken`: each capsule's
        // own `verify_self` passes fine; only their cross-capsule ordering
        // is broken.
        let path = unique_test_path("verify-index");
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        let first_hash = first.content_hash.clone();
        let second = Capsule::genesis(json!({"seq": 2})).expect("valid"); // also onto genesis, not onto `first`
        let raw = serde_json::to_string(&vec![first, second]).expect("serialize");
        std::fs::write(&path, raw).expect("writes raw file");

        match CapsuleStore::open(&path) {
            Err(StoreError::Tamper(TamperError::ChainLinkBroken {
                index, expected, ..
            })) => {
                assert_eq!(index, 1, "the SECOND capsule is where the link breaks");
                assert_eq!(expected, first_hash);
            }
            other => panic!("expected Tamper(ChainLinkBroken{{index:1,..}}), got {other:?}"),
        }
        cleanup(&path);
    }

    // ---- TamperError / StoreError Display + variants ---------------------

    #[test]
    fn tamper_error_self_hash_broken_message_names_index() {
        let err = TamperError::SelfHashBroken {
            index: 3,
            source: CapsuleError::EmptyContent,
        };
        assert!(err.to_string().contains('3'));
    }

    #[test]
    fn tamper_error_chain_link_broken_message_names_index_and_hashes() {
        let err = TamperError::ChainLinkBroken {
            index: 2,
            expected: "a".repeat(64),
            found: "b".repeat(64),
        };
        let msg = err.to_string();
        assert!(msg.contains('2'));
        assert!(msg.contains(&"a".repeat(64)));
        assert!(msg.contains(&"b".repeat(64)));
    }

    #[test]
    fn store_error_chain_mismatch_message_names_both_hashes() {
        let err = StoreError::ChainMismatch {
            expected: "c".repeat(64),
            found: "d".repeat(64),
        };
        let msg = err.to_string();
        assert!(msg.contains(&"c".repeat(64)));
        assert!(msg.contains(&"d".repeat(64)));
    }

    #[test]
    fn store_error_from_tamper_error_wraps_correctly() {
        let tamper = TamperError::ChainLinkBroken {
            index: 0,
            expected: "e".repeat(64),
            found: "f".repeat(64),
        };
        let store_err: StoreError = tamper.clone().into();
        assert_eq!(store_err, StoreError::Tamper(tamper));
    }

    #[test]
    fn store_errors_are_distinct_variants() {
        let a = StoreError::Read {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        let b = StoreError::Write {
            path: "p".to_string(),
            reason: "r".to_string(),
        };
        assert_ne!(a, b);
    }

    // ---- clone / accessors -------------------------------------------------

    #[test]
    fn clone_of_a_store_shares_the_same_capsules() {
        let path = unique_test_path("clone-store");
        let mut store = CapsuleStore::open(&path).expect("opens");
        store
            .admit(Capsule::genesis(json!(1)).expect("valid"))
            .expect("admits");
        let cloned = store.clone();
        assert_eq!(cloned.len(), store.len());
        assert_eq!(cloned.capsules(), store.capsules());
        cleanup(&path);
    }

    #[test]
    fn is_empty_false_after_first_admit() {
        let path = unique_test_path("is-empty-flip");
        let mut store = CapsuleStore::open(&path).expect("opens");
        assert!(store.is_empty());
        store
            .admit(Capsule::genesis(json!(1)).expect("valid"))
            .expect("admits");
        assert!(!store.is_empty());
        cleanup(&path);
    }

    #[test]
    fn capsules_accessor_returns_capsules_in_append_order() {
        let path = unique_test_path("capsules-order");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        let first_hash = first.content_hash.clone();
        store.admit(first).expect("admits");
        store
            .admit(Capsule::chained(json!({"seq": 2}), first_hash).expect("valid"))
            .expect("admits");
        assert_eq!(store.capsules()[0].content, json!({"seq": 1}));
        assert_eq!(store.capsules()[1].content, json!({"seq": 2}));
        cleanup(&path);
    }

    #[test]
    fn admitting_many_capsules_preserves_full_chain_integrity() {
        let path = unique_test_path("many-capsules");
        let mut store = CapsuleStore::open(&path).expect("opens");
        for seq in 0..25u32 {
            let prev = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                .expect("admits");
        }
        assert_eq!(store.len(), 25);
        assert!(store.verify_chain().is_ok());
        let reopened = CapsuleStore::open(&path).expect("reopens");
        assert_eq!(reopened.len(), 25);
        assert!(reopened.verify_chain().is_ok());
        cleanup(&path);
    }

    // ---- additional edge cases --------------------------------------------

    #[test]
    fn open_on_a_directory_path_fails_rather_than_panicking() {
        let path = unique_test_path("open-on-dir");
        // `unique_test_path` already created the parent dir; point `open` AT
        // that directory itself rather than the file inside it.
        let dir = path.parent().expect("has parent").to_path_buf();
        let result = CapsuleStore::open(&dir);
        assert!(
            result.is_err(),
            "opening a directory as a store file must fail cleanly"
        );
        cleanup(&path);
    }

    #[test]
    fn admit_failure_leaves_the_persisted_file_unchanged() {
        let path = unique_test_path("admit-failure-no-write");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let before = std::fs::read_to_string(&path).expect("reads back");
        let wrong_prev = Capsule::chained(json!(1), "c".repeat(64)).expect("valid");
        assert!(store.admit(wrong_prev).is_err());
        let after = std::fs::read_to_string(&path).expect("reads back");
        assert_eq!(
            before, after,
            "a rejected admit must never touch the persisted file"
        );
        cleanup(&path);
    }

    #[test]
    fn sequential_admits_each_persist_independently() {
        let path = unique_test_path("sequential-persist");
        let mut store = CapsuleStore::open(&path).expect("opens");
        for seq in 0..3u32 {
            let prev = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                .expect("admits");
            let raw = std::fs::read_to_string(&path).expect("reads back");
            let parsed: Vec<Capsule> = serde_json::from_str(&raw).expect("valid json");
            assert_eq!(parsed.len(), usize::try_from(seq).expect("small") + 1);
        }
        cleanup(&path);
    }

    #[test]
    fn is_empty_true_for_a_freshly_opened_empty_store() {
        let path = unique_test_path("is-empty-fresh");
        let store = CapsuleStore::open(&path).expect("opens");
        assert!(store.is_empty());
        cleanup(&path);
    }

    #[test]
    fn len_matches_capsules_slice_length() {
        let path = unique_test_path("len-matches-slice");
        let mut store = CapsuleStore::open(&path).expect("opens");
        for seq in 0..4u32 {
            let prev = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                .expect("admits");
        }
        assert_eq!(store.len(), store.capsules().len());
        cleanup(&path);
    }

    #[test]
    fn empty_store_capsules_slice_is_empty() {
        let path = unique_test_path("empty-capsules-slice");
        let store = CapsuleStore::open(&path).expect("opens");
        assert!(store.capsules().is_empty());
        cleanup(&path);
    }

    #[test]
    fn a_freshly_reopened_untampered_empty_store_still_verifies() {
        let path = unique_test_path("reopen-empty-verifies");
        {
            let _store = CapsuleStore::open(&path).expect("opens");
        }
        let reopened = CapsuleStore::open(&path).expect("reopens");
        assert!(reopened.is_empty());
        assert!(reopened.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn debug_format_of_store_does_not_panic() {
        let path = unique_test_path("debug-format");
        let store = CapsuleStore::open(&path).expect("opens");
        let text = format!("{store:?}");
        assert!(text.contains("CapsuleStore"));
        cleanup(&path);
    }

    #[test]
    fn debug_format_of_errors_does_not_panic() {
        let store_err = StoreError::ChainMismatch {
            expected: "a".repeat(64),
            found: "b".repeat(64),
        };
        let tamper_err = TamperError::ChainLinkBroken {
            index: 0,
            expected: "a".repeat(64),
            found: "b".repeat(64),
        };
        assert!(!format!("{store_err:?}").is_empty());
        assert!(!format!("{tamper_err:?}").is_empty());
    }

    #[test]
    fn tamper_error_is_cloneable_and_comparable() {
        let a = TamperError::ChainLinkBroken {
            index: 0,
            expected: "a".repeat(64),
            found: "b".repeat(64),
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn store_error_read_variant_message_includes_path_and_reason() {
        let err = StoreError::Read {
            path: "/tmp/somewhere".to_string(),
            reason: "permission denied".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("/tmp/somewhere"));
        assert!(msg.contains("permission denied"));
    }

    #[test]
    fn store_error_corrupt_variant_message_includes_path_and_reason() {
        let err = StoreError::Corrupt {
            path: "/tmp/somewhere".to_string(),
            reason: "bad json".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("/tmp/somewhere"));
        assert!(msg.contains("bad json"));
    }

    #[test]
    fn open_repeated_on_same_missing_path_is_idempotent() {
        let path = unique_test_path("idempotent-missing-open");
        let first = CapsuleStore::open(&path).expect("opens first time");
        let second = CapsuleStore::open(&path).expect("opens second time");
        assert_eq!(first.len(), second.len());
        assert!(second.is_empty());
        cleanup(&path);
    }

    #[test]
    fn a_store_with_a_long_chain_survives_many_fresh_reopens_in_a_row() {
        let path = unique_test_path("long-chain-many-reopens");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            for seq in 0..8u32 {
                let prev = store.expected_next_prev_hash();
                store
                    .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                    .expect("admits");
            }
        }
        for _ in 0..5 {
            let reopened = CapsuleStore::open(&path).expect("reopens");
            assert_eq!(reopened.len(), 8);
            assert!(reopened.verify_chain().is_ok());
        }
        cleanup(&path);
    }

    #[test]
    fn admit_with_content_that_is_itself_an_array_of_capsule_like_objects_still_chains_correctly() {
        // Content is arbitrary JSON — even content shaped like a capsule
        // itself must not confuse the chain (content is opaque payload).
        let path = unique_test_path("nested-capsule-shaped-content");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let tricky = json!({"content": "x", "content_hash": "y", "prev_hash": "z"});
        store
            .admit(Capsule::genesis(tricky.clone()).expect("valid"))
            .expect("admits");
        assert_eq!(store.capsules()[0].content, tricky);
        cleanup(&path);
    }

    #[test]
    fn expected_next_prev_hash_after_tamper_free_multi_admit_matches_last_content_hash() {
        let path = unique_test_path("expected-tip-matches-last");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut last_hash = String::new();
        for seq in 0..6u32 {
            let prev = store.expected_next_prev_hash();
            let capsule = Capsule::chained(json!({"seq": seq}), prev).expect("valid");
            last_hash.clone_from(&capsule.content_hash);
            store.admit(capsule).expect("admits");
        }
        assert_eq!(store.expected_next_prev_hash(), last_hash);
        cleanup(&path);
    }

    #[test]
    fn open_persisting_to_a_path_whose_parent_is_missing_fails_as_a_write_error() {
        let dir = std::env::temp_dir().join(format!(
            "ll-memory-store-test-{}-write-error-{}",
            std::process::id(),
            TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        // Deliberately do NOT create `dir` — its child path's parent is
        // missing, so the initial persist-on-create must fail cleanly.
        let path = dir.join("missing-parent").join("capsules.json");
        let result = CapsuleStore::open(&path);
        assert!(matches!(result, Err(StoreError::Write { .. })));
    }

    #[test]
    fn two_stores_at_different_paths_never_interfere() {
        let path_a = unique_test_path("isolation-a");
        let path_b = unique_test_path("isolation-b");
        let mut store_a = CapsuleStore::open(&path_a).expect("opens a");
        let mut store_b = CapsuleStore::open(&path_b).expect("opens b");
        store_a
            .admit(Capsule::genesis(json!({"which": "a"})).expect("valid"))
            .expect("admits");
        assert_eq!(store_a.len(), 1);
        assert_eq!(store_b.len(), 0);
        store_b
            .admit(Capsule::genesis(json!({"which": "b"})).expect("valid"))
            .expect("admits");
        assert_eq!(store_a.len(), 1);
        assert_eq!(store_b.len(), 1);
        assert_eq!(store_a.capsules()[0].content, json!({"which": "a"}));
        assert_eq!(store_b.capsules()[0].content, json!({"which": "b"}));
        cleanup(&path_a);
        cleanup(&path_b);
    }

    #[test]
    fn many_appends_produce_distinguishable_content_and_hashes() {
        let path = unique_test_path("distinguishable-content");
        let mut store = CapsuleStore::open(&path).expect("opens");
        for seq in 0..12u32 {
            let prev = store.expected_next_prev_hash();
            store
                .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                .expect("admits");
        }
        let hashes: std::collections::HashSet<&str> = store
            .capsules()
            .iter()
            .map(|c| c.content_hash.as_str())
            .collect();
        assert_eq!(
            hashes.len(),
            12,
            "every capsule must have a distinct content_hash"
        );
        cleanup(&path);
    }

    #[test]
    fn capsules_preserve_order_across_a_fresh_reopen() {
        let path = unique_test_path("order-preserved-reopen");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            for seq in 0..4u32 {
                let prev = store.expected_next_prev_hash();
                store
                    .admit(Capsule::chained(json!({"seq": seq}), prev).expect("valid"))
                    .expect("admits");
            }
        }
        let reopened = CapsuleStore::open(&path).expect("reopens");
        for (i, capsule) in reopened.capsules().iter().enumerate() {
            assert_eq!(capsule.content, json!({"seq": i}));
        }
        cleanup(&path);
    }

    // ---- P7 SHO remediation: fd-relative symlink hardening (persist + open) ------
    // (live cross-family SHO MEDIUM finding: `persist` previously did a bare
    // `fs::write(&self.path, json)`, and `open`'s read side previously did
    // `fs::read_to_string(path)` -- both follow a pre-placed symlink at
    // `path` (or an ancestor directory) straight through. See `crate::fdio`'s
    // module doc for the fd-relative design that closes it, mirrored from
    // the identically-shaped, already-judged `ll_cli::profiles::store`
    // precedent.)

    #[test]
    fn open_refuses_a_preexisting_symlinked_store_file_and_leaves_the_target_untouched() {
        let path = unique_test_path("open-symlink-leaf");
        let outside = unique_test_path("open-symlink-leaf-outside");
        let outside_dir = outside.parent().expect("has parent").to_path_buf();
        let decoy = outside_dir.join("decoy.json");
        std::fs::write(&decoy, "[]").expect("seed decoy");
        std::os::unix::fs::symlink(&decoy, &path).expect("seed attacker symlink");

        let err = CapsuleStore::open(&path).expect_err("must refuse");
        assert!(matches!(err, StoreError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let on_disk = std::fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "[]");
        // `path` itself is the symlink dirent (not a directory), so `cleanup`
        // (which recurses `path.parent()`) must not try to follow it.
        let _ = std::fs::remove_file(&path);
        cleanup(&path);
        cleanup(&outside);
    }

    #[test]
    fn open_refuses_when_the_parent_directory_is_itself_a_symlink() {
        let path = unique_test_path("open-symlink-ancestor");
        let outside = unique_test_path("open-symlink-ancestor-outside");
        let outside_dir = outside.parent().expect("has parent").to_path_buf();
        let real_parent = path.parent().expect("has parent").to_path_buf();
        // `unique_test_path` created `real_parent` empty (nothing has been
        // written into it yet) -- swap it for a symlink to `outside_dir`.
        std::fs::remove_dir(&real_parent).expect("remove the now-empty real parent dir");
        std::os::unix::fs::symlink(&outside_dir, &real_parent).expect("seed attacker ancestor symlink");

        let err = CapsuleStore::open(&path).expect_err("must refuse");
        assert!(matches!(err, StoreError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(!outside_dir.join("capsules.json").exists(), "must never traverse through the symlinked ancestor");

        let _ = std::fs::remove_file(&real_parent);
        cleanup(&outside);
    }

    // ---- ensure_dir_no_symlink: P7 SHO remediation r2, MED residual --------------
    // (`ll_cli::cmd::graph`/`ll_cli::cmd::memory`'s own `open_store` helpers
    // previously called plain `fs::create_dir_all` on the store's parent
    // directory BEFORE ever reaching `CapsuleStore::open` -- a hostile
    // symlinked ancestor could redirect that mkdir itself. This function is
    // the fd-relative replacement.)

    #[test]
    fn ensure_dir_no_symlink_creates_a_missing_directory() {
        let path = unique_test_path("ensure-dir-creates-missing");
        let dir = path.parent().expect("has parent").join("fresh-subdir");
        assert!(ensure_dir_no_symlink(&dir).is_ok());
        assert!(dir.is_dir());
        cleanup(&path);
    }

    #[test]
    fn ensure_dir_no_symlink_creates_multiple_missing_levels() {
        let path = unique_test_path("ensure-dir-creates-multi");
        let dir = path.parent().expect("has parent").join("a").join("b").join("c");
        assert!(ensure_dir_no_symlink(&dir).is_ok());
        assert!(dir.is_dir());
        cleanup(&path);
    }

    #[test]
    fn ensure_dir_no_symlink_is_idempotent_over_an_existing_directory() {
        let path = unique_test_path("ensure-dir-idempotent");
        let dir = path.parent().expect("has parent").to_path_buf();
        assert!(ensure_dir_no_symlink(&dir).is_ok());
        assert!(ensure_dir_no_symlink(&dir).is_ok());
        cleanup(&path);
    }

    #[test]
    fn ensure_dir_no_symlink_refuses_a_symlinked_ancestor_and_never_mkdirs_through_it() {
        let path = unique_test_path("ensure-dir-symlink-ancestor");
        let outside = unique_test_path("ensure-dir-symlink-ancestor-outside");
        let outside_dir = outside.parent().expect("has parent").to_path_buf();
        let real_parent = path.parent().expect("has parent").to_path_buf();
        std::fs::remove_dir(&real_parent).expect("remove the now-empty real parent dir");
        std::os::unix::fs::symlink(&outside_dir, &real_parent).expect("seed attacker ancestor symlink");
        let target = real_parent.join("store-dir");

        let err = ensure_dir_no_symlink(&target).expect_err("must refuse");
        assert!(matches!(err, StoreError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(
            !outside_dir.join("store-dir").exists(),
            "must never mkdir through the symlinked ancestor"
        );

        let _ = std::fs::remove_file(&real_parent);
        cleanup(&outside);
    }

    #[test]
    fn ensure_dir_no_symlink_refuses_when_the_target_itself_is_a_symlink() {
        let path = unique_test_path("ensure-dir-symlink-leaf");
        let outside = unique_test_path("ensure-dir-symlink-leaf-outside");
        let parent = path.parent().expect("has parent").to_path_buf();
        let target = parent.join("linked");
        std::os::unix::fs::symlink(&outside, &target).expect("seed attacker leaf symlink");

        let err = ensure_dir_no_symlink(&target).expect_err("must refuse");
        assert!(matches!(err, StoreError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        cleanup(&path);
        cleanup(&outside);
    }

    #[test]
    fn ensure_dir_no_symlink_then_capsule_store_open_round_trips_normally() {
        let path = unique_test_path("ensure-dir-then-open");
        let dir = path.parent().expect("has parent").join("nested-store-dir");
        ensure_dir_no_symlink(&dir).expect("creates");
        let store_path = dir.join("capsules.json");
        let store = CapsuleStore::open(&store_path).expect("opens through the ensured dir");
        assert!(store.is_empty());
        cleanup(&path);
    }

    #[test]
    fn open_and_admit_round_trip_normally_after_the_fd_relative_hardening() {
        let path = unique_test_path("round-trip-post-hardening");
        let mut store = CapsuleStore::open(&path).expect("opens");
        store.admit(Capsule::genesis(json!({"a": 1})).expect("valid")).expect("admits");
        let reopened = CapsuleStore::open(&path).expect("reopens");
        assert_eq!(reopened.len(), 1);
        assert!(reopened.verify_chain().is_ok());
        cleanup(&path);
    }

    // ---- MARQUEE: swap-after-pin race is closed (the P6 marquee-test shape) -------
    // Exercises the exact fd-pin-then-write composition `persist` itself
    // performs (`crate::fdio::open_dir_chain` then
    // `crate::fdio::write_file_exclusive`) to prove the race is closed at
    // THIS call site, not merely in `crate::fdio`'s own unit tests.

    #[test]
    fn persist_write_through_an_already_pinned_fd_is_immune_to_a_post_open_parent_dir_swap() {
        let path = unique_test_path("persist-swap-after-pin");
        let outside = unique_test_path("persist-swap-after-pin-outside");
        let outside_dir = outside.parent().expect("has parent").to_path_buf();
        let parent = path.parent().expect("has parent").to_path_buf();
        let moved_original = parent.with_extension("moved-original");

        // Pin the parent directory's fd exactly the way `persist` does
        // internally -- BEFORE the attacker's swap below.
        let dir_fd = crate::fdio::open_dir_chain(&parent, false).expect("pins parent dir");

        // Attacker: rename the real parent dir aside (a rename never
        // invalidates an already-open fd to it) and replace its ORIGINAL
        // path with a symlink to `outside_dir`, strictly AFTER the fd above
        // was already pinned.
        std::fs::rename(&parent, &moved_original).expect("attacker renames parent dir out of the way");
        std::os::unix::fs::symlink(&outside_dir, &parent).expect("attacker replaces parent dir with a symlink");

        crate::fdio::write_file_exclusive(&dir_fd, "capsules.json", &path, b"[]").expect("write through the already-pinned fd must still succeed");

        assert!(
            moved_original.join("capsules.json").exists(),
            "the write must land wherever dir_fd was pinned, now only reachable via moved_original"
        );
        assert!(!outside_dir.join("capsules.json").exists(), "the write must never follow the post-pin symlink swap");

        // NOTE: `moved_original` is a bare DIRECTORY (`parent.with_extension`),
        // not a `unique_test_path`-shaped "store file" path -- passing it to
        // this module's own `cleanup` (which removes `path.parent()`, correct
        // for every OTHER call site here) would instead remove
        // `moved_original`'s parent, i.e. `std::env::temp_dir()` itself. Remove
        // `moved_original` directly instead.
        let _ = std::fs::remove_file(&parent);
        let _ = std::fs::remove_dir_all(&moved_original);
        cleanup(&outside);
    }

    // ---- admit(): failed persist must not leave the handle dirty ---------

    #[test]
    fn admit_rolls_back_the_in_memory_tip_when_persist_fails() {
        use std::os::unix::fs::PermissionsExt;

        let path = unique_test_path("admit-persist-fail-rollback");
        let parent = path.parent().expect("has parent").to_path_buf();
        let mut store = CapsuleStore::open(&path).expect("opens");
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        let first_hash = first.content_hash.clone();
        store.admit(first).expect("admits while the directory is writable");

        // Make the parent directory non-writable: the advisory lock file
        // already exists (created by the successful admit above) and the
        // store file stays readable, so admission proceeds all the way to
        // `persist`, whose O_EXCL temp-file creation then fails EACCES.
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).expect("chmods parent read-only");
        let second = Capsule::chained(json!({"seq": 2}), first_hash.clone()).expect("valid");
        let outcome = store.admit(second);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).expect("restores parent perms");
        assert!(matches!(outcome, Err(StoreError::Write { .. })), "persist failure must surface: {outcome:?}");

        // The rejected capsule must NOT have become the in-memory tip: a
        // dirty handle would durably launder it on the next success.
        assert_eq!(store.len(), 1);
        assert_eq!(store.expected_next_prev_hash(), first_hash);

        // With the filesystem healthy again, the same logical capsule
        // chains cleanly onto the REAL tip and round-trips to disk.
        let retried = Capsule::chained(json!({"seq": 2}), first_hash).expect("valid");
        store.admit(retried).expect("admits after the transient failure clears");
        let reopened = CapsuleStore::open(&path).expect("re-opens");
        assert_eq!(reopened.len(), 2);
        cleanup(&path);
    }

    // ---- admit(): concurrent-writer lost-update guard ---------------------

    #[test]
    fn admit_refuses_when_another_handle_advanced_the_store_on_disk() {
        let path = unique_test_path("admit-concurrent-tip");
        let mut writer_a = CapsuleStore::open(&path).expect("opens A");
        let mut writer_b = CapsuleStore::open(&path).expect("opens B");

        let from_a = Capsule::genesis(json!({"writer": "a"})).expect("valid");
        let a_hash = from_a.content_hash.clone();
        writer_a.admit(from_a).expect("A admits first");

        // B still believes the tip is genesis; its capsule chains onto B's
        // own in-memory view, so every pre-lock check passes -- only the
        // on-disk tip re-read under the lock can catch the conflict.
        let from_b = Capsule::genesis(json!({"writer": "b"})).expect("valid");
        let outcome = writer_b.admit(from_b);
        assert!(
            matches!(outcome, Err(StoreError::ConcurrentModification { .. })),
            "the stale handle's admit must refuse honestly, not silently drop A's capsule: {outcome:?}"
        );

        // A's capsule survived on disk, and B was left clean (no dirty tip).
        assert_eq!(writer_b.len(), 0);
        let reopened = CapsuleStore::open(&path).expect("re-opens");
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.expected_next_prev_hash(), a_hash);
        cleanup(&path);
    }

    #[test]
    fn a_reopened_handle_recovers_after_a_concurrent_modification_refusal() {
        let path = unique_test_path("admit-concurrent-recover");
        let mut writer_a = CapsuleStore::open(&path).expect("opens A");
        let mut writer_b = CapsuleStore::open(&path).expect("opens B");
        writer_a
            .admit(Capsule::genesis(json!({"writer": "a"})).expect("valid"))
            .expect("A admits");
        let stale = writer_b.admit(Capsule::genesis(json!({"writer": "b"})).expect("valid"));
        assert!(stale.is_err());

        // The documented recovery path: re-open, re-chain onto the fresh tip.
        let mut writer_b = CapsuleStore::open(&path).expect("re-opens B");
        let tip = writer_b.expected_next_prev_hash();
        writer_b
            .admit(Capsule::chained(json!({"writer": "b"}), tip).expect("valid"))
            .expect("B admits after re-opening");
        assert_eq!(CapsuleStore::open(&path).expect("re-opens").len(), 2);
        cleanup(&path);
    }

    #[test]
    fn admit_leaves_the_sibling_lock_file_in_place() {
        let path = unique_test_path("admit-lock-file");
        let mut store = CapsuleStore::open(&path).expect("opens");
        store.admit(Capsule::genesis(json!(1)).expect("valid")).expect("admits");
        let lock_path = path.parent().expect("has parent").join("capsules.json.lock");
        assert!(lock_path.exists(), "the advisory lock file persists between admits");
        assert_eq!(
            std::fs::metadata(&lock_path).expect("stats lock file").len(),
            0,
            "the lock file carries no data"
        );
        cleanup(&path);
    }

    #[test]
    fn admit_refuses_a_symlink_squatting_on_the_lock_name() {
        let path = unique_test_path("admit-lock-symlink");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let parent = path.parent().expect("has parent");
        let victim = parent.join("victim");
        std::fs::write(&victim, b"").expect("creates victim file");
        std::os::unix::fs::symlink(&victim, parent.join("capsules.json.lock")).expect("plants symlink at the lock name");
        let outcome = store.admit(Capsule::genesis(json!(1)).expect("valid"));
        assert!(
            matches!(outcome, Err(StoreError::Write { .. })),
            "O_NOFOLLOW must refuse the symlinked lock file: {outcome:?}"
        );
        assert_eq!(store.len(), 0, "the refused admit must leave the handle clean");
        cleanup(&path);
    }
}
