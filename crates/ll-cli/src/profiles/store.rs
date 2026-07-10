//! [`apply`]/[`revert`] — the keymap SSOT's local-file apply/revert store
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §2: "`keymap apply <pack>`
//! writes a config delta with a captured prior state; `keymap revert`
//! restores it. Both mint a receipt (the one writer).").
//!
//! # Files (fixed, `base_dir`-relative, never a global `chdir` — the same
//! convention `cmd::fabric`'s `.lattice/fabric/patterns` established)
//!
//! - `.lattice/keymap/active.toml` — the currently-applied pack (`pack`,
//!   `applied_ts`). Absent means "no pack has ever been applied" (
//!   [`crate::profiles::resolve::resolve`] then falls through its own
//!   env/config/default precedence instead).
//! - `.lattice/keymap/prior.toml` — the state [`apply`] captured
//!   immediately before it overwrote `active.toml`, consumed (and deleted)
//!   by the next [`revert`].
//!
//! # Single-level undo (an honest, documented scope)
//!
//! [`apply`] always overwrites `prior.toml` with "the state right before
//! THIS apply" — applying twice in a row means [`revert`] restores the
//! state before the MOST RECENT apply, not further back. [`revert`]
//! deletes `prior.toml` once consumed, so a second `revert` with no
//! intervening `apply` fails closed with [`crate::profiles::error::ProfileError::NoPriorState`]
//! rather than silently doing nothing (or, worse, re-applying the same
//! restore twice).
//!
//! # Receipts (the one writer, P5 law 1: compose, never re-mint)
//!
//! Both operations are a genuine, local, reversible write — `permission_class
//! = local_write` — sealed the same way every other `ll-cli` local-file
//! noun (`cmd::just`/`cmd::runbook`/`cmd::fabric`) seals its own receipts:
//! `ll_core::LatticeReceipt::new` + a caller-supplied `ll_core::ReceiptChain::append`,
//! never a second, parallel receipt format.

use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use rustix::fs::{mkdirat, open, openat, renameat, statat, unlinkat, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::profiles::error::ProfileError;
use crate::profiles::pack::PackId;
use crate::timeutil::sanitize_id_component;

/// The active-pack file [`apply`]/[`revert`] read and write, `base_dir`-
/// relative. Display/test purposes ONLY -- every actual read/write/remove
/// below is fd-relative through [`open_keymap_dir`]'s pinned directory
/// descriptor, never re-resolved from this path string (see that
/// function's doc for the Round-3 TOCTOU this closes).
const ACTIVE_PATH: &str = ".lattice/keymap/active.toml";

/// The captured-prior-state file [`apply`] writes and [`revert`] consumes,
/// `base_dir`-relative. Display/test purposes only -- see [`ACTIVE_PATH`].
const PRIOR_PATH: &str = ".lattice/keymap/prior.toml";

/// [`ACTIVE_PATH`]'s file name, relative to the pinned keymap directory fd
/// [`open_keymap_dir`] returns.
const ACTIVE_FILE: &str = "active.toml";

/// [`PRIOR_PATH`]'s file name, relative to the pinned keymap directory fd
/// [`open_keymap_dir`] returns.
const PRIOR_FILE: &str = "prior.toml";

/// The `.lattice` directory name, immediate child of `base_dir`.
const LATTICE_DIR: &str = ".lattice";

/// The `keymap` directory name, immediate child of `.lattice`.
const KEYMAP_DIR: &str = "keymap";

/// The `action` every receipt [`apply`] mints records.
const APPLY_ACTION: &str = "keymap.apply";

/// The `action` every receipt [`revert`] mints records.
const REVERT_ACTION: &str = "keymap.revert";

/// The `<base_dir>/.lattice/keymap/active.toml` shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveConfig {
    pack: String,
    applied_ts: String,
}

/// The `<base_dir>/.lattice/keymap/prior.toml` shape.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PriorConfig {
    had_prior: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applied_ts: Option<String>,
}

fn active_path(base_dir: &Path) -> PathBuf {
    base_dir.join(ACTIVE_PATH)
}

fn prior_path(base_dir: &Path) -> PathBuf {
    base_dir.join(PRIOR_PATH)
}

/// Reads `filename` (one of the two fixed `.lattice/keymap/` targets,
/// `active.toml`/`prior.toml`) as TOML through the already-pinned
/// `keymap_fd`, refusing to follow a symlinked target rather than reading
/// through it.
///
/// # Security (Round-3: fd-relative, closes the ancestor-swap TOCTOU)
///
/// `openat(keymap_fd, filename, O_NOFOLLOW, ..)` resolves `filename`
/// relative to the fd [`open_keymap_dir`] already pinned to a specific
/// inode -- there is no path string left for a swapped `.lattice`/
/// `.lattice/keymap` to redirect between the moment `keymap_fd` was
/// opened and this call, closing the same check-then-use window
/// [`write_toml`] closes on the write side (see [`open_keymap_dir`]'s doc
/// for the full finding). `O_NOFOLLOW` refuses a symlinked `filename`
/// itself with `ELOOP`, mapped to [`ProfileError::UnsafeTarget`], rather
/// than reading through it.
fn read_toml<T: for<'de> Deserialize<'de>>(keymap_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<Option<T>, ProfileError> {
    let oflags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let owned_fd = match openat(keymap_fd, filename, oflags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(ProfileError::UnsafeTarget {
                path: display_path.display().to_string(),
            })
        }
        Err(errno) => {
            return Err(ProfileError::Read {
                path: display_path.display().to_string(),
                reason: std::io::Error::from(errno).to_string(),
            })
        }
    };

    let mut file = File::from(owned_fd);
    let mut text = String::new();
    {
        use std::io::Read as _;
        file.read_to_string(&mut text).map_err(|err| ProfileError::Read {
            path: display_path.display().to_string(),
            reason: err.to_string(),
        })?;
    }
    let parsed: T = toml::from_str(&text).map_err(|err| ProfileError::Parse {
        path: display_path.display().to_string(),
        reason: err.to_string(),
    })?;
    Ok(Some(parsed))
}

/// Opens `base_dir`'s `.lattice/keymap/` directory as a single, owned
/// directory file descriptor -- creating `.lattice` and `.lattice/keymap`
/// if either is absent -- and returns it for every read/write/remove
/// [`apply`]/[`revert`] perform against it.
///
/// # Security (Round-3 residual: check-then-use path re-resolution)
///
/// Round-2's defenses ([`std::fs::canonicalize`] + `starts_with` on the
/// parent, [`std::fs::symlink_metadata`] on the final component) were all
/// PATH-BASED: every guarded operation re-resolved `base_dir.join(...)`
/// from scratch, so a hostile actor with local write access to `base_dir`
/// could swap `.lattice` or `.lattice/keymap` for a symlink IN THE WINDOW
/// between a check and the `fs` call it guarded, redirecting the
/// subsequent write/read/rename outside `base_dir` regardless of what the
/// check found (the residual a live cross-family security judge flagged
/// three times).
///
/// Opening `.lattice/keymap/` ONCE here and threading the resulting
/// [`OwnedFd`] through every later `openat`/`renameat`/`unlinkat` call
/// closes that window by construction: those calls are resolved by the
/// kernel relative to the pinned INODE this fd holds, never by re-walking
/// the path string, so renaming `.lattice` (or its parent) out from under
/// a live fd cannot redirect anything already opened against it -- there
/// is no path left to re-resolve. Each directory component below is
/// additionally opened with `O_NOFOLLOW`, so a symlinked `.lattice`/
/// `keymap` is refused with `ELOOP` (mapped to
/// [`ProfileError::UnsafeTarget`]) rather than followed in the first
/// place.
///
/// `base_dir` itself is the caller-supplied working directory (almost
/// always `.`) and is trusted the same way Round-1/2 trusted it as their
/// canonicalization anchor -- it must already exist; this function never
/// creates it.
///
/// # Errors
///
/// Returns [`ProfileError::Read`] if `base_dir` itself cannot be opened,
/// [`ProfileError::UnsafeTarget`] if `.lattice` or `.lattice/keymap`
/// exists as a symlink, or [`ProfileError::Write`] if either directory is
/// absent and cannot be created.
fn open_keymap_dir(base_dir: &Path) -> Result<OwnedFd, ProfileError> {
    let base_fd = open(base_dir, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| ProfileError::Read {
        path: base_dir.display().to_string(),
        reason: std::io::Error::from(errno).to_string(),
    })?;
    let lattice_display = base_dir.join(LATTICE_DIR);
    let lattice_fd = open_dir_component(&base_fd, LATTICE_DIR, &lattice_display)?;
    let keymap_display = lattice_display.join(KEYMAP_DIR);
    open_dir_component(&lattice_fd, KEYMAP_DIR, &keymap_display)
}

/// Opens (or, if absent, creates then opens) `name` as a subdirectory of
/// `parent_fd`, `O_NOFOLLOW`-guarded so a symlink at `name` is refused
/// rather than traversed. The `ENOENT` -> `mkdirat` -> retry-`openat`
/// sequence tolerates a concurrent creator via `mkdirat`'s `EEXIST`,
/// rather than a separate existence check racing the create (see
/// [`open_keymap_dir`]'s doc for why every step here is fd-relative
/// rather than path-based).
///
/// # A Linux `O_DIRECTORY | O_NOFOLLOW` errno nuance
///
/// With `O_NOFOLLOW` alone, `open`ing a symlink fails `ELOOP`; combined
/// with `O_DIRECTORY`, the kernel instead reports `ENOTDIR` (the refused
/// symlink is, correctly, "not a directory" once not followed) -- both
/// are therefore treated as the same refusal here, `ELOOP` never actually
/// observed but kept for defense-in-depth against a libc/kernel that
/// does emit it.
fn open_dir_component(parent_fd: &OwnedFd, name: &str, display_path: &Path) -> Result<OwnedFd, ProfileError> {
    let oflags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(parent_fd, name, oflags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(ProfileError::UnsafeTarget {
            path: display_path.display().to_string(),
        }),
        Err(Errno::NOENT) => {
            match mkdirat(parent_fd, name, Mode::from(0o700)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(errno) => {
                    return Err(ProfileError::Write {
                        path: display_path.display().to_string(),
                        reason: std::io::Error::from(errno).to_string(),
                    })
                }
            }
            match openat(parent_fd, name, oflags, Mode::empty()) {
                Ok(fd) => Ok(fd),
                Err(Errno::LOOP | Errno::NOTDIR) => Err(ProfileError::UnsafeTarget {
                    path: display_path.display().to_string(),
                }),
                Err(errno) => Err(ProfileError::Write {
                    path: display_path.display().to_string(),
                    reason: std::io::Error::from(errno).to_string(),
                }),
            }
        }
        Err(errno) => Err(ProfileError::Read {
            path: display_path.display().to_string(),
            reason: std::io::Error::from(errno).to_string(),
        }),
    }
}

/// The process-local monotonic counter [`tmp_name_for`] draws from, module-
/// scoped (rather than function-local) so `#[cfg(test)]`-only
/// [`peek_tmp_counter`] can read its CURRENT value without incrementing it
/// -- tests that need to pre-place a decoy at a future temp name (the
/// counter is shared with every other test in this binary that calls
/// `apply`/`revert`, so its exact next value can't be predicted, only
/// lower-bounded) start their poisoned window from this peek.
static TMP_NAME_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Builds a same-directory temp-file NAME -- never a full path; resolved
/// relative to the caller's pinned keymap directory fd, see
/// [`open_keymap_dir`] -- for the atomic-write dance below:
/// `<filename>.tmp-<pid>-<counter>`. `pid` + a process-local monotonic
/// counter keep concurrent callers (and repeated calls within one
/// process) from colliding on the same temp name -- and, combined with
/// [`create_temp_exclusive`]'s bounded retry, from colliding with a name
/// an attacker pre-placed either.
fn tmp_name_for(filename: &str) -> String {
    let n = TMP_NAME_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("{filename}.tmp-{pid}-{n}")
}

/// Reads [`TMP_NAME_COUNTER`]'s current value WITHOUT incrementing it --
/// test-only, see [`TMP_NAME_COUNTER`]'s own doc comment.
#[cfg(test)]
fn peek_tmp_counter() -> u64 {
    TMP_NAME_COUNTER.load(Ordering::Relaxed)
}

/// Bounded attempts [`create_temp_exclusive`] makes at finding a fresh temp
/// name before giving up. [`tmp_name_for`]'s process-local monotonic
/// counter means this process never collides with its OWN prior calls --
/// a collision only happens against a name an attacker pre-placed, so a
/// handful of retries is enough to step past a single pre-placed decoy
/// without looping unboundedly against a hostile actor that keeps
/// re-placing one.
const MAX_TEMP_ATTEMPTS: u8 = 8;

/// Creates a fresh temp file EXCLUSIVELY (`O_CREAT | O_EXCL | O_NOFOLLOW`)
/// relative to `keymap_fd` and returns its name plus an open [`File`] for
/// writing.
///
/// # Security (fd-relative `O_EXCL`, Round-2 residual (b) + Round-3)
///
/// `openat(.., O_CREAT | O_EXCL | O_NOFOLLOW, ..)` refuses to open ANY
/// existing directory entry at the temp name -- symlink or regular file --
/// with `EEXIST`, and resolves that name against the pinned `keymap_fd`
/// rather than a path string, so a pre-placed symlink at the predictable
/// name can never be written through, AND an ancestor swap occurring
/// after [`open_keymap_dir`] already returned cannot redirect this call
/// elsewhere either (the Round-3 fix). Each retry asks [`tmp_name_for`]
/// for the next counter value, so it's always a genuinely fresh name.
///
/// # Errors
///
/// Returns [`ProfileError::UnsafeTarget`] if every attempt within
/// [`MAX_TEMP_ATTEMPTS`] hit an existing entry (a persistent attacker or,
/// implausibly, a pathological collision), or [`ProfileError::Write`] for
/// any other I/O failure opening the temp file.
fn create_temp_exclusive(keymap_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(String, File), ProfileError> {
    let oflags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let tmp_name = tmp_name_for(filename);
        match openat(keymap_fd, tmp_name.as_str(), oflags, Mode::from(0o600)) {
            Ok(fd) => return Ok((tmp_name, File::from(fd))),
            Err(Errno::EXIST) => {}
            Err(errno) => {
                return Err(ProfileError::Write {
                    path: display_path.display().to_string(),
                    reason: std::io::Error::from(errno).to_string(),
                })
            }
        }
    }
    Err(ProfileError::UnsafeTarget {
        path: display_path.display().to_string(),
    })
}

/// Best-effort removal of a leftover temp file after a failed write/rename,
/// fd-relative via `unlinkat(keymap_fd, tmp_name, ..)`.
///
/// # Why this is deliberately best-effort (Round-2 residual (d))
///
/// The ORIGINAL failure (the write or rename that didn't complete) is
/// always the [`ProfileError`] this module propagates to the caller; a
/// failure to remove the now-orphaned temp file here would only ever add a
/// second, strictly less important failure (a stray `.tmp-*` this process
/// has already given up on) without changing the outcome the caller
/// already knows about, so it must never REPLACE or mask the original
/// error. It is not, however, silently swallowed: an unexpected cleanup
/// failure (anything but the temp file already being gone) is surfaced on
/// `stderr` so a persistent cleanup problem stays observable instead of
/// disappearing into a dropped `Result`.
fn remove_temp_best_effort(keymap_fd: &OwnedFd, tmp_name: &str, context: &str) {
    if let Err(errno) = unlinkat(keymap_fd, tmp_name, AtFlags::empty()) {
        if errno != Errno::NOENT {
            eprintln!("lattice: warning: failed to clean up temp file '{tmp_name}' ({context}): {}", std::io::Error::from(errno));
        }
    }
}

/// Refuses `filename` (relative to `keymap_fd`) if it currently exists as
/// a symlink, via `statat(.., SYMLINK_NOFOLLOW)` -- the lstat-style check
/// never follows the link itself, so this never touches whatever a
/// symlink at `filename` points at.
///
/// # Why this check is not itself a TOCTOU
///
/// [`write_toml`]'s actual publish step (`renameat`) never dereferences
/// its destination either -- POSIX `rename` always replaces the target
/// directory ENTRY, symlink or not, without ever following it -- so a
/// race between this check and that rename cannot redirect the write
/// through a symlink's target regardless of the outcome. This check
/// exists to REFUSE clobbering a foreign symlink outright (a policy
/// choice carried forward from Round-1/2's own final-component guard),
/// not to close a write-through hole -- the fd-relative rename already
/// closes that by construction.
fn refuse_if_symlink(keymap_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(), ProfileError> {
    match statat(keymap_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => Err(ProfileError::UnsafeTarget {
            path: display_path.display().to_string(),
        }),
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(ProfileError::Write {
            path: display_path.display().to_string(),
            reason: std::io::Error::from(errno).to_string(),
        }),
    }
}

/// Writes `value` as TOML to `filename` (relative to the pinned
/// `keymap_fd`), refusing an existing symlink at that name and publishing
/// atomically via a same-directory `O_EXCL` temp file + fd-relative
/// `renameat`.
///
/// # Security (Round-3: fd-relative, closes the ancestor-swap TOCTOU)
///
/// Every step below resolves `filename` (and the temp name) against
/// `keymap_fd` -- the fd [`open_keymap_dir`] already pinned to a specific
/// inode -- never a path string, so nothing that happens to `.lattice`/
/// `.lattice/keymap` between the moment `keymap_fd` was opened and this
/// call can redirect it (see [`open_keymap_dir`]'s doc for the full
/// finding this closes). [`refuse_if_symlink`] refuses an existing
/// symlink at `filename` outright; [`create_temp_exclusive`] opens the
/// temp file `O_EXCL | O_NOFOLLOW` so a pre-placed symlink at the
/// predictable temp name is refused rather than written through
/// (Round-2 residual (b)); and the final `renameat` is an atomic,
/// fd-relative, same-filesystem publish that replaces whatever entry
/// currently sits at `filename` without ever dereferencing it.
///
/// The temp file is removed (best-effort, see [`remove_temp_best_effort`])
/// on any failure past its creation so a failed `apply`/`revert` never
/// leaves a `.tmp-*` file behind.
fn write_toml<T: Serialize>(keymap_fd: &OwnedFd, filename: &str, display_path: &Path, value: &T) -> Result<(), ProfileError> {
    refuse_if_symlink(keymap_fd, filename, display_path)?;

    let text = toml::to_string(value).map_err(|err| ProfileError::Write {
        path: display_path.display().to_string(),
        reason: err.to_string(),
    })?;

    let (tmp_name, mut file) = create_temp_exclusive(keymap_fd, filename, display_path)?;
    let write_result = {
        use std::io::Write as _;
        file.write_all(text.as_bytes()).and_then(|()| file.sync_all())
    };
    drop(file);
    if let Err(err) = write_result {
        remove_temp_best_effort(keymap_fd, &tmp_name, "temp-file write failed");
        return Err(ProfileError::Write {
            path: display_path.display().to_string(),
            reason: err.to_string(),
        });
    }
    renameat(keymap_fd, tmp_name.as_str(), keymap_fd, filename).map_err(|errno| {
        remove_temp_best_effort(keymap_fd, &tmp_name, "rename failed after temp-file write");
        ProfileError::Write {
            path: display_path.display().to_string(),
            reason: std::io::Error::from(errno).to_string(),
        }
    })
}

/// Removes `filename` (relative to `keymap_fd`) if present. `unlinkat`
/// removes the directory entry itself (never dereferences a symlink into
/// its target), so a symlink at `filename` is removed as a link, not
/// traversed -- and, being fd-relative, is resolved against the pinned
/// directory rather than a re-walked path string (see [`open_keymap_dir`]'s
/// doc).
fn remove_if_present(keymap_fd: &OwnedFd, filename: &str, display_path: &Path) -> Result<(), ProfileError> {
    match unlinkat(keymap_fd, filename, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(ProfileError::Write {
            path: display_path.display().to_string(),
            reason: std::io::Error::from(errno).to_string(),
        }),
    }
}

fn mint(chain: &mut ReceiptChain, ts: &str, actor: &str, action: &'static str, id_suffix: &str, evidence: Vec<Evidence>) -> Result<usize, ProfileError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    let id = ReceiptId::new(format!("cli-{}-{compact_ts}", sanitize_id_component(id_suffix)))?;
    let receipt = LatticeReceipt::new(id, ts, actor, action, PermissionClass::LocalWrite, Verdict::Pass, evidence)?;
    let outcome = chain.append(receipt)?;
    Ok(outcome.index)
}

/// The outcome of a successful [`apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// Index of the minted receipt in the caller's [`ReceiptChain`].
    pub index: usize,
    /// The pack that was active immediately before this apply, if any.
    pub prior_pack: Option<PackId>,
}

/// Applies `pack_id` as the active keymap pack: captures whatever pack (if
/// any) was active into `.lattice/keymap/prior.toml`, writes the new
/// active pack to `.lattice/keymap/active.toml`, and mints a `local_write`
/// receipt into `chain`.
///
/// # Errors
///
/// Returns [`ProfileError`] if the existing `active.toml` (if present) does
/// not parse, if either file cannot be written, or if minting the receipt
/// fails at the `ll-core` layer.
pub fn apply(base_dir: &Path, pack_id: PackId, ts: &str, actor: &str, chain: &mut ReceiptChain) -> Result<ApplyOutcome, ProfileError> {
    let keymap_fd = open_keymap_dir(base_dir)?;
    let existing = read_toml::<ActiveConfig>(&keymap_fd, ACTIVE_FILE, &active_path(base_dir))?;
    let prior_pack = match &existing {
        Some(cfg) => Some(PackId::parse(&cfg.pack)?),
        None => None,
    };
    let prior_record = PriorConfig {
        had_prior: existing.is_some(),
        pack: existing.as_ref().map(|cfg| cfg.pack.clone()),
        applied_ts: existing.as_ref().map(|cfg| cfg.applied_ts.clone()),
    };
    write_toml(&keymap_fd, PRIOR_FILE, &prior_path(base_dir), &prior_record)?;
    write_toml(
        &keymap_fd,
        ACTIVE_FILE,
        &active_path(base_dir),
        &ActiveConfig {
            pack: pack_id.as_str().to_string(),
            applied_ts: ts.to_string(),
        },
    )?;

    let evidence = vec![
        Evidence::new("prior_pack", prior_pack.map_or_else(|| "none".to_string(), |p| p.as_str().to_string())),
        Evidence::new("new_pack", pack_id.as_str()),
    ];
    let index = mint(chain, ts, actor, APPLY_ACTION, pack_id.as_str(), evidence)?;
    Ok(ApplyOutcome { index, prior_pack })
}

/// The outcome of a successful [`revert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevertOutcome {
    /// Index of the minted receipt in the caller's [`ReceiptChain`].
    pub index: usize,
    /// The pack `revert` restored `active.toml` to, or `None` if it
    /// restored to "no pack applied" (`active.toml` removed).
    pub restored_pack: Option<PackId>,
}

/// Restores the keymap state captured by the most recent [`apply`]
/// (consuming `.lattice/keymap/prior.toml`), and mints a `local_write`
/// receipt into `chain`.
///
/// # Errors
///
/// Returns [`ProfileError::NoPriorState`] if no `prior.toml` is present
/// (no `apply` has run under `base_dir` since the last `revert` consumed
/// it), a parse/pack error if `prior.toml`'s captured pack id is
/// malformed, if either file cannot be written, or if minting the receipt
/// fails at the `ll-core` layer.
pub fn revert(base_dir: &Path, ts: &str, actor: &str, chain: &mut ReceiptChain) -> Result<RevertOutcome, ProfileError> {
    let keymap_fd = open_keymap_dir(base_dir)?;
    let Some(prior) = read_toml::<PriorConfig>(&keymap_fd, PRIOR_FILE, &prior_path(base_dir))? else {
        return Err(ProfileError::NoPriorState);
    };

    let restored_pack = if prior.had_prior {
        let pack_str = prior.pack.unwrap_or_default();
        let applied_ts = prior.applied_ts.unwrap_or_default();
        let pack_id = PackId::parse(&pack_str)?;
        write_toml(
            &keymap_fd,
            ACTIVE_FILE,
            &active_path(base_dir),
            &ActiveConfig {
                pack: pack_str,
                applied_ts,
            },
        )?;
        Some(pack_id)
    } else {
        remove_if_present(&keymap_fd, ACTIVE_FILE, &active_path(base_dir))?;
        None
    };
    remove_if_present(&keymap_fd, PRIOR_FILE, &prior_path(base_dir))?;

    let evidence = vec![Evidence::new(
        "restored_pack",
        restored_pack.map_or_else(|| "none".to_string(), |p| p.as_str().to_string()),
    )];
    let index = mint(chain, ts, actor, REVERT_ACTION, "revert", evidence)?;
    Ok(RevertOutcome { index, restored_pack })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{active_path, apply, prior_path, revert, ActiveConfig, APPLY_ACTION, REVERT_ACTION};
    use crate::profiles::error::ProfileError;
    use crate::profiles::pack::PackId;
    use ll_core::{PermissionClass, ReceiptChain};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-profiles-store-test-{label}-{n}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    /// Reads `.lattice/keymap/active.toml` back through the fd-relative
    /// [`super::open_keymap_dir`] + [`super::read_toml`] pair -- the test
    /// suite's own read-back path, kept separate from `apply`/`revert` so
    /// assertions about a WRITE don't accidentally also depend on a
    /// correct READ (each still exercised independently elsewhere).
    fn read_active_toml(dir: &std::path::Path) -> ActiveConfig {
        let keymap_fd = super::open_keymap_dir(dir).expect("open keymap dir");
        super::read_toml::<ActiveConfig>(&keymap_fd, super::ACTIVE_FILE, &active_path(dir))
            .expect("reads")
            .expect("present")
    }

    const ACTOR: &str = "tester";
    const TS: &str = "2026-07-08T00:00:00Z";
    const TS2: &str = "2026-07-08T00:05:00Z";

    /// The generous consecutive temp-name window the Round-2
    /// `TMP_NAME_COUNTER`-poisoning tests pre-place decoy symlinks across
    /// (see those tests' own doc comments for why a window, not a single
    /// guessed value, is the only race-free way to pin a process-wide
    /// monotonic counter's next value from a test).
    const TMP_POISON_WINDOW: u64 = 500;

    fn fresh_chain() -> ReceiptChain {
        ReceiptChain::new(1_000_000).expect("valid interval")
    }

    // ---- apply: first-ever apply (no prior) ---------------------------------------

    #[test]
    fn apply_first_time_has_no_prior_pack() {
        let dir = scratch_dir("apply-first");
        let mut chain = fresh_chain();
        let outcome = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        assert_eq!(outcome.prior_pack, None);
    }

    #[test]
    fn apply_first_time_writes_active_toml() {
        let dir = scratch_dir("apply-writes-active");
        let mut chain = fresh_chain();
        apply(&dir, PackId::VimFirst, TS, ACTOR, &mut chain).expect("applies");
        let active = read_active_toml(&dir);
        assert_eq!(active.pack, "vim-first");
        assert_eq!(active.applied_ts, TS);
    }

    #[test]
    fn apply_first_time_writes_a_had_prior_false_prior_toml() {
        let dir = scratch_dir("apply-writes-prior-false");
        let mut chain = fresh_chain();
        apply(&dir, PackId::VimFirst, TS, ACTOR, &mut chain).expect("applies");
        let text = fs::read_to_string(prior_path(&dir)).expect("prior.toml exists");
        assert!(text.contains("had_prior = false"));
        assert!(!text.contains("pack ="));
    }

    #[test]
    fn apply_mints_a_receipt_with_local_write_permission() {
        let dir = scratch_dir("apply-receipt-permission");
        let mut chain = fresh_chain();
        let outcome = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        assert_eq!(chain.receipts()[outcome.index].permission_class, PermissionClass::LocalWrite);
    }

    #[test]
    fn apply_mints_a_receipt_with_the_apply_action() {
        let dir = scratch_dir("apply-receipt-action");
        let mut chain = fresh_chain();
        let outcome = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        assert_eq!(chain.receipts()[outcome.index].action, APPLY_ACTION);
    }

    #[test]
    fn apply_receipt_evidence_names_none_as_the_prior_pack_on_first_apply() {
        let dir = scratch_dir("apply-evidence-first");
        let mut chain = fresh_chain();
        let outcome = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        let receipt = &chain.receipts()[outcome.index];
        assert!(receipt.evidence.iter().any(|e| e.kind == "prior_pack" && e.value == "none"));
        assert!(receipt.evidence.iter().any(|e| e.kind == "new_pack" && e.value == "lattice-gold"));
    }

    #[test]
    fn apply_receipt_is_valid_and_chain_verifies() {
        let dir = scratch_dir("apply-chain-verifies");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        assert!(chain.verify_full().is_ok());
    }

    // ---- apply: second apply (captures the first as prior) ------------------------

    #[test]
    fn second_apply_captures_the_first_pack_as_prior() {
        let dir = scratch_dir("apply-second-captures-first");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("first apply");
        let second = apply(&dir, PackId::VimFirst, TS2, ACTOR, &mut chain).expect("second apply");
        assert_eq!(second.prior_pack, Some(PackId::LatticeGold));
    }

    #[test]
    fn second_apply_overwrites_active_toml_to_the_new_pack() {
        let dir = scratch_dir("apply-second-overwrites-active");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("first apply");
        apply(&dir, PackId::VimFirst, TS2, ACTOR, &mut chain).expect("second apply");
        let active = read_active_toml(&dir);
        assert_eq!(active.pack, "vim-first");
    }

    #[test]
    fn each_apply_mints_its_own_receipt_in_the_same_chain() {
        let dir = scratch_dir("apply-two-receipts");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("first apply");
        apply(&dir, PackId::VimFirst, TS2, ACTOR, &mut chain).expect("second apply");
        assert_eq!(chain.receipts().iter().filter(|r| r.action == APPLY_ACTION).count(), 2);
    }

    #[test]
    fn applying_the_same_pack_twice_reports_itself_as_the_prior() {
        let dir = scratch_dir("apply-same-pack-twice");
        let mut chain = fresh_chain();
        apply(&dir, PackId::MouseFirst, TS, ACTOR, &mut chain).expect("first apply");
        let second = apply(&dir, PackId::MouseFirst, TS2, ACTOR, &mut chain).expect("second apply");
        assert_eq!(second.prior_pack, Some(PackId::MouseFirst));
    }

    // ---- apply: malformed existing active.toml -------------------------------------

    #[test]
    fn apply_fails_when_existing_active_toml_is_malformed() {
        let dir = scratch_dir("apply-malformed-active");
        let path = active_path(&dir);
        fs::create_dir_all(path.parent().expect("has parent")).expect("mkdir");
        fs::write(&path, "not valid toml [[[").expect("write");
        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must fail");
        assert!(matches!(err, ProfileError::Parse { .. }));
    }

    #[test]
    fn apply_fails_when_existing_active_toml_names_an_unknown_pack() {
        let dir = scratch_dir("apply-unknown-existing-pack");
        let path = active_path(&dir);
        fs::create_dir_all(path.parent().expect("has parent")).expect("mkdir");
        fs::write(&path, "pack = \"ghost-pack\"\napplied_ts = \"2026-01-01T00:00:00Z\"\n").expect("write");
        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must fail");
        assert!(matches!(err, ProfileError::UnknownPack(_)));
    }

    // ---- revert: no prior state ------------------------------------------------------

    #[test]
    fn revert_with_no_prior_apply_fails_with_no_prior_state() {
        let dir = scratch_dir("revert-no-prior");
        let mut chain = fresh_chain();
        let err = revert(&dir, TS, ACTOR, &mut chain).expect_err("must fail");
        assert_eq!(err, ProfileError::NoPriorState);
    }

    #[test]
    fn revert_with_no_prior_apply_mints_no_receipt() {
        let dir = scratch_dir("revert-no-prior-no-receipt");
        let mut chain = fresh_chain();
        let _ = revert(&dir, TS, ACTOR, &mut chain);
        assert!(chain.is_empty());
    }

    // ---- revert: after exactly one apply (restores to "no pack") -------------------

    #[test]
    fn revert_after_one_apply_restores_to_no_pack() {
        let dir = scratch_dir("revert-after-one-apply");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        let outcome = revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        assert_eq!(outcome.restored_pack, None);
    }

    #[test]
    fn revert_after_one_apply_removes_active_toml() {
        let dir = scratch_dir("revert-removes-active");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        assert!(!active_path(&dir).exists());
    }

    #[test]
    fn revert_after_one_apply_removes_prior_toml() {
        let dir = scratch_dir("revert-removes-prior");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        assert!(!prior_path(&dir).exists());
    }

    #[test]
    fn revert_mints_a_receipt_with_the_revert_action_and_local_write_permission() {
        let dir = scratch_dir("revert-receipt-shape");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        let outcome = revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        let receipt = &chain.receipts()[outcome.index];
        assert_eq!(receipt.action, REVERT_ACTION);
        assert_eq!(receipt.permission_class, PermissionClass::LocalWrite);
    }

    #[test]
    fn revert_receipt_evidence_names_none_when_restoring_to_no_pack() {
        let dir = scratch_dir("revert-evidence-none");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        let outcome = revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        let receipt = &chain.receipts()[outcome.index];
        assert!(receipt.evidence.iter().any(|e| e.kind == "restored_pack" && e.value == "none"));
    }

    // ---- revert: after two applies (restores to the FIRST pack, single-level undo) -

    #[test]
    fn revert_after_two_applies_restores_to_the_first_pack() {
        let dir = scratch_dir("revert-after-two-applies");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("first apply");
        apply(&dir, PackId::VimFirst, TS2, ACTOR, &mut chain).expect("second apply");
        let outcome = revert(&dir, "2026-07-08T00:10:00Z", ACTOR, &mut chain).expect("reverts");
        assert_eq!(outcome.restored_pack, Some(PackId::LatticeGold));
    }

    #[test]
    fn revert_after_two_applies_rewrites_active_toml_to_the_first_pack() {
        let dir = scratch_dir("revert-rewrites-active-to-first");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("first apply");
        apply(&dir, PackId::VimFirst, TS2, ACTOR, &mut chain).expect("second apply");
        revert(&dir, "2026-07-08T00:10:00Z", ACTOR, &mut chain).expect("reverts");
        let active = read_active_toml(&dir);
        assert_eq!(active.pack, "lattice-gold");
        assert_eq!(active.applied_ts, TS);
    }

    #[test]
    fn revert_receipt_evidence_names_the_restored_pack() {
        let dir = scratch_dir("revert-evidence-named");
        let mut chain = fresh_chain();
        apply(&dir, PackId::ZellijNative, TS, ACTOR, &mut chain).expect("first apply");
        apply(&dir, PackId::VimFirst, TS2, ACTOR, &mut chain).expect("second apply");
        let outcome = revert(&dir, "2026-07-08T00:10:00Z", ACTOR, &mut chain).expect("reverts");
        let receipt = &chain.receipts()[outcome.index];
        assert!(receipt.evidence.iter().any(|e| e.kind == "restored_pack" && e.value == "zellij-native"));
    }

    // ---- revert: single-level undo (a second revert with no new apply fails) -------

    #[test]
    fn a_second_revert_with_no_new_apply_fails_closed() {
        let dir = scratch_dir("revert-twice-fails");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        revert(&dir, TS2, ACTOR, &mut chain).expect("first revert");
        let err = revert(&dir, "2026-07-08T00:10:00Z", ACTOR, &mut chain).expect_err("must fail");
        assert_eq!(err, ProfileError::NoPriorState);
    }

    // ---- apply -> revert -> apply round trip ----------------------------------------

    #[test]
    fn apply_revert_apply_round_trip_leaves_a_consistent_active_state() {
        let dir = scratch_dir("apply-revert-apply");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("first apply");
        revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        assert!(!active_path(&dir).exists());
        let outcome = apply(&dir, PackId::TmuxCompat, "2026-07-08T00:10:00Z", ACTOR, &mut chain).expect("third apply");
        assert_eq!(outcome.prior_pack, None, "prior.toml was consumed by revert, so this apply sees no prior");
        let active = read_active_toml(&dir);
        assert_eq!(active.pack, "tmux-compat");
    }

    #[test]
    fn every_pack_id_round_trips_through_apply_then_revert() {
        for id in PackId::ALL {
            let dir = scratch_dir(&format!("roundtrip-{}", id.as_str()));
            let mut chain = fresh_chain();
            apply(&dir, id, TS, ACTOR, &mut chain).expect("applies");
            let outcome = revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
            assert_eq!(outcome.restored_pack, None);
            assert!(!active_path(&dir).exists());
        }
    }

    // ---- write_toml: symlink-refusing / atomic-rename regressions ------------------
    // (live cross-family SHO P6 HIGH finding, store.rs write_toml TOCTOU)

    #[test]
    fn apply_refuses_a_preexisting_symlinked_active_toml_and_leaves_the_target_untouched() {
        let dir = scratch_dir("apply-symlink-active");
        let outside = scratch_dir("apply-symlink-active-outside");
        let decoy = outside.join("decoy.toml");
        // Valid TOML matching `ActiveConfig`'s own shape: `apply` reads the
        // EXISTING active.toml (through the symlink, to determine
        // `prior_pack`) before it ever writes -- that pre-write read is not
        // itself the vulnerability under test, so the decoy must parse
        // cleanly, or the test would instead (and misleadingly) exercise the
        // pre-existing `ProfileError::Parse` path rather than the write-path
        // `UnsafeTarget` refusal this test is for.
        fs::write(&decoy, "pack = \"mouse-first\"\napplied_ts = \"2020-01-01T00:00:00Z\"\n").expect("seed decoy");
        let active = active_path(&dir);
        fs::create_dir_all(active.parent().expect("has parent")).expect("mkdir");
        std::os::unix::fs::symlink(&decoy, &active).expect("seed attacker symlink");

        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let on_disk = fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "pack = \"mouse-first\"\napplied_ts = \"2020-01-01T00:00:00Z\"\n");
        assert!(chain.is_empty(), "a refused apply must never mint a receipt");
    }

    #[test]
    fn apply_refuses_a_preexisting_symlinked_prior_toml_and_leaves_the_target_untouched() {
        let dir = scratch_dir("apply-symlink-prior");
        let outside = scratch_dir("apply-symlink-prior-outside");
        let decoy = outside.join("decoy.toml");
        fs::write(&decoy, "do-not-touch").expect("seed decoy");
        let prior = prior_path(&dir);
        fs::create_dir_all(prior.parent().expect("has parent")).expect("mkdir");
        std::os::unix::fs::symlink(&decoy, &prior).expect("seed attacker symlink");

        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }));

        let on_disk = fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch");
        assert!(!active_path(&dir).exists(), "active.toml must not be written when prior.toml is refused");
    }

    #[test]
    fn apply_and_revert_still_round_trip_normally_after_the_atomic_write_change() {
        let dir = scratch_dir("apply-revert-still-round-trips");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        let active = read_active_toml(&dir);
        assert_eq!(active.pack, "lattice-gold");
        let outcome = revert(&dir, TS2, ACTOR, &mut chain).expect("reverts");
        assert_eq!(outcome.restored_pack, None);
        assert!(!active_path(&dir).exists());
    }

    #[test]
    fn a_successful_apply_leaves_no_tmp_file_behind_in_the_keymap_dir() {
        let dir = scratch_dir("apply-no-leftover-tmp");
        let mut chain = fresh_chain();
        apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect("applies");
        let keymap_dir = active_path(&dir).parent().expect("has parent").to_path_buf();
        let leftover: Vec<_> = fs::read_dir(&keymap_dir)
            .expect("read keymap dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover.is_empty(), "found leftover temp files: {leftover:?}");
    }

    // ---- Round-2 residuals: ancestor-directory symlink bypass (a) ------------------
    // (live cross-family SHO P6 re-verify: Round-1 only guarded the FINAL
    // path component; a symlinked `.lattice/` or `.lattice/keymap/` still
    // redirected the whole read/write outside `base_dir`.)

    #[test]
    fn apply_refuses_when_the_immediate_keymap_directory_is_itself_a_symlink() {
        let dir = scratch_dir("apply-symlink-parent-dir");
        let outside = scratch_dir("apply-symlink-parent-dir-outside");
        fs::create_dir_all(dir.join(".lattice")).expect("mkdir .lattice");
        std::os::unix::fs::symlink(&outside, dir.join(".lattice").join("keymap")).expect("seed attacker parent symlink");

        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        assert!(!outside.join("prior.toml").exists(), "write must never land inside the symlinked-away directory");
        assert!(!outside.join("active.toml").exists());
        assert!(chain.is_empty(), "a refused apply must never mint a receipt");
    }

    #[test]
    fn apply_refuses_when_the_lattice_directory_two_levels_up_is_a_symlink() {
        let dir = scratch_dir("apply-symlink-lattice-dir");
        let outside = scratch_dir("apply-symlink-lattice-dir-outside");
        fs::create_dir_all(outside.join("keymap")).expect("mkdir outside keymap");
        fs::create_dir_all(&dir).expect("mkdir base");
        std::os::unix::fs::symlink(&outside, dir.join(".lattice")).expect("seed attacker .lattice symlink");

        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        assert!(
            !outside.join("keymap").join("prior.toml").exists(),
            "the containment check must close the WHOLE ancestor chain, not just the immediate parent"
        );
        assert!(!outside.join("keymap").join("active.toml").exists());
        assert!(chain.is_empty());
    }

    // ---- Round-2 residual: predictable temp-file-name symlink bypass (b) -----------

    #[test]
    fn apply_refuses_when_the_temp_file_name_is_preempted_by_a_symlink_and_leaves_the_target_untouched() {
        let dir = scratch_dir("apply-symlink-temp-name");
        let outside = scratch_dir("apply-symlink-temp-name-outside");
        let decoy = outside.join("decoy.toml");
        fs::write(&decoy, "do-not-touch").expect("seed decoy");

        let prior = prior_path(&dir);
        fs::create_dir_all(prior.parent().expect("has parent")).expect("mkdir");

        // `TMP_NAME_COUNTER` is shared with every other test in this binary
        // that calls `apply`/`revert`, so the EXACT next value can't be
        // predicted -- only lower-bounded via `peek_tmp_counter` (a
        // non-incrementing read). It only ever increases, so poisoning a
        // generous consecutive window starting at the current value is
        // guaranteed to cover wherever `create_temp_exclusive`'s bounded
        // retry (`MAX_TEMP_ATTEMPTS` = 8 consecutive values) actually lands,
        // however many OTHER tests' writes interleave first.
        let pid = std::process::id();
        let baseline = super::peek_tmp_counter();
        for n in baseline..baseline + TMP_POISON_WINDOW {
            let tmp = prior.with_file_name(format!("prior.toml.tmp-{pid}-{n}"));
            std::os::unix::fs::symlink(&decoy, &tmp).expect("seed attacker temp-name symlink");
        }

        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let on_disk = fs::read_to_string(&decoy).expect("decoy still readable");
        assert_eq!(on_disk, "do-not-touch", "the temp-name symlink's target must never be written through");
        assert!(!prior.exists(), "prior.toml itself must not exist -- the real write never landed");
        assert!(!active_path(&dir).exists(), "active.toml must not be written when prior.toml's temp write is refused");
        assert!(chain.is_empty(), "a refused apply must never mint a receipt");
    }

    #[test]
    fn create_temp_exclusive_refuses_after_exhausting_every_retry_against_a_persistently_poisoned_name() {
        // A focused, fully deterministic (no shared global counter) unit
        // test of `create_temp_exclusive`'s own retry-exhaustion path,
        // complementing the end-to-end `apply` test above. Exercised
        // against a bare directory fd (not a full `.lattice/keymap/`
        // tree) -- `create_temp_exclusive` itself doesn't care which
        // directory fd it's handed, only that it's fd-relative.
        let dir = scratch_dir("create-temp-exclusive-exhausted");
        let target = dir.join("active.toml");
        let outside = scratch_dir("create-temp-exclusive-exhausted-outside");
        let decoy = outside.join("decoy.toml");
        fs::write(&decoy, "do-not-touch").expect("seed decoy");

        let dir_fd = rustix::fs::open(&dir, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC, rustix::fs::Mode::empty()).expect("open scratch dir");

        let pid = std::process::id();
        let baseline = super::peek_tmp_counter();
        // `MAX_TEMP_ATTEMPTS` consecutive names starting at the current
        // counter value is exactly the window `create_temp_exclusive` will
        // exhaust IF nothing else advances the counter first; pad well past
        // it so this still holds under concurrent test execution.
        for n in baseline..baseline + TMP_POISON_WINDOW {
            let tmp = target.with_file_name(format!("active.toml.tmp-{pid}-{n}"));
            std::os::unix::fs::symlink(&decoy, &tmp).expect("seed attacker temp-name symlink");
        }

        let err = super::create_temp_exclusive(&dir_fd, "active.toml", &target).expect_err("every candidate name is poisoned");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    // ---- Round-2 residual: read-side symlink follow (c) -----------------------------
    // (`revert` previously read a symlinked `prior.toml` straight through,
    // then wrote its ATTACKER-CHOSEN content into the real, non-symlinked
    // `active.toml` -- distinct from, and more severe than, a plain
    // file-hijack: it is a content-injection vector via the read path.)

    #[test]
    fn revert_refuses_to_read_a_symlinked_prior_toml_and_never_writes_attacker_content_into_active_toml() {
        let dir = scratch_dir("revert-symlink-prior-read");
        let outside = scratch_dir("revert-symlink-prior-read-outside");
        let decoy = outside.join("decoy.toml");
        // The attacker-chosen "prior state" -- if followed, `revert` would
        // restore THIS pack into the real (non-symlinked) `active.toml`.
        fs::write(&decoy, "had_prior = true\npack = \"vim-first\"\napplied_ts = \"2020-01-01T00:00:00Z\"\n")
            .expect("seed decoy");
        let prior = prior_path(&dir);
        fs::create_dir_all(prior.parent().expect("has parent")).expect("mkdir");
        std::os::unix::fs::symlink(&decoy, &prior).expect("seed attacker symlink");
        // A genuine, non-symlinked `active.toml` already exists (as if a
        // real prior `apply` had run) -- `revert` must leave it exactly
        // alone rather than overwrite it with the attacker's pack.
        fs::write(active_path(&dir), "pack = \"lattice-gold\"\napplied_ts = \"2026-07-08T00:00:00Z\"\n")
            .expect("seed active.toml");

        let mut chain = fresh_chain();
        let err = revert(&dir, TS2, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");

        let active_text = fs::read_to_string(active_path(&dir)).expect("active.toml still present");
        assert!(active_text.contains("lattice-gold"), "revert must never have restored the attacker-supplied pack");
        assert!(!active_text.contains("vim-first"), "the attacker-chosen pack must never reach active.toml");
        assert!(chain.is_empty(), "a refused revert must never mint a receipt");
    }

    #[test]
    fn apply_refuses_to_read_a_symlinked_active_toml_before_ever_reaching_its_own_write() {
        // Complements `apply_refuses_a_preexisting_symlinked_active_toml_and_leaves_the_target_untouched`
        // above (which exercises the WRITE-side refusal on the same path):
        // this proves the READ itself now refuses too, by pointing the
        // symlink at a decoy `read_toml` could otherwise parse successfully.
        let dir = scratch_dir("apply-symlink-active-read");
        let outside = scratch_dir("apply-symlink-active-read-outside");
        let decoy = outside.join("decoy.toml");
        fs::write(&decoy, "pack = \"vim-first\"\napplied_ts = \"2020-01-01T00:00:00Z\"\n").expect("seed decoy");
        let active = active_path(&dir);
        fs::create_dir_all(active.parent().expect("has parent")).expect("mkdir");
        std::os::unix::fs::symlink(&decoy, &active).expect("seed attacker symlink");

        let mut chain = fresh_chain();
        let err = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain).expect_err("must refuse");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(!prior_path(&dir).exists(), "prior.toml must never be written -- the read refused before any write");
    }

    // ---- Round-2 residual: normal round-trip + no-leftover-tmp still hold ----------

    #[test]
    fn apply_and_revert_round_trip_normally_after_the_round_2_hardening() {
        let dir = scratch_dir("apply-revert-round-trip-r2");
        let mut chain = fresh_chain();
        apply(&dir, PackId::VimFirst, TS, ACTOR, &mut chain).expect("applies");
        let active = read_active_toml(&dir);
        assert_eq!(active.pack, "vim-first");
        let outcome = apply(&dir, PackId::TmuxCompat, TS2, ACTOR, &mut chain).expect("second apply");
        assert_eq!(outcome.prior_pack, Some(PackId::VimFirst));
        let revert_outcome = revert(&dir, "2026-07-08T00:10:00Z", ACTOR, &mut chain).expect("reverts");
        assert_eq!(revert_outcome.restored_pack, Some(PackId::VimFirst));
    }

    #[test]
    fn no_leftover_tmp_files_after_a_refused_write_toml_symlink_race() {
        let dir = scratch_dir("apply-no-leftover-tmp-after-refusal");
        let outside = scratch_dir("apply-no-leftover-tmp-after-refusal-outside");
        let decoy = outside.join("decoy.toml");
        fs::write(&decoy, "pack = \"mouse-first\"\napplied_ts = \"2020-01-01T00:00:00Z\"\n").expect("seed decoy");
        let active = active_path(&dir);
        fs::create_dir_all(active.parent().expect("has parent")).expect("mkdir");
        std::os::unix::fs::symlink(&decoy, &active).expect("seed attacker symlink");

        let mut chain = fresh_chain();
        let _ = apply(&dir, PackId::LatticeGold, TS, ACTOR, &mut chain);

        let keymap_dir = active.parent().expect("has parent").to_path_buf();
        let leftover: Vec<_> = fs::read_dir(&keymap_dir)
            .expect("read keymap dir")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover.is_empty(), "found leftover temp files after a refused write: {leftover:?}");
    }

    // ---- Round-3: fd-relative rewrite -- the check-then-use TOCTOU itself ----------
    // (live cross-family SHO flagged Round-2's containment checks as
    // path-based, hence re-resolvable between a check and the `fs` call it
    // guarded; every helper above is now fd-relative through
    // `open_keymap_dir`'s pinned directory descriptor instead.)

    #[test]
    fn open_keymap_dir_refuses_a_symlinked_lattice_directory_and_leaves_the_outside_target_untouched() {
        let dir = scratch_dir("open-keymap-dir-symlink-lattice");
        let outside = scratch_dir("open-keymap-dir-symlink-lattice-outside");
        fs::create_dir_all(outside.join("keymap")).expect("mkdir outside keymap");
        std::os::unix::fs::symlink(&outside, dir.join(".lattice")).expect("seed attacker .lattice symlink");

        let err = super::open_keymap_dir(&dir).expect_err("must refuse a symlinked .lattice directory");
        assert!(matches!(err, ProfileError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
        assert!(!outside.join("keymap").join("active.toml").exists());
        assert!(!outside.join("keymap").join("prior.toml").exists());
    }

    #[test]
    fn write_through_an_already_pinned_keymap_fd_is_immune_to_a_post_open_directory_swap() {
        // The exact Round-3 finding this rewrite closes: an attacker
        // swaps `.lattice` for a symlink to `outside` STRICTLY AFTER
        // `open_keymap_dir` has already returned a live fd for the
        // ORIGINAL `.lattice/keymap` directory. Every path-based defense
        // (Round-2's canonicalize+starts_with, symlink_metadata checks)
        // re-resolves the path string on every call and would therefore
        // silently start writing through the swapped-in symlink here; the
        // fd-relative rewrite must not, because `openat`/`renameat` below
        // resolve against the pinned INODE, never the (now attacker-
        // controlled) `.lattice` name.
        let dir = scratch_dir("fd-pin-survives-swap");
        let outside = scratch_dir("fd-pin-survives-swap-outside");
        let keymap_fd = super::open_keymap_dir(&dir).expect("open keymap dir before the swap");

        // Attacker: rename the real `.lattice` aside and put a symlink to
        // `outside` in its place -- strictly after the fd above was
        // already opened against the real directory.
        let real_lattice = dir.join(".lattice");
        let real_lattice_moved = dir.join(".lattice-real");
        fs::rename(&real_lattice, &real_lattice_moved).expect("stash the real .lattice aside");
        std::os::unix::fs::symlink(&outside, &real_lattice).expect("swap in an attacker symlink");

        let value = ActiveConfig {
            pack: "lattice-gold".to_string(),
            applied_ts: TS.to_string(),
        };
        super::write_toml(&keymap_fd, super::ACTIVE_FILE, &active_path(&dir), &value).expect("write through the already-pinned fd must still succeed");

        let real_active = real_lattice_moved.join("keymap").join("active.toml");
        assert!(real_active.exists(), "the write must have landed in the originally-pinned directory, not the swapped-in one");
        assert!(!outside.join("active.toml").exists(), "the write must never have followed the post-open symlink swap");
    }

    #[test]
    fn tmp_name_for_never_repeats_across_many_consecutive_calls() {
        let mut names = std::collections::HashSet::new();
        for _ in 0..500 {
            let name = super::tmp_name_for("active.toml");
            assert!(names.insert(name), "tmp_name_for produced a duplicate name");
        }
    }

    #[test]
    fn two_concurrent_applies_against_the_same_directory_never_corrupt_active_toml() {
        let dir = scratch_dir("concurrent-applies");
        let dir_a = dir.clone();
        let dir_b = dir.clone();
        let handle_a = std::thread::spawn(move || {
            let mut chain = fresh_chain();
            apply(&dir_a, PackId::LatticeGold, TS, ACTOR, &mut chain)
        });
        let handle_b = std::thread::spawn(move || {
            let mut chain = fresh_chain();
            apply(&dir_b, PackId::VimFirst, TS2, ACTOR, &mut chain)
        });
        let result_a = handle_a.join().expect("thread a joins");
        let result_b = handle_b.join().expect("thread b joins");
        assert!(result_a.is_ok(), "concurrent apply a must not itself error: {result_a:?}");
        assert!(result_b.is_ok(), "concurrent apply b must not itself error: {result_b:?}");

        // Whichever apply's `renameat` won the race, `active.toml` must be
        // a WHOLE, parseable file naming one of the two applied packs --
        // never a torn write or a leftover temp name -- because the
        // publish step is an atomic same-directory rename, not an
        // in-place write.
        let active = read_active_toml(&dir);
        assert!(
            active.pack == "lattice-gold" || active.pack == "vim-first",
            "active.toml must whole-name one of the two applied packs, got {:?}",
            active.pack
        );
    }
}
