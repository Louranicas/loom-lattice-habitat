//! `lattice skill <verb>` — T2.6: the in-band lattice skill manual
//! (`show`/`export`) and the Claude-Code skill self-installer
//! (`install-self`), per `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §9
//! ("agents are day-one users"): `lattice skill install-self` writes the
//! lattice skill into the calling agent's own skill directory — the agent
//! literally installs its own operating manual.
//!
//! Habitat law (honored throughout this module): the install target
//! directory is **never** a hardcoded absolute home path. It comes from
//! exactly one of an explicit `--dir` flag or the [`SKILL_TARGET_DIR_ENV`]
//! environment variable ([`resolve_skill_target_dir`]); neither present is
//! an honest refusal ([`SkillError::NoTargetDir`]), never a guess. Every
//! write this module performs is byte-verified with an immediate read-back
//! ([`install_self_skill`], [`export_skill_manifest`]).

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use rustix::fs::{open, openat, Mode, OFlags};
use rustix::io::Errno;
use serde_json::json;

/// The skill manual body (a Claude-Code `SKILL.md`: YAML frontmatter +
/// markdown body), embedded at compile time from a file shipped next to
/// this module so `show`/`export`/`install-self` all read from one
/// compile-time-pinned source of truth instead of three independently
/// maintained copies.
const SKILL_MANIFEST: &str = include_str!("lattice_skill.md");

/// The environment variable [`resolve_skill_target_dir`] consults when no
/// explicit `--dir` flag is given. Deliberately not a path constant: per
/// habitat law the install target must never be a hardcoded absolute home
/// path, only an explicit flag or a name the *caller* controls via its own
/// environment.
pub const SKILL_TARGET_DIR_ENV: &str = "LATTICE_SKILL_TARGET_DIR";

/// The installed skill's own directory name under a Claude-Code skills root
/// (`<target_dir>/lattice/SKILL.md`).
pub const SKILL_DIR_NAME: &str = "lattice";

/// The file name the skill manual is written under, inside [`SKILL_DIR_NAME`].
pub const SKILL_FILE_NAME: &str = "SKILL.md";

/// `lattice skill <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SkillAction {
    /// Print the in-band lattice skill manual (`SKILL.md`) to stdout.
    Show,
    /// Write the skill manual to `path`, or print it to stdout if no path is given.
    Export {
        /// Destination path. When omitted, behaves like `show`.
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Install the skill into the calling agent's own skill directory.
    InstallSelf {
        /// Explicit target directory (a Claude-Code skills root such as
        /// `.claude/skills`). Overrides [`SKILL_TARGET_DIR_ENV`] when given.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

/// A successfully installed skill's on-disk location, returned by
/// [`install_self_skill`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledSkill {
    /// The skill's own directory (`<target_dir>/lattice`).
    pub skill_dir: PathBuf,
    /// The manifest file written inside `skill_dir` (`SKILL.md`).
    pub manifest_path: PathBuf,
    /// The number of bytes written (and byte-verified via read-back).
    pub bytes_written: usize,
}

/// Failure modes for resolving an install target directory or writing the
/// skill manifest.
#[derive(Debug, thiserror::Error)]
pub enum SkillError {
    /// Neither `--dir` nor [`SKILL_TARGET_DIR_ENV`] was given/set. Habitat
    /// law: never fall back to a hardcoded absolute home path instead.
    #[error(
        "no target directory: pass --dir or set {SKILL_TARGET_DIR_ENV} \
         (this command never falls back to a hardcoded home path)"
    )]
    NoTargetDir,
    /// The skill's directory could not be created.
    #[error("failed to create skill directory `{}`: {source}", path.display())]
    CreateDir {
        /// The directory that failed to create.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The manifest file could not be written.
    #[error("failed to write `{}`: {source}", path.display())]
    Write {
        /// The path that failed to write.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The manifest file could not be read back after writing (byte-verify step).
    #[error("failed to read back `{}`: {source}", path.display())]
    ReadBack {
        /// The path that failed to read back.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The read-back content did not byte-match what was written.
    #[error(
        "byte-verify mismatch writing `{}`: wrote {written} bytes, read back {read_back} bytes",
        path.display()
    )]
    VerifyMismatch {
        /// The path whose read-back mismatched.
        path: PathBuf,
        /// The number of bytes that were written.
        written: usize,
        /// The number of bytes actually read back.
        read_back: usize,
    },
    /// `path` already existed as a symlink — refused outright (fail-closed)
    /// rather than silently following it, which could write through to an
    /// arbitrary location outside `target_dir` (MED-1 fix).
    #[error("refusing to install: `{}` already exists as a symlink", path.display())]
    SymlinkRefused {
        /// The path found to be a symlink.
        path: PathBuf,
    },
    /// Canonicalizing a path (to check target-directory containment)
    /// failed.
    #[error("failed to resolve `{}`: {source}", path.display())]
    Canonicalize {
        /// The path that failed to canonicalize.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The resolved (symlink-followed) skill directory escaped the
    /// canonicalized target directory root — a path-traversal / escaping-
    /// symlink defect, refused outright (MED-1 fix).
    #[error(
        "refusing to install: `{}` resolves outside target directory `{}`",
        path.display(), target_dir.display()
    )]
    PathEscapesTarget {
        /// The canonicalized target directory root.
        target_dir: PathBuf,
        /// The canonicalized candidate path that escaped it.
        path: PathBuf,
    },
}

/// Resolves the target directory for `install-self`: `explicit` (the
/// `--dir` flag) if given, else [`SKILL_TARGET_DIR_ENV`]. Never a
/// hardcoded absolute home path.
///
/// # Errors
///
/// Returns [`SkillError::NoTargetDir`] if `explicit` is `None` and
/// [`SKILL_TARGET_DIR_ENV`] is unset, empty, or whitespace-only.
pub fn resolve_skill_target_dir(explicit: Option<&Path>) -> Result<PathBuf, SkillError> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    match env::var(SKILL_TARGET_DIR_ENV) {
        Ok(value) if !value.trim().is_empty() => Ok(PathBuf::from(value)),
        _ => Err(SkillError::NoTargetDir),
    }
}

/// Writes the lattice Claude-Code skill ([`SKILL_MANIFEST`]) into
/// `<target_dir>/lattice/SKILL.md`, creating directories as needed, then
/// byte-verifies the write with an immediate read-back.
///
/// Fail-closed symlink containment (MED-1): before creating anything, this
/// refuses outright if `<target_dir>/lattice` already exists as a symlink
/// (checked via `symlink_metadata`, which never follows it) — a pre-planted
/// symlink there would otherwise let `create_dir_all` silently succeed
/// *through* it (its target already "exists" as a directory) and every
/// subsequent write land wherever that symlink points, entirely outside
/// `target_dir`. After the directory is created, this also asserts the
/// skill directory's canonicalized (symlink-resolved) path still sits
/// inside `target_dir`'s own canonicalized root, catching an escaping
/// symlink at any other path component the direct check did not name.
///
/// # Errors
///
/// Returns [`SkillError::SymlinkRefused`] if the skill directory already
/// exists as a symlink, [`SkillError::CreateDir`] if the skill directory
/// cannot be created, [`SkillError::Canonicalize`]/[`SkillError::
/// PathEscapesTarget`] if the post-creation containment check fails,
/// [`SkillError::Write`]/[`SkillError::ReadBack`] on I/O failure writing or
/// reading back the manifest, or [`SkillError::VerifyMismatch`] if the
/// read-back does not byte-match what was written.
pub fn install_self_skill(target_dir: &Path) -> Result<InstalledSkill, SkillError> {
    let skill_dir = target_dir.join(SKILL_DIR_NAME);
    ensure_not_symlink(&skill_dir)?;

    fs::create_dir_all(&skill_dir).map_err(|source| SkillError::CreateDir {
        path: skill_dir.clone(),
        source,
    })?;
    ensure_within_target(target_dir, &skill_dir)?;

    let manifest_path = skill_dir.join(SKILL_FILE_NAME);
    let bytes_written = write_and_verify(&manifest_path)?;
    Ok(InstalledSkill {
        skill_dir,
        manifest_path,
        bytes_written,
    })
}

/// Refuses outright if `path` already exists as a symlink (checked via
/// `symlink_metadata`, which — unlike `metadata` — never follows the link).
/// A path that does not exist at all, or exists as a real file/directory,
/// passes; only an existing symlink is refused, regardless of what it
/// resolves to.
fn ensure_not_symlink(path: &Path) -> Result<(), SkillError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(SkillError::SymlinkRefused {
            path: path.to_path_buf(),
        }),
        _ => Ok(()),
    }
}

/// Asserts `candidate` (which MUST already exist) resolves, once every
/// symlink in its path is followed, to somewhere inside `target_dir`'s own
/// canonicalized form.
fn ensure_within_target(target_dir: &Path, candidate: &Path) -> Result<(), SkillError> {
    let canonical_target = fs::canonicalize(target_dir).map_err(|source| SkillError::Canonicalize {
        path: target_dir.to_path_buf(),
        source,
    })?;
    let canonical_candidate = fs::canonicalize(candidate).map_err(|source| SkillError::Canonicalize {
        path: candidate.to_path_buf(),
        source,
    })?;
    if canonical_candidate.starts_with(&canonical_target) {
        Ok(())
    } else {
        Err(SkillError::PathEscapesTarget {
            target_dir: canonical_target,
            path: canonical_candidate,
        })
    }
}

/// Writes [`SKILL_MANIFEST`] to `path` (parent directory is not created —
/// unlike [`install_self_skill`], `export` writes exactly one file at a
/// caller-chosen path), byte-verifying with a read-back.
///
/// # Errors
///
/// Returns [`SkillError::Write`]/[`SkillError::ReadBack`] on I/O failure, or
/// [`SkillError::VerifyMismatch`] if the read-back does not byte-match.
pub fn export_skill_manifest(path: &Path) -> Result<usize, SkillError> {
    write_and_verify(path)
}

/// Shared write-then-read-back-verify step for [`install_self_skill`] and
/// [`export_skill_manifest`]. Refuses outright (MED-1) if `path` already
/// exists as a symlink, for the same reason [`install_self_skill`]'s own
/// skill-directory check does: writing through a pre-planted symlink here
/// would land the manifest bytes wherever that symlink points, not at
/// `path` itself.
///
/// # Security (LLBUG-002: fd-relative final-component open closes the
/// check-then-use TOCTOU)
///
/// The previous implementation did `ensure_not_symlink(path)` (an lstat
/// check) and *then* `fs::write(path, ..)`. A hostile actor with write
/// access to the parent directory could swap `path` for a symlink in the
/// window between that check and the write, so the write followed the link
/// and clobbered its target. This version opens the parent directory once
/// and creates the final component through `openat(.., O_NOFOLLOW, ..)`:
/// the kernel refuses a symlink at `path` atomically, at open time, with
/// `ELOOP` (mapped to [`SkillError::SymlinkRefused`]) — there is no separate
/// check left to race, mirroring the fd-relative discipline
/// `profiles::store.rs` already established for the keymap SSOT.
///
/// The parent directory is opened WITHOUT `O_NOFOLLOW` (a legitimately
/// symlinked ancestor directory — a common dotfile-layout choice — must
/// still work, exactly as the prior `fs::write` allowed); only the final
/// component's symlink-following is refused, which is precisely the swap
/// this finding named.
fn write_and_verify(path: &Path) -> Result<usize, SkillError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Some(file_name) = path.file_name() else {
        return Err(SkillError::Write {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no final file-name component"),
        });
    };
    let dir_fd = open(parent, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| SkillError::Write {
        path: path.to_path_buf(),
        source: std::io::Error::from(errno),
    })?;
    write_and_verify_at(&dir_fd, file_name, path)
}

/// The fd-relative body of [`write_and_verify`]: creates `file_name`
/// (relative to the already-opened `dir_fd`) `O_CREAT | O_TRUNC |
/// O_NOFOLLOW`, writes [`SKILL_MANIFEST`], `fsync`s, then re-opens the same
/// name `O_NOFOLLOW` read-only to byte-verify. `display` is the original
/// path, used only for error messages.
fn write_and_verify_at(dir_fd: &OwnedFd, file_name: &OsStr, display: &Path) -> Result<usize, SkillError> {
    // O_TRUNC preserves the prior `fs::write` overwrite semantics for an
    // existing regular file; O_NOFOLLOW turns an existing SYMLINK at the
    // name into an atomic `ELOOP` refusal instead of a write-through. Mode
    // 0644 matches what `fs::write` produced under a typical umask (ignored
    // when the file already exists).
    let write_flags = OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let write_fd = match openat(dir_fd, file_name, write_flags, Mode::from(0o644)) {
        Ok(fd) => fd,
        Err(Errno::LOOP | Errno::NOTDIR) => return Err(SkillError::SymlinkRefused { path: display.to_path_buf() }),
        Err(errno) => {
            return Err(SkillError::Write {
                path: display.to_path_buf(),
                source: std::io::Error::from(errno),
            })
        }
    };
    let mut file = fs::File::from(write_fd);
    file.write_all(SKILL_MANIFEST.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|source| SkillError::Write {
            path: display.to_path_buf(),
            source,
        })?;
    drop(file);

    let read_fd = openat(dir_fd, file_name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()).map_err(|errno| SkillError::ReadBack {
        path: display.to_path_buf(),
        source: std::io::Error::from(errno),
    })?;
    let mut read_back = Vec::new();
    fs::File::from(read_fd).read_to_end(&mut read_back).map_err(|source| SkillError::ReadBack {
        path: display.to_path_buf(),
        source,
    })?;
    if read_back.as_slice() != SKILL_MANIFEST.as_bytes() {
        return Err(SkillError::VerifyMismatch {
            path: display.to_path_buf(),
            written: SKILL_MANIFEST.len(),
            read_back: read_back.len(),
        });
    }
    Ok(read_back.len())
}

/// Runs `lattice skill <verb>`.
#[must_use]
pub fn run(json: bool, action: &SkillAction) -> ExitCode {
    match action {
        SkillAction::Show => {
            println!("{SKILL_MANIFEST}");
            ExitCode::SUCCESS
        }
        SkillAction::Export { path } => run_export(json, path.as_deref()),
        SkillAction::InstallSelf { dir } => run_install_self(json, dir.as_deref()),
    }
}

/// Implements `lattice skill export [--path P]`.
fn run_export(json: bool, path: Option<&Path>) -> ExitCode {
    let Some(path) = path else {
        println!("{SKILL_MANIFEST}");
        return ExitCode::SUCCESS;
    };
    match export_skill_manifest(path) {
        Ok(bytes_written) => {
            if json {
                println!(
                    "{}",
                    json!({"ok": true, "path": path.display().to_string(), "bytes_written": bytes_written})
                );
            } else {
                println!(
                    "wrote {} ({bytes_written} bytes, byte-verified)",
                    path.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice skill export: {err}");
            ExitCode::from(2)
        }
    }
}

/// Implements `lattice skill install-self [--dir D]`.
fn run_install_self(json: bool, dir: Option<&Path>) -> ExitCode {
    let target_dir = match resolve_skill_target_dir(dir) {
        Ok(target_dir) => target_dir,
        Err(err) => {
            eprintln!("lattice skill install-self: {err}");
            return ExitCode::from(2);
        }
    };
    match install_self_skill(&target_dir) {
        Ok(installed) => {
            if json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "skill_dir": installed.skill_dir.display().to_string(),
                        "manifest_path": installed.manifest_path.display().to_string(),
                        "bytes_written": installed.bytes_written,
                    })
                );
            } else {
                println!(
                    "installed lattice skill: {} ({} bytes, byte-verified)",
                    installed.manifest_path.display(),
                    installed.bytes_written
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice skill install-self: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        export_skill_manifest, install_self_skill, resolve_skill_target_dir, run, SkillAction,
        SkillError, SKILL_DIR_NAME, SKILL_FILE_NAME, SKILL_MANIFEST, SKILL_TARGET_DIR_ENV,
    };

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Mirrors `crates/ll-cli/src/bay/validate.rs`'s `unique_temp_dir` test
    /// helper convention: one throwaway directory per test, disambiguated by
    /// pid + a monotonic counter (parallel `cargo test` threads never collide).
    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-cli-cmd-skill-test-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn exit_code_text(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success_text() -> String {
        exit_code_text(std::process::ExitCode::SUCCESS)
    }

    fn usage_error_text() -> String {
        exit_code_text(std::process::ExitCode::from(2))
    }

    // ---- SKILL_MANIFEST content ------------------------------------------

    #[test]
    fn skill_manifest_is_not_empty() {
        assert!(!SKILL_MANIFEST.trim().is_empty());
    }

    #[test]
    fn skill_manifest_has_yaml_frontmatter() {
        assert!(SKILL_MANIFEST.starts_with("---\n"));
        assert!(SKILL_MANIFEST.matches("---\n").count() >= 2);
    }

    #[test]
    fn skill_manifest_declares_the_lattice_name() {
        assert!(SKILL_MANIFEST.contains("name: lattice"));
    }

    #[test]
    fn skill_manifest_declares_allowed_tools() {
        assert!(SKILL_MANIFEST.contains("allowed-tools:"));
    }

    #[test]
    fn skill_manifest_mentions_install_self() {
        assert!(SKILL_MANIFEST.contains("install-self") || SKILL_MANIFEST.contains("install_self"));
    }

    #[test]
    fn skill_manifest_mentions_the_agent_guide() {
        assert!(SKILL_MANIFEST.contains("agent-guide.md"));
    }

    #[test]
    fn skill_manifest_states_the_factory_authorize_rule() {
        assert!(SKILL_MANIFEST.contains("factory.authorize"));
    }

    // ---- resolve_skill_target_dir -----------------------------------------

    #[test]
    fn resolve_prefers_the_explicit_flag_over_the_env_var() {
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::set_var(SKILL_TARGET_DIR_ENV, "/should-not-be-used");
        let explicit = std::path::PathBuf::from("/explicit/wins");
        let resolved = resolve_skill_target_dir(Some(&explicit)).expect("explicit resolves");
        assert_eq!(resolved, explicit);
        match previous {
            Some(v) => std::env::set_var(SKILL_TARGET_DIR_ENV, v),
            None => std::env::remove_var(SKILL_TARGET_DIR_ENV),
        }
    }

    #[test]
    fn resolve_falls_back_to_the_env_var_when_no_flag_given() {
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::set_var(SKILL_TARGET_DIR_ENV, "/from/env");
        let resolved = resolve_skill_target_dir(None).expect("env resolves");
        assert_eq!(resolved, std::path::PathBuf::from("/from/env"));
        match previous {
            Some(v) => std::env::set_var(SKILL_TARGET_DIR_ENV, v),
            None => std::env::remove_var(SKILL_TARGET_DIR_ENV),
        }
    }

    #[test]
    fn resolve_refuses_when_neither_flag_nor_env_is_set() {
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::remove_var(SKILL_TARGET_DIR_ENV);
        let result = resolve_skill_target_dir(None);
        assert!(matches!(result, Err(SkillError::NoTargetDir)));
        if let Some(v) = previous {
            std::env::set_var(SKILL_TARGET_DIR_ENV, v);
        }
    }

    #[test]
    fn resolve_refuses_an_empty_env_var() {
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::set_var(SKILL_TARGET_DIR_ENV, "");
        let result = resolve_skill_target_dir(None);
        assert!(matches!(result, Err(SkillError::NoTargetDir)));
        match previous {
            Some(v) => std::env::set_var(SKILL_TARGET_DIR_ENV, v),
            None => std::env::remove_var(SKILL_TARGET_DIR_ENV),
        }
    }

    #[test]
    fn resolve_refuses_a_whitespace_only_env_var() {
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::set_var(SKILL_TARGET_DIR_ENV, "   \t  ");
        let result = resolve_skill_target_dir(None);
        assert!(matches!(result, Err(SkillError::NoTargetDir)));
        match previous {
            Some(v) => std::env::set_var(SKILL_TARGET_DIR_ENV, v),
            None => std::env::remove_var(SKILL_TARGET_DIR_ENV),
        }
    }

    #[test]
    fn no_target_dir_error_never_mentions_a_hardcoded_home_path() {
        let message = SkillError::NoTargetDir.to_string();
        assert!(!message.contains("/home/"));
        assert!(message.contains(SKILL_TARGET_DIR_ENV));
        assert!(message.contains("--dir"));
    }

    // ---- install_self_skill: the byte-verified writer ----------------------

    #[test]
    fn skill_install_self_creates_the_skill_directory() {
        let target = unique_temp_dir("create-dir");
        let installed = install_self_skill(&target).expect("installs");
        assert!(installed.skill_dir.is_dir());
        assert_eq!(installed.skill_dir, target.join(SKILL_DIR_NAME));
    }

    #[test]
    fn skill_install_self_writes_the_manifest_file() {
        let target = unique_temp_dir("writes-manifest");
        let installed = install_self_skill(&target).expect("installs");
        assert!(installed.manifest_path.is_file());
        assert_eq!(
            installed.manifest_path,
            target.join(SKILL_DIR_NAME).join(SKILL_FILE_NAME)
        );
    }

    #[test]
    fn skill_install_self_byte_matches_the_embedded_manifest() {
        let target = unique_temp_dir("byte-match");
        let installed = install_self_skill(&target).expect("installs");
        let on_disk = std::fs::read(&installed.manifest_path).expect("read back");
        assert_eq!(on_disk, SKILL_MANIFEST.as_bytes());
    }

    #[test]
    fn skill_install_self_reports_the_correct_byte_count() {
        let target = unique_temp_dir("byte-count");
        let installed = install_self_skill(&target).expect("installs");
        assert_eq!(installed.bytes_written, SKILL_MANIFEST.len());
    }

    #[test]
    fn skill_install_self_is_idempotent_across_repeated_installs() {
        let target = unique_temp_dir("idempotent");
        let first = install_self_skill(&target).expect("first install");
        let second = install_self_skill(&target).expect("second install");
        assert_eq!(first, second);
    }

    #[test]
    fn skill_install_self_creates_nested_target_directories() {
        let target = unique_temp_dir("nested")
            .join("a")
            .join("b")
            .join("skills-root");
        let installed = install_self_skill(&target).expect("installs into nested dirs");
        assert!(installed.manifest_path.is_file());
    }

    #[test]
    fn skill_install_self_overwrites_a_stale_manifest_with_the_current_one() {
        let target = unique_temp_dir("overwrite");
        let skill_dir = target.join(SKILL_DIR_NAME);
        std::fs::create_dir_all(&skill_dir).expect("pre-create dir");
        std::fs::write(skill_dir.join(SKILL_FILE_NAME), "stale content").expect("seed stale file");
        let installed = install_self_skill(&target).expect("installs over stale content");
        let on_disk = std::fs::read_to_string(&installed.manifest_path).expect("read back");
        assert_eq!(on_disk, SKILL_MANIFEST);
        assert_ne!(on_disk, "stale content");
    }

    #[test]
    fn skill_install_self_never_writes_outside_the_lattice_subdirectory() {
        let target = unique_temp_dir("scoped-write");
        let installed = install_self_skill(&target).expect("installs");
        assert!(installed.manifest_path.starts_with(&target));
        assert!(installed
            .manifest_path
            .starts_with(target.join(SKILL_DIR_NAME)));
    }

    #[test]
    fn skill_install_self_fails_cleanly_when_the_target_path_is_a_file_not_a_directory() {
        let target = unique_temp_dir("target-is-file");
        // `target` itself already exists as a directory from unique_temp_dir; make the
        // *skill* directory's would-be path a plain file instead, so create_dir_all fails.
        let blocking_file = target.join(SKILL_DIR_NAME);
        std::fs::write(&blocking_file, b"not a directory").expect("seed blocking file");
        let result = install_self_skill(&target);
        assert!(result.is_err());
        assert!(matches!(result, Err(SkillError::CreateDir { .. })));
    }

    // ---- MED-1: symlink / containment fail-closed guard --------------------

    #[test]
    fn skill_install_self_refuses_a_preseeded_symlink_at_the_skill_dir_pointing_outside_target() {
        let target = unique_temp_dir("symlink-attack-target");
        let outside = unique_temp_dir("symlink-attack-outside");
        // Pre-plant `target/lattice` as a symlink to a directory OUTSIDE
        // `target` that already exists (so a naive `create_dir_all` would
        // silently succeed *through* the symlink without creating anything
        // real).
        std::os::unix::fs::symlink(&outside, target.join(SKILL_DIR_NAME)).expect("seed attacker symlink");
        let result = install_self_skill(&target);
        assert!(result.is_err());
        assert!(matches!(result, Err(SkillError::SymlinkRefused { .. })));
        // and the outside directory was never written into:
        assert!(!outside.join(SKILL_FILE_NAME).exists());
    }

    #[test]
    fn skill_install_self_refuses_a_preseeded_symlink_at_the_manifest_path() {
        let target = unique_temp_dir("symlink-attack-manifest");
        let outside = unique_temp_dir("symlink-attack-manifest-outside");
        let decoy_target = outside.join("decoy.md");
        std::fs::write(&decoy_target, "pre-existing, must not be clobbered").expect("seed decoy file");
        // The skill directory itself is real, but the manifest FILE inside
        // it is a symlink pointing at an arbitrary file outside target_dir.
        std::fs::create_dir_all(target.join(SKILL_DIR_NAME)).expect("create real skill dir");
        std::os::unix::fs::symlink(&decoy_target, target.join(SKILL_DIR_NAME).join(SKILL_FILE_NAME))
            .expect("seed attacker symlink");
        let result = install_self_skill(&target);
        assert!(result.is_err());
        assert!(matches!(result, Err(SkillError::SymlinkRefused { .. })));
        let on_disk = std::fs::read_to_string(&decoy_target).expect("decoy file still readable");
        assert_eq!(on_disk, "pre-existing, must not be clobbered");
    }

    #[test]
    fn skill_install_self_still_succeeds_byte_verified_when_nothing_is_a_symlink() {
        // The companion "normal install still works" proof the finding
        // asks for, exercised through the deepest nested-directory path
        // this module's own suite covers (none of `install_self_skill`'s
        // new containment checks may regress the ordinary case).
        let target = unique_temp_dir("symlink-guard-normal-install")
            .join("a")
            .join("b")
            .join("skills-root");
        let installed = install_self_skill(&target).expect("installs cleanly with no symlinks involved");
        let on_disk = std::fs::read(&installed.manifest_path).expect("read back");
        assert_eq!(on_disk, SKILL_MANIFEST.as_bytes());
    }

    #[test]
    fn export_skill_manifest_refuses_a_preseeded_symlink_at_the_destination() {
        let target = unique_temp_dir("export-symlink-attack");
        let outside = unique_temp_dir("export-symlink-attack-outside");
        let decoy_target = outside.join("decoy.md");
        std::fs::write(&decoy_target, "pre-existing, must not be clobbered").expect("seed decoy file");
        let export_path = target.join("skill-link.md");
        std::os::unix::fs::symlink(&decoy_target, &export_path).expect("seed attacker symlink");
        let result = export_skill_manifest(&export_path);
        assert!(matches!(result, Err(SkillError::SymlinkRefused { .. })));
        let on_disk = std::fs::read_to_string(&decoy_target).expect("decoy file still readable");
        assert_eq!(on_disk, "pre-existing, must not be clobbered");
    }

    #[test]
    fn export_skill_manifest_refuses_a_dangling_symlink_and_never_creates_its_target() {
        // LLBUG-002: the fd-relative O_NOFOLLOW open must refuse a symlink
        // regardless of whether its target exists — proving the rewrite did
        // NOT regress to "follow the link when the target is missing" (which
        // an O_CREAT that followed a dangling symlink would do, creating the
        // attacker-chosen target file).
        let target = unique_temp_dir("export-dangling-symlink");
        let outside = unique_temp_dir("export-dangling-symlink-outside");
        let missing_target = outside.join("victim-does-not-exist.md");
        let export_path = target.join("skill-link.md");
        std::os::unix::fs::symlink(&missing_target, &export_path).expect("seed dangling attacker symlink");
        let result = export_skill_manifest(&export_path);
        assert!(matches!(result, Err(SkillError::SymlinkRefused { .. })), "expected SymlinkRefused, got {result:?}");
        assert!(!missing_target.exists(), "must never create the symlink's (absent) target");
    }

    #[test]
    fn symlink_refused_error_message_includes_the_path() {
        let err = SkillError::SymlinkRefused {
            path: std::path::PathBuf::from("/nope/lattice"),
        };
        assert!(err.to_string().contains("/nope/lattice"));
    }

    #[test]
    fn path_escapes_target_error_message_includes_both_paths() {
        let err = SkillError::PathEscapesTarget {
            target_dir: std::path::PathBuf::from("/a/target"),
            path: std::path::PathBuf::from("/somewhere/else"),
        };
        let message = err.to_string();
        assert!(message.contains("/a/target"));
        assert!(message.contains("/somewhere/else"));
    }

    // ---- export_skill_manifest ---------------------------------------------

    #[test]
    fn export_skill_manifest_writes_the_exact_manifest_bytes() {
        let target = unique_temp_dir("export-bytes");
        let path = target.join("exported-skill.md");
        let bytes_written = export_skill_manifest(&path).expect("exports");
        assert_eq!(bytes_written, SKILL_MANIFEST.len());
        let on_disk = std::fs::read(&path).expect("read back");
        assert_eq!(on_disk, SKILL_MANIFEST.as_bytes());
    }

    #[test]
    fn export_skill_manifest_fails_when_the_parent_directory_does_not_exist() {
        let target = unique_temp_dir("export-missing-parent");
        let path = target
            .join("nested")
            .join("does-not-exist")
            .join("skill.md");
        let result = export_skill_manifest(&path);
        assert!(matches!(result, Err(SkillError::Write { .. })));
    }

    #[test]
    fn export_skill_manifest_overwrites_an_existing_file() {
        let target = unique_temp_dir("export-overwrite");
        let path = target.join("skill.md");
        std::fs::write(&path, "old content").expect("seed old content");
        export_skill_manifest(&path).expect("exports over the old content");
        let on_disk = std::fs::read_to_string(&path).expect("read back");
        assert_eq!(on_disk, SKILL_MANIFEST);
    }

    // ---- SkillError Display messages ---------------------------------------

    #[test]
    fn create_dir_error_message_includes_the_path() {
        let err = SkillError::CreateDir {
            path: std::path::PathBuf::from("/nope/skills"),
            source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        };
        assert!(err.to_string().contains("/nope/skills"));
    }

    #[test]
    fn write_error_message_includes_the_path() {
        let err = SkillError::Write {
            path: std::path::PathBuf::from("/nope/SKILL.md"),
            source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"),
        };
        assert!(err.to_string().contains("/nope/SKILL.md"));
    }

    #[test]
    fn read_back_error_message_includes_the_path() {
        let err = SkillError::ReadBack {
            path: std::path::PathBuf::from("/nope/SKILL.md"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert!(err.to_string().contains("/nope/SKILL.md"));
    }

    #[test]
    fn verify_mismatch_error_message_includes_both_byte_counts() {
        let err = SkillError::VerifyMismatch {
            path: std::path::PathBuf::from("/x/SKILL.md"),
            written: 100,
            read_back: 42,
        };
        let message = err.to_string();
        assert!(message.contains("100"));
        assert!(message.contains('4') && message.contains('2'));
    }

    // ---- SkillAction / run: Show --------------------------------------------

    #[test]
    fn show_returns_success() {
        let code = run(true, &SkillAction::Show);
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn show_ignores_the_json_flag_and_never_errors() {
        let human = run(false, &SkillAction::Show);
        let json = run(true, &SkillAction::Show);
        assert_eq!(exit_code_text(human), success_text());
        assert_eq!(exit_code_text(json), success_text());
    }

    // ---- SkillAction / run: Export ------------------------------------------

    #[test]
    fn export_with_no_path_succeeds_and_prints_to_stdout() {
        let code = run(true, &SkillAction::Export { path: None });
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn export_with_a_valid_path_succeeds() {
        let target = unique_temp_dir("run-export-ok");
        let path = target.join("skill.md");
        let code = run(
            true,
            &SkillAction::Export {
                path: Some(path.clone()),
            },
        );
        assert_eq!(exit_code_text(code), success_text());
        assert!(path.is_file());
    }

    #[test]
    fn export_with_an_unwritable_path_reports_a_usage_error() {
        let target = unique_temp_dir("run-export-fail");
        let path = target.join("missing-parent").join("skill.md");
        let code = run(true, &SkillAction::Export { path: Some(path) });
        assert_eq!(exit_code_text(code), usage_error_text());
    }

    // ---- SkillAction / run: InstallSelf --------------------------------------

    #[test]
    fn skill_install_self_with_an_explicit_dir_succeeds() {
        let target = unique_temp_dir("run-install-self-ok");
        let code = run(
            true,
            &SkillAction::InstallSelf {
                dir: Some(target.clone()),
            },
        );
        assert_eq!(exit_code_text(code), success_text());
        assert!(target.join(SKILL_DIR_NAME).join(SKILL_FILE_NAME).is_file());
    }

    #[test]
    fn skill_install_self_human_mode_also_succeeds() {
        let target = unique_temp_dir("run-install-self-human");
        let code = run(false, &SkillAction::InstallSelf { dir: Some(target) });
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn skill_install_self_without_a_dir_or_env_reports_a_usage_error() {
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::remove_var(SKILL_TARGET_DIR_ENV);
        let code = run(true, &SkillAction::InstallSelf { dir: None });
        assert_eq!(exit_code_text(code), usage_error_text());
        if let Some(v) = previous {
            std::env::set_var(SKILL_TARGET_DIR_ENV, v);
        }
    }

    #[test]
    fn skill_install_self_via_the_env_var_succeeds() {
        let target = unique_temp_dir("run-install-self-env");
        let previous = std::env::var(SKILL_TARGET_DIR_ENV).ok();
        std::env::set_var(SKILL_TARGET_DIR_ENV, target.display().to_string());
        let code = run(true, &SkillAction::InstallSelf { dir: None });
        assert_eq!(exit_code_text(code), success_text());
        assert!(target.join(SKILL_DIR_NAME).join(SKILL_FILE_NAME).is_file());
        match previous {
            Some(v) => std::env::set_var(SKILL_TARGET_DIR_ENV, v),
            None => std::env::remove_var(SKILL_TARGET_DIR_ENV),
        }
    }

    #[test]
    fn skill_install_self_never_returns_a_fabricated_success_on_a_blocked_write() {
        let target = unique_temp_dir("run-install-self-blocked");
        std::fs::write(target.join(SKILL_DIR_NAME), b"blocking file").expect("seed blocking file");
        let code = run(true, &SkillAction::InstallSelf { dir: Some(target) });
        assert_ne!(exit_code_text(code), success_text());
    }

    // ---- SkillAction equality / variant shape --------------------------------

    #[test]
    fn skill_action_show_is_equatable() {
        assert_eq!(SkillAction::Show, SkillAction::Show);
    }

    #[test]
    fn skill_action_variants_are_distinct() {
        assert_ne!(SkillAction::Show, SkillAction::Export { path: None });
        assert_ne!(SkillAction::Show, SkillAction::InstallSelf { dir: None });
        assert_ne!(
            SkillAction::Export { path: None },
            SkillAction::InstallSelf { dir: None }
        );
    }

    #[test]
    fn skill_action_export_carries_its_path() {
        let path = std::path::PathBuf::from("/a/b.md");
        let action = SkillAction::Export {
            path: Some(path.clone()),
        };
        assert_eq!(action, SkillAction::Export { path: Some(path) });
    }

    #[test]
    fn skill_action_install_self_carries_its_dir() {
        let dir = std::path::PathBuf::from("/a/skills");
        let action = SkillAction::InstallSelf {
            dir: Some(dir.clone()),
        };
        assert_eq!(action, SkillAction::InstallSelf { dir: Some(dir) });
    }

    #[test]
    fn skill_action_clones_equal_to_itself() {
        let action = SkillAction::InstallSelf {
            dir: Some(std::path::PathBuf::from("/x")),
        };
        assert_eq!(action.clone(), action);
    }

    // ---- InstalledSkill / SkillError shape -----------------------------------

    #[test]
    fn installed_skill_is_debuggable() {
        let target = unique_temp_dir("debug-installed");
        let installed = install_self_skill(&target).expect("installs");
        let debug_text = format!("{installed:?}");
        assert!(debug_text.contains("InstalledSkill"));
    }

    #[test]
    fn installed_skill_supports_equality() {
        let target = unique_temp_dir("eq-installed");
        let first = install_self_skill(&target).expect("first");
        let second = install_self_skill(&target).expect("second");
        assert_eq!(first, second);
    }

    #[test]
    fn skill_error_is_debuggable() {
        let err = SkillError::NoTargetDir;
        let debug_text = format!("{err:?}");
        assert!(debug_text.contains("NoTargetDir"));
    }

    #[test]
    fn skill_target_dir_env_constant_is_not_a_path() {
        // The constant is an environment variable *name*, never a path —
        // guards against someone accidentally turning it into a hardcoded
        // default path later.
        assert!(!SKILL_TARGET_DIR_ENV.contains('/'));
        assert!(SKILL_TARGET_DIR_ENV
            .chars()
            .all(|c| c.is_ascii_uppercase() || c == '_'));
    }

    #[test]
    fn skill_dir_name_is_lattice() {
        assert_eq!(SKILL_DIR_NAME, "lattice");
    }

    #[test]
    fn skill_file_name_is_skill_md() {
        assert_eq!(SKILL_FILE_NAME, "SKILL.md");
    }

    // ---- round trip: install then show/export agree on content --------------

    #[test]
    fn installed_manifest_byte_matches_what_show_would_print() {
        let target = unique_temp_dir("round-trip-show");
        let installed = install_self_skill(&target).expect("installs");
        let on_disk = std::fs::read_to_string(&installed.manifest_path).expect("read back");
        assert_eq!(on_disk, SKILL_MANIFEST);
    }

    #[test]
    fn installed_manifest_byte_matches_an_independent_export() {
        let target = unique_temp_dir("round-trip-export");
        let installed = install_self_skill(&target).expect("installs");
        let exported_path = target.join("exported-copy.md");
        export_skill_manifest(&exported_path).expect("exports");
        let installed_bytes = std::fs::read(&installed.manifest_path).expect("read installed");
        let exported_bytes = std::fs::read(&exported_path).expect("read exported");
        assert_eq!(installed_bytes, exported_bytes);
    }

    #[test]
    fn two_installs_to_different_target_dirs_do_not_interfere() {
        let target_a = unique_temp_dir("isolated-a");
        let target_b = unique_temp_dir("isolated-b");
        let installed_a = install_self_skill(&target_a).expect("installs a");
        let installed_b = install_self_skill(&target_b).expect("installs b");
        assert_ne!(installed_a.skill_dir, installed_b.skill_dir);
        assert!(installed_a.manifest_path.is_file());
        assert!(installed_b.manifest_path.is_file());
    }
}
