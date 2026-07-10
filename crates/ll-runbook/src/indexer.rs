//! The runbook indexer: walks a directory tree collecting every `*.toml`
//! file, parses each through [`crate::parse::parse_runbook_toml`], and
//! aggregates the results into an [`IndexReport`] — the "indexer emits
//! typed missing-field findings per runbook" acceptance criterion (P5 T5.2).
//!
//! This is the one place in `ll-runbook` that touches a filesystem; every
//! other module is pure over in-memory values.

use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{open, openat, statat, AtFlags, Dir, FileType, Mode, OFlags};

use crate::error::RunbookError;
use crate::findings::MissingFieldFinding;
use crate::parse::{parse_runbook_toml, ParseOutcome, MAX_RUNBOOK_BYTES};
use crate::schema::Runbook;

/// Maximum directory nesting visited by one index operation.
pub const MAX_INDEX_DEPTH: usize = 32;

/// Maximum number of runbook files accepted in one index operation.
pub const MAX_INDEX_FILES: usize = 4096;

/// Maximum directory entries inspected, including non-runbook files.
pub const MAX_INDEX_ENTRIES: usize = 16_384;

/// One indexed file: the path it came from, and either its
/// [`ParseOutcome`] or a hard [`RunbookError`] (a document that failed to
/// even parse as TOML, or could not be read from disk).
#[derive(Debug, Clone)]
pub struct IndexEntry {
    /// The file this entry was read from (display-formatted path).
    pub source: String,
    /// The parse result for this file.
    pub outcome: Result<ParseOutcome, RunbookError>,
}

/// The result of indexing an entire directory tree of runbook TOML files.
#[derive(Debug, Clone, Default)]
pub struct IndexReport {
    /// One entry per `*.toml` file found, in deterministic (sorted-path)
    /// order.
    pub entries: Vec<IndexEntry>,
}

impl IndexReport {
    /// Returns every missing-field finding across every entry, in entry
    /// order.
    #[must_use]
    pub fn missing_field_findings(&self) -> Vec<&MissingFieldFinding> {
        self.entries
            .iter()
            .filter_map(|entry| entry.outcome.as_ref().ok())
            .flat_map(ParseOutcome::findings)
            .collect()
    }

    /// Returns every successfully validated runbook, paired with the
    /// source path it came from, in entry order.
    #[must_use]
    pub fn valid_runbooks(&self) -> Vec<(&str, &Runbook)> {
        self.entries
            .iter()
            .filter_map(|entry| {
                let runbook = entry.outcome.as_ref().ok()?.as_runbook()?;
                Some((entry.source.as_str(), runbook))
            })
            .collect()
    }

    /// Returns the number of entries that failed to parse as TOML at all
    /// (a [`RunbookError`], not a [`ParseOutcome::Invalid`]).
    #[must_use]
    pub fn hard_error_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.outcome.is_err()).count()
    }

    /// Returns the number of entries with at least one missing-field
    /// finding.
    #[must_use]
    pub fn invalid_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| matches!(&entry.outcome, Ok(ParseOutcome::Invalid(_))))
            .count()
    }
}

/// Indexes every `*.toml` file under `root` (recursively), parsing each
/// through [`parse_runbook_toml`].
///
/// # Errors
///
/// Returns [`RunbookError::Io`] if `root` itself cannot be listed (missing
/// path, wrong permissions). A per-file read failure or TOML syntax error
/// is recorded in that file's own [`IndexEntry::outcome`] rather than
/// aborting the whole index.
pub fn index_dir(root: &Path) -> Result<IndexReport, RunbookError> {
    let root_fd = pin_directory(root)?;
    let mut entries = Vec::new();
    let mut visited = 0;
    collect_toml_files(&root_fd, root, &mut entries, 0, &mut visited)?;
    entries.sort_by(|left, right| left.source.cmp(&right.source));
    Ok(IndexReport { entries })
}

/// Indexes a single discovered `*.toml` file: `path`'s size is checked via
/// the opened descriptor's metadata against [`MAX_RUNBOOK_BYTES`] BEFORE any read is
/// attempted (mirroring every other size-capped read site in this
/// workspace, e.g. `ll-fabric::pins::PinSet::load`) — an oversized file is
/// refused as [`RunbookError::TooLarge`], fail-closed, without ever being
/// pulled fully into memory by a bounded descriptor read.
fn index_one_file(dir_fd: &OwnedFd, name: &OsStr, source: &str) -> Result<ParseOutcome, RunbookError> {
    let fd = openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| io_error(Path::new(source), err))?;
    let mut file = std::fs::File::from(fd);
    let metadata = file.metadata().map_err(|err| RunbookError::Io {
        path: source.to_string(),
        message: err.to_string(),
    })?;
    if !metadata.is_file() {
        return Err(RunbookError::Io {
            path: source.to_string(),
            message: "runbook path is not a regular file".to_string(),
        });
    }
    if metadata.len() > MAX_RUNBOOK_BYTES as u64 {
        return Err(RunbookError::TooLarge {
            source: source.to_string(),
            bytes: usize::try_from(metadata.len()).unwrap_or(usize::MAX),
            max: MAX_RUNBOOK_BYTES,
        });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(MAX_RUNBOOK_BYTES).min(MAX_RUNBOOK_BYTES));
    file.by_ref()
        .take(u64::try_from(MAX_RUNBOOK_BYTES).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| RunbookError::Io {
            path: source.to_string(),
            message: err.to_string(),
        })?;
    if bytes.len() > MAX_RUNBOOK_BYTES {
        return Err(RunbookError::TooLarge {
            source: source.to_string(),
            bytes: bytes.len(),
            max: MAX_RUNBOOK_BYTES,
        });
    }
    let text = String::from_utf8(bytes).map_err(|err| RunbookError::Io {
        path: source.to_string(),
        message: err.to_string(),
    })?;
    parse_runbook_toml(source.to_string(), &text)
}

fn collect_toml_files(
    dir_fd: &OwnedFd,
    dir: &Path,
    out: &mut Vec<IndexEntry>,
    depth: usize,
    visited: &mut usize,
) -> Result<(), RunbookError> {
    if depth > MAX_INDEX_DEPTH {
        return Err(RunbookError::Io {
            path: dir.display().to_string(),
            message: format!("runbook index depth exceeds {MAX_INDEX_DEPTH}"),
        });
    }
    let mut handle = Dir::read_from(dir_fd).map_err(|err| io_error(dir, err))?;
    let mut names = Vec::new();
    while let Some(entry) = handle.read() {
        let entry = entry.map_err(|err| io_error(dir, err))?;
        let bytes = entry.file_name().to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        *visited = visited.saturating_add(1);
        if *visited > MAX_INDEX_ENTRIES {
            return Err(RunbookError::Io {
                path: dir.display().to_string(),
                message: format!("runbook index entry count exceeds {MAX_INDEX_ENTRIES}"),
            });
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    names.sort();
    for name in names {
        let path = dir.join(&name);
        let stat = statat(dir_fd, &name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|err| io_error(&path, err))?;
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if file_type == FileType::Symlink {
            return Err(RunbookError::Io {
                path: path.display().to_string(),
                message: "symlink encountered while indexing runbooks".to_string(),
            });
        }
        if file_type == FileType::Directory {
            let child_fd = openat(
                dir_fd,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| io_error(&path, err))?;
            collect_toml_files(&child_fd, &path, out, depth + 1, visited)?;
        } else if file_type == FileType::RegularFile
            && path.extension().and_then(std::ffi::OsStr::to_str) == Some("toml")
        {
            if out.len() >= MAX_INDEX_FILES {
                return Err(RunbookError::Io {
                    path: dir.display().to_string(),
                    message: format!("runbook index file count exceeds {MAX_INDEX_FILES}"),
                });
            }
            let source = path.display().to_string();
            let outcome = index_one_file(dir_fd, &name, &source);
            out.push(IndexEntry { source, outcome });
        }
    }
    Ok(())
}

fn io_error(path: &Path, error: rustix::io::Errno) -> RunbookError {
    RunbookError::Io {
        path: path.display().to_string(),
        message: std::io::Error::from(error).to_string(),
    }
}

fn pin_directory(path: &Path) -> Result<OwnedFd, RunbookError> {
    let mut components = path.components().peekable();
    let mut display = PathBuf::new();
    let mut fd = if matches!(components.peek(), Some(std::path::Component::RootDir)) {
        components.next();
        display.push("/");
        open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_error(Path::new("/"), err))?
    } else {
        display.push(".");
        open(
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_error(Path::new("."), err))?
    };
    for component in components {
        let name = match component {
            std::path::Component::Normal(name) => name,
            std::path::Component::ParentDir => OsStr::new(".."),
            std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => continue,
        };
        display.push(name);
        fd = openat(
            &fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| io_error(&display, err))?;
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::index_dir;
    use crate::error::RunbookError;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    /// Scratch directories live under `target/ll-runbook-indexer-tests/<name>`
    /// (never outside this crate's own build output), mirroring `ll-gate`'s
    /// walker test convention.
    fn scratch_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("ll-runbook-indexer-tests").join(name);
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create scratch dir");
        base
    }

    fn write_file(path: &std::path::Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(path, contents).expect("write file");
    }

    const WELL_FORMED: &str = r#"
        id = "seed"
        mutating = false

        [authority]
        who = "operator"
        role = "ops"

        [boundary]
        scope = "test scope"

        [[preconditions]]
        id = "p1"
        description = "pre one"
        checked_by_step = "step-1"

        [[steps]]
        id = "step-1"
        description = "do the thing"
        idempotent = true

        [[verification]]
        step_id = "step-1"
        description = "check it happened"
        evidence = "log line"

        [receipt]
        action = "runbook.seed.run"

        [rollback]
        description = "undo"

        [abort]
        description = "stop safely"
        safe_stop = true
    "#;

    #[test]
    fn indexes_a_single_well_formed_file() {
        let dir = scratch_dir("single-well-formed");
        write_file(&dir.join("seed.toml"), WELL_FORMED);
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.valid_runbooks().len(), 1);
        assert!(report.missing_field_findings().is_empty());
    }

    #[test]
    fn indexes_multiple_files_in_sorted_order() {
        let dir = scratch_dir("multiple-sorted");
        write_file(&dir.join("b.toml"), WELL_FORMED);
        write_file(&dir.join("a.toml"), WELL_FORMED);
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.entries.len(), 2);
        assert!(report.entries[0].source.ends_with("a.toml"));
        assert!(report.entries[1].source.ends_with("b.toml"));
    }

    #[test]
    fn recurses_into_nested_directories() {
        let dir = scratch_dir("nested");
        write_file(&dir.join("nested").join("deep.toml"), WELL_FORMED);
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.entries.len(), 1);
        assert!(report.entries[0].source.contains("nested"));
    }

    #[test]
    fn refuses_a_symlinked_index_root() {
        let base = scratch_dir("symlink-root");
        let real = base.join("real");
        fs::create_dir(&real).expect("create real root");
        write_file(&real.join("seed.toml"), WELL_FORMED);
        let alias = base.join("alias");
        symlink(&real, &alias).expect("create root symlink");
        assert!(matches!(index_dir(&alias), Err(RunbookError::Io { .. })));
    }

    #[test]
    fn refuses_a_symlinked_runbook_leaf() {
        let dir = scratch_dir("symlink-leaf");
        let decoy = dir.join("decoy");
        write_file(&decoy, WELL_FORMED);
        symlink(&decoy, dir.join("seed.toml")).expect("create leaf symlink");
        assert!(matches!(index_dir(&dir), Err(RunbookError::Io { .. })));
    }

    #[test]
    fn refuses_a_symlinked_nested_directory() {
        let base = scratch_dir("symlink-nested");
        let real = base.join("real");
        fs::create_dir(&real).expect("create nested target");
        write_file(&real.join("seed.toml"), WELL_FORMED);
        symlink(&real, base.join("alias")).expect("create nested symlink");
        assert!(matches!(index_dir(&base), Err(RunbookError::Io { .. })));
    }

    #[test]
    fn ignores_non_toml_files() {
        let dir = scratch_dir("ignore-non-toml");
        write_file(&dir.join("seed.toml"), WELL_FORMED);
        write_file(&dir.join("README.md"), "not a runbook");
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.entries.len(), 1);
    }

    #[test]
    fn a_file_missing_required_fields_is_reported_as_invalid() {
        let dir = scratch_dir("missing-fields");
        write_file(&dir.join("broken.toml"), "id = \"broken\"\n");
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.invalid_count(), 1);
        assert!(!report.missing_field_findings().is_empty());
        assert!(report.valid_runbooks().is_empty());
    }

    #[test]
    fn a_file_with_malformed_toml_is_a_hard_error_entry() {
        let dir = scratch_dir("malformed-toml");
        write_file(&dir.join("bad.toml"), "this = [is not closed");
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.hard_error_count(), 1);
        assert!(matches!(report.entries[0].outcome, Err(RunbookError::TomlSyntax { .. })));
    }

    #[test]
    fn an_oversized_file_is_refused_before_being_read_to_string() {
        // Finding 5 (P5 ops-substrates remediation): `index_dir` must cap a
        // discovered file's size through its already-open descriptor BEFORE
        // the bounded read runs, matching every other capped-read site in this workspace
        // (`ll-fabric::pins::PinSet::load`) rather than pulling an
        // arbitrarily large file fully into memory first.
        let dir = scratch_dir("oversized");
        let oversized = "#".repeat(super::MAX_RUNBOOK_BYTES + 1);
        write_file(&dir.join("huge.toml"), &oversized);
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.hard_error_count(), 1);
        match &report.entries[0].outcome {
            Err(RunbookError::TooLarge { bytes, max, .. }) => {
                assert!(*bytes > *max);
                assert_eq!(*max, super::MAX_RUNBOOK_BYTES);
            }
            other => panic!("expected RunbookError::TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn missing_root_directory_is_a_hard_error() {
        let missing = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("ll-runbook-indexer-tests").join("does-not-exist-xyz");
        let err = index_dir(&missing).expect_err("must fail");
        assert!(matches!(err, RunbookError::Io { .. }));
    }

    #[test]
    fn empty_directory_produces_an_empty_report() {
        let dir = scratch_dir("empty-dir");
        let report = index_dir(&dir).expect("indexes");
        assert!(report.entries.is_empty());
        assert!(report.valid_runbooks().is_empty());
        assert!(report.missing_field_findings().is_empty());
        assert_eq!(report.hard_error_count(), 0);
        assert_eq!(report.invalid_count(), 0);
    }

    #[test]
    fn mixed_directory_reports_valid_invalid_and_hard_error_entries_separately() {
        let dir = scratch_dir("mixed");
        write_file(&dir.join("good.toml"), WELL_FORMED);
        write_file(&dir.join("broken.toml"), "id = \"broken\"\n");
        write_file(&dir.join("malformed.toml"), "this = [is not closed");
        let report = index_dir(&dir).expect("indexes");
        assert_eq!(report.entries.len(), 3);
        assert_eq!(report.valid_runbooks().len(), 1);
        assert_eq!(report.invalid_count(), 1);
        assert_eq!(report.hard_error_count(), 1);
    }

    #[test]
    fn valid_runbooks_pairs_source_path_with_parsed_runbook() {
        let dir = scratch_dir("valid-pairing");
        write_file(&dir.join("seed.toml"), WELL_FORMED);
        let report = index_dir(&dir).expect("indexes");
        let (source, runbook) = report.valid_runbooks()[0];
        assert!(source.ends_with("seed.toml"));
        assert_eq!(runbook.id, "seed");
    }

    #[test]
    fn missing_field_findings_carry_the_originating_source_path() {
        let dir = scratch_dir("findings-source");
        write_file(&dir.join("broken.toml"), "id = \"broken\"\n");
        let report = index_dir(&dir).expect("indexes");
        let findings = report.missing_field_findings();
        assert!(findings.iter().all(|f| f.source.ends_with("broken.toml")));
    }
}
