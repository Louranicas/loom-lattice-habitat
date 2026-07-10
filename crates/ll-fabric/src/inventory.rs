//! Pattern inventory: discovers named patterns from a directory of pattern
//! files (`.lattice/fabric/patterns` by convention), or from an in-memory
//! collection for hermetic tests that must never touch the real filesystem.
//!
//! ## Boundary
//!
//! Like `ll-memory` ("no live service control" permits ordinary file
//! persistence, unlike `ll-core`'s no-IO-at-all law), `ll-fabric`'s
//! inventory reads ordinary pattern text files from disk — it never starts,
//! stops, or signals a process, and never makes a network call itself (the
//! model-invocation seam in [`crate::model`] is the sole, injected
//! exception, and even that is a trait the caller supplies, never a live
//! call baked in here).

use std::collections::BTreeMap;
use std::path::Path;

use thiserror::Error;

use crate::fsio::{
    pin_existing_directory, read_bounded_at, read_dir_names, ExistingDirectory, ReadError,
};
use crate::pattern::{Pattern, PatternError};

/// The file-extension convention `.lattice/fabric/patterns` pattern files
/// use: `<name>.pattern.md`. A pattern's file stem — everything before this
/// suffix — is its [`Pattern::name`].
pub const PATTERN_EXTENSION: &str = "pattern.md";

/// The pin-registry filename living alongside pattern files in the same
/// directory: `.lattice/fabric/patterns/pins.toml`.
pub const PINS_FILENAME: &str = "pins.toml";

/// The largest single pattern file [`PatternInventory::scan_dir`] will even
/// attempt to read, in bytes, checked on the opened descriptor BEFORE the file
/// is ever read to a string (P3-ratified "cap sizes" law: an oversized
/// pattern file must never force an unbounded per-file read while scanning
/// a directory). The two real vendored patterns
/// (`.lattice/fabric/patterns/*.pattern.md`) are close to 1 KiB each;
/// `262_144` (256 KiB, matching the `ll-agent` manifest cap's scale) leaves
/// generous headroom for legitimate growth while keeping the worst-case
/// per-file read attacker-bounded, not attacker-sized.
const MAX_PATTERN_FILE_BYTES: u64 = 262_144;
const MAX_PATTERN_DIR_ENTRIES: usize = 8192;
const MAX_PATTERN_FILES: usize = 4096;

/// A pattern-inventory filesystem or parse failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InventoryError {
    /// Listing the patterns directory failed.
    #[error("failed to read patterns directory '{path}': {reason}")]
    ReadDir {
        /// The directory path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// Reading one pattern file failed.
    #[error("failed to read pattern file '{path}': {reason}")]
    ReadFile {
        /// The pattern file path.
        path: String,
        /// A human-readable IO-failure reason.
        reason: String,
    },
    /// One pattern file exceeded [`MAX_PATTERN_FILE_BYTES`] — refused
    /// before it was ever read to a string, so an oversized file cannot
    /// force an unbounded read while scanning the rest of the directory.
    #[error("pattern file '{path}' is {bytes} bytes, exceeding the {max}-byte cap")]
    FileTooLarge {
        /// The pattern file path.
        path: String,
        /// The file's actual size in bytes.
        bytes: u64,
        /// The cap that was exceeded ([`MAX_PATTERN_FILE_BYTES`]).
        max: u64,
    },
    /// A discovered pattern file's name or body failed
    /// [`Pattern::new`]'s validation.
    #[error(transparent)]
    Pattern(#[from] PatternError),
}

/// A collection of named [`Pattern`]s, keyed by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatternInventory {
    patterns: BTreeMap<String, Pattern>,
}

impl PatternInventory {
    /// Builds an empty inventory.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds an inventory directly from a collection of patterns — the
    /// hermetic-test entry point that never touches the filesystem.
    #[must_use]
    pub fn from_patterns(patterns: impl IntoIterator<Item = Pattern>) -> Self {
        let mut map = BTreeMap::new();
        for pattern in patterns {
            map.insert(pattern.name().to_string(), pattern);
        }
        Self { patterns: map }
    }

    /// Scans `dir` for `<name>.pattern.md` files, loading each into a named
    /// [`Pattern`]. Non-matching entries (e.g. [`PINS_FILENAME`], a README,
    /// a subdirectory) are silently skipped — `.lattice/fabric/patterns` is
    /// allowed to carry documentation and the pin registry alongside actual
    /// pattern files. Returns an empty inventory if `dir` does not exist (an
    /// honest "no patterns yet" state, not an error).
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::ReadDir`] if `dir` exists but cannot be
    /// listed, [`InventoryError::FileTooLarge`] if a matching pattern file
    /// exceeds [`MAX_PATTERN_FILE_BYTES`] (checked on the opened descriptor
    /// BEFORE any read is attempted), [`InventoryError::ReadFile`] if a
    /// matching pattern file cannot be read, or [`InventoryError::Pattern`]
    /// if a pattern file's derived name or body fails [`Pattern::new`]'s
    /// validation.
    pub fn scan_dir(dir: &Path) -> Result<Self, InventoryError> {
        let dir_fd = match pin_existing_directory(dir).map_err(|reason| InventoryError::ReadDir {
            path: dir.display().to_string(),
            reason,
        })? {
            ExistingDirectory::Missing => return Ok(Self::default()),
            ExistingDirectory::Open(fd) => fd,
        };
        let entries = read_dir_names(&dir_fd, dir, MAX_PATTERN_DIR_ENTRIES).map_err(|reason| {
            InventoryError::ReadDir {
                path: dir.display().to_string(),
                reason,
            }
        })?;
        let mut patterns = BTreeMap::new();
        for entry_name in entries {
            let path = dir.join(&entry_name);
            let stat = rustix::fs::statat(
                &dir_fd,
                &entry_name,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )
            .map_err(|error| InventoryError::ReadFile {
                path: path.display().to_string(),
                reason: error.to_string(),
            })?;
            let file_type = rustix::fs::FileType::from_raw_mode(stat.st_mode);
            if file_type == rustix::fs::FileType::Symlink {
                return Err(InventoryError::ReadFile {
                    path: path.display().to_string(),
                    reason: "symlinked inventory entries are refused".to_string(),
                });
            }
            if file_type != rustix::fs::FileType::RegularFile {
                continue;
            }
            let Some(name) = pattern_name_from_path(&path) else {
                continue;
            };
            if patterns.len() >= MAX_PATTERN_FILES {
                return Err(InventoryError::ReadDir {
                    path: dir.display().to_string(),
                    reason: format!("pattern count exceeds {MAX_PATTERN_FILES}"),
                });
            }
            let bytes = match read_bounded_at(
                &dir_fd,
                &entry_name,
                &path,
                usize::try_from(MAX_PATTERN_FILE_BYTES).unwrap_or(usize::MAX),
            ) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    return Err(InventoryError::ReadFile {
                        path: path.display().to_string(),
                        reason: "pattern disappeared while being opened".to_string(),
                    });
                }
                Err(ReadError::TooLarge { bytes, .. }) => {
                    return Err(InventoryError::FileTooLarge {
                        path: path.display().to_string(),
                        bytes,
                        max: MAX_PATTERN_FILE_BYTES,
                    });
                }
                Err(ReadError::Other(reason)) => {
                    return Err(InventoryError::ReadFile {
                        path: path.display().to_string(),
                        reason,
                    });
                }
            };
            let body = String::from_utf8(bytes).map_err(|e| InventoryError::ReadFile {
                path: path.display().to_string(),
                reason: e.to_string(),
            })?;
            let pattern = Pattern::new(name, body)?;
            patterns.insert(pattern.name().to_string(), pattern);
        }
        Ok(Self { patterns })
    }

    /// Returns the named pattern, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Pattern> {
        self.patterns.get(name)
    }

    /// Returns an iterator over pattern names, in name order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.patterns.keys().map(String::as_str)
    }

    /// Returns an iterator over patterns, in name order.
    pub fn patterns(&self) -> impl Iterator<Item = &Pattern> {
        self.patterns.values()
    }

    /// Returns the number of patterns in this inventory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Returns `true` if this inventory holds no patterns.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

/// Derives a pattern's name from a candidate file path: the file name, with
/// the [`PATTERN_EXTENSION`] suffix stripped. Returns `None` for any file
/// that does not carry that suffix at all (e.g. [`PINS_FILENAME`], a
/// README, a stray `.hash` sidecar).
fn pattern_name_from_path(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    file_name.strip_suffix(&format!(".{PATTERN_EXTENSION}")).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{pattern_name_from_path, InventoryError, PatternInventory, PATTERN_EXTENSION, PINS_FILENAME};
    use crate::pattern::Pattern;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-fabric-inventory-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn new_inventory_is_empty() {
        let inv = PatternInventory::new();
        assert!(inv.is_empty());
        assert_eq!(inv.len(), 0);
    }

    #[test]
    fn from_patterns_indexes_by_name() {
        let inv = PatternInventory::from_patterns([
            Pattern::new("summarize", "body a").expect("valid"),
            Pattern::new("extract", "body b").expect("valid"),
        ]);
        assert_eq!(inv.len(), 2);
        assert_eq!(inv.get("summarize").expect("present").body(), "body a");
        assert_eq!(inv.get("extract").expect("present").body(), "body b");
    }

    #[test]
    fn from_patterns_last_one_wins_on_duplicate_name() {
        let inv = PatternInventory::from_patterns([
            Pattern::new("summarize", "first").expect("valid"),
            Pattern::new("summarize", "second").expect("valid"),
        ]);
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.get("summarize").expect("present").body(), "second");
    }

    #[test]
    fn get_returns_none_for_unknown_name() {
        let inv = PatternInventory::new();
        assert!(inv.get("nope").is_none());
    }

    #[test]
    fn names_yields_names_in_sorted_order() {
        let inv = PatternInventory::from_patterns([
            Pattern::new("zeta", "b").expect("valid"),
            Pattern::new("alpha", "b").expect("valid"),
        ]);
        let names: Vec<&str> = inv.names().collect();
        assert_eq!(names, vec!["alpha", "zeta"]);
    }

    #[test]
    fn patterns_yields_every_pattern() {
        let inv = PatternInventory::from_patterns([
            Pattern::new("a", "body").expect("valid"),
            Pattern::new("b", "body").expect("valid"),
        ]);
        assert_eq!(inv.patterns().count(), 2);
    }

    #[test]
    fn pattern_name_from_path_strips_the_extension() {
        let name = pattern_name_from_path(std::path::Path::new("summarize.pattern.md"));
        assert_eq!(name, Some("summarize".to_string()));
    }

    #[test]
    fn pattern_name_from_path_rejects_non_matching_file() {
        assert_eq!(pattern_name_from_path(std::path::Path::new(PINS_FILENAME)), None);
        assert_eq!(pattern_name_from_path(std::path::Path::new("README.md")), None);
    }

    #[test]
    fn scan_dir_of_missing_directory_returns_empty_inventory() {
        let dir = unique_dir("missing").join("does-not-exist-subdir");
        let inv = PatternInventory::scan_dir(&dir).expect("missing dir is not an error");
        assert!(inv.is_empty());
    }

    #[test]
    fn scan_dir_loads_matching_pattern_files() {
        let dir = unique_dir("basic");
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), "Summarize the input.")
            .expect("writes fixture");
        std::fs::write(dir.join(format!("extract.{PATTERN_EXTENSION}")), "Extract wisdom.").expect("writes fixture");
        let inv = PatternInventory::scan_dir(&dir).expect("scans");
        cleanup(&dir);
        assert_eq!(inv.len(), 2);
        assert_eq!(inv.get("summarize").expect("present").body(), "Summarize the input.");
        assert_eq!(inv.get("extract").expect("present").body(), "Extract wisdom.");
    }

    #[test]
    fn scan_dir_skips_the_pins_file() {
        let dir = unique_dir("skip-pins");
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), "Summarize.").expect("writes fixture");
        std::fs::write(dir.join(PINS_FILENAME), "[pins]\n").expect("writes pins file");
        let inv = PatternInventory::scan_dir(&dir).expect("scans");
        cleanup(&dir);
        assert_eq!(inv.len(), 1);
        assert!(inv.get("summarize").is_some());
    }

    #[test]
    fn scan_dir_skips_a_readme() {
        let dir = unique_dir("skip-readme");
        std::fs::write(dir.join(format!("summarize.{PATTERN_EXTENSION}")), "Summarize.").expect("writes fixture");
        std::fs::write(dir.join("README.md"), "# Patterns\n").expect("writes readme");
        let inv = PatternInventory::scan_dir(&dir).expect("scans");
        cleanup(&dir);
        assert_eq!(inv.len(), 1);
    }

    #[test]
    fn scan_dir_skips_subdirectories() {
        let dir = unique_dir("skip-subdir");
        std::fs::create_dir_all(dir.join(format!("looks-like-a.{PATTERN_EXTENSION}"))).expect("makes subdir");
        let inv = PatternInventory::scan_dir(&dir).expect("scans");
        cleanup(&dir);
        assert!(inv.is_empty());
    }

    #[test]
    fn scan_dir_of_empty_directory_returns_empty_inventory() {
        let dir = unique_dir("empty");
        let inv = PatternInventory::scan_dir(&dir).expect("scans");
        cleanup(&dir);
        assert!(inv.is_empty());
    }

    #[test]
    fn scan_dir_refuses_a_symlinked_root() {
        let base = unique_dir("symlink-root");
        let real = base.join("real");
        std::fs::create_dir(&real).expect("create real root");
        std::fs::write(real.join(format!("alpha.{PATTERN_EXTENSION}")), "body")
            .expect("write fixture");
        let alias = base.join("alias");
        symlink(&real, &alias).expect("create root symlink");
        assert!(matches!(
            PatternInventory::scan_dir(&alias),
            Err(InventoryError::ReadDir { .. })
        ));
        cleanup(&base);
    }

    #[test]
    fn scan_dir_refuses_a_symlinked_entry() {
        let dir = unique_dir("symlink-entry");
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "body").expect("write decoy");
        symlink(&decoy, dir.join(format!("alpha.{PATTERN_EXTENSION}")))
            .expect("create entry symlink");
        assert!(matches!(
            PatternInventory::scan_dir(&dir),
            Err(InventoryError::ReadFile { .. })
        ));
        cleanup(&dir);
    }

    #[test]
    fn scan_dir_propagates_pattern_validation_failures() {
        let dir = unique_dir("bad-body");
        // A pattern file whose body is empty/whitespace-only fails
        // `Pattern::new`'s validation — this must surface as a real error,
        // not a silently-skipped entry (only NON-matching filenames are
        // silently skipped; a matching-but-malformed pattern is a defect).
        std::fs::write(dir.join(format!("broken.{PATTERN_EXTENSION}")), "   \n\t  ").expect("writes fixture");
        let err = PatternInventory::scan_dir(&dir).expect_err("must fail");
        cleanup(&dir);
        assert!(matches!(err, InventoryError::Pattern(_)));
    }

    #[test]
    fn scan_dir_derives_name_from_file_stem_not_full_filename() {
        let dir = unique_dir("stem");
        std::fs::write(dir.join(format!("my-pattern.{PATTERN_EXTENSION}")), "Body text.").expect("writes fixture");
        let inv = PatternInventory::scan_dir(&dir).expect("scans");
        cleanup(&dir);
        assert!(inv.get("my-pattern").is_some());
        assert!(inv.get(&format!("my-pattern.{PATTERN_EXTENSION}")).is_none());
    }

    #[test]
    fn scan_dir_rejects_a_pattern_file_exceeding_the_byte_cap_before_ever_reading_it() {
        // P3-ratified "cap sizes" law: an oversized pattern file is refused
        // via the already-open descriptor, before any bounded read is
        // attempted.
        let dir = unique_dir("oversize");
        let oversized = "x".repeat(usize::try_from(super::MAX_PATTERN_FILE_BYTES).expect("fits usize") + 1);
        std::fs::write(dir.join(format!("huge.{PATTERN_EXTENSION}")), &oversized).expect("writes oversized fixture");
        let err = PatternInventory::scan_dir(&dir).expect_err("must fail");
        cleanup(&dir);
        match err {
            InventoryError::FileTooLarge { bytes, max, .. } => {
                assert_eq!(max, super::MAX_PATTERN_FILE_BYTES);
                assert!(bytes > max, "bytes={bytes} max={max}");
            }
            other => panic!("expected InventoryError::FileTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn scan_dir_accepts_a_pattern_file_exactly_at_the_byte_cap() {
        // Proves the cap is `>`, not `>=`.
        let dir = unique_dir("exactcap");
        let target = usize::try_from(super::MAX_PATTERN_FILE_BYTES).expect("fits usize");
        let body = "x".repeat(target);
        std::fs::write(dir.join(format!("exact.{PATTERN_EXTENSION}")), &body).expect("writes fixture at exactly the cap");
        let result = PatternInventory::scan_dir(&dir);
        cleanup(&dir);
        assert!(
            !matches!(result, Err(InventoryError::FileTooLarge { .. })),
            "a file exactly at the cap must not be refused as too-large: {result:?}"
        );
    }
}
