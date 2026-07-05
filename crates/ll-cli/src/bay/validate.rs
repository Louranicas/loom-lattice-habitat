//! Bay manifest validation — cross-field rules the schema alone cannot express, plus the
//! directory-level `bay validate --all` sweep. Fiber ownership: F6 (T0.5), `crates/ll-cli/**`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::bay::manifest::{BayManifest, CommsChannel, WorkSlot};

/// Recommended per-bay standing-alarm ceiling per ISA-18.2 alert-flooding guidance
/// (`TAB_TOPOLOGY_AND_GLASS.md` §3: "default `<= 6` standing indications").
pub const RECOMMENDED_ALARM_BUDGET: u32 = 6;
/// Hard sanity ceiling, double the recommended budget: a manifest declaring more than this is
/// treated as a defect, not a design choice (ISA-18.2 alarm-flood guard).
pub const MAX_ALARM_BUDGET: u32 = 12;
/// A bay declaring zero standing-alarm budget cannot alarm at all — treated as a defect.
pub const MIN_ALARM_BUDGET: u32 = 1;
/// Sanity ceiling on Glass module count per bay (the largest gold bay ships 5; this leaves
/// generous headroom while still catching a clearly wrong manifest).
pub const MAX_GLASS_MODULES: usize = 12;
/// The exact number of deterministic work-area loom seats every bay manifest must declare.
pub const REQUIRED_SEAT_COUNT: usize = 3;

/// Returns `true` when `s` is a well-formed `lower_snake_case` identifier: non-empty, only
/// ASCII lowercase letters/digits/underscore, no leading/trailing/doubled underscore, and does
/// not start with a digit.
#[must_use]
pub fn is_lower_snake_case(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let chars_ok = s
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    let starts_lower = s.chars().next().is_some_and(|c| c.is_ascii_lowercase());
    let no_edge_underscore = !s.starts_with('_') && !s.ends_with('_');
    let no_double_underscore = !s.contains("__");
    chars_ok && starts_lower && no_edge_underscore && no_double_underscore
}

/// Returns `true` when `layout` references a `.kdl` fragment (case-insensitive extension check
/// via [`Path::extension`], not a raw string suffix comparison).
#[must_use]
pub fn is_kdl_extension(layout: &str) -> bool {
    Path::new(layout)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("kdl"))
}

/// One rejected rule from validating a [`BayManifest`]'s cross-field invariants (the schema
/// alone only guarantees per-field *types*, not these relationships).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// `id` was empty or whitespace-only.
    EmptyId,
    /// `id` does not equal the manifest file's stem (`bays/<id>.toml` law).
    IdFilenameMismatch {
        /// The filename stem the manifest was loaded from.
        expected: String,
        /// The `id` field actually found in the manifest.
        found: String,
    },
    /// `purpose` was empty or whitespace-only.
    EmptyPurpose,
    /// `looms` did not contain exactly [`REQUIRED_SEAT_COUNT`] entries.
    WrongSeatCount {
        /// The number of entries actually found.
        found: usize,
    },
    /// `looms` declared the same work-area slot more than once.
    DuplicateSlot(WorkSlot),
    /// `looms` is missing a declaration for one of the three deterministic work-area slots.
    MissingSlot(WorkSlot),
    /// A loom seat's `name` was empty at the given slot.
    EmptySeatName(WorkSlot),
    /// A loom seat's `purpose` was empty at the given slot.
    EmptySeatPurpose(WorkSlot),
    /// `glass.modules` was empty.
    EmptyGlassModules,
    /// `glass.modules` exceeded [`MAX_GLASS_MODULES`].
    TooManyGlassModules {
        /// The number of modules actually declared.
        found: usize,
    },
    /// A glass module id was not well-formed `lower_snake_case`.
    InvalidGlassModuleId(String),
    /// `glass.modules` repeated the same module id.
    DuplicateGlassModule(String),
    /// `comms.channels` was empty.
    EmptyCommsChannels,
    /// `comms.channels` repeated the same channel.
    DuplicateCommsChannel(CommsChannel),
    /// `alarm_budget` was below [`MIN_ALARM_BUDGET`].
    AlarmBudgetTooLow {
        /// The value actually declared.
        found: u32,
    },
    /// `alarm_budget` exceeded [`MAX_ALARM_BUDGET`].
    AlarmBudgetTooHigh {
        /// The value actually declared.
        found: u32,
    },
    /// `layout` was present but an empty string.
    EmptyLayout,
    /// `layout` was present but did not reference a `.kdl` fragment.
    InvalidLayoutExtension(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValidationError::EmptyId => write!(f, "`id` must not be empty"),
            ValidationError::IdFilenameMismatch { expected, found } => write!(
                f,
                "`id` = \"{found}\" does not match the manifest filename stem \"{expected}\" \
                 (bays/<id>.toml law)"
            ),
            ValidationError::EmptyPurpose => write!(f, "`purpose` must not be empty"),
            ValidationError::WrongSeatCount { found } => write!(
                f,
                "`looms` must declare exactly {REQUIRED_SEAT_COUNT} entries (left, topright, \
                 botright); found {found}"
            ),
            ValidationError::DuplicateSlot(slot) => {
                write!(f, "`looms` repeats work-area slot `{}`", slot.as_wire_str())
            }
            ValidationError::MissingSlot(slot) => write!(
                f,
                "`looms` is missing work-area slot `{}`",
                slot.as_wire_str()
            ),
            ValidationError::EmptySeatName(slot) => write!(
                f,
                "loom seat at slot `{}` has an empty `name`",
                slot.as_wire_str()
            ),
            ValidationError::EmptySeatPurpose(slot) => write!(
                f,
                "loom seat at slot `{}` has an empty `purpose`",
                slot.as_wire_str()
            ),
            ValidationError::EmptyGlassModules => write!(f, "`glass.modules` must not be empty"),
            ValidationError::TooManyGlassModules { found } => write!(
                f,
                "`glass.modules` has {found} entries, exceeding the sanity ceiling of \
                 {MAX_GLASS_MODULES} (ISA-18.2 alarm-flood risk)"
            ),
            ValidationError::InvalidGlassModuleId(id) => write!(
                f,
                "glass module id `{id}` must be non-empty lower_snake_case"
            ),
            ValidationError::DuplicateGlassModule(id) => {
                write!(f, "`glass.modules` repeats module id `{id}`")
            }
            ValidationError::EmptyCommsChannels => {
                write!(f, "`comms.channels` must not be empty")
            }
            ValidationError::DuplicateCommsChannel(channel) => {
                write!(f, "`comms.channels` repeats channel `{channel:?}`")
            }
            ValidationError::AlarmBudgetTooLow { found } => write!(
                f,
                "`alarm_budget` = {found} must be >= {MIN_ALARM_BUDGET} (a bay with 0 standing \
                 indications cannot alarm at all)"
            ),
            ValidationError::AlarmBudgetTooHigh { found } => write!(
                f,
                "`alarm_budget` = {found} must be <= {MAX_ALARM_BUDGET} (ISA-18.2 alarm-flood \
                 ceiling; recommended default is {RECOMMENDED_ALARM_BUDGET})"
            ),
            ValidationError::EmptyLayout => {
                write!(f, "`layout` must not be an empty string when present")
            }
            ValidationError::InvalidLayoutExtension(layout) => {
                write!(f, "`layout` = \"{layout}\" must reference a `.kdl` fragment")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

/// Validates a manifest's cross-field invariants (per-field *typing* is already enforced by
/// `serde`/TOML deserialization). Collects every violation rather than failing fast, so callers
/// can report an actionable, complete list in one pass.
///
/// # Errors
/// Returns every violated rule found, in a stable and deterministic order.
pub fn validate_manifest(file_stem: &str, manifest: &BayManifest) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if manifest.id.trim().is_empty() {
        errors.push(ValidationError::EmptyId);
    } else if manifest.id != file_stem {
        errors.push(ValidationError::IdFilenameMismatch {
            expected: file_stem.to_owned(),
            found: manifest.id.clone(),
        });
    }

    if manifest.purpose.trim().is_empty() {
        errors.push(ValidationError::EmptyPurpose);
    }

    if manifest.looms.len() != REQUIRED_SEAT_COUNT {
        errors.push(ValidationError::WrongSeatCount {
            found: manifest.looms.len(),
        });
    }
    for slot in [WorkSlot::Left, WorkSlot::TopRight, WorkSlot::BotRight] {
        let count = manifest.looms.iter().filter(|seat| seat.slot == slot).count();
        if count == 0 {
            errors.push(ValidationError::MissingSlot(slot));
        } else if count > 1 {
            errors.push(ValidationError::DuplicateSlot(slot));
        }
    }
    for seat in &manifest.looms {
        if seat.name.trim().is_empty() {
            errors.push(ValidationError::EmptySeatName(seat.slot));
        }
        if seat.purpose.trim().is_empty() {
            errors.push(ValidationError::EmptySeatPurpose(seat.slot));
        }
    }

    if manifest.glass.modules.is_empty() {
        errors.push(ValidationError::EmptyGlassModules);
    }
    if manifest.glass.modules.len() > MAX_GLASS_MODULES {
        errors.push(ValidationError::TooManyGlassModules {
            found: manifest.glass.modules.len(),
        });
    }
    let mut seen_modules: HashSet<&str> = HashSet::new();
    for module in &manifest.glass.modules {
        if !is_lower_snake_case(module) {
            errors.push(ValidationError::InvalidGlassModuleId(module.clone()));
        }
        if !seen_modules.insert(module.as_str()) {
            errors.push(ValidationError::DuplicateGlassModule(module.clone()));
        }
    }

    if manifest.comms.channels.is_empty() {
        errors.push(ValidationError::EmptyCommsChannels);
    }
    let mut seen_channels: HashSet<CommsChannel> = HashSet::new();
    for channel in &manifest.comms.channels {
        if !seen_channels.insert(*channel) {
            errors.push(ValidationError::DuplicateCommsChannel(*channel));
        }
    }

    if manifest.alarm_budget < MIN_ALARM_BUDGET {
        errors.push(ValidationError::AlarmBudgetTooLow {
            found: manifest.alarm_budget,
        });
    } else if manifest.alarm_budget > MAX_ALARM_BUDGET {
        errors.push(ValidationError::AlarmBudgetTooHigh {
            found: manifest.alarm_budget,
        });
    }

    if let Some(layout) = &manifest.layout {
        if layout.trim().is_empty() {
            errors.push(ValidationError::EmptyLayout);
        } else if !is_kdl_extension(layout) {
            errors.push(ValidationError::InvalidLayoutExtension(layout.clone()));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// A collected set of [`ValidationError`]s attached to one manifest, with an actionable,
/// numbered `Display` rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BayValidationFailure(pub Vec<ValidationError>);

impl fmt::Display for BayValidationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} validation issue(s):", self.0.len())?;
        for (i, err) in self.0.iter().enumerate() {
            let position = i + 1;
            writeln!(f, "  {position}. {err}")?;
        }
        Ok(())
    }
}

impl std::error::Error for BayValidationFailure {}

/// Errors from loading and validating a single bay manifest file.
#[derive(Debug, thiserror::Error)]
pub enum BayFileError {
    /// The file could not be read.
    #[error("failed to read `{}`: {source}", path.display())]
    Io {
        /// The path that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file's contents were not valid TOML for [`BayManifest`]'s shape.
    #[error("failed to parse TOML in `{}`: {source}", path.display())]
    Parse {
        /// The path that failed to parse.
        path: PathBuf,
        /// The underlying TOML deserialization error.
        #[source]
        source: Box<toml::de::Error>,
    },
    /// The file parsed but failed cross-field validation. Carries the parsed manifest (boxed
    /// to keep this enum's size down) so callers that need the declared `id` even on
    /// validation failure — e.g. directory-level duplicate-id detection — do not have to
    /// re-parse the file.
    #[error("{failure}")]
    Invalid {
        /// The manifest as parsed, despite failing cross-field validation.
        manifest: Box<BayManifest>,
        /// The collected validation failure.
        failure: BayValidationFailure,
    },
}

impl BayFileError {
    /// Returns the manifest's declared `id`, when the file parsed far enough to have one —
    /// i.e. everything except a raw I/O or TOML-parse failure.
    #[must_use]
    pub fn parsed_id(&self) -> Option<&str> {
        match self {
            BayFileError::Invalid { manifest, .. } => Some(manifest.id.as_str()),
            BayFileError::Io { .. } | BayFileError::Parse { .. } => None,
        }
    }
}

/// Loads and deserializes a bay manifest file, without running cross-field validation.
///
/// # Errors
/// Returns [`BayFileError::Io`] if the file cannot be read, or [`BayFileError::Parse`] if its
/// contents are not valid TOML matching [`BayManifest`]'s shape.
pub fn load_bay_manifest(path: &Path) -> Result<BayManifest, BayFileError> {
    let text = fs::read_to_string(path).map_err(|source| BayFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let manifest: BayManifest = toml::from_str(&text).map_err(|source| BayFileError::Parse {
        path: path.to_path_buf(),
        source: Box::new(source),
    })?;
    Ok(manifest)
}

/// Loads, parses, and cross-field-validates a single bay manifest file.
///
/// # Errors
/// Returns [`BayFileError::Io`]/[`BayFileError::Parse`] on load failure, or
/// [`BayFileError::Invalid`] if the manifest fails [`validate_manifest`].
pub fn validate_bay_file(path: &Path) -> Result<BayManifest, BayFileError> {
    let manifest = load_bay_manifest(path)?;
    let stem = path
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    match validate_manifest(stem, &manifest) {
        Ok(()) => Ok(manifest),
        Err(errors) => Err(BayFileError::Invalid {
            manifest: Box::new(manifest),
            failure: BayValidationFailure(errors),
        }),
    }
}

/// Errors from scanning a directory of bay manifest files.
#[derive(Debug, thiserror::Error)]
pub enum DirError {
    /// The directory itself could not be opened for listing.
    #[error("failed to read directory `{}`: {source}", path.display())]
    ReadDir {
        /// The directory that failed to open.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// One directory entry could not be read while listing.
    #[error("failed to read a directory entry under `{}`: {source}", path.display())]
    ReadEntry {
        /// The directory being scanned.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// One file's validation outcome within a directory sweep.
#[derive(Debug)]
pub struct BayFileReport {
    /// The manifest file path this report covers.
    pub path: PathBuf,
    /// The load+validate outcome for this file.
    pub outcome: Result<BayManifest, BayFileError>,
}

impl BayFileReport {
    /// Returns `true` when this file loaded and validated successfully.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.outcome.is_ok()
    }

    /// Returns the manifest's declared `id`, if the file parsed far enough to expose one,
    /// regardless of whether cross-field validation ultimately passed.
    #[must_use]
    pub fn parsed_id(&self) -> Option<&str> {
        match &self.outcome {
            Ok(manifest) => Some(manifest.id.as_str()),
            Err(err) => err.parsed_id(),
        }
    }
}

/// The full outcome of a `bay validate --all` sweep over a directory.
#[derive(Debug)]
pub struct DirReport {
    /// Per-file reports, sorted by path.
    pub reports: Vec<BayFileReport>,
}

impl DirReport {
    /// The number of files scanned.
    #[must_use]
    pub fn total(&self) -> usize {
        self.reports.len()
    }

    /// The number of files that loaded and validated successfully.
    #[must_use]
    pub fn valid_count(&self) -> usize {
        self.reports.iter().filter(|r| r.is_valid()).count()
    }

    /// Returns `true` only when the sweep is non-empty and every file validated successfully.
    /// An empty sweep is never "all valid" (the signal-density floor: absence is not success).
    #[must_use]
    pub fn all_valid(&self) -> bool {
        !self.reports.is_empty() && self.reports.iter().all(BayFileReport::is_valid)
    }

    /// Ids repeated across more than one manifest in this sweep that parsed far enough to
    /// expose an `id` (regardless of whether that file's *own* cross-field validation passed)
    /// — a directory-level invariant no single-file validator can observe on its own. Returned
    /// sorted for deterministic reporting.
    #[must_use]
    pub fn duplicate_ids(&self) -> Vec<String> {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for report in &self.reports {
            if let Some(id) = report.parsed_id() {
                *counts.entry(id).or_insert(0) += 1;
            }
        }
        let mut dups: Vec<String> = counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(id, _)| id.to_owned())
            .collect();
        dups.sort();
        dups
    }
}

/// Validates every `*.toml` file directly under `dir`, sorted by path.
///
/// # Errors
/// Returns [`DirError`] if the directory cannot be opened or an entry cannot be read.
pub fn validate_dir(dir: &Path) -> Result<DirReport, DirError> {
    let read_dir = fs::read_dir(dir).map_err(|source| DirError::ReadDir {
        path: dir.to_path_buf(),
        source,
    })?;

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| DirError::ReadEntry {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(std::ffi::OsStr::to_str) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();

    let reports = paths
        .into_iter()
        .map(|path| {
            let outcome = validate_bay_file(&path);
            BayFileReport { path, outcome }
        })
        .collect();

    Ok(DirReport { reports })
}

#[cfg(test)]
mod tests {
    use super::{
        is_kdl_extension, is_lower_snake_case, validate_dir, validate_manifest,
        BayValidationFailure, ValidationError, MAX_ALARM_BUDGET, MAX_GLASS_MODULES,
        MIN_ALARM_BUDGET,
    };
    use crate::bay::manifest::{
        BayManifest, CommsChannel, CommsSection, GlassSection, LoomSeat, PermissionEnvelope,
        WorkSlot,
    };
    use crate::bay::validate::{load_bay_manifest, validate_bay_file};
    use std::path::PathBuf;

    fn valid_manifest() -> BayManifest {
        BayManifest {
            id: "orchestrator".to_owned(),
            purpose: "Lattice-wide command seat.".to_owned(),
            permission_envelope: PermissionEnvelope::ProcessControl,
            looms: vec![
                LoomSeat {
                    slot: WorkSlot::Left,
                    name: "conductor".to_owned(),
                    purpose: "Primary operator seat.".to_owned(),
                },
                LoomSeat {
                    slot: WorkSlot::TopRight,
                    name: "monitor".to_owned(),
                    purpose: "Fleet-vitals monitor.".to_owned(),
                },
                LoomSeat {
                    slot: WorkSlot::BotRight,
                    name: "shell".to_owned(),
                    purpose: "Ad-hoc shell.".to_owned(),
                },
            ],
            glass: GlassSection {
                modules: vec!["fleet_vitals".to_owned(), "dispatch_queue".to_owned()],
            },
            comms: CommsSection {
                channels: vec![CommsChannel::Pipe, CommsChannel::Kv],
            },
            layout: None,
            alarm_budget: 6,
        }
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        dir.push(format!("ll-cli-bay-test-{label}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ---- is_lower_snake_case -------------------------------------------------------------

    #[test]
    fn is_lower_snake_case_accepts_simple_word() {
        assert!(is_lower_snake_case("gate"));
    }

    #[test]
    fn is_lower_snake_case_accepts_word_with_digits() {
        assert!(is_lower_snake_case("seat3"));
    }

    #[test]
    fn is_lower_snake_case_accepts_word_with_underscore() {
        assert!(is_lower_snake_case("fleet_vitals"));
    }

    #[test]
    fn is_lower_snake_case_rejects_empty() {
        assert!(!is_lower_snake_case(""));
    }

    #[test]
    fn is_lower_snake_case_rejects_uppercase() {
        assert!(!is_lower_snake_case("FleetVitals"));
    }

    #[test]
    fn is_lower_snake_case_rejects_leading_underscore() {
        assert!(!is_lower_snake_case("_gate"));
    }

    #[test]
    fn is_lower_snake_case_rejects_trailing_underscore() {
        assert!(!is_lower_snake_case("gate_"));
    }

    #[test]
    fn is_lower_snake_case_rejects_double_underscore() {
        assert!(!is_lower_snake_case("fleet__vitals"));
    }

    #[test]
    fn is_lower_snake_case_rejects_leading_digit() {
        assert!(!is_lower_snake_case("3seat"));
    }

    #[test]
    fn is_lower_snake_case_rejects_hyphen() {
        assert!(!is_lower_snake_case("fleet-vitals"));
    }

    // ---- is_kdl_extension -------------------------------------------------------------------

    #[test]
    fn is_kdl_extension_accepts_lowercase_kdl() {
        assert!(is_kdl_extension("layouts/bays/orchestrator.kdl"));
    }

    #[test]
    fn is_kdl_extension_accepts_uppercase_kdl() {
        assert!(is_kdl_extension("layouts/bays/orchestrator.KDL"));
    }

    #[test]
    fn is_kdl_extension_rejects_other_extension() {
        assert!(!is_kdl_extension("layouts/bays/orchestrator.txt"));
    }

    #[test]
    fn is_kdl_extension_rejects_no_extension() {
        assert!(!is_kdl_extension("layouts/bays/orchestrator"));
    }

    // ---- validate_manifest ----------------------------------------------------------------

    #[test]
    fn validate_manifest_accepts_well_formed_manifest() {
        let manifest = valid_manifest();
        assert_eq!(validate_manifest("orchestrator", &manifest), Ok(()));
    }

    #[test]
    fn validate_manifest_rejects_empty_id() {
        let mut manifest = valid_manifest();
        manifest.id = String::new();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptyId));
    }

    #[test]
    fn validate_manifest_rejects_id_filename_mismatch() {
        let manifest = valid_manifest();
        let errors = validate_manifest("watcher", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::IdFilenameMismatch {
            expected: "watcher".to_owned(),
            found: "orchestrator".to_owned(),
        }));
    }

    #[test]
    fn validate_manifest_rejects_empty_purpose() {
        let mut manifest = valid_manifest();
        manifest.purpose = "   ".to_owned();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptyPurpose));
    }

    #[test]
    fn validate_manifest_rejects_wrong_seat_count_too_few() {
        let mut manifest = valid_manifest();
        manifest.looms.truncate(2);
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.iter().any(|e| matches!(e, ValidationError::WrongSeatCount { found: 2 })));
    }

    #[test]
    fn validate_manifest_rejects_wrong_seat_count_too_many() {
        let mut manifest = valid_manifest();
        manifest.looms.push(LoomSeat {
            slot: WorkSlot::Left,
            name: "extra".to_owned(),
            purpose: "extra seat".to_owned(),
        });
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.iter().any(|e| matches!(e, ValidationError::WrongSeatCount { found: 4 })));
    }

    #[test]
    fn validate_manifest_rejects_duplicate_slot() {
        let mut manifest = valid_manifest();
        manifest.looms[1].slot = WorkSlot::Left;
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::DuplicateSlot(WorkSlot::Left)));
        assert!(errors.contains(&ValidationError::MissingSlot(WorkSlot::TopRight)));
    }

    #[test]
    fn validate_manifest_rejects_missing_slot() {
        let mut manifest = valid_manifest();
        manifest.looms.remove(2);
        manifest.looms.push(LoomSeat {
            slot: WorkSlot::Left,
            name: "second-left".to_owned(),
            purpose: "duplicate left".to_owned(),
        });
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::MissingSlot(WorkSlot::BotRight)));
    }

    #[test]
    fn validate_manifest_rejects_empty_seat_name() {
        let mut manifest = valid_manifest();
        manifest.looms[0].name = String::new();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptySeatName(WorkSlot::Left)));
    }

    #[test]
    fn validate_manifest_rejects_empty_seat_purpose() {
        let mut manifest = valid_manifest();
        manifest.looms[0].purpose = String::new();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptySeatPurpose(WorkSlot::Left)));
    }

    #[test]
    fn validate_manifest_rejects_empty_glass_modules() {
        let mut manifest = valid_manifest();
        manifest.glass.modules.clear();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptyGlassModules));
    }

    #[test]
    fn validate_manifest_rejects_too_many_glass_modules() {
        let mut manifest = valid_manifest();
        manifest.glass.modules = (0..=MAX_GLASS_MODULES)
            .map(|i| format!("module_{i}"))
            .collect();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors
            .iter()
            .any(|e| matches!(e, ValidationError::TooManyGlassModules { found } if *found == MAX_GLASS_MODULES + 1)));
    }

    #[test]
    fn validate_manifest_rejects_invalid_glass_module_id() {
        let mut manifest = valid_manifest();
        manifest.glass.modules.push("Bad-Id".to_owned());
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::InvalidGlassModuleId("Bad-Id".to_owned())));
    }

    #[test]
    fn validate_manifest_rejects_duplicate_glass_module() {
        let mut manifest = valid_manifest();
        manifest.glass.modules.push("fleet_vitals".to_owned());
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::DuplicateGlassModule("fleet_vitals".to_owned())));
    }

    #[test]
    fn validate_manifest_rejects_empty_comms_channels() {
        let mut manifest = valid_manifest();
        manifest.comms.channels.clear();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptyCommsChannels));
    }

    #[test]
    fn validate_manifest_rejects_duplicate_comms_channel() {
        let mut manifest = valid_manifest();
        manifest.comms.channels.push(CommsChannel::Pipe);
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::DuplicateCommsChannel(CommsChannel::Pipe)));
    }

    #[test]
    fn validate_manifest_rejects_alarm_budget_zero() {
        let mut manifest = valid_manifest();
        manifest.alarm_budget = 0;
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::AlarmBudgetTooLow { found: 0 }));
    }

    #[test]
    fn validate_manifest_rejects_alarm_budget_too_high() {
        let mut manifest = valid_manifest();
        manifest.alarm_budget = MAX_ALARM_BUDGET + 1;
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::AlarmBudgetTooHigh {
            found: MAX_ALARM_BUDGET + 1
        }));
    }

    #[test]
    fn validate_manifest_accepts_alarm_budget_at_min_boundary() {
        let mut manifest = valid_manifest();
        manifest.alarm_budget = MIN_ALARM_BUDGET;
        assert_eq!(validate_manifest("orchestrator", &manifest), Ok(()));
    }

    #[test]
    fn validate_manifest_accepts_alarm_budget_at_max_boundary() {
        let mut manifest = valid_manifest();
        manifest.alarm_budget = MAX_ALARM_BUDGET;
        assert_eq!(validate_manifest("orchestrator", &manifest), Ok(()));
    }

    #[test]
    fn validate_manifest_rejects_empty_layout() {
        let mut manifest = valid_manifest();
        manifest.layout = Some(String::new());
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptyLayout));
    }

    #[test]
    fn validate_manifest_rejects_layout_without_kdl_extension() {
        let mut manifest = valid_manifest();
        manifest.layout = Some("layouts/bays/orchestrator.txt".to_owned());
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::InvalidLayoutExtension(
            "layouts/bays/orchestrator.txt".to_owned()
        )));
    }

    #[test]
    fn validate_manifest_accepts_valid_kdl_layout() {
        let mut manifest = valid_manifest();
        manifest.layout = Some("layouts/bays/orchestrator.kdl".to_owned());
        assert_eq!(validate_manifest("orchestrator", &manifest), Ok(()));
    }

    #[test]
    fn validate_manifest_accepts_missing_layout() {
        let manifest = valid_manifest();
        assert!(manifest.layout.is_none());
        assert_eq!(validate_manifest("orchestrator", &manifest), Ok(()));
    }

    #[test]
    fn validate_manifest_collects_multiple_errors_at_once() {
        let mut manifest = valid_manifest();
        manifest.purpose = String::new();
        manifest.alarm_budget = 0;
        manifest.comms.channels.clear();
        let errors = validate_manifest("orchestrator", &manifest).unwrap_err();
        assert!(errors.contains(&ValidationError::EmptyPurpose));
        assert!(errors.contains(&ValidationError::AlarmBudgetTooLow { found: 0 }));
        assert!(errors.contains(&ValidationError::EmptyCommsChannels));
        assert_eq!(errors.len(), 3, "all three violations must be collected in one pass");
    }

    // ---- ValidationError Display ------------------------------------------------------------

    #[test]
    fn validation_error_display_mentions_field_name_for_empty_id() {
        let text = ValidationError::EmptyId.to_string();
        assert!(text.contains("id"));
    }

    #[test]
    fn validation_error_display_mentions_expected_and_found_for_mismatch() {
        let text = ValidationError::IdFilenameMismatch {
            expected: "watcher".to_owned(),
            found: "orchestrator".to_owned(),
        }
        .to_string();
        assert!(text.contains("watcher"));
        assert!(text.contains("orchestrator"));
    }

    #[test]
    fn validation_error_display_mentions_budget_bounds() {
        let text = ValidationError::AlarmBudgetTooHigh { found: 99 }.to_string();
        assert!(text.contains("99"));
        assert!(text.contains(&MAX_ALARM_BUDGET.to_string()));
    }

    #[test]
    fn bay_validation_failure_display_numbers_each_issue() {
        let failure = BayValidationFailure(vec![
            ValidationError::EmptyId,
            ValidationError::EmptyPurpose,
        ]);
        let text = failure.to_string();
        assert!(text.contains("1."));
        assert!(text.contains("2."));
        assert!(text.contains("2 validation issue(s)"));
    }

    // ---- load_bay_manifest / validate_bay_file ---------------------------------------------

    #[test]
    fn load_bay_manifest_errors_on_missing_file() {
        let path = PathBuf::from("/nonexistent/path/definitely-not-here.toml");
        let result = load_bay_manifest(&path);
        assert!(result.is_err());
    }

    #[test]
    fn load_bay_manifest_errors_on_malformed_toml() {
        let dir = unique_temp_dir("malformed");
        let path = dir.join("broken.toml");
        std::fs::write(&path, "this is not [ valid toml").unwrap();
        let result = load_bay_manifest(&path);
        assert!(result.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_bay_manifest_succeeds_on_well_formed_file() {
        let dir = unique_temp_dir("well-formed");
        let path = dir.join("orchestrator.toml");
        let manifest = valid_manifest();
        std::fs::write(&path, toml::to_string(&manifest).unwrap()).unwrap();
        let loaded = load_bay_manifest(&path).unwrap();
        assert_eq!(loaded, manifest);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_bay_file_succeeds_for_matching_stem() {
        let dir = unique_temp_dir("stem-match");
        let path = dir.join("orchestrator.toml");
        std::fs::write(&path, toml::to_string(&valid_manifest()).unwrap()).unwrap();
        assert!(validate_bay_file(&path).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_bay_file_fails_for_mismatched_stem() {
        let dir = unique_temp_dir("stem-mismatch");
        let path = dir.join("not-orchestrator.toml");
        std::fs::write(&path, toml::to_string(&valid_manifest()).unwrap()).unwrap();
        let result = validate_bay_file(&path);
        assert!(result.is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- validate_dir -----------------------------------------------------------------------

    #[test]
    fn validate_dir_reports_all_valid_for_well_formed_directory() {
        let dir = unique_temp_dir("all-valid");
        let mut a = valid_manifest();
        a.id = "orchestrator".to_owned();
        std::fs::write(dir.join("orchestrator.toml"), toml::to_string(&a).unwrap()).unwrap();
        let mut b = valid_manifest();
        b.id = "watcher".to_owned();
        b.permission_envelope = PermissionEnvelope::Read;
        std::fs::write(dir.join("watcher.toml"), toml::to_string(&b).unwrap()).unwrap();

        let report = validate_dir(&dir).unwrap();
        assert!(report.all_valid());
        assert_eq!(report.total(), 2);
        assert_eq!(report.valid_count(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_dir_reports_invalid_file_among_valid_ones() {
        let dir = unique_temp_dir("mixed");
        std::fs::write(
            dir.join("orchestrator.toml"),
            toml::to_string(&valid_manifest()).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("broken.toml"), "not valid toml [[[").unwrap();

        let report = validate_dir(&dir).unwrap();
        assert!(!report.all_valid());
        assert_eq!(report.total(), 2);
        assert_eq!(report.valid_count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_dir_detects_duplicate_ids_across_files() {
        let dir = unique_temp_dir("dup-ids");
        let mut first = valid_manifest();
        first.id = "orchestrator".to_owned();
        std::fs::write(dir.join("orchestrator.toml"), toml::to_string(&first).unwrap()).unwrap();

        // A second file, different filename, but a *colliding* declared id. This file also
        // fails its own filename-stem rule (an independent defect) — duplicate-id detection
        // must not depend on the colliding file's own validation having passed, since the
        // whole point is to catch cross-file id confusion that a single-file validator cannot
        // see on its own.
        let mut second = valid_manifest();
        second.id = "orchestrator".to_owned();
        std::fs::write(dir.join("other.toml"), toml::to_string(&second).unwrap()).unwrap();

        let report = validate_dir(&dir).unwrap();
        assert_eq!(report.duplicate_ids(), vec!["orchestrator".to_owned()]);
        assert!(!report.all_valid(), "the colliding file still fails its own stem check");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_dir_reports_no_duplicate_ids_when_ids_differ() {
        let dir = unique_temp_dir("no-dup-ids");
        let mut a = valid_manifest();
        a.id = "orchestrator".to_owned();
        std::fs::write(dir.join("orchestrator.toml"), toml::to_string(&a).unwrap()).unwrap();
        let mut b = valid_manifest();
        b.id = "watcher".to_owned();
        b.permission_envelope = PermissionEnvelope::Read;
        std::fs::write(dir.join("watcher.toml"), toml::to_string(&b).unwrap()).unwrap();

        let report = validate_dir(&dir).unwrap();
        assert!(report.duplicate_ids().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_dir_errors_on_missing_directory() {
        let dir = PathBuf::from("/nonexistent/definitely-not-a-directory-xyz");
        assert!(validate_dir(&dir).is_err());
    }

    #[test]
    fn validate_dir_ignores_non_toml_files_in_directory() {
        let dir = unique_temp_dir("ignore-non-toml");
        std::fs::write(dir.join("orchestrator.toml"), toml::to_string(&valid_manifest()).unwrap())
            .unwrap();
        std::fs::write(dir.join("README.md"), "not a manifest").unwrap();
        let report = validate_dir(&dir).unwrap();
        assert_eq!(report.total(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_dir_all_valid_is_false_for_empty_directory() {
        let dir = unique_temp_dir("empty");
        let report = validate_dir(&dir).unwrap();
        assert_eq!(report.total(), 0);
        assert!(!report.all_valid(), "an empty sweep must never claim success");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_dir_sorts_reports_deterministically_by_path() {
        let dir = unique_temp_dir("sorted");
        for name in ["zeta", "alpha", "mu"] {
            let mut manifest = valid_manifest();
            manifest.id = name.to_owned();
            std::fs::write(dir.join(format!("{name}.toml")), toml::to_string(&manifest).unwrap())
                .unwrap();
        }
        let report = validate_dir(&dir).unwrap();
        let names: Vec<String> = report
            .reports
            .iter()
            .map(|r| r.path.file_stem().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["alpha".to_owned(), "mu".to_owned(), "zeta".to_owned()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dir_report_valid_count_matches_number_of_ok_outcomes() {
        let dir = unique_temp_dir("valid-count");
        std::fs::write(dir.join("orchestrator.toml"), toml::to_string(&valid_manifest()).unwrap())
            .unwrap();
        std::fs::write(dir.join("broken.toml"), "not toml [[").unwrap();
        let report = validate_dir(&dir).unwrap();
        let manual_count = report.reports.iter().filter(|r| r.outcome.is_ok()).count();
        assert_eq!(report.valid_count(), manual_count);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dir_report_total_matches_number_of_files_scanned() {
        let dir = unique_temp_dir("total-count");
        for name in ["a", "b", "c"] {
            let mut manifest = valid_manifest();
            manifest.id = name.to_owned();
            std::fs::write(dir.join(format!("{name}.toml")), toml::to_string(&manifest).unwrap())
                .unwrap();
        }
        let report = validate_dir(&dir).unwrap();
        assert_eq!(report.total(), 3);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bay_file_report_is_valid_reflects_outcome() {
        let dir = unique_temp_dir("report-is-valid");
        let path = dir.join("orchestrator.toml");
        std::fs::write(&path, toml::to_string(&valid_manifest()).unwrap()).unwrap();
        let outcome = validate_bay_file(&path);
        let report = super::BayFileReport {
            path: path.clone(),
            outcome,
        };
        assert!(report.is_valid());
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- the real gold-11 bays/ directory ---------------------------------------------------

    fn gold_bays_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../bays")
    }

    #[test]
    fn gold_bays_directory_all_11_files_are_valid() {
        let report = validate_dir(&gold_bays_dir()).unwrap();
        for r in &report.reports {
            if let Err(e) = &r.outcome {
                panic!("{}: {e}", r.path.display());
            }
        }
        assert_eq!(report.total(), 11, "the corpus defines exactly 11 gold bays");
        assert!(report.all_valid());
    }

    #[test]
    fn gold_bays_directory_has_no_duplicate_ids() {
        let report = validate_dir(&gold_bays_dir()).unwrap();
        assert!(report.duplicate_ids().is_empty());
    }

    #[test]
    fn gold_bays_directory_ids_match_expected_11_names() {
        let report = validate_dir(&gold_bays_dir()).unwrap();
        let mut ids: Vec<String> = report
            .reports
            .iter()
            .filter_map(|r| r.outcome.as_ref().ok())
            .map(|m| m.id.clone())
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            vec![
                "fabric".to_owned(),
                "fleet-alpha".to_owned(),
                "fleet-beta".to_owned(),
                "fleet-gamma".to_owned(),
                "hermes".to_owned(),
                "orchestrator".to_owned(),
                "social-research".to_owned(),
                "watcher".to_owned(),
                "workspace-1".to_owned(),
                "workspace-2".to_owned(),
                "zen".to_owned(),
            ]
        );
    }

    #[test]
    fn gold_bays_directory_every_manifest_declares_a_valid_kdl_or_no_layout() {
        let report = validate_dir(&gold_bays_dir()).unwrap();
        for r in &report.reports {
            if let Ok(manifest) = &r.outcome {
                if let Some(layout) = &manifest.layout {
                    assert!(is_kdl_extension(layout));
                }
            }
        }
    }
}
