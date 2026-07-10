//! Authoritative bay-envelope registry (HIGH-1 security fix): loads the
//! vendored `bays/<bay_id>.toml` manifests (schema
//! `schemas/bay-manifest.schema.json`) into a `bay_id -> LoomEnvelope`
//! lookup table this daemon owns and trusts as the sole source of a bay's
//! fixed permission ceiling.
//!
//! ## Why this lives here, not in `ll-cli`
//!
//! The full, rich `BayManifest` type (`looms`/`glass`/`comms`/`layout`/
//! `alarm_budget`) is owned by `ll-cli` (`crates/ll-cli/src/bay/manifest.rs`),
//! and `ll-daemon` must never depend on `ll-cli` for it: that dependency
//! direction is inverted (`ll-cli`'s own `Cargo.toml` only ever
//! **dev**-depends on `ll-daemon`, precisely to keep the production DAG
//! shallow; a production `ll-daemon -> ll-cli` edge would point the wrong
//! way and risk a cycle). Yet `ll-daemon`'s Socket API v1 `loom.seat`
//! handler (`crate::api::handle_loom_seat`) still needs a bay's
//! authoritative permission ceiling to enforce the `loom <= bay` seat-math
//! server-side -- it must never trust a caller-supplied `bay_envelope` wire
//! field for that (the HIGH-1 defect this module fixes: a client minting a
//! fresh bay id could claim any envelope it liked and the daemon believed
//! it, auto-registering the claim as if it were authoritative).
//!
//! This module is the DAG-respecting fix: a small, module-local manifest
//! reader that parses ONLY the two fields this daemon actually needs
//! (`id`/`permission_envelope`) out of each `bays/*.toml` file, ignoring
//! every other field `BayManifest` owns (schema drift on those other
//! fields is `ll-cli`'s own concern -- `bay/manifest.rs`'s own schema-
//! artifact test already guards it). `toml` is a leaf dependency this crate
//! did not previously carry (see this crate's `Cargo.toml` comment) --
//! adding it does not create a new crate-to-crate DAG edge.
//!
//! ## Fail-closed law
//!
//! [`load_bay_authority_dir`] never silently drops a broken manifest into
//! an emptier-than-intended registry: the first directory-read, file-read,
//! parse, envelope, or id-mismatch failure aborts the whole load and is
//! returned to the caller (production wiring logs it and starts with an
//! empty -- therefore fully fail-closed, since an empty registry refuses
//! every seat -- registry rather than silently pretending nothing is
//! wrong). The registry this module builds is consulted by
//! `crate::api::handle_loom_seat` as follows: a bay id that is not a key in
//! the returned map REFUSES the seat outright -- it is never
//! auto-registered from caller input.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use ll_loom::{ContractError, LoomEnvelope};

/// Maximum number of authoritative manifests accepted in one bays dir.
const MAX_BAY_MANIFESTS: usize = 1024;

/// Maximum encoded size of one authoritative bay manifest.
const MAX_BAY_MANIFEST_BYTES: usize = 64 * 1024;

fn fdio_error(error: crate::persist::fdio::FdIoError) -> std::io::Error {
    match error {
        crate::persist::fdio::FdIoError::UnsafeTarget { path } => std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsafe symlink or non-regular target refused: {path}"),
        ),
        crate::persist::fdio::FdIoError::Io { reason, kind, .. } => {
            std::io::Error::new(kind, reason)
        }
    }
}

/// The parsed subset of a `bays/<id>.toml` manifest this daemon actually
/// needs: the bay's own `id` (must equal the file's stem) and its fixed
/// `permission_envelope` ceiling. Every other field `ll_cli::bay::
/// BayManifest` owns (`looms`/`glass`/`comms`/`layout`/`alarm_budget`) is
/// simply ignored by `serde` (no `deny_unknown_fields` here) -- this is a
/// deliberate subset read, not a competing schema.
#[derive(Debug, Clone, serde::Deserialize)]
struct RawBayManifest {
    id: String,
    permission_envelope: String,
}

/// One `bays/*.toml` manifest's failure to load into the authoritative
/// registry.
#[derive(Debug)]
pub enum BayAuthorityError {
    /// The bays directory itself could not be read.
    ReadDir {
        /// The directory that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// One manifest file could not be read.
    ReadFile {
        /// The file that failed to read.
        path: PathBuf,
        /// The underlying I/O error.
        source: std::io::Error,
    },
    /// One manifest file's TOML failed to parse (including a missing
    /// required `id`/`permission_envelope` key).
    Parse {
        /// The file that failed to parse.
        path: PathBuf,
        /// A human-readable parse failure reason.
        reason: String,
    },
    /// A manifest's `permission_envelope` value was not one of the three
    /// canonical wire strings (`"read"`/`"local_write"`/`"process_control"`).
    InvalidEnvelope {
        /// The file whose envelope value was invalid.
        path: PathBuf,
        /// The `id` the manifest declared.
        bay_id: String,
        /// The underlying parse failure.
        source: ContractError,
    },
    /// A manifest's `id` field did not match its filename stem
    /// (`bays/<id>.toml` law).
    IdFilenameMismatch {
        /// The file whose stem mismatched.
        path: PathBuf,
        /// The filename stem expected.
        expected: String,
        /// The `id` value actually found.
        found: String,
    },
}

impl fmt::Display for BayAuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BayAuthorityError::ReadDir { path, source } => {
                write!(f, "failed to read bays directory '{}': {source}", path.display())
            }
            BayAuthorityError::ReadFile { path, source } => {
                write!(f, "failed to read bay manifest '{}': {source}", path.display())
            }
            BayAuthorityError::Parse { path, reason } => {
                write!(f, "failed to parse bay manifest '{}': {reason}", path.display())
            }
            BayAuthorityError::InvalidEnvelope { path, bay_id, source } => write!(
                f,
                "bay '{bay_id}' ('{}') has an invalid permission_envelope: {source}",
                path.display()
            ),
            BayAuthorityError::IdFilenameMismatch { path, expected, found } => write!(
                f,
                "bay manifest '{}' declares id '{found}' but its filename stem is '{expected}' \
                 (bays/<id>.toml law)",
                path.display()
            ),
        }
    }
}

impl std::error::Error for BayAuthorityError {}

/// Loads every `*.toml` file directly under `dir` into an authoritative
/// `bay_id -> LoomEnvelope` registry.
///
/// Non-`.toml` files (and subdirectories) are ignored, mirroring
/// `ll_cli::bay::validate::validate_dir`'s own convention. Files are loaded
/// in sorted-path order (deterministic, independent of the OS's directory-
/// iteration order) so a load failure is reproducible.
///
/// # Errors
///
/// Returns [`BayAuthorityError`] for the first directory-read, file-read,
/// parse, invalid-envelope, or id/filename-mismatch failure encountered.
/// Fail-closed: a partially-loaded registry is never returned on error.
pub fn load_bay_authority_dir(dir: &Path) -> Result<BTreeMap<String, LoomEnvelope>, BayAuthorityError> {
    let dir_fd = crate::persist::fdio::pin_directory(dir, false)
        .map_err(fdio_error)
        .map_err(|source| BayAuthorityError::ReadDir {
            path: dir.to_path_buf(),
            source,
        })?;
    let entries = crate::persist::fdio::read_dir_names(&dir_fd, dir)
        .map_err(fdio_error)
        .map_err(|source| BayAuthorityError::ReadDir {
        path: dir.to_path_buf(),
        source,
    })?;
    // Propagate the first directory-entry error rather than silently
    // dropping it (`filter_map(Result::ok)` would violate this loader's
    // own fail-closed "first read failure aborts the load" contract — a
    // security-authority primitive must never build a partial registry
    // from a directory it could not fully enumerate).
    let mut names = Vec::new();
    for name in entries {
        if Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        {
            names.push(name);
        }
    }
    names.sort();
    if names.len() > MAX_BAY_MANIFESTS {
        return Err(BayAuthorityError::ReadDir {
            path: dir.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("bays directory exceeds the {MAX_BAY_MANIFESTS}-manifest limit"),
            ),
        });
    }

    let mut authority = BTreeMap::new();
    for name in names {
        let path = dir.join(&name);
        let stem = path
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        let bytes = crate::persist::fdio::read_bounded_no_follow(
            &dir_fd,
            &name,
            &path,
            MAX_BAY_MANIFEST_BYTES,
        )
        .map_err(fdio_error)
        .and_then(|value| {
            value.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "manifest disappeared"))
        })
        .map_err(|source| BayAuthorityError::ReadFile {
            path: path.clone(),
            source,
        })?;
        let text = String::from_utf8(bytes).map_err(|source| BayAuthorityError::ReadFile {
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, source),
        })?;
        let manifest: RawBayManifest = toml::from_str(&text).map_err(|err| BayAuthorityError::Parse {
            path: path.clone(),
            reason: err.to_string(),
        })?;
        if manifest.id != stem {
            return Err(BayAuthorityError::IdFilenameMismatch {
                path,
                expected: stem,
                found: manifest.id,
            });
        }
        let envelope = LoomEnvelope::parse(&manifest.permission_envelope).map_err(|source| {
            BayAuthorityError::InvalidEnvelope {
                path: path.clone(),
                bay_id: manifest.id.clone(),
                source,
            }
        })?;
        authority.insert(manifest.id, envelope);
    }
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{load_bay_authority_dir, BayAuthorityError, MAX_BAY_MANIFEST_BYTES};
    use ll_loom::LoomEnvelope;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> std::path::PathBuf {
        let counter = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-daemon-bay-authority-test-{}-{counter}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn write_manifest(dir: &std::path::Path, file_stem: &str, id: &str, envelope: &str) {
        let text = format!("id = \"{id}\"\npermission_envelope = \"{envelope}\"\n");
        std::fs::write(dir.join(format!("{file_stem}.toml")), text).expect("write fixture manifest");
    }

    // ---- happy paths ------------------------------------------------------

    #[test]
    fn loads_a_single_valid_manifest() {
        let dir = unique_test_dir();
        write_manifest(&dir, "zen", "zen", "read");
        let authority = load_bay_authority_dir(&dir).expect("loads");
        assert_eq!(authority.get("zen"), Some(&LoomEnvelope::Read));
        assert_eq!(authority.len(), 1);
    }

    #[test]
    fn loads_multiple_manifests_with_distinct_envelopes() {
        let dir = unique_test_dir();
        write_manifest(&dir, "watcher", "watcher", "read");
        write_manifest(&dir, "fabric", "fabric", "local_write");
        write_manifest(&dir, "orchestrator", "orchestrator", "process_control");
        let authority = load_bay_authority_dir(&dir).expect("loads");
        assert_eq!(authority.len(), 3);
        assert_eq!(authority.get("watcher"), Some(&LoomEnvelope::Read));
        assert_eq!(authority.get("fabric"), Some(&LoomEnvelope::LocalWrite));
        assert_eq!(authority.get("orchestrator"), Some(&LoomEnvelope::ProcessControl));
    }

    #[test]
    fn ignores_non_toml_files_in_the_directory() {
        let dir = unique_test_dir();
        write_manifest(&dir, "zen", "zen", "read");
        std::fs::write(dir.join("README.md"), "not a manifest").expect("write stray file");
        let authority = load_bay_authority_dir(&dir).expect("loads");
        assert_eq!(authority.len(), 1);
    }

    #[test]
    fn an_empty_directory_yields_an_empty_registry() {
        let dir = unique_test_dir();
        let authority = load_bay_authority_dir(&dir).expect("loads");
        assert!(authority.is_empty());
    }

    #[test]
    fn envelope_parses_are_case_sensitive_and_exact() {
        let dir = unique_test_dir();
        write_manifest(&dir, "hermes", "hermes", "process_control");
        let authority = load_bay_authority_dir(&dir).expect("loads");
        assert_eq!(authority["hermes"], LoomEnvelope::ProcessControl);
    }

    // ---- fail-closed error paths -------------------------------------------

    #[test]
    fn rejects_a_missing_directory() {
        let dir = unique_test_dir().join("does-not-exist");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(matches!(err, BayAuthorityError::ReadDir { .. }));
    }

    #[test]
    fn rejects_malformed_toml() {
        let dir = unique_test_dir();
        std::fs::write(dir.join("broken.toml"), "not = [valid toml").expect("write broken fixture");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(matches!(err, BayAuthorityError::Parse { .. }));
    }

    #[test]
    fn rejects_a_manifest_missing_the_id_field() {
        let dir = unique_test_dir();
        std::fs::write(dir.join("zen.toml"), "permission_envelope = \"read\"\n").expect("write fixture");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(matches!(err, BayAuthorityError::Parse { .. }));
    }

    #[test]
    fn rejects_a_manifest_missing_the_permission_envelope_field() {
        let dir = unique_test_dir();
        std::fs::write(dir.join("zen.toml"), "id = \"zen\"\n").expect("write fixture");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(matches!(err, BayAuthorityError::Parse { .. }));
    }

    #[test]
    fn rejects_an_invalid_permission_envelope_value() {
        let dir = unique_test_dir();
        write_manifest(&dir, "zen", "zen", "external_write");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        match err {
            BayAuthorityError::InvalidEnvelope { bay_id, .. } => assert_eq!(bay_id, "zen"),
            other => panic!("expected InvalidEnvelope, got {other:?}"),
        }
    }

    #[test]
    fn rejects_an_id_filename_mismatch() {
        let dir = unique_test_dir();
        write_manifest(&dir, "zen", "not-zen", "read");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        match err {
            BayAuthorityError::IdFilenameMismatch { expected, found, .. } => {
                assert_eq!(expected, "zen");
                assert_eq!(found, "not-zen");
            }
            other => panic!("expected IdFilenameMismatch, got {other:?}"),
        }
    }

    #[test]
    fn rejects_a_symlinked_bays_directory() {
        let base = unique_test_dir();
        let real = base.join("real");
        std::fs::create_dir(&real).expect("create real bays dir");
        write_manifest(&real, "zen", "zen", "read");
        let alias = base.join("alias");
        symlink(&real, &alias).expect("create directory symlink");
        let err = load_bay_authority_dir(&alias).expect_err("symlinked authority root must fail");
        assert!(matches!(err, BayAuthorityError::ReadDir { .. }));
    }

    #[test]
    fn rejects_a_symlinked_manifest_leaf() {
        let dir = unique_test_dir();
        let decoy = dir.join("decoy.txt");
        std::fs::write(&decoy, "id = \"zen\"\npermission_envelope = \"read\"\n")
            .expect("write decoy");
        symlink(&decoy, dir.join("zen.toml")).expect("create manifest symlink");
        let err = load_bay_authority_dir(&dir).expect_err("symlinked manifest must fail");
        assert!(matches!(err, BayAuthorityError::ReadFile { .. }));
    }

    #[test]
    fn rejects_a_non_regular_manifest_leaf() {
        let dir = unique_test_dir();
        std::fs::create_dir(dir.join("zen.toml")).expect("create directory with manifest suffix");
        let err = load_bay_authority_dir(&dir).expect_err("non-regular manifest must fail");
        assert!(matches!(err, BayAuthorityError::ReadFile { .. }));
    }

    #[test]
    fn rejects_an_oversized_manifest_before_parsing() {
        let dir = unique_test_dir();
        std::fs::write(dir.join("zen.toml"), vec![b'x'; MAX_BAY_MANIFEST_BYTES + 1])
            .expect("write oversized fixture");
        let err = load_bay_authority_dir(&dir).expect_err("oversized manifest must fail");
        assert!(matches!(err, BayAuthorityError::ReadFile { .. }));
    }

    // ---- BayAuthorityError Display -----------------------------------------

    #[test]
    fn read_dir_error_message_includes_the_path() {
        let dir = unique_test_dir().join("nope");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(err.to_string().contains(&dir.display().to_string()));
    }

    #[test]
    fn parse_error_message_includes_the_path() {
        let dir = unique_test_dir();
        let path = dir.join("broken.toml");
        std::fs::write(&path, "not = [valid").expect("write broken fixture");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(err.to_string().contains(&path.display().to_string()));
    }

    #[test]
    fn invalid_envelope_error_message_names_the_bay() {
        let dir = unique_test_dir();
        write_manifest(&dir, "zen", "zen", "external_write");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        assert!(err.to_string().contains("zen"));
    }

    #[test]
    fn id_filename_mismatch_error_message_names_both_values() {
        let dir = unique_test_dir();
        write_manifest(&dir, "zen", "not-zen", "read");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        let message = err.to_string();
        assert!(message.contains("zen"));
        assert!(message.contains("not-zen"));
    }

    #[test]
    fn bay_authority_error_is_debuggable() {
        let dir = unique_test_dir().join("nope");
        let err = load_bay_authority_dir(&dir).expect_err("must fail");
        let debug_text = format!("{err:?}");
        assert!(debug_text.contains("ReadDir"));
    }

    // ---- the real, vendored `bays/` directory ------------------------------

    /// The real repo-root `bays/` directory: the same fixture
    /// `ll_cli::bay::validate`'s own `gold_bays_dir` test helper points at,
    /// re-derived here (this crate does not depend on `ll-cli`, so it
    /// cannot import that helper -- see this module's own docs for why).
    fn gold_bays_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bays")
    }

    #[test]
    fn the_real_bays_directory_loads_without_error() {
        let dir = gold_bays_dir();
        let authority = load_bay_authority_dir(&dir).expect("the vendored bays/ directory must load cleanly");
        assert_eq!(authority.len(), 11, "expected all 11 gold bays to load");
    }

    #[test]
    fn the_real_bays_directory_reports_zens_envelope_as_read() {
        let authority = load_bay_authority_dir(&gold_bays_dir()).expect("loads");
        assert_eq!(authority.get("zen"), Some(&LoomEnvelope::Read));
    }

    #[test]
    fn the_real_bays_directory_reports_orchestrators_envelope_as_process_control() {
        let authority = load_bay_authority_dir(&gold_bays_dir()).expect("loads");
        assert_eq!(authority.get("orchestrator"), Some(&LoomEnvelope::ProcessControl));
    }

    #[test]
    fn the_real_bays_directory_reports_fabrics_envelope_as_local_write() {
        let authority = load_bay_authority_dir(&gold_bays_dir()).expect("loads");
        assert_eq!(authority.get("fabric"), Some(&LoomEnvelope::LocalWrite));
    }
}
