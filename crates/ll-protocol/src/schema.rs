//! JSON-Schema export + drift-failing artifact test for the `v1` protocol.
//!
//! Pattern built from `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §3b
//! (spec-mediated clean-room — never from Herdr source): the schema
//! document is generated in memory from the live Rust types via `schemars`,
//! then compared structurally against the committed artifact at
//! [`SCHEMA_ARTIFACT_RELATIVE_PATH`]. Any type change that changes the
//! generated schema fails the test (drift). Regenerate the artifact after
//! an intentional protocol change with:
//!
//! ```text
//! LATTICE_API_SCHEMA_UPDATE=1 cargo test -p ll-protocol schema_artifact -- --nocapture
//! ```

use core::fmt;
use std::fs;
use std::io;
use std::path::Path;

use schemars::generate::SchemaGenerator;
use serde_json::{json, Value};

use crate::envelope::Envelope;
use crate::event::Event;
use crate::response::Response;
use crate::version::PROTOCOL_VERSION;

/// Environment variable that, when set to a non-empty value, tells the
/// artifact test to regenerate the file instead of checking it for drift.
pub const SCHEMA_UPDATE_ENV_VAR: &str = "LATTICE_API_SCHEMA_UPDATE";

/// Repository-relative path (from the `loom-lattice-habitat` workspace
/// root) to the exported schema artifact.
pub const SCHEMA_ARTIFACT_RELATIVE_PATH: &str = "docs/api/lattice-api.schema.json";

/// A detected mismatch between a generated schema and a committed artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaDriftError {
    /// The committed artifact text was not valid JSON.
    InvalidJson(String),
    /// The committed artifact parsed, but its content differs from the
    /// freshly generated schema (a type or its schema shape changed without
    /// regenerating the artifact).
    Drifted,
}

impl fmt::Display for SchemaDriftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SchemaDriftError::InvalidJson(reason) => {
                write!(f, "committed schema artifact is not valid JSON: {reason}")
            }
            SchemaDriftError::Drifted => write!(
                f,
                "protocol schema drift detected — regenerate with `{SCHEMA_UPDATE_ENV_VAR}=1`"
            ),
        }
    }
}

impl std::error::Error for SchemaDriftError {}

/// Generates the full `v1` protocol JSON-Schema document in memory.
///
/// The document's root is a `oneOf` over the three wire shapes
/// ([`Envelope`], [`Response`], [`Event`]); their definitions (and every
/// type they reference transitively, e.g. `ProtocolError`, `MessageId`) are
/// collected under `$defs`.
#[must_use]
pub fn generate_schema_document() -> Value {
    let mut generator = SchemaGenerator::default();
    let envelope_ref = generator.subschema_for::<Envelope>();
    let response_ref = generator.subschema_for::<Response>();
    let event_ref = generator.subschema_for::<Event>();
    let defs: Value = generator.definitions().clone().into();

    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://loom-lattice-habitat/schemas/lattice-api.schema.json",
        "title": "LoomLattice Habitat Lattice API - v1",
        "description": "Wire union of the v1 protocol shapes: request envelope {id,method,params}, response envelope {id,result|error}, and event {topic,sequence,payload}.",
        "protocolVersion": PROTOCOL_VERSION,
        "oneOf": [envelope_ref, response_ref, event_ref],
        "$defs": defs,
    })
}

/// Compares a freshly generated schema document against the text of a
/// committed artifact.
///
/// # Errors
///
/// Returns [`SchemaDriftError::InvalidJson`] if `committed_text` does not
/// parse as JSON, or [`SchemaDriftError::Drifted`] if it parses but its
/// content differs from `generated`.
pub fn compare_against_artifact(
    generated: &Value,
    committed_text: &str,
) -> Result<(), SchemaDriftError> {
    let committed: Value = serde_json::from_str(committed_text)
        .map_err(|error| SchemaDriftError::InvalidJson(error.to_string()))?;
    if &committed == generated {
        Ok(())
    } else {
        Err(SchemaDriftError::Drifted)
    }
}

/// Writes a generated schema document to `path` as pretty-printed JSON,
/// creating any missing parent directories.
///
/// # Errors
///
/// Returns any [`io::Error`] encountered creating the parent directory or
/// writing the file.
pub fn write_schema_document(path: &Path, generated: &Value) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let pretty = serde_json::to_string_pretty(generated).map_err(io::Error::other)?;
    fs::write(path, format!("{pretty}\n"))
}

/// Resolves the absolute path to the committed schema artifact, robust to
/// the working directory the test binary is invoked from.
#[must_use]
pub fn artifact_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(SCHEMA_ARTIFACT_RELATIVE_PATH)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        artifact_path, compare_against_artifact, generate_schema_document, write_schema_document,
        SchemaDriftError, SCHEMA_UPDATE_ENV_VAR,
    };

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A process-unique scratch directory under the OS temp dir, so
    /// parallel test threads never collide on the same path.
    fn unique_scratch_dir(label: &str) -> std::path::PathBuf {
        let n = SCRATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ll-protocol-schema-test-{}-{label}-{n}",
            std::process::id()
        ))
    }

    #[test]
    fn generate_schema_document_is_deterministic() {
        let first = generate_schema_document();
        let second = generate_schema_document();
        assert_eq!(first, second);
    }

    #[test]
    fn generated_document_declares_protocol_version() {
        let document = generate_schema_document();
        assert_eq!(document["protocolVersion"], 1);
    }

    #[test]
    fn generated_document_uses_draft_2020_12_meta_schema() {
        let document = generate_schema_document();
        assert_eq!(
            document["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }

    #[test]
    fn generated_document_one_of_covers_all_three_shapes() {
        let document = generate_schema_document();
        let one_of = document["oneOf"].as_array().expect("array");
        assert_eq!(one_of.len(), 3);
    }

    #[test]
    fn generated_document_defs_contain_every_named_type() {
        // `ResponseOutcome` is `#[serde(flatten)]`ed into `Response` and so
        // has no `$defs` entry of its own (see the next test) — only the
        // five directly-referenced/root types are named here.
        let document = generate_schema_document();
        let defs = document["$defs"].as_object().expect("object");
        for name in ["Envelope", "Response", "ProtocolError", "Event", "MessageId"] {
            assert!(defs.contains_key(name), "missing $defs entry for {name}");
        }
    }

    #[test]
    fn response_def_inlines_the_flattened_outcome_as_any_of() {
        // ResponseOutcome is #[serde(flatten)]ed, so it is not a separate
        // $defs entry; its two-armed mutual exclusivity must still be
        // visible directly on the Response definition as an `anyOf` of two
        // single-required-field branches.
        let document = generate_schema_document();
        let response_def = document["$defs"]["Response"]
            .as_object()
            .expect("Response is an object schema");
        let any_of = response_def["anyOf"].as_array().expect("anyOf array");
        assert_eq!(any_of.len(), 2);
        let required_fields: Vec<&str> = any_of
            .iter()
            .map(|branch| {
                branch["required"].as_array().expect("required array")[0]
                    .as_str()
                    .expect("field name")
            })
            .collect();
        assert!(required_fields.contains(&"result"));
        assert!(required_fields.contains(&"error"));
    }

    #[test]
    fn compare_against_artifact_accepts_matching_text() {
        let generated = generate_schema_document();
        let text = serde_json::to_string(&generated).expect("serializes");
        assert_eq!(compare_against_artifact(&generated, &text), Ok(()));
    }

    #[test]
    fn compare_against_artifact_detects_drift() {
        let generated = generate_schema_document();
        let drifted = serde_json::json!({"drifted": true});
        let text = serde_json::to_string(&drifted).expect("serializes");
        assert_eq!(
            compare_against_artifact(&generated, &text),
            Err(SchemaDriftError::Drifted)
        );
    }

    #[test]
    fn compare_against_artifact_rejects_invalid_json() {
        let generated = generate_schema_document();
        let result = compare_against_artifact(&generated, "{not json");
        assert!(matches!(result, Err(SchemaDriftError::InvalidJson(_))));
    }

    #[test]
    fn compare_against_artifact_is_whitespace_insensitive() {
        let generated = generate_schema_document();
        let pretty = serde_json::to_string_pretty(&generated).expect("serializes");
        assert_eq!(compare_against_artifact(&generated, &pretty), Ok(()));
    }

    #[test]
    fn write_schema_document_creates_missing_parent_directories() {
        let dir = unique_scratch_dir("mkdir");
        let path = dir.join("nested").join("lattice-api.schema.json");
        let generated = generate_schema_document();
        write_schema_document(&path, &generated).expect("writes");
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_schema_document_output_matches_the_generated_value() {
        let dir = unique_scratch_dir("roundtrip");
        let path = dir.join("lattice-api.schema.json");
        let generated = generate_schema_document();
        write_schema_document(&path, &generated).expect("writes");
        let text = std::fs::read_to_string(&path).expect("reads back");
        assert_eq!(compare_against_artifact(&generated, &text), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_schema_document_output_ends_with_a_trailing_newline() {
        let dir = unique_scratch_dir("newline");
        let path = dir.join("lattice-api.schema.json");
        let generated = generate_schema_document();
        write_schema_document(&path, &generated).expect("writes");
        let text = std::fs::read_to_string(&path).expect("reads back");
        assert!(text.ends_with('\n'));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifact_path_ends_with_the_relative_path() {
        let path = artifact_path();
        assert!(path.ends_with("docs/api/lattice-api.schema.json"));
    }

    #[test]
    fn artifact_path_is_absolute() {
        assert!(artifact_path().is_absolute());
    }

    /// The load-bearing drift test (`validation_cmd`: `cargo test -p
    /// ll-protocol schema_artifact`). Reads (never mutates) the update
    /// env var — safe under parallel test execution because no other test
    /// in this crate sets it.
    #[test]
    fn schema_artifact_matches_committed_document() {
        let generated = generate_schema_document();
        let path = artifact_path();

        let should_update =
            std::env::var(SCHEMA_UPDATE_ENV_VAR).is_ok_and(|value| !value.is_empty());
        if should_update {
            write_schema_document(&path, &generated)
                .expect("docs/api/lattice-api.schema.json must be writable in-tree");
            return;
        }

        let committed = std::fs::read_to_string(&path).unwrap_or_else(|_| {
            panic!(
                "missing schema artifact at {}; regenerate with `{SCHEMA_UPDATE_ENV_VAR}=1 cargo test -p ll-protocol schema_artifact`",
                path.display()
            )
        });
        if let Err(error) = compare_against_artifact(&generated, &committed) {
            panic!(
                "{error} (artifact: {}; regenerate with `{SCHEMA_UPDATE_ENV_VAR}=1 cargo test -p ll-protocol schema_artifact`)",
                path.display()
            );
        }
    }
}
