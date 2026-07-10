//! The model-invocation seam: `ll-fabric` never calls a live model itself —
//! every non-dry-run pattern execution routes through a caller-injected
//! [`ModelInvoker`], so hermetic tests can drive the full receipt-minting
//! path with a deterministic, recorded implementation ([`RecordedModel`])
//! and never touch a network. A real, live-calling implementation belongs
//! at the daemon/CLI wiring layer (T5.5), not in this crate.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::hashutil::content_hash;
use crate::pattern::Pattern;

/// A model invocation failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModelError {
    /// The model declined to run this pattern (e.g. a policy refusal, a
    /// fixture explicitly recorded as a failure case).
    #[error("model '{model_id}' refused pattern '{pattern}': {reason}")]
    Refused {
        /// The model's identifier.
        model_id: String,
        /// The pattern name that was refused.
        pattern: String,
        /// A human-readable refusal reason.
        reason: String,
    },
}

/// The injected seam a caller supplies to actually run a pinned pattern
/// against a model. `ll-fabric` never implements a live network-calling
/// model itself; every production caller wires a real implementation at the
/// daemon/CLI layer, and every hermetic test in this crate uses
/// [`RecordedModel`] instead.
pub trait ModelInvoker {
    /// A stable identifier for this model (e.g. `"claude-sonnet-5"`),
    /// recorded verbatim into the provenance receipt's `model` field.
    fn model_id(&self) -> &str;

    /// Invokes the model with `pattern` rendered against `input`, returning
    /// the raw output bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ModelError`] if the invocation is refused or otherwise
    /// fails.
    fn invoke(&self, pattern: &Pattern, input: &[u8]) -> Result<Vec<u8>, ModelError>;
}

/// A deterministic, in-memory [`ModelInvoker`] for hermetic tests: never
/// makes a network call, never spawns a process. Each fixture pattern may
/// carry a recorded output or a recorded refusal; any pattern with neither
/// gets a deterministic default output (an echo of the pattern name and
/// input hash), so a bare `RecordedModel` with no fixtures configured still
/// behaves deterministically rather than panicking or fabricating
/// randomness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedModel {
    model_id: String,
    outputs: BTreeMap<String, Vec<u8>>,
    refusals: BTreeMap<String, String>,
}

impl RecordedModel {
    /// Builds a new recorded model with no fixtures configured.
    #[must_use]
    pub fn new(model_id: impl Into<String>) -> Self {
        Self {
            model_id: model_id.into(),
            outputs: BTreeMap::new(),
            refusals: BTreeMap::new(),
        }
    }

    /// Records a fixed output this model returns for `pattern`, returning
    /// `self` for chaining.
    #[must_use]
    pub fn with_output(mut self, pattern: impl Into<String>, output: impl Into<Vec<u8>>) -> Self {
        self.outputs.insert(pattern.into(), output.into());
        self
    }

    /// Records a fixed refusal this model returns for `pattern`, returning
    /// `self` for chaining.
    #[must_use]
    pub fn with_refusal(mut self, pattern: impl Into<String>, reason: impl Into<String>) -> Self {
        self.refusals.insert(pattern.into(), reason.into());
        self
    }
}

impl ModelInvoker for RecordedModel {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn invoke(&self, pattern: &Pattern, input: &[u8]) -> Result<Vec<u8>, ModelError> {
        if let Some(reason) = self.refusals.get(pattern.name()) {
            return Err(ModelError::Refused {
                model_id: self.model_id.clone(),
                pattern: pattern.name().to_string(),
                reason: reason.clone(),
            });
        }
        if let Some(output) = self.outputs.get(pattern.name()) {
            return Ok(output.clone());
        }
        Ok(format!("recorded::{}::{}", pattern.name(), content_hash(input)).into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{ModelError, ModelInvoker, RecordedModel};
    use crate::pattern::Pattern;

    fn pattern(name: &str) -> Pattern {
        Pattern::new(name, "a pattern body").expect("valid pattern")
    }

    #[test]
    fn model_id_returns_the_configured_identifier() {
        let model = RecordedModel::new("test-model-v1");
        assert_eq!(model.model_id(), "test-model-v1");
    }

    #[test]
    fn invoke_returns_recorded_output_when_configured() {
        let model = RecordedModel::new("m").with_output("summarize", b"the summary".to_vec());
        let output = model.invoke(&pattern("summarize"), b"input").expect("succeeds");
        assert_eq!(output, b"the summary");
    }

    #[test]
    fn invoke_returns_recorded_refusal_when_configured() {
        let model = RecordedModel::new("m").with_refusal("summarize", "policy violation");
        let err = model.invoke(&pattern("summarize"), b"input").expect_err("must refuse");
        assert_eq!(
            err,
            ModelError::Refused {
                model_id: "m".to_string(),
                pattern: "summarize".to_string(),
                reason: "policy violation".to_string()
            }
        );
    }

    #[test]
    fn invoke_default_output_is_deterministic() {
        let model = RecordedModel::new("m");
        let a = model.invoke(&pattern("summarize"), b"input").expect("succeeds");
        let b = model.invoke(&pattern("summarize"), b"input").expect("succeeds");
        assert_eq!(a, b);
    }

    #[test]
    fn invoke_default_output_differs_for_different_input() {
        let model = RecordedModel::new("m");
        let a = model.invoke(&pattern("summarize"), b"input a").expect("succeeds");
        let b = model.invoke(&pattern("summarize"), b"input b").expect("succeeds");
        assert_ne!(a, b);
    }

    #[test]
    fn invoke_default_output_differs_for_different_pattern_name() {
        let model = RecordedModel::new("m");
        let a = model.invoke(&pattern("summarize"), b"input").expect("succeeds");
        let b = model.invoke(&pattern("extract"), b"input").expect("succeeds");
        assert_ne!(a, b);
    }

    #[test]
    fn refusal_takes_precedence_over_a_configured_output() {
        // If a caller configures both an output and a refusal for the same
        // pattern (a fixture-authoring mistake), refusal wins — it must
        // never be possible for a "should fail" fixture to silently succeed.
        let model = RecordedModel::new("m")
            .with_output("summarize", b"should not be returned".to_vec())
            .with_refusal("summarize", "explicit refusal");
        let err = model.invoke(&pattern("summarize"), b"input").expect_err("must refuse");
        assert!(matches!(err, ModelError::Refused { .. }));
    }

    #[test]
    fn with_output_replaces_a_prior_output_for_the_same_pattern() {
        let model = RecordedModel::new("m")
            .with_output("summarize", b"first".to_vec())
            .with_output("summarize", b"second".to_vec());
        let output = model.invoke(&pattern("summarize"), b"input").expect("succeeds");
        assert_eq!(output, b"second");
    }

    #[test]
    fn distinct_patterns_get_distinct_fixtures() {
        let model = RecordedModel::new("m")
            .with_output("summarize", b"summary output".to_vec())
            .with_refusal("extract", "refused");
        assert_eq!(
            model.invoke(&pattern("summarize"), b"input").expect("succeeds"),
            b"summary output"
        );
        assert!(model.invoke(&pattern("extract"), b"input").is_err());
    }

    #[test]
    fn recorded_models_with_identical_fixtures_are_equal() {
        let a = RecordedModel::new("m").with_output("p", b"out".to_vec());
        let b = RecordedModel::new("m").with_output("p", b"out".to_vec());
        assert_eq!(a, b);
    }
}
