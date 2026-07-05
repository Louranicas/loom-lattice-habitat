//! `evidence[]` entries for `lattice.receipt.v1`, mirroring the vendored
//! `fable.receipt.v1` base schema's evidence object shape.

use serde::{Deserialize, Serialize};

/// One piece of evidence backing a receipt's verdict.
///
/// Mirrors `schemas/fable-receipt.schema.json`'s `evidence[]` item shape:
/// `kind` and `value` are required; `hash` is an optional content digest of
/// `value` (e.g. when `value` is itself a reference to a larger artifact
/// stored elsewhere).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// The evidence kind (e.g. `"cmd_output"`, `"merkle_root"`).
    pub kind: String,
    /// The evidence value (e.g. a command's output, a hex digest).
    pub value: String,
    /// An optional content hash of `value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

impl Evidence {
    /// Builds a new evidence entry with no attached hash.
    #[must_use]
    pub fn new(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            value: value.into(),
            hash: None,
        }
    }

    /// Attaches a content hash to this evidence entry, returning `self` for
    /// chaining.
    #[must_use]
    pub fn with_hash(mut self, hash: impl Into<String>) -> Self {
        self.hash = Some(hash.into());
        self
    }

    /// Returns `true` if both `kind` and `value` are non-blank.
    ///
    /// [`crate::LatticeReceipt::validate`] rejects any receipt carrying an
    /// evidence entry for which this returns `false` — `ll-core` treats a
    /// blank evidence entry as more dangerous than a missing one (it looks
    /// like evidence was recorded when it was not).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.kind.trim().is_empty() && !self.value.trim().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::Evidence;

    #[test]
    fn new_sets_kind_and_value_with_no_hash() {
        let e = Evidence::new("cmd_output", "exit 0");
        assert_eq!(e.kind, "cmd_output");
        assert_eq!(e.value, "exit 0");
        assert_eq!(e.hash, None);
    }

    #[test]
    fn with_hash_attaches_hash() {
        let e = Evidence::new("artifact", "ref://x").with_hash("deadbeef");
        assert_eq!(e.hash, Some("deadbeef".to_string()));
    }

    #[test]
    fn is_well_formed_true_for_populated_fields() {
        assert!(Evidence::new("kind", "value").is_well_formed());
    }

    #[test]
    fn is_well_formed_false_for_blank_kind() {
        assert!(!Evidence::new("   ", "value").is_well_formed());
    }

    #[test]
    fn is_well_formed_false_for_blank_value() {
        assert!(!Evidence::new("kind", "").is_well_formed());
    }

    #[test]
    fn json_roundtrip_without_hash_omits_key() {
        let e = Evidence::new("kind", "value");
        let json = serde_json::to_string(&e).expect("serialize");
        assert!(!json.contains("hash"));
        let back: Evidence = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, e);
    }

    #[test]
    fn json_roundtrip_with_hash_includes_key() {
        let e = Evidence::new("kind", "value").with_hash("abc123");
        let json = serde_json::to_string(&e).expect("serialize");
        assert!(json.contains("\"hash\":\"abc123\""));
        let back: Evidence = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, e);
    }

    #[test]
    fn json_missing_hash_key_deserializes_to_none() {
        let back: Evidence = serde_json::from_str(r#"{"kind":"k","value":"v"}"#).expect("deserialize");
        assert_eq!(back.hash, None);
    }

    #[test]
    fn equality_is_structural() {
        let a = Evidence::new("k", "v");
        let b = Evidence::new("k", "v");
        assert_eq!(a, b);
        let c = Evidence::new("k", "different");
        assert_ne!(a, c);
    }
}
