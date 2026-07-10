//! `v1` request envelope: the wire shape `{id, method, params}`
//! (`PROTOCOL_VERSION = 1`).
//!
//! Boundary: no business logic, no IO — this module only defines the typed
//! envelope, its naming validation, and its serde/schema shape. Dispatch and
//! handling live in `ll-daemon` (later phase).

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::id::MessageId;

/// A `v1` protocol request envelope: `{id, method, params}`.
///
/// `params` defaults to JSON `null` when the field is omitted on the wire,
/// matching the common "no-argument call" shape.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct Envelope {
    /// Correlation id echoed back on the matching [`crate::response::Response`].
    pub id: MessageId,
    /// Dot-namespaced method name, e.g. `"bay.list"` or `"loom.start"`.
    pub method: String,
    /// Method arguments. Defaults to JSON `null` when the field is absent.
    #[serde(default)]
    pub params: Value,
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WireEnvelope {
            id: MessageId,
            method: String,
            #[serde(default)]
            params: Value,
        }

        let wire = WireEnvelope::deserialize(deserializer)?;
        validate_method_name(&wire.method).map_err(serde::de::Error::custom)?;
        Ok(Self {
            id: wire.id,
            method: wire.method,
            params: wire.params,
        })
    }
}

/// A rejected `method` name on an [`Envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MethodNameError {
    /// The method name was the empty string.
    Empty,
    /// The method name contained an ASCII or Unicode whitespace character.
    ContainsWhitespace,
    /// The method name contained a non-printable control character.
    ContainsControlCharacter,
    /// The method name exceeded the protocol's fixed byte bound.
    TooLong,
    /// The method contained characters outside the identifier vocabulary.
    InvalidCharacter,
    /// A dot-separated namespace segment was empty.
    EmptySegment,
}

impl fmt::Display for MethodNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MethodNameError::Empty => write!(f, "method name must not be empty"),
            MethodNameError::ContainsWhitespace => {
                write!(f, "method name must not contain whitespace")
            }
            MethodNameError::ContainsControlCharacter => {
                write!(f, "method name must not contain control characters")
            }
            MethodNameError::TooLong => write!(f, "method name must not exceed 128 bytes"),
            MethodNameError::InvalidCharacter => {
                write!(f, "method name contains a character outside [A-Za-z0-9_.-]")
            }
            MethodNameError::EmptySegment => {
                write!(f, "method name must not contain an empty namespace segment")
            }
        }
    }
}

impl std::error::Error for MethodNameError {}

/// Validates a method name against the `v1` envelope's naming law:
/// non-empty, no whitespace, no control characters (dot-namespaced
/// identifiers only, e.g. `"bay.list"`).
///
/// # Errors
///
/// Returns the first [`MethodNameError`] variant the name violates, checked
/// in the order: empty, whitespace, control character.
pub fn validate_method_name(method: &str) -> Result<(), MethodNameError> {
    if method.is_empty() {
        return Err(MethodNameError::Empty);
    }
    if method.chars().any(char::is_whitespace) {
        return Err(MethodNameError::ContainsWhitespace);
    }
    if method.chars().any(char::is_control) {
        return Err(MethodNameError::ContainsControlCharacter);
    }
    if method.len() > 128 {
        return Err(MethodNameError::TooLong);
    }
    if !method
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(MethodNameError::InvalidCharacter);
    }
    if method.split('.').any(str::is_empty) {
        return Err(MethodNameError::EmptySegment);
    }
    Ok(())
}

impl Envelope {
    /// Builds a new envelope, validating `method` against
    /// [`validate_method_name`].
    ///
    /// # Errors
    ///
    /// Returns [`MethodNameError`] if `method` is empty, contains
    /// whitespace, or contains a control character.
    pub fn new(
        id: impl Into<MessageId>,
        method: impl Into<String>,
        params: Value,
    ) -> Result<Self, MethodNameError> {
        let method = method.into();
        validate_method_name(&method)?;
        Ok(Self {
            id: id.into(),
            method,
            params,
        })
    }

    /// Returns `true` if `params` is JSON `null` (the "no arguments" shape).
    #[must_use]
    pub fn has_no_params(&self) -> bool {
        self.params.is_null()
    }

    /// Returns the top-level namespace of `method`, i.e. the text before the
    /// first `.`, or the whole method name if it has no `.`.
    #[must_use]
    pub fn method_namespace(&self) -> &str {
        self.method
            .split_once('.')
            .map_or(self.method.as_str(), |(namespace, _rest)| namespace)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{validate_method_name, Envelope, MethodNameError};
    use crate::id::MessageId;

    #[test]
    fn new_accepts_a_well_formed_method() {
        let envelope = Envelope::new(1u64, "bay.list", json!(null)).expect("valid method");
        assert_eq!(envelope.method, "bay.list");
        assert_eq!(envelope.id, MessageId::Number(1));
    }

    #[test]
    fn new_rejects_empty_method() {
        let err = Envelope::new(1u64, "", json!(null)).unwrap_err();
        assert_eq!(err, MethodNameError::Empty);
    }

    #[test]
    fn new_rejects_method_with_space() {
        let err = Envelope::new(1u64, "bay list", json!(null)).unwrap_err();
        assert_eq!(err, MethodNameError::ContainsWhitespace);
    }

    #[test]
    fn new_rejects_method_with_tab() {
        let err = Envelope::new(1u64, "bay\tlist", json!(null)).unwrap_err();
        assert_eq!(err, MethodNameError::ContainsWhitespace);
    }

    #[test]
    fn new_rejects_method_with_control_character() {
        let err = Envelope::new(1u64, "bay\u{0007}list", json!(null)).unwrap_err();
        assert_eq!(err, MethodNameError::ContainsControlCharacter);
    }

    #[test]
    fn validate_method_name_checks_empty_before_whitespace() {
        // The empty string has no whitespace either, but Empty must win.
        assert_eq!(validate_method_name(""), Err(MethodNameError::Empty));
    }

    #[test]
    fn validate_method_name_accepts_dotted_namespace() {
        assert!(validate_method_name("loom.start").is_ok());
    }

    #[test]
    fn validate_method_name_accepts_single_word() {
        assert!(validate_method_name("ping").is_ok());
    }

    #[test]
    fn validate_method_name_rejects_oversized_and_ambiguous_names() {
        assert_eq!(validate_method_name(&"a".repeat(129)), Err(MethodNameError::TooLong));
        assert_eq!(validate_method_name("bay/list"), Err(MethodNameError::InvalidCharacter));
        assert_eq!(validate_method_name("bay..list"), Err(MethodNameError::EmptySegment));
    }

    #[test]
    fn has_no_params_true_for_null() {
        let envelope = Envelope::new(1u64, "ping", json!(null)).expect("valid");
        assert!(envelope.has_no_params());
    }

    #[test]
    fn has_no_params_false_for_object() {
        let envelope = Envelope::new(1u64, "ping", json!({"a": 1})).expect("valid");
        assert!(!envelope.has_no_params());
    }

    #[test]
    fn method_namespace_splits_on_first_dot() {
        let envelope = Envelope::new(1u64, "loom.start.now", json!(null)).expect("valid");
        assert_eq!(envelope.method_namespace(), "loom");
    }

    #[test]
    fn method_namespace_is_whole_method_without_a_dot() {
        let envelope = Envelope::new(1u64, "ping", json!(null)).expect("valid");
        assert_eq!(envelope.method_namespace(), "ping");
    }

    #[test]
    fn serializes_with_exact_wire_field_names() {
        let envelope = Envelope::new(1u64, "bay.list", json!({"limit": 3})).expect("valid");
        let value = serde_json::to_value(&envelope).expect("serializes");
        let object = value.as_object().expect("object");
        assert!(object.contains_key("id"));
        assert!(object.contains_key("method"));
        assert!(object.contains_key("params"));
        assert_eq!(object.len(), 3);
    }

    #[test]
    fn deserializes_missing_params_as_null() {
        let value: Envelope =
            serde_json::from_str(r#"{"id": 1, "method": "ping"}"#).expect("params defaults");
        assert!(value.has_no_params());
    }

    #[test]
    fn deserializes_string_id() {
        let value: Envelope =
            serde_json::from_str(r#"{"id": "abc", "method": "ping", "params": null}"#)
                .expect("deserializes");
        assert_eq!(value.id, MessageId::Text("abc".to_owned()));
    }

    #[test]
    fn deserialize_rejects_missing_method() {
        let result: Result<Envelope, _> = serde_json::from_str(r#"{"id": 1}"#);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_rejects_missing_id() {
        let result: Result<Envelope, _> = serde_json::from_str(r#"{"method": "ping"}"#);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_rejects_an_invalid_method_instead_of_bypassing_new() {
        let result: Result<Envelope, _> =
            serde_json::from_str(r#"{"id": 1, "method": "bay list"}"#);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_rejects_unknown_envelope_fields() {
        let result: Result<Envelope, _> =
            serde_json::from_str(r#"{"id": 1, "method": "ping", "admin": true}"#);
        assert!(result.is_err());
    }

    #[test]
    fn round_trips_through_json() {
        let original = Envelope::new(42u64, "loom.stack.attach", json!({"stack": "s1"}))
            .expect("valid");
        let text = serde_json::to_string(&original).expect("serializes");
        let back: Envelope = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, original);
    }

    #[test]
    fn method_name_error_display_is_stable() {
        assert_eq!(
            MethodNameError::Empty.to_string(),
            "method name must not be empty"
        );
        assert_eq!(
            MethodNameError::ContainsWhitespace.to_string(),
            "method name must not contain whitespace"
        );
        assert_eq!(
            MethodNameError::ContainsControlCharacter.to_string(),
            "method name must not contain control characters"
        );
    }
}
