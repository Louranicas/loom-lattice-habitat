//! Structured protocol error carried by a failed
//! [`crate::response::Response`].
//!
//! Boundary: no business logic — this is a pure wire-shape + constructor
//! module. Well-known codes below `-32000` mirror the reserved-range
//! convention widely used by JSON envelope protocols (parse/invalid-request/
//! method-not-found/invalid-params/internal); application-defined codes are
//! expected to use `>= 0`.

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Reserved code: the request could not be parsed as a valid envelope.
pub const CODE_PARSE_ERROR: i32 = -32700;
/// Reserved code: the envelope was structurally invalid (wrong shape or
/// unsupported protocol version).
pub const CODE_INVALID_REQUEST: i32 = -32600;
/// Reserved code: `method` does not name a known handler.
pub const CODE_METHOD_NOT_FOUND: i32 = -32601;
/// Reserved code: `params` did not match the method's expected shape.
pub const CODE_INVALID_PARAMS: i32 = -32602;
/// Reserved code: the handler failed for a reason unrelated to the request
/// shape.
pub const CODE_INTERNAL_ERROR: i32 = -32603;

/// Lower bound (inclusive) of the reserved wire-protocol error-code range.
const RESERVED_CODE_LOW: i32 = -32768;
/// Upper bound (inclusive) of the reserved wire-protocol error-code range.
const RESERVED_CODE_HIGH: i32 = -32000;

/// A structured, JSON-Schema-exportable protocol error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolError {
    /// Machine-readable error code. Codes in `-32768..=-32000` are reserved
    /// wire-protocol codes (see the `CODE_*` constants); application codes
    /// use `>= 0`.
    pub code: i32,
    /// Human-readable, single-line error summary.
    pub message: String,
    /// Optional structured detail (method-specific shape).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl ProtocolError {
    /// Builds a new error with no additional `data`.
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Builds a new error carrying structured `data`.
    #[must_use]
    pub fn with_data(code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }

    /// A [`CODE_METHOD_NOT_FOUND`] error naming the offending method.
    #[must_use]
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            CODE_METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        )
    }

    /// A [`CODE_INVALID_PARAMS`] error with a caller-supplied reason.
    #[must_use]
    pub fn invalid_params(reason: impl Into<String>) -> Self {
        Self::new(CODE_INVALID_PARAMS, reason.into())
    }

    /// A [`CODE_PARSE_ERROR`] error with a caller-supplied reason.
    #[must_use]
    pub fn parse_error(reason: impl Into<String>) -> Self {
        Self::new(CODE_PARSE_ERROR, reason.into())
    }

    /// A [`CODE_INTERNAL_ERROR`] error with a caller-supplied reason.
    #[must_use]
    pub fn internal(reason: impl Into<String>) -> Self {
        Self::new(CODE_INTERNAL_ERROR, reason.into())
    }

    /// Returns `true` if `code` falls in the reserved wire-protocol range
    /// (`-32768..=-32000`), as opposed to an application-defined code.
    #[must_use]
    pub fn is_reserved_code(&self) -> bool {
        (RESERVED_CODE_LOW..=RESERVED_CODE_HIGH).contains(&self.code)
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "protocol error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        ProtocolError, CODE_INTERNAL_ERROR, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST,
        CODE_METHOD_NOT_FOUND, CODE_PARSE_ERROR,
    };

    #[test]
    fn new_has_no_data() {
        let err = ProtocolError::new(-1, "oops");
        assert_eq!(err.data, None);
    }

    #[test]
    fn with_data_carries_the_payload() {
        let err = ProtocolError::with_data(-1, "oops", json!({"field": "id"}));
        assert_eq!(err.data, Some(json!({"field": "id"})));
    }

    #[test]
    fn method_not_found_uses_reserved_code() {
        let err = ProtocolError::method_not_found("bay.unknown");
        assert_eq!(err.code, CODE_METHOD_NOT_FOUND);
        assert!(err.message.contains("bay.unknown"));
    }

    #[test]
    fn invalid_params_uses_reserved_code() {
        let err = ProtocolError::invalid_params("missing field: id");
        assert_eq!(err.code, CODE_INVALID_PARAMS);
        assert_eq!(err.message, "missing field: id");
    }

    #[test]
    fn parse_error_uses_reserved_code() {
        let err = ProtocolError::parse_error("unexpected token");
        assert_eq!(err.code, CODE_PARSE_ERROR);
    }

    #[test]
    fn internal_uses_reserved_code() {
        let err = ProtocolError::internal("panic recovered");
        assert_eq!(err.code, CODE_INTERNAL_ERROR);
    }

    #[test]
    fn is_reserved_code_true_for_all_named_constants() {
        for code in [
            CODE_PARSE_ERROR,
            CODE_INVALID_REQUEST,
            CODE_METHOD_NOT_FOUND,
            CODE_INVALID_PARAMS,
            CODE_INTERNAL_ERROR,
        ] {
            assert!(ProtocolError::new(code, "x").is_reserved_code());
        }
    }

    #[test]
    fn is_reserved_code_false_for_application_code() {
        assert!(!ProtocolError::new(1, "application-defined").is_reserved_code());
        assert!(!ProtocolError::new(0, "application-defined").is_reserved_code());
    }

    #[test]
    fn is_reserved_code_false_just_outside_the_range() {
        assert!(!ProtocolError::new(-32769, "x").is_reserved_code());
        assert!(!ProtocolError::new(-31999, "x").is_reserved_code());
    }

    #[test]
    fn is_reserved_code_true_at_range_boundaries() {
        assert!(ProtocolError::new(-32768, "x").is_reserved_code());
        assert!(ProtocolError::new(-32000, "x").is_reserved_code());
    }

    #[test]
    fn display_includes_code_and_message() {
        let err = ProtocolError::new(-32601, "method not found: ping");
        assert_eq!(err.to_string(), "protocol error -32601: method not found: ping");
    }

    #[test]
    fn serializes_without_data_field_when_none() {
        let err = ProtocolError::new(-1, "x");
        let value = serde_json::to_value(&err).expect("serializes");
        assert!(!value.as_object().expect("object").contains_key("data"));
    }

    #[test]
    fn serializes_with_data_field_when_some() {
        let err = ProtocolError::with_data(-1, "x", json!(1));
        let value = serde_json::to_value(&err).expect("serializes");
        assert!(value.as_object().expect("object").contains_key("data"));
    }

    #[test]
    fn deserializes_without_data_field() {
        let err: ProtocolError =
            serde_json::from_str(r#"{"code": -1, "message": "x"}"#).expect("deserializes");
        assert_eq!(err.data, None);
    }

    #[test]
    fn round_trips_through_json() {
        let original = ProtocolError::with_data(-32602, "bad params", json!({"field": "id"}));
        let text = serde_json::to_string(&original).expect("serializes");
        let back: ProtocolError = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, original);
    }

    #[test]
    fn implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&ProtocolError::new(-1, "x"));
    }
}
