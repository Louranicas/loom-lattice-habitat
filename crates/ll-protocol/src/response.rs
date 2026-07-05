//! `v1` response envelope: `{id, result}` on success, `{id, error}` on
//! failure. Boundary: no business logic — pure wire shape + accessors.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ProtocolError;
use crate::id::MessageId;

/// The success/failure outcome carried by a [`Response`].
///
/// Untagged, with `deny_unknown_fields` on both variants: on the wire,
/// exactly one of `result`/`error` must be present — never both, never
/// neither.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum ResponseOutcome {
    /// The call succeeded; `result` carries the method's return value.
    Success {
        /// Arbitrary JSON return value (method-specific shape).
        result: Value,
    },
    /// The call failed; `error` carries the failure detail.
    Failure {
        /// Structured protocol error.
        error: ProtocolError,
    },
}

impl ResponseOutcome {
    /// Returns `true` if this outcome is [`ResponseOutcome::Success`].
    #[must_use]
    pub fn is_success(&self) -> bool {
        matches!(self, ResponseOutcome::Success { .. })
    }

    /// Returns `true` if this outcome is [`ResponseOutcome::Failure`].
    #[must_use]
    pub fn is_failure(&self) -> bool {
        matches!(self, ResponseOutcome::Failure { .. })
    }

    /// Borrows the success value, if any.
    #[must_use]
    pub fn result(&self) -> Option<&Value> {
        match self {
            ResponseOutcome::Success { result } => Some(result),
            ResponseOutcome::Failure { .. } => None,
        }
    }

    /// Borrows the error value, if any.
    #[must_use]
    pub fn error(&self) -> Option<&ProtocolError> {
        match self {
            ResponseOutcome::Failure { error } => Some(error),
            ResponseOutcome::Success { .. } => None,
        }
    }
}

/// A `v1` protocol response envelope: `{id, result}` or `{id, error}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Response {
    /// Correlation id matching the originating [`crate::envelope::Envelope`].
    pub id: MessageId,
    /// The call's outcome.
    #[serde(flatten)]
    pub outcome: ResponseOutcome,
}

impl Response {
    /// Builds a successful response.
    #[must_use]
    pub fn success(id: impl Into<MessageId>, result: Value) -> Self {
        Self {
            id: id.into(),
            outcome: ResponseOutcome::Success { result },
        }
    }

    /// Builds a failed response.
    #[must_use]
    pub fn failure(id: impl Into<MessageId>, error: ProtocolError) -> Self {
        Self {
            id: id.into(),
            outcome: ResponseOutcome::Failure { error },
        }
    }

    /// Returns `true` if this response reports success.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.outcome.is_success()
    }

    /// Returns `true` if this response reports failure.
    #[must_use]
    pub fn is_failure(&self) -> bool {
        self.outcome.is_failure()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Response, ResponseOutcome};
    use crate::error::ProtocolError;
    use crate::id::MessageId;

    #[test]
    fn success_builds_success_outcome() {
        let response = Response::success(1u64, json!({"ok": true}));
        assert!(response.is_success());
        assert!(!response.is_failure());
        assert_eq!(response.outcome.result(), Some(&json!({"ok": true})));
        assert_eq!(response.outcome.error(), None);
    }

    #[test]
    fn failure_builds_failure_outcome() {
        let error = ProtocolError::new(-1, "boom");
        let response = Response::failure(1u64, error.clone());
        assert!(response.is_failure());
        assert!(!response.is_success());
        assert_eq!(response.outcome.error(), Some(&error));
        assert_eq!(response.outcome.result(), None);
    }

    #[test]
    fn success_serializes_with_result_field() {
        let response = Response::success(1u64, json!(42));
        let value = serde_json::to_value(&response).expect("serializes");
        let object = value.as_object().expect("object");
        assert!(object.contains_key("id"));
        assert!(object.contains_key("result"));
        assert!(!object.contains_key("error"));
    }

    #[test]
    fn failure_serializes_with_error_field() {
        let response = Response::failure(1u64, ProtocolError::new(-1, "boom"));
        let value = serde_json::to_value(&response).expect("serializes");
        let object = value.as_object().expect("object");
        assert!(object.contains_key("id"));
        assert!(object.contains_key("error"));
        assert!(!object.contains_key("result"));
    }

    #[test]
    fn deserializes_success_shape() {
        let response: Response =
            serde_json::from_str(r#"{"id": 1, "result": {"ok": true}}"#).expect("deserializes");
        assert!(response.is_success());
    }

    #[test]
    fn deserializes_failure_shape() {
        let response: Response =
            serde_json::from_str(r#"{"id": 1, "error": {"code": -1, "message": "x"}}"#)
                .expect("deserializes");
        assert!(response.is_failure());
    }

    #[test]
    fn rejects_both_result_and_error_present() {
        let result: Result<Response, _> = serde_json::from_str(
            r#"{"id": 1, "result": 1, "error": {"code": -1, "message": "x"}}"#,
        );
        assert!(
            result.is_err(),
            "a response must not carry both result and error"
        );
    }

    #[test]
    fn rejects_neither_result_nor_error_present() {
        let result: Result<Response, _> = serde_json::from_str(r#"{"id": 1}"#);
        assert!(
            result.is_err(),
            "a response must carry exactly one of result/error"
        );
    }

    #[test]
    fn rejects_missing_id() {
        let result: Result<Response, _> = serde_json::from_str(r#"{"result": 1}"#);
        assert!(result.is_err());
    }

    #[test]
    fn round_trips_success_through_json() {
        let original = Response::success(MessageId::Text("r1".to_owned()), json!([1, 2, 3]));
        let text = serde_json::to_string(&original).expect("serializes");
        let back: Response = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, original);
    }

    #[test]
    fn round_trips_failure_through_json() {
        let original = Response::failure(
            1u64,
            ProtocolError::with_data(-32602, "bad params", json!({"field": "id"})),
        );
        let text = serde_json::to_string(&original).expect("serializes");
        let back: Response = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, original);
    }

    #[test]
    fn outcome_is_success_and_is_failure_are_mutually_exclusive() {
        let success = ResponseOutcome::Success { result: json!(1) };
        let failure = ResponseOutcome::Failure {
            error: ProtocolError::new(-1, "x"),
        };
        assert!(success.is_success() != success.is_failure());
        assert!(failure.is_success() != failure.is_failure());
    }
}
