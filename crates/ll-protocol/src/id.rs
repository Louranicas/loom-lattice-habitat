//! Correlation identifier for protocol messages (`v1` envelope `id` field).
//!
//! [`MessageId`] mirrors the flexibility of the wire format: callers may
//! correlate requests/responses/events with either a numeric counter or an
//! opaque string (UUID, ULID, caller-chosen token). Boundary: no business
//! logic — this module only carries the identifier and its serde/schema
//! shape.

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A protocol message correlation id.
///
/// Wire representation is `anyOf` a JSON number (unsigned 64-bit) or a JSON
/// string, matching the `v1` envelope contract `{id, method, params}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum MessageId {
    /// A numeric correlation id (monotonic counters, sequence numbers).
    Number(u64),
    /// A textual correlation id (UUIDs, ULIDs, caller-chosen tokens).
    Text(String),
}

impl MessageId {
    /// Returns the numeric value, if this id is a [`MessageId::Number`].
    #[must_use]
    pub fn as_number(&self) -> Option<u64> {
        match self {
            MessageId::Number(n) => Some(*n),
            MessageId::Text(_) => None,
        }
    }

    /// Returns the textual value, if this id is a [`MessageId::Text`].
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            MessageId::Text(s) => Some(s.as_str()),
            MessageId::Number(_) => None,
        }
    }

    /// Returns `true` if this id is a [`MessageId::Text`] carrying the empty
    /// string — legal per the wire format, but typically a caller mistake.
    #[must_use]
    pub fn is_empty_text(&self) -> bool {
        matches!(self, MessageId::Text(s) if s.is_empty())
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageId::Number(n) => write!(f, "{n}"),
            MessageId::Text(s) => write!(f, "{s}"),
        }
    }
}

impl From<u64> for MessageId {
    fn from(value: u64) -> Self {
        MessageId::Number(value)
    }
}

impl From<String> for MessageId {
    fn from(value: String) -> Self {
        MessageId::Text(value)
    }
}

impl From<&str> for MessageId {
    fn from(value: &str) -> Self {
        MessageId::Text(value.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::MessageId;

    #[test]
    fn number_round_trips_through_json() {
        let id = MessageId::Number(42);
        let json = serde_json::to_string(&id).expect("serializes");
        assert_eq!(json, "42");
        let back: MessageId = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(back, id);
    }

    #[test]
    fn text_round_trips_through_json() {
        let id = MessageId::Text("req-0001".to_owned());
        let json = serde_json::to_string(&id).expect("serializes");
        assert_eq!(json, "\"req-0001\"");
        let back: MessageId = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(back, id);
    }

    #[test]
    fn as_number_returns_some_only_for_number_variant() {
        assert_eq!(MessageId::Number(7).as_number(), Some(7));
        assert_eq!(MessageId::Text("7".to_owned()).as_number(), None);
    }

    #[test]
    fn as_text_returns_some_only_for_text_variant() {
        assert_eq!(
            MessageId::Text("abc".to_owned()).as_text(),
            Some("abc")
        );
        assert_eq!(MessageId::Number(1).as_text(), None);
    }

    #[test]
    fn is_empty_text_true_only_for_empty_string_variant() {
        assert!(MessageId::Text(String::new()).is_empty_text());
        assert!(!MessageId::Text("x".to_owned()).is_empty_text());
        assert!(!MessageId::Number(0).is_empty_text());
    }

    #[test]
    fn display_number_has_no_quotes() {
        assert_eq!(MessageId::Number(9001).to_string(), "9001");
    }

    #[test]
    fn display_text_has_no_quotes() {
        assert_eq!(MessageId::Text("id-9".to_owned()).to_string(), "id-9");
    }

    #[test]
    fn from_u64_builds_number_variant() {
        let id: MessageId = 5u64.into();
        assert_eq!(id, MessageId::Number(5));
    }

    #[test]
    fn from_string_builds_text_variant() {
        let id: MessageId = String::from("s").into();
        assert_eq!(id, MessageId::Text("s".to_owned()));
    }

    #[test]
    fn from_str_slice_builds_text_variant() {
        let id: MessageId = "s".into();
        assert_eq!(id, MessageId::Text("s".to_owned()));
    }

    #[test]
    fn number_and_text_with_same_digits_are_not_equal() {
        assert_ne!(MessageId::Number(1), MessageId::Text("1".to_owned()));
    }

    #[test]
    fn ordering_places_number_before_text_for_equal_ranks() {
        // Derived Ord follows declaration order for the discriminant, then
        // the payload; this pins that contract so a future field reorder is
        // caught as a behavioural change, not silently accepted.
        assert!(MessageId::Number(u64::MAX) < MessageId::Text(String::new()));
    }

    #[test]
    fn hash_set_deduplicates_equal_ids() {
        let mut set = HashSet::new();
        set.insert(MessageId::Number(1));
        set.insert(MessageId::Number(1));
        set.insert(MessageId::Text("1".to_owned()));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn zero_is_a_valid_number_id() {
        let id = MessageId::Number(0);
        let json = serde_json::to_string(&id).expect("serializes");
        assert_eq!(json, "0");
    }

    #[test]
    fn max_u64_round_trips() {
        let id = MessageId::Number(u64::MAX);
        let json = serde_json::to_string(&id).expect("serializes");
        let back: MessageId = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(back, id);
    }

    #[test]
    fn negative_json_number_is_rejected() {
        // MessageId::Number is u64; a JSON negative integer must not parse.
        let result: Result<MessageId, _> = serde_json::from_str("-1");
        assert!(result.is_err());
    }

    #[test]
    fn json_null_is_rejected() {
        let result: Result<MessageId, _> = serde_json::from_str("null");
        assert!(result.is_err());
    }

    #[test]
    fn json_object_is_rejected() {
        let result: Result<MessageId, _> = serde_json::from_str("{}");
        assert!(result.is_err());
    }
}
