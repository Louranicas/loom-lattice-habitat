//! `v1` event: `{topic, sequence, payload}` — a server-pushed notification on
//! the socket door's subscription channel.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A `v1` protocol event: a server-pushed notification on a subscribed
/// topic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    /// Topic name, e.g. `"lattice://navigator"`.
    pub topic: String,
    /// Monotonically increasing per-topic sequence number (gap detection).
    pub sequence: u64,
    /// Arbitrary JSON event payload (topic-specific shape).
    pub payload: Value,
}

impl Event {
    /// Builds a new event.
    #[must_use]
    pub fn new(topic: impl Into<String>, sequence: u64, payload: Value) -> Self {
        Self {
            topic: topic.into(),
            sequence,
            payload,
        }
    }

    /// Returns `true` if `other` is the event immediately following `self`
    /// on the same topic (`self.sequence + 1 == other.sequence`). Used by
    /// subscribers to detect a gap in a topic's event stream.
    #[must_use]
    pub fn precedes(&self, other: &Event) -> bool {
        self.topic == other.topic && self.sequence.checked_add(1) == Some(other.sequence)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::Event;

    #[test]
    fn new_builds_expected_fields() {
        let event = Event::new("lattice://navigator", 1, json!({"seat": "s1"}));
        assert_eq!(event.topic, "lattice://navigator");
        assert_eq!(event.sequence, 1);
        assert_eq!(event.payload, json!({"seat": "s1"}));
    }

    #[test]
    fn serializes_with_exact_wire_field_names() {
        let event = Event::new("t", 0, json!(null));
        let value = serde_json::to_value(&event).expect("serializes");
        let object = value.as_object().expect("object");
        assert!(object.contains_key("topic"));
        assert!(object.contains_key("sequence"));
        assert!(object.contains_key("payload"));
        assert_eq!(object.len(), 3);
    }

    #[test]
    fn deserialize_rejects_negative_sequence() {
        let result: Result<Event, _> =
            serde_json::from_str(r#"{"topic": "t", "sequence": -1, "payload": null}"#);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_rejects_missing_topic() {
        let result: Result<Event, _> = serde_json::from_str(r#"{"sequence": 1, "payload": null}"#);
        assert!(result.is_err());
    }

    #[test]
    fn round_trips_through_json() {
        let original = Event::new("bay.command", 7, json!({"n": 7}));
        let text = serde_json::to_string(&original).expect("serializes");
        let back: Event = serde_json::from_str(&text).expect("deserializes");
        assert_eq!(back, original);
    }

    #[test]
    fn precedes_true_for_consecutive_sequence_on_same_topic() {
        let first = Event::new("t", 1, json!(null));
        let second = Event::new("t", 2, json!(null));
        assert!(first.precedes(&second));
    }

    #[test]
    fn precedes_false_for_a_gap() {
        let first = Event::new("t", 1, json!(null));
        let second = Event::new("t", 3, json!(null));
        assert!(!first.precedes(&second));
    }

    #[test]
    fn precedes_false_for_different_topics() {
        let first = Event::new("a", 1, json!(null));
        let second = Event::new("b", 2, json!(null));
        assert!(!first.precedes(&second));
    }

    #[test]
    fn precedes_false_for_out_of_order() {
        let first = Event::new("t", 2, json!(null));
        let second = Event::new("t", 1, json!(null));
        assert!(!first.precedes(&second));
    }

    #[test]
    fn precedes_does_not_overflow_at_u64_max() {
        let first = Event::new("t", u64::MAX, json!(null));
        let second = Event::new("t", 0, json!(null));
        // u64::MAX + 1 overflows; checked_add must yield None, not panic.
        assert!(!first.precedes(&second));
    }

    #[test]
    fn precedes_false_for_equal_sequence() {
        let first = Event::new("t", 5, json!(null));
        let second = Event::new("t", 5, json!(null));
        assert!(!first.precedes(&second));
    }
}
