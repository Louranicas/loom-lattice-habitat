//! The `{topic, sequence, age_ms, payload}` topic-frame shape
//! (`DESIGN_P1.md` §1 registry law): wraps [`ll_protocol::Event`]
//! (`topic`/`sequence`/`payload`) with the render kit's own `age_ms`
//! staleness extension. The daemon's `Event` wire shape is consumed here,
//! never forked — this module adds a field, it does not redeclare the
//! wire type.

use ll_protocol::Event;
use serde_json::Value;

use crate::renderkit::staleness::Staleness;

/// A topic frame as published by the daemon's hub: an [`Event`] plus the
/// render kit's `age_ms` extension used for staleness classification.
#[derive(Debug, Clone, PartialEq)]
pub struct TopicFrame {
    event: Event,
    age_ms: u64,
}

impl TopicFrame {
    /// Wraps an [`Event`] with its observed age in milliseconds.
    #[must_use]
    pub fn new(event: Event, age_ms: u64) -> Self {
        Self { event, age_ms }
    }

    /// Returns the frame's topic name (e.g. `"lattice://spine"`).
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.event.topic
    }

    /// Returns the frame's per-topic sequence number.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.event.sequence
    }

    /// Returns the frame's JSON payload.
    #[must_use]
    pub fn payload(&self) -> &Value {
        &self.event.payload
    }

    /// Returns the frame's observed age in milliseconds.
    #[must_use]
    pub fn age_ms(&self) -> u64 {
        self.age_ms
    }

    /// Classifies this frame's staleness against a topic's expected
    /// cadence.
    #[must_use]
    pub fn staleness(&self, cadence_ms: u64) -> Staleness {
        Staleness::from_age(self.age_ms, cadence_ms)
    }

    /// Returns `true` if `other` is the event immediately following this
    /// frame's on the same topic — a thin pass-through to
    /// [`Event::precedes`] so callers can detect a sequence gap without
    /// reaching into the wrapped event themselves.
    #[must_use]
    pub fn precedes(&self, other: &TopicFrame) -> bool {
        self.event.precedes(&other.event)
    }

    /// Returns the wrapped [`Event`] by reference.
    #[must_use]
    pub fn event(&self) -> &Event {
        &self.event
    }
}

#[cfg(test)]
mod tests {
    use super::TopicFrame;
    use ll_protocol::Event;
    use serde_json::json;

    #[test]
    fn topic_sequence_and_payload_pass_through_from_the_event() {
        let event = Event::new("lattice://spine", 7, json!({"n": 1}));
        let frame = TopicFrame::new(event, 250);
        assert_eq!(frame.topic(), "lattice://spine");
        assert_eq!(frame.sequence(), 7);
        assert_eq!(frame.payload(), &json!({"n": 1}));
        assert_eq!(frame.age_ms(), 250);
    }

    #[test]
    fn staleness_is_fresh_within_cadence() {
        let frame = TopicFrame::new(Event::new("t", 1, json!(null)), 500);
        assert_eq!(frame.staleness(2000), super::Staleness::Fresh);
    }

    #[test]
    fn staleness_is_stale_beyond_three_x_cadence() {
        let frame = TopicFrame::new(Event::new("t", 1, json!(null)), 10_000);
        assert_eq!(frame.staleness(1000), super::Staleness::Stale);
    }

    #[test]
    fn staleness_is_aging_between_one_and_three_x_cadence() {
        let frame = TopicFrame::new(Event::new("t", 1, json!(null)), 1500);
        assert_eq!(frame.staleness(1000), super::Staleness::Aging);
    }

    #[test]
    fn precedes_true_for_consecutive_frames_on_same_topic() {
        let a = TopicFrame::new(Event::new("t", 1, json!(null)), 0);
        let b = TopicFrame::new(Event::new("t", 2, json!(null)), 0);
        assert!(a.precedes(&b));
    }

    #[test]
    fn precedes_false_for_a_sequence_gap() {
        let a = TopicFrame::new(Event::new("t", 1, json!(null)), 0);
        let b = TopicFrame::new(Event::new("t", 5, json!(null)), 0);
        assert!(!a.precedes(&b));
    }

    #[test]
    fn precedes_false_across_different_topics() {
        let a = TopicFrame::new(Event::new("a", 1, json!(null)), 0);
        let b = TopicFrame::new(Event::new("b", 2, json!(null)), 0);
        assert!(!a.precedes(&b));
    }

    #[test]
    fn event_accessor_returns_the_wrapped_event_unchanged() {
        let event = Event::new("t", 3, json!({"ok": true}));
        let frame = TopicFrame::new(event.clone(), 42);
        assert_eq!(frame.event(), &event);
    }

    #[test]
    fn two_frames_with_identical_fields_are_equal() {
        let a = TopicFrame::new(Event::new("t", 1, json!(1)), 10);
        let b = TopicFrame::new(Event::new("t", 1, json!(1)), 10);
        assert_eq!(a, b);
    }

    #[test]
    fn frames_differing_only_by_age_are_not_equal() {
        let a = TopicFrame::new(Event::new("t", 1, json!(1)), 10);
        let b = TopicFrame::new(Event::new("t", 1, json!(1)), 20);
        assert_ne!(a, b);
    }

    #[test]
    fn zero_age_is_always_fresh_for_any_positive_cadence() {
        let frame = TopicFrame::new(Event::new("t", 1, json!(null)), 0);
        assert_eq!(frame.staleness(1), super::Staleness::Fresh);
    }
}
