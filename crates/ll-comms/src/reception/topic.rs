//! The `lattice://reception` READ-ONLY afferent topic model (T3.6).
//!
//! [`ReceptionView`] is the parsed, read-only shape an afferent input
//! [`Event`] carries for the reception surface (`bay_id`/`target`/`kind`/
//! `dwell_ms`); [`ReceptionFrame`] wraps a raw [`Event`] together with its
//! parsed [`ReceptionView`] — the projection [`super::interaction_ledger`]
//! and [`super::breadth`] both read.
//!
//! ## Render-purity law (tension T1, GATE-LL-RECEPTION hermetic criterion a)
//!
//! `lattice://reception` is a READ, not a mutation. Every function in this
//! module takes its [`Event`]/[`ReceptionView`] inputs by shared reference
//! (or by value with no interior mutability anywhere in this module) and
//! returns a freshly computed value — there is no `&mut self` method, no
//! global state, and no field in [`ReceptionFrame`]/[`ReceptionView`] that
//! can be mutated after construction from outside this module. Constructing
//! or reading a frame can therefore never mutate the source event, an
//! [`super::interaction_ledger::InteractionLedger`], or a
//! [`super::breadth::ReceptionBreadth`] — see the `render_purity_*` tests
//! below for the operational proof.
//!
//! The topic NAME `lattice://reception` already exists (reserved,
//! `minted_by = "P3/T3.6"`) in the daemon registry; this module owns only
//! the `ll-comms`-side read model, not the daemon un-reservation (a
//! deferred live-lane follow-up — NOT built by this fiber).

use std::fmt;

use ll_protocol::Event;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// The reserved `lattice://reception` daemon topic name this module models
/// a read of. See the module docs: this fiber owns the read model only, not
/// the daemon-side un-reservation.
pub const RECEPTION_TOPIC: &str = "lattice://reception";

/// The kind of afferent interaction one [`ReceptionView`] records.
///
/// Frozen wire shape (`DESIGN_P3.md` §T3.6): every reception input event's
/// payload carries exactly one of these four kinds. [`Self::Dwell`] is a
/// continuous-presence signal (accumulates `dwell_ms`); [`Self::Act`],
/// [`Self::Clear`], and [`Self::Ignore`] are discrete engagement decisions
/// that [`super::interaction_ledger::InteractionLedger`] tallies into
/// act-vs-clear and ignore-rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InteractionKind {
    /// The operator kept attention on the target without acting or
    /// clearing it — contributes to accumulated dwell time only.
    Dwell,
    /// The operator took a meaningful action on the target.
    Act,
    /// The operator dismissed/cleared the target without acting on it.
    Clear,
    /// The target's signal arrived and was not engaged with at all.
    Ignore,
}

impl InteractionKind {
    /// Returns the canonical `snake_case` wire string for this kind.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dwell => "dwell",
            Self::Act => "act",
            Self::Clear => "clear",
            Self::Ignore => "ignore",
        }
    }
}

impl fmt::Display for InteractionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors parsing an afferent input [`Event`] into a [`ReceptionView`], or
/// serializing a [`ReceptionView`] back to a wire payload.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReceptionError {
    /// The event's `payload` did not parse as a well-formed reception
    /// interaction record (`{bay_id, target, kind, dwell_ms}`).
    #[error("event payload could not be parsed as a reception interaction record: {0}")]
    MalformedPayload(String),
    /// A [`ReceptionView`] failed to serialize back to a JSON payload (only
    /// possible for pathological inputs `serde_json` itself rejects).
    #[error("reception view failed to serialize to a wire payload: {0}")]
    Serialize(String),
}

/// The parsed, read-only payload shape an afferent input [`Event`] carries
/// for the reception surface.
///
/// `bay_id` is the coarser grouping [`super::breadth::ReceptionBreadth`]
/// counts distinct instances of; `target` is the finer-grained key
/// [`super::interaction_ledger::InteractionLedger`] tallies per-row. A
/// single bay may host many targets (e.g. several panes), so `target` is
/// never assumed equal to `bay_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReceptionView {
    /// The bay this interaction was observed in.
    pub bay_id: String,
    /// The finer-grained target (e.g. a pane) this interaction concerns.
    pub target: String,
    /// The kind of interaction observed.
    pub kind: InteractionKind,
    /// Milliseconds of dwell time this event contributes (only meaningful
    /// for [`InteractionKind::Dwell`]; defaults to `0` when the payload
    /// omits it, e.g. for `act`/`clear`/`ignore` events).
    #[serde(default)]
    pub dwell_ms: u64,
}

impl ReceptionView {
    /// Builds a new reception view directly (bypassing event-payload
    /// parsing) — primarily for building fixtures in tests and for callers
    /// (e.g. [`super::gate`]) that already hold parsed fields.
    #[must_use]
    pub fn new(bay_id: impl Into<String>, target: impl Into<String>, kind: InteractionKind, dwell_ms: u64) -> Self {
        Self {
            bay_id: bay_id.into(),
            target: target.into(),
            kind,
            dwell_ms,
        }
    }

    /// Parses `event.payload` into a [`ReceptionView`]. Takes `event` by
    /// shared reference only — this is a pure parse, it cannot mutate the
    /// source event (render-purity law).
    ///
    /// # Errors
    ///
    /// Returns [`ReceptionError::MalformedPayload`] if `event.payload` does
    /// not match the `{bay_id, target, kind, dwell_ms}` shape.
    pub fn from_event(event: &Event) -> Result<Self, ReceptionError> {
        serde_json::from_value(event.payload.clone()).map_err(|e| ReceptionError::MalformedPayload(e.to_string()))
    }

    /// Serializes this view back to a JSON payload (the inverse of
    /// [`Self::from_event`]'s parse).
    ///
    /// # Errors
    ///
    /// Returns [`ReceptionError::Serialize`] if serialization fails (only
    /// possible for pathological inputs `serde_json` itself rejects).
    pub fn to_payload(&self) -> Result<Value, ReceptionError> {
        serde_json::to_value(self).map_err(|e| ReceptionError::Serialize(e.to_string()))
    }
}

/// A READ-ONLY projection of one afferent input [`Event`] onto the
/// reception surface: the raw event plus its parsed [`ReceptionView`].
///
/// See the module docs for the render-purity law this type exists to model:
/// building or reading a `ReceptionFrame` performs NO mutation of the
/// source event, and every accessor takes `&self`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReceptionFrame {
    event: Event,
    view: ReceptionView,
}

impl ReceptionFrame {
    /// Builds a frame from `event`, parsing its payload into a
    /// [`ReceptionView`]. Consumes `event` by value only to store it
    /// (no field of `event` is altered before storage).
    ///
    /// # Errors
    ///
    /// Returns [`ReceptionError::MalformedPayload`] if `event.payload` does
    /// not parse as a [`ReceptionView`].
    pub fn from_event(event: Event) -> Result<Self, ReceptionError> {
        let view = ReceptionView::from_event(&event)?;
        Ok(Self { event, view })
    }

    /// Returns the frame's topic name (e.g. [`RECEPTION_TOPIC`] once the
    /// daemon publishes under it; any topic name the caller supplied to the
    /// source [`Event`] until then).
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.event.topic
    }

    /// Returns the frame's per-topic sequence number.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.event.sequence
    }

    /// Returns the frame's parsed, read-only [`ReceptionView`].
    #[must_use]
    pub fn view(&self) -> &ReceptionView {
        &self.view
    }

    /// Returns the wrapped [`Event`] unchanged.
    #[must_use]
    pub fn event(&self) -> &Event {
        &self.event
    }

    /// Returns `true` if `other` is the event immediately following this
    /// frame's on the same topic (a thin pass-through to
    /// [`Event::precedes`]).
    #[must_use]
    pub fn precedes(&self, other: &ReceptionFrame) -> bool {
        self.event.precedes(&other.event)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{InteractionKind, ReceptionError, ReceptionFrame, ReceptionView, RECEPTION_TOPIC};
    use crate::reception::interaction_ledger::InteractionLedger;
    use ll_protocol::Event;

    fn sample_event(bay_id: &str, target: &str, kind: &str, dwell_ms: u64) -> Event {
        Event::new(
            RECEPTION_TOPIC,
            1,
            json!({"bay_id": bay_id, "target": target, "kind": kind, "dwell_ms": dwell_ms}),
        )
    }

    // ---- InteractionKind ----------------------------------------------------

    #[test]
    fn interaction_kind_as_str_matches_wire_strings() {
        assert_eq!(InteractionKind::Dwell.as_str(), "dwell");
        assert_eq!(InteractionKind::Act.as_str(), "act");
        assert_eq!(InteractionKind::Clear.as_str(), "clear");
        assert_eq!(InteractionKind::Ignore.as_str(), "ignore");
    }

    #[test]
    fn interaction_kind_display_matches_as_str() {
        assert_eq!(format!("{}", InteractionKind::Act), "act");
    }

    #[test]
    fn interaction_kind_serde_roundtrips_every_variant() {
        for kind in [InteractionKind::Dwell, InteractionKind::Act, InteractionKind::Clear, InteractionKind::Ignore] {
            let json = serde_json::to_string(&kind).expect("serialize");
            let back: InteractionKind = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, kind);
        }
    }

    #[test]
    fn interaction_kind_rejects_unknown_wire_string() {
        let result: Result<InteractionKind, _> = serde_json::from_str("\"maybe\"");
        assert!(result.is_err());
    }

    // ---- ReceptionView::from_event / to_payload ------------------------------

    #[test]
    fn from_event_parses_well_formed_payload() {
        let event = sample_event("bay-1", "pane-1", "act", 0);
        let view = ReceptionView::from_event(&event).expect("valid payload");
        assert_eq!(view.bay_id, "bay-1");
        assert_eq!(view.target, "pane-1");
        assert_eq!(view.kind, InteractionKind::Act);
        assert_eq!(view.dwell_ms, 0);
    }

    #[test]
    fn from_event_defaults_dwell_ms_when_field_is_absent() {
        let event = Event::new(RECEPTION_TOPIC, 1, json!({"bay_id": "b1", "target": "t1", "kind": "act"}));
        let view = ReceptionView::from_event(&event).expect("valid payload without dwell_ms");
        assert_eq!(view.dwell_ms, 0);
    }

    #[test]
    fn from_event_rejects_missing_required_field() {
        let event = Event::new(RECEPTION_TOPIC, 1, json!({"target": "t1", "kind": "act"}));
        let err = ReceptionView::from_event(&event).expect_err("must fail: bay_id missing");
        assert!(matches!(err, ReceptionError::MalformedPayload(_)));
    }

    #[test]
    fn from_event_rejects_unknown_kind_string() {
        let event = sample_event("b1", "t1", "explode", 0);
        assert!(ReceptionView::from_event(&event).is_err());
    }

    #[test]
    fn from_event_rejects_non_object_payload() {
        let event = Event::new(RECEPTION_TOPIC, 1, json!("just a string"));
        assert!(ReceptionView::from_event(&event).is_err());
    }

    #[test]
    fn to_payload_then_from_event_roundtrips() {
        let view = ReceptionView::new("bay-2", "pane-2", InteractionKind::Dwell, 750);
        let payload = view.to_payload().expect("serializes");
        let event = Event::new(RECEPTION_TOPIC, 3, payload);
        let back = ReceptionView::from_event(&event).expect("parses back");
        assert_eq!(back, view);
    }

    #[test]
    fn view_new_sets_all_fields() {
        let view = ReceptionView::new("b1", "t1", InteractionKind::Ignore, 0);
        assert_eq!(view.bay_id, "b1");
        assert_eq!(view.target, "t1");
        assert_eq!(view.kind, InteractionKind::Ignore);
        assert_eq!(view.dwell_ms, 0);
    }

    // ---- ReceptionFrame -------------------------------------------------------

    #[test]
    fn frame_from_event_exposes_topic_sequence_and_view() {
        let event = sample_event("b1", "t1", "act", 0);
        let frame = ReceptionFrame::from_event(event).expect("valid");
        assert_eq!(frame.topic(), RECEPTION_TOPIC);
        assert_eq!(frame.sequence(), 1);
        assert_eq!(frame.view().target, "t1");
    }

    #[test]
    fn frame_from_event_propagates_parse_errors() {
        let event = Event::new(RECEPTION_TOPIC, 1, json!({"bad": "shape"}));
        assert!(ReceptionFrame::from_event(event).is_err());
    }

    #[test]
    fn frame_event_accessor_returns_the_wrapped_event_unchanged() {
        let event = sample_event("b1", "t1", "dwell", 500);
        let frame = ReceptionFrame::from_event(event.clone()).expect("valid");
        assert_eq!(frame.event(), &event);
    }

    #[test]
    fn frame_precedes_true_for_consecutive_sequence_same_topic() {
        let a = ReceptionFrame::from_event(sample_event("b1", "t1", "act", 0)).expect("valid");
        let mut second = sample_event("b1", "t1", "clear", 0);
        second.sequence = 2;
        let b = ReceptionFrame::from_event(second).expect("valid");
        assert!(a.precedes(&b));
    }

    #[test]
    fn frame_precedes_false_for_a_sequence_gap() {
        let a = ReceptionFrame::from_event(sample_event("b1", "t1", "act", 0)).expect("valid");
        let mut third = sample_event("b1", "t1", "act", 0);
        third.sequence = 5;
        let b = ReceptionFrame::from_event(third).expect("valid");
        assert!(!a.precedes(&b));
    }

    // ---- render-purity (GATE-LL-RECEPTION hermetic criterion a) ---------------

    #[test]
    fn render_purity_constructing_a_frame_twice_from_equal_events_yields_equal_frames() {
        let event = sample_event("b1", "t1", "act", 0);
        let frame_a = ReceptionFrame::from_event(event.clone()).expect("valid");
        let frame_b = ReceptionFrame::from_event(event).expect("valid");
        assert_eq!(frame_a, frame_b, "frame construction must be a pure function of its input event");
    }

    #[test]
    fn render_purity_reading_a_frame_repeatedly_never_changes_its_value() {
        let frame = ReceptionFrame::from_event(sample_event("b1", "t1", "dwell", 10)).expect("valid");
        let first_read = frame.view().clone();
        let _ = frame.topic();
        let _ = frame.sequence();
        let _ = frame.event();
        let second_read = frame.view().clone();
        assert_eq!(first_read, second_read, "reading a ReceptionFrame must be side-effect-free");
    }

    #[test]
    fn render_purity_parsing_a_view_never_touches_an_unrelated_ledger() {
        // Operational proof that the READ path (topic.rs) cannot reach into
        // ledger state: build a ledger, snapshot it, parse an unrelated
        // event into a ReceptionView, and confirm the ledger is untouched.
        let mut ledger = InteractionLedger::new();
        ledger
            .record(&sample_event("b1", "t1", "act", 0))
            .expect("record succeeds");
        let before = ledger.clone();
        let unrelated = sample_event("b9", "t9", "dwell", 999);
        let _ = ReceptionView::from_event(&unrelated).expect("valid");
        assert_eq!(ledger, before, "constructing/reading a ReceptionView must not mutate ledger state");
    }

    #[test]
    fn render_purity_building_a_frame_from_a_cloned_event_leaves_the_original_untouched() {
        let original = sample_event("b1", "t1", "act", 0);
        let clone_for_frame = original.clone();
        let _frame = ReceptionFrame::from_event(clone_for_frame).expect("valid");
        // `original` was never passed anywhere mutable; it must still equal
        // a freshly-built equivalent event.
        assert_eq!(original, sample_event("b1", "t1", "act", 0));
    }

    #[test]
    fn reception_topic_constant_is_the_reserved_wire_name() {
        assert_eq!(RECEPTION_TOPIC, "lattice://reception");
    }
}
