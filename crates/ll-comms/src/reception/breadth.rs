//! The reception-breadth north-metric second axis (T3.6).
//!
//! [`ReceptionBreadth`] counts DISTINCT bays inhabited (received afferent
//! input from) over the window of events observed so far.
//! [`ReceptionBreadth::meets_floor`] is the `>= K` bays-inhabited test the
//! corpus names without fixing `K` — see [`DEFAULT_RECEPTION_BREADTH_FLOOR`]
//! for the documented, overridable default this module supplies.
//!
//! The north metric gains a second axis here: command-liveness (elsewhere)
//! AND reception breadth (this module). Measuring breadth "over a real
//! inhabited session" is the gate's LIVE lane — NOT built by this fiber;
//! what is built here is the hermetic-testable counting primitive the live
//! lane will drive with real afferent events.

use ll_protocol::Event;

use super::topic::{ReceptionError, ReceptionView};

/// The default `K` floor [`ReceptionBreadth::meets_floor`] callers may use
/// when the corpus's `>= K` requirement has not (yet) been pinned to a
/// specific number for a given deployment. This is a documented starting
/// point, never a settled constant — every caller can (and, per the
/// corpus's own wording, eventually must) supply its own `k`.
pub const DEFAULT_RECEPTION_BREADTH_FLOOR: usize = 3;

/// Counts distinct bays inhabited (that have produced at least one afferent
/// input event) over the window of events fed to [`Self::record`]/
/// [`Self::record_bay`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceptionBreadth {
    bays: Vec<String>,
}

impl ReceptionBreadth {
    /// Builds a new, empty breadth counter (zero bays inhabited).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `bay_id` as inhabited. Idempotent: recording the same bay
    /// twice does not change [`Self::distinct_bay_count`].
    pub fn record_bay(&mut self, bay_id: impl Into<String>) {
        let bay_id = bay_id.into();
        if !self.bays.contains(&bay_id) {
            self.bays.push(bay_id);
        }
    }

    /// Records one afferent input `event`: parses its payload via
    /// [`ReceptionView::from_event`] and marks its `bay_id` as inhabited.
    ///
    /// # Errors
    ///
    /// Returns a [`ReceptionError`] if `event`'s payload does not parse as
    /// a [`ReceptionView`].
    pub fn record(&mut self, event: &Event) -> Result<(), ReceptionError> {
        let view = ReceptionView::from_event(event)?;
        self.record_view(&view);
        Ok(())
    }

    /// Records an already-parsed [`ReceptionView`] directly (for callers,
    /// e.g. [`super::interaction_ledger::InteractionLedger`] users, sharing
    /// a single parse across both a ledger and a breadth counter).
    pub fn record_view(&mut self, view: &ReceptionView) {
        self.record_bay(view.bay_id.clone());
    }

    /// Returns the number of distinct bays inhabited so far.
    #[must_use]
    pub fn distinct_bay_count(&self) -> usize {
        self.bays.len()
    }

    /// Returns the inhabited bays, in first-observation order.
    #[must_use]
    pub fn bays(&self) -> &[String] {
        &self.bays
    }

    /// Returns `true` if this window has inhabited `>= k` distinct bays.
    /// `k` is a caller-supplied parameter — see [`DEFAULT_RECEPTION_BREADTH_FLOOR`]
    /// for a documented default, never hard-coded here as a settled value.
    #[must_use]
    pub fn meets_floor(&self, k: usize) -> bool {
        self.distinct_bay_count() >= k
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{ReceptionBreadth, DEFAULT_RECEPTION_BREADTH_FLOOR};
    use crate::reception::topic::{InteractionKind, ReceptionError, ReceptionView, RECEPTION_TOPIC};
    use ll_protocol::Event;

    fn ev(bay_id: &str, target: &str) -> Event {
        Event::new(RECEPTION_TOPIC, 1, json!({"bay_id": bay_id, "target": target, "kind": "act", "dwell_ms": 0}))
    }

    // ---- construction ------------------------------------------------------

    #[test]
    fn new_breadth_counts_zero_bays() {
        let breadth = ReceptionBreadth::new();
        assert_eq!(breadth.distinct_bay_count(), 0);
        assert!(breadth.bays().is_empty());
    }

    #[test]
    fn default_breadth_counts_zero_bays() {
        let breadth = ReceptionBreadth::default();
        assert_eq!(breadth.distinct_bay_count(), 0);
    }

    // ---- record_bay(): idempotent distinct counting ---------------------------

    #[test]
    fn record_bay_increments_distinct_count_for_a_new_bay() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        assert_eq!(breadth.distinct_bay_count(), 1);
    }

    #[test]
    fn record_bay_is_idempotent_for_repeated_observations() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-1");
        assert_eq!(breadth.distinct_bay_count(), 1);
    }

    #[test]
    fn record_bay_counts_multiple_distinct_bays() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-2");
        breadth.record_bay("bay-3");
        assert_eq!(breadth.distinct_bay_count(), 3);
    }

    #[test]
    fn record_bay_preserves_first_observation_order() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-c");
        breadth.record_bay("bay-a");
        breadth.record_bay("bay-c");
        breadth.record_bay("bay-b");
        assert_eq!(
            breadth.bays(),
            &["bay-c".to_string(), "bay-a".to_string(), "bay-b".to_string()]
        );
    }

    #[test]
    fn record_bay_accepts_owned_string_and_str_slice() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1".to_string());
        breadth.record_bay("bay-2");
        assert_eq!(breadth.distinct_bay_count(), 2);
    }

    // ---- record(): parsing real afferent events --------------------------------

    #[test]
    fn record_parses_bay_id_from_a_real_event() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record(&ev("bay-1", "t1")).expect("record succeeds");
        assert_eq!(breadth.bays(), &["bay-1".to_string()]);
    }

    #[test]
    fn record_propagates_malformed_payload_errors() {
        let mut breadth = ReceptionBreadth::new();
        let bad = Event::new(RECEPTION_TOPIC, 1, json!({"bad": "shape"}));
        let err = breadth.record(&bad).expect_err("must fail");
        assert!(matches!(err, ReceptionError::MalformedPayload(_)));
    }

    #[test]
    fn record_does_not_grow_breadth_on_parse_failure() {
        let mut breadth = ReceptionBreadth::new();
        let bad = Event::new(RECEPTION_TOPIC, 1, json!(null));
        let _ = breadth.record(&bad);
        assert_eq!(breadth.distinct_bay_count(), 0);
    }

    #[test]
    fn record_ignores_target_and_counts_only_distinct_bays() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record(&ev("bay-1", "pane-a")).expect("ok");
        breadth.record(&ev("bay-1", "pane-b")).expect("ok");
        assert_eq!(breadth.distinct_bay_count(), 1);
    }

    #[test]
    fn record_view_applies_a_preparsed_view_directly() {
        let mut breadth = ReceptionBreadth::new();
        let view = ReceptionView::new("bay-9", "t9", InteractionKind::Ignore, 0);
        breadth.record_view(&view);
        assert_eq!(breadth.bays(), &["bay-9".to_string()]);
    }

    // ---- meets_floor(k): configurable K, never hard-coded as settled -----------

    #[test]
    fn meets_floor_zero_is_always_true() {
        let breadth = ReceptionBreadth::new();
        assert!(breadth.meets_floor(0));
    }

    #[test]
    fn meets_floor_false_below_the_floor() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        assert!(!breadth.meets_floor(2));
    }

    #[test]
    fn meets_floor_true_exactly_at_the_floor() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-2");
        assert!(breadth.meets_floor(2));
    }

    #[test]
    fn meets_floor_true_above_the_floor() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-2");
        breadth.record_bay("bay-3");
        assert!(breadth.meets_floor(2));
    }

    #[test]
    fn meets_floor_is_evaluated_fresh_for_every_k_supplied() {
        let mut breadth = ReceptionBreadth::new();
        breadth.record_bay("bay-1");
        breadth.record_bay("bay-2");
        assert!(breadth.meets_floor(1));
        assert!(breadth.meets_floor(2));
        assert!(!breadth.meets_floor(3));
        assert!(!breadth.meets_floor(100));
    }

    #[test]
    fn an_uninhabited_breadth_counter_never_meets_the_default_floor() {
        // Not a claim of settlement -- merely that this crate ships SOME
        // usable, non-trivially-satisfied default per the corpus's ">=K
        // without fixing K" wording (a floor of 0 would always pass and
        // would not be a meaningful default).
        let breadth = ReceptionBreadth::new();
        assert!(!breadth.meets_floor(DEFAULT_RECEPTION_BREADTH_FLOOR));
    }

    #[test]
    fn default_floor_behaves_like_any_other_k_value() {
        let mut breadth = ReceptionBreadth::new();
        for i in 0..DEFAULT_RECEPTION_BREADTH_FLOOR {
            breadth.record_bay(format!("bay-{i}"));
        }
        assert!(breadth.meets_floor(DEFAULT_RECEPTION_BREADTH_FLOOR));
        assert!(!breadth.meets_floor(DEFAULT_RECEPTION_BREADTH_FLOOR + 1));
    }

    // ---- real-input-event integration ------------------------------------------

    #[test]
    fn breadth_is_populated_end_to_end_from_a_realistic_event_stream() {
        let mut breadth = ReceptionBreadth::new();
        let stream = [
            ev("bay-command", "pane-1"),
            ev("bay-dev", "pane-2"),
            ev("bay-command", "pane-3"),
            ev("bay-side", "pane-4"),
        ];
        for event in &stream {
            breadth.record(event).expect("every fixture event is well-formed");
        }
        assert_eq!(breadth.distinct_bay_count(), 3);
        assert!(breadth.meets_floor(3));
        assert!(!breadth.meets_floor(4));
    }
}
