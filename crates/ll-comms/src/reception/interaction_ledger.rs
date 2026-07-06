//! The Interaction Ledger — sibling of [`crate::attention::AttentionLedger`]
//! (T3.6).
//!
//! [`InteractionLedger`] records, from real afferent input events
//! ([`Event`] shapes parsed by [`super::topic::ReceptionView`]), one
//! [`InteractionRow`] per `target`: accumulated `dwell` time, an
//! `ignore_rate`, an `act_vs_clear` split, and a bounded `saturation`
//! reading. [`InteractionLedger::act_rate`] plus
//! [`InteractionLedger::act_rate_alarm`] implement the "act-rate ~= 0"
//! auto-flag: a target that is engaged with (acted on or cleared) but whose
//! action share sits at (or near) zero is flagged for re-rationalisation —
//! an alarm, never a mutation of the observed surface.

use ll_protocol::Event;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::topic::{InteractionKind, ReceptionError, ReceptionView};

/// The default per-target event-count denominator [`InteractionLedger::saturation`]
/// normalizes against when no explicit capacity is supplied via
/// [`InteractionLedger::with_capacity`]. Not a settled constant — a
/// starting point every caller can override.
pub const DEFAULT_SATURATION_CAPACITY: u64 = 20;

/// The "act-rate ~= 0" auto-flag threshold: a target with at least one
/// act/clear decision whose [`InteractionLedger::act_rate`] is at or below
/// this value is flagged by [`InteractionLedger::act_rate_alarm`] for
/// re-rationalisation. Documented default, not a claim that `0.05` is the
/// settled corpus value — the corpus states "act-rate ~= 0" without fixing
/// a numeric epsilon.
pub const ACT_RATE_ALARM_EPSILON: f64 = 0.05;

/// Computes `numerator / denominator` as a bounded ratio, or `0.0` if
/// `denominator` is zero.
///
/// Event counts realistically never approach `2^53` (an inconceivable
/// interaction volume), so the `u64 -> f64` conversion below is lossless in
/// every reachable case — the same reasoning `ll-loom`'s
/// `capsule_decay::remaining_fraction` applies to TTL millisecond
/// durations.
#[allow(clippy::cast_precision_loss)]
fn ratio(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

/// One target's accumulated interaction accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InteractionRow {
    /// Total accumulated dwell time, in milliseconds, across every
    /// [`InteractionKind::Dwell`] event recorded for this target.
    pub dwell_ms: u64,
    /// Count of [`InteractionKind::Act`] events recorded for this target.
    pub act_count: u64,
    /// Count of [`InteractionKind::Clear`] events recorded for this target.
    pub clear_count: u64,
    /// Count of [`InteractionKind::Ignore`] events recorded for this
    /// target.
    pub ignore_count: u64,
    /// Total count of every event recorded for this target, of any
    /// [`InteractionKind`] (the saturation denominator's numerator).
    pub total_events: u64,
}

impl InteractionRow {
    fn empty() -> Self {
        Self {
            dwell_ms: 0,
            act_count: 0,
            clear_count: 0,
            ignore_count: 0,
            total_events: 0,
        }
    }

    /// Total engagement-decision events (`act` + `clear` + `ignore`,
    /// excluding pure [`InteractionKind::Dwell`] presence signals) recorded
    /// for this target — the [`InteractionLedger::ignore_rate`] denominator.
    #[must_use]
    pub fn engagement_count(&self) -> u64 {
        self.act_count + self.clear_count + self.ignore_count
    }

    /// Applies one observed `view` to this row's counters.
    ///
    /// Every accumulation uses `saturating_add`, not `+=`: an unchecked
    /// `u64` add wraps in release builds, so a hostile/extreme
    /// `dwell_ms` value (or, in principle, an implausibly long-running
    /// counter) could roll an accumulated total back to a small number and
    /// falsify reception metrics (telemetry-integrity, not a memory-safety
    /// break). Saturating at `u64::MAX` instead means an extreme input caps
    /// out rather than silently wrapping.
    fn apply(&mut self, view: &ReceptionView) {
        self.total_events = self.total_events.saturating_add(1);
        match view.kind {
            InteractionKind::Dwell => self.dwell_ms = self.dwell_ms.saturating_add(view.dwell_ms),
            InteractionKind::Act => self.act_count = self.act_count.saturating_add(1),
            InteractionKind::Clear => self.clear_count = self.clear_count.saturating_add(1),
            InteractionKind::Ignore => self.ignore_count = self.ignore_count.saturating_add(1),
        }
    }
}

/// A named [`InteractionRow`] as returned by [`InteractionLedger::rows`],
/// preserving the target the row belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NamedInteractionRow {
    /// The target this row tracks.
    pub target: String,
    /// The row's accumulated counters.
    #[serde(flatten)]
    pub row: InteractionRow,
}

/// The in-memory Interaction Ledger: one [`InteractionRow`] per `target`,
/// keyed by first-insertion order, populated from real afferent input
/// [`Event`]s via [`Self::record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionLedger {
    targets: Vec<String>,
    rows: Vec<InteractionRow>,
    saturation_capacity: u64,
}

impl Default for InteractionLedger {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_SATURATION_CAPACITY)
    }
}

impl InteractionLedger {
    /// Builds a new, empty ledger using [`DEFAULT_SATURATION_CAPACITY`] as
    /// its saturation denominator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds a new, empty ledger with an explicit saturation `capacity`
    /// (the per-target event count [`Self::saturation`] treats as fully
    /// saturated, `1.0`). `capacity` is clamped to at least `1` to avoid a
    /// division by zero — passing `0` behaves identically to passing `1`.
    #[must_use]
    pub fn with_capacity(capacity: u64) -> Self {
        Self {
            targets: Vec::new(),
            rows: Vec::new(),
            saturation_capacity: capacity.max(1),
        }
    }

    /// Returns the saturation capacity this ledger normalizes against.
    #[must_use]
    pub fn saturation_capacity(&self) -> u64 {
        self.saturation_capacity
    }

    fn index_of(&self, target: &str) -> Option<usize> {
        self.targets.iter().position(|t| t == target)
    }

    fn row_mut_or_insert(&mut self, target: &str) -> &mut InteractionRow {
        if let Some(index) = self.index_of(target) {
            return &mut self.rows[index];
        }
        self.targets.push(target.to_string());
        self.rows.push(InteractionRow::empty());
        let last = self.rows.len() - 1;
        &mut self.rows[last]
    }

    /// Records one afferent input `event` into this ledger: parses its
    /// payload via [`ReceptionView::from_event`] and applies it to the row
    /// for `event`'s target (inserting a fresh row on first observation).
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

    /// Records an already-parsed [`ReceptionView`] directly (for callers
    /// that parsed the event themselves, e.g. [`super::breadth`] sharing a
    /// single parse across both this ledger and a
    /// [`super::breadth::ReceptionBreadth`]).
    pub fn record_view(&mut self, view: &ReceptionView) {
        self.row_mut_or_insert(&view.target).apply(view);
    }

    /// Looks up the row for `target`.
    #[must_use]
    pub fn row(&self, target: &str) -> Option<&InteractionRow> {
        self.index_of(target).map(|index| &self.rows[index])
    }

    /// Returns every row in this ledger, paired with its target, in
    /// first-insertion order.
    #[must_use]
    pub fn rows(&self) -> Vec<NamedInteractionRow> {
        self.targets
            .iter()
            .zip(self.rows.iter())
            .map(|(target, row)| NamedInteractionRow {
                target: target.clone(),
                row: *row,
            })
            .collect()
    }

    /// Returns every distinct target this ledger has observed, in
    /// first-insertion order.
    #[must_use]
    pub fn targets(&self) -> &[String] {
        &self.targets
    }

    /// Total accumulated dwell time (ms) for `target`; `0` for an unknown
    /// target.
    #[must_use]
    pub fn dwell_ms(&self, target: &str) -> u64 {
        self.row(target).map_or(0, |row| row.dwell_ms)
    }

    /// The ignore-rate for `target`: `ignore_count / engagement_count`, or
    /// `0.0` if `target` has recorded no engagement-decision events (an
    /// unknown target, or one seen only via `dwell`).
    #[must_use]
    pub fn ignore_rate(&self, target: &str) -> f64 {
        self.row(target)
            .map_or(0.0, |row| ratio(row.ignore_count, row.engagement_count()))
    }

    /// The act-rate for `target`: `act_count / (act_count + clear_count)`,
    /// or `0.0` if `target` has recorded neither an `act` nor a `clear`
    /// event. This is the accessor [`Self::act_rate_alarm`]'s "act-rate ~= 0"
    /// auto-flag reads.
    #[must_use]
    pub fn act_rate(&self, target: &str) -> f64 {
        self.row(target)
            .map_or(0.0, |row| ratio(row.act_count, row.act_count + row.clear_count))
    }

    /// The bounded `[0.0, 1.0]` saturation reading for `target`:
    /// `total_events / saturation_capacity`, capped at `1.0`. `0.0` for an
    /// unknown target.
    #[must_use]
    pub fn saturation(&self, target: &str) -> f64 {
        self.row(target)
            .map_or(0.0, |row| ratio(row.total_events, self.saturation_capacity).min(1.0))
    }

    /// Returns `true` if `target` should be auto-flagged for
    /// re-rationalisation: it has recorded at least one act-or-clear
    /// decision, and its [`Self::act_rate`] sits at or below
    /// [`ACT_RATE_ALARM_EPSILON`] ("act-rate ~= 0"). A target with zero
    /// act-or-clear observations (never engaged at all — e.g. only
    /// `dwell`/`ignore` events, or entirely unknown) is never flagged: the
    /// alarm distinguishes "engaged but never acted on" from "never
    /// engaged", which is not the same failure mode.
    #[must_use]
    pub fn act_rate_alarm(&self, target: &str) -> bool {
        self.row(target).is_some_and(|row| {
            let denom = row.act_count + row.clear_count;
            denom > 0 && self.act_rate(target) <= ACT_RATE_ALARM_EPSILON
        })
    }

    /// Returns every target for which [`Self::act_rate_alarm`] is `true`,
    /// in first-insertion order.
    #[must_use]
    pub fn flagged_targets(&self) -> Vec<String> {
        self.targets
            .iter()
            .filter(|target| self.act_rate_alarm(target))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{InteractionLedger, ACT_RATE_ALARM_EPSILON, DEFAULT_SATURATION_CAPACITY};
    use crate::reception::topic::{InteractionKind, ReceptionError, ReceptionView, RECEPTION_TOPIC};
    use ll_protocol::Event;

    fn ev(bay_id: &str, target: &str, kind: &str, dwell_ms: u64) -> Event {
        Event::new(
            RECEPTION_TOPIC,
            1,
            json!({"bay_id": bay_id, "target": target, "kind": kind, "dwell_ms": dwell_ms}),
        )
    }

    // ---- construction -----------------------------------------------------

    #[test]
    fn new_ledger_is_empty() {
        let ledger = InteractionLedger::new();
        assert!(ledger.targets().is_empty());
        assert!(ledger.rows().is_empty());
    }

    #[test]
    fn default_ledger_uses_default_saturation_capacity() {
        let ledger = InteractionLedger::default();
        assert_eq!(ledger.saturation_capacity(), DEFAULT_SATURATION_CAPACITY);
    }

    #[test]
    fn with_capacity_sets_the_supplied_capacity() {
        let ledger = InteractionLedger::with_capacity(5);
        assert_eq!(ledger.saturation_capacity(), 5);
    }

    #[test]
    fn with_capacity_zero_clamps_to_one() {
        let ledger = InteractionLedger::with_capacity(0);
        assert_eq!(ledger.saturation_capacity(), 1);
    }

    // ---- record(): parsing + row insertion --------------------------------

    #[test]
    fn record_inserts_a_new_row_for_a_first_seen_target() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("record succeeds");
        assert_eq!(ledger.targets(), &["t1".to_string()]);
    }

    #[test]
    fn record_propagates_malformed_payload_errors() {
        let mut ledger = InteractionLedger::new();
        let bad = Event::new(RECEPTION_TOPIC, 1, json!({"bad": "shape"}));
        let err = ledger.record(&bad).expect_err("must fail");
        assert!(matches!(err, ReceptionError::MalformedPayload(_)));
    }

    #[test]
    fn record_does_not_grow_ledger_on_parse_failure() {
        let mut ledger = InteractionLedger::new();
        let bad = Event::new(RECEPTION_TOPIC, 1, json!(null));
        let _ = ledger.record(&bad);
        assert!(ledger.targets().is_empty());
    }

    #[test]
    fn record_upserts_the_same_target_in_place() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        assert_eq!(ledger.targets().len(), 1);
        assert_eq!(ledger.row("t1").expect("present").act_count, 2);
    }

    #[test]
    fn record_preserves_first_insertion_order_across_targets() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t2", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        assert_eq!(ledger.targets(), &["t1".to_string(), "t2".to_string()]);
    }

    #[test]
    fn record_view_applies_a_preparsed_view_directly() {
        let mut ledger = InteractionLedger::new();
        let view = ReceptionView::new("b1", "t1", InteractionKind::Dwell, 42);
        ledger.record_view(&view);
        assert_eq!(ledger.dwell_ms("t1"), 42);
    }

    // ---- dwell accounting ---------------------------------------------------

    #[test]
    fn dwell_accumulates_across_multiple_dwell_events() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "dwell", 100)).expect("ok");
        ledger.record(&ev("b1", "t1", "dwell", 250)).expect("ok");
        assert_eq!(ledger.dwell_ms("t1"), 350);
    }

    #[test]
    fn dwell_is_zero_for_unknown_target() {
        let ledger = InteractionLedger::new();
        assert_eq!(ledger.dwell_ms("nope"), 0);
    }

    #[test]
    fn dwell_is_unaffected_by_act_or_clear_events() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "dwell", 100)).expect("ok");
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        assert_eq!(ledger.dwell_ms("t1"), 100);
    }

    #[test]
    fn dwell_accumulation_saturates_instead_of_wrapping_at_u64_max() {
        // A hostile/extreme dwell_ms value near u64::MAX followed by any
        // further positive dwell must saturate at u64::MAX, never wrap
        // around to a small number (which would falsify the metric).
        let mut ledger = InteractionLedger::new();
        ledger.record_view(&ReceptionView::new("b1", "t1", InteractionKind::Dwell, u64::MAX));
        ledger.record_view(&ReceptionView::new("b1", "t1", InteractionKind::Dwell, 1));
        assert_eq!(ledger.dwell_ms("t1"), u64::MAX, "dwell accumulation must saturate, never wrap");
    }

    #[test]
    fn interaction_row_counters_saturate_instead_of_wrapping_at_u64_max() {
        // Exercises InteractionRow::apply directly at the u64::MAX boundary
        // for every counter it accumulates (total_events, act_count) --
        // proving `saturating_add` closes the wraparound for the
        // once-per-event counters too, without needing an infeasible
        // 2^64-iteration loop.
        let mut row = super::InteractionRow {
            dwell_ms: 0,
            act_count: u64::MAX,
            clear_count: 0,
            ignore_count: 0,
            total_events: u64::MAX,
        };
        let view = ReceptionView::new("b1", "t1", InteractionKind::Act, 0);
        row.apply(&view);
        assert_eq!(row.act_count, u64::MAX, "act_count must saturate rather than wrap to 0");
        assert_eq!(row.total_events, u64::MAX, "total_events must saturate rather than wrap to 0");
    }

    // ---- ignore-rate ---------------------------------------------------------

    #[test]
    fn ignore_rate_is_zero_with_no_engagement_events() {
        let ledger = InteractionLedger::new();
        assert!(ledger.ignore_rate("nope").abs() < f64::EPSILON);
    }

    #[test]
    fn ignore_rate_is_zero_when_only_dwell_events_recorded() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "dwell", 10)).expect("ok");
        assert!(ledger.ignore_rate("t1").abs() < f64::EPSILON);
    }

    #[test]
    fn ignore_rate_is_one_when_every_engagement_is_ignored() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        assert!((ledger.ignore_rate("t1") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn ignore_rate_is_a_proper_fraction_of_mixed_engagement() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        assert!((ledger.ignore_rate("t1") - 0.5).abs() < f64::EPSILON);
    }

    // ---- act-vs-clear (act_rate) ----------------------------------------------

    #[test]
    fn act_rate_is_zero_with_no_act_or_clear_events() {
        let ledger = InteractionLedger::new();
        assert!(ledger.act_rate("nope").abs() < f64::EPSILON);
    }

    #[test]
    fn act_rate_is_one_when_every_decision_is_act() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        assert!((ledger.act_rate("t1") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn act_rate_is_zero_when_every_decision_is_clear() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        assert!(ledger.act_rate("t1").abs() < f64::EPSILON);
    }

    #[test]
    fn act_rate_is_a_proper_fraction_of_mixed_act_and_clear() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        assert!((ledger.act_rate("t1") - 0.25).abs() < f64::EPSILON);
    }

    #[test]
    fn act_rate_ignores_ignore_and_dwell_events_in_its_denominator() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "dwell", 500)).expect("ok");
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        assert!((ledger.act_rate("t1") - 1.0).abs() < f64::EPSILON);
    }

    // ---- saturation -----------------------------------------------------------

    #[test]
    fn saturation_is_zero_for_unknown_target() {
        let ledger = InteractionLedger::new();
        assert!(ledger.saturation("nope").abs() < f64::EPSILON);
    }

    #[test]
    fn saturation_grows_with_total_event_volume() {
        let mut ledger = InteractionLedger::with_capacity(4);
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        assert!((ledger.saturation("t1") - 0.25).abs() < f64::EPSILON);
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        assert!((ledger.saturation("t1") - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn saturation_caps_at_one_beyond_capacity() {
        let mut ledger = InteractionLedger::with_capacity(2);
        for _ in 0..10 {
            ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        }
        assert!((ledger.saturation("t1") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn saturation_counts_every_kind_including_dwell() {
        let mut ledger = InteractionLedger::with_capacity(3);
        ledger.record(&ev("b1", "t1", "dwell", 1)).expect("ok");
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        assert!((ledger.saturation("t1") - (2.0 / 3.0)).abs() < f64::EPSILON);
    }

    // ---- act-rate ~= 0 auto-flag ------------------------------------------------

    #[test]
    fn act_rate_alarm_false_for_unknown_target() {
        let ledger = InteractionLedger::new();
        assert!(!ledger.act_rate_alarm("nope"));
    }

    #[test]
    fn act_rate_alarm_false_when_never_engaged_at_all() {
        // Only dwell/ignore, never an act-or-clear decision: this must NOT
        // be conflated with "engaged but never acts".
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "dwell", 10)).expect("ok");
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        assert!(!ledger.act_rate_alarm("t1"));
    }

    #[test]
    fn act_rate_alarm_fires_when_act_rate_is_exactly_zero() {
        let mut ledger = InteractionLedger::new();
        for _ in 0..5 {
            ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        }
        assert!(ledger.act_rate_alarm("t1"));
    }

    #[test]
    fn act_rate_alarm_fires_when_act_rate_is_at_the_epsilon_boundary() {
        // 1 act out of 20 decisions => act_rate = 0.05 == ACT_RATE_ALARM_EPSILON.
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        for _ in 0..19 {
            ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        }
        assert!((ledger.act_rate("t1") - ACT_RATE_ALARM_EPSILON).abs() < 1e-9);
        assert!(ledger.act_rate_alarm("t1"));
    }

    #[test]
    fn act_rate_alarm_does_not_fire_comfortably_above_epsilon() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        assert!((ledger.act_rate("t1") - 0.5).abs() < f64::EPSILON);
        assert!(!ledger.act_rate_alarm("t1"));
    }

    #[test]
    fn flagged_targets_is_empty_for_a_fresh_ledger() {
        let ledger = InteractionLedger::new();
        assert!(ledger.flagged_targets().is_empty());
    }

    #[test]
    fn flagged_targets_lists_only_alarmed_targets_in_insertion_order() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "healthy", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "flagged-1", "clear", 0)).expect("ok");
        ledger.record(&ev("b1", "flagged-2", "clear", 0)).expect("ok");
        assert_eq!(ledger.flagged_targets(), vec!["flagged-1".to_string(), "flagged-2".to_string()]);
    }

    // ---- rows() / row() -----------------------------------------------------

    #[test]
    fn row_returns_none_for_unknown_target() {
        let ledger = InteractionLedger::new();
        assert!(ledger.row("nope").is_none());
    }

    #[test]
    fn rows_mirrors_targets_in_order_with_correct_counters() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t2", "clear", 0)).expect("ok");
        let rows = ledger.rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].target, "t1");
        assert_eq!(rows[0].row.act_count, 1);
        assert_eq!(rows[1].target, "t2");
        assert_eq!(rows[1].row.clear_count, 1);
    }

    #[test]
    fn engagement_count_sums_act_clear_and_ignore_only() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "clear", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "ignore", 0)).expect("ok");
        ledger.record(&ev("b1", "t1", "dwell", 100)).expect("ok");
        assert_eq!(ledger.row("t1").expect("present").engagement_count(), 3);
    }

    // ---- serde/schema ---------------------------------------------------------

    #[test]
    fn named_interaction_row_json_roundtrips() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        let rows = ledger.rows();
        let json = serde_json::to_string(&rows[0]).expect("serialize");
        let back: super::NamedInteractionRow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, rows[0]);
    }

    #[test]
    fn named_interaction_row_json_flattens_row_fields() {
        let mut ledger = InteractionLedger::new();
        ledger.record(&ev("b1", "t1", "act", 0)).expect("ok");
        let value = serde_json::to_value(&ledger.rows()[0]).expect("serialize");
        let object = value.as_object().expect("object");
        for key in ["target", "dwell_ms", "act_count", "clear_count", "ignore_count", "total_events"] {
            assert!(object.contains_key(key), "missing key '{key}'");
        }
    }

    // ---- real-input-event integration (acceptance: "populated from real input events") ----

    #[test]
    fn ledger_is_populated_end_to_end_from_a_realistic_event_stream() {
        let mut ledger = InteractionLedger::new();
        let stream = [
            ev("bay-command", "pane-1", "dwell", 1200),
            ev("bay-command", "pane-1", "act", 0),
            ev("bay-dev", "pane-2", "ignore", 0),
            ev("bay-dev", "pane-2", "ignore", 0),
            ev("bay-dev", "pane-2", "clear", 0),
        ];
        for event in &stream {
            ledger.record(event).expect("every fixture event is well-formed");
        }
        assert_eq!(ledger.dwell_ms("pane-1"), 1200);
        assert!((ledger.act_rate("pane-1") - 1.0).abs() < f64::EPSILON);
        assert!((ledger.ignore_rate("pane-2") - (2.0 / 3.0)).abs() < f64::EPSILON);
        assert!(ledger.act_rate_alarm("pane-2"), "pane-2 acted 0 of 1 decisions -> alarm");
    }
}
