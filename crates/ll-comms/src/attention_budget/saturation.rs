//! T3.7 fills this module: the operator-saturation alarm.
//!
//! Planned surface (see `DESIGN_P3.md` §T3.7):
//! - `SaturationAlarm` — trips when aggregate attention load exceeds the
//!   budget. Acceptance: an aggregate-load FLOOD fixture (66 in-budget
//!   indications) trips the saturation alarm. Fail-closed: an unknown/over-
//!   budget load never renders "calm".

use crate::attention_budget::load::{AttentionLoad, LoadBudget};

/// The result of evaluating aggregate attention load against a load budget.
///
/// Fail-closed: [`Self::is_calm`] returns `true` for exactly one variant
/// ([`Self::Calm`]) — [`Self::Unknown`] (the alarm has not yet been
/// evaluated) and [`Self::Tripped`] both read as **not calm**. "We don't
/// know yet" is never treated as "all clear".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SaturationState {
    /// Aggregate load is strictly within budget capacity: no saturation.
    Calm,
    /// Aggregate load has met or exceeded budget capacity: the alarm has
    /// tripped.
    Tripped,
    /// The alarm has not yet been evaluated (or its inputs were
    /// indeterminate). The fail-closed default (see [`Self::default`]).
    Unknown,
}

impl Default for SaturationState {
    /// Fail-closed default: an unconstructed state is [`Self::Unknown`],
    /// never [`Self::Calm`].
    fn default() -> Self {
        Self::Unknown
    }
}

impl SaturationState {
    /// Returns `true` only for [`Self::Calm`].
    #[must_use]
    pub fn is_calm(self) -> bool {
        matches!(self, Self::Calm)
    }

    /// Returns `true` only for [`Self::Tripped`].
    #[must_use]
    pub fn is_tripped(self) -> bool {
        matches!(self, Self::Tripped)
    }
}

/// A latching operator-saturation alarm: once [`Self::record`] trips it, a
/// later in-budget reading does not silently clear it back to calm — only
/// an explicit [`Self::acknowledge`] can (an operator has to actually
/// notice and clear it, mirroring a physical annunciator panel).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaturationAlarm {
    state: SaturationState,
}

impl Default for SaturationAlarm {
    fn default() -> Self {
        Self::new()
    }
}

impl SaturationAlarm {
    /// Builds a new alarm in the fail-closed [`SaturationState::Unknown`]
    /// starting state (never [`SaturationState::Calm`] before a first
    /// [`Self::record`]).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: SaturationState::default(),
        }
    }

    /// Returns this alarm's current latched state.
    #[must_use]
    pub fn state(&self) -> SaturationState {
        self.state
    }

    /// Returns `true` if this alarm is currently tripped.
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        self.state.is_tripped()
    }

    /// Evaluates `load` against `budget` via [`evaluate`], latches this
    /// alarm's state accordingly, and returns the resulting
    /// [`SaturationState`].
    ///
    /// Latching: once tripped, a subsequent in-budget reading keeps the
    /// alarm at [`SaturationState::Tripped`] (it does not silently
    /// self-clear — see [`Self::acknowledge`]).
    pub fn record(&mut self, load: &AttentionLoad, budget: &LoadBudget) -> SaturationState {
        let evaluated = evaluate(load, budget);
        self.state = if evaluated.is_tripped() || self.state.is_tripped() {
            SaturationState::Tripped
        } else {
            evaluated
        };
        self.state
    }

    /// Explicitly clears a tripped alarm back to [`SaturationState::Calm`]
    /// (an operator acknowledgment). A no-op if the alarm was not tripped.
    pub fn acknowledge(&mut self) {
        if self.state.is_tripped() {
            self.state = SaturationState::Calm;
        }
    }
}

/// Evaluates `load` against `budget`: [`SaturationState::Tripped`] once
/// aggregate load meets or exceeds budget capacity
/// ([`AttentionLoad::is_over`]), [`SaturationState::Calm`] otherwise.
///
/// This is a **pure** read — it never mutates `load`/`budget` and never
/// latches (see [`SaturationAlarm::record`] for the latching, stateful
/// counterpart the acceptance fixture drives). Fail-closed: an over-budget
/// load can never evaluate to [`SaturationState::Calm`] (see
/// [`AttentionLoad::is_over`]'s own "at capacity counts as over" rule).
#[must_use]
pub fn evaluate(load: &AttentionLoad, budget: &LoadBudget) -> SaturationState {
    if load.total() >= budget.capacity() {
        SaturationState::Tripped
    } else {
        SaturationState::Calm
    }
}

#[cfg(test)]
mod tests {
    use super::{evaluate, SaturationAlarm, SaturationState};
    use crate::attention::{AttentionLedger, AttentionRow, Priority};
    use crate::attention_budget::load::{AttentionLoad, LoadBudget};

    fn load_with_n_pending(n: usize, capacity: usize) -> AttentionLoad {
        let mut ledger = AttentionLedger::new();
        for i in 0..n {
            ledger.insert(AttentionRow::new(format!("pane-{i}"), "bay-flood", Priority::Warn, false, false));
        }
        AttentionLoad::aggregate(&ledger, LoadBudget::new(capacity))
    }

    // ---- evaluate(): pure comparisons -------------------------------------------

    #[test]
    fn evaluate_is_calm_when_under_budget() {
        let load = load_with_n_pending(3, 10);
        let budget = LoadBudget::new(10);
        assert_eq!(evaluate(&load, &budget), SaturationState::Calm);
    }

    #[test]
    fn evaluate_is_tripped_when_exactly_at_capacity() {
        let load = load_with_n_pending(10, 10);
        let budget = LoadBudget::new(10);
        assert_eq!(evaluate(&load, &budget), SaturationState::Tripped);
    }

    #[test]
    fn evaluate_is_tripped_when_over_capacity() {
        let load = load_with_n_pending(15, 10);
        let budget = LoadBudget::new(10);
        assert_eq!(evaluate(&load, &budget), SaturationState::Tripped);
    }

    #[test]
    fn evaluate_never_renders_calm_for_an_over_budget_load() {
        let load = load_with_n_pending(66, 50);
        let budget = LoadBudget::new(50);
        assert_ne!(evaluate(&load, &budget), SaturationState::Calm);
    }

    #[test]
    fn evaluate_is_pure_and_repeatable() {
        let load = load_with_n_pending(5, 10);
        let budget = LoadBudget::new(10);
        assert_eq!(evaluate(&load, &budget), evaluate(&load, &budget));
    }

    // ---- the 66-indication FLOOD fixture (task acceptance a) --------------------

    #[test]
    fn flood_fixture_66_in_budget_indications_trips_the_saturation_alarm() {
        let load = load_with_n_pending(66, 50);
        let budget = LoadBudget::new(50);
        assert_eq!(evaluate(&load, &budget), SaturationState::Tripped);
    }

    // ---- SaturationState ---------------------------------------------------------

    #[test]
    fn is_calm_true_only_for_calm() {
        assert!(SaturationState::Calm.is_calm());
        assert!(!SaturationState::Tripped.is_calm());
        assert!(!SaturationState::Unknown.is_calm());
    }

    #[test]
    fn is_tripped_true_only_for_tripped() {
        assert!(SaturationState::Tripped.is_tripped());
        assert!(!SaturationState::Calm.is_tripped());
        assert!(!SaturationState::Unknown.is_tripped());
    }

    #[test]
    fn default_state_is_unknown() {
        assert_eq!(SaturationState::default(), SaturationState::Unknown);
    }

    #[test]
    fn unknown_state_is_never_calm() {
        assert!(!SaturationState::default().is_calm());
    }

    // ---- SaturationAlarm: construction ---------------------------------------------

    #[test]
    fn new_alarm_starts_unknown() {
        let alarm = SaturationAlarm::new();
        assert_eq!(alarm.state(), SaturationState::Unknown);
    }

    #[test]
    fn new_alarm_is_not_calm_before_first_evaluation() {
        let alarm = SaturationAlarm::new();
        assert!(!alarm.state().is_calm());
    }

    #[test]
    fn default_alarm_matches_new() {
        assert_eq!(SaturationAlarm::default(), SaturationAlarm::new());
    }

    // ---- SaturationAlarm::record: latching -----------------------------------------

    #[test]
    fn record_becomes_calm_when_under_budget() {
        let mut alarm = SaturationAlarm::new();
        let load = load_with_n_pending(2, 10);
        let budget = LoadBudget::new(10);
        assert_eq!(alarm.record(&load, &budget), SaturationState::Calm);
    }

    #[test]
    fn record_becomes_tripped_when_over_budget() {
        let mut alarm = SaturationAlarm::new();
        let load = load_with_n_pending(20, 10);
        let budget = LoadBudget::new(10);
        assert_eq!(alarm.record(&load, &budget), SaturationState::Tripped);
        assert!(alarm.is_tripped());
    }

    #[test]
    fn record_latches_tripped_across_a_later_in_budget_reading() {
        let mut alarm = SaturationAlarm::new();
        let over = load_with_n_pending(20, 10);
        let under = load_with_n_pending(1, 10);
        let budget = LoadBudget::new(10);
        alarm.record(&over, &budget);
        assert!(alarm.is_tripped());
        let after = alarm.record(&under, &budget);
        assert_eq!(
            after,
            SaturationState::Tripped,
            "a later in-budget reading must not silently clear a tripped alarm"
        );
    }

    #[test]
    fn acknowledge_clears_a_tripped_alarm_to_calm() {
        let mut alarm = SaturationAlarm::new();
        let over = load_with_n_pending(20, 10);
        let budget = LoadBudget::new(10);
        alarm.record(&over, &budget);
        assert!(alarm.is_tripped());
        alarm.acknowledge();
        assert_eq!(alarm.state(), SaturationState::Calm);
    }

    #[test]
    fn acknowledge_is_a_no_op_when_not_tripped() {
        let mut alarm = SaturationAlarm::new();
        alarm.acknowledge();
        assert_eq!(alarm.state(), SaturationState::Unknown, "acknowledge only clears TRIPPED, not UNKNOWN");
    }

    #[test]
    fn acknowledged_alarm_can_trip_again_on_a_fresh_over_budget_reading() {
        let mut alarm = SaturationAlarm::new();
        let over = load_with_n_pending(20, 10);
        let budget = LoadBudget::new(10);
        alarm.record(&over, &budget);
        alarm.acknowledge();
        assert_eq!(alarm.state(), SaturationState::Calm);
        alarm.record(&over, &budget);
        assert!(alarm.is_tripped());
    }

    #[test]
    fn state_accessor_matches_last_record_result() {
        let mut alarm = SaturationAlarm::new();
        let load = load_with_n_pending(2, 10);
        let budget = LoadBudget::new(10);
        let returned = alarm.record(&load, &budget);
        assert_eq!(alarm.state(), returned);
    }
}
