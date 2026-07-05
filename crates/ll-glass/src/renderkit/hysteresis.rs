//! 3-sample hysteresis debounce (`DESIGN_P1.md` T1.2: "3-sample hysteresis
//! serialized"). A stable state only flips once 3 consecutive raw samples
//! unanimously agree, so a single flickering reading never paints a
//! transition. [`Hysteresis3`] is serde-serializable so a daemon can
//! persist/restore its debounce window across restarts without losing
//! continuity, and its raw window is readable so a downstream counter
//! (T1.8's fleeting-transition log) can observe sub-threshold transients
//! without reimplementing the debounce.

use serde::{Deserialize, Serialize};

/// The outcome of pushing one raw sample into a [`Hysteresis3`] window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HysteresisOutcome<T> {
    /// The stable state changed to the contained value (3 consecutive
    /// agreeing samples that differ from the prior stable state).
    Transitioned(T),
    /// The stable state is unchanged (it may still be `None`, or it may
    /// already equal the incoming samples).
    Holding,
    /// Not enough samples yet, or the window's samples do not unanimously
    /// agree — no stable-state change is committed.
    Pending,
}

impl<T> HysteresisOutcome<T> {
    /// Returns `true` if this outcome represents a committed state
    /// transition.
    #[must_use]
    pub fn is_transition(&self) -> bool {
        matches!(self, Self::Transitioned(_))
    }

    /// Returns `true` if the window has not yet settled (fewer than 3
    /// agreeing samples).
    #[must_use]
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// A 3-sample hysteresis (debounce) window over some comparable, cloneable
/// sample type `T` (e.g. [`crate::contract::AlarmPriority`] or
/// [`crate::renderkit::staleness::Staleness`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteresis3<T> {
    /// The last (up to) 3 raw samples pushed, oldest first. `None` slots
    /// mean the window has not yet been filled since construction/reset.
    window: [Option<T>; 3],
    /// The current stable (debounced) state, or `None` before the first
    /// unanimous window.
    stable: Option<T>,
}

impl<T> Default for Hysteresis3<T> {
    fn default() -> Self {
        Self {
            window: [None, None, None],
            stable: None,
        }
    }
}

impl<T: Clone + PartialEq> Hysteresis3<T> {
    /// Builds an empty hysteresis window with no stable state yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes one new raw sample, shifting the window and re-evaluating
    /// whether all 3 slots now unanimously agree.
    ///
    /// A window that unanimously agrees on a value equal to the current
    /// stable state returns [`HysteresisOutcome::Holding`] (not a
    /// transition — nothing changed). A window that unanimously agrees on
    /// a *new* value commits it and returns
    /// [`HysteresisOutcome::Transitioned`]. Any window that does not yet
    /// unanimously agree (including the first two pushes after
    /// construction/reset) returns [`HysteresisOutcome::Pending`].
    pub fn push(&mut self, sample: T) -> HysteresisOutcome<T> {
        let newest = sample.clone();
        self.window = [self.window[1].take(), self.window[2].take(), Some(sample)];
        let agrees = matches!(&self.window, [Some(a), Some(b), Some(c)] if a == b && b == c);
        if !agrees {
            return HysteresisOutcome::Pending;
        }
        let changed = self.stable.as_ref() != Some(&newest);
        self.stable = Some(newest.clone());
        if changed {
            HysteresisOutcome::Transitioned(newest)
        } else {
            HysteresisOutcome::Holding
        }
    }

    /// Returns the current stable (debounced) state, if any.
    #[must_use]
    pub fn stable(&self) -> Option<&T> {
        self.stable.as_ref()
    }

    /// Returns the raw 3-slot window (oldest first), for a downstream
    /// consumer (e.g. a fleeting-transition counter) that wants to inspect
    /// sub-threshold samples without recomputing them.
    #[must_use]
    pub fn raw_window(&self) -> &[Option<T>; 3] {
        &self.window
    }

    /// Returns `true` if the window has received at least 3 pushes since
    /// construction/reset (all slots filled, whether or not they agree).
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.window.iter().all(Option::is_some)
    }

    /// Clears the raw window (but keeps the last committed stable state)
    /// so a fresh run of samples must re-earn 3 consecutive agreements
    /// before anything can transition again.
    pub fn reset_window(&mut self) {
        self.window = [None, None, None];
    }
}

#[cfg(test)]
mod tests {
    use super::{Hysteresis3, HysteresisOutcome};
    use crate::contract::AlarmPriority;

    #[test]
    fn new_window_has_no_stable_state() {
        let window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        assert!(window.stable().is_none());
        assert!(!window.is_settled());
    }

    #[test]
    fn default_matches_new() {
        let a: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        let b: Hysteresis3<AlarmPriority> = Hysteresis3::default();
        assert_eq!(a, b);
    }

    #[test]
    fn first_two_pushes_are_pending() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        assert!(window.push(AlarmPriority::High).is_pending());
        assert!(window.push(AlarmPriority::High).is_pending());
    }

    #[test]
    fn third_agreeing_push_transitions() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::High);
        window.push(AlarmPriority::High);
        let outcome = window.push(AlarmPriority::High);
        assert_eq!(outcome, HysteresisOutcome::Transitioned(AlarmPriority::High));
        assert_eq!(window.stable(), Some(&AlarmPriority::High));
    }

    #[test]
    fn a_single_flicker_never_transitions() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Low);
        assert_eq!(window.stable(), Some(&AlarmPriority::Low));

        // One flickering High sample, surrounded by Low — the window is
        // [Low, Low, High] then [Low, High, Low]: neither is unanimous.
        let flicker = window.push(AlarmPriority::High);
        assert!(flicker.is_pending());
        assert_eq!(window.stable(), Some(&AlarmPriority::Low), "single flicker must not flip stable state");

        let after_flicker = window.push(AlarmPriority::Low);
        assert!(after_flicker.is_pending());
        assert_eq!(window.stable(), Some(&AlarmPriority::Low));
    }

    #[test]
    fn holding_when_new_sample_matches_existing_stable_state() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Medium);
        window.push(AlarmPriority::Medium);
        window.push(AlarmPriority::Medium);
        let outcome = window.push(AlarmPriority::Medium);
        assert_eq!(outcome, HysteresisOutcome::Holding);
    }

    #[test]
    fn three_consecutive_agreeing_samples_after_a_flicker_commits_transition() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Critical); // flicker, pending
        let outcome = window.push(AlarmPriority::Critical);
        let outcome2 = window.push(AlarmPriority::Critical);
        assert!(outcome.is_pending());
        assert_eq!(outcome2, HysteresisOutcome::Transitioned(AlarmPriority::Critical));
    }

    #[test]
    fn is_settled_true_once_three_pushes_occurred_even_if_not_unanimous() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::High);
        window.push(AlarmPriority::Low);
        assert!(window.is_settled());
        assert!(window.stable().is_none());
    }

    #[test]
    fn raw_window_reflects_the_last_three_samples_oldest_first() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Medium);
        window.push(AlarmPriority::High);
        let raw = window.raw_window();
        assert_eq!(raw[0], Some(AlarmPriority::Low));
        assert_eq!(raw[1], Some(AlarmPriority::Medium));
        assert_eq!(raw[2], Some(AlarmPriority::High));
    }

    #[test]
    fn reset_window_clears_raw_samples_but_keeps_stable_state() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::High);
        window.push(AlarmPriority::High);
        window.push(AlarmPriority::High);
        window.reset_window();
        assert!(window.raw_window().iter().all(Option::is_none));
        assert_eq!(window.stable(), Some(&AlarmPriority::High));
        assert!(!window.is_settled());
    }

    #[test]
    fn requires_three_fresh_agreements_after_reset_before_transitioning_again() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Low);
        window.push(AlarmPriority::Low);
        window.reset_window();
        assert!(window.push(AlarmPriority::High).is_pending());
        assert!(window.push(AlarmPriority::High).is_pending());
        let outcome = window.push(AlarmPriority::High);
        assert_eq!(outcome, HysteresisOutcome::Transitioned(AlarmPriority::High));
    }

    #[test]
    fn outcome_is_transition_and_is_pending_helpers() {
        assert!(HysteresisOutcome::Transitioned(AlarmPriority::Low).is_transition());
        assert!(!HysteresisOutcome::<AlarmPriority>::Holding.is_transition());
        assert!(!HysteresisOutcome::<AlarmPriority>::Pending.is_transition());
        assert!(HysteresisOutcome::<AlarmPriority>::Pending.is_pending());
        assert!(!HysteresisOutcome::<AlarmPriority>::Holding.is_pending());
    }

    #[test]
    fn json_round_trips_a_settled_window() {
        let mut window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        window.push(AlarmPriority::Critical);
        window.push(AlarmPriority::Critical);
        window.push(AlarmPriority::Critical);
        let json = serde_json::to_string(&window).expect("serialize");
        let back: Hysteresis3<AlarmPriority> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, window);
        assert_eq!(back.stable(), Some(&AlarmPriority::Critical));
    }

    #[test]
    fn json_round_trips_an_empty_window() {
        let window: Hysteresis3<AlarmPriority> = Hysteresis3::new();
        let json = serde_json::to_string(&window).expect("serialize");
        let back: Hysteresis3<AlarmPriority> = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, window);
    }

    #[test]
    fn generic_over_a_second_sample_type_staleness() {
        use crate::renderkit::staleness::Staleness;
        let mut window: Hysteresis3<Staleness> = Hysteresis3::new();
        window.push(Staleness::Stale);
        window.push(Staleness::Stale);
        let outcome = window.push(Staleness::Stale);
        assert_eq!(outcome, HysteresisOutcome::Transitioned(Staleness::Stale));
    }
}
