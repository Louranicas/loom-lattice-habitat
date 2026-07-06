//! T3.7 fills this module: the aging hand-signal (✋) escalation.
//!
//! Planned surface (see `DESIGN_P3.md` §T3.7):
//! - `HandSignal` + `escalate(now, signals) ` — an aged ✋ (a raised
//!   hand-signal that has waited past a threshold) escalates its priority
//!   (reads `crate::attention::Priority`). Real-clock fail-safe: absent/
//!   unreadable clock => age NOTHING (never fabricate elapsed time).
//! - Acceptance: an aged ✋ escalates priority.
//!
//! ## The tick-clock scar (load-bearing law)
//!
//! [`escalate`] takes `now: Option<u64>` rather than assuming a wall clock
//! is readable, and **absent clock => fail-safe: age nothing**. This
//! mirrors, deliberately, the `injection.db causal_chain` incident this
//! workspace already carries scar tissue for
//! (`reference_injection_causal_chain_tick_clock_bug.md`) and the identical
//! `ll_loom::capsule_decay` `Clock`-seam precedent: `ll-comms` stays
//! IO-free (it never reads a wall clock itself); the daemon/CLI layer that
//! actually has wall-clock access is responsible for supplying `now` (or
//! `None` when it cannot read one).
//!
//! ## Escalation is a ratchet, defined absolutely from elapsed age
//!
//! [`escalate`] recomputes each signal's age-derived priority tier fresh
//! from `now - raised_at` on every call and only ever raises a signal's
//! priority (never lowers it). Because the target tier is recomputed
//! absolutely from elapsed time rather than bumped one level per call,
//! calling [`escalate`] twice with the same `now` and unchanged signals is
//! idempotent — unlike a "bump one level per call" design, which would keep
//! escalating on repeated calls at a fixed clock reading.

use crate::attention::Priority;

/// Age threshold (milliseconds since [`HandSignal::raised_at`]) at or past
/// which [`escalate`] ratchets a signal at least to [`Priority::Notice`].
pub const NOTICE_AGE_THRESHOLD_MS: u64 = 60_000;

/// Age threshold (milliseconds since [`HandSignal::raised_at`]) at or past
/// which [`escalate`] ratchets a signal at least to [`Priority::Warn`].
pub const WARN_AGE_THRESHOLD_MS: u64 = 300_000;

/// Age threshold (milliseconds since [`HandSignal::raised_at`]) at or past
/// which [`escalate`] ratchets a signal to [`Priority::Alarm`].
pub const ALARM_AGE_THRESHOLD_MS: u64 = 900_000;

// Compile-time guarantee (not a runtime test): the three tiers stay
// strictly ascending forever, however these constants are ever edited.
const _: () = assert!(NOTICE_AGE_THRESHOLD_MS < WARN_AGE_THRESHOLD_MS);
const _: () = assert!(WARN_AGE_THRESHOLD_MS < ALARM_AGE_THRESHOLD_MS);

/// A raised hand-signal (✋): a human explicitly asked for attention at
/// `raised_at`, and it is currently sitting at `priority`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandSignal {
    /// Milliseconds since the Unix epoch (or any consistent origin — see
    /// [`escalate`]'s fail-safe clock handling) at which this hand-signal
    /// was raised.
    pub raised_at: u64,
    /// This hand-signal's current priority.
    pub priority: Priority,
}

impl HandSignal {
    /// Builds a new hand-signal raised at `raised_at` with `priority`.
    #[must_use]
    pub fn new(raised_at: u64, priority: Priority) -> Self {
        Self { raised_at, priority }
    }
}

/// Returns the age-derived priority tier for `elapsed_ms` (time since a
/// signal was raised): [`Priority::Info`] below
/// [`NOTICE_AGE_THRESHOLD_MS`], rising through [`Priority::Notice`] and
/// [`Priority::Warn`] to [`Priority::Alarm`] at or past
/// [`ALARM_AGE_THRESHOLD_MS`].
#[must_use]
fn age_derived_priority(elapsed_ms: u64) -> Priority {
    if elapsed_ms >= ALARM_AGE_THRESHOLD_MS {
        Priority::Alarm
    } else if elapsed_ms >= WARN_AGE_THRESHOLD_MS {
        Priority::Warn
    } else if elapsed_ms >= NOTICE_AGE_THRESHOLD_MS {
        Priority::Notice
    } else {
        Priority::Info
    }
}

/// Escalates every aged hand-signal in `signals`: each signal's priority is
/// ratcheted up to at least its age-derived tier ([`age_derived_priority`]),
/// never lowered.
///
/// # Real-clock fail-safe (tick-clock scar)
///
/// If `now` is `None` (no readable wall clock), this function ages
/// **nothing** — every signal in `signals` is left completely unchanged. A
/// signal is only ever escalated when `now` is present AND reads at or
/// after that signal's own `raised_at` (a `now` that reads *before*
/// `raised_at` — a confused/rewound clock — is treated exactly like an
/// absent clock for that signal: never ages it).
pub fn escalate(now: Option<u64>, signals: &mut [HandSignal]) {
    let Some(now_ms) = now else {
        return;
    };
    for signal in signals {
        if now_ms < signal.raised_at {
            continue;
        }
        let elapsed_ms = now_ms - signal.raised_at;
        let derived = age_derived_priority(elapsed_ms);
        if derived > signal.priority {
            signal.priority = derived;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{escalate, HandSignal, ALARM_AGE_THRESHOLD_MS, NOTICE_AGE_THRESHOLD_MS, WARN_AGE_THRESHOLD_MS};
    use crate::attention::Priority;

    // ---- HandSignal::new --------------------------------------------------------

    #[test]
    fn new_sets_raised_at_and_priority() {
        let signal = HandSignal::new(1_000, Priority::Warn);
        assert_eq!(signal.raised_at, 1_000);
        assert_eq!(signal.priority, Priority::Warn);
    }

    #[test]
    fn hand_signal_is_copy() {
        let signal = HandSignal::new(0, Priority::Info);
        let copy = signal;
        assert_eq!(signal, copy);
    }

    // ---- escalate: real-clock fail-safe ------------------------------------------

    #[test]
    fn escalate_with_no_clock_ages_nothing() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(None, &mut signals);
        assert_eq!(signals[0].priority, Priority::Info);
    }

    #[test]
    fn escalate_clock_before_raised_at_ages_nothing() {
        let mut signals = vec![HandSignal::new(10_000, Priority::Info)];
        escalate(Some(1_000), &mut signals); // now < raised_at
        assert_eq!(signals[0].priority, Priority::Info);
    }

    #[test]
    fn escalate_clock_equal_to_raised_at_is_zero_elapsed_stays_info() {
        let mut signals = vec![HandSignal::new(5_000, Priority::Info)];
        escalate(Some(5_000), &mut signals);
        assert_eq!(signals[0].priority, Priority::Info);
    }

    // ---- escalate: tier boundaries ------------------------------------------------

    #[test]
    fn escalate_leaves_a_fresh_signal_at_info_when_under_notice_threshold() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(NOTICE_AGE_THRESHOLD_MS - 1), &mut signals);
        assert_eq!(signals[0].priority, Priority::Info);
    }

    #[test]
    fn escalate_promotes_to_notice_exactly_at_notice_threshold() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(NOTICE_AGE_THRESHOLD_MS), &mut signals);
        assert_eq!(signals[0].priority, Priority::Notice);
    }

    #[test]
    fn escalate_promotes_to_warn_at_warn_threshold() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
        assert_eq!(signals[0].priority, Priority::Warn);
    }

    #[test]
    fn escalate_promotes_to_alarm_at_alarm_threshold() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(ALARM_AGE_THRESHOLD_MS), &mut signals);
        assert_eq!(signals[0].priority, Priority::Alarm);
    }

    #[test]
    fn escalate_one_ms_before_warn_threshold_stays_at_notice() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(WARN_AGE_THRESHOLD_MS - 1), &mut signals);
        assert_eq!(signals[0].priority, Priority::Notice);
    }

    #[test]
    fn escalate_far_past_alarm_threshold_stays_at_alarm() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(ALARM_AGE_THRESHOLD_MS * 100), &mut signals);
        assert_eq!(signals[0].priority, Priority::Alarm);
    }

    // ---- escalate: never lowers, jumps tiers directly ----------------------------

    #[test]
    fn escalate_never_lowers_an_already_higher_priority() {
        let mut signals = vec![HandSignal::new(0, Priority::Alarm)];
        escalate(Some(1), &mut signals); // barely aged, would derive Info
        assert_eq!(signals[0].priority, Priority::Alarm);
    }

    #[test]
    fn escalate_jumps_directly_from_info_to_alarm_without_passing_through_notice_or_warn() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(ALARM_AGE_THRESHOLD_MS), &mut signals);
        assert_eq!(signals[0].priority, Priority::Alarm);
    }

    // ---- escalate: slices ---------------------------------------------------------

    #[test]
    fn escalate_empty_slice_is_a_no_op() {
        let mut signals: Vec<HandSignal> = Vec::new();
        escalate(Some(1_000_000), &mut signals);
        assert!(signals.is_empty());
    }

    #[test]
    fn escalate_only_ages_signals_individually_by_their_own_raised_at() {
        let mut signals = vec![
            HandSignal::new(0, Priority::Info),                      // old: fully aged
            HandSignal::new(ALARM_AGE_THRESHOLD_MS, Priority::Info), // just raised "now"
        ];
        escalate(Some(ALARM_AGE_THRESHOLD_MS), &mut signals);
        assert_eq!(signals[0].priority, Priority::Alarm);
        assert_eq!(signals[1].priority, Priority::Info);
    }

    #[test]
    fn escalate_multiple_signals_each_escalate_according_to_their_own_age() {
        let mut signals = vec![
            HandSignal::new(0, Priority::Info),
            HandSignal::new(0, Priority::Info),
            HandSignal::new(0, Priority::Info),
        ];
        escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
        for signal in &signals {
            assert_eq!(signal.priority, Priority::Warn);
        }
    }

    // ---- idempotence --------------------------------------------------------------

    #[test]
    fn escalate_is_idempotent_across_repeated_calls_at_a_fixed_clock_reading() {
        let mut signals = vec![HandSignal::new(0, Priority::Info)];
        escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
        let after_first = signals[0].priority;
        escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
        assert_eq!(signals[0].priority, after_first);
    }

    // ---- threshold ordering sanity --------------------------------------------------

    #[test]
    fn thresholds_are_visible_and_pairwise_distinct_at_the_call_site() {
        // The strict-ascending guarantee itself is enforced at COMPILE time
        // (see the `const _: () = assert!(...)` checks above this module's
        // constants) -- this test instead pins that the three constants are
        // usable, pairwise-distinct `u64` values from ordinary calling code.
        let mut seen = std::collections::HashSet::new();
        for tier in [NOTICE_AGE_THRESHOLD_MS, WARN_AGE_THRESHOLD_MS, ALARM_AGE_THRESHOLD_MS] {
            assert!(seen.insert(tier), "duplicate threshold value");
        }
        assert_eq!(seen.len(), 3);
    }
}
