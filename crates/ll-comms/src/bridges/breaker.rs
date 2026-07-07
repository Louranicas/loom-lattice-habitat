//! `BreakerState` — the bridge registry's Closed/Open/HalfOpen FSM (T4.3,
//! GATE-LL-4 hermetic criterion #3: "breaker FSM (Closed/Open/HalfOpen,
//! 5/3/10) transition table fully covered; dead service renders degraded
//! never green").
//!
//! # Frozen shared contract (D4)
//!
//! This pure state machine is minted by the P4 A1 architect pass — the FSM
//! law is fully specified (`specs/COMMS_COORDINATION.md` §5: "5 fail → open,
//! cool-down → half-open, 3 ok → closed") and needs no bridge-client
//! context to implement or test correctly. Hermes Glass (`ll-glass`, T4.4b)
//! renders bridge health from [`BreakerState::as_str`]/[`BreakerState::
//! is_open`] without depending on T4.3's typed bridge clients, URL
//! validation, or recorded-probe fixtures — T4.3's own write lease
//! (`probe.rs` + `tests/breakers.rs`) wires real probes to
//! [`BreakerState::on_success`]/[`BreakerState::on_failure`]/
//! [`BreakerState::tick`] and persists the result into
//! `crate::blackboard::schema::ServiceHealthRow::breaker_state`.
//!
//! # Honesty law
//!
//! An `Open` breaker's service renders DEGRADED (grey/cyan), never
//! fabricated green — this type carries no notion of "healthy" on its own;
//! callers pair it with an honest-degraded probe result
//! ([`super::probe`], T4.3's own file) to decide a bridge's render color.

use std::time::Duration;

/// Consecutive failures required to trip `Closed` → `Open`.
pub const FAILURE_THRESHOLD: u32 = 5;
/// Consecutive successes required to close from `HalfOpen`.
pub const SUCCESS_THRESHOLD: u32 = 3;
/// The cool-down an `Open` breaker must wait before probing again
/// (10s-class, `specs/COMMS_COORDINATION.md` §5).
pub const COOLDOWN: Duration = Duration::from_secs(10);

/// One bridge's breaker FSM state, plus its rolling counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Healthy: requests pass through; `consecutive_failures` resets to `0`
    /// on every success.
    Closed {
        /// Consecutive failures observed since the last success (or since
        /// entering `Closed`).
        consecutive_failures: u32,
    },
    /// Tripped: no requests pass through until [`COOLDOWN`] has elapsed
    /// since entering this state.
    Open {
        /// Wall-clock time elapsed since this breaker tripped open.
        elapsed_since_open: Duration,
    },
    /// Probing: a limited number of requests pass through to test recovery.
    HalfOpen {
        /// Consecutive successes observed since entering `HalfOpen`.
        consecutive_successes: u32,
    },
}

impl BreakerState {
    /// Builds a fresh, healthy breaker (`Closed`, zero failures).
    #[must_use]
    pub fn closed() -> Self {
        Self::Closed { consecutive_failures: 0 }
    }

    /// Returns `true` if this breaker is currently `Closed`.
    #[must_use]
    pub fn is_closed(self) -> bool {
        matches!(self, Self::Closed { .. })
    }

    /// Returns `true` if this breaker is currently `Open` — the service it
    /// guards MUST render degraded, never green, while this holds.
    #[must_use]
    pub fn is_open(self) -> bool {
        matches!(self, Self::Open { .. })
    }

    /// Returns `true` if this breaker is currently `HalfOpen`.
    #[must_use]
    pub fn is_half_open(self) -> bool {
        matches!(self, Self::HalfOpen { .. })
    }

    /// Records a failed probe/request, applying the FSM's failure law:
    /// `Closed` accumulates failures and trips to `Open` at
    /// [`FAILURE_THRESHOLD`]; `HalfOpen` reopens immediately on any
    /// failure; `Open` is unaffected (no probes flow while open — a
    /// failure recorded against an already-open breaker is a caller error
    /// this method tolerates rather than panics on, per the house
    /// no-`unwrap`/no-`unsafe` discipline).
    #[must_use]
    pub fn on_failure(self) -> Self {
        match self {
            Self::Closed { consecutive_failures } => {
                let failures = consecutive_failures.saturating_add(1);
                if failures >= FAILURE_THRESHOLD {
                    Self::Open {
                        elapsed_since_open: Duration::ZERO,
                    }
                } else {
                    Self::Closed {
                        consecutive_failures: failures,
                    }
                }
            }
            Self::Open { elapsed_since_open } => Self::Open { elapsed_since_open },
            Self::HalfOpen { .. } => Self::Open {
                elapsed_since_open: Duration::ZERO,
            },
        }
    }

    /// Records a successful probe/request, applying the FSM's success law:
    /// `Closed` resets its failure counter; `HalfOpen` accumulates
    /// successes and closes at [`SUCCESS_THRESHOLD`]; `Open` is unaffected
    /// (mirrors [`Self::on_failure`]'s tolerance of an out-of-band call).
    #[must_use]
    pub fn on_success(self) -> Self {
        match self {
            Self::Closed { .. } => Self::Closed { consecutive_failures: 0 },
            Self::Open { elapsed_since_open } => Self::Open { elapsed_since_open },
            Self::HalfOpen { consecutive_successes } => {
                let successes = consecutive_successes.saturating_add(1);
                if successes >= SUCCESS_THRESHOLD {
                    Self::Closed { consecutive_failures: 0 }
                } else {
                    Self::HalfOpen {
                        consecutive_successes: successes,
                    }
                }
            }
        }
    }

    /// Advances an `Open` breaker's cool-down clock by `delta`,
    /// transitioning to `HalfOpen` once [`COOLDOWN`] has elapsed. A no-op
    /// for `Closed`/`HalfOpen` (their clocks are counters, not durations).
    #[must_use]
    pub fn tick(self, delta: Duration) -> Self {
        match self {
            Self::Open { elapsed_since_open } => {
                let elapsed = elapsed_since_open.saturating_add(delta);
                if elapsed >= COOLDOWN {
                    Self::HalfOpen { consecutive_successes: 0 }
                } else {
                    Self::Open { elapsed_since_open: elapsed }
                }
            }
            other => other,
        }
    }

    /// Returns the canonical wire string (`"closed"`/`"open"`/
    /// `"half_open"`) — what `crate::blackboard::schema::
    /// ServiceHealthRow::breaker_state` persists.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Closed { .. } => "closed",
            Self::Open { .. } => "open",
            Self::HalfOpen { .. } => "half_open",
        }
    }
}

impl Default for BreakerState {
    fn default() -> Self {
        Self::closed()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{BreakerState, COOLDOWN, FAILURE_THRESHOLD, SUCCESS_THRESHOLD};

    // ---- Closed -> Open ------------------------------------------------------

    #[test]
    fn closed_stays_closed_below_the_failure_threshold() {
        let mut state = BreakerState::closed();
        for _ in 0..FAILURE_THRESHOLD - 1 {
            state = state.on_failure();
        }
        assert!(state.is_closed());
    }

    #[test]
    fn closed_trips_open_at_exactly_the_failure_threshold() {
        let mut state = BreakerState::closed();
        for _ in 0..FAILURE_THRESHOLD {
            state = state.on_failure();
        }
        assert!(state.is_open());
    }

    #[test]
    fn a_success_amid_failures_resets_the_counter_and_never_trips() {
        let mut state = BreakerState::closed();
        for _ in 0..FAILURE_THRESHOLD - 1 {
            state = state.on_failure();
        }
        state = state.on_success();
        assert!(state.is_closed());
        // Confirm the counter actually reset: another (threshold - 1)
        // failures must not trip it either.
        for _ in 0..FAILURE_THRESHOLD - 1 {
            state = state.on_failure();
        }
        assert!(state.is_closed());
    }

    #[test]
    fn five_consecutive_failures_is_the_exact_documented_threshold() {
        assert_eq!(FAILURE_THRESHOLD, 5);
    }

    // ---- Open -> HalfOpen -----------------------------------------------------

    #[test]
    fn open_stays_open_before_cooldown_elapses() {
        let state = BreakerState::Open {
            elapsed_since_open: Duration::ZERO,
        };
        let just_under_cooldown = COOLDOWN.checked_sub(Duration::from_millis(1)).expect("cooldown exceeds 1ms");
        let ticked = state.tick(just_under_cooldown);
        assert!(ticked.is_open());
    }

    #[test]
    fn open_transitions_to_half_open_at_exactly_the_cooldown_boundary() {
        let state = BreakerState::Open {
            elapsed_since_open: Duration::ZERO,
        };
        let ticked = state.tick(COOLDOWN);
        assert!(ticked.is_half_open());
    }

    #[test]
    fn open_transitions_to_half_open_past_the_cooldown_boundary() {
        let state = BreakerState::Open {
            elapsed_since_open: Duration::ZERO,
        };
        let ticked = state.tick(COOLDOWN + Duration::from_secs(5));
        assert!(ticked.is_half_open());
    }

    #[test]
    fn cooldown_is_the_documented_ten_second_class() {
        assert_eq!(COOLDOWN, Duration::from_secs(10));
    }

    #[test]
    fn ticking_a_closed_breaker_is_a_no_op() {
        let state = BreakerState::closed();
        assert_eq!(state.tick(Duration::from_secs(100)), state);
    }

    #[test]
    fn ticking_a_half_open_breaker_is_a_no_op() {
        let state = BreakerState::HalfOpen {
            consecutive_successes: 1,
        };
        assert_eq!(state.tick(Duration::from_secs(100)), state);
    }

    // ---- HalfOpen -> Closed / -> Open -----------------------------------------

    #[test]
    fn half_open_closes_after_three_consecutive_successes() {
        let mut state = BreakerState::HalfOpen {
            consecutive_successes: 0,
        };
        for _ in 0..SUCCESS_THRESHOLD {
            state = state.on_success();
        }
        assert!(state.is_closed());
    }

    #[test]
    fn half_open_stays_half_open_below_the_success_threshold() {
        let mut state = BreakerState::HalfOpen {
            consecutive_successes: 0,
        };
        for _ in 0..SUCCESS_THRESHOLD - 1 {
            state = state.on_success();
        }
        assert!(state.is_half_open());
    }

    #[test]
    fn half_open_reopens_immediately_on_any_failure() {
        let state = BreakerState::HalfOpen {
            consecutive_successes: 2,
        };
        let after = state.on_failure();
        assert!(after.is_open());
    }

    #[test]
    fn three_consecutive_successes_is_the_exact_documented_threshold() {
        assert_eq!(SUCCESS_THRESHOLD, 3);
    }

    #[test]
    fn a_closed_breaker_reopened_via_half_open_resets_its_cooldown_clock() {
        let mut state = BreakerState::HalfOpen {
            consecutive_successes: 2,
        };
        state = state.on_failure();
        assert_eq!(
            state,
            BreakerState::Open {
                elapsed_since_open: Duration::ZERO
            }
        );
    }

    // ---- full end-to-end cycle -------------------------------------------------

    #[test]
    fn a_full_closed_open_half_open_closed_cycle_ends_healthy() {
        let mut state = BreakerState::closed();
        for _ in 0..FAILURE_THRESHOLD {
            state = state.on_failure();
        }
        assert!(state.is_open());
        state = state.tick(COOLDOWN);
        assert!(state.is_half_open());
        for _ in 0..SUCCESS_THRESHOLD {
            state = state.on_success();
        }
        assert!(state.is_closed());
    }

    // ---- as_str / Default / Debug ------------------------------------------

    #[test]
    fn as_str_matches_the_three_canonical_wire_strings() {
        assert_eq!(BreakerState::closed().as_str(), "closed");
        assert_eq!(
            BreakerState::Open {
                elapsed_since_open: Duration::ZERO
            }
            .as_str(),
            "open"
        );
        assert_eq!(
            BreakerState::HalfOpen {
                consecutive_successes: 0
            }
            .as_str(),
            "half_open"
        );
    }

    #[test]
    fn default_is_closed() {
        assert_eq!(BreakerState::default(), BreakerState::closed());
    }

    #[test]
    fn breaker_state_is_copy_and_debug() {
        let state = BreakerState::closed();
        let copy = state;
        assert_eq!(state, copy);
        assert!(!format!("{state:?}").is_empty());
    }

    #[test]
    fn on_success_against_an_open_breaker_is_tolerated_and_stays_open() {
        let state = BreakerState::Open {
            elapsed_since_open: Duration::from_secs(3),
        };
        let after = state.on_success();
        assert!(after.is_open());
    }

    #[test]
    fn on_failure_against_an_open_breaker_is_tolerated_and_stays_open() {
        let state = BreakerState::Open {
            elapsed_since_open: Duration::from_secs(3),
        };
        let after = state.on_failure();
        assert!(after.is_open());
    }
}
