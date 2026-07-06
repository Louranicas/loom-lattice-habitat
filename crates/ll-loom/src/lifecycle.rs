//! `LoomState` (T2.2) — the Loom Engine's lifecycle finite-state machine.
//!
//! A loom instance moves through eight states from the moment its
//! [`crate::LoomContract`] is first drafted to the moment it is retired:
//! [`LoomState::Drafted`] -> [`LoomState::Seated`] -> [`LoomState::Running`]
//! <-> [`LoomState::Waiting`] -> [`LoomState::Scored`] ->
//! [`LoomState::Metabolized`] -> [`LoomState::Retired`], with
//! [`LoomState::Reseating`] a transient waypoint a paused loom passes
//! through when [`crate::seating::reseat`] moves it to a different bay.
//!
//! The FSM is intentionally strict: [`LoomState::can_transition_to`] only
//! recognizes fifteen ordered pairs (see the module tests'
//! `LEGAL_EDGES`/`legal_edges_count_is_exactly_15` regression pin), every
//! self-transition is illegal (a state never "transitions" to itself — a
//! caller re-observing the same state is not a lifecycle event), and
//! [`LoomState::Retired`] is a terminal sink with zero outgoing edges. Any
//! pair not on the whitelist is rejected by [`LoomState::transition`] with
//! [`LifecycleError::IllegalTransition`] — this is the property the module's
//! `proptest!` blocks exercise over the full 8x8 state-pair space.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A loom instance's position in its lifecycle, from first draft to
/// retirement. See the module docs for the full transition diagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoomState {
    /// A [`crate::LoomContract`] exists but the loom has never been seated
    /// into a bay.
    Drafted,
    /// Seated into a bay (via [`crate::seating::seat`] or landed by
    /// [`crate::seating::reseat`]), not yet running.
    Seated,
    /// Actively executing.
    Running,
    /// Paused: yielded execution (e.g. waiting on a tool result or another
    /// loom) without having finished.
    Waiting,
    /// A run has completed and been judged.
    Scored,
    /// The score has been folded into the routing/scoring ledger.
    Metabolized,
    /// Transiently in flight between bays — landed back into
    /// [`LoomState::Seated`] by a completed [`crate::seating::reseat`] call.
    Reseating,
    /// Terminal: the loom will never transition again.
    Retired,
}

impl LoomState {
    /// Every [`LoomState`] variant, in declaration order. Used by this
    /// module's exhaustive-pair property tests and available to callers
    /// that need to enumerate the full state space (e.g. a future Glass
    /// legend rendering one row per state).
    pub const ALL: [LoomState; 8] = [
        Self::Drafted,
        Self::Seated,
        Self::Running,
        Self::Waiting,
        Self::Scored,
        Self::Metabolized,
        Self::Reseating,
        Self::Retired,
    ];

    /// Returns the canonical `snake_case` wire string for this state (the
    /// same string [`serde`] serializes, per the module's `#[serde(rename_all
    /// = "snake_case")]` attribute).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Drafted => "drafted",
            Self::Seated => "seated",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Scored => "scored",
            Self::Metabolized => "metabolized",
            Self::Reseating => "reseating",
            Self::Retired => "retired",
        }
    }

    /// Returns `true` if this state has no legal outgoing transition
    /// ([`LoomState::Retired`] only — see
    /// `every_non_terminal_state_has_at_least_one_legal_outgoing_transition`
    /// in this module's tests for the converse property).
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Retired)
    }

    /// Returns `true` if a loom currently in state `self` may legally move
    /// directly to state `next`.
    ///
    /// The whitelist (fifteen ordered pairs): `Drafted -> {Seated, Retired}`;
    /// `Seated -> {Running, Reseating}`; `Running -> {Waiting, Scored}`;
    /// `Waiting -> {Running, Reseating, Retired}`; `Scored -> {Running,
    /// Metabolized, Reseating, Retired}`; `Metabolized -> {Retired}`;
    /// `Reseating -> {Seated}`. Every self-pair (`X -> X`) is illegal, and
    /// `Retired` has no outgoing edge at all.
    #[must_use]
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Drafted, Self::Seated | Self::Retired)
                | (Self::Seated, Self::Running | Self::Reseating)
                | (Self::Running, Self::Waiting | Self::Scored)
                | (
                    Self::Waiting,
                    Self::Running | Self::Reseating | Self::Retired
                )
                | (
                    Self::Scored,
                    Self::Running | Self::Metabolized | Self::Reseating | Self::Retired
                )
                | (Self::Metabolized, Self::Retired)
                | (Self::Reseating, Self::Seated)
        )
    }

    /// Attempts to move from `self` to `next`, returning `next` if
    /// [`Self::can_transition_to`] allows it.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::IllegalTransition`] if `self ->
    /// next` is not one of the whitelisted pairs (see
    /// [`Self::can_transition_to`]).
    pub fn transition(self, next: Self) -> Result<Self, LifecycleError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(LifecycleError::IllegalTransition {
                from: self,
                to: next,
            })
        }
    }
}

impl fmt::Display for LoomState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The single error [`LoomState::transition`] returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LifecycleError {
    /// `from -> to` is not a whitelisted [`LoomState`] transition pair.
    #[error("illegal lifecycle transition: {from} -> {to}")]
    IllegalTransition {
        /// The state the loom was in.
        from: LoomState,
        /// The state the transition attempted to reach.
        to: LoomState,
    },
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use proptest::prelude::{prop_oneof, Just, Strategy};
    use proptest::proptest;

    use super::{LifecycleError, LoomState};

    fn any_state() -> impl Strategy<Value = LoomState> {
        prop_oneof![
            Just(LoomState::Drafted),
            Just(LoomState::Seated),
            Just(LoomState::Running),
            Just(LoomState::Waiting),
            Just(LoomState::Scored),
            Just(LoomState::Metabolized),
            Just(LoomState::Reseating),
            Just(LoomState::Retired),
        ]
    }

    /// The exhaustive legal-edge whitelist, kept independent of
    /// [`LoomState::can_transition_to`]'s own `matches!` implementation so
    /// tests cross-validate the two instead of restating the same logic.
    const LEGAL_EDGES: [(LoomState, LoomState); 15] = [
        (LoomState::Drafted, LoomState::Seated),
        (LoomState::Drafted, LoomState::Retired),
        (LoomState::Seated, LoomState::Running),
        (LoomState::Seated, LoomState::Reseating),
        (LoomState::Running, LoomState::Waiting),
        (LoomState::Running, LoomState::Scored),
        (LoomState::Waiting, LoomState::Running),
        (LoomState::Waiting, LoomState::Reseating),
        (LoomState::Waiting, LoomState::Retired),
        (LoomState::Scored, LoomState::Running),
        (LoomState::Scored, LoomState::Metabolized),
        (LoomState::Scored, LoomState::Reseating),
        (LoomState::Scored, LoomState::Retired),
        (LoomState::Metabolized, LoomState::Retired),
        (LoomState::Reseating, LoomState::Seated),
    ];

    // ---- LoomState::ALL / as_str / Display / serde -----------------------

    #[test]
    fn all_has_exactly_eight_entries() {
        assert_eq!(LoomState::ALL.len(), 8);
    }

    #[test]
    fn all_entries_are_pairwise_distinct() {
        let mut seen: HashSet<LoomState> = HashSet::new();
        for state in LoomState::ALL {
            assert!(seen.insert(state), "duplicate state in ALL: {state:?}");
        }
        assert_eq!(seen.len(), 8);
    }

    #[test]
    fn as_str_matches_expected_wire_strings() {
        let expected = [
            "drafted",
            "seated",
            "running",
            "waiting",
            "scored",
            "metabolized",
            "reseating",
            "retired",
        ];
        for (state, expected_str) in LoomState::ALL.iter().zip(expected) {
            assert_eq!(state.as_str(), expected_str);
        }
    }

    #[test]
    fn as_str_values_are_pairwise_distinct() {
        let mut seen: HashSet<&'static str> = HashSet::new();
        for state in LoomState::ALL {
            assert!(seen.insert(state.as_str()), "duplicate wire string");
        }
        assert_eq!(seen.len(), 8);
    }

    #[test]
    fn display_matches_as_str_for_every_variant() {
        for state in LoomState::ALL {
            assert_eq!(format!("{state}"), state.as_str());
        }
    }

    #[test]
    fn serde_json_roundtrips_every_variant() {
        for state in LoomState::ALL {
            let json = serde_json::to_string(&state).expect("serialize");
            let back: LoomState = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, state);
        }
    }

    #[test]
    fn serde_json_uses_snake_case_wire_string() {
        let json = serde_json::to_string(&LoomState::Metabolized).expect("serialize");
        assert_eq!(json, "\"metabolized\"");
    }

    #[test]
    fn serde_json_rejects_unknown_variant() {
        let result: Result<LoomState, _> = serde_json::from_str("\"quiescent\"");
        assert!(result.is_err());
    }

    #[test]
    fn schemars_schema_smoke_test() {
        let schema = schemars::schema_for!(LoomState);
        let value = serde_json::to_value(&schema).expect("schema serializes");
        // A plain C-like enum schema surfaces its variants somewhere in the
        // serialized document; confirm at least one wire string is present
        // as a coarse drift guard without over-coupling to schemars' exact
        // internal representation of unit-variant enums.
        let text = value.to_string();
        assert!(text.contains("drafted"), "schema must mention 'drafted'");
        assert!(text.contains("retired"), "schema must mention 'retired'");
    }

    #[test]
    fn copy_semantics_produce_independent_equal_values() {
        let a = LoomState::Waiting;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn debug_format_contains_variant_name() {
        assert!(format!("{:?}", LoomState::Scored).contains("Scored"));
    }

    // ---- is_terminal -------------------------------------------------

    #[test]
    fn is_terminal_true_only_for_retired() {
        for state in LoomState::ALL {
            assert_eq!(state.is_terminal(), state == LoomState::Retired);
        }
    }

    // ---- explicit legal-edge regression pins -----------------------------

    #[test]
    fn drafted_to_seated_is_legal() {
        assert!(LoomState::Drafted.can_transition_to(LoomState::Seated));
        assert_eq!(
            LoomState::Drafted.transition(LoomState::Seated),
            Ok(LoomState::Seated)
        );
    }

    #[test]
    fn drafted_to_retired_is_legal() {
        assert!(LoomState::Drafted.can_transition_to(LoomState::Retired));
        assert_eq!(
            LoomState::Drafted.transition(LoomState::Retired),
            Ok(LoomState::Retired)
        );
    }

    #[test]
    fn seated_to_running_is_legal() {
        assert!(LoomState::Seated.can_transition_to(LoomState::Running));
        assert_eq!(
            LoomState::Seated.transition(LoomState::Running),
            Ok(LoomState::Running)
        );
    }

    #[test]
    fn seated_to_reseating_is_legal() {
        assert!(LoomState::Seated.can_transition_to(LoomState::Reseating));
        assert_eq!(
            LoomState::Seated.transition(LoomState::Reseating),
            Ok(LoomState::Reseating)
        );
    }

    #[test]
    fn running_to_waiting_is_legal() {
        assert!(LoomState::Running.can_transition_to(LoomState::Waiting));
        assert_eq!(
            LoomState::Running.transition(LoomState::Waiting),
            Ok(LoomState::Waiting)
        );
    }

    #[test]
    fn running_to_scored_is_legal() {
        assert!(LoomState::Running.can_transition_to(LoomState::Scored));
        assert_eq!(
            LoomState::Running.transition(LoomState::Scored),
            Ok(LoomState::Scored)
        );
    }

    #[test]
    fn waiting_to_running_is_legal() {
        assert!(LoomState::Waiting.can_transition_to(LoomState::Running));
        assert_eq!(
            LoomState::Waiting.transition(LoomState::Running),
            Ok(LoomState::Running)
        );
    }

    #[test]
    fn waiting_to_reseating_is_legal() {
        assert!(LoomState::Waiting.can_transition_to(LoomState::Reseating));
        assert_eq!(
            LoomState::Waiting.transition(LoomState::Reseating),
            Ok(LoomState::Reseating)
        );
    }

    #[test]
    fn waiting_to_retired_is_legal() {
        assert!(LoomState::Waiting.can_transition_to(LoomState::Retired));
        assert_eq!(
            LoomState::Waiting.transition(LoomState::Retired),
            Ok(LoomState::Retired)
        );
    }

    #[test]
    fn scored_to_running_retry_is_legal() {
        assert!(LoomState::Scored.can_transition_to(LoomState::Running));
        assert_eq!(
            LoomState::Scored.transition(LoomState::Running),
            Ok(LoomState::Running)
        );
    }

    #[test]
    fn scored_to_metabolized_is_legal() {
        assert!(LoomState::Scored.can_transition_to(LoomState::Metabolized));
        assert_eq!(
            LoomState::Scored.transition(LoomState::Metabolized),
            Ok(LoomState::Metabolized)
        );
    }

    #[test]
    fn scored_to_reseating_is_legal() {
        assert!(LoomState::Scored.can_transition_to(LoomState::Reseating));
        assert_eq!(
            LoomState::Scored.transition(LoomState::Reseating),
            Ok(LoomState::Reseating)
        );
    }

    #[test]
    fn scored_to_retired_is_legal() {
        assert!(LoomState::Scored.can_transition_to(LoomState::Retired));
        assert_eq!(
            LoomState::Scored.transition(LoomState::Retired),
            Ok(LoomState::Retired)
        );
    }

    #[test]
    fn metabolized_to_retired_is_legal() {
        assert!(LoomState::Metabolized.can_transition_to(LoomState::Retired));
        assert_eq!(
            LoomState::Metabolized.transition(LoomState::Retired),
            Ok(LoomState::Retired)
        );
    }

    #[test]
    fn reseating_to_seated_is_legal() {
        assert!(LoomState::Reseating.can_transition_to(LoomState::Seated));
        assert_eq!(
            LoomState::Reseating.transition(LoomState::Seated),
            Ok(LoomState::Seated)
        );
    }

    #[test]
    fn legal_edges_count_is_exactly_15() {
        assert_eq!(LEGAL_EDGES.len(), 15);
    }

    #[test]
    fn every_legal_edge_is_accepted_by_can_transition_to() {
        for &(from, to) in &LEGAL_EDGES {
            assert!(
                from.can_transition_to(to),
                "expected {from:?} -> {to:?} to be legal"
            );
        }
    }

    // ---- explicit illegal-pair regression pins ---------------------------

    #[test]
    fn retired_cannot_transition_anywhere() {
        for state in LoomState::ALL {
            assert!(
                !LoomState::Retired.can_transition_to(state),
                "Retired must have zero outgoing edges, got Retired -> {state:?}"
            );
            assert!(LoomState::Retired.transition(state).is_err());
        }
    }

    #[test]
    fn self_transition_is_always_illegal() {
        for state in LoomState::ALL {
            assert!(
                !state.can_transition_to(state),
                "self-transition must be illegal for {state:?}"
            );
            assert!(state.transition(state).is_err());
        }
    }

    #[test]
    fn drafted_cannot_skip_seating_to_running() {
        assert!(!LoomState::Drafted.can_transition_to(LoomState::Running));
    }

    #[test]
    fn drafted_cannot_go_directly_to_reseating() {
        assert!(!LoomState::Drafted.can_transition_to(LoomState::Reseating));
    }

    #[test]
    fn running_cannot_go_directly_to_reseating() {
        // A running loom must yield (Waiting) or finish (Scored) before it
        // may be reseated.
        assert!(!LoomState::Running.can_transition_to(LoomState::Reseating));
    }

    #[test]
    fn running_cannot_go_directly_to_metabolized() {
        assert!(!LoomState::Running.can_transition_to(LoomState::Metabolized));
    }

    #[test]
    fn running_cannot_go_directly_to_retired() {
        assert!(!LoomState::Running.can_transition_to(LoomState::Retired));
    }

    #[test]
    fn metabolized_cannot_go_back_to_scored() {
        assert!(!LoomState::Metabolized.can_transition_to(LoomState::Scored));
    }

    #[test]
    fn metabolized_cannot_go_to_running() {
        assert!(!LoomState::Metabolized.can_transition_to(LoomState::Running));
    }

    #[test]
    fn reseating_cannot_go_directly_to_running() {
        // A reseated loom must land as Seated before it may run again.
        assert!(!LoomState::Reseating.can_transition_to(LoomState::Running));
    }

    #[test]
    fn reseating_cannot_go_directly_to_retired() {
        assert!(!LoomState::Reseating.can_transition_to(LoomState::Retired));
    }

    #[test]
    fn seated_cannot_go_directly_to_scored() {
        assert!(!LoomState::Seated.can_transition_to(LoomState::Scored));
    }

    #[test]
    fn waiting_cannot_go_directly_to_metabolized() {
        assert!(!LoomState::Waiting.can_transition_to(LoomState::Metabolized));
    }

    #[test]
    fn scored_cannot_go_directly_to_waiting() {
        assert!(!LoomState::Scored.can_transition_to(LoomState::Waiting));
    }

    #[test]
    fn seated_cannot_go_directly_to_metabolized() {
        assert!(!LoomState::Seated.can_transition_to(LoomState::Metabolized));
    }

    #[test]
    fn illegal_transition_error_reports_correct_from_and_to() {
        let err = LoomState::Running
            .transition(LoomState::Retired)
            .expect_err("must be illegal");
        assert_eq!(
            err,
            LifecycleError::IllegalTransition {
                from: LoomState::Running,
                to: LoomState::Retired,
            }
        );
    }

    #[test]
    fn illegal_transition_error_display_message() {
        let err = LifecycleError::IllegalTransition {
            from: LoomState::Metabolized,
            to: LoomState::Waiting,
        };
        assert_eq!(
            err.to_string(),
            "illegal lifecycle transition: metabolized -> waiting"
        );
    }

    #[test]
    fn lifecycle_error_is_copy() {
        let err = LifecycleError::IllegalTransition {
            from: LoomState::Drafted,
            to: LoomState::Drafted,
        };
        let copied = err;
        assert_eq!(err, copied);
    }

    #[test]
    fn lifecycle_error_equality_is_structural() {
        let a = LifecycleError::IllegalTransition {
            from: LoomState::Drafted,
            to: LoomState::Running,
        };
        let b = LifecycleError::IllegalTransition {
            from: LoomState::Drafted,
            to: LoomState::Running,
        };
        let c = LifecycleError::IllegalTransition {
            from: LoomState::Drafted,
            to: LoomState::Retired,
        };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // ---- structural invariants over the whole state space ----------------

    #[test]
    fn illegal_edges_count_is_41() {
        // 8 states => 64 ordered pairs total; 15 are legal (all
        // cross-state, per self_transition_is_always_illegal); the
        // remaining 64 - 15 = 49 are illegal, 8 of which are the
        // self-pairs already covered above (49 - 8 non-self-illegal would
        // double count) -- count directly instead of by arithmetic subtraction
        // to keep this test honest about what it measures.
        let mut illegal = 0usize;
        for from in LoomState::ALL {
            for to in LoomState::ALL {
                if !from.can_transition_to(to) {
                    illegal += 1;
                }
            }
        }
        // 64 total ordered pairs - 15 legal = 49 illegal (this includes all
        // 8 self-pairs, since no self-pair is ever legal).
        assert_eq!(illegal, 64 - LEGAL_EDGES.len());
    }

    #[test]
    fn every_non_terminal_state_has_at_least_one_legal_outgoing_transition() {
        for from in LoomState::ALL {
            if from.is_terminal() {
                continue;
            }
            let has_outgoing = LoomState::ALL.iter().any(|&to| from.can_transition_to(to));
            assert!(has_outgoing, "{from:?} has no legal outgoing transition");
        }
    }

    #[test]
    fn retired_is_the_only_state_with_zero_outgoing_transitions() {
        for from in LoomState::ALL {
            let has_outgoing = LoomState::ALL.iter().any(|&to| from.can_transition_to(to));
            assert_eq!(has_outgoing, !from.is_terminal());
        }
    }

    #[test]
    fn can_transition_to_is_deterministic() {
        for from in LoomState::ALL {
            for to in LoomState::ALL {
                assert_eq!(from.can_transition_to(to), from.can_transition_to(to));
            }
        }
    }

    // ---- property tests over the full state-pair space --------------------

    proptest! {
        #[test]
        fn transition_ok_iff_can_transition_to_true(from in any_state(), to in any_state()) {
            let can = from.can_transition_to(to);
            let result = from.transition(to);
            assert_eq!(can, result.is_ok());
        }

        #[test]
        fn transition_ok_value_equals_requested_next_state(from in any_state(), to in any_state()) {
            if let Ok(landed) = from.transition(to) {
                assert_eq!(landed, to);
            }
        }

        #[test]
        fn transition_err_names_correct_from_and_to(from in any_state(), to in any_state()) {
            if let Err(LifecycleError::IllegalTransition { from: f, to: t }) = from.transition(to) {
                assert_eq!(f, from);
                assert_eq!(t, to);
            }
        }

        #[test]
        fn can_transition_to_matches_legal_edges_whitelist(from in any_state(), to in any_state()) {
            let via_whitelist = LEGAL_EDGES.contains(&(from, to));
            assert_eq!(from.can_transition_to(to), via_whitelist);
        }

        #[test]
        fn self_transition_never_legal_property(state in any_state()) {
            assert!(!state.can_transition_to(state));
        }

        #[test]
        fn retired_never_transitions_property(to in any_state()) {
            assert!(!LoomState::Retired.can_transition_to(to));
        }

        #[test]
        fn reseating_target_is_only_ever_seated(from in any_state(), to in any_state()) {
            // Whenever `to == Reseating` is legal, the only legal
            // continuation out of Reseating is back to Seated -- this pins
            // the "Reseating is a transient waypoint, not a resting state"
            // invariant described in the module docs.
            if to == LoomState::Reseating && from.can_transition_to(to) {
                assert!(LoomState::Reseating.can_transition_to(LoomState::Seated));
                assert!(!LoomState::Reseating.can_transition_to(LoomState::Running));
                assert!(!LoomState::Reseating.can_transition_to(LoomState::Retired));
            }
        }
    }
}
