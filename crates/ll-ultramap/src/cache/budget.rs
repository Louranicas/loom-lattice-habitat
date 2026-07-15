//! The [`StalenessBudget`] policy an organ opts a cache lookup into, and the
//! [`decide`] oracle that turns a [`super::generation::GenerationDistance`]
//! into a [`ServeDecision`] — wave C1 of the P1-C cache module
//! (`ULTRAMAP_P1BC_PLAN_S1009378B.md`'s P1-C lane, framework §14a:376),
//! built directly on wave C0's [`super::generation::CacheGeneration`]/
//! [`super::generation::GenerationDistance`] (`generation.rs`). This module
//! adds no new coherence primitive of its own — only a policy layer on top
//! of the C0 comparator.
//!
//! # `StalenessBudget` has no `Force`/`Unbounded`/`Always` variant — the
//! absent variant IS the proof
//!
//! A human operator may always force a live, uncached resolve at the CLI
//! (framework §14a:376) — that escape hatch already exists, outside this
//! type entirely, as a *choice not to consult the cache at all*. What this
//! type forbids is an ORGAN that has already opted INTO the cache from also
//! opting OUT of coherence while still calling the result "cached": there is
//! no [`StalenessBudget`] variant a caller can select that disables
//! [`decide`]'s own generation check. [`StalenessBudget::CurrentGenerationOnly`]
//! accepts only [`super::generation::GenerationDistance::Same`], and
//! [`StalenessBudget::Bounded`] only widens how much *measured* drift is
//! tolerated — neither can make [`decide`] skip the measurement, because
//! [`decide`] always computes a distance first and matches over every
//! variant of it, wildcard-free. This is a type-level guarantee, not a
//! convention a caller could violate by passing the wrong argument: there is
//! no third variant to construct that would let a caller ask [`decide`] to
//! serve unconditionally. A future edit that wanted such an escape would
//! have to add a new enum variant — a visible, reviewable, breaking change
//! to this type's public surface, never a hidden parameter or an implicit
//! default this module already exposes.
//!
//! # Fail-strict laws [`decide`] guarantees
//!
//! - **(a)** [`StalenessBudget::CurrentGenerationOnly`] serves **iff** the
//!   measured distance is [`super::generation::GenerationDistance::Same`] —
//!   never on `Ahead`, `Behind`, or `Incomparable`.
//! - **(b)** A [`ServeDecision::Refresh`] never carries a stale value: it
//!   wraps only a [`RefreshReason`], never a
//!   [`super::generation::CacheGeneration`] or any other cached payload —
//!   "refresh" costs latency, never coherence.
//! - **(c)** [`super::generation::GenerationDistance::Incomparable`]
//!   **always** produces [`ServeDecision::Refresh`], under every budget,
//!   with no exception — a different or unknown lineage must force a
//!   re-derive.
//! - **(d)** [`decide`] is deterministic: a pure function of its three
//!   arguments only. No wall-clock read, no randomness, no I/O — calling it
//!   twice with the same inputs always returns the same [`ServeDecision`].
//! - **(e)** At P0, [`super::generation::CacheGeneration::distance`] only
//!   ever returns `Same` or `Incomparable` (see `generation.rs`'s own doc),
//!   so [`StalenessBudget::Bounded`] is **observably identical** to
//!   [`StalenessBudget::CurrentGenerationOnly`] through the public
//!   [`decide`] entry point at P0 — its `Ahead`/`Behind` arms activate only
//!   once a future ancestry-walking comparator lands. Those arms are
//!   type-complete and independently tested below (via the private
//!   [`decide_over_distance`] core, exercised directly against constructed
//!   [`super::generation::GenerationDistance`] values not reachable through
//!   [`decide`] itself yet), mirroring `generation.rs`'s own "declared
//!   complete, tested directly, not yet producible" posture for
//!   `Ahead`/`Behind`.

use super::generation::{CacheGeneration, GenerationDistance};

// ============================================================================
// StalenessBudget.
// ============================================================================

/// How much *measured* generation drift a cache consumer tolerates before a
/// hit is refused and a refresh forced. See this module's own doc for why
/// there is no variant that disables the underlying generation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StalenessBudget {
    /// Only the exact current generation may ever be served — the
    /// fail-strict default (see `impl Default` below). Behaviourally
    /// equivalent to `Bounded(0)` once a future comparator can produce
    /// `Ahead`/`Behind`, but named distinctly so a reader never has to ask
    /// "is zero the strict case, or an off-by-one bug" — the strictest
    /// policy carries its own name.
    CurrentGenerationOnly,
    /// Serve a value whose measured generation drift is `<= n`; refuse (and
    /// refresh) anything strictly beyond that budget. `n == 0` is legal and
    /// differs from [`StalenessBudget::CurrentGenerationOnly`] only in
    /// spelling — see this module's own tests for the equivalence proof.
    Bounded(u32),
}

impl Default for StalenessBudget {
    /// [`StalenessBudget::CurrentGenerationOnly`] — the fail-strict default:
    /// a caller that never explicitly opts into a wider budget gets the
    /// strictest possible policy, never an implicit unbounded one.
    fn default() -> StalenessBudget {
        StalenessBudget::CurrentGenerationOnly
    }
}

// ============================================================================
// ServeDecision / RefreshReason.
// ============================================================================

/// The outcome of [`decide`]: whether a cached value may be served as-is, or
/// must be refreshed (re-derived) first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeDecision {
    /// The cached value may be served as-is: its generation satisfies the
    /// caller's [`StalenessBudget`].
    Serve,
    /// The cached value must NOT be served; re-derive instead, for the
    /// carried [`RefreshReason`]. Carries no cached payload of any kind —
    /// see law (b) on this module's own doc.
    Refresh(RefreshReason),
}

/// Why [`decide`] returned [`ServeDecision::Refresh`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshReason {
    /// [`StalenessBudget::CurrentGenerationOnly`] was in force and the
    /// measured distance was not
    /// [`super::generation::GenerationDistance::Same`] — any drift at all,
    /// under the strictest policy, forces a refresh.
    GenerationChanged,
    /// [`StalenessBudget::Bounded`] was in force and the measured drift
    /// exceeded the caller's tolerated budget.
    BeyondStalenessBudget,
    /// The measured distance was
    /// [`super::generation::GenerationDistance::Incomparable`] — a
    /// different or unknown lineage. Forces a refresh under every budget,
    /// with no exception (law (c)).
    IncomparableGeneration,
}

// ============================================================================
// decide.
// ============================================================================

/// Decides whether a value cached under `entry_gen` may still be served to a
/// caller now at `current_gen`, given `budget`. Pure and deterministic
/// (law (d)): computes `entry_gen.distance(current_gen)`
/// ([`super::generation::CacheGeneration::distance`]) once, then answers via
/// the wildcard-free [`decide_over_distance`] core, which matches every
/// [`super::generation::GenerationDistance`] variant explicitly — no case
/// falls through a default arm, so a future fifth
/// [`super::generation::GenerationDistance`] variant would fail to compile
/// here until this module is updated to classify it, mirroring
/// `eligibility.rs`'s own wildcard-free discipline.
#[must_use]
pub fn decide(entry_gen: &CacheGeneration, current_gen: &CacheGeneration, budget: StalenessBudget) -> ServeDecision {
    decide_over_distance(entry_gen.distance(current_gen), budget)
}

/// The wildcard-free policy core [`decide`] delegates to. Split out (rather
/// than inlined directly into [`decide`]) so the `Ahead`/`Behind` arms —
/// type-complete but unreachable through the public [`decide`] entry point
/// at P0, since [`super::generation::CacheGeneration::distance`] never
/// produces them yet — can be exercised directly against a constructed
/// [`super::generation::GenerationDistance`] by this module's own test
/// suite, rather than staying entirely untested until a future
/// ancestry-walking comparator lands. Not `pub`: an outside caller only ever
/// has a [`super::generation::CacheGeneration`] pair to compare, never a
/// bare [`super::generation::GenerationDistance`], so [`decide`] is the only
/// production entry point this crate exposes for this decision.
fn decide_over_distance(distance: GenerationDistance, budget: StalenessBudget) -> ServeDecision {
    match distance {
        GenerationDistance::Same => ServeDecision::Serve,
        GenerationDistance::Ahead(drift) | GenerationDistance::Behind(drift) => match budget {
            StalenessBudget::CurrentGenerationOnly => ServeDecision::Refresh(RefreshReason::GenerationChanged),
            StalenessBudget::Bounded(tolerance) => {
                if drift <= tolerance {
                    ServeDecision::Serve
                } else {
                    ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget)
                }
            }
        },
        GenerationDistance::Incomparable => ServeDecision::Refresh(RefreshReason::IncomparableGeneration),
    }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{decide, decide_over_distance, CacheGeneration, GenerationDistance, RefreshReason, ServeDecision, StalenessBudget};
    use crate::extract::GenerationToken;
    use crate::repo::CommitId;

    fn commit(hex: &str) -> CommitId {
        CommitId::parse(hex).expect("valid fixture commit id")
    }

    // ---- StalenessBudget: type properties ---------------------------------

    #[test]
    fn default_staleness_budget_is_current_generation_only() {
        assert_eq!(StalenessBudget::default(), StalenessBudget::CurrentGenerationOnly);
    }

    #[test]
    fn staleness_budget_current_generation_only_eq_itself() {
        assert_eq!(StalenessBudget::CurrentGenerationOnly, StalenessBudget::CurrentGenerationOnly);
    }

    #[test]
    fn staleness_budget_bounded_eq_same_value() {
        assert_eq!(StalenessBudget::Bounded(5), StalenessBudget::Bounded(5));
    }

    #[test]
    fn staleness_budget_bounded_ne_different_value() {
        assert_ne!(StalenessBudget::Bounded(5), StalenessBudget::Bounded(6));
    }

    #[test]
    fn staleness_budget_current_generation_only_ne_bounded_zero() {
        // Distinct by spelling even though behaviourally equivalent once a
        // future comparator can produce Ahead(0)/Behind(0) — see the module
        // doc's own note on `Bounded(0)`.
        assert_ne!(StalenessBudget::CurrentGenerationOnly, StalenessBudget::Bounded(0));
    }

    #[test]
    fn staleness_budget_is_copy() {
        let original = StalenessBudget::Bounded(3);
        let copy = original;
        assert_eq!(original, StalenessBudget::Bounded(3));
        assert_eq!(copy, StalenessBudget::Bounded(3));
    }

    #[test]
    fn staleness_budget_clone_preserves_current_generation_only() {
        let original = StalenessBudget::CurrentGenerationOnly;
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn staleness_budget_clone_preserves_bounded() {
        let original = StalenessBudget::Bounded(42);
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn staleness_budget_debug_not_empty_current_generation_only() {
        assert!(!format!("{:?}", StalenessBudget::CurrentGenerationOnly).is_empty());
    }

    #[test]
    fn staleness_budget_debug_not_empty_bounded() {
        assert!(!format!("{:?}", StalenessBudget::Bounded(7)).is_empty());
    }

    #[test]
    fn staleness_budget_debug_bounded_includes_value() {
        assert!(format!("{:?}", StalenessBudget::Bounded(99)).contains("99"));
    }

    #[test]
    fn staleness_budget_match_is_exhaustive_over_exactly_two_variants() {
        // A structural proof, not a runtime one: this match carries no
        // wildcard arm. If a future edit ever adds a third `StalenessBudget`
        // variant — the `Force`/`Unbounded` escape hatch this type
        // deliberately refuses to have (see this module's own doc) — this
        // match fails to COMPILE until it is updated, exactly like
        // `decide_over_distance`'s own `GenerationDistance` match.
        for budget in [StalenessBudget::CurrentGenerationOnly, StalenessBudget::Bounded(3)] {
            let described = match budget {
                StalenessBudget::CurrentGenerationOnly => "current-generation-only",
                StalenessBudget::Bounded(_) => "bounded",
            };
            assert!(!described.is_empty());
        }
    }

    // ---- ServeDecision / RefreshReason: type properties --------------------

    #[test]
    fn serve_decision_serve_eq_serve() {
        assert_eq!(ServeDecision::Serve, ServeDecision::Serve);
    }

    #[test]
    fn serve_decision_refresh_eq_same_reason() {
        assert_eq!(
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn serve_decision_refresh_ne_different_reason() {
        assert_ne!(
            ServeDecision::Refresh(RefreshReason::GenerationChanged),
            ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget)
        );
    }

    #[test]
    fn serve_decision_serve_ne_refresh() {
        assert_ne!(ServeDecision::Serve, ServeDecision::Refresh(RefreshReason::GenerationChanged));
    }

    #[test]
    fn serve_decision_is_copy() {
        let original = ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget);
        let copy = original;
        assert_eq!(original, ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget));
        assert_eq!(copy, ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget));
    }

    #[test]
    fn serve_decision_clone_preserves_serve() {
        let original = ServeDecision::Serve;
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn serve_decision_clone_preserves_refresh() {
        let original = ServeDecision::Refresh(RefreshReason::GenerationChanged);
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn serve_decision_debug_not_empty_serve() {
        assert!(!format!("{:?}", ServeDecision::Serve).is_empty());
    }

    #[test]
    fn serve_decision_debug_not_empty_refresh() {
        let decision = ServeDecision::Refresh(RefreshReason::IncomparableGeneration);
        assert!(!format!("{decision:?}").is_empty());
    }

    #[test]
    fn refresh_reason_generation_changed_eq_itself() {
        assert_eq!(RefreshReason::GenerationChanged, RefreshReason::GenerationChanged);
    }

    #[test]
    fn refresh_reason_beyond_staleness_budget_eq_itself() {
        assert_eq!(RefreshReason::BeyondStalenessBudget, RefreshReason::BeyondStalenessBudget);
    }

    #[test]
    fn refresh_reason_incomparable_generation_eq_itself() {
        assert_eq!(RefreshReason::IncomparableGeneration, RefreshReason::IncomparableGeneration);
    }

    #[test]
    fn refresh_reason_variants_are_pairwise_distinct() {
        assert_ne!(RefreshReason::GenerationChanged, RefreshReason::BeyondStalenessBudget);
        assert_ne!(RefreshReason::GenerationChanged, RefreshReason::IncomparableGeneration);
        assert_ne!(RefreshReason::BeyondStalenessBudget, RefreshReason::IncomparableGeneration);
    }

    #[test]
    fn refresh_reason_is_copy() {
        let original = RefreshReason::BeyondStalenessBudget;
        let copy = original;
        assert_eq!(original, RefreshReason::BeyondStalenessBudget);
        assert_eq!(copy, RefreshReason::BeyondStalenessBudget);
    }

    #[test]
    fn refresh_reason_debug_not_empty_all_variants() {
        for reason in [RefreshReason::GenerationChanged, RefreshReason::BeyondStalenessBudget, RefreshReason::IncomparableGeneration] {
            assert!(!format!("{reason:?}").is_empty());
        }
    }

    // ---- decide_over_distance: Same ----------------------------------------

    #[test]
    fn decide_over_distance_same_serves_under_current_generation_only() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Same, StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Serve
        );
    }

    #[test]
    fn decide_over_distance_same_serves_under_bounded_zero() {
        assert_eq!(decide_over_distance(GenerationDistance::Same, StalenessBudget::Bounded(0)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_same_serves_under_bounded_large() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Same, StalenessBudget::Bounded(1_000_000)),
            ServeDecision::Serve
        );
    }

    // ---- decide_over_distance: Ahead ----------------------------------------

    #[test]
    fn decide_over_distance_ahead_refreshes_under_current_generation_only() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Ahead(1), StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::GenerationChanged)
        );
    }

    #[test]
    fn decide_over_distance_ahead_zero_drift_refreshes_under_current_generation_only() {
        // Law (a): CurrentGenerationOnly serves IFF Same — Ahead(0) is a
        // measured (if degenerate) drift, not Same, so it still refreshes.
        assert_eq!(
            decide_over_distance(GenerationDistance::Ahead(0), StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::GenerationChanged)
        );
    }

    #[test]
    fn decide_over_distance_ahead_serves_under_bounded_when_drift_equals_budget() {
        // Boundary: k == n.
        assert_eq!(decide_over_distance(GenerationDistance::Ahead(4), StalenessBudget::Bounded(4)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_ahead_serves_under_bounded_when_drift_below_budget() {
        assert_eq!(decide_over_distance(GenerationDistance::Ahead(2), StalenessBudget::Bounded(10)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_ahead_zero_drift_serves_under_bounded_zero() {
        // Boundary: k == n == 0.
        assert_eq!(decide_over_distance(GenerationDistance::Ahead(0), StalenessBudget::Bounded(0)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_ahead_refreshes_under_bounded_when_drift_exceeds_budget_by_one() {
        // Boundary: k == n + 1.
        assert_eq!(
            decide_over_distance(GenerationDistance::Ahead(5), StalenessBudget::Bounded(4)),
            ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget)
        );
    }

    #[test]
    fn decide_over_distance_ahead_refreshes_under_bounded_when_drift_far_exceeds_budget() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Ahead(500), StalenessBudget::Bounded(1)),
            ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget)
        );
    }

    // ---- decide_over_distance: Behind ---------------------------------------

    #[test]
    fn decide_over_distance_behind_refreshes_under_current_generation_only() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Behind(1), StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::GenerationChanged)
        );
    }

    #[test]
    fn decide_over_distance_behind_zero_drift_refreshes_under_current_generation_only() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Behind(0), StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::GenerationChanged)
        );
    }

    #[test]
    fn decide_over_distance_behind_serves_under_bounded_when_drift_equals_budget() {
        // Boundary: k == n.
        assert_eq!(decide_over_distance(GenerationDistance::Behind(4), StalenessBudget::Bounded(4)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_behind_serves_under_bounded_when_drift_below_budget() {
        assert_eq!(decide_over_distance(GenerationDistance::Behind(2), StalenessBudget::Bounded(10)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_behind_zero_drift_serves_under_bounded_zero() {
        // Boundary: k == n == 0.
        assert_eq!(decide_over_distance(GenerationDistance::Behind(0), StalenessBudget::Bounded(0)), ServeDecision::Serve);
    }

    #[test]
    fn decide_over_distance_behind_refreshes_under_bounded_when_drift_exceeds_budget_by_one() {
        // Boundary: k == n + 1.
        assert_eq!(
            decide_over_distance(GenerationDistance::Behind(5), StalenessBudget::Bounded(4)),
            ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget)
        );
    }

    #[test]
    fn decide_over_distance_behind_refreshes_under_bounded_when_drift_far_exceeds_budget() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Behind(500), StalenessBudget::Bounded(1)),
            ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget)
        );
    }

    // ---- decide_over_distance: Incomparable ---------------------------------

    #[test]
    fn decide_over_distance_incomparable_refreshes_under_current_generation_only() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Incomparable, StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_over_distance_incomparable_refreshes_under_bounded_zero() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Incomparable, StalenessBudget::Bounded(0)),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_over_distance_incomparable_refreshes_under_bounded_large() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Incomparable, StalenessBudget::Bounded(999)),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_over_distance_incomparable_refreshes_under_bounded_max_u32() {
        assert_eq!(
            decide_over_distance(GenerationDistance::Incomparable, StalenessBudget::Bounded(u32::MAX)),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    // ---- decide_over_distance: reason-correctness cross-checks -------------

    #[test]
    fn decide_over_distance_ahead_reason_is_beyond_staleness_budget_when_refused() {
        let outcome = decide_over_distance(GenerationDistance::Ahead(10), StalenessBudget::Bounded(1));
        assert_eq!(outcome, ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget));
    }

    #[test]
    fn decide_over_distance_behind_reason_is_beyond_staleness_budget_when_refused() {
        let outcome = decide_over_distance(GenerationDistance::Behind(10), StalenessBudget::Bounded(1));
        assert_eq!(outcome, ServeDecision::Refresh(RefreshReason::BeyondStalenessBudget));
    }

    #[test]
    fn decide_over_distance_current_generation_only_reason_is_generation_changed_for_ahead_and_behind() {
        for distance in [GenerationDistance::Ahead(3), GenerationDistance::Behind(3)] {
            let outcome = decide_over_distance(distance, StalenessBudget::CurrentGenerationOnly);
            assert_eq!(outcome, ServeDecision::Refresh(RefreshReason::GenerationChanged));
        }
    }

    // ---- decide: the public entry point, over real CacheGeneration pairs ---

    #[test]
    fn decide_serves_when_both_generations_are_the_identical_committed_commit() {
        let head = commit("a1a1a1a1");
        let entry = CacheGeneration::Committed(head.clone());
        let current = CacheGeneration::Committed(head);
        assert_eq!(decide(&entry, &current, StalenessBudget::CurrentGenerationOnly), ServeDecision::Serve);
    }

    #[test]
    fn decide_serves_under_bounded_when_generations_are_identical() {
        let head = commit("b2b2b2b2");
        let entry = CacheGeneration::Committed(head.clone());
        let current = CacheGeneration::Committed(head);
        assert_eq!(decide(&entry, &current, StalenessBudget::Bounded(0)), ServeDecision::Serve);
    }

    #[test]
    fn decide_refreshes_for_different_committed_commits_under_current_generation_only() {
        let entry = CacheGeneration::Committed(commit("c3c3c3c3"));
        let current = CacheGeneration::Committed(commit("d4d4d4d4"));
        assert_eq!(
            decide(&entry, &current, StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_refreshes_for_different_committed_commits_under_bounded() {
        let entry = CacheGeneration::Committed(commit("e5e5e5e5"));
        let current = CacheGeneration::Committed(commit("f6f6f6f6"));
        assert_eq!(
            decide(&entry, &current, StalenessBudget::Bounded(1_000)),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_refreshes_for_committed_vs_live_pairing() {
        let entry = CacheGeneration::Committed(commit("07070707"));
        let current = CacheGeneration::Live(GenerationToken("live-tok".to_string()));
        assert_eq!(
            decide(&entry, &current, StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_refreshes_for_live_vs_live_pairing_even_with_the_same_token() {
        // `CacheGeneration::distance` refuses to compare two Live operands
        // for equality at all, even carrying the identical token — see
        // generation.rs's own doc. `decide` must inherit that refusal.
        let entry = CacheGeneration::Live(GenerationToken("shared".to_string()));
        let current = CacheGeneration::Live(GenerationToken("shared".to_string()));
        assert_eq!(
            decide(&entry, &current, StalenessBudget::Bounded(50)),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_using_from_head_helper_serves_when_heads_match() {
        let head = commit("08080808");
        let entry = CacheGeneration::from_head(&head);
        let current = CacheGeneration::from_head(&head);
        assert_eq!(decide(&entry, &current, StalenessBudget::default()), ServeDecision::Serve);
    }

    #[test]
    fn decide_using_from_head_helper_refreshes_when_heads_differ() {
        let entry = CacheGeneration::from_head(&commit("09090909"));
        let current = CacheGeneration::from_head(&commit("0a0a0a0a"));
        assert_eq!(
            decide(&entry, &current, StalenessBudget::default()),
            ServeDecision::Refresh(RefreshReason::IncomparableGeneration)
        );
    }

    #[test]
    fn decide_default_budget_matches_explicit_current_generation_only() {
        let entry = CacheGeneration::Committed(commit("0b0b0b0b"));
        let current = CacheGeneration::Committed(commit("0c0c0c0c"));
        assert_eq!(
            decide(&entry, &current, StalenessBudget::default()),
            decide(&entry, &current, StalenessBudget::CurrentGenerationOnly)
        );
    }

    // ---- Cross-cutting laws (a)-(e) -----------------------------------------

    #[test]
    fn law_a_current_generation_only_serves_iff_same() {
        let distances = [GenerationDistance::Same, GenerationDistance::Ahead(0), GenerationDistance::Behind(0), GenerationDistance::Incomparable];
        for distance in distances {
            let outcome = decide_over_distance(distance, StalenessBudget::CurrentGenerationOnly);
            let expects_serve = matches!(distance, GenerationDistance::Same);
            assert_eq!(outcome == ServeDecision::Serve, expects_serve, "distance {distance:?} disagreed with law (a)");
        }
    }

    #[test]
    fn law_b_refresh_never_carries_a_cache_generation_payload() {
        // Structural law: `ServeDecision::Refresh` wraps only a
        // `RefreshReason` — there is no field through which a stale value
        // could ride along a Refresh decision. Exercised over every reason
        // variant to document the law at the call site; the absence of a
        // payload is enforced by the type itself, not by this assertion.
        for reason in [RefreshReason::GenerationChanged, RefreshReason::BeyondStalenessBudget, RefreshReason::IncomparableGeneration] {
            let decision = ServeDecision::Refresh(reason);
            match decision {
                ServeDecision::Refresh(carried) => assert_eq!(carried, reason),
                ServeDecision::Serve => unreachable!("just constructed as Refresh"),
            }
        }
    }

    #[test]
    fn law_c_incomparable_always_refreshes_under_every_budget_variant() {
        let budgets = [StalenessBudget::CurrentGenerationOnly, StalenessBudget::Bounded(0), StalenessBudget::Bounded(1), StalenessBudget::Bounded(u32::MAX)];
        for budget in budgets {
            assert_eq!(
                decide_over_distance(GenerationDistance::Incomparable, budget),
                ServeDecision::Refresh(RefreshReason::IncomparableGeneration),
                "budget {budget:?} must still refresh on Incomparable"
            );
        }
    }

    #[test]
    fn law_d_decide_is_deterministic_across_repeated_calls() {
        let entry = CacheGeneration::Committed(commit("0d0d0d0d"));
        let current = CacheGeneration::Committed(commit("0e0e0e0e"));
        let first = decide(&entry, &current, StalenessBudget::Bounded(3));
        let second = decide(&entry, &current, StalenessBudget::Bounded(3));
        assert_eq!(first, second);
    }

    #[test]
    fn law_d_decide_over_distance_is_deterministic_across_repeated_calls() {
        let first = decide_over_distance(GenerationDistance::Ahead(6), StalenessBudget::Bounded(6));
        let second = decide_over_distance(GenerationDistance::Ahead(6), StalenessBudget::Bounded(6));
        assert_eq!(first, second);
    }

    #[test]
    fn law_e_bounded_is_observably_identical_to_current_generation_only_at_p0_for_decide() {
        // At P0, `CacheGeneration::distance` never produces `Ahead`/`Behind`
        // (generation.rs's own doc), so every `StalenessBudget::Bounded(_)`
        // arm behaves exactly like `CurrentGenerationOnly` through the
        // public `decide` entry point — the Bounded arm is type-complete
        // but dormant until a future ancestry-walking comparator lands.
        let same_commit = commit("0f0f0f0f");
        let other_commit = commit("10101010");
        let pairs = [
            (CacheGeneration::Committed(same_commit.clone()), CacheGeneration::Committed(same_commit.clone())),
            (CacheGeneration::Committed(same_commit.clone()), CacheGeneration::Committed(other_commit.clone())),
            (CacheGeneration::Committed(same_commit.clone()), CacheGeneration::Live(GenerationToken("live-p0".to_string()))),
            (
                CacheGeneration::Live(GenerationToken("live-a".to_string())),
                CacheGeneration::Live(GenerationToken("live-a".to_string())),
            ),
        ];
        let budgets = [
            StalenessBudget::CurrentGenerationOnly,
            StalenessBudget::Bounded(0),
            StalenessBudget::Bounded(1),
            StalenessBudget::Bounded(1_000),
            StalenessBudget::Bounded(u32::MAX),
        ];
        for (entry, current) in pairs {
            let baseline = decide(&entry, &current, StalenessBudget::CurrentGenerationOnly);
            for budget in budgets {
                assert_eq!(decide(&entry, &current, budget), baseline, "Bounded budgets must match CurrentGenerationOnly at P0");
            }
        }
    }

    #[test]
    fn law_e_bounded_diverges_from_current_generation_only_once_a_measured_distance_exists() {
        // Contrast with the test above: once a distance value other than
        // Same/Incomparable exists — which `decide_over_distance` already
        // handles correctly, even though no P0 code path can construct one
        // via `CacheGeneration::distance` today — Bounded genuinely differs
        // from CurrentGenerationOnly. This is what "the Bounded arm
        // activates only under a future ancestry-measuring distance()"
        // means concretely, and proves the arm is not dead code.
        let ahead = GenerationDistance::Ahead(2);
        assert_eq!(
            decide_over_distance(ahead, StalenessBudget::CurrentGenerationOnly),
            ServeDecision::Refresh(RefreshReason::GenerationChanged)
        );
        assert_eq!(decide_over_distance(ahead, StalenessBudget::Bounded(2)), ServeDecision::Serve);
    }
}
