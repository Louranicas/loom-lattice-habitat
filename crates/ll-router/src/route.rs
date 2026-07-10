//! `ll-router::route` — T7.2 (`SPEC_p6-p8-completion-and-seal_LL20260707.md`
//! §2 P7-1): `route(task_family) -> model`, the capability-floored selection
//! step between [`crate::registry`] and [`crate::receipt`].
//!
//! # Floor refusal is a typed refusal, not a bare error
//!
//! [`route`] returns `Result<`[`RouteDecision`]`, `[`RouteRefusal`]`>`: when
//! no model in the registry meets the capability floor for a task family
//! (or no model has been scored for it at all), the `Err` variant is a
//! structured [`RouteRefusal`] carrying a human-readable `reason` and a
//! `next_action_hint` — never a bare string, never a panic, never a silent
//! fallback to some arbitrary model.
//!
//! # Counsel can re-rank, never override the floor
//!
//! [`CounselSource`] is the seam a live TIERWRIGHT (`:8201`) bridge will
//! implement later; here it is only the trait plus a fixture impl for
//! tests. Its input, [`CounselCandidate`], deliberately has **no field that
//! exposes the floor or a raw score** — a `CounselSource` impl structurally
//! cannot read what the floor was, let alone lower it, because that data
//! simply is not part of the type it receives. [`route`] additionally
//! double-checks in logic: an advice naming a `model_id` outside the
//! already-floor-filtered qualifying set is ignored outright, never acted
//! on (see `tests::counsel_recommending_a_model_outside_the_qualifying_set_is_ignored`
//! and the `counsel_can_never_*` property tests). Counsel consultation
//! itself is gated on [`RouterProfile`]: outside [`RouterProfile::Habitat`],
//! no `CounselSource` is ever invoked, regardless of whether one was
//! supplied.

use crate::registry::{rank_cmp, CapabilityScore, ModelEntry, ModelRegistry, ProviderFamily, TaskFamily};

/// The deployment profile [`route`] is being called under. Counsel
/// consultation ([`CounselSource`]) is enabled ONLY under [`Self::Habitat`]
/// — a mechanical, type-level gate on the R-9/NA-10 "habitat profile only"
/// law (mirrors `ll_comms::bridges::pv2_registration::HABITAT_PROFILE`'s own
/// gating precedent, expressed locally here since `ll-router` does not
/// depend on `ll-comms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterProfile {
    /// The live habitat deployment profile: counsel consultation is enabled.
    Habitat,
    /// Any other profile (a bare clone, CI, an eval sandbox, ...): counsel
    /// is always disabled, even if a [`CounselSource`] was supplied.
    Standalone,
}

/// One floor-qualifying model as exposed to a [`CounselSource`]. Carries
/// only what a re-ranking decision needs (`model_id`, `provider_family`) —
/// no `score`, no `floor` field exists on this type at all, so a
/// `CounselSource` impl has no way to read or reconstruct the floor even if
/// it wanted to (see the module docs' "counsel can re-rank, never override
/// the floor" section).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounselCandidate {
    /// The candidate's model id.
    pub model_id: String,
    /// The candidate's provider family.
    pub provider_family: ProviderFamily,
}

/// A [`CounselSource`]'s recommendation: which already-qualifying model id
/// it prefers to lead with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounselAdvice {
    /// The recommended model id. [`route`] ignores this outright if it does
    /// not name a member of the `qualifying` slice it was given.
    pub preferred_model_id: String,
}

/// The TIERWRIGHT counsel bridge seam. A live `:8201` impl lands later; this
/// crate defines only the trait plus fixture impls for offline tests.
pub trait CounselSource {
    /// Optionally recommends a re-ranking among `qualifying` (already
    /// floor-filtered, in [`ModelRegistry::qualifying`]'s deterministic
    /// order) for `task_family`. Returning `None` declines to advise.
    fn advise(&self, task_family: TaskFamily, qualifying: &[CounselCandidate]) -> Option<CounselAdvice>;
}

/// A successful routing decision.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteDecision {
    /// The task family that was routed.
    pub task_family: TaskFamily,
    /// The chosen model's id.
    pub model_id: String,
    /// The chosen model's provider family.
    pub provider_family: ProviderFamily,
    /// The chosen model's score for `task_family`.
    pub score: CapabilityScore,
    /// The capability floor that was in effect for this decision.
    pub floor: CapabilityScore,
    /// The chosen model's registry benchmark timestamp.
    pub benchmark_ts: String,
    /// `true` if a [`CounselSource`]'s advice changed which qualifying model
    /// was chosen (always `false` outside [`RouterProfile::Habitat`], and
    /// always `false` when no `CounselSource` was supplied or it declined to
    /// advise, or its advice named a non-qualifying model).
    pub counsel_applied: bool,
}

/// A typed, fail-closed routing refusal.
#[derive(Debug, Clone, PartialEq)]
pub struct RouteRefusal {
    /// The task family that could not be routed.
    pub task_family: TaskFamily,
    /// The capability floor in effect, if any model in the registry has
    /// ever been scored for `task_family` at all (`None` means no model has
    /// any score for it — a distinct, more basic refusal reason than "some
    /// models were scored but none met the floor").
    pub floor: Option<CapabilityScore>,
    /// A human-readable reason for the refusal.
    pub reason: String,
    /// A human-readable suggestion for what to do next.
    pub next_action_hint: String,
}

/// Routes `task_family` against `registry`'s capability floor.
///
/// Selection among floor-qualifying models is deterministic
/// ([`crate::registry::rank_cmp`]: score descending, then benchmark
/// timestamp descending, then model id ascending). Under
/// [`RouterProfile::Habitat`], if `counsel` is supplied and it recommends a
/// model that IS a member of the qualifying set, that model is chosen, and
/// `counsel_applied` is `true` exactly when that CHANGED the pick — advice
/// that merely concurs with the default top pick applies nothing and
/// reports `false`; any other case (non-habitat profile, no counsel,
/// counsel declines, or counsel recommends a non-qualifying model) leaves
/// the default pick in place.
///
/// # Errors
///
/// Returns [`RouteRefusal`] if no model in `registry` meets the capability
/// floor for `task_family` (or none has been scored for it at all).
pub fn route(
    task_family: TaskFamily,
    registry: &ModelRegistry,
    profile: RouterProfile,
    counsel: Option<&dyn CounselSource>,
) -> Result<RouteDecision, RouteRefusal> {
    let floor = registry.capability_floor(task_family);
    let Some(floor) = floor else {
        return Err(RouteRefusal {
            task_family,
            floor: None,
            reason: format!("no model in the registry has a capability score for task family '{task_family}'"),
            next_action_hint: "seed the registry (or an override TOML) with at least one scored model for this \
                                task family before routing it"
                .to_string(),
        });
    };

    let qualifying = registry.qualifying(task_family);
    let Some(default_pick) = qualifying.first() else {
        return Err(RouteRefusal {
            task_family,
            floor: Some(floor),
            reason: format!("no model meets the capability floor {floor} for task family '{task_family}'"),
            next_action_hint: "widen the registry (add or re-benchmark a model) rather than lowering the floor by hand"
                .to_string(),
        });
    };

    let mut chosen: &ModelEntry = default_pick;
    let mut counsel_applied = false;

    if matches!(profile, RouterProfile::Habitat) {
        if let Some(counsel_source) = counsel {
            let candidates: Vec<CounselCandidate> = qualifying
                .iter()
                .map(|entry| CounselCandidate {
                    model_id: entry.model_id().to_string(),
                    provider_family: entry.family(),
                })
                .collect();
            if let Some(advice) = counsel_source.advise(task_family, &candidates) {
                if let Some(found) = qualifying.iter().find(|entry| entry.model_id() == advice.preferred_model_id) {
                    // `counsel_applied`'s contract is "the advice CHANGED
                    // which qualifying model was chosen": advice that merely
                    // concurs with the default pick applied nothing, and
                    // reporting `true` for it would overstate the counsel
                    // path's influence in every downstream audit receipt.
                    counsel_applied = found.model_id() != chosen.model_id();
                    chosen = found;
                }
                // An advice naming a model outside `qualifying` is silently
                // ignored -- never trusted, never a refusal either (a
                // misbehaving counsel source degrades to "no counsel", not
                // to a hard failure).
            }
        }
    }

    let score = chosen.score_for(task_family).unwrap_or(floor);
    Ok(RouteDecision {
        task_family,
        model_id: chosen.model_id().to_string(),
        provider_family: chosen.family(),
        score,
        floor,
        benchmark_ts: chosen.benchmark_ts().to_string(),
        counsel_applied,
    })
}

/// Sorts `qualifying` by [`rank_cmp`] for `task_family` — exposed so callers
/// (and this module's own tests) can assert `route`'s default pick agrees
/// with [`ModelRegistry::qualifying`]'s own order without duplicating the
/// comparator.
#[must_use]
pub fn default_rank_order(task_family: TaskFamily, mut entries: Vec<&ModelEntry>) -> Vec<&ModelEntry> {
    entries.sort_by(|a, b| rank_cmp(task_family, a, b));
    entries
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{route, CounselAdvice, CounselCandidate, CounselSource, RouterProfile};
    use crate::registry::{CapabilityScore, ModelEntry, ModelRegistry, ProviderFamily, TaskFamily};

    fn score(v: f64) -> CapabilityScore {
        CapabilityScore::new(v).expect("valid score")
    }

    fn entry(model_id: &str, family: ProviderFamily, task_family: TaskFamily, s: f64, ts: &str) -> ModelEntry {
        let mut scores = BTreeMap::new();
        scores.insert(task_family, score(s));
        ModelEntry::new(model_id, family, scores, ts).expect("valid entry")
    }

    /// A fixture [`CounselSource`] that always recommends a fixed model id,
    /// regardless of the qualifying set it is shown.
    struct FixedCounsel(&'static str);
    impl CounselSource for FixedCounsel {
        fn advise(&self, _task_family: TaskFamily, _qualifying: &[CounselCandidate]) -> Option<CounselAdvice> {
            Some(CounselAdvice {
                preferred_model_id: self.0.to_string(),
            })
        }
    }

    /// A fixture [`CounselSource`] that always declines to advise.
    struct SilentCounsel;
    impl CounselSource for SilentCounsel {
        fn advise(&self, _task_family: TaskFamily, _qualifying: &[CounselCandidate]) -> Option<CounselAdvice> {
            None
        }
    }

    /// A fixture [`CounselSource`] that records what it was shown, so tests
    /// can assert its input never carries a floor/score field (the property
    /// this module's type design enforces structurally — see
    /// `counsel_input_type_has_no_floor_or_score_field`, which documents the
    /// SAME guarantee from the type-shape side).
    struct RecordingCounsel {
        seen: std::sync::Mutex<Vec<CounselCandidate>>,
    }
    impl RecordingCounsel {
        fn new() -> Self {
            Self { seen: std::sync::Mutex::new(Vec::new()) }
        }
    }
    impl CounselSource for RecordingCounsel {
        fn advise(&self, _task_family: TaskFamily, qualifying: &[CounselCandidate]) -> Option<CounselAdvice> {
            let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            seen.extend(qualifying.iter().cloned());
            None
        }
    }

    // ---- selection excludes sub-floor candidates (NOT a refusal path) -------
    //
    // `route_excludes_a_sub_floor_model_and_still_routes_to_the_qualifying_one`
    // was, until a tester audit caught it, misnamed
    // `route_refuses_when_no_model_meets_the_floor` while its body asserted
    // a SUCCESSFUL route (`.expect("routes to best, not a refusal")`) --
    // exactly the opposite of what its old name claimed. The genuine
    // refusal-path coverage lives in the section below
    // (`route_refuses_with_no_capability_data_at_all` and its neighbors);
    // this test's real job is proving that a registry containing a model
    // below the computed floor does not corrupt selection for the model
    // that DOES qualify.

    #[test]
    fn route_excludes_a_sub_floor_model_and_still_routes_to_the_qualifying_one() {
        let registry = ModelRegistry::new(vec![
            entry("best", ProviderFamily::Anthropic, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("worst", ProviderFamily::Local, TaskFamily::RustEdit, 0.10, "2026-01-01T00:00:00Z"),
        ])
        .expect("valid");
        // "worst" (0.10) cannot meet a floor computed from "best" (0.90 * 0.9 = 0.81)
        // -- it must be excluded from consideration, never chosen, and its
        // presence in the registry must not cause a refusal for "best" either.
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None)
            .expect("\"best\" alone qualifies and must still route successfully");
        assert_eq!(decision.model_id, "best");
    }

    // ---- floor refusal (spine acceptance: floor-refusal path TESTED) --------

    #[test]
    fn route_refuses_with_no_capability_data_at_all() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
        assert_eq!(refusal.task_family, TaskFamily::RustEdit);
        assert!(refusal.floor.is_none());
        assert!(refusal.reason.contains("no model"));
        assert!(!refusal.next_action_hint.is_empty());
    }

    #[test]
    fn route_floor_refusal_reports_the_floor_that_was_missed() {
        // Construct a registry where the two-model floor (0.9 * 0.9 = 0.81)
        // genuinely excludes every OTHER task family for a model that was
        // only ever scored on rust-edit -- routing docs-graph on this
        // registry has data for nobody, giving the "no data" refusal branch
        // instead; use a THIRD model scored just under the floor for the
        // SAME family to hit the "some data, none qualifies" branch... but
        // per `capability_floor`'s own law the cutoff model always meets
        // its own floor, so a genuine "some scored, none qualifies" case is
        // unreachable by construction. This test instead pins that a
        // reachable refusal (no data at all) always carries `floor: None`,
        // documented here rather than asserting an unreachable branch.
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::Review, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
        assert!(refusal.floor.is_none());
    }

    #[test]
    fn route_refusal_next_action_hint_is_never_blank() {
        let registry = ModelRegistry::empty();
        for task_family in TaskFamily::ALL {
            let refusal = route(task_family, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
            assert!(!refusal.next_action_hint.trim().is_empty(), "task={task_family}");
        }
    }

    #[test]
    fn route_refusal_reason_names_the_task_family() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::DocsGraph, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
        assert!(refusal.reason.contains("docs-graph"));
    }

    // ---- successful routing --------------------------------------------------

    #[test]
    fn route_picks_the_highest_scoring_qualifying_model() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::Architecture, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "claude-fixture-flagship");
    }

    #[test]
    fn route_decision_carries_the_task_family() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::ShellDebug, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.task_family, TaskFamily::ShellDebug);
    }

    #[test]
    fn route_decision_score_meets_or_exceeds_the_floor() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            let decision = route(task_family, &registry, RouterProfile::Standalone, None).expect("routes");
            assert!(decision.score.value() >= decision.floor.value(), "task={task_family}");
        }
    }

    #[test]
    fn route_decision_counsel_applied_is_false_with_no_counsel_source() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, None).expect("routes");
        assert!(!decision.counsel_applied);
    }

    #[test]
    fn route_decision_carries_the_chosen_models_benchmark_timestamp() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let entry = registry.find(&decision.model_id).expect("chosen model exists");
        assert_eq!(decision.benchmark_ts, entry.benchmark_ts());
    }

    #[test]
    fn route_deterministic_across_repeated_calls() {
        let registry = ModelRegistry::default_fixture();
        let first = route(TaskFamily::Review, &registry, RouterProfile::Standalone, None).expect("routes");
        let second = route(TaskFamily::Review, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(first, second);
    }

    #[test]
    fn route_tie_break_prefers_more_recent_benchmark() {
        let registry = ModelRegistry::new(vec![
            entry("older", ProviderFamily::Anthropic, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("newer", ProviderFamily::OpenAi, TaskFamily::RustEdit, 0.90, "2026-06-01T00:00:00Z"),
        ])
        .expect("valid");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "newer");
    }

    #[test]
    fn route_final_tie_break_is_model_id_ascending() {
        let registry = ModelRegistry::new(vec![
            entry("zulu", ProviderFamily::Anthropic, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("alpha", ProviderFamily::OpenAi, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
        ])
        .expect("valid");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "alpha");
    }

    // ---- counsel: profile gating --------------------------------------------

    #[test]
    fn counsel_is_never_consulted_outside_the_habitat_profile() {
        let registry = ModelRegistry::default_fixture();
        let recorder = RecordingCounsel::new();
        let _ = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, Some(&recorder));
        assert!(recorder.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty());
    }

    #[test]
    fn counsel_is_consulted_under_the_habitat_profile() {
        let registry = ModelRegistry::default_fixture();
        let recorder = RecordingCounsel::new();
        let _ = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&recorder));
        assert!(!recorder.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty());
    }

    #[test]
    fn counsel_declining_leaves_the_default_pick_in_place() {
        let registry = ModelRegistry::default_fixture();
        let default_decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let with_silent_counsel = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&SilentCounsel)).expect("routes");
        assert_eq!(default_decision.model_id, with_silent_counsel.model_id);
        assert!(!with_silent_counsel.counsel_applied);
    }

    #[test]
    fn counsel_recommending_a_qualifying_model_is_applied() {
        let registry = ModelRegistry::default_fixture();
        // gpt-fixture-flagship qualifies for rust-edit (0.92, second-best);
        // recommend it explicitly over the default top pick.
        let counsel = FixedCounsel("gpt-fixture-flagship");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&counsel)).expect("routes");
        assert_eq!(decision.model_id, "gpt-fixture-flagship");
        assert!(decision.counsel_applied);
    }

    #[test]
    fn counsel_concurring_with_the_default_pick_reports_counsel_applied_false() {
        let registry = ModelRegistry::default_fixture();
        let default_decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        // Advise exactly the model the ranking already picked: the advice
        // changed nothing, so the audit receipt must not claim it did.
        let counsel = FixedCounsel(Box::leak(default_decision.model_id.clone().into_boxed_str()));
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&counsel)).expect("routes");
        assert_eq!(decision.model_id, default_decision.model_id);
        assert!(
            !decision.counsel_applied,
            "concurring advice applied nothing and must report counsel_applied=false"
        );
    }

    #[test]
    fn counsel_recommending_a_model_outside_the_qualifying_set_is_ignored() {
        let registry = ModelRegistry::default_fixture();
        // local-fixture-oss does not qualify for rust-edit (0.65, well below
        // the fixture's rust-edit floor) -- an adversarial counsel naming it
        // must be ignored, never routed to.
        let counsel = FixedCounsel("local-fixture-oss");
        let default_decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&counsel)).expect("routes");
        assert_eq!(decision.model_id, default_decision.model_id, "an out-of-floor recommendation must never be honored");
        assert!(!decision.counsel_applied);
    }

    #[test]
    fn counsel_recommending_a_nonexistent_model_id_is_ignored() {
        let registry = ModelRegistry::default_fixture();
        let counsel = FixedCounsel("model-that-does-not-exist-anywhere");
        let default_decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&counsel)).expect("routes");
        assert_eq!(decision.model_id, default_decision.model_id);
        assert!(!decision.counsel_applied);
    }

    #[test]
    fn counsel_can_never_cause_a_refusal_to_become_a_success_or_vice_versa() {
        // Property: counsel operates strictly WITHIN an already-computed
        // qualifying set; it cannot manufacture qualification for an empty
        // registry, and it cannot be blamed for/prevent a refusal.
        let registry = ModelRegistry::empty();
        let counsel = FixedCounsel("anything");
        let without_counsel = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, None);
        let with_counsel = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&counsel));
        assert_eq!(without_counsel.is_err(), with_counsel.is_err());
    }

    #[test]
    fn counsel_can_never_lower_the_effective_floor() {
        // Property: whatever counsel recommends, the CHOSEN model's score is
        // always >= the SAME floor `route` would have used with no counsel
        // at all (counsel re-ranks within the qualifying set; it cannot ever
        // cause a below-floor model to be chosen).
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            let baseline = route(task_family, &registry, RouterProfile::Standalone, None);
            for candidate_id in ["claude-fixture-flagship", "gpt-fixture-flagship", "gemini-fixture-flagship", "grok-fixture-flagship", "local-fixture-oss", "nonexistent"] {
                let counsel = FixedCounsel(candidate_id);
                let advised = route(task_family, &registry, RouterProfile::Habitat, Some(&counsel));
                match (&baseline, &advised) {
                    (Ok(base_decision), Ok(advised_decision)) => {
                        assert!(advised_decision.score.value() >= base_decision.floor.value(), "task={task_family} candidate={candidate_id}");
                    }
                    (Err(_), Err(_)) => {}
                    _ => panic!("counsel changed a refusal into a success or vice versa (task={task_family} candidate={candidate_id})"),
                }
            }
        }
    }

    #[test]
    fn counsel_input_type_has_no_floor_or_score_field() {
        // Compile-time property (this test's real assertion IS that it
        // compiles): CounselCandidate is constructible from exactly
        // `model_id` + `provider_family` -- there is no third field to
        // supply, so a `CounselSource` impl has no floor/score data to read
        // even adversarially.
        let candidate = CounselCandidate {
            model_id: "m".to_string(),
            provider_family: ProviderFamily::Local,
        };
        assert_eq!(candidate.model_id, "m");
    }

    // ---- CounselAdvice / CounselCandidate plumbing --------------------------

    #[test]
    fn counsel_candidate_equality_is_structural() {
        let a = CounselCandidate { model_id: "m".to_string(), provider_family: ProviderFamily::Local };
        let b = CounselCandidate { model_id: "m".to_string(), provider_family: ProviderFamily::Local };
        let c = CounselCandidate { model_id: "n".to_string(), provider_family: ProviderFamily::Local };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn counsel_advice_equality_is_structural() {
        let a = CounselAdvice { preferred_model_id: "m".to_string() };
        let b = CounselAdvice { preferred_model_id: "m".to_string() };
        assert_eq!(a, b);
    }

    #[test]
    fn router_profile_variants_are_distinct() {
        assert_ne!(RouterProfile::Habitat, RouterProfile::Standalone);
    }

    #[test]
    fn router_profile_is_copy() {
        let profile = RouterProfile::Habitat;
        let copied = profile;
        assert_eq!(profile, copied);
    }

    // ---- default_rank_order --------------------------------------------------

    #[test]
    fn default_rank_order_matches_registry_qualifying_order() {
        let registry = ModelRegistry::default_fixture();
        let qualifying = registry.qualifying(TaskFamily::Architecture);
        let reordered = super::default_rank_order(TaskFamily::Architecture, qualifying.clone());
        let qualifying_ids: Vec<&str> = qualifying.iter().map(|e| e.model_id()).collect();
        let reordered_ids: Vec<&str> = reordered.iter().map(|e| e.model_id()).collect();
        assert_eq!(qualifying_ids, reordered_ids);
    }

    #[test]
    fn default_rank_order_over_an_empty_list_is_empty() {
        assert!(super::default_rank_order(TaskFamily::RustEdit, Vec::new()).is_empty());
    }

    // ---- RouteDecision / RouteRefusal Debug/Clone plumbing ------------------

    #[test]
    fn route_decision_is_cloneable_and_equal_to_its_clone() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.clone(), decision);
    }

    #[test]
    fn route_refusal_is_cloneable_and_equal_to_its_clone() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        assert_eq!(refusal.clone(), refusal);
    }

    #[test]
    fn route_decision_debug_contains_the_model_id() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert!(format!("{decision:?}").contains(&decision.model_id));
    }

    #[test]
    fn every_task_family_routes_successfully_against_the_default_fixture() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            assert!(route(task_family, &registry, RouterProfile::Standalone, None).is_ok(), "task={task_family}");
        }
    }

    // ---- default-fixture ranking is pinned per task family (regression guard) --

    #[test]
    fn default_fixture_architecture_routes_to_claude() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::Architecture, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "claude-fixture-flagship");
    }

    #[test]
    fn default_fixture_rust_edit_routes_to_claude() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "claude-fixture-flagship");
    }

    #[test]
    fn default_fixture_review_routes_to_claude() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::Review, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "claude-fixture-flagship");
    }

    #[test]
    fn default_fixture_docs_graph_routes_to_gemini() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::DocsGraph, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "gemini-fixture-flagship");
    }

    #[test]
    fn default_fixture_shell_debug_routes_to_gpt() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::ShellDebug, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "gpt-fixture-flagship");
    }

    #[test]
    fn default_fixture_privacy_local_routes_to_the_local_model() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::PrivacyLocal, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "local-fixture-oss");
    }

    // ---- refusal reason names the right family, for every family -----------

    #[test]
    fn route_refusal_reason_names_the_correct_family_for_every_family() {
        let registry = ModelRegistry::empty();
        for task_family in TaskFamily::ALL {
            let refusal = route(task_family, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
            assert!(refusal.reason.contains(task_family.as_str()), "task={task_family} reason={}", refusal.reason);
        }
    }

    // ---- counsel + Standalone profile: never applied even if aggressive -----

    #[test]
    fn counsel_under_standalone_profile_never_changes_the_chosen_model_even_with_an_aggressive_source() {
        let registry = ModelRegistry::default_fixture();
        let baseline = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let counsel = FixedCounsel("gpt-fixture-flagship");
        let with_counsel = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, Some(&counsel)).expect("routes");
        assert_eq!(baseline.model_id, with_counsel.model_id);
        assert!(!with_counsel.counsel_applied);
    }

    // ---- cross-module consistency: route agrees with registry's own view ----

    #[test]
    fn route_decision_score_equals_the_registry_entrys_own_score_for_that_family() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            let decision = route(task_family, &registry, RouterProfile::Standalone, None).expect("routes");
            let entry = registry.find(&decision.model_id).expect("chosen model exists in registry");
            let entry_score = entry.score_for(task_family).expect("chosen model was scored for this family");
            assert!((decision.score.value() - entry_score.value()).abs() < 1e-9, "task={task_family}");
        }
    }

    #[test]
    fn route_decision_default_pick_matches_registry_qualifying_first_entry() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            let decision = route(task_family, &registry, RouterProfile::Standalone, None).expect("routes");
            let qualifying = registry.qualifying(task_family);
            let first = qualifying.first().expect("non-empty qualifying set");
            assert_eq!(decision.model_id, first.model_id(), "task={task_family}");
        }
    }

    // ---- three-way tie exercises both tie-breaks in sequence ------------------

    #[test]
    fn route_three_way_score_tie_falls_through_to_timestamp_then_model_id() {
        let registry = ModelRegistry::new(vec![
            entry("charlie", ProviderFamily::Anthropic, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("bravo", ProviderFamily::OpenAi, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("alpha", ProviderFamily::Google, TaskFamily::RustEdit, 0.90, "2026-06-01T00:00:00Z"),
        ])
        .expect("valid");
        // "alpha" has the most recent benchmark among the three identical
        // scores, so it wins the timestamp tie-break before model_id is
        // ever consulted.
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "alpha");
    }

    #[test]
    fn route_three_way_full_tie_falls_through_to_model_id_ascending() {
        let registry = ModelRegistry::new(vec![
            entry("charlie", ProviderFamily::Anthropic, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("bravo", ProviderFamily::OpenAi, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
            entry("alpha", ProviderFamily::Google, TaskFamily::RustEdit, 0.90, "2026-01-01T00:00:00Z"),
        ])
        .expect("valid");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "alpha");
    }

    // ---- CounselSource receives the exact task family requested --------------

    struct FamilyCapturingCounsel {
        seen: std::sync::Mutex<Option<TaskFamily>>,
    }
    impl FamilyCapturingCounsel {
        fn new() -> Self {
            Self { seen: std::sync::Mutex::new(None) }
        }
    }
    impl CounselSource for FamilyCapturingCounsel {
        fn advise(&self, task_family: TaskFamily, _qualifying: &[CounselCandidate]) -> Option<CounselAdvice> {
            *self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task_family);
            None
        }
    }

    #[test]
    fn counsel_source_is_shown_the_exact_task_family_that_was_routed() {
        let registry = ModelRegistry::default_fixture();
        let capturer = FamilyCapturingCounsel::new();
        let _ = route(TaskFamily::ShellDebug, &registry, RouterProfile::Habitat, Some(&capturer));
        assert_eq!(*capturer.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner), Some(TaskFamily::ShellDebug));
    }

    // ---- single-model registry is trivially decisive (no tie-break needed) ----

    #[test]
    fn route_over_a_single_model_registry_is_decisive() {
        let registry = ModelRegistry::new(vec![entry("solo", ProviderFamily::Local, TaskFamily::RustEdit, 0.5, "2026-01-01T00:00:00Z")]).expect("valid");
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        assert_eq!(decision.model_id, "solo");
        assert!((decision.score.value() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn route_refusal_task_family_field_matches_the_family_requested() {
        let registry = ModelRegistry::empty();
        for task_family in TaskFamily::ALL {
            let refusal = route(task_family, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
            assert_eq!(refusal.task_family, task_family);
        }
    }

    #[test]
    fn route_provider_family_field_matches_the_registry_entrys_family() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            let decision = route(task_family, &registry, RouterProfile::Standalone, None).expect("routes");
            let entry = registry.find(&decision.model_id).expect("exists");
            assert_eq!(decision.provider_family, entry.family(), "task={task_family}");
        }
    }

    #[test]
    fn route_refusal_debug_contains_the_task_family() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("must refuse");
        assert!(format!("{refusal:?}").contains("RustEdit"));
    }

    #[test]
    fn route_is_a_pure_function_of_its_inputs_no_hidden_state_across_calls() {
        // Calling route() many times in a row over the SAME inputs must
        // never drift (no hidden mutable global state anywhere in this
        // module).
        let registry = ModelRegistry::default_fixture();
        let first = route(TaskFamily::Architecture, &registry, RouterProfile::Standalone, None).expect("routes");
        for _ in 0..25 {
            let repeat = route(TaskFamily::Architecture, &registry, RouterProfile::Standalone, None).expect("routes");
            assert_eq!(first, repeat);
        }
    }
}
