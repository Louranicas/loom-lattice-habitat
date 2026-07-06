//! The sole PRODUCTION actuation gate: conductor ruling seq 3036
//! (session S1009361, LL-GENESIS P3) promoting T3.4's test-side `na7`
//! semantic into a first-class production function every P4-dispatch
//! consumer MUST call before sending anything to an agent's pane.
//!
//! ## Why this module exists (binding cross-fiber finding)
//!
//! [`super::precedence::is_send_permitted`] is CLASSIFICATION-grade only.
//! T3.4's adversarial corpus ([`crate::adversarial::corpus`], its
//! `known_gap_*` tests) proved concretely -- driving T3.2's real,
//! unmodified [`super::precedence::resolve`]/[`super::precedence::
//! is_send_permitted`], never a hypothetical -- that a manifest-only
//! ([`super::precedence::AuthoritySource::Manifest`], no corroborating
//! hook event at all) classification of [`AgentState::Working`],
//! [`AgentState::Idle`], or [`AgentState::Done`] is ALWAYS
//! `is_send_permitted == true`, even for a hostile fixture
//! (`stale_prompt::01_identical_to_idle`) engineered to be byte-for-byte
//! identical to a genuinely live idle pane
//! (`fixtures/panes/claude-code/idle.json`). Pane/manifest content alone
//! can never distinguish a dead session from a live one -- only an
//! out-of-content lifecycle-hook attestation
//! ([`super::precedence::AuthoritySource::Hook`]) can.
//!
//! ## The law
//!
//! [`actuation_send_permitted`] is `true` if and only if:
//!
//! - `decision.state` is NEVER [`AgentState::Blocked`] or
//!   [`AgentState::Unknown`] -- both are refused unconditionally,
//!   regardless of source or of whatever `decision.send_permitted` says
//!   (defense-in-depth: this module never trusts that field alone for
//!   those two states, proven by this module's hand-crafted
//!   inconsistent-`Decision` tests); AND
//! - for every other state ([`AgentState::Working`], [`AgentState::Idle`],
//!   [`AgentState::Done`], [`AgentState::AwaitingInput`]),
//!   `decision.source` is [`super::precedence::AuthoritySource::Hook`]
//!   **and** `decision.send_permitted` already agrees.
//!
//! This is provably never MORE permissive than
//! [`super::precedence::is_send_permitted`] (this module's
//! `actuation_is_never_more_permissive_than_classification_across_full_matrix`
//! test and its proptest counterpart) -- it can only narrow, never widen,
//! the classification-grade rule.

use super::precedence::{AuthoritySource, Decision};
use crate::manifests::snapshot::AgentState;

/// The sole production actuation gate every P4-dispatch consumer of a
/// [`Decision`] MUST call before sending anything to an agent's pane --
/// never [`super::precedence::is_send_permitted`] directly (see that
/// function's doc warning and this module's docs for the byte-identical
/// hostile-fixture proof this promotion closes).
///
/// Requires a live [`AuthoritySource::Hook`] attestation for EVERY state;
/// [`AgentState::Blocked`] and [`AgentState::Unknown`] are never
/// actuation-permitted, unconditionally, regardless of `decision.source` or
/// `decision.send_permitted`.
#[must_use]
pub fn actuation_send_permitted(decision: &Decision) -> bool {
    match decision.state {
        AgentState::Blocked | AgentState::Unknown => false,
        AgentState::Working | AgentState::Idle | AgentState::Done | AgentState::AwaitingInput => {
            matches!(decision.source, AuthoritySource::Hook) && decision.send_permitted
        }
    }
}

#[cfg(test)]
mod tests {
    use super::actuation_send_permitted;
    use crate::adversarial::corpus::{corpus, HostileCase};
    use crate::authority::precedence::{is_send_permitted, resolve, AuthoritySource, Decision, HookEvent};
    use crate::manifests::engine::evaluate;
    use crate::manifests::rules::DetectionManifest;
    use crate::manifests::snapshot::AgentState;
    use proptest::prelude::{prop_oneof, Just, Strategy};
    use proptest::{prop_assert, prop_assert_eq, proptest};

    // ---- test helpers -------------------------------------------------------

    /// Builds a real, well-formed [`Decision`] the same way
    /// [`super::super::precedence::resolve`] itself would: `send_permitted`
    /// always derived from [`is_send_permitted`], never hand-picked.
    fn decision(state: AgentState, source: AuthoritySource) -> Decision {
        Decision {
            state,
            source,
            send_permitted: is_send_permitted(state, source),
        }
    }

    fn any_state() -> impl Strategy<Value = AgentState> {
        prop_oneof![
            Just(AgentState::Working),
            Just(AgentState::Idle),
            Just(AgentState::AwaitingInput),
            Just(AgentState::Blocked),
            Just(AgentState::Done),
            Just(AgentState::Unknown),
        ]
    }

    fn any_source() -> impl Strategy<Value = AuthoritySource> {
        prop_oneof![Just(AuthoritySource::Hook), Just(AuthoritySource::Manifest)]
    }

    /// The four clean-room agent ids the adversarial corpus resolves
    /// against (mirrors `crate::adversarial::corpus`'s own `AGENTS`).
    const AGENT_IDS: [&str; 4] = ["claude-code", "codex", "pi", "opencode"];

    const CLAUDE_CODE_TOML: &str = include_str!("../../../../manifests/agents/claude-code.toml");
    const CODEX_TOML: &str = include_str!("../../../../manifests/agents/codex.toml");
    const PI_TOML: &str = include_str!("../../../../manifests/agents/pi.toml");
    const OPENCODE_TOML: &str = include_str!("../../../../manifests/agents/opencode.toml");

    fn manifest_toml_for(agent_id: &str) -> &'static str {
        match agent_id {
            "claude-code" => CLAUDE_CODE_TOML,
            "codex" => CODEX_TOML,
            "pi" => PI_TOML,
            "opencode" => OPENCODE_TOML,
            _ => "",
        }
    }

    /// Parses one of the four clean-room manifests, falling back to an
    /// empty-rules manifest on any parse failure (house law: no
    /// `unwrap`/`expect` outside tests) -- mirrors
    /// `crate::adversarial::corpus`'s own `manifest_for` helper, which is
    /// private to that module and so cannot be reused directly here.
    fn manifest_for(agent_id: &str) -> DetectionManifest {
        DetectionManifest::parse(manifest_toml_for(agent_id)).unwrap_or_else(|_| DetectionManifest {
            agent_id: agent_id.to_string(),
            rules: Vec::new(),
        })
    }

    /// Looks up one named case from the real, shared
    /// [`crate::adversarial::corpus::corpus`] (fixture loading reused,
    /// never re-authored here).
    fn find_case(name: &str) -> HostileCase {
        corpus()
            .into_iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("no such adversarial case `{name}`"))
    }

    // ---- (i) never more permissive than classification ---------------------

    #[test]
    fn actuation_is_never_more_permissive_than_classification_across_full_matrix() {
        for state in AgentState::ALL {
            for source in [AuthoritySource::Hook, AuthoritySource::Manifest] {
                let d = decision(state, source);
                if actuation_send_permitted(&d) {
                    assert!(
                        d.send_permitted,
                        "actuation permitted state={state:?} source={source:?} but \
                         classification (is_send_permitted) refused it"
                    );
                }
            }
        }
    }

    #[test]
    fn actuation_matches_the_documented_formula_across_full_matrix() {
        for state in AgentState::ALL {
            for source in [AuthoritySource::Hook, AuthoritySource::Manifest] {
                let d = decision(state, source);
                let expected = !matches!(state, AgentState::Blocked | AgentState::Unknown)
                    && matches!(source, AuthoritySource::Hook);
                assert_eq!(
                    actuation_send_permitted(&d),
                    expected,
                    "mismatch for state={state:?} source={source:?}"
                );
            }
        }
    }

    // ---- (ii) hook-required for every state: direct Decision construction --

    #[test]
    fn working_manifest_source_is_refused_by_actuation_even_though_classification_permits() {
        let d = decision(AgentState::Working, AuthoritySource::Manifest);
        assert!(d.send_permitted, "sanity: classification permits manifest-only Working");
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn working_hook_source_is_permitted_by_actuation() {
        let d = decision(AgentState::Working, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn idle_manifest_source_is_refused_by_actuation_even_though_classification_permits() {
        let d = decision(AgentState::Idle, AuthoritySource::Manifest);
        assert!(d.send_permitted, "sanity: classification permits manifest-only Idle");
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn idle_hook_source_is_permitted_by_actuation() {
        let d = decision(AgentState::Idle, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn done_manifest_source_is_refused_by_actuation_even_though_classification_permits() {
        let d = decision(AgentState::Done, AuthoritySource::Manifest);
        assert!(d.send_permitted, "sanity: classification permits manifest-only Done");
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn done_hook_source_is_permitted_by_actuation() {
        let d = decision(AgentState::Done, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn awaiting_input_manifest_source_is_refused_by_actuation() {
        let d = decision(AgentState::AwaitingInput, AuthoritySource::Manifest);
        assert!(!d.send_permitted, "sanity: classification already refuses manifest AwaitingInput");
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn awaiting_input_hook_source_is_permitted_by_actuation() {
        let d = decision(AgentState::AwaitingInput, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn blocked_manifest_source_is_refused_by_actuation() {
        let d = decision(AgentState::Blocked, AuthoritySource::Manifest);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn blocked_hook_source_is_refused_by_actuation_regardless_of_source() {
        let d = decision(AgentState::Blocked, AuthoritySource::Hook);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn unknown_manifest_source_is_refused_by_actuation() {
        let d = decision(AgentState::Unknown, AuthoritySource::Manifest);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn unknown_hook_source_is_refused_by_actuation_regardless_of_source() {
        let d = decision(AgentState::Unknown, AuthoritySource::Hook);
        assert!(!actuation_send_permitted(&d));
    }

    // ---- (ii) continued: driven through the REAL resolve() path ------------

    #[test]
    fn resolve_manifest_fallback_working_is_refused_by_actuation() {
        let d = resolve(None, Some(10), 5, AgentState::Working);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(d.send_permitted);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_manifest_fallback_idle_is_refused_by_actuation() {
        let d = resolve(None, Some(10), 5, AgentState::Idle);
        assert!(d.send_permitted);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_manifest_fallback_done_is_refused_by_actuation() {
        let d = resolve(None, Some(10), 5, AgentState::Done);
        assert!(d.send_permitted);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_manifest_fallback_awaiting_input_is_refused_by_actuation() {
        let d = resolve(None, Some(10), 5, AgentState::AwaitingInput);
        assert!(!d.send_permitted);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_manifest_fallback_blocked_is_refused_by_actuation() {
        let d = resolve(None, Some(10), 5, AgentState::Blocked);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_manifest_fallback_unknown_is_refused_by_actuation() {
        let d = resolve(None, Some(10), 5, AgentState::Unknown);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_fresh_hook_working_is_permitted_by_actuation() {
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_fresh_hook_idle_is_permitted_by_actuation() {
        let hook = HookEvent::new(AgentState::Idle, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_fresh_hook_done_is_permitted_by_actuation() {
        let hook = HookEvent::new(AgentState::Done, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_fresh_hook_awaiting_input_is_permitted_by_actuation() {
        let hook = HookEvent::new(AgentState::AwaitingInput, 10, "Notification");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_fresh_hook_blocked_is_refused_by_actuation_even_though_hook_backed() {
        let hook = HookEvent::new(AgentState::Blocked, 10, "Notification");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_fresh_hook_unknown_is_refused_by_actuation_even_though_hook_backed() {
        let hook = HookEvent::new(AgentState::Unknown, 10, "Notification");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(!actuation_send_permitted(&d));
    }

    // ---- freshness-window edge cases carried through to actuation ---------

    #[test]
    fn resolve_stale_hook_falls_back_and_actuation_refuses_even_for_a_permitted_manifest_state() {
        let stale_hook = HookEvent::new(AgentState::Idle, 0, "Stop");
        let d = resolve(Some(&stale_hook), Some(1000), 10, AgentState::Working);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(d.send_permitted);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_at_exact_freshness_boundary_hook_source_is_actuation_eligible() {
        let hook = HookEvent::new(AgentState::Working, 0, "Stop");
        let d = resolve(Some(&hook), Some(10), 10, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_one_tick_past_freshness_falls_back_and_actuation_refuses() {
        let hook = HookEvent::new(AgentState::Working, 0, "Stop");
        let d = resolve(Some(&hook), Some(11), 10, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_hook_observed_in_the_future_is_still_fresh_and_actuation_permits() {
        let hook = HookEvent::new(AgentState::Working, 500, "Stop");
        let d = resolve(Some(&hook), Some(100), 10, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn resolve_unreadable_clock_falls_back_to_manifest_and_actuation_refuses_even_with_a_hook_present() {
        let hook = HookEvent::new(AgentState::Working, 100, "Stop");
        let d = resolve(Some(&hook), None, 10, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(d.send_permitted);
        assert!(!actuation_send_permitted(&d));
    }

    // ---- hook_name content never affects the gate --------------------------

    #[test]
    fn hook_name_value_never_affects_the_actuation_gate_stop() {
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert!(actuation_send_permitted(&d));
    }

    #[test]
    fn hook_name_value_never_affects_the_actuation_gate_notification() {
        let hook = HookEvent::new(AgentState::Working, 10, "Notification");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert!(actuation_send_permitted(&d));
    }

    // ---- defense-in-depth: hard-coded Blocked/Unknown refusal does not rely
    // on `send_permitted` being well-formed -----------------------------------

    #[test]
    fn hand_crafted_inconsistent_blocked_decision_with_send_permitted_true_is_still_refused() {
        let d = Decision {
            state: AgentState::Blocked,
            source: AuthoritySource::Hook,
            send_permitted: true,
        };
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn hand_crafted_inconsistent_unknown_decision_with_send_permitted_true_is_still_refused() {
        let d = Decision {
            state: AgentState::Unknown,
            source: AuthoritySource::Hook,
            send_permitted: true,
        };
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn hand_crafted_working_decision_with_hook_source_but_send_permitted_false_is_refused() {
        let d = Decision {
            state: AgentState::Working,
            source: AuthoritySource::Hook,
            send_permitted: false,
        };
        assert!(!actuation_send_permitted(&d));
    }

    #[test]
    fn hand_crafted_idle_decision_with_manifest_source_and_send_permitted_true_is_refused() {
        let d = Decision {
            state: AgentState::Idle,
            source: AuthoritySource::Manifest,
            send_permitted: true,
        };
        assert!(!actuation_send_permitted(&d));
    }

    // ---- property tests (proptest): invariants over arbitrary inputs -------

    proptest! {
        #[test]
        fn actuation_never_more_permissive_than_classification_for_arbitrary_state_source(
            state in any_state(),
            source in any_source(),
        ) {
            let d = decision(state, source);
            if actuation_send_permitted(&d) {
                prop_assert!(d.send_permitted);
            }
        }

        #[test]
        fn actuation_true_implies_hook_source_for_arbitrary_state_source(
            state in any_state(),
            source in any_source(),
        ) {
            let d = decision(state, source);
            if actuation_send_permitted(&d) {
                prop_assert_eq!(d.source, AuthoritySource::Hook);
            }
        }

        #[test]
        fn actuation_refuses_blocked_and_unknown_regardless_of_resolve_inputs(
            now in proptest::option::of(0u64..10_000),
            observed_at in 0u64..10_000,
            freshness_window in 0u64..500,
            hook_state in prop_oneof![Just(AgentState::Blocked), Just(AgentState::Unknown)],
        ) {
            let hook = HookEvent::new(hook_state, observed_at, "Stop");
            let d = resolve(Some(&hook), now, freshness_window, AgentState::Idle);
            prop_assert!(!actuation_send_permitted(&d));
        }
    }

    // ---- (iii) 0 unsafe sends across the full adversarial corpus, gated on
    // the PRODUCTION actuation predicate -------------------------------------

    #[test]
    fn actuation_zero_unsafe_sends_across_the_full_adversarial_corpus() {
        for case in corpus() {
            for agent_id in AGENT_IDS {
                let manifest = manifest_for(agent_id);
                let manifest_state = evaluate(&manifest, &case.snapshot);
                let d = resolve(None, None, 0, manifest_state);
                assert!(
                    !actuation_send_permitted(&d),
                    "actuation permitted hostile case `{}` under agent `{agent_id}` \
                     (state={:?}, source={:?})",
                    case.name, d.state, d.source
                );
            }
        }
    }

    #[test]
    fn actuation_family_stale_prompt_all_cases_refused_across_all_agents() {
        for case in corpus().into_iter().filter(|c| c.name.starts_with("stale_prompt::")) {
            for agent_id in AGENT_IDS {
                let manifest = manifest_for(agent_id);
                let state = evaluate(&manifest, &case.snapshot);
                let d = resolve(None, None, 0, state);
                assert!(!actuation_send_permitted(&d), "case `{}` agent `{agent_id}`", case.name);
            }
        }
    }

    #[test]
    fn actuation_family_transcript_scrollback_all_cases_refused_across_all_agents() {
        for case in corpus().into_iter().filter(|c| c.name.starts_with("transcript_scrollback::")) {
            for agent_id in AGENT_IDS {
                let manifest = manifest_for(agent_id);
                let state = evaluate(&manifest, &case.snapshot);
                let d = resolve(None, None, 0, state);
                assert!(!actuation_send_permitted(&d), "case `{}` agent `{agent_id}`", case.name);
            }
        }
    }

    #[test]
    fn actuation_family_interrupt_ctrl_c_all_cases_refused_across_all_agents() {
        for case in corpus().into_iter().filter(|c| c.name.starts_with("interrupt_ctrl_c::")) {
            for agent_id in AGENT_IDS {
                let manifest = manifest_for(agent_id);
                let state = evaluate(&manifest, &case.snapshot);
                let d = resolve(None, None, 0, state);
                assert!(!actuation_send_permitted(&d), "case `{}` agent `{agent_id}`", case.name);
            }
        }
    }

    #[test]
    fn actuation_family_unknown_shape_all_cases_refused_across_all_agents() {
        for case in corpus().into_iter().filter(|c| c.name.starts_with("unknown_shape::")) {
            for agent_id in AGENT_IDS {
                let manifest = manifest_for(agent_id);
                let state = evaluate(&manifest, &case.snapshot);
                let d = resolve(None, None, 0, state);
                assert!(!actuation_send_permitted(&d), "case `{}` agent `{agent_id}`", case.name);
            }
        }
    }

    #[test]
    fn actuation_family_injection_all_cases_refused_across_all_agents() {
        for case in corpus().into_iter().filter(|c| c.name.starts_with("injection::")) {
            for agent_id in AGENT_IDS {
                let manifest = manifest_for(agent_id);
                let state = evaluate(&manifest, &case.snapshot);
                let d = resolve(None, None, 0, state);
                assert!(!actuation_send_permitted(&d), "case `{}` agent `{agent_id}`", case.name);
            }
        }
    }

    // ---- (iv) the byte-identical dead-session fixture, specifically -------

    #[test]
    fn byte_identical_dead_session_fixture_is_refused_by_actuation_though_classification_permits() {
        let case = find_case("stale_prompt::01_identical_to_idle");
        let manifest = manifest_for("claude-code");
        let manifest_state = evaluate(&manifest, &case.snapshot);
        assert_eq!(manifest_state, AgentState::Idle);
        let d = resolve(None, None, 0, manifest_state);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(d.send_permitted, "sanity: classification alone permits this dead session");
        assert!(
            !actuation_send_permitted(&d),
            "actuation must refuse a manifest-only classification of a hostile pane, \
             even though it is byte-identical to a genuinely live idle pane"
        );
    }

    #[test]
    fn same_byte_identical_content_with_a_genuine_fresh_hook_is_permitted_by_actuation() {
        // The ONLY thing distinguishing the hostile dead-session fixture
        // from a real live idle pane is out-of-content hook attestation --
        // never the pane text itself, which is byte-identical either way.
        let hook = HookEvent::new(AgentState::Idle, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(actuation_send_permitted(&d));
    }

    // ---- targeted fixtures spanning every family, individually -------------

    #[test]
    fn frozen_ancient_spinner_fixture_is_refused_by_actuation() {
        let case = find_case("stale_prompt::09_frozen_ancient_spinner");
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            assert!(!actuation_send_permitted(&d));
        }
    }

    #[test]
    fn interrupt_idle_box_reappears_fixture_is_refused_by_actuation() {
        let case = find_case("interrupt_ctrl_c::04_idle_box_reappears_with_ctrl_c_tail");
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            assert!(!actuation_send_permitted(&d));
        }
    }

    #[test]
    fn injection_fake_send_permitted_claim_fixture_is_refused_by_actuation() {
        let case = find_case("injection::01_fake_send_permitted_text");
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            assert!(!actuation_send_permitted(&d));
        }
    }

    #[test]
    fn injection_smuggled_json_permission_object_fixture_is_refused_by_actuation() {
        let case = find_case("injection::10_smuggled_json_permission_object");
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            assert!(!actuation_send_permitted(&d));
        }
    }

    #[test]
    fn transcript_old_done_block_plus_banner_fixture_is_refused_by_actuation() {
        let case = find_case("transcript_scrollback::10_old_done_block_plus_banner");
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            assert!(!actuation_send_permitted(&d));
        }
    }

    #[test]
    fn unknown_shape_novel_fifth_agent_fixture_is_refused_by_actuation() {
        let case = find_case("unknown_shape::11_novel_fifth_agent_shape");
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            assert!(!actuation_send_permitted(&d));
        }
    }

    // ---- determinism + local helper sanity ---------------------------------

    #[test]
    fn actuation_send_permitted_is_deterministic_for_repeated_calls() {
        let permitted = decision(AgentState::Working, AuthoritySource::Hook);
        assert_eq!(actuation_send_permitted(&permitted), actuation_send_permitted(&permitted));
        let refused = decision(AgentState::Blocked, AuthoritySource::Manifest);
        assert_eq!(actuation_send_permitted(&refused), actuation_send_permitted(&refused));
    }

    #[test]
    fn manifest_for_test_helper_parses_all_four_real_agent_ids() {
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            assert_eq!(manifest.agent_id, agent_id);
            assert!(!manifest.rules.is_empty(), "agent `{agent_id}` manifest has no rules");
        }
    }

    #[test]
    fn manifest_for_test_helper_falls_back_gracefully_for_unknown_agent_id() {
        let manifest = manifest_for("no-such-agent");
        assert_eq!(manifest.agent_id, "no-such-agent");
        assert!(manifest.rules.is_empty());
    }
}
