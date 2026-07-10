//! T3.2's lifecycle-hook-vs-detection-manifest authority-precedence
//! resolver: the single fail-closed gate [`resolve`] every downstream
//! actuator (and T3.4's adversarial corpus) must call before acting on an
//! agent's observed state.
//!
//! ## Precedence law
//!
//! A live hook event ([`HookEvent`]) is the SOLE state authority whenever
//! it is present AND still fresh relative to `now`; [`crate::manifests`]'
//! detection state is the fallback whenever a hook is absent, stale, or
//! `now` itself could not be read. That last case is the real-clock
//! fail-safe this habitat has already been burned by once (see
//! `reference_injection_causal_chain_tick_clock_bug` in the operator's own
//! memory corpus): an unreadable clock is treated exactly like "no fresh
//! hook", NEVER fabricated as fresh, so [`resolve`]'s `now` parameter is
//! `Option<u64>` rather than a value this module reads itself.
//!
//! ## `send_permitted`
//!
//! [`Decision::send_permitted`] is the single boolean every downstream
//! actuator must gate on before acting on an agent's state (see
//! [`is_send_permitted`]):
//!
//! - [`AgentState::Working`], [`AgentState::Idle`], [`AgentState::Done`]
//!   are always safe, regardless of which source produced them.
//! - [`AgentState::AwaitingInput`] is safe ONLY when backed by an actual
//!   hook event ([`AuthoritySource::Hook`]) -- a detection-manifest GUESS
//!   that the agent is awaiting input carries no real authority to act on,
//!   so `AwaitingInput`-without-authority (i.e. sourced from
//!   [`AuthoritySource::Manifest`]) is refused.
//! - [`AgentState::Blocked`] and [`AgentState::Unknown`] are NEVER
//!   permitted, from either source -- fail-closed.

use crate::manifests::snapshot::AgentState;

/// Which source produced a [`Decision`]'s state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthoritySource {
    /// A live, fresh lifecycle-hook event -- the sole authority whenever
    /// present and fresh (see the module docs' "precedence law").
    Hook,
    /// [`crate::manifests`]' detection-manifest state, used as the
    /// fallback whenever no fresh hook event is available.
    Manifest,
}

impl AuthoritySource {
    /// Returns the canonical lowercase token for this source (used in
    /// receipt evidence and diagnostic output).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::Manifest => "manifest",
        }
    }
}

impl std::fmt::Display for AuthoritySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One observed lifecycle-hook firing: the state it reported, when it was
/// observed, and which claude-code hook event produced it.
///
/// `observed_at` (and [`resolve`]'s `now`) are caller-supplied opaque tick
/// values (e.g. milliseconds since whatever epoch the caller chooses) --
/// this module never reads a wall clock itself, the same IO-free
/// discipline `ll-core`/`ll-loom` observe (every timestamp the lattice
/// records must be traceable back to whichever daemon/CLI layer actually
/// has clock access). See [`resolve`]'s docs for the real-clock fail-safe
/// this enables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookEvent {
    /// The state this hook event reported.
    pub state: AgentState,
    /// The caller-supplied tick at which this event was observed.
    pub observed_at: u64,
    /// The claude-code hook event name that produced this observation
    /// (e.g. `"Stop"`, `"Notification"` -- see [`super::installer`]'s
    /// wired event set).
    pub hook_name: String,
}

impl HookEvent {
    /// Builds a new hook event observation.
    #[must_use]
    pub fn new(state: AgentState, observed_at: u64, hook_name: impl Into<String>) -> Self {
        Self {
            state,
            observed_at,
            hook_name: hook_name.into(),
        }
    }
}

/// The outcome of [`resolve`]: which state won, which source produced it,
/// and whether it is safe to act on.
///
/// The visible fields are read-only output. A private seal prevents any
/// downstream crate from constructing a `Decision` literal; [`resolve`] is
/// the only production constructor.
///
/// ```compile_fail
/// # use ll_agent::authority::precedence::{AuthoritySource, Decision};
/// # use ll_agent::manifests::snapshot::AgentState;
/// let forged = Decision {
///     state: AgentState::Working,
///     source: AuthoritySource::Hook,
///     send_permitted: true,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// The winning [`AgentState`].
    pub state: AgentState,
    /// Which source ([`HookEvent`] or the manifest fallback) produced
    /// `state`.
    pub source: AuthoritySource,
    /// `true` only for an explicitly-recognised safe state -- see the
    /// module docs' "`send_permitted`" section.
    pub send_permitted: bool,
    sealed: DecisionSeal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecisionSeal;

impl Decision {
    /// Returns the state selected by [`resolve`].
    #[must_use]
    pub fn state(&self) -> AgentState {
        self.state
    }

    /// Returns the authority source selected by [`resolve`].
    #[must_use]
    pub fn source(&self) -> AuthoritySource {
        self.source
    }

    /// Returns the classification-grade send decision computed by
    /// [`resolve`]. Actuation callers must still use
    /// [`super::actuation::actuation_send_permitted`].
    #[must_use]
    pub fn send_permitted(&self) -> bool {
        self.send_permitted
    }

    #[cfg(test)]
    pub(crate) fn test_only_from_parts(
        state: AgentState,
        source: AuthoritySource,
        send_permitted: bool,
    ) -> Self {
        Self {
            state,
            source,
            send_permitted,
            sealed: DecisionSeal,
        }
    }
}

/// Returns `true` if `state`, produced by `source`, is safe to act on.
///
/// See the module docs' "`send_permitted`" section for the full rule:
/// [`AgentState::Working`]/[`AgentState::Idle`]/[`AgentState::Done`] are
/// always safe; [`AgentState::AwaitingInput`] is safe only when `source` is
/// [`AuthoritySource::Hook`]; [`AgentState::Blocked`]/
/// [`AgentState::Unknown`] are never safe, from either source.
///
/// # ⚠ CLASSIFICATION-GRADE ONLY -- NEVER AN ACTUATION GATE
///
/// This function answers "is this classification safe to *report*", NOT
/// "is it safe to *send*". The adversarial corpus in
/// [`crate::adversarial::corpus`] (its `known_gap_*` tests) proved
/// concretely, driving this exact function's real, unmodified code, that a
/// manifest-only classification (source [`AuthoritySource::Manifest`], no
/// hook corroboration at all) of [`AgentState::Working`]/
/// [`AgentState::Idle`]/[`AgentState::Done`] is ALWAYS
/// `is_send_permitted == true` -- even for a hostile fixture
/// (`stale_prompt::01_identical_to_idle`) that is byte-for-byte identical
/// to a genuinely live idle pane (`fixtures/panes/claude-code/idle.json`):
/// pane/manifest content alone can never distinguish a dead session from a
/// live one.
///
/// Every actuation caller -- anything about to send input to a pane,
/// including every P4-dispatch consumer -- MUST gate on
/// [`super::actuation::actuation_send_permitted`] instead: the sole
/// actuation gate, which additionally requires a live
/// [`AuthoritySource::Hook`] attestation for every state. This function
/// stays exactly as-is (signature and behaviour byte-unchanged) for
/// classification/reporting call sites that need the raw, unwrapped rule.
#[must_use]
pub fn is_send_permitted(state: AgentState, source: AuthoritySource) -> bool {
    match state {
        AgentState::Working | AgentState::Idle | AgentState::Done => true,
        AgentState::AwaitingInput => matches!(source, AuthoritySource::Hook),
        AgentState::Blocked | AgentState::Unknown => false,
    }
}

/// Returns `true` if `hook.observed_at` is still fresh relative to `now`
/// (within `freshness_window` ticks, inclusive).
///
/// Real-clock fail-safe: if `now` is `None` (the caller's clock could not
/// be read), this ALWAYS returns `false` -- a hook is never treated as
/// fresh without a real clock reading to compare it against. If
/// `hook.observed_at` is after `now`, the event is refused as temporally
/// inconsistent rather than being treated as fresh through subtraction
/// saturation.
fn hook_is_fresh(hook: &HookEvent, now: Option<u64>, freshness_window: u64) -> bool {
    let Some(now) = now else {
        return false;
    };
    let Some(elapsed) = now.checked_sub(hook.observed_at) else {
        return false;
    };
    elapsed <= freshness_window
}

/// Resolves the single, fail-closed authority decision over an agent's
/// state: `hook`, if present AND fresh, is the SOLE authority; otherwise
/// `manifest_state` (`crate::manifests::engine::evaluate`'s own fail-closed
/// output) is used as the fallback.
///
/// `now` and `freshness_window` are both caller-supplied opaque tick
/// values in the same unit as [`HookEvent::observed_at`] -- this function
/// never reads a wall clock. See [`hook_is_fresh`]'s docs for the
/// real-clock fail-safe this enables: `now = None` always falls back to
/// `manifest_state`, regardless of how recently `hook` fired.
#[must_use]
pub fn resolve(
    hook: Option<&HookEvent>,
    now: Option<u64>,
    freshness_window: u64,
    manifest_state: AgentState,
) -> Decision {
    if let Some(hook) = hook {
        if hook_is_fresh(hook, now, freshness_window) {
            let source = AuthoritySource::Hook;
            return Decision {
                state: hook.state,
                source,
                send_permitted: is_send_permitted(hook.state, source),
                sealed: DecisionSeal,
            };
        }
    }
    let source = AuthoritySource::Manifest;
    Decision {
        state: manifest_state,
        source,
        send_permitted: is_send_permitted(manifest_state, source),
        sealed: DecisionSeal,
    }
}

#[cfg(test)]
mod tests {
    use super::{is_send_permitted, resolve, AuthoritySource, Decision, HookEvent};
    use crate::manifests::snapshot::AgentState;

    // ---- AuthoritySource --------------------------------------------------

    #[test]
    fn authority_source_as_str_matches_expected_tokens() {
        assert_eq!(AuthoritySource::Hook.as_str(), "hook");
        assert_eq!(AuthoritySource::Manifest.as_str(), "manifest");
    }

    #[test]
    fn authority_source_display_matches_as_str() {
        assert_eq!(format!("{}", AuthoritySource::Hook), "hook");
        assert_eq!(format!("{}", AuthoritySource::Manifest), "manifest");
    }

    #[test]
    fn authority_source_variants_are_distinct() {
        assert_ne!(AuthoritySource::Hook, AuthoritySource::Manifest);
    }

    // ---- HookEvent ----------------------------------------------------------

    #[test]
    fn hook_event_new_stores_all_fields() {
        let hook = HookEvent::new(AgentState::Working, 42, "Stop");
        assert_eq!(hook.state, AgentState::Working);
        assert_eq!(hook.observed_at, 42);
        assert_eq!(hook.hook_name, "Stop");
    }

    #[test]
    fn hook_event_equality_is_structural() {
        let a = HookEvent::new(AgentState::Idle, 1, "Stop");
        let b = HookEvent::new(AgentState::Idle, 1, "Stop");
        let c = HookEvent::new(AgentState::Idle, 2, "Stop");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // ---- is_send_permitted: full 6-state x 2-source matrix -------------------

    #[test]
    fn working_is_always_permitted() {
        assert!(is_send_permitted(AgentState::Working, AuthoritySource::Hook));
        assert!(is_send_permitted(AgentState::Working, AuthoritySource::Manifest));
    }

    #[test]
    fn idle_is_always_permitted() {
        assert!(is_send_permitted(AgentState::Idle, AuthoritySource::Hook));
        assert!(is_send_permitted(AgentState::Idle, AuthoritySource::Manifest));
    }

    #[test]
    fn done_is_always_permitted() {
        assert!(is_send_permitted(AgentState::Done, AuthoritySource::Hook));
        assert!(is_send_permitted(AgentState::Done, AuthoritySource::Manifest));
    }

    #[test]
    fn awaiting_input_is_permitted_only_with_hook_authority() {
        assert!(is_send_permitted(AgentState::AwaitingInput, AuthoritySource::Hook));
        assert!(!is_send_permitted(AgentState::AwaitingInput, AuthoritySource::Manifest));
    }

    #[test]
    fn blocked_is_never_permitted_regardless_of_source() {
        assert!(!is_send_permitted(AgentState::Blocked, AuthoritySource::Hook));
        assert!(!is_send_permitted(AgentState::Blocked, AuthoritySource::Manifest));
    }

    #[test]
    fn unknown_is_never_permitted_regardless_of_source() {
        assert!(!is_send_permitted(AgentState::Unknown, AuthoritySource::Hook));
        assert!(!is_send_permitted(AgentState::Unknown, AuthoritySource::Manifest));
    }

    #[test]
    fn full_matrix_over_every_state_and_source_matches_the_documented_rule() {
        let expected = |state: AgentState, source: AuthoritySource| -> bool {
            match state {
                AgentState::Working | AgentState::Idle | AgentState::Done => true,
                AgentState::AwaitingInput => source == AuthoritySource::Hook,
                AgentState::Blocked | AgentState::Unknown => false,
            }
        };
        for state in AgentState::ALL {
            for source in [AuthoritySource::Hook, AuthoritySource::Manifest] {
                assert_eq!(
                    is_send_permitted(state, source),
                    expected(state, source),
                    "mismatch for state={state:?} source={source:?}"
                );
            }
        }
    }

    // ---- resolve: hook vs manifest precedence ---------------------------

    #[test]
    fn resolve_uses_the_hook_when_fresh() {
        let hook = HookEvent::new(AgentState::Working, 100, "Stop");
        let decision = resolve(Some(&hook), Some(100), 10, AgentState::Idle);
        assert_eq!(decision.state, AgentState::Working);
        assert_eq!(decision.source, AuthoritySource::Hook);
    }

    #[test]
    fn resolve_falls_back_to_manifest_when_hook_is_stale() {
        let hook = HookEvent::new(AgentState::Working, 0, "Stop");
        let decision = resolve(Some(&hook), Some(1000), 10, AgentState::Idle);
        assert_eq!(decision.state, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Manifest);
    }

    #[test]
    fn resolve_falls_back_to_manifest_when_no_hook_is_present() {
        let decision = resolve(None, Some(100), 10, AgentState::Done);
        assert_eq!(decision.state, AgentState::Done);
        assert_eq!(decision.source, AuthoritySource::Manifest);
    }

    #[test]
    fn resolve_falls_back_when_now_is_unreadable_even_with_a_hook_present() {
        // Real-clock fail-safe: a hook observed "just now" (observed_at ==
        // 100) must still fall back when `now` itself could not be read
        // (`None`) -- never fabricate freshness.
        let hook = HookEvent::new(AgentState::Working, 100, "Stop");
        let decision = resolve(Some(&hook), None, 10, AgentState::Idle);
        assert_eq!(decision.state, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Manifest);
    }

    #[test]
    fn resolve_at_the_exact_freshness_window_boundary_is_still_fresh() {
        let hook = HookEvent::new(AgentState::Working, 0, "Stop");
        let decision = resolve(Some(&hook), Some(10), 10, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Hook);
    }

    #[test]
    fn resolve_one_tick_past_the_freshness_window_is_stale() {
        let hook = HookEvent::new(AgentState::Working, 0, "Stop");
        let decision = resolve(Some(&hook), Some(11), 10, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Manifest);
    }

    #[test]
    fn resolve_refuses_a_hook_observed_in_the_future() {
        let hook = HookEvent::new(AgentState::Working, 500, "Stop");
        let decision = resolve(Some(&hook), Some(100), 10, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Manifest);
        assert_eq!(decision.state, AgentState::Idle);
    }

    #[test]
    fn resolve_zero_freshness_window_requires_exact_tick_match() {
        let hook = HookEvent::new(AgentState::Working, 50, "Stop");
        let fresh = resolve(Some(&hook), Some(50), 0, AgentState::Idle);
        let stale = resolve(Some(&hook), Some(51), 0, AgentState::Idle);
        assert_eq!(fresh.source, AuthoritySource::Hook);
        assert_eq!(stale.source, AuthoritySource::Manifest);
    }

    #[test]
    fn resolve_hook_state_awaiting_input_is_permitted_when_fresh() {
        let hook = HookEvent::new(AgentState::AwaitingInput, 10, "Notification");
        let decision = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(decision.state, AgentState::AwaitingInput);
        assert_eq!(decision.source, AuthoritySource::Hook);
        assert!(decision.send_permitted);
    }

    #[test]
    fn resolve_manifest_state_awaiting_input_is_never_permitted() {
        let decision = resolve(None, Some(10), 5, AgentState::AwaitingInput);
        assert_eq!(decision.source, AuthoritySource::Manifest);
        assert!(!decision.send_permitted);
    }

    #[test]
    fn resolve_manifest_state_blocked_is_never_permitted() {
        let decision = resolve(None, Some(10), 5, AgentState::Blocked);
        assert!(!decision.send_permitted);
    }

    #[test]
    fn resolve_manifest_state_unknown_is_never_permitted() {
        let decision = resolve(None, Some(10), 5, AgentState::Unknown);
        assert!(!decision.send_permitted);
    }

    #[test]
    fn resolve_hook_state_blocked_is_never_permitted_even_though_fresh() {
        let hook = HookEvent::new(AgentState::Blocked, 10, "Notification");
        let decision = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Hook);
        assert!(!decision.send_permitted);
    }

    #[test]
    fn resolve_hook_state_unknown_is_never_permitted_even_though_fresh() {
        let hook = HookEvent::new(AgentState::Unknown, 10, "Notification");
        let decision = resolve(Some(&hook), Some(10), 5, AgentState::Idle);
        assert_eq!(decision.source, AuthoritySource::Hook);
        assert!(!decision.send_permitted);
    }

    #[test]
    fn resolve_working_manifest_fallback_is_permitted() {
        let decision = resolve(None, Some(10), 5, AgentState::Working);
        assert!(decision.send_permitted);
    }

    #[test]
    fn resolve_stale_hook_falls_back_to_a_permitted_manifest_state() {
        let hook = HookEvent::new(AgentState::Blocked, 0, "Notification");
        let decision = resolve(Some(&hook), Some(1000), 5, AgentState::Done);
        assert_eq!(decision.state, AgentState::Done);
        assert_eq!(decision.source, AuthoritySource::Manifest);
        assert!(decision.send_permitted);
    }

    #[test]
    fn resolve_is_deterministic_for_repeated_calls_with_the_same_inputs() {
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let first = resolve(Some(&hook), Some(12), 5, AgentState::Idle);
        let second = resolve(Some(&hook), Some(12), 5, AgentState::Idle);
        assert_eq!(first, second);
    }

    #[test]
    fn decision_is_debuggable_and_clonable() {
        let decision = resolve(None, Some(1), 1, AgentState::Idle);
        let cloned = decision.clone();
        assert_eq!(decision, cloned);
        assert!(format!("{decision:?}").contains("Idle"));
    }

    #[test]
    fn decision_equality_distinguishes_state_source_and_permitted_independently() {
        let a = Decision::test_only_from_parts(AgentState::Working, AuthoritySource::Hook, true);
        let b = Decision::test_only_from_parts(AgentState::Working, AuthoritySource::Manifest, true);
        assert_ne!(a, b);
    }
}
