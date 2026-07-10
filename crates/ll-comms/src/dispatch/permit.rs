//! `SendPermit` — the compile-impossible-bypass token gating every send in
//! the dispatch pipeline (D2, conductor ruling seq 3036, S1009361;
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §1/§3 keystone seam).
//!
//! # The law this closes
//!
//! [`ll_agent::authority::actuation::actuation_send_permitted`] is the sole
//! production actuation gate (DO-NOT-RE-MINT — never re-implemented here).
//! [`SendPermit`] wraps it in a type that cannot be fabricated: its field is
//! private and this module exposes no public constructor other than
//! [`SendPermit::acquire`], which only returns `Some` when
//! `actuation_send_permitted` itself returns `true` for the [`Decision`]
//! presented. This is the same "no code path can produce the token without
//! having satisfied the real check" pattern
//! [`ll_comms::attention::silence::SilenceReceipt`] already proves for
//! ack/silence — see that module's `compile_fail` doctest for the general
//! shape this mirrors.
//!
//! # Why this crate may depend on `ll-agent` at all
//!
//! `ll-agent` depends only on `ll-core` (no edge back to `ll-comms`
//! anywhere in its dependency closure), so `ll-comms -> ll-agent` closes no
//! cycle — this was verified against both crates' `Cargo.toml` at scaffold
//! time (P4 A1 architect pass) before this dependency edge was added.
//!
//! ```compile_fail
//! # use ll_comms::dispatch::permit::SendPermit;
//! // SendPermit's field is private and no public constructor other than
//! // `acquire` exists anywhere in this crate; this cannot compile from
//! // outside the module that defines it.
//! let _fabricated = SendPermit(());
//! ```

use ll_agent::authority::actuation::actuation_send_permitted;
use ll_agent::authority::precedence::Decision;

/// A minted proof that [`actuation_send_permitted`] returned `true` for the
/// [`Decision`] presented to [`SendPermit::acquire`]. The **only** way to
/// obtain one is a successful [`SendPermit::acquire`] call — its field is
/// private and this module has no public constructor for it, so a caller
/// can never fabricate one directly (see the module docs' `compile_fail`
/// doctest).
///
/// T4.2's dispatch pipeline MUST require a [`SendPermit`] at the point it
/// hands a paced delivery to [`super::sink::ReadbackSink`] (or the daemon's
/// eventual Zellij-pipe delivery) — never calling
/// `actuation_send_permitted` a second, independent time and trusting a
/// bare `bool` instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendPermit(());

impl SendPermit {
    /// Attempts to acquire a [`SendPermit`] for `decision`. Returns `Some`
    /// if and only if [`actuation_send_permitted`] returns `true` for
    /// `decision` — this function never grants a permit
    /// `actuation_send_permitted` itself would refuse (it does not
    /// duplicate that function's logic; it calls it directly).
    #[must_use]
    pub fn acquire(decision: &Decision) -> Option<Self> {
        if actuation_send_permitted(decision) {
            Some(Self(()))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SendPermit;
    use ll_agent::authority::precedence::{resolve, AuthoritySource, Decision, HookEvent};
    use ll_agent::manifests::snapshot::AgentState;

    /// Builds a real, well-formed [`Decision`] the same way
    /// [`ll_agent::authority::precedence::resolve`] itself would:
    /// `send_permitted` always derived from `is_send_permitted`, never
    /// hand-picked (mirrors `ll-agent::authority::actuation`'s own test
    /// helper).
    fn decision(state: AgentState, source: AuthoritySource) -> Decision {
        match source {
            AuthoritySource::Hook => {
                let hook = HookEvent::new(state, 10, "test-hook");
                resolve(Some(&hook), Some(10), 0, AgentState::Unknown)
            }
            AuthoritySource::Manifest => resolve(None, Some(10), 0, state),
        }
    }

    // ---- acquire(): the four states requiring a Hook attestation -----------

    #[test]
    fn working_manifest_source_never_acquires_a_permit() {
        let d = decision(AgentState::Working, AuthoritySource::Manifest);
        assert!(SendPermit::acquire(&d).is_none());
    }

    #[test]
    fn working_hook_source_acquires_a_permit() {
        let d = decision(AgentState::Working, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_some());
    }

    #[test]
    fn idle_manifest_source_never_acquires_a_permit() {
        let d = decision(AgentState::Idle, AuthoritySource::Manifest);
        assert!(SendPermit::acquire(&d).is_none());
    }

    #[test]
    fn idle_hook_source_acquires_a_permit() {
        let d = decision(AgentState::Idle, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_some());
    }

    #[test]
    fn done_hook_source_acquires_a_permit() {
        let d = decision(AgentState::Done, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_some());
    }

    #[test]
    fn awaiting_input_hook_source_acquires_a_permit() {
        let d = decision(AgentState::AwaitingInput, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_some());
    }

    // ---- acquire(): Blocked/Unknown are unconditionally refused -------------

    #[test]
    fn blocked_hook_source_never_acquires_a_permit_regardless_of_source() {
        let d = decision(AgentState::Blocked, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_none());
    }

    #[test]
    fn unknown_hook_source_never_acquires_a_permit_regardless_of_source() {
        let d = decision(AgentState::Unknown, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_none());
    }

    #[test]
    fn resolver_produced_blocked_decision_still_refuses() {
        let d = decision(AgentState::Blocked, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_none());
    }

    // ---- acquire(): driven through the real resolve() path -------------------

    #[test]
    fn resolve_manifest_fallback_idle_never_acquires_a_permit() {
        let d = resolve(None, Some(10), 5, AgentState::Idle);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(SendPermit::acquire(&d).is_none());
    }

    #[test]
    fn resolve_fresh_hook_working_acquires_a_permit() {
        let hook = HookEvent::new(AgentState::Working, 10, "Stop");
        let d = resolve(Some(&hook), Some(10), 5, AgentState::Unknown);
        assert_eq!(d.source, AuthoritySource::Hook);
        assert!(SendPermit::acquire(&d).is_some());
    }

    #[test]
    fn resolve_stale_hook_falls_back_and_never_acquires_a_permit() {
        let stale_hook = HookEvent::new(AgentState::Idle, 0, "Stop");
        let d = resolve(Some(&stale_hook), Some(1000), 10, AgentState::Working);
        assert_eq!(d.source, AuthoritySource::Manifest);
        assert!(SendPermit::acquire(&d).is_none());
    }

    // ---- byte-identical dead-session fixture, driven through this token ----

    #[test]
    fn byte_identical_dead_session_manifest_classification_never_acquires_a_permit() {
        // Mirrors ll-agent::authority::actuation's own proof: a manifest-only
        // classification permits sending (is_send_permitted == true) even
        // for a hostile fixture byte-identical to a live idle pane -- the
        // permit token must still refuse it.
        let d = decision(AgentState::Idle, AuthoritySource::Manifest);
        assert!(d.send_permitted, "sanity: classification alone permits this");
        assert!(SendPermit::acquire(&d).is_none());
    }

    // ---- token usability -----------------------------------------------------

    #[test]
    fn a_permit_is_copy_and_debug() {
        let d = decision(AgentState::Working, AuthoritySource::Hook);
        let permit = SendPermit::acquire(&d).expect("permitted");
        let copy = permit;
        assert_eq!(permit, copy);
        assert!(!format!("{permit:?}").is_empty());
    }

    #[test]
    fn acquire_is_deterministic_for_the_same_decision() {
        let d = decision(AgentState::Done, AuthoritySource::Hook);
        assert_eq!(SendPermit::acquire(&d).is_some(), SendPermit::acquire(&d).is_some());
    }
}
