//! PV2 (pane-vortex) sphere registration — typed request formation +
//! breaker-aware response handling only (ruling R4, F6, closes gap-11:
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §4, "pane-vortex registration —
//! lands AT P4, habitat profile").
//!
//! # Why this crate wires no live network call for registration
//!
//! The LIVE registration POST is an **actuation** — it crosses the lattice
//! boundary (`ll_core::PermissionClass::ExternalWrite`), not a passive
//! health read. Per the P4 A1 architect ruling, it must be constructed to
//! run only behind the daemon's live lane + consent admission
//! (`crate::consent`), never wired directly in this crate. [`Pv2RegistrationSink`]
//! is the composition-boundary trait this crate exposes instead — it
//! mirrors [`crate::dispatch::sink::ReadbackSink`]'s adapter pattern (D2):
//! this crate programs the typed request/response shape and the
//! breaker-driving law against the trait; a later daemon-side wiring task
//! is the sole production implementer, behind consent admission. This file
//! opens no socket.
//!
//! [`RecordedPv2Fixture`] is the hermetic (R-7) implementation used to prove
//! the whole request → outcome → breaker round trip without ever touching a
//! network.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use super::probe::{BridgeClient, HealthState, ProbeOutcome};

/// The only sphere-registration profile this crate ever requests — LLH
/// federates its own habitat, never any other PV2 profile.
pub const HABITAT_PROFILE: &str = "habitat";

/// A pane-vortex sphere registration request body (`habitat` profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pv2RegistrationRequest {
    /// The sphere identifier being registered.
    pub sphere_id: String,
    /// The registration profile — always [`HABITAT_PROFILE`] when built via
    /// [`Self::habitat`].
    pub profile: String,
    /// The bay this sphere is registering on behalf of.
    pub bay_id: String,
    /// The pane this sphere is registering on behalf of.
    pub pane_id: String,
}

impl Pv2RegistrationRequest {
    /// Builds a `habitat`-profile registration request.
    #[must_use]
    pub fn habitat(sphere_id: impl Into<String>, bay_id: impl Into<String>, pane_id: impl Into<String>) -> Self {
        Self {
            sphere_id: sphere_id.into(),
            profile: HABITAT_PROFILE.to_string(),
            bay_id: bay_id.into(),
            pane_id: pane_id.into(),
        }
    }

    /// Returns `true` if this request declares the [`HABITAT_PROFILE`].
    #[must_use]
    pub fn is_habitat_profile(&self) -> bool {
        self.profile == HABITAT_PROFILE
    }
}

/// The honest outcome of a PV2 sphere registration attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pv2RegistrationOutcome {
    /// PV2 accepted the registration for the given sphere id.
    Accepted {
        /// The sphere id PV2 confirmed registration for.
        sphere_id: String,
    },
    /// PV2 was reachable but explicitly refused the registration.
    Rejected {
        /// PV2's stated reason for refusing.
        reason: String,
    },
    /// PV2 could not be reached at all.
    Unreachable {
        /// Why the bridge was treated as unreachable.
        reason: String,
    },
}

impl Pv2RegistrationOutcome {
    /// Returns `true` only for [`Self::Accepted`].
    #[must_use]
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. })
    }
}

/// The composition boundary for the LIVE PV2 registration POST. Programs
/// against this trait rather than opening a socket directly — see the
/// module docs for why. Implementations MUST run [`Self::submit`] only
/// behind the daemon's live lane + consent admission.
pub trait Pv2RegistrationSink {
    /// Submits `request` for registration and returns the honest outcome.
    fn submit(&mut self, request: &Pv2RegistrationRequest) -> Pv2RegistrationOutcome;
}

/// A hermetic, deterministic record/replay [`Pv2RegistrationSink`] fixture
/// (R-7): every call is answered from an in-memory script, and every
/// submitted request is retained for inspection — no live network call is
/// ever made by this type. An exhausted script answers with an honest
/// [`Pv2RegistrationOutcome::Unreachable`], never a fabricated
/// [`Pv2RegistrationOutcome::Accepted`].
#[derive(Debug, Default)]
pub struct RecordedPv2Fixture {
    script: VecDeque<Pv2RegistrationOutcome>,
    submitted: Vec<Pv2RegistrationRequest>,
}

impl RecordedPv2Fixture {
    /// Builds an empty fixture (no scripted outcomes yet).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: sets this fixture's outcome script, replacing any prior one.
    #[must_use]
    pub fn with_script(mut self, outcomes: Vec<Pv2RegistrationOutcome>) -> Self {
        self.script = outcomes.into_iter().collect();
        self
    }

    /// Returns every request submitted to this fixture so far, in
    /// submission order.
    #[must_use]
    pub fn submitted_requests(&self) -> &[Pv2RegistrationRequest] {
        &self.submitted
    }

    /// Returns how many scripted outcomes remain unconsumed.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.script.len()
    }
}

impl Pv2RegistrationSink for RecordedPv2Fixture {
    fn submit(&mut self, request: &Pv2RegistrationRequest) -> Pv2RegistrationOutcome {
        self.submitted.push(request.clone());
        self.script.pop_front().unwrap_or_else(|| Pv2RegistrationOutcome::Unreachable {
            reason: "recorded pv2 registration fixture exhausted (honest-degraded default, never fabricated accepted)"
                .to_string(),
        })
    }
}

/// Applies `outcome` to `client`'s breaker, driving the **same**
/// success/failure law every other bridge probe follows — this crate makes
/// no special exception for registration responses.
pub fn apply_registration_outcome(client: &mut BridgeClient, outcome: &Pv2RegistrationOutcome) -> HealthState {
    let probe_outcome = match outcome {
        Pv2RegistrationOutcome::Accepted { .. } => ProbeOutcome::Healthy { latency_ms: 0 },
        Pv2RegistrationOutcome::Rejected { reason } | Pv2RegistrationOutcome::Unreachable { reason } => {
            ProbeOutcome::Unreachable { reason: reason.clone() }
        }
    };
    client.record_outcome(probe_outcome)
}

/// Drives `sink` with `request`, then applies the resulting outcome to
/// `client`'s breaker via [`apply_registration_outcome`] — the full
/// request → outcome → breaker round trip in one call, over any
/// [`Pv2RegistrationSink`] (in the hermetic lane, always
/// [`RecordedPv2Fixture`]).
pub fn register_and_record(
    sink: &mut dyn Pv2RegistrationSink,
    client: &mut BridgeClient,
    request: &Pv2RegistrationRequest,
) -> (Pv2RegistrationOutcome, HealthState) {
    let outcome = sink.submit(request);
    let state = apply_registration_outcome(client, &outcome);
    (outcome, state)
}

#[cfg(test)]
mod tests {
    use super::{
        apply_registration_outcome, register_and_record, HealthState, Pv2RegistrationOutcome, Pv2RegistrationRequest,
        Pv2RegistrationSink, RecordedPv2Fixture, HABITAT_PROFILE,
    };
    use crate::bridges::breaker::BreakerState;
    use crate::bridges::probe::BridgeClient;
    use crate::bridges::registry::BridgeId;

    fn pv2_client() -> BridgeClient {
        BridgeClient::default_for(BridgeId::Pv2).expect("valid default url")
    }

    // ---- Pv2RegistrationRequest -----------------------------------------------------

    #[test]
    fn habitat_builds_the_habitat_profile() {
        let req = Pv2RegistrationRequest::habitat("sphere-1", "bay-1", "pane-1");
        assert_eq!(req.profile, HABITAT_PROFILE);
        assert!(req.is_habitat_profile());
    }

    #[test]
    fn habitat_stores_every_field_verbatim() {
        let req = Pv2RegistrationRequest::habitat("sphere-9", "bay-2", "pane-3");
        assert_eq!(req.sphere_id, "sphere-9");
        assert_eq!(req.bay_id, "bay-2");
        assert_eq!(req.pane_id, "pane-3");
    }

    #[test]
    fn a_request_built_with_a_different_profile_field_is_not_habitat_profile() {
        let mut req = Pv2RegistrationRequest::habitat("s", "b", "p");
        req.profile = "other".to_string();
        assert!(!req.is_habitat_profile());
    }

    #[test]
    fn request_is_cloneable_and_structurally_comparable() {
        let a = Pv2RegistrationRequest::habitat("s", "b", "p");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn request_serializes_and_deserializes_round_trip() {
        let req = Pv2RegistrationRequest::habitat("sphere-1", "bay-1", "pane-1");
        let json = serde_json::to_string(&req).expect("serialize");
        let back: Pv2RegistrationRequest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(req, back);
    }

    // ---- Pv2RegistrationOutcome -------------------------------------------------------

    #[test]
    fn is_accepted_true_only_for_accepted() {
        assert!(Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() }.is_accepted());
        assert!(!Pv2RegistrationOutcome::Rejected { reason: "no".to_string() }.is_accepted());
        assert!(!Pv2RegistrationOutcome::Unreachable { reason: "no".to_string() }.is_accepted());
    }

    #[test]
    fn outcome_is_cloneable_and_structurally_comparable() {
        let a = Pv2RegistrationOutcome::Rejected { reason: "bay unknown".to_string() };
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- apply_registration_outcome: breaker-aware handling -------------------------------

    #[test]
    fn an_accepted_outcome_yields_healthy_and_closed() {
        let mut client = pv2_client();
        let state = apply_registration_outcome(&mut client, &Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() });
        assert_eq!(state, HealthState::Healthy);
        assert!(client.breaker().is_closed());
    }

    #[test]
    fn a_rejected_outcome_yields_degraded_and_counts_as_a_breaker_failure() {
        let mut client = pv2_client();
        let state = apply_registration_outcome(&mut client, &Pv2RegistrationOutcome::Rejected { reason: "bay unknown".to_string() });
        assert_eq!(state, HealthState::Degraded);
    }

    #[test]
    fn an_unreachable_outcome_yields_degraded_too() {
        let mut client = pv2_client();
        let state =
            apply_registration_outcome(&mut client, &Pv2RegistrationOutcome::Unreachable { reason: "timeout".to_string() });
        assert_eq!(state, HealthState::Degraded);
    }

    #[test]
    fn five_consecutive_rejections_trip_the_same_breaker_law_as_a_health_probe() {
        let mut client = pv2_client();
        for _ in 0..5 {
            apply_registration_outcome(&mut client, &Pv2RegistrationOutcome::Rejected { reason: "no".to_string() });
        }
        assert!(client.breaker().is_open(), "registration failures must trip the same 5-failure breaker law");
    }

    // ---- RecordedPv2Fixture: hermetic round trip ---------------------------------------

    #[test]
    fn a_fresh_fixture_has_nothing_scripted_and_nothing_submitted() {
        let fixture = RecordedPv2Fixture::new();
        assert_eq!(fixture.remaining(), 0);
        assert!(fixture.submitted_requests().is_empty());
    }

    #[test]
    fn with_script_replays_outcomes_in_order() {
        let mut fixture = RecordedPv2Fixture::new().with_script(vec![
            Pv2RegistrationOutcome::Accepted { sphere_id: "s1".to_string() },
            Pv2RegistrationOutcome::Rejected { reason: "later".to_string() },
        ]);
        let req = Pv2RegistrationRequest::habitat("s1", "bay-1", "pane-1");
        assert!(fixture.submit(&req).is_accepted());
        assert!(!fixture.submit(&req).is_accepted());
    }

    #[test]
    fn submit_records_every_request_verbatim_in_order() {
        let mut fixture = RecordedPv2Fixture::new().with_script(vec![
            Pv2RegistrationOutcome::Accepted { sphere_id: "s1".to_string() },
            Pv2RegistrationOutcome::Accepted { sphere_id: "s2".to_string() },
        ]);
        let first = Pv2RegistrationRequest::habitat("s1", "bay-1", "pane-1");
        let second = Pv2RegistrationRequest::habitat("s2", "bay-2", "pane-2");
        fixture.submit(&first);
        fixture.submit(&second);
        assert_eq!(fixture.submitted_requests(), &[first, second]);
    }

    #[test]
    fn an_exhausted_script_answers_unreachable_never_a_fabricated_acceptance() {
        let mut fixture = RecordedPv2Fixture::new();
        let req = Pv2RegistrationRequest::habitat("s", "b", "p");
        let outcome = fixture.submit(&req);
        assert!(matches!(outcome, Pv2RegistrationOutcome::Unreachable { .. }));
    }

    #[test]
    fn remaining_decreases_as_the_script_is_consumed() {
        let mut fixture = RecordedPv2Fixture::new().with_script(vec![
            Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() },
            Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() },
        ]);
        assert_eq!(fixture.remaining(), 2);
        let req = Pv2RegistrationRequest::habitat("s", "b", "p");
        fixture.submit(&req);
        assert_eq!(fixture.remaining(), 1);
        fixture.submit(&req);
        assert_eq!(fixture.remaining(), 0);
    }

    // ---- register_and_record: the full round trip -----------------------------------

    #[test]
    fn register_and_record_drives_the_full_request_outcome_breaker_round_trip() {
        let mut fixture = RecordedPv2Fixture::new().with_script(vec![Pv2RegistrationOutcome::Accepted { sphere_id: "s1".to_string() }]);
        let mut client = pv2_client();
        let req = Pv2RegistrationRequest::habitat("s1", "bay-1", "pane-1");
        let (outcome, state) = register_and_record(&mut fixture, &mut client, &req);
        assert!(outcome.is_accepted());
        assert_eq!(state, HealthState::Healthy);
        assert_eq!(fixture.submitted_requests(), &[req]);
    }

    #[test]
    fn register_and_record_propagates_a_rejection_into_a_degraded_breaker_reading() {
        let mut fixture =
            RecordedPv2Fixture::new().with_script(vec![Pv2RegistrationOutcome::Rejected { reason: "bay unknown".to_string() }]);
        let mut client = pv2_client();
        let req = Pv2RegistrationRequest::habitat("s1", "bay-1", "pane-1");
        let (outcome, state) = register_and_record(&mut fixture, &mut client, &req);
        assert!(!outcome.is_accepted());
        assert_eq!(state, HealthState::Degraded);
    }

    #[test]
    fn register_and_record_never_touches_a_different_clients_breaker() {
        let mut fixture = RecordedPv2Fixture::new().with_script(vec![Pv2RegistrationOutcome::Accepted { sphere_id: "s".to_string() }]);
        let mut target = pv2_client();
        let bystander = pv2_client();
        let req = Pv2RegistrationRequest::habitat("s", "b", "p");
        register_and_record(&mut fixture, &mut target, &req);
        assert_eq!(bystander.breaker(), BreakerState::closed());
    }
}
