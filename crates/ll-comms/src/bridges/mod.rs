//! T4.3 — bridge registry + breaker FSM (`specs/COMMS_COORDINATION.md` §5,
//! GATE-LL-4 hermetic criterion #3).
//!
//! Fiber **T4.3** fills [`probe`] (the typed [`probe::BridgeClient`] +
//! [`probe::RecordedProbe`]/[`probe::HttpGetProbe`] probers) plus two
//! further bridge-client files: [`lcm`] (the `lcm` bridge's honest
//! `rc=5`-never-fake-finalize law) and [`pv2_registration`] (the PV2 sphere
//! registration typed request + breaker-aware response handling, actuation
//! seam per D2/R4). [`breaker`] and [`registry`] and [`url`] are FROZEN by
//! the P4 A1 architect pass: [`breaker::BreakerState`] is the
//! fully-specified Closed/Open/HalfOpen FSM (5/3/10-law);
//! [`registry::BridgeId`] names the eight federated bridges;
//! [`url::BridgeUrl`] designs out the raw `host:port` config trap (ORAC
//! BUG-033) at parse time.
//!
//! # Architect stub (P4 A1)
//!
//! `pub mod` lines pre-wired for compile-at-boundary; T4.3 fills [`probe`]'s
//! body and may extend this file's `pub use` list — it must never edit
//! [`breaker`], [`registry`], or [`url`].

pub mod breaker;
pub mod lcm;
pub mod probe;
pub mod pv2_registration;
pub mod registry;
pub mod url;

pub use breaker::{BreakerState, COOLDOWN, FAILURE_THRESHOLD, SUCCESS_THRESHOLD};
pub use lcm::LcmConvergenceStatus;
pub use probe::{
    all_default_clients, BridgeClient, BridgeProbe, HealthState, HttpGetProbe, ProbeOutcome, RecordedProbe,
};
pub use pv2_registration::{
    apply_registration_outcome, register_and_record, Pv2RegistrationOutcome, Pv2RegistrationRequest,
    Pv2RegistrationSink, RecordedPv2Fixture, HABITAT_PROFILE,
};
pub use registry::BridgeId;
pub use url::{BridgeUrl, BridgeUrlError};
