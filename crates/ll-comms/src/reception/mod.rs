//! T3.6 — NA-1 KEYSTONE (R-11/F8): reception (afferent inhabitation).
//!
//! Fiber **T3.6** fills [`topic`], [`interaction_ledger`], [`breadth`], and
//! [`gate`] and re-exports its public surface here. Reads [`crate::attention`]
//! (reuses `Priority` + the silence-receipt mint pattern).
//!
//! Laws (see `DESIGN_P3.md` §T3.6; GATE-LL-RECEPTION hermetic lane,
//! gate-map.toml):
//! - `lattice://reception` is a READ-ONLY afferent topic — a READ, not a
//!   mutation (render-purity preserved, tension T1). [`topic`] models the
//!   read-only frame; the daemon-topic un-reservation + live wiring is a
//!   deferred live-lane follow-up, NOT this fiber.
//! - [`interaction_ledger`] records dwell, ignore-rate, act-vs-clear,
//!   saturation from real input events (rides the T0.7-proven event-path
//!   shapes, `ll_protocol::Event`); act-rate ~= 0 auto-flags for
//!   re-rationalisation.
//! - [`breadth`] adds the SECOND north-metric axis: reception breadth
//!   (`>= K` bays inhabited, K configurable — corpus states `>=K` without
//!   fixing K, so K is a parameter, defaulted, never hard-coded as settled).
//! - [`gate`] mints the GATE-LL-RECEPTION hermetic-lane receipt.
//!
//! CRITICAL BOUNDARY: never edit `gate-map.toml`'s `[mvp]` section; do NOT
//! claim MVP status anywhere. The gate's MVP-blocking status is TBC-at-T0.0
//! and stays TBC.
//!
//! Architect stub (amendment A1): `pub mod` lines pre-wired for compile-at-
//! boundary; T3.6 fills the submodule bodies + re-exports.

pub mod breadth;
pub mod gate;
pub mod interaction_ledger;
pub mod topic;

pub use breadth::{ReceptionBreadth, DEFAULT_RECEPTION_BREADTH_FLOOR};
pub use gate::{
    mint_reception_breadth_receipt, mint_reception_receipt, GateError, GATE_LL_RECEPTION_ACTION,
    RECEPTION_BREADTH_ACTION,
};
pub use interaction_ledger::{
    InteractionLedger, InteractionRow, NamedInteractionRow, ACT_RATE_ALARM_EPSILON, DEFAULT_SATURATION_CAPACITY,
};
pub use topic::{InteractionKind, ReceptionError, ReceptionFrame, ReceptionView, RECEPTION_TOPIC};
