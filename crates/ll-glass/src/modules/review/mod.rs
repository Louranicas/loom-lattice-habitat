//! Review Glass — judge-liveness, fail-closed (fiber **T4.7**,
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §8, R-16/NA-6 — "the twice-
//! vindicated lesson": at both P2 and P3 a live cross-family SHO seat caught
//! HIGH findings the same-family judge scored PASS/LOW; this module turns
//! that ritual behaviour into code).
//!
//! # T4.7 write lease (this directory)
//!
//! This directory + `pub mod review;` in `crate::modules` is the entirety
//! of T4.7's `ll-glass` write surface (same per-module pattern as
//! [`super::hermes`]/[`super::warden`]: a `module.toml` fixture + a render
//! module composed through [`crate::modules::support::build_frame`]).
//!
//! Models: a refute-rate floor (property-tested — a judge that never
//! refutes anything is itself a signal); a judge-saturation alarm; and the
//! seal-request gate: `starved`/`unseated`/`stale` judge liveness REFUSES
//! the seal outright (never renders "degraded" — a missing judge is a
//! FAILURE, not a degradation, per the module's governing law), while
//! `live` + refute-rate-at-or-above-floor allows the seal to proceed per
//! the framework's own §11.2 step 5 ritual. This module reads no type from
//! `ll-comms` (unlike [`super::hermes`]/[`super::warden`]) — judge-liveness
//! state is native to this Glass tile and to `ll-core`'s receipt chain
//! (the judge-liveness receipt), not a federated/bridge concept.
//!
//! # As built (T4.7)
//!
//! One sub-module, [`judge_liveness`] (`lattice://review/judge_liveness`):
//! the four-state seat classification, the refute-rate floor, the
//! `judge_saturated`/`judge_unseated`/`judge_stale`/`judge_starved` ISA-18.2
//! alarm table, and the [`judge_liveness::decide_seal`] fail-closed gate —
//! see that module's own docs for the full `DegradedRender` vs
//! `SealRefused` type-level distinction this fiber's contract requires.

pub mod judge_liveness;
