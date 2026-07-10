//! `ll-router` — model registry, capability floor, eval fixtures, provider adapters, model receipts. Boundary: no pane/layout code.
//!
//! LL-GENESIS-20260705 · P0 skeleton (T0.1); real registry/adapter/receipt
//! implementation lands at P7 (T7.2/T7.3) per the fiber ownership map in
//! `DESIGN_P0.md` and `specs/ARCHITECTURE_CRATES.md` sections 1-2 (binding).
//! This package is a canonical member of `gates/member-manifest.toml`
//! (GATE-LL-0 byte-match law).
//!
//! T2.6 lands this crate's first real implementation ahead of its P7 phase:
//! [`eval_spec`], the mechanical contract on `model-evals/EVAL_SPEC.md` (the
//! rubric + fixture contract + operability-eval harness contract this
//! crate's later P7 eval-fixture work will build against).
//!
//! P7 composition-root landing (W-SHARED, conductor ruling A1, spine seq
//! 3043, `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2): the module
//! skeleton for the rest of this crate's P7 build wave, filled by the
//! parallel wave fibers landing in this same run — [`registry`] (T7.2:
//! model → task-family → capability floor), [`adapter`] (T7.2: the one
//! provider-adapter trait — anthropic/openai/google/xai/local), [`route`]
//! (T7.2: `route(task_family) -> model`), [`receipt`] (T7.2: model/route
//! receipts, minted only through `ll_core::ReceiptChain` — conductor A4,
//! never a second writer), [`evals`] (T7.3: eval fixtures for the six task
//! families `model-evals/EVAL_SPEC.md` names), [`advisory`] (T7.6: the
//! bounded, advisory-until-verified afferent from ORAC field/RALPH
//! telemetry), and [`operability_cadence`] (T7.5: the operability-eval
//! cadence + manual↔schema parity check). Each module below is presently a
//! doc-only skeleton (no fake API surface — an empty module, not a stub
//! that panics) — see each module's own header for its owning task; the
//! pre-existing [`eval_spec`] module is left untouched by this landing.
#![forbid(unsafe_code)]

pub mod adapter;
pub mod advisory;
pub mod eval_spec;
pub mod evals;
mod fsio;
pub mod operability_cadence;
pub mod receipt;
pub mod registry;
pub mod route;
