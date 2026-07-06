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
#![forbid(unsafe_code)]

pub mod eval_spec;
