//! `ll-just` — recipe discovery via `just --dump`, a six-class classifier
//! (observe/quality/ops/mutating/armed/unknown) that runs BEFORE any
//! execution, a receipt wrapper composing [`ll_core::ReceiptChain`], and a
//! dry-run siblings check.
//!
//! LL-GENESIS-20260705 · P5 (T5.1). See
//! `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §2/§9 (the taxonomy + the
//! classify-before-execute law) and
//! `SPEC_p5-ops-resolutions_LL20260707.md` §2 (P5-2, cwd-explicit
//! provenance — this crate's classification target is the OUTER
//! `/justfile`, 149 recipes, the real habitat front door).
//!
//! # Boundary law
//!
//! `ll-just` owns recipe discovery, classification, and the receipt/run
//! seam. Per P5 law one, it must never contain a second receipt or hash
//! format — every run composes [`ll_core::ReceiptChain`] /
//! [`ll_core::LatticeReceipt`]. Per P5 law three, it must never resolve
//! admission itself for mutating/armed recipes: [`run::AdmissionGate`] is a
//! typed seam this crate defines but never implements against a live
//! decision (that is T5.5's job). Per law six, hermetic tests in this
//! crate never shell out to the `just` binary — they parse the vendored
//! `tests/fixtures/outer-justfile-dump.json` R-7 fixture only.
//!
//! # Module map
//!
//! - [`dump`] — parses `just --dump --dump-format json` into typed,
//!   in-memory structures.
//! - [`provenance`] — the `provenance.toml` sidecar every vendored fixture
//!   carries (cwd-explicit provenance, P5-2).
//! - [`classify`] — the six-class classifier: [`classify::Class`],
//!   [`classify::Classification`], [`classify::Classifier`].
//! - [`safe_proof`] — the structural safe-proof a recipe's body must pass
//!   before `classify` may assign it a safe tier (observe/quality/ops);
//!   doc/name signals never grant safety on their own (T5.x HIGH
//!   remediation — "invert the trust").
//! - [`siblings`] — the dry-run `-json` siblings check.
//! - [`run`] — the typed run-path seam: [`run::RunPath`],
//!   [`run::SafeRunnable`], [`run::GatedRunnable`], [`run::AdmissionGate`].
//! - [`error`] — the crate-wide [`error::JustError`] type.
#![forbid(unsafe_code)]

mod classify;
mod dump;
mod error;
mod provenance;
mod run;
mod safe_proof;
mod siblings;

pub use classify::{Class, Classification, Classifier};
pub use dump::{BodyLine, BodySegment, JustDump, ParameterDump, RecipeDump};
pub use error::JustError;
pub use provenance::DumpProvenance;
pub use run::{AdmissionGate, ExecutionOutcome, GatedRunnable, RunPath, SafeRunnable};
pub use siblings::{dry_run_siblings, find_dry_run_sibling, is_dry_run_sibling, SiblingPair};
