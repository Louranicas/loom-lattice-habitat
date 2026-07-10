//! `ll-fabric` — fabric pattern inventory + content-hash pinning + dry-run
//! runner + model provenance receipt; `.lattice/fabric/patterns` custom
//! dir; advisory-until-source-verified law (LL-GENESIS-20260705, P5/T5.4).
//!
//! ## The provenance chain (the crate's one job)
//!
//! A fabric [`pattern::Pattern`] is a named prompt template. Before it may
//! run against a model, [`pins::resolve`] checks its content-hash against
//! the pin set recorded in `.lattice/fabric/patterns/pins.toml`
//! ([`pins::PinSet`]). [`context::RunContext`] then decides what an
//! unresolved pin means:
//!
//! - **[`context::RunContext::Gate`]** (an automated quality-gate/CI path):
//!   a [`pins::PinStatus::Unpinned`] or [`pins::PinStatus::Drifted`]
//!   pattern is refused *before any model call* —
//!   [`error::FabricError::ScannerDefect`], a typed, red failure, never a
//!   warning. [`runner::gate_check`], [`runner::dry_run`], and
//!   [`runner::run`] all share this one gating decision, so there is
//!   exactly one place the law can be checked, and exactly one place it
//!   could be missed.
//! - **[`context::RunContext::Advisory`]** (a human-directed run): an
//!   unpinned (or drifted) pattern MAY run, but its provenance receipt is
//!   honestly marked `provenance = "advisory"`, never silently upgraded to
//!   look pinned.
//!
//! [`runner::dry_run`] renders the resolved plan with **zero model calls**
//! (its signature carries no [`model::ModelInvoker`] parameter at all) and
//! mints **no receipt** — a dry-run receipt would be a false green, since
//! nothing observable actually happened. [`runner::run`] is the live path:
//! it invokes the caller-injected [`model::ModelInvoker`] (never a live
//! model baked into this crate — every hermetic test uses
//! [`model::RecordedModel`]) and mints exactly one
//! `{pattern, hash, model, in-hash, out-hash}` provenance receipt
//! ([`provenance::RunProvenance`]) into a caller-supplied
//! `ll_core::ReceiptChain` — composing `ll-core`'s existing hash-chain
//! receipt system, never a second, parallel receipt format (P5 law 1).
//! [`store::FabricStore`] ties inventory + pins + runner together as the
//! shape a CLI/daemon front door (T5.5) actually needs.
//!
//! ## Content hash (P5 law 2: compose, never re-mint)
//!
//! `ll_core::hashutil::sha256_hex` is crate-private (only
//! [`ll_core::genesis_hash`] is publicly re-exported), so — following the
//! precedent `ll_memory::capsule` and
//! `ll_loom::contract::LoomContract::content_hash` document for
//! themselves — [`hashutil::content_hash`] computes the same
//! SHA-256-over-bytes-then-lowercase-hex digest locally with the same
//! `sha2`/`hex` primitives pinned to the same resolved versions already in
//! this workspace's `Cargo.lock`, rather than inventing a second, divergent
//! hash scheme. Every hash this crate produces (pattern content hash, run
//! input hash, run output hash) routes through that one function.
//!
//! ## Boundary
//!
//! `ll-fabric` reads ordinary pattern/pin files from disk (like
//! `ll-memory`'s "no live service control" boundary law permits) but never
//! starts, stops, or signals a process, and never makes a network call
//! itself — the model seam is always caller-injected, and every actuation
//! this crate's OWN test suite performs is against
//! [`model::RecordedModel`], never a live network call.
#![forbid(unsafe_code)]

pub mod context;
pub mod error;
mod fsio;
pub mod hashutil;
pub mod inventory;
pub mod model;
pub mod pattern;
pub mod pins;
pub mod provenance;
pub mod runner;
pub mod store;

pub use context::RunContext;
pub use error::FabricError;
pub use hashutil::{content_hash, is_well_formed_hash};
pub use inventory::{InventoryError, PatternInventory, PATTERN_EXTENSION, PINS_FILENAME};
pub use model::{ModelError, ModelInvoker, RecordedModel};
pub use pattern::{Pattern, PatternError};
pub use pins::{resolve, PinError, PinSet, PinStatus};
pub use provenance::{RunProvenance, FABRIC_RUN_ACTION};
pub use runner::{dry_run, gate_check, run, DryRunPlan, ReceiptMeta, RunOutcome};
pub use store::{receipt_meta, FabricStore};
