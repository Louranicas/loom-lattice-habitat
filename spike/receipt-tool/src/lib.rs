//! `ll-spike-receipt` — throwaway (T0.7, F8) capability-receipt tooling for
//! the `GATE-LL-SPIKE` substrate-capability proof.
//!
//! This crate is deliberately OUT of the canonical 18-crate
//! `loom-lattice-habitat` workspace (see `spike/Cargo.toml`); it exists only
//! to mint, hash-chain, and validate the four throwaway receipts that
//! `scripts/spike-capabilities.sh` produces while proving (or recording an
//! authorized keyboard-only downgrade for) each of:
//!
//! - (a) Mouse event subscribe/log
//! - (b) plugin-driven focus/tab-switch
//! - (c) plugin -> daemon command channel via `run_command`
//! - (d) tab-bar badge injection
//!
//! See [`receipt`] for the types and validation logic, and [`sha256`] for
//! the dependency-free hashing primitive used to hash-chain them.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod receipt;
pub mod sha256;

pub use receipt::{
    chain_receipts, looks_like_rfc3339, summarize_chain, validate_chain, validate_receipt,
    Capability, Evidence, GateVerdict, PermissionClass, ReceiptError, SpikeExt, SpikeReceipt,
    Verdict, GATE_ID, GENESIS_HASH_PREV, SCHEMA_ID,
};
pub use sha256::{sha256, sha256_hex};
