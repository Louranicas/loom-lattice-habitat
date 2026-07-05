//! `ll-core` — typed IDs (`BayId`, `LoomId`, `SeatId`, `ReceiptId`),
//! permission classes, verdicts, and the `lattice.receipt.v1` receipt
//! system: hash-chain writer, validator, and Merkle-checkpoint anchor
//! receipts (T0.9/R-13/NA-3).
//!
//! ## Boundary law (`ARCHITECTURE_CRATES.md` §1/§2)
//!
//! `ll-core` owns typed IDs, permission classes, error enums, and receipt
//! types. It must NOT contain IO, PTY, or HTTP: every public function in
//! this crate operates purely on in-memory values (strings, structs) so
//! that the daemon/CLI layers (`ll-daemon`, `ll-cli`) are the only places
//! that ever touch a filesystem or socket. The one embedded file reference
//! ([`receipt`]'s schema-drift test) uses `include_str!`, which resolves at
//! **compile time**, not runtime IO.
//!
//! ## `lattice.receipt.v1`
//!
//! `lattice.receipt.v1` extends the vendored `fable.receipt.v1` base
//! contract (`schemas/fable-receipt.schema.json`, R-8) with two families of
//! fields — see `schemas/lattice-receipt.schema.json` for the wire-level
//! schema:
//!
//! - **loom + bay** identity: [`LatticeReceipt::bay_id`],
//!   [`LatticeReceipt::loom_id`], [`LatticeReceipt::seat_id`] — optional
//!   typed IDs correlating a receipt to the lattice context it fired in.
//! - **Merkle-checkpoint anchors** (T0.9/R-13/NA-3, amends T0.3): a
//!   [`LatticeReceipt::compacted`] marker plus the
//!   `lattice.checkpoint.merkle_anchor` / `lattice.checkpoint.cold_rotated`
//!   receipt shapes minted by [`ReceiptChain`], enabling sealed-root-every-N
//!   compaction with incremental verify that agrees with full-chain verify,
//!   and cold-segment rotation that never breaks the append-only law.
//!
//! ## CLI surface (lands with `ll-cli`, P1-P2)
//!
//! The pure functions below are the intended implementation behind the
//! future `lattice receipt validate|verify --chain` CLI verbs:
//! [`LatticeReceipt::from_json`]/[`LatticeReceipt::validate`] for
//! `validate`, and [`parse_chain_json`] + [`ReceiptChain::from_receipts`] +
//! [`ReceiptChain::verify_full`] for `verify --chain`.
#![forbid(unsafe_code)]

mod chain;
mod error;
mod evidence;
mod hashutil;
mod ids;
mod merkle;
mod permission;
mod receipt;
#[cfg(test)]
mod test_support;
mod timestamp;
mod verdict;

pub use chain::{verify_cold_segment, AppendOutcome, CheckpointRecord, ColdSegment, ReceiptChain};
pub use error::CoreError;
pub use evidence::Evidence;
pub use hashutil::genesis_hash;
pub use ids::{BayId, LoomId, ReceiptId, SeatId};
pub use merkle::{
    build_merkle_proof, merkle_root, verify_merkle_proof, AnchorFacts, MerkleProofStep, MerkleSide,
    COLD_ROTATED_ACTION, MERKLE_ANCHOR_ACTION,
};
pub use permission::PermissionClass;
pub use receipt::{parse_chain_json, to_chain_json, LatticeReceipt, LATTICE_RECEIPT_SCHEMA};
pub use timestamp::{is_valid_lattice_timestamp, validate_timestamp};
pub use verdict::Verdict;
