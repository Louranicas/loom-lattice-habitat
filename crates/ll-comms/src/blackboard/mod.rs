//! T4.1 — the lattice blackboard: 12 tables, migrations-as-truth
//! (`specs/COMMS_COORDINATION.md` §1, GATE-LL-4 hermetic criterion #1).
//!
//! Fiber **T4.1** fills [`migrations`] and [`store`] and extends this file's
//! re-exports. [`schema`] is FROZEN by the P4 A1 architect pass (this
//! amendment) — every P4 fiber ([`crate::dispatch`], [`crate::consent`],
//! [`crate::bridges`], [`crate::receipt_coverage`]) reads its row types
//! without ever editing it (`DESIGN_P4.md` §4 cross-fiber contract, to be
//! minted at seal; until then this doc block is the authority).
//!
//! # Migrations-as-truth law (ORAC divergence finding, mechanical)
//!
//! [`schema::runtime_schema`] is the "what the code believes its schema is"
//! side, derived from each row type's own [`schema::TableSchema::columns`].
//! [`migrations`] independently authors an ordered migration list (T4.1's
//! own file, never generated from `schema.rs`) — the whole point of a
//! parity test is that these two representations *could* drift apart if a
//! developer edits one side and forgets the other; the acceptance test
//! (`tests/schema_parity.rs`, T4.1's write lease) diffs them and must go RED
//! on a seeded synthetic drift and GREEN on the tree as it stands.
//!
//! # Architect stub (P4 A1)
//!
//! `pub mod` lines pre-wired for compile-at-boundary; T4.1 fills
//! [`migrations`]'s and [`store`]'s bodies (and may extend this file's
//! `pub use` list with its own re-exports — it must never edit [`schema`]).

pub mod migrations;
pub mod schema;
pub mod store;

pub use migrations::{migrations, migrations_schema, Migration};
pub use schema::{
    AttentionLedgerRow, BayRow, ClaimsLeaseRow, ColumnSpec, ConsentAuditRow, DispatchQueueRow, EventRow, LoomRow,
    PaneRow, ReceiptRow, SeatRow, ServiceHealthRow, TableName, TableSchema, TaskRow,
};
pub use store::{BlackboardError, BlackboardStore};
