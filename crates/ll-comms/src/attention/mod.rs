//! T3.3 — the Attention Ledger.
//!
//! Fiber **T3.3** fills [`priority`], [`ledger`], [`rollup`], [`badges`], and
//! [`silence`] and re-exports its public surface here. Foundation fiber: mints
//! the shared `priority::Priority` + ledger/inbox/badge row types
//! [`crate::reception`] (T3.6) and [`crate::attention_budget`] (T3.7) read.
//!
//! Public surface the other fibers consume (do not change without updating
//! `DESIGN_P3.md` §4): `priority::Priority`, `ledger::{AttentionLedger,
//! AttentionRow, InboxRow}`, `silence::{ack, silence, SilenceReceipt}`.
//!
//! Laws (see `DESIGN_P3.md` §T3.3):
//! - Derived-Done = idle AND unseen (never a self-reported "done").
//! - Rollup: parent priority = MAX of children, monotone under child updates
//!   ([`rollup`] — PROPERTY-TESTED, see `../../tests/rollup_law.rs`).
//! - Silence-without-receipt is STRUCTURALLY impossible: the only silence path
//!   consumes a minted receipt ([`silence`], type-enforced).
//!
//! Architect stub (amendment A1): `pub mod` lines pre-wired for compile-at-
//! boundary; T3.3 fills the submodule bodies + re-exports.

pub mod badges;
pub mod ledger;
pub mod priority;
pub mod rollup;
pub mod silence;

pub use badges::{badge_feed, BadgeRow};
pub use ledger::{AttentionLedger, AttentionRow, InboxRow};
pub use priority::Priority;
pub use rollup::{bay_rollup, lattice_rollup, rollup};
pub use silence::{ack, silence, SilenceError, SilenceReceipt, ATTENTION_ACK_ACTION};
