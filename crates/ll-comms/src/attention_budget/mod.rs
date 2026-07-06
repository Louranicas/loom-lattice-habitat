//! T3.7 — NA-7 (R-17, amends T3.3, P4-facing): attention-load budget.
//!
//! Fiber **T3.7** fills [`load`], [`saturation`], [`silence_debt`], and
//! [`escalation`] and re-exports its public surface here. Reads
//! [`crate::attention`] ledger types (READ-dependency only — T3.7's writes
//! stay in its own module files).
//!
//! Laws (see `DESIGN_P3.md` §T3.7):
//! - [`load`] — a lattice-wide attention-load budget aggregating indications
//!   across bays.
//! - [`saturation`] — an operator-saturation alarm: an aggregate-load flood
//!   trips it (acceptance: a 66-in-budget-indication flood fixture trips the
//!   alarm).
//! - [`silence_debt`] — a silence-debt audit that mints a receipt
//!   (`ll_core::ReceiptChain`).
//! - [`escalation`] — aging hand-signal (✋) escalation: an aged ✋ escalates
//!   priority. Real-clock fail-safe: an unreadable clock => age NOTHING.
//!
//! Extends GATE-LL-3 attention receipts (the GATE-LL-4-facing half is tracked
//! in gate-map, NOT built here).
//!
//! Architect stub (amendment A1): `pub mod` lines pre-wired for compile-at-
//! boundary; T3.7 fills the submodule bodies + re-exports.

pub mod escalation;
pub mod load;
pub mod saturation;
pub mod silence_debt;

pub use escalation::{escalate, HandSignal, ALARM_AGE_THRESHOLD_MS, NOTICE_AGE_THRESHOLD_MS, WARN_AGE_THRESHOLD_MS};
pub use load::{AttentionLoad, LoadBudget};
pub use saturation::{evaluate, SaturationAlarm, SaturationState};
pub use silence_debt::{SilenceDebtAudit, SILENCE_DEBT_AUDIT_ACTION};
