//! T4.2 — dispatch queue + READBACK-SEAL (`specs/COMMS_COORDINATION.md` §4,
//! GATE-LL-4 hermetic criterion #2).
//!
//! Fiber **T4.2** fills [`queue`] (and may add further files under this
//! directory, e.g. a `command` module for the typed command shape) and
//! extends this file's re-exports. [`permit`] and [`sink`] are FROZEN by the
//! P4 A1 architect pass: [`permit::SendPermit`] is the compile-impossible-
//! bypass token binding conductor ruling seq 3036 (D2); [`sink::
//! ReadbackSink`] is the sealed-trait composition boundary to `ll-daemon`'s
//! eventual readback wiring. [`error`] provides a starter [`error::
//! DispatchError`] T4.2 may extend (additive only) as it builds [`queue`].
//!
//! # Architect stub (P4 A1)
//!
//! `pub mod` lines pre-wired for compile-at-boundary; T4.2 fills [`queue`]'s
//! body and may extend this file's `pub use` list — it must never edit
//! [`permit`] or [`sink`].

pub mod command;
pub mod error;
pub mod permit;
pub mod queue;
pub mod sink;

pub use command::DispatchCommand;
pub use error::DispatchError;
pub use permit::SendPermit;
pub use queue::{DispatchOutcome, DispatchQueue, EnqueueOutcome, PACING_MS};
pub use sink::{ReadbackSealReceipt, ReadbackSink};
