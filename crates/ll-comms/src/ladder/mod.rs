//! T4.4a — comms ladder descent (`specs/COMMS_COORDINATION.md` §4,
//! GATE-LL-4 hermetic criterion #4).
//!
//! Fiber **T4.4a** fills [`descent`] and extends this file's re-exports.
//! [`rung`] is FROZEN by the P4 A1 architect pass: [`rung::Rung`] names the
//! ladder's four rungs in descent order so Hermes Glass (`ll-glass`, T4.4b)
//! can render per-rung health without depending on [`descent`]'s policy
//! internals.
//!
//! # Architect stub (P4 A1)
//!
//! `pub mod` lines pre-wired for compile-at-boundary; T4.4a fills
//! [`descent`]'s body and may extend this file's `pub use` list — it must
//! never edit [`rung`].

pub mod descent;
pub mod rung;

pub use descent::{
    decide, DeliveryOutcome, DescentAction, DescentError, ExhaustedAttentionItem, KvMirror, KvMirrorRecord,
    LadderRun, MAX_RETRIES_PER_RUNG,
};
pub use rung::Rung;
