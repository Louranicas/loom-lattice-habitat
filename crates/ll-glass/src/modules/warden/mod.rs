//! Warden Glass — consent-audit feed + extended invariants
//! (fiber **T4.4b**, `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §5/§7:
//! "Warden Glass — `consent_audit` feed + extended invariants (F7)" /
//! "receipt-coverage audit rides `gate-map.toml`'s expected-receipts list
//! ... Warden invariant #9 live in Warden Glass (F7)").
//!
//! # T4.4b write lease (this directory)
//!
//! Empty scaffold (P4 A1 architect pass) — this directory + `pub mod
//! warden;` in `crate::modules` is the entirety of this half of T4.4b's
//! write surface (same per-module pattern as [`super::hermes`]: a
//! `module.toml` fixture + a render module composed through
//! [`crate::modules::support::build_frame`]).
//!
//! Renders from `ll_comms::receipt_coverage::verdict::{CoverageVerdict,
//! CoverageReport}` (invariant #9: an uncovered expected receipt is a shown
//! alarm, never silently absorbed) and `ll_comms::blackboard::schema::
//! ConsentAuditRow` (T4.5 has landed) — a Watcher-bay mutation attempt
//! REFUSED + audited is visibly rendered here, never merely logged. Both
//! are read-only imports from `ll-comms`'s frozen P4 surface — this module
//! never edits anything under `ll-comms`.
//!
//! # As built (T4.4b)
//!
//! One sub-module, [`consent_audit`] (`lattice://warden/consent_audit`):
//! the `consent_audit` feed render plus invariant #9's `Option<
//! CoverageReport>` typed seam (`None` until T4.6's reconciler runs —
//! honest-pending, never a fabricated "all covered").

pub mod consent_audit;
