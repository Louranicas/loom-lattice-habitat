//! T4.6 — receipt-coverage audit (R-15/NA-5 → Warden invariant #9,
//! GATE-LL-4 hermetic criterion #6).
//!
//! Fiber **T4.6** fills [`expected`] and [`reconciler`] and extends this
//! file's re-exports. [`verdict`] is FROZEN by the P4 A1 architect pass:
//! [`verdict::CoverageVerdict`]/[`verdict::CoverageReport`] are the result
//! shape Warden Glass (`ll-glass`, T4.4b) renders invariant #9 from, without
//! depending on the reconciler's gate-map-parsing internals.
//!
//! # Architect stub (P4 A1)
//!
//! `pub mod` lines pre-wired for compile-at-boundary; T4.6 fills
//! [`expected`]'s and [`reconciler`]'s bodies and may extend this file's
//! `pub use` list — it must never edit [`verdict`].

pub mod expected;
pub mod reconciler;
pub mod verdict;

pub use expected::{
    parse_expected_receipts, ExpectedGateReceipt, FixtureParseError, GATE_MAP_REQUIRED_RECEIPTS_FIXTURE,
    VENDORED_GATE_COUNT,
};
pub use reconciler::{
    is_covered_by, mint_coverage_receipt, reconcile, reconcile_fixture, to_events, COVERAGE_AUDIT_ACTION,
    RECEIPT_COVERAGE_TOPIC,
};
pub use verdict::{CoverageReport, CoverageVerdict};
