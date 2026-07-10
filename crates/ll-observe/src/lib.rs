//! # `ll-observe` — the `LoomLattice` observability substrate (OBS Wave 1)
//!
//! Implements Waves 0–1 of the observability specification cluster
//! (`loom-lattice/SPEC_p1-p3-logging-metrics-benchmarking_LL20260710.md` and its
//! P4–P6/P7/P8 siblings; decisions recorded in
//! `docs/design/OBSERVABILITY_WAVE0_ADR.md`).
//!
//! The three-scale plane this crate provides the *substrate* for:
//!
//! - **Micro** — typed taps at domain boundaries ([`taps`]): cheap, non-blocking,
//!   a true no-op while the hub is disabled (`OBS-ARCH-002`).
//! - **Meso** — a bounded in-process observation bus ([`bus`]) and a single-owner
//!   aggregator ([`aggregate`]) that isolates producers from exporters
//!   (`OBS-ARCH-003`/`005`).
//! - **Macro** — deferred by design: JSONL sinks, atomic disk snapshots and the
//!   read-only `lattice-observe.sock` arrive in Wave 5; this crate only publishes
//!   immutable in-memory snapshot generations (`OBS-MET-006`).
//!
//! ## Laws this crate enforces by type, not convention
//!
//! - Every record carries the explicit schema `lattice.observe.v1`; an unknown
//!   major version fails closed ([`schema::accept_schema`], `OBS-VER-001`/`002`).
//! - Strings are bounded at construction ([`schema::BoundedString`], ≤256 chars,
//!   control characters refused) and records carry ≤16 fields — an observation
//!   that would violate the bounds cannot exist (`OBS-DATA-002`).
//! - Metric label values are only constructible through a closed
//!   [`privacy::LabelRegistry`]; a [`schema::CorrelationId`] is a different type
//!   and therefore *cannot* become a metric label (`OBS-MET-004`, `OBS-DATA-005`).
//! - Queue-full drops return immediately and increment a visible counter
//!   (`lattice_observe_dropped_total`, `OBS-ARCH-003`).
//! - Missing or stale data resolves to `Unknown`/`Degraded`, never healthy
//!   (`OBS-MET-008`).
//!
//! Receipts remain on their existing authoritative path and are never routed
//! through this lossy plane (`OBS-ARCH-004`). Nothing in production code
//! constructs an enabled hub yet — Waves 2–4 wire the taps per phase band.

#![forbid(unsafe_code)]

pub mod aggregate;
pub mod bands;
pub mod bus;
pub mod privacy;
pub mod schema;
pub mod taps;

pub use aggregate::{
    Aggregator, ComponentFreshness, CoverageState, MetricsSnapshot, SinkHealth, SnapshotCell,
};
pub use bands::{declare_band_families, P1Taps, P2Taps, P3Taps, BAND_FAMILIES};
pub use bus::{BusReceiver, BusSender, EmitOutcome, ObservationBus};
pub use privacy::{classify_path, field_text_ok, LabelRegistry, LabelValue, PathClass};
pub use schema::{
    accept_schema, BoundedString, CorrelationId, Level, ObservationField, ObservationRecord,
    Outcome, Phase, RecordBuilder, SchemaError, SCHEMA_NAME,
};
pub use taps::{ObservationHub, OpTimer, Tap};
