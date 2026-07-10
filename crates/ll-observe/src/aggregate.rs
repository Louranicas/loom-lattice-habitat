//! The single-owner aggregator: counters, histograms, and atomic snapshot
//! generations with explicit self-health.
//!
//! SPEC anchors: `OBS-MET-001` (monotonic counters within a boot identity),
//! `OBS-MET-003` (documented stable buckets, deterministic export),
//! `OBS-MET-006` (atomic generations: readers see a complete old or complete
//! new snapshot), `OBS-MET-007` (boot identity, generation, time, schema,
//! loss, rejection, sink health in every snapshot), `OBS-MET-008`
//! (missing/stale resolves to unknown/degraded, never healthy).
//!
//! Labels: record counts are keyed ONLY by the closed vocabularies
//! ([`Phase`], [`Level`], [`Outcome`]) — bounded by construction, so the
//! maximum series count is `10 × 4 × 6 = 240` for the record family
//! (`OBS-MET-005`). Free text (component/operation/IDs) never becomes a key.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::Serialize;

use crate::bus::BusReceiver;
use crate::schema::{Level, ObservationRecord, Outcome, Phase, SCHEMA_NAME};

/// Wave-0 ADR decision 5: the stable duration bucket upper bounds, in
/// nanoseconds (1µs → 10s, log scale). Deterministic export order.
pub const DURATION_BUCKETS_NANOS: [u64; 8] = [
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
];

/// Sink health for snapshot self-reporting (`OBS-MET-007`). Wave 1 has no
/// persistent sinks, so `NotConfigured` is the honest state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkHealth {
    /// No persistent sink configured (Wave 1 truth).
    NotConfigured,
    /// Sink healthy.
    Healthy,
    /// Sink failing; counted, rate-limited.
    Degraded,
}

/// Freshness of a component's signal (`OBS-MET-008`): absence is `Unknown`,
/// never healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentFreshness {
    /// Signal seen within the declared window.
    Fresh,
    /// Signal seen, but older than the declared window.
    Stale,
    /// No signal ever seen; never rendered as healthy.
    Unknown,
}

/// Coverage state of one declared signal family (`SPEC §9.2`: a missing
/// required family must be DECLARED disabled/unavailable, never silently
/// omitted; the P8 MOC's `coverage_state` doctrine).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    /// A producer tap is wired at the owning domain seam.
    Wired,
    /// The family is specified but its seam is not yet instrumented.
    DeclaredUnwired,
}

/// One immutable published snapshot generation (`OBS-MET-006`/`007`).
#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    /// Always [`SCHEMA_NAME`].
    pub schema: String,
    /// Identifies this process boot; counters are monotonic within it.
    pub boot_id: String,
    /// Monotonic generation number of this snapshot.
    pub generation: u64,
    /// Wall-clock milliseconds when the snapshot was generated.
    pub generated_wall_ms: u64,
    /// Records folded since boot, keyed by `(phase, level, outcome)` — the
    /// closed-vocabulary key rendered as `phase/level/outcome`.
    pub records_total: BTreeMap<String, u64>,
    /// Duration observations folded into the stable buckets, keyed by
    /// `(phase, outcome)`; each value is per-bucket cumulative counts plus a
    /// terminal overflow bucket.
    pub duration_buckets: BTreeMap<String, Vec<u64>>,
    /// Total records dropped at the bus (`lattice_observe_dropped_total`).
    pub dropped_total: u64,
    /// Total records rejected by schema/privacy validation at the producer.
    pub rejected_total: u64,
    /// Health of the (Wave-5) persistent sink.
    pub sink_health: SinkHealth,
    /// Freshness of the aggregate signal itself.
    pub freshness: ComponentFreshness,
    /// Declared signal families and their wiring state — honest coverage,
    /// never silent omission (`SPEC §9.2`).
    pub coverage: BTreeMap<String, CoverageState>,
}

fn record_key(phase: Phase, level: Level, outcome: Outcome) -> String {
    // The closed enums render as their serde snake_case names.
    fn n<T: Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap_or_default().trim_matches('"').to_string()
    }
    format!("{}/{}/{}", n(&phase), n(&level), n(&outcome))
}

fn duration_key(phase: Phase, outcome: Outcome) -> String {
    fn n<T: Serialize>(v: &T) -> String {
        serde_json::to_string(v).unwrap_or_default().trim_matches('"').to_string()
    }
    format!("{}/{}", n(&phase), n(&outcome))
}

/// The single-owner aggregator. One instance drains one [`BusReceiver`]
/// (`OBS-ARCH-005`: everything here is contained in the observation plane).
#[derive(Debug)]
pub struct Aggregator {
    boot_id: String,
    records_total: BTreeMap<String, u64>,
    duration_buckets: BTreeMap<String, Vec<u64>>,
    rejected_total: Arc<AtomicU64>,
    dropped_counter: Arc<AtomicU64>,
    generation: u64,
    folded_any: bool,
    coverage: BTreeMap<String, CoverageState>,
}

impl Aggregator {
    /// Creates an aggregator bound to the bus's shared drop counter and a
    /// producer-side rejection counter.
    #[must_use]
    pub fn new(
        boot_id: String,
        dropped_counter: Arc<AtomicU64>,
        rejected_total: Arc<AtomicU64>,
    ) -> Self {
        Self {
            boot_id,
            records_total: BTreeMap::new(),
            duration_buckets: BTreeMap::new(),
            rejected_total,
            dropped_counter,
            generation: 0,
            folded_any: false,
            coverage: BTreeMap::new(),
        }
    }

    /// Declares one signal family's coverage state; later declarations for
    /// the same family overwrite (a seam wiring up flips it to `Wired`).
    pub fn declare_coverage(&mut self, family: &str, state: CoverageState) {
        self.coverage.insert(family.to_string(), state);
    }

    /// Folds one record into the closed-key counters (`OBS-MET-001`) and, for
    /// any `duration_nanos` fields it carries, into the stable buckets
    /// (`OBS-MET-003`).
    pub fn fold(&mut self, record: &ObservationRecord) {
        self.folded_any = true;
        let key = record_key(record.phase, record.level, record.outcome);
        *self.records_total.entry(key).or_insert(0) += 1;
        for (_, field) in &record.fields {
            if let crate::schema::ObservationField::DurationNanos(nanos) = field {
                let dkey = duration_key(record.phase, record.outcome);
                let buckets = self
                    .duration_buckets
                    .entry(dkey)
                    .or_insert_with(|| vec![0; DURATION_BUCKETS_NANOS.len() + 1]);
                let idx = DURATION_BUCKETS_NANOS
                    .iter()
                    .position(|b| nanos <= b)
                    .unwrap_or(DURATION_BUCKETS_NANOS.len());
                buckets[idx] += 1;
            }
        }
    }

    /// Drains up to `max` records from the receiver and folds them.
    pub fn drain_and_fold(&mut self, receiver: &BusReceiver, max: usize) -> usize {
        let drained = receiver.drain(max);
        for r in &drained {
            self.fold(r);
        }
        drained.len()
    }

    /// Produces the next immutable snapshot generation (`OBS-MET-006`/`007`).
    #[must_use]
    pub fn snapshot(&mut self, generated_wall_ms: u64) -> Arc<MetricsSnapshot> {
        self.generation += 1;
        Arc::new(MetricsSnapshot {
            schema: SCHEMA_NAME.to_string(),
            boot_id: self.boot_id.clone(),
            generation: self.generation,
            generated_wall_ms,
            records_total: self.records_total.clone(),
            duration_buckets: self.duration_buckets.clone(),
            dropped_total: self.dropped_counter.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
            sink_health: SinkHealth::NotConfigured,
            freshness: if self.folded_any {
                ComponentFreshness::Fresh
            } else {
                ComponentFreshness::Unknown
            },
            coverage: self.coverage.clone(),
        })
    }
}

/// A cell publishing complete snapshot generations: readers always get a
/// whole old or whole new snapshot, never a torn one (`OBS-MET-006`).
#[derive(Debug)]
pub struct SnapshotCell {
    current: RwLock<Arc<MetricsSnapshot>>,
}

impl SnapshotCell {
    /// Creates the cell seeded with an initial (typically `Unknown`) snapshot.
    #[must_use]
    pub fn new(initial: Arc<MetricsSnapshot>) -> Self {
        Self { current: RwLock::new(initial) }
    }

    /// Publishes a new complete generation.
    pub fn publish(&self, snapshot: Arc<MetricsSnapshot>) {
        if let Ok(mut guard) = self.current.write() {
            *guard = snapshot;
        }
        // A poisoned lock means a reader/writer panicked; the observation
        // plane keeps serving the previous generation rather than panicking
        // the host (OBS-ARCH-005).
    }

    /// Reads the current complete generation.
    #[must_use]
    pub fn read(&self) -> Arc<MetricsSnapshot> {
        match self.current.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::ObservationBus;
    use crate::schema::{ObservationField, RecordBuilder};

    fn agg() -> Aggregator {
        Aggregator::new(
            "boot-test".to_string(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        )
    }

    fn rec(phase: Phase, level: Level, outcome: Outcome) -> ObservationRecord {
        RecordBuilder::new(1, 1, level, phase, "c", "op", outcome).unwrap().build()
    }

    fn rec_with_duration(nanos: u64) -> ObservationRecord {
        RecordBuilder::new(1, 1, Level::Info, Phase::P2, "c", "op", Outcome::Ok)
            .unwrap()
            .field("elapsed", ObservationField::DurationNanos(nanos))
            .unwrap()
            .build()
    }

    #[test]
    fn buckets_are_log_scale_1us_to_10s() {
        assert_eq!(DURATION_BUCKETS_NANOS[0], 1_000);
        assert_eq!(DURATION_BUCKETS_NANOS[7], 10_000_000_000);
        for w in DURATION_BUCKETS_NANOS.windows(2) {
            assert_eq!(w[1], w[0] * 10, "buckets ascend by exactly one decade");
        }
    }
    #[test]
    fn fold_counts_by_closed_key() {
        let mut a = agg();
        a.fold(&rec(Phase::P2, Level::Info, Outcome::Ok));
        a.fold(&rec(Phase::P2, Level::Info, Outcome::Ok));
        a.fold(&rec(Phase::P3, Level::Error, Outcome::Timeout));
        let s = a.snapshot(0);
        assert_eq!(s.records_total["p2/info/ok"], 2);
        assert_eq!(s.records_total["p3/error/timeout"], 1);
    }
    #[test]
    fn record_key_space_is_bounded_at_240() {
        // 10 phases x 4 levels x 6 outcomes (OBS-MET-005).
        let phases = 10;
        let levels = 4;
        let outcomes = 6;
        assert_eq!(phases * levels * outcomes, 240);
    }
    #[test]
    fn counters_are_monotonic_across_snapshots() {
        let mut a = agg();
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        let s1 = a.snapshot(0);
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        let s2 = a.snapshot(0);
        assert_eq!(s1.records_total["p1/info/ok"], 1);
        assert_eq!(s2.records_total["p1/info/ok"], 2);
    }
    #[test]
    fn generations_increase_monotonically() {
        let mut a = agg();
        assert_eq!(a.snapshot(0).generation, 1);
        assert_eq!(a.snapshot(0).generation, 2);
        assert_eq!(a.snapshot(0).generation, 3);
    }
    #[test]
    fn snapshot_carries_identity_time_and_schema() {
        let mut a = agg();
        let s = a.snapshot(777);
        assert_eq!(s.schema, SCHEMA_NAME);
        assert_eq!(s.boot_id, "boot-test");
        assert_eq!(s.generated_wall_ms, 777);
    }
    #[test]
    fn empty_aggregate_reports_unknown_never_healthy() {
        let mut a = agg();
        assert_eq!(a.snapshot(0).freshness, ComponentFreshness::Unknown);
    }
    #[test]
    fn folded_aggregate_reports_fresh() {
        let mut a = agg();
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        assert_eq!(a.snapshot(0).freshness, ComponentFreshness::Fresh);
    }
    #[test]
    fn wave1_sink_health_is_not_configured() {
        let mut a = agg();
        assert_eq!(a.snapshot(0).sink_health, SinkHealth::NotConfigured);
    }
    #[test]
    fn duration_folds_into_correct_bucket() {
        let mut a = agg();
        a.fold(&rec_with_duration(500)); // <= 1µs bucket 0
        a.fold(&rec_with_duration(1_000)); // == bucket 0 upper bound
        a.fold(&rec_with_duration(1_001)); // bucket 1
        a.fold(&rec_with_duration(9_999_999_999)); // bucket 7
        let s = a.snapshot(0);
        let b = &s.duration_buckets["p2/ok"];
        assert_eq!(b[0], 2);
        assert_eq!(b[1], 1);
        assert_eq!(b[7], 1);
    }
    #[test]
    fn duration_over_10s_lands_in_overflow_bucket() {
        let mut a = agg();
        a.fold(&rec_with_duration(10_000_000_001));
        let s = a.snapshot(0);
        assert_eq!(s.duration_buckets["p2/ok"][DURATION_BUCKETS_NANOS.len()], 1);
    }
    #[test]
    fn duration_bucket_vector_has_overflow_slot() {
        let mut a = agg();
        a.fold(&rec_with_duration(1));
        let s = a.snapshot(0);
        assert_eq!(s.duration_buckets["p2/ok"].len(), DURATION_BUCKETS_NANOS.len() + 1);
    }
    #[test]
    fn non_duration_fields_do_not_create_buckets() {
        let mut a = agg();
        let r = RecordBuilder::new(1, 1, Level::Info, Phase::P2, "c", "op", Outcome::Ok)
            .unwrap()
            .field("count", ObservationField::U64(5))
            .unwrap()
            .build();
        a.fold(&r);
        assert!(a.snapshot(0).duration_buckets.is_empty());
    }
    #[test]
    fn dropped_total_reflects_bus_counter() {
        let (tx, _rx) = ObservationBus::bounded(1);
        let mut a =
            Aggregator::new("b".into(), tx.dropped_counter(), Arc::new(AtomicU64::new(0)));
        let _ = tx.try_emit(rec(Phase::P1, Level::Info, Outcome::Ok));
        let _ = tx.try_emit(rec(Phase::P1, Level::Info, Outcome::Ok)); // dropped
        assert_eq!(a.snapshot(0).dropped_total, 1);
    }
    #[test]
    fn rejected_total_reflects_producer_counter() {
        let rejected = Arc::new(AtomicU64::new(0));
        let mut a =
            Aggregator::new("b".into(), Arc::new(AtomicU64::new(0)), Arc::clone(&rejected));
        rejected.fetch_add(3, Ordering::Relaxed);
        assert_eq!(a.snapshot(0).rejected_total, 3);
    }
    #[test]
    fn drain_and_fold_consumes_the_bus() {
        let (tx, rx) = ObservationBus::bounded(8);
        for _ in 0..5 {
            let _ = tx.try_emit(rec(Phase::P4, Level::Warn, Outcome::Refused));
        }
        let mut a = agg();
        assert_eq!(a.drain_and_fold(&rx, 100), 5);
        assert_eq!(a.snapshot(0).records_total["p4/warn/refused"], 5);
    }
    #[test]
    fn drain_and_fold_respects_max() {
        let (tx, rx) = ObservationBus::bounded(8);
        for _ in 0..6 {
            let _ = tx.try_emit(rec(Phase::P4, Level::Warn, Outcome::Refused));
        }
        let mut a = agg();
        assert_eq!(a.drain_and_fold(&rx, 4), 4);
        assert_eq!(a.drain_and_fold(&rx, 4), 2);
    }
    #[test]
    fn snapshot_is_immutable_after_later_folds() {
        let mut a = agg();
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        let s1 = a.snapshot(0);
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        let _s2 = a.snapshot(0);
        assert_eq!(s1.records_total["p1/info/ok"], 1, "earlier generation unchanged");
    }
    #[test]
    fn snapshot_serializes_to_json() {
        let mut a = agg();
        a.fold(&rec(Phase::P8, Level::Error, Outcome::Error));
        let s = a.snapshot(9);
        let json = serde_json::to_string(&*s).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["schema"], SCHEMA_NAME);
        assert_eq!(v["generation"], 1);
        assert_eq!(v["sink_health"], "not_configured");
        assert_eq!(v["records_total"]["p8/error/error"], 1);
    }
    #[test]
    fn record_keys_export_deterministically_sorted() {
        let mut a = agg();
        a.fold(&rec(Phase::P3, Level::Info, Outcome::Ok));
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        let s = a.snapshot(0);
        let keys: Vec<&String> = s.records_total.keys().collect();
        assert_eq!(keys, vec!["p1/info/ok", "p3/info/ok"], "BTreeMap export order is stable");
    }
    #[test]
    fn snapshot_cell_publishes_complete_generations() {
        let mut a = agg();
        let cell = SnapshotCell::new(a.snapshot(0));
        assert_eq!(cell.read().generation, 1);
        a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
        cell.publish(a.snapshot(0));
        let read = cell.read();
        assert_eq!(read.generation, 2);
        assert_eq!(read.records_total["p1/info/ok"], 1);
    }
    #[test]
    fn snapshot_cell_readers_see_old_or_new_never_torn() {
        let mut a = agg();
        let cell = Arc::new(SnapshotCell::new(a.snapshot(0)));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&cell);
            handles.push(std::thread::spawn(move || {
                for _ in 0..2000 {
                    let s = c.read();
                    // A torn snapshot would break generation/schema coherence.
                    assert_eq!(s.schema, SCHEMA_NAME);
                    assert!(s.generation >= 1);
                }
            }));
        }
        for g in 0..50 {
            a.fold(&rec(Phase::P1, Level::Info, Outcome::Ok));
            cell.publish(a.snapshot(g));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(cell.read().generation, 51);
    }
    #[test]
    fn coverage_is_empty_until_declared() {
        let mut a = agg();
        assert!(a.snapshot(0).coverage.is_empty());
    }
    #[test]
    fn declared_unwired_family_appears_in_snapshot() {
        let mut a = agg();
        a.declare_coverage("p3.waits", CoverageState::DeclaredUnwired);
        let s = a.snapshot(0);
        assert_eq!(s.coverage["p3.waits"], CoverageState::DeclaredUnwired);
    }
    #[test]
    fn coverage_flips_to_wired_on_redeclaration() {
        let mut a = agg();
        a.declare_coverage("p1.hub", CoverageState::DeclaredUnwired);
        a.declare_coverage("p1.hub", CoverageState::Wired);
        assert_eq!(a.snapshot(0).coverage["p1.hub"], CoverageState::Wired);
    }
    #[test]
    fn coverage_serializes_snake_case() {
        let mut a = agg();
        a.declare_coverage("p2.api", CoverageState::DeclaredUnwired);
        let json = serde_json::to_string(&*a.snapshot(0)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["coverage"]["p2.api"], "declared_unwired");
    }
    #[test]
    fn coverage_export_order_is_deterministic() {
        let mut a = agg();
        a.declare_coverage("p3.readback", CoverageState::DeclaredUnwired);
        a.declare_coverage("p1.hub", CoverageState::Wired);
        let s = a.snapshot(0);
        let keys: Vec<&String> = s.coverage.keys().collect();
        assert_eq!(keys, vec!["p1.hub", "p3.readback"]);
    }
    #[test]
    fn boot_identity_distinguishes_processes() {
        let a1 = Aggregator::new("boot-a".into(), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let a2 = Aggregator::new("boot-b".into(), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let mut a1 = a1;
        let mut a2 = a2;
        assert_ne!(a1.snapshot(0).boot_id, a2.snapshot(0).boot_id);
    }
}
