//! The producer API: hub, taps, and monotonic operation timing.
//!
//! SPEC anchors: `OBS-ARCH-001` (domain correctness never depends on
//! telemetry), `OBS-ARCH-002` (non-blocking or no-op), `OBS-LIFE-001` (the
//! no-op substrate initializes before any tap can emit), `OBS-TRACE-001`
//! (durations from a monotonic clock), `OBS-TRACE-003` (handler time
//! distinguishable — the timer measures exactly the guarded scope).
//!
//! The disabled hub is the Wave-1 production default: `Tap::emit` checks the
//! enabled flag FIRST and returns before constructing anything, so an
//! unobserved binary pays a branch, not an allocation. Waves 2–4 construct an
//! enabled hub inside the owning crates.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::bus::{BusSender, EmitOutcome};
use crate::privacy::field_text_ok;
use crate::schema::{
    Level, ObservationField, Outcome, Phase, RecordBuilder, SchemaError,
};

enum HubInner {
    Disabled,
    Enabled { sender: BusSender },
}

/// The process-wide observation entry point (`OBS-LIFE-001`).
///
/// `disabled()` is a true no-op hub — the Wave-1 default everywhere. An
/// enabled hub owns the bus sender plus the producer-side rejection counter
/// and the monotonic epoch all taps share.
pub struct ObservationHub {
    inner: HubInner,
    epoch: Instant,
    rejected_total: Arc<AtomicU64>,
}

impl std::fmt::Debug for ObservationHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match self.inner {
            HubInner::Disabled => "disabled",
            HubInner::Enabled { .. } => "enabled",
        };
        f.debug_struct("ObservationHub").field("state", &state).finish_non_exhaustive()
    }
}

impl ObservationHub {
    /// The no-op hub: every tap emit returns immediately without allocating.
    #[must_use]
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            inner: HubInner::Disabled,
            epoch: Instant::now(),
            rejected_total: Arc::new(AtomicU64::new(0)),
        })
    }

    /// An enabled hub bound to a bus sender.
    #[must_use]
    pub fn enabled(sender: BusSender) -> Arc<Self> {
        Arc::new(Self {
            inner: HubInner::Enabled { sender },
            epoch: Instant::now(),
            rejected_total: Arc::new(AtomicU64::new(0)),
        })
    }

    /// True when observation is live.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        matches!(self.inner, HubInner::Enabled { .. })
    }

    /// Monotonic nanoseconds since hub creation (`OBS-TRACE-001`), saturating
    /// at `u64::MAX` (585 years of uptime).
    #[must_use]
    pub fn monotonic_nanos(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Producer-side schema/privacy rejections since boot (`OBS-DATA-009`).
    #[must_use]
    pub fn rejected_total(&self) -> u64 {
        self.rejected_total.load(Ordering::Relaxed)
    }

    /// The rejection counter handle for the aggregator's snapshot fold.
    #[must_use]
    pub fn rejected_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.rejected_total)
    }

    /// Creates a tap for one component in one phase. Component names are
    /// validated once here, not per emit.
    ///
    /// # Errors
    ///
    /// Returns a [`SchemaError`] bound violation when the component name is empty, over-length, or carries control characters.
    pub fn tap(
        self: &Arc<Self>,
        phase: Phase,
        component: &str,
    ) -> Result<Tap, SchemaError> {
        // Validate even for a disabled hub so an invalid component name is
        // caught in tests, not first discovered when observation is enabled.
        let _ = crate::schema::BoundedString::new(component)?;
        Ok(Tap { hub: Arc::clone(self), phase, component: component.to_string() })
    }
}

/// The outcome of a tap emit, as seen by the producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TapEmit {
    /// The hub is disabled; nothing was constructed (the no-op path).
    Disabled,
    /// The record entered the bus.
    Sent,
    /// The bus dropped the record (counted at the bus).
    Dropped,
    /// The record was rejected by schema/privacy validation (counted here).
    Rejected,
}

/// A cheap per-component producer handle.
#[derive(Debug, Clone)]
pub struct Tap {
    hub: Arc<ObservationHub>,
    phase: Phase,
    component: String,
}

impl Tap {
    /// The phase this tap reports under.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Whether the backing hub is enabled. Facades that must compose a
    /// detail string branch on this FIRST so the disabled path stays a true
    /// allocation-free no-op (`OBS-ARCH-002`).
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.hub.is_enabled()
    }

    /// Emits one observation. On a disabled hub this returns before
    /// constructing the record (`OBS-ARCH-002`). Free-text detail is privacy-
    /// validated; a violation counts a rejection and emits nothing
    /// (`OBS-DATA-009`: the content itself is never echoed).
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn emit(
        &self,
        wall_time_ms: u64,
        level: Level,
        operation: &str,
        outcome: Outcome,
        duration_nanos: Option<u64>,
        detail: Option<&str>,
    ) -> TapEmit {
        let HubInner::Enabled { sender } = &self.hub.inner else {
            return TapEmit::Disabled;
        };
        if let Some(text) = detail {
            if field_text_ok(text).is_err() {
                self.hub.rejected_total.fetch_add(1, Ordering::Relaxed);
                return TapEmit::Rejected;
            }
        }
        let built = RecordBuilder::new(
            wall_time_ms,
            self.hub.monotonic_nanos(),
            level,
            self.phase,
            &self.component,
            operation,
            outcome,
        )
        .and_then(|b| match duration_nanos {
            Some(n) => b.field("duration", ObservationField::DurationNanos(n)),
            None => Ok(b),
        })
        .and_then(|b| match detail {
            Some(text) => {
                let bounded = crate::schema::BoundedString::new(text)?;
                b.field("detail", ObservationField::Text(bounded))
            }
            None => Ok(b),
        });
        let Ok(builder) = built else {
            self.hub.rejected_total.fetch_add(1, Ordering::Relaxed);
            return TapEmit::Rejected;
        };
        let record = builder.build();
        match sender.try_emit(record) {
            EmitOutcome::Sent => TapEmit::Sent,
            EmitOutcome::DroppedFull | EmitOutcome::DroppedDisconnected => TapEmit::Dropped,
        }
    }

    /// Starts a monotonic timer for one guarded operation (`OBS-TRACE-001`).
    #[must_use]
    pub fn start(&self, operation: &str) -> OpTimer {
        OpTimer { tap: self.clone(), operation: operation.to_string(), started: Instant::now() }
    }
}

/// A monotonic operation timer; `finish` emits exactly one record carrying
/// the elapsed duration (`OBS-TRACE-003`: the guarded scope only).
#[derive(Debug)]
pub struct OpTimer {
    tap: Tap,
    operation: String,
    started: Instant,
}

impl OpTimer {
    /// Elapsed nanoseconds so far (monotonic).
    #[must_use]
    pub fn elapsed_nanos(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Finishes the timed operation, emitting one record with its duration.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn finish(self, wall_time_ms: u64, level: Level, outcome: Outcome) -> TapEmit {
        let elapsed = self.elapsed_nanos();
        self.tap.emit(wall_time_ms, level, &self.operation, outcome, Some(elapsed), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregate::Aggregator;
    use crate::bus::ObservationBus;

    fn enabled_pair() -> (Arc<ObservationHub>, crate::bus::BusReceiver) {
        let (tx, rx) = ObservationBus::bounded(64);
        (ObservationHub::enabled(tx), rx)
    }

    // ── hub construction + state ───────────────────────────────────────────
    #[test]
    fn disabled_hub_reports_disabled() {
        assert!(!ObservationHub::disabled().is_enabled());
    }
    #[test]
    fn enabled_hub_reports_enabled() {
        let (hub, _rx) = enabled_pair();
        assert!(hub.is_enabled());
    }
    #[test]
    fn hub_debug_never_leaks_internals() {
        let (hub, _rx) = enabled_pair();
        let dbg = format!("{hub:?}");
        assert!(dbg.contains("enabled"));
        assert!(!dbg.contains("Sender"), "debug output stays a state summary");
    }
    #[test]
    fn monotonic_nanos_is_nondecreasing() {
        let hub = ObservationHub::disabled();
        let a = hub.monotonic_nanos();
        let b = hub.monotonic_nanos();
        assert!(b >= a);
    }

    // ── the no-op law (OBS-ARCH-002) ───────────────────────────────────────
    #[test]
    fn disabled_tap_emits_nothing_and_returns_disabled() {
        let hub = ObservationHub::disabled();
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        assert_eq!(
            tap.emit(1, Level::Info, "api.dispatch", Outcome::Ok, None, None),
            TapEmit::Disabled
        );
    }
    #[test]
    fn disabled_tap_never_counts_rejections_even_for_bad_detail() {
        // The disabled check runs FIRST: no validation, no construction.
        let hub = ObservationHub::disabled();
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        assert_eq!(
            tap.emit(1, Level::Info, "op", Outcome::Ok, None, Some("/etc/passwd")),
            TapEmit::Disabled
        );
        assert_eq!(hub.rejected_total(), 0);
    }
    #[test]
    fn disabled_emit_is_cheap_informational_baseline() {
        // Wave-1 overhead baseline (ADR decision 12: informational, not gating).
        let hub = ObservationHub::disabled();
        let tap = hub.tap(Phase::P1, "glass").unwrap();
        let n = 100_000u32;
        let started = Instant::now();
        for _ in 0..n {
            let _ = tap.emit(1, Level::Info, "render", Outcome::Ok, None, None);
        }
        let per_op = started.elapsed().as_nanos() / u128::from(n);
        // Generous CI-safe bound; the printed value is the baseline artifact.
        assert!(per_op < 5_000, "disabled emit took {per_op}ns/op (bound 5000ns)");
        eprintln!("observe-baseline: disabled_emit_ns_per_op={per_op}");
    }

    // ── enabled emit paths ─────────────────────────────────────────────────
    #[test]
    fn enabled_tap_sends_to_bus() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        assert_eq!(tap.emit(9, Level::Info, "api.dispatch", Outcome::Ok, None, None), TapEmit::Sent);
        let drained = rx.drain(10);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].wall_time_ms, 9);
        assert_eq!(drained[0].component.as_str(), "daemon");
        assert_eq!(drained[0].operation.as_str(), "api.dispatch");
    }
    #[test]
    fn emit_attaches_duration_field() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P3, "wait").unwrap();
        let _ = tap.emit(1, Level::Info, "wait.pane", Outcome::Timeout, Some(42), None);
        let r = &rx.drain(1)[0];
        assert_eq!(r.fields.len(), 1);
        assert_eq!(r.fields[0].0.as_str(), "duration");
        assert_eq!(r.fields[0].1, ObservationField::DurationNanos(42));
    }
    #[test]
    fn emit_attaches_validated_detail() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P5, "runbook").unwrap();
        let _ = tap.emit(1, Level::Warn, "parse", Outcome::Refused, None, Some("missing_field"));
        let r = &rx.drain(1)[0];
        assert_eq!(r.fields[0].0.as_str(), "detail");
    }
    #[test]
    fn emit_monotonic_nanos_come_from_hub_epoch() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P1, "hub").unwrap();
        let _ = tap.emit(1, Level::Info, "a", Outcome::Ok, None, None);
        let _ = tap.emit(1, Level::Info, "b", Outcome::Ok, None, None);
        let drained = rx.drain(2);
        assert!(drained[1].monotonic_nanos >= drained[0].monotonic_nanos);
    }
    #[test]
    fn tap_records_carry_phase() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P7, "router").unwrap();
        let _ = tap.emit(1, Level::Info, "route", Outcome::Ok, None, None);
        assert_eq!(rx.drain(1)[0].phase, Phase::P7);
    }

    // ── rejection accounting (OBS-DATA-009) ────────────────────────────────
    #[test]
    fn path_detail_is_rejected_and_counted() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        assert_eq!(
            tap.emit(1, Level::Error, "open", Outcome::Error, None, Some("/run/user/1000/x")),
            TapEmit::Rejected
        );
        assert_eq!(hub.rejected_total(), 1);
        assert!(rx.drain(1).is_empty(), "nothing reaches the bus");
    }
    #[test]
    fn secret_detail_is_rejected_and_counted() {
        let (hub, _rx) = enabled_pair();
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        assert_eq!(
            tap.emit(1, Level::Error, "auth", Outcome::Error, None, Some("sk-abc123")),
            TapEmit::Rejected
        );
        assert_eq!(hub.rejected_total(), 1);
    }
    #[test]
    fn control_char_operation_is_rejected_not_panicked() {
        let (hub, _rx) = enabled_pair();
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        assert_eq!(tap.emit(1, Level::Info, "a\nb", Outcome::Ok, None, None), TapEmit::Rejected);
        assert_eq!(hub.rejected_total(), 1);
    }
    #[test]
    fn rejections_accumulate_across_taps() {
        let (hub, _rx) = enabled_pair();
        let t1 = hub.tap(Phase::P1, "one").unwrap();
        let t2 = hub.tap(Phase::P2, "two").unwrap();
        let _ = t1.emit(1, Level::Info, "x\n", Outcome::Ok, None, None);
        let _ = t2.emit(1, Level::Info, "y\n", Outcome::Ok, None, None);
        assert_eq!(hub.rejected_total(), 2);
    }
    #[test]
    fn invalid_component_is_refused_at_tap_creation() {
        let hub = ObservationHub::disabled();
        assert!(hub.tap(Phase::P1, "").is_err());
        assert!(hub.tap(Phase::P1, "a\tb").is_err());
    }

    // ── bus-full at the tap ────────────────────────────────────────────────
    #[test]
    fn bus_full_reports_dropped_not_rejected() {
        let (tx, _rx) = ObservationBus::bounded(1);
        let hub = ObservationHub::enabled(tx);
        let tap = hub.tap(Phase::P1, "flood").unwrap();
        assert_eq!(tap.emit(1, Level::Info, "op", Outcome::Ok, None, None), TapEmit::Sent);
        assert_eq!(tap.emit(1, Level::Info, "op", Outcome::Ok, None, None), TapEmit::Dropped);
        assert_eq!(hub.rejected_total(), 0, "a bus drop is not a rejection");
    }

    // ── OpTimer (OBS-TRACE-001/003) ────────────────────────────────────────
    #[test]
    fn timer_emits_one_record_with_duration() {
        let (hub, rx) = enabled_pair();
        let tap = hub.tap(Phase::P2, "api").unwrap();
        let timer = tap.start("loom.create");
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!(timer.finish(1, Level::Info, Outcome::Ok), TapEmit::Sent);
        let r = &rx.drain(1)[0];
        assert_eq!(r.operation.as_str(), "loom.create");
        match r.fields[0].1 {
            ObservationField::DurationNanos(n) => {
                assert!(n >= 2_000_000, "measured at least the slept 2ms, got {n}ns");
            }
            ref other => panic!("expected duration, got {other:?}"),
        }
    }
    #[test]
    fn timer_elapsed_is_nondecreasing() {
        let (hub, _rx) = enabled_pair();
        let tap = hub.tap(Phase::P2, "api").unwrap();
        let timer = tap.start("op");
        let a = timer.elapsed_nanos();
        let b = timer.elapsed_nanos();
        assert!(b >= a);
    }
    #[test]
    fn timer_on_disabled_hub_is_noop() {
        let hub = ObservationHub::disabled();
        let tap = hub.tap(Phase::P2, "api").unwrap();
        let timer = tap.start("op");
        assert_eq!(timer.finish(1, Level::Info, Outcome::Ok), TapEmit::Disabled);
    }

    // ── end-to-end: tap → bus → aggregator → snapshot ──────────────────────
    #[test]
    fn full_pipeline_produces_a_coherent_snapshot() {
        let (tx, rx) = ObservationBus::bounded(64);
        let hub = ObservationHub::enabled(tx.clone());
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        for _ in 0..3 {
            let _ = tap.emit(1, Level::Info, "api.dispatch", Outcome::Ok, Some(5_000), None);
        }
        let _ =
            tap.emit(1, Level::Error, "api.dispatch", Outcome::Error, None, Some("/leak")); // rejected
        let mut agg = Aggregator::new(
            "boot-e2e".into(),
            tx.dropped_counter(),
            hub.rejected_counter(),
        );
        assert_eq!(agg.drain_and_fold(&rx, 100), 3);
        let s = agg.snapshot(42);
        assert_eq!(s.records_total["p2/info/ok"], 3);
        assert_eq!(s.rejected_total, 1);
        assert_eq!(s.dropped_total, 0);
        assert_eq!(s.duration_buckets["p2/ok"][1], 3, "5µs (5000ns) lands in the ≤10µs bucket idx 1");
    }
    #[test]
    fn observation_failure_cannot_affect_the_caller() {
        // OBS-ARCH-001 in miniature: every emit outcome is a plain value; the
        // producer's control flow is identical whatever observation does.
        let (tx, rx) = ObservationBus::bounded(1);
        drop(rx); // observation plane dead
        let hub = ObservationHub::enabled(tx);
        let tap = hub.tap(Phase::P2, "daemon").unwrap();
        let mut domain_result = 0u32;
        for _ in 0..10 {
            let _ = tap.emit(1, Level::Info, "op", Outcome::Ok, None, None);
            domain_result += 1; // domain work proceeds unconditionally
        }
        assert_eq!(domain_result, 10);
    }
}
