//! Waves 2–4 producer facades: the per-band tap surfaces the owning crates
//! call, with the telemetry catalogs' operation names and closed reason
//! vocabularies baked in.
//!
//! SPEC anchors: `OBS-P1-001/002/005` (P1 hub/probe/glass), `OBS-P2-001/002/005`
//! (P2 runtime/API/authority), `OBS-P3-001/003/005` (P3 waits/readback/agent),
//! and §9.2 coverage honesty (families are DECLARED — [`declare_band_families`]
//! seeds every band family as `DeclaredUnwired`; a seam that actually wires
//! re-declares its family `Wired`).
//!
//! Design law inherited from [`crate::taps`]: every emitter is non-blocking
//! and a true no-op on a disabled hub. Wall-clock time is computed inside the
//! facade (observation-plane concern, never the domain's). Operation and
//! reason strings are module constants — call sites cannot invent vocabulary.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::aggregate::{Aggregator, CoverageState};
use crate::schema::{Level, Outcome, Phase, SchemaError};
use crate::taps::{ObservationHub, Tap, TapEmit};

/// The declared signal families for every band, in deterministic order.
/// Waves 2–4 wire P1–P3 seams; P4–P8 families are declared now and wire in
/// their band's follow-on (never silently omitted).
pub const BAND_FAMILIES: [&str; 12] = [
    "p1.hub",
    "p1.probes",
    "p1.glass",
    "p2.runtime",
    "p2.api",
    "p2.authority",
    "p3.waits",
    "p3.readback",
    "p3.agent",
    "p4.comms",
    "p5.ops",
    "p8.persist",
];

/// Seeds an aggregator with every band family as `DeclaredUnwired`
/// (`SPEC §9.2`). Wired seams re-declare their own family.
pub fn declare_band_families(aggregator: &mut Aggregator) {
    for family in BAND_FAMILIES {
        aggregator.declare_coverage(family, CoverageState::DeclaredUnwired);
    }
}

fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// P1 band facade: topic hub, probes, Glass render (`OBS-P1-001/002/005`).
#[derive(Debug, Clone)]
pub struct P1Taps {
    hub: Tap,
}

/// Closed rejection vocabulary for hub publishes (mirrors `HubError`).
pub mod p1_reason {
    /// The topic is not in the registry.
    pub const UNKNOWN_TOPIC: &str = "unknown_topic";
    /// The topic is registered but reserved at this boundary.
    pub const RESERVED_TOPIC: &str = "reserved_topic";
}

impl P1Taps {
    /// Builds the P1 facade and declares its wired families.
    ///
    /// # Errors
    ///
    /// Propagates [`SchemaError`] from tap construction (component names are
    /// module constants, so this is unreachable in practice).
    pub fn new(hub: &Arc<ObservationHub>) -> Result<Self, SchemaError> {
        Ok(Self { hub: hub.tap(Phase::P1, "topic-hub")? })
    }

    /// A publish was accepted; `coalesced` records whether it superseded a
    /// still-pending frame (`OBS-P1-001`, the latest-wins law made visible).
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn hub_publish_accepted(&self, coalesced: bool) -> TapEmit {
        let operation = if coalesced { "hub.publish.coalesced" } else { "hub.publish" };
        self.hub.emit(wall_now_ms(), Level::Debug, operation, Outcome::Ok, None, None)
    }

    /// A publish was rejected with a closed reason from [`p1_reason`].
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn hub_publish_rejected(&self, reason: &'static str) -> TapEmit {
        self.hub.emit(wall_now_ms(), Level::Warn, "hub.publish", Outcome::Refused, None, Some(reason))
    }
}

/// P2 band facade: runtime lifecycle, API dispatch, bay authority
/// (`OBS-P2-001/002/005`). The method registry stays the daemon's own closed
/// wire-validated set; here it is an operation string on the record, never a
/// metric label (`OBS-DATA-005` — labels remain phase/level/outcome only).
#[derive(Debug, Clone)]
pub struct P2Taps {
    api: Tap,
    runtime: Tap,
    authority: Tap,
}

/// Closed runtime lifecycle vocabulary (`OBS-P2-001`).
pub mod p2_event {
    /// Daemon start sequence entered.
    pub const START: &str = "runtime.start";
    /// Control socket bound.
    pub const BIND: &str = "runtime.bind";
    /// Daemon ready to accept.
    pub const READY: &str = "runtime.ready";
    /// A connection was accepted.
    pub const ACCEPT: &str = "runtime.accept";
    /// A connection worker exited.
    pub const WORKER_EXIT: &str = "runtime.worker_exit";
    /// Shutdown sequence entered.
    pub const SHUTDOWN: &str = "runtime.shutdown";
}

impl P2Taps {
    /// Builds the P2 facade.
    ///
    /// # Errors
    ///
    /// Propagates [`SchemaError`] from tap construction.
    pub fn new(hub: &Arc<ObservationHub>) -> Result<Self, SchemaError> {
        Ok(Self {
            api: hub.tap(Phase::P2, "api")?,
            runtime: hub.tap(Phase::P2, "runtime")?,
            authority: hub.tap(Phase::P2, "bay-authority")?,
        })
    }

    /// One API dispatch outcome with its handler duration (`OBS-P2-002`).
    /// `method` is the daemon's own wire-validated method string (or its
    /// documented `"unknown"` bucket) — a closed set at the call site.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn api_dispatch(&self, method: &str, outcome: Outcome, duration_nanos: u64) -> TapEmit {
        self.api.emit(wall_now_ms(), Level::Debug, method, outcome, Some(duration_nanos), None)
    }

    /// One runtime lifecycle event from the closed [`p2_event`] vocabulary.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn runtime_event(&self, event: &'static str, outcome: Outcome) -> TapEmit {
        self.runtime.emit(wall_now_ms(), Level::Info, event, outcome, None, None)
    }

    /// One server-authoritative seat decision (`OBS-P2-005`): `Ok` = seated,
    /// `Refused` = authority refused the seat.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn authority_decision(&self, outcome: Outcome, duration_nanos: u64) -> TapEmit {
        self.authority.emit(wall_now_ms(), Level::Info, "bay.seat", outcome, Some(duration_nanos), None)
    }
}

/// P3 band facade: wait lifecycle, readback ring, agent classification
/// (`OBS-P3-001/003/005`).
#[derive(Debug, Clone)]
pub struct P3Taps {
    waits: Tap,
    readback: Tap,
    agent: Tap,
}

/// Closed wait-lifecycle vocabulary (`OBS-P3-001`).
pub mod p3_event {
    /// A waiter registered.
    pub const WAIT_REGISTERED: &str = "wait.registered";
    /// A waiter woke on its event before the deadline.
    pub const WAIT_SATISFIED: &str = "wait.satisfied";
    /// A waiter hit its deadline.
    pub const WAIT_TIMEOUT: &str = "wait.timeout";
    /// A frame was appended to a readback ring.
    pub const READBACK_APPEND: &str = "readback.append";
    /// A frame was evicted over capacity (`OBS-P3-003`).
    pub const READBACK_EVICT: &str = "readback.evict";
    /// A bounded dump was served.
    pub const READBACK_DUMP: &str = "readback.dump";
}

impl P3Taps {
    /// Builds the P3 facade.
    ///
    /// # Errors
    ///
    /// Propagates [`SchemaError`] from tap construction.
    pub fn new(hub: &Arc<ObservationHub>) -> Result<Self, SchemaError> {
        Ok(Self {
            waits: hub.tap(Phase::P3, "waits")?,
            readback: hub.tap(Phase::P3, "readback")?,
            agent: hub.tap(Phase::P3, "agent")?,
        })
    }

    /// One wait-lifecycle event; satisfied/timeout events carry the waited
    /// duration (`OBS-P3-001`).
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn wait_event(
        &self,
        event: &'static str,
        outcome: Outcome,
        duration_nanos: Option<u64>,
    ) -> TapEmit {
        self.waits.emit(wall_now_ms(), Level::Debug, event, outcome, duration_nanos, None)
    }

    /// One readback-ring event from the closed [`p3_event`] vocabulary.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn readback_event(&self, event: &'static str, outcome: Outcome) -> TapEmit {
        self.readback.emit(wall_now_ms(), Level::Debug, event, outcome, None, None)
    }

    /// One agent classification decision with its duration (`OBS-P3-005`):
    /// `state`/`source` are the caller's bounded-enum `as_str()` values
    /// (`AgentState`/`AuthoritySource` — closed vocabularies, `&'static`),
    /// carried as `state/source` in the detail slot; `outcome` is the final
    /// actuation decision (`Ok` = permit granted, `Refused` = denied). No
    /// pane content, prompt, or entity ID ever reaches this facade.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn agent_classify(
        &self,
        state: &'static str,
        source: &'static str,
        outcome: Outcome,
        duration_nanos: u64,
    ) -> TapEmit {
        // Branch BEFORE composing the detail string: a disabled hub must
        // stay a true allocation-free no-op (`OBS-ARCH-002`).
        if !self.agent.is_enabled() {
            return TapEmit::Disabled;
        }
        let detail = format!("{state}/{source}");
        self.agent.emit(
            wall_now_ms(),
            Level::Debug,
            "agent.classify",
            outcome,
            Some(duration_nanos),
            Some(&detail),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::ObservationBus;
    use crate::schema::ObservationField;

    fn enabled() -> (Arc<ObservationHub>, crate::bus::BusReceiver) {
        let (tx, rx) = ObservationBus::bounded(64);
        (ObservationHub::enabled(tx), rx)
    }

    // ── family declaration (SPEC §9.2) ─────────────────────────────────────
    #[test]
    fn twelve_band_families_are_declared() {
        assert_eq!(BAND_FAMILIES.len(), 12);
    }
    #[test]
    fn declare_band_families_seeds_all_as_unwired() {
        let mut a = Aggregator::new(
            "b".into(),
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
            Arc::new(std::sync::atomic::AtomicU64::new(0)),
        );
        declare_band_families(&mut a);
        let s = a.snapshot(0);
        assert_eq!(s.coverage.len(), 12);
        assert!(s.coverage.values().all(|c| *c == CoverageState::DeclaredUnwired));
    }
    #[test]
    fn families_cover_every_band_prefix() {
        for prefix in ["p1.", "p2.", "p3.", "p4.", "p5.", "p8."] {
            assert!(
                BAND_FAMILIES.iter().any(|f| f.starts_with(prefix)),
                "band prefix {prefix} must be declared"
            );
        }
    }

    // ── P1 facade ──────────────────────────────────────────────────────────
    #[test]
    fn p1_accepted_publish_emits_debug_ok() {
        let (hub, rx) = enabled();
        let p1 = P1Taps::new(&hub).unwrap();
        assert_eq!(p1.hub_publish_accepted(false), TapEmit::Sent);
        let r = &rx.drain(1)[0];
        assert_eq!(r.phase, Phase::P1);
        assert_eq!(r.component.as_str(), "topic-hub");
        assert_eq!(r.operation.as_str(), "hub.publish");
        assert_eq!(r.outcome, Outcome::Ok);
        assert_eq!(r.level, Level::Debug);
    }
    #[test]
    fn p1_coalesced_publish_uses_distinct_operation() {
        let (hub, rx) = enabled();
        let p1 = P1Taps::new(&hub).unwrap();
        let _ = p1.hub_publish_accepted(true);
        assert_eq!(rx.drain(1)[0].operation.as_str(), "hub.publish.coalesced");
    }
    #[test]
    fn p1_rejected_publish_carries_closed_reason() {
        let (hub, rx) = enabled();
        let p1 = P1Taps::new(&hub).unwrap();
        let _ = p1.hub_publish_rejected(p1_reason::UNKNOWN_TOPIC);
        let r = &rx.drain(1)[0];
        assert_eq!(r.outcome, Outcome::Refused);
        assert_eq!(r.fields[0].1, ObservationField::Text(
            crate::schema::BoundedString::new("unknown_topic").unwrap()
        ));
    }
    #[test]
    fn p1_reserved_reason_is_the_other_closed_token() {
        let (hub, rx) = enabled();
        let p1 = P1Taps::new(&hub).unwrap();
        let _ = p1.hub_publish_rejected(p1_reason::RESERVED_TOPIC);
        let r = &rx.drain(1)[0];
        match &r.fields[0].1 {
            ObservationField::Text(t) => assert_eq!(t.as_str(), "reserved_topic"),
            other => panic!("expected text, got {other:?}"),
        }
    }
    #[test]
    fn p1_on_disabled_hub_is_noop() {
        let hub = ObservationHub::disabled();
        let p1 = P1Taps::new(&hub).unwrap();
        assert_eq!(p1.hub_publish_accepted(false), TapEmit::Disabled);
        assert_eq!(p1.hub_publish_rejected(p1_reason::UNKNOWN_TOPIC), TapEmit::Disabled);
    }
    #[test]
    fn p1_wall_time_is_populated() {
        let (hub, rx) = enabled();
        let p1 = P1Taps::new(&hub).unwrap();
        let _ = p1.hub_publish_accepted(false);
        assert!(rx.drain(1)[0].wall_time_ms > 1_600_000_000_000, "epoch millis, not zero");
    }

    // ── P2 facade ──────────────────────────────────────────────────────────
    #[test]
    fn p2_api_dispatch_carries_method_and_duration() {
        let (hub, rx) = enabled();
        let p2 = P2Taps::new(&hub).unwrap();
        assert_eq!(p2.api_dispatch("loom.create", Outcome::Ok, 42_000), TapEmit::Sent);
        let r = &rx.drain(1)[0];
        assert_eq!(r.phase, Phase::P2);
        assert_eq!(r.component.as_str(), "api");
        assert_eq!(r.operation.as_str(), "loom.create");
        assert_eq!(r.fields[0].1, ObservationField::DurationNanos(42_000));
    }
    #[test]
    fn p2_unknown_method_bucket_flows_as_operation() {
        let (hub, rx) = enabled();
        let p2 = P2Taps::new(&hub).unwrap();
        let _ = p2.api_dispatch("unknown", Outcome::Refused, 1_000);
        assert_eq!(rx.drain(1)[0].operation.as_str(), "unknown");
    }
    #[test]
    fn p2_runtime_events_use_closed_vocabulary() {
        let (hub, rx) = enabled();
        let p2 = P2Taps::new(&hub).unwrap();
        for event in
            [p2_event::START, p2_event::BIND, p2_event::READY, p2_event::ACCEPT, p2_event::WORKER_EXIT, p2_event::SHUTDOWN]
        {
            let _ = p2.runtime_event(event, Outcome::Ok);
        }
        let drained = rx.drain(10);
        assert_eq!(drained.len(), 6);
        assert!(drained.iter().all(|r| r.component.as_str() == "runtime"));
        assert_eq!(drained[5].operation.as_str(), "runtime.shutdown");
    }
    #[test]
    fn p2_authority_refusal_is_visible() {
        let (hub, rx) = enabled();
        let p2 = P2Taps::new(&hub).unwrap();
        let _ = p2.authority_decision(Outcome::Refused, 5_000);
        let r = &rx.drain(1)[0];
        assert_eq!(r.component.as_str(), "bay-authority");
        assert_eq!(r.outcome, Outcome::Refused);
    }
    #[test]
    fn p2_on_disabled_hub_is_noop() {
        let hub = ObservationHub::disabled();
        let p2 = P2Taps::new(&hub).unwrap();
        assert_eq!(p2.api_dispatch("m", Outcome::Ok, 1), TapEmit::Disabled);
        assert_eq!(p2.runtime_event(p2_event::READY, Outcome::Ok), TapEmit::Disabled);
        assert_eq!(p2.authority_decision(Outcome::Ok, 1), TapEmit::Disabled);
    }
    #[test]
    fn p2_method_with_control_chars_is_rejected_not_sent() {
        // A hostile method string cannot corrupt the record stream.
        let (hub, rx) = enabled();
        let p2 = P2Taps::new(&hub).unwrap();
        assert_eq!(p2.api_dispatch("m\ne", Outcome::Ok, 1), TapEmit::Rejected);
        assert!(rx.drain(1).is_empty());
        assert_eq!(hub.rejected_total(), 1);
    }

    // ── P3 facade ──────────────────────────────────────────────────────────
    #[test]
    fn p3_wait_satisfied_carries_duration() {
        let (hub, rx) = enabled();
        let p3 = P3Taps::new(&hub).unwrap();
        let _ = p3.wait_event(p3_event::WAIT_SATISFIED, Outcome::Ok, Some(7_000));
        let r = &rx.drain(1)[0];
        assert_eq!(r.phase, Phase::P3);
        assert_eq!(r.operation.as_str(), "wait.satisfied");
        assert_eq!(r.fields[0].1, ObservationField::DurationNanos(7_000));
    }
    #[test]
    fn p3_wait_timeout_uses_timeout_outcome() {
        let (hub, rx) = enabled();
        let p3 = P3Taps::new(&hub).unwrap();
        let _ = p3.wait_event(p3_event::WAIT_TIMEOUT, Outcome::Timeout, Some(1_000_000));
        assert_eq!(rx.drain(1)[0].outcome, Outcome::Timeout);
    }
    #[test]
    fn p3_wait_registration_has_no_duration() {
        let (hub, rx) = enabled();
        let p3 = P3Taps::new(&hub).unwrap();
        let _ = p3.wait_event(p3_event::WAIT_REGISTERED, Outcome::Ok, None);
        assert!(rx.drain(1)[0].fields.is_empty());
    }
    #[test]
    fn p3_readback_events_flow() {
        let (hub, rx) = enabled();
        let p3 = P3Taps::new(&hub).unwrap();
        for event in [p3_event::READBACK_APPEND, p3_event::READBACK_EVICT, p3_event::READBACK_DUMP] {
            let _ = p3.readback_event(event, Outcome::Ok);
        }
        let drained = rx.drain(3);
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[1].operation.as_str(), "readback.evict");
    }
    #[test]
    fn p3_agent_classify_carries_state_source_and_duration() {
        // No pane content, prompt, or entity ID can even be passed in —
        // only bounded-enum as_str() values and a duration (OBS-P3-005).
        let (hub, rx) = enabled();
        let p3 = P3Taps::new(&hub).unwrap();
        let _ = p3.agent_classify("working", "manifest", Outcome::Ok, 900);
        let r = &rx.drain(1)[0];
        assert_eq!(r.operation.as_str(), "agent.classify");
        assert_eq!(r.fields.len(), 2, "duration + state/source detail");
        assert!(r.fields.iter().any(|f| f.1
            == ObservationField::Text(crate::schema::BoundedString::new("working/manifest").unwrap())));
    }
    #[test]
    fn p3_agent_classify_refused_carries_the_actuation_denial() {
        let (hub, rx) = enabled();
        let p3 = P3Taps::new(&hub).unwrap();
        let _ = p3.agent_classify("blocked", "hook", Outcome::Refused, 40);
        let r = &rx.drain(1)[0];
        assert_eq!(r.outcome, Outcome::Refused);
    }
    #[test]
    fn p3_on_disabled_hub_is_noop() {
        let hub = ObservationHub::disabled();
        let p3 = P3Taps::new(&hub).unwrap();
        assert_eq!(p3.wait_event(p3_event::WAIT_REGISTERED, Outcome::Ok, None), TapEmit::Disabled);
        assert_eq!(p3.readback_event(p3_event::READBACK_APPEND, Outcome::Ok), TapEmit::Disabled);
        assert_eq!(p3.agent_classify("idle", "manifest", Outcome::Ok, 1), TapEmit::Disabled);
    }

    // ── cross-band pipeline ────────────────────────────────────────────────
    #[test]
    fn all_bands_fold_into_one_coherent_snapshot() {
        let (tx, rx) = ObservationBus::bounded(64);
        let hub = ObservationHub::enabled(tx.clone());
        let p1 = P1Taps::new(&hub).unwrap();
        let p2 = P2Taps::new(&hub).unwrap();
        let p3 = P3Taps::new(&hub).unwrap();
        let _ = p1.hub_publish_accepted(false);
        let _ = p2.api_dispatch("status.get", Outcome::Ok, 10_000);
        let _ = p3.wait_event(p3_event::WAIT_TIMEOUT, Outcome::Timeout, Some(2_000_000_000));
        let mut a = Aggregator::new("boot".into(), tx.dropped_counter(), hub.rejected_counter());
        declare_band_families(&mut a);
        a.declare_coverage("p1.hub", CoverageState::Wired);
        assert_eq!(a.drain_and_fold(&rx, 100), 3);
        let s = a.snapshot(1);
        assert_eq!(s.records_total["p1/debug/ok"], 1);
        assert_eq!(s.records_total["p2/debug/ok"], 1);
        assert_eq!(s.records_total["p3/debug/timeout"], 1);
        assert_eq!(s.coverage["p1.hub"], CoverageState::Wired);
        assert_eq!(s.coverage["p2.api"], CoverageState::DeclaredUnwired);
        assert_eq!(s.duration_buckets["p3/timeout"][7], 1, "2s lands in the <=10s bucket idx 7");
    }
}
