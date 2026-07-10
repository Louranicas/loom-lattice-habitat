//! The bounded, non-blocking observation bus between taps and the aggregator.
//!
//! SPEC anchors: `OBS-ARCH-002` (non-blocking bounded send or no-op),
//! `OBS-ARCH-003` (queue-full increments a loss counter and returns
//! immediately), `OBS-ARCH-005` (failures contained within the observation
//! plane), and the self-health catalog (`lattice_observe_dropped_total`).
//!
//! The bus is a thin wrapper over `std::sync::mpsc::sync_channel` using ONLY
//! `try_send` — a producer can never block on observation. Every drop is
//! counted on a shared atomic the aggregator folds into snapshots; loss is
//! visible, never silent.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;

use crate::schema::ObservationRecord;

/// Wave-0 ADR decision 4: default bus capacity.
pub const DEFAULT_CAPACITY: usize = 4096;

/// Wave-0 ADR decision 4: the hard ceiling any constructor accepts.
pub const MAX_CAPACITY: usize = 65_536;

/// The outcome of a producer emit. Producers may inspect it but never need to:
/// every variant returns immediately (`OBS-ARCH-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitOutcome {
    /// The record entered the queue.
    Sent,
    /// The queue was full; the record was dropped and counted (`OBS-ARCH-003`).
    DroppedFull,
    /// The receiver is gone; the record was dropped and counted.
    DroppedDisconnected,
}

/// The producer half. Cheap to clone; every clone shares the drop counter.
#[derive(Debug, Clone)]
pub struct BusSender {
    tx: mpsc::SyncSender<ObservationRecord>,
    dropped_total: Arc<AtomicU64>,
}

impl BusSender {
    /// Non-blocking bounded send: on a full queue the record is dropped, the
    /// shared loss counter increments, and control returns immediately.
    #[must_use = "inspect or explicitly discard the emit outcome"]
    pub fn try_emit(&self, record: ObservationRecord) -> EmitOutcome {
        match self.tx.try_send(record) {
            Ok(()) => EmitOutcome::Sent,
            Err(mpsc::TrySendError::Full(_)) => {
                self.dropped_total.fetch_add(1, Ordering::Relaxed);
                EmitOutcome::DroppedFull
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                self.dropped_total.fetch_add(1, Ordering::Relaxed);
                EmitOutcome::DroppedDisconnected
            }
        }
    }

    /// Total records dropped by every clone of this sender since bus creation.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped_total.load(Ordering::Relaxed)
    }

    /// The shared drop counter, for the aggregator's self-health fold.
    #[must_use]
    pub fn dropped_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.dropped_total)
    }
}

/// The consumer half, owned by exactly one aggregator loop.
#[derive(Debug)]
pub struct BusReceiver {
    rx: mpsc::Receiver<ObservationRecord>,
}

impl BusReceiver {
    /// Drains at most `max` queued records without blocking.
    #[must_use]
    pub fn drain(&self, max: usize) -> Vec<ObservationRecord> {
        let mut out = Vec::new();
        while out.len() < max {
            match self.rx.try_recv() {
                Ok(r) => out.push(r),
                Err(_) => break,
            }
        }
        out
    }
}

/// The bounded observation bus.
#[derive(Debug)]
pub struct ObservationBus;

impl ObservationBus {
    /// Creates a bounded bus. Capacity is clamped to `1..=MAX_CAPACITY` so a
    /// zero or absurd capacity cannot silently create an unbounded or
    /// always-dropping queue.
    #[must_use]
    pub fn bounded(capacity: usize) -> (BusSender, BusReceiver) {
        let capacity = capacity.clamp(1, MAX_CAPACITY);
        let (tx, rx) = mpsc::sync_channel(capacity);
        (
            BusSender { tx, dropped_total: Arc::new(AtomicU64::new(0)) },
            BusReceiver { rx },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{Level, Outcome, Phase, RecordBuilder};

    fn record(n: u64) -> ObservationRecord {
        RecordBuilder::new(n, n, Level::Info, Phase::Substrate, "bus-test", "emit", Outcome::Ok)
            .unwrap()
            .build()
    }

    #[test]
    fn default_capacity_is_4096() {
        assert_eq!(DEFAULT_CAPACITY, 4096);
    }
    #[test]
    fn max_capacity_is_65536() {
        assert_eq!(MAX_CAPACITY, 65_536);
    }
    #[test]
    fn zero_capacity_is_clamped_to_one() {
        let (tx, _rx) = ObservationBus::bounded(0);
        assert_eq!(tx.try_emit(record(1)), EmitOutcome::Sent);
        assert_eq!(tx.try_emit(record(2)), EmitOutcome::DroppedFull);
    }
    #[test]
    fn absurd_capacity_is_clamped_to_max() {
        let (_tx, _rx) = ObservationBus::bounded(usize::MAX);
    }
    #[test]
    fn sent_record_is_drained() {
        let (tx, rx) = ObservationBus::bounded(8);
        assert_eq!(tx.try_emit(record(7)), EmitOutcome::Sent);
        let drained = rx.drain(10);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].wall_time_ms, 7);
    }
    #[test]
    fn drain_preserves_fifo_order() {
        let (tx, rx) = ObservationBus::bounded(8);
        for n in 0..5 {
            assert_eq!(tx.try_emit(record(n)), EmitOutcome::Sent);
        }
        let times: Vec<u64> = rx.drain(10).iter().map(|r| r.wall_time_ms).collect();
        assert_eq!(times, vec![0, 1, 2, 3, 4]);
    }
    #[test]
    fn drain_respects_max() {
        let (tx, rx) = ObservationBus::bounded(8);
        for n in 0..6 {
            let _ = tx.try_emit(record(n));
        }
        assert_eq!(rx.drain(4).len(), 4);
        assert_eq!(rx.drain(4).len(), 2);
    }
    #[test]
    fn drain_on_empty_returns_empty() {
        let (_tx, rx) = ObservationBus::bounded(4);
        assert!(rx.drain(10).is_empty());
    }
    #[test]
    fn drain_zero_returns_empty_without_consuming() {
        let (tx, rx) = ObservationBus::bounded(4);
        let _ = tx.try_emit(record(1));
        assert!(rx.drain(0).is_empty());
        assert_eq!(rx.drain(10).len(), 1);
    }
    #[test]
    fn full_queue_drops_and_counts() {
        let (tx, _rx) = ObservationBus::bounded(2);
        assert_eq!(tx.try_emit(record(1)), EmitOutcome::Sent);
        assert_eq!(tx.try_emit(record(2)), EmitOutcome::Sent);
        assert_eq!(tx.try_emit(record(3)), EmitOutcome::DroppedFull);
        assert_eq!(tx.dropped_total(), 1);
    }
    #[test]
    fn every_overflow_increments_counter() {
        let (tx, _rx) = ObservationBus::bounded(1);
        let _ = tx.try_emit(record(0));
        for _ in 0..10 {
            let _ = tx.try_emit(record(1));
        }
        assert_eq!(tx.dropped_total(), 10);
    }
    #[test]
    fn drain_frees_capacity_again() {
        let (tx, rx) = ObservationBus::bounded(1);
        assert_eq!(tx.try_emit(record(1)), EmitOutcome::Sent);
        assert_eq!(tx.try_emit(record(2)), EmitOutcome::DroppedFull);
        assert_eq!(rx.drain(1).len(), 1);
        assert_eq!(tx.try_emit(record(3)), EmitOutcome::Sent);
    }
    #[test]
    fn dropped_records_never_reach_the_receiver() {
        let (tx, rx) = ObservationBus::bounded(1);
        let _ = tx.try_emit(record(1));
        let _ = tx.try_emit(record(2));
        let drained = rx.drain(10);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].wall_time_ms, 1, "the overflow record was dropped, not queued");
    }
    #[test]
    fn disconnected_receiver_drops_and_counts_without_panic() {
        let (tx, rx) = ObservationBus::bounded(4);
        drop(rx);
        assert_eq!(tx.try_emit(record(1)), EmitOutcome::DroppedDisconnected);
        assert_eq!(tx.dropped_total(), 1);
    }
    #[test]
    fn producer_survives_many_emits_after_disconnect() {
        let (tx, rx) = ObservationBus::bounded(4);
        drop(rx);
        for _ in 0..100 {
            assert_eq!(tx.try_emit(record(1)), EmitOutcome::DroppedDisconnected);
        }
        assert_eq!(tx.dropped_total(), 100);
    }
    #[test]
    fn clones_share_the_drop_counter() {
        let (tx, _rx) = ObservationBus::bounded(1);
        let tx2 = tx.clone();
        let _ = tx.try_emit(record(1));
        let _ = tx.try_emit(record(2));
        let _ = tx2.try_emit(record(3));
        assert_eq!(tx.dropped_total(), 2);
        assert_eq!(tx2.dropped_total(), 2);
    }
    #[test]
    fn clones_share_queue_capacity() {
        let (tx, rx) = ObservationBus::bounded(2);
        let tx2 = tx.clone();
        assert_eq!(tx.try_emit(record(1)), EmitOutcome::Sent);
        assert_eq!(tx2.try_emit(record(2)), EmitOutcome::Sent);
        assert_eq!(tx.try_emit(record(3)), EmitOutcome::DroppedFull);
        assert_eq!(rx.drain(10).len(), 2);
    }
    #[test]
    fn dropped_counter_handle_reflects_shared_state() {
        let (tx, _rx) = ObservationBus::bounded(1);
        let counter = tx.dropped_counter();
        let _ = tx.try_emit(record(1));
        let _ = tx.try_emit(record(2));
        assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
    #[test]
    fn concurrent_producers_complete_promptly_against_a_full_queue() {
        let (tx, _rx) = ObservationBus::bounded(1);
        let _ = tx.try_emit(record(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let txc = tx.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    let _ = txc.try_emit(record(1));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(tx.dropped_total(), 8 * 1000);
    }
    #[test]
    fn concurrent_producers_with_live_consumer_lose_nothing_within_capacity() {
        let (tx, rx) = ObservationBus::bounded(MAX_CAPACITY);
        let mut handles = Vec::new();
        for t in 0..4u64 {
            let txc = tx.clone();
            handles.push(std::thread::spawn(move || {
                for n in 0..500 {
                    assert_eq!(txc.try_emit(record(t * 1000 + n)), EmitOutcome::Sent);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(rx.drain(usize::MAX).len(), 2000);
        assert_eq!(tx.dropped_total(), 0);
    }
}
