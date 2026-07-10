//! Local staleness tracking for the Sidebar rail
//! (`TAB_TOPOLOGY_AND_GLASS.md` §7 degradation modes: `"Daemon down | All
//! values grey + ⟨stale Ns⟩"`).
//!
//! A Zellij WASM plugin has no wall clock of its own — only the `Timer`
//! event ticks it re-arms itself on (the `glass-spine`/`spike/plugin`
//! precedent this crate follows). If `lattice-daemon` dies mid-flight, no
//! further `lattice://navigator` frame will ever arrive to say so — the
//! *absence* of new frames is the only signal. [`NavigatorTracker`] counts
//! ticks since the last accepted frame and reports staleness once that gap
//! exceeds the honest-probes threshold, independent of whatever the last
//! frame's own topic-delivery state said.

use ll_navigator::sections::{BaysSection, LoomsSection};
use ll_navigator::topic::{ParsedNavigatorFrame, NAVIGATOR_CADENCE_MS, STALE_MULTIPLIER};

/// One accepted frame plus the tick at which it was recorded.
#[derive(Debug, Clone)]
struct TrackedFrame {
    frame: ParsedNavigatorFrame,
    received_at_tick: u64,
}

/// Tracks the most recently accepted `lattice://navigator` frame and how
/// long ago (in plugin ticks) it arrived, so the render layer can render an
/// honest staleness banner even without a fresh wire message saying so.
///
/// Every method here is pure with respect to its `now_tick`/`tick`
/// arguments — the caller (the plugin's `Timer`/`pipe` handlers) supplies
/// the clock; this type never reads one itself.
#[derive(Debug, Clone)]
pub struct NavigatorTracker {
    last: Option<TrackedFrame>,
    tick_interval_ms: u64,
}

impl NavigatorTracker {
    /// Builds a tracker with no frame received yet. `tick_interval_ms` is
    /// the wall-clock duration of one caller-side tick; a value of `0` is
    /// clamped up to `1` so staleness math never divides progress by zero
    /// ticks.
    #[must_use]
    pub fn new(tick_interval_ms: u64) -> Self {
        Self {
            last: None,
            tick_interval_ms: tick_interval_ms.max(1),
        }
    }

    /// Returns the tick interval (milliseconds) this tracker was built
    /// with, after the minimum-1 clamp.
    #[must_use]
    pub fn tick_interval_ms(&self) -> u64 {
        self.tick_interval_ms
    }

    /// Returns `true` if this tracker has ever accepted a frame.
    #[must_use]
    pub fn has_ever_received(&self) -> bool {
        self.last.is_some()
    }

    /// Returns the sequence number of the last accepted frame, if any.
    #[must_use]
    pub fn last_sequence(&self) -> Option<u64> {
        self.last.as_ref().map(|tracked| tracked.frame.sequence)
    }

    /// Returns the last accepted frame, if any.
    #[must_use]
    pub fn last_frame(&self) -> Option<&ParsedNavigatorFrame> {
        self.last.as_ref().map(|tracked| &tracked.frame)
    }

    /// Records `frame` as having arrived at `now_tick`. A frame with an
    /// equal or lower sequence number than the recorded one is rejected
    /// while the tracker is inside its freshness window (an out-of-order
    /// or duplicate delivery never regresses the tracker's state) — but is
    /// **accepted** once the tracker is already stale at `now_tick`: the
    /// daemon-restart signature. A restarted `lattice-daemon` rebuilds its
    /// topic hub from scratch, so post-restart sequences begin again at 1;
    /// without this staleness license every post-restart frame would be
    /// rejected as "out-of-order" and the rail's staleness banner would
    /// latch forever with no recovery path (`glass-spine` mirror fix).
    /// Returns `true` if `frame` was accepted.
    pub fn record(&mut self, frame: ParsedNavigatorFrame, now_tick: u64) -> bool {
        let accept = match &self.last {
            None => true,
            Some(tracked) => frame.sequence > tracked.frame.sequence || self.is_stale(now_tick),
        };
        if accept {
            self.last = Some(TrackedFrame {
                frame,
                received_at_tick: now_tick,
            });
        }
        accept
    }

    /// Returns the milliseconds elapsed since the last accepted frame, or
    /// `None` if no frame has ever been accepted.
    #[must_use]
    pub fn elapsed_ms(&self, now_tick: u64) -> Option<u64> {
        self.last.as_ref().map(|tracked| {
            let elapsed_ticks = now_tick.saturating_sub(tracked.received_at_tick);
            elapsed_ticks.saturating_mul(self.tick_interval_ms)
        })
    }

    /// Returns `true` if the tracker should render its staleness banner:
    /// either no frame has ever arrived (an honest "no signal yet" is
    /// never treated as fresh), or the last accepted frame is older than
    /// [`STALE_MULTIPLIER`] `* `[`NAVIGATOR_CADENCE_MS`].
    #[must_use]
    pub fn is_stale(&self, now_tick: u64) -> bool {
        let threshold_ms = NAVIGATOR_CADENCE_MS.saturating_mul(STALE_MULTIPLIER);
        match self.elapsed_ms(now_tick) {
            None => true,
            Some(elapsed) => elapsed > threshold_ms,
        }
    }

    /// Returns the whole seconds elapsed since the last accepted frame (`0`
    /// if none has ever arrived) — the `Ns` in the `⟨stale Ns⟩` banner.
    #[must_use]
    pub fn stale_seconds(&self, now_tick: u64) -> u64 {
        self.elapsed_ms(now_tick).unwrap_or(0) / 1000
    }

    /// Returns a clone of the last accepted frame's BAYS section, or an
    /// empty section if no frame has ever arrived. Returning an owned
    /// value (rather than a reference tied to `&self`) lets the plugin's
    /// `render()`/key-handling code keep reading other `self` fields
    /// immediately afterward without a borrow conflict.
    #[must_use]
    pub fn effective_bays(&self) -> BaysSection {
        self.last.as_ref().map(|tracked| tracked.frame.bays.clone()).unwrap_or_default()
    }

    /// Returns a clone of the last accepted frame's LOOMS section, or an
    /// empty section if no frame has ever arrived. See
    /// [`Self::effective_bays`] for why this returns an owned value.
    #[must_use]
    pub fn effective_looms(&self) -> LoomsSection {
        self.last.as_ref().map(|tracked| tracked.frame.looms.clone()).unwrap_or_default()
    }
}

#[cfg(test)]
mod sidebar_tests {
    use super::NavigatorTracker;
    use ll_navigator::sections::{BaysSection, LoomsSection};
    use ll_navigator::topic::{ParsedNavigatorFrame, WireTopicState};

    fn frame(sequence: u64) -> ParsedNavigatorFrame {
        ParsedNavigatorFrame {
            sequence,
            topic_state: WireTopicState::Live,
            bays: BaysSection::default(),
            looms: LoomsSection::default(),
        }
    }

    #[test]
    fn new_tracker_has_never_received_a_frame() {
        let tracker = NavigatorTracker::new(1000);
        assert!(!tracker.has_ever_received());
        assert!(tracker.last_sequence().is_none());
        assert!(tracker.last_frame().is_none());
    }

    #[test]
    fn tick_interval_zero_is_clamped_to_one() {
        assert_eq!(NavigatorTracker::new(0).tick_interval_ms(), 1);
    }

    #[test]
    fn tick_interval_positive_value_passes_through() {
        assert_eq!(NavigatorTracker::new(1500).tick_interval_ms(), 1500);
    }

    #[test]
    fn never_received_is_stale_at_any_tick() {
        let tracker = NavigatorTracker::new(1000);
        assert!(tracker.is_stale(0));
        assert!(tracker.is_stale(1_000_000));
    }

    #[test]
    fn never_received_elapsed_ms_is_none() {
        let tracker = NavigatorTracker::new(1000);
        assert!(tracker.elapsed_ms(50).is_none());
    }

    #[test]
    fn never_received_stale_seconds_is_zero() {
        let tracker = NavigatorTracker::new(1000);
        assert_eq!(tracker.stale_seconds(50), 0);
    }

    #[test]
    fn record_accepts_the_first_frame() {
        let mut tracker = NavigatorTracker::new(1000);
        assert!(tracker.record(frame(1), 0));
        assert!(tracker.has_ever_received());
        assert_eq!(tracker.last_sequence(), Some(1));
    }

    #[test]
    fn record_accepts_a_strictly_increasing_sequence() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        assert!(tracker.record(frame(2), 1));
        assert_eq!(tracker.last_sequence(), Some(2));
    }

    #[test]
    fn record_rejects_a_duplicate_sequence() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(5), 0);
        assert!(!tracker.record(frame(5), 1));
        assert_eq!(tracker.last_sequence(), Some(5));
    }

    #[test]
    fn record_rejects_an_out_of_order_older_sequence() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(10), 0);
        assert!(!tracker.record(frame(3), 1));
        assert_eq!(tracker.last_sequence(), Some(10));
    }

    #[test]
    fn fresh_frame_is_not_stale() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        assert!(!tracker.is_stale(0));
    }

    #[test]
    fn frame_just_under_stale_threshold_is_not_stale() {
        // cadence 2000ms * multiplier 3 = 6000ms threshold; tick interval
        // 1000ms => 6 ticks elapsed is exactly at the threshold (boundary
        // is exclusive, matching the honest-probes law's `>` comparison).
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        assert!(!tracker.is_stale(6));
    }

    #[test]
    fn frame_just_over_stale_threshold_is_stale() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        assert!(tracker.is_stale(7));
    }

    #[test]
    fn stale_seconds_reports_whole_seconds_elapsed() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        assert_eq!(tracker.stale_seconds(10), 10);
    }

    #[test]
    fn stale_seconds_truncates_partial_seconds() {
        let mut tracker = NavigatorTracker::new(500);
        tracker.record(frame(1), 0);
        // 3 ticks * 500ms = 1500ms elapsed => 1 whole second.
        assert_eq!(tracker.stale_seconds(3), 1);
    }

    #[test]
    fn recording_a_fresh_frame_recovers_from_staleness() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        assert!(tracker.is_stale(100));
        tracker.record(frame(2), 100);
        assert!(!tracker.is_stale(100));
    }

    #[test]
    fn now_tick_before_received_tick_does_not_panic_and_is_treated_as_fresh() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 50);
        assert!(!tracker.is_stale(10));
    }

    #[test]
    fn last_frame_returns_the_most_recently_accepted_frame() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        tracker.record(frame(2), 1);
        assert_eq!(tracker.last_frame().map(|f| f.sequence), Some(2));
    }

    #[test]
    fn duplicate_record_inside_the_fresh_window_does_not_replace_the_last_frame() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(5), 0);
        // Tick 3 is inside the 6000ms fresh window: the duplicate is
        // rejected and received_at_tick must stay at 0, not reset to 3.
        tracker.record(frame(5), 3);
        assert_eq!(tracker.elapsed_ms(3), Some(3_000));
    }

    #[test]
    fn duplicate_sequence_after_the_stale_window_is_accepted_as_a_restart() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(5), 0);
        // At tick 100 the tracker is long stale: a frame carrying the same
        // sequence is indistinguishable from a restarted daemon that has
        // climbed back to 5, and accepting it is the recovery path.
        assert!(tracker.record(frame(5), 100));
        assert_eq!(tracker.elapsed_ms(100), Some(0));
    }

    #[test]
    fn large_tick_interval_reaches_the_stale_threshold_faster() {
        let mut tracker = NavigatorTracker::new(6001);
        tracker.record(frame(1), 0);
        assert!(tracker.is_stale(1));
    }

    #[test]
    fn effective_bays_and_looms_are_empty_when_nothing_has_ever_arrived() {
        let tracker = NavigatorTracker::new(1000);
        assert!(tracker.effective_bays().rows.is_empty());
        assert!(tracker.effective_looms().rows.is_empty());
    }

    #[test]
    fn effective_bays_and_looms_reflect_the_last_accepted_frame() {
        use ll_navigator::sections::{AttentionClass, AttentionCounts, BayPosition, BayRow};
        let mut tracker = NavigatorTracker::new(1000);
        let mut populated = frame(1);
        populated.bays = BaysSection::new(vec![BayRow::new(
            ll_core::BayId::new("bay-a").expect("valid"),
            BayPosition::new(1).expect("valid"),
            "a",
            AttentionClass::Idle,
            "",
            AttentionCounts::default(),
            false,
        )]);
        tracker.record(populated, 0);
        assert_eq!(tracker.effective_bays().rows.len(), 1);
        assert!(tracker.effective_looms().rows.is_empty());
    }

    #[test]
    fn effective_bays_returns_an_owned_snapshot_independent_of_further_records() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(1), 0);
        let snapshot = tracker.effective_bays();
        tracker.record(frame(2), 1);
        // The earlier snapshot must not be affected by the later record.
        assert_eq!(snapshot, BaysSection::default());
    }

    // ── LLBUG-015/016: daemon-restart sequence reset must not latch ──

    #[test]
    fn record_accepts_a_sequence_reset_once_stale() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(50), 0);
        // Tick 100 is far past the 6000ms staleness window: the restarted
        // daemon's counter began again at 1 and its frame must be accepted.
        assert!(tracker.record(frame(1), 100));
        assert_eq!(tracker.last_sequence(), Some(1));
    }

    #[test]
    fn record_still_rejects_a_sequence_reset_inside_the_fresh_window() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(50), 0);
        // Tick 1 is well inside the fresh window: a lower sequence here is
        // a genuine out-of-order delivery, not a restart.
        assert!(!tracker.record(frame(1), 1));
        assert_eq!(tracker.last_sequence(), Some(50));
    }

    #[test]
    fn daemon_restart_recovers_the_rail_from_latched_staleness() {
        let mut tracker = NavigatorTracker::new(1000);
        tracker.record(frame(50), 0);
        // The daemon dies; the rail ages out to its staleness banner.
        assert!(tracker.is_stale(100));
        // The daemon restarts and publishes sequence 1: the rail must
        // recover to fresh, not stay latched behind the old high-water
        // sequence forever.
        assert!(tracker.record(frame(1), 100));
        assert!(!tracker.is_stale(100));
        assert_eq!(tracker.last_sequence(), Some(1));
    }
}
