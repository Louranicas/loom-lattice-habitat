//! Local staleness tracking for the Universal Spine
//! (`DESIGN_P1.md` §5 criterion 6, the degradation drill).
//!
//! A Zellij WASM plugin has no wall clock of its own — only the `Timer`
//! event ticks it re-arms itself on every callback (the `spike/plugin`
//! precedent this crate follows). If the
//! `lattice-daemon` process dies mid-flight, no further wire message will
//! ever arrive to say so — the *absence* of new frames is the only signal.
//! [`SpineTracker`] counts ticks since the last accepted
//! [`crate::wire::ParsedSpineFrame`] and forces the rendered Universal
//! Spine to [`DaemonState::Down`] once that gap exceeds the honest-probes
//! staleness threshold, independent of whatever the last frame's own
//! reported state was.

use ll_glass::renderkit::{render_spine, AttentionCounts, DaemonState, SpineFrame, SpineInput};

use crate::wire::{ParsedSpineFrame, WireTopicState, SPINE_CADENCE_MS, STALE_MULTIPLIER};

/// One accepted frame plus the tick at which it was recorded.
#[derive(Debug, Clone)]
struct TrackedFrame {
    frame: ParsedSpineFrame,
    received_at_tick: u64,
}

/// Tracks the most recently accepted `lattice://spine` frame and how long
/// ago (in plugin ticks) it arrived, so [`SpineTracker::render`] can force
/// an honest `DAEMON DOWN` even without a fresh wire message saying so.
///
/// Every method here is pure with respect to its `now_tick`/`tick` inputs —
/// the caller (the plugin's `Timer`/`pipe` handlers) supplies the clock,
/// this type never reads one itself.
#[derive(Debug, Clone)]
pub struct SpineTracker {
    last: Option<TrackedFrame>,
    tick_interval_ms: u64,
}

impl SpineTracker {
    /// Builds a tracker with no frame received yet. `tick_interval_ms` is
    /// the wall-clock duration of one caller-side tick (e.g. the plugin's
    /// `set_timeout` interval in milliseconds); a value of `0` is clamped
    /// up to `1` so staleness math never divides progress by zero ticks.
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

    /// Returns the outer topic-delivery state of the last accepted frame,
    /// if any.
    #[must_use]
    pub fn last_topic_state(&self) -> Option<WireTopicState> {
        self.last.as_ref().map(|tracked| tracked.frame.topic_state)
    }

    /// Records `frame` as having arrived at `now_tick`. A frame with an
    /// equal or lower sequence number than the recorded one is rejected
    /// while the tracker is inside its freshness window (an out-of-order
    /// or duplicate delivery never regresses the tracker's state) — but is
    /// **accepted** once the tracker is already stale at `now_tick`: the
    /// daemon-restart signature. A restarted `lattice-daemon` rebuilds its
    /// topic hub from scratch, so post-restart sequences begin again at 1;
    /// without this staleness license every post-restart frame would be
    /// rejected as "out-of-order" and the forced `DAEMON DOWN` would latch
    /// forever with no recovery path. Returns `true` if `frame` was
    /// accepted.
    pub fn record(&mut self, frame: ParsedSpineFrame, now_tick: u64) -> bool {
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

    /// Returns the milliseconds elapsed since the last accepted frame (at
    /// this tracker's `tick_interval_ms`), or `None` if no frame has ever
    /// been accepted. Saturating in both steps: a `now_tick` behind the
    /// recorded tick reads as zero elapsed rather than underflowing.
    fn elapsed_ms(&self, now_tick: u64) -> Option<u64> {
        self.last.as_ref().map(|tracked| {
            now_tick
                .saturating_sub(tracked.received_at_tick)
                .saturating_mul(self.tick_interval_ms)
        })
    }

    /// Returns `true` if the staleness override applies as of `now_tick`:
    /// either no frame has ever been accepted (an honest "no signal yet"
    /// is never treated as fresh), or the last accepted frame is older
    /// than [`STALE_MULTIPLIER`]` * `[`SPINE_CADENCE_MS`].
    #[must_use]
    pub fn is_stale(&self, now_tick: u64) -> bool {
        let threshold_ms = SPINE_CADENCE_MS.saturating_mul(STALE_MULTIPLIER);
        match self.elapsed_ms(now_tick) {
            None => true,
            Some(elapsed) => elapsed > threshold_ms,
        }
    }

    /// Computes the [`SpineInput`] that should be rendered as of
    /// `now_tick`, applying the local staleness override.
    ///
    /// If no frame has ever been accepted, this renders an honest
    /// "no signal yet" state (`DaemonState::Down`) rather than fabricating
    /// a healthy-looking default — an empty tracker must never look quiet.
    /// If a frame has been accepted but `now_tick` is far enough past
    /// [`TrackedFrame::received_at_tick`] (more than
    /// [`STALE_MULTIPLIER`] `* `[`SPINE_CADENCE_MS`] milliseconds, at this
    /// tracker's own `tick_interval_ms`), the frame's `daemon` field is
    /// forced to [`DaemonState::Down`] and its `hint` is cleared, exactly
    /// mirroring a live `DAEMON DOWN` wire report.
    ///
    /// The receipt head's `age_ms` is always advanced by the elapsed time
    /// since the frame arrived: the age was captured daemon-side when the
    /// frame was *built*, so at render time the head is genuinely older.
    /// Without this advance the receipt line keeps rendering the frozen
    /// captured age — annotating "fresh" indefinitely on the same frame
    /// whose status line says `DAEMON DOWN`.
    #[must_use]
    pub fn effective_input(&self, now_tick: u64) -> SpineInput {
        let Some(tracked) = &self.last else {
            return Self::no_signal_input();
        };
        let elapsed_ms = self.elapsed_ms(now_tick).unwrap_or(0);
        let mut input = tracked.frame.input.clone();
        if let Some(head) = input.receipt_head.as_mut() {
            head.age_ms = head.age_ms.saturating_add(elapsed_ms);
        }
        if self.is_stale(now_tick) {
            input.daemon = DaemonState::Down;
            input.hint = None;
        }
        input
    }

    /// Renders the Universal Spine's 4-line frame as of `now_tick` (see
    /// [`SpineTracker::effective_input`] for the staleness-override law).
    #[must_use]
    pub fn render(&self, now_tick: u64) -> SpineFrame {
        render_spine(&self.effective_input(now_tick))
    }

    /// The honest "nothing has ever arrived" input: quiet attention (there
    /// is genuinely nothing to report yet), no receipt head, and
    /// `DaemonState::Down` — an unstarted tracker must never render as if
    /// it were healthy.
    fn no_signal_input() -> SpineInput {
        SpineInput {
            session_label: "no signal yet".to_owned(),
            attention: AttentionCounts::default(),
            receipt_head: None,
            receipt_cadence_ms: SPINE_CADENCE_MS,
            daemon: DaemonState::Down,
            hint: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SpineTracker;
    use crate::wire::{ParsedSpineFrame, WireTopicState};
    use ll_glass::renderkit::{AttentionCounts, DaemonState, SpineInput};

    fn live_frame(sequence: u64) -> ParsedSpineFrame {
        ParsedSpineFrame {
            sequence,
            topic_state: WireTopicState::Live,
            input: SpineInput {
                session_label: "s-1 · main".to_owned(),
                attention: AttentionCounts::default(),
                receipt_head: None,
                receipt_cadence_ms: 2000,
                daemon: DaemonState::Live,
                hint: None,
            },
        }
    }

    #[test]
    fn new_tracker_has_never_received_a_frame() {
        let tracker = SpineTracker::new(1000);
        assert!(!tracker.has_ever_received());
        assert!(tracker.last_sequence().is_none());
        assert!(tracker.last_topic_state().is_none());
    }

    #[test]
    fn tick_interval_zero_is_clamped_to_one() {
        let tracker = SpineTracker::new(0);
        assert_eq!(tracker.tick_interval_ms(), 1);
    }

    #[test]
    fn tick_interval_positive_value_passes_through() {
        let tracker = SpineTracker::new(1500);
        assert_eq!(tracker.tick_interval_ms(), 1500);
    }

    #[test]
    fn never_received_renders_down_with_no_signal_label() {
        let tracker = SpineTracker::new(1000);
        let input = tracker.effective_input(50);
        assert_eq!(input.daemon, DaemonState::Down);
        assert_eq!(input.session_label, "no signal yet");
        assert!(input.receipt_head.is_none());
    }

    #[test]
    fn never_received_render_produces_a_daemon_down_banner() {
        let tracker = SpineTracker::new(1000);
        let frame = tracker.render(0);
        assert_eq!(frame.lines[3].text, "DAEMON DOWN");
    }

    #[test]
    fn record_accepts_the_first_frame() {
        let mut tracker = SpineTracker::new(1000);
        assert!(tracker.record(live_frame(1), 0));
        assert!(tracker.has_ever_received());
        assert_eq!(tracker.last_sequence(), Some(1));
    }

    #[test]
    fn record_accepts_a_strictly_increasing_sequence() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        assert!(tracker.record(live_frame(2), 1));
        assert_eq!(tracker.last_sequence(), Some(2));
    }

    #[test]
    fn record_rejects_a_duplicate_sequence() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(5), 0);
        assert!(!tracker.record(live_frame(5), 1));
        assert_eq!(tracker.last_sequence(), Some(5));
    }

    #[test]
    fn record_rejects_an_out_of_order_older_sequence() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(10), 0);
        assert!(!tracker.record(live_frame(3), 1));
        assert_eq!(tracker.last_sequence(), Some(10));
    }

    #[test]
    fn last_topic_state_reflects_the_accepted_frame() {
        let mut tracker = SpineTracker::new(1000);
        let mut frame = live_frame(1);
        frame.topic_state = WireTopicState::Degraded;
        tracker.record(frame, 0);
        assert_eq!(tracker.last_topic_state(), Some(WireTopicState::Degraded));
    }

    #[test]
    fn fresh_frame_renders_its_own_reported_daemon_state() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        let input = tracker.effective_input(0);
        assert_eq!(input.daemon, DaemonState::Live);
    }

    #[test]
    fn frame_just_under_stale_threshold_keeps_reported_state() {
        // cadence 2000ms * multiplier 3 = 6000ms threshold; tick interval
        // 1000ms => 6 ticks elapsed is exactly at the threshold (not yet
        // stale, boundary is exclusive, matching Staleness::from_age).
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        let input = tracker.effective_input(6);
        assert_eq!(input.daemon, DaemonState::Live);
    }

    #[test]
    fn frame_just_over_stale_threshold_forces_down() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        let input = tracker.effective_input(7);
        assert_eq!(input.daemon, DaemonState::Down);
    }

    #[test]
    fn forced_down_clears_any_previously_carried_hint() {
        let mut tracker = SpineTracker::new(1000);
        let mut frame = live_frame(1);
        frame.input.hint = Some("→ Alt+4".to_owned());
        tracker.record(frame, 0);
        let input = tracker.effective_input(100);
        assert!(input.hint.is_none());
    }

    #[test]
    fn render_produces_daemon_down_banner_once_stale() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        let frame = tracker.render(100);
        assert_eq!(frame.lines[3].text, "DAEMON DOWN");
    }

    #[test]
    fn recording_a_fresh_frame_recovers_from_staleness() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        assert_eq!(tracker.effective_input(100).daemon, DaemonState::Down);
        tracker.record(live_frame(2), 100);
        assert_eq!(tracker.effective_input(100).daemon, DaemonState::Live);
    }

    #[test]
    fn now_tick_before_received_tick_does_not_panic_and_is_treated_as_fresh() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 50);
        // A now_tick earlier than the recorded tick (e.g. a tick counter
        // that was reset) must saturate to zero elapsed rather than panic
        // on underflow.
        let input = tracker.effective_input(10);
        assert_eq!(input.daemon, DaemonState::Live);
    }

    #[test]
    fn degraded_reported_state_still_escalates_to_down_once_stale() {
        let mut tracker = SpineTracker::new(1000);
        let mut frame = live_frame(1);
        frame.input.daemon = DaemonState::Degraded;
        tracker.record(frame, 0);
        let input = tracker.effective_input(100);
        assert_eq!(input.daemon, DaemonState::Down);
    }

    #[test]
    fn non_hint_fields_are_preserved_when_not_stale() {
        let mut tracker = SpineTracker::new(1000);
        let mut frame = live_frame(9);
        frame.input.session_label = "s-9 · feature".to_owned();
        tracker.record(frame, 0);
        let input = tracker.effective_input(1);
        assert_eq!(input.session_label, "s-9 · feature");
    }

    #[test]
    fn session_label_is_preserved_even_when_forced_down() {
        let mut tracker = SpineTracker::new(1000);
        let mut frame = live_frame(9);
        frame.input.session_label = "s-9 · feature".to_owned();
        tracker.record(frame, 0);
        let input = tracker.effective_input(100);
        assert_eq!(input.session_label, "s-9 · feature");
        assert_eq!(input.daemon, DaemonState::Down);
    }

    #[test]
    fn large_tick_interval_reaches_the_stale_threshold_faster() {
        // tick_interval 6001ms: a single elapsed tick already exceeds the
        // 6000ms threshold.
        let mut tracker = SpineTracker::new(6001);
        tracker.record(live_frame(1), 0);
        let input = tracker.effective_input(1);
        assert_eq!(input.daemon, DaemonState::Down);
    }

    #[test]
    fn clone_produces_an_independent_snapshot() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(1), 0);
        let snapshot = tracker.clone();
        tracker.record(live_frame(2), 1);
        assert_eq!(snapshot.last_sequence(), Some(1));
        assert_eq!(tracker.last_sequence(), Some(2));
    }

    // ── LLBUG-010: daemon-restart sequence reset must not latch DOWN ──

    #[test]
    fn record_accepts_a_sequence_reset_once_stale() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(50), 0);
        // Tick 100 is far past the 6000ms staleness window: the restarted
        // daemon's counter began again at 1 and its frame must be accepted.
        assert!(tracker.record(live_frame(1), 100));
        assert_eq!(tracker.last_sequence(), Some(1));
    }

    #[test]
    fn record_still_rejects_a_sequence_reset_inside_the_fresh_window() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(50), 0);
        // Tick 1 is well inside the fresh window: a lower sequence here is
        // a genuine out-of-order delivery, not a restart.
        assert!(!tracker.record(live_frame(1), 1));
        assert_eq!(tracker.last_sequence(), Some(50));
    }

    #[test]
    fn record_still_rejects_a_duplicate_inside_the_fresh_window() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(5), 0);
        assert!(!tracker.record(live_frame(5), 1));
    }

    #[test]
    fn daemon_restart_recovers_the_spine_from_latched_down() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(live_frame(50), 0);
        // The daemon dies; the staleness override forces DOWN.
        assert_eq!(tracker.effective_input(100).daemon, DaemonState::Down);
        // The daemon restarts and publishes sequence 1: the spine must
        // recover to the frame's own reported state, not stay latched.
        assert!(tracker.record(live_frame(1), 100));
        assert_eq!(tracker.effective_input(100).daemon, DaemonState::Live);
        assert_ne!(tracker.render(100).lines[3].text, "DAEMON DOWN");
    }

    #[test]
    fn is_stale_is_true_before_any_frame_and_false_after_a_fresh_one() {
        let mut tracker = SpineTracker::new(1000);
        assert!(tracker.is_stale(0));
        tracker.record(live_frame(1), 0);
        assert!(!tracker.is_stale(6));
        assert!(tracker.is_stale(7));
    }

    // ── LLBUG-011: receipt-head age must advance with elapsed ticks ──

    fn frame_with_receipt(sequence: u64, age_ms: u64) -> ParsedSpineFrame {
        let mut frame = live_frame(sequence);
        frame.input.receipt_head = Some(ll_glass::renderkit::ReceiptHead {
            id: ll_core::ReceiptId::new("receipt-0001").expect("valid receipt id fixture"),
            age_ms,
        });
        frame
    }

    #[test]
    fn receipt_head_age_advances_with_elapsed_ticks() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(frame_with_receipt(1, 100), 0);
        let input = tracker.effective_input(2);
        let head = input.receipt_head.expect("receipt head is present");
        // 100ms captured age + 2 ticks * 1000ms elapsed.
        assert_eq!(head.age_ms, 2100);
    }

    #[test]
    fn receipt_head_age_is_unchanged_at_the_receiving_tick() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(frame_with_receipt(1, 100), 7);
        let input = tracker.effective_input(7);
        assert_eq!(input.receipt_head.expect("present").age_ms, 100);
    }

    #[test]
    fn stale_forced_down_never_renders_a_frozen_fresh_receipt_age() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(frame_with_receipt(1, 0), 0);
        let input = tracker.effective_input(100);
        assert_eq!(input.daemon, DaemonState::Down);
        // The head is 100 ticks * 1000ms old, not the frozen captured 0ms:
        // the receipt line must age out alongside the DOWN status line.
        assert_eq!(input.receipt_head.expect("present").age_ms, 100_000);
    }

    #[test]
    fn receipt_head_age_saturates_instead_of_overflowing() {
        let mut tracker = SpineTracker::new(1000);
        tracker.record(frame_with_receipt(1, u64::MAX - 5), 0);
        let input = tracker.effective_input(10);
        assert_eq!(input.receipt_head.expect("present").age_ms, u64::MAX);
    }
}
