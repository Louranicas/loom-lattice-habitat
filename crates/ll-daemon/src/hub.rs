//! The topic hub: one-helper-one-JSON aggregation, latest-wins coalescing,
//! and the `dropped_frames` counter (`DESIGN_P1.md` T1.1 contract).
//!
//! Producers (probes, KV readers, file watchers — later fibers) call
//! [`TopicHub::publish`] whenever they have a fresh value for a registered
//! topic. The [`publisher`](crate::publisher) side calls [`TopicHub::drain`]
//! at its own cadence to decide whether there is anything new to push over
//! the Zellij pipe; any code path that just wants "what do we currently
//! know" (a socket-door query, the mirror's density gauge) calls
//! [`TopicHub::latest`], which always recomputes freshness against the
//! wall clock so staleness classification never depends on when a reader
//! happens to ask.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use serde_json::Value;

use crate::topics::{classify_age, find_topic, FrameState, TopicFrame};

/// A hub operation was rejected before touching any shared state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubError {
    /// The topic name is not in [`crate::topics::TOPIC_REGISTRY`] at all.
    UnknownTopic(String),
    /// The topic name is a reserved (not-yet-minted) row.
    ReservedTopic(String),
}

impl core::fmt::Display for HubError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HubError::UnknownTopic(name) => write!(f, "unknown topic '{name}'"),
            HubError::ReservedTopic(name) => write!(f, "topic '{name}' is reserved"),
        }
    }
}

impl std::error::Error for HubError {}

/// Per-topic bookkeeping the hub keeps behind its lock.
#[derive(Debug, Clone)]
struct TopicSlot {
    /// The most recently published payload, at the state the producer
    /// reported at publish time (freshness is recomputed from `published_at`
    /// on every read, never cached).
    payload: Value,
    reported_state: FrameState,
    sequence: u64,
    published_at: Instant,
    /// `true` if a publish has happened since the last [`TopicHub::drain`].
    pending: bool,
    dropped_frames: u64,
}

/// The daemon's topic hub. Cheaply cloneable (an `Arc`-backed handle) so the
/// probe loop, the publisher loop, and the socket door can each hold their
/// own handle to the same shared state.
#[derive(Debug, Clone)]
pub struct TopicHub {
    slots: std::sync::Arc<Mutex<HashMap<&'static str, TopicSlot>>>,
    /// OBS Wave 2 (`OBS-P1-001`): optional publish-seam observation. `None`
    /// (the default) is the production no-op — behavior is byte-identical to
    /// the pre-observation hub, proven by the off/on equivalence tests below.
    observation: Option<ll_observe::P1Taps>,
}

impl Default for TopicHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TopicHub {
    /// Builds an empty hub (no topic has ever been published to yet).
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: std::sync::Arc::new(Mutex::new(HashMap::new())),
            observation: None,
        }
    }

    /// OBS Wave 2: attaches the P1 observation facade to this hub handle
    /// (and, via clone, every handle cloned from it afterwards). Observation
    /// failure can never affect a publish: every emit is non-blocking and
    /// its outcome is discarded here by design (`OBS-ARCH-001`/`002`).
    #[must_use]
    pub fn with_observation(mut self, taps: ll_observe::P1Taps) -> Self {
        self.observation = Some(taps);
        self
    }

    /// Publishes a fresh value for `topic`, reported by its producer as
    /// `state`. Returns the frame's freshly assigned sequence number.
    ///
    /// Coalescing law: if a previous publish is still pending (has not yet
    /// been [`TopicHub::drain`]ed by the publisher), it is dropped in favor
    /// of this one and the topic's `dropped_frames` counter increments —
    /// the hub always keeps only the newest value per topic.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::UnknownTopic`]/[`HubError::ReservedTopic`] if
    /// `topic` fails registry validation.
    pub fn publish(&self, topic: &str, state: FrameState, payload: Value) -> Result<u64, HubError> {
        self.publish_capturing(topic, state, payload).map(|(sequence, _frame)| sequence)
    }

    /// Like [`Self::publish`], additionally returning the exact
    /// [`TopicFrame`] this call inserted (its `sequence`, `age_ms = 0`, and
    /// the same age-classified `state` [`Self::latest`]/[`Self::drain`] would
    /// derive for a just-published frame).
    ///
    /// # Why this exists (LLBUG-023)
    ///
    /// A caller that must feed *the frame it just published* somewhere — the
    /// readback ledger's [`crate::readback::ReadbackLedger::on_publish`] — must
    /// NOT re-read [`Self::latest`] to obtain it: `latest` returns whatever is
    /// newest RIGHT NOW, so a concurrent publisher landing between this
    /// publish and that re-read hands back the OTHER thread's newer frame.
    /// Both threads then feed the newest frame (double-counting one sequence)
    /// while this call's own frame is never captured. Returning the frame
    /// built atomically inside the publish critical section closes that race.
    ///
    /// # Errors
    ///
    /// Returns [`HubError::UnknownTopic`]/[`HubError::ReservedTopic`] if
    /// `topic` fails registry validation.
    pub fn publish_capturing(&self, topic: &str, state: FrameState, payload: Value) -> Result<(u64, TopicFrame), HubError> {
        let spec = match find_topic(topic) {
            None => {
                if let Some(obs) = &self.observation {
                    let _ = obs.hub_publish_rejected(ll_observe::bands::p1_reason::UNKNOWN_TOPIC);
                }
                return Err(HubError::UnknownTopic(topic.to_owned()));
            }
            Some(spec) if spec.reserved => {
                if let Some(obs) = &self.observation {
                    let _ = obs.hub_publish_rejected(ll_observe::bands::p1_reason::RESERVED_TOPIC);
                }
                return Err(HubError::ReservedTopic(topic.to_owned()));
            }
            Some(spec) => spec,
        };
        let coalesced;
        let sequence;
        let frame;
        {
            let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            coalesced = slots.get(spec.name).is_some_and(|slot| slot.pending);
            sequence = slots.get(spec.name).map_or(1, |slot| slot.sequence + 1);
            let dropped_frames = slots.get(spec.name).map_or(0, |slot| {
                slot.dropped_frames + u64::from(slot.pending)
            });
            // Build the frame this publish represents BEFORE `payload` is
            // moved into the slot: `age_ms = 0` (just published) and the
            // state age-classified exactly as `latest`/`drain` would for a
            // zero-age frame, so the captured frame is identical to what a
            // (race-free) `latest()` would have returned for this sequence.
            frame = TopicFrame {
                topic: spec.name.to_string(),
                sequence,
                age_ms: 0,
                state: classify_age(spec, 0, state),
                payload: payload.clone(),
            };
            slots.insert(
                spec.name,
                TopicSlot {
                    payload,
                    reported_state: state,
                    sequence,
                    published_at: Instant::now(),
                    pending: true,
                    dropped_frames,
                },
            );
        }
        // Observation runs strictly AFTER the lock is released: the control
        // path's critical section never grows by an emit (OBS-ARCH-002),
        // and the emit outcome is discarded — telemetry can drop, the
        // publish cannot (OBS-ARCH-001).
        if let Some(obs) = &self.observation {
            let _ = obs.hub_publish_accepted(coalesced);
        }
        Ok((sequence, frame))
    }

    /// Takes the pending frame for `topic` if one has arrived since the
    /// last drain, clearing the pending flag. Returns `None` if nothing new
    /// has been published (the publisher has nothing to push this tick) or
    /// if `topic` has never been published to.
    #[must_use]
    pub fn drain(&self, topic: &str) -> Option<TopicFrame> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.get_mut(topic)?;
        if !slot.pending {
            return None;
        }
        slot.pending = false;
        let spec = find_topic(topic)?;
        let age_ms = u64::try_from(slot.published_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let state = classify_age(spec, age_ms, slot.reported_state);
        TopicFrame::new(topic, slot.sequence, age_ms, state, slot.payload.clone()).ok()
    }

    /// Returns the current best-known frame for `topic` with freshly
    /// recomputed `age_ms`/`state`, regardless of whether it has already
    /// been drained. Returns `None` if `topic` has never been published to.
    #[must_use]
    pub fn latest(&self, topic: &str) -> Option<TopicFrame> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = slots.get(topic)?;
        let spec = find_topic(topic)?;
        let age_ms = u64::try_from(slot.published_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let state = classify_age(spec, age_ms, slot.reported_state);
        TopicFrame::new(topic, slot.sequence, age_ms, state, slot.payload.clone()).ok()
    }

    /// Returns `true` if `topic` has a publish waiting to be drained.
    #[must_use]
    pub fn has_pending(&self, topic: &str) -> bool {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.get(topic).is_some_and(|slot| slot.pending)
    }

    /// Returns the number of frames ever coalesced away (superseded before
    /// being drained) for `topic`. `0` if `topic` has never been published
    /// to or has never had a frame dropped.
    #[must_use]
    pub fn dropped_frames(&self, topic: &str) -> u64 {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.get(topic).map_or(0, |slot| slot.dropped_frames)
    }

    /// Returns the wire names of every topic this hub has ever published a
    /// frame for (insertion order not guaranteed).
    #[must_use]
    pub fn known_topics(&self) -> Vec<&'static str> {
        let slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{HubError, TopicHub};
    use crate::topics::FrameState;
    use serde_json::json;

    #[test]
    fn publish_rejects_unknown_topic() {
        let hub = TopicHub::new();
        let err = hub
            .publish("lattice://bogus", FrameState::Live, json!(null))
            .expect_err("unknown topic must be rejected");
        assert_eq!(err, HubError::UnknownTopic("lattice://bogus".to_owned()));
    }

    #[test]
    fn publish_rejects_reserved_topic() {
        let hub = TopicHub::new();
        let err = hub
            .publish("lattice://reception", FrameState::Live, json!(null))
            .expect_err("reserved topic must be rejected");
        assert_eq!(err, HubError::ReservedTopic("lattice://reception".to_owned()));
    }

    #[test]
    fn publish_assigns_sequence_one_on_first_publish() {
        let hub = TopicHub::new();
        let sequence = hub
            .publish("lattice://spine", FrameState::Live, json!({"r": 1}))
            .expect("valid topic");
        assert_eq!(sequence, 1);
    }

    #[test]
    fn publish_capturing_returns_the_exact_frame_it_inserted() {
        // LLBUG-023: the returned frame IS the one this publish inserted —
        // its sequence, topic, and payload — so a caller can feed it directly
        // to the readback ledger instead of a race-prone `latest()` re-read.
        let hub = TopicHub::new();
        let (sequence, frame) = hub
            .publish_capturing("lattice://spine", FrameState::Live, json!({"r": 0.7}))
            .expect("valid topic");
        assert_eq!(frame.sequence, sequence, "captured frame carries the sequence this publish assigned");
        assert_eq!(frame.topic, "lattice://spine");
        assert_eq!(frame.payload, json!({"r": 0.7}));
        assert_eq!(frame.age_ms, 0, "a just-published frame is zero-age");
        // The captured frame agrees with what a (race-free) `latest()` reports
        // for the same sequence — the property a `latest()` re-read only holds
        // when NO concurrent publisher intervenes.
        let latest = hub.latest("lattice://spine").expect("present");
        assert_eq!(latest.sequence, sequence);
        assert_eq!(latest.payload, frame.payload);
    }

    #[test]
    fn publish_and_publish_capturing_assign_the_same_sequence_progression() {
        // `publish` delegates to `publish_capturing`, so the two share one
        // monotonic sequence counter — a `publish` followed by a
        // `publish_capturing` increments exactly once each.
        let hub = TopicHub::new();
        let first = hub.publish("lattice://spine", FrameState::Live, json!(1)).expect("first");
        let (second, frame) = hub
            .publish_capturing("lattice://spine", FrameState::Live, json!(2))
            .expect("second");
        assert_eq!(first, 1);
        assert_eq!(second, 2);
        assert_eq!(frame.sequence, 2);
    }

    #[test]
    fn publish_increments_sequence_on_each_call() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("first publish");
        let second = hub
            .publish("lattice://spine", FrameState::Live, json!(2))
            .expect("second publish");
        assert_eq!(second, 2);
        let third = hub
            .publish("lattice://spine", FrameState::Live, json!(3))
            .expect("third publish");
        assert_eq!(third, 3);
    }

    #[test]
    fn each_topic_has_an_independent_sequence_counter() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("spine");
        hub.publish("lattice://navigator", FrameState::Live, json!(1))
            .expect("navigator");
        let spine_seq = hub
            .publish("lattice://spine", FrameState::Live, json!(2))
            .expect("spine again");
        assert_eq!(spine_seq, 2);
        let navigator_latest = hub.latest("lattice://navigator").expect("published");
        assert_eq!(navigator_latest.sequence, 1);
    }

    #[test]
    fn latest_is_none_before_any_publish() {
        let hub = TopicHub::new();
        assert!(hub.latest("lattice://spine").is_none());
    }

    #[test]
    fn latest_reflects_the_most_recent_payload() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!({"n": 1}))
            .expect("first");
        hub.publish("lattice://spine", FrameState::Live, json!({"n": 2}))
            .expect("second");
        let frame = hub.latest("lattice://spine").expect("published");
        assert_eq!(frame.payload, json!({"n": 2}));
        assert_eq!(frame.sequence, 2);
    }

    #[test]
    fn latest_does_not_clear_the_pending_flag() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("published");
        let _ = hub.latest("lattice://spine");
        assert!(hub.has_pending("lattice://spine"));
    }

    #[test]
    fn drain_returns_none_before_any_publish() {
        let hub = TopicHub::new();
        assert!(hub.drain("lattice://spine").is_none());
    }

    #[test]
    fn drain_returns_the_pending_frame_once() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!({"n": 1}))
            .expect("published");
        let first_drain = hub.drain("lattice://spine");
        assert!(first_drain.is_some());
        let second_drain = hub.drain("lattice://spine");
        assert!(
            second_drain.is_none(),
            "nothing new since the first drain"
        );
    }

    #[test]
    fn drain_clears_the_pending_flag() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("published");
        assert!(hub.has_pending("lattice://spine"));
        let _ = hub.drain("lattice://spine");
        assert!(!hub.has_pending("lattice://spine"));
    }

    #[test]
    fn publish_after_drain_becomes_pending_again() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("first");
        let _ = hub.drain("lattice://spine");
        hub.publish("lattice://spine", FrameState::Live, json!(2))
            .expect("second");
        assert!(hub.has_pending("lattice://spine"));
        let frame = hub.drain("lattice://spine").expect("second frame pending");
        assert_eq!(frame.payload, json!(2));
    }

    #[test]
    fn dropped_frames_is_zero_before_any_coalescing() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("published");
        assert_eq!(hub.dropped_frames("lattice://spine"), 0);
    }

    #[test]
    fn dropped_frames_increments_when_a_pending_frame_is_superseded() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("first");
        // Never drained: the second publish coalesces over the first.
        hub.publish("lattice://spine", FrameState::Live, json!(2))
            .expect("second");
        assert_eq!(hub.dropped_frames("lattice://spine"), 1);
    }

    #[test]
    fn dropped_frames_does_not_increment_after_a_drain() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("first");
        let _ = hub.drain("lattice://spine");
        hub.publish("lattice://spine", FrameState::Live, json!(2))
            .expect("second, drained in between");
        assert_eq!(
            hub.dropped_frames("lattice://spine"),
            0,
            "a drained frame does not count as dropped"
        );
    }

    #[test]
    fn dropped_frames_accumulates_across_multiple_coalescing_events() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("1");
        hub.publish("lattice://spine", FrameState::Live, json!(2))
            .expect("2 (drops 1)");
        hub.publish("lattice://spine", FrameState::Live, json!(3))
            .expect("3 (drops 2)");
        assert_eq!(hub.dropped_frames("lattice://spine"), 2);
    }

    #[test]
    fn dropped_frames_is_per_topic() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1))
            .expect("spine 1");
        hub.publish("lattice://spine", FrameState::Live, json!(2))
            .expect("spine 2 (drops 1)");
        hub.publish("lattice://navigator", FrameState::Live, json!(1))
            .expect("navigator 1, no drop");
        assert_eq!(hub.dropped_frames("lattice://spine"), 1);
        assert_eq!(hub.dropped_frames("lattice://navigator"), 0);
    }

    #[test]
    fn known_topics_is_empty_for_a_fresh_hub() {
        let hub = TopicHub::new();
        assert!(hub.known_topics().is_empty());
    }

    #[test]
    fn known_topics_lists_every_topic_ever_published() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(null))
            .expect("spine");
        hub.publish("lattice://navigator", FrameState::Live, json!(null))
            .expect("navigator");
        let mut topics = hub.known_topics();
        topics.sort_unstable();
        assert_eq!(topics, vec!["lattice://navigator", "lattice://spine"]);
    }

    #[test]
    fn latest_reports_low_age_ms_immediately_after_publish() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(null))
            .expect("published");
        let frame = hub.latest("lattice://spine").expect("published");
        assert!(frame.age_ms < 1000, "age_ms should be near zero, got {}", frame.age_ms);
    }

    #[test]
    fn latest_reports_live_state_for_a_fresh_healthy_publish() {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(null))
            .expect("published");
        let frame = hub.latest("lattice://spine").expect("published");
        assert_eq!(frame.state, FrameState::Live);
    }

    #[test]
    fn latest_preserves_a_degraded_report_while_fresh() {
        let hub = TopicHub::new();
        hub.publish("lattice://command/fleet_vitals", FrameState::Degraded, json!(null))
            .expect("published");
        let frame = hub.latest("lattice://command/fleet_vitals").expect("published");
        assert_eq!(frame.state, FrameState::Degraded);
    }

    #[test]
    fn latest_preserves_a_down_report_while_fresh() {
        let hub = TopicHub::new();
        hub.publish("lattice://command/fleet_vitals", FrameState::Down, json!(null))
            .expect("published");
        let frame = hub.latest("lattice://command/fleet_vitals").expect("published");
        assert_eq!(frame.state, FrameState::Down);
    }

    #[test]
    fn clone_shares_the_same_underlying_state() {
        let hub = TopicHub::new();
        let handle = hub.clone();
        handle
            .publish("lattice://spine", FrameState::Live, json!({"via": "handle"}))
            .expect("published via clone");
        let frame = hub.latest("lattice://spine").expect("visible via original");
        assert_eq!(frame.payload, json!({"via": "handle"}));
    }

    #[test]
    fn default_builds_an_empty_hub() {
        let hub = TopicHub::default();
        assert!(hub.known_topics().is_empty());
    }

    #[test]
    fn hub_error_display_messages_are_stable() {
        assert_eq!(
            HubError::UnknownTopic("lattice://x".to_owned()).to_string(),
            "unknown topic 'lattice://x'"
        );
        assert_eq!(
            HubError::ReservedTopic("lattice://reception".to_owned()).to_string(),
            "topic 'lattice://reception' is reserved"
        );
    }

    // ── OBS Wave 2: observer-off/on equivalence (SPEC §17.3) ──────────────
    fn observed_hub() -> (TopicHub, ll_observe::BusReceiver) {
        let (tx, rx) = ll_observe::ObservationBus::bounded(64);
        let obs_hub = ll_observe::ObservationHub::enabled(tx);
        let taps = ll_observe::P1Taps::new(&obs_hub).expect("static component name");
        (TopicHub::new().with_observation(taps), rx)
    }

    #[test]
    fn observed_publish_returns_identical_sequences_to_unobserved() {
        let plain = TopicHub::new();
        let (observed, _rx) = observed_hub();
        for hub in [&plain, &observed] {
            assert_eq!(hub.publish("lattice://spine", FrameState::Live, serde_json::json!(1)), Ok(1));
            assert_eq!(hub.publish("lattice://spine", FrameState::Live, serde_json::json!(2)), Ok(2));
        }
        assert_eq!(plain.dropped_frames("lattice://spine"), observed.dropped_frames("lattice://spine"));
        assert_eq!(
            plain.latest("lattice://spine").map(|f| f.sequence),
            observed.latest("lattice://spine").map(|f| f.sequence)
        );
    }

    #[test]
    fn observed_rejections_match_unobserved_rejections() {
        let plain = TopicHub::new();
        let (observed, rx) = observed_hub();
        let e1 = plain.publish("lattice://nope", FrameState::Live, serde_json::json!(1));
        let e2 = observed.publish("lattice://nope", FrameState::Live, serde_json::json!(1));
        assert_eq!(e1, e2, "domain outcome identical observer off/on");
        let records = rx.drain(10);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, ll_observe::Outcome::Refused);
    }

    #[test]
    fn observed_coalesce_is_visible_without_changing_coalesce_behavior() {
        let (observed, rx) = observed_hub();
        let _ = observed.publish("lattice://spine", FrameState::Live, serde_json::json!(1));
        let _ = observed.publish("lattice://spine", FrameState::Live, serde_json::json!(2));
        assert_eq!(observed.dropped_frames("lattice://spine"), 1, "coalesce law unchanged");
        let ops: Vec<String> =
            rx.drain(10).iter().map(|r| r.operation.as_str().to_string()).collect();
        assert_eq!(ops, vec!["hub.publish", "hub.publish.coalesced"]);
    }

    #[test]
    fn dead_observation_plane_cannot_affect_a_publish() {
        let (tx, rx) = ll_observe::ObservationBus::bounded(1);
        let obs_hub = ll_observe::ObservationHub::enabled(tx);
        let taps = ll_observe::P1Taps::new(&obs_hub).expect("static component name");
        drop(rx); // the observation consumer is gone
        let hub = TopicHub::new().with_observation(taps);
        for n in 0..10 {
            assert_eq!(
                hub.publish("lattice://spine", FrameState::Live, serde_json::json!(n)),
                Ok(n + 1),
                "publishes succeed while telemetry drops (OBS-ARCH-001)"
            );
        }
    }
}
