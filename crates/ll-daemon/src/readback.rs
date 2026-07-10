//! Readback captures (T3.5): subscribe a named capture to a `lattice://`
//! topic, accumulate published frames for it, and seal a point-in-time dump
//! with a `"readback.seal"` receipt — the receipt (plus the returned
//! frames) is the evidence a downstream seal check consumes.
//!
//! # Boundary
//!
//! This ledger never reads [`crate::hub::TopicHub`] on its own cadence —
//! [`crate::api::ApiState::publish_and_notify`] is the sole seam that feeds
//! it a fresh [`TopicFrame`] via [`ReadbackLedger::on_publish`] at the exact
//! moment a value is published. A capture's buffer therefore always
//! reflects exactly the frames that were live while it was subscribed, with
//! no gap from polling the hub on some independent schedule.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, PoisonError};

use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use crate::topics::{find_topic, TopicFrame};

/// The receipted action minted by [`ReadbackLedger::dump`].
const READBACK_SEAL_ACTION: &str = "readback.seal";

/// The maximum number of frames a single capture buffer retains. Once a
/// capture has accumulated this many frames, the oldest is dropped on the
/// next [`ReadbackLedger::on_publish`] (ring-buffer discipline) — a
/// long-lived subscription cannot grow without bound.
pub const MAX_CAPTURED_FRAMES: usize = 200;

/// Maximum distinct capture buffers held by one daemon instance.
pub const MAX_CAPTURES: usize = 256;

/// Maximum byte length of a capture identifier.
pub const MAX_CAPTURE_ID_BYTES: usize = 128;

/// A readback-ledger operation was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadbackError {
    /// [`ReadbackLedger::subscribe`] was called against a topic name not in
    /// [`crate::topics::TOPIC_REGISTRY`] at all.
    UnknownTopic(String),
    /// [`ReadbackLedger::subscribe`] was called against a reserved
    /// (not-yet-minted) topic row.
    ReservedTopic(String),
    /// [`ReadbackLedger::dump`] was called against a `capture_id` no prior
    /// [`ReadbackLedger::subscribe`] call ever registered.
    UnknownCapture(String),
    /// Minting the `"readback.seal"` receipt failed (the underlying
    /// [`ll_core::CoreError`], stringified — e.g. a blank `actor` or a
    /// malformed `ts`).
    Receipt(String),
    /// The capture identifier was empty, oversized, or contained controls.
    InvalidCaptureId,
    /// The bounded capture registry is full.
    CaptureCapacityReached,
}

impl core::fmt::Display for ReadbackError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReadbackError::UnknownTopic(topic) => write!(f, "unknown topic '{topic}'"),
            ReadbackError::ReservedTopic(topic) => write!(f, "topic '{topic}' is reserved"),
            ReadbackError::UnknownCapture(capture_id) => {
                write!(f, "capture '{capture_id}' is not known (call readback.subscribe first)")
            }
            ReadbackError::Receipt(reason) => write!(f, "failed to mint readback.seal receipt: {reason}"),
            ReadbackError::InvalidCaptureId => write!(f, "capture id is empty, oversized, or contains controls"),
            ReadbackError::CaptureCapacityReached => write!(f, "readback capture capacity reached"),
        }
    }
}

impl std::error::Error for ReadbackError {}

/// One capture's accumulated state: the topic it is subscribed to plus its
/// bounded ring buffer of captured frames, oldest first.
#[derive(Debug, Clone)]
struct CaptureBuffer {
    topic: String,
    frames: VecDeque<TopicFrame>,
}

/// A sealed, point-in-time readback of one capture.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadbackDump {
    /// The capture identifier this dump was read from (echoed back).
    pub capture_id: String,
    /// The topic that capture is subscribed to.
    pub topic: String,
    /// The captured frames, oldest first.
    pub frames: Vec<TopicFrame>,
    /// The identifier of the `"readback.seal"` receipt minted for this dump.
    pub receipt_id: String,
}

/// The readback ledger: zero or more named captures, each accumulating
/// frames for one `lattice://` topic, dumped (and sealed with a receipt) on
/// demand.
#[derive(Debug, Default)]
pub struct ReadbackLedger {
    captures: Mutex<BTreeMap<String, CaptureBuffer>>,
    /// OBS Wave 4 (`OBS-P3-003`): optional readback-ring observation.
    /// `None` (the default) is the production no-op.
    observation: Option<ll_observe::P3Taps>,
}

impl ReadbackLedger {
    /// Builds an empty ledger (no captures subscribed yet).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// OBS Wave 4: attaches the P3 observation facade (`OBS-ARCH-001`/`002`:
    /// non-blocking, outcome discarded, never inside the captures lock).
    #[must_use]
    pub fn with_observation(mut self, taps: ll_observe::P3Taps) -> Self {
        self.observation = Some(taps);
        self
    }

    /// Starts (or restarts) `capture_id` capturing frames published to
    /// `topic`. Re-subscribing an already-known `capture_id` replaces its
    /// buffer with a fresh, empty one — a deliberate reset, never an
    /// append, even if `topic` is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ReadbackError::UnknownTopic`] if `topic` is not a
    /// registered [`crate::topics::TOPIC_REGISTRY`] row, or
    /// [`ReadbackError::ReservedTopic`] if it names a reserved row.
    pub fn subscribe(&self, capture_id: impl Into<String>, topic: impl Into<String>) -> Result<(), ReadbackError> {
        let capture_id = capture_id.into();
        if capture_id.is_empty()
            || capture_id.len() > MAX_CAPTURE_ID_BYTES
            || capture_id.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(ReadbackError::InvalidCaptureId);
        }
        let topic = topic.into();
        let spec = find_topic(&topic).ok_or_else(|| ReadbackError::UnknownTopic(topic.clone()))?;
        if spec.reserved {
            return Err(ReadbackError::ReservedTopic(topic));
        }
        let mut captures = self.captures.lock().unwrap_or_else(PoisonError::into_inner);
        if !captures.contains_key(&capture_id) && captures.len() >= MAX_CAPTURES {
            return Err(ReadbackError::CaptureCapacityReached);
        }
        captures.insert(
            capture_id,
            CaptureBuffer {
                topic,
                frames: VecDeque::new(),
            },
        );
        Ok(())
    }

    /// Feeds a freshly published `frame` to every capture currently
    /// subscribed to `topic`, appending it to that capture's ring buffer
    /// (dropping the oldest frame first once the buffer holds
    /// [`MAX_CAPTURED_FRAMES`]). A no-op if no capture is subscribed to
    /// `topic`.
    pub fn on_publish(&self, topic: &str, frame: &TopicFrame) {
        let mut appended = 0u32;
        let mut evicted = 0u32;
        {
            let mut captures = self.captures.lock().unwrap_or_else(PoisonError::into_inner);
            for buffer in captures.values_mut() {
                if buffer.topic == topic {
                    buffer.frames.push_back(frame.clone());
                    appended += 1;
                    if buffer.frames.len() > MAX_CAPTURED_FRAMES {
                        buffer.frames.pop_front();
                        evicted += 1;
                    }
                }
            }
        }
        // OBS Wave 4: emitted strictly AFTER the captures lock is released;
        // one event per affected buffer, outcomes discarded by design.
        if let Some(obs) = &self.observation {
            for _ in 0..appended {
                let _ = obs.readback_event(
                    ll_observe::bands::p3_event::READBACK_APPEND,
                    ll_observe::Outcome::Ok,
                );
            }
            for _ in 0..evicted {
                let _ = obs.readback_event(
                    ll_observe::bands::p3_event::READBACK_EVICT,
                    ll_observe::Outcome::Ok,
                );
            }
        }
    }

    /// Returns a point-in-time dump of `capture_id`'s accumulated frames and
    /// mints a `"readback.seal"` receipt into `chain` whose evidence records
    /// the topic, frame count, and first/last captured sequence numbers.
    ///
    /// # Errors
    ///
    /// Returns [`ReadbackError::UnknownCapture`] if `capture_id` was never
    /// [`Self::subscribe`]d, or [`ReadbackError::Receipt`] if minting the
    /// sealing receipt fails (e.g. `ts` is not a well-formed RFC 3339
    /// timestamp, or `actor` is blank).
    pub fn dump(
        &self,
        capture_id: &str,
        chain: &Mutex<ReceiptChain>,
        actor: &str,
        ts: &str,
    ) -> Result<ReadbackDump, ReadbackError> {
        let (topic, frames) = {
            let captures = self.captures.lock().unwrap_or_else(PoisonError::into_inner);
            let buffer = captures
                .get(capture_id)
                .ok_or_else(|| ReadbackError::UnknownCapture(capture_id.to_string()))?;
            (buffer.topic.clone(), buffer.frames.iter().cloned().collect::<Vec<_>>())
        };

        let first_sequence = frames.first().map(|frame| frame.sequence);
        let last_sequence = frames.last().map(|frame| frame.sequence);
        let evidence = vec![
            Evidence::new("topic", topic.clone()),
            Evidence::new("frame_count", frames.len().to_string()),
            Evidence::new(
                "first_sequence",
                first_sequence.map_or_else(|| "none".to_string(), |seq| seq.to_string()),
            ),
            Evidence::new(
                "last_sequence",
                last_sequence.map_or_else(|| "none".to_string(), |seq| seq.to_string()),
            ),
        ];

        let mut chain_guard = chain.lock().unwrap_or_else(PoisonError::into_inner);
        let receipt_id = mint_seal_receipt(&mut chain_guard, actor, ts, evidence).map_err(ReadbackError::Receipt)?;
        drop(chain_guard);

        // OBS Wave 4: one dump event per successful bounded dump (the
        // receipt above stays the audit authority; this is diagnosis only).
        if let Some(obs) = &self.observation {
            let _ = obs.readback_event(
                ll_observe::bands::p3_event::READBACK_DUMP,
                ll_observe::Outcome::Ok,
            );
        }
        Ok(ReadbackDump {
            capture_id: capture_id.to_string(),
            topic,
            frames,
            receipt_id,
        })
    }
}

/// Mints and appends one `"readback.seal"` receipt into `chain`, returning
/// its freshly assigned identifier.
fn mint_seal_receipt(chain: &mut ReceiptChain, actor: &str, ts: &str, evidence: Vec<Evidence>) -> Result<String, String> {
    if chain.len() >= crate::MAX_RUNTIME_RECEIPTS {
        return Err("runtime receipt capacity reached".to_string());
    }
    let receipt_id = ReceiptId::new(format!("readback-{:04}", chain.len())).map_err(|err| err.to_string())?;
    let id_text = receipt_id.as_str().to_string();
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts.to_string(),
        actor.to_string(),
        READBACK_SEAL_ACTION,
        PermissionClass::Read,
        Verdict::Pass,
        evidence,
    )
    .map_err(|err| err.to_string())?;
    chain.append(receipt).map_err(|err| err.to_string())?;
    Ok(id_text)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use ll_core::{ReceiptChain, Verdict};
    use serde_json::json;

    use super::{ReadbackError, ReadbackLedger};
    use crate::hub::TopicHub;
    use crate::topics::{FrameState, TopicFrame};

    const CHECKPOINT_INTERVAL: usize = 1_000;

    fn chain() -> Mutex<ReceiptChain> {
        Mutex::new(ReceiptChain::new(CHECKPOINT_INTERVAL).expect("valid interval"))
    }

    // ---- subscribe ---------------------------------------------------------

    #[test]
    fn subscribe_rejects_an_unknown_topic() {
        let ledger = ReadbackLedger::new();
        let err = ledger.subscribe("cap-1", "lattice://not-a-real-topic").expect_err("must fail");
        assert_eq!(err, ReadbackError::UnknownTopic("lattice://not-a-real-topic".to_string()));
    }

    #[test]
    fn subscribe_rejects_a_reserved_topic() {
        let ledger = ReadbackLedger::new();
        let err = ledger.subscribe("cap-1", "lattice://reception").expect_err("must fail");
        assert_eq!(err, ReadbackError::ReservedTopic("lattice://reception".to_string()));
    }

    #[test]
    fn subscribe_accepts_a_known_active_topic() {
        let ledger = ReadbackLedger::new();
        assert!(ledger.subscribe("cap-1", "lattice://spine").is_ok());
    }

    #[test]
    fn resubscribing_the_same_capture_id_resets_its_buffer() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let frame = hub
            .publish("lattice://spine", FrameState::Live, json!({"n": 1}))
            .map(|_| hub.latest("lattice://spine").expect("published"))
            .expect("publishes");
        ledger.on_publish("lattice://spine", &frame);
        let dump = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(dump.frames.len(), 1);

        ledger.subscribe("cap-1", "lattice://spine").expect("resubscribes");
        let dump_after_reset = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert!(dump_after_reset.frames.is_empty());
    }

    // ---- on_publish ---------------------------------------------------------

    #[test]
    fn on_publish_appends_a_frame_to_a_subscribed_capture() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        hub.publish("lattice://spine", FrameState::Live, json!({"n": 1})).expect("publishes");
        let frame = hub.latest("lattice://spine").expect("published");
        ledger.on_publish("lattice://spine", &frame);
        let dump = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(dump.frames.len(), 1);
        assert_eq!(dump.frames[0].payload, json!({"n": 1}));
    }

    #[test]
    fn on_publish_ignores_a_topic_with_no_subscribers() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1)).expect("publishes");
        let frame = hub.latest("lattice://spine").expect("published");
        // No subscribe call at all -- this must not panic.
        ledger.on_publish("lattice://spine", &frame);
    }

    #[test]
    fn on_publish_only_appends_to_captures_matching_the_topic() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-spine", "lattice://spine").expect("subscribes");
        ledger.subscribe("cap-nav", "lattice://navigator").expect("subscribes");
        hub.publish("lattice://spine", FrameState::Live, json!(1)).expect("publishes");
        let frame = hub.latest("lattice://spine").expect("published");
        ledger.on_publish("lattice://spine", &frame);

        let spine_dump = ledger.dump("cap-spine", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let nav_dump = ledger.dump("cap-nav", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(spine_dump.frames.len(), 1);
        assert!(nav_dump.frames.is_empty());
    }

    #[test]
    fn two_captures_on_the_same_topic_each_accumulate_independently() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-a", "lattice://spine").expect("subscribes");
        hub.publish("lattice://spine", FrameState::Live, json!(1)).expect("publishes");
        let frame_one = hub.latest("lattice://spine").expect("published");
        ledger.on_publish("lattice://spine", &frame_one);

        // cap-b subscribes AFTER the first publish, so it should not see it.
        ledger.subscribe("cap-b", "lattice://spine").expect("subscribes");
        hub.publish("lattice://spine", FrameState::Live, json!(2)).expect("publishes");
        let frame_two = hub.latest("lattice://spine").expect("published");
        ledger.on_publish("lattice://spine", &frame_two);

        let dump_a = ledger.dump("cap-a", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let dump_b = ledger.dump("cap-b", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(dump_a.frames.len(), 2);
        assert_eq!(dump_b.frames.len(), 1);
        assert_eq!(dump_b.frames[0].payload, json!(2));
    }

    #[test]
    fn subscribe_enforces_capture_identity_and_registry_bounds() {
        let ledger = ReadbackLedger::new();
        for invalid in ["", "contains space", "line\nbreak"] {
            assert_eq!(
                ledger.subscribe(invalid, "lattice://spine"),
                Err(ReadbackError::InvalidCaptureId)
            );
        }
        for index in 0..super::MAX_CAPTURES {
            ledger
                .subscribe(format!("cap-{index}"), "lattice://spine")
                .expect("within capacity");
        }
        assert_eq!(
            ledger.subscribe("one-too-many", "lattice://spine"),
            Err(ReadbackError::CaptureCapacityReached)
        );
        assert!(ledger.subscribe("cap-0", "lattice://navigator").is_ok());
    }

    #[test]
    fn capture_buffer_drops_the_oldest_frame_past_the_max_bound() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        for n in 0..(super::MAX_CAPTURED_FRAMES + 5) {
            hub.publish("lattice://spine", FrameState::Live, json!(n)).expect("publishes");
            let frame = hub.latest("lattice://spine").expect("published");
            ledger.on_publish("lattice://spine", &frame);
        }
        let dump = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(dump.frames.len(), super::MAX_CAPTURED_FRAMES);
        // The oldest 5 (payloads 0..5) must have been evicted; the buffer
        // now starts at payload 5.
        assert_eq!(dump.frames[0].payload, json!(5));
        assert_eq!(dump.frames.last().unwrap().payload, json!(super::MAX_CAPTURED_FRAMES + 4));
    }

    // ---- dump ---------------------------------------------------------------

    #[test]
    fn dump_rejects_an_unknown_capture_id() {
        let ledger = ReadbackLedger::new();
        let err = ledger
            .dump("cap-ghost", &chain(), "tester", "2026-07-06T00:00:00Z")
            .expect_err("must fail");
        assert_eq!(err, ReadbackError::UnknownCapture("cap-ghost".to_string()));
    }

    #[test]
    fn dump_returns_empty_frames_and_none_sequences_before_any_publish() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let chain_mutex = chain();
        let dump = ledger.dump("cap-1", &chain_mutex, "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert!(dump.frames.is_empty());
        let guard = chain_mutex.lock().unwrap();
        let receipt_evidence = &guard.receipts()[0].evidence;
        assert!(receipt_evidence.iter().any(|e| e.kind == "first_sequence" && e.value == "none"));
        assert!(receipt_evidence.iter().any(|e| e.kind == "last_sequence" && e.value == "none"));
    }

    #[test]
    fn dump_mints_exactly_one_receipt_per_call() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let chain_mutex = chain();
        let _ = ledger.dump("cap-1", &chain_mutex, "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let _ = ledger.dump("cap-1", &chain_mutex, "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(chain_mutex.lock().unwrap().len(), 2);
    }

    #[test]
    fn dump_receipt_has_the_readback_seal_action_pass_verdict_and_read_permission() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let chain_mutex = chain();
        let outcome = ledger.dump("cap-1", &chain_mutex, "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let guard = chain_mutex.lock().unwrap();
        let receipt = &guard.receipts()[0];
        assert_eq!(receipt.action, "readback.seal");
        assert_eq!(receipt.verdict, Verdict::Pass);
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::Read);
        assert_eq!(receipt.id.as_str(), outcome.receipt_id);
    }

    #[test]
    fn dump_evidence_records_topic_frame_count_and_first_last_sequence() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        for n in 0..3 {
            hub.publish("lattice://spine", FrameState::Live, json!(n)).expect("publishes");
            let frame = hub.latest("lattice://spine").expect("published");
            ledger.on_publish("lattice://spine", &frame);
        }
        let chain_mutex = chain();
        let _ = ledger.dump("cap-1", &chain_mutex, "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let guard = chain_mutex.lock().unwrap();
        let evidence = &guard.receipts()[0].evidence;
        assert!(evidence.iter().any(|e| e.kind == "topic" && e.value == "lattice://spine"));
        assert!(evidence.iter().any(|e| e.kind == "frame_count" && e.value == "3"));
        assert!(evidence.iter().any(|e| e.kind == "first_sequence" && e.value == "1"));
        assert!(evidence.iter().any(|e| e.kind == "last_sequence" && e.value == "3"));
    }

    #[test]
    fn dump_returns_frames_in_publish_order() {
        let ledger = ReadbackLedger::new();
        let hub = TopicHub::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        for n in 0..4 {
            hub.publish("lattice://spine", FrameState::Live, json!(n)).expect("publishes");
            let frame = hub.latest("lattice://spine").expect("published");
            ledger.on_publish("lattice://spine", &frame);
        }
        let dump = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let payloads: Vec<serde_json::Value> = dump.frames.iter().map(|f| f.payload.clone()).collect();
        assert_eq!(payloads, vec![json!(0), json!(1), json!(2), json!(3)]);
    }

    #[test]
    fn dump_reports_a_receipt_error_on_a_blank_actor() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let err = ledger.dump("cap-1", &chain(), "", "2026-07-06T00:00:00Z").expect_err("must fail");
        assert!(matches!(err, ReadbackError::Receipt(_)));
    }

    #[test]
    fn dump_reports_a_receipt_error_on_an_invalid_ts() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let err = ledger.dump("cap-1", &chain(), "tester", "not-a-timestamp").expect_err("must fail");
        assert!(matches!(err, ReadbackError::Receipt(_)));
    }

    #[test]
    fn a_failed_dump_does_not_grow_the_chain() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let chain_mutex = chain();
        let _ = ledger.dump("cap-1", &chain_mutex, "", "2026-07-06T00:00:00Z");
        assert_eq!(chain_mutex.lock().unwrap().len(), 0);
    }

    // ---- error Display + struct plumbing ------------------------------------

    #[test]
    fn readback_error_display_messages_are_stable_and_non_empty() {
        let variants = vec![
            ReadbackError::UnknownTopic("lattice://x".to_string()),
            ReadbackError::ReservedTopic("lattice://reception".to_string()),
            ReadbackError::UnknownCapture("cap-1".to_string()),
            ReadbackError::Receipt("boom".to_string()),
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn readback_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&ReadbackError::UnknownCapture("x".to_string()));
    }

    #[test]
    fn readback_dump_is_cloneable_and_structurally_comparable() {
        let ledger = ReadbackLedger::new();
        ledger.subscribe("cap-1", "lattice://spine").expect("subscribes");
        let dump = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let cloned = dump.clone();
        assert_eq!(dump, cloned);
    }

    #[test]
    fn new_and_default_build_an_empty_ledger() {
        let ledger = ReadbackLedger::new();
        let err = ledger.dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z").expect_err("no captures yet");
        assert_eq!(err, ReadbackError::UnknownCapture("cap-1".to_string()));
        let default_ledger = ReadbackLedger::default();
        let err = default_ledger
            .dump("cap-1", &chain(), "tester", "2026-07-06T00:00:00Z")
            .expect_err("no captures yet");
        assert_eq!(err, ReadbackError::UnknownCapture("cap-1".to_string()));
    }

    // ── OBS Wave 4: observer-off/on equivalence (SPEC §17.3, OBS-P3-003) ──
    fn observed_ledger() -> (ReadbackLedger, ll_observe::BusReceiver) {
        let (tx, rx) = ll_observe::ObservationBus::bounded(1024);
        let obs_hub = ll_observe::ObservationHub::enabled(tx);
        let taps = ll_observe::P3Taps::new(&obs_hub).expect("static component names");
        (ReadbackLedger::new().with_observation(taps), rx)
    }

    fn spine_frame() -> TopicFrame {
        let hub = TopicHub::new();
        hub.publish("lattice://spine", FrameState::Live, json!(1)).expect("publishes");
        hub.latest("lattice://spine").expect("published")
    }

    #[test]
    fn observed_capture_behaves_identically_and_emits_appends() {
        let plain = ReadbackLedger::new();
        let (observed, rx) = observed_ledger();
        let frame = spine_frame();
        for ledger in [&plain, &observed] {
            ledger.subscribe("cap", "lattice://spine").expect("subscribes");
            for _ in 0..3 {
                ledger.on_publish("lattice://spine", &frame);
            }
        }
        // Drain BEFORE any dump() — dump itself emits a readback.dump event.
        let records = rx.drain(100);
        assert_eq!(records.len(), 3, "one append event per captured frame");
        assert!(records.iter().all(|r| r.operation.as_str() == "readback.append"));
        // Ring behaviour is identical whether or not observation is attached.
        let plain_dump = plain.dump("cap", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        let observed_dump =
            observed.dump("cap", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(plain_dump.frames.len(), observed_dump.frames.len());
    }

    #[test]
    fn observed_eviction_is_visible_without_changing_ring_behavior() {
        let plain = ReadbackLedger::new();
        let (observed, rx) = observed_ledger();
        let frame = spine_frame();
        for ledger in [&plain, &observed] {
            ledger.subscribe("cap", "lattice://spine").expect("subscribes");
            for _ in 0..super::MAX_CAPTURED_FRAMES + 2 {
                ledger.on_publish("lattice://spine", &frame);
            }
        }
        // The ring caps at MAX_CAPTURED_FRAMES regardless of observation.
        let plain_dump = plain.dump("cap", &chain(), "tester", "2026-07-06T00:00:00Z").expect("dumps");
        assert_eq!(plain_dump.frames.len(), super::MAX_CAPTURED_FRAMES);
        let evictions = rx
            .drain(4096)
            .iter()
            .filter(|r| r.operation.as_str() == "readback.evict")
            .count();
        assert_eq!(evictions, 2, "exactly the two over-capacity frames evicted");
    }
}
