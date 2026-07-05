//! The `lattice://` topic-name registry (`DESIGN_P1.md` §1) as code, plus the
//! versioned topic-frame type every daemon producer emits.
//!
//! **Law (S1008517 anti-storm, `TAB_TOPOLOGY_AND_GLASS.md` §4):** each
//! glass/navigator module consumes exactly one daemon topic; the daemon
//! aggregates all upstream fan-in behind that topic. This module is the
//! single, frozen source of truth for which topic names exist, minted by
//! the T1.1 fiber at B1 seal — every other fiber consumes this table
//! without editing it (`DESIGN_P1.md` §3 cross-fiber contract).
//!
//! A topic frame rides the [`ll_protocol::Event`] wire shape (`{topic,
//! sequence, payload}`) without forking it: [`TopicFrame::to_event`] nests
//! `state`/`age_ms`/`data` inside `payload`, so the wire-level shape stays
//! exactly the one `ll-protocol` already defines.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use ll_protocol::Event;

/// The delivery/freshness state of a [`TopicFrame`] — the axis Glass renders
/// color from (`TAB_TOPOLOGY_AND_GLASS.md` §3: "stale never renders green").
///
/// This is distinct from [`crate::probes::ServiceState`]: a `FrameState` is
/// about whether *this daemon topic* is fresh and what its producer most
/// recently reported, not about a single external service's raw health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameState {
    /// The producer reports the topic's subject as healthy and the frame is
    /// fresh (within the topic's staleness threshold).
    Live,
    /// The producer reports a degraded (but not entirely absent) subject.
    Degraded,
    /// The producer reports the subject as unreachable/down.
    Down,
    /// The frame itself has not been refreshed within `3 * cadence_ms` (or,
    /// for event-driven topics, has aged far past any reasonable event
    /// interval). Overrides whatever the last-reported state was: a stale
    /// frame is never rendered green, no matter how healthy it looked when
    /// it was last fresh.
    Stale,
}

impl FrameState {
    /// Returns `true` only for [`FrameState::Live`] — the single state the
    /// render kit is permitted to paint green. Every other variant (incl.
    /// `Stale`) must never render green (`TAB_TOPOLOGY_AND_GLASS.md` §3).
    #[must_use]
    pub fn renders_green(self) -> bool {
        matches!(self, FrameState::Live)
    }

    /// Returns the machine-readable, lower-case wire name of this state
    /// (`"live"`, `"degraded"`, `"down"`, `"stale"`), matching the honest-
    /// probes law wording (`state:"degraded"|"down"`).
    #[must_use]
    pub fn wire_name(self) -> &'static str {
        match self {
            FrameState::Live => "live",
            FrameState::Degraded => "degraded",
            FrameState::Down => "down",
            FrameState::Stale => "stale",
        }
    }
}

/// One row of the `lattice://` topic registry (`DESIGN_P1.md` §1, verbatim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopicSpec {
    /// The wire topic name, e.g. `"lattice://spine"`.
    pub name: &'static str,
    /// What aggregates behind the topic (daemon source description).
    pub producer: &'static str,
    /// The one module that is permitted to consume this topic (one-helper-
    /// one-JSON law).
    pub sole_consumer: &'static str,
    /// Push cadence in milliseconds, or `None` for an event-driven topic
    /// (`"on event"` in the spine table) that has no periodic heartbeat.
    pub cadence_ms: Option<u64>,
    /// Which fiber/phase minted this topic name.
    pub minted_by: &'static str,
    /// `true` for a row reserved for a later phase (not minted at P1):
    /// [`TopicFrame::new`] refuses to build a frame against a reserved name.
    pub reserved: bool,
}

impl TopicSpec {
    /// The staleness threshold in milliseconds (`3 * cadence_ms`), or `None`
    /// for an event-driven topic (no periodic staleness ceiling — an
    /// unchanged event-driven value is not automatically stale).
    #[must_use]
    pub fn staleness_threshold_ms(&self) -> Option<u64> {
        self.cadence_ms.map(|cadence| cadence.saturating_mul(3))
    }
}

/// The frozen §1 registry table, minted once by T1.1 at B1 seal. 17 active
/// rows + 2 rows reserved for P3 (`reception`, `fleet/badges`).
pub const TOPIC_REGISTRY: &[TopicSpec] = &[
    TopicSpec {
        name: "lattice://spine",
        producer: "probes + receipt-chain head + attention counts + session identity",
        sole_consumer: "glass-spine",
        cadence_ms: Some(2000),
        minted_by: "T1.1",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://navigator",
        producer: "bays rollup + seats lattice-wide",
        sole_consumer: "lattice-navigator",
        cadence_ms: Some(2000),
        minted_by: "T1.1",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://command/fleet_vitals",
        producer: "service dot row + breaker triple + worst-3 latencies",
        sole_consumer: "Command Glass fleet_vitals",
        cadence_ms: Some(5000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://command/dispatch_queue",
        producer: "depth, oldest age, last 5 dispatches",
        sole_consumer: "Command Glass dispatch_queue",
        cadence_ms: Some(2000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://command/campaigns",
        producer: "campaigns/leases (KV read-only), arming-key states, fiber head",
        sole_consumer: "Command Glass campaigns",
        cadence_ms: Some(10_000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://command/attention_inbox",
        producer: "top-5 attention items (derived from probe/staleness classes)",
        sole_consumer: "Command Glass attention_inbox",
        cadence_ms: Some(2000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://command/token_burn",
        producer: "per-wing spend sparkline (honest-degraded when no source)",
        sole_consumer: "Command Glass token_burn",
        cadence_ms: Some(30_000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://dev/repo_state",
        producer: "repo · branch · dirty ± ahead/behind both remotes",
        sole_consumer: "Dev Glass repo_state",
        cadence_ms: Some(5000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://dev/gate",
        producer: "4-stage gate receipts + last receipt id + age",
        sole_consumer: "Dev Glass gate",
        cadence_ms: None,
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://dev/build_stream",
        producer: "bacon/cargo summary + error count + build-time sparkline",
        sole_consumer: "Dev Glass build_stream",
        cadence_ms: None,
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://dev/diff_pulse",
        producer: "files touched, +/- lines, test-count delta",
        sole_consumer: "Dev Glass diff_pulse",
        cadence_ms: Some(10_000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://dev/loom_seats",
        producer: "looms seated in bay (empty-honest until P2 engine)",
        sole_consumer: "Dev Glass loom_seats",
        cadence_ms: Some(2000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://fleet/seats",
        producer: "per-seat rows: name · state glyph · task · wait · heartbeat age",
        sole_consumer: "Fleet Glass seats",
        cadence_ms: Some(2000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://fleet/wing_tasks",
        producer: "assigned/queued/done + oldest blocked age",
        sole_consumer: "Fleet Glass wing_tasks",
        cadence_ms: Some(5000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://fleet/outputs_digest",
        producer: "last meaningful output line per seat (readback-sourced)",
        sole_consumer: "Fleet Glass outputs_digest",
        cadence_ms: Some(5000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://fleet/seat_models",
        producer: "actuator model/provider + cost rate (honest-degraded stub)",
        sole_consumer: "Fleet Glass seat_models",
        cadence_ms: Some(30_000),
        minted_by: "T1.4",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://mirror/stellar-bee",
        producer: "read-only afferent mirror of the parent habitat session",
        sole_consumer: "daemon-internal (density gauge) + Spine SESSION line",
        cadence_ms: Some(5000),
        minted_by: "T1.7",
        reserved: false,
    },
    TopicSpec {
        name: "lattice://reception",
        producer: "R-11/NA-1 afferent topic",
        sole_consumer: "(reserved)",
        cadence_ms: None,
        minted_by: "P3/T3.6",
        reserved: true,
    },
    TopicSpec {
        name: "lattice://fleet/badges",
        producer: "tab-bar badge feed (spike truth d proves the path)",
        sole_consumer: "tab-bar",
        cadence_ms: None,
        minted_by: "P3/T3.3",
        reserved: true,
    },
];

/// Looks up a [`TopicSpec`] by its exact wire name, active or reserved.
#[must_use]
pub fn find_topic(name: &str) -> Option<&'static TopicSpec> {
    TOPIC_REGISTRY.iter().find(|spec| spec.name == name)
}

/// Returns `true` if `name` is any row of [`TOPIC_REGISTRY`] (active or
/// reserved).
#[must_use]
pub fn is_registered_topic(name: &str) -> bool {
    find_topic(name).is_some()
}

/// Iterates the registry rows that are minted (not reserved for a later
/// phase).
pub fn active_topics() -> impl Iterator<Item = &'static TopicSpec> {
    TOPIC_REGISTRY.iter().filter(|spec| !spec.reserved)
}

/// Iterates the registry rows reserved for a later phase.
pub fn reserved_topics() -> impl Iterator<Item = &'static TopicSpec> {
    TOPIC_REGISTRY.iter().filter(|spec| spec.reserved)
}

/// Classifies the effective [`FrameState`] of a frame aged `age_ms`
/// milliseconds since its last publish, given the producer's most recently
/// reported state.
///
/// Staleness always wins: once a topic has gone silent past `3 *
/// cadence_ms` its effective state becomes [`FrameState::Stale`] regardless
/// of what the producer last reported (`TAB_TOPOLOGY_AND_GLASS.md` §3,
/// `shortcut-over-ground-truth` scar). Event-driven topics (`cadence_ms ==
/// None`) have no periodic ceiling, so the reported state stands.
#[must_use]
pub fn classify_age(spec: &TopicSpec, age_ms: u64, reported: FrameState) -> FrameState {
    match spec.staleness_threshold_ms() {
        Some(threshold) if age_ms > threshold => FrameState::Stale,
        _ => reported,
    }
}

/// A malformed topic reference or topic-frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopicError {
    /// `name` does not match any row of [`TOPIC_REGISTRY`].
    UnknownTopic(String),
    /// `name` names a reserved (not-yet-minted) row.
    ReservedTopic(String),
    /// An [`ll_protocol::Event`] did not carry the nested
    /// `{state, age_ms, data}` payload shape [`TopicFrame::to_event`] emits.
    MalformedPayload(String),
}

impl core::fmt::Display for TopicError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TopicError::UnknownTopic(name) => write!(f, "unknown topic '{name}'"),
            TopicError::ReservedTopic(name) => {
                write!(f, "topic '{name}' is reserved and not minted at this phase")
            }
            TopicError::MalformedPayload(reason) => {
                write!(f, "malformed topic frame payload: {reason}")
            }
        }
    }
}

impl std::error::Error for TopicError {}

/// A versioned daemon topic frame: `{topic, sequence, age_ms, state,
/// payload}`. Wraps (does not fork) the [`ll_protocol::Event`] wire shape —
/// see [`TopicFrame::to_event`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopicFrame {
    /// The wire topic name (must be a registered, non-reserved row).
    pub topic: String,
    /// Monotonically increasing per-topic sequence number.
    pub sequence: u64,
    /// Milliseconds since this frame was last (re)published.
    pub age_ms: u64,
    /// The frame's effective delivery/freshness state.
    pub state: FrameState,
    /// The topic-specific JSON body.
    pub payload: Value,
}

impl TopicFrame {
    /// Builds a new topic frame, validating `topic` against
    /// [`TOPIC_REGISTRY`].
    ///
    /// # Errors
    ///
    /// Returns [`TopicError::UnknownTopic`] if `topic` is not registered, or
    /// [`TopicError::ReservedTopic`] if it names a reserved row.
    pub fn new(
        topic: impl Into<String>,
        sequence: u64,
        age_ms: u64,
        state: FrameState,
        payload: Value,
    ) -> Result<Self, TopicError> {
        let topic = topic.into();
        match find_topic(&topic) {
            None => Err(TopicError::UnknownTopic(topic)),
            Some(spec) if spec.reserved => Err(TopicError::ReservedTopic(topic)),
            Some(_) => Ok(Self {
                topic,
                sequence,
                age_ms,
                state,
                payload,
            }),
        }
    }

    /// Converts this frame into the wire-level [`ll_protocol::Event`],
    /// nesting `state`/`age_ms`/`data` inside `payload` so the top-level
    /// shape stays exactly `{topic, sequence, payload}` — the Event type is
    /// consumed, never forked.
    #[must_use]
    pub fn to_event(&self) -> Event {
        Event::new(
            self.topic.clone(),
            self.sequence,
            json!({
                "state": self.state.wire_name(),
                "age_ms": self.age_ms,
                "data": self.payload.clone(),
            }),
        )
    }

    /// Reconstructs a [`TopicFrame`] from an [`ll_protocol::Event`] built by
    /// [`TopicFrame::to_event`].
    ///
    /// # Errors
    ///
    /// Returns [`TopicError::UnknownTopic`]/[`TopicError::ReservedTopic`] if
    /// the event's topic fails registry validation, or
    /// [`TopicError::MalformedPayload`] if `event.payload` does not carry
    /// the expected nested shape.
    pub fn from_event(event: &Event) -> Result<Self, TopicError> {
        let object = event.payload.as_object().ok_or_else(|| {
            TopicError::MalformedPayload("payload is not a JSON object".to_owned())
        })?;
        let state_name = object
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| TopicError::MalformedPayload("missing 'state' field".to_owned()))?;
        let state = match state_name {
            "live" => FrameState::Live,
            "degraded" => FrameState::Degraded,
            "down" => FrameState::Down,
            "stale" => FrameState::Stale,
            other => {
                return Err(TopicError::MalformedPayload(format!(
                    "unknown state '{other}'"
                )))
            }
        };
        let age_ms = object
            .get("age_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| TopicError::MalformedPayload("missing 'age_ms' field".to_owned()))?;
        let data = object
            .get("data")
            .cloned()
            .ok_or_else(|| TopicError::MalformedPayload("missing 'data' field".to_owned()))?;
        Self::new(event.topic.clone(), event.sequence, age_ms, state, data)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        active_topics, classify_age, find_topic, is_registered_topic, reserved_topics,
        FrameState, TopicError, TopicFrame, TOPIC_REGISTRY,
    };
    use ll_protocol::Event;
    use serde_json::json;

    #[test]
    fn registry_has_seventeen_active_and_two_reserved_rows() {
        assert_eq!(active_topics().count(), 17);
        assert_eq!(reserved_topics().count(), 2);
        assert_eq!(TOPIC_REGISTRY.len(), 19);
    }

    #[test]
    fn registry_names_are_pairwise_unique() {
        let mut names: Vec<&str> = TOPIC_REGISTRY.iter().map(|spec| spec.name).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before, "duplicate topic name in the registry");
    }

    #[test]
    fn every_active_topic_name_starts_with_lattice_scheme() {
        for spec in active_topics() {
            assert!(
                spec.name.starts_with("lattice://"),
                "{} missing lattice:// scheme",
                spec.name
            );
        }
    }

    #[test]
    fn find_topic_locates_spine() {
        let spec = find_topic("lattice://spine").expect("spine is registered");
        assert_eq!(spec.sole_consumer, "glass-spine");
        assert_eq!(spec.cadence_ms, Some(2000));
    }

    #[test]
    fn find_topic_returns_none_for_unknown_name() {
        assert!(find_topic("lattice://not-a-real-topic").is_none());
    }

    #[test]
    fn is_registered_topic_true_for_reserved_row() {
        // Reserved rows ARE registered (so lookups can explain "reserved,
        // not yet minted" rather than "unknown") — only frame construction
        // refuses them.
        assert!(is_registered_topic("lattice://reception"));
    }

    #[test]
    fn is_registered_topic_false_for_unknown_name() {
        assert!(!is_registered_topic("lattice://bogus"));
    }

    #[test]
    fn reserved_rows_are_reception_and_fleet_badges() {
        let names: Vec<&str> = reserved_topics().map(|spec| spec.name).collect();
        assert_eq!(names, vec!["lattice://reception", "lattice://fleet/badges"]);
    }

    #[test]
    fn staleness_threshold_is_three_times_cadence() {
        let spec = find_topic("lattice://command/fleet_vitals").expect("registered");
        assert_eq!(spec.staleness_threshold_ms(), Some(15_000));
    }

    #[test]
    fn staleness_threshold_is_none_for_event_driven_topic() {
        let spec = find_topic("lattice://dev/gate").expect("registered");
        assert_eq!(spec.cadence_ms, None);
        assert_eq!(spec.staleness_threshold_ms(), None);
    }

    #[test]
    fn classify_age_stays_reported_state_below_threshold() {
        let spec = find_topic("lattice://spine").expect("registered");
        let result = classify_age(spec, 1000, FrameState::Live);
        assert_eq!(result, FrameState::Live);
    }

    #[test]
    fn classify_age_becomes_stale_above_threshold() {
        let spec = find_topic("lattice://spine").expect("registered");
        // threshold = 3 * 2000 = 6000
        let result = classify_age(spec, 6001, FrameState::Live);
        assert_eq!(result, FrameState::Stale);
    }

    #[test]
    fn classify_age_stale_overrides_a_previously_healthy_report() {
        let spec = find_topic("lattice://command/campaigns").expect("registered");
        let result = classify_age(spec, 999_999, FrameState::Degraded);
        assert_eq!(result, FrameState::Stale, "staleness always wins");
    }

    #[test]
    fn classify_age_never_stale_for_event_driven_topic_regardless_of_age() {
        let spec = find_topic("lattice://dev/build_stream").expect("registered");
        let result = classify_age(spec, u64::MAX, FrameState::Live);
        assert_eq!(result, FrameState::Live);
    }

    #[test]
    fn classify_age_exactly_at_threshold_is_not_yet_stale() {
        let spec = find_topic("lattice://spine").expect("registered");
        let result = classify_age(spec, 6000, FrameState::Live);
        assert_eq!(result, FrameState::Live, "boundary is exclusive: > not >=");
    }

    #[test]
    fn frame_state_renders_green_only_for_live() {
        assert!(FrameState::Live.renders_green());
        assert!(!FrameState::Degraded.renders_green());
        assert!(!FrameState::Down.renders_green());
        assert!(!FrameState::Stale.renders_green());
    }

    #[test]
    fn frame_state_wire_names_are_lowercase_snake_case() {
        assert_eq!(FrameState::Live.wire_name(), "live");
        assert_eq!(FrameState::Degraded.wire_name(), "degraded");
        assert_eq!(FrameState::Down.wire_name(), "down");
        assert_eq!(FrameState::Stale.wire_name(), "stale");
    }

    #[test]
    fn topic_frame_new_accepts_a_registered_active_topic() {
        let frame = TopicFrame::new(
            "lattice://spine",
            1,
            0,
            FrameState::Live,
            json!({"r": 0.83}),
        )
        .expect("spine is active");
        assert_eq!(frame.topic, "lattice://spine");
        assert_eq!(frame.sequence, 1);
    }

    #[test]
    fn topic_frame_new_rejects_unknown_topic() {
        let err = TopicFrame::new("lattice://nope", 1, 0, FrameState::Live, json!(null))
            .expect_err("unknown topic must be rejected");
        assert_eq!(err, TopicError::UnknownTopic("lattice://nope".to_owned()));
    }

    #[test]
    fn topic_frame_new_rejects_reserved_topic() {
        let err = TopicFrame::new("lattice://reception", 1, 0, FrameState::Live, json!(null))
            .expect_err("reserved topic must be rejected");
        assert_eq!(
            err,
            TopicError::ReservedTopic("lattice://reception".to_owned())
        );
    }

    #[test]
    fn to_event_nests_state_age_and_data_under_payload() {
        let frame = TopicFrame::new(
            "lattice://navigator",
            7,
            1200,
            FrameState::Degraded,
            json!({"bays": 11}),
        )
        .expect("navigator is active");
        let event = frame.to_event();
        assert_eq!(event.topic, "lattice://navigator");
        assert_eq!(event.sequence, 7);
        let payload = event.payload.as_object().expect("object payload");
        assert_eq!(payload.get("state"), Some(&json!("degraded")));
        assert_eq!(payload.get("age_ms"), Some(&json!(1200)));
        assert_eq!(payload.get("data"), Some(&json!({"bays": 11})));
    }

    #[test]
    fn to_event_round_trips_through_from_event() {
        let original = TopicFrame::new(
            "lattice://dev/repo_state",
            3,
            450,
            FrameState::Live,
            json!({"branch": "main"}),
        )
        .expect("repo_state is active");
        let event = original.to_event();
        let restored = TopicFrame::from_event(&event).expect("round trips");
        assert_eq!(restored, original);
    }

    #[test]
    fn to_event_round_trips_through_json_serialization_too() {
        let original = TopicFrame::new(
            "lattice://fleet/seats",
            42,
            10,
            FrameState::Down,
            json!({"seat": "s1"}),
        )
        .expect("fleet/seats is active");
        let event = original.to_event();
        let text = serde_json::to_string(&event).expect("serializes");
        let decoded: Event = serde_json::from_str(&text).expect("deserializes");
        let restored = TopicFrame::from_event(&decoded).expect("round trips");
        assert_eq!(restored, original);
    }

    #[test]
    fn from_event_rejects_non_object_payload() {
        let event = Event::new("lattice://spine", 1, json!([1, 2, 3]));
        let err = TopicFrame::from_event(&event).expect_err("array payload is malformed");
        assert!(matches!(err, TopicError::MalformedPayload(_)));
    }

    #[test]
    fn from_event_rejects_missing_state_field() {
        let event = Event::new("lattice://spine", 1, json!({"age_ms": 0, "data": null}));
        let err = TopicFrame::from_event(&event).expect_err("missing state");
        assert!(matches!(err, TopicError::MalformedPayload(_)));
    }

    #[test]
    fn from_event_rejects_missing_age_ms_field() {
        let event = Event::new("lattice://spine", 1, json!({"state": "live", "data": null}));
        let err = TopicFrame::from_event(&event).expect_err("missing age_ms");
        assert!(matches!(err, TopicError::MalformedPayload(_)));
    }

    #[test]
    fn from_event_rejects_missing_data_field() {
        let event = Event::new("lattice://spine", 1, json!({"state": "live", "age_ms": 0}));
        let err = TopicFrame::from_event(&event).expect_err("missing data");
        assert!(matches!(err, TopicError::MalformedPayload(_)));
    }

    #[test]
    fn from_event_rejects_unknown_state_name() {
        let event = Event::new(
            "lattice://spine",
            1,
            json!({"state": "sparkly", "age_ms": 0, "data": null}),
        );
        let err = TopicFrame::from_event(&event).expect_err("unknown state name");
        assert!(matches!(err, TopicError::MalformedPayload(_)));
    }

    #[test]
    fn from_event_rejects_event_naming_a_reserved_topic() {
        let event = Event::new(
            "lattice://reception",
            1,
            json!({"state": "live", "age_ms": 0, "data": null}),
        );
        let err = TopicFrame::from_event(&event).expect_err("reserved topic must be rejected");
        assert_eq!(
            err,
            TopicError::ReservedTopic("lattice://reception".to_owned())
        );
    }

    #[test]
    fn topic_error_display_messages_are_stable() {
        assert_eq!(
            TopicError::UnknownTopic("lattice://x".to_owned()).to_string(),
            "unknown topic 'lattice://x'"
        );
        assert_eq!(
            TopicError::ReservedTopic("lattice://reception".to_owned()).to_string(),
            "topic 'lattice://reception' is reserved and not minted at this phase"
        );
        assert_eq!(
            TopicError::MalformedPayload("oops".to_owned()).to_string(),
            "malformed topic frame payload: oops"
        );
    }

    #[test]
    fn minted_by_t1_1_rows_are_spine_and_navigator_only() {
        let names: Vec<&str> = TOPIC_REGISTRY
            .iter()
            .filter(|spec| spec.minted_by == "T1.1")
            .map(|spec| spec.name)
            .collect();
        assert_eq!(names, vec!["lattice://spine", "lattice://navigator"]);
    }

    #[test]
    fn command_glass_topics_are_minted_by_t1_4() {
        let count = TOPIC_REGISTRY
            .iter()
            .filter(|spec| spec.name.starts_with("lattice://command/") && spec.minted_by == "T1.4")
            .count();
        assert_eq!(count, 5);
    }

    #[test]
    fn mirror_topic_is_minted_by_t1_7_and_not_reserved() {
        let spec = find_topic("lattice://mirror/stellar-bee").expect("registered");
        assert_eq!(spec.minted_by, "T1.7");
        assert!(!spec.reserved);
    }
}
