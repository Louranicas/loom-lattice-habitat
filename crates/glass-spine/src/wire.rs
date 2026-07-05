//! Wire decoding for the `lattice://spine` topic frame — the *one* daemon
//! topic this crate is the sole consumer of (`DESIGN_P1.md` §1 registry
//! law, one-helper-one-JSON).
//!
//! The daemon (T1.1's `ll-daemon`) pushes an [`ll_protocol::Event`] over the
//! `glass-spine` Zellij pipe, nesting `{state, age_ms, data}` inside the
//! event's `payload` field — the shared topic-frame wire convention
//! documented in `DESIGN_P1.md` §1 and implemented on the producer side by
//! `ll_daemon::topics::TopicFrame::to_event`, a crate this package never
//! depends on (the crate-DAG law keeps every WASM package isolated from
//! `ll-daemon`). This module is `glass-spine`'s own independent decoder of
//! that *documented* wire shape — it does not fork `ll-daemon`'s Rust
//! types, it decodes the same agreed-upon JSON convention from the
//! consumer's side of the fence, exactly as any two independent processes
//! sharing a wire format would.
//!
//! The `data` object's concrete shape (`session_label`, `attention`,
//! `receipt_head`, `receipt_cadence_ms`, `daemon_state`, `hint`) is this
//! fiber's (T1.3's) own design decision for the spine-specific payload — no
//! upstream fiber had frozen a concrete schema for it at the time this
//! module was authored, so it is flagged here for conductor review the same
//! way `DESIGN_P1.md` §7 flags its own open naming choices.

use serde::Deserialize;
use serde_json::Value;

use ll_core::{CoreError, ReceiptId};
use ll_glass::renderkit::{AttentionCounts, DaemonState, ReceiptHead, SpineInput};
use ll_protocol::Event;

/// The one `lattice://` topic this module is permitted to consume
/// (`DESIGN_P1.md` §1 one-helper-one-JSON law).
pub const SPINE_TOPIC: &str = "lattice://spine";

/// The Zellij pipe name the daemon pushes `lattice://spine` frames over,
/// and the name this plugin's `pipe()` handler filters on.
pub const SPINE_PIPE_NAME: &str = "glass-spine";

/// The expected push cadence (milliseconds) of the `lattice://spine` topic,
/// mirrored from the `DESIGN_P1.md` §1 registry row (`cadence_ms = 2000`).
/// This crate cannot import `ll_daemon::topics::TOPIC_REGISTRY` directly
/// (the crate-DAG law keeps WASM packages off `ll-daemon`), so this
/// constant is this module's own copy of the one number it needs from that
/// frozen spec row.
pub const SPINE_CADENCE_MS: u64 = 2000;

/// The honest-probes staleness multiplier (`DESIGN_P1.md` §1: "stale (age
/// `> 3x` cadence) never renders green"), mirrored locally for the same
/// reason as [`SPINE_CADENCE_MS`].
pub const STALE_MULTIPLIER: u64 = 3;

/// The wire-level delivery state of the `lattice://spine` topic frame
/// itself — distinct from the daemon's own self-reported connectivity (see
/// [`ReportedDaemonState`]) — decoded from the outer `payload.state` string
/// every topic frame is wrapped in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireTopicState {
    /// The topic is delivering fresh frames.
    Live,
    /// The topic is delivering, but the producer reports degradation.
    Degraded,
    /// The producer reports the topic's subject as unreachable.
    Down,
    /// The frame itself has aged past its staleness threshold.
    Stale,
}

impl WireTopicState {
    /// Parses a [`WireTopicState`] from its wire string (`"live"`,
    /// `"degraded"`, `"down"`, `"stale"` — the honest-probes-law
    /// vocabulary).
    ///
    /// # Errors
    ///
    /// Returns [`SpineWireError::UnknownWireState`] if `raw` is not one of
    /// the four recognized strings.
    pub fn parse(raw: &str) -> Result<Self, SpineWireError> {
        match raw {
            "live" => Ok(Self::Live),
            "degraded" => Ok(Self::Degraded),
            "down" => Ok(Self::Down),
            "stale" => Ok(Self::Stale),
            other => Err(SpineWireError::UnknownWireState(other.to_owned())),
        }
    }
}

/// The daemon's self-reported connectivity, as carried inside the spine
/// payload's own `data.daemon_state` field — this is a distinct axis from
/// [`WireTopicState`] (that one describes whether *this topic* is
/// delivering; this one describes what the daemon says about *itself*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedDaemonState {
    /// The daemon reports itself live.
    Live,
    /// The daemon reports itself degraded.
    Degraded,
    /// The daemon reports itself down.
    Down,
}

impl ReportedDaemonState {
    /// Parses a [`ReportedDaemonState`] from its wire string (`"live"`,
    /// `"degraded"`, `"down"`).
    ///
    /// # Errors
    ///
    /// Returns [`SpineWireError::UnknownDaemonState`] if `raw` is not one of
    /// the three recognized strings.
    pub fn parse(raw: &str) -> Result<Self, SpineWireError> {
        match raw {
            "live" => Ok(Self::Live),
            "degraded" => Ok(Self::Degraded),
            "down" => Ok(Self::Down),
            other => Err(SpineWireError::UnknownDaemonState(other.to_owned())),
        }
    }

    /// Converts this reported state into the render kit's [`DaemonState`].
    #[must_use]
    pub fn into_daemon_state(self) -> DaemonState {
        match self {
            Self::Live => DaemonState::Live,
            Self::Degraded => DaemonState::Degraded,
            Self::Down => DaemonState::Down,
        }
    }
}

/// Wire shape of the spine payload's optional `receipt_head` field.
#[derive(Debug, Clone, Deserialize)]
struct ReceiptHeadWire {
    id: String,
    age_ms: u64,
}

/// Wire shape of the spine payload's `attention` field. Every count
/// defaults to zero so a producer may omit the field entirely for a quiet
/// session.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
struct AttentionWire {
    #[serde(default)]
    critical: usize,
    #[serde(default)]
    high: usize,
    #[serde(default)]
    medium: usize,
    #[serde(default)]
    low: usize,
}

/// The `data` object nested inside the `lattice://spine` topic frame's
/// payload — this fiber's (T1.3's) design of the spine-specific wire shape.
#[derive(Debug, Clone, Deserialize)]
struct SpineData {
    session_label: String,
    #[serde(default)]
    attention: AttentionWire,
    #[serde(default)]
    receipt_head: Option<ReceiptHeadWire>,
    receipt_cadence_ms: u64,
    daemon_state: String,
    #[serde(default)]
    hint: Option<String>,
}

/// Errors decoding a `lattice://spine` wire event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpineWireError {
    /// The raw string did not parse as an [`Event`] at all.
    Json(String),
    /// The event named a topic other than [`SPINE_TOPIC`].
    WrongTopic(String),
    /// The event's `payload` did not carry the expected nested
    /// `{state, age_ms, data}` shape.
    MalformedPayload(String),
    /// The outer `payload.state` string was not a recognized
    /// [`WireTopicState`].
    UnknownWireState(String),
    /// The inner `data.daemon_state` string was not a recognized
    /// [`ReportedDaemonState`].
    UnknownDaemonState(String),
    /// The inner `data.receipt_head.id` failed [`ReceiptId`] validation.
    InvalidReceiptId(CoreError),
}

impl core::fmt::Display for SpineWireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpineWireError::Json(reason) => write!(f, "failed to parse spine event JSON: {reason}"),
            SpineWireError::WrongTopic(topic) => {
                write!(f, "event named topic '{topic}', expected '{SPINE_TOPIC}'")
            }
            SpineWireError::MalformedPayload(reason) => {
                write!(f, "malformed spine payload: {reason}")
            }
            SpineWireError::UnknownWireState(state) => {
                write!(f, "unknown wire topic state '{state}'")
            }
            SpineWireError::UnknownDaemonState(state) => {
                write!(f, "unknown reported daemon state '{state}'")
            }
            SpineWireError::InvalidReceiptId(err) => {
                write!(f, "invalid receipt id in spine payload: {err}")
            }
        }
    }
}

impl std::error::Error for SpineWireError {}

/// A successfully decoded `lattice://spine` frame: the outer sequence
/// number, the outer topic-delivery state, and the [`SpineInput`] ready to
/// hand to [`ll_glass::renderkit::render_spine`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedSpineFrame {
    /// The topic's per-frame sequence number, as reported by the daemon.
    pub sequence: u64,
    /// The outer topic-delivery state (`DESIGN_P1.md` §1: never renders
    /// green when stale).
    pub topic_state: WireTopicState,
    /// The decoded render-kit input for [`ll_glass::renderkit::render_spine`].
    pub input: SpineInput,
}

/// Decodes a raw JSON string (the payload delivered over the `glass-spine`
/// Zellij pipe) into a [`ParsedSpineFrame`].
///
/// # Errors
///
/// Returns a [`SpineWireError`] variant if the string fails to parse as an
/// [`Event`], names a topic other than [`SPINE_TOPIC`], is missing the
/// expected nested payload shape, or carries an unrecognized state string
/// or an invalid receipt id.
pub fn parse_spine_event(raw_json: &str) -> Result<ParsedSpineFrame, SpineWireError> {
    let event: Event =
        serde_json::from_str(raw_json).map_err(|err| SpineWireError::Json(err.to_string()))?;
    if event.topic != SPINE_TOPIC {
        return Err(SpineWireError::WrongTopic(event.topic));
    }
    let object = event.payload.as_object().ok_or_else(|| {
        SpineWireError::MalformedPayload("payload is not a JSON object".to_owned())
    })?;
    let state_str = object.get("state").and_then(Value::as_str).ok_or_else(|| {
        SpineWireError::MalformedPayload("missing 'state' field".to_owned())
    })?;
    let topic_state = WireTopicState::parse(state_str)?;
    let data_value = object
        .get("data")
        .cloned()
        .ok_or_else(|| SpineWireError::MalformedPayload("missing 'data' field".to_owned()))?;
    let data: SpineData = serde_json::from_value(data_value)
        .map_err(|err| SpineWireError::MalformedPayload(err.to_string()))?;

    let reported = ReportedDaemonState::parse(&data.daemon_state)?;
    let daemon = resolve_daemon_state(topic_state, reported.into_daemon_state());

    let receipt_head = match data.receipt_head {
        None => None,
        Some(wire) => {
            let id = ReceiptId::new(wire.id).map_err(SpineWireError::InvalidReceiptId)?;
            Some(ReceiptHead { id, age_ms: wire.age_ms })
        }
    };

    let input = SpineInput {
        session_label: data.session_label,
        attention: AttentionCounts {
            critical: data.attention.critical,
            high: data.attention.high,
            medium: data.attention.medium,
            low: data.attention.low,
        },
        receipt_head,
        receipt_cadence_ms: data.receipt_cadence_ms,
        daemon,
        hint: data.hint,
    };

    Ok(ParsedSpineFrame {
        sequence: event.sequence,
        topic_state,
        input,
    })
}

/// Escalation law: the outer topic-delivery state can only ever push the
/// rendered daemon state toward *greater* severity, never mask an
/// inner-reported problem the payload's own `data.daemon_state` describes.
///
/// - [`WireTopicState::Down`] or [`WireTopicState::Stale`] always resolve to
///   [`DaemonState::Down`] — if the topic itself cannot be trusted, neither
///   can whatever it last said about the daemon.
/// - [`WireTopicState::Degraded`] floors the result at
///   [`DaemonState::Degraded`], but keeps [`DaemonState::Down`] if that is
///   what the payload itself reported.
/// - [`WireTopicState::Live`] passes the reported state through unchanged.
#[must_use]
pub fn resolve_daemon_state(topic_state: WireTopicState, reported: DaemonState) -> DaemonState {
    match topic_state {
        WireTopicState::Down | WireTopicState::Stale => DaemonState::Down,
        WireTopicState::Degraded => match reported {
            DaemonState::Down => DaemonState::Down,
            DaemonState::Live | DaemonState::Degraded => DaemonState::Degraded,
        },
        WireTopicState::Live => reported,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        parse_spine_event, resolve_daemon_state, ReportedDaemonState, SpineWireError,
        WireTopicState, SPINE_CADENCE_MS, SPINE_PIPE_NAME, SPINE_TOPIC, STALE_MULTIPLIER,
    };
    use ll_glass::renderkit::DaemonState;
    use serde_json::json;

    fn healthy_event_json() -> String {
        json!({
            "topic": "lattice://spine",
            "sequence": 7,
            "payload": {
                "state": "live",
                "age_ms": 50,
                "data": {
                    "session_label": "s-1 · main",
                    "attention": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                    "receipt_head": {"id": "receipt-0001", "age_ms": 100},
                    "receipt_cadence_ms": 2000,
                    "daemon_state": "live",
                    "hint": null
                }
            }
        })
        .to_string()
    }

    #[test]
    fn spine_topic_constant_matches_registry_row() {
        assert_eq!(SPINE_TOPIC, "lattice://spine");
    }

    #[test]
    fn pipe_name_constant_is_glass_spine() {
        assert_eq!(SPINE_PIPE_NAME, "glass-spine");
    }

    #[test]
    fn cadence_constant_matches_design_p1_registry_row() {
        assert_eq!(SPINE_CADENCE_MS, 2000);
    }

    #[test]
    fn stale_multiplier_matches_honest_probes_law() {
        assert_eq!(STALE_MULTIPLIER, 3);
    }

    #[test]
    fn parses_a_healthy_event_end_to_end() {
        let frame = parse_spine_event(&healthy_event_json()).expect("valid");
        assert_eq!(frame.sequence, 7);
        assert_eq!(frame.topic_state, WireTopicState::Live);
        assert_eq!(frame.input.session_label, "s-1 · main");
        assert_eq!(frame.input.daemon, DaemonState::Live);
        assert!(frame.input.attention.is_quiet());
    }

    #[test]
    fn parses_receipt_head_id_and_age() {
        let frame = parse_spine_event(&healthy_event_json()).expect("valid");
        let head = frame.input.receipt_head.expect("present");
        assert_eq!(head.id.as_str(), "receipt-0001");
        assert_eq!(head.age_ms, 100);
    }

    #[test]
    fn missing_receipt_head_parses_to_none() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["receipt_head"] = serde_json::Value::Null;
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert!(frame.input.receipt_head.is_none());
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_spine_event("not json at all").expect_err("must fail");
        assert!(matches!(err, SpineWireError::Json(_)));
    }

    #[test]
    fn rejects_wrong_topic() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["topic"] = serde_json::Value::String("lattice://navigator".to_owned());
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert_eq!(err, SpineWireError::WrongTopic("lattice://navigator".to_owned()));
    }

    #[test]
    fn rejects_non_object_payload() {
        let value = json!({"topic": "lattice://spine", "sequence": 1, "payload": [1, 2, 3]});
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, SpineWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_missing_state_field() {
        let value = json!({
            "topic": "lattice://spine",
            "sequence": 1,
            "payload": {"age_ms": 0, "data": {}}
        });
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, SpineWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_missing_data_field() {
        let value = json!({
            "topic": "lattice://spine",
            "sequence": 1,
            "payload": {"state": "live", "age_ms": 0}
        });
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, SpineWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_data_missing_required_session_label() {
        let value = json!({
            "topic": "lattice://spine",
            "sequence": 1,
            "payload": {
                "state": "live",
                "age_ms": 0,
                "data": {"receipt_cadence_ms": 2000, "daemon_state": "live"}
            }
        });
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, SpineWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_unknown_wire_state() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["state"] = serde_json::Value::String("sparkly".to_owned());
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert_eq!(err, SpineWireError::UnknownWireState("sparkly".to_owned()));
    }

    #[test]
    fn rejects_unknown_daemon_state() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["daemon_state"] = serde_json::Value::String("orbiting".to_owned());
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert_eq!(err, SpineWireError::UnknownDaemonState("orbiting".to_owned()));
    }

    #[test]
    fn rejects_invalid_receipt_id() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["receipt_head"]["id"] = serde_json::Value::String(String::new());
        let err = parse_spine_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, SpineWireError::InvalidReceiptId(_)));
    }

    #[test]
    fn attention_counts_pass_through_nonzero() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["attention"] =
            json!({"critical": 1, "high": 2, "medium": 3, "low": 4});
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.input.attention.critical, 1);
        assert_eq!(frame.input.attention.high, 2);
        assert_eq!(frame.input.attention.medium, 3);
        assert_eq!(frame.input.attention.low, 4);
    }

    #[test]
    fn missing_attention_object_defaults_to_quiet() {
        let value = json!({
            "topic": "lattice://spine",
            "sequence": 1,
            "payload": {
                "state": "live",
                "age_ms": 0,
                "data": {
                    "session_label": "s",
                    "receipt_cadence_ms": 2000,
                    "daemon_state": "live"
                }
            }
        });
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert!(frame.input.attention.is_quiet());
    }

    #[test]
    fn hint_passes_through_when_present() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["hint"] = serde_json::Value::String("→ Alt+4".to_owned());
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.input.hint, Some("→ Alt+4".to_owned()));
    }

    #[test]
    fn missing_hint_field_defaults_to_none() {
        let value = json!({
            "topic": "lattice://spine",
            "sequence": 1,
            "payload": {
                "state": "live",
                "age_ms": 0,
                "data": {
                    "session_label": "s",
                    "receipt_cadence_ms": 2000,
                    "daemon_state": "live"
                }
            }
        });
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert!(frame.input.hint.is_none());
    }

    #[test]
    fn wire_topic_state_parses_all_four_variants() {
        assert_eq!(WireTopicState::parse("live").expect("valid"), WireTopicState::Live);
        assert_eq!(WireTopicState::parse("degraded").expect("valid"), WireTopicState::Degraded);
        assert_eq!(WireTopicState::parse("down").expect("valid"), WireTopicState::Down);
        assert_eq!(WireTopicState::parse("stale").expect("valid"), WireTopicState::Stale);
    }

    #[test]
    fn wire_topic_state_parse_rejects_unknown() {
        let err = WireTopicState::parse("nonsense").expect_err("must fail");
        assert_eq!(err, SpineWireError::UnknownWireState("nonsense".to_owned()));
    }

    #[test]
    fn reported_daemon_state_parses_all_three_variants() {
        assert_eq!(ReportedDaemonState::parse("live").expect("valid"), ReportedDaemonState::Live);
        assert_eq!(
            ReportedDaemonState::parse("degraded").expect("valid"),
            ReportedDaemonState::Degraded
        );
        assert_eq!(ReportedDaemonState::parse("down").expect("valid"), ReportedDaemonState::Down);
    }

    #[test]
    fn reported_daemon_state_parse_rejects_unknown() {
        let err = ReportedDaemonState::parse("nonsense").expect_err("must fail");
        assert_eq!(err, SpineWireError::UnknownDaemonState("nonsense".to_owned()));
    }

    #[test]
    fn reported_daemon_state_maps_onto_render_kit_daemon_state() {
        assert_eq!(ReportedDaemonState::Live.into_daemon_state(), DaemonState::Live);
        assert_eq!(ReportedDaemonState::Degraded.into_daemon_state(), DaemonState::Degraded);
        assert_eq!(ReportedDaemonState::Down.into_daemon_state(), DaemonState::Down);
    }

    #[test]
    fn resolve_live_topic_passes_reported_state_through() {
        assert_eq!(resolve_daemon_state(WireTopicState::Live, DaemonState::Live), DaemonState::Live);
        assert_eq!(
            resolve_daemon_state(WireTopicState::Live, DaemonState::Degraded),
            DaemonState::Degraded
        );
        assert_eq!(resolve_daemon_state(WireTopicState::Live, DaemonState::Down), DaemonState::Down);
    }

    #[test]
    fn resolve_degraded_topic_floors_a_live_report_at_degraded() {
        assert_eq!(
            resolve_daemon_state(WireTopicState::Degraded, DaemonState::Live),
            DaemonState::Degraded
        );
    }

    #[test]
    fn resolve_degraded_topic_keeps_a_down_report_down() {
        assert_eq!(
            resolve_daemon_state(WireTopicState::Degraded, DaemonState::Down),
            DaemonState::Down
        );
    }

    #[test]
    fn resolve_down_topic_always_forces_down_regardless_of_report() {
        assert_eq!(resolve_daemon_state(WireTopicState::Down, DaemonState::Live), DaemonState::Down);
        assert_eq!(
            resolve_daemon_state(WireTopicState::Down, DaemonState::Degraded),
            DaemonState::Down
        );
    }

    #[test]
    fn resolve_stale_topic_always_forces_down() {
        assert_eq!(resolve_daemon_state(WireTopicState::Stale, DaemonState::Live), DaemonState::Down);
    }

    #[test]
    fn full_frame_round_trips_sequence_number() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["sequence"] = json!(42);
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.sequence, 42);
    }

    #[test]
    fn degraded_topic_state_escalates_a_live_report_in_the_full_pipeline() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["state"] = serde_json::Value::String("degraded".to_owned());
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.input.daemon, DaemonState::Degraded);
    }

    #[test]
    fn down_topic_state_forces_daemon_down_even_with_live_report_in_full_pipeline() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["state"] = serde_json::Value::String("down".to_owned());
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.input.daemon, DaemonState::Down);
    }

    #[test]
    fn spine_wire_error_display_messages_name_the_offending_value() {
        assert!(SpineWireError::WrongTopic("x".to_owned()).to_string().contains('x'));
        assert!(SpineWireError::UnknownWireState("y".to_owned()).to_string().contains('y'));
        assert!(SpineWireError::UnknownDaemonState("z".to_owned()).to_string().contains('z'));
        assert!(SpineWireError::MalformedPayload("boom".to_owned()).to_string().contains("boom"));
        assert!(SpineWireError::Json("oops".to_owned()).to_string().contains("oops"));
    }

    #[test]
    fn spine_wire_error_variants_are_distinguishable_by_equality() {
        let a = SpineWireError::WrongTopic("x".to_owned());
        let b = SpineWireError::WrongTopic("x".to_owned());
        let c = SpineWireError::WrongTopic("y".to_owned());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn empty_session_label_is_still_accepted_by_the_wire_decoder() {
        // The wire decoder itself does not enforce non-empty session
        // labels (that would be a render-kit/UI concern, not a wire
        // validity concern) — this test pins that intentional looseness
        // rather than assuming it.
        let value = json!({
            "topic": "lattice://spine",
            "sequence": 1,
            "payload": {
                "state": "live",
                "age_ms": 0,
                "data": {
                    "session_label": "",
                    "receipt_cadence_ms": 2000,
                    "daemon_state": "live"
                }
            }
        });
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.input.session_label, "");
    }

    #[test]
    fn zero_receipt_cadence_is_accepted_and_passed_through() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["receipt_cadence_ms"] = json!(0);
        let frame = parse_spine_event(&value.to_string()).expect("valid");
        assert_eq!(frame.input.receipt_cadence_ms, 0);
    }
}
