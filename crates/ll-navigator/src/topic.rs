//! The `lattice://navigator` topic frame shape (`DESIGN_P1.md` §1 registry
//! row: `"bays rollup + seats lattice-wide (BAYS/LOOMS sections, counts,
//! attention classes) | lattice-navigator WASM | 2s push | T1.1 (shape from
//! T1.6)"`). This module is the *consumer*-side decoder of that wire shape
//! over an [`ll_protocol::Event`] — it does not fork `ll-daemon`'s Rust
//! types, exactly the stance `glass-spine::wire` takes for
//! `lattice://spine` (`DESIGN_P1.md` T1.3): two independent processes
//! sharing a documented JSON convention, not a shared Rust type.
//!
//! `ll-navigator` mints this shape (T1.6); `ll-daemon` (T1.1) is
//! responsible for actually *populating* it from live bay/seat state. The
//! per-bay rollup is **not** trusted from the wire pre-computed — each
//! `BayWire.member_states` entry is decoded into an [`AttentionClass`] and
//! [`crate::sections::rollup`] (the property-tested law) is applied here,
//! so a wire producer cannot silently disagree with the rollup law.

use std::fmt;

use serde::Deserialize;
use serde_json::Value;

use ll_core::{BayId, CoreError, LoomId};
use ll_protocol::Event;

use crate::sections::{
    rollup, AttentionClass, AttentionClassParseError, AttentionCounts, BayPosition,
    BayPositionError, BayRow, BaysSection, LoomRow, LoomsSection,
};

/// The one `lattice://` topic this module is permitted to consume
/// (`DESIGN_P1.md` §1 one-helper-one-JSON law).
pub const NAVIGATOR_TOPIC: &str = "lattice://navigator";

/// The Zellij pipe name the daemon pushes `lattice://navigator` frames
/// over, and the name `lattice-navigator`'s `pipe()` handler filters on.
pub const NAVIGATOR_PIPE_NAME: &str = "lattice-navigator";

/// The expected push cadence (milliseconds) of the `lattice://navigator`
/// topic (`DESIGN_P1.md` §1 registry row: `cadence_ms = 2000`).
pub const NAVIGATOR_CADENCE_MS: u64 = 2000;

/// The honest-probes staleness multiplier (`DESIGN_P1.md` §1: "stale (age
/// `> 3x` cadence) never renders green"), mirrored locally the same way
/// `glass-spine::wire::STALE_MULTIPLIER` mirrors it — this crate cannot
/// depend on `ll-daemon`/`ll-glass` (crate-DAG law), so it keeps its own
/// copy of the one number it needs.
pub const STALE_MULTIPLIER: u64 = 3;

/// The wire-level delivery state of the `lattice://navigator` topic frame
/// itself — distinct from any individual row's own [`AttentionClass`].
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
    /// `"degraded"`, `"down"`, `"stale"`).
    ///
    /// # Errors
    ///
    /// Returns [`NavigatorWireError::UnknownWireState`] if `raw` is not one
    /// of the four recognized strings.
    pub fn parse(raw: &str) -> Result<Self, NavigatorWireError> {
        match raw {
            "live" => Ok(Self::Live),
            "degraded" => Ok(Self::Degraded),
            "down" => Ok(Self::Down),
            "stale" => Ok(Self::Stale),
            other => Err(NavigatorWireError::UnknownWireState(other.to_owned())),
        }
    }
}

/// Wire shape of one `data.bays[]` entry.
#[derive(Debug, Clone, Deserialize)]
struct BayWire {
    id: String,
    position: u8,
    name: String,
    #[serde(default)]
    member_states: Vec<String>,
    #[serde(default)]
    context_line: String,
    #[serde(default)]
    is_current: bool,
}

/// Wire shape of one `data.looms[]` entry.
#[derive(Debug, Clone, Deserialize)]
struct LoomWire {
    id: String,
    name: String,
    state: String,
    actuator: String,
    #[serde(default)]
    bay_position: Option<u8>,
}

/// Wire shape of the navigator payload's `data` object.
#[derive(Debug, Clone, Default, Deserialize)]
struct NavigatorDataWire {
    #[serde(default)]
    bays: Vec<BayWire>,
    #[serde(default)]
    looms: Vec<LoomWire>,
}

/// Errors decoding a `lattice://navigator` wire event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NavigatorWireError {
    /// The raw string did not parse as an [`Event`] at all.
    Json(String),
    /// The event named a topic other than [`NAVIGATOR_TOPIC`].
    WrongTopic(String),
    /// The event's `payload` did not carry the expected nested
    /// `{state, age_ms, data}` shape.
    MalformedPayload(String),
    /// The outer `payload.state` string was not a recognized
    /// [`WireTopicState`].
    UnknownWireState(String),
    /// A bay entry's `id` failed [`BayId`] validation.
    InvalidBayId(CoreError),
    /// A bay entry's `position` was outside `1..=11`.
    InvalidBayPosition(BayPositionError),
    /// A bay or loom entry's state string failed [`AttentionClass`] parsing.
    InvalidAttentionClass(AttentionClassParseError),
    /// A loom entry's `id` failed [`LoomId`] validation.
    InvalidLoomId(CoreError),
}

impl fmt::Display for NavigatorWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(reason) => write!(f, "failed to parse navigator event JSON: {reason}"),
            Self::WrongTopic(topic) => {
                write!(f, "event named topic '{topic}', expected '{NAVIGATOR_TOPIC}'")
            }
            Self::MalformedPayload(reason) => write!(f, "malformed navigator payload: {reason}"),
            Self::UnknownWireState(state) => write!(f, "unknown wire topic state '{state}'"),
            Self::InvalidBayId(err) => write!(f, "invalid bay id in navigator payload: {err}"),
            Self::InvalidBayPosition(err) => {
                write!(f, "invalid bay position in navigator payload: {err}")
            }
            Self::InvalidAttentionClass(err) => {
                write!(f, "invalid attention class in navigator payload: {err}")
            }
            Self::InvalidLoomId(err) => write!(f, "invalid loom id in navigator payload: {err}"),
        }
    }
}

impl std::error::Error for NavigatorWireError {}

/// A successfully decoded `lattice://navigator` frame: the outer sequence
/// number, the outer topic-delivery state, and the fully-built
/// [`BaysSection`]/[`LoomsSection`] model ready for the Sidebar rail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNavigatorFrame {
    /// The topic's per-frame sequence number, as reported by the daemon.
    pub sequence: u64,
    /// The outer topic-delivery state (`DESIGN_P1.md` §1: never renders
    /// green when stale).
    pub topic_state: WireTopicState,
    /// The decoded BAYS section.
    pub bays: BaysSection,
    /// The decoded LOOMS section.
    pub looms: LoomsSection,
}

impl ParsedNavigatorFrame {
    /// Returns `true` if both sections are quiet — the "healthy =
    /// quiet-dark" property (`DESIGN_P1.md` T1.6 acceptance).
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.bays.is_quiet() && self.looms.is_quiet()
    }
}

/// Decodes a raw JSON string (the payload delivered over the
/// `lattice-navigator` Zellij pipe) into a [`ParsedNavigatorFrame`].
///
/// # Errors
///
/// Returns a [`NavigatorWireError`] variant if the string fails to parse as
/// an [`Event`], names a topic other than [`NAVIGATOR_TOPIC`], is missing
/// the expected nested payload shape, or carries an unrecognized state
/// string, out-of-range bay position, unrecognized attention class, or
/// invalid typed identifier anywhere in the `bays`/`looms` arrays.
pub fn parse_navigator_event(raw_json: &str) -> Result<ParsedNavigatorFrame, NavigatorWireError> {
    let event: Event =
        serde_json::from_str(raw_json).map_err(|err| NavigatorWireError::Json(err.to_string()))?;
    if event.topic != NAVIGATOR_TOPIC {
        return Err(NavigatorWireError::WrongTopic(event.topic));
    }
    let object = event
        .payload
        .as_object()
        .ok_or_else(|| NavigatorWireError::MalformedPayload("payload is not a JSON object".to_owned()))?;
    let state_str = object
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| NavigatorWireError::MalformedPayload("missing 'state' field".to_owned()))?;
    let topic_state = WireTopicState::parse(state_str)?;
    let data_value = object
        .get("data")
        .cloned()
        .ok_or_else(|| NavigatorWireError::MalformedPayload("missing 'data' field".to_owned()))?;
    let data: NavigatorDataWire = serde_json::from_value(data_value)
        .map_err(|err| NavigatorWireError::MalformedPayload(err.to_string()))?;

    let bays = decode_bays(data.bays)?;
    let looms = decode_looms(data.looms)?;

    Ok(ParsedNavigatorFrame {
        sequence: event.sequence,
        topic_state,
        bays: BaysSection::new(bays),
        looms: LoomsSection::new(looms),
    })
}

/// Decodes the wire `bays[]` array into [`BayRow`]s, computing each row's
/// rollup from its own `member_states` via [`crate::sections::rollup`].
fn decode_bays(wire_bays: Vec<BayWire>) -> Result<Vec<BayRow>, NavigatorWireError> {
    let mut rows = Vec::with_capacity(wire_bays.len());
    for bay in wire_bays {
        let bay_id = BayId::new(bay.id).map_err(NavigatorWireError::InvalidBayId)?;
        let position = BayPosition::new(bay.position).map_err(NavigatorWireError::InvalidBayPosition)?;
        let mut members = Vec::with_capacity(bay.member_states.len());
        for raw_state in &bay.member_states {
            let class = AttentionClass::parse(raw_state).map_err(NavigatorWireError::InvalidAttentionClass)?;
            members.push(class);
        }
        let counts = AttentionCounts::from_members(&members);
        let bay_rollup = rollup(&members);
        rows.push(BayRow::new(bay_id, position, bay.name, bay_rollup, bay.context_line, counts, bay.is_current));
    }
    Ok(rows)
}

/// Decodes the wire `looms[]` array into [`LoomRow`]s.
fn decode_looms(wire_looms: Vec<LoomWire>) -> Result<Vec<LoomRow>, NavigatorWireError> {
    let mut rows = Vec::with_capacity(wire_looms.len());
    for loom in wire_looms {
        let loom_id = LoomId::new(loom.id).map_err(NavigatorWireError::InvalidLoomId)?;
        let state = AttentionClass::parse(&loom.state).map_err(NavigatorWireError::InvalidAttentionClass)?;
        let bay_position = loom
            .bay_position
            .map(BayPosition::new)
            .transpose()
            .map_err(NavigatorWireError::InvalidBayPosition)?;
        rows.push(LoomRow::new(loom_id, loom.name, state, loom.actuator, bay_position));
    }
    Ok(rows)
}

#[cfg(test)]
mod sidebar_tests {
    use super::{parse_navigator_event, NavigatorWireError, WireTopicState, NAVIGATOR_CADENCE_MS, NAVIGATOR_PIPE_NAME, NAVIGATOR_TOPIC, STALE_MULTIPLIER};
    use crate::sections::{AttentionClass, BayPosition};
    use serde_json::json;

    fn healthy_event_json() -> String {
        json!({
            "topic": "lattice://navigator",
            "sequence": 3,
            "payload": {
                "state": "live",
                "age_ms": 100,
                "data": {
                    "bays": [
                        {
                            "id": "bay-orchestrator",
                            "position": 1,
                            "name": "orchestrator",
                            "member_states": ["idle", "working"],
                            "context_line": "main",
                            "is_current": true
                        },
                        {
                            "id": "bay-fleet-alpha",
                            "position": 5,
                            "name": "fleet-alpha",
                            "member_states": ["blocked", "working"],
                            "context_line": "3 tasks",
                            "is_current": false
                        }
                    ],
                    "looms": [
                        {
                            "id": "loom-llm-proxy",
                            "name": "llm-proxy",
                            "state": "blocked",
                            "actuator": "claude",
                            "bay_position": 5
                        }
                    ]
                }
            }
        })
        .to_string()
    }

    #[test]
    fn navigator_topic_constant_matches_registry_row() {
        assert_eq!(NAVIGATOR_TOPIC, "lattice://navigator");
    }

    #[test]
    fn pipe_name_constant_is_lattice_navigator() {
        assert_eq!(NAVIGATOR_PIPE_NAME, "lattice-navigator");
    }

    #[test]
    fn cadence_constant_matches_design_p1_registry_row() {
        assert_eq!(NAVIGATOR_CADENCE_MS, 2000);
    }

    #[test]
    fn stale_multiplier_matches_honest_probes_law() {
        assert_eq!(STALE_MULTIPLIER, 3);
    }

    #[test]
    fn parses_a_healthy_event_end_to_end() {
        let frame = parse_navigator_event(&healthy_event_json()).expect("valid");
        assert_eq!(frame.sequence, 3);
        assert_eq!(frame.topic_state, WireTopicState::Live);
        assert_eq!(frame.bays.rows.len(), 2);
        assert_eq!(frame.looms.rows.len(), 1);
    }

    #[test]
    fn bay_rollup_is_computed_from_member_states_not_trusted_precomputed() {
        let frame = parse_navigator_event(&healthy_event_json()).expect("valid");
        // orchestrator: [idle, working] -> rollup is Working (higher priority).
        assert_eq!(frame.bays.rows[0].rollup, AttentionClass::Working);
        // fleet-alpha: [blocked, working] -> rollup is Blocked.
        assert_eq!(frame.bays.rows[1].rollup, AttentionClass::Blocked);
    }

    #[test]
    fn bay_counts_reflect_member_state_tally() {
        let frame = parse_navigator_event(&healthy_event_json()).expect("valid");
        assert_eq!(frame.bays.rows[1].counts.blocked, 1);
        assert_eq!(frame.bays.rows[1].counts.working, 1);
    }

    #[test]
    fn current_bay_flag_round_trips() {
        let frame = parse_navigator_event(&healthy_event_json()).expect("valid");
        assert!(frame.bays.rows[0].is_current);
        assert!(!frame.bays.rows[1].is_current);
    }

    #[test]
    fn loom_bay_position_decodes_when_present() {
        let frame = parse_navigator_event(&healthy_event_json()).expect("valid");
        assert_eq!(frame.looms.rows[0].bay_position.map(BayPosition::get), Some(5));
    }

    #[test]
    fn missing_bays_and_looms_arrays_default_to_empty() {
        let value = json!({
            "topic": "lattice://navigator",
            "sequence": 1,
            "payload": {"state": "live", "age_ms": 0, "data": {}}
        });
        let frame = parse_navigator_event(&value.to_string()).expect("valid");
        assert!(frame.bays.rows.is_empty());
        assert!(frame.looms.rows.is_empty());
        assert!(frame.is_quiet());
    }

    #[test]
    fn is_quiet_true_for_an_all_idle_all_working_frame() {
        let frame = parse_navigator_event(&healthy_event_json()).expect("valid");
        // fleet-alpha has a blocked member, so the full fixture is not quiet;
        // build a quiet variant to test the positive case explicitly.
        assert!(!frame.is_quiet());
        let mut quiet_value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        quiet_value["payload"]["data"]["bays"][1]["member_states"] = json!(["working"]);
        quiet_value["payload"]["data"]["looms"][0]["state"] = json!("working");
        let quiet_frame = parse_navigator_event(&quiet_value.to_string()).expect("valid");
        assert!(quiet_frame.is_quiet());
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_navigator_event("not json").expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::Json(_)));
    }

    #[test]
    fn rejects_wrong_topic() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["topic"] = json!("lattice://spine");
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert_eq!(err, NavigatorWireError::WrongTopic("lattice://spine".to_owned()));
    }

    #[test]
    fn rejects_non_object_payload() {
        let value = json!({"topic": "lattice://navigator", "sequence": 1, "payload": [1, 2]});
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_missing_state_field() {
        let value = json!({
            "topic": "lattice://navigator",
            "sequence": 1,
            "payload": {"age_ms": 0, "data": {}}
        });
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_missing_data_field() {
        let value = json!({
            "topic": "lattice://navigator",
            "sequence": 1,
            "payload": {"state": "live", "age_ms": 0}
        });
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::MalformedPayload(_)));
    }

    #[test]
    fn rejects_unknown_wire_state() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["state"] = json!("sparkly");
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert_eq!(err, NavigatorWireError::UnknownWireState("sparkly".to_owned()));
    }

    #[test]
    fn rejects_invalid_bay_id() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["bays"][0]["id"] = json!("");
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::InvalidBayId(_)));
    }

    #[test]
    fn rejects_out_of_range_bay_position() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["bays"][0]["position"] = json!(12);
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::InvalidBayPosition(_)));
    }

    #[test]
    fn rejects_unknown_member_state_in_a_bay() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["bays"][0]["member_states"] = json!(["orbiting"]);
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::InvalidAttentionClass(_)));
    }

    #[test]
    fn rejects_invalid_loom_id() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["looms"][0]["id"] = json!("!!!");
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::InvalidLoomId(_)));
    }

    #[test]
    fn rejects_unknown_loom_state() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["looms"][0]["state"] = json!("orbiting");
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::InvalidAttentionClass(_)));
    }

    #[test]
    fn rejects_out_of_range_loom_bay_position() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["looms"][0]["bay_position"] = json!(0);
        let err = parse_navigator_event(&value.to_string()).expect_err("must fail");
        assert!(matches!(err, NavigatorWireError::InvalidBayPosition(_)));
    }

    #[test]
    fn missing_loom_bay_position_decodes_to_none() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["payload"]["data"]["looms"][0].as_object_mut().expect("object").remove("bay_position");
        let frame = parse_navigator_event(&value.to_string()).expect("valid");
        assert!(frame.looms.rows[0].bay_position.is_none());
    }

    #[test]
    fn full_frame_round_trips_sequence_number() {
        let mut value: serde_json::Value = serde_json::from_str(&healthy_event_json()).expect("json");
        value["sequence"] = json!(77);
        let frame = parse_navigator_event(&value.to_string()).expect("valid");
        assert_eq!(frame.sequence, 77);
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
        assert_eq!(err, NavigatorWireError::UnknownWireState("nonsense".to_owned()));
    }

    #[test]
    fn navigator_wire_error_display_messages_name_the_offending_value() {
        assert!(NavigatorWireError::WrongTopic("x".to_owned()).to_string().contains('x'));
        assert!(NavigatorWireError::UnknownWireState("y".to_owned()).to_string().contains('y'));
        assert!(NavigatorWireError::MalformedPayload("boom".to_owned()).to_string().contains("boom"));
        assert!(NavigatorWireError::Json("oops".to_owned()).to_string().contains("oops"));
    }

    #[test]
    fn navigator_wire_error_variants_are_distinguishable_by_equality() {
        let a = NavigatorWireError::WrongTopic("x".to_owned());
        let b = NavigatorWireError::WrongTopic("x".to_owned());
        let c = NavigatorWireError::WrongTopic("y".to_owned());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn empty_member_states_bay_rolls_up_idle_and_decodes_cleanly() {
        let value = json!({
            "topic": "lattice://navigator",
            "sequence": 1,
            "payload": {
                "state": "live",
                "age_ms": 0,
                "data": {
                    "bays": [{"id": "b", "position": 1, "name": "b", "member_states": []}],
                    "looms": []
                }
            }
        });
        let frame = parse_navigator_event(&value.to_string()).expect("valid");
        assert_eq!(frame.bays.rows[0].rollup, AttentionClass::Idle);
    }
}
