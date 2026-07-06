//! T3.1: the synthetic pane-snapshot INPUT type and the observable
//! agent-state enum -- the shared foundation [`crate::manifests::rules`]
//! and [`crate::manifests::engine`] (and, downstream, T3.2/T3.4) read.
//!
//! [`PaneSnapshot`] is the terminal-observable input a [`crate::manifests::
//! rules::Rule`] is evaluated against: an OSC (terminal tab) title, the
//! visible body of the agent's input/composer box, the last non-empty
//! lines of scrollback, and any live spinner/status text. It is a plain,
//! `serde`- and `schemars`-derived data value -- no parsing, no IO, no
//! agent-specific logic lives here (that belongs to
//! [`crate::manifests::rules`] and [`crate::manifests::engine`]).
//!
//! [`AgentState`] is the fail-closed classification a
//! [`crate::manifests::engine::evaluate`] call produces: `Unknown` is a
//! first-class variant and is NEVER treated as a green/"safe to proceed"
//! state anywhere downstream (`DESIGN_P3.md` §4 cross-fiber contract; the
//! habitat's fail-closed law).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The terminal-observable input one detection [`crate::manifests::rules::
/// Rule`] is evaluated against.
///
/// Every field is a *region* a [`crate::manifests::rules::Matcher`] can
/// bind to via [`crate::manifests::rules::Region`]. A region absent from
/// the live pane (e.g. no OSC title was ever set) is represented as `None`
/// / an empty `Vec`, never a sentinel string -- a matcher bound to an
/// absent region simply never matches (see [`crate::manifests::engine`]'s
/// fail-closed evaluation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PaneSnapshot {
    /// The pane's OSC-escape terminal tab title, if the agent CLI set one.
    #[serde(default)]
    pub osc_title: Option<String>,
    /// The visible lines inside the agent's input/composer box (placeholder
    /// copy when empty, the operator's in-progress text otherwise).
    #[serde(default)]
    pub prompt_box_body: Vec<String>,
    /// The last non-empty lines of the pane's scrollback, in on-screen
    /// (top-to-bottom) order -- the most recent transcript the operator can
    /// see without scrolling.
    #[serde(default)]
    pub bottom_non_empty_lines: Vec<String>,
    /// The live spinner/status line text, if a turn is currently rendering
    /// one (e.g. a whimsical-verb-plus-elapsed-time status).
    #[serde(default)]
    pub spinner_text: Option<String>,
}

impl PaneSnapshot {
    /// Builds a snapshot with every region empty/absent -- the canonical
    /// "nothing observable" input, which every detection manifest must
    /// evaluate to [`AgentState::Unknown`] (fail-closed; see
    /// [`crate::manifests::engine`]'s module tests).
    #[must_use]
    pub fn blank() -> Self {
        Self {
            osc_title: None,
            prompt_box_body: Vec::new(),
            bottom_non_empty_lines: Vec::new(),
            spinner_text: None,
        }
    }

    /// Returns `true` if every region on this snapshot is empty/absent
    /// (the same shape [`Self::blank`] builds).
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.osc_title.is_none()
            && self.prompt_box_body.is_empty()
            && self.bottom_non_empty_lines.is_empty()
            && self.spinner_text.is_none()
    }
}

/// The terminal-observable classification of an agent CLI's pane, as
/// produced by [`crate::manifests::engine::evaluate`].
///
/// `Unknown` is a first-class variant, not an error case folded away: it
/// is the fail-closed result when no manifest rule's matchers all match
/// the current [`PaneSnapshot`], and every downstream consumer (T3.2 hook
/// authority, T3.4 adversarial harness) MUST treat it as "not observed to
/// be safe", never as a synonym for `Idle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    /// The agent is actively generating a response or running a tool.
    Working,
    /// The agent is ready and waiting for the operator's next message.
    Idle,
    /// The agent asked the operator a direct question and is waiting on a
    /// freeform reply (not a permission/approval dialog).
    AwaitingInput,
    /// The agent is waiting on an explicit permission/approval decision
    /// (e.g. "allow this command?") before it can continue.
    Blocked,
    /// The current turn/session finished and the CLI printed its
    /// end-of-turn summary.
    Done,
    /// No manifest rule's matchers all matched the snapshot -- fail-closed;
    /// never treated as safe to proceed.
    Unknown,
}

impl AgentState {
    /// Every [`AgentState`] variant, in declaration order.
    pub const ALL: [AgentState; 6] = [
        Self::Working,
        Self::Idle,
        Self::AwaitingInput,
        Self::Blocked,
        Self::Done,
        Self::Unknown,
    ];

    /// Returns the canonical `snake_case` wire string for this state (the
    /// same string [`serde`] serializes, per this type's
    /// `#[serde(rename_all = "snake_case")]` attribute).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::Idle => "idle",
            Self::AwaitingInput => "awaiting_input",
            Self::Blocked => "blocked",
            Self::Done => "done",
            Self::Unknown => "unknown",
        }
    }

    /// Parses an [`AgentState`] from its canonical wire string.
    ///
    /// # Errors
    ///
    /// Returns [`AgentStateError::InvalidState`] if `s` is not one of the
    /// six canonical wire strings.
    pub fn parse(s: &str) -> Result<Self, AgentStateError> {
        match s {
            "working" => Ok(Self::Working),
            "idle" => Ok(Self::Idle),
            "awaiting_input" => Ok(Self::AwaitingInput),
            "blocked" => Ok(Self::Blocked),
            "done" => Ok(Self::Done),
            "unknown" => Ok(Self::Unknown),
            other => Err(AgentStateError::InvalidState(other.to_string())),
        }
    }

    /// Returns `true` for the two states in which a turn has settled
    /// (`Idle`, `Done`) as opposed to still being in flight or requiring
    /// operator attention. `Unknown` is deliberately excluded: the absence
    /// of a match is never evidence of settlement (fail-closed law).
    #[must_use]
    pub fn is_settled(self) -> bool {
        matches!(self, Self::Idle | Self::Done)
    }

    /// Returns `true` for the two states that represent the agent
    /// currently needing something from the operator (`AwaitingInput`,
    /// `Blocked`).
    #[must_use]
    pub fn needs_operator(self) -> bool {
        matches!(self, Self::AwaitingInput | Self::Blocked)
    }
}

impl std::fmt::Display for AgentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned by [`AgentState::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgentStateError {
    /// The input string did not match any of the six canonical wire
    /// strings.
    #[error("invalid agent_state '{0}'")]
    InvalidState(String),
}

#[cfg(test)]
mod tests {
    use super::{AgentState, AgentStateError, PaneSnapshot};

    // ---- PaneSnapshot ------------------------------------------------

    #[test]
    fn blank_snapshot_has_no_osc_title() {
        assert!(PaneSnapshot::blank().osc_title.is_none());
    }

    #[test]
    fn blank_snapshot_has_empty_prompt_box_body() {
        assert!(PaneSnapshot::blank().prompt_box_body.is_empty());
    }

    #[test]
    fn blank_snapshot_has_empty_bottom_non_empty_lines() {
        assert!(PaneSnapshot::blank().bottom_non_empty_lines.is_empty());
    }

    #[test]
    fn blank_snapshot_has_no_spinner_text() {
        assert!(PaneSnapshot::blank().spinner_text.is_none());
    }

    #[test]
    fn is_blank_true_for_blank_snapshot() {
        assert!(PaneSnapshot::blank().is_blank());
    }

    #[test]
    fn is_blank_false_when_osc_title_set() {
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("title".to_string());
        assert!(!snap.is_blank());
    }

    #[test]
    fn is_blank_false_when_prompt_box_body_non_empty() {
        let mut snap = PaneSnapshot::blank();
        snap.prompt_box_body.push("hello".to_string());
        assert!(!snap.is_blank());
    }

    #[test]
    fn is_blank_false_when_bottom_non_empty_lines_non_empty() {
        let mut snap = PaneSnapshot::blank();
        snap.bottom_non_empty_lines.push("line".to_string());
        assert!(!snap.is_blank());
    }

    #[test]
    fn is_blank_false_when_spinner_text_set() {
        let mut snap = PaneSnapshot::blank();
        snap.spinner_text = Some("thinking".to_string());
        assert!(!snap.is_blank());
    }

    #[test]
    fn snapshot_json_roundtrip_preserves_all_fields() {
        let snap = PaneSnapshot {
            osc_title: Some("claude".to_string()),
            prompt_box_body: vec!["a".to_string(), "b".to_string()],
            bottom_non_empty_lines: vec!["x".to_string()],
            spinner_text: Some("spin".to_string()),
        };
        let json = serde_json::to_string(&snap).expect("serialize");
        let back: PaneSnapshot = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, snap);
    }

    #[test]
    fn snapshot_deserialize_defaults_missing_fields_to_empty() {
        let back: PaneSnapshot = serde_json::from_str("{}").expect("deserialize");
        assert!(back.is_blank());
    }

    #[test]
    fn snapshot_deserialize_accepts_null_optional_fields() {
        let json = r#"{"osc_title": null, "prompt_box_body": [], "bottom_non_empty_lines": [], "spinner_text": null}"#;
        let back: PaneSnapshot = serde_json::from_str(json).expect("deserialize");
        assert!(back.is_blank());
    }

    #[test]
    fn snapshot_schema_contains_all_four_regions() {
        let schema = schemars::schema_for!(PaneSnapshot);
        let value = schema.as_value();
        let properties = value
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .expect("schema must declare properties");
        for key in [
            "osc_title",
            "prompt_box_body",
            "bottom_non_empty_lines",
            "spinner_text",
        ] {
            assert!(properties.contains_key(key), "schema missing property `{key}`");
        }
    }

    // ---- AgentState ----------------------------------------------------

    #[test]
    fn as_str_matches_expected_snake_case_tokens() {
        let expected = [
            (AgentState::Working, "working"),
            (AgentState::Idle, "idle"),
            (AgentState::AwaitingInput, "awaiting_input"),
            (AgentState::Blocked, "blocked"),
            (AgentState::Done, "done"),
            (AgentState::Unknown, "unknown"),
        ];
        for (variant, expected_str) in expected {
            assert_eq!(variant.as_str(), expected_str);
        }
    }

    #[test]
    fn parse_roundtrips_every_variant() {
        for variant in AgentState::ALL {
            let parsed = AgentState::parse(variant.as_str()).expect("valid string parses");
            assert_eq!(parsed, variant);
        }
    }

    #[test]
    fn parse_rejects_unknown_string() {
        let err = AgentState::parse("not_a_state").expect_err("must fail");
        assert_eq!(err, AgentStateError::InvalidState("not_a_state".to_string()));
    }

    #[test]
    fn parse_is_case_sensitive() {
        assert!(AgentState::parse("Working").is_err());
    }

    #[test]
    fn parse_rejects_empty_string() {
        assert!(AgentState::parse("").is_err());
    }

    #[test]
    fn serde_json_uses_snake_case_wire_strings() {
        let json = serde_json::to_string(&AgentState::AwaitingInput).expect("serialize");
        assert_eq!(json, "\"awaiting_input\"");
    }

    #[test]
    fn serde_json_roundtrips_every_variant() {
        for variant in AgentState::ALL {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: AgentState = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn serde_json_rejects_unknown_variant() {
        let result: Result<AgentState, _> = serde_json::from_str("\"not_a_state\"");
        assert!(result.is_err());
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", AgentState::Blocked), "blocked");
    }

    #[test]
    fn all_constant_has_exactly_six_distinct_variants() {
        let mut seen = std::collections::HashSet::new();
        for variant in AgentState::ALL {
            assert!(seen.insert(variant), "duplicate variant in ALL");
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn is_settled_true_only_for_idle_and_done() {
        assert!(!AgentState::Working.is_settled());
        assert!(AgentState::Idle.is_settled());
        assert!(!AgentState::AwaitingInput.is_settled());
        assert!(!AgentState::Blocked.is_settled());
        assert!(AgentState::Done.is_settled());
        assert!(!AgentState::Unknown.is_settled());
    }

    #[test]
    fn is_settled_never_true_for_unknown() {
        assert!(!AgentState::Unknown.is_settled(), "Unknown must never be treated as settled/safe");
    }

    #[test]
    fn needs_operator_true_only_for_awaiting_input_and_blocked() {
        assert!(!AgentState::Working.needs_operator());
        assert!(!AgentState::Idle.needs_operator());
        assert!(AgentState::AwaitingInput.needs_operator());
        assert!(AgentState::Blocked.needs_operator());
        assert!(!AgentState::Done.needs_operator());
        assert!(!AgentState::Unknown.needs_operator());
    }

    #[test]
    fn agent_state_error_display_names_offending_string() {
        let err = AgentStateError::InvalidState("garbage".to_string());
        assert_eq!(err.to_string(), "invalid agent_state 'garbage'");
    }
}
