//! Fleet Glass — `outputs_digest` (Bays 5-7): the last meaningful output
//! line per seat, readback-sourced and truncated, per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://fleet/outputs_digest`, cadence 5s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, truncate_line, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// Digest lines longer than this many characters are truncated.
pub const MAX_LINE_CHARS: usize = 80;

/// One seat's output-digest entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatDigestEntry {
    /// The seat's name.
    pub seat_name: String,
    /// The seat's last meaningful output line (raw, pre-truncation).
    pub line: String,
    /// `true` if the seat produced no output within its cadence window
    /// (`line` may be empty or stale in this case).
    pub silent: bool,
    /// `true` if `line` matches a known error pattern.
    pub error_like: bool,
}

impl SeatDigestEntry {
    /// Builds a seat-digest entry.
    #[must_use]
    pub fn new(seat_name: impl Into<String>, line: impl Into<String>, silent: bool, error_like: bool) -> Self {
        Self {
            seat_name: seat_name.into(),
            line: line.into(),
            silent,
            error_like,
        }
    }
}

/// The pure state `outputs_digest` renders from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputsDigestState {
    /// The full roster of seat names this wing is expected to have.
    pub known_seats: Vec<String>,
    /// The digest entries actually available this frame.
    pub entries: Vec<SeatDigestEntry>,
    /// This module's own topic-frame staleness.
    pub staleness: Staleness,
}

/// Loads this module's `module.toml` contract (embedded at compile time).
///
/// # Errors
///
/// Returns [`ContractError`] if the embedded `module.toml` text fails
/// validation — a defect in this crate, never a runtime condition.
pub fn contract() -> Result<ModuleContract, ContractError> {
    ModuleContract::from_toml_str(include_str!(
        "../../../modules-fixtures/fleet/outputs_digest/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(
    contract: &ModuleContract,
    state: &OutputsDigestState,
) -> Result<ModuleFrame, RenderError> {
    let has_entry = |name: &str| state.entries.iter().any(|e| e.seat_name == name);
    let any_missing = state.known_seats.iter().any(|name| !has_entry(name));
    let any_silent = state.entries.iter().any(|e| e.silent);
    let any_error = state.entries.iter().any(|e| e.error_like);
    let any_truncated = state.entries.iter().any(|e| e.line.chars().count() > MAX_LINE_CHARS);

    let mut alarms = Vec::new();
    if any_error {
        alarms.push(ActiveAlarm::new("digest_error_detected", ""));
    }
    if any_silent {
        alarms.push(ActiveAlarm::new("seat_output_silent", ""));
    }
    if any_missing {
        alarms.push(ActiveAlarm::new("digest_seat_missing", ""));
    }
    if any_truncated {
        alarms.push(ActiveAlarm::new("digest_truncated", ""));
    }

    let headline = format!("{} seat(s) digested", state.entries.len());
    let computed_color = if any_error {
        Color::Red
    } else if any_silent {
        Color::Amber
    } else if any_missing {
        Color::Cyan
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .entries
        .iter()
        .map(|entry| {
            let value = if entry.silent {
                "(silent)".to_string()
            } else {
                truncate_line(&entry.line, MAX_LINE_CHARS)
            };
            let color = if entry.error_like {
                Color::Red
            } else if entry.silent {
                Color::Amber
            } else {
                Color::DimWhite
            };
            ActionableRow::new(entry.seat_name.clone(), value, color, state.staleness)
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: every known seat has a fresh, ordinary digest line.
#[must_use]
pub fn fixture_healthy() -> OutputsDigestState {
    OutputsDigestState {
        known_seats: vec!["seat-1".to_string(), "seat-2".to_string()],
        entries: vec![
            SeatDigestEntry::new("seat-1", "tests passed: 84/0", false, false),
            SeatDigestEntry::new("seat-2", "awaiting next task", false, false),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one seat has gone silent — under the alarm
/// budget.
#[must_use]
pub fn fixture_degraded() -> OutputsDigestState {
    OutputsDigestState {
        known_seats: vec!["seat-1".to_string(), "seat-2".to_string()],
        entries: vec![
            SeatDigestEntry::new("seat-1", "tests passed: 84/0", false, false),
            SeatDigestEntry::new("seat-2", "", true, false),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> OutputsDigestState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> OutputsDigestState {
    OutputsDigestState {
        known_seats: vec!["seat-1".to_string(), "seat-2".to_string(), "seat-3".to_string()],
        entries: vec![
            SeatDigestEntry::new("seat-1", "ERROR: panic at compile.rs:1040", false, true),
            SeatDigestEntry::new("seat-2", "", true, false),
            SeatDigestEntry::new("seat-4", "x".repeat(MAX_LINE_CHARS + 20), false, false),
        ],
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render};
    use crate::contract::AlarmPriority;
    use crate::renderkit::Color;

    #[test]
    fn contract_registers_four_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://fleet/outputs_digest");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.rows.len(), 2);
    }

    #[test]
    fn degraded_fixture_fires_output_silent_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown[0].id, "seat_output_silent");
        let silent_row = frame.rows.iter().find(|r| r.text.contains("(silent)")).expect("present");
        assert_eq!(silent_row.color, Color::Amber);
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.shown[0].id, "digest_error_detected");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::High);
    }

    #[test]
    fn long_lines_are_truncated_with_a_marker_in_the_rendered_row() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        let long_row = frame.rows.iter().find(|r| r.text.contains("seat-4")).expect("present");
        assert!(long_row.text.contains('\u{2026}'));
    }
}
