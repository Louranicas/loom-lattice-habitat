//! Dev Glass — `loom_seats` (Bays 3-4): looms seated in this bay — state
//! glyph, actuator, contract id — per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5.
//! Topic `lattice://dev/loom_seats`, cadence 2s (`DESIGN_P1.md` §1).
//!
//! # P1 honest-empty
//!
//! `DESIGN_P1.md` §1 records this topic as "P1: empty-honest until P2
//! engine" — the healthy fixture here is the honest empty roster, not a
//! fabricated one; [`fixture_healthy`] renders zero rows and only the
//! non-actionable `no_seats_yet` diagnostic.

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame, SeatState,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// One loom seated in this bay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomSeatEntry {
    /// The seated loom's name.
    pub name: String,
    /// The seat's navigator state glyph.
    pub state: SeatState,
    /// The seat's actuator (e.g. `"claude"`/`"codex"`), if known.
    pub actuator: Option<String>,
    /// The seat's contract id, if it has minted one.
    pub contract_id: Option<String>,
}

impl LoomSeatEntry {
    /// Builds a loom-seat entry.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        state: SeatState,
        actuator: Option<String>,
        contract_id: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            state,
            actuator,
            contract_id,
        }
    }
}

/// The pure state `loom_seats` renders from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomSeatsState {
    /// Looms currently seated in this bay (honestly empty at P1 until the
    /// P2 seating engine lands).
    pub seats: Vec<LoomSeatEntry>,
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
        "../../../modules-fixtures/dev/loom_seats/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &LoomSeatsState) -> Result<ModuleFrame, RenderError> {
    let mut alarms = Vec::new();
    for seat in &state.seats {
        if seat.state == SeatState::Blocked {
            alarms.push(ActiveAlarm::new("seat_blocked", seat.name.clone()));
        }
        if seat.actuator.is_none() {
            alarms.push(ActiveAlarm::new("seat_actuator_unknown", seat.name.clone()));
        }
        if seat.contract_id.is_none() {
            alarms.push(ActiveAlarm::new("seat_contract_missing", seat.name.clone()));
        }
    }
    if state.seats.is_empty() {
        alarms.push(ActiveAlarm::new("no_seats_yet", ""));
    }

    let headline = if state.seats.is_empty() {
        "no looms seated yet (P1 honest-empty)".to_string()
    } else {
        format!("{} loom(s) seated", state.seats.len())
    };
    let any_blocked = state.seats.iter().any(|s| s.state == SeatState::Blocked);
    let computed_color = if any_blocked {
        Color::Red
    } else if state.seats.iter().any(|s| s.actuator.is_none()) {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .seats
        .iter()
        .map(|seat| {
            let actuator = seat.actuator.as_deref().unwrap_or("?");
            let contract_id = seat.contract_id.as_deref().unwrap_or("no-contract");
            ActionableRow::new(
                format!("{} {}", seat.state.glyph(), seat.name),
                format!("{actuator} \u{b7} {contract_id}"),
                seat.state.color(),
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: the honest P1 default — no seats yet.
#[must_use]
pub fn fixture_healthy() -> LoomSeatsState {
    LoomSeatsState {
        seats: Vec::new(),
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one seated loom with an unrecognized actuator —
/// under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> LoomSeatsState {
    LoomSeatsState {
        seats: vec![LoomSeatEntry::new(
            "loom-042",
            SeatState::Running,
            None,
            Some("contract-1".to_string()),
        )],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> LoomSeatsState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: two problem seats push the module's active-alarm
/// count to 4 (over the 3-alarm budget), exercising alarm-budget collapse.
#[must_use]
pub fn fixture_flood() -> LoomSeatsState {
    LoomSeatsState {
        seats: vec![
            LoomSeatEntry::new("loom-a", SeatState::Blocked, None, Some("contract-a".to_string())),
            LoomSeatEntry::new("loom-b", SeatState::Running, None, None),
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
        assert_eq!(contract.topic(), "lattice://dev/loom_seats");
    }

    #[test]
    fn healthy_fixture_is_honestly_empty_and_still_quiet() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows.is_empty());
        assert_eq!(frame.headline, "no looms seated yet (P1 honest-empty)");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["no_seats_yet"]);
        assert!(frame.is_quiet(), "journal-only no_seats_yet must not break quiet");
    }

    #[test]
    fn degraded_fixture_fires_actuator_unknown_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["seat_actuator_unknown"]);
        assert!(frame.rows[0].text.contains('?'));
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.shown[0].id, "seat_contract_missing");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn rows_show_placeholder_glyphs_for_missing_actuator_and_contract() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert!(frame.rows.iter().any(|row| row.text.contains("no-contract")));
    }
}
