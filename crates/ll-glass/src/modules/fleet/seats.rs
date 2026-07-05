//! Fleet Glass — `seats` (Bays 5-7): per-seat rows — friendly name, loom
//! state (attention-priority glyph), task id, wait condition, heartbeat age
//! — per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic `lattice://fleet/seats`,
//! cadence 2s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame, SeatState,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// A heartbeat older than this (milliseconds) is considered stale.
pub const HEARTBEAT_STALE_MS: u64 = 30_000;
/// A wait condition held longer than this (milliseconds) is prolonged.
pub const WAIT_PROLONGED_MS: u64 = 120_000;

/// One fleet seat's status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetSeatEntry {
    /// The seat's friendly name.
    pub name: String,
    /// The seat's navigator state glyph.
    pub state: SeatState,
    /// The seat's assigned task id, if any.
    pub task_id: Option<String>,
    /// The seat's current wait condition, if it is waiting on one.
    pub wait_condition: Option<String>,
    /// How long the seat has held [`FleetSeatEntry::wait_condition`], in
    /// milliseconds (meaningless when `wait_condition` is `None`).
    pub wait_duration_ms: u64,
    /// The seat's heartbeat age, in milliseconds.
    pub heartbeat_age_ms: u64,
}

impl FleetSeatEntry {
    /// Builds a fleet-seat entry.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        state: SeatState,
        task_id: Option<String>,
        wait_condition: Option<String>,
        wait_duration_ms: u64,
        heartbeat_age_ms: u64,
    ) -> Self {
        Self {
            name: name.into(),
            state,
            task_id,
            wait_condition,
            wait_duration_ms,
            heartbeat_age_ms,
        }
    }
}

/// The pure state `seats` renders from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetSeatsState {
    /// The fleet wing's per-seat roster.
    pub seats: Vec<FleetSeatEntry>,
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
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/fleet/seats/module.toml"))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &FleetSeatsState) -> Result<ModuleFrame, RenderError> {
    let mut alarms = Vec::new();
    for seat in &state.seats {
        if seat.heartbeat_age_ms > HEARTBEAT_STALE_MS {
            alarms.push(ActiveAlarm::new("heartbeat_stale", seat.name.clone()));
        }
        if seat.state == SeatState::Blocked {
            alarms.push(ActiveAlarm::new("seat_blocked", seat.name.clone()));
        }
        if seat.wait_condition.is_some() && seat.wait_duration_ms > WAIT_PROLONGED_MS {
            alarms.push(ActiveAlarm::new("seat_wait_prolonged", seat.name.clone()));
        }
        if seat.state == SeatState::Running && seat.task_id.is_none() {
            alarms.push(ActiveAlarm::new("seat_task_missing", seat.name.clone()));
        }
    }

    let headline = format!("{} seat(s)", state.seats.len());
    let any_heartbeat_stale = state.seats.iter().any(|s| s.heartbeat_age_ms > HEARTBEAT_STALE_MS);
    let any_blocked = state.seats.iter().any(|s| s.state == SeatState::Blocked);
    let computed_color = if any_heartbeat_stale || any_blocked {
        Color::Red
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .seats
        .iter()
        .map(|seat| {
            let task = seat.task_id.as_deref().unwrap_or("-");
            let wait = seat.wait_condition.as_deref().unwrap_or("-");
            let color = if seat.heartbeat_age_ms > HEARTBEAT_STALE_MS {
                Color::Red
            } else {
                seat.state.color()
            };
            ActionableRow::new(
                format!("{} {}", seat.state.glyph(), seat.name),
                format!("{task} \u{b7} {wait} \u{b7} {}ms", seat.heartbeat_age_ms),
                color,
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: two running seats, fresh heartbeats, no waits.
#[must_use]
pub fn fixture_healthy() -> FleetSeatsState {
    FleetSeatsState {
        seats: vec![
            FleetSeatEntry::new("seat-1", SeatState::Running, Some("task-1".to_string()), None, 0, 500),
            FleetSeatEntry::new("seat-2", SeatState::Complete, Some("task-2".to_string()), None, 0, 800),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one seat's wait condition has run long — under the
/// alarm budget.
#[must_use]
pub fn fixture_degraded() -> FleetSeatsState {
    FleetSeatsState {
        seats: vec![FleetSeatEntry::new(
            "seat-3",
            SeatState::NeedsHuman,
            Some("task-3".to_string()),
            Some("awaiting review".to_string()),
            180_000,
            1_000,
        )],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> FleetSeatsState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: two problem seats push the active-alarm count past
/// the 3-alarm budget.
#[must_use]
pub fn fixture_flood() -> FleetSeatsState {
    FleetSeatsState {
        seats: vec![
            FleetSeatEntry::new(
                "seat-4",
                SeatState::Blocked,
                None,
                Some("awaiting lease".to_string()),
                200_000,
                60_000,
            ),
            FleetSeatEntry::new("seat-5", SeatState::Running, None, None, 0, 500),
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
        assert_eq!(contract.topic(), "lattice://fleet/seats");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "2 seat(s)");
    }

    #[test]
    fn degraded_fixture_fires_wait_prolonged_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown[0].id, "seat_wait_prolonged");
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
        assert_eq!(frame.alarms.shown[0].id, "heartbeat_stale");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn stale_heartbeat_forces_row_red_even_when_seat_state_is_complete() {
        let contract = contract().expect("valid");
        let mut state = fixture_healthy();
        state.seats[1].heartbeat_age_ms = 90_000;
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows[1].color, Color::Red);
    }
}
