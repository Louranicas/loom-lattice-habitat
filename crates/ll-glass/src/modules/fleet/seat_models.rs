//! Fleet Glass — `seat_models` (Bays 5-7): actuator model/provider per
//! seat, eval-fixture status, and cost rate, per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5 ("honest-degraded stub"). Topic
//! `lattice://fleet/seat_models`, cadence 30s (`DESIGN_P1.md` §1).
//!
//! # Honest-degraded at P1
//!
//! Like `command/token_burn`, this topic "has no live P1 source"
//! (`DESIGN_P1.md` §1). [`SeatModelsState::has_live_source`] carries that
//! signal through; the healthy fixture is the honest empty roster, never a
//! fabricated one.

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// One seat's model/provider/eval/cost entry.
#[derive(Debug, Clone, PartialEq)]
pub struct SeatModelEntry {
    /// The seat's name.
    pub seat_name: String,
    /// The seat's actuator model (e.g. `"claude-sonnet-5"`), if known.
    pub model: Option<String>,
    /// The seat's actuator provider (e.g. `"anthropic"`), if known.
    pub provider: Option<String>,
    /// `true` if the seat's eval-fixture status is currently failing.
    pub eval_failing: bool,
    /// `true` if the seat's cost rate has spiked (pre-computed daemon-side
    /// signal).
    pub cost_spiking: bool,
    /// The seat's cost rate (currency/hour), if known.
    pub cost_rate: Option<f64>,
}

impl SeatModelEntry {
    /// Builds a seat-model entry.
    #[must_use]
    pub fn new(
        seat_name: impl Into<String>,
        model: Option<String>,
        provider: Option<String>,
        eval_failing: bool,
        cost_spiking: bool,
        cost_rate: Option<f64>,
    ) -> Self {
        Self {
            seat_name: seat_name.into(),
            model,
            provider,
            eval_failing,
            cost_spiking,
            cost_rate,
        }
    }
}

/// The pure state `seat_models` renders from.
#[derive(Debug, Clone, PartialEq)]
pub struct SeatModelsState {
    /// Per-seat model/provider/eval/cost entries (honestly empty when there
    /// is nothing to show yet).
    pub seats: Vec<SeatModelEntry>,
    /// `false` at P1 (no live producer wired yet).
    pub has_live_source: bool,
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
        "../../../modules-fixtures/fleet/seat_models/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(
    contract: &ModuleContract,
    state: &SeatModelsState,
) -> Result<ModuleFrame, RenderError> {
    let any_unknown = state.seats.iter().any(|s| s.model.is_none() || s.provider.is_none());
    let any_failing = state.seats.iter().any(|s| s.eval_failing);
    let any_spiking = state.seats.iter().any(|s| s.cost_spiking);

    let mut alarms = Vec::new();
    if any_unknown {
        alarms.push(ActiveAlarm::new("model_unknown", ""));
    }
    if any_failing {
        alarms.push(ActiveAlarm::new("eval_fixture_failing", ""));
    }
    if any_spiking {
        alarms.push(ActiveAlarm::new("model_cost_spike", ""));
    }
    if !state.has_live_source {
        alarms.push(ActiveAlarm::new("no_data_source", ""));
    }

    let (headline, computed_color) = if state.has_live_source {
        let text = format!("{} seat(s) modeled", state.seats.len());
        let color = if any_unknown || any_failing {
            Color::Red
        } else if any_spiking {
            Color::Amber
        } else {
            Color::DimWhite
        };
        (text, color)
    } else {
        ("no data source (P1 honest-degraded stub)".to_string(), Color::Cyan)
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .seats
        .iter()
        .map(|seat| {
            let model = seat.model.as_deref().unwrap_or("?");
            let provider = seat.provider.as_deref().unwrap_or("?");
            let eval = if seat.eval_failing { "FAILING" } else { "ok" };
            let cost = seat.cost_rate.map_or_else(|| "?".to_string(), |rate| format!("${rate:.2}/hr"));
            let color = if seat.eval_failing || seat.model.is_none() || seat.provider.is_none() {
                Color::Red
            } else if seat.cost_spiking {
                Color::Amber
            } else {
                Color::DimWhite
            };
            ActionableRow::new(
                seat.seat_name.clone(),
                format!("{model}/{provider} {eval} {cost}"),
                color,
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: the honest P1 default — no live source, no
/// fabricated seats.
#[must_use]
pub fn fixture_healthy() -> SeatModelsState {
    SeatModelsState {
        seats: Vec::new(),
        has_live_source: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: a live source with one seat's cost rate spiking —
/// under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> SeatModelsState {
    SeatModelsState {
        seats: vec![SeatModelEntry::new(
            "seat-1",
            Some("claude-sonnet-5".to_string()),
            Some("anthropic".to_string()),
            false,
            true,
            Some(2.5),
        )],
        has_live_source: true,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> SeatModelsState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> SeatModelsState {
    SeatModelsState {
        seats: vec![SeatModelEntry::new("seat-9", None, None, true, true, Some(50.0))],
        has_live_source: false,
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
        assert_eq!(contract.topic(), "lattice://fleet/seat_models");
    }

    #[test]
    fn healthy_fixture_is_honest_degraded_never_fabricates_seats() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows.is_empty());
        assert_eq!(frame.headline_color, Color::Cyan);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["no_data_source"]);
        // Cyan is deliberately not quiet-dark (an honest "no data yet"
        // signal is still informational, not invisible) but it must never
        // rise to an alarm color.
        assert!(!frame.has_attention(), "honest-degraded must render informational, never alarming");
    }

    #[test]
    fn degraded_fixture_fires_cost_spike_under_budget_with_live_source() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"model_cost_spike"));
        assert!(!ids.contains(&"no_data_source"));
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
        assert_eq!(frame.alarms.shown[0].id, "model_unknown");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn unknown_model_row_renders_placeholder_glyphs() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert!(frame.rows[0].text.contains("?/?"));
        assert_eq!(frame.rows[0].color, Color::Red);
    }
}
