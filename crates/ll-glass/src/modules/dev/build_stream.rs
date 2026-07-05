//! Dev Glass — `build_stream` (Bays 3-4): a bacon/cargo summary line, error
//! count, and build-time sparkline, per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic `lattice://dev/build_stream`,
//! pushed on event (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// A build taking longer than this (milliseconds) is flagged slow.
pub const SLOW_BUILD_MS: f64 = 60_000.0;

/// The pure state `build_stream` renders from.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildStreamState {
    /// The last bacon/cargo summary line (e.g. `"cargo test --lib"`).
    pub summary: String,
    /// The number of errors reported by the current build stream.
    pub error_count: u32,
    /// A short recent build-time series (milliseconds), oldest first.
    pub build_times_ms: Vec<f64>,
    /// `true` if the build stream has shown intermittent failures
    /// (pre-computed daemon-side signal; this module owns no history of its
    /// own).
    pub flaky: bool,
    /// `true` if the build stream has not advanced past a step for an
    /// extended time (pre-computed daemon-side signal).
    pub stalled: bool,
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
        "../../../modules-fixtures/dev/build_stream/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &BuildStreamState) -> Result<ModuleFrame, RenderError> {
    let has_errors = state.error_count > 0;
    let latest_ms = state.build_times_ms.last().copied().unwrap_or(0.0);
    let is_slow = latest_ms > SLOW_BUILD_MS;

    let mut alarms = Vec::new();
    if state.stalled {
        alarms.push(ActiveAlarm::new("build_stalled", ""));
    }
    if has_errors {
        alarms.push(ActiveAlarm::new("build_errors_present", format!("{} error(s)", state.error_count)));
    }
    if is_slow {
        alarms.push(ActiveAlarm::new("build_slow", ""));
    }
    if state.flaky {
        alarms.push(ActiveAlarm::new("build_flaky", ""));
    }

    let headline = format!("{} \u{b7} errors={}", state.summary, state.error_count);
    let computed_color = if state.stalled || has_errors {
        Color::Red
    } else if is_slow {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let row_color = if has_errors { Color::Red } else if is_slow { Color::Amber } else { Color::DimWhite };
    let rows = vec![
        ActionableRow::new("build_time", format!("{latest_ms:.0}ms"), row_color, state.staleness)
            .with_sparkline(state.build_times_ms.clone()),
    ];

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: a clean, fast build.
#[must_use]
pub fn fixture_healthy() -> BuildStreamState {
    BuildStreamState {
        summary: "cargo test --lib".to_string(),
        error_count: 0,
        build_times_ms: vec![8_000.0, 8_200.0, 7_900.0],
        flaky: false,
        stalled: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: a slow build — under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> BuildStreamState {
    let mut state = fixture_healthy();
    state.build_times_ms = vec![8_000.0, 30_000.0, 65_000.0];
    state
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> BuildStreamState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> BuildStreamState {
    BuildStreamState {
        summary: "cargo clippy --all-targets".to_string(),
        error_count: 4,
        build_times_ms: vec![9_000.0, 61_000.0, 90_000.0],
        flaky: true,
        stalled: true,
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
        assert_eq!(contract.topic(), "lattice://dev/build_stream");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.rows[0].text.chars().any(|c| "\u{2581}\u{2582}\u{2583}\u{2584}\u{2585}\u{2586}\u{2587}\u{2588}".contains(c)));
    }

    #[test]
    fn degraded_fixture_fires_build_slow_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown[0].id, "build_slow");
        assert_eq!(frame.headline_color, Color::Amber);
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
        assert_eq!(frame.alarms.shown[0].id, "build_stalled");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn empty_build_times_series_never_panics_and_renders_zero() {
        let contract = contract().expect("valid");
        let mut state = fixture_healthy();
        state.build_times_ms.clear();
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("0ms"));
    }
}
