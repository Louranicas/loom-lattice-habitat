//! Dev Glass — `diff_pulse` (Bays 3-4): files touched, +/- lines, and the
//! test-count delta since branch point, per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic `lattice://dev/diff_pulse`,
//! cadence 10s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActiveAlarm, Color, RenderError, Staleness};

/// More than this many files touched is a large diff.
pub const LARGE_DIFF_FILES_THRESHOLD: u32 = 20;
/// More than this many files touched is a massive diff.
pub const MASSIVE_DIFF_FILES_THRESHOLD: u32 = 100;

/// The pure state `diff_pulse` renders from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffPulseState {
    /// Count of files touched since the branch point.
    pub files_touched: u32,
    /// Lines added since the branch point.
    pub lines_added: u32,
    /// Lines removed since the branch point.
    pub lines_removed: u32,
    /// Signed test-count delta since the branch point (negative =
    /// regression).
    pub test_count_delta: i32,
    /// `true` if a subset of the touched files has no corresponding test
    /// change (a per-file heuristic distinct from the aggregate
    /// [`DiffPulseState::test_count_delta`] — the daemon-side producer
    /// computes this, not this module).
    pub touched_files_without_tests: bool,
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
        "../../../modules-fixtures/dev/diff_pulse/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &DiffPulseState) -> Result<ModuleFrame, RenderError> {
    let massive = state.files_touched > MASSIVE_DIFF_FILES_THRESHOLD;
    let large = state.files_touched > LARGE_DIFF_FILES_THRESHOLD;
    let regressed = state.test_count_delta < 0;

    let mut alarms = Vec::new();
    if massive {
        alarms.push(ActiveAlarm::new("diff_massive", ""));
    }
    if regressed {
        alarms.push(ActiveAlarm::new("test_count_regressed", format!("{}", state.test_count_delta)));
    }
    if large {
        alarms.push(ActiveAlarm::new("large_diff", ""));
    }
    if state.touched_files_without_tests {
        alarms.push(ActiveAlarm::new("diff_untested", ""));
    }

    let headline = format!(
        "files={} +{}/-{} tests {:+}",
        state.files_touched, state.lines_added, state.lines_removed, state.test_count_delta
    );
    let computed_color = if massive || regressed {
        Color::Red
    } else if large {
        Color::Amber
    } else if state.touched_files_without_tests {
        Color::Cyan
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &[], &alarms)
}

/// The healthy fixture: a small, fully-tested diff.
#[must_use]
pub fn fixture_healthy() -> DiffPulseState {
    DiffPulseState {
        files_touched: 3,
        lines_added: 40,
        lines_removed: 10,
        test_count_delta: 6,
        touched_files_without_tests: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: a large diff — under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> DiffPulseState {
    DiffPulseState {
        files_touched: 25,
        lines_added: 500,
        lines_removed: 80,
        test_count_delta: 10,
        touched_files_without_tests: false,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> DiffPulseState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once — a massive
/// diff (which is also, by magnitude, a large one) carrying a test-count
/// regression and an untested-files signal.
#[must_use]
pub fn fixture_flood() -> DiffPulseState {
    DiffPulseState {
        files_touched: 150,
        lines_added: 4_000,
        lines_removed: 3_500,
        test_count_delta: -8,
        touched_files_without_tests: true,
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
        assert_eq!(contract.topic(), "lattice://dev/diff_pulse");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "files=3 +40/-10 tests +6");
    }

    #[test]
    fn degraded_fixture_fires_large_diff_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown[0].id, "large_diff");
        assert_eq!(frame.headline_color, Color::Amber);
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_fires_all_four_alarms_then_collapses_to_top_three() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.shown[0].id, "diff_massive");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
        let suppressed_ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!suppressed_ids.contains(&"diff_untested"), "low priority is suppressed first");
    }

    #[test]
    fn negative_test_delta_renders_with_explicit_sign() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert!(frame.headline.contains("tests -8"));
    }

    #[test]
    fn massive_diff_implies_large_diff_both_fire_independently() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"diff_massive"));
        assert!(ids.contains(&"large_diff"));
    }
}
