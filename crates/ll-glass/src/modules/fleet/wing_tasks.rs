//! Fleet Glass — `wing_tasks` (Bays 5-7): assigned/queued/done counts plus
//! the oldest blocked age (red over threshold), per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic `lattice://fleet/wing_tasks`,
//! cadence 5s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActiveAlarm, Color, RenderError, Staleness};

/// An oldest-blocked-task age (milliseconds) beyond this is flagged.
pub const OLDEST_BLOCKED_THRESHOLD_MS: u64 = 60_000;
/// A queued-task count above this is a high backlog.
pub const QUEUE_BACKLOG_THRESHOLD: u32 = 10;

/// The pure state `wing_tasks` renders from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WingTasksState {
    /// Count of tasks currently assigned to a seat.
    pub assigned: u32,
    /// Count of tasks queued (not yet assigned).
    pub queued: u32,
    /// Count of tasks completed.
    pub done: u32,
    /// The oldest blocked task's age, in milliseconds.
    pub oldest_blocked_age_ms: u64,
    /// `true` if `done` has not increased despite `assigned`/`queued`
    /// holding work (a starvation signal; pre-computed daemon-side).
    pub done_stalled: bool,
    /// `true` if the wing's task tracker is actively reporting. `false`
    /// means the daemon has lost this wing's task-activity feed (distinct
    /// from the counts themselves, which may still hold a last-known
    /// snapshot).
    pub wing_reporting: bool,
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
        "../../../modules-fixtures/fleet/wing_tasks/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &WingTasksState) -> Result<ModuleFrame, RenderError> {
    let starving = state.assigned > 0 && state.queued > 0 && state.done_stalled;
    let oldest_blocked_too_long = state.oldest_blocked_age_ms > OLDEST_BLOCKED_THRESHOLD_MS;
    let backlog_high = state.queued > QUEUE_BACKLOG_THRESHOLD;

    let mut alarms = Vec::new();
    if starving {
        alarms.push(ActiveAlarm::new("wing_task_starvation", ""));
    }
    if oldest_blocked_too_long {
        alarms.push(ActiveAlarm::new(
            "oldest_blocked_too_long",
            format!("{}ms", state.oldest_blocked_age_ms),
        ));
    }
    if backlog_high {
        alarms.push(ActiveAlarm::new("queue_backlog_high", format!("{} queued", state.queued)));
    }
    if !state.wing_reporting {
        alarms.push(ActiveAlarm::new("wing_task_idle", ""));
    }

    let headline = format!(
        "A={} Q={} D={} oldest_blocked={}ms",
        state.assigned, state.queued, state.done, state.oldest_blocked_age_ms
    );
    let computed_color = if starving || oldest_blocked_too_long {
        Color::Red
    } else if backlog_high {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &[], &alarms)
}

/// The healthy fixture: a fully caught-up, actively-reporting wing.
#[must_use]
pub fn fixture_healthy() -> WingTasksState {
    WingTasksState {
        assigned: 0,
        queued: 0,
        done: 42,
        oldest_blocked_age_ms: 0,
        done_stalled: false,
        wing_reporting: true,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: a high queue backlog — under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> WingTasksState {
    WingTasksState {
        assigned: 3,
        queued: 12,
        done: 5,
        oldest_blocked_age_ms: 1_000,
        done_stalled: false,
        wing_reporting: true,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> WingTasksState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once — a
/// starved, backlogged wing whose tracker has also stopped reporting.
#[must_use]
pub fn fixture_flood() -> WingTasksState {
    WingTasksState {
        assigned: 5,
        queued: 15,
        done: 2,
        oldest_blocked_age_ms: 90_000,
        done_stalled: true,
        wing_reporting: false,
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
        assert_eq!(contract.topic(), "lattice://fleet/wing_tasks");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark_with_zero_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.alarms.shown.is_empty());
        assert_eq!(frame.headline, "A=0 Q=0 D=42 oldest_blocked=0ms");
    }

    #[test]
    fn degraded_fixture_fires_backlog_high_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown[0].id, "queue_backlog_high");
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
        assert_eq!(frame.alarms.shown[0].id, "wing_task_starvation");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"wing_task_idle"), "journal is the lowest priority, suppressed first");
    }

    #[test]
    fn starvation_requires_both_assigned_and_queued_work_present() {
        let contract = contract().expect("valid");
        let mut state = fixture_flood();
        state.queued = 0;
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"wing_task_starvation"));
    }
}
