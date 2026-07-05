//! Command Glass — `dispatch_queue` (Bay 1): queue depth, oldest age, and
//! the last 5 dispatches with their readback-seal state (`✓`/`⏳`), per
//! `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://command/dispatch_queue`, cadence 2s (`DESIGN_P1.md` §1).

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// Queue depth above this count paints the headline high-priority.
pub const DEPTH_HIGH_THRESHOLD: usize = 5;
/// Oldest-queued-dispatch age (milliseconds) beyond which it is considered
/// stuck.
pub const OLDEST_STUCK_MS: u64 = 60_000;
/// A pending (unsealed) dispatch older than this (milliseconds) is flagged.
pub const UNSEALED_WARN_MS: u64 = 10_000;
/// The number of recent dispatches this module surfaces
/// (`specs/TAB_TOPOLOGY_AND_GLASS.md` §5: "last 5 dispatches").
pub const RECENT_DISPATCH_ROWS: usize = 5;

/// One recently-queued dispatch and its readback-seal state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchEntry {
    /// The dispatch's stable id.
    pub id: String,
    /// `true` once the dispatch's readback has sealed (`✓`); `false` while
    /// still pending (`⏳`).
    pub sealed: bool,
    /// The dispatch's own age, in milliseconds.
    pub age_ms: u64,
}

impl DispatchEntry {
    /// Builds a dispatch entry.
    #[must_use]
    pub fn new(id: impl Into<String>, sealed: bool, age_ms: u64) -> Self {
        Self {
            id: id.into(),
            sealed,
            age_ms,
        }
    }
}

/// The pure state `dispatch_queue` renders from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchQueueState {
    /// The current queue depth.
    pub depth: usize,
    /// The oldest queued dispatch's age, in milliseconds.
    pub oldest_age_ms: u64,
    /// Up to [`RECENT_DISPATCH_ROWS`] most recent dispatches.
    pub recent: Vec<DispatchEntry>,
    /// `true` if the daemon-side depth series has been oscillating near
    /// [`DEPTH_HIGH_THRESHOLD`] (a pre-computed signal; this module owns no
    /// clock or history of its own).
    pub oscillating: bool,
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
        "../../../modules-fixtures/command/dispatch_queue/module.toml"
    ))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(
    contract: &ModuleContract,
    state: &DispatchQueueState,
) -> Result<ModuleFrame, RenderError> {
    let mut alarms = Vec::new();
    if state.oldest_age_ms > OLDEST_STUCK_MS {
        alarms.push(ActiveAlarm::new("oldest_dispatch_stuck", format!("{}ms", state.oldest_age_ms)));
    }
    if state.depth > DEPTH_HIGH_THRESHOLD {
        alarms.push(ActiveAlarm::new("queue_depth_high", format!("depth={}", state.depth)));
    }
    let unsealed = state.recent.iter().any(|d| !d.sealed && d.age_ms > UNSEALED_WARN_MS);
    if unsealed {
        alarms.push(ActiveAlarm::new("dispatch_unsealed", ""));
    }
    if state.oscillating {
        alarms.push(ActiveAlarm::new("dispatch_flapping", ""));
    }

    let headline = format!("Q depth={} oldest={}ms", state.depth, state.oldest_age_ms);
    let computed_color = if state.oldest_age_ms > OLDEST_STUCK_MS {
        Color::Red
    } else if state.depth > DEPTH_HIGH_THRESHOLD {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .recent
        .iter()
        .take(RECENT_DISPATCH_ROWS)
        .map(|entry| {
            let seal = if entry.sealed { "\u{2713}" } else { "\u{23f3}" };
            let color = if entry.sealed { Color::DimWhite } else { Color::Cyan };
            ActionableRow::new(entry.id.clone(), format!("{seal} {}ms", entry.age_ms), color, state.staleness)
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: a shallow, fully-sealed queue.
#[must_use]
pub fn fixture_healthy() -> DispatchQueueState {
    DispatchQueueState {
        depth: 1,
        oldest_age_ms: 500,
        recent: vec![
            DispatchEntry::new("dispatch-1", true, 400),
            DispatchEntry::new("dispatch-2", true, 200),
        ],
        oscillating: false,
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: depth over budget and one dispatch unsealed past
/// its warn window — under the alarm budget.
#[must_use]
pub fn fixture_degraded() -> DispatchQueueState {
    DispatchQueueState {
        depth: 6,
        oldest_age_ms: 5_000,
        recent: vec![
            DispatchEntry::new("dispatch-3", false, 15_000),
            DispatchEntry::new("dispatch-4", true, 100),
        ],
        oscillating: false,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> DispatchQueueState {
    let mut state = fixture_healthy();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> DispatchQueueState {
    DispatchQueueState {
        depth: 10,
        oldest_age_ms: 90_000,
        recent: vec![DispatchEntry::new("dispatch-5", false, 20_000)],
        oscillating: true,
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
        assert_eq!(contract.topic(), "lattice://command/dispatch_queue");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark_with_sealed_glyphs() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.rows.iter().all(|row| row.text.contains('\u{2713}')));
    }

    #[test]
    fn degraded_fixture_shows_depth_and_unsealed_alarms_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"queue_depth_high"));
        assert!(ids.contains(&"dispatch_unsealed"));
        assert!(frame.rows.iter().any(|row| row.text.contains('\u{23f3}')));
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
        assert_eq!(frame.alarms.shown[0].id, "oldest_dispatch_stuck");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
        assert_eq!(frame.alarms.shown[2].id, "dispatch_unsealed");
    }

    #[test]
    fn recent_rows_are_capped_at_the_row_budget() {
        let contract = contract().expect("valid");
        let mut state = fixture_healthy();
        state.recent = (0..7)
            .map(|i| super::DispatchEntry::new(format!("d-{i}"), true, 10))
            .collect();
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows.len(), super::RECENT_DISPATCH_ROWS);
    }
}
