//! Hermes Glass — `bridges`: per-bridge breaker-FSM health (federation with
//! honesty), per `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §4/§5. Topic
//! `lattice://hermes/bridges`.
//!
//! Renders from [`BreakerState`] and [`BridgeId`] (`ll-comms`'s frozen P4
//! shared types, D4) — this module never depends on `ll_comms::bridges::
//! probe`'s typed clients or recorded-probe fixtures (T4.3's own write
//! lease), only on the breaker FSM's already-fully-specified state shape.
//! An `Open` breaker's bridge renders DEGRADED (grey), never a fabricated
//! green (there is no green in [`Color`] at all) — the same honest-degraded
//! law [`super::rungs`] applies to a dead rung.

use ll_comms::bridges::breaker::BreakerState;
use ll_comms::bridges::registry::BridgeId;

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// A probe latency at or above this many milliseconds is considered high
/// for a federated bridge (this module's own threshold).
pub const LATENCY_HIGH_MS: u64 = 2_000;

/// One bridge's render-facing status: its breaker FSM state and its last
/// known probe latency, if any has ever succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeStatus {
    /// The bridge this status describes.
    pub bridge: BridgeId,
    /// The bridge's breaker FSM state.
    pub breaker: BreakerState,
    /// The bridge's last probe latency, in milliseconds, if one has ever
    /// succeeded.
    pub latency_ms: Option<u64>,
}

impl BridgeStatus {
    /// Builds a bridge status entry.
    #[must_use]
    pub fn new(bridge: BridgeId, breaker: BreakerState, latency_ms: Option<u64>) -> Self {
        Self { bridge, breaker, latency_ms }
    }
}

/// The pure state `bridges` renders from: one [`BridgeStatus`] per bridge
/// the daemon currently tracks (honestly a subset of [`BridgeId::ALL`] when
/// the daemon has not yet probed every bridge — never padded to eight
/// fabricated entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgesState {
    /// The tracked bridges' statuses.
    pub bridges: Vec<BridgeStatus>,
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
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/hermes/bridges/module.toml"))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &BridgesState) -> Result<ModuleFrame, RenderError> {
    let open_count = state.bridges.iter().filter(|status| status.breaker.is_open()).count();
    let half_open_count = state.bridges.iter().filter(|status| status.breaker.is_half_open()).count();
    let high_latency = state.bridges.iter().any(|status| status.latency_ms.is_some_and(|ms| ms >= LATENCY_HIGH_MS));

    let mut alarms = Vec::new();
    if open_count >= 1 {
        alarms.push(ActiveAlarm::new("bridge_open", format!("{open_count} bridge(s)")));
    }
    if open_count > 1 {
        alarms.push(ActiveAlarm::new("multiple_bridges_open", ""));
    }
    if half_open_count > 0 {
        alarms.push(ActiveAlarm::new("bridge_half_open", format!("{half_open_count} bridge(s)")));
    }
    if high_latency {
        alarms.push(ActiveAlarm::new("latency_high", ""));
    }

    let total = state.bridges.len();
    let closed_count = state.bridges.iter().filter(|status| status.breaker.is_closed()).count();
    let headline = format!("{closed_count}/{total} bridge(s) closed");
    // Honest-degraded law: an open/half-open breaker's headline paints
    // Grey/Cyan (degraded), never Red/Amber from the headline alone.
    let computed_color = if open_count > 0 {
        Color::Grey
    } else if half_open_count > 0 {
        Color::Cyan
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .bridges
        .iter()
        .map(|status| {
            let color = if status.breaker.is_open() {
                Color::Grey
            } else if status.breaker.is_half_open() {
                Color::Cyan
            } else {
                Color::DimWhite
            };
            let latency = status.latency_ms.map_or_else(|| "?ms".to_string(), |ms| format!("{ms}ms"));
            ActionableRow::new(
                status.bridge.as_str(),
                format!("{} {latency}", status.breaker.as_str()),
                color,
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: every bridge closed, latencies well under the
/// threshold.
#[must_use]
pub fn fixture_healthy() -> BridgesState {
    BridgesState {
        bridges: BridgeId::ALL
            .into_iter()
            .map(|bridge| BridgeStatus::new(bridge, BreakerState::closed(), Some(50)))
            .collect(),
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one bridge's breaker is open — under the alarm
/// budget (only `bridge_open` fires).
#[must_use]
pub fn fixture_degraded() -> BridgesState {
    BridgesState {
        bridges: vec![
            BridgeStatus::new(BridgeId::Orac, BreakerState::Open { elapsed_since_open: std::time::Duration::ZERO }, None),
            BridgeStatus::new(BridgeId::Pv2, BreakerState::closed(), Some(60)),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> BridgesState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: two open breakers, one half-open, and one bridge
/// with high latency — all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> BridgesState {
    BridgesState {
        bridges: vec![
            BridgeStatus::new(BridgeId::Orac, BreakerState::Open { elapsed_since_open: std::time::Duration::ZERO }, None),
            BridgeStatus::new(BridgeId::Pv2, BreakerState::Open { elapsed_since_open: std::time::Duration::ZERO }, None),
            BridgeStatus::new(BridgeId::Synthex, BreakerState::HalfOpen { consecutive_successes: 1 }, Some(500)),
            BridgeStatus::new(BridgeId::Wfe, BreakerState::closed(), Some(5_000)),
        ],
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use std::time::Duration;

    use super::{
        contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render, BridgeStatus,
        LATENCY_HIGH_MS,
    };
    use crate::contract::AlarmPriority;
    use crate::renderkit::{Color, Staleness};
    use ll_comms::bridges::breaker::BreakerState;
    use ll_comms::bridges::registry::BridgeId;

    #[test]
    fn contract_registers_four_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://hermes/bridges");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark_with_eight_rows() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.rows.len(), 8);
        assert_eq!(frame.headline, "8/8 bridge(s) closed");
    }

    #[test]
    fn degraded_fixture_fires_only_bridge_open_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["bridge_open"]);
    }

    #[test]
    fn degraded_fixture_headline_is_grey_not_red() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
    }

    #[test]
    fn degraded_fixture_open_bridge_row_renders_grey() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Grey);
        assert!(frame.rows[0].text.contains("open"));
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
        assert_eq!(frame.alarms.shown[0].id, "bridge_open");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn flood_fixture_fires_multiple_bridges_open_with_two_opens() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"multiple_bridges_open"));
    }

    #[test]
    fn a_single_open_breaker_does_not_fire_multiple_bridges_open() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"multiple_bridges_open"));
    }

    #[test]
    fn half_open_breaker_renders_cyan_row_and_fires_its_own_alarm() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(BridgeId::Lcm, BreakerState::HalfOpen { consecutive_successes: 2 }, Some(80))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Cyan);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"bridge_half_open"));
    }

    #[test]
    fn half_open_only_headline_is_cyan_not_grey() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(BridgeId::Lcm, BreakerState::HalfOpen { consecutive_successes: 2 }, Some(80))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline_color, Color::Cyan);
    }

    #[test]
    fn high_latency_fires_at_exactly_the_threshold() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(BridgeId::Me, BreakerState::closed(), Some(LATENCY_HIGH_MS))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"latency_high"));
    }

    #[test]
    fn latency_just_under_the_threshold_does_not_fire() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(BridgeId::Me, BreakerState::closed(), Some(LATENCY_HIGH_MS - 1))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn a_bridge_with_no_probe_yet_renders_the_unknown_latency_placeholder() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(BridgeId::Tierwright, BreakerState::closed(), None)],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("?ms"));
        assert!(frame.alarms.shown.is_empty(), "an absent probe must never fabricate a latency alarm");
    }

    #[test]
    fn an_honestly_partial_bridge_report_never_pads_to_eight_rows() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(BridgeId::Orac, BreakerState::closed(), Some(10))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows.len(), 1);
        assert_eq!(frame.headline, "1/1 bridge(s) closed");
    }

    #[test]
    fn empty_bridge_report_renders_quiet_with_no_rows() {
        let contract = contract().expect("valid");
        let state = super::BridgesState { bridges: Vec::new(), staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows.is_empty());
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "0/0 bridge(s) closed");
    }

    #[test]
    fn row_labels_use_the_bridges_canonical_wire_id() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        let labels: Vec<&str> = frame.rows.iter().map(|r| r.text.as_str()).collect();
        assert!(labels.iter().any(|l| l.contains("orac")));
        assert!(labels.iter().any(|l| l.contains("tierwright")));
    }

    #[test]
    fn bridge_status_new_sets_all_three_fields() {
        let status = BridgeStatus::new(BridgeId::Me, BreakerState::closed(), Some(42));
        assert_eq!(status.bridge, BridgeId::Me);
        assert!(status.breaker.is_closed());
        assert_eq!(status.latency_ms, Some(42));
    }

    #[test]
    fn open_breaker_with_nonzero_elapsed_still_renders_grey() {
        let contract = contract().expect("valid");
        let state = super::BridgesState {
            bridges: vec![BridgeStatus::new(
                BridgeId::Synthex,
                BreakerState::Open { elapsed_since_open: Duration::from_secs(3) },
                None,
            )],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Grey);
    }
}
