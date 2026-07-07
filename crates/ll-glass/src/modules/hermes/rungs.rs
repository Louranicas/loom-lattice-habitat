//! Hermes Glass — `rungs`: per-rung comms-ladder health, per
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §5 ("Hermes Glass — rung
//! health render (stale NEVER green, ISA-18.2 kit as-built)"). Topic
//! `lattice://hermes/rungs`.
//!
//! Renders from [`Rung`] (`ll-comms`'s frozen P4 shared type, D4) — this
//! module never depends on `ll_comms::ladder::descent`'s own decision-policy
//! internals (T4.4a's write lease), only on the four rungs' fixed identity
//! and descent order. The honest-degraded law governs a dead rung exactly
//! like a dead federated bridge ([`super::bridges`]): a rung this daemon
//! currently cannot reach renders DEGRADED (grey), never a fabricated green
//! (there is no green in [`Color`] at all) and never silently hidden.

use ll_comms::ladder::rung::Rung;

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// A rung's in-flight dispatch count at or above this many is considered a
/// backlog worth surfacing (this module's own threshold — no shared
/// constant elsewhere in the corpus defines one for the ladder).
pub const IN_FLIGHT_BACKLOG_THRESHOLD: u32 = 10;

/// One rung's render-facing status: whether the daemon's ladder currently
/// considers it reachable, and how many dispatches are presently sitting
/// at it. A pure per-module state shape (deliberately distinct from
/// `ll_comms::ladder::descent::LadderRun`, which is this crate's own
/// process-local decision tracker, not a render input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RungStatus {
    /// The rung this status describes.
    pub rung: Rung,
    /// `true` if the daemon's most recent attempt at this rung succeeded
    /// (or no attempt has failed there yet); `false` once this rung has at
    /// least one consecutive failure the daemon has not yet cleared with a
    /// success.
    pub reachable: bool,
    /// The number of dispatches currently sitting at this rung (retrying,
    /// or about to descend past it).
    pub in_flight: u32,
}

impl RungStatus {
    /// Builds a rung status entry.
    #[must_use]
    pub fn new(rung: Rung, reachable: bool, in_flight: u32) -> Self {
        Self { rung, reachable, in_flight }
    }
}

/// The pure state `rungs` renders from: one [`RungStatus`] per rung the
/// daemon currently tracks (honestly a subset when the daemon has not yet
/// reported on every rung — never padded to four fabricated entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RungsState {
    /// The tracked rungs' statuses.
    pub rungs: Vec<RungStatus>,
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
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/hermes/rungs/module.toml"))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &RungsState) -> Result<ModuleFrame, RenderError> {
    let total = state.rungs.len();
    let dead_count = state.rungs.iter().filter(|status| !status.reachable).count();
    let fleet_ctl_dead = state.rungs.iter().any(|status| status.rung == Rung::FleetCtl && !status.reachable);
    let majority_dead = total > 0 && dead_count.saturating_mul(2) > total;
    let any_backlog = state.rungs.iter().any(|status| status.in_flight >= IN_FLIGHT_BACKLOG_THRESHOLD);

    let mut alarms = Vec::new();
    if fleet_ctl_dead {
        alarms.push(ActiveAlarm::new("fleet_ctl_dead", ""));
    }
    if dead_count > 0 {
        alarms.push(ActiveAlarm::new("rung_dead", format!("{dead_count} rung(s)")));
    }
    if majority_dead {
        alarms.push(ActiveAlarm::new("majority_dead", ""));
    }
    if any_backlog {
        alarms.push(ActiveAlarm::new("in_flight_backlog", ""));
    }

    let reachable_count = total.saturating_sub(dead_count);
    let headline = format!("{reachable_count}/{total} rung(s) reachable");
    // Honest-degraded law: a dead rung's headline paints Cyan (a
    // "something to look at, not yet green-fabricated" signal), never Red
    // or Amber from this headline alone — the alarm table is what actually
    // raises attention priority.
    let computed_color = if dead_count > 0 { Color::Cyan } else { Color::DimWhite };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .rungs
        .iter()
        .map(|status| {
            let color = if status.reachable { Color::DimWhite } else { Color::Grey };
            let label = format!("{} {}", status.rung.ordinal(), status.rung);
            let value = if status.reachable {
                format!("{} in-flight", status.in_flight)
            } else {
                format!("{} in-flight DEAD", status.in_flight)
            };
            ActionableRow::new(label, value, color, state.staleness)
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: every rung reachable, modest in-flight counts.
#[must_use]
pub fn fixture_healthy() -> RungsState {
    RungsState {
        rungs: vec![
            RungStatus::new(Rung::ZellijPipe, true, 0),
            RungStatus::new(Rung::AtuinKv, true, 0),
            RungStatus::new(Rung::Pv2Uds, true, 1),
            RungStatus::new(Rung::FleetCtl, true, 0),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one non-terminal rung is dead — under the alarm
/// budget (only `rung_dead` fires).
#[must_use]
pub fn fixture_degraded() -> RungsState {
    RungsState {
        rungs: vec![
            RungStatus::new(Rung::ZellijPipe, true, 2),
            RungStatus::new(Rung::AtuinKv, true, 0),
            RungStatus::new(Rung::Pv2Uds, false, 1),
            RungStatus::new(Rung::FleetCtl, true, 0),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> RungsState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: every rung is dead (including `fleet-ctl`) and one
/// carries a backlog — all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> RungsState {
    RungsState {
        rungs: vec![
            RungStatus::new(Rung::ZellijPipe, false, 3),
            RungStatus::new(Rung::AtuinKv, false, 2),
            RungStatus::new(Rung::Pv2Uds, false, 1),
            RungStatus::new(Rung::FleetCtl, false, 15),
        ],
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{
        contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render, RungStatus,
        IN_FLIGHT_BACKLOG_THRESHOLD,
    };
    use crate::contract::AlarmPriority;
    use crate::renderkit::{Color, Staleness};
    use ll_comms::ladder::rung::Rung;

    #[test]
    fn contract_registers_four_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://hermes/rungs");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "4/4 rung(s) reachable");
    }

    #[test]
    fn healthy_fixture_has_exactly_four_rows() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert_eq!(frame.rows.len(), 4);
    }

    #[test]
    fn degraded_fixture_fires_only_rung_dead_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["rung_dead"]);
    }

    #[test]
    fn degraded_fixture_headline_is_cyan_not_red() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.headline_color, Color::Cyan);
    }

    #[test]
    fn degraded_fixture_dead_rung_row_renders_grey_not_red() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        let dead_row = frame.rows.iter().find(|r| r.text.contains("DEAD")).expect("one dead row");
        assert_eq!(dead_row.color, Color::Grey);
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
        assert_eq!(frame.alarms.shown[0].id, "fleet_ctl_dead");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn flood_fixture_all_rows_render_grey() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
    }

    #[test]
    fn fleet_ctl_dead_alone_still_fires_the_general_rung_dead_alarm_too() {
        let contract = contract().expect("valid");
        let state = super::RungsState {
            rungs: vec![
                RungStatus::new(Rung::ZellijPipe, true, 0),
                RungStatus::new(Rung::AtuinKv, true, 0),
                RungStatus::new(Rung::Pv2Uds, true, 0),
                RungStatus::new(Rung::FleetCtl, false, 0),
            ],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"fleet_ctl_dead"));
        assert!(ids.contains(&"rung_dead"));
    }

    #[test]
    fn majority_dead_fires_only_when_more_than_half_are_dead() {
        let contract = contract().expect("valid");
        // 2 of 4 dead is exactly half, not a majority.
        let half_dead = super::RungsState {
            rungs: vec![
                RungStatus::new(Rung::ZellijPipe, false, 0),
                RungStatus::new(Rung::AtuinKv, false, 0),
                RungStatus::new(Rung::Pv2Uds, true, 0),
                RungStatus::new(Rung::FleetCtl, true, 0),
            ],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &half_dead).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"majority_dead"), "exactly half dead must not fire majority_dead");
    }

    #[test]
    fn majority_dead_fires_when_three_of_four_are_dead() {
        let contract = contract().expect("valid");
        let mostly_dead = super::RungsState {
            rungs: vec![
                RungStatus::new(Rung::ZellijPipe, false, 0),
                RungStatus::new(Rung::AtuinKv, false, 0),
                RungStatus::new(Rung::Pv2Uds, false, 0),
                RungStatus::new(Rung::FleetCtl, true, 0),
            ],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &mostly_dead).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"majority_dead"));
    }

    #[test]
    fn in_flight_backlog_fires_at_exactly_the_threshold() {
        let contract = contract().expect("valid");
        let state = super::RungsState {
            rungs: vec![RungStatus::new(Rung::ZellijPipe, true, IN_FLIGHT_BACKLOG_THRESHOLD)],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"in_flight_backlog"));
    }

    #[test]
    fn in_flight_backlog_does_not_fire_just_under_the_threshold() {
        let contract = contract().expect("valid");
        let state = super::RungsState {
            rungs: vec![RungStatus::new(Rung::ZellijPipe, true, IN_FLIGHT_BACKLOG_THRESHOLD - 1)],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn an_honestly_partial_rung_report_never_pads_to_four_rows() {
        let contract = contract().expect("valid");
        let state = super::RungsState {
            rungs: vec![RungStatus::new(Rung::ZellijPipe, true, 0)],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows.len(), 1);
        assert_eq!(frame.headline, "1/1 rung(s) reachable");
    }

    #[test]
    fn empty_rung_report_renders_quiet_with_no_rows() {
        let contract = contract().expect("valid");
        let state = super::RungsState { rungs: Vec::new(), staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows.is_empty());
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "0/0 rung(s) reachable");
    }

    #[test]
    fn row_labels_include_the_rungs_ordinal_and_display_name() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows[0].text.contains('1'));
        assert!(frame.rows[0].text.contains("zellij_pipe"));
        assert!(frame.rows[1].text.contains('2'));
        assert!(frame.rows[1].text.contains("atuin_kv"));
    }

    #[test]
    fn rung_status_new_sets_all_three_fields() {
        let status = RungStatus::new(Rung::Pv2Uds, false, 7);
        assert_eq!(status.rung, Rung::Pv2Uds);
        assert!(!status.reachable);
        assert_eq!(status.in_flight, 7);
    }
}
