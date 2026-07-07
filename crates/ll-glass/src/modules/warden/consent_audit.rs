//! Warden Glass — `consent_audit`: the `consent_audit` feed plus a typed
//! seam for the receipt-coverage audit's invariant #9, per
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §5/§7. Topic
//! `lattice://warden/consent_audit`.
//!
//! Renders directly from `ll-comms`'s frozen P4 shared types — no fork of
//! [`ConsentAuditRow`] or [`CoverageReport`]'s own field shapes. A
//! Watcher/bay mutation attempt REFUSED renders Red and fires an alarm
//! (never merely logged); an `arming_gated` decision (an action permitted
//! specifically because a `factory.authorize.*` key reads armed) paints
//! [`Color::Violet`] directly — the color grammar's dedicated "arming-key
//! state" class ([`crate::renderkit::color::Color`]'s own doc: "arming-key
//! states (violet)") — a manual row-color choice outside the ISA-18.2
//! alarm-priority mapping, exactly like [`crate::modules::support::
//! SeatState`]'s own per-state color table. The receipt-coverage report is
//! `Option`-wrapped: `None` (T4.6's reconciler has not run yet) renders an
//! honest, non-alarming `Journal`-priority diagnostic, never a fabricated
//! "all covered" green.

use ll_comms::blackboard::schema::ConsentAuditRow;
use ll_comms::receipt_coverage::verdict::CoverageReport;

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// The maximum number of consent-audit rows this module renders per frame
/// before the overflow alarm fires (mirrors `command::attention_inbox`'s
/// own top-N convention, sized to [`crate::renderkit::rows::
/// MAX_ACTIONABLE_ROWS`]).
pub const TOP_CONSENT_ROWS: usize = 9;

/// The pure state `consent_audit` renders from: the `consent_audit` feed
/// (as [`ConsentAuditRow`]s, never re-derived) plus an optional
/// receipt-coverage report (invariant #9's typed seam — `None` until
/// T4.6's reconciler has produced one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentAuditState {
    /// The consent-audit feed. Caller-ordered (this module does not
    /// re-sort by time — [`ConsentAuditRow`] carries no timestamp field).
    pub events: Vec<ConsentAuditRow>,
    /// The most recent receipt-coverage audit, if T4.6's reconciler has
    /// produced one yet.
    pub coverage: Option<CoverageReport>,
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
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/warden/consent_audit/module.toml"))
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &ConsentAuditState) -> Result<ModuleFrame, RenderError> {
    let refused_count = state.events.iter().filter(|event| event.decision == "refused").count();
    let armed_count = state.events.iter().filter(|event| event.decision == "arming_gated").count();
    let evolution_count = state.events.iter().filter(|event| event.decision == "evolution_apply").count();

    let mut alarms = Vec::new();
    if refused_count > 0 {
        alarms.push(ActiveAlarm::new("consent_refused", format!("{refused_count} event(s)")));
    }
    if evolution_count > 0 {
        alarms.push(ActiveAlarm::new("evolution_apply_pending", format!("{evolution_count} event(s)")));
    }
    if state.events.len() > TOP_CONSENT_ROWS {
        alarms.push(ActiveAlarm::new("consent_feed_overflow", format!("{} events", state.events.len())));
    }
    let coverage_missing = state.coverage.as_ref().is_some_and(|report| !report.all_covered());
    if coverage_missing {
        let missing = state.coverage.as_ref().map_or(0, CoverageReport::missing_count);
        alarms.push(ActiveAlarm::new("receipt_coverage_missing", format!("{missing} missing")));
    } else if state.coverage.is_none() {
        alarms.push(ActiveAlarm::new("receipt_coverage_pending", ""));
    }

    let headline = format!("{} consent event(s), {armed_count} armed-action", state.events.len());
    let computed_color = if refused_count > 0 || coverage_missing {
        Color::Red
    } else if armed_count > 0 {
        Color::Violet
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .events
        .iter()
        .take(TOP_CONSENT_ROWS)
        .map(|event| {
            let color = match event.decision.as_str() {
                "refused" => Color::Red,
                "arming_gated" => Color::Violet,
                "evolution_apply" => Color::Amber,
                _ => Color::DimWhite,
            };
            let reason = event.reason.as_deref().unwrap_or("-");
            ActionableRow::new(
                format!("{} {}", event.bay_id, event.decision),
                format!("{} \u{b7} {reason}", event.permission_class.as_str()),
                color,
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: one ordinary `auto` decision, no refusals, a fully
/// covered receipt-coverage report.
#[must_use]
pub fn fixture_healthy() -> ConsentAuditState {
    ConsentAuditState {
        events: vec![ConsentAuditRow {
            decision_id: "d-1".to_string(),
            bay_id: "bay-orchestrator".to_string(),
            permission_class: ll_core::PermissionClass::Read,
            decision: "auto".to_string(),
            reason: None,
        }],
        coverage: Some(CoverageReport::new(vec![
            ll_comms::receipt_coverage::verdict::CoverageVerdict::Covered { event: "gate.seal".to_string() },
        ])),
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one armed-action decision (VIOLET surfacing), no
/// coverage report yet (honest-pending, `Journal`-priority only).
#[must_use]
pub fn fixture_degraded() -> ConsentAuditState {
    ConsentAuditState {
        events: vec![ConsentAuditRow {
            decision_id: "d-2".to_string(),
            bay_id: "bay-watcher".to_string(),
            permission_class: ll_core::PermissionClass::Armed,
            decision: "arming_gated".to_string(),
            reason: Some("factory.authorize.loomlattice-habitat armed".to_string()),
        }],
        coverage: None,
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> ConsentAuditState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: a refusal, an evolution-apply decision, an overflowing
/// feed, and a red receipt-coverage report — all four non-`Journal`
/// registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> ConsentAuditState {
    let mut events = vec![
        ConsentAuditRow {
            decision_id: "d-refused".to_string(),
            bay_id: "bay-watcher".to_string(),
            permission_class: ll_core::PermissionClass::ProcessControl,
            decision: "refused".to_string(),
            reason: Some("Watcher bay is structurally read-only".to_string()),
        },
        ConsentAuditRow {
            decision_id: "d-evo".to_string(),
            bay_id: "bay-evolution".to_string(),
            permission_class: ll_core::PermissionClass::EvolutionApply,
            decision: "evolution_apply".to_string(),
            reason: Some("awaiting human review".to_string()),
        },
    ];
    for i in 0..TOP_CONSENT_ROWS {
        events.push(ConsentAuditRow {
            decision_id: format!("d-auto-{i}"),
            bay_id: "bay-orchestrator".to_string(),
            permission_class: ll_core::PermissionClass::Read,
            decision: "auto".to_string(),
            reason: None,
        });
    }
    ConsentAuditState {
        events,
        coverage: Some(CoverageReport::new(vec![
            ll_comms::receipt_coverage::verdict::CoverageVerdict::Missing {
                event: "gate.seal".to_string(),
                expected_action: "gate.seal.receipt".to_string(),
            },
        ])),
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{
        contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render, ConsentAuditState,
        TOP_CONSENT_ROWS,
    };
    use crate::contract::AlarmPriority;
    use crate::renderkit::{Color, Staleness};
    use ll_comms::blackboard::schema::ConsentAuditRow;
    use ll_comms::receipt_coverage::verdict::{CoverageReport, CoverageVerdict};
    use ll_core::PermissionClass;

    fn auto_event(id: &str) -> ConsentAuditRow {
        ConsentAuditRow {
            decision_id: id.to_string(),
            bay_id: "bay-orchestrator".to_string(),
            permission_class: PermissionClass::Read,
            decision: "auto".to_string(),
            reason: None,
        }
    }

    #[test]
    fn contract_registers_five_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 5);
        assert_eq!(contract.topic(), "lattice://warden/consent_audit");
    }

    #[test]
    fn healthy_fixture_is_quiet_with_a_fully_covered_report() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn degraded_fixture_renders_violet_headline_for_an_armed_action() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.headline_color, Color::Violet);
    }

    #[test]
    fn degraded_fixture_armed_row_is_violet() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Violet);
    }

    #[test]
    fn degraded_fixture_fires_only_the_journal_pending_alarm() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["receipt_coverage_pending"]);
    }

    #[test]
    fn degraded_fixture_has_attention_due_to_violet_headline() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert!(frame.has_attention(), "VIOLET armed-action surfacing must not render quiet-dark");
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
        assert_eq!(frame.alarms.shown[0].id, "consent_refused");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn flood_fixture_refused_row_is_red() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Red);
    }

    #[test]
    fn flood_fixture_rows_are_capped_at_the_row_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows.len(), TOP_CONSENT_ROWS);
    }

    #[test]
    fn refused_event_fires_consent_refused_and_paints_red_headline() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState {
            events: vec![ConsentAuditRow {
                decision_id: "d-x".to_string(),
                bay_id: "bay-watcher".to_string(),
                permission_class: PermissionClass::ProcessControl,
                decision: "refused".to_string(),
                reason: Some("read-only bay".to_string()),
            }],
            coverage: Some(CoverageReport::new(vec![CoverageVerdict::Covered { event: "e".to_string() }])),
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline_color, Color::Red);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"consent_refused"));
    }

    #[test]
    fn a_missing_receipt_coverage_report_reddens_the_headline_even_with_no_refusals() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState {
            events: vec![auto_event("d-1")],
            coverage: Some(CoverageReport::new(vec![CoverageVerdict::Missing {
                event: "gate.seal".to_string(),
                expected_action: "gate.seal.receipt".to_string(),
            }])),
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline_color, Color::Red);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"receipt_coverage_missing"));
    }

    #[test]
    fn a_fully_covered_report_fires_neither_coverage_alarm() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState {
            events: vec![auto_event("d-1")],
            coverage: Some(CoverageReport::new(vec![CoverageVerdict::Covered { event: "e".to_string() }])),
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"receipt_coverage_missing"));
        assert!(!ids.contains(&"receipt_coverage_pending"));
    }

    #[test]
    fn a_none_coverage_report_fires_only_the_pending_journal_alarm_never_missing() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState { events: vec![auto_event("d-1")], coverage: None, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["receipt_coverage_pending"]);
    }

    #[test]
    fn pending_coverage_alone_does_not_redden_the_headline() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState { events: vec![auto_event("d-1")], coverage: None, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline_color, Color::DimWhite);
    }

    #[test]
    fn pending_coverage_alone_stays_quiet_journal_alarms_do_not_break_quiet() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState { events: vec![auto_event("d-1")], coverage: None, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.is_quiet(), "a Journal-priority pending alarm must not break quiet-dark");
    }

    #[test]
    fn overflow_alarm_fires_only_once_row_budget_is_exceeded() {
        let contract = contract().expect("valid");
        let events: Vec<ConsentAuditRow> = (0..=TOP_CONSENT_ROWS).map(|i| auto_event(&format!("d-{i}"))).collect();
        let state = ConsentAuditState {
            events,
            coverage: Some(CoverageReport::new(vec![CoverageVerdict::Covered { event: "e".to_string() }])),
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"consent_feed_overflow"));
        assert_eq!(frame.rows.len(), TOP_CONSENT_ROWS);
    }

    #[test]
    fn overflow_alarm_does_not_fire_at_exactly_the_row_budget() {
        let contract = contract().expect("valid");
        let events: Vec<ConsentAuditRow> = (0..TOP_CONSENT_ROWS).map(|i| auto_event(&format!("d-{i}"))).collect();
        let state = ConsentAuditState {
            events,
            coverage: Some(CoverageReport::new(vec![CoverageVerdict::Covered { event: "e".to_string() }])),
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"consent_feed_overflow"));
    }

    #[test]
    fn empty_events_with_a_covered_report_renders_fully_quiet() {
        let contract = contract().expect("valid");
        let state =
            ConsentAuditState { events: Vec::new(), coverage: Some(CoverageReport::default()), staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.rows.is_empty());
    }

    #[test]
    fn row_value_includes_the_permission_class_and_reason() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState {
            events: vec![ConsentAuditRow {
                decision_id: "d-1".to_string(),
                bay_id: "bay-a".to_string(),
                permission_class: PermissionClass::LocalWrite,
                decision: "policy".to_string(),
                reason: Some("workspace file write".to_string()),
            }],
            coverage: None,
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("local_write"));
        assert!(frame.rows[0].text.contains("workspace file write"));
    }

    #[test]
    fn a_missing_reason_renders_the_placeholder_dash() {
        let contract = contract().expect("valid");
        let state = ConsentAuditState { events: vec![auto_event("d-1")], coverage: None, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.ends_with('-'));
    }
}
