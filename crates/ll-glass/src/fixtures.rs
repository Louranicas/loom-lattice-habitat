//! The healthy/degraded/stale/flood fixture harness (`DESIGN_P1.md` T1.2
//! row: "fixtures.rs (healthy/degraded/stale/flood harness)"). Every fixture
//! bundles a [`ModuleContract`], a [`SpineInput`], a candidate active-alarm
//! list, and a candidate actionable-row list — enough to drive the whole
//! render-kit pipeline (contract validation, hysteresis-free single-shot
//! rendering, budget collapse, staleness) in one call, and reused verbatim
//! by the renderkit test suite below and (later) by T1.4's per-module
//! snapshot corpora.

use ll_core::ReceiptId;
use thiserror::Error;

use crate::contract::{AlarmDef, AlarmPriority, ContractError, ModuleContract};
use crate::renderkit::{
    ActionableRow, ActiveAlarm, AttentionCounts, Color, DaemonState, ReceiptHead, SpineInput,
    Staleness,
};

/// Errors building a [`GlassFixture`]: either the shared fixture contract
/// failed validation, or an embedded typed id (e.g. a [`ReceiptId`])
/// failed its own construction-time validation.
#[derive(Debug, Error)]
pub enum FixtureError {
    /// The embedded fixture `module.toml` failed to validate.
    #[error("fixture contract error: {0}")]
    Contract(#[from] ContractError),
    /// A typed id embedded in a fixture failed its own validation.
    #[error("fixture id error: {0}")]
    Id(#[from] ll_core::CoreError),
}

/// A complete fixture scenario: contract + spine input + candidate active
/// alarms + candidate actionable rows, ready to drive through the full
/// render-kit pipeline in one shot.
#[derive(Debug, Clone)]
pub struct GlassFixture {
    /// The module contract every alarm in this fixture is registered
    /// against.
    pub contract: ModuleContract,
    /// The Universal Spine input for this scenario.
    pub spine: SpineInput,
    /// Active alarms this scenario wants rendered (all registered in
    /// `contract`).
    pub alarms: Vec<ActiveAlarm>,
    /// Actionable rows this scenario wants rendered.
    pub rows: Vec<ActionableRow>,
}

/// Builds the standard fixture [`ModuleContract`]: 5 alarms spanning every
/// ISA-18.2 priority, shared by every fixture in this module.
///
/// # Errors
///
/// Returns [`ContractError`] if the embedded fixture `module.toml` text
/// fails validation (a defect in this crate, not a runtime condition —
/// exercised by `fixture_contract_parses` below).
pub fn fixture_contract() -> Result<ModuleContract, ContractError> {
    ModuleContract::new(
        "fixture-module",
        "Fixture Module",
        "lattice://fixture",
        vec![
            AlarmDef {
                id: "svc_down".to_string(),
                priority: AlarmPriority::Critical,
                message: "service unreachable".to_string(),
            },
            AlarmDef {
                id: "latency_high".to_string(),
                priority: AlarmPriority::High,
                message: "latency budget exceeded".to_string(),
            },
            AlarmDef {
                id: "queue_depth".to_string(),
                priority: AlarmPriority::Medium,
                message: "queue depth elevated".to_string(),
            },
            AlarmDef {
                id: "info_note".to_string(),
                priority: AlarmPriority::Low,
                message: "informational note".to_string(),
            },
            AlarmDef {
                id: "housekeeping".to_string(),
                priority: AlarmPriority::Journal,
                message: "routine housekeeping ran".to_string(),
            },
        ],
    )
}

/// The healthy fixture: daemon live, no active alarms, all rows fresh and
/// dim — the "quiet-dark" scenario every module must be able to render.
///
/// # Errors
///
/// Returns [`FixtureError`] if the shared fixture contract or an embedded
/// typed id fails validation (a defect in this crate, not a runtime
/// condition).
pub fn healthy() -> Result<GlassFixture, FixtureError> {
    let contract = fixture_contract()?;
    let spine = SpineInput {
        session_label: "s-healthy · main".to_string(),
        attention: AttentionCounts::default(),
        receipt_head: Some(ReceiptHead {
            id: ReceiptId::new("receipt-healthy-0001")?,
            age_ms: 50,
        }),
        receipt_cadence_ms: 2000,
        daemon: DaemonState::Live,
        hint: None,
    };
    let rows = vec![
        ActionableRow::new("seat-1", "idle", Color::DimWhite, Staleness::Fresh),
        ActionableRow::new("seat-2", "idle", Color::DimWhite, Staleness::Fresh),
        ActionableRow::new("seat-3", "idle", Color::DimWhite, Staleness::Fresh),
    ];
    Ok(GlassFixture {
        contract,
        spine,
        alarms: Vec::new(),
        rows,
    })
}

/// The degraded fixture: daemon still live, but two mid-severity alarms are
/// active (under the alarm budget, so nothing is suppressed yet).
///
/// # Errors
///
/// See [`healthy`].
pub fn degraded() -> Result<GlassFixture, FixtureError> {
    let contract = fixture_contract()?;
    let spine = SpineInput {
        session_label: "s-degraded · main".to_string(),
        attention: AttentionCounts {
            critical: 0,
            high: 1,
            medium: 1,
            low: 0,
        },
        receipt_head: Some(ReceiptHead {
            id: ReceiptId::new("receipt-degraded-0001")?,
            age_ms: 300,
        }),
        receipt_cadence_ms: 2000,
        daemon: DaemonState::Live,
        hint: Some("→ Alt+4".to_string()),
    };
    let alarms = vec![
        ActiveAlarm::new("latency_high", "seat-2"),
        ActiveAlarm::new("queue_depth", ""),
    ];
    let rows = vec![
        ActionableRow::new("seat-1", "ok", Color::DimWhite, Staleness::Fresh),
        ActionableRow::new("seat-2", "slow", Color::Amber, Staleness::Fresh),
    ];
    Ok(GlassFixture {
        contract,
        spine,
        alarms,
        rows,
    })
}

/// The stale fixture: the daemon socket is down, the receipt head is far
/// past its stale threshold, and every row is marked stale. This is the
/// "degradation drill" scenario (`DESIGN_P1.md` §5 criterion 6) at the
/// render-kit level: everything must render grey with staleness glyphs,
/// never green (there is no green), and the spine must show `DAEMON DOWN`.
///
/// # Errors
///
/// See [`healthy`].
pub fn stale() -> Result<GlassFixture, FixtureError> {
    let contract = fixture_contract()?;
    let spine = SpineInput {
        session_label: "s-stale · main".to_string(),
        attention: AttentionCounts::default(),
        receipt_head: Some(ReceiptHead {
            id: ReceiptId::new("receipt-stale-0001")?,
            age_ms: 120_000,
        }),
        receipt_cadence_ms: 2000,
        daemon: DaemonState::Down,
        hint: None,
    };
    let rows = vec![
        ActionableRow::new("seat-1", "??", Color::Red, Staleness::Stale),
        ActionableRow::new("seat-2", "??", Color::Amber, Staleness::Stale),
    ];
    Ok(GlassFixture {
        contract,
        spine,
        alarms: Vec::new(),
        rows,
    })
}

/// The flood fixture: every alarm in the standard contract fires at once
/// (5 active alarms against a 3-alarm budget), exercising alarm-budget
/// collapse end-to-end.
///
/// # Errors
///
/// See [`healthy`].
pub fn flood() -> Result<GlassFixture, FixtureError> {
    let contract = fixture_contract()?;
    let spine = SpineInput {
        session_label: "s-flood · main".to_string(),
        attention: AttentionCounts {
            critical: 1,
            high: 1,
            medium: 1,
            low: 1,
        },
        receipt_head: Some(ReceiptHead {
            id: ReceiptId::new("receipt-flood-0001")?,
            age_ms: 50,
        }),
        receipt_cadence_ms: 2000,
        daemon: DaemonState::Live,
        hint: None,
    };
    let alarms = vec![
        ActiveAlarm::new("svc_down", ""),
        ActiveAlarm::new("latency_high", "seat-1"),
        ActiveAlarm::new("latency_high", "seat-2"),
        ActiveAlarm::new("queue_depth", ""),
        ActiveAlarm::new("info_note", ""),
        ActiveAlarm::new("housekeeping", ""),
    ];
    Ok(GlassFixture {
        contract,
        spine,
        alarms,
        rows: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::{degraded, fixture_contract, flood, healthy, stale};
    use crate::renderkit::{collapse, render_rows, render_spine, DaemonState};

    #[test]
    fn fixture_contract_parses_and_has_five_alarms() {
        let contract = fixture_contract().expect("valid");
        assert_eq!(contract.alarm_count(), 5);
    }

    #[test]
    fn healthy_fixture_builds_successfully() {
        assert!(healthy().is_ok());
    }

    #[test]
    fn healthy_fixture_has_no_active_alarms() {
        let fixture = healthy().expect("valid");
        assert!(fixture.alarms.is_empty());
    }

    #[test]
    fn healthy_fixture_spine_renders_quiet_dark() {
        let fixture = healthy().expect("valid");
        let frame = render_spine(&fixture.spine);
        assert!(frame.is_quiet_dark());
    }

    #[test]
    fn healthy_fixture_rows_render_without_error_and_stay_dim() {
        let fixture = healthy().expect("valid");
        let rendered = render_rows(&fixture.rows).expect("valid");
        assert!(rendered.iter().all(|row| row.color == crate::renderkit::Color::DimWhite));
    }

    #[test]
    fn healthy_fixture_alarm_collapse_is_trivially_empty() {
        let fixture = healthy().expect("valid");
        let result = collapse(&fixture.contract, &fixture.alarms).expect("valid");
        assert!(result.shown.is_empty());
        assert_eq!(result.suppressed_count, 0);
    }

    #[test]
    fn degraded_fixture_daemon_is_still_live() {
        let fixture = degraded().expect("valid");
        assert_eq!(fixture.spine.daemon, DaemonState::Live);
    }

    #[test]
    fn degraded_fixture_has_alarms_under_budget() {
        let fixture = degraded().expect("valid");
        assert_eq!(fixture.alarms.len(), 2);
        let result = collapse(&fixture.contract, &fixture.alarms).expect("valid");
        assert_eq!(result.suppressed_count, 0);
        assert_eq!(result.shown.len(), 2);
    }

    #[test]
    fn degraded_fixture_spine_is_not_quiet_dark() {
        let fixture = degraded().expect("valid");
        let frame = render_spine(&fixture.spine);
        assert!(!frame.is_quiet_dark());
    }

    #[test]
    fn degraded_fixture_never_shows_daemon_down_banner() {
        let fixture = degraded().expect("valid");
        let frame = render_spine(&fixture.spine);
        assert_ne!(frame.lines[3].text, "DAEMON DOWN");
    }

    #[test]
    fn stale_fixture_daemon_is_down() {
        let fixture = stale().expect("valid");
        assert_eq!(fixture.spine.daemon, DaemonState::Down);
    }

    #[test]
    fn stale_fixture_spine_shows_daemon_down_banner_in_red() {
        let fixture = stale().expect("valid");
        let frame = render_spine(&fixture.spine);
        assert_eq!(frame.lines[3].text, "DAEMON DOWN");
        assert_eq!(frame.lines[3].color, crate::renderkit::Color::Red);
    }

    #[test]
    fn stale_fixture_rows_render_grey_never_green() {
        let fixture = stale().expect("valid");
        let rendered = render_rows(&fixture.rows).expect("valid");
        for row in &rendered {
            assert_eq!(row.color, crate::renderkit::Color::Grey);
            assert!(!row.color.as_str().contains("green"));
            assert!(row.text.contains("⟨stale⟩"));
        }
    }

    #[test]
    fn stale_fixture_never_renders_a_single_dim_white_healthy_looking_row() {
        let fixture = stale().expect("valid");
        let rendered = render_rows(&fixture.rows).expect("valid");
        assert!(!rendered.iter().any(|row| row.color == crate::renderkit::Color::DimWhite));
    }

    #[test]
    fn flood_fixture_has_more_active_alarms_than_the_budget() {
        let fixture = flood().expect("valid");
        assert!(fixture.alarms.len() > crate::renderkit::ALARM_BUDGET);
    }

    #[test]
    fn flood_fixture_collapses_to_budget_plus_suppressed_note() {
        let fixture = flood().expect("valid");
        let result = collapse(&fixture.contract, &fixture.alarms).expect("valid");
        assert_eq!(result.shown.len(), crate::renderkit::ALARM_BUDGET);
        assert!(result.suppressed_note().is_some());
    }

    #[test]
    fn flood_fixture_top_three_are_the_highest_priority_alarms() {
        let fixture = flood().expect("valid");
        let result = collapse(&fixture.contract, &fixture.alarms).expect("valid");
        assert_eq!(result.shown[0].id, "svc_down");
    }

    #[test]
    fn flood_fixture_spine_shows_attention_but_daemon_is_live() {
        let fixture = flood().expect("valid");
        assert_eq!(fixture.spine.daemon, DaemonState::Live);
        let frame = render_spine(&fixture.spine);
        assert!(frame.has_attention());
    }

    #[test]
    fn every_fixture_alarm_is_registered_in_its_own_contract() {
        for fixture in [healthy(), degraded(), stale(), flood()] {
            let fixture = fixture.expect("valid");
            for alarm in &fixture.alarms {
                let alarm_id = &alarm.id;
                assert!(
                    fixture.contract.is_registered(alarm_id),
                    "fixture alarm `{alarm_id}` must be registered"
                );
            }
        }
    }

    #[test]
    fn all_four_fixtures_use_the_same_contract_shape() {
        let contracts: Vec<_> = [healthy(), degraded(), stale(), flood()]
            .into_iter()
            .map(|f| f.expect("valid").contract)
            .collect();
        for contract in &contracts {
            assert_eq!(contract.id(), "fixture-module");
            assert_eq!(contract.alarm_count(), 5);
        }
    }
}
