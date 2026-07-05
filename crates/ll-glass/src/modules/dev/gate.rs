//! Dev Glass — `gate` (Bays 3-4): the 4-stage gate receipt (check/clippy/
//! pedantic/test) with the last receipt id and age, red on any failing
//! stage, per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5. Topic
//! `lattice://dev/gate`, pushed on event (`DESIGN_P1.md` §1).

use ll_core::{CoreError, ReceiptId};

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{
    build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame,
};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// A gate receipt older than this (milliseconds) is flagged stale.
pub const RECEIPT_STALE_MS: u64 = 600_000;

/// The pure state `gate` renders from: the workspace quality gate's
/// `check -> clippy -D warnings -> clippy -D warnings -W pedantic -> test`
/// chain (per the habitat's Quality Gate Protocol).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateState {
    /// `true` if `cargo check` passed.
    pub check_passed: bool,
    /// `true` if `cargo clippy -- -D warnings` passed.
    pub clippy_passed: bool,
    /// `true` if the pedantic clippy pass passed.
    pub pedantic_passed: bool,
    /// Passing test count from the last `cargo test` run.
    pub test_pass_count: u32,
    /// Failing test count from the last `cargo test` run.
    pub test_fail_count: u32,
    /// The last gate receipt id, if one has been minted yet.
    pub receipt_id: Option<ReceiptId>,
    /// The last gate receipt's age, in milliseconds (meaningless when
    /// [`GateState::receipt_id`] is `None`).
    pub receipt_age_ms: u64,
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
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/dev/gate/module.toml"))
}

/// Returns the ISA-18.2 pass/fail glyph for one boolean gate stage.
fn stage_glyph(passed: bool) -> &'static str {
    if passed {
        "\u{2713}"
    } else {
        "\u{2717}"
    }
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &GateState) -> Result<ModuleFrame, RenderError> {
    let any_stage_failed = !state.check_passed || !state.clippy_passed || !state.pedantic_passed;
    let has_regressions = state.test_fail_count > 0;
    let receipt_stale = state.receipt_id.is_some() && state.receipt_age_ms > RECEIPT_STALE_MS;
    let receipt_missing = state.receipt_id.is_none();

    let mut alarms = Vec::new();
    // Each failing stage mints its own `gate_stage_failed` instance (same
    // id, distinct detail) rather than one combined boolean, so an
    // adversarial gate run (multiple stages red at once) is reported as
    // multiple real signals instead of collapsing them into one before the
    // alarm-budget pipeline ever sees them.
    if !state.check_passed {
        alarms.push(ActiveAlarm::new("gate_stage_failed", "check"));
    }
    if !state.clippy_passed {
        alarms.push(ActiveAlarm::new("gate_stage_failed", "clippy"));
    }
    if !state.pedantic_passed {
        alarms.push(ActiveAlarm::new("gate_stage_failed", "pedantic"));
    }
    if has_regressions {
        alarms.push(ActiveAlarm::new(
            "gate_test_regressions",
            format!("{} failing", state.test_fail_count),
        ));
    }
    if receipt_stale {
        alarms.push(ActiveAlarm::new("gate_receipt_stale", ""));
    }
    if receipt_missing {
        alarms.push(ActiveAlarm::new("gate_receipt_missing", ""));
    }

    let headline = format!(
        "check {} clippy {} pedantic {} test {}/{}",
        stage_glyph(state.check_passed),
        stage_glyph(state.clippy_passed),
        stage_glyph(state.pedantic_passed),
        state.test_pass_count,
        state.test_fail_count
    );
    let computed_color = if any_stage_failed || has_regressions {
        Color::Red
    } else if receipt_stale {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let receipt_text = match &state.receipt_id {
        Some(id) => format!("{id} \u{b7} {}ms", state.receipt_age_ms),
        None => "none".to_string(),
    };
    let receipt_color = if receipt_missing {
        Color::Grey
    } else if receipt_stale {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let rows = vec![ActionableRow::new("receipt", receipt_text, receipt_color, state.staleness)];

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// The healthy fixture: all three boolean stages pass, no failing tests, a
/// fresh receipt.
///
/// # Errors
///
/// Returns [`CoreError`] if the embedded receipt id literal fails
/// validation — a defect in this crate, never a runtime condition.
pub fn fixture_healthy() -> Result<GateState, CoreError> {
    Ok(GateState {
        check_passed: true,
        clippy_passed: true,
        pedantic_passed: true,
        test_pass_count: 84,
        test_fail_count: 0,
        receipt_id: Some(ReceiptId::new("gate-receipt-0001")?),
        receipt_age_ms: 5_000,
        staleness: Staleness::Fresh,
    })
}

/// The degraded fixture: the pedantic stage failed — under the alarm
/// budget.
///
/// # Errors
///
/// See [`fixture_healthy`].
pub fn fixture_degraded() -> Result<GateState, CoreError> {
    let mut state = fixture_healthy()?;
    state.pedantic_passed = false;
    Ok(state)
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
///
/// # Errors
///
/// See [`fixture_healthy`].
pub fn fixture_stale() -> Result<GateState, CoreError> {
    let mut state = fixture_healthy()?;
    state.staleness = Staleness::Stale;
    Ok(state)
}

/// The flood fixture: all four registered alarms fire at once.
#[must_use]
pub fn fixture_flood() -> GateState {
    GateState {
        check_passed: false,
        clippy_passed: false,
        pedantic_passed: false,
        test_pass_count: 60,
        test_fail_count: 3,
        receipt_id: None,
        receipt_age_ms: 0,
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
        assert_eq!(contract.topic(), "lattice://dev/gate");
    }

    #[test]
    fn healthy_fixture_renders_quiet_dark_with_all_ticks() {
        let contract = contract().expect("valid");
        let state = fixture_healthy().expect("valid");
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "check \u{2713} clippy \u{2713} pedantic \u{2713} test 84/0");
    }

    #[test]
    fn degraded_fixture_fires_stage_failed_under_budget() {
        let contract = contract().expect("valid");
        let state = fixture_degraded().expect("valid");
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        assert_eq!(frame.alarms.shown[0].id, "gate_stage_failed");
        assert!(frame.headline.contains('\u{2717}'));
        assert_eq!(frame.headline_color, Color::Red);
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let state = fixture_stale().expect("valid");
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_two_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        // Three failing stages each mint their own `gate_stage_failed`
        // (critical) instance, already filling the 3-alarm budget on their
        // own; `gate_test_regressions` (high) and `gate_receipt_missing`
        // (journal) are both suppressed behind them.
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 2);
        assert!(frame.alarms.shown.iter().all(|a| a.id == "gate_stage_failed"));
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn missing_receipt_renders_none_in_grey() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert!(frame.rows[0].text.contains("none"));
        assert_eq!(frame.rows[0].color, Color::Grey);
    }
}
