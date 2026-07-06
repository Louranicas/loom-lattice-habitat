//! `GATE-LL-3`-extending T3.7 acceptance + property tests: the lattice-wide
//! attention-load budget, operator-saturation alarm, silence-debt audit, and
//! aging hand-signal escalation (NA-7/R-17).
//!
//! Acceptance map (task acceptance, extends `GATE-LL-3` attention
//! receipts): (a) an aggregate-load FLOOD fixture (66 in-budget indications)
//! trips the saturation alarm; (b) a silence-debt-audit receipt is minted;
//! (c) an aged hand-signal escalates priority. Plus the real-clock
//! fail-safe law (absent clock ages nobody) and a monotone-in-age property
//! over `escalate` — proven here over generated inputs, not just the fixed
//! examples already living alongside each implementation in
//! `src/attention_budget/*.rs`.

use ll_comms::attention::{AttentionLedger, AttentionRow, Priority};
use ll_comms::attention_budget::escalation::{
    escalate, HandSignal, ALARM_AGE_THRESHOLD_MS, NOTICE_AGE_THRESHOLD_MS, WARN_AGE_THRESHOLD_MS,
};
use ll_comms::attention_budget::load::{AttentionLoad, LoadBudget};
use ll_comms::attention_budget::saturation::{evaluate, SaturationAlarm, SaturationState};
use ll_comms::attention_budget::silence_debt::SilenceDebtAudit;
use ll_core::{ReceiptChain, Verdict};
use proptest::prelude::{prop_oneof, Just, Strategy};
use proptest::{prop_assert, prop_assert_eq, proptest};

const TS: &str = "2026-07-06T12:00:00Z";
const ACTOR: &str = "attention-budget-law-test";

/// Builds a ledger with `n` distinct, pending (non-derived-done) rows in one
/// bay — the shared shape behind the task's 66-indication FLOOD fixture.
fn flood_ledger(n: usize) -> AttentionLedger {
    let mut ledger = AttentionLedger::new();
    for i in 0..n {
        ledger.insert(AttentionRow::new(format!("pane-{i}"), "bay-flood", Priority::Warn, false, false));
    }
    ledger
}

// ---- acceptance (a): the 66-indication FLOOD fixture trips the alarm ----------

#[test]
fn acceptance_a_66_indication_flood_fixture_trips_the_saturation_alarm() {
    let ledger = flood_ledger(66);
    let budget = LoadBudget::new(50);
    let load = AttentionLoad::aggregate(&ledger, budget);
    assert_eq!(load.total(), 66);

    let mut alarm = SaturationAlarm::new();
    let tripped = alarm.record(&load, &budget);
    assert_eq!(tripped, SaturationState::Tripped);
    assert!(alarm.is_tripped());
}

#[test]
fn acceptance_a_evaluate_agrees_with_the_stateful_alarm_for_the_flood_fixture() {
    let ledger = flood_ledger(66);
    let budget = LoadBudget::new(50);
    let load = AttentionLoad::aggregate(&ledger, budget);
    assert_eq!(evaluate(&load, &budget), SaturationState::Tripped);
}

#[test]
fn acceptance_a_flood_fixture_still_trips_against_a_tighter_budget() {
    let ledger = flood_ledger(66);
    let budget = LoadBudget::new(10);
    let load = AttentionLoad::aggregate(&ledger, budget);
    assert!(load.is_over());
    assert_eq!(evaluate(&load, &budget), SaturationState::Tripped);
}

// ---- acceptance (b): a silence-debt-audit receipt is minted --------------------

#[test]
fn acceptance_b_silence_debt_audit_mints_a_receipt_into_the_chain() {
    let mut audit = SilenceDebtAudit::new(3);
    audit.record_silenced("pane-1");
    audit.record_silenced("pane-1");
    audit.record_silenced("pane-2");

    let mut chain = ReceiptChain::new(1_000).expect("valid interval");
    assert!(chain.is_empty());
    let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit mints a receipt");

    assert_eq!(chain.len(), 1);
    assert_eq!(receipt.action, "silence_debt.audit");
    assert!(chain.receipts()[0].hash_self.is_some(), "the chain's own copy is sealed");
}

// ---- acceptance (c): an aged hand-signal escalates priority --------------------

#[test]
fn acceptance_c_an_aged_hand_signal_escalates_priority() {
    let mut signals = vec![HandSignal::new(0, Priority::Info)];
    escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
    assert_eq!(signals[0].priority, Priority::Warn);
}

#[test]
fn acceptance_c_a_not_yet_aged_hand_signal_is_unchanged() {
    let mut signals = vec![HandSignal::new(0, Priority::Info)];
    escalate(Some(NOTICE_AGE_THRESHOLD_MS - 1), &mut signals);
    assert_eq!(signals[0].priority, Priority::Info);
}

// ---- real-clock fail-safe: absent clock ages nobody ----------------------------

#[test]
fn real_clock_fail_safe_absent_clock_ages_nobody() {
    let mut signals = vec![
        HandSignal::new(0, Priority::Info),
        HandSignal::new(0, Priority::Notice),
        HandSignal::new(0, Priority::Warn),
    ];
    escalate(None, &mut signals);
    assert_eq!(signals[0].priority, Priority::Info);
    assert_eq!(signals[1].priority, Priority::Notice);
    assert_eq!(signals[2].priority, Priority::Warn);
}

#[test]
fn real_clock_fail_safe_holds_even_when_elapsed_would_be_enormous() {
    // Even a signal raised "at time 0" must not age at all absent a real
    // clock reading -- the whole point of the fail-safe.
    let mut signals = vec![HandSignal::new(0, Priority::Info)];
    escalate(None, &mut signals);
    assert_eq!(signals[0].priority, Priority::Info);
}

// ---- end-to-end: flood -> saturation -> silence debt -> escalation -------------

#[test]
fn end_to_end_flood_then_audit_then_escalate_pipeline() {
    let ledger = flood_ledger(66);
    let budget = LoadBudget::new(50);
    let load = AttentionLoad::aggregate(&ledger, budget);
    let mut alarm = SaturationAlarm::new();
    assert!(alarm.record(&load, &budget).is_tripped());

    let mut debt = SilenceDebtAudit::new(2);
    for i in 0..3 {
        debt.record_silenced(format!("pane-{i}"));
        debt.record_silenced(format!("pane-{i}")); // twice each -> 2 per pane
    }
    assert!(debt.is_past_threshold());
    let mut chain = ReceiptChain::new(1_000).expect("valid interval");
    let receipt = debt.audit(&mut chain, ACTOR, TS).expect("audit mints");
    assert_eq!(receipt.verdict, Verdict::Fail, "past-threshold debt audits FAIL, never a green pass");

    let mut signals = vec![HandSignal::new(0, Priority::Info)];
    escalate(Some(ALARM_AGE_THRESHOLD_MS), &mut signals);
    assert_eq!(signals[0].priority, Priority::Alarm);
}

// ---- saturation never renders calm for an over-budget load ---------------------

#[test]
fn saturation_never_reports_calm_when_load_is_over_budget() {
    let ledger = flood_ledger(66);
    let budget = LoadBudget::new(50);
    let load = AttentionLoad::aggregate(&ledger, budget);
    assert_ne!(evaluate(&load, &budget), SaturationState::Calm);
}

// ---- chain integrity survives an audit -----------------------------------------

#[test]
fn silence_debt_audit_chain_verifies_full_after_audit() {
    let mut debt = SilenceDebtAudit::new(5);
    debt.record_silenced("pane-1");
    let mut chain = ReceiptChain::new(1_000).expect("valid interval");
    debt.audit(&mut chain, ACTOR, TS).expect("audit mints");
    assert!(chain.verify_full().is_ok());
}

// ---- escalate idempotence at a fixed clock reading -----------------------------

#[test]
fn escalate_is_idempotent_across_repeated_calls_at_the_same_clock_reading() {
    let mut signals = vec![HandSignal::new(0, Priority::Info)];
    escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
    let after_first = signals[0].priority;
    escalate(Some(WARN_AGE_THRESHOLD_MS), &mut signals);
    assert_eq!(signals[0].priority, after_first);
}

// ---- property tests -------------------------------------------------------------

/// A [`Strategy`] generating any single [`Priority`] variant uniformly.
fn any_priority() -> impl Strategy<Value = Priority> {
    prop_oneof![
        Just(Priority::Info),
        Just(Priority::Notice),
        Just(Priority::Warn),
        Just(Priority::Alarm),
    ]
}

proptest! {
    #[test]
    fn escalate_priority_never_decreases_regardless_of_elapsed_time(
        start in any_priority(),
        elapsed in 0u64..2_000_000,
    ) {
        let mut signals = vec![HandSignal::new(0, start)];
        escalate(Some(elapsed), &mut signals);
        prop_assert!(signals[0].priority >= start);
    }

    #[test]
    fn escalate_is_monotone_in_age_older_signals_escalate_at_least_as_high(
        start in any_priority(),
        earlier_elapsed in 0u64..1_000_000,
        later_delta in 0u64..1_000_000,
    ) {
        let later_elapsed = earlier_elapsed + later_delta;
        let mut earlier_signals = vec![HandSignal::new(0, start)];
        let mut later_signals = vec![HandSignal::new(0, start)];
        escalate(Some(earlier_elapsed), &mut earlier_signals);
        escalate(Some(later_elapsed), &mut later_signals);
        prop_assert!(later_signals[0].priority >= earlier_signals[0].priority);
    }

    #[test]
    fn aggregate_load_total_matches_the_flood_ledgers_row_count(
        n in 0usize..80,
    ) {
        let ledger = flood_ledger(n);
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(50));
        prop_assert!(load.total() <= ledger.rows().len());
        prop_assert_eq!(load.total(), n);
    }

    #[test]
    fn saturation_evaluate_agrees_with_attention_load_is_over(
        n in 0usize..80,
        capacity in 1usize..80,
    ) {
        let ledger = flood_ledger(n);
        let budget = LoadBudget::new(capacity);
        let load = AttentionLoad::aggregate(&ledger, budget);
        let state = evaluate(&load, &budget);
        prop_assert_eq!(state.is_tripped(), load.is_over());
    }

    #[test]
    fn silence_debt_matches_number_of_record_calls(
        n in 0usize..40,
    ) {
        let mut debt = SilenceDebtAudit::new(10);
        for i in 0..n {
            debt.record_silenced(format!("pane-{i}"));
        }
        prop_assert_eq!(debt.debt(), n);
    }
}
