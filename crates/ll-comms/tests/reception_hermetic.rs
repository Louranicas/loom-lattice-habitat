//! `GATE-LL-RECEPTION` hermetic-lane integration tests (T3.6, NA-1
//! KEYSTONE): exercises the full `topic -> interaction_ledger -> breadth ->
//! gate` pipeline end-to-end, the way the hermetic lane
//! (`just gate-stack`) will drive it — not just the fixed-example unit
//! tests already living alongside each submodule's implementation.
//!
//! CRITICAL BOUNDARY (binding on this whole file, not just `gate.rs`): the
//! GATE-LL-RECEPTION gate's MVP-blocking status is TBC-at-T0.0 and stays
//! TBC. Nothing here edits `gate-map.toml`, and the
//! `full_chain_json_never_contains_an_mvp_claim` test below operationally
//! proves the pipeline's own receipt output never asserts one.

use ll_comms::reception::breadth::ReceptionBreadth;
use ll_comms::reception::gate::{mint_reception_breadth_receipt, mint_reception_receipt};
use ll_comms::reception::interaction_ledger::InteractionLedger;
use ll_comms::reception::topic::{ReceptionFrame, ReceptionView, RECEPTION_TOPIC};
use ll_core::{parse_chain_json, to_chain_json, CoreError, ReceiptChain, Verdict};
use ll_protocol::Event;
use proptest::prelude::{prop_oneof, Just, Strategy};
use proptest::{prop_assert, prop_assert_eq, proptest};
use serde_json::json;

const TS: &str = "2026-07-06T12:00:00Z";

fn ev(bay_id: &str, target: &str, kind: &str, dwell_ms: u64) -> Event {
    Event::new(
        RECEPTION_TOPIC,
        1,
        json!({"bay_id": bay_id, "target": target, "kind": kind, "dwell_ms": dwell_ms}),
    )
}

// Returns a `Result` (rather than unwrapping internally) so every
// `.expect()` call in this file happens inside a `#[test]` fn, never
// internally -- the house discipline for integration-test helpers (see
// e.g. `crates/ll-glass/tests/flood.rs`).
fn new_chain() -> Result<ReceiptChain, CoreError> {
    ReceiptChain::new(1_000)
}

// ---- GATE-LL-RECEPTION hermetic criterion (a): topic exists as a READ ------

#[test]
fn reception_topic_frame_is_a_read_only_projection_of_an_afferent_event() {
    let event = ev("bay-command", "pane-1", "act", 0);
    let frame = ReceptionFrame::from_event(event).expect("valid");
    assert_eq!(frame.topic(), RECEPTION_TOPIC);
    // Reading twice must be deterministic (render-purity): no hidden state
    // advances between calls.
    assert_eq!(frame.view(), frame.view());
    assert_eq!(frame.sequence(), frame.sequence());
}

#[test]
fn reading_a_reception_frame_never_mutates_source_data_used_elsewhere() {
    // Build a ledger and a breadth counter from the SAME stream, then parse
    // an unrelated frame afterward -- neither must be affected by that
    // unrelated read (the render-purity law crosses the whole pipeline, not
    // just one struct).
    let mut ledger = InteractionLedger::new();
    let mut breadth = ReceptionBreadth::new();
    ledger.record(&ev("bay-1", "pane-1", "act", 0)).expect("ok");
    breadth.record_bay("bay-1");
    let ledger_before = ledger.clone();
    let breadth_before = breadth.clone();

    let _unrelated_frame = ReceptionFrame::from_event(ev("bay-9", "pane-9", "dwell", 999)).expect("valid");

    assert_eq!(ledger, ledger_before);
    assert_eq!(breadth, breadth_before);
}

// ---- GATE-LL-RECEPTION hermetic criterion (b): interaction_ledger mechanics --

#[test]
fn interaction_ledger_mechanics_dwell_ignore_rate_act_vs_clear_saturation_all_recorded() {
    let mut ledger = InteractionLedger::with_capacity(4);
    // pane-alpha: 2 dwell events, then acted on once.
    ledger.record(&ev("bay-command", "pane-alpha", "dwell", 400)).expect("ok");
    ledger.record(&ev("bay-command", "pane-alpha", "dwell", 100)).expect("ok");
    ledger.record(&ev("bay-command", "pane-alpha", "act", 0)).expect("ok");
    // pane-beta: ignored twice, cleared once, never acted.
    ledger.record(&ev("bay-dev", "pane-beta", "ignore", 0)).expect("ok");
    ledger.record(&ev("bay-dev", "pane-beta", "ignore", 0)).expect("ok");
    ledger.record(&ev("bay-dev", "pane-beta", "clear", 0)).expect("ok");

    // dwell
    assert_eq!(ledger.dwell_ms("pane-alpha"), 500);
    // act-vs-clear
    assert!((ledger.act_rate("pane-alpha") - 1.0).abs() < f64::EPSILON);
    assert!(ledger.act_rate("pane-beta").abs() < f64::EPSILON);
    // ignore-rate
    assert!(ledger.ignore_rate("pane-alpha").abs() < f64::EPSILON);
    assert!((ledger.ignore_rate("pane-beta") - (2.0 / 3.0)).abs() < f64::EPSILON);
    // saturation (capacity 4): pane-alpha saw 3 events -> 0.75; pane-beta saw 3 -> 0.75
    assert!((ledger.saturation("pane-alpha") - 0.75).abs() < f64::EPSILON);
    assert!((ledger.saturation("pane-beta") - 0.75).abs() < f64::EPSILON);
}

// ---- act-rate ~= 0 auto-flag ------------------------------------------------

#[test]
fn act_rate_alarm_auto_flags_targets_that_are_engaged_but_never_act() {
    let mut ledger = InteractionLedger::new();
    ledger.record(&ev("bay-1", "healthy-pane", "act", 0)).expect("ok");
    for _ in 0..8 {
        ledger.record(&ev("bay-1", "silent-pane", "clear", 0)).expect("ok");
    }
    assert!(!ledger.act_rate_alarm("healthy-pane"));
    assert!(ledger.act_rate_alarm("silent-pane"));
    assert_eq!(ledger.flagged_targets(), vec!["silent-pane".to_string()]);
}

#[test]
fn flagged_target_propagates_into_a_partial_gate_receipt_verdict() {
    let mut chain = new_chain().expect("valid interval");
    let mut ledger = InteractionLedger::new();
    ledger.record(&ev("bay-1", "silent-pane", "clear", 0)).expect("ok");
    let receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
    assert_eq!(receipt.verdict, Verdict::Partial);
    let alarm_evidence = receipt
        .evidence
        .iter()
        .find(|e| e.kind == "target:silent-pane:act_rate_alarm")
        .expect("present");
    assert_eq!(alarm_evidence.value, "true");
}

// ---- reception breadth receipt (north-metric second axis) -------------------

#[test]
fn reception_breadth_receipt_reflects_a_caller_supplied_k() {
    let mut chain = new_chain().expect("valid interval");
    let mut breadth = ReceptionBreadth::new();
    breadth.record_bay("bay-command");
    breadth.record_bay("bay-dev");
    breadth.record_bay("bay-side");

    let strict = mint_reception_breadth_receipt(&mut chain, &breadth, 5, "tester", TS).expect("mint succeeds");
    assert_eq!(strict.verdict, Verdict::Partial);

    let lenient = mint_reception_breadth_receipt(&mut chain, &breadth, 2, "tester", TS).expect("mint succeeds");
    assert_eq!(lenient.verdict, Verdict::Pass);

    assert_eq!(chain.len(), 2);
    assert!(chain.verify_full().is_ok());
}

// ---- full pipeline: real events -> ledger + breadth -> both receipts --------

#[test]
fn full_pipeline_from_real_input_events_to_chain_valid_receipts() {
    let mut chain = new_chain().expect("valid interval");
    let mut ledger = InteractionLedger::new();
    let mut breadth = ReceptionBreadth::new();

    let stream = [
        ev("bay-command", "pane-1", "dwell", 1200),
        ev("bay-command", "pane-1", "act", 0),
        ev("bay-dev", "pane-2", "ignore", 0),
        ev("bay-dev", "pane-2", "act", 0),
        ev("bay-side", "pane-3", "act", 0),
    ];
    for event in &stream {
        let view = ReceptionView::from_event(event).expect("well-formed fixture event");
        ledger.record_view(&view);
        breadth.record_view(&view);
    }

    let ledger_receipt = mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
    let breadth_receipt =
        mint_reception_breadth_receipt(&mut chain, &breadth, 3, "tester", TS).expect("mint succeeds");

    assert_eq!(chain.len(), 2);
    assert!(chain.verify_full().is_ok());
    assert_eq!(ledger_receipt.verdict, Verdict::Pass, "no target flagged in this stream");
    assert_eq!(breadth_receipt.verdict, Verdict::Pass, "exactly 3 distinct bays meets floor 3");
    assert_eq!(breadth.distinct_bay_count(), 3);
}

#[test]
fn full_pipeline_receipt_chain_serializes_and_reconstructs_via_json() {
    let mut chain = new_chain().expect("valid interval");
    let ledger = InteractionLedger::new();
    let breadth = ReceptionBreadth::new();
    mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
    mint_reception_breadth_receipt(&mut chain, &breadth, 0, "tester", TS).expect("mint succeeds");

    let json = to_chain_json(chain.receipts()).expect("serializes");
    let parsed = parse_chain_json(&json).expect("parses back");
    let reconstructed = ReceiptChain::from_receipts(parsed, 1_000).expect("reconstructs");
    assert!(reconstructed.verify_full().is_ok());
    assert_eq!(reconstructed.len(), chain.len());
}

// ---- CRITICAL BOUNDARY guard: no MVP claim anywhere in the pipeline's output --

#[test]
fn full_chain_json_never_contains_an_mvp_claim() {
    let mut chain = new_chain().expect("valid interval");
    let mut ledger = InteractionLedger::new();
    ledger.record(&ev("bay-1", "silent-pane", "clear", 0)).expect("ok");
    let mut breadth = ReceptionBreadth::new();
    breadth.record_bay("bay-1");

    mint_reception_receipt(&mut chain, &ledger, "tester", TS).expect("mint succeeds");
    mint_reception_breadth_receipt(&mut chain, &breadth, 10, "tester", TS).expect("mint succeeds");

    let json = to_chain_json(chain.receipts()).expect("serializes");
    assert!(
        !json.to_lowercase().contains("mvp"),
        "GATE-LL-RECEPTION hermetic-lane output must never assert an MVP claim \
         (MVP-blocking status is TBC-at-T0.0 and stays TBC)"
    );
}

// ---- property tests: bounded ratios + monotone breadth -----------------------

fn any_kind() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just("dwell"), Just("act"), Just("clear"), Just("ignore")]
}

proptest! {
    #[test]
    fn ignore_rate_act_rate_and_saturation_always_stay_within_zero_and_one(
        kinds in proptest::collection::vec(any_kind(), 0..40),
        capacity in 1u64..50,
    ) {
        let mut ledger = InteractionLedger::with_capacity(capacity);
        for kind in &kinds {
            let event = ev("bay-1", "target-under-test", kind, 5);
            let _ = ledger.record(&event);
        }
        let ignore_rate = ledger.ignore_rate("target-under-test");
        let act_rate = ledger.act_rate("target-under-test");
        let saturation = ledger.saturation("target-under-test");
        prop_assert!((0.0..=1.0).contains(&ignore_rate));
        prop_assert!((0.0..=1.0).contains(&act_rate));
        prop_assert!((0.0..=1.0).contains(&saturation));
    }

    #[test]
    fn breadth_distinct_count_never_exceeds_number_of_distinct_bays_supplied(
        bay_indices in proptest::collection::vec(0usize..6, 0..40),
    ) {
        let mut breadth = ReceptionBreadth::new();
        let mut expected_distinct = std::collections::HashSet::new();
        for index in &bay_indices {
            let bay_id = format!("bay-{index}");
            breadth.record_bay(bay_id.clone());
            expected_distinct.insert(bay_id);
        }
        prop_assert_eq!(breadth.distinct_bay_count(), expected_distinct.len());
    }

    #[test]
    fn breadth_meets_floor_is_monotone_non_decreasing_as_more_bays_are_recorded(
        bay_indices in proptest::collection::vec(0usize..10, 0..30),
        k in 0usize..12,
    ) {
        let mut breadth = ReceptionBreadth::new();
        let mut previously_met = false;
        for index in &bay_indices {
            breadth.record_bay(format!("bay-{index}"));
            let now_met = breadth.meets_floor(k);
            // Once the floor is met, adding more bays (never removing any)
            // can never un-meet it.
            if previously_met {
                prop_assert!(now_met);
            }
            previously_met = now_met;
        }
    }

    #[test]
    fn act_rate_alarm_never_fires_for_a_target_with_zero_act_or_clear_events(
        ignore_count in 0u32..20,
        dwell_count in 0u32..20,
    ) {
        let mut ledger = InteractionLedger::new();
        for _ in 0..ignore_count {
            let _ = ledger.record(&ev("bay-1", "t", "ignore", 0));
        }
        for _ in 0..dwell_count {
            let _ = ledger.record(&ev("bay-1", "t", "dwell", 10));
        }
        prop_assert!(!ledger.act_rate_alarm("t"));
    }
}
