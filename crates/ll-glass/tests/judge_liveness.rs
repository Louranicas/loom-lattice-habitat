//! T4.7 acceptance tests: Review Glass `judge_liveness`, per
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §8 and the GATE-LL-4 hermetic
//! criterion this fiber's own contract binds: "judge-liveness fail-closed
//! (T4.7/R-16)". Per-fixture unit tests already live alongside the module's
//! own `fixtures_tests`
//! (`crates/ll-glass/src/modules/review/judge_liveness.rs`); this file
//! proves the module's bound acceptance criteria plus cross-cutting/at-scale
//! properties, matching this crate's own `tests/hermes_warden.rs` and
//! `tests/flood.rs` conventions (a dedicated top-level acceptance file, no
//! `proptest` dependency in this crate — manual sweeps over the crate's own
//! public API only).
//!
//! # Acceptance criteria this file binds (contract-required)
//!
//! 1. A starved-judge fixture's seal decision is **REFUSED**, not
//!    "rendered degraded" — [`starved_judge_fixture_refuses_the_seal_not_a_degraded_render`].
//! 2. The refute-rate floor is property-tested (a manual sweep, per this
//!    crate's convention) —
//!    [`refute_rate_floor_holds_across_a_manual_sweep_of_every_sample_size`].
//! 3. A judge-liveness receipt is minted on **both** outcomes (permitted and
//!    refused) — [`a_liveness_receipt_is_minted_on_both_seal_outcomes`].
//! 4. This binds the framework's own §11.2 step-5 seal rule: *"a phase is
//!    NOT sealed if ... any judge is unseated/stale (fail-closed per R-16:
//!    a starved judge REFUSES the seal, never rubber-stamps it)"* — encoded
//!    here as [`SealDecision::Refused`] never being reachable through the
//!    ordinary [`ModuleFrame`]-producing render path
//!    ([`render_never_produces_a_seal_decision_type`]).

use ll_glass::modules::review::judge_liveness::{
    self, decide_seal, JudgeLiveness, JudgeSeatStatus, SealDecision, SealRefusalReason,
    MIN_VERDICTS_FOR_REFUTE_FLOOR, STALE_EVIDENCE_AGE_MS,
};
use ll_glass::renderkit::{Color, Staleness};
use ll_core::{ReceiptChain, Verdict};

// ── contract sanity ──────────────────────────────────────────────────────

#[test]
fn contract_loads_with_the_right_topic_and_four_alarms() {
    let contract = judge_liveness::contract().expect("contract loads");
    assert_eq!(contract.topic(), "lattice://review/judge_liveness");
    assert_eq!(contract.alarm_count(), 4);
    for id in ["judge_unseated", "judge_stale", "judge_starved", "judge_saturated"] {
        assert!(contract.is_registered(id), "missing alarm id {id}");
    }
}

// ── acceptance #1: starved-judge fixture REFUSES, never degrades ───────────

#[test]
fn starved_judge_fixture_refuses_the_seal_not_a_degraded_render() {
    // The degraded fixture is, by construction, a single starved seat among
    // three otherwise-ready ones (crates/ll-glass/src/modules/review/
    // judge_liveness.rs's own `fixture_degraded`).
    let state = judge_liveness::fixture_degraded();
    let seats = state.seats.clone();
    assert!(
        seats.iter().any(|seat| seat.classify() == JudgeLiveness::Starved),
        "sanity: the degraded fixture really does contain a starved seat"
    );

    let mut chain = ReceiptChain::new(1_000).expect("valid chain");
    let decision =
        decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("decision computed");

    // The hard law: this is a REFUSAL, a distinct type from any rendered
    // frame -- never something that merely "looks degraded".
    assert!(!decision.is_permitted());
    let SealDecision::Refused(refused) = decision else {
        panic!("a starved seat must produce SealDecision::Refused, never Permitted");
    };
    assert!(
        refused.reasons().iter().any(|r| matches!(r, SealRefusalReason::Starved { .. })),
        "the refusal must name the starved seat specifically"
    );

    // Contrast: the *render* path for the exact same state still succeeds
    // and produces an ordinary (degraded-colored) ModuleFrame -- proving
    // the two paths are genuinely independent, not just two names for one
    // behaviour.
    let contract = judge_liveness::contract().expect("valid");
    let frame = judge_liveness::render(&contract, &state).expect("render never refuses to produce a frame");
    assert!(!frame.is_quiet(), "the degraded fixture still shows something is wrong in the render");
    assert_eq!(frame.headline_color, Color::Amber);
}

#[test]
fn unseated_and_stale_fixtures_also_refuse_never_degrade() {
    let mut chain = ReceiptChain::new(1_000).expect("valid");
    let unseated_seats = vec![JudgeSeatStatus::new("tester", false, 0, 10, 2)];
    let decision = decide_seal(&unseated_seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
    assert!(!decision.is_permitted());

    let stale_seats = vec![JudgeSeatStatus::new("tester", true, STALE_EVIDENCE_AGE_MS, 10, 2)];
    let decision = decide_seal(&stale_seats, &mut chain, "conductor", "2026-07-07T00:01:00Z", None).expect("valid");
    assert!(!decision.is_permitted());
}

// ── acceptance #2: refute-rate floor, manual sweep -------------------------

#[test]
fn refute_rate_floor_holds_across_a_manual_sweep_of_every_sample_size() {
    // For every total in [0, 40] and every possible refuted count in
    // [0, total], the floor holds if and only if: total is below the
    // minimum sample size, OR at least one verdict was refuted. This is
    // the exact property the module's own docs claim; swept here at scale
    // rather than at a handful of hand-picked points.
    for total in 0..=40_u32 {
        for refuted in 0..=total {
            let seat = JudgeSeatStatus::new("sweep-judge", true, 0, total, refuted);
            let expected = total < MIN_VERDICTS_FOR_REFUTE_FLOOR || refuted > 0;
            assert_eq!(
                seat.meets_refute_floor(),
                expected,
                "total={total} refuted={refuted} expected={expected}"
            );
        }
    }
}

#[test]
fn a_judge_that_never_refutes_anything_is_saturated_dead_once_sample_grows_large() {
    // The exact §8 claim, swept over a wide range of "never refutes"
    // sample sizes.
    for total in MIN_VERDICTS_FOR_REFUTE_FLOOR..=200 {
        let seat = JudgeSeatStatus::new("rubber-stamp", true, 0, total, 0);
        assert!(seat.is_saturated(), "total={total}, 0 refuted, must be saturated once sample is large enough");
        assert!(!seat.ready_to_permit());
    }
}

#[test]
fn decide_seal_refuses_whenever_any_tracked_seat_is_saturated_at_scale() {
    for total in MIN_VERDICTS_FOR_REFUTE_FLOOR..=50 {
        let seats = vec![
            JudgeSeatStatus::new("healthy", true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1),
            JudgeSeatStatus::new("saturated", true, 0, total, 0),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted(), "total={total}");
    }
}

// ── acceptance #3: a receipt is minted on BOTH outcomes ---------------------

#[test]
fn a_liveness_receipt_is_minted_on_both_seal_outcomes() {
    let ready_seats = vec![
        JudgeSeatStatus::new("tester", true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1),
        JudgeSeatStatus::new("cross-family-sho", true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1),
    ];
    let refused_seats: Vec<JudgeSeatStatus> = Vec::new();

    let mut chain = ReceiptChain::new(1_000).expect("valid");
    assert_eq!(chain.len(), 0);

    let permitted = decide_seal(&ready_seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
    assert!(permitted.is_permitted());
    assert_eq!(chain.len(), 1, "the permitted outcome mints exactly one receipt");

    let refused = decide_seal(&refused_seats, &mut chain, "conductor", "2026-07-07T00:01:00Z", None).expect("valid");
    assert!(!refused.is_permitted());
    assert_eq!(chain.len(), 2, "the refused outcome ALSO mints exactly one receipt");

    // Every minted receipt validates on its own terms (schema, chain
    // linkage) -- "no green without receipt" applies just as much to a
    // refusal as to a permit.
    for receipt in chain.receipts() {
        assert!(receipt.validate().is_ok());
        assert!(receipt.hash_self.is_some());
    }
    assert_eq!(chain.receipts()[0].verdict, Verdict::Pass);
    assert_eq!(chain.receipts()[1].verdict, Verdict::Blocked);
}

#[test]
fn a_long_run_of_alternating_decisions_mints_one_receipt_per_call_with_no_gaps() {
    let mut chain = ReceiptChain::new(1_000).expect("valid");
    for i in 0..20 {
        let seats = if i % 2 == 0 {
            vec![JudgeSeatStatus::new("tester", true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1)]
        } else {
            Vec::new()
        };
        let ts = format!("2026-07-07T00:{i:02}:00Z");
        decide_seal(&seats, &mut chain, "conductor", ts, None).expect("valid");
    }
    assert_eq!(chain.len(), 20);
    // Every receipt in the run individually validates and the whole chain's
    // hash linkage holds end to end.
    for (index, receipt) in chain.receipts().iter().enumerate() {
        assert!(receipt.validate().is_ok(), "receipt {index} invalid");
    }
}

// ── acceptance #4: the framework §11.2 step-5 binding -----------------------

#[test]
fn render_never_produces_a_seal_decision_type() {
    // render()'s signature returns Result<ModuleFrame, RenderError> -- a
    // structurally different type from decide_seal()'s
    // Result<SealDecision, SealDecisionError>. This test exercises both
    // paths over the SAME degraded input and pins that they are genuinely
    // two different functions with two different result shapes, not one
    // function wearing two names.
    let state = judge_liveness::fixture_flood();
    let contract = judge_liveness::contract().expect("valid");
    let frame_result = judge_liveness::render(&contract, &state);
    assert!(frame_result.is_ok(), "render always produces a frame, never a hard refusal");

    let mut chain = ReceiptChain::new(1_000).expect("valid");
    let seal_result = decide_seal(&state.seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None);
    assert!(seal_result.is_ok(), "decide_seal succeeded in COMPUTING a decision");
    assert!(!seal_result.expect("computed").is_permitted(), "but that decision is a hard Refused");
}

// ── stale-never-green property (this fiber's own module) -------------------

#[test]
fn stale_judge_liveness_never_renders_a_color_whose_name_contains_green() {
    for mut state in [
        judge_liveness::fixture_healthy(),
        judge_liveness::fixture_degraded(),
        judge_liveness::fixture_flood(),
    ] {
        state.staleness = Staleness::Stale;
        let contract = judge_liveness::contract().expect("valid");
        let frame = judge_liveness::render(&contract, &state).expect("valid");
        assert!(!frame.headline_color.as_str().contains("green"));
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty(), "a stale frame must suppress alarms entirely");
    }
}

#[test]
fn stale_forces_grey_even_over_the_worst_case_flood_state() {
    let contract = judge_liveness::contract().expect("valid");
    let mut state = judge_liveness::fixture_flood();
    state.staleness = Staleness::Stale;
    let frame = judge_liveness::render(&contract, &state).expect("valid");
    assert_eq!(frame.headline_color, Color::Grey);
    assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
}

// ── induced narrative: a live seat goes stale mid-stream --------------------

#[test]
fn an_induced_cross_family_seat_dropout_renders_a_degraded_row_but_leaves_others_healthy() {
    // Narrative: three in-workflow judges stay healthy; the cross-family
    // SHO seat, previously live, has just gone unreachable long enough
    // that its evidence aged past the stale threshold.
    let contract = judge_liveness::contract().expect("valid");
    let mut state = judge_liveness::fixture_healthy();
    let sho = state.seats.last_mut().expect("cross-family-sho is the last seat");
    sho.evidence_age_ms = STALE_EVIDENCE_AGE_MS;
    let frame = judge_liveness::render(&contract, &state).expect("valid");

    assert_eq!(frame.rows[3].color, Color::Red, "the dropped-out seat renders degraded");
    assert!(frame.rows[..3].iter().all(|row| row.color == Color::DimWhite), "untouched seats stay quiet");
    let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["judge_stale"]);
}

#[test]
fn an_induced_dropout_that_recovers_mid_stream_renders_healthy_again() {
    let contract = judge_liveness::contract().expect("valid");
    let dropped = ll_glass::modules::review::judge_liveness::JudgeLivenessState {
        seats: vec![JudgeSeatStatus::new("cross-family-sho", true, STALE_EVIDENCE_AGE_MS, 6, 1)],
        staleness: Staleness::Fresh,
    };
    let recovered = ll_glass::modules::review::judge_liveness::JudgeLivenessState {
        seats: vec![JudgeSeatStatus::new("cross-family-sho", true, 0, 6, 1)],
        staleness: Staleness::Fresh,
    };
    let dropped_frame = judge_liveness::render(&contract, &dropped).expect("valid");
    let recovered_frame = judge_liveness::render(&contract, &recovered).expect("valid");
    assert!(!dropped_frame.alarms.shown.is_empty());
    assert!(recovered_frame.alarms.shown.is_empty());
    assert_eq!(recovered_frame.rows[0].color, Color::DimWhite);
}

// ── at-scale sweep: every unseated_count from 0 through 4 -------------------

#[test]
fn sweep_of_every_unseated_count_zero_through_four_never_panics_and_stays_bounded() {
    let contract = judge_liveness::contract().expect("valid");
    for unseated_count in 0..=4 {
        let seats: Vec<JudgeSeatStatus> = (0..4)
            .map(|i| {
                JudgeSeatStatus::new(
                    format!("judge-{i}"),
                    i >= unseated_count,
                    0,
                    MIN_VERDICTS_FOR_REFUTE_FLOOR,
                    1,
                )
            })
            .collect();
        let state = ll_glass::modules::review::judge_liveness::JudgeLivenessState { seats, staleness: Staleness::Fresh };
        let frame = judge_liveness::render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.len() <= 3, "unseated_count={unseated_count}");
        assert_eq!(frame.rows.len(), 4, "unseated_count={unseated_count}");
    }
}

// ── determinism -------------------------------------------------------------

#[test]
fn render_is_deterministic_across_repeated_calls_for_every_fixture() {
    let contract = judge_liveness::contract().expect("valid");
    for state in [
        judge_liveness::fixture_healthy(),
        judge_liveness::fixture_degraded(),
        judge_liveness::fixture_stale(),
        judge_liveness::fixture_flood(),
    ] {
        let first = judge_liveness::render(&contract, &state).expect("valid");
        let second = judge_liveness::render(&contract, &state).expect("valid");
        assert_eq!(first, second);
    }
}

// ── cross-fixture quiet/attention consistency -------------------------------

#[test]
fn healthy_fixture_is_quiet_and_flood_fixture_has_attention() {
    let contract = judge_liveness::contract().expect("valid");
    let healthy_frame = judge_liveness::render(&contract, &judge_liveness::fixture_healthy()).expect("valid");
    let flood_frame = judge_liveness::render(&contract, &judge_liveness::fixture_flood()).expect("valid");
    assert!(healthy_frame.is_quiet());
    assert!(flood_frame.has_attention());
}

#[test]
fn flood_fixture_collapses_to_at_most_the_alarm_budget() {
    let contract = judge_liveness::contract().expect("valid");
    let frame = judge_liveness::render(&contract, &judge_liveness::fixture_flood()).expect("valid");
    assert!(frame.alarms.shown.len() <= 3);
    assert_eq!(frame.alarms.suppressed_count, 1);
}

// ── honest partiality --------------------------------------------------------

#[test]
fn a_single_tracked_judge_seat_is_never_padded_to_four_rows() {
    let contract = judge_liveness::contract().expect("valid");
    let state = ll_glass::modules::review::judge_liveness::JudgeLivenessState {
        seats: vec![JudgeSeatStatus::new("solo-judge", true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1)],
        staleness: Staleness::Fresh,
    };
    let frame = judge_liveness::render(&contract, &state).expect("valid");
    assert_eq!(frame.rows.len(), 1);
    assert_eq!(frame.headline, "1/1 judge seat(s) ready");
}

#[test]
fn decide_seal_never_pads_a_partial_seat_census_it_refuses_it_outright() {
    // A one-seat census where that seat is starved is still refused
    // exactly like a four-seat census would be -- no special-casing on
    // count.
    let seats = vec![JudgeSeatStatus::new("only-judge", true, 0, 0, 0)];
    let mut chain = ReceiptChain::new(1_000).expect("valid");
    let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
    assert!(!decision.is_permitted());
}
