//! Integration test (T2.5): the MVP loop end-to-end, treated as a black
//! box from outside `ll_daemon::mvp`'s own module — `create -> seat ->
//! dispatch -> wait -> score -> metabolize -> reseat`, every arrow
//! receipted, the produced [`ll_core::ReceiptChain`] verifying end-to-end.
//!
//! This file complements (does not duplicate) `src/mvp.rs`'s own in-module
//! `#[cfg(test)]` unit tests, which exercise every step function and its
//! individual failure modes in isolation. These tests instead exercise only
//! the two public entry points a consumer of this crate would actually call
//! ([`ll_daemon::mvp::run_mvp`] and the [`ll_daemon::mvp::MvpLoop`]/
//! [`ll_daemon::mvp::MvpRequest`] surface it takes), proving the whole loop
//! composes correctly from outside the module boundary.

use ll_core::{parse_chain_json, to_chain_json, ReceiptChain};
use ll_daemon::hub::TopicHub;
use ll_daemon::mvp::{run_mvp, MvpError, MvpLoop, MvpRequest, StubActuator};
use ll_loom::{LoomEnvelope, LoomState, SeatError};
use ll_memory::CapsuleStore;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

// The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6): every test gets
// its own scratch capsule-store path so parallel `cargo test` runs never
// collide on the same file.
static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Builds a unique, freshly created scratch capsule-store path for `label`.
///
/// Returns `Result` (never panics internally) rather than `.expect()`-ing on
/// the directory-creation IO itself: `clippy.toml`'s `allow-expect-in-tests`
/// only exempts code clippy recognizes as "in a test" (a `#[test]`-attributed
/// function, or code nested under an explicit `#[cfg(test)]` item) — a plain
/// helper function in an integration test file is neither, so every fallible
/// step here is propagated via `?`/`Result` and the `.expect()`/`.unwrap()`
/// calls happen at each `#[test]` call site instead (the same pattern
/// `ll_cli::tests::bay_cli`'s own helpers document and follow).
fn unique_store_path(label: &str) -> std::io::Result<PathBuf> {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ll-daemon-mvp-loop-integration-test-{}-{label}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join("capsules.json"))
}

/// Opens a fresh, unique [`CapsuleStore`] for `label`. See
/// [`unique_store_path`] for why this returns `Result` rather than
/// `.expect()`-ing internally.
fn open_store(label: &str) -> Result<CapsuleStore, String> {
    let path = unique_store_path(label).map_err(|err| err.to_string())?;
    CapsuleStore::open(&path).map_err(|err| err.to_string())
}

fn request(loom_id: &str, task: &str) -> MvpRequest {
    MvpRequest::new(
        loom_id,
        "bay-command",
        "bay-dev",
        "seat-1",
        LoomEnvelope::LocalWrite,
        task,
        "tester",
    )
}

#[test]
fn mvp_loop_integration_full_loop_is_green() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-full-loop-green").expect("opens store");
    let mut engine =
        MvpLoop::new(1_000, request("loom-int-1", "run-the-gate")).expect("valid interval");

    let chain = run_mvp(&hub, &mut engine, &mut store).expect("the full MVP loop is green");

    assert_eq!(
        chain.len(),
        7,
        "one receipt per arrow: create/seat/dispatch/wait/score/metabolize/reseat"
    );
    assert!(
        chain.verify_full().is_ok(),
        "the produced chain verifies end-to-end"
    );
}

#[test]
fn mvp_loop_integration_every_arrow_is_receipted_with_the_expected_action_names() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-arrow-actions").expect("opens store");
    let mut engine =
        MvpLoop::new(1_000, request("loom-int-2", "run-the-gate")).expect("valid interval");

    let chain = run_mvp(&hub, &mut engine, &mut store).expect("green");
    let actions: Vec<&str> = chain.receipts().iter().map(|r| r.action.as_str()).collect();

    assert_eq!(
        actions,
        vec![
            "loom.create",
            "seat.create",
            "loom.dispatch",
            "loom.wait",
            "loom.score",
            "metabolize.admit",
            "seat.reseat",
        ]
    );
}

#[test]
fn mvp_loop_integration_engine_reflects_the_final_seated_loom() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-final-seated").expect("opens store");
    let mut engine =
        MvpLoop::new(1_000, request("loom-int-3", "run-the-gate")).expect("valid interval");

    let _ = run_mvp(&hub, &mut engine, &mut store).expect("green");

    assert_eq!(engine.current_state(), LoomState::Seated);
    let seat = engine.current_seat().expect("seated after reseat");
    assert_eq!(seat.loom_id().as_str(), "loom-int-3");
    assert_eq!(
        seat.bay_id().as_str(),
        "bay-dev",
        "reseated into the request's reseat_bay_id"
    );
    assert_eq!(
        seat.memory_token(),
        "mvp-memory-token",
        "reseat preserves memory continuity"
    );
}

#[test]
fn mvp_loop_integration_produced_chain_survives_a_json_round_trip_and_still_verifies() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-json-round-trip").expect("opens store");
    let mut engine =
        MvpLoop::new(1_000, request("loom-int-4", "run-the-gate")).expect("valid interval");

    let chain = run_mvp(&hub, &mut engine, &mut store).expect("green");
    let json =
        to_chain_json(chain.receipts()).expect("serializes to lattice.receipt.v1 chain JSON");
    let receipts = parse_chain_json(&json).expect("re-parses");
    let reconstructed =
        ReceiptChain::from_receipts(receipts, 1_000).expect("reconstructs checkpoint bookkeeping");

    assert!(
        reconstructed.verify_full().is_ok(),
        "a re-parsed round trip still verifies end-to-end"
    );
    assert_eq!(reconstructed.len(), chain.len());
}

#[test]
fn mvp_loop_integration_stub_actuator_honestly_receipts_a_failing_task() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-honest-failure").expect("opens store");
    let mut engine = MvpLoop::new(
        1_000,
        request("loom-int-5", "this-task-is-designed-to-fail"),
    )
    .expect("valid interval");

    let chain = run_mvp(&hub, &mut engine, &mut store)
        .expect("the loop still completes on an honest failure");

    assert!(
        chain.verify_full().is_ok(),
        "an honest failure receipt does not break chain integrity"
    );
    let dispatch_receipt = chain
        .receipts()
        .iter()
        .find(|r| r.action == "loom.dispatch")
        .expect("a dispatch receipt exists");
    assert_eq!(
        dispatch_receipt.verdict,
        ll_core::Verdict::Fail,
        "the stub actuator's genuine failure is never silently upgraded to pass"
    );
}

#[test]
fn mvp_loop_integration_tampering_the_chain_after_the_fact_is_detected() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-tamper-detected").expect("opens store");
    let mut engine =
        MvpLoop::new(1_000, request("loom-int-6", "run-the-gate")).expect("valid interval");

    let chain = run_mvp(&hub, &mut engine, &mut store).expect("green");
    let mut receipts = chain.receipts().to_vec();
    receipts[3].evidence[0].value = "tampered-after-sealing".to_string();
    let tampered = ReceiptChain::from_receipts(receipts, 1_000).expect("still structurally parses");

    assert!(
        tampered.verify_full().is_err(),
        "a tampered evidence field must fail full verification"
    );
}

#[test]
fn mvp_loop_integration_stops_at_the_first_failing_step_without_running_the_rest() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-stops-at-failure").expect("opens store");
    // A blank memory token makes step_seat fail (SeatError::BlankMemoryToken)
    // — the loop must stop there, never reaching dispatch/wait/score/
    // metabolize/reseat.
    let mut engine = MvpLoop::new(
        1_000,
        request("loom-int-7", "run-the-gate").with_memory_token("   "),
    )
    .expect("valid interval");

    let err =
        run_mvp(&hub, &mut engine, &mut store).expect_err("seat must fail on a blank memory token");

    assert!(matches!(err, MvpError::Seat(SeatError::BlankMemoryToken)));
    assert_eq!(
        engine.chain().len(),
        1,
        "only the create receipt was minted before the failure"
    );
    assert!(engine.current_seat().is_none(), "seat never succeeded");
    assert!(engine.last_dispatch().is_none(), "dispatch never ran");
    assert_eq!(
        store.len(),
        0,
        "metabolize never ran; the store stays empty"
    );
}

#[test]
fn mvp_loop_integration_two_independent_full_loops_never_interfere() {
    let hub = TopicHub::new();
    let mut store_a = open_store("integration-independent-a").expect("opens store");
    let mut store_b = open_store("integration-independent-b").expect("opens store");
    let mut engine_a =
        MvpLoop::new(1_000, request("loom-int-8a", "run-the-gate")).expect("valid interval");
    let mut engine_b =
        MvpLoop::new(1_000, request("loom-int-8b", "run-the-gate")).expect("valid interval");

    let chain_a = run_mvp(&hub, &mut engine_a, &mut store_a).expect("a is green");
    let chain_b = run_mvp(&hub, &mut engine_b, &mut store_b).expect("b is green");

    assert!(chain_a.verify_full().is_ok());
    assert!(chain_b.verify_full().is_ok());
    assert_eq!(store_a.len(), 1);
    assert_eq!(store_b.len(), 1);
    assert_ne!(
        engine_a.current_seat().unwrap().loom_id().as_str(),
        engine_b.current_seat().unwrap().loom_id().as_str()
    );
}

#[test]
fn mvp_loop_integration_small_checkpoint_interval_mints_merkle_anchors_and_still_verifies() {
    let hub = TopicHub::new();
    let mut store = open_store("integration-small-checkpoint").expect("opens store");
    let mut engine =
        MvpLoop::new(2, request("loom-int-9", "run-the-gate")).expect("valid interval");

    let chain =
        run_mvp(&hub, &mut engine, &mut store).expect("green even with frequent checkpointing");

    assert!(
        chain.len() > 7,
        "with checkpoint_interval=2 over 7 real receipts, at least one Merkle anchor must have been minted"
    );
    assert!(!chain.checkpoints().is_empty());
    assert!(chain.verify_full().is_ok());
}

#[test]
fn mvp_loop_integration_stub_actuator_is_reachable_directly_from_the_public_module_surface() {
    // A light smoke test that `StubActuator` itself (re-exported alongside
    // `run_mvp`/`MvpLoop`/`MvpRequest`) is part of the module's intended
    // public surface, not an internal-only detail.
    let result = StubActuator::new().dispatch("a-normal-task");
    assert!(result.verdict.is_green());
}
