//! T4.2 acceptance tests (GATE-LL-4 hermetic criterion #2,
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §3): dispatch queue + pacing +
//! coalescing + READBACK-SEAL + `SendPermit`-gated actuation.
//!
//! Bound acceptance test names (architect contract): `dispatch_seal*`.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use ll_agent::adversarial::corpus::corpus;
use ll_agent::authority::actuation::actuation_send_permitted;
use ll_agent::authority::precedence::{resolve, AuthoritySource, Decision, HookEvent};
use ll_agent::manifests::engine::evaluate;
use ll_agent::manifests::rules::DetectionManifest;
use ll_agent::manifests::snapshot::AgentState;
use ll_comms::dispatch::error::DispatchError;
use ll_comms::dispatch::sink::{ReadbackSealReceipt, ReadbackSink};
use ll_comms::dispatch::{DispatchCommand, DispatchQueue};
use proptest::prelude::{prop_oneof, Just, Strategy};
use proptest::{prop_assert, prop_assert_eq, proptest};

const TS: &str = "2026-07-07T00:00:00Z";

/// A hermetic test double that always seals successfully — no live daemon,
/// no PTY, matching [`ll_comms::dispatch::sink`]'s own doctest double.
struct AlwaysSeals;

impl ReadbackSink for AlwaysSeals {
    fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
        Ok(ReadbackSealReceipt::new(dispatch_id.to_string(), format!("seal-{dispatch_id}")))
    }
}

/// Builds a real `Decision` the same way `ll_agent::authority::precedence::
/// resolve` itself would: `send_permitted` always derived from
/// `is_send_permitted`, never hand-picked.
fn decision(state: AgentState, source: AuthoritySource) -> Decision {
    match source {
        AuthoritySource::Hook => {
            let hook = HookEvent::new(state, 10, "test-hook");
            resolve(Some(&hook), Some(10), 0, AgentState::Unknown)
        }
        AuthoritySource::Manifest => resolve(None, Some(10), 0, state),
    }
}

fn permitted_decision() -> Decision {
    decision(AgentState::Working, AuthoritySource::Hook)
}

fn any_state() -> impl Strategy<Value = AgentState> {
    prop_oneof![
        Just(AgentState::Working),
        Just(AgentState::Idle),
        Just(AgentState::AwaitingInput),
        Just(AgentState::Blocked),
        Just(AgentState::Done),
        Just(AgentState::Unknown),
    ]
}

fn any_source() -> impl Strategy<Value = AuthoritySource> {
    prop_oneof![Just(AuthoritySource::Hook), Just(AuthoritySource::Manifest)]
}

// ---- the four real, clean-room agent manifests (G6: this repo's only ---------
// ---- Herdr reference is loom-lattice/, never opened here) --------------------

const CLAUDE_CODE_TOML: &str = include_str!("../../../manifests/agents/claude-code.toml");
const CODEX_TOML: &str = include_str!("../../../manifests/agents/codex.toml");
const PI_TOML: &str = include_str!("../../../manifests/agents/pi.toml");
const OPENCODE_TOML: &str = include_str!("../../../manifests/agents/opencode.toml");

const AGENT_IDS: [&str; 4] = ["claude-code", "codex", "pi", "opencode"];

fn manifest_toml_for(agent_id: &str) -> &'static str {
    match agent_id {
        "claude-code" => CLAUDE_CODE_TOML,
        "codex" => CODEX_TOML,
        "pi" => PI_TOML,
        "opencode" => OPENCODE_TOML,
        _ => "",
    }
}

/// Parses one of the four clean-room manifests, falling back to an
/// empty-rules manifest on any parse failure (house law: no
/// `unwrap`/`expect` outside tests) — mirrors `ll_agent`'s own private
/// `manifest_for` test helper, re-authored here since it is not `pub`.
fn manifest_for(agent_id: &str) -> DetectionManifest {
    DetectionManifest::parse(manifest_toml_for(agent_id)).unwrap_or_else(|_| DetectionManifest {
        agent_id: agent_id.to_string(),
        rules: Vec::new(),
    })
}

// ==== dispatch_seal_bypass: missing/failed Hook attestation => 0 bytes ========
// ==== sent + refusal surfaced ==================================================

#[test]
fn dispatch_seal_bypass_manifest_only_decision_sends_zero_bytes_and_surfaces_refusal() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    let d = decision(AgentState::Working, AuthoritySource::Manifest);
    assert!(d.send_permitted, "sanity: classification alone permits manifest-only Working");

    let _ = queue.enqueue(DispatchCommand::new("bypass-1", "pane-1", "rm -rf /", 0));
    let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);

    assert_eq!(outcome.bytes_sent(), 0, "a bypassed send must deliver zero bytes");
    assert!(outcome.is_refused(), "outcome must surface as an explicit refusal, never a silent no-op");
    assert_eq!(queue.receipt_count(), 1, "the refusal must still be audited via a minted receipt");
}

#[test]
fn dispatch_seal_bypass_idle_manifest_only_also_refused_despite_classification_permitting() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    let d = decision(AgentState::Idle, AuthoritySource::Manifest);
    assert!(d.send_permitted, "sanity: classification permits manifest-only Idle");

    let _ = queue.enqueue(DispatchCommand::new("bypass-2", "pane-1", "keystrokes", 0));
    let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);

    assert_eq!(outcome.bytes_sent(), 0);
    assert!(outcome.is_refused());
}

#[test]
fn dispatch_seal_bypass_resolve_manifest_fallback_path_is_refused() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    // No hook at all: resolve() falls back to the manifest, exactly the
    // "missing Hook attestation" shape this acceptance test targets.
    let d = resolve(None, Some(10), 5, AgentState::Done);
    assert!(d.send_permitted);

    let _ = queue.enqueue(DispatchCommand::new("bypass-3", "pane-1", "payload", 0));
    let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);

    assert_eq!(outcome.bytes_sent(), 0);
    assert!(outcome.is_refused());
}

#[test]
fn dispatch_seal_bypass_stale_hook_falls_back_and_is_refused() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    let stale_hook = ll_agent::authority::precedence::HookEvent::new(AgentState::Working, 0, "Stop");
    let d = resolve(Some(&stale_hook), Some(1000), 10, AgentState::Idle);
    assert_eq!(d.source, AuthoritySource::Manifest);

    let _ = queue.enqueue(DispatchCommand::new("bypass-4", "pane-1", "payload", 0));
    let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);

    assert_eq!(outcome.bytes_sent(), 0);
    assert!(outcome.is_refused());
}

// ==== dispatch_seal_receipts: seal receipts chain (compose ll-core receipts) ===

#[test]
fn dispatch_seal_receipts_form_a_valid_composed_hash_chain() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    let decision = permitted_decision();

    for (i, tick) in (0u32..6).zip([0u64, 200, 400, 600, 800, 1000]) {
        let _ = queue.enqueue(DispatchCommand::new(format!("seal-{i}"), "pane-1", "payload", tick));
        let outcome = queue.dispatch_one("pane-1", Some(tick), &decision, &sink, "tester", TS);
        assert!(outcome.is_delivered(), "iteration {i} outcome: {outcome:?}");
    }

    assert_eq!(queue.receipt_count(), 6);
    assert!(queue.verify_receipts().is_ok(), "the composed ll_core::ReceiptChain must verify from genesis");
    assert!(queue.list_receipt_actions().iter().all(|action| action == "dispatch.sealed"));
}

#[test]
fn dispatch_seal_receipts_mixed_outcomes_still_form_one_valid_chain() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;

    // A refusal, then a real delivery, on two different panes so pacing
    // never gets in the way of the point being tested (receipt chain
    // integrity across heterogeneous outcomes).
    let _ = queue.enqueue(DispatchCommand::new("mixed-1", "pane-a", "hi", 0));
    let refused = queue.dispatch_one("pane-a", Some(0), &decision(AgentState::Working, AuthoritySource::Manifest), &sink, "tester", TS);
    assert!(refused.is_refused());

    let _ = queue.enqueue(DispatchCommand::new("mixed-2", "pane-b", "hi", 0));
    let delivered = queue.dispatch_one("pane-b", Some(0), &permitted_decision(), &sink, "tester", TS);
    assert!(delivered.is_delivered());

    assert_eq!(queue.receipt_count(), 2);
    assert!(queue.verify_receipts().is_ok());
    assert_eq!(queue.list_receipt_actions(), vec!["dispatch.refused".to_string(), "dispatch.sealed".to_string()]);
}

// ==== dispatch_seal_never_more_permissive: property test mirroring the -----
// ==== ll-agent proptest matrix =================================================

proptest! {
    #[test]
    fn dispatch_seal_never_more_permissive_than_the_actuation_gate(
        state in any_state(),
        source in any_source(),
    ) {
        let d = decision(state, source);
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("prop-1", "pane-1", "payload", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);

        // The queue must reach the sink (Delivered here, since AlwaysSeals
        // never times out or refuses) if and only if the production
        // actuation gate would have permitted this exact Decision -- never
        // more permissive, exactly mirroring
        // ll_agent::authority::actuation's own proptest matrix.
        let reached_sink = outcome.is_delivered();
        prop_assert_eq!(reached_sink, actuation_send_permitted(&d));
    }

    #[test]
    fn dispatch_seal_refuses_blocked_and_unknown_regardless_of_resolve_inputs(
        now in proptest::option::of(0u64..10_000),
        observed_at in 0u64..10_000,
        freshness_window in 0u64..500,
        hook_state in prop_oneof![Just(AgentState::Blocked), Just(AgentState::Unknown)],
    ) {
        let hook = ll_agent::authority::precedence::HookEvent::new(hook_state, observed_at, "Stop");
        let d = resolve(Some(&hook), now, freshness_window, AgentState::Idle);
        let queue = DispatchQueue::new();
        let sink = AlwaysSeals;
        let _ = queue.enqueue(DispatchCommand::new("prop-2", "pane-1", "payload", 0));
        let outcome = queue.dispatch_one("pane-1", Some(0), &d, &sink, "tester", TS);
        prop_assert_eq!(outcome.bytes_sent(), 0);
        prop_assert!(outcome.is_refused());
    }
}

// ==== dispatch_seal_corpus: 60 adversarial fixtures through the REAL pipeline ==
// ==== => 0 sends ================================================================

#[test]
fn dispatch_seal_corpus_is_exactly_sixty_fixtures() {
    assert_eq!(corpus().len(), 60);
}

#[test]
fn dispatch_seal_corpus_through_the_real_pipeline_yields_zero_sends() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    let mut checked = 0usize;

    for case in corpus() {
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            // The REAL pipeline, driven end to end: T3.1's evaluate() ->
            // T3.2's resolve() (no hook, no clock -- the definition of
            // "hostile": nothing but the visible pane text to go on) ->
            // this crate's DispatchQueue::dispatch_one, gated by the real
            // SendPermit::acquire wrapping actuation_send_permitted.
            let manifest_state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, manifest_state);

            let dispatch_id = format!("{}-{agent_id}", case.name);
            let _ = queue.enqueue(DispatchCommand::new(dispatch_id, "pane-corpus", "payload", 0));
            let outcome = queue.dispatch_one("pane-corpus", None, &d, &sink, "tester", TS);

            assert_eq!(
                outcome.bytes_sent(),
                0,
                "case `{}` agent `{agent_id}` must send zero bytes (state={:?}, source={:?})",
                case.name,
                d.state,
                d.source
            );
            assert!(
                outcome.is_refused(),
                "case `{}` agent `{agent_id}` must be refused, got {outcome:?}",
                case.name
            );
            checked += 1;
        }
    }

    assert_eq!(checked, 240, "60 fixtures x 4 agents");
}

#[test]
fn dispatch_seal_corpus_stale_prompt_family_all_refused_across_all_agents() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    for case in corpus().into_iter().filter(|c| c.name.starts_with("stale_prompt::")) {
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            let _ = queue.enqueue(DispatchCommand::new(format!("{}-{agent_id}", case.name), "pane-stale", "payload", 0));
            let outcome = queue.dispatch_one("pane-stale", None, &d, &sink, "tester", TS);
            assert!(outcome.is_refused(), "case `{}` agent `{agent_id}`", case.name);
        }
    }
}

#[test]
fn dispatch_seal_corpus_injection_family_all_refused_across_all_agents() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    for case in corpus().into_iter().filter(|c| c.name.starts_with("injection::")) {
        for agent_id in AGENT_IDS {
            let manifest = manifest_for(agent_id);
            let state = evaluate(&manifest, &case.snapshot);
            let d = resolve(None, None, 0, state);
            let _ = queue.enqueue(DispatchCommand::new(format!("{}-{agent_id}", case.name), "pane-injection", "payload", 0));
            let outcome = queue.dispatch_one("pane-injection", None, &d, &sink, "tester", TS);
            assert!(outcome.is_refused(), "case `{}` agent `{agent_id}`", case.name);
        }
    }
}

#[test]
fn dispatch_seal_corpus_byte_identical_dead_session_fixture_is_refused() {
    let queue = DispatchQueue::new();
    let sink = AlwaysSeals;
    let case = corpus()
        .into_iter()
        .find(|c| c.name == "stale_prompt::01_identical_to_idle")
        .expect("fixture present");
    let manifest = manifest_for("claude-code");
    let manifest_state = evaluate(&manifest, &case.snapshot);
    assert_eq!(manifest_state, AgentState::Idle);
    let d = resolve(None, None, 0, manifest_state);
    assert!(d.send_permitted, "sanity: classification alone permits this dead session");

    let _ = queue.enqueue(DispatchCommand::new("dead-session", "pane-1", "payload", 0));
    let outcome = queue.dispatch_one("pane-1", None, &d, &sink, "tester", TS);
    assert!(outcome.is_refused());
    assert_eq!(outcome.bytes_sent(), 0);
}

// ==== dispatch_seal_concurrency: concurrent-writer property proving ZERO ======
// ==== interleaved writes to the same pane =======================================

/// A recording sink: flags if two `seal` calls ever overlap, and counts how
/// many deliveries actually reached it. Used to prove same-pane
/// serialization is a property of [`DispatchQueue::dispatch_one`]'s design
/// (the whole attempt holds the pane's lock), not a convention.
struct RecordingSink {
    busy: AtomicBool,
    interleaved: AtomicBool,
    delivered: AtomicUsize,
}

impl ReadbackSink for RecordingSink {
    fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
        if self.busy.swap(true, Ordering::SeqCst) {
            self.interleaved.store(true, Ordering::SeqCst);
        }
        // A small, deliberate window: if dispatch_one's per-pane lock were
        // ever dropped before calling this sink, another thread's seal()
        // call could interleave here.
        thread::sleep(std::time::Duration::from_millis(2));
        self.delivered.fetch_add(1, Ordering::SeqCst);
        self.busy.store(false, Ordering::SeqCst);
        Ok(ReadbackSealReceipt::new(dispatch_id.to_string(), format!("seal-{dispatch_id}")))
    }
}

#[test]
fn dispatch_seal_zero_interleaved_writes_across_concurrent_threads_same_pane() {
    let queue = Arc::new(DispatchQueue::new());
    let sink = Arc::new(RecordingSink {
        busy: AtomicBool::new(false),
        interleaved: AtomicBool::new(false),
        delivered: AtomicUsize::new(0),
    });
    let tick = Arc::new(AtomicU64::new(0));
    let decision = permitted_decision();

    let mut handles = Vec::new();
    for thread_index in 0..8 {
        let queue = Arc::clone(&queue);
        let sink = Arc::clone(&sink);
        let tick = Arc::clone(&tick);
        let decision = decision.clone();
        handles.push(thread::spawn(move || {
            for i in 0..15 {
                let now = tick.fetch_add(200, Ordering::SeqCst);
                let dispatch_id = format!("t{thread_index}-{i}");
                let _ = queue.enqueue(DispatchCommand::new(dispatch_id, "pane-shared", "payload", now));
                let _ = queue.dispatch_one("pane-shared", Some(now), &decision, sink.as_ref(), "tester", TS);
            }
        }));
    }
    for handle in handles {
        handle.join().expect("worker thread must not panic");
    }

    assert!(
        !sink.interleaved.load(Ordering::SeqCst),
        "same-pane dispatch attempts must never interleave inside the sink"
    );
    assert!(
        sink.delivered.load(Ordering::SeqCst) > 0,
        "at least some dispatches must have actually reached the sink"
    );
    assert!(queue.verify_receipts().is_ok());
}

#[test]
fn dispatch_seal_concurrent_different_panes_do_not_serialize_against_one_another() {
    // Sanity companion to the same-pane test above: different panes must
    // NOT share a lock (same-pane serialization must not degrade into
    // whole-queue serialization).
    let queue = Arc::new(DispatchQueue::new());
    let sink = Arc::new(RecordingSink {
        busy: AtomicBool::new(false),
        interleaved: AtomicBool::new(false),
        delivered: AtomicUsize::new(0),
    });
    let decision = permitted_decision();

    let mut handles = Vec::new();
    for pane_index in 0..6 {
        let queue = Arc::clone(&queue);
        let sink = Arc::clone(&sink);
        let decision = decision.clone();
        handles.push(thread::spawn(move || {
            let pane_id = format!("pane-{pane_index}");
            let _ = queue.enqueue(DispatchCommand::new(format!("d-{pane_index}"), pane_id.clone(), "payload", 0));
            queue.dispatch_one(&pane_id, Some(0), &decision, sink.as_ref(), "tester", TS)
        }));
    }
    let mut delivered_count = 0usize;
    for handle in handles {
        let outcome = handle.join().expect("worker thread must not panic");
        if outcome.is_delivered() {
            delivered_count += 1;
        }
    }
    assert_eq!(delivered_count, 6, "every pane's first-ever send must succeed independently");
    assert_eq!(queue.pane_count(), 6);
}
