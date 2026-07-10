//! Black-box provenance integration tests for `ll-fabric` (T5.4 acceptance):
//! a pinned run emits the `{pattern, hash, model, in-hash, out-hash}`
//! receipt (composed via `ll_core::ReceiptChain`); an unpinned pattern
//! reaching a gate context is BLOCKED as a typed scanner defect (never a
//! warning); dry-run renders the plan with NO model invocation and mints NO
//! receipt. Every test here uses ONLY `ll_fabric`'s public API.

// This whole file is an integration TEST target (only ever compiled by
// `cargo test`) — `#![cfg(test)]` makes that explicit so clippy's
// `allow-unwrap-in-tests`/`allow-expect-in-tests` `clippy.toml` switches
// (LL-GENESIS BUILD LAW: no unwrap/expect outside test code) recognize every
// helper function below (not just `#[test]`-attributed ones) as test code,
// exactly as a `#[cfg(test)] mod tests` block does for in-crate unit tests.
#![cfg(test)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ll_core::ReceiptChain;
use ll_fabric::{receipt_meta, run, FabricError, FabricStore, Pattern, PinSet, RecordedModel, RunContext};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "ll-fabric-provenance-it-{label}-{n}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create unique test dir");
    dir
}

fn cleanup(dir: &std::path::Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// Path to this repo's REAL `.lattice/fabric/patterns` seed fixture
/// directory — proves the shipped seed dir + `pins.toml` are not fabricated
/// but actually round-trip through the crate's public API.
fn real_seed_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.lattice/fabric/patterns")
}

// ── Pinned run emits the full provenance receipt ────────────────────────────────────────────

#[test]
fn pinned_run_emits_full_provenance_receipt() {
    let pattern = Pattern::new("summarize", "You are a summarizer.").expect("valid pattern");
    let mut pins = PinSet::new();
    pins.insert("summarize", pattern.content_hash()).expect("valid hash");
    let model = RecordedModel::new("test-model-v1").with_output("summarize", b"a faithful summary".to_vec());
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    let outcome = run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"raw input content",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect("a pinned run in a gate context must succeed");

    assert_eq!(outcome.output, b"a faithful summary");
    assert_eq!(chain.len(), 1, "exactly one receipt must be minted");

    let receipt = &chain.receipts()[0];
    assert_eq!(receipt.action, "fabric.pattern.run");
    assert!(receipt.hash_self.is_some(), "the receipt must be sealed");

    let kinds: Vec<&str> = receipt.evidence.iter().map(|e| e.kind.as_str()).collect();
    for expected in ["pattern", "pattern_hash", "model", "in_hash", "out_hash"] {
        assert!(kinds.contains(&expected), "receipt is missing evidence kind '{expected}'");
    }

    let get = |kind: &str| receipt.evidence.iter().find(|e| e.kind == kind).map(|e| e.value.clone());
    assert_eq!(get("pattern"), Some("summarize".to_string()));
    assert_eq!(get("pattern_hash"), Some(pattern.content_hash()));
    assert_eq!(get("model"), Some("test-model-v1".to_string()));
    assert_eq!(get("in_hash"), Some(ll_fabric::content_hash(b"raw input content")));
    assert_eq!(get("out_hash"), Some(ll_fabric::content_hash(b"a faithful summary")));
    assert_eq!(get("provenance"), Some("pinned".to_string()));
}

#[test]
fn pinned_run_receipt_composes_a_verifiable_ll_core_chain() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let mut pins = PinSet::new();
    pins.insert("summarize", pattern.content_hash()).expect("valid hash");
    let model = RecordedModel::new("m");
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"input",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect("succeeds");

    // The receipt is a REAL `ll_core::ReceiptChain` member: `verify_full`
    // recomputes and checks the hash-chain linkage independently — this is
    // the load-bearing proof that ll-fabric composed ll-core's receipt
    // system rather than faking a lookalike.
    assert!(chain.verify_full().is_ok());
}

#[test]
fn multiple_pinned_runs_extend_one_hash_chain() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let mut pins = PinSet::new();
    pins.insert("summarize", pattern.content_hash()).expect("valid hash");
    let model = RecordedModel::new("m");
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"input-1",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect("succeeds");
    run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"input-2",
        &model,
        &mut chain,
        receipt_meta("r-2", "2026-07-07T00:01:00Z", "tester").expect("valid meta"),
    )
    .expect("succeeds");

    assert_eq!(chain.len(), 2);
    assert!(chain.verify_full().is_ok());
    let first_hash_self = chain.receipts()[0].hash_self.clone();
    assert_eq!(chain.receipts()[1].hash_prev, first_hash_self, "hash-chain must link the two receipts");
}

// ── Unpinned pattern in a gate context: BLOCKED as a scanner defect ─────────────────────────

#[test]
fn unpinned_pattern_in_gate_context_is_blocked_as_scanner_defect() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let pins = PinSet::new(); // nothing pinned
    let model = RecordedModel::new("m");
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    let err = run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"input",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect_err("an unpinned pattern must be BLOCKED in a gate context");

    assert!(
        matches!(err, FabricError::ScannerDefect { .. }),
        "the refusal must be the typed ScannerDefect variant, not a generic error"
    );
    assert_eq!(chain.len(), 0, "a blocked run must mint NO receipt at all");
}

#[test]
fn drifted_pattern_in_gate_context_is_also_blocked_as_scanner_defect() {
    // A pattern that WAS pinned, but whose content has since changed, is
    // strictly more dangerous than "never pinned" — it must be refused too.
    let pattern = Pattern::new("summarize", "new drifted body").expect("valid pattern");
    let mut pins = PinSet::new();
    pins.insert("summarize", "f".repeat(64)).expect("valid hash shape (stale value)");
    let model = RecordedModel::new("m");
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    let err = run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"input",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect_err("a drifted pattern must be BLOCKED in a gate context");

    assert!(matches!(err, FabricError::ScannerDefect { .. }));
    assert_eq!(chain.len(), 0);
}

#[test]
fn scanner_defect_is_a_typed_error_not_a_string_warning() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let pins = PinSet::new();
    let model = RecordedModel::new("m");
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    let err = run(
        &pattern,
        &pins,
        RunContext::Gate,
        b"input",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect_err("must fail");

    match err {
        FabricError::ScannerDefect { pattern, pin_state } => {
            assert_eq!(pattern, "summarize");
            assert_eq!(pin_state, "unpinned");
        }
        other => panic!("expected a typed ScannerDefect, got a different variant: {other:?}"),
    }
}

#[test]
fn unpinned_pattern_in_advisory_context_runs_and_receipt_is_marked_advisory() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let pins = PinSet::new();
    let model = RecordedModel::new("m");
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    let outcome = run(
        &pattern,
        &pins,
        RunContext::Advisory,
        b"input",
        &model,
        &mut chain,
        receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
    )
    .expect("an unpinned pattern MAY run in an advisory context");

    assert_eq!(outcome.provenance.provenance, "advisory");
    assert_eq!(chain.len(), 1);
    let receipt = &chain.receipts()[0];
    let provenance_value = receipt
        .evidence
        .iter()
        .find(|e| e.kind == "provenance")
        .map(|e| e.value.clone());
    assert_eq!(provenance_value, Some("advisory".to_string()));
}

// ── Dry-run: renders the plan, NO model invocation, NO receipt ──────────────────────────────

#[test]
fn dry_run_renders_the_plan_and_mints_no_receipt() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let mut pins = PinSet::new();
    pins.insert("summarize", pattern.content_hash()).expect("valid hash");

    let plan = ll_fabric::dry_run(&pattern, &pins, RunContext::Gate, b"input bytes").expect("dry-run must succeed");

    assert_eq!(plan.pattern, "summarize");
    assert_eq!(plan.pattern_body, "body");
    assert!(plan.pin_status.is_pinned());
    assert_eq!(plan.input_hash, ll_fabric::content_hash(b"input bytes"));
    // `dry_run`'s signature takes no `ReceiptChain` at all: there is no
    // chain a caller could even inspect for an accidental receipt — the
    // type signature itself is the proof no receipt was minted.
}

#[test]
fn dry_run_refuses_unpinned_pattern_in_gate_context_same_as_a_live_run_would() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let pins = PinSet::new();
    let err = ll_fabric::dry_run(&pattern, &pins, RunContext::Gate, b"input").expect_err("must refuse");
    assert!(matches!(err, FabricError::ScannerDefect { .. }));
}

#[test]
fn dry_run_allows_unpinned_pattern_in_advisory_context() {
    let pattern = Pattern::new("summarize", "body").expect("valid pattern");
    let pins = PinSet::new();
    let plan = ll_fabric::dry_run(&pattern, &pins, RunContext::Advisory, b"input").expect("must succeed");
    assert!(!plan.pin_status.is_pinned());
}

// ── Real seed fixture: `.lattice/fabric/patterns/` round-trips end-to-end ───────────────────

#[test]
fn real_seed_directory_exists_and_contains_two_seed_patterns() {
    let dir = real_seed_dir();
    assert!(dir.is_dir(), "expected the seed fixture dir at {}", dir.display());
    let store = FabricStore::load(&dir).expect("loads the real seed dir");
    assert_eq!(store.inventory().len(), 2);
    assert!(store.pattern("summarize").is_some());
    assert!(store.pattern("extract_wisdom").is_some());
}

#[test]
fn real_seed_summarize_pattern_is_pinned_as_shipped() {
    let dir = real_seed_dir();
    let store = FabricStore::load(&dir).expect("loads");
    let status = store
        .gate_check("summarize", RunContext::Gate)
        .expect("the shipped seed pattern must already be pinned and pass a gate check");
    assert!(status.is_pinned());
}

#[test]
fn real_seed_extract_wisdom_pattern_is_pinned_as_shipped() {
    let dir = real_seed_dir();
    let store = FabricStore::load(&dir).expect("loads");
    let status = store
        .gate_check("extract_wisdom", RunContext::Gate)
        .expect("the shipped seed pattern must already be pinned and pass a gate check");
    assert!(status.is_pinned());
}

#[test]
fn real_seed_pins_file_hash_matches_the_live_file_content() {
    let dir = real_seed_dir();
    let store = FabricStore::load(&dir).expect("loads");
    let pattern = store.pattern("summarize").expect("present");
    let recorded_pin = store.pins().get("summarize").expect("pinned");
    assert_eq!(recorded_pin, pattern.content_hash());
}

#[test]
fn real_seed_summarize_runs_end_to_end_through_the_gate_and_mints_a_receipt() {
    let dir = real_seed_dir();
    let store = FabricStore::load(&dir).expect("loads");
    let model = RecordedModel::new("test-model").with_output("summarize", b"a real summary".to_vec());
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");

    let outcome = store
        .run(
            "summarize",
            RunContext::Gate,
            b"a real input document",
            &model,
            &mut chain,
            receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
        )
        .expect("the shipped, pinned seed pattern must run cleanly through a gate context");

    assert_eq!(outcome.output, b"a real summary");
    assert_eq!(chain.len(), 1);
    assert!(chain.verify_full().is_ok());
}

#[test]
fn if_seed_file_content_ever_drifts_from_its_pin_the_gate_would_catch_it() {
    // A structural (not merely incidental) proof the pin registry is
    // load-bearing: mutate an in-memory clone of the real pattern's body and
    // confirm the SAME store's recorded pin no longer matches it — i.e. the
    // scanner-defect law is not vacuously true just because nobody ever
    // edits the seed files.
    let dir = real_seed_dir();
    let store = FabricStore::load(&dir).expect("loads");
    let real_pattern = store.pattern("summarize").expect("present");
    let mutated = Pattern::new(real_pattern.name(), format!("{} (mutated)", real_pattern.body())).expect("valid");
    assert_ne!(mutated.content_hash(), real_pattern.content_hash());

    let mut pins = PinSet::new();
    pins.insert("summarize", store.pins().get("summarize").expect("pinned").to_string())
        .expect("valid hash");
    let err = ll_fabric::gate_check(&mutated, &pins, RunContext::Gate).expect_err("mutated content must be refused");
    assert!(matches!(err, FabricError::ScannerDefect { .. }));
}

// ── FabricStore end-to-end against a freshly-built temp fixture ─────────────────────────────

#[test]
fn store_loaded_from_a_fresh_temp_dir_round_trips_pin_run_and_dry_run() {
    let dir = unique_dir("fresh");
    let body = "You are a test pattern.";
    std::fs::write(dir.join("test_pattern.pattern.md"), body).expect("writes fixture");
    let hash = ll_fabric::content_hash(body.as_bytes());
    std::fs::write(dir.join("pins.toml"), format!("[pins]\ntest_pattern = \"{hash}\"\n")).expect("writes pins");

    let store = FabricStore::load(&dir).expect("loads");
    assert_eq!(store.inventory().len(), 1);

    let plan = store
        .dry_run("test_pattern", RunContext::Gate, b"dry-run input")
        .expect("dry-run of a pinned pattern succeeds");
    assert!(plan.pin_status.is_pinned());

    let model = RecordedModel::new("m").with_output("test_pattern", b"live output".to_vec());
    let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
    let outcome = store
        .run(
            "test_pattern",
            RunContext::Gate,
            b"live input",
            &model,
            &mut chain,
            receipt_meta("r-1", "2026-07-07T00:00:00Z", "tester").expect("valid meta"),
        )
        .expect("live run of a pinned pattern succeeds");

    cleanup(&dir);
    assert_eq!(outcome.output, b"live output");
    assert_eq!(chain.len(), 1);
}
