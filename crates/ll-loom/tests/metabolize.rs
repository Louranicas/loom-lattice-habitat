//! Integration tests for the T2.4 metabolize door
//! (`ll_loom::metabolize::MetabolizeDoor`) over a real, on-disk
//! `ll_memory::store::CapsuleStore` — black-box, public-API-only coverage
//! complementing `ll-loom`'s in-module `metabolize`/`scoring` unit tests.
//!
//! Every test function name below contains `metabolize` so this file's
//! tests are selected by the T2.4 `validation_cmd`
//! (`cargo test -p ll-loom metabolize`).
//!
//! ## The two load-bearing proofs (T2.4 acceptance criteria)
//!
//! - **Byte-flip tamper REFUSED**: `metabolize_byte_flip_tamper_is_refused_*`
//!   tests flip a single byte in a persisted capsule store file, then show
//!   [`CapsuleStore::open`] refuses to load it.
//! - **`restart_survived` asserted in a fresh process**:
//!   `metabolize_restart_survived_*` tests admit capsules through the door,
//!   drop every in-memory value, then open a **brand-new** `CapsuleStore`
//!   instance over the same path — the contract's own note names this the
//!   primary, no-stray-processes way to prove restart survival (a fresh
//!   `CapsuleStore::open` re-reads and re-verifies the entire chain from
//!   disk exactly as a newly-spawned process's first attach would) — and
//!   assert a `restart_survived` boolean.

// This whole file is an integration TEST target (only ever compiled by
// `cargo test`) — `#![cfg(test)]` makes that explicit so clippy's
// `allow-unwrap-in-tests`/`allow-expect-in-tests` `clippy.toml` switches
// (LL-GENESIS BUILD LAW: no unwrap/expect outside test code) recognize
// every helper function below (not just `#[test]`-attributed ones) as test
// code, exactly as a `#[cfg(test)] mod tests` block does for in-crate unit
// tests.
#![cfg(test)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ll_loom::metabolize::{MetabolizeDoor, MetabolizeError};
use ll_memory::capsule::Capsule;
use ll_memory::store::{CapsuleStore, StoreError};
use serde_json::json;

// The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6): every test gets
// its own scratch directory so parallel `cargo test` runs never collide.
static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_test_path(label: &str) -> PathBuf {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ll-loom-metabolize-it-{}-{label}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create unique test dir");
    dir.join("capsules.json")
}

fn cleanup(path: &std::path::Path) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

const TS: &str = "2026-07-06T12:00:00Z";
const ACTOR: &str = "metabolize-integration-test";

// ==== A. basic end-to-end admission =====================================

#[test]
fn metabolize_door_admits_a_capsule_end_to_end() {
    let path = unique_test_path("basic-admit");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let capsule = Capsule::genesis(json!({"score": 0.9})).expect("valid capsule");
    let receipt = door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
    assert_eq!(receipt.store_len_after, 1);
    assert_eq!(store.len(), 1);
    cleanup(&path);
}

#[test]
fn metabolize_door_admitted_capsule_is_readable_back_from_the_store() {
    let path = unique_test_path("basic-readback");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!({"a": 1})).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!({"a": 1}));
    cleanup(&path);
}

#[test]
fn metabolize_door_admission_mints_a_receipt_with_the_expected_action() {
    let path = unique_test_path("basic-action");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let receipt = door
        .admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    assert_eq!(receipt.receipt.action, "metabolize.admit");
    assert!(receipt.receipt.verdict.is_green());
    cleanup(&path);
}

#[test]
fn metabolize_door_second_capsule_chains_onto_the_first_via_the_stores_own_tip() {
    let path = unique_test_path("basic-chain-two");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!({"seq": 1})).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits first");
    let tip = store.expected_next_prev_hash();
    door.admit(
        &mut store,
        Capsule::chained(json!({"seq": 2}), tip).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits second");
    assert_eq!(store.len(), 2);
    assert!(store.verify_chain().is_ok());
    cleanup(&path);
}

#[test]
fn metabolize_door_and_capsule_store_are_reachable_via_their_documented_module_paths() {
    // Pins the public API surface this integration file (and any future
    // consumer, e.g. the T2.5 MVP loop) depends on.
    let path = unique_test_path("api-surface-paths");
    let mut store: CapsuleStore = CapsuleStore::open(&path).expect("opens");
    let mut door: MetabolizeDoor = MetabolizeDoor::new();
    let capsule: Capsule = Capsule::genesis(json!(1)).expect("valid");
    let _receipt = door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
    cleanup(&path);
}

// ==== B. byte-flip tamper REFUSED (the central acceptance proof) =========

#[test]
fn metabolize_byte_flip_tamper_in_content_hash_is_refused() {
    let path = unique_test_path("tamper-content-hash");
    let content_hash;
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
        content_hash = capsule.content_hash.clone();
        door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
    }
    flip_one_hex_char(&path, &content_hash);

    let result = CapsuleStore::open(&path);
    assert!(
        result.is_err(),
        "byte-flip tamper in content_hash must be REFUSED"
    );
    cleanup(&path);
}

#[test]
fn metabolize_byte_flip_tamper_in_content_field_is_refused() {
    let path = unique_test_path("tamper-content-field");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"score": 100})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    let raw = std::fs::read_to_string(&path).expect("reads back");
    let tampered = raw.replace("100", "777");
    std::fs::write(&path, tampered).expect("writes tampered file");

    let result = CapsuleStore::open(&path);
    assert!(
        result.is_err(),
        "byte-flip tamper in content must be REFUSED"
    );
    cleanup(&path);
}

#[test]
fn metabolize_byte_flip_tamper_in_a_mid_chain_capsule_is_refused() {
    let path = unique_test_path("tamper-mid-chain");
    let mut middle_hash = String::new();
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"seq": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits 1");
        let tip = store.expected_next_prev_hash();
        let second = Capsule::chained(json!({"seq": 2}), tip).expect("valid");
        middle_hash.clone_from(&second.content_hash);
        door.admit(&mut store, second, ACTOR, TS).expect("admits 2");
        let tip = store.expected_next_prev_hash();
        door.admit(
            &mut store,
            Capsule::chained(json!({"seq": 3}), tip).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits 3");
    }
    flip_one_hex_char(&path, &middle_hash);

    let result = CapsuleStore::open(&path);
    assert!(
        result.is_err(),
        "byte-flip tamper in a MIDDLE capsule must be REFUSED (not just the tail)"
    );
    cleanup(&path);
}

#[test]
fn metabolize_byte_flip_tamper_in_the_tail_capsule_of_a_long_chain_is_refused() {
    let path = unique_test_path("tamper-tail");
    let mut tail_hash = String::new();
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for seq in 0..6u32 {
            let tip = store.expected_next_prev_hash();
            let capsule = Capsule::chained(json!({"seq": seq}), tip).expect("valid");
            tail_hash.clone_from(&capsule.content_hash);
            door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
        }
    }
    flip_one_hex_char(&path, &tail_hash);

    let result = CapsuleStore::open(&path);
    assert!(
        result.is_err(),
        "byte-flip tamper in the TAIL capsule must be REFUSED"
    );
    cleanup(&path);
}

#[test]
fn metabolize_byte_flip_tamper_reports_a_store_error_not_a_panic() {
    let path = unique_test_path("tamper-no-panic");
    let content_hash;
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let capsule = Capsule::genesis(json!(1)).expect("valid");
        content_hash = capsule.content_hash.clone();
        door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
    }
    flip_one_hex_char(&path, &content_hash);

    // The refusal must be an ordinary `Result::Err` — the process must not
    // panic/abort just because a tampered file was encountered.
    let outcome = std::panic::catch_unwind(|| CapsuleStore::open(&path));
    assert!(outcome.is_ok(), "opening a tampered store must not panic");
    assert!(outcome.expect("no panic").is_err());
    cleanup(&path);
}

#[test]
fn metabolize_byte_flip_tamper_is_refused_even_when_admitted_through_two_different_door_instances()
{
    let path = unique_test_path("tamper-two-doors");
    let second_hash;
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door_a = MetabolizeDoor::new();
        door_a
            .admit(
                &mut store,
                Capsule::genesis(json!({"seq": 1})).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("door a admits");
        let mut door_b = MetabolizeDoor::new();
        let tip = store.expected_next_prev_hash();
        let second = Capsule::chained(json!({"seq": 2}), tip).expect("valid");
        second_hash = second.content_hash.clone();
        door_b
            .admit(&mut store, second, ACTOR, TS)
            .expect("door b admits");
    }
    flip_one_hex_char(&path, &second_hash);
    assert!(CapsuleStore::open(&path).is_err());
    cleanup(&path);
}

#[test]
fn metabolize_truncated_store_file_is_refused_as_corrupt_not_silently_accepted() {
    let path = unique_test_path("tamper-truncated");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    let raw = std::fs::read_to_string(&path).expect("reads back");
    std::fs::write(&path, &raw[..raw.len() / 2]).expect("writes truncated file");

    assert!(matches!(
        CapsuleStore::open(&path),
        Err(StoreError::Corrupt { .. })
    ));
    cleanup(&path);
}

// ==== C. restart_survived asserted in a fresh process/instance ===========

#[test]
fn metabolize_restart_survived_for_a_single_admitted_capsule() {
    let path = unique_test_path("restart-single");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"a": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    } // every in-memory value dropped here

    // A brand-new `CapsuleStore` instance stands in for a fresh process
    // re-attaching to the same durable store.
    let reopened = CapsuleStore::open(&path).expect("reopens in a fresh instance");
    let restart_survived = reopened.len() == 1 && reopened.verify_chain().is_ok();
    assert!(restart_survived);
    assert_eq!(reopened.capsules()[0].content, json!({"a": 1}));
    cleanup(&path);
}

#[test]
fn metabolize_restart_survived_for_a_multi_capsule_chain() {
    let path = unique_test_path("restart-multi");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for seq in 0..7u32 {
            let tip = store.expected_next_prev_hash();
            door.admit(
                &mut store,
                Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        }
    }

    let reopened = CapsuleStore::open(&path).expect("reopens in a fresh instance");
    let restart_survived = reopened.len() == 7 && reopened.verify_chain().is_ok();
    assert!(restart_survived);
    for (i, capsule) in reopened.capsules().iter().enumerate() {
        assert_eq!(capsule.content, json!({"seq": i}));
    }
    cleanup(&path);
}

#[test]
fn metabolize_restart_survived_holds_across_repeated_fresh_reopens() {
    let path = unique_test_path("restart-repeated");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    for _ in 0..4 {
        let reopened = CapsuleStore::open(&path).expect("reopens");
        let restart_survived = reopened.len() == 1 && reopened.verify_chain().is_ok();
        assert!(restart_survived);
    }
    cleanup(&path);
}

#[test]
fn metabolize_restart_survived_store_accepts_further_admissions_from_a_fresh_door() {
    let path = unique_test_path("restart-continue");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"seq": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }

    // Fresh store AND fresh door — the complete "new process" scenario.
    let mut reopened_store = CapsuleStore::open(&path).expect("reopens");
    let mut fresh_door = MetabolizeDoor::new();
    assert_eq!(
        fresh_door.admissions_minted(),
        0,
        "a fresh door starts with no admission history"
    );
    let tip = reopened_store.expected_next_prev_hash();
    fresh_door
        .admit(
            &mut reopened_store,
            Capsule::chained(json!({"seq": 2}), tip).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits after restart");

    let restart_survived = reopened_store.len() == 2 && reopened_store.verify_chain().is_ok();
    assert!(restart_survived);
    cleanup(&path);
}

#[test]
fn metabolize_restart_survived_for_an_empty_store_that_never_admitted_anything() {
    let path = unique_test_path("restart-empty");
    {
        let _store = CapsuleStore::open(&path).expect("opens");
    }
    let reopened = CapsuleStore::open(&path).expect("reopens");
    let restart_survived = reopened.is_empty() && reopened.verify_chain().is_ok();
    assert!(restart_survived);
    cleanup(&path);
}

#[test]
fn metabolize_restart_survived_preserves_exact_content_ordering() {
    let path = unique_test_path("restart-order");
    let contents = ["alpha", "beta", "gamma", "delta"];
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for label in contents {
            let tip = store.expected_next_prev_hash();
            door.admit(
                &mut store,
                Capsule::chained(json!(label), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        }
    }
    let reopened = CapsuleStore::open(&path).expect("reopens");
    let restart_survived = reopened.len() == contents.len() && reopened.verify_chain().is_ok();
    assert!(restart_survived);
    for (capsule, expected) in reopened.capsules().iter().zip(contents) {
        assert_eq!(capsule.content, json!(expected));
    }
    cleanup(&path);
}

// ==== E. capsule content-shape coverage through the door end-to-end ======

#[test]
fn metabolize_admits_string_content_end_to_end() {
    let path = unique_test_path("content-string");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!("hello lattice")).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!("hello lattice"));
    cleanup(&path);
}

#[test]
fn metabolize_admits_array_content_end_to_end() {
    let path = unique_test_path("content-array");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!([1, 2, 3, 4])).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!([1, 2, 3, 4]));
    cleanup(&path);
}

#[test]
fn metabolize_admits_deeply_nested_object_content_end_to_end() {
    let path = unique_test_path("content-nested");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let nested = json!({"metrics": {"coherence": 0.9, "history": [1, 2, {"note": "ok"}]}});
    door.admit(
        &mut store,
        Capsule::genesis(nested.clone()).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, nested);
    cleanup(&path);
}

#[test]
fn metabolize_admits_unicode_string_content_end_to_end_and_restart_survives() {
    let path = unique_test_path("content-unicode");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!("hello \u{1F980} lattice")).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    let reopened = CapsuleStore::open(&path).expect("reopens");
    let restart_survived = reopened.len() == 1 && reopened.verify_chain().is_ok();
    assert!(restart_survived);
    assert_eq!(
        reopened.capsules()[0].content,
        json!("hello \u{1F980} lattice")
    );
    cleanup(&path);
}

#[test]
fn metabolize_rejects_null_content_at_capsule_construction_before_it_ever_reaches_the_door() {
    assert!(Capsule::genesis(serde_json::Value::Null).is_err());
}

// ==== F. multiple sequential admissions / long chains ====================

#[test]
fn metabolize_admits_twenty_capsules_sequentially_and_the_chain_stays_verifiable() {
    let path = unique_test_path("long-chain");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    for seq in 0..20u32 {
        let tip = store.expected_next_prev_hash();
        door.admit(
            &mut store,
            Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    assert_eq!(store.len(), 20);
    assert_eq!(door.admissions_minted(), 20);
    assert!(store.verify_chain().is_ok());
    cleanup(&path);
}

#[test]
fn metabolize_long_chain_restart_survives_after_twenty_admissions() {
    let path = unique_test_path("long-chain-restart");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for seq in 0..20u32 {
            let tip = store.expected_next_prev_hash();
            door.admit(
                &mut store,
                Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        }
    }
    let reopened = CapsuleStore::open(&path).expect("reopens");
    let restart_survived = reopened.len() == 20 && reopened.verify_chain().is_ok();
    assert!(restart_survived);
    cleanup(&path);
}

#[test]
fn metabolize_each_admission_in_a_long_chain_mints_a_distinct_receipt_id() {
    let path = unique_test_path("long-chain-distinct-ids");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let mut ids = std::collections::HashSet::new();
    for seq in 0..15u32 {
        let tip = store.expected_next_prev_hash();
        let receipt = door
            .admit(
                &mut store,
                Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        ids.insert(receipt.receipt.id.as_str().to_string());
    }
    assert_eq!(ids.len(), 15);
    cleanup(&path);
}

#[test]
fn metabolize_store_len_after_tracks_admissions_one_to_one() {
    let path = unique_test_path("len-tracks-one-to-one");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    for expected_len in 1..=5usize {
        let tip = store.expected_next_prev_hash();
        let receipt = door
            .admit(
                &mut store,
                Capsule::chained(json!(expected_len), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        assert_eq!(receipt.store_len_after, expected_len);
    }
    cleanup(&path);
}

// ==== G. rejection scenarios via the public API ===========================

#[test]
fn metabolize_rejects_a_capsule_that_does_not_chain_onto_the_current_tip() {
    let path = unique_test_path("reject-chain-mismatch");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let wrong = Capsule::chained(json!(1), "c".repeat(64)).expect("valid");
    let err = door
        .admit(&mut store, wrong, ACTOR, TS)
        .expect_err("must fail");
    assert!(matches!(
        err,
        MetabolizeError::Store(StoreError::ChainMismatch { .. })
    ));
    assert!(store.is_empty());
    cleanup(&path);
}

#[test]
fn metabolize_rejects_blank_actor_and_leaves_receipt_unminted() {
    let path = unique_test_path("reject-blank-actor");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let err = door
        .admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            "",
            TS,
        )
        .expect_err("must fail");
    assert!(matches!(err, MetabolizeError::Receipt(_)));
    cleanup(&path);
}

#[test]
fn metabolize_rejects_malformed_timestamp() {
    let path = unique_test_path("reject-bad-ts");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let err = door
        .admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            "not-a-timestamp",
        )
        .expect_err("must fail");
    assert!(matches!(err, MetabolizeError::Receipt(_)));
    cleanup(&path);
}

#[test]
fn metabolize_recovers_after_a_rejected_admission_by_chaining_onto_the_real_tip() {
    let path = unique_test_path("recover-after-reject");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!({"seq": 1})).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits first");
    let rejected = door.admit(
        &mut store,
        Capsule::genesis(json!({"seq": "bad"})).expect("valid"),
        ACTOR,
        TS,
    );
    assert!(rejected.is_err());
    let real_tip = store.expected_next_prev_hash();
    door.admit(
        &mut store,
        Capsule::chained(json!({"seq": 2}), real_tip).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits after recovering the correct tip");
    assert_eq!(store.len(), 2);
    assert!(store.verify_chain().is_ok());
    cleanup(&path);
}

#[test]
fn metabolize_a_rejected_admission_leaves_the_persisted_file_byte_identical() {
    let path = unique_test_path("reject-no-disk-write");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let before = std::fs::read_to_string(&path).expect("reads back");
    let wrong = Capsule::chained(json!(1), "c".repeat(64)).expect("valid");
    let _ = door.admit(&mut store, wrong, ACTOR, TS);
    let after = std::fs::read_to_string(&path).expect("reads back");
    assert_eq!(
        before, after,
        "a rejected admission must never touch the persisted file"
    );
    cleanup(&path);
}

// ==== I. multiple doors / multiple stores isolation =======================

#[test]
fn metabolize_two_independent_stores_never_cross_contaminate() {
    let path_a = unique_test_path("isolation-a");
    let path_b = unique_test_path("isolation-b");
    let mut store_a = CapsuleStore::open(&path_a).expect("opens a");
    let store_b = CapsuleStore::open(&path_b).expect("opens b");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store_a,
        Capsule::genesis(json!({"which": "a"})).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits into a");
    assert_eq!(store_a.len(), 1);
    assert_eq!(store_b.len(), 0);
    cleanup(&path_a);
    cleanup(&path_b);
}

#[test]
fn metabolize_two_doors_admitting_into_the_same_store_both_succeed_in_sequence() {
    let path = unique_test_path("two-doors-shared-store");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door_a = MetabolizeDoor::new();
    door_a
        .admit(
            &mut store,
            Capsule::genesis(json!({"seq": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("door a admits");
    let mut door_b = MetabolizeDoor::new();
    let tip = store.expected_next_prev_hash();
    door_b
        .admit(
            &mut store,
            Capsule::chained(json!({"seq": 2}), tip).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("door b admits");
    assert_eq!(store.len(), 2);
    assert_eq!(door_a.admissions_minted(), 1);
    assert_eq!(door_b.admissions_minted(), 1);
    cleanup(&path);
}

#[test]
fn metabolize_a_door_reused_across_two_different_stores_tracks_its_own_admission_count_independently(
) {
    let path_a = unique_test_path("reused-door-a");
    let path_b = unique_test_path("reused-door-b");
    let mut store_a = CapsuleStore::open(&path_a).expect("opens a");
    let mut store_b = CapsuleStore::open(&path_b).expect("opens b");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store_a,
        Capsule::genesis(json!(1)).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits into a");
    door.admit(
        &mut store_b,
        Capsule::genesis(json!(2)).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits into b");
    // The door's counter is per-door, not per-store: it now reflects TWO
    // total admissions this door instance minted, across both stores.
    assert_eq!(door.admissions_minted(), 2);
    assert_eq!(store_a.len(), 1);
    assert_eq!(store_b.len(), 1);
    cleanup(&path_a);
    cleanup(&path_b);
}

// ==== J. top-level ll_memory re-exports sanity ============================

#[test]
fn metabolize_ll_memory_top_level_reexports_match_the_module_path_types() {
    let path = unique_test_path("reexport-sanity");
    let mut store: ll_memory::CapsuleStore = ll_memory::CapsuleStore::open(&path).expect("opens");
    let capsule: ll_memory::Capsule = ll_memory::Capsule::genesis(json!(1)).expect("valid");
    let mut door = MetabolizeDoor::new();
    door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
    assert_eq!(store.len(), 1);
    cleanup(&path);
}

#[test]
fn metabolize_ll_loom_top_level_reexports_match_the_module_path_types() {
    let path = unique_test_path("ll-loom-reexport-sanity");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door: ll_loom::MetabolizeDoor = ll_loom::MetabolizeDoor::new();
    let capsule = Capsule::genesis(json!(1)).expect("valid");
    let receipt: ll_loom::AdmitReceipt =
        door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
    assert_eq!(receipt.store_len_after, 1);
    cleanup(&path);
}

// ==== K. additional content-shape / corruption / bookkeeping coverage ====

#[test]
fn metabolize_admits_boolean_content_end_to_end() {
    let path = unique_test_path("content-bool");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!(true)).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!(true));
    cleanup(&path);
}

#[test]
fn metabolize_admits_numeric_content_end_to_end() {
    let path = unique_test_path("content-number");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!(42.5)).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!(42.5));
    cleanup(&path);
}

#[test]
fn metabolize_admits_empty_object_content_end_to_end() {
    let path = unique_test_path("content-empty-object");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!({})).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!({}));
    cleanup(&path);
}

#[test]
fn metabolize_admits_empty_array_content_end_to_end() {
    let path = unique_test_path("content-empty-array");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    door.admit(
        &mut store,
        Capsule::genesis(json!([])).expect("valid"),
        ACTOR,
        TS,
    )
    .expect("admits");
    assert_eq!(store.capsules()[0].content, json!([]));
    cleanup(&path);
}

#[test]
fn metabolize_pretty_printed_whitespace_reformatting_does_not_break_a_fresh_reopen() {
    // Negative control: the tamper-refusal check must be about CONTENT
    // integrity, not brittle byte-for-byte file formatting. Rewriting the
    // persisted JSON with different (but semantically identical)
    // whitespace must NOT be refused.
    let path = unique_test_path("reformat-not-tamper");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"a": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    let raw = std::fs::read_to_string(&path).expect("reads back");
    let value: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
    let reformatted = serde_json::to_string(&value).expect("compact reformat"); // no pretty whitespace
    std::fs::write(&path, reformatted).expect("writes reformatted file");

    let result = CapsuleStore::open(&path);
    assert!(
        result.is_ok(),
        "whitespace-only reformatting must NOT be treated as tamper"
    );
    cleanup(&path);
}

#[test]
fn metabolize_non_json_garbage_file_is_refused_as_corrupt() {
    let path = unique_test_path("garbage-file");
    std::fs::write(&path, "definitely not json").expect("writes garbage");
    assert!(matches!(
        CapsuleStore::open(&path),
        Err(StoreError::Corrupt { .. })
    ));
}

#[test]
fn metabolize_opening_a_directory_path_as_a_store_fails_cleanly_not_a_panic() {
    let path = unique_test_path("dir-as-store");
    let dir = path.parent().expect("has parent").to_path_buf();
    let outcome = std::panic::catch_unwind(|| CapsuleStore::open(&dir));
    assert!(outcome.is_ok(), "must not panic");
    assert!(outcome.expect("no panic").is_err());
    cleanup(&path);
}

#[test]
fn metabolize_receipt_evidence_contains_all_three_expected_kinds() {
    let path = unique_test_path("evidence-kinds");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let receipt = door
        .admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    let kinds: std::collections::HashSet<&str> = receipt
        .receipt
        .evidence
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert!(kinds.contains("content_hash"));
    assert!(kinds.contains("prev_hash"));
    assert!(kinds.contains("store_len_after"));
    cleanup(&path);
}

#[test]
fn metabolize_admission_after_restart_produces_a_chain_of_mixed_pre_and_post_restart_capsules() {
    let path = unique_test_path("mixed-pre-post-restart");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for seq in 0..3u32 {
            let tip = store.expected_next_prev_hash();
            door.admit(
                &mut store,
                Capsule::chained(json!({"phase": "pre", "seq": seq}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits pre-restart");
        }
    }
    let mut reopened = CapsuleStore::open(&path).expect("reopens");
    let mut fresh_door = MetabolizeDoor::new();
    for seq in 0..3u32 {
        let tip = reopened.expected_next_prev_hash();
        fresh_door
            .admit(
                &mut reopened,
                Capsule::chained(json!({"phase": "post", "seq": seq}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits post-restart");
    }
    assert_eq!(reopened.len(), 6);
    assert!(reopened.verify_chain().is_ok());
    let restart_survived = reopened.capsules()[0..3]
        .iter()
        .all(|c| c.content["phase"] == "pre")
        && reopened.capsules()[3..6]
            .iter()
            .all(|c| c.content["phase"] == "post");
    assert!(
        restart_survived,
        "pre- and post-restart capsules must both be present, in order"
    );
    cleanup(&path);
}

#[test]
fn metabolize_a_fresh_door_after_restart_starts_its_own_admission_counter_at_zero() {
    let path = unique_test_path("fresh-door-counter-reset");
    {
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
        assert_eq!(door.admissions_minted(), 1);
    }
    // A brand-new door instance (as a fresh process would construct) has no
    // memory of the prior door's count — the store's `len()`, not the
    // door's counter, is the durable admission history.
    let fresh_door = MetabolizeDoor::new();
    assert_eq!(fresh_door.admissions_minted(), 0);
}

#[test]
fn metabolize_many_sequential_admissions_all_have_unique_content_hashes() {
    let path = unique_test_path("unique-hashes");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    for seq in 0..15u32 {
        let tip = store.expected_next_prev_hash();
        door.admit(
            &mut store,
            Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    }
    let hashes: std::collections::HashSet<&str> = store
        .capsules()
        .iter()
        .map(|c| c.content_hash.as_str())
        .collect();
    assert_eq!(hashes.len(), 15);
    cleanup(&path);
}

#[test]
fn metabolize_first_admitted_capsules_prev_hash_equals_genesis_hash() {
    let path = unique_test_path("first-prev-hash-genesis");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let receipt = door
        .admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
    assert_eq!(receipt.capsule_prev_hash, ll_core::genesis_hash());
    cleanup(&path);
}

#[test]
fn metabolize_expected_next_prev_hash_updates_after_every_admission_through_the_door() {
    let path = unique_test_path("expected-tip-updates");
    let mut store = CapsuleStore::open(&path).expect("opens");
    let mut door = MetabolizeDoor::new();
    let mut previous_tip = store.expected_next_prev_hash();
    for seq in 0..4u32 {
        let receipt = door
            .admit(
                &mut store,
                Capsule::chained(json!({"seq": seq}), previous_tip.clone()).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        let new_tip = store.expected_next_prev_hash();
        assert_ne!(new_tip, previous_tip);
        assert_eq!(new_tip, receipt.capsule_content_hash);
        previous_tip = new_tip;
    }
    cleanup(&path);
}

// ==== helpers ==============================================================

/// Flips a single ASCII hex digit inside the first occurrence of `needle` in
/// the file at `path`. Simulates a real on-disk byte-flip (as opposed to a
/// structurally different rewrite).
fn flip_one_hex_char(path: &std::path::Path, needle: &str) {
    let raw = std::fs::read_to_string(path).expect("reads back");
    let pos = raw.find(needle).expect("needle present in raw text");
    let mut bytes = raw.into_bytes();
    let target = pos + 2; // second hex character within the value
    bytes[target] = if bytes[target] == b'0' { b'1' } else { b'0' };
    std::fs::write(path, bytes).expect("writes tampered file");
}
