//! Metabolize door (T2.4): the single, receipted admission path for lattice
//! memory capsules into an `ll_memory::CapsuleStore`.
//!
//! ## Boundary — why this policy lives here, not in `ll-memory`
//!
//! `ll-memory` (`ll_memory::store::CapsuleStore`) owns capsule
//! *persistence and tamper-evidence*: it will admit any structurally valid,
//! correctly-chained [`Capsule`] handed to it. [`MetabolizeDoor`] is the
//! layer above that decides *what may be admitted and mints the receipt
//! proving it* — the DAG edge is `ll-loom -> ll-memory -> ll-core` (no
//! cycle), matching `ARCHITECTURE_CRATES.md` §1-2's boundary law for both
//! crates. "Single door" means: every capsule that enters lattice memory in
//! the intended operating discipline passes through [`MetabolizeDoor::admit`]
//! (which itself calls the store's own `admit`, never bypassing it), so
//! every admission is uniformly receipted — never a bare, unaccountable
//! store write.
//!
//! ## Tamper-evidence + restart-survival
//!
//! This module mints receipts; it does not itself implement chain hashing
//! or file IO — those tamper-evidence and restart-survival properties are
//! `ll_memory::CapsuleStore`'s (see that crate's `store` module docs). A
//! byte-flip anywhere in a persisted capsule is refused the next time
//! [`ll_memory::CapsuleStore::open`] re-verifies the chain (a fresh
//! `CapsuleStore` instance standing in for "a fresh process" per the T2.4
//! contract's own note — see `tests/metabolize.rs` for the full,
//! integration-level proof this module's `validation_cmd` runs).
//!
//! ## Caller-supplied `actor`/`ts`
//!
//! Like `ll_loom::seating::seat`/`reseat` and `ll_daemon::mirror`'s receipt
//! minters, [`MetabolizeDoor::admit`] takes `actor`/`ts` as caller-supplied
//! parameters rather than reading a wall clock: `ll-loom` stays IO-free
//! (the same boundary law `ll-core` observes), and every timestamp the
//! lattice records is trace-able back to whichever daemon/CLI layer
//! actually has wall-clock access.
//!
//! ## Re-audit amendment (T2.7/R-14)
//!
//! [`MetabolizeDoor::mint_re_audit_receipt`] extends the single-door
//! discipline above from *admission* to *re-audit*: every judged re-pass or
//! drop-to-advisory decision the [`crate::capsule_decay`] policy layer makes
//! over an already-admitted capsule is receipted through this same door,
//! under its own sequence counter (kept separate from
//! [`MetabolizeDoor::admissions_minted`] — a re-audit is a distinct action
//! from an admission, and conflating their counts would misreport both). As
//! with admission, this method decides nothing about *whether* a capsule
//! should re-pass or drop — that judged policy lives in
//! [`crate::capsule_decay::re_audit`], which calls this method purely as its
//! receipt-minting primitive.

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};
use ll_memory::capsule::Capsule;
use ll_memory::store::{CapsuleStore, StoreError};
use thiserror::Error;

/// The `lattice.receipt.v1` `action` constant minted on every successful
/// [`MetabolizeDoor::admit`] call.
pub const METABOLIZE_ADMIT_ACTION: &str = "metabolize.admit";

/// The `lattice.receipt.v1` `action` constant minted on every successful
/// [`MetabolizeDoor::mint_re_audit_receipt`] call (T2.7/R-14 amendment to
/// the T2.4 single door — see the module docs' new "Re-audit amendment"
/// section).
pub const METABOLIZE_REAUDIT_ACTION: &str = "metabolize.re_audit";

/// The single error type returned by every fallible [`MetabolizeDoor`]
/// operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MetabolizeError {
    /// The capsule store refused this admission: the capsule failed
    /// [`Capsule::validate`], it does not chain onto the store's current
    /// tip, an underlying filesystem operation failed, or chain-tamper was
    /// detected on the store's post-admit re-verification.
    #[error("metabolize door: capsule store refused admission: {0}")]
    Store(#[from] StoreError),
    /// Minting the admission receipt failed (a blank `actor`/`ts`, an
    /// invalid `ts` shape, or a malformed receipt id).
    #[error("metabolize door: failed to mint admission receipt: {0}")]
    Receipt(CoreError),
}

/// The receipt minted by a single successful [`MetabolizeDoor::admit`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmitReceipt {
    /// The admitted capsule's sealed `content_hash`.
    pub capsule_content_hash: String,
    /// The admitted capsule's `prev_hash` (what it chained onto).
    pub capsule_prev_hash: String,
    /// The store's total capsule count immediately after this admission.
    pub store_len_after: usize,
    /// The `lattice.receipt.v1` receipt minted for this admission (`action`
    /// == [`METABOLIZE_ADMIT_ACTION`]).
    pub receipt: LatticeReceipt,
}

/// The single-door capsule admission policy: every capsule admitted through
/// [`Self::admit`] is checked by `ll_memory::CapsuleStore` and receipted
/// uniformly, with no bare/unaccountable store writes.
///
/// A door instance carries only an internal sequence counter (used to mint
/// distinct receipt ids across the admissions *this instance* performs) —
/// it holds no capsule data itself; that all lives in the
/// [`CapsuleStore`] passed to [`Self::admit`].
#[derive(Debug, Clone, Default)]
pub struct MetabolizeDoor {
    next_seq: u64,
    /// Separate sequence counter for [`Self::mint_re_audit_receipt`] (T2.7
    /// amendment) — kept independent of `next_seq` so
    /// [`Self::admissions_minted`]'s documented meaning ("admissions
    /// minted") never silently drifts to include a different action kind.
    next_reaudit_seq: u64,
}

impl MetabolizeDoor {
    /// Builds a new metabolize door with a fresh sequence counter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of admissions this door instance has successfully
    /// minted a receipt for.
    #[must_use]
    pub fn admissions_minted(&self) -> u64 {
        self.next_seq
    }

    /// Returns the number of re-audit receipts this door instance has
    /// successfully minted (T2.7/R-14 amendment) — tracked independently of
    /// [`Self::admissions_minted`].
    #[must_use]
    pub fn re_audits_minted(&self) -> u64 {
        self.next_reaudit_seq
    }

    /// Admits `capsule` into `store` through the single metabolize door:
    /// delegates validation/chaining/persistence/re-verification entirely
    /// to [`CapsuleStore::admit`], then — only on that admission's success —
    /// mints a `"metabolize.admit"` [`LatticeReceipt`] evidencing the
    /// admitted capsule's `content_hash`/`prev_hash` and the store's
    /// resulting length.
    ///
    /// # Errors
    ///
    /// Returns [`MetabolizeError::Store`] if `store.admit(capsule)` fails
    /// for any reason (invalid capsule, chain-mismatch, IO failure, or
    /// tamper detected on re-verification — `capsule` is consumed either
    /// way, matching [`CapsuleStore::admit`]'s own signature), or
    /// [`MetabolizeError::Receipt`] if `actor`/`ts` are blank/malformed or
    /// minting the receipt otherwise fails.
    pub fn admit(
        &mut self,
        store: &mut CapsuleStore,
        capsule: Capsule,
        actor: impl Into<String>,
        ts: impl Into<String>,
    ) -> Result<AdmitReceipt, MetabolizeError> {
        let capsule_content_hash = capsule.content_hash.clone();
        let capsule_prev_hash = capsule.prev_hash.clone();
        store.admit(capsule)?;
        let store_len_after = store.len();

        let seq = self.next_seq;
        let receipt_id = ReceiptId::new(format!("metabolize-admit-{seq:06}"))
            .map_err(MetabolizeError::Receipt)?;
        let evidence = vec![
            Evidence::new("content_hash", capsule_content_hash.clone()),
            Evidence::new("prev_hash", capsule_prev_hash.clone()),
            Evidence::new("store_len_after", store_len_after.to_string()),
        ];
        let receipt = LatticeReceipt::new(
            receipt_id,
            ts,
            actor,
            METABOLIZE_ADMIT_ACTION,
            PermissionClass::LocalWrite,
            Verdict::Pass,
            evidence,
        )
        .map_err(MetabolizeError::Receipt)?;
        // Only advance the counter once every fallible step has succeeded —
        // a receipt-mint failure must not burn a sequence number that no
        // receipt actually used.
        self.next_seq += 1;

        Ok(AdmitReceipt {
            capsule_content_hash,
            capsule_prev_hash,
            store_len_after,
            receipt,
        })
    }

    /// Mints a `"metabolize.re_audit"` receipt recording a re-audit decision
    /// over `capsule` (T2.7/R-14 amendment): `outcome_repassed` is `true` if
    /// the capsule was judged to re-pass (remains/returns
    /// [`ll_memory::capsule::CapsuleAuthority::Authoritative`]), `false` if
    /// it was dropped to
    /// [`ll_memory::capsule::CapsuleAuthority::Advisory`].
    ///
    /// This method does not itself decide `outcome_repassed`, nor does it
    /// mutate `capsule` — [`crate::capsule_decay::re_audit`] is the judged
    /// policy layer that calls this purely as its receipt-minting primitive,
    /// exactly as [`Self::admit`] delegates the admission decision itself to
    /// [`CapsuleStore::admit`].
    ///
    /// A drop-to-advisory outcome mints [`Verdict::Partial`] (not
    /// [`Verdict::Fail`]): the re-audit *process* succeeded — it was
    /// performed and receipted correctly — only the *outcome* is a
    /// deliberate, honest degrade, matching the "unknown/stale/degraded
    /// states render as such" law rather than either fabricating green or
    /// overstating a policy demotion as a process failure.
    ///
    /// # Errors
    ///
    /// Returns [`MetabolizeError::Receipt`] if `actor`/`ts` are
    /// blank/malformed or minting the receipt otherwise fails. This method
    /// never returns [`MetabolizeError::Store`] — it performs no store
    /// interaction.
    pub fn mint_re_audit_receipt(
        &mut self,
        capsule: &Capsule,
        outcome_repassed: bool,
        actor: impl Into<String>,
        ts: impl Into<String>,
    ) -> Result<LatticeReceipt, MetabolizeError> {
        let seq = self.next_reaudit_seq;
        let receipt_id = ReceiptId::new(format!("metabolize-reaudit-{seq:06}"))
            .map_err(MetabolizeError::Receipt)?;
        let outcome_str = if outcome_repassed {
            "repassed"
        } else {
            "dropped_to_advisory"
        };
        let verdict = if outcome_repassed {
            Verdict::Pass
        } else {
            Verdict::Partial
        };
        let evidence = vec![
            Evidence::new("content_hash", capsule.content_hash.clone()),
            Evidence::new("outcome", outcome_str),
        ];
        let receipt = LatticeReceipt::new(
            receipt_id,
            ts,
            actor,
            METABOLIZE_REAUDIT_ACTION,
            PermissionClass::LocalWrite,
            verdict,
            evidence,
        )
        .map_err(MetabolizeError::Receipt)?;
        // Same discipline as `admit`: only advance the counter once the
        // fallible receipt mint has actually succeeded.
        self.next_reaudit_seq += 1;

        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_memory::capsule::Capsule;
    use ll_memory::store::{CapsuleStore, StoreError};
    use serde_json::json;

    use super::{MetabolizeDoor, MetabolizeError, METABOLIZE_ADMIT_ACTION};

    // The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6).
    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_path(label: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-loom-metabolize-test-{}-{label}-{n}",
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
    const ACTOR: &str = "ll-loom-metabolize-test";

    // ---- basic admission ---------------------------------------------------

    #[test]
    fn new_door_starts_with_zero_admissions() {
        let door = MetabolizeDoor::new();
        assert_eq!(door.admissions_minted(), 0);
    }

    #[test]
    fn default_door_starts_with_zero_admissions() {
        let door = MetabolizeDoor::default();
        assert_eq!(door.admissions_minted(), 0);
    }

    #[test]
    fn admit_succeeds_for_a_genesis_capsule() {
        let path = unique_test_path("admit-genesis");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
        let receipt = door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
        assert_eq!(receipt.store_len_after, 1);
        cleanup(&path);
    }

    #[test]
    fn admit_increments_the_door_admission_counter() {
        let path = unique_test_path("admit-counter");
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
        cleanup(&path);
    }

    #[test]
    fn admit_mints_a_receipt_with_the_metabolize_admit_action() {
        let path = unique_test_path("admit-action");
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
        assert_eq!(receipt.receipt.action, METABOLIZE_ADMIT_ACTION);
    }

    #[test]
    fn admit_receipt_carries_the_actor_and_ts_supplied_by_the_caller() {
        let path = unique_test_path("admit-actor-ts");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let receipt = door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                "custom-actor",
                TS,
            )
            .expect("admits");
        assert_eq!(receipt.receipt.actor, "custom-actor");
        assert_eq!(receipt.receipt.ts, TS);
        cleanup(&path);
    }

    #[test]
    fn admit_receipt_verdict_is_pass() {
        let path = unique_test_path("admit-verdict");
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
        assert!(receipt.receipt.verdict.is_green());
        cleanup(&path);
    }

    #[test]
    fn admit_receipt_permission_class_is_local_write() {
        let path = unique_test_path("admit-permission");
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
        assert_eq!(
            receipt.receipt.permission_class,
            ll_core::PermissionClass::LocalWrite
        );
        cleanup(&path);
    }

    #[test]
    fn admit_receipt_records_capsule_content_and_prev_hash() {
        let path = unique_test_path("admit-hashes");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
        let content_hash = capsule.content_hash.clone();
        let prev_hash = capsule.prev_hash.clone();
        let receipt = door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
        assert_eq!(receipt.capsule_content_hash, content_hash);
        assert_eq!(receipt.capsule_prev_hash, prev_hash);
        cleanup(&path);
    }

    #[test]
    fn admit_receipt_evidence_contains_content_hash_prev_hash_and_store_len() {
        let path = unique_test_path("admit-evidence");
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
        let kinds: Vec<&str> = receipt
            .receipt
            .evidence
            .iter()
            .map(|e| e.kind.as_str())
            .collect();
        assert!(kinds.contains(&"content_hash"));
        assert!(kinds.contains(&"prev_hash"));
        assert!(kinds.contains(&"store_len_after"));
        cleanup(&path);
    }

    #[test]
    fn admit_actually_persists_the_capsule_into_the_store() {
        let path = unique_test_path("admit-persists");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"a": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
        assert_eq!(store.len(), 1);
        assert_eq!(store.capsules()[0].content, json!({"a": 1}));
        cleanup(&path);
    }

    #[test]
    fn sequential_admits_chain_correctly_through_the_door() {
        let path = unique_test_path("admit-sequential");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        door.admit(&mut store, first, ACTOR, TS)
            .expect("admits first");
        let tip = store.expected_next_prev_hash();
        let second = Capsule::chained(json!({"seq": 2}), tip).expect("valid");
        door.admit(&mut store, second, ACTOR, TS)
            .expect("admits second");
        assert_eq!(store.len(), 2);
        assert!(store.verify_chain().is_ok());
        assert_eq!(door.admissions_minted(), 2);
        cleanup(&path);
    }

    #[test]
    fn each_sequential_admit_mints_a_distinct_receipt_id() {
        let path = unique_test_path("admit-distinct-ids");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let first = door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        let tip = store.expected_next_prev_hash();
        let second = door
            .admit(
                &mut store,
                Capsule::chained(json!(2), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        assert_ne!(first.receipt.id, second.receipt.id);
        cleanup(&path);
    }

    // ---- rejection paths ----------------------------------------------------

    #[test]
    fn admit_rejects_a_capsule_that_does_not_chain_onto_the_tip() {
        let path = unique_test_path("admit-reject-chain");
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
        cleanup(&path);
    }

    #[test]
    fn admit_rejection_does_not_advance_the_door_admission_counter() {
        let path = unique_test_path("admit-reject-no-advance");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let wrong = Capsule::chained(json!(1), "c".repeat(64)).expect("valid");
        let _ = door.admit(&mut store, wrong, ACTOR, TS);
        assert_eq!(door.admissions_minted(), 0);
        cleanup(&path);
    }

    #[test]
    fn admit_rejection_does_not_mutate_the_store() {
        let path = unique_test_path("admit-reject-no-mutate");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let wrong = Capsule::chained(json!(1), "c".repeat(64)).expect("valid");
        let _ = door.admit(&mut store, wrong, ACTOR, TS);
        assert!(store.is_empty());
        cleanup(&path);
    }

    #[test]
    fn admit_rejects_blank_actor() {
        let path = unique_test_path("admit-blank-actor");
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
    fn admit_rejects_blank_actor_but_still_leaves_the_capsule_admitted() {
        // Honest scope: `store.admit` already ran (and succeeded) by the
        // time receipt-minting fails, since receipting is a POST-admission
        // step. This test pins that ordering rather than papering over it —
        // a caller supplying a bad actor/ts must fix the receipt inputs and
        // retry the (already-durable) capsule count, not assume a rollback.
        let path = unique_test_path("admit-blank-actor-still-admitted");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let _ = door.admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            "",
            TS,
        );
        assert_eq!(store.len(), 1);
        cleanup(&path);
    }

    #[test]
    fn admit_rejects_malformed_ts() {
        let path = unique_test_path("admit-bad-ts");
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
    fn admit_rejects_a_second_capsule_chained_onto_the_wrong_tip() {
        let path = unique_test_path("admit-wrong-tip");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits first");
        let bad_second = Capsule::genesis(json!(2)).expect("valid"); // onto genesis again, not the tip
        let err = door
            .admit(&mut store, bad_second, ACTOR, TS)
            .expect_err("must fail");
        assert!(matches!(
            err,
            MetabolizeError::Store(StoreError::ChainMismatch { .. })
        ));
        assert_eq!(store.len(), 1);
        cleanup(&path);
    }

    // ---- error Display / equality -----------------------------------------

    #[test]
    fn metabolize_error_store_variant_displays_the_inner_store_error() {
        let inner = StoreError::ChainMismatch {
            expected: "a".repeat(64),
            found: "b".repeat(64),
        };
        let err = MetabolizeError::Store(inner);
        assert!(err.to_string().contains("does not chain"));
    }

    #[test]
    fn metabolize_error_receipt_variant_displays_the_inner_core_error() {
        let inner = ll_core::CoreError::MissingField { field: "actor" };
        let err = MetabolizeError::Receipt(inner);
        assert!(err.to_string().contains("actor"));
    }

    #[test]
    fn metabolize_errors_are_equality_comparable() {
        let a = MetabolizeError::Receipt(ll_core::CoreError::MissingField { field: "actor" });
        let b = MetabolizeError::Receipt(ll_core::CoreError::MissingField { field: "actor" });
        assert_eq!(a, b);
    }

    #[test]
    fn metabolize_errors_of_distinct_variants_are_not_equal() {
        let store_variant = MetabolizeError::Store(StoreError::ChainMismatch {
            expected: "a".repeat(64),
            found: "b".repeat(64),
        });
        let receipt_variant =
            MetabolizeError::Receipt(ll_core::CoreError::MissingField { field: "actor" });
        assert_ne!(store_variant, receipt_variant);
    }

    #[test]
    fn debug_format_of_door_and_receipt_do_not_panic() {
        let path = unique_test_path("debug-format");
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
        assert!(format!("{door:?}").contains("MetabolizeDoor"));
        assert!(format!("{receipt:?}").contains("AdmitReceipt"));
        cleanup(&path);
    }

    // ---- byte-flip tamper refusal through the door's own admit path -------

    #[test]
    fn admit_then_tamper_on_disk_then_a_fresh_reopen_is_refused() {
        let path = unique_test_path("door-tamper-refused");
        let capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
        let content_hash = capsule.content_hash.clone();
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            let mut door = MetabolizeDoor::new();
            door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
        }
        let raw = std::fs::read_to_string(&path).expect("reads back");
        let pos = raw.find(&content_hash).expect("hash present");
        let mut bytes = raw.into_bytes();
        let target = pos + 2;
        bytes[target] = if bytes[target] == b'0' { b'1' } else { b'0' };
        std::fs::write(&path, bytes).expect("writes tampered file");

        let result = CapsuleStore::open(&path);
        assert!(
            result.is_err(),
            "byte-flip tamper must be REFUSED even when admitted through the door"
        );
        cleanup(&path);
    }

    #[test]
    fn admit_through_the_door_then_fresh_reopen_restart_survives() {
        let path = unique_test_path("door-restart-survives");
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
        let reopened = CapsuleStore::open(&path).expect("reopens in a fresh instance");
        let restart_survived = reopened.len() == 1 && reopened.verify_chain().is_ok();
        assert!(restart_survived);
        assert_eq!(reopened.capsules()[0].content, json!({"a": 1}));
        cleanup(&path);
    }

    #[test]
    fn a_fresh_door_instance_admitting_onto_a_restart_survived_store_continues_the_chain() {
        let path = unique_test_path("door-fresh-continues-chain");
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
        // A brand-new door AND a brand-new store instance — the "fresh
        // process" scenario end to end.
        let mut reopened_store = CapsuleStore::open(&path).expect("reopens");
        let mut fresh_door = MetabolizeDoor::new();
        assert_eq!(fresh_door.admissions_minted(), 0);
        let tip = reopened_store.expected_next_prev_hash();
        fresh_door
            .admit(
                &mut reopened_store,
                Capsule::chained(json!({"seq": 2}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits after restart");
        assert_eq!(reopened_store.len(), 2);
        assert!(reopened_store.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn admitting_many_capsules_through_the_door_keeps_the_chain_verifiable() {
        let path = unique_test_path("door-many-admits");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for seq in 0..10u32 {
            let tip = store.expected_next_prev_hash();
            door.admit(
                &mut store,
                Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        }
        assert_eq!(store.len(), 10);
        assert_eq!(door.admissions_minted(), 10);
        assert!(store.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn clone_of_a_door_preserves_its_admission_counter() {
        let path = unique_test_path("door-clone");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!(1)).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits");
        let cloned = door.clone();
        assert_eq!(cloned.admissions_minted(), door.admissions_minted());
        cleanup(&path);
    }

    #[test]
    fn admit_with_empty_actor_via_impl_into_string_of_owned_string_also_fails() {
        let path = unique_test_path("admit-owned-blank-actor");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let blank_actor = String::new();
        let err = door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                blank_actor,
                TS,
            )
            .expect_err("must fail");
        assert!(matches!(err, MetabolizeError::Receipt(_)));
        cleanup(&path);
    }

    #[test]
    fn admit_accepts_owned_string_actor_and_ts() {
        let path = unique_test_path("admit-owned-strings");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let actor = "owned-actor".to_string();
        let ts = TS.to_string();
        assert!(door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                actor,
                ts
            )
            .is_ok());
        cleanup(&path);
    }

    #[test]
    fn constant_metabolize_admit_action_matches_the_receipt_action_field() {
        let path = unique_test_path("admit-action-constant");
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
        assert_eq!(METABOLIZE_ADMIT_ACTION, "metabolize.admit");
    }

    #[test]
    fn store_len_after_matches_the_stores_actual_length_after_admit() {
        let path = unique_test_path("admit-len-matches");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        for seq in 0..3u32 {
            let tip = store.expected_next_prev_hash();
            let receipt = door
                .admit(
                    &mut store,
                    Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                    ACTOR,
                    TS,
                )
                .expect("admits");
            assert_eq!(receipt.store_len_after, store.len());
        }
        cleanup(&path);
    }

    // ---- content-type coverage through the door ---------------------------

    #[test]
    fn admit_accepts_string_content() {
        let path = unique_test_path("content-string");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        assert!(door
            .admit(
                &mut store,
                Capsule::genesis(json!("hello")).expect("valid"),
                ACTOR,
                TS
            )
            .is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_accepts_array_content() {
        let path = unique_test_path("content-array");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        assert!(door
            .admit(
                &mut store,
                Capsule::genesis(json!([1, 2, 3])).expect("valid"),
                ACTOR,
                TS
            )
            .is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_accepts_deeply_nested_object_content() {
        let path = unique_test_path("content-nested");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let nested = json!({"a": {"b": {"c": [1, 2, {"d": "e"}]}}});
        assert!(door
            .admit(
                &mut store,
                Capsule::genesis(nested).expect("valid"),
                ACTOR,
                TS
            )
            .is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_rejects_a_capsule_with_null_content() {
        // `Capsule::genesis`/`chained` already refuse null content at
        // construction — this pins that the door has no separate backdoor
        // that would let a null-content capsule slip through some other
        // path (there is none: `Capsule` cannot even be built with null
        // content via its public constructors).
        assert!(Capsule::genesis(serde_json::Value::Null).is_err());
    }

    // ---- timestamp shape coverage ------------------------------------------

    #[test]
    fn admit_accepts_a_timestamp_with_fractional_seconds() {
        let path = unique_test_path("ts-fractional");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        assert!(door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                ACTOR,
                "2026-07-06T12:00:00.123456Z"
            )
            .is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_accepts_a_timestamp_with_a_positive_utc_offset() {
        let path = unique_test_path("ts-offset");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        assert!(door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                ACTOR,
                "2026-07-06T12:00:00+05:30"
            )
            .is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_rejects_a_timestamp_missing_its_timezone() {
        let path = unique_test_path("ts-missing-zone");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let err = door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                ACTOR,
                "2026-07-06T12:00:00",
            )
            .expect_err("must fail");
        assert!(matches!(err, MetabolizeError::Receipt(_)));
        cleanup(&path);
    }

    // ---- multi-door / evidence-value precision -----------------------------

    #[test]
    fn two_separate_door_instances_can_sequentially_admit_into_the_same_store() {
        let path = unique_test_path("two-doors-one-store");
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
    fn evidence_content_hash_value_matches_the_capsules_actual_content_hash() {
        let path = unique_test_path("evidence-value-content-hash");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let capsule = Capsule::genesis(json!({"a": 1})).expect("valid");
        let content_hash = capsule.content_hash.clone();
        let receipt = door.admit(&mut store, capsule, ACTOR, TS).expect("admits");
        let evidence_value = receipt
            .receipt
            .evidence
            .iter()
            .find(|e| e.kind == "content_hash")
            .map(|e| e.value.as_str())
            .expect("content_hash evidence present");
        assert_eq!(evidence_value, content_hash);
        cleanup(&path);
    }

    #[test]
    fn evidence_prev_hash_value_matches_the_capsules_actual_prev_hash() {
        let path = unique_test_path("evidence-value-prev-hash");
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
        let second = Capsule::chained(json!({"seq": 2}), tip.clone()).expect("valid");
        let receipt = door
            .admit(&mut store, second, ACTOR, TS)
            .expect("admits second");
        let evidence_value = receipt
            .receipt
            .evidence
            .iter()
            .find(|e| e.kind == "prev_hash")
            .map(|e| e.value.as_str())
            .expect("prev_hash evidence present");
        assert_eq!(evidence_value, tip);
        cleanup(&path);
    }

    #[test]
    fn evidence_store_len_after_value_matches_the_receipts_store_len_after_field() {
        let path = unique_test_path("evidence-value-len");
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
        let evidence_value = receipt
            .receipt
            .evidence
            .iter()
            .find(|e| e.kind == "store_len_after")
            .map(|e| e.value.as_str())
            .expect("store_len_after evidence present");
        assert_eq!(evidence_value, receipt.store_len_after.to_string());
        cleanup(&path);
    }

    #[test]
    fn admit_receipts_from_two_distinct_admissions_are_unequal() {
        let path = unique_test_path("receipts-unequal");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let first = door
            .admit(
                &mut store,
                Capsule::genesis(json!(1)).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        let tip = store.expected_next_prev_hash();
        let second = door
            .admit(
                &mut store,
                Capsule::chained(json!(2), tip).expect("valid"),
                ACTOR,
                TS,
            )
            .expect("admits");
        assert_ne!(first, second);
        cleanup(&path);
    }

    #[test]
    fn admit_25_capsules_through_the_door_all_verify_after_a_fresh_reopen() {
        let path = unique_test_path("admit-25-fresh-reopen");
        {
            let mut store = CapsuleStore::open(&path).expect("opens");
            let mut door = MetabolizeDoor::new();
            for seq in 0..25u32 {
                let tip = store.expected_next_prev_hash();
                door.admit(
                    &mut store,
                    Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                    ACTOR,
                    TS,
                )
                .expect("admits");
            }
            assert_eq!(door.admissions_minted(), 25);
        }
        let reopened = CapsuleStore::open(&path).expect("reopens");
        assert_eq!(reopened.len(), 25);
        assert!(reopened.verify_chain().is_ok());
        cleanup(&path);
    }

    #[test]
    fn admit_after_a_rejected_admit_still_chains_correctly_onto_the_real_tip() {
        let path = unique_test_path("admit-after-rejection");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        door.admit(
            &mut store,
            Capsule::genesis(json!({"seq": 1})).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits first");
        // Rejected: chains onto genesis again instead of the real tip.
        let rejected = door.admit(
            &mut store,
            Capsule::genesis(json!({"seq": "bad"})).expect("valid"),
            ACTOR,
            TS,
        );
        assert!(rejected.is_err());
        // Recovery: chain onto the ACTUAL current tip and it must succeed.
        let real_tip = store.expected_next_prev_hash();
        door.admit(
            &mut store,
            Capsule::chained(json!({"seq": 2}), real_tip).expect("valid"),
            ACTOR,
            TS,
        )
        .expect("admits after recovering the correct tip");
        assert_eq!(store.len(), 2);
        assert_eq!(door.admissions_minted(), 2);
        cleanup(&path);
    }

    #[test]
    fn receipt_ids_across_admissions_are_monotonically_distinct_in_sequence_order() {
        let path = unique_test_path("receipt-ids-sequence");
        let mut store = CapsuleStore::open(&path).expect("opens");
        let mut door = MetabolizeDoor::new();
        let mut ids = Vec::new();
        for seq in 0..5u32 {
            let tip = store.expected_next_prev_hash();
            let receipt = door
                .admit(
                    &mut store,
                    Capsule::chained(json!({"seq": seq}), tip).expect("valid"),
                    ACTOR,
                    TS,
                )
                .expect("admits");
            ids.push(receipt.receipt.id.as_str().to_string());
        }
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), 5, "every minted receipt id must be distinct");
    }

    #[test]
    fn admit_evidence_list_has_exactly_three_entries() {
        let path = unique_test_path("evidence-exact-count");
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
        assert_eq!(receipt.receipt.evidence.len(), 3);
        cleanup(&path);
    }
}
