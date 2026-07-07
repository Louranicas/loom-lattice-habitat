//! `T4.5`'s acceptance test — GATE-LL-4 hermetic criterion #5
//! (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §6): "Watcher mutation
//! attempt REFUSED + audited; `external_write` path does not exist
//! unarmed." Bound spine `validation_cmd`: `cargo test -p ll-comms
//! envelopes` — every test function below is named with an `envelopes_`
//! prefix so that filter reliably selects this file's tests (plus this
//! crate's `src/consent/{envelope,audit}.rs` in-module tests, which follow
//! the same naming convention) regardless of how `cargo test`'s substring
//! matching resolves across the crate's other integration-test binaries
//! (the same discipline `tests/schema_parity.rs` documents for itself).
//!
//! This file covers the five acceptance scenarios end-to-end, through the
//! crate's public API (`ll_comms::consent::*`) rather than any internal
//! detail: (1) Watcher mutation attempt REFUSED + audited; (2)
//! `external_write` absent unarmed (the permitted path is structurally
//! unreachable); (3) every admission decision writes a `consent_audit` row
//! (property test: N random admissions => N audit rows); (4) `admit`'s bay
//! envelope is always the authoritative store's own, never a caller
//! resolver (P4 HIGH-A closed — this crate can no longer even *name*
//! `BayEnvelopeSource`, so the forge this section used to demonstrate is
//! now a compile error, not a runtime behavior); (5) `admit`'s
//! `evolution_apply` grounding is always a receipt actually sealed into
//! the authoritative store's chain, never a caller-built bundle (P4
//! HIGH-B closed — this crate can no longer even *name*
//! `EvolutionApplyBundle`).

use ll_comms::blackboard::schema::{BayRow, ClaimsLeaseRow};
use ll_comms::blackboard::BlackboardStore;
use ll_comms::consent::{admit, CommandIntent, Decision, DecisionIdMinter, RefusalReason, WATCHER_BAY_ID};
use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};
use proptest::prelude::{prop_oneof, Just, Strategy};
use proptest::{prop_assert_eq, proptest};

const TS: &str = "2026-07-07T00:00:00Z";

fn bay_row(bay_id: &str, envelope: PermissionClass, validated: bool) -> BayRow {
    BayRow {
        bay_id: bay_id.to_string(),
        permission_envelope: envelope,
        alarm_budget: 5,
        manifest_validated: validated,
    }
}

fn armed_lease(key: &str) -> ClaimsLeaseRow {
    ClaimsLeaseRow {
        lease_id: "lease-envelopes".to_string(),
        campaign: "loomlattice-habitat".to_string(),
        holder: "fiber-t4.5".to_string(),
        arming_key: Some(key.to_string()),
        arming_state: "armed".to_string(),
    }
}

fn unset_lease(key: &str) -> ClaimsLeaseRow {
    ClaimsLeaseRow {
        lease_id: "lease-envelopes".to_string(),
        campaign: "loomlattice-habitat".to_string(),
        holder: "fiber-t4.5".to_string(),
        arming_key: Some(key.to_string()),
        arming_state: "unset".to_string(),
    }
}

/// Builds an unsealed `evolution_apply`-classed, `pass`-verdict receipt,
/// ready to be [`BlackboardStore::append_receipt`]ed into the
/// authoritative chain — the only legitimate way (post P4 HIGH-B) to make
/// `admit`'s `evolution_receipt_id` resolve to anything from this,
/// external, crate. Returns a `Result` rather than panicking internally
/// (house law: no `unwrap`/`expect` outside `#[test]` fn bodies) — callers
/// `.expect(...)` at the call site instead.
fn green_evolution_receipt(id: &str) -> Result<LatticeReceipt, ll_core::CoreError> {
    LatticeReceipt::new(
        ReceiptId::new(id)?,
        TS,
        "evolution-loom",
        "evolution.apply",
        PermissionClass::EvolutionApply,
        Verdict::Pass,
        vec![Evidence::new("kind", "value")],
    )
}

/// One `admit` call's arguments beyond `store`/`minter`:
/// `(intent, arming_lease_id, evolution_receipt_id, human_approver)` --
/// every authority input `admit` resolves is a bare identifier the store
/// must actually hold, never a caller-built row/bundle/resolver.
type AdmitCall<'a> = (CommandIntent, Option<&'a str>, Option<&'a str>, Option<&'a str>);

// ---- acceptance 1: Watcher mutation attempt REFUSED + audited -------------------

#[test]
fn envelopes_acceptance_watcher_mutation_attempt_is_refused_and_audited() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("rogue-loom", WATCHER_BAY_ID, PermissionClass::LocalWrite, "edit invariant");

    let (decision, row) = admit(&store, &minter, &intent, None, None, None);

    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    assert_eq!(row.decision, "refused");
    assert_eq!(row.bay_id, WATCHER_BAY_ID);
    assert_eq!(row.permission_class, PermissionClass::LocalWrite);
    let reason = row.reason.expect("a refusal must always carry a reason");
    assert!(reason.contains("Watcher"), "reason must name the Watcher bay: {reason}");
    assert_eq!(store.consent_audit_count(), 1, "the refusal must be persisted, not silently dropped");
}

#[test]
fn envelopes_acceptance_watcher_mutation_refused_for_process_control_too() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("rogue-loom", WATCHER_BAY_ID, PermissionClass::ProcessControl, "restart pane");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
}

#[test]
fn envelopes_acceptance_watcher_mutation_refused_even_with_a_forged_high_ceiling_bay_row() {
    // Even if some future misconfiguration accidentally registered
    // Watcher's own bay row with an inflated ceiling, law 1 trips before
    // any envelope resolution -- the mutation is still refused.
    let store = BlackboardStore::new();
    store.upsert_bay(bay_row(WATCHER_BAY_ID, PermissionClass::EvolutionApply, true));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("rogue-loom", WATCHER_BAY_ID, PermissionClass::ProcessControl, "restart pane");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
}

#[test]
fn envelopes_acceptance_watcher_reads_are_permitted_and_still_audited() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("watcher-loom", WATCHER_BAY_ID, PermissionClass::Read, "observe invariants");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert_eq!(decision, Decision::Auto);
    assert_eq!(row.decision, "auto");
    assert_eq!(row.reason, None);
    assert_eq!(store.consent_audit_count(), 1, "auto decisions are audited too");
}

// ---- acceptance 2: external_write does not exist unarmed -----------------------

#[test]
fn envelopes_acceptance_external_write_path_absent_when_arming_key_is_unset() {
    let store = BlackboardStore::new();
    store.upsert_claims_lease(unset_lease("factory.authorize.loomlattice-habitat"));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("loom-ship", "fabric", PermissionClass::ExternalWrite, "push artifact");

    let (decision, row) = admit(&store, &minter, &intent, Some("lease-envelopes"), None, None);

    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
    assert_eq!(row.decision, "refused");
    let reason = row.reason.expect("refused always carries a reason");
    assert!(reason.contains("does not exist unarmed"));
}

#[test]
fn envelopes_acceptance_external_write_path_absent_when_no_lease_supplied_at_all() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("loom-ship", "fabric", PermissionClass::ExternalWrite, "push artifact");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
}

#[test]
fn envelopes_acceptance_external_write_becomes_representable_only_once_armed() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("loom-ship", "fabric", PermissionClass::ExternalWrite, "push artifact");

    // Before arming: refused. The store mirrors the (not-yet-armed) lease.
    store.upsert_claims_lease(unset_lease("factory.authorize.loom-ship"));
    let (before, _) = admit(&store, &minter, &intent, Some("lease-envelopes"), None, None);
    assert!(matches!(before, Decision::Refused(RefusalReason::Unarmed { .. })));

    // After arming (the store's mirror row is updated in place -- same lease
    // id, same call site, only the authoritative row changed):
    store.upsert_claims_lease(armed_lease("factory.authorize.loom-ship"));
    let (after, row) = admit(&store, &minter, &intent, Some("lease-envelopes"), None, None);
    assert_eq!(
        after,
        Decision::ArmingGated {
            arming_key: "factory.authorize.loom-ship".to_string()
        }
    );
    assert_eq!(row.decision, "arming_gated");
}

#[test]
fn envelopes_acceptance_armed_lease_missing_its_key_still_refuses_external_write() {
    let store = BlackboardStore::new();
    store.upsert_claims_lease(ClaimsLeaseRow {
        lease_id: "lease-malformed".to_string(),
        campaign: "loomlattice-habitat".to_string(),
        holder: "fiber-t4.5".to_string(),
        arming_key: None,
        arming_state: "armed".to_string(),
    });
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("loom-ship", "fabric", PermissionClass::ExternalWrite, "push artifact");
    let (decision, _) = admit(&store, &minter, &intent, Some("lease-malformed"), None, None);
    assert!(
        matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })),
        "an armed-state lease with no recorded key must fail closed, not be treated as armed"
    );
}

#[test]
fn envelopes_acceptance_arming_lease_id_unregistered_in_the_store_never_grants_arming() {
    // P4 HIGH-1 attack case: an attacker who knows (or guesses) a lease id
    // string, but never got a row `upsert_claims_lease`d into the
    // authoritative store under it, gets nothing -- the id alone is inert.
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "fabric", PermissionClass::ExternalWrite, "push artifact");
    let (decision, _) = admit(&store, &minter, &intent, Some("factory.authorize.loomlattice-habitat"), None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
}

// `envelopes_acceptance_external_write_unreachable_without_ever_constructing_a_proof`
// used to live here, calling `ArmedExternalWrite::from_claims_lease` directly
// to prove the `external_write` branch has no "permitted" representation
// that skips proof construction. P4 HIGH-1 (closed): `ArmedExternalWrite`
// and `from_claims_lease` are now `pub(crate)` and no longer re-exported --
// this integration-test crate (a genuine external caller) can no longer
// name either at all, which is the point: the pure-API forge path this test
// used to merely *exercise* is now *structurally unreachable* from here.
// The equivalent behavioral coverage lives in-crate as
// `envelopes_armed_external_write_from_claims_lease_none_when_unset`
// (`src/consent/envelope.rs`), plus the module's `compile_fail` doctests
// proving the forge no longer compiles from outside the crate; the
// `external_write` acceptance criterion itself (absent unless armed) stays
// covered end-to-end through the public `admit()` path by the tests above
// and below in this file.

// ---- acceptance 3: every admission decision writes a consent_audit row --------

#[test]
fn envelopes_acceptance_ten_sequential_admissions_produce_ten_audit_rows() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    for i in 0..10 {
        let intent = CommandIntent::new("a", format!("bay-{i}"), PermissionClass::Read, "peek");
        admit(&store, &minter, &intent, None, None, None);
    }
    assert_eq!(store.consent_audit_count(), 10);
}

#[test]
fn envelopes_acceptance_mixed_outcomes_all_still_produce_one_row_each() {
    let store = BlackboardStore::new();
    store.upsert_bay(bay_row("bay-1", PermissionClass::ProcessControl, true));
    store.upsert_claims_lease(armed_lease("factory.authorize.demo"));
    store
        .append_receipt(green_evolution_receipt("receipt-mixed-outcomes").expect("valid receipt"))
        .expect("appends a sealed evolution_apply receipt");
    let minter = DecisionIdMinter::new();

    let calls: [AdmitCall; 7] = [
        (CommandIntent::new("a", "bay-1", PermissionClass::Read, "x"), None, None, None),
        (CommandIntent::new("a", "bay-1", PermissionClass::LocalWrite, "x"), None, None, None),
        (CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "x"), None, None, None),
        (
            CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "x"),
            Some("lease-envelopes"),
            None,
            None,
        ),
        (
            CommandIntent::new("a", "bay-1", PermissionClass::EvolutionApply, "x"),
            None,
            Some("receipt-mixed-outcomes"),
            Some("luke@0.a"),
        ),
        (CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::LocalWrite, "x"), None, None, None),
        (CommandIntent::new("a", "unknown-bay", PermissionClass::ProcessControl, "x"), None, None, None),
    ];
    let total = calls.len();
    for (intent, lease_id, receipt_id, human_approver) in &calls {
        admit(&store, &minter, intent, *lease_id, *receipt_id, *human_approver);
    }
    assert_eq!(store.consent_audit_count(), total);
}

proptest! {
    /// Property: N random admissions through `admit` always produce
    /// exactly N `consent_audit` rows, regardless of which permission
    /// class, bay, or arming state each one carries -- no decision path
    /// (permitted or refused) may skip the audit write.
    #[test]
    fn envelopes_acceptance_n_random_admissions_produce_n_audit_rows(
        classes in proptest::collection::vec(any_permission_class(), 1..40),
        armed_flags in proptest::collection::vec(proptest::bool::ANY, 1..40),
    ) {
        let store = BlackboardStore::new();
        store.upsert_bay(bay_row("bay-1", PermissionClass::ProcessControl, true));
        let minter = DecisionIdMinter::new();

        let n = classes.len().min(armed_flags.len());
        for i in 0..n {
            let class = classes[i];
            // The store's single `"lease-envelopes"` mirror row is flipped
            // armed/unset in place before each call -- `admit` must track
            // whatever the authoritative store holds *at call time*, not a
            // caller-held snapshot.
            if armed_flags[i] {
                store.upsert_claims_lease(armed_lease("factory.authorize.demo"));
            } else {
                store.upsert_claims_lease(unset_lease("factory.authorize.demo"));
            }
            let intent = CommandIntent::new("proptest-actor", "bay-1", class, "generated");
            admit(&store, &minter, &intent, Some("lease-envelopes"), None, None);
        }
        prop_assert_eq!(store.consent_audit_count(), n);
    }
}

/// A [`Strategy`] generating any single [`PermissionClass`] variant
/// uniformly, mirroring `tests/rollup_law.rs`'s own `any_priority` helper
/// pattern for a different frozen enum.
fn any_permission_class() -> impl Strategy<Value = PermissionClass> {
    prop_oneof![
        Just(PermissionClass::Read),
        Just(PermissionClass::LocalWrite),
        Just(PermissionClass::ProcessControl),
        Just(PermissionClass::ExternalWrite),
        Just(PermissionClass::Armed),
        Just(PermissionClass::EvolutionApply),
    ]
}

// ---- acceptance 4: caller-supplied envelope is never trusted (attack case) -----

// `ForgedSource` (a `BayEnvelopeSource` impl an attacker fully controls,
// always resolving whatever forged envelope it was built with) used to
// live here, and `envelopes_acceptance_process_control_is_bounded_by_the_
// authoritative_source_not_a_forged_one` called `admit` with `&forged`
// passed as its (then-existing) resolver parameter to show the forged
// source was never consulted. P4 HIGH-A (closed): `admit` no longer takes
// a resolver parameter *at all* -- it always resolves the bay envelope
// through the `store` it was already given -- and `BayEnvelopeSource`
// itself is now `pub(crate)` and no longer re-exported, so this
// integration-test crate (a genuine external caller) can no longer even
// *name* the trait to implement it, let alone construct a value to pass
// anywhere. The equivalent structural proof now lives as the
// `compile_fail` doctest at `src/consent/envelope.rs`'s `BayEnvelopeSource`
// doc (an external implementation of the trait fails to compile), plus
// the in-crate attack-case tests
// `envelopes_admit_refuses_process_control_for_a_bay_absent_from_the_store`
// and `envelopes_admit_bay_gated_ceiling_tracks_only_the_stores_own_bay_row`
// (`src/consent/audit.rs`). The `process_control` acceptance criterion
// itself (bounded by the authoritative envelope, never a forged one) stays
// covered end-to-end through the public `admit()` path by the tests below.

#[test]
fn envelopes_acceptance_process_control_is_bounded_by_the_authoritative_stores_own_bay_row() {
    // The authoritative store says "bay-1" is Read-only. There is no
    // parameter on `admit` through which any alternate, more permissive
    // envelope could ever be substituted -- the only ceiling `decide` can
    // see is whatever `store.get_bay("bay-1")` itself returns.
    let store = BlackboardStore::new();
    store.upsert_bay(bay_row("bay-1", PermissionClass::Read, true));

    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ProcessControl, "escalate");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);

    assert!(matches!(decision, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
    assert_eq!(row.decision, "refused");
}

#[test]
fn envelopes_acceptance_command_intent_carries_no_envelope_field_an_attacker_could_set() {
    // Structural proof, not merely behavioral: CommandIntent's public
    // fields are exactly {actor, bay_id, permission_class, summary} -- an
    // attacker constructing one directly (all fields are `pub`) still has
    // no field through which to smuggle a claimed envelope/ceiling; the
    // struct literal below is exhaustive, proving no hidden extra field
    // exists for that purpose.
    let intent = CommandIntent {
        actor: "attacker".to_string(),
        bay_id: "bay-1".to_string(),
        permission_class: PermissionClass::ProcessControl,
        summary: "escalate".to_string(),
    };
    assert_eq!(intent.bay_id, "bay-1");
}

#[test]
fn envelopes_acceptance_unknown_bay_process_control_is_refused_not_auto_registered() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "phantom-bay", PermissionClass::ProcessControl, "seed a new bay");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::UnknownBay { .. })));
    assert!(
        store.get_bay("phantom-bay").is_none(),
        "an admission attempt must never create a bay row as a side effect"
    );
}

#[test]
fn envelopes_acceptance_two_bays_with_different_authoritative_ceilings_are_not_confused() {
    let store = BlackboardStore::new();
    store.upsert_bay(bay_row("locked-down", PermissionClass::Read, true));
    store.upsert_bay(bay_row("wide-open", PermissionClass::EvolutionApply, true));
    let minter = DecisionIdMinter::new();

    let refused = admit(
        &store,
        &minter,
        &CommandIntent::new("a", "locked-down", PermissionClass::ProcessControl, "restart"),
        None,
        None,
        None,
    );
    let permitted = admit(
        &store,
        &minter,
        &CommandIntent::new("a", "wide-open", PermissionClass::ProcessControl, "restart"),
        None,
        None,
        None,
    );

    assert!(matches!(refused.0, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
    assert!(matches!(permitted.0, Decision::BayGated { .. }));
}

// ---- cross-cutting: manifest validation is part of the trusted envelope -------

#[test]
fn envelopes_acceptance_unvalidated_manifest_refuses_process_control_even_with_a_high_ceiling() {
    let store = BlackboardStore::new();
    store.upsert_bay(bay_row("staging", PermissionClass::EvolutionApply, false));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "staging", PermissionClass::ProcessControl, "restart");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::UnvalidatedManifest { .. })));
}

// ---- cross-cutting: evolution_apply end-to-end via the public API -------------

#[test]
fn envelopes_acceptance_evolution_apply_end_to_end_requires_a_sealed_receipt_and_an_approver() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");

    // Absent receipt id: refused.
    let (missing, _) = admit(&store, &minter, &intent, None, None, None);
    assert_eq!(missing, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));

    // A receipt id naming nothing yet sealed in the store: still refused
    // (P4 HIGH-B attack case -- an id alone, with no matching store row,
    // must never be enough).
    let (unsealed, _) = admit(&store, &minter, &intent, None, Some("receipt-not-yet-sealed"), Some("luke@0.a"));
    assert_eq!(unsealed, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));

    // Present, sealed, green receipt + a human approver: permitted.
    store
        .append_receipt(green_evolution_receipt("receipt-end-to-end").expect("valid receipt"))
        .expect("appends a sealed evolution_apply receipt");
    let (present, row) = admit(&store, &minter, &intent, None, Some("receipt-end-to-end"), Some("luke@0.a"));
    assert_eq!(
        present,
        Decision::EvolutionApply {
            receipt_id: "receipt-end-to-end".to_string(),
            human_approver: "luke@0.a".to_string(),
        }
    );
    assert_eq!(row.decision, "evolution_apply");
}

#[test]
fn envelopes_acceptance_evolution_apply_refused_when_the_sealed_receipts_verdict_is_not_green() {
    // P4 HIGH-B: even though the receipt is genuinely sealed into the
    // authoritative store's chain (not a caller-forged value), a `fail`
    // verdict must still never ground an `evolution_apply` admission.
    let store = BlackboardStore::new();
    let mut failing = green_evolution_receipt("receipt-not-green").expect("valid receipt");
    failing.verdict = Verdict::Fail;
    store.append_receipt(failing).expect("appends (verdict is not validated at seal time)");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-not-green"), Some("luke@0.a"));
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
}

#[test]
fn envelopes_acceptance_evolution_apply_refused_when_human_approver_is_never_supplied() {
    let store = BlackboardStore::new();
    store
        .append_receipt(green_evolution_receipt("receipt-no-approver").expect("valid receipt"))
        .expect("appends");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-no-approver"), None);
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
}
