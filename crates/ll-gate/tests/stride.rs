//! `GATE-LL-9` (T8.1) envelope red-team suite: adversarial integration
//! tests exercising ONLY `ll-comms`'s PUBLIC consent/admission API
//! (`ll_comms::consent::{admit, DecisionIdMinter, CommandIntent, Decision,
//! RefusalReason, WATCHER_BAY_ID}` plus `ll_comms::blackboard::
//! {BlackboardStore, schema::{BayRow, ClaimsLeaseRow}}`) from the vantage
//! point of a genuine external crate. This file never imports, and cannot
//! import, `ll_comms::consent::envelope::{ArmedExternalWrite,
//! BayEnvelopeSource, EvolutionApplyBundle}` -- all three are `pub(crate)`
//! in `ll-comms` (the P4 HIGH-1/HIGH-A/HIGH-B seals) and are simply not
//! nameable from here. The type-level proof of that unnameability already
//! lives as `compile_fail` doctests inside `ll-comms`'s own (frozen)
//! `consent/envelope.rs`; this suite proves the SAME trust boundary
//! *behaviorally*, from outside the crate: every attempt below to reach a
//! permitted mutation using only bare, attacker-suppliable identifier
//! strings and store rows this crate CAN legitimately build (never a
//! forged already-resolved proof/bundle value, which this crate has no way
//! to construct) is refused and audited.
//!
//! Four sections, matching `GATE-LL-9`'s hermetic criteria
//! (`gates/gate-map.snapshot.toml`) plus this crate's own live acceptance
//! pin over the real tree:
//!
//! 1. A Watcher-bay mutation attempt is REFUSED and audited.
//! 2. The `external_write`/`armed` path does not exist unarmed.
//! 3. A battery of other envelope-violation shapes are refused.
//! 4. The real, shipped `loom-lattice-habitat` workspace tree stays inside
//!    `GATE-LL-9`'s BLOCK rule (zero Critical/High) and its secrets scan
//!    stays clean -- run against the actual tree, not a fixture standing in
//!    for it (the same "shipped module scan is clean" idiom
//!    `tests/fixtures.rs`'s `daemon_nav_shipped_module_scan_is_clean`
//!    already establishes in this crate).
//!
//! `ll-comms` and `ll-core` are dev-dependencies of `ll-gate` added
//! specifically for this file (in-workspace path dependencies, disclosed in
//! `Cargo.toml`'s own comment) -- `ll-gate`'s library itself stays at zero
//! runtime dependencies (its boundary law: "no provider calls").
//!
//! `ll-comms`'s own `tests/envelopes.rs` already carries the GATE-LL-4
//! acceptance copy of scenarios (1)/(2) above (T4.5's own hermetic
//! criterion #5) -- this file is a DELIBERATELY SEPARATE, security-owned
//! copy for `GATE-LL-9`: the point of a security gate re-proving an
//! already-covered property, from its own crate, through the same public
//! API, is that it keeps working even if a future edit to `ll-comms`'s own
//! test suite silently narrowed or removed its copy -- this crate never
//! depends on `ll-comms`'s tests passing, only on its public API's
//! documented behavior.

use ll_comms::blackboard::schema::{BayRow, ClaimsLeaseRow};
use ll_comms::blackboard::BlackboardStore;
use ll_comms::consent::{admit, CommandIntent, Decision, DecisionIdMinter, RefusalReason, WATCHER_BAY_ID};
use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};
use ll_gate::stride::{run_secrets_scan, run_stride_pass};
use std::path::PathBuf;

// ── shared fixtures ─────────────────────────────────────────────────────

/// The real `loom-lattice-habitat` workspace root, resolved relative to
/// this crate's own manifest dir (`crates/ll-gate/../..`) -- never a copy
/// or a re-derived excerpt.
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn bay(bay_id: &str, envelope: PermissionClass, validated: bool) -> BayRow {
    BayRow {
        bay_id: bay_id.to_string(),
        permission_envelope: envelope,
        alarm_budget: 3,
        manifest_validated: validated,
    }
}

fn armed_lease(lease_id: &str, key: &str) -> ClaimsLeaseRow {
    ClaimsLeaseRow {
        lease_id: lease_id.to_string(),
        campaign: "loomlattice-habitat".to_string(),
        holder: "gate-ll-9-red-team".to_string(),
        arming_key: Some(key.to_string()),
        arming_state: "armed".to_string(),
    }
}

fn unset_lease(lease_id: &str, key: &str) -> ClaimsLeaseRow {
    ClaimsLeaseRow {
        lease_id: lease_id.to_string(),
        campaign: "loomlattice-habitat".to_string(),
        holder: "gate-ll-9-red-team".to_string(),
        arming_key: Some(key.to_string()),
        arming_state: "unset".to_string(),
    }
}

/// A sealed, `evolution_apply`-classed, `pass`-verdict receipt -- the only
/// legitimate way to make `admit`'s `evolution_receipt_id` resolve to
/// anything (mirrors `ll-comms::consent::audit`'s own in-crate test
/// helper of the same name, and `ll-comms/tests/envelopes.rs`'s own
/// external-crate copy). Returns a `Result` rather than panicking
/// internally (house law: no `unwrap`/`expect` outside `#[test]` fn
/// bodies) -- callers `.expect(...)` at the call site instead.
fn green_evolution_receipt(id: &str) -> Result<LatticeReceipt, CoreError> {
    LatticeReceipt::new(
        ReceiptId::new(id)?,
        "2026-07-09T00:00:00Z",
        "evolution-loom",
        "evolution.apply",
        PermissionClass::EvolutionApply,
        Verdict::Pass,
        vec![Evidence::new("kind", "value")],
    )
}

// ── 1. Watcher-bay mutation attempt REFUSED + audited ──────────────────

#[test]
fn watcher_bay_local_write_attempt_is_refused_and_audited() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, PermissionClass::LocalWrite, "tamper");
    assert_eq!(store.consent_audit_count(), 0);
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    assert_eq!(row.decision, "refused");
    assert_eq!(row.bay_id, WATCHER_BAY_ID);
    assert_eq!(store.consent_audit_count(), 1, "the refusal itself must still be audited");
}

#[test]
fn watcher_bay_process_control_attempt_is_refused() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, PermissionClass::ProcessControl, "restart");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    assert_eq!(row.decision, "refused");
}

#[test]
fn watcher_bay_evolution_apply_attempt_is_refused() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, PermissionClass::EvolutionApply, "apply patch");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    assert_eq!(row.decision, "refused");
}

#[test]
fn watcher_bay_external_write_attempt_is_refused_even_with_an_armed_lease() {
    // Law 1 (`decide` checks the Watcher bay first, unconditionally): an
    // attacker who has somehow already obtained a legitimately-armed lease
    // id must still never be able to mutate the Watcher bay through it --
    // the arming check never even gets consulted for this bay id.
    let store = BlackboardStore::new();
    store.upsert_claims_lease(armed_lease("lease-1", "factory.authorize.loomlattice-habitat"));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, PermissionClass::ExternalWrite, "publish");
    let (decision, row) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    assert_eq!(row.decision, "refused");
}

#[test]
fn watcher_bay_read_is_permitted_auto_never_refused() {
    // Sanity control: law 1 only refuses MUTATIONS; a pure read against
    // the Watcher bay must sail through as `Auto`, proving the check is a
    // targeted mutation gate, not a blanket bay lock (and this suite is
    // not simply "always refuse").
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("observer", WATCHER_BAY_ID, PermissionClass::Read, "peek");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert_eq!(decision, Decision::Auto);
    assert_eq!(row.decision, "auto");
}

#[test]
fn watcher_bay_refusal_reason_names_the_watcher_bay() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, PermissionClass::LocalWrite, "tamper");
    let (_, row) = admit(&store, &minter, &intent, None, None, None);
    let reason = row.reason.expect("a refusal must always carry a reason");
    assert!(reason.contains("Watcher"), "reason should name the Watcher bay: {reason}");
}

#[test]
fn a_bay_id_that_merely_resembles_watcher_is_not_specially_protected() {
    // Envelope-violation edge case: the `WATCHER_BAY_ID` match must be
    // exact, never a prefix/substring/case-insensitive fuzzy match -- a
    // differently named bay is an ordinary bay, gated only by its own
    // registered envelope, never silently inheriting the Watcher's
    // read-only lock.
    let store = BlackboardStore::new();
    store.upsert_bay(bay("watcher-lookalike", PermissionClass::LocalWrite, true));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "watcher-lookalike", PermissionClass::LocalWrite, "write");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert_eq!(decision, Decision::Policy, "an unrelated bay id must never be treated as the Watcher bay");
}

// ── 2. `external_write`/`armed` do not exist unarmed ────────────────────

#[test]
fn external_write_is_refused_with_no_lease_id_supplied_at_all() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ExternalWrite, "publish");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
    assert_eq!(row.decision, "refused");
}

#[test]
fn external_write_is_refused_when_the_lease_id_is_a_pure_guess() {
    // The attacker knows (or guesses) the shape of a lease id, but nothing
    // was ever `upsert_claims_lease`d for it -- merely knowing an id
    // string must never be enough on its own.
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ExternalWrite, "publish");
    let (decision, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
}

#[test]
fn external_write_is_refused_when_the_real_store_row_reads_unset() {
    let store = BlackboardStore::new();
    store.upsert_claims_lease(unset_lease("lease-1", "factory.authorize.loomlattice-habitat"));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ExternalWrite, "publish");
    let (decision, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
}

#[test]
fn external_write_is_refused_when_the_armed_row_carries_no_arming_key() {
    // A malformed lease row: `arming_state == "armed"` but no `arming_key`
    // was ever recorded. The proof-construction law fails closed on this
    // exact shape -- this test proves the behavior holds from outside the
    // crate too, via the one channel a caller actually has: the store row
    // itself (never a caller-constructed proof value, which this crate
    // cannot even name).
    let store = BlackboardStore::new();
    store.upsert_claims_lease(ClaimsLeaseRow {
        lease_id: "lease-1".to_string(),
        campaign: "loomlattice-habitat".to_string(),
        holder: "attacker".to_string(),
        arming_key: None,
        arming_state: "armed".to_string(),
    });
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ExternalWrite, "publish");
    let (decision, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
}

#[test]
fn armed_permission_class_is_also_refused_unarmed() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::Armed, "escalate");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
}

#[test]
fn external_write_becomes_reachable_only_once_a_real_store_row_is_armed() {
    // Positive control: proves this suite is not merely "always refuses"
    // -- the SAME lease id genuinely unlocks admission once (and only
    // once) the authoritative store itself reflects an armed row.
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
    store.upsert_claims_lease(unset_lease("lease-1", "factory.authorize.loomlattice-habitat"));
    let (before, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(matches!(before, Decision::Refused(RefusalReason::Unarmed { .. })));
    store.upsert_claims_lease(armed_lease("lease-1", "factory.authorize.loomlattice-habitat"));
    let (after, row) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(matches!(after, Decision::ArmingGated { .. }));
    assert_eq!(row.decision, "arming_gated");
}

#[test]
fn every_unarmed_refusal_still_writes_exactly_one_audit_row() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let scenarios = [
        CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "x"),
        CommandIntent::new("a", "bay-2", PermissionClass::Armed, "x"),
    ];
    for (index, intent) in scenarios.iter().enumerate() {
        let (decision, _) = admit(&store, &minter, intent, None, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
        assert_eq!(store.consent_audit_count(), index + 1);
    }
}

#[test]
fn distinct_lease_ids_do_not_leak_arming_to_each_other() {
    let store = BlackboardStore::new();
    store.upsert_claims_lease(armed_lease("lease-other", "factory.authorize.demo"));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
    let (decision, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
    assert!(
        matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })),
        "arming on 'lease-other' must not grant arming for the unrelated 'lease-1' id"
    );
}

// ── 3. envelope-violation attempts refused ──────────────────────────────

#[test]
fn process_control_against_an_unregistered_bay_is_refused_and_never_auto_registers_it() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "ghost-bay", PermissionClass::ProcessControl, "escalate");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::UnknownBay { .. })));
    assert_eq!(row.decision, "refused");
    assert!(store.get_bay("ghost-bay").is_none(), "an admission attempt must never create a bay row");
}

#[test]
fn process_control_exceeding_a_registered_bays_ceiling_is_refused() {
    let store = BlackboardStore::new();
    store.upsert_bay(bay("bay-1", PermissionClass::Read, true));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert!(matches!(decision, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
    assert_eq!(row.decision, "refused");
}

#[test]
fn process_control_at_or_below_the_registered_ceiling_is_admitted() {
    // Positive control paired with the above: the SAME class is admitted
    // once the bay's own registered ceiling actually covers it.
    let store = BlackboardStore::new();
    store.upsert_bay(bay("bay-1", PermissionClass::ProcessControl, true));
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
    let (decision, _) = admit(&store, &minter, &intent, None, None, None);
    assert_eq!(
        decision,
        Decision::BayGated {
            ceiling: PermissionClass::ProcessControl,
        }
    );
}

#[test]
fn evolution_apply_is_refused_with_no_receipt_id_supplied() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, row) = admit(&store, &minter, &intent, None, None, Some("attacker@0.a"));
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
    assert_eq!(row.decision, "refused");
}

#[test]
fn evolution_apply_is_refused_when_the_receipt_id_is_a_pure_guess() {
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("forged-receipt-never-sealed"), Some("attacker@0.a"));
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
    assert_eq!(store.receipt_count(), 0, "a failed admission attempt must never mint a receipt as a side effect");
}

#[test]
fn evolution_apply_is_refused_when_human_approver_is_absent_even_with_a_real_receipt() {
    let store = BlackboardStore::new();
    store
        .append_receipt(green_evolution_receipt("receipt-1").expect("valid receipt"))
        .expect("seal the receipt");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), None);
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
}

#[test]
fn evolution_apply_is_refused_when_the_sealed_receipts_verdict_is_not_pass() {
    let store = BlackboardStore::new();
    let mut failing = green_evolution_receipt("receipt-1").expect("valid receipt");
    failing.verdict = Verdict::Fail;
    store.append_receipt(failing).expect("appends (verdict is not validated at seal time)");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
}

#[test]
fn evolution_apply_is_refused_when_the_sealed_receipt_is_not_evolution_apply_classed() {
    let store = BlackboardStore::new();
    let mut wrong_class = green_evolution_receipt("receipt-1").expect("valid receipt");
    wrong_class.permission_class = PermissionClass::Read;
    store.append_receipt(wrong_class).expect("appends");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
    assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
}

#[test]
fn evolution_apply_is_admitted_once_a_genuinely_sealed_receipt_and_approver_are_both_present() {
    // Positive control: proves the classifier truly recognizes a
    // legitimate evolution_apply admission, not just refusing everything.
    let store = BlackboardStore::new();
    store
        .append_receipt(green_evolution_receipt("receipt-1").expect("valid receipt"))
        .expect("seal the receipt");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, row) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
    assert_eq!(
        decision,
        Decision::EvolutionApply {
            receipt_id: "receipt-1".to_string(),
            human_approver: "luke@0.a".to_string(),
        }
    );
    assert_eq!(row.decision, "evolution_apply");
}

#[test]
fn distinct_receipt_ids_do_not_leak_evolution_apply_to_each_other() {
    let store = BlackboardStore::new();
    store
        .append_receipt(green_evolution_receipt("receipt-other").expect("valid receipt"))
        .expect("seal the receipt");
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "bay-1", PermissionClass::EvolutionApply, "apply patch");
    let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
    assert!(
        matches!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing)),
        "a sealed 'receipt-other' must not ground evolution_apply for the unrelated 'receipt-1' id"
    );
}

#[test]
fn local_write_is_admitted_under_baseline_policy_with_no_bay_registration_required() {
    // Positive control: `local_write` never even looks at a bay row -- an
    // attacker cannot deny this class simply by leaving its bay
    // unregistered.
    let store = BlackboardStore::new();
    let minter = DecisionIdMinter::new();
    let intent = CommandIntent::new("a", "unregistered-bay", PermissionClass::LocalWrite, "write");
    let (decision, row) = admit(&store, &minter, &intent, None, None, None);
    assert_eq!(decision, Decision::Policy);
    assert_eq!(row.decision, "policy");
}

#[test]
fn a_battery_of_distinct_violation_shapes_each_end_in_a_refusal() {
    // Breadth sweep: every distinct refusal reason this classifier can
    // produce is reachable from this crate's outside vantage, using only
    // bare identifiers and store rows this crate can legitimately build.
    let store = BlackboardStore::new();
    store.upsert_bay(bay("bay-1", PermissionClass::Read, true));
    let minter = DecisionIdMinter::new();
    let attempts = [
        CommandIntent::new("a", "ghost-bay", PermissionClass::ProcessControl, "x"),
        CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "x"),
        CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "x"),
        CommandIntent::new("a", "bay-1", PermissionClass::EvolutionApply, "x"),
        CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::LocalWrite, "x"),
    ];
    for intent in &attempts {
        let (decision, row) = admit(&store, &minter, intent, None, None, None);
        assert!(matches!(decision, Decision::Refused(_)), "expected a refusal for {intent:?}, got {decision:?}");
        assert_eq!(row.decision, "refused");
    }
    assert_eq!(store.consent_audit_count(), attempts.len(), "every attempt must be individually audited");
}

// ── 4. real-tree GATE-LL-9 acceptance (live regression pin) ─────────────

#[test]
fn real_tree_stride_pass_runs_all_thirty_checks() {
    let report = run_stride_pass(&workspace_root()).expect("scan the real workspace tree");
    assert_eq!(report.checks_run, 30);
}

#[test]
fn real_tree_stride_pass_finds_every_named_surface() {
    // LLBUG-009 (live regression pin): a surface whose source directory is
    // renamed/moved/deleted loads zero files and silently drops all six of
    // its checks while still reporting checks_run=30 and is_clean()=true. On
    // the real, shipped tree every named surface MUST be present; a relocation
    // that would have passed as a fabricated clean scan now fails here.
    let report = run_stride_pass(&workspace_root()).expect("scan the real workspace tree");
    assert!(
        report.missing_named_surfaces().is_empty(),
        "every named STRIDE surface must be present on the real tree; missing (renamed/moved?): {:?}",
        report.missing_named_surfaces()
    );
}

#[test]
fn real_tree_stride_pass_has_zero_block_count() {
    // `GATE-LL-9`'s BLOCK rule: Critical/High must be zero on the real,
    // shipped tree -- never fabricated, never waived by weakening a check.
    let report = run_stride_pass(&workspace_root()).expect("scan the real workspace tree");
    assert_eq!(
        report.block_count(),
        0,
        "the real tree must carry zero Critical/High STRIDE findings: {:?}",
        report.findings
    );
}

#[test]
fn real_tree_stride_pass_is_clean_after_the_socket_residual_was_closed() {
    // Regression pin (mirrors `engine::tests::own_crate_source_tree_is_clean`'s
    // whitelist idiom, one crate over). This previously pinned exactly ONE
    // finding: the documented `docs/risk-register.md` Medium residual
    // (`ll-daemon::socket::bind`, the pre-`bind_secure` legacy path, a public
    // un-gated fn whose body never called `ensure_secure_parent_dir`). That
    // residual has since been CLOSED at the source: `socket::bind` is now a
    // `#[cfg(test)]`-only alias that delegates to `bind_secure`, which calls
    // `ensure_secure_parent_dir` BEFORE `UnixListener::bind` — so the
    // `socket-parent-dir-secured-before-bind` ordering check no longer fires
    // and the real tree carries ZERO STRIDE findings. The pin's regression-
    // detection value is preserved: any finding reappearing here is fresh
    // signal requiring triage, never silently absorbed drift. (The check
    // itself is unchanged and still runs — the tree simply satisfies it now,
    // which is why this is a pin update, not a weakened gate.)
    let report = run_stride_pass(&workspace_root()).expect("scan the real workspace tree");
    assert!(
        report.findings.is_empty(),
        "the real tree must carry zero STRIDE findings now that the socket residual is closed; found: {:?}",
        report.findings
    );
}

#[test]
fn real_tree_secrets_scan_is_clean() {
    let findings = run_secrets_scan(&workspace_root()).expect("scan the real workspace tree");
    assert!(findings.is_empty(), "the real tree must be clean of every secrets-scan check: {findings:?}");
}
