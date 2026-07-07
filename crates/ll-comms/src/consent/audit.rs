//! T4.5's consent-audit feed — the Watcher Glass source
//! (`specs/COMMS_COORDINATION.md` §6: "every admission decision lands in
//! `consent_audit` (Warden Glass feed)").
//!
//! [`admit`] is the **sole production entry point** for command admission,
//! and it accepts **no caller-supplied authority object anywhere in its
//! signature** — only the authoritative store plus bare identifier
//! strings:
//!
//! - it resolves an [`super::envelope::ArmedExternalWrite`] proof by looking up
//!   a caller-supplied lease **id** (never a caller-supplied
//!   `crate::blackboard::schema::ClaimsLeaseRow` *value* — that would let any
//!   in-process caller forge an "armed" row directly) in the authoritative
//!   [`crate::blackboard::BlackboardStore`] via
//!   [`crate::blackboard::BlackboardStore::get_claims_lease`];
//! - it resolves the bay envelope by passing `store` itself — never a
//!   caller-supplied resolver — to [`super::envelope::decide`] (that would
//!   let any caller substitute a forged, fully permissive registry);
//! - it resolves an `evolution_apply` requirement bundle by looking up a
//!   caller-supplied receipt **id** (never a caller-supplied
//!   `crate::blackboard::schema::ReceiptRow` *value* or a caller-supplied
//!   `EvolutionApplyBundle` — that would let any caller hand-build a
//!   "passing" receipt) via
//!   [`crate::blackboard::BlackboardStore::get_receipt`];
//!
//! then calls [`super::envelope::decide`], and — unconditionally, on every
//! branch, with no early return — persists exactly one
//! `crate::blackboard::schema::ConsentAuditRow` via
//! [`crate::blackboard::BlackboardStore::upsert_consent_audit`]. No other
//! function in this crate mints a [`super::envelope::Decision`] into a
//! persisted audit row, so "every admission decision lands in
//! `consent_audit`" reduces to "every admission decision is made by
//! calling `admit`" — a single, auditable chokepoint (the "no green
//! without receipt" law extended to admission decisions, not just
//! receipted actions). The trust boundary this narrows admission to is
//! never trusting a bare caller claim (a `bool`, a caller-constructed
//! `ClaimsLeaseRow`, a caller-constructed `ReceiptRow`, or a caller-built
//! resolver/bundle of any kind) — see [`admit`]'s own doc for the full P4
//! HIGH-1 / HIGH-A / HIGH-B rationale.
//!
//! [`DecisionIdMinter`] exists because `consent_audit` is an upsert-by-key
//! table (only `events` is append-only per
//! `crate::blackboard::schema::TableName::is_append_only`) — reusing a
//! `decision_id` would silently overwrite a prior decision's audit row,
//! which would violate "no silent decisions". A process-local monotonic
//! minter guarantees distinct `admit` calls never collide by accident.

use std::sync::atomic::{AtomicU64, Ordering};

use super::envelope::{decide, ArmedExternalWrite, CommandIntent, Decision, EvolutionApplyBundle};
use crate::blackboard::schema::ConsentAuditRow;
use crate::blackboard::BlackboardStore;

/// A process-local, monotonically increasing minter for `consent_audit`
/// decision ids (`"consent-000000"`, `"consent-000001"`, ...). Guarantees
/// distinct [`admit`] calls never collide on
/// [`ConsentAuditRow::decision_id`] by accident — a collision would
/// silently overwrite a prior decision's audit row.
#[derive(Debug, Default)]
pub struct DecisionIdMinter {
    next: AtomicU64,
}

impl DecisionIdMinter {
    /// Builds a fresh minter starting at `0`.
    #[must_use]
    pub fn new() -> Self {
        Self { next: AtomicU64::new(0) }
    }

    /// Mints a fresh, process-local-unique decision id. Never repeats for
    /// the lifetime of this minter, even under concurrent calls
    /// ([`AtomicU64::fetch_add`] is the sole source of the counter).
    #[must_use]
    pub fn mint(&self) -> String {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        format!("consent-{n:06}")
    }
}

/// The sole production command-admission entry point. Resolves **every**
/// authority input it needs from the **authoritative `store`**, never from
/// a caller-supplied value:
///
/// - the arming proof, by looking up `arming_lease_id` via
///   [`crate::blackboard::BlackboardStore::get_claims_lease`] (never a
///   caller-supplied `crate::blackboard::schema::ClaimsLeaseRow` value —
///   see the "P4 HIGH-1" note below and
///   [`ArmedExternalWrite::from_claims_lease`]);
/// - the bay envelope, by passing `store` itself (which implements
///   [`super::envelope::BayEnvelopeSource`]) to [`super::envelope::decide`]
///   (never a caller-supplied resolver — see the "P4 HIGH-A" note below);
/// - the `evolution_apply` requirement bundle, by looking up
///   `evolution_receipt_id` via
///   [`crate::blackboard::BlackboardStore::get_receipt`] and pairing the
///   sealed row with the caller's `human_approver` string (never a
///   caller-supplied [`EvolutionApplyBundle`] or
///   `crate::blackboard::schema::ReceiptRow` value — see the "P4 HIGH-B"
///   note below).
///
/// It then calls [`super::envelope::decide`] and unconditionally persists
/// exactly one [`ConsentAuditRow`] into `store` before returning both the
/// [`Decision`] and the row that was written.
///
/// # P4 HIGH-1 (fixed): the arming lease is resolved, never accepted
///
/// `admit` deliberately takes `arming_lease_id: Option<&str>` — a bare
/// identifier — rather than a `ClaimsLeaseRow` value. If it accepted a row
/// directly, any in-process caller could synthesize
/// `ClaimsLeaseRow { arming_state: "armed".to_string(), .. }` by hand and
/// obtain [`Decision::ArmingGated`] while the real `factory.authorize.*` key
/// is unset — a privilege-escalation path with a forged audit trail. Taking
/// only an id forces every caller through
/// [`crate::blackboard::BlackboardStore::get_claims_lease`]: the row that
/// actually decides arming is **whatever the authoritative store currently
/// holds** for that id, not whatever the caller happened to construct. The
/// trust boundary this narrows admission to is "who can
/// [`crate::blackboard::BlackboardStore::upsert_claims_lease`] into the
/// authoritative store" (the daemon-owned mirror of a real out-of-band
/// `atuin kv` read) — not "anyone who can write a struct literal". An id
/// that names no row in `store`, or a row whose `arming_state` is not
/// exactly `"armed"`, resolves to `None` and the `external_write`/`armed`
/// path is refused exactly as if no lease had been supplied at all (law 2:
/// the permitted path does not exist unarmed).
///
/// # P4 HIGH-A (fixed): the bay envelope is resolved from `store`, never accepted
///
/// A prior revision took `envelope_source: &impl BayEnvelopeSource` as a
/// parameter — any in-process (or, since [`super::envelope::BayEnvelopeSource`]
/// was `pub` at the time, external-crate) caller could implement the trait
/// to resolve a forged, fully permissive
/// `crate::blackboard::schema::BayRow` for any bay id and hand that
/// resolver straight to `admit`, obtaining [`Decision::BayGated`] at
/// whatever ceiling the forge claimed with the authoritative `store`'s own
/// `bays` table never consulted. `admit` now takes **no resolver parameter
/// at all**: it always passes its own `store` through to
/// [`super::envelope::decide`], so there is no channel left for a caller to
/// substitute an alternate source — the only bay ceiling `decide` can ever
/// see is whatever `store.get_bay(intent.bay_id)` actually returns.
///
/// # P4 HIGH-B (fixed): the evolution receipt is resolved from `store`, never accepted
///
/// A prior revision took `evolution_bundle: Option<&EvolutionApplyBundle>`
/// as a parameter, built by the caller via
/// `EvolutionApplyBundle::from_receipt_row` — a fully public constructor
/// over a fully public `crate::blackboard::schema::ReceiptRow` (legitimately
/// public — it is that table's wire-format view). Any caller could hand-build
/// a `ReceiptRow` claiming `evolution_apply` + `pass`, build a bundle from
/// it directly, and hand that bundle straight to `admit`, obtaining
/// [`Decision::EvolutionApply`] with no receipt ever actually sealed into
/// `store`'s `receipts` hash-chain. `admit` now takes
/// `evolution_receipt_id: Option<&str>` — a bare identifier — instead: it
/// resolves the actual [`crate::blackboard::schema::ReceiptRow`] via
/// [`crate::blackboard::BlackboardStore::get_receipt`] (the exact same
/// "the store decides, never the caller's copy" pattern as arming) and
/// only then builds the bundle in-crate, pairing it with the caller's
/// `human_approver` string. A receipt id naming no sealed row in `store`,
/// or a bundle construction that fails validation (wrong permission class,
/// non-`pass` verdict, or a blank/absent `human_approver`), resolves to
/// `None` and `evolution_apply` is refused exactly as if no bundle had
/// been supplied at all (law 5). Note the asymmetry this leaves
/// deliberately in place: `human_approver` itself is *not* resolved from
/// `store` — it is an audit-trail identity, not a privilege grant, so a
/// forged approver *name* changes who the audit row says approved the
/// action, not *whether* the action is grounded in a real, store-sealed
/// receipt. The receipt lookup is the security-load-bearing half of this
/// pair; the approver string is documentary.
pub fn admit(
    store: &BlackboardStore,
    minter: &DecisionIdMinter,
    intent: &CommandIntent,
    arming_lease_id: Option<&str>,
    evolution_receipt_id: Option<&str>,
    human_approver: Option<&str>,
) -> (Decision, ConsentAuditRow) {
    let arming_proof: Option<ArmedExternalWrite> = arming_lease_id
        .and_then(|lease_id| store.get_claims_lease(lease_id))
        .as_ref()
        .and_then(ArmedExternalWrite::from_claims_lease);

    let evolution_bundle: Option<EvolutionApplyBundle> = evolution_receipt_id
        .and_then(|receipt_id| store.get_receipt(receipt_id))
        .and_then(|receipt| {
            human_approver.and_then(|approver| EvolutionApplyBundle::from_receipt_row(&receipt, approver).ok())
        });

    let decision = decide(intent, store, arming_proof.as_ref(), evolution_bundle.as_ref());

    let row = ConsentAuditRow {
        decision_id: minter.mint(),
        bay_id: intent.bay_id.clone(),
        permission_class: intent.permission_class,
        decision: decision.wire_str().to_string(),
        reason: decision.reason(),
    };
    store.upsert_consent_audit(row.clone());
    (decision, row)
}

#[cfg(test)]
mod tests {
    use ll_core::{Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};

    use super::{admit, ConsentAuditRow, DecisionIdMinter};
    use crate::blackboard::schema::{BayRow, ClaimsLeaseRow};
    use crate::blackboard::BlackboardStore;
    use crate::consent::envelope::{CommandIntent, Decision, RefusalReason, WATCHER_BAY_ID};

    const TS: &str = "2026-07-07T00:00:00Z";

    fn bay(bay_id: &str, envelope: PermissionClass, validated: bool) -> BayRow {
        BayRow {
            bay_id: bay_id.to_string(),
            permission_envelope: envelope,
            alarm_budget: 3,
            manifest_validated: validated,
        }
    }

    fn armed_lease(key: &str) -> ClaimsLeaseRow {
        ClaimsLeaseRow {
            lease_id: "lease-1".to_string(),
            campaign: "loomlattice-habitat".to_string(),
            holder: "fiber-t4.5".to_string(),
            arming_key: Some(key.to_string()),
            arming_state: "armed".to_string(),
        }
    }

    fn unset_lease(key: &str) -> ClaimsLeaseRow {
        ClaimsLeaseRow {
            lease_id: "lease-1".to_string(),
            campaign: "loomlattice-habitat".to_string(),
            holder: "fiber-t4.5".to_string(),
            arming_key: Some(key.to_string()),
            arming_state: "unset".to_string(),
        }
    }

    /// Builds an unsealed `evolution_apply`-classed, `pass`-verdict
    /// receipt, ready to be [`BlackboardStore::append_receipt`]ed into the
    /// authoritative chain — the only legitimate way to make
    /// `admit`'s `evolution_receipt_id` resolve to anything.
    fn green_evolution_receipt(id: &str) -> LatticeReceipt {
        LatticeReceipt::new(
            ReceiptId::new(id).expect("valid id"),
            TS,
            "evolution-loom",
            "evolution.apply",
            PermissionClass::EvolutionApply,
            Verdict::Pass,
            vec![Evidence::new("kind", "value")],
        )
        .expect("valid receipt")
    }

    // ---- DecisionIdMinter ----------------------------------------------------

    #[test]
    fn envelopes_decision_id_minter_never_repeats_across_many_calls() {
        let minter = DecisionIdMinter::new();
        let mut ids = std::collections::HashSet::new();
        for _ in 0..200 {
            assert!(ids.insert(minter.mint()), "decision id must never repeat");
        }
        assert_eq!(ids.len(), 200);
    }

    #[test]
    fn envelopes_decision_id_minter_produces_stable_prefix_format() {
        let minter = DecisionIdMinter::new();
        assert_eq!(minter.mint(), "consent-000000");
        assert_eq!(minter.mint(), "consent-000001");
    }

    #[test]
    fn envelopes_decision_id_minter_default_starts_at_zero() {
        let minter = DecisionIdMinter::default();
        assert_eq!(minter.mint(), "consent-000000");
    }

    // ---- admit(): persistence -------------------------------------------------

    #[test]
    fn envelopes_admit_persists_exactly_one_consent_audit_row() {
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::Read, "peek");
        assert_eq!(store.consent_audit_count(), 0);
        let _ = admit(&store, &minter, &intent, None, None, None);
        assert_eq!(store.consent_audit_count(), 1);
    }

    #[test]
    fn envelopes_admit_row_matches_intent_bay_and_permission_class() {
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::LocalWrite, "write");
        let (_, row) = admit(&store, &minter, &intent, None, None, None);
        assert_eq!(row.bay_id, "bay-1");
        assert_eq!(row.permission_class, PermissionClass::LocalWrite);
        assert_eq!(row.decision, "policy");
    }

    #[test]
    fn envelopes_admit_returns_the_same_decision_decide_would_produce() {
        let store = BlackboardStore::new();
        store.upsert_bay(bay("bay-1", PermissionClass::ProcessControl, true));
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        let (decision, row) = admit(&store, &minter, &intent, None, None, None);
        assert_eq!(
            decision,
            Decision::BayGated {
                ceiling: PermissionClass::ProcessControl
            }
        );
        assert_eq!(row.decision, "bay_gated");
    }

    #[test]
    fn envelopes_admit_resolves_arming_lease_into_an_arming_gated_decision() {
        let store = BlackboardStore::new();
        store.upsert_claims_lease(armed_lease("factory.authorize.loomlattice-habitat"));
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
        let (decision, row) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
        assert!(matches!(decision, Decision::ArmingGated { .. }));
        assert_eq!(row.decision, "arming_gated");
    }

    #[test]
    fn envelopes_admit_refuses_external_write_without_an_armed_lease() {
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
        let (decision, row) = admit(&store, &minter, &intent, None, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
        assert_eq!(row.decision, "refused");
        assert!(row.reason.is_some());
    }

    // ---- P4 HIGH-1: arming lease is resolved from the store, never the caller -----

    #[test]
    fn envelopes_admit_refuses_external_write_when_lease_id_names_no_store_row() {
        // The caller passes an id -- but nothing was ever `upsert_claims_lease`d
        // for it. Merely *knowing* (or making up) a lease id must never be
        // enough; the row has to actually exist in the authoritative store.
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ExternalWrite, "publish");
        let (decision, row) = admit(&store, &minter, &intent, Some("lease-never-registered"), None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
        assert_eq!(row.decision, "refused");
    }

    #[test]
    fn envelopes_admit_ignores_an_unarmed_store_row_even_when_the_id_is_correct() {
        // The real store row for this id exists but reads "unset" -- the id
        // being right does not matter if the row itself is not armed.
        let store = BlackboardStore::new();
        store.upsert_claims_lease(unset_lease("factory.authorize.loomlattice-habitat"));
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ExternalWrite, "publish");
        let (decision, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
    }

    #[test]
    fn envelopes_admit_grants_arming_gated_only_once_the_store_row_flips_to_armed() {
        // Same lease id, same call site -- the *store's* row is the only thing
        // that changes between the two calls, proving the decision tracks the
        // authoritative mirror, not anything the caller carries around.
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");

        store.upsert_claims_lease(unset_lease("factory.authorize.loomlattice-habitat"));
        let (before, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
        assert!(matches!(before, Decision::Refused(RefusalReason::Unarmed { .. })));

        store.upsert_claims_lease(armed_lease("factory.authorize.loomlattice-habitat"));
        let (after, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
        assert!(matches!(after, Decision::ArmingGated { .. }));
    }

    #[test]
    fn envelopes_admit_signature_carries_no_authority_object_parameter_anywhere() {
        // Structural proof (not merely behavioral), and the FULL post-P4
        // audit in one assertion: coerce `admit` to this exact concrete
        // fn-pointer type. Every parameter beyond `store`/`minter`/`intent`
        // is `Option<&str>` -- a bare identifier -- never a resolver trait
        // object (`&impl BayEnvelopeSource`, the P4 HIGH-A shape), never a
        // caller-constructed row (`&ClaimsLeaseRow`, the P4 HIGH-1 shape),
        // and never an already-built requirement bundle
        // (`Option<&EvolutionApplyBundle>`, the P4 HIGH-B shape). `intent`
        // itself carries no authority either (law 4: `CommandIntent` has no
        // envelope/ceiling field). A future signature change that
        // re-introduces ANY authority-bearing parameter -- a trait object,
        // a row value, a bundle value -- fails to compile here, not
        // silently.
        type AdmitFn = fn(
            &BlackboardStore,
            &DecisionIdMinter,
            &CommandIntent,
            Option<&str>,
            Option<&str>,
            Option<&str>,
        ) -> (Decision, ConsentAuditRow);
        fn assert_admit_matches_this_exact_shape(_f: AdmitFn) {}
        assert_admit_matches_this_exact_shape(admit);
    }

    #[test]
    fn envelopes_admit_two_distinct_lease_ids_are_not_confused_with_each_other() {
        // A store can mirror several campaigns' leases at once; admitting
        // against one armed lease id must never leak arming to a sibling id
        // that was never armed.
        let store = BlackboardStore::new();
        let mut armed_other = armed_lease("factory.authorize.demo");
        armed_other.lease_id = "lease-other".to_string();
        store.upsert_claims_lease(armed_other);
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
        let (decision, _) = admit(&store, &minter, &intent, Some("lease-1"), None, None);
        assert!(
            matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })),
            "arming on 'lease-other' must not grant arming for the unrelated 'lease-1' id"
        );
    }

    // ---- P4 HIGH-A: bay envelope is resolved from the store, never a caller resolver ----

    #[test]
    fn envelopes_admit_refuses_process_control_for_a_bay_absent_from_the_store() {
        // The P4 HIGH-A attack case: a `process_control` request against a
        // bay id that was never `upsert_bay`ed must never be granted --
        // `admit` has no parameter through which a caller could substitute
        // an alternate registry that *would* resolve it, so the only
        // possible outcome is the authoritative store's own "unknown"
        // refusal.
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("attacker", "ghost-bay", PermissionClass::ProcessControl, "escalate");
        let (decision, row) = admit(&store, &minter, &intent, None, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::UnknownBay { .. })));
        assert_eq!(row.decision, "refused");
        assert!(
            store.get_bay("ghost-bay").is_none(),
            "an admission attempt must never create a bay row as a side effect"
        );
    }

    #[test]
    fn envelopes_admit_bay_gated_ceiling_tracks_only_the_stores_own_bay_row() {
        // Behavioral companion to the structural proof above: whatever
        // ceiling `admit` grants for `process_control` is always exactly
        // what the store's own `bays` table holds for that id -- there is
        // no second, caller-suppliable source it could have come from.
        let store = BlackboardStore::new();
        store.upsert_bay(bay("bay-1", PermissionClass::Read, true));
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        let (decision, _) = admit(&store, &minter, &intent, None, None, None);
        assert!(
            matches!(decision, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })),
            "a Read-ceiling bay row must refuse process_control, exactly as the store says"
        );
    }

    // ---- P4 HIGH-B: evolution receipt is resolved from the store, never a caller bundle -

    #[test]
    fn envelopes_admit_resolves_evolution_receipt_into_evolution_apply_decision() {
        let store = BlackboardStore::new();
        store
            .append_receipt(green_evolution_receipt("receipt-1"))
            .expect("appends a sealed evolution_apply receipt");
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
    fn envelopes_admit_refuses_evolution_apply_when_receipt_id_names_no_store_row() {
        // The P4 HIGH-B attack case, mirroring the P4 HIGH-1 arming-lease
        // one: an attacker who knows (or guesses) a receipt id string, but
        // never got a receipt actually sealed into the authoritative
        // chain under it, gets nothing -- the id alone is inert.
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let (decision, row) = admit(&store, &minter, &intent, None, Some("forged-receipt-never-sealed"), Some("attacker@0.a"));
        assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
        assert_eq!(row.decision, "refused");
        assert_eq!(store.receipt_count(), 0, "no receipt must have been minted as a side effect");
    }

    #[test]
    fn envelopes_admit_refuses_evolution_apply_when_human_approver_is_absent() {
        // A real, sealed receipt exists, but no human-approver string was
        // supplied -- the bundle fails to construct (law 5: all three of
        // receipt + eval + human are required) and `admit` refuses exactly
        // as if no receipt id had been supplied at all.
        let store = BlackboardStore::new();
        store
            .append_receipt(green_evolution_receipt("receipt-1"))
            .expect("appends");
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), None);
        assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
    }

    #[test]
    fn envelopes_admit_refuses_evolution_apply_when_receipt_verdict_is_not_green() {
        let store = BlackboardStore::new();
        let mut failing = green_evolution_receipt("receipt-1");
        failing.verdict = Verdict::Fail;
        store.append_receipt(failing).expect("appends (verdict is not validated at seal time)");
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
        assert_eq!(
            decision,
            Decision::Refused(RefusalReason::EvolutionRequirementsMissing),
            "a non-pass sealed receipt must never ground an evolution_apply admission"
        );
    }

    #[test]
    fn envelopes_admit_refuses_evolution_apply_when_sealed_receipt_is_not_evolution_apply_classed() {
        let store = BlackboardStore::new();
        let mut wrong_class = green_evolution_receipt("receipt-1");
        wrong_class.permission_class = PermissionClass::Read;
        store.append_receipt(wrong_class).expect("appends");
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("evolution-loom", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
        assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
    }

    #[test]
    fn envelopes_admit_two_distinct_receipt_ids_are_not_confused_with_each_other() {
        let store = BlackboardStore::new();
        store
            .append_receipt(green_evolution_receipt("receipt-other"))
            .expect("appends");
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let (decision, _) = admit(&store, &minter, &intent, None, Some("receipt-1"), Some("luke@0.a"));
        assert!(
            matches!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing)),
            "a sealed 'receipt-other' must not ground evolution_apply for the unrelated 'receipt-1' id"
        );
    }

    // ---- acceptance: Watcher mutation attempt REFUSED + audited ---------------

    #[test]
    fn envelopes_watcher_mutation_attempt_is_refused_and_audited() {
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, PermissionClass::LocalWrite, "tamper");
        let (decision, row) = admit(&store, &minter, &intent, None, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
        assert_eq!(row.decision, "refused");
        assert_eq!(row.bay_id, WATCHER_BAY_ID);
        let reason = row.reason.expect("watcher refusal must carry a reason");
        assert!(reason.contains("Watcher"));
        assert_eq!(store.consent_audit_count(), 1, "the refusal itself must still be audited");
    }

    #[test]
    fn envelopes_admit_never_skips_the_audit_row_on_any_branch() {
        let store = BlackboardStore::new();
        let minter = DecisionIdMinter::new();
        store.upsert_bay(bay("bay-1", PermissionClass::ProcessControl, true));
        store.upsert_claims_lease(armed_lease("factory.authorize.demo"));
        let intents = [
            CommandIntent::new("a", "bay-1", PermissionClass::Read, "x"),
            CommandIntent::new("a", "bay-1", PermissionClass::LocalWrite, "x"),
            CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "x"),
            CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "x"),
            CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::LocalWrite, "x"),
        ];
        for (index, intent) in intents.iter().enumerate() {
            admit(&store, &minter, intent, Some("lease-1"), None, None);
            assert_eq!(store.consent_audit_count(), index + 1);
        }
    }
}
