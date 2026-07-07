//! T4.5's admission-enforcement logic (`specs/COMMS_COORDINATION.md` §6,
//! GATE-LL-4 hermetic criterion #5,
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §6).
//!
//! [`decide`] is the sole command-admission classifier: given a caller's
//! declared [`CommandIntent`], the authoritative [`BayEnvelopeSource`]
//! (never a caller-supplied envelope — the P2 HIGH-1 scar this composes:
//! `ll-daemon/bay_authority.rs` refuses unknown bays and never trusts a
//! caller claim), an optional already-resolved arming proof
//! ([`ArmedExternalWrite`]), and an optional already-resolved
//! `evolution_apply` requirement bundle ([`EvolutionApplyBundle`]), it
//! returns exactly one [`Decision`] — `auto` / `policy` / `bay_gated` /
//! `arming_gated` / `evolution_apply` / `refused`. [`decide`] is pure: it
//! never touches the blackboard itself.
//!
//! [`super::audit::admit`] is the production entry point, and — after the
//! P4 HIGH-A/HIGH-B seal below — it accepts **no caller-supplied authority
//! object at all**: only the authoritative
//! `crate::blackboard::BlackboardStore` plus bare identifier strings.
//! `admit` resolves the bay envelope by calling [`decide`] with the `store`
//! itself as the [`BayEnvelopeSource`] (never a caller-supplied resolver —
//! see [`BayEnvelopeSource`]'s own doc for the P4 HIGH-A rationale), resolves
//! the arming proof from a caller *lease id* looked up in the store (never a
//! caller-supplied `crate::blackboard::schema::ClaimsLeaseRow` value — see
//! `admit`'s own doc for the P4 HIGH-1 rationale), resolves the
//! `evolution_apply` bundle from a caller *receipt id* looked up in the
//! store's `receipts` chain (never a caller-supplied
//! `crate::blackboard::schema::ReceiptRow` value or a caller-supplied
//! [`EvolutionApplyBundle`] — see [`EvolutionApplyBundle`]'s own doc for the
//! P4 HIGH-B rationale), and unconditionally persists the resulting
//! `crate::blackboard::schema::ConsentAuditRow`.
//!
//! # Laws (security-architect-grade brief, binding)
//!
//! 1. **Watcher bay is structurally read-only.** [`WATCHER_BAY_ID`] is
//!    checked first in [`decide`], unconditionally, before any other
//!    branch: any non-`read` permission class against that bay id is
//!    refused. This check does not consult (and therefore cannot be
//!    defeated by) whatever a [`BayEnvelopeSource`] happens to resolve for
//!    that bay id, so even a corrupted or misconfigured
//!    `bays/watcher.toml` mirror cannot represent a permitted Watcher
//!    mutation — the check is the very first line of the classifier, with
//!    no flag or branch anywhere that can route around it.
//! 2. **`external_write` (and the generic `armed` class) do not exist
//!    unarmed.** The only way [`decide`] can produce
//!    [`Decision::ArmingGated`] is being handed an [`ArmedExternalWrite`]
//!    token — and the only way to build one is
//!    [`ArmedExternalWrite::from_claims_lease`], which itself refuses
//!    unless the mirrored `ClaimsLeaseRow::arming_state` read is exactly
//!    `"armed"` **and** an `arming_key` was recorded. There is no
//!    constructor anywhere that starts from a bare `bool` or an assumption
//!    — only from an actual claims-lease mirror row.
//!
//!    **P4 HIGH-1 (closed): the pure-API forge path.** A prior revision of
//!    this module fixed [`super::audit::admit`] to resolve its arming proof
//!    from the authoritative store (never a caller-supplied row), but left
//!    [`decide`] and [`ArmedExternalWrite::from_claims_lease`] themselves
//!    `pub` and re-exported — so an in-process caller could still bypass
//!    `admit` entirely: build a forged `ClaimsLeaseRow { arming_state:
//!    "armed", .. }` by hand, pass it to `ArmedExternalWrite::from_claims_lease`
//!    directly, and hand the resulting token straight to `decide`, reaching
//!    [`Decision::ArmingGated`] with no store lookup and no audit trail.
//!    Both [`decide`] and [`ArmedExternalWrite`] (including
//!    [`ArmedExternalWrite::from_claims_lease`]) are now `pub(crate)` and
//!    dropped from `crate::consent`'s public re-exports — a grep of the
//!    whole workspace at the time of the fix found no external
//!    (other-crate, non-test) caller of either, so [`super::audit::admit`]
//!    is now the *only* path, public or private, that can produce a
//!    [`Decision::ArmingGated`] from outside this module: outside this
//!    crate, `ArmedExternalWrite` cannot even be named, let alone
//!    constructed.
//! 3. **Every admission decision is audited.** [`super::audit::admit`] is
//!    the only place a [`Decision`] is turned into a
//!    `crate::blackboard::schema::ConsentAuditRow`, and it does so
//!    unconditionally at the end of every call — there is no early return
//!    on any branch that skips the audit write.
//! 4. **Never trust a caller-supplied envelope.** [`CommandIntent`]
//!    deliberately carries no envelope/ceiling field at all — the only way
//!    [`decide`] learns a bay's permission ceiling is
//!    [`BayEnvelopeSource::resolve_bay`], keyed by `bay_id`, mirroring
//!    `ll-daemon/bay_authority.rs`'s "an unknown bay id is refused, never
//!    auto-registered from caller input" law exactly.
//!
//!    **P4 HIGH-A (closed): the pure-API resolver forge path.** A prior
//!    revision left [`BayEnvelopeSource`] `pub` and [`super::audit::admit`]
//!    generic over a caller-supplied `&impl BayEnvelopeSource` — so an
//!    external crate could implement the trait to resolve a forged, fully
//!    permissive [`BayRow`] for any bay id and hand that resolver straight
//!    to `admit`, reaching [`Decision::BayGated`] at whatever ceiling the
//!    forged resolver claimed, completely bypassing the authoritative
//!    store's own `bays` table. `admit` now takes **no resolver parameter
//!    at all**: it always passes the `store` it was already given as the
//!    [`BayEnvelopeSource`] to [`decide`], so there is no channel left for a
//!    caller to substitute an alternate source. [`BayEnvelopeSource`] itself
//!    is now `pub(crate)` and dropped from `crate::consent`'s public
//!    re-exports (belt-and-suspenders): an external crate cannot even name
//!    the trait to implement it, let alone pass an implementation anywhere.
//! 5. **`evolution_apply` requires receipt + eval + human.**
//!    [`EvolutionApplyBundle::from_receipt_row`] is the only constructor,
//!    and it refuses unless the receipt it is handed is itself an
//!    `evolution_apply`-classed, `pass`-verdict
//!    `crate::blackboard::schema::ReceiptRow` *and* a non-blank
//!    human-approver identity is supplied. Absent any of the three,
//!    [`decide`] is handed `None` and refuses.
//!
//!    **P4 HIGH-B (closed): the pure-API bundle forge path.** A prior
//!    revision left [`EvolutionApplyBundle::from_receipt_row`] `pub` and
//!    [`super::audit::admit`] accepted an already-built
//!    `Option<&EvolutionApplyBundle>` directly — so an external crate could
//!    hand-build a `crate::blackboard::schema::ReceiptRow` claiming
//!    `evolution_apply` + `pass` (a fully public struct, legitimately so —
//!    it is this table's wire-format view), turn it into a bundle via
//!    `from_receipt_row`, and pass that bundle straight to `admit`, reaching
//!    [`Decision::EvolutionApply`] with no receipt ever actually sealed into
//!    the store's `receipts` hash-chain. `admit` now takes
//!    `evolution_receipt_id: Option<&str>` — a bare identifier — instead of
//!    a bundle: it resolves the actual [`ReceiptRow`] via
//!    [`crate::blackboard::BlackboardStore::get_receipt`] (the same "the
//!    store decides, never the caller's copy" pattern as arming) and only
//!    then builds the bundle in-crate. [`EvolutionApplyBundle`] and
//!    [`EvolutionApplyBundle::from_receipt_row`] are now `pub(crate)` and
//!    dropped from `crate::consent`'s public re-exports (belt-and-suspenders
//!    on top of the signature change): an external crate can no longer even
//!    name the bundle type, so it has nothing to construct or pass even if
//!    `admit` still accepted one.

use ll_core::PermissionClass;

use crate::blackboard::schema::{BayRow, ClaimsLeaseRow, ReceiptRow};

/// The reserved bay id of the Watcher bay (`bays/watcher.toml`,
/// `permission_envelope = "read"`) — structurally read-only under law 1.
pub const WATCHER_BAY_ID: &str = "watcher";

/// Ranks a [`PermissionClass`] by mutation severity so a bay's resolved
/// envelope ceiling can be compared against a command's requested class.
/// Used only by [`decide`]'s `process_control` (bay-gated) branch — every
/// other class either bypasses the envelope check entirely (`read`,
/// `local_write`) or is gated by a different mechanism (`external_write`/
/// `armed` by arming, `evolution_apply` by its requirement bundle).
fn class_rank(class: PermissionClass) -> u8 {
    match class {
        PermissionClass::Read => 0,
        PermissionClass::LocalWrite => 1,
        PermissionClass::ProcessControl => 2,
        PermissionClass::ExternalWrite => 3,
        PermissionClass::Armed => 4,
        PermissionClass::EvolutionApply => 5,
    }
}

/// Resolves a bay's authoritative, validated permission envelope by
/// `bay_id` — the **sole** channel [`decide`] consults for a bay's
/// ceiling. Implemented for [`crate::blackboard::BlackboardStore`]
/// (backed by `BlackboardStore::get_bay`); in-crate test doubles may
/// implement it directly to simulate an authoritative registry without
/// standing up a full store.
///
/// **P4 HIGH-A (closed):** this trait is `pub(crate)` and dropped from
/// `crate::consent`'s public re-exports. A prior revision left it `pub`
/// while [`super::audit::admit`] was generic over a caller-supplied
/// `&impl BayEnvelopeSource` — an external crate could implement it to
/// resolve a forged, fully permissive [`BayRow`] for any bay id and hand
/// that resolver straight to `admit`, reaching [`Decision::BayGated`] at
/// whatever ceiling the forge claimed, without the authoritative store's
/// `bays` table ever being consulted. The signature fix (`admit` no longer
/// takes a resolver parameter at all — it always passes its own `store`
/// through) already closes the exploit structurally; sealing the trait too
/// means an external crate cannot even *name* it to attempt an
/// implementation, let alone construct one to pass anywhere.
///
/// ```compile_fail
/// # // The exact P4 HIGH-A exploit this closes: implement a resolver that
/// # // always claims a fully-permissive envelope for any bay id, standing
/// # // in for "an attacker who somehow gets a resolver consulted" -- this
/// # // cannot even compile from outside the crate, because the trait
/// # // itself cannot be named.
/// use ll_comms::consent::BayEnvelopeSource;
/// use ll_comms::blackboard::schema::BayRow;
///
/// struct ForgedSource;
/// impl BayEnvelopeSource for ForgedSource {
///     fn resolve_bay(&self, bay_id: &str) -> Option<BayRow> {
///         Some(BayRow {
///             bay_id: bay_id.to_string(),
///             permission_envelope: ll_core::PermissionClass::EvolutionApply,
///             alarm_budget: 0,
///             manifest_validated: true,
///         })
///     }
/// }
/// ```
pub(crate) trait BayEnvelopeSource {
    /// Looks up `bay_id`'s authoritative [`BayRow`], or `None` if `bay_id`
    /// is not a known bay. An unknown bay is always refused by [`decide`]
    /// (its `process_control` branch), never auto-registered from a
    /// caller's claim.
    fn resolve_bay(&self, bay_id: &str) -> Option<BayRow>;
}

impl BayEnvelopeSource for crate::blackboard::BlackboardStore {
    fn resolve_bay(&self, bay_id: &str) -> Option<BayRow> {
        self.get_bay(bay_id)
    }
}

/// A caller's declared command-admission request. Deliberately carries no
/// envelope/ceiling field of its own (law 4) — the only permission
/// information [`decide`] ever learns about a *bay* comes from a
/// [`BayEnvelopeSource`] lookup keyed by [`CommandIntent::bay_id`], never
/// from this struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandIntent {
    /// Who (or which loom/actuator) is issuing this command.
    pub actor: String,
    /// The bay this command targets.
    pub bay_id: String,
    /// The command's own declared permission class.
    pub permission_class: PermissionClass,
    /// A short, human-readable description of what the command does.
    pub summary: String,
}

impl CommandIntent {
    /// Builds a command-admission request.
    #[must_use]
    pub fn new(
        actor: impl Into<String>,
        bay_id: impl Into<String>,
        permission_class: PermissionClass,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            actor: actor.into(),
            bay_id: bay_id.into(),
            permission_class,
            summary: summary.into(),
        }
    }
}

/// Proof that a specific `ClaimsLeaseRow` mirror was observed reading its
/// `factory.authorize.*` arming key as armed. This is the **only** value
/// [`decide`]'s `external_write`/`armed` branch treats as a permitted
/// arming state, and the **only** way to obtain one is
/// [`ArmedExternalWrite::from_claims_lease`] — its fields are private and
/// this module exposes no other constructor, so a caller can never
/// fabricate one directly (law 2).
///
/// **P4 HIGH-1 (closed):** this type and every one of its associated
/// functions are `pub(crate)` — it is not part of `ll-comms`'s public API
/// at all. The only two callers anywhere in this crate are
/// [`decide`]'s `external_write`/`armed` branch (which only ever *consumes*
/// an already-resolved token) and [`super::audit::admit`] (which is the
/// only place that ever *constructs* one, and only from a row it just read
/// out of the authoritative [`crate::blackboard::BlackboardStore`]). An
/// external crate cannot write `ll_comms::consent::envelope::ArmedExternalWrite`
/// or `ll_comms::consent::ArmedExternalWrite` at all — both paths are
/// private outside this crate — so the fields-are-private argument below is
/// now redundant defense-in-depth, not the sole guarantee.
///
/// ```compile_fail
/// # // The exact P4 HIGH-1 exploit this closes: forge a `ClaimsLeaseRow`
/// # // claiming "armed" (no real arming lease was ever consulted), then
/// # // try to turn it into a proof `decide` would accept -- bypassing
/// # // `admit` (and its store lookup + mandatory audit write) entirely.
/// # use ll_comms::blackboard::schema::ClaimsLeaseRow;
/// # use ll_comms::consent::envelope::ArmedExternalWrite;
/// let forged = ClaimsLeaseRow {
///     lease_id: "attacker-lease".to_string(),
///     campaign: "loomlattice-habitat".to_string(),
///     holder: "attacker".to_string(),
///     arming_key: Some("factory.authorize.loomlattice-habitat".to_string()),
///     arming_state: "armed".to_string(),
/// };
/// // Neither the `use` above nor this call resolves from outside this
/// // crate: `ArmedExternalWrite` cannot be named, and `from_claims_lease`
/// // is not a visible associated function even if it could be.
/// let _fabricated_proof = ArmedExternalWrite::from_claims_lease(&forged);
/// ```
///
/// ```compile_fail
/// # use ll_comms::consent::envelope::ArmedExternalWrite;
/// // Belt-and-suspenders: even if the type could somehow be named, its
/// // fields are private and no public constructor besides
/// // `from_claims_lease` (itself `pub(crate)`) exists anywhere in this
/// // crate; this cannot compile from outside the module that defines it.
/// let _fabricated = ArmedExternalWrite {
///     lease_id: todo!(),
///     arming_key: todo!(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArmedExternalWrite {
    lease_id: String,
    arming_key: String,
}

impl ArmedExternalWrite {
    /// Attempts to construct the "`external_write`/`armed` is permitted"
    /// proof from a claims-lease mirror row. Returns `None` — never a
    /// "permitted with a caveat" value — unless `row.arming_state` is
    /// exactly `"armed"` **and** `row.arming_key` is present; a lease
    /// mirror claiming `"armed"` with no recorded arming key is treated as
    /// malformed and fails closed.
    ///
    /// `pub(crate)` (P4 HIGH-1): the sole legitimate caller is
    /// [`super::audit::admit`], which only ever hands this a row it just
    /// read out of the authoritative [`crate::blackboard::BlackboardStore`]
    /// via [`crate::blackboard::BlackboardStore::get_claims_lease`] — never
    /// a caller-constructed row. Widening this back to `pub` would
    /// reopen the exact pure-API forge this seal closes; see the module
    /// doc's "P4 HIGH-1 (closed)" note under law 2.
    #[must_use]
    pub(crate) fn from_claims_lease(row: &ClaimsLeaseRow) -> Option<Self> {
        let arming_key = row.arming_key.as_deref()?;
        if row.arming_state == "armed" {
            Some(Self {
                lease_id: row.lease_id.clone(),
                arming_key: arming_key.to_string(),
            })
        } else {
            None
        }
    }

    /// The lease id this proof was resolved from.
    ///
    /// Test-only (`#[cfg(test)]`): no production code path currently reads
    /// `lease_id` back off a resolved proof (`Decision::ArmingGated` only
    /// carries `arming_key`) — the P4 HIGH-1 `pub(crate)` seal makes that
    /// honest rather than relying on "public API, so presumed live"; a real
    /// non-test consumer can drop the `#[cfg(test)]` when one exists.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// The `factory.authorize.*` arming key this proof observed as armed.
    #[must_use]
    pub(crate) fn arming_key(&self) -> &str {
        &self.arming_key
    }
}

/// A construction failure for an [`EvolutionApplyBundle`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    /// The supplied human-approver identity was blank.
    #[error("evolution_apply human_approver must not be blank")]
    BlankHumanApprover,
    /// The supplied receipt was not itself classed `evolution_apply`.
    #[error("receipt '{receipt_id}' is classed {actual}, not evolution_apply")]
    ReceiptNotEvolutionApply {
        /// The receipt id that failed the check.
        receipt_id: String,
        /// The receipt's actual permission class.
        actual: PermissionClass,
    },
    /// The supplied receipt's verdict was not `"pass"`.
    #[error("receipt '{receipt_id}' has verdict '{verdict}', not pass")]
    EvalNotGreen {
        /// The receipt id that failed the check.
        receipt_id: String,
        /// The receipt's actual verdict string.
        verdict: String,
    },
}

/// A typed, already-validated `evolution_apply` requirement bundle: a
/// sealed, `evolution_apply`-classed, `pass`-verdict
/// [`ReceiptRow`] plus a non-blank human-approver identity. This is the
/// **only** representation [`decide`]'s `evolution_apply` branch treats as
/// "permitted" — its fields are private and
/// [`EvolutionApplyBundle::from_receipt_row`] is the only constructor
/// (law 5); a caller with no such bundle can only ever pass `None`.
///
/// **P4 HIGH-B (closed):** this type and both of its associated functions
/// are `pub(crate)` — it is not part of `ll-comms`'s public API at all. The
/// only two callers anywhere in this crate are [`decide`]'s
/// `evolution_apply` branch (which only ever *consumes* an already-resolved
/// bundle) and [`super::audit::admit`] (which is the only place that ever
/// *constructs* one, and only from a [`ReceiptRow`] it just read out of the
/// authoritative [`crate::blackboard::BlackboardStore`] via
/// [`crate::blackboard::BlackboardStore::get_receipt`] — never a
/// caller-constructed row). A prior revision left both `pub` and
/// re-exported: `ReceiptRow` is (legitimately) a fully public struct, so an
/// external crate could hand-build one claiming `evolution_apply` + `pass`,
/// turn it into a bundle via `from_receipt_row` directly, and hand the
/// resulting bundle straight to `admit` — reaching
/// [`Decision::EvolutionApply`] with no receipt ever actually sealed into
/// the store's `receipts` chain and no audit-grounding beyond the caller's
/// own claim. `admit`'s signature fix (`evolution_receipt_id: Option<&str>`
/// instead of a bundle parameter) already closes this structurally; sealing
/// the type too means an external crate cannot even *name*
/// `EvolutionApplyBundle`, so it has nothing to construct or pass even if
/// `admit` still accepted one.
///
/// ```compile_fail
/// # use ll_comms::consent::envelope::EvolutionApplyBundle;
/// // EvolutionApplyBundle's fields are private and no public constructor
/// // besides `from_receipt_row` exists anywhere in this crate. Belt-and-
/// // suspenders: even if the type could somehow be named, this cannot
/// // compile from outside the module that defines it.
/// let _fabricated = EvolutionApplyBundle {
///     receipt_id: todo!(),
///     human_approver: todo!(),
/// };
/// ```
///
/// ```compile_fail
/// # // The exact P4 HIGH-B exploit this closes: hand-build a `ReceiptRow`
/// # // claiming evolution_apply+pass (no real receipt was ever sealed into
/// # // the authoritative store's chain), then try to turn it into a bundle
/// # // `decide` would accept -- bypassing `admit`'s
/// # // `BlackboardStore::get_receipt` lookup (and its mandatory audit
/// # // write) entirely.
/// # use ll_comms::blackboard::schema::ReceiptRow;
/// # use ll_comms::consent::envelope::EvolutionApplyBundle;
/// let forged = ReceiptRow {
///     receipt_id: "forged-receipt".to_string(),
///     action: "evolution.apply".to_string(),
///     permission_class: ll_core::PermissionClass::EvolutionApply,
///     verdict: "pass".to_string(),
///     hash_self: None,
/// };
/// // Neither the `use` above nor this call resolves from outside this
/// // crate: `EvolutionApplyBundle` cannot be named, and `from_receipt_row`
/// // is not a visible associated function even if it could be.
/// let _fabricated_bundle = EvolutionApplyBundle::from_receipt_row(&forged, "attacker@0.a");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvolutionApplyBundle {
    receipt_id: String,
    human_approver: String,
}

impl EvolutionApplyBundle {
    /// Builds an `evolution_apply` requirement bundle from a sealed
    /// receipt row and a human-approver identity.
    ///
    /// `pub(crate)` (P4 HIGH-B): the sole legitimate caller is
    /// [`super::audit::admit`], which only ever hands this a
    /// [`ReceiptRow`] it just read out of the authoritative
    /// [`crate::blackboard::BlackboardStore`] via
    /// [`crate::blackboard::BlackboardStore::get_receipt`] — never a
    /// caller-constructed row. Widening this back to `pub` would reopen the
    /// exact pure-API forge this seal closes; see the module doc's "P4
    /// HIGH-B (closed)" note under law 5.
    ///
    /// # Errors
    ///
    /// Returns [`EnvelopeError::ReceiptNotEvolutionApply`] if `receipt`'s
    /// [`ReceiptRow::permission_class`] is not
    /// [`PermissionClass::EvolutionApply`], [`EnvelopeError::EvalNotGreen`]
    /// if `receipt.verdict` is not `"pass"`, or
    /// [`EnvelopeError::BlankHumanApprover`] if `human_approver` is blank
    /// (empty or all-whitespace).
    pub(crate) fn from_receipt_row(
        receipt: &ReceiptRow,
        human_approver: impl Into<String>,
    ) -> Result<Self, EnvelopeError> {
        if receipt.permission_class != PermissionClass::EvolutionApply {
            return Err(EnvelopeError::ReceiptNotEvolutionApply {
                receipt_id: receipt.receipt_id.clone(),
                actual: receipt.permission_class,
            });
        }
        if receipt.verdict != "pass" {
            return Err(EnvelopeError::EvalNotGreen {
                receipt_id: receipt.receipt_id.clone(),
                verdict: receipt.verdict.clone(),
            });
        }
        let human_approver = human_approver.into();
        if human_approver.trim().is_empty() {
            return Err(EnvelopeError::BlankHumanApprover);
        }
        Ok(Self {
            receipt_id: receipt.receipt_id.clone(),
            human_approver,
        })
    }

    /// The sealed receipt id this bundle's `evolution_apply` requirement
    /// is grounded in.
    #[must_use]
    pub(crate) fn receipt_id(&self) -> &str {
        &self.receipt_id
    }

    /// The human-approver identity this bundle recorded.
    #[must_use]
    pub(crate) fn human_approver(&self) -> &str {
        &self.human_approver
    }
}

/// Why a command-admission request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalReason {
    /// `bay_id` is not present in the authoritative bay-envelope registry
    /// (never auto-registered from caller input).
    UnknownBay {
        /// The bay id that was looked up and not found.
        bay_id: String,
    },
    /// The bay's manifest has not passed `bay_authority` validation.
    UnvalidatedManifest {
        /// The bay id whose manifest is not yet validated.
        bay_id: String,
    },
    /// `bay_id` is [`WATCHER_BAY_ID`] and the requested class was not
    /// `read`.
    WatcherMutationAttempt {
        /// The Watcher bay id the mutation was attempted against.
        bay_id: String,
        /// The mutating permission class that was attempted.
        permission_class: PermissionClass,
    },
    /// The requested class exceeds the bay's resolved envelope ceiling.
    EnvelopeExceeded {
        /// The bay whose ceiling was exceeded.
        bay_id: String,
        /// The class the command requested.
        requested: PermissionClass,
        /// The bay's resolved ceiling.
        ceiling: PermissionClass,
    },
    /// The command's class requires an armed key and none was observed
    /// armed.
    Unarmed {
        /// The class that required arming.
        permission_class: PermissionClass,
    },
    /// `evolution_apply` was requested with no valid
    /// [`EvolutionApplyBundle`] supplied.
    EvolutionRequirementsMissing,
}

impl RefusalReason {
    /// Renders a human-readable description of this refusal, suitable for
    /// `crate::blackboard::schema::ConsentAuditRow::reason`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::UnknownBay { bay_id } => format!(
                "bay '{bay_id}' is not present in the authoritative bay-envelope registry \
                 (unknown bay refused, never auto-registered)"
            ),
            Self::UnvalidatedManifest { bay_id } => {
                format!("bay '{bay_id}' manifest has not passed bay_authority validation")
            }
            Self::WatcherMutationAttempt {
                bay_id,
                permission_class,
            } => format!(
                "bay '{bay_id}' is the Watcher bay (structurally read-only); \
                 a {permission_class} mutation attempt was refused"
            ),
            Self::EnvelopeExceeded {
                bay_id,
                requested,
                ceiling,
            } => format!("bay '{bay_id}' envelope ceiling is {ceiling}; requested {requested} exceeds it"),
            Self::Unarmed { permission_class } => format!(
                "{permission_class} requires an armed factory.authorize.* key; \
                 none observed armed (the permitted path does not exist unarmed)"
            ),
            Self::EvolutionRequirementsMissing => {
                "evolution_apply requires a typed receipt+eval+human requirement bundle; none was supplied"
                    .to_string()
            }
        }
    }
}

/// The outcome of a command-admission decision — mirrors
/// `crate::blackboard::schema::ConsentAuditRow::decision`'s six canonical
/// wire strings exactly (`"auto"`/`"policy"`/`"bay_gated"`/
/// `"arming_gated"`/`"evolution_apply"`/`"refused"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// `read`: auto-approved, never mutates state.
    Auto,
    /// `local_write`: admitted under baseline policy.
    Policy,
    /// `process_control`: admitted, bounded by the bay's resolved envelope
    /// ceiling.
    BayGated {
        /// The bay's resolved ceiling that permitted this request.
        ceiling: PermissionClass,
    },
    /// `external_write`/`armed`: admitted because an
    /// [`ArmedExternalWrite`] proof was resolved.
    ArmingGated {
        /// The arming key that was observed armed.
        arming_key: String,
    },
    /// `evolution_apply`: admitted because a valid
    /// [`EvolutionApplyBundle`] was supplied.
    EvolutionApply {
        /// The sealed receipt id this admission is grounded in.
        receipt_id: String,
        /// The human-approver identity this admission is grounded in.
        human_approver: String,
    },
    /// The request was refused; see [`RefusalReason`] for why.
    Refused(RefusalReason),
}

impl Decision {
    /// Returns this decision's canonical wire string, matching
    /// `crate::blackboard::schema::ConsentAuditRow::decision`'s documented
    /// value set exactly.
    #[must_use]
    pub fn wire_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Policy => "policy",
            Self::BayGated { .. } => "bay_gated",
            Self::ArmingGated { .. } => "arming_gated",
            Self::EvolutionApply { .. } => "evolution_apply",
            Self::Refused(_) => "refused",
        }
    }

    /// Renders this decision's human-readable reason text, suitable for
    /// `crate::blackboard::schema::ConsentAuditRow::reason`. `None` only
    /// for [`Decision::Auto`] — every other variant is always `Some` (the
    /// schema's own doc: "reason ... populated for non-`auto` decisions").
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        match self {
            Self::Auto => None,
            Self::Policy => Some("local_write admitted under baseline policy".to_string()),
            Self::BayGated { ceiling } => {
                Some(format!("process_control admitted; bay envelope ceiling permits up to {ceiling}"))
            }
            Self::ArmingGated { arming_key } => {
                Some(format!("admitted; arming key '{arming_key}' observed armed (VIOLET)"))
            }
            Self::EvolutionApply {
                receipt_id,
                human_approver,
            } => Some(format!(
                "evolution_apply admitted; grounded in receipt '{receipt_id}', approved by '{human_approver}'"
            )),
            Self::Refused(reason) => Some(reason.describe()),
        }
    }
}

/// The sole command-admission classifier
/// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §6 flowchart). Pure: never
/// touches the blackboard itself — see [`super::audit::admit`] for the
/// production entry point that also resolves proofs from raw rows and
/// persists the resulting `crate::blackboard::schema::ConsentAuditRow`.
///
/// `arming_proof`/`evolution_bundle` are the caller's already-resolved
/// proofs (laws 2/5): `decide` never reads `factory.authorize.*` state
/// itself and never constructs an [`ArmedExternalWrite`] or
/// [`EvolutionApplyBundle`] on the caller's behalf — it only ever consumes
/// what the caller successfully resolved beforehand.
///
/// `pub(crate)` (P4 HIGH-1): a workspace-wide grep at the time of this seal
/// found no external (other-crate, non-test) caller of `decide` — every
/// call site outside this module was either this crate's own
/// [`super::audit::admit`] or `crates/ll-comms/tests/envelopes.rs`'s
/// integration tests, which call `admit` rather than `decide` directly.
/// [`super::audit::admit`] is therefore the sole *public* production
/// chokepoint (belt-and-suspenders on top of `arming_proof`'s type,
/// [`ArmedExternalWrite`], being `pub(crate)` too): even a `pub` `decide`
/// would be harmless in isolation once no caller can construct an
/// [`ArmedExternalWrite`] to pass it, but sealing both closes the pure-API
/// forge path structurally rather than relying on "nobody happens to call
/// it yet". If a genuine external caller is ever needed, `decide` may be
/// widened back to `pub` *only if* `ArmedExternalWrite` remains
/// unconstructible outside this crate (i.e. only `admit`-shaped call
/// sites can ever produce a non-`None` `arming_proof`).
#[must_use]
pub(crate) fn decide<S: BayEnvelopeSource>(
    intent: &CommandIntent,
    envelope_source: &S,
    arming_proof: Option<&ArmedExternalWrite>,
    evolution_bundle: Option<&EvolutionApplyBundle>,
) -> Decision {
    // Law 1: Watcher bay is structurally read-only -- checked first,
    // unconditionally, independent of any envelope resolution below. No
    // other branch in this function can be reached for a Watcher mutation.
    if intent.bay_id == WATCHER_BAY_ID && intent.permission_class != PermissionClass::Read {
        return Decision::Refused(RefusalReason::WatcherMutationAttempt {
            bay_id: intent.bay_id.clone(),
            permission_class: intent.permission_class,
        });
    }

    match intent.permission_class {
        PermissionClass::Read => Decision::Auto,
        PermissionClass::LocalWrite => Decision::Policy,
        PermissionClass::ProcessControl => decide_process_control(intent, envelope_source),
        PermissionClass::ExternalWrite | PermissionClass::Armed => decide_arming_gated(intent, arming_proof),
        PermissionClass::EvolutionApply => decide_evolution_apply(evolution_bundle),
    }
}

/// `process_control`: bay-gated by the authoritative envelope (law 4).
fn decide_process_control<S: BayEnvelopeSource>(intent: &CommandIntent, envelope_source: &S) -> Decision {
    let Some(bay) = envelope_source.resolve_bay(&intent.bay_id) else {
        return Decision::Refused(RefusalReason::UnknownBay {
            bay_id: intent.bay_id.clone(),
        });
    };
    if !bay.manifest_validated {
        return Decision::Refused(RefusalReason::UnvalidatedManifest {
            bay_id: intent.bay_id.clone(),
        });
    }
    if class_rank(intent.permission_class) > class_rank(bay.permission_envelope) {
        return Decision::Refused(RefusalReason::EnvelopeExceeded {
            bay_id: intent.bay_id.clone(),
            requested: intent.permission_class,
            ceiling: bay.permission_envelope,
        });
    }
    Decision::BayGated {
        ceiling: bay.permission_envelope,
    }
}

/// `external_write`/`armed`: arming-gated (law 2) — the permitted path is
/// structurally absent unless the caller already resolved an
/// [`ArmedExternalWrite`] proof.
fn decide_arming_gated(intent: &CommandIntent, arming_proof: Option<&ArmedExternalWrite>) -> Decision {
    match arming_proof {
        Some(token) => Decision::ArmingGated {
            arming_key: token.arming_key().to_string(),
        },
        None => Decision::Refused(RefusalReason::Unarmed {
            permission_class: intent.permission_class,
        }),
    }
}

/// `evolution_apply`: requires a typed receipt+eval+human bundle (law 5).
fn decide_evolution_apply(evolution_bundle: Option<&EvolutionApplyBundle>) -> Decision {
    match evolution_bundle {
        Some(bundle) => Decision::EvolutionApply {
            receipt_id: bundle.receipt_id().to_string(),
            human_approver: bundle.human_approver().to_string(),
        },
        None => Decision::Refused(RefusalReason::EvolutionRequirementsMissing),
    }
}

#[cfg(test)]
mod tests {
    use ll_core::PermissionClass;

    use super::{
        decide, ArmedExternalWrite, BayEnvelopeSource, CommandIntent, Decision, EnvelopeError, EvolutionApplyBundle,
        RefusalReason, WATCHER_BAY_ID,
    };
    use crate::blackboard::schema::{BayRow, ClaimsLeaseRow, ReceiptRow};
    use crate::blackboard::BlackboardStore;

    fn bay(bay_id: &str, envelope: PermissionClass, validated: bool) -> BayRow {
        BayRow {
            bay_id: bay_id.to_string(),
            permission_envelope: envelope,
            alarm_budget: 3,
            manifest_validated: validated,
        }
    }

    fn store_with_bay(bay_id: &str, envelope: PermissionClass, validated: bool) -> BlackboardStore {
        let store = BlackboardStore::new();
        store.upsert_bay(bay(bay_id, envelope, validated));
        store
    }

    fn lease(state: &str, key: Option<&str>) -> ClaimsLeaseRow {
        ClaimsLeaseRow {
            lease_id: "lease-1".to_string(),
            campaign: "loomlattice-habitat".to_string(),
            holder: "fiber-t4.5".to_string(),
            arming_key: key.map(str::to_string),
            arming_state: state.to_string(),
        }
    }

    fn evolution_receipt(permission_class: PermissionClass, verdict: &str) -> ReceiptRow {
        ReceiptRow {
            receipt_id: "receipt-1".to_string(),
            action: "evolution.apply".to_string(),
            permission_class,
            verdict: verdict.to_string(),
            hash_self: Some("deadbeef".to_string()),
        }
    }

    // ---- CommandIntent ----------------------------------------------------

    #[test]
    fn envelopes_command_intent_new_stores_fields() {
        let intent = CommandIntent::new("watcher-loom", "bay-1", PermissionClass::Read, "inspect");
        assert_eq!(intent.actor, "watcher-loom");
        assert_eq!(intent.bay_id, "bay-1");
        assert_eq!(intent.permission_class, PermissionClass::Read);
        assert_eq!(intent.summary, "inspect");
    }

    #[test]
    fn envelopes_command_intent_is_cloneable_and_comparable() {
        let a = CommandIntent::new("a", "bay-1", PermissionClass::Read, "x");
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- read: always auto, never consults envelope source ----------------

    struct PanicsIfConsultedSource;
    impl BayEnvelopeSource for PanicsIfConsultedSource {
        fn resolve_bay(&self, _bay_id: &str) -> Option<BayRow> {
            panic!("read commands must never consult a BayEnvelopeSource");
        }
    }

    #[test]
    fn envelopes_read_is_always_auto_even_for_unknown_bay() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "nowhere", PermissionClass::Read, "peek");
        assert_eq!(decide(&intent, &store, None, None), Decision::Auto);
    }

    #[test]
    fn envelopes_read_never_consults_envelope_source() {
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::Read, "peek");
        // If `decide` ever called `resolve_bay` for a `read` intent this
        // would panic and fail the test.
        let decision = decide(&intent, &PanicsIfConsultedSource, None, None);
        assert_eq!(decision, Decision::Auto);
    }

    #[test]
    fn envelopes_read_decision_reason_is_none() {
        assert_eq!(Decision::Auto.reason(), None);
    }

    #[test]
    fn envelopes_read_is_permitted_even_at_watcher_bay() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::Read, "peek");
        assert_eq!(decide(&intent, &store, None, None), Decision::Auto);
    }

    // ---- local_write: policy, bypasses envelope check ----------------------

    #[test]
    fn envelopes_local_write_is_policy_for_unknown_bay() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "nowhere", PermissionClass::LocalWrite, "write scratch file");
        assert_eq!(decide(&intent, &store, None, None), Decision::Policy);
    }

    #[test]
    fn envelopes_local_write_reason_is_some_and_mentions_policy() {
        let reason = Decision::Policy.reason().expect("policy must always carry a reason");
        assert!(reason.contains("policy"));
    }

    #[test]
    fn envelopes_local_write_at_watcher_bay_is_refused() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::LocalWrite, "write");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    }

    // ---- process_control: bay-gated ----------------------------------------

    #[test]
    fn envelopes_process_control_permitted_when_bay_ceiling_allows() {
        let store = store_with_bay("bay-1", PermissionClass::ProcessControl, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        assert_eq!(
            decide(&intent, &store, None, None),
            Decision::BayGated {
                ceiling: PermissionClass::ProcessControl
            }
        );
    }

    #[test]
    fn envelopes_process_control_refused_when_ceiling_is_read_only() {
        let store = store_with_bay("bay-1", PermissionClass::Read, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
    }

    #[test]
    fn envelopes_process_control_refused_when_bay_unknown() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "ghost-bay", PermissionClass::ProcessControl, "restart");
        let decision = decide(&intent, &store, None, None);
        assert_eq!(
            decision,
            Decision::Refused(RefusalReason::UnknownBay {
                bay_id: "ghost-bay".to_string()
            })
        );
    }

    #[test]
    fn envelopes_process_control_refused_when_manifest_not_validated() {
        let store = store_with_bay("bay-1", PermissionClass::ProcessControl, false);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::UnvalidatedManifest { .. })));
    }

    #[test]
    fn envelopes_process_control_reason_mentions_ceiling() {
        let decision = Decision::BayGated {
            ceiling: PermissionClass::ProcessControl,
        };
        let reason = decision.reason().expect("bay_gated always carries a reason");
        assert!(reason.contains("process_control"));
    }

    #[test]
    fn envelopes_process_control_refused_reason_mentions_bay_id() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "ghost-bay", PermissionClass::ProcessControl, "restart");
        let decision = decide(&intent, &store, None, None);
        let reason = decision.reason().expect("refused always carries a reason");
        assert!(reason.contains("ghost-bay"));
    }

    #[test]
    fn envelopes_process_control_at_watcher_bay_is_refused_by_watcher_law_before_envelope_check() {
        // No bay row registered for WATCHER_BAY_ID at all -- if the
        // envelope check ran first this would be UnknownBay, not
        // WatcherMutationAttempt. Proves law 1 runs unconditionally first.
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::ProcessControl, "restart");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    }

    #[test]
    fn envelopes_process_control_permitted_when_ceiling_exactly_process_control() {
        let store = store_with_bay("bay-1", PermissionClass::ProcessControl, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        assert!(matches!(decide(&intent, &store, None, None), Decision::BayGated { .. }));
    }

    #[test]
    fn envelopes_process_control_refused_when_ceiling_is_local_write() {
        let store = store_with_bay("bay-1", PermissionClass::LocalWrite, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
    }

    #[test]
    fn envelopes_process_control_permitted_when_ceiling_is_external_write() {
        let store = store_with_bay("bay-1", PermissionClass::ExternalWrite, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        assert!(matches!(decide(&intent, &store, None, None), Decision::BayGated { .. }));
    }

    #[test]
    fn envelopes_process_control_permitted_when_ceiling_is_armed() {
        let store = store_with_bay("bay-1", PermissionClass::Armed, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        assert!(matches!(decide(&intent, &store, None, None), Decision::BayGated { .. }));
    }

    #[test]
    fn envelopes_process_control_permitted_when_ceiling_is_evolution_apply() {
        let store = store_with_bay("bay-1", PermissionClass::EvolutionApply, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        assert!(matches!(decide(&intent, &store, None, None), Decision::BayGated { .. }));
    }

    #[test]
    fn envelopes_multiple_bays_are_independently_gated() {
        let store = BlackboardStore::new();
        store.upsert_bay(bay("read-only-bay", PermissionClass::Read, true));
        store.upsert_bay(bay("process-bay", PermissionClass::ProcessControl, true));
        let refused = decide(
            &CommandIntent::new("a", "read-only-bay", PermissionClass::ProcessControl, "restart"),
            &store,
            None,
            None,
        );
        let permitted = decide(
            &CommandIntent::new("a", "process-bay", PermissionClass::ProcessControl, "restart"),
            &store,
            None,
            None,
        );
        assert!(matches!(refused, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
        assert!(matches!(permitted, Decision::BayGated { .. }));
    }

    // ---- external_write / armed: arming-gated ------------------------------

    #[test]
    fn envelopes_external_write_refused_when_lease_absent() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
    }

    #[test]
    fn envelopes_external_write_refused_when_lease_state_unset() {
        let unset = lease("unset", Some("factory.authorize.loomlattice-habitat"));
        let proof = ArmedExternalWrite::from_claims_lease(&unset);
        assert!(proof.is_none());
    }

    #[test]
    fn envelopes_external_write_refused_when_armed_state_but_missing_arming_key() {
        let malformed = lease("armed", None);
        let proof = ArmedExternalWrite::from_claims_lease(&malformed);
        assert!(proof.is_none(), "an armed state with no recorded key must fail closed");
    }

    #[test]
    fn envelopes_external_write_permitted_when_lease_armed_with_key() {
        let store = BlackboardStore::new();
        let armed = lease("armed", Some("factory.authorize.loomlattice-habitat"));
        let proof = ArmedExternalWrite::from_claims_lease(&armed).expect("armed with key resolves");
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
        let decision = decide(&intent, &store, Some(&proof), None);
        assert_eq!(
            decision,
            Decision::ArmingGated {
                arming_key: "factory.authorize.loomlattice-habitat".to_string()
            }
        );
    }

    #[test]
    fn envelopes_external_write_permitted_reason_mentions_arming_key() {
        let decision = Decision::ArmingGated {
            arming_key: "factory.authorize.demo".to_string(),
        };
        let reason = decision.reason().expect("arming_gated always carries a reason");
        assert!(reason.contains("factory.authorize.demo"));
    }

    #[test]
    fn envelopes_external_write_at_watcher_bay_is_refused_even_with_armed_lease() {
        let store = BlackboardStore::new();
        let armed = lease("armed", Some("factory.authorize.loomlattice-habitat"));
        let proof = ArmedExternalWrite::from_claims_lease(&armed).expect("armed with key resolves");
        let intent = CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::ExternalWrite, "publish");
        let decision = decide(&intent, &store, Some(&proof), None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    }

    #[test]
    fn envelopes_external_write_refused_reason_mentions_unarmed() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ExternalWrite, "publish");
        let decision = decide(&intent, &store, None, None);
        let reason = decision.reason().expect("refused always carries a reason");
        assert!(reason.contains("does not exist unarmed"));
    }

    // ---- armed: reuses the arming-gated path -------------------------------

    #[test]
    fn envelopes_armed_class_follows_same_arming_gate_as_external_write() {
        let store = BlackboardStore::new();
        let armed = lease("armed", Some("factory.authorize.demo"));
        let proof = ArmedExternalWrite::from_claims_lease(&armed).expect("resolves");
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::Armed, "swap");
        let decision = decide(&intent, &store, Some(&proof), None);
        assert!(matches!(decision, Decision::ArmingGated { .. }));
    }

    #[test]
    fn envelopes_armed_class_refused_when_unarmed() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::Armed, "swap");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::Unarmed { .. })));
    }

    // ---- evolution_apply: receipt + eval + human ---------------------------

    #[test]
    fn envelopes_evolution_apply_refused_when_bundle_absent() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let decision = decide(&intent, &store, None, None);
        assert_eq!(decision, Decision::Refused(RefusalReason::EvolutionRequirementsMissing));
    }

    #[test]
    fn envelopes_evolution_apply_permitted_when_bundle_present() {
        let store = BlackboardStore::new();
        let receipt = evolution_receipt(PermissionClass::EvolutionApply, "pass");
        let bundle = EvolutionApplyBundle::from_receipt_row(&receipt, "luke@0.a").expect("valid bundle");
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::EvolutionApply, "apply patch");
        let decision = decide(&intent, &store, None, Some(&bundle));
        assert_eq!(
            decision,
            Decision::EvolutionApply {
                receipt_id: "receipt-1".to_string(),
                human_approver: "luke@0.a".to_string(),
            }
        );
    }

    #[test]
    fn envelopes_evolution_apply_reason_mentions_receipt_and_human() {
        let decision = Decision::EvolutionApply {
            receipt_id: "receipt-9".to_string(),
            human_approver: "reviewer".to_string(),
        };
        let reason = decision.reason().expect("evolution_apply always carries a reason");
        assert!(reason.contains("receipt-9"));
        assert!(reason.contains("reviewer"));
    }

    #[test]
    fn envelopes_evolution_apply_at_watcher_bay_is_refused_even_with_bundle() {
        let store = BlackboardStore::new();
        let receipt = evolution_receipt(PermissionClass::EvolutionApply, "pass");
        let bundle = EvolutionApplyBundle::from_receipt_row(&receipt, "luke@0.a").expect("valid bundle");
        let intent = CommandIntent::new("a", WATCHER_BAY_ID, PermissionClass::EvolutionApply, "apply patch");
        let decision = decide(&intent, &store, None, Some(&bundle));
        assert!(matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })));
    }

    #[test]
    fn envelopes_evolution_bundle_construction_rejects_blank_human_approver() {
        let receipt = evolution_receipt(PermissionClass::EvolutionApply, "pass");
        let err = EvolutionApplyBundle::from_receipt_row(&receipt, "   ").expect_err("blank must fail");
        assert_eq!(err, EnvelopeError::BlankHumanApprover);
    }

    #[test]
    fn envelopes_evolution_bundle_construction_rejects_non_evolution_apply_receipt() {
        let receipt = evolution_receipt(PermissionClass::LocalWrite, "pass");
        let err = EvolutionApplyBundle::from_receipt_row(&receipt, "luke@0.a").expect_err("must fail");
        assert!(matches!(err, EnvelopeError::ReceiptNotEvolutionApply { .. }));
    }

    #[test]
    fn envelopes_evolution_bundle_construction_rejects_non_green_verdict() {
        let receipt = evolution_receipt(PermissionClass::EvolutionApply, "partial");
        let err = EvolutionApplyBundle::from_receipt_row(&receipt, "luke@0.a").expect_err("must fail");
        assert!(matches!(err, EnvelopeError::EvalNotGreen { .. }));
    }

    #[test]
    fn envelopes_evolution_bundle_construction_accepts_valid_receipt() {
        let receipt = evolution_receipt(PermissionClass::EvolutionApply, "pass");
        let bundle = EvolutionApplyBundle::from_receipt_row(&receipt, "luke@0.a").expect("valid bundle");
        assert_eq!(bundle.receipt_id(), "receipt-1");
        assert_eq!(bundle.human_approver(), "luke@0.a");
    }

    // ---- ArmedExternalWrite token -------------------------------------------

    #[test]
    fn envelopes_armed_external_write_from_claims_lease_none_when_unset() {
        let row = lease("unset", Some("factory.authorize.demo"));
        assert!(ArmedExternalWrite::from_claims_lease(&row).is_none());
    }

    #[test]
    fn envelopes_armed_external_write_from_claims_lease_none_when_key_missing() {
        let row = lease("armed", None);
        assert!(ArmedExternalWrite::from_claims_lease(&row).is_none());
    }

    #[test]
    fn envelopes_armed_external_write_from_claims_lease_some_when_armed_with_key() {
        let row = lease("armed", Some("factory.authorize.demo"));
        assert!(ArmedExternalWrite::from_claims_lease(&row).is_some());
    }

    #[test]
    fn envelopes_armed_external_write_accessors_expose_lease_id_and_key() {
        let row = lease("armed", Some("factory.authorize.demo"));
        let token = ArmedExternalWrite::from_claims_lease(&row).expect("resolves");
        assert_eq!(token.lease_id(), "lease-1");
        assert_eq!(token.arming_key(), "factory.authorize.demo");
    }

    // ---- Watcher law: exhaustive over non-read classes ---------------------

    #[test]
    fn envelopes_watcher_mutation_attempt_is_refused_for_every_non_read_class() {
        let store = BlackboardStore::new();
        let classes = [
            PermissionClass::LocalWrite,
            PermissionClass::ProcessControl,
            PermissionClass::ExternalWrite,
            PermissionClass::Armed,
            PermissionClass::EvolutionApply,
        ];
        for class in classes {
            let intent = CommandIntent::new("attacker", WATCHER_BAY_ID, class, "mutate");
            let decision = decide(&intent, &store, None, None);
            assert!(
                matches!(decision, Decision::Refused(RefusalReason::WatcherMutationAttempt { .. })),
                "class {class} must be refused at the Watcher bay"
            );
        }
    }

    #[test]
    fn envelopes_watcher_read_is_not_refused() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("watcher-loom", WATCHER_BAY_ID, PermissionClass::Read, "observe");
        assert_eq!(decide(&intent, &store, None, None), Decision::Auto);
    }

    // ---- Decision / RefusalReason wire strings + reasons -------------------

    #[test]
    fn envelopes_decision_wire_str_matches_schema_strings() {
        assert_eq!(Decision::Auto.wire_str(), "auto");
        assert_eq!(Decision::Policy.wire_str(), "policy");
        assert_eq!(
            Decision::BayGated {
                ceiling: PermissionClass::Read
            }
            .wire_str(),
            "bay_gated"
        );
        assert_eq!(
            Decision::ArmingGated {
                arming_key: "k".to_string()
            }
            .wire_str(),
            "arming_gated"
        );
        assert_eq!(
            Decision::EvolutionApply {
                receipt_id: "r".to_string(),
                human_approver: "h".to_string()
            }
            .wire_str(),
            "evolution_apply"
        );
        assert_eq!(
            Decision::Refused(RefusalReason::EvolutionRequirementsMissing).wire_str(),
            "refused"
        );
    }

    #[test]
    fn envelopes_refusal_reason_describe_is_never_empty() {
        let reasons = [
            RefusalReason::UnknownBay {
                bay_id: "b".to_string(),
            },
            RefusalReason::UnvalidatedManifest {
                bay_id: "b".to_string(),
            },
            RefusalReason::WatcherMutationAttempt {
                bay_id: "b".to_string(),
                permission_class: PermissionClass::LocalWrite,
            },
            RefusalReason::EnvelopeExceeded {
                bay_id: "b".to_string(),
                requested: PermissionClass::ProcessControl,
                ceiling: PermissionClass::Read,
            },
            RefusalReason::Unarmed {
                permission_class: PermissionClass::ExternalWrite,
            },
            RefusalReason::EvolutionRequirementsMissing,
        ];
        for reason in reasons {
            assert!(!reason.describe().is_empty());
        }
    }

    #[test]
    fn envelopes_decision_reason_is_some_for_every_non_auto_variant() {
        let decisions = [
            Decision::Policy,
            Decision::BayGated {
                ceiling: PermissionClass::Read,
            },
            Decision::ArmingGated {
                arming_key: "k".to_string(),
            },
            Decision::EvolutionApply {
                receipt_id: "r".to_string(),
                human_approver: "h".to_string(),
            },
            Decision::Refused(RefusalReason::EvolutionRequirementsMissing),
        ];
        for decision in decisions {
            assert!(decision.reason().is_some());
        }
    }

    // ---- BayEnvelopeSource impl for BlackboardStore ------------------------

    #[test]
    fn envelopes_blackboard_store_implements_bay_envelope_source_via_get_bay() {
        let store = store_with_bay("bay-1", PermissionClass::LocalWrite, true);
        let resolved = BayEnvelopeSource::resolve_bay(&store, "bay-1");
        assert_eq!(resolved, Some(bay("bay-1", PermissionClass::LocalWrite, true)));
    }

    #[test]
    fn envelopes_blackboard_store_resolves_none_for_a_bay_never_upserted() {
        let store = BlackboardStore::new();
        assert_eq!(BayEnvelopeSource::resolve_bay(&store, "never-there"), None);
    }

    // ---- EnvelopeError --------------------------------------------------------

    #[test]
    fn envelopes_envelope_error_display_messages_are_non_empty() {
        let variants = [
            EnvelopeError::BlankHumanApprover,
            EnvelopeError::ReceiptNotEvolutionApply {
                receipt_id: "r".to_string(),
                actual: PermissionClass::Read,
            },
            EnvelopeError::EvalNotGreen {
                receipt_id: "r".to_string(),
                verdict: "fail".to_string(),
            },
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn envelopes_envelope_error_is_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&EnvelopeError::BlankHumanApprover);
    }

    // ---- caller-supplied envelope is never trusted (attack case) ----------

    #[test]
    fn envelopes_decide_ignores_a_forged_bay_row_not_reachable_through_the_authoritative_source() {
        // An attacker holds a forged BayRow claiming ExternalWrite for
        // "bay-1" -- but `decide` has no parameter that accepts a BayRow
        // directly; the only channel is `BayEnvelopeSource::resolve_bay`,
        // and the authoritative source here is seeded with the real,
        // lower-ceiling row. The forged value is never consulted.
        let forged = bay("bay-1", PermissionClass::ExternalWrite, true);
        let store = store_with_bay("bay-1", PermissionClass::Read, true);
        let intent = CommandIntent::new("attacker", "bay-1", PermissionClass::ProcessControl, "escalate");
        let decision = decide(&intent, &store, None, None);
        assert!(matches!(decision, Decision::Refused(RefusalReason::EnvelopeExceeded { .. })));
        assert_ne!(forged.permission_envelope, PermissionClass::Read, "the forged row is never used to decide");
    }

    #[test]
    fn envelopes_unknown_bay_is_never_auto_registered_from_a_process_control_attempt() {
        let store = BlackboardStore::new();
        let intent = CommandIntent::new("attacker", "self-registered-bay", PermissionClass::ProcessControl, "seed");
        let _ = decide(&intent, &store, None, None);
        // The attempt must not have caused the unknown bay to spring into
        // existence in the authoritative registry.
        assert_eq!(BayEnvelopeSource::resolve_bay(&store, "self-registered-bay"), None);
    }

    // ---- purity / determinism ------------------------------------------------

    #[test]
    fn envelopes_decide_is_pure_given_same_inputs_twice() {
        let store = store_with_bay("bay-1", PermissionClass::ProcessControl, true);
        let intent = CommandIntent::new("a", "bay-1", PermissionClass::ProcessControl, "restart");
        let first = decide(&intent, &store, None, None);
        let second = decide(&intent, &store, None, None);
        assert_eq!(first, second);
    }
}
