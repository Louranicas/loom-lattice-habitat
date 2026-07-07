//! T4.5 — consent, envelopes, arming: admission enforcement
//! (`specs/COMMS_COORDINATION.md` §6, GATE-LL-4 hermetic criterion #5).
//!
//! [`envelope`] is the pure command-admission classifier
//! (`envelope::decide`) plus the typed proofs/errors it consumes
//! (`envelope::ArmedExternalWrite`, `envelope::EvolutionApplyBundle`,
//! [`envelope::CommandIntent`], [`envelope::Decision`],
//! [`envelope::RefusalReason`]). [`audit`] is the production entry point
//! ([`audit::admit`]) that calls `envelope::decide` and unconditionally
//! persists the resulting `crate::blackboard::schema::ConsentAuditRow` —
//! see each submodule's own docs for the full law set. Both read
//! `crate::blackboard::schema::{BayRow, ClaimsLeaseRow, ReceiptRow,
//! ConsentAuditRow}` (frozen, T4.1) and `ll_core::PermissionClass`
//! read-only — this module mints no new permission-class enum of its own
//! (D4: reuse, never fork, the existing typed enum).
//!
//! # ARMING LAW (binding, every fiber)
//!
//! `factory.authorize.*` keys are READ-never-write. No code path this
//! module's fibers write may create, insert, or update arming state; the
//! blackboard's `claims_leases`/`consent_audit` tables mirror arming READS
//! only.
//!
//! # PUBLIC-SURFACE SEAL (P4 HIGH-1 / HIGH-A / HIGH-B, closed)
//!
//! [`admit`] is the **only public production chokepoint** for command
//! admission, and it accepts **no caller-supplied authority object at
//! all** — only the authoritative `crate::blackboard::BlackboardStore`,
//! `audit::DecisionIdMinter`, the request `envelope::CommandIntent` (which
//! itself carries no authority — law 4), and three bare identifier strings
//! (`arming_lease_id`, `evolution_receipt_id`, `human_approver`). Every one
//! of these three sub-systems was, in a prior revision, reachable by a
//! caller-constructed value instead of a store-resolved one, and every one
//! has since been closed the same way — narrow the production chokepoint
//! to identifiers only, then seal the type that used to let a caller skip
//! the lookup:
//!
//! - **HIGH-1 (arming):** `envelope::decide` and `envelope::ArmedExternalWrite`
//!   are `pub(crate)` and not re-exported here (see `envelope`'s own module
//!   doc, law 2). A prior revision left both `pub`, which let an in-process
//!   caller forge a `crate::blackboard::schema::ClaimsLeaseRow` claiming
//!   `"armed"`, turn it into an `ArmedExternalWrite` via
//!   `from_claims_lease` directly, and hand it to `decide` — reaching
//!   `Decision::ArmingGated` while completely bypassing [`admit`]'s
//!   authoritative-store lookup and its mandatory audit write.
//! - **HIGH-A (bay envelope):** `envelope::BayEnvelopeSource` is `pub(crate)`
//!   and not re-exported here (see `envelope`'s own module doc, law 4). A
//!   prior revision left it `pub` and [`admit`] generic over a
//!   caller-supplied `&impl BayEnvelopeSource`, which let an external crate
//!   implement the trait to resolve a forged, fully permissive
//!   `crate::blackboard::schema::BayRow` for any bay id and reach
//!   `Decision::BayGated` at whatever ceiling the forge claimed. [`admit`]
//!   no longer takes a resolver parameter at all — it always resolves the
//!   bay envelope through the `store` it was already given.
//! - **HIGH-B (evolution bundle):** `envelope::EvolutionApplyBundle` and its
//!   `from_receipt_row` constructor are `pub(crate)` and not re-exported
//!   here (see `envelope`'s own module doc, law 5). A prior revision left
//!   both `pub`, which let an external crate hand-build a
//!   `crate::blackboard::schema::ReceiptRow` claiming `evolution_apply` +
//!   `pass`, turn it into a bundle directly, and hand it to [`admit`] —
//!   reaching `Decision::EvolutionApply` with no receipt ever actually
//!   sealed into the store's `receipts` chain. [`admit`] now takes
//!   `evolution_receipt_id: Option<&str>` instead of a bundle and resolves
//!   the actual row via `crate::blackboard::BlackboardStore::get_receipt`.
//!
//! Nothing else in this crate's public API can produce a
//! `Decision::ArmingGated`, `Decision::BayGated`, or
//! `Decision::EvolutionApply` from outside this module — every one of
//! those three decisions is now reachable *only* by [`admit`] resolving an
//! identifier against the authoritative store.

pub mod audit;
pub mod envelope;

pub use audit::{admit, DecisionIdMinter};
pub use envelope::{CommandIntent, Decision, EnvelopeError, RefusalReason, WATCHER_BAY_ID};
