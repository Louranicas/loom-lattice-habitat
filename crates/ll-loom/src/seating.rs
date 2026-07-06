//! `Seat` + `seat`/`reseat` (T2.2) — the Loom Engine's bay-seating layer.
//!
//! A [`Seat`] binds a validated [`crate::LoomContract`] to a specific bay:
//! [`seat`] performs the `Drafted -> Seated` lifecycle transition
//! ([`crate::lifecycle::LoomState`]) while checking the seat-time envelope
//! invariant (`loom envelope <= bay envelope`, using [`crate::LoomEnvelope`]'s
//! `Read < LocalWrite < ProcessControl` [`Ord`]) and minting a
//! `"seat.create"` [`ll_core::LatticeReceipt`] into the caller's
//! [`ll_core::ReceiptChain`]. [`reseat`] moves an already-seated loom to a
//! different bay through the `-> Reseating -> Seated` waypoint, preserving
//! the loom's identity (`loom_id`/`seat_id`), its memory-continuity handle,
//! and its receipt history (the new `"seat.reseat"` receipt is appended to
//! the *same* chain and explicitly links back to the seat's prior receipt,
//! rather than starting a new chain).
//!
//! ## Boundary
//!
//! Per `ARCHITECTURE_CRATES.md` §1-2, `ll-loom` must not depend on `ll-cli`.
//! A bay's permission ceiling (`ll_cli::bay::PermissionEnvelope`) is mapped
//! by the caller (daemon/CLI) to a [`crate::LoomEnvelope`] value and passed
//! into [`seat`]/[`reseat`] as a plain parameter — this module never
//! constructs or inspects a bay manifest itself.

use ll_core::{
    BayId, Evidence, LatticeReceipt, LoomId, PermissionClass, ReceiptChain, ReceiptId, SeatId,
    Verdict,
};

use crate::contract::{ContractError, LoomContract, LoomEnvelope};
use crate::lifecycle::{LifecycleError, LoomState};

/// The caller-supplied placement + provenance facts a [`seat`] call needs
/// beyond the contract/bay-envelope/chain it already takes: which bay and
/// seat slot the caller placed this loom into, its memory-continuity
/// handle, and who/when performed the action (recorded on the minted
/// receipt). Bundled into one type rather than five separate parameters —
/// see [`SeatPlacement::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatPlacement {
    /// The bay this loom is being seated into.
    pub bay_id: BayId,
    /// The seat identifier within that bay.
    pub seat_id: SeatId,
    /// An opaque handle to this loom's persisted memory continuity (a
    /// content hash, snapshot id, or similar reference `ll-loom` does not
    /// interpret — it is carried forward unchanged by [`reseat`] as proof
    /// that reseating never discards memory). Must be non-blank.
    pub memory_token: String,
    /// Who/what performed this seating action (the minted receipt's
    /// `actor`).
    pub actor: String,
    /// An RFC 3339 UTC timestamp for the minted receipt's `ts` field.
    pub ts: String,
}

impl SeatPlacement {
    /// Builds a new `SeatPlacement`.
    #[must_use]
    pub fn new(
        bay_id: BayId,
        seat_id: SeatId,
        memory_token: impl Into<String>,
        actor: impl Into<String>,
        ts: impl Into<String>,
    ) -> Self {
        Self {
            bay_id,
            seat_id,
            memory_token: memory_token.into(),
            actor: actor.into(),
            ts: ts.into(),
        }
    }
}

/// A loom seated into a bay: its identity, the bay it currently occupies,
/// its permission envelope, its lifecycle state, and enough bookkeeping
/// (`memory_token`/`last_receipt_id`) to prove [`reseat`] preserves
/// identity, memory, and receipt history across a bay move.
///
/// Constructible only via [`seat`]/[`reseat`] (fields are private) so every
/// `Seat` in existence has passed the seat-time envelope check and carries a
/// receipt trail.
// `seat_id` stutters against the struct's own name (`clippy::struct_field_names`);
// kept verbatim because the T2.2 architect contract names this exact field
// `seat_id` on `Seat`, and the field is private (reached only via the
// `seat_id()` accessor below), so the stutter never appears in call sites.
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    loom_id: LoomId,
    bay_id: BayId,
    seat_id: SeatId,
    envelope: LoomEnvelope,
    memory_token: String,
    state: LoomState,
    last_receipt_id: ReceiptId,
}

impl Seat {
    /// This seat's loom identity (preserved unchanged across [`reseat`]).
    #[must_use]
    pub fn loom_id(&self) -> &LoomId {
        &self.loom_id
    }

    /// The bay this seat currently occupies (updated by [`reseat`]).
    #[must_use]
    pub fn bay_id(&self) -> &BayId {
        &self.bay_id
    }

    /// This seat's own identifier (preserved unchanged across [`reseat`]).
    #[must_use]
    pub fn seat_id(&self) -> &SeatId {
        &self.seat_id
    }

    /// This loom's fixed permission-envelope ceiling (preserved unchanged
    /// across [`reseat`] — the loom's contract does not change just because
    /// its bay does).
    #[must_use]
    pub fn envelope(&self) -> LoomEnvelope {
        self.envelope
    }

    /// This seat's memory-continuity handle (preserved unchanged across
    /// [`reseat`]).
    #[must_use]
    pub fn memory_token(&self) -> &str {
        &self.memory_token
    }

    /// This seat's current [`LoomState`].
    #[must_use]
    pub fn state(&self) -> LoomState {
        self.state
    }

    /// The [`ll_core::ReceiptId`] of the most recent receipt minted for this
    /// seat (updated by [`reseat`]; the prior chain of receipts is never
    /// discarded, only extended — see the module docs).
    #[must_use]
    pub fn last_receipt_id(&self) -> &ReceiptId {
        &self.last_receipt_id
    }
}

/// The single error type [`seat`]/[`reseat`] return.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeatError {
    /// The loom's [`LoomEnvelope`] exceeds the bay's, per `LoomEnvelope`'s
    /// `Read < LocalWrite < ProcessControl` [`Ord`].
    #[error("loom envelope '{loom}' exceeds bay envelope '{bay}'")]
    EnvelopeExceedsBay {
        /// The loom's own envelope.
        loom: LoomEnvelope,
        /// The bay's envelope ceiling.
        bay: LoomEnvelope,
    },
    /// The contract failed [`LoomContract::validate`] at seat time.
    #[error("seat-time contract validation failed: {0}")]
    InvalidContract(ContractError),
    /// `memory_token` was blank or whitespace-only.
    #[error("memory_token must not be blank")]
    BlankMemoryToken,
    /// The seat's current [`LoomState`] cannot legally reach the state this
    /// operation requires (`seat` requires `Drafted -> Seated`; `reseat`
    /// requires the existing seat's state to legally reach
    /// [`LoomState::Reseating`] and then [`LoomState::Seated`]).
    #[error("illegal lifecycle transition: {0}")]
    IllegalLifecycleTransition(LifecycleError),
    /// Minting or appending the operation's [`ll_core::LatticeReceipt`]
    /// failed.
    #[error("receipt chain error: {0}")]
    Receipt(ll_core::CoreError),
}

/// Seats `contract` into a bay: checks `contract.envelope <= bay_envelope`,
/// performs the `Drafted -> Seated` lifecycle transition, and mints a
/// `"seat.create"` receipt into `chain`.
///
/// # Errors
///
/// Returns [`SeatError::InvalidContract`] if `contract` fails
/// [`LoomContract::validate`], [`SeatError::EnvelopeExceedsBay`] if
/// `contract.envelope > bay_envelope`, [`SeatError::BlankMemoryToken`] if
/// `placement.memory_token` is blank, or [`SeatError::Receipt`] if minting
/// or appending the seat receipt fails.
pub fn seat(
    contract: &LoomContract,
    bay_envelope: LoomEnvelope,
    chain: &mut ReceiptChain,
    placement: SeatPlacement,
) -> Result<Seat, SeatError> {
    contract.validate().map_err(SeatError::InvalidContract)?;
    if contract.envelope > bay_envelope {
        return Err(SeatError::EnvelopeExceedsBay {
            loom: contract.envelope,
            bay: bay_envelope,
        });
    }
    if placement.memory_token.trim().is_empty() {
        return Err(SeatError::BlankMemoryToken);
    }
    // Drafted -> Seated is the FSM's only entry edge for a brand-new seat;
    // routed through `transition` (rather than asserted directly) so a
    // future amendment that ever removed this edge would surface here as a
    // real `SeatError`, not silently skip the check.
    let state = LoomState::Drafted
        .transition(LoomState::Seated)
        .map_err(SeatError::IllegalLifecycleTransition)?;

    let loom_id = LoomId::new(contract.identity.loom_id.as_str()).map_err(SeatError::Receipt)?;

    let receipt_id =
        ReceiptId::new(format!("seat-{:04}", chain.len())).map_err(SeatError::Receipt)?;
    let last_receipt_id = receipt_id.clone();
    let evidence = vec![
        Evidence::new("loom_id", loom_id.as_str()),
        Evidence::new("bay_id", placement.bay_id.as_str()),
        Evidence::new("envelope", contract.envelope.as_str()),
    ];
    let receipt = LatticeReceipt::new(
        receipt_id,
        placement.ts,
        placement.actor,
        "seat.create",
        PermissionClass::ProcessControl,
        Verdict::Pass,
        evidence,
    )
    .map_err(SeatError::Receipt)?
    .with_bay_id(placement.bay_id.clone())
    .with_loom_id(loom_id.clone())
    .with_seat_id(placement.seat_id.clone());
    chain.append(receipt).map_err(SeatError::Receipt)?;

    Ok(Seat {
        loom_id,
        bay_id: placement.bay_id,
        seat_id: placement.seat_id,
        envelope: contract.envelope,
        memory_token: placement.memory_token,
        state,
        last_receipt_id,
    })
}

/// Moves `existing` to `new_bay`, preserving its `loom_id`, `seat_id`,
/// `envelope`, and `memory_token` unchanged, and appending a `"seat.reseat"`
/// receipt to `chain` that links back to `existing`'s prior receipt (the
/// full receipt history is preserved — nothing is reset or discarded).
///
/// Only a seat whose current [`LoomState`] can legally reach
/// [`LoomState::Reseating`] (i.e. [`LoomState::Seated`],
/// [`LoomState::Waiting`], or [`LoomState::Scored`] — see
/// [`LoomState::can_transition_to`]) may be reseated; an actively
/// [`LoomState::Running`] loom must yield or finish first.
///
/// # Errors
///
/// Returns [`SeatError::EnvelopeExceedsBay`] if `existing.envelope() >
/// new_bay_envelope`, [`SeatError::IllegalLifecycleTransition`] if
/// `existing.state()` cannot legally reach [`LoomState::Reseating`], or
/// [`SeatError::Receipt`] if minting or appending the reseat receipt fails.
pub fn reseat(
    existing: &Seat,
    new_bay: BayId,
    new_bay_envelope: LoomEnvelope,
    chain: &mut ReceiptChain,
    actor: impl Into<String>,
    ts: impl Into<String>,
) -> Result<Seat, SeatError> {
    if existing.envelope > new_bay_envelope {
        return Err(SeatError::EnvelopeExceedsBay {
            loom: existing.envelope,
            bay: new_bay_envelope,
        });
    }
    let mid = existing
        .state
        .transition(LoomState::Reseating)
        .map_err(SeatError::IllegalLifecycleTransition)?;
    let landed = mid
        .transition(LoomState::Seated)
        .map_err(SeatError::IllegalLifecycleTransition)?;

    let receipt_id =
        ReceiptId::new(format!("reseat-{:04}", chain.len())).map_err(SeatError::Receipt)?;
    let last_receipt_id = receipt_id.clone();
    let evidence = vec![
        Evidence::new("loom_id", existing.loom_id.as_str()),
        Evidence::new("from_bay_id", existing.bay_id.as_str()),
        Evidence::new("to_bay_id", new_bay.as_str()),
        Evidence::new("envelope", existing.envelope.as_str()),
    ];
    let receipt = LatticeReceipt::new(
        receipt_id,
        ts,
        actor,
        "seat.reseat",
        PermissionClass::ProcessControl,
        Verdict::Pass,
        evidence,
    )
    .map_err(SeatError::Receipt)?
    .with_links(vec![existing.last_receipt_id.as_str().to_string()])
    .with_bay_id(new_bay.clone())
    .with_loom_id(existing.loom_id.clone())
    .with_seat_id(existing.seat_id.clone());
    chain.append(receipt).map_err(SeatError::Receipt)?;

    Ok(Seat {
        loom_id: existing.loom_id.clone(),
        bay_id: new_bay,
        seat_id: existing.seat_id.clone(),
        envelope: existing.envelope,
        memory_token: existing.memory_token.clone(),
        state: landed,
        last_receipt_id,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_oneof, Just, Strategy};
    use proptest::proptest;

    use super::{reseat, seat, Seat, SeatError, SeatPlacement};
    use crate::contract::{
        CapabilityFloor, LoomContract, LoomEnvelope, LoomIdentity, LoomType, ProofFloor,
    };
    use crate::lifecycle::LoomState;
    use ll_core::{BayId, ReceiptChain, SeatId};

    const TS: &str = "2026-07-06T12:00:00Z";

    fn contract_with_envelope(envelope: LoomEnvelope) -> LoomContract {
        LoomContract::new(
            "0.1.0",
            LoomIdentity::new(
                "loom-042",
                LoomType::SequentialStage,
                "ll-genesis",
                "claude-agent-orchestrator",
            ),
            "a".repeat(64),
            CapabilityFloor::T1,
            ProofFloor::P2Behavioral,
            envelope,
            vec![],
        )
        .expect("valid contract")
    }

    fn placement() -> SeatPlacement {
        SeatPlacement::new(
            BayId::new("bay-command").expect("valid"),
            SeatId::new("seat-1").expect("valid"),
            "memory-token-abc123",
            "tester",
            TS,
        )
    }

    fn new_chain() -> ReceiptChain {
        // A large checkpoint interval keeps every test's receipt count math
        // simple: no Merkle-anchor receipt is minted mid-test.
        ReceiptChain::new(1_000).expect("valid interval")
    }

    fn seat_ok(envelope: LoomEnvelope, chain: &mut ReceiptChain) -> Seat {
        seat(
            &contract_with_envelope(envelope),
            envelope,
            chain,
            placement(),
        )
        .expect("seat should succeed")
    }

    /// Rebuilds `seat` with a different lifecycle state for reseat-legality
    /// tests. Legal only because `tests` is a child module of `seating` and
    /// so may see `Seat`'s private fields directly.
    fn with_state(seat: &Seat, state: LoomState) -> Seat {
        Seat {
            state,
            ..seat.clone()
        }
    }

    fn any_envelope() -> impl Strategy<Value = LoomEnvelope> {
        prop_oneof![
            Just(LoomEnvelope::Read),
            Just(LoomEnvelope::LocalWrite),
            Just(LoomEnvelope::ProcessControl),
        ]
    }

    fn any_state() -> impl Strategy<Value = LoomState> {
        prop_oneof![
            Just(LoomState::Drafted),
            Just(LoomState::Seated),
            Just(LoomState::Running),
            Just(LoomState::Waiting),
            Just(LoomState::Scored),
            Just(LoomState::Metabolized),
            Just(LoomState::Reseating),
            Just(LoomState::Retired),
        ]
    }

    // ---- seat(): envelope invariant --------------------------------------

    #[test]
    fn seat_succeeds_when_envelopes_are_equal_read() {
        let mut chain = new_chain();
        assert!(seat(
            &contract_with_envelope(LoomEnvelope::Read),
            LoomEnvelope::Read,
            &mut chain,
            placement()
        )
        .is_ok());
    }

    #[test]
    fn seat_succeeds_when_envelopes_are_equal_local_write() {
        let mut chain = new_chain();
        assert!(seat(
            &contract_with_envelope(LoomEnvelope::LocalWrite),
            LoomEnvelope::LocalWrite,
            &mut chain,
            placement()
        )
        .is_ok());
    }

    #[test]
    fn seat_succeeds_when_envelopes_are_equal_process_control() {
        let mut chain = new_chain();
        assert!(seat(
            &contract_with_envelope(LoomEnvelope::ProcessControl),
            LoomEnvelope::ProcessControl,
            &mut chain,
            placement()
        )
        .is_ok());
    }

    #[test]
    fn seat_succeeds_when_loom_envelope_below_bay_read_local_write() {
        let mut chain = new_chain();
        assert!(seat(
            &contract_with_envelope(LoomEnvelope::Read),
            LoomEnvelope::LocalWrite,
            &mut chain,
            placement()
        )
        .is_ok());
    }

    #[test]
    fn seat_succeeds_when_loom_envelope_below_bay_read_process_control() {
        let mut chain = new_chain();
        assert!(seat(
            &contract_with_envelope(LoomEnvelope::Read),
            LoomEnvelope::ProcessControl,
            &mut chain,
            placement()
        )
        .is_ok());
    }

    #[test]
    fn seat_succeeds_when_loom_envelope_below_bay_local_write_process_control() {
        let mut chain = new_chain();
        assert!(seat(
            &contract_with_envelope(LoomEnvelope::LocalWrite),
            LoomEnvelope::ProcessControl,
            &mut chain,
            placement()
        )
        .is_ok());
    }

    #[test]
    fn seat_rejects_local_write_loom_into_read_bay() {
        let mut chain = new_chain();
        let err = seat(
            &contract_with_envelope(LoomEnvelope::LocalWrite),
            LoomEnvelope::Read,
            &mut chain,
            placement(),
        )
        .expect_err("must reject");
        assert_eq!(
            err,
            SeatError::EnvelopeExceedsBay {
                loom: LoomEnvelope::LocalWrite,
                bay: LoomEnvelope::Read,
            }
        );
    }

    #[test]
    fn seat_rejects_process_control_loom_into_read_bay() {
        let mut chain = new_chain();
        let err = seat(
            &contract_with_envelope(LoomEnvelope::ProcessControl),
            LoomEnvelope::Read,
            &mut chain,
            placement(),
        )
        .expect_err("must reject");
        assert_eq!(
            err,
            SeatError::EnvelopeExceedsBay {
                loom: LoomEnvelope::ProcessControl,
                bay: LoomEnvelope::Read,
            }
        );
    }

    #[test]
    fn seat_rejects_process_control_loom_into_local_write_bay() {
        let mut chain = new_chain();
        let err = seat(
            &contract_with_envelope(LoomEnvelope::ProcessControl),
            LoomEnvelope::LocalWrite,
            &mut chain,
            placement(),
        )
        .expect_err("must reject");
        assert_eq!(
            err,
            SeatError::EnvelopeExceedsBay {
                loom: LoomEnvelope::ProcessControl,
                bay: LoomEnvelope::LocalWrite,
            }
        );
    }

    #[test]
    fn seat_rejected_chain_stays_empty() {
        let mut chain = new_chain();
        let _ = seat(
            &contract_with_envelope(LoomEnvelope::ProcessControl),
            LoomEnvelope::Read,
            &mut chain,
            placement(),
        );
        assert!(chain.is_empty());
    }

    // ---- seat(): field/state assertions -----------------------------------

    #[test]
    fn seat_sets_state_to_seated() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::LocalWrite, &mut chain);
        assert_eq!(s.state(), LoomState::Seated);
    }

    #[test]
    fn seat_sets_envelope_from_contract() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::ProcessControl, &mut chain);
        assert_eq!(s.envelope(), LoomEnvelope::ProcessControl);
    }

    #[test]
    fn seat_preserves_loom_id_from_contract() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(s.loom_id().as_str(), "loom-042");
    }

    #[test]
    fn seat_preserves_bay_id_from_placement() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(s.bay_id().as_str(), "bay-command");
    }

    #[test]
    fn seat_preserves_seat_id_from_placement() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(s.seat_id().as_str(), "seat-1");
    }

    #[test]
    fn seat_preserves_memory_token_from_placement() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(s.memory_token(), "memory-token-abc123");
    }

    #[test]
    fn seat_rejects_blank_memory_token() {
        let mut chain = new_chain();
        let mut p = placement();
        p.memory_token = "   ".to_string();
        let err = seat(
            &contract_with_envelope(LoomEnvelope::Read),
            LoomEnvelope::Read,
            &mut chain,
            p,
        )
        .expect_err("must reject");
        assert_eq!(err, SeatError::BlankMemoryToken);
    }

    #[test]
    fn seat_rejects_empty_memory_token() {
        let mut chain = new_chain();
        let mut p = placement();
        p.memory_token = String::new();
        let err = seat(
            &contract_with_envelope(LoomEnvelope::Read),
            LoomEnvelope::Read,
            &mut chain,
            p,
        )
        .expect_err("must reject");
        assert_eq!(err, SeatError::BlankMemoryToken);
    }

    #[test]
    fn seat_rejects_tampered_contract_schema() {
        let mut chain = new_chain();
        let mut contract = contract_with_envelope(LoomEnvelope::Read);
        contract.schema = "some.other.schema".to_string();
        let err =
            seat(&contract, LoomEnvelope::Read, &mut chain, placement()).expect_err("must reject");
        assert!(matches!(err, SeatError::InvalidContract(_)));
    }

    // ---- seat(): receipt minting -------------------------------------------

    #[test]
    fn seat_mints_exactly_one_receipt() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn seat_receipt_action_is_seat_create() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(chain.receipts()[0].action, "seat.create");
    }

    #[test]
    fn seat_receipt_has_process_control_permission_class() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(
            chain.receipts()[0].permission_class,
            ll_core::PermissionClass::ProcessControl
        );
    }

    #[test]
    fn seat_receipt_has_pass_verdict() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(chain.receipts()[0].verdict, ll_core::Verdict::Pass);
    }

    #[test]
    fn seat_receipt_carries_bay_loom_seat_ids() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::Read, &mut chain);
        let r = &chain.receipts()[0];
        assert_eq!(
            r.bay_id.as_ref().map(ll_core::BayId::as_str),
            Some("bay-command")
        );
        assert_eq!(
            r.loom_id.as_ref().map(ll_core::LoomId::as_str),
            Some("loom-042")
        );
        assert_eq!(
            r.seat_id.as_ref().map(ll_core::SeatId::as_str),
            Some("seat-1")
        );
    }

    #[test]
    fn seat_receipt_evidence_includes_loom_bay_envelope() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::LocalWrite, &mut chain);
        let kinds: Vec<&str> = chain.receipts()[0]
            .evidence
            .iter()
            .map(|e| e.kind.as_str())
            .collect();
        assert!(kinds.contains(&"loom_id"));
        assert!(kinds.contains(&"bay_id"));
        assert!(kinds.contains(&"envelope"));
    }

    #[test]
    fn seat_last_receipt_id_matches_chain_tail() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        assert_eq!(s.last_receipt_id(), &chain.receipts()[0].id);
    }

    #[test]
    fn seat_chain_verifies_after_seat() {
        let mut chain = new_chain();
        let _ = seat_ok(LoomEnvelope::Read, &mut chain);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn two_seats_in_same_chain_produce_distinct_receipt_ids() {
        let mut chain = new_chain();
        let first = seat_ok(LoomEnvelope::Read, &mut chain);
        let second = seat_ok(LoomEnvelope::LocalWrite, &mut chain);
        assert_ne!(first.last_receipt_id(), second.last_receipt_id());
        assert_eq!(chain.len(), 2);
        assert!(chain.verify_full().is_ok());
    }

    // ---- reseat(): lifecycle-state gate -------------------------------------

    #[test]
    fn reseat_succeeds_from_seated_state() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        assert!(reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS
        )
        .is_ok());
    }

    #[test]
    fn reseat_succeeds_from_waiting_state() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Waiting);
        assert!(reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS
        )
        .is_ok());
    }

    #[test]
    fn reseat_succeeds_from_scored_state() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Scored);
        assert!(reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS
        )
        .is_ok());
    }

    #[test]
    fn reseat_rejects_from_drafted_state() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Drafted);
        let err = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .expect_err("must reject");
        assert!(matches!(err, SeatError::IllegalLifecycleTransition(_)));
    }

    #[test]
    fn reseat_rejects_from_running_state() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Running);
        let err = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .expect_err("must reject");
        assert!(matches!(err, SeatError::IllegalLifecycleTransition(_)));
    }

    #[test]
    fn reseat_rejects_from_metabolized_state() {
        let mut chain = new_chain();
        let s = with_state(
            &seat_ok(LoomEnvelope::Read, &mut chain),
            LoomState::Metabolized,
        );
        let err = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .expect_err("must reject");
        assert!(matches!(err, SeatError::IllegalLifecycleTransition(_)));
    }

    #[test]
    fn reseat_rejects_from_reseating_state() {
        let mut chain = new_chain();
        let s = with_state(
            &seat_ok(LoomEnvelope::Read, &mut chain),
            LoomState::Reseating,
        );
        let err = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .expect_err("must reject");
        assert!(matches!(err, SeatError::IllegalLifecycleTransition(_)));
    }

    #[test]
    fn reseat_rejects_from_retired_state() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Retired);
        let err = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .expect_err("must reject");
        assert!(matches!(err, SeatError::IllegalLifecycleTransition(_)));
    }

    #[test]
    fn rejected_reseat_leaves_chain_length_unchanged() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Running);
        let before = chain.len();
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        );
        assert_eq!(chain.len(), before);
    }

    // ---- reseat(): envelope invariant --------------------------------------

    #[test]
    fn reseat_rejects_when_new_bay_envelope_below_loom_envelope() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::ProcessControl, &mut chain);
        let err = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .expect_err("must reject");
        assert_eq!(
            err,
            SeatError::EnvelopeExceedsBay {
                loom: LoomEnvelope::ProcessControl,
                bay: LoomEnvelope::Read,
            }
        );
    }

    #[test]
    fn reseat_succeeds_when_new_bay_envelope_equals_loom_envelope() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::LocalWrite, &mut chain);
        assert!(reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::LocalWrite,
            &mut chain,
            "tester",
            TS
        )
        .is_ok());
    }

    // ---- reseat(): identity/memory/receipt preservation --------------------

    #[test]
    fn reseat_preserves_loom_id() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(moved.loom_id(), s.loom_id());
    }

    #[test]
    fn reseat_preserves_seat_id() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(moved.seat_id(), s.seat_id());
    }

    #[test]
    fn reseat_preserves_envelope() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::LocalWrite, &mut chain);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::ProcessControl,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(moved.envelope(), LoomEnvelope::LocalWrite);
    }

    #[test]
    fn reseat_preserves_memory_token() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(moved.memory_token(), s.memory_token());
    }

    #[test]
    fn reseat_changes_bay_id_to_new_bay() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(moved.bay_id().as_str(), "bay-dev");
        assert_ne!(moved.bay_id(), s.bay_id());
    }

    #[test]
    fn reseat_sets_state_back_to_seated() {
        let mut chain = new_chain();
        let s = with_state(&seat_ok(LoomEnvelope::Read, &mut chain), LoomState::Waiting);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(moved.state(), LoomState::Seated);
    }

    #[test]
    fn reseat_does_not_mutate_existing_seat() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let before = s.clone();
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(s, before);
    }

    // ---- reseat(): receipt continuity --------------------------------------

    #[test]
    fn reseat_mints_a_second_receipt() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn reseat_receipt_action_is_seat_reseat() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(chain.receipts()[1].action, "seat.reseat");
    }

    #[test]
    fn reseat_receipt_links_to_original_seat_receipt() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let original_receipt_id = s.last_receipt_id().as_str().to_string();
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(chain.receipts()[1].links, vec![original_receipt_id]);
    }

    #[test]
    fn reseat_updates_last_receipt_id_to_new_receipt() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let moved = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_ne!(moved.last_receipt_id(), s.last_receipt_id());
        assert_eq!(moved.last_receipt_id(), &chain.receipts()[1].id);
    }

    #[test]
    fn reseat_chain_verifies_after_reseat() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn original_seat_receipt_survives_unchanged_after_reseat() {
        let mut chain = new_chain();
        let s = seat_ok(LoomEnvelope::Read, &mut chain);
        let original = chain.receipts()[0].clone();
        let _ = reseat(
            &s,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        assert_eq!(chain.receipts()[0], original);
    }

    #[test]
    fn multiple_sequential_reseats_preserve_identity_end_to_end() {
        let mut chain = new_chain();
        let s0 = seat_ok(LoomEnvelope::Read, &mut chain);
        let s1_waiting = with_state(&s0, LoomState::Waiting);
        let s1 = reseat(
            &s1_waiting,
            BayId::new("bay-dev").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();
        let s2_scored = with_state(&s1, LoomState::Scored);
        let s2 = reseat(
            &s2_scored,
            BayId::new("bay-review").unwrap(),
            LoomEnvelope::Read,
            &mut chain,
            "tester",
            TS,
        )
        .unwrap();

        assert_eq!(s2.loom_id(), s0.loom_id());
        assert_eq!(s2.seat_id(), s0.seat_id());
        assert_eq!(s2.memory_token(), s0.memory_token());
        assert_eq!(s2.bay_id().as_str(), "bay-review");
        assert_eq!(chain.len(), 3);
        assert!(chain.verify_full().is_ok());
    }

    // ---- SeatError shape ---------------------------------------------------

    #[test]
    fn seat_error_equality_is_structural() {
        let a = SeatError::EnvelopeExceedsBay {
            loom: LoomEnvelope::Read,
            bay: LoomEnvelope::LocalWrite,
        };
        let b = SeatError::EnvelopeExceedsBay {
            loom: LoomEnvelope::Read,
            bay: LoomEnvelope::LocalWrite,
        };
        let c = SeatError::BlankMemoryToken;
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn seat_error_envelope_exceeds_bay_display_message() {
        let err = SeatError::EnvelopeExceedsBay {
            loom: LoomEnvelope::ProcessControl,
            bay: LoomEnvelope::Read,
        };
        assert_eq!(
            err.to_string(),
            "loom envelope 'process_control' exceeds bay envelope 'read'"
        );
    }

    #[test]
    fn seat_error_blank_memory_token_display_message() {
        assert_eq!(
            SeatError::BlankMemoryToken.to_string(),
            "memory_token must not be blank"
        );
    }

    #[test]
    fn seat_placement_new_sets_all_fields() {
        let p = SeatPlacement::new(
            BayId::new("bay-x").unwrap(),
            SeatId::new("seat-x").unwrap(),
            "mem",
            "actor",
            TS,
        );
        assert_eq!(p.bay_id.as_str(), "bay-x");
        assert_eq!(p.seat_id.as_str(), "seat-x");
        assert_eq!(p.memory_token, "mem");
        assert_eq!(p.actor, "actor");
        assert_eq!(p.ts, TS);
    }

    // ---- property tests -----------------------------------------------------

    proptest! {
        #[test]
        fn seat_succeeds_iff_loom_envelope_le_bay_envelope(loom in any_envelope(), bay in any_envelope()) {
            let mut chain = new_chain();
            let result = seat(&contract_with_envelope(loom), bay, &mut chain, placement());
            assert_eq!(result.is_ok(), loom <= bay);
        }

        #[test]
        fn successful_seat_always_lands_in_seated_state(loom in any_envelope(), bay in any_envelope()) {
            let mut chain = new_chain();
            if let Ok(s) = seat(&contract_with_envelope(loom), bay, &mut chain, placement()) {
                assert_eq!(s.state(), LoomState::Seated);
                assert_eq!(s.envelope(), loom);
            }
        }

        #[test]
        fn reseat_succeeds_iff_state_reseatable_and_envelope_fits(state in any_state(), new_bay_envelope in any_envelope()) {
            let mut chain = new_chain();
            let seated = seat_ok(LoomEnvelope::Read, &mut chain);
            let seed = with_state(&seated, state);
            let result = reseat(&seed, BayId::new("bay-dev").unwrap(), new_bay_envelope, &mut chain, "tester", TS);
            let state_ok = state.can_transition_to(LoomState::Reseating);
            let envelope_ok = LoomEnvelope::Read <= new_bay_envelope;
            assert_eq!(result.is_ok(), state_ok && envelope_ok);
        }

        #[test]
        fn successful_reseat_always_preserves_identity_and_memory(state in any_state()) {
            let mut chain = new_chain();
            let seated = seat_ok(LoomEnvelope::Read, &mut chain);
            let seed = with_state(&seated, state);
            if let Ok(moved) = reseat(&seed, BayId::new("bay-dev").unwrap(), LoomEnvelope::Read, &mut chain, "tester", TS) {
                assert_eq!(moved.loom_id(), seed.loom_id());
                assert_eq!(moved.seat_id(), seed.seat_id());
                assert_eq!(moved.memory_token(), seed.memory_token());
                assert_eq!(moved.envelope(), seed.envelope());
                assert_eq!(moved.state(), LoomState::Seated);
            }
        }
    }
}
