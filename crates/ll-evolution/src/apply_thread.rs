//! `ll-evolution::apply_thread` — P8-6 (`docs/design/EVOLUTION_APPLY_THREAD.md`,
//! `GATE-LL-10`-shaped thread, UNARMED): the typed path from a judged,
//! `Accept`-verdict [`crate::Evaluation`] to the terminal [`ApplyRequest`]
//! bundle — the ONLY shape a future, armed, `ll-comms`-dependent caller could
//! ever hand to `ll_comms::consent::admit`. This module builds that bundle
//! and nothing past it: no actuation method exists anywhere on [`ApplyRequest`],
//! and this crate does not (and, per this fiber's brief, must not) depend on
//! `ll-comms` at all — see the crate-graph `compile_fail` doctest below.
//!
//! # Why this exists (P8-6)
//!
//! [`crate::EvolutionLoop`] already threads a [`crate::Proposal`] through
//! judge-outside-the-loop [`crate::EvolutionLoop::submit_for_judgement`]
//! (self-grading refused, Goodhart-guarded) to an [`crate::Evaluation`]. What
//! was missing was the next link: turning an `Accept`-verdict evaluation into
//! the exact three-identifier shape `ll_comms::consent::audit::admit` reads
//! (`evolution_receipt_id: Option<&str>`, `human_approver: Option<&str>`,
//! alongside the caller's own `proposal_id`-shaped intent) — **without**
//! reaching for `ll-comms`'s own (deliberately `pub(crate)`, P4 HIGH-B-sealed)
//! `EvolutionApplyBundle`/`ReceiptRow` types, which this crate cannot even
//! name.
//!
//! # The "ids-only" law, applied one hop earlier
//!
//! `ll-comms`'s `admit` never trusts a caller-constructed receipt row; it
//! resolves a bare `evolution_receipt_id: &str` against *its own*
//! authoritative `BlackboardStore`. This crate has no `BlackboardStore` (it
//! has no `ll-comms` dependency at all), so it cannot participate in that
//! exact resolution — but it can, and does, apply the same discipline one
//! hop earlier: [`EvolutionReceiptId`] can **only** be minted by
//! [`EvolutionLedger::resolve_receipt`], which requires the named id to
//! already be sealed into *this crate's own* [`EvolutionLedger`] (a
//! dedicated [`ll_core::ReceiptChain`]) — never accepted as a bare,
//! unchecked caller string. [`ApplyRequest::evolution_receipt_id`] therefore
//! never carries an id nobody can point to. A future, armed, `ll-comms`-aware
//! caller (a later build phase's job, not this crate's) would still need to
//! separately mint the actual `evolution_apply`-classed, `pass`-verdict
//! receipt inside the `BlackboardStore`'s own chain before calling `admit` —
//! this module's ledger and `ll-comms`'s `receipts` chain are two distinct
//! chains, and this module never claims otherwise (see
//! `docs/design/EVOLUTION_APPLY_THREAD.md` §"What `admit` consumes").
//!
//! # Structural apply-absence (extended, not merely inherited)
//!
//! [`mint_apply_request`] can produce an [`ApplyRequest`] — that is
//! deliberately *reachable*: an `ApplyRequest` is inert data, not an
//! actuation. What remains **structurally unreachable**, exactly as
//! [`crate::EvolutionLoop::attempt_apply`] already established for the
//! pre-existing T0.8 stub surface, is turning that `ApplyRequest` into a live
//! effect:
//!
//! - [`ApplyRequest`]'s fields are private; the only constructor is
//!   [`mint_apply_request`], and it never returns one without a proposal
//!   already carrying a judge-outside-the-loop `Accept` verdict, a
//!   non-blank human approver, and a ledger-sealed receipt id (see the
//!   `compile_fail` doctests below for the forgery attempts this closes).
//! - `ApplyRequest` defines no method beyond derived `Debug`/`Clone`/
//!   `PartialEq`/`Eq` plus three plain accessors — there is no `.actuate()`,
//!   no `.admit()`, no `.send()` reachable on it (see the `compile_fail`
//!   doctest).
//! - This crate's own `Cargo.toml` carries no `ll-comms` dependency edge —
//!   not "unused", but literally absent from this compilation's extern
//!   prelude, so even naming `ll_comms::consent::admit` from a doctest here
//!   fails to compile (see the crate-graph `compile_fail` doctest).
//! - The property test `mint_apply_request_property_ok_iff_accept_untouched_named_approver`
//!   fuzzes proposal state, judged verdict, and approver shape and proves
//!   every non-happy-path combination refuses (with a receipt), never
//!   silently degrading into a fabricated `Ok`.
//!
//! ```compile_fail
//! # use ll_evolution::apply_thread::ApplyRequest;
//! # fn get_request() -> ApplyRequest { todo!() }
//! let request = get_request();
//! // ApplyRequest defines no actuation method whatsoever -- there is no
//! // `.actuate()`, `.admit()`, or `.send()` reachable on it, so this cannot
//! // compile.
//! let _ = request.actuate();
//! ```
//!
//! ```compile_fail
//! # use ll_evolution::apply_thread::ApplyRequest;
//! # use ll_evolution::{ProposalId, apply_thread::{EvolutionReceiptId, HumanApprover}};
//! // ApplyRequest's fields are private; the only public constructor is
//! // `mint_apply_request`, which requires an already-Accept-judged
//! // Evaluation on file plus a real, ledger-sealed receipt id -- there is no
//! // struct-literal bypass, so this cannot compile.
//! let _fabricated = ApplyRequest {
//!     proposal_id: ProposalId::new("p"),
//!     evolution_receipt_id: todo!(),
//!     human_approver: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! # use ll_evolution::apply_thread::EvolutionReceiptId;
//! // EvolutionReceiptId has no public constructor at all -- the only way to
//! // obtain one is `EvolutionLedger::resolve_receipt`, which requires the
//! // named id to already be sealed in this ledger's own ReceiptChain. There
//! // is no `::new` and no struct-literal bypass (its field is private), so
//! // this cannot compile.
//! let _bypass = EvolutionReceiptId::new("forged-id");
//! ```
//!
//! ```compile_fail
//! // The exact crate-graph proof: ll-evolution's own Cargo.toml carries no
//! // `ll-comms` dependency edge at all, so even a fully-built `ApplyRequest`
//! // has no path in THIS crate's dependency graph to
//! // `ll_comms::consent::admit`, the sole production actuation chokepoint
//! // (P4 HIGH-B). This is not "unused" -- the crate does not exist in this
//! // compilation's extern prelude, so this cannot compile.
//! use ll_comms::consent::admit;
//! let _ = admit;
//! ```

use std::fmt;

use ll_core::{
    AppendOutcome, CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict as CoreVerdict,
};

use crate::{Evaluation, EvolutionLoop, ProposalId, ProposalState, Verdict};

/// The `action` every receipt this module mints records.
pub const APPLY_THREAD_RECEIPT_ACTION: &str = "ll_evolution.apply_thread.request";

/// The evidence `status` value [`mint_apply_request`] records when it
/// successfully produces an [`ApplyRequest`].
pub const APPLY_READY_STATUS: &str = "evolution-apply-request-ready";

/// The evidence `status` value [`mint_apply_request`] records when it
/// refuses to produce an [`ApplyRequest`].
pub const APPLY_REFUSED_STATUS: &str = "evolution-apply-request-refused";

/// The `receipt_id` prefix every [`EvolutionLedger`]-minted receipt uses,
/// followed by the receipt's index in the chain (`"{PREFIX}-{index}"`).
const RECEIPT_ID_PREFIX: &str = "ll-evolution-apply-thread";

/// Errors [`mint_apply_request`] and [`EvolutionLedger`]'s own methods
/// return. Every non-[`Self::Core`] variant names a specific, honest reason
/// an [`ApplyRequest`] could not be built — never a bare boolean.
#[derive(Debug, Clone, PartialEq)]
pub enum ApplyThreadError {
    /// No proposal exists with the given id in the [`EvolutionLoop`] handed
    /// to [`mint_apply_request`].
    UnknownProposal(ProposalId),
    /// The proposal exists but is not currently in
    /// [`ProposalState::Evaluated`] — covers never-yet-judged proposals
    /// (`Drafted`/`Submitted`) and already-resolved ones
    /// (`Rejected`/`RolledBack`) alike.
    NotEvaluated {
        /// The proposal that was in the wrong state.
        proposal: ProposalId,
        /// The state it was actually in.
        state: ProposalState,
    },
    /// The proposal claims [`ProposalState::Evaluated`] but
    /// [`EvolutionLoop::evaluation_for`] holds no matching [`Evaluation`]
    /// record for it — an internal-consistency guard that should be
    /// unreachable through `EvolutionLoop`'s own public API; kept as an
    /// honest refusal rather than a panic or an `unwrap`.
    NoEvaluationRecorded(ProposalId),
    /// The recorded [`Evaluation::verdict`] was not [`Verdict::Accept`] — a
    /// `Reject`/`Inconclusive` judged verdict can never produce an
    /// [`ApplyRequest`].
    VerdictNotAccept {
        /// The proposal whose judged verdict was not `Accept`.
        proposal: ProposalId,
        /// The verdict that was actually recorded.
        verdict: Verdict,
    },
    /// The supplied human-approver identity was blank (empty or
    /// all-whitespace).
    BlankHumanApprover,
    /// [`EvolutionLedger::resolve_receipt`] was asked to resolve a receipt id
    /// this ledger never sealed.
    UnknownReceiptId(String),
    /// [`EvolutionLedger::new`] was built with a blank actor.
    BlankActor,
    /// The underlying `ll-core` receipt/chain machinery rejected an
    /// operation (e.g. a zero checkpoint interval, or a malformed injected
    /// timestamp).
    Core(CoreError),
}

impl fmt::Display for ApplyThreadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProposal(id) => write!(f, "apply request refused: unknown proposal `{id}`"),
            Self::NotEvaluated { proposal, state } => {
                write!(f, "apply request refused: proposal `{proposal}` is not eligible from state {state:?}")
            }
            Self::NoEvaluationRecorded(id) => write!(
                f,
                "apply request refused: proposal `{id}` claims Evaluated but the loop holds no evaluation record"
            ),
            Self::VerdictNotAccept { proposal, verdict } => {
                write!(f, "apply request refused: proposal `{proposal}` judged verdict {verdict:?}, not Accept")
            }
            Self::BlankHumanApprover => write!(f, "apply request refused: human_approver must not be blank"),
            Self::UnknownReceiptId(id) => write!(f, "receipt id `{id}` was never sealed by this ledger"),
            Self::BlankActor => write!(f, "evolution ledger actor must not be blank"),
            Self::Core(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ApplyThreadError {}

impl From<CoreError> for ApplyThreadError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

/// A human-approver identity (`"luke@0.A"`), validated non-blank at
/// construction. This is a plain identity string, never a secret — it is
/// safe to carry into receipt evidence (mirrors `ll_router::adapter`'s
/// distinction between an identity and a `SecretHandle`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanApprover(String);

impl HumanApprover {
    /// Builds a validated human-approver identity.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyThreadError::BlankHumanApprover`] if `raw` is empty or
    /// all-whitespace.
    pub fn new(raw: impl Into<String>) -> Result<Self, ApplyThreadError> {
        let raw = raw.into();
        if raw.trim().is_empty() {
            return Err(ApplyThreadError::BlankHumanApprover);
        }
        Ok(Self(raw))
    }

    /// Borrows this approver's identity as a plain string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HumanApprover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A receipt identifier that has been resolved against this crate's own
/// [`EvolutionLedger`] — never a bare, unchecked caller string. The only
/// constructor is [`EvolutionLedger::resolve_receipt`] (see the module's own
/// `compile_fail` doctest for the forgery attempt this closes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvolutionReceiptId(String);

impl EvolutionReceiptId {
    /// Borrows this receipt id as a plain string slice — the exact shape
    /// `ll_comms::consent::audit::admit`'s `evolution_receipt_id: Option<&str>`
    /// parameter expects, for a future, armed, `ll-comms`-aware caller.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EvolutionReceiptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The terminal typed bundle this module builds: a proposal identity, a
/// ledger-resolved receipt id backing its judged evaluation, and a validated
/// human-approver identity. This is inert data — it defines no actuation
/// method and this crate has no dependency edge to `ll-comms` at all (see
/// the module's own `compile_fail` doctests); a future, armed,
/// `ll-comms`-aware caller is the only thing that could ever turn this into
/// an `ll_comms::consent::audit::admit` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    proposal_id: ProposalId,
    evolution_receipt_id: EvolutionReceiptId,
    human_approver: HumanApprover,
}

impl ApplyRequest {
    /// The proposal this apply request concerns.
    #[must_use]
    pub fn proposal_id(&self) -> &ProposalId {
        &self.proposal_id
    }

    /// The ledger-resolved receipt id backing this request's judged
    /// evaluation.
    #[must_use]
    pub fn evolution_receipt_id(&self) -> &EvolutionReceiptId {
        &self.evolution_receipt_id
    }

    /// The validated human-approver identity that produced this request.
    #[must_use]
    pub fn human_approver(&self) -> &str {
        self.human_approver.as_str()
    }
}

/// The ONE `ll_core::ReceiptChain` writer this module uses to mint every
/// accept-or-refuse decision [`mint_apply_request`] reaches — never a second
/// writer, mirroring `ll_router::advisory::AdvisoryAfferent`'s own
/// internally-owned chain for a `&self`-shaped call surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvolutionLedger {
    chain: ReceiptChain,
    actor: String,
}

impl EvolutionLedger {
    /// Builds a new, empty ledger that mints a Merkle-checkpoint anchor
    /// every `checkpoint_interval` appended (non-anchor) receipts.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyThreadError::BlankActor`] if `actor` is blank, or
    /// [`ApplyThreadError::Core`] if `checkpoint_interval` is zero
    /// (delegated to [`ReceiptChain::new`]).
    pub fn new(actor: impl Into<String>, checkpoint_interval: usize) -> Result<Self, ApplyThreadError> {
        let actor = actor.into();
        if actor.trim().is_empty() {
            return Err(ApplyThreadError::BlankActor);
        }
        let chain = ReceiptChain::new(checkpoint_interval)?;
        Ok(Self { chain, actor })
    }

    /// This ledger's actor identity.
    #[must_use]
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// Returns every receipt minted so far, in mint order (including any
    /// Merkle-checkpoint anchors).
    #[must_use]
    pub fn receipts(&self) -> &[LatticeReceipt] {
        self.chain.receipts()
    }

    /// Returns the number of receipts minted so far (including any
    /// Merkle-checkpoint anchors).
    #[must_use]
    pub fn receipt_count(&self) -> usize {
        self.chain.len()
    }

    /// Returns `true` if every receipt minted so far still verifies against
    /// this ledger's internal hash chain. Returns `false` before any receipt
    /// has been minted (an empty chain has nothing to verify).
    #[must_use]
    pub fn chain_verifies(&self) -> bool {
        self.chain.verify_full().is_ok()
    }

    /// Resolves `raw_id` against this ledger's own sealed receipts — the
    /// "ids-only, store-resolved" law applied to this crate's own chain: an
    /// [`EvolutionReceiptId`] can only be minted for a receipt id this
    /// ledger has *actually* sealed, never accepted as a bare, unchecked
    /// caller string.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyThreadError::UnknownReceiptId`] if no receipt in this
    /// ledger carries `raw_id`.
    pub fn resolve_receipt(&self, raw_id: &str) -> Result<EvolutionReceiptId, ApplyThreadError> {
        if self.chain.receipts().iter().any(|receipt| receipt.id.as_str() == raw_id) {
            Ok(EvolutionReceiptId(raw_id.to_string()))
        } else {
            Err(ApplyThreadError::UnknownReceiptId(raw_id.to_string()))
        }
    }

    /// Mints and appends one receipt, timestamped `ts`, recording `verdict`
    /// plus `evidence` under [`APPLY_THREAD_RECEIPT_ACTION`].
    ///
    /// # Errors
    ///
    /// Returns [`ApplyThreadError::Core`] if [`ReceiptId::new`],
    /// [`LatticeReceipt::new`], or [`ReceiptChain::append`] reject the built
    /// receipt (e.g. a malformed `ts`).
    fn mint(&mut self, ts: &str, verdict: CoreVerdict, evidence: Vec<Evidence>) -> Result<AppendOutcome, ApplyThreadError> {
        let index = self.chain.len();
        let id = ReceiptId::new(format!("{RECEIPT_ID_PREFIX}-{index}"))?;
        let receipt =
            LatticeReceipt::new(id, ts.to_string(), self.actor.clone(), APPLY_THREAD_RECEIPT_ACTION, PermissionClass::Read, verdict, evidence)?;
        Ok(self.chain.append(receipt)?)
    }
}

/// Mints a `Blocked`-verdict refusal receipt for `proposal_id` carrying
/// `reason_code`, and returns the mint outcome. Kept as a free function
/// (rather than an inherent method) so [`mint_apply_request`]'s call sites
/// stay uniform across every refusal branch.
fn mint_refusal(
    ledger: &mut EvolutionLedger,
    ts: &str,
    proposal_id: &ProposalId,
    reason_code: &str,
) -> Result<AppendOutcome, ApplyThreadError> {
    let evidence = vec![
        Evidence::new("proposal_id", proposal_id.as_str()),
        Evidence::new("status", APPLY_REFUSED_STATUS),
        Evidence::new("reason", reason_code),
    ];
    ledger.mint(ts, CoreVerdict::Blocked, evidence)
}

/// Attempts to build the terminal [`ApplyRequest`] bundle for `proposal_id`
/// out of `loop_`'s own judged record, receipting the outcome — accept or
/// refuse — through `ledger` at every reachable branch.
///
/// Order of checks: the proposal must exist, must be
/// [`ProposalState::Evaluated`], must have a recorded [`Evaluation`], that
/// evaluation's verdict must be [`Verdict::Accept`], and `human_approver`
/// must be non-blank. Every branch except a mint failure itself (an
/// unreceiptable event — see the "Structural apply-absence" section of the
/// module docs) mints exactly one receipt before returning.
///
/// # Errors
///
/// Returns [`ApplyThreadError::UnknownProposal`], [`ApplyThreadError::NotEvaluated`],
/// [`ApplyThreadError::NoEvaluationRecorded`], [`ApplyThreadError::VerdictNotAccept`],
/// or [`ApplyThreadError::BlankHumanApprover`] for the corresponding refusal
/// (each receipted); or [`ApplyThreadError::Core`] if minting itself fails
/// (e.g. a malformed `ts` — never receipted, since there is nothing to
/// receipt with).
pub fn mint_apply_request(
    loop_: &EvolutionLoop,
    ledger: &mut EvolutionLedger,
    proposal_id: &ProposalId,
    human_approver: impl Into<String>,
    ts: impl Into<String>,
) -> Result<ApplyRequest, ApplyThreadError> {
    let ts = ts.into();
    let approver_raw = human_approver.into();

    let Some(proposal) = loop_.proposal(proposal_id) else {
        mint_refusal(ledger, &ts, proposal_id, "unknown_proposal")?;
        return Err(ApplyThreadError::UnknownProposal(proposal_id.clone()));
    };
    let state = proposal.state;

    if state != ProposalState::Evaluated {
        mint_refusal(ledger, &ts, proposal_id, &format!("not_evaluated:{state:?}"))?;
        return Err(ApplyThreadError::NotEvaluated { proposal: proposal_id.clone(), state });
    }

    let Some(evaluation) = loop_.evaluation_for(proposal_id) else {
        mint_refusal(ledger, &ts, proposal_id, "no_evaluation_recorded")?;
        return Err(ApplyThreadError::NoEvaluationRecorded(proposal_id.clone()));
    };

    if evaluation.verdict != Verdict::Accept {
        mint_refusal(ledger, &ts, proposal_id, &format!("verdict_not_accept:{:?}", evaluation.verdict))?;
        return Err(ApplyThreadError::VerdictNotAccept { proposal: proposal_id.clone(), verdict: evaluation.verdict });
    }

    let approver = match HumanApprover::new(approver_raw) {
        Ok(approver) => approver,
        Err(err) => {
            mint_refusal(ledger, &ts, proposal_id, "blank_human_approver")?;
            return Err(err);
        }
    };

    let ready_evidence = accept_evidence(proposal_id, evaluation, &approver);
    let outcome = ledger.mint(&ts, CoreVerdict::Pass, ready_evidence)?;
    let sealed_id = ledger
        .receipts()
        .get(outcome.index)
        .map(|receipt| receipt.id.as_str().to_string())
        .ok_or_else(|| ApplyThreadError::UnknownReceiptId(String::new()))?;
    let evolution_receipt_id = ledger.resolve_receipt(&sealed_id)?;

    Ok(ApplyRequest { proposal_id: proposal_id.clone(), evolution_receipt_id, human_approver: approver })
}

/// Builds the evidence set for a successful [`ApplyRequest`] mint.
fn accept_evidence(proposal_id: &ProposalId, evaluation: &Evaluation, approver: &HumanApprover) -> Vec<Evidence> {
    vec![
        Evidence::new("proposal_id", proposal_id.as_str()),
        Evidence::new("status", APPLY_READY_STATUS),
        Evidence::new("judge_actor", evaluation.judge.actor.as_str()),
        Evidence::new("judge_lens", evaluation.judge.lens.clone()),
        Evidence::new("fitness_delta", evaluation.fitness_delta().to_string()),
        Evidence::new("human_approver", approver.as_str().to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_oneof, Just, Strategy};
    use proptest::proptest;

    use super::{
        mint_apply_request, ApplyThreadError, EvolutionLedger, HumanApprover, APPLY_READY_STATUS, APPLY_REFUSED_STATUS,
        APPLY_THREAD_RECEIPT_ACTION,
    };
    use crate::{
        ActorId, Evaluation, EvolutionLoop, FitnessVector, GraderSpec, Judge, JudgeIdentity, MutationTarget,
        Proposal, ProposalId, ProposalPayload, ProposalState, Verdict,
    };

    // ─── test fixtures ──────────────────────────────────────────────────

    struct FixedVerdictJudge {
        actor: ActorId,
        verdict: Verdict,
    }

    impl FixedVerdictJudge {
        fn new(actor: &str, verdict: Verdict) -> Self {
            Self { actor: ActorId::new(actor), verdict }
        }
    }

    impl Judge for FixedVerdictJudge {
        fn identity(&self) -> JudgeIdentity {
            JudgeIdentity::new(self.actor.clone(), "apply-thread-test-judge")
        }

        fn grader_spec(&self) -> GraderSpec {
            GraderSpec::reference("apply-thread-test-grader")
        }

        fn evaluate(&self, proposal: &Proposal, fitness_before: FitnessVector, fitness_after: FitnessVector) -> Evaluation {
            Evaluation {
                proposal_id: proposal.id.clone(),
                judge: self.identity(),
                fitness_before,
                fitness_after,
                verdict: self.verdict,
                evidence: vec!["apply-thread-test-evidence".to_string()],
            }
        }
    }

    fn ts() -> &'static str {
        "2026-07-09T00:00:00Z"
    }

    fn drafted_proposal(id: &str, actor: &str) -> Proposal {
        Proposal::draft(
            ProposalId::new(id),
            ActorId::new(actor),
            "apply-thread test rationale",
            ProposalPayload::ParameterMutation(MutationTarget::new("gate.pedantic.deny_count", 5.0, 6.0)),
            42,
        )
    }

    fn ledger() -> EvolutionLedger {
        EvolutionLedger::new("apply-thread-test-actor", 1_000_000).expect("valid ledger")
    }

    /// Builds a loop with one proposal, judged by a distinct actor with
    /// `verdict`, and returns `(loop, proposal_id)`.
    fn evaluated_loop(verdict: Verdict) -> (EvolutionLoop, ProposalId) {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.proposer"));
        let judge = FixedVerdictJudge::new("loom.judge", verdict);
        loop_
            .submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral())
            .expect("submission succeeds for a distinct judge");
        (loop_, id)
    }

    // ─── HumanApprover ──────────────────────────────────────────────────

    #[test]
    fn human_approver_rejects_empty_string() {
        assert_eq!(HumanApprover::new("").unwrap_err(), ApplyThreadError::BlankHumanApprover);
    }

    #[test]
    fn human_approver_rejects_whitespace_only() {
        assert_eq!(HumanApprover::new("   ").unwrap_err(), ApplyThreadError::BlankHumanApprover);
    }

    #[test]
    fn human_approver_accepts_a_named_identity() {
        let approver = HumanApprover::new("luke@0.A").expect("valid");
        assert_eq!(approver.as_str(), "luke@0.A");
    }

    #[test]
    fn human_approver_display_matches_as_str() {
        let approver = HumanApprover::new("luke@0.A").expect("valid");
        assert_eq!(approver.to_string(), "luke@0.A");
    }

    // ─── ApplyThreadError::Display ──────────────────────────────────────

    #[test]
    fn error_unknown_proposal_message_names_the_id() {
        let err = ApplyThreadError::UnknownProposal(ProposalId::new("ghost"));
        assert!(err.to_string().contains("ghost"));
    }

    #[test]
    fn error_not_evaluated_message_names_the_state() {
        let err = ApplyThreadError::NotEvaluated { proposal: ProposalId::new("p"), state: ProposalState::Drafted };
        assert!(err.to_string().contains("Drafted"));
    }

    #[test]
    fn error_no_evaluation_recorded_message_names_the_id() {
        let err = ApplyThreadError::NoEvaluationRecorded(ProposalId::new("p-x"));
        assert!(err.to_string().contains("p-x"));
    }

    #[test]
    fn error_verdict_not_accept_message_names_the_verdict() {
        let err = ApplyThreadError::VerdictNotAccept { proposal: ProposalId::new("p"), verdict: Verdict::Reject };
        assert!(err.to_string().contains("Reject"));
    }

    #[test]
    fn error_blank_human_approver_message() {
        assert!(ApplyThreadError::BlankHumanApprover.to_string().contains("human_approver"));
    }

    #[test]
    fn error_unknown_receipt_id_message_names_the_id() {
        let err = ApplyThreadError::UnknownReceiptId("r-9".to_string());
        assert!(err.to_string().contains("r-9"));
    }

    #[test]
    fn error_blank_actor_message() {
        assert!(ApplyThreadError::BlankActor.to_string().contains("actor"));
    }

    #[test]
    fn error_core_variant_displays_the_wrapped_error() {
        let core_err = ll_core::CoreError::EmptyChain;
        let wrapped: ApplyThreadError = core_err.clone().into();
        assert_eq!(wrapped.to_string(), core_err.to_string());
    }

    #[test]
    fn error_partial_eq_distinguishes_variants() {
        assert_ne!(ApplyThreadError::BlankHumanApprover, ApplyThreadError::BlankActor);
    }

    // ─── EvolutionLedger::new ───────────────────────────────────────────

    #[test]
    fn ledger_new_rejects_blank_actor() {
        assert_eq!(EvolutionLedger::new("", 10).unwrap_err(), ApplyThreadError::BlankActor);
    }

    #[test]
    fn ledger_new_rejects_whitespace_only_actor() {
        assert_eq!(EvolutionLedger::new("   ", 10).unwrap_err(), ApplyThreadError::BlankActor);
    }

    #[test]
    fn ledger_new_rejects_zero_checkpoint_interval() {
        let err = EvolutionLedger::new("actor", 0).unwrap_err();
        assert!(matches!(err, ApplyThreadError::Core(ll_core::CoreError::InvalidCheckpointInterval(0))));
    }

    #[test]
    fn ledger_new_succeeds_with_valid_inputs() {
        assert!(EvolutionLedger::new("actor", 1_000).is_ok());
    }

    #[test]
    fn ledger_actor_accessor_returns_verbatim() {
        let ledger = EvolutionLedger::new("distinct-actor-name", 1_000).expect("valid");
        assert_eq!(ledger.actor(), "distinct-actor-name");
    }

    #[test]
    fn ledger_starts_with_no_receipts() {
        let ledger = ledger();
        assert_eq!(ledger.receipt_count(), 0);
        assert!(ledger.receipts().is_empty());
    }

    #[test]
    fn ledger_chain_verifies_false_before_any_mint() {
        assert!(!ledger().chain_verifies());
    }

    // ─── EvolutionLedger::resolve_receipt ───────────────────────────────

    #[test]
    fn resolve_receipt_fails_for_an_unsealed_id() {
        let ledger = ledger();
        let err = ledger.resolve_receipt("never-sealed").unwrap_err();
        assert_eq!(err, ApplyThreadError::UnknownReceiptId("never-sealed".to_string()));
    }

    #[test]
    fn resolve_receipt_succeeds_for_an_id_this_ledger_actually_sealed() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        let resolved = ledger.resolve_receipt(request.evolution_receipt_id().as_str()).expect("resolves");
        assert_eq!(&resolved, request.evolution_receipt_id());
    }

    // ─── mint_apply_request: refusals ───────────────────────────────────

    #[test]
    fn refuses_an_unknown_proposal() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::UnknownProposal(_)));
    }

    #[test]
    fn refuses_an_unknown_proposal_and_still_mints_a_blocked_receipt() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts());
        assert_eq!(ledger.receipt_count(), 1);
        assert_eq!(ledger.receipts()[0].verdict, ll_core::Verdict::Blocked);
    }

    #[test]
    fn refuses_a_drafted_proposal_never_submitted() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::NotEvaluated { state: ProposalState::Drafted, .. }));
    }

    #[test]
    fn refuses_a_hand_constructed_submitted_state_proposal() {
        // `ProposalState::Submitted` is not reachable through this crate's
        // own public API (submit_for_judgement moves Drafted straight to
        // Evaluated), but `Proposal`'s fields are public -- exercise the
        // defensive branch directly.
        let mut loop_ = EvolutionLoop::new();
        let mut proposal = drafted_proposal("p-1", "loom.a");
        proposal.state = ProposalState::Submitted;
        let id = loop_.propose(proposal);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::NotEvaluated { state: ProposalState::Submitted, .. }));
    }

    #[test]
    fn refuses_a_rejected_proposal() {
        let (mut loop_, id) = evaluated_loop(Verdict::Reject);
        loop_.reject(&id).expect("reject succeeds from Evaluated");
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::NotEvaluated { state: ProposalState::Rejected, .. }));
    }

    #[test]
    fn refuses_a_rolled_back_proposal_even_if_its_stale_evaluation_was_accept() {
        let (mut loop_, id) = evaluated_loop(Verdict::Accept);
        loop_.mark_rolled_back(&id).expect("rollback succeeds from Evaluated");
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::NotEvaluated { state: ProposalState::RolledBack, .. }));
    }

    #[test]
    fn refuses_when_no_evaluation_is_recorded_despite_a_claimed_evaluated_state() {
        // Defensive branch: hand-construct an `Evaluated`-state proposal with
        // no corresponding entry in the loop's own evaluation record.
        let mut loop_ = EvolutionLoop::new();
        let mut proposal = drafted_proposal("p-1", "loom.a");
        proposal.state = ProposalState::Evaluated;
        let id = loop_.propose(proposal);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::NoEvaluationRecorded(_)));
    }

    #[test]
    fn refuses_when_the_judged_verdict_is_reject() {
        let (loop_, id) = evaluated_loop(Verdict::Reject);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::VerdictNotAccept { verdict: Verdict::Reject, .. }));
    }

    #[test]
    fn refuses_when_the_judged_verdict_is_inconclusive() {
        let (loop_, id) = evaluated_loop(Verdict::Inconclusive);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::VerdictNotAccept { verdict: Verdict::Inconclusive, .. }));
    }

    #[test]
    fn refuses_a_blank_human_approver_even_with_an_accept_verdict() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "", ts()).unwrap_err();
        assert_eq!(err, ApplyThreadError::BlankHumanApprover);
    }

    #[test]
    fn refuses_a_whitespace_only_human_approver() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "   ", ts()).unwrap_err();
        assert_eq!(err, ApplyThreadError::BlankHumanApprover);
    }

    #[test]
    fn a_blank_approver_refusal_still_mints_a_blocked_receipt() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &id, "", ts());
        assert_eq!(ledger.receipt_count(), 1);
        assert_eq!(ledger.receipts()[0].verdict, ll_core::Verdict::Blocked);
    }

    #[test]
    fn refusal_evidence_carries_the_refused_status_marker() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts());
        let receipt = &ledger.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "status" && e.value == APPLY_REFUSED_STATUS));
    }

    #[test]
    fn refusal_evidence_carries_a_reason() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts());
        let receipt = &ledger.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "reason" && e.value == "unknown_proposal"));
    }

    #[test]
    fn refusal_receipt_action_matches_the_constant() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts());
        assert_eq!(ledger.receipts()[0].action, APPLY_THREAD_RECEIPT_ACTION);
    }

    #[test]
    fn refusal_receipt_permission_class_is_read() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts());
        assert_eq!(ledger.receipts()[0].permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn malformed_timestamp_fails_closed_with_a_core_error_and_mints_nothing() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", "not-a-timestamp").unwrap_err();
        assert!(matches!(err, ApplyThreadError::Core(ll_core::CoreError::InvalidTimestamp(_))));
        assert_eq!(ledger.receipt_count(), 0, "an unreceiptable event must never partially append");
    }

    #[test]
    fn self_grading_upstream_refusal_flows_through_as_not_yet_evaluated() {
        // The judge shares the proposer's actor id -- submit_for_judgement
        // refuses this BEFORE any Evaluation is recorded, so the proposal
        // never leaves Drafted. This is the "never let a proposal
        // self-grade" law, extended end-to-end through this thread.
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.same-actor"));
        let judge = FixedVerdictJudge::new("loom.same-actor", Verdict::Accept);
        let submission = loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral());
        assert!(submission.is_err(), "self-grading must be refused at submission");
        let mut ledger = ledger();
        let err = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).unwrap_err();
        assert!(matches!(err, ApplyThreadError::NotEvaluated { state: ProposalState::Drafted, .. }));
    }

    // ─── mint_apply_request: acceptance ─────────────────────────────────

    #[test]
    fn succeeds_when_judged_accept_and_approver_is_named() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        assert!(mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).is_ok());
    }

    #[test]
    fn success_apply_request_proposal_id_matches_input() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert_eq!(request.proposal_id(), &id);
    }

    #[test]
    fn success_apply_request_human_approver_matches_input() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert_eq!(request.human_approver(), "luke@0.A");
    }

    #[test]
    fn success_apply_request_evolution_receipt_id_resolves_against_the_ledger() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert!(ledger.resolve_receipt(request.evolution_receipt_id().as_str()).is_ok());
    }

    #[test]
    fn success_mints_exactly_one_pass_receipt() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert_eq!(ledger.receipt_count(), 1);
        assert_eq!(ledger.receipts()[0].verdict, ll_core::Verdict::Pass);
    }

    #[test]
    fn success_receipt_action_matches_the_constant() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert_eq!(ledger.receipts()[0].action, APPLY_THREAD_RECEIPT_ACTION);
    }

    #[test]
    fn success_evidence_carries_the_ready_status_marker() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        let receipt = &ledger.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "status" && e.value == APPLY_READY_STATUS));
    }

    #[test]
    fn success_evidence_carries_the_judge_actor() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        let receipt = &ledger.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "judge_actor" && e.value == "loom.judge"));
    }

    #[test]
    fn success_evidence_carries_the_human_approver() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        let receipt = &ledger.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "human_approver" && e.value == "luke@0.A"));
    }

    #[test]
    fn success_evidence_carries_a_fitness_delta() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        let receipt = &ledger.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "fitness_delta"));
    }

    #[test]
    fn chain_verifies_after_a_successful_mint() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert!(ledger.chain_verifies());
    }

    #[test]
    fn chain_verifies_after_a_refusal() {
        let loop_ = EvolutionLoop::new();
        let mut ledger = ledger();
        let _ = mint_apply_request(&loop_, &mut ledger, &ProposalId::new("ghost"), "luke@0.A", ts());
        assert!(ledger.chain_verifies());
    }

    #[test]
    fn receipt_ids_are_unique_across_multiple_calls() {
        let mut loop_ = EvolutionLoop::new();
        let id_a = loop_.propose(drafted_proposal("p-a", "loom.a"));
        let id_b = loop_.propose(drafted_proposal("p-b", "loom.b"));
        let judge_a = FixedVerdictJudge::new("loom.judge-a", Verdict::Accept);
        let judge_b = FixedVerdictJudge::new("loom.judge-b", Verdict::Accept);
        loop_.submit_for_judgement(&id_a, &judge_a, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();
        loop_.submit_for_judgement(&id_b, &judge_b, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();

        let mut ledger = ledger();
        let request_a = mint_apply_request(&loop_, &mut ledger, &id_a, "luke@0.A", ts()).expect("mints");
        let request_b = mint_apply_request(&loop_, &mut ledger, &id_b, "luke@0.A", ts()).expect("mints");
        assert_ne!(request_a.evolution_receipt_id(), request_b.evolution_receipt_id());
    }

    #[test]
    fn ledger_mints_a_checkpoint_anchor_at_the_configured_interval() {
        let mut loop_ = EvolutionLoop::new();
        let id_a = loop_.propose(drafted_proposal("p-a", "loom.a"));
        let id_b = loop_.propose(drafted_proposal("p-b", "loom.b"));
        let judge_a = FixedVerdictJudge::new("loom.judge-a", Verdict::Accept);
        let judge_b = FixedVerdictJudge::new("loom.judge-b", Verdict::Accept);
        loop_.submit_for_judgement(&id_a, &judge_a, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();
        loop_.submit_for_judgement(&id_b, &judge_b, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();

        let mut ledger = EvolutionLedger::new("actor", 2).expect("valid");
        mint_apply_request(&loop_, &mut ledger, &id_a, "luke@0.A", ts()).expect("mints");
        mint_apply_request(&loop_, &mut ledger, &id_b, "luke@0.A", ts()).expect("mints");
        // 2 accept mints at interval 2 => 1 Merkle anchor appended => 3 total.
        assert_eq!(ledger.receipt_count(), 3);
        assert!(ledger.chain_verifies());
    }

    #[test]
    fn calling_mint_apply_request_twice_for_the_same_proposal_still_succeeds_and_mints_twice() {
        // The proposal itself stays Evaluated after a successful mint (this
        // module never mutates proposal state) -- re-minting is idempotent
        // in outcome, though not in receipt count (each call mints its own
        // receipt, by design: every call is its own auditable event).
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("first mint");
        mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("second mint");
        assert_eq!(ledger.receipt_count(), 2);
    }

    // ─── EvolutionReceiptId / ApplyRequest plumbing ─────────────────────

    #[test]
    fn evolution_receipt_id_display_matches_as_str() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert_eq!(request.evolution_receipt_id().to_string(), request.evolution_receipt_id().as_str());
    }

    #[test]
    fn evolution_receipt_id_names_the_configured_prefix() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert!(request.evolution_receipt_id().as_str().starts_with(super::RECEIPT_ID_PREFIX));
    }

    #[test]
    fn apply_request_is_cloneable_and_equal_to_its_clone() {
        let (loop_, id) = evaluated_loop(Verdict::Accept);
        let mut ledger = ledger();
        let request = mint_apply_request(&loop_, &mut ledger, &id, "luke@0.A", ts()).expect("mints");
        assert_eq!(request.clone(), request);
    }

    #[test]
    fn distinct_proposals_never_share_an_evolution_receipt_id() {
        let mut loop_ = EvolutionLoop::new();
        let id_a = loop_.propose(drafted_proposal("p-a", "loom.a"));
        let id_b = loop_.propose(drafted_proposal("p-b", "loom.b"));
        let judge_a = FixedVerdictJudge::new("loom.judge-a", Verdict::Accept);
        let judge_b = FixedVerdictJudge::new("loom.judge-b", Verdict::Accept);
        loop_.submit_for_judgement(&id_a, &judge_a, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();
        loop_.submit_for_judgement(&id_b, &judge_b, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();
        let mut ledger = ledger();
        let request_a = mint_apply_request(&loop_, &mut ledger, &id_a, "luke@0.A", ts()).expect("mints");
        let request_b = mint_apply_request(&loop_, &mut ledger, &id_b, "luke@0.A", ts()).expect("mints");
        assert_ne!(request_a.proposal_id(), request_b.proposal_id());
        assert_ne!(request_a.evolution_receipt_id(), request_b.evolution_receipt_id());
    }

    // ─── Property tests: every public path terminates in refusal-with-receipt ─

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScenarioVerdict {
        Accept,
        Reject,
        Inconclusive,
        NoEvaluation,
    }

    fn any_scenario_verdict() -> impl Strategy<Value = ScenarioVerdict> {
        prop_oneof![
            Just(ScenarioVerdict::Accept),
            Just(ScenarioVerdict::Reject),
            Just(ScenarioVerdict::Inconclusive),
            Just(ScenarioVerdict::NoEvaluation),
        ]
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScenarioApprover {
        Blank,
        WhitespaceOnly,
        Named,
    }

    fn any_scenario_approver() -> impl Strategy<Value = ScenarioApprover> {
        prop_oneof![Just(ScenarioApprover::Blank), Just(ScenarioApprover::WhitespaceOnly), Just(ScenarioApprover::Named)]
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ScenarioPostState {
        Untouched,
        Rejected,
        RolledBack,
    }

    fn any_scenario_post_state() -> impl Strategy<Value = ScenarioPostState> {
        prop_oneof![Just(ScenarioPostState::Untouched), Just(ScenarioPostState::Rejected), Just(ScenarioPostState::RolledBack)]
    }

    fn approver_str(kind: ScenarioApprover) -> &'static str {
        match kind {
            ScenarioApprover::Blank => "",
            ScenarioApprover::WhitespaceOnly => "   ",
            ScenarioApprover::Named => "luke@0.A",
        }
    }

    /// Builds one scenario: proposes, optionally judges with `verdict`,
    /// optionally mutates state per `post_state`, then attempts
    /// [`mint_apply_request`]. Returns `(is_ok, receipt_count_after)`.
    fn run_scenario(verdict: ScenarioVerdict, approver: ScenarioApprover, post_state: ScenarioPostState) -> (bool, usize) {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.proposer"));

        if verdict != ScenarioVerdict::NoEvaluation {
            let judged_verdict = match verdict {
                ScenarioVerdict::Accept => Verdict::Accept,
                ScenarioVerdict::Reject => Verdict::Reject,
                ScenarioVerdict::Inconclusive => Verdict::Inconclusive,
                ScenarioVerdict::NoEvaluation => unreachable!("guarded above"),
            };
            let judge = FixedVerdictJudge::new("loom.judge", judged_verdict);
            loop_
                .submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral())
                .expect("distinct-judge submission always succeeds");

            match post_state {
                ScenarioPostState::Untouched => {}
                ScenarioPostState::Rejected => {
                    let _ = loop_.reject(&id);
                }
                ScenarioPostState::RolledBack => {
                    let _ = loop_.mark_rolled_back(&id);
                }
            }
        }

        let mut ledger = ledger();
        let result = mint_apply_request(&loop_, &mut ledger, &id, approver_str(approver), ts());
        (result.is_ok(), ledger.receipt_count())
    }

    proptest! {
        #[test]
        fn mint_apply_request_property_ok_iff_accept_untouched_named_approver(
            verdict in any_scenario_verdict(),
            approver in any_scenario_approver(),
            post_state in any_scenario_post_state(),
        ) {
            let (is_ok, _) = run_scenario(verdict, approver, post_state);
            let should_be_ok = verdict == ScenarioVerdict::Accept
                && approver == ScenarioApprover::Named
                && post_state == ScenarioPostState::Untouched;
            assert_eq!(is_ok, should_be_ok);
        }

        #[test]
        fn mint_apply_request_property_always_mints_exactly_one_receipt_with_a_valid_ts(
            verdict in any_scenario_verdict(),
            approver in any_scenario_approver(),
            post_state in any_scenario_post_state(),
        ) {
            let (_, receipt_count) = run_scenario(verdict, approver, post_state);
            assert_eq!(receipt_count, 1, "every reachable branch with a valid ts mints exactly one receipt");
        }

        #[test]
        fn mint_apply_request_property_refusals_are_always_blocked_never_pass(
            verdict in any_scenario_verdict(),
            approver in any_scenario_approver(),
            post_state in any_scenario_post_state(),
        ) {
            let mut loop_ = EvolutionLoop::new();
            let id = loop_.propose(drafted_proposal("p-1", "loom.proposer"));
            if verdict != ScenarioVerdict::NoEvaluation {
                let judged_verdict = match verdict {
                    ScenarioVerdict::Accept => Verdict::Accept,
                    ScenarioVerdict::Reject => Verdict::Reject,
                    ScenarioVerdict::Inconclusive => Verdict::Inconclusive,
                    ScenarioVerdict::NoEvaluation => unreachable!("guarded above"),
                };
                let judge = FixedVerdictJudge::new("loom.judge", judged_verdict);
                loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral()).unwrap();
                match post_state {
                    ScenarioPostState::Untouched => {}
                    ScenarioPostState::Rejected => { let _ = loop_.reject(&id); }
                    ScenarioPostState::RolledBack => { let _ = loop_.mark_rolled_back(&id); }
                }
            }
            let mut ledger = ledger();
            let result = mint_apply_request(&loop_, &mut ledger, &id, approver_str(approver), ts());
            let minted_verdict = ledger.receipts()[0].verdict;
            if result.is_ok() {
                assert_eq!(minted_verdict, ll_core::Verdict::Pass);
            } else {
                assert_eq!(minted_verdict, ll_core::Verdict::Blocked);
            }
        }

        #[test]
        fn resolve_receipt_property_never_succeeds_for_an_arbitrary_unsealed_string(raw_id in "[a-z0-9-]{1,32}") {
            let ledger = ledger();
            // A freshly built ledger has sealed nothing yet, so no
            // arbitrarily generated id string can ever resolve.
            assert!(ledger.resolve_receipt(&raw_id).is_err());
        }
    }
}
