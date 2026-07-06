//! The MVP loop (T2.5): `create -> seat -> dispatch -> wait -> score ->
//! metabolize -> reseat`, driven end-to-end over a **STUB actuator** (no
//! live process/service actuation — an honest, unarmed boundary; a real
//! actuator is a later, `factory.authorize.*`-gated phase).
//!
//! ## What drives each arrow
//!
//! Two of the seven arrows are minted entirely by `ll-loom`'s own, already-
//! sealed surface: [`ll_loom::seat`] (`create -> seat`, mints `"seat.create"`)
//! and [`ll_loom::reseat`] (`reseat`, mints `"seat.reseat"`). One arrow's
//! receipt is minted by `ll-loom` but appended to the chain here
//! ([`ll_loom::MetabolizeDoor::admit`], which returns an
//! [`ll_loom::AdmitReceipt`] without itself owning a [`ReceiptChain`] to
//! append into — `ll-loom`'s metabolize module deliberately takes no chain
//! parameter, so the caller mints the append). The remaining four arrows
//! (`create`'s own contract-registration receipt, `dispatch`, `wait`,
//! `score`) have no equivalent in `ll-loom` at this phase (P2's `ll-loom`
//! surface is contracts/lifecycle/seating/scoring/metabolize as separate,
//! composable modules — no `run`/`wait`/`score` transition setter exists on
//! [`ll_loom::Seat`] beyond `seat`/`reseat`; see `ll_daemon::api`'s module
//! docs for the identical "do not invent a `LoomEngine` type inside
//! `ll-loom`" boundary this module also observes), so this fiber mints and
//! appends those four receipts directly, using exactly the same
//! `LatticeReceipt::new` + `ReceiptChain::append` pattern
//! `ll_loom::seating`/`ll_daemon::mirror` already establish.
//!
//! ## The `MvpLoop` "engine"
//!
//! [`MvpLoop`] bundles everything one MVP run needs: the loom's own
//! [`LoomContract`]/[`Seat`] once built, the shared [`ReceiptChain`], a
//! [`ScoringLedger`], and a [`MetabolizeDoor`] — composed here in
//! `ll-daemon`, not a `LoomEngine` type inside `ll-loom` (that crate exposes
//! no such type at this phase). It also tracks its own [`LoomState`]
//! independent of [`Seat`]'s private, seat/reseat-only state field: `Seat`
//! only ever reports `Seated` (freshly seated, or landed back from a
//! `Reseating` waypoint) — there is no public API to advance a `Seat`
//! through `Running`/`Waiting`/`Scored`/`Metabolized` at this phase. This
//! module's own `state` field is the authoritative record of how far *this
//! MVP run* has progressed through the lifecycle FSM, validated at every
//! step through the same public [`LoomState::transition`] every other
//! lifecycle-aware module in the lattice uses — never a fabricated or
//! silently-skipped transition.
//!
//! ## Hub usage
//!
//! `dispatch` publishes the stub actuator's outcome onto
//! `lattice://dev/loom_seats` (the topic registry's own doc note: "looms
//! seated in bay (empty-honest until P2 engine)" — this fiber *is* that P2
//! engine's first producer). `wait` reads it back via
//! [`crate::hub::TopicHub::latest`] (never [`crate::hub::TopicHub::drain`]:
//! draining is reserved for the daemon's own Zellij-pipe publisher loop —
//! see [`crate::hub`]'s module docs — and this module must not compete with
//! it for the same frame).
//!
//! ## Every arrow receipted; the chain verifies end-to-end
//!
//! [`run_mvp`] returns the resulting [`ReceiptChain`]; calling
//! [`ReceiptChain::verify_full`] on it always succeeds for an untampered run
//! (proven by this module's own tests, and re-proven independently by
//! `tests/mvp_loop.rs`). The same chain, serialized via
//! [`ll_core::to_chain_json`] and re-parsed via
//! [`ll_core::parse_chain_json`]/[`ReceiptChain::from_receipts`], is exactly
//! what `lattice receipt verify --chain <path>` (`ll_cli::cmd::receipt`)
//! verifies — the CLI leaf is a general-purpose chain-file verifier, not
//! hard-wired to this module, but this module's output is real, valid
//! `lattice.receipt.v1` chain data that leaf will always accept.

use ll_core::{
    BayId, Evidence, LatticeReceipt, LoomId, PermissionClass, ReceiptChain, ReceiptId, SeatId,
    Verdict,
};
use ll_loom::{
    reseat, seat as loom_seat, CapabilityFloor, ContractError, LifecycleError, LoomContract,
    LoomEnvelope, LoomIdentity, LoomState, LoomType, MetabolizeDoor, MetabolizeError, ProofFloor,
    ScoringError, ScoringLedger, ScoringRow, Seat, SeatError, SeatPlacement,
};
use ll_memory::{Capsule, CapsuleError};
use serde_json::json;

use crate::hub::{HubError, TopicHub};
use crate::topics::FrameState;

/// The `lattice://` topic [`MvpLoop::step_dispatch`] publishes the stub
/// actuator's outcome onto, and [`MvpLoop::step_wait`] reads back — see the
/// module docs for why this is a non-destructive [`TopicHub::latest`] read,
/// never a [`TopicHub::drain`].
pub const MVP_LOOM_TOPIC: &str = "lattice://dev/loom_seats";

/// The default `lattice.receipt.v1` timestamp [`MvpRequest::new`] uses
/// unless overridden via [`MvpRequest::with_ts`].
const DEFAULT_TS: &str = "2026-07-06T12:00:00Z";

/// The default seat-placement memory-continuity token [`MvpRequest::new`]
/// uses unless overridden via [`MvpRequest::with_memory_token`].
const DEFAULT_MEMORY_TOKEN: &str = "mvp-memory-token";

/// The visible formula string [`MvpLoop::step_score`] records on every
/// `"mvp_actuator_pass"` [`ScoringRow`] it appends (the visible-formula law:
/// a computed value is never a bare number with a hidden derivation).
const SCORE_FORMULA: &str = "1.0 if stub_actuator_verdict.is_green() else 0.0";

/// A deterministic, valid 64-character lowercase-hex stub genome hash: T2.5
/// is out of genome-binding's scope (that is T2.2's own `genome_hash` field
/// contract, already satisfied structurally by any valid hex digest), so
/// this module uses the same placeholder value `ll_loom::seating`'s own
/// tests already establish (`"a".repeat(64)`) rather than inventing a new
/// convention.
fn stub_genome_hash() -> String {
    "a".repeat(64)
}

/// Every fallible outcome an [`MvpLoop`] step (or [`run_mvp`]) can return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MvpError {
    /// [`MvpLoop::step_create`] was called more than once on the same
    /// engine.
    AlreadyCreated,
    /// A step that needs a contract ([`MvpLoop::step_seat`]) was called
    /// before [`MvpLoop::step_create`].
    NoContract,
    /// [`MvpLoop::step_seat`] was called more than once on the same engine.
    AlreadySeated,
    /// A step that needs a seat (`dispatch`/`wait`/`score`/`metabolize`/
    /// `reseat`) was called before [`MvpLoop::step_seat`].
    NoSeat,
    /// [`MvpLoop::step_score`] was called before [`MvpLoop::step_dispatch`]
    /// ever recorded a stub actuator result.
    NoDispatchResult,
    /// [`MvpLoop::step_metabolize`] was called before [`MvpLoop::step_score`]
    /// ever recorded a score.
    NoScore,
    /// [`MvpLoop::step_reseat`] was called before the engine reached
    /// [`LoomState::Metabolized`].
    OutOfOrder {
        /// The [`LoomState`] this step required.
        expected: LoomState,
        /// The [`LoomState`] the engine was actually at.
        actual: LoomState,
    },
    /// A typed lattice identifier (`loom_id`/`bay_id`/`seat_id`/receipt id)
    /// failed `ll-core`'s charset validation.
    Id(ll_core::CoreError),
    /// [`LoomContract::new`]/[`LoomContract::validate`] rejected the
    /// contract this run built.
    Contract(ContractError),
    /// [`ll_loom::seat`]/[`ll_loom::reseat`] rejected the seat/reseat
    /// operation.
    Seat(SeatError),
    /// This engine's own [`LoomState`] tracker could not legally reach the
    /// state a step required.
    Lifecycle(LifecycleError),
    /// Minting or appending a [`LatticeReceipt`] into the shared
    /// [`ReceiptChain`] failed.
    Receipt(ll_core::CoreError),
    /// Publishing the dispatch outcome onto [`MVP_LOOM_TOPIC`] failed.
    Hub(HubError),
    /// [`MvpLoop::step_wait`] found no frame published on [`MVP_LOOM_TOPIC`]
    /// (i.e. `dispatch` was never called, or the hub was never given a
    /// chance to observe it) — an honest failure, never fabricated as a
    /// successful wait.
    WaitFrameMissing,
    /// [`ScoringRow::new`]/[`ScoringLedger::append`] rejected the score row
    /// this run built.
    Scoring(ScoringError),
    /// Building the metabolize capsule failed (an out-of-band defect —
    /// every capsule this module builds chains onto the store's own
    /// `expected_next_prev_hash`, which is always a well-formed digest).
    Capsule(CapsuleError),
    /// [`MetabolizeDoor::admit`] refused the capsule (store rejection or a
    /// malformed receipt actor/timestamp).
    Metabolize(MetabolizeError),
}

impl std::fmt::Display for MvpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MvpError::AlreadyCreated => write!(f, "step_create was already called on this engine"),
            MvpError::NoContract => write!(f, "no contract yet: call step_create first"),
            MvpError::AlreadySeated => write!(f, "step_seat was already called on this engine"),
            MvpError::NoSeat => write!(f, "no seat yet: call step_seat first"),
            MvpError::NoDispatchResult => {
                write!(f, "no dispatch result yet: call step_dispatch first")
            }
            MvpError::NoScore => write!(f, "no score yet: call step_score first"),
            MvpError::OutOfOrder { expected, actual } => write!(
                f,
                "this step requires the engine at '{expected}', but it is at '{actual}'"
            ),
            MvpError::Id(err) => write!(f, "invalid lattice identifier: {err}"),
            MvpError::Contract(err) => write!(f, "contract error: {err}"),
            MvpError::Seat(err) => write!(f, "seat error: {err}"),
            MvpError::Lifecycle(err) => write!(f, "lifecycle error: {err}"),
            MvpError::Receipt(err) => write!(f, "receipt chain error: {err}"),
            MvpError::Hub(err) => write!(f, "hub error: {err}"),
            MvpError::WaitFrameMissing => {
                write!(f, "wait found no frame published on '{MVP_LOOM_TOPIC}'")
            }
            MvpError::Scoring(err) => write!(f, "scoring error: {err}"),
            MvpError::Capsule(err) => write!(f, "capsule error: {err}"),
            MvpError::Metabolize(err) => write!(f, "metabolize error: {err}"),
        }
    }
}

impl std::error::Error for MvpError {}

/// A stub actuator (T2.5): simulates a loom's dispatched task completing
/// with a deterministic, synchronous result. Never touches a live process,
/// service, or external system — the MVP loop's honest, unarmed boundary (a
/// genuine actuator is a later, `factory.authorize.*`-gated phase).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StubActuator;

impl StubActuator {
    /// Builds a new stub actuator. Stateless: every instance behaves
    /// identically.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Simulates dispatching `task`, returning a deterministic result:
    /// [`Verdict::Fail`] if `task` contains the substring `"fail"`
    /// (case-insensitive), [`Verdict::Pass`] otherwise. This is deliberate:
    /// a stub that always reports success would violate the habitat's
    /// honest-degraded law by construction — this actuator can genuinely
    /// report failure, and the MVP loop still receipts (and its chain still
    /// verifies) that honest failure rather than silently upgrading it to
    /// green.
    #[must_use]
    pub fn dispatch(&self, task: &str) -> StubDispatchResult {
        let (verdict, output) = if task.to_ascii_lowercase().contains("fail") {
            (
                Verdict::Fail,
                format!("stub-actuator: simulated FAILURE of '{task}'"),
            )
        } else {
            (
                Verdict::Pass,
                format!("stub-actuator: simulated completion of '{task}'"),
            )
        };
        StubDispatchResult {
            task: task.to_string(),
            verdict,
            output,
        }
    }
}

/// The result of one [`StubActuator::dispatch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubDispatchResult {
    /// The task name that was dispatched.
    pub task: String,
    /// The stub actuator's verdict for this task (see
    /// [`StubActuator::dispatch`]).
    pub verdict: Verdict,
    /// A human-readable description of the simulated outcome.
    pub output: String,
}

/// The caller-supplied parameters one MVP run needs: which loom/bay/seat to
/// create, seat, dispatch, and reseat, plus provenance (`actor`/`ts`) for
/// every receipt minted along the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MvpRequest {
    /// This run's loom identifier.
    pub loom_id: String,
    /// The bay [`MvpLoop::step_seat`] seats the loom into.
    pub bay_id: String,
    /// The bay's own envelope ceiling at seat time (defaults to
    /// [`Self::envelope`]; override via [`Self::with_bay_envelope`] to
    /// exercise an envelope-exceeds-bay rejection).
    pub bay_envelope: LoomEnvelope,
    /// The bay [`MvpLoop::step_reseat`] moves the loom to.
    pub reseat_bay_id: String,
    /// The reseat target bay's own envelope ceiling (defaults to
    /// [`Self::envelope`]; override via [`Self::with_reseat_bay_envelope`]).
    pub reseat_bay_envelope: LoomEnvelope,
    /// The seat identifier within `bay_id`/`reseat_bay_id`.
    pub seat_id: String,
    /// The seat-placement memory-continuity handle.
    pub memory_token: String,
    /// This loom's own permission-envelope ceiling.
    pub envelope: LoomEnvelope,
    /// The task name [`MvpLoop::step_dispatch`] hands the stub actuator.
    pub task: String,
    /// Who/what performed every action this run receipts.
    pub actor: String,
    /// The RFC 3339 UTC timestamp every receipt this run mints carries.
    pub ts: String,
}

impl MvpRequest {
    /// Builds a new `MvpRequest`, defaulting `bay_envelope`/
    /// `reseat_bay_envelope` to `envelope`, `memory_token` to
    /// [`DEFAULT_MEMORY_TOKEN`], and `ts` to [`DEFAULT_TS`].
    #[must_use]
    pub fn new(
        loom_id: impl Into<String>,
        bay_id: impl Into<String>,
        reseat_bay_id: impl Into<String>,
        seat_id: impl Into<String>,
        envelope: LoomEnvelope,
        task: impl Into<String>,
        actor: impl Into<String>,
    ) -> Self {
        Self {
            loom_id: loom_id.into(),
            bay_id: bay_id.into(),
            bay_envelope: envelope,
            reseat_bay_id: reseat_bay_id.into(),
            reseat_bay_envelope: envelope,
            seat_id: seat_id.into(),
            memory_token: DEFAULT_MEMORY_TOKEN.to_string(),
            envelope,
            task: task.into(),
            actor: actor.into(),
            ts: DEFAULT_TS.to_string(),
        }
    }

    /// Overrides the seat-time bay envelope, returning `self` for chaining.
    #[must_use]
    pub fn with_bay_envelope(mut self, envelope: LoomEnvelope) -> Self {
        self.bay_envelope = envelope;
        self
    }

    /// Overrides the reseat-time target bay envelope, returning `self` for
    /// chaining.
    #[must_use]
    pub fn with_reseat_bay_envelope(mut self, envelope: LoomEnvelope) -> Self {
        self.reseat_bay_envelope = envelope;
        self
    }

    /// Overrides the seat-placement memory token, returning `self` for
    /// chaining.
    #[must_use]
    pub fn with_memory_token(mut self, token: impl Into<String>) -> Self {
        self.memory_token = token.into();
        self
    }

    /// Overrides the receipt timestamp, returning `self` for chaining.
    #[must_use]
    pub fn with_ts(mut self, ts: impl Into<String>) -> Self {
        self.ts = ts.into();
        self
    }
}

/// The MVP loop's engine state (T2.5): a lightweight, `ll-daemon`-local
/// bundle of the pieces one full loom lifecycle needs — **not** a
/// `LoomEngine` type inside `ll-loom` (see the module docs). Composes a
/// [`LoomContract`] (once built), a [`Seat`] (once seated), the shared
/// [`ReceiptChain`], a [`ScoringLedger`], a [`MetabolizeDoor`], and a
/// [`StubActuator`].
#[derive(Debug, Clone)]
pub struct MvpLoop {
    request: MvpRequest,
    chain: ReceiptChain,
    ledger: ScoringLedger,
    door: MetabolizeDoor,
    actuator: StubActuator,
    contract: Option<LoomContract>,
    seat: Option<Seat>,
    state: LoomState,
    last_dispatch: Option<StubDispatchResult>,
    last_score: Option<f64>,
}

impl MvpLoop {
    /// Builds a new, empty MVP engine: an empty [`ReceiptChain`] with
    /// `checkpoint_interval`, an empty [`ScoringLedger`], a fresh
    /// [`MetabolizeDoor`], and no contract/seat yet — [`LoomState::Drafted`]
    /// is the natural pre-create placeholder (no lifecycle event has
    /// occurred yet).
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::Receipt`] if `checkpoint_interval` is zero (see
    /// [`ReceiptChain::new`]).
    pub fn new(checkpoint_interval: usize, request: MvpRequest) -> Result<Self, MvpError> {
        let chain = ReceiptChain::new(checkpoint_interval).map_err(MvpError::Receipt)?;
        Ok(Self {
            request,
            chain,
            ledger: ScoringLedger::new(),
            door: MetabolizeDoor::new(),
            actuator: StubActuator::new(),
            contract: None,
            seat: None,
            state: LoomState::Drafted,
            last_dispatch: None,
            last_score: None,
        })
    }

    /// This engine's [`MvpRequest`].
    #[must_use]
    pub fn request(&self) -> &MvpRequest {
        &self.request
    }

    /// This engine's [`ReceiptChain`] so far.
    #[must_use]
    pub fn chain(&self) -> &ReceiptChain {
        &self.chain
    }

    /// This engine's [`ScoringLedger`] so far.
    #[must_use]
    pub fn ledger(&self) -> &ScoringLedger {
        &self.ledger
    }

    /// This engine's [`MetabolizeDoor`] (its admission count grows by one
    /// per successful [`Self::step_metabolize`] call).
    #[must_use]
    pub fn metabolize_door(&self) -> &MetabolizeDoor {
        &self.door
    }

    /// This engine's built [`LoomContract`], once [`Self::step_create`] has
    /// run.
    #[must_use]
    pub fn contract(&self) -> Option<&LoomContract> {
        self.contract.as_ref()
    }

    /// This engine's current [`Seat`], once [`Self::step_seat`] has run
    /// (updated in place by [`Self::step_reseat`]).
    #[must_use]
    pub fn current_seat(&self) -> Option<&Seat> {
        self.seat.as_ref()
    }

    /// This engine's own tracked [`LoomState`] (see the module docs for why
    /// this is tracked here rather than read off [`Seat`]).
    #[must_use]
    pub fn current_state(&self) -> LoomState {
        self.state
    }

    /// The most recent [`StubDispatchResult`], once [`Self::step_dispatch`]
    /// has run.
    #[must_use]
    pub fn last_dispatch(&self) -> Option<&StubDispatchResult> {
        self.last_dispatch.as_ref()
    }

    /// The most recently recorded score, once [`Self::step_score`] has run.
    #[must_use]
    pub fn last_score(&self) -> Option<f64> {
        self.last_score
    }

    /// `create`: builds this run's [`LoomContract`] and mints a
    /// `"loom.create"` receipt evidencing its `loom_id`/`genome_hash`/
    /// content hash.
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::AlreadyCreated`] if called more than once,
    /// [`MvpError::Contract`] if the built contract fails
    /// [`LoomContract::validate`] (e.g. an invalid `loom_id` charset) or if
    /// [`LoomContract::content_hash`] fails to serialize it,
    /// [`MvpError::Id`] if `loom_id`/the minted receipt id fail `ll-core`'s
    /// charset validation, or [`MvpError::Receipt`] if minting or appending
    /// the receipt fails.
    pub fn step_create(&mut self) -> Result<ReceiptId, MvpError> {
        if self.contract.is_some() {
            return Err(MvpError::AlreadyCreated);
        }
        let identity = LoomIdentity::new(
            self.request.loom_id.clone(),
            LoomType::SequentialStage,
            "ll-genesis",
            self.request.actor.clone(),
        );
        let contract = LoomContract::new(
            "0.1.0",
            identity,
            stub_genome_hash(),
            CapabilityFloor::T1,
            ProofFloor::P2Behavioral,
            self.request.envelope,
            Vec::new(),
        )
        .map_err(MvpError::Contract)?;

        let loom_id = LoomId::new(self.request.loom_id.clone()).map_err(MvpError::Id)?;
        let receipt_id =
            ReceiptId::new(format!("loom-create-{:04}", self.chain.len())).map_err(MvpError::Id)?;
        // `content_hash` is fallible (HIGH-2: a future serialize regression
        // must surface loudly, never silently collapse two contracts onto
        // the same hash) -- propagated here rather than unwrapped.
        let content_hash = contract.content_hash().map_err(MvpError::Contract)?;
        let evidence = vec![
            Evidence::new("loom_id", loom_id.as_str()),
            Evidence::new("genome_hash", contract.genome_hash.clone()),
            Evidence::new("content_hash", content_hash),
        ];
        let receipt = LatticeReceipt::new(
            receipt_id.clone(),
            self.request.ts.clone(),
            self.request.actor.clone(),
            "loom.create",
            PermissionClass::LocalWrite,
            Verdict::Pass,
            evidence,
        )
        .map_err(MvpError::Receipt)?
        .with_loom_id(loom_id);
        self.chain.append(receipt).map_err(MvpError::Receipt)?;

        self.contract = Some(contract);
        self.state = LoomState::Drafted;
        Ok(receipt_id)
    }

    /// `seat`: seats this run's contract into `request.bay_id` (envelope
    /// `request.bay_envelope`), delegating the `Drafted -> Seated`
    /// transition and `"seat.create"` receipt minting entirely to
    /// [`ll_loom::seat`].
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::NoContract`] if [`Self::step_create`] has not run
    /// yet, [`MvpError::AlreadySeated`] if called more than once,
    /// [`MvpError::Id`] if `bay_id`/`seat_id` fail charset validation, or
    /// [`MvpError::Seat`] if [`ll_loom::seat`] rejects the placement (an
    /// envelope-exceeds-bay mismatch, a blank memory token, or a receipt
    /// failure).
    pub fn step_seat(&mut self) -> Result<ReceiptId, MvpError> {
        let contract = self.contract.clone().ok_or(MvpError::NoContract)?;
        if self.seat.is_some() {
            return Err(MvpError::AlreadySeated);
        }
        let bay_id = BayId::new(self.request.bay_id.clone()).map_err(MvpError::Id)?;
        let seat_id = SeatId::new(self.request.seat_id.clone()).map_err(MvpError::Id)?;
        let placement = SeatPlacement::new(
            bay_id,
            seat_id,
            self.request.memory_token.clone(),
            self.request.actor.clone(),
            self.request.ts.clone(),
        );
        let seat = loom_seat(
            &contract,
            self.request.bay_envelope,
            &mut self.chain,
            placement,
        )
        .map_err(MvpError::Seat)?;
        let receipt_id = seat.last_receipt_id().clone();
        self.state = seat.state();
        self.seat = Some(seat);
        Ok(receipt_id)
    }

    /// `dispatch`: transitions `Seated -> Running` (or `Waiting -> Running`
    /// if re-dispatching after a prior [`Self::step_wait`]) — or, if the
    /// engine is already at [`LoomState::Running`] (e.g. dispatching a
    /// second task without an intervening [`Self::step_wait`]), leaves the
    /// state untouched rather than attempting an illegal `Running ->
    /// Running` self-transition ([`LoomState::can_transition_to`] never
    /// permits a state to "transition" to itself). Then runs the
    /// [`StubActuator`] against `request.task`, publishes the outcome onto
    /// [`MVP_LOOM_TOPIC`], and mints a `"loom.dispatch"` receipt carrying
    /// the stub actuator's own [`Verdict`] (never silently upgraded to
    /// [`Verdict::Pass`]).
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::NoSeat`] if [`Self::step_seat`] has not run yet,
    /// [`MvpError::Lifecycle`] if the engine is at neither
    /// [`LoomState::Running`] nor a state that can legally reach it,
    /// [`MvpError::Hub`] if publishing to [`MVP_LOOM_TOPIC`] fails,
    /// [`MvpError::Id`] if the minted receipt id fails charset validation,
    /// or [`MvpError::Receipt`] if minting or appending the receipt fails.
    pub fn step_dispatch(&mut self, hub: &TopicHub) -> Result<ReceiptId, MvpError> {
        let seat = self.seat.clone().ok_or(MvpError::NoSeat)?;
        if self.state != LoomState::Running {
            self.state = self
                .state
                .transition(LoomState::Running)
                .map_err(MvpError::Lifecycle)?;
        }

        let result = self.actuator.dispatch(&self.request.task);

        let payload = json!({
            "loom_id": seat.loom_id().as_str(),
            "bay_id": seat.bay_id().as_str(),
            "seat_id": seat.seat_id().as_str(),
            "task": result.task,
            "verdict": result.verdict.as_str(),
            "output": result.output,
        });
        let sequence = hub
            .publish(MVP_LOOM_TOPIC, FrameState::Live, payload)
            .map_err(MvpError::Hub)?;

        let receipt_id = ReceiptId::new(format!("loom-dispatch-{:04}", self.chain.len()))
            .map_err(MvpError::Id)?;
        let evidence = vec![
            Evidence::new("task", result.task.clone()),
            Evidence::new("verdict", result.verdict.as_str()),
            Evidence::new("output", result.output.clone()),
            Evidence::new("hub_sequence", sequence.to_string()),
        ];
        let receipt = LatticeReceipt::new(
            receipt_id.clone(),
            self.request.ts.clone(),
            self.request.actor.clone(),
            "loom.dispatch",
            PermissionClass::ProcessControl,
            result.verdict,
            evidence,
        )
        .map_err(MvpError::Receipt)?
        .with_bay_id(seat.bay_id().clone())
        .with_loom_id(seat.loom_id().clone())
        .with_seat_id(seat.seat_id().clone());
        self.chain.append(receipt).map_err(MvpError::Receipt)?;

        self.last_dispatch = Some(result);
        Ok(receipt_id)
    }

    /// `wait`: transitions `Running -> Waiting`, observes
    /// [`MVP_LOOM_TOPIC`]'s current frame via [`TopicHub::latest`] (never
    /// [`TopicHub::drain`] — see the module docs), transitions back
    /// `Waiting -> Running`, and mints a `"loom.wait"` receipt evidencing
    /// what was observed.
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::NoSeat`] if [`Self::step_seat`] has not run yet,
    /// [`MvpError::Lifecycle`] if the engine cannot legally reach
    /// [`LoomState::Waiting`] (or, having reached it, cannot legally return
    /// to [`LoomState::Running`]), [`MvpError::WaitFrameMissing`] if
    /// [`MVP_LOOM_TOPIC`] has no frame published yet (the engine is left at
    /// [`LoomState::Waiting`] in this case — an honest reflection that it
    /// really is still waiting), [`MvpError::Id`] if the minted receipt id
    /// fails charset validation, or [`MvpError::Receipt`] if minting or
    /// appending the receipt fails.
    pub fn step_wait(&mut self, hub: &TopicHub) -> Result<ReceiptId, MvpError> {
        let seat = self.seat.clone().ok_or(MvpError::NoSeat)?;
        self.state = self
            .state
            .transition(LoomState::Waiting)
            .map_err(MvpError::Lifecycle)?;

        let frame = hub
            .latest(MVP_LOOM_TOPIC)
            .ok_or(MvpError::WaitFrameMissing)?;

        self.state = self
            .state
            .transition(LoomState::Running)
            .map_err(MvpError::Lifecycle)?;

        let receipt_id =
            ReceiptId::new(format!("loom-wait-{:04}", self.chain.len())).map_err(MvpError::Id)?;
        let evidence = vec![
            Evidence::new("observed_topic", MVP_LOOM_TOPIC),
            Evidence::new("observed_sequence", frame.sequence.to_string()),
            Evidence::new("observed_state", frame.state.wire_name()),
            Evidence::new("age_ms", frame.age_ms.to_string()),
        ];
        let receipt = LatticeReceipt::new(
            receipt_id.clone(),
            self.request.ts.clone(),
            self.request.actor.clone(),
            "loom.wait",
            PermissionClass::Read,
            Verdict::Pass,
            evidence,
        )
        .map_err(MvpError::Receipt)?
        .with_bay_id(seat.bay_id().clone())
        .with_loom_id(seat.loom_id().clone())
        .with_seat_id(seat.seat_id().clone());
        self.chain.append(receipt).map_err(MvpError::Receipt)?;
        Ok(receipt_id)
    }

    /// `score`: transitions `Running -> Scored`, computes a `"mvp_actuator_pass"`
    /// [`ScoringRow`] (`1.0` if the last dispatch's [`Verdict`] was
    /// [`Verdict::Pass`], `0.0` otherwise — the visible formula is recorded
    /// on the row itself), appends it to the [`ScoringLedger`], and mints a
    /// `"loom.score"` receipt carrying the same [`ReceiptId`] as the row (the
    /// row is the claim, the receipt is the proof it is attached to).
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::NoSeat`] if [`Self::step_seat`] has not run yet,
    /// [`MvpError::NoDispatchResult`] if [`Self::step_dispatch`] has not run
    /// yet, [`MvpError::Lifecycle`] if the engine cannot legally reach
    /// [`LoomState::Scored`] from its current state, [`MvpError::Id`] if the
    /// minted receipt id fails charset validation, [`MvpError::Scoring`] if
    /// the built row fails validation, or [`MvpError::Receipt`] if minting or
    /// appending the receipt fails.
    pub fn step_score(&mut self) -> Result<ReceiptId, MvpError> {
        let seat = self.seat.clone().ok_or(MvpError::NoSeat)?;
        let dispatch_result = self
            .last_dispatch
            .clone()
            .ok_or(MvpError::NoDispatchResult)?;
        self.state = self
            .state
            .transition(LoomState::Scored)
            .map_err(MvpError::Lifecycle)?;

        let value = if dispatch_result.verdict.is_green() {
            1.0
        } else {
            0.0
        };

        let receipt_id =
            ReceiptId::new(format!("loom-score-{:04}", self.chain.len())).map_err(MvpError::Id)?;
        let row = ScoringRow::new(
            "mvp_actuator_pass",
            value,
            SCORE_FORMULA,
            receipt_id.clone(),
        )
        .map_err(MvpError::Scoring)?;
        self.ledger.append(row).map_err(MvpError::Scoring)?;

        let evidence = vec![
            Evidence::new("metric", "mvp_actuator_pass"),
            Evidence::new("value", value.to_string()),
            Evidence::new("formula", SCORE_FORMULA),
        ];
        let receipt = LatticeReceipt::new(
            receipt_id.clone(),
            self.request.ts.clone(),
            self.request.actor.clone(),
            "loom.score",
            PermissionClass::LocalWrite,
            Verdict::Pass,
            evidence,
        )
        .map_err(MvpError::Receipt)?
        .with_bay_id(seat.bay_id().clone())
        .with_loom_id(seat.loom_id().clone())
        .with_seat_id(seat.seat_id().clone());
        self.chain.append(receipt).map_err(MvpError::Receipt)?;

        self.last_score = Some(value);
        Ok(receipt_id)
    }

    /// `metabolize`: transitions `Scored -> Metabolized`, builds a
    /// [`Capsule`] summarizing this run (chained onto `store`'s current
    /// tip), admits it through [`MetabolizeDoor::admit`], and appends the
    /// resulting `"metabolize.admit"` receipt to the shared chain (the door
    /// itself mints the receipt but takes no chain to append into — see the
    /// module docs).
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::NoSeat`] if [`Self::step_seat`] has not run yet,
    /// [`MvpError::NoScore`] if [`Self::step_score`] has not run yet,
    /// [`MvpError::Lifecycle`] if the engine cannot legally reach
    /// [`LoomState::Metabolized`] from its current state,
    /// [`MvpError::Capsule`] if the built capsule fails validation,
    /// [`MvpError::Metabolize`] if the store refuses admission, or
    /// [`MvpError::Receipt`] if appending the minted receipt fails.
    pub fn step_metabolize(
        &mut self,
        store: &mut ll_memory::CapsuleStore,
    ) -> Result<ReceiptId, MvpError> {
        let seat = self.seat.clone().ok_or(MvpError::NoSeat)?;
        let run_score = self.last_score.ok_or(MvpError::NoScore)?;
        self.state = self
            .state
            .transition(LoomState::Metabolized)
            .map_err(MvpError::Lifecycle)?;

        let content = json!({
            "loom_id": seat.loom_id().as_str(),
            "task": self.request.task,
            "score": run_score,
        });
        let prev_hash = store.expected_next_prev_hash();
        let capsule = Capsule::chained(content, prev_hash).map_err(MvpError::Capsule)?;

        let admitted = self
            .door
            .admit(
                store,
                capsule,
                self.request.actor.clone(),
                self.request.ts.clone(),
            )
            .map_err(MvpError::Metabolize)?;
        let receipt_id = admitted.receipt.id.clone();
        self.chain
            .append(admitted.receipt)
            .map_err(MvpError::Receipt)?;
        Ok(receipt_id)
    }

    /// `reseat`: moves the current [`Seat`] to `request.reseat_bay_id`
    /// (envelope `request.reseat_bay_envelope`), delegating the
    /// `Seated -> Reseating -> Seated` transition and `"seat.reseat"`
    /// receipt minting entirely to [`ll_loom::reseat`]. Only runnable once
    /// this engine has reached [`LoomState::Metabolized`] — the MVP loop's
    /// own ordering law (`create -> seat -> dispatch -> wait -> score ->
    /// metabolize -> reseat`), not a `ll-loom` FSM edge ([`Seat`]'s own
    /// internal state, untouched by this module's `dispatch`/`wait`/
    /// `score`/`metabolize` steps, would in fact still permit an earlier
    /// reseat — see the module docs).
    ///
    /// # Errors
    ///
    /// Returns [`MvpError::OutOfOrder`] if the engine has not yet reached
    /// [`LoomState::Metabolized`], [`MvpError::NoSeat`] if
    /// [`Self::step_seat`] has not run yet, [`MvpError::Id`] if
    /// `reseat_bay_id` fails charset validation, or [`MvpError::Seat`] if
    /// [`ll_loom::reseat`] rejects the move (an envelope-exceeds-bay
    /// mismatch or a receipt failure).
    pub fn step_reseat(&mut self) -> Result<ReceiptId, MvpError> {
        if self.state != LoomState::Metabolized {
            return Err(MvpError::OutOfOrder {
                expected: LoomState::Metabolized,
                actual: self.state,
            });
        }
        let existing = self.seat.clone().ok_or(MvpError::NoSeat)?;
        let new_bay = BayId::new(self.request.reseat_bay_id.clone()).map_err(MvpError::Id)?;
        let new_seat = reseat(
            &existing,
            new_bay,
            self.request.reseat_bay_envelope,
            &mut self.chain,
            self.request.actor.clone(),
            self.request.ts.clone(),
        )
        .map_err(MvpError::Seat)?;
        let receipt_id = new_seat.last_receipt_id().clone();
        self.state = new_seat.state();
        self.seat = Some(new_seat);
        Ok(receipt_id)
    }
}

/// Runs the full MVP loop end-to-end over `engine`: `create -> seat ->
/// dispatch -> wait -> score -> metabolize -> reseat`, every arrow
/// receipted into `engine`'s shared [`ReceiptChain`], and returns a clone of
/// that chain (which [`ReceiptChain::verify_full`] always accepts for an
/// untampered run — see this module's tests and `tests/mvp_loop.rs`).
///
/// # Errors
///
/// Returns the first [`MvpError`] any step reports (see each
/// [`MvpLoop::step_create`]/[`MvpLoop::step_seat`]/
/// [`MvpLoop::step_dispatch`]/[`MvpLoop::step_wait`]/
/// [`MvpLoop::step_score`]/[`MvpLoop::step_metabolize`]/
/// [`MvpLoop::step_reseat`] doc for its own failure modes); no step after
/// the failing one runs.
pub fn run_mvp(
    hub: &TopicHub,
    engine: &mut MvpLoop,
    store: &mut ll_memory::CapsuleStore,
) -> Result<ReceiptChain, MvpError> {
    engine.step_create()?;
    engine.step_seat()?;
    engine.step_dispatch(hub)?;
    engine.step_wait(hub)?;
    engine.step_score()?;
    engine.step_metabolize(store)?;
    engine.step_reseat()?;
    Ok(engine.chain.clone())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_loom::LoomEnvelope;
    use ll_memory::CapsuleStore;

    use super::{run_mvp, MvpError, MvpLoop, MvpRequest, StubActuator, MVP_LOOM_TOPIC};
    use crate::hub::TopicHub;

    // The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6, mirrored from
    // `ll_daemon::socket`'s and `ll_memory::store`'s own test modules): every
    // capsule-store test gets its own scratch directory so parallel `cargo
    // test` runs never collide on the same file path.
    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_store_path(label: &str) -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-daemon-mvp-loop-test-{}-{label}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir.join("capsules.json")
    }

    fn store(label: &str) -> CapsuleStore {
        CapsuleStore::open(&unique_store_path(label)).expect("opens")
    }

    fn request(loom_id: &str) -> MvpRequest {
        MvpRequest::new(
            loom_id,
            "bay-command",
            "bay-dev",
            "seat-1",
            LoomEnvelope::LocalWrite,
            "run-the-gate",
            "tester",
        )
    }

    fn engine(loom_id: &str) -> MvpLoop {
        MvpLoop::new(1_000, request(loom_id)).expect("valid interval")
    }

    // ---- StubActuator -----------------------------------------------------

    #[test]
    fn mvp_loop_stub_actuator_pass_verdict_for_normal_task() {
        let result = StubActuator::new().dispatch("run-the-gate");
        assert!(result.verdict.is_green());
        assert_eq!(result.task, "run-the-gate");
    }

    #[test]
    fn mvp_loop_stub_actuator_fail_verdict_for_task_containing_fail() {
        let result = StubActuator::new().dispatch("please-fail-this-one");
        assert!(!result.verdict.is_green());
        assert_eq!(result.verdict, ll_core::Verdict::Fail);
    }

    #[test]
    fn mvp_loop_stub_actuator_fail_is_case_insensitive() {
        let result = StubActuator::new().dispatch("FAIL-loudly");
        assert_eq!(result.verdict, ll_core::Verdict::Fail);
    }

    #[test]
    fn mvp_loop_stub_actuator_output_names_the_task() {
        let result = StubActuator::new().dispatch("my-special-task");
        assert!(result.output.contains("my-special-task"));
    }

    #[test]
    fn mvp_loop_stub_actuator_default_and_new_are_equivalent() {
        assert_eq!(StubActuator, StubActuator::new());
    }

    // ---- MvpRequest builder -------------------------------------------------

    #[test]
    fn mvp_loop_request_builder_sets_default_memory_token() {
        let r = request("loom-a");
        assert_eq!(r.memory_token, "mvp-memory-token");
    }

    #[test]
    fn mvp_loop_request_builder_default_ts_is_well_formed() {
        let r = request("loom-a");
        assert!(ll_core::is_valid_lattice_timestamp(&r.ts));
    }

    #[test]
    fn mvp_loop_request_with_memory_token_overrides_default() {
        let r = request("loom-a").with_memory_token("custom-token");
        assert_eq!(r.memory_token, "custom-token");
    }

    #[test]
    fn mvp_loop_request_with_ts_overrides_default() {
        let r = request("loom-a").with_ts("2026-01-01T00:00:00Z");
        assert_eq!(r.ts, "2026-01-01T00:00:00Z");
    }

    #[test]
    fn mvp_loop_request_bay_envelope_defaults_to_loom_envelope() {
        let r = request("loom-a");
        assert_eq!(r.bay_envelope, r.envelope);
        assert_eq!(r.reseat_bay_envelope, r.envelope);
    }

    #[test]
    fn mvp_loop_request_with_bay_envelope_overrides_default() {
        let r = request("loom-a").with_bay_envelope(LoomEnvelope::Read);
        assert_eq!(r.bay_envelope, LoomEnvelope::Read);
    }

    // ---- MvpLoop::new -------------------------------------------------------

    #[test]
    fn mvp_loop_new_builds_empty_chain() {
        let e = engine("loom-a");
        assert!(e.chain().is_empty());
    }

    #[test]
    fn mvp_loop_new_rejects_zero_checkpoint_interval() {
        let err = MvpLoop::new(0, request("loom-a")).expect_err("must fail");
        assert!(matches!(err, MvpError::Receipt(_)));
    }

    #[test]
    fn mvp_loop_new_starts_in_drafted_state() {
        let e = engine("loom-a");
        assert_eq!(e.current_state(), ll_loom::LoomState::Drafted);
    }

    #[test]
    fn mvp_loop_new_has_no_contract_or_seat_yet() {
        let e = engine("loom-a");
        assert!(e.contract().is_none());
        assert!(e.current_seat().is_none());
        assert!(e.last_dispatch().is_none());
        assert!(e.last_score().is_none());
    }

    // ---- step_create --------------------------------------------------------

    #[test]
    fn mvp_loop_step_create_appends_one_receipt() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        assert_eq!(e.chain().len(), 1);
    }

    #[test]
    fn mvp_loop_step_create_sets_contract() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        assert!(e.contract().is_some());
        assert_eq!(e.contract().unwrap().identity.loom_id, "loom-a");
    }

    #[test]
    fn mvp_loop_step_create_receipt_has_loom_id() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        let receipt = &e.chain().receipts()[0];
        assert_eq!(
            receipt.loom_id.as_ref().map(ll_core::LoomId::as_str),
            Some("loom-a")
        );
        assert_eq!(receipt.action, "loom.create");
    }

    #[test]
    fn mvp_loop_step_create_rejects_double_create() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        let err = e.step_create().expect_err("must fail");
        assert_eq!(err, MvpError::AlreadyCreated);
    }

    #[test]
    fn mvp_loop_step_create_rejects_invalid_loom_id_charset() {
        let mut e = engine("loom with spaces");
        let err = e.step_create().expect_err("must fail");
        assert!(matches!(err, MvpError::Contract(_)));
    }

    #[test]
    fn mvp_loop_step_create_receipt_permission_class_is_local_write() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        assert_eq!(
            e.chain().receipts()[0].permission_class,
            ll_core::PermissionClass::LocalWrite
        );
    }

    // ---- step_seat ------------------------------------------------------

    #[test]
    fn mvp_loop_step_seat_requires_create_first() {
        let mut e = engine("loom-a");
        let err = e.step_seat().expect_err("must fail");
        assert_eq!(err, MvpError::NoContract);
    }

    #[test]
    fn mvp_loop_step_seat_transitions_to_seated() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        assert_eq!(e.current_state(), ll_loom::LoomState::Seated);
        assert!(e.current_seat().is_some());
    }

    #[test]
    fn mvp_loop_step_seat_rejects_double_seat() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        let err = e.step_seat().expect_err("must fail");
        assert_eq!(err, MvpError::AlreadySeated);
    }

    #[test]
    fn mvp_loop_step_seat_rejects_envelope_exceeding_bay() {
        let mut e = MvpLoop::new(
            1_000,
            request("loom-a").with_bay_envelope(LoomEnvelope::Read),
        )
        .expect("valid interval");
        // request()'s default loom envelope is LocalWrite > bay's Read.
        e.step_create().expect("creates");
        let err = e.step_seat().expect_err("must fail");
        assert!(matches!(
            err,
            MvpError::Seat(ll_loom::SeatError::EnvelopeExceedsBay { .. })
        ));
    }

    #[test]
    fn mvp_loop_step_seat_rejects_blank_memory_token() {
        let mut e = MvpLoop::new(1_000, request("loom-a").with_memory_token("   "))
            .expect("valid interval");
        e.step_create().expect("creates");
        let err = e.step_seat().expect_err("must fail");
        assert_eq!(err, MvpError::Seat(ll_loom::SeatError::BlankMemoryToken));
    }

    #[test]
    fn mvp_loop_step_seat_receipt_action_is_seat_create() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        assert_eq!(e.chain().receipts()[1].action, "seat.create");
    }

    #[test]
    fn mvp_loop_step_seat_sets_seat_bay_id() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        assert_eq!(e.current_seat().unwrap().bay_id().as_str(), "bay-command");
    }

    // ---- step_dispatch ----------------------------------------------------

    #[test]
    fn mvp_loop_step_dispatch_requires_seat_first() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        let err = e.step_dispatch(&hub).expect_err("must fail");
        assert_eq!(err, MvpError::NoSeat);
    }

    #[test]
    fn mvp_loop_step_dispatch_transitions_to_running() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        assert_eq!(e.current_state(), ll_loom::LoomState::Running);
    }

    #[test]
    fn mvp_loop_step_dispatch_publishes_hub_frame() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        assert!(hub.latest(MVP_LOOM_TOPIC).is_some());
    }

    #[test]
    fn mvp_loop_step_dispatch_records_pass_verdict_for_normal_task() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        assert!(e.last_dispatch().unwrap().verdict.is_green());
        assert_eq!(
            e.chain().receipts().last().unwrap().verdict,
            ll_core::Verdict::Pass
        );
    }

    #[test]
    fn mvp_loop_step_dispatch_records_fail_verdict_for_failing_task() {
        let e = MvpLoop::new(1_000, request("loom-a")).expect("valid interval");
        // rebuild request with a failing task name
        let mut e2 = MvpLoop::new(
            1_000,
            MvpRequest::new(
                "loom-a",
                "bay-command",
                "bay-dev",
                "seat-1",
                LoomEnvelope::LocalWrite,
                "please-fail",
                "tester",
            ),
        )
        .expect("valid interval");
        let hub = TopicHub::new();
        e2.step_create().expect("creates");
        e2.step_seat().expect("seats");
        e2.step_dispatch(&hub).expect("dispatches");
        assert_eq!(e2.last_dispatch().unwrap().verdict, ll_core::Verdict::Fail);
        assert_eq!(
            e2.chain().receipts().last().unwrap().verdict,
            ll_core::Verdict::Fail
        );
        // e (unused otherwise) proves a second independent engine over the
        // same request never collides with e2's chain.
        assert!(e.chain().is_empty());
    }

    #[test]
    fn mvp_loop_step_dispatch_can_run_again_after_wait_resumes_running() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        e.step_wait(&hub).expect("waits");
        e.step_dispatch(&hub).expect("re-dispatches from Running");
        assert_eq!(e.current_state(), ll_loom::LoomState::Running);
    }

    #[test]
    fn mvp_loop_step_dispatch_receipt_carries_seat_ids() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        let receipt = e.chain().receipts().last().unwrap();
        assert_eq!(
            receipt.bay_id.as_ref().map(ll_core::BayId::as_str),
            Some("bay-command")
        );
        assert_eq!(
            receipt.seat_id.as_ref().map(ll_core::SeatId::as_str),
            Some("seat-1")
        );
    }

    // ---- step_wait --------------------------------------------------------

    #[test]
    fn mvp_loop_step_wait_requires_seat_first() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        let err = e.step_wait(&hub).expect_err("must fail");
        assert_eq!(err, MvpError::NoSeat);
    }

    #[test]
    fn mvp_loop_step_wait_rejects_illegal_transition_when_called_before_dispatch() {
        // Seated -> Waiting is not a legal FSM edge (only Running -> Waiting
        // is); calling wait before ever dispatching must fail at the
        // lifecycle-transition step itself, before the hub is ever
        // consulted, and must leave the engine's state unchanged.
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        let err = e
            .step_wait(&hub)
            .expect_err("must fail: Seated cannot reach Waiting directly");
        assert!(matches!(err, MvpError::Lifecycle(_)));
        assert_eq!(
            e.current_state(),
            ll_loom::LoomState::Seated,
            "a failed transition leaves state unchanged"
        );
    }

    #[test]
    fn mvp_loop_step_wait_fails_and_leaves_state_waiting_when_the_hub_has_no_frame() {
        // Dispatch on one hub reaches Running (so wait's own Running ->
        // Waiting edge is legal), then wait is called against a SECOND,
        // never-published-to hub: the transition into Waiting succeeds, but
        // the frame lookup fails honestly — and the engine is left exactly
        // where that honest failure occurred (Waiting), not silently
        // resumed to Running.
        let mut e = engine("loom-a");
        let dispatch_hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&dispatch_hub).expect("dispatches");

        let empty_hub = TopicHub::new();
        let err = e
            .step_wait(&empty_hub)
            .expect_err("must fail: nothing published on this hub");
        assert_eq!(err, MvpError::WaitFrameMissing);
        assert_eq!(e.current_state(), ll_loom::LoomState::Waiting);
    }

    #[test]
    fn mvp_loop_step_wait_transitions_through_waiting_back_to_running() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        e.step_wait(&hub).expect("waits");
        assert_eq!(e.current_state(), ll_loom::LoomState::Running);
    }

    #[test]
    fn mvp_loop_step_wait_receipt_evidence_has_sequence() {
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        e.step_wait(&hub).expect("waits");
        let receipt = e.chain().receipts().last().unwrap();
        assert_eq!(receipt.action, "loom.wait");
        assert!(receipt
            .evidence
            .iter()
            .any(|ev| ev.kind == "observed_sequence"));
    }

    #[test]
    fn mvp_loop_step_wait_does_not_drain_the_hub_frame() {
        // wait uses `latest`, never `drain` — the frame must still be there
        // for a second observer (e.g. a future Dev Glass render) afterwards.
        let mut e = engine("loom-a");
        let hub = TopicHub::new();
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        e.step_wait(&hub).expect("waits");
        assert!(hub.latest(MVP_LOOM_TOPIC).is_some());
    }

    // ---- step_score -----------------------------------------------------

    fn seated_and_dispatched(loom_id: &str, hub: &TopicHub) -> MvpLoop {
        let mut e = engine(loom_id);
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(hub).expect("dispatches");
        e
    }

    #[test]
    fn mvp_loop_step_score_requires_dispatch_result() {
        let mut e = engine("loom-a");
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        let err = e.step_score().expect_err("must fail");
        assert_eq!(err, MvpError::NoDispatchResult);
    }

    #[test]
    fn mvp_loop_step_score_computes_one_for_pass_verdict() {
        let hub = TopicHub::new();
        let mut e = seated_and_dispatched("loom-a", &hub);
        e.step_score().expect("scores");
        assert_eq!(e.last_score(), Some(1.0));
    }

    #[test]
    fn mvp_loop_step_score_computes_zero_for_fail_verdict() {
        let hub = TopicHub::new();
        let mut e = MvpLoop::new(
            1_000,
            MvpRequest::new(
                "loom-a",
                "bay-command",
                "bay-dev",
                "seat-1",
                LoomEnvelope::LocalWrite,
                "must-fail-here",
                "tester",
            ),
        )
        .expect("valid interval");
        e.step_create().expect("creates");
        e.step_seat().expect("seats");
        e.step_dispatch(&hub).expect("dispatches");
        e.step_score().expect("scores");
        assert_eq!(e.last_score(), Some(0.0));
    }

    #[test]
    fn mvp_loop_step_score_appends_ledger_row() {
        let hub = TopicHub::new();
        let mut e = seated_and_dispatched("loom-a", &hub);
        e.step_score().expect("scores");
        assert_eq!(e.ledger().len(), 1);
        assert_eq!(e.ledger().latest_value("mvp_actuator_pass"), Some(1.0));
    }

    #[test]
    fn mvp_loop_step_score_requires_running_state() {
        // The first score call legally moves Running -> Scored. `last_dispatch`
        // is untouched by scoring, so calling step_score a second time still
        // passes the `NoDispatchResult` guard but must now fail the FSM
        // transition itself (Scored -> Scored is not a legal edge — no state
        // ever "transitions" to itself).
        let hub = TopicHub::new();
        let mut e = seated_and_dispatched("loom-a", &hub);
        e.step_score().expect("first score succeeds from Running");
        let err = e
            .step_score()
            .expect_err("second score must fail: state is now Scored, not Running");
        assert!(matches!(err, MvpError::Lifecycle(_)));
    }

    #[test]
    fn mvp_loop_step_score_receipt_id_matches_ledger_row_receipt_id() {
        let hub = TopicHub::new();
        let mut e = seated_and_dispatched("loom-a", &hub);
        let receipt_id = e.step_score().expect("scores");
        assert_eq!(e.ledger().rows()[0].receipt_id, receipt_id);
    }

    // ---- step_metabolize --------------------------------------------------

    fn seated_dispatched_scored(loom_id: &str, hub: &TopicHub) -> MvpLoop {
        let mut e = seated_and_dispatched(loom_id, hub);
        e.step_score().expect("scores");
        e
    }

    #[test]
    fn mvp_loop_step_metabolize_requires_score_first() {
        let hub = TopicHub::new();
        let mut e = seated_and_dispatched("loom-a", &hub);
        let mut store = store("metabolize-requires-score");
        let err = e.step_metabolize(&mut store).expect_err("must fail");
        assert_eq!(err, MvpError::NoScore);
    }

    #[test]
    fn mvp_loop_step_metabolize_admits_capsule_into_store() {
        let hub = TopicHub::new();
        let mut e = seated_dispatched_scored("loom-a", &hub);
        let mut store = store("metabolize-admits");
        e.step_metabolize(&mut store).expect("metabolizes");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn mvp_loop_step_metabolize_appends_receipt_to_chain() {
        let hub = TopicHub::new();
        let mut e = seated_dispatched_scored("loom-a", &hub);
        let mut store = store("metabolize-appends");
        let before = e.chain().len();
        e.step_metabolize(&mut store).expect("metabolizes");
        assert_eq!(e.chain().len(), before + 1);
        assert_eq!(
            e.chain().receipts().last().unwrap().action,
            "metabolize.admit"
        );
    }

    #[test]
    fn mvp_loop_step_metabolize_requires_scored_state() {
        // The first metabolize call legally moves Scored -> Metabolized.
        // `last_score` is untouched by metabolizing, so a second call still
        // passes the `NoScore` guard but must fail the FSM transition itself
        // (Metabolized -> Metabolized is not a legal edge), and — because the
        // guard runs before any capsule is built — the store must not gain a
        // second admission.
        let hub = TopicHub::new();
        let mut e = seated_dispatched_scored("loom-a", &hub);
        let mut store = store("metabolize-requires-scored-state");
        e.step_metabolize(&mut store)
            .expect("first metabolize succeeds from Scored");
        let err = e
            .step_metabolize(&mut store)
            .expect_err("second metabolize must fail: state is now Metabolized");
        assert!(matches!(err, MvpError::Lifecycle(_)));
        assert_eq!(
            store.len(),
            1,
            "the guard must block before a second capsule is admitted"
        );
    }

    #[test]
    fn mvp_loop_step_metabolize_capsule_content_hash_is_valid() {
        let hub = TopicHub::new();
        let mut e = seated_dispatched_scored("loom-a", &hub);
        let mut store = store("metabolize-capsule-valid");
        e.step_metabolize(&mut store).expect("metabolizes");
        assert!(store.capsules()[0].is_valid());
    }

    #[test]
    fn mvp_loop_step_metabolize_transitions_to_metabolized() {
        let hub = TopicHub::new();
        let mut e = seated_dispatched_scored("loom-a", &hub);
        let mut store = store("metabolize-transitions");
        e.step_metabolize(&mut store).expect("metabolizes");
        assert_eq!(e.current_state(), ll_loom::LoomState::Metabolized);
    }

    // ---- step_reseat --------------------------------------------------------

    fn full_run_to_metabolized(loom_id: &str, hub: &TopicHub, store: &mut CapsuleStore) -> MvpLoop {
        let mut e = seated_dispatched_scored(loom_id, hub);
        e.step_metabolize(store).expect("metabolizes");
        e
    }

    #[test]
    fn mvp_loop_step_reseat_requires_metabolized_state() {
        let hub = TopicHub::new();
        let mut e = seated_and_dispatched("loom-a", &hub);
        let err = e.step_reseat().expect_err("must fail");
        assert!(matches!(err, MvpError::OutOfOrder { .. }));
    }

    #[test]
    fn mvp_loop_step_reseat_moves_to_new_bay() {
        let hub = TopicHub::new();
        let mut store = store("reseat-moves");
        let mut e = full_run_to_metabolized("loom-a", &hub, &mut store);
        e.step_reseat().expect("reseats");
        assert_eq!(e.current_seat().unwrap().bay_id().as_str(), "bay-dev");
    }

    #[test]
    fn mvp_loop_step_reseat_preserves_memory_token() {
        let hub = TopicHub::new();
        let mut store = store("reseat-preserves-memory");
        let mut e = full_run_to_metabolized("loom-a", &hub, &mut store);
        e.step_reseat().expect("reseats");
        assert_eq!(e.current_seat().unwrap().memory_token(), "mvp-memory-token");
    }

    #[test]
    fn mvp_loop_step_reseat_preserves_loom_and_seat_id() {
        let hub = TopicHub::new();
        let mut store = store("reseat-preserves-ids");
        let mut e = full_run_to_metabolized("loom-a", &hub, &mut store);
        e.step_reseat().expect("reseats");
        assert_eq!(e.current_seat().unwrap().loom_id().as_str(), "loom-a");
        assert_eq!(e.current_seat().unwrap().seat_id().as_str(), "seat-1");
    }

    #[test]
    fn mvp_loop_step_reseat_rejects_envelope_exceeding_new_bay() {
        let hub = TopicHub::new();
        let mut store = store("reseat-rejects-envelope");
        let mut e = full_run_to_metabolized("loom-a", &hub, &mut store);
        // Force a mismatched reseat target by rebuilding a request whose
        // reseat_bay_envelope is below the loom's own envelope.
        let mut e2 = MvpLoop::new(
            1_000,
            MvpRequest::new(
                "loom-b",
                "bay-command",
                "bay-dev",
                "seat-2",
                LoomEnvelope::LocalWrite,
                "run-the-gate",
                "tester",
            )
            .with_reseat_bay_envelope(LoomEnvelope::Read),
        )
        .expect("valid interval");
        e2.step_create().expect("creates");
        e2.step_seat().expect("seats");
        e2.step_dispatch(&hub).expect("dispatches");
        e2.step_score().expect("scores");
        e2.step_metabolize(&mut store).expect("metabolizes");
        let err = e2.step_reseat().expect_err("must fail");
        assert!(matches!(
            err,
            MvpError::Seat(ll_loom::SeatError::EnvelopeExceedsBay { .. })
        ));
        // e (loom-a) still succeeds normally, proving the two engines are
        // fully independent.
        e.step_reseat().expect("reseats");
    }

    #[test]
    fn mvp_loop_step_reseat_links_to_prior_receipt() {
        let hub = TopicHub::new();
        let mut store = store("reseat-links");
        let mut e = full_run_to_metabolized("loom-a", &hub, &mut store);
        let prior_receipt_id = e.current_seat().unwrap().last_receipt_id().clone();
        e.step_reseat().expect("reseats");
        let reseat_receipt = e.chain().receipts().last().unwrap();
        assert_eq!(
            reseat_receipt.links,
            vec![prior_receipt_id.as_str().to_string()]
        );
    }

    // ---- run_mvp (full loop) ------------------------------------------------

    #[test]
    fn mvp_loop_run_mvp_full_sequence_succeeds() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-full-sequence");
        let mut e = engine("loom-full");
        let chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        assert_eq!(chain.len(), 7);
    }

    #[test]
    fn mvp_loop_run_mvp_produced_chain_verifies_full() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-verifies");
        let mut e = engine("loom-verify");
        let chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mvp_loop_run_mvp_mints_seven_receipts_in_order() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-order");
        let mut e = engine("loom-order");
        let chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        let actions: Vec<&str> = chain.receipts().iter().map(|r| r.action.as_str()).collect();
        assert_eq!(
            actions,
            vec![
                "loom.create",
                "seat.create",
                "loom.dispatch",
                "loom.wait",
                "loom.score",
                "metabolize.admit",
                "seat.reseat",
            ]
        );
    }

    #[test]
    fn mvp_loop_run_mvp_final_state_is_seated_after_reseat() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-final-state");
        let mut e = engine("loom-final");
        let _ = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        assert_eq!(e.current_state(), ll_loom::LoomState::Seated);
        assert_eq!(e.current_seat().unwrap().bay_id().as_str(), "bay-dev");
    }

    #[test]
    fn mvp_loop_run_mvp_with_small_checkpoint_interval_mints_anchors_and_still_verifies() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-small-interval");
        let mut e = MvpLoop::new(3, request("loom-anchors")).expect("valid interval");
        let chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        assert!(chain.len() > 7, "anchors were minted mid-loop");
        assert!(!chain.checkpoints().is_empty());
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mvp_loop_run_mvp_with_failing_task_still_produces_a_verifying_chain() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-failing-task");
        let mut e = MvpLoop::new(
            1_000,
            MvpRequest::new(
                "loom-fail",
                "bay-command",
                "bay-dev",
                "seat-1",
                LoomEnvelope::LocalWrite,
                "this-task-will-fail",
                "tester",
            ),
        )
        .expect("valid interval");
        let chain =
            run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds even on honest failure");
        assert!(chain.verify_full().is_ok());
        let dispatch_receipt = chain
            .receipts()
            .iter()
            .find(|r| r.action == "loom.dispatch")
            .unwrap();
        assert_eq!(dispatch_receipt.verdict, ll_core::Verdict::Fail);
        assert_eq!(e.last_score(), Some(0.0));
    }

    #[test]
    fn mvp_loop_run_mvp_tampered_receipt_fails_verify() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-tampered");
        let mut e = engine("loom-tamper");
        let mut chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        // Tamper the actor field of the second receipt after sealing.
        let mut receipts = chain.receipts().to_vec();
        receipts[1].actor = "attacker".to_string();
        chain = ll_core::ReceiptChain::from_receipts(receipts, 1_000).expect("reconstructs");
        assert!(chain.verify_full().is_err());
    }

    #[test]
    fn mvp_loop_run_mvp_chain_receipts_are_all_lattice_receipt_v1_schema() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-schema");
        let mut e = engine("loom-schema");
        let chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        for receipt in chain.receipts() {
            assert_eq!(receipt.schema, ll_core::LATTICE_RECEIPT_SCHEMA);
        }
    }

    #[test]
    fn mvp_loop_run_mvp_serialized_chain_round_trips_through_parse_chain_json() {
        let hub = TopicHub::new();
        let mut store = store("run-mvp-roundtrip");
        let mut e = engine("loom-roundtrip");
        let chain = run_mvp(&hub, &mut e, &mut store).expect("full loop succeeds");
        let json = ll_core::to_chain_json(chain.receipts()).expect("serializes");
        let receipts = ll_core::parse_chain_json(&json).expect("parses");
        let reconstructed =
            ll_core::ReceiptChain::from_receipts(receipts, 1_000).expect("reconstructs");
        assert!(reconstructed.verify_full().is_ok());
        assert_eq!(reconstructed.len(), chain.len());
    }

    #[test]
    fn mvp_loop_run_mvp_stops_at_first_failure_and_does_not_run_later_steps() {
        // A blank memory token makes step_seat fail; run_mvp must stop there
        // (never proceed to dispatch/wait/score/metabolize/reseat).
        let hub = TopicHub::new();
        let mut store = store("run-mvp-stops-at-failure");
        let mut e = MvpLoop::new(1_000, request("loom-a").with_memory_token("   "))
            .expect("valid interval");
        let err = run_mvp(&hub, &mut e, &mut store).expect_err("must fail at seat");
        assert!(matches!(
            err,
            MvpError::Seat(ll_loom::SeatError::BlankMemoryToken)
        ));
        assert_eq!(e.chain().len(), 1, "only the create receipt was minted");
        assert!(e.current_seat().is_none());
    }

    #[test]
    fn mvp_loop_run_mvp_two_independent_engines_never_collide() {
        let hub = TopicHub::new();
        let mut store_a = store("run-mvp-independent-a");
        let mut store_b = store("run-mvp-independent-b");
        let mut e_a = engine("loom-indep-a");
        let mut e_b = engine("loom-indep-b");
        let chain_a = run_mvp(&hub, &mut e_a, &mut store_a).expect("a succeeds");
        let chain_b = run_mvp(&hub, &mut e_b, &mut store_b).expect("b succeeds");
        assert!(chain_a.verify_full().is_ok());
        assert!(chain_b.verify_full().is_ok());
        assert_ne!(
            e_a.current_seat().unwrap().loom_id().as_str(),
            e_b.current_seat().unwrap().loom_id().as_str()
        );
    }

    #[test]
    fn mvp_loop_step_metabolize_admissions_minted_increments() {
        let hub = TopicHub::new();
        let mut store = store("metabolize-admissions-minted");
        let mut e = seated_dispatched_scored("loom-a", &hub);
        assert_eq!(e.metabolize_door().admissions_minted(), 0);
        e.step_metabolize(&mut store).expect("metabolizes");
        assert_eq!(e.metabolize_door().admissions_minted(), 1);
    }

    #[test]
    fn mvp_loop_step_create_content_hash_is_deterministic_for_same_request() {
        let mut e1 = engine("loom-hash");
        let mut e2 = engine("loom-hash");
        e1.step_create().expect("creates");
        e2.step_create().expect("creates");
        assert_eq!(
            e1.contract().unwrap().content_hash().expect("hashes"),
            e2.contract().unwrap().content_hash().expect("hashes")
        );
    }

    #[test]
    fn mvp_loop_request_is_debug_and_clone() {
        let r = request("loom-a");
        let cloned = r.clone();
        assert_eq!(r, cloned);
        let _ = format!("{r:?}");
    }

    #[test]
    fn mvp_loop_mvp_error_display_messages_are_stable() {
        assert_eq!(
            MvpError::AlreadyCreated.to_string(),
            "step_create was already called on this engine"
        );
        assert_eq!(
            MvpError::NoContract.to_string(),
            "no contract yet: call step_create first"
        );
        assert_eq!(
            MvpError::AlreadySeated.to_string(),
            "step_seat was already called on this engine"
        );
        assert_eq!(
            MvpError::NoSeat.to_string(),
            "no seat yet: call step_seat first"
        );
        assert_eq!(
            MvpError::NoDispatchResult.to_string(),
            "no dispatch result yet: call step_dispatch first"
        );
        assert_eq!(
            MvpError::NoScore.to_string(),
            "no score yet: call step_score first"
        );
        assert!(MvpError::WaitFrameMissing
            .to_string()
            .contains(MVP_LOOM_TOPIC));
    }

    #[test]
    fn mvp_loop_mvp_error_out_of_order_display_names_both_states() {
        let err = MvpError::OutOfOrder {
            expected: ll_loom::LoomState::Metabolized,
            actual: ll_loom::LoomState::Seated,
        };
        let text = err.to_string();
        assert!(text.contains("metabolized"));
        assert!(text.contains("seated"));
    }

    #[test]
    fn mvp_loop_engine_is_debug_and_clone() {
        let e = engine("loom-a");
        let cloned = e.clone();
        assert_eq!(e.current_state(), cloned.current_state());
        let _ = format!("{e:?}");
    }
}
