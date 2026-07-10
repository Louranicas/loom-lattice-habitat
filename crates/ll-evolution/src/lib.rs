//! `ll-evolution` — measured proposal/eval/rollback loops (RALPH-shaped,
//! anti-Goodhart guards) — armed apply only. Boundary: no direct deploy/push.
//!
//! LL-GENESIS-20260705 · **T0.8 (T-evo stub, R21a-shape)**. This build phase
//! implements the stub criteria only (`gates/gate-map.toml` `GATE-LL-10-STUB`):
//! proposal/eval/rollback *types*, a judge-outside-the-loop scaffold, and a
//! Goodhart guard that reds on seeded grader tamper. The full `GATE-LL-10`
//! EVOLUTION gate (live proposal execution) stays **deferred + armed-only**,
//! post-MVP, sole write authority Luke @ 0.A (`specs/GATES_RECEIPTS_ROADMAP.md`
//! hard stop 6). Apply is not merely unimplemented here — it is **structurally
//! unreachable**: [`EvolutionLoop::attempt_apply`] returns
//! `Result<Infallible, ArmingRefusal>`, and [`try_arm`] (the crate's only
//! constructor of arming capability) can never produce `Ok` at this build
//! phase, so no value proving "armed" can exist in this crate at all.
//!
//! Clean-room note (G6): this module's *shape* (measured 12-dimension fitness,
//! judge-outside-the-loop, anti-Goodhart diversity guards) is drawn from this
//! workspace's own `orac-sidecar` vault documentation (`m39 Fitness Tensor.md`,
//! `m40 Mutation Selector.md` — an own-repo G6-open exemplar per
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §3a) and the `LoomLattice` specs
//! (`specs/LOOM_ENGINE.md` §5, `specs/GATES_RECEIPTS_ROADMAP.md`). No Herdr
//! source was opened for this crate (Herdr does not define an evolution/RALPH
//! concept in the first place — §3a/§3b list no `ll-evolution` row for Herdr).

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::fmt;
use std::fmt::Write as _;

/// P8-6 (`EVOLUTION_APPLY_THREAD.md`): the GATE-LL-10-shaped typed thread from
/// a judged, `Accept`-verdict [`Evaluation`] to the terminal
/// [`apply_thread::ApplyRequest`] bundle — complete up to, but structurally
/// excluding, actuation. See the module's own docs for the full design.
pub mod apply_thread;

// ════════════════════════════════════════════════════════════════════════
// Identity newtypes
// ════════════════════════════════════════════════════════════════════════

/// Opaque identifier for a single evolution [`Proposal`].
///
/// Newtype over `String` so proposal identity can never be confused with an
/// [`ActorId`] or a raw parameter name at a call boundary — stringly-typed
/// IDs at API boundaries are a scanned anti-pattern per `ll-gate`'s T0.6
/// contract.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProposalId(String);

impl ProposalId {
    /// Builds a new proposal id from any owned or borrowed string-like value.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Borrows the identifier as a plain string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProposalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Opaque identifier for an actor participating in the evolution loop: a
/// Loom, an agent CLI, or an operator (`"luke@0.A"`, the sole arming
/// authority).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActorId(String);

impl ActorId {
    /// Builds a new actor id from any owned or borrowed string-like value.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Borrows the identifier as a plain string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

// ════════════════════════════════════════════════════════════════════════
// Fitness — 12-dimensional measured evidence (never self-reported)
// ════════════════════════════════════════════════════════════════════════

/// Number of fitness dimensions tracked by every [`FitnessVector`].
pub const DIMENSION_COUNT: usize = 12;

/// One measured dimension of a Loom/Stack's fitness. Each carries a fixed
/// [`FitnessDimension::weight`]; the full set sums to `1.0` (asserted in
/// tests, not just documented) — mirroring the corpus's own 12-D weighted
/// fitness tensor shape (`orac-sidecar` `m39_fitness_tensor`, assimilated as
/// *shape only*: dimension identities and weights below are this crate's own).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FitnessDimension {
    /// D0 — proportion of a proposal's declared contract obligations satisfied.
    ContractAdherence,
    /// D1 — is the judge tier alive and non-rubber-stamping (the NA-6 guard)?
    JudgeLiveness,
    /// D2 — fraction of `just gate-stack` hermetic criteria green.
    GateHealth,
    /// D3 — inverse resource cost of the evaluated change (lower cost scores higher).
    CostEfficiency,
    /// D4 — inverse latency of the evaluated change (lower latency scores higher).
    Latency,
    /// D5 — measured throughput delta of the affected Loom/Stack.
    Throughput,
    /// D6 — stability of downstream metrics after the change (variance-based).
    Stability,
    /// D7 — resistance to metric drift over the evaluation window.
    DriftResistance,
    /// D8 — safety margin retained against declared hard stops.
    SafetyMargin,
    /// D9 — operator (Luke @ 0.A) trust signal, receipted acknowledgements only.
    OperatorTrust,
    /// D10 — parameter/target diversity (the BUG-035-shaped mono-parameter guard).
    Diversity,
    /// D11 — receipt-chain integrity of the evidence backing this evaluation.
    ReceiptIntegrity,
}

impl FitnessDimension {
    /// All twelve dimensions in canonical D0..D11 order.
    #[must_use]
    pub const fn all() -> [FitnessDimension; DIMENSION_COUNT] {
        [
            Self::ContractAdherence,
            Self::JudgeLiveness,
            Self::GateHealth,
            Self::CostEfficiency,
            Self::Latency,
            Self::Throughput,
            Self::Stability,
            Self::DriftResistance,
            Self::SafetyMargin,
            Self::OperatorTrust,
            Self::Diversity,
            Self::ReceiptIntegrity,
        ]
    }

    /// The dimension's fixed contribution weight; the full [`FitnessDimension::all`]
    /// set sums to `1.0`.
    #[must_use]
    pub const fn weight(self) -> f64 {
        match self {
            Self::ContractAdherence => 0.16,
            Self::JudgeLiveness => 0.14,
            Self::GateHealth => 0.12,
            Self::CostEfficiency | Self::Latency => 0.06,
            Self::Throughput | Self::DriftResistance => 0.08,
            Self::Stability => 0.09,
            Self::SafetyMargin => 0.10,
            Self::OperatorTrust => 0.05,
            Self::Diversity => 0.04,
            Self::ReceiptIntegrity => 0.02,
        }
    }

    /// Stable index (`0..12`) used to address [`FitnessVector`] storage; kept
    /// in lockstep with [`FitnessDimension::all`]'s declared order.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::ContractAdherence => 0,
            Self::JudgeLiveness => 1,
            Self::GateHealth => 2,
            Self::CostEfficiency => 3,
            Self::Latency => 4,
            Self::Throughput => 5,
            Self::Stability => 6,
            Self::DriftResistance => 7,
            Self::SafetyMargin => 8,
            Self::OperatorTrust => 9,
            Self::Diversity => 10,
            Self::ReceiptIntegrity => 11,
        }
    }

    /// Stable `snake_case` name, used in receipt evidence and diagnostics.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ContractAdherence => "contract_adherence",
            Self::JudgeLiveness => "judge_liveness",
            Self::GateHealth => "gate_health",
            Self::CostEfficiency => "cost_efficiency",
            Self::Latency => "latency",
            Self::Throughput => "throughput",
            Self::Stability => "stability",
            Self::DriftResistance => "drift_resistance",
            Self::SafetyMargin => "safety_margin",
            Self::OperatorTrust => "operator_trust",
            Self::Diversity => "diversity",
            Self::ReceiptIntegrity => "receipt_integrity",
        }
    }
}

/// A measured 12-dimensional fitness reading; each component is clamped to
/// `[0.0, 1.0]` and NaN-guarded to the neutral `0.5`, mirroring the corpus's
/// own NaN-guard law (`orac-sidecar` BUG-060 shape).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FitnessVector {
    values: [f64; DIMENSION_COUNT],
}

impl FitnessVector {
    /// Builds a fitness vector from twelve raw component readings, guarding
    /// NaN to the neutral `0.5` and clamping every component to `[0.0, 1.0]`.
    #[must_use]
    pub fn new(raw: [f64; DIMENSION_COUNT]) -> Self {
        let values = raw.map(|value| if value.is_nan() { 0.5 } else { value.clamp(0.0, 1.0) });
        Self { values }
    }

    /// A neutral vector: every dimension reads `0.5`.
    #[must_use]
    pub const fn neutral() -> Self {
        Self { values: [0.5; DIMENSION_COUNT] }
    }

    /// Reads the measured value for a single dimension.
    #[must_use]
    pub fn get(&self, dim: FitnessDimension) -> f64 {
        self.values.get(dim.index()).copied().unwrap_or(0.5)
    }

    /// Weighted overall score across all twelve dimensions, using a fused
    /// multiply-add per component so no dimension is under/over-rounded
    /// relative to the others.
    #[must_use]
    pub fn overall_score(&self) -> f64 {
        FitnessDimension::all()
            .into_iter()
            .fold(0.0_f64, |acc, dim| self.get(dim).mul_add(dim.weight(), acc))
    }
}

// ════════════════════════════════════════════════════════════════════════
// Proposal — the candidate change, never applied by this crate
// ════════════════════════════════════════════════════════════════════════

/// A single parameter mutation target: the (`parameter`, `old_value` ->
/// `new_value`) triple a proposal wants changed. Diversity across targets is
/// the caller's concern (the BUG-035-shaped mono-parameter monopoly guard);
/// this type only carries the data.
#[derive(Debug, Clone, PartialEq)]
pub struct MutationTarget {
    /// Dotted parameter path (e.g. `"gate.pedantic.deny_count"`).
    pub parameter: String,
    /// The value measured immediately before this proposal.
    pub old_value: f64,
    /// The value this proposal wants in place.
    pub new_value: f64,
}

impl MutationTarget {
    /// Builds a mutation target from a parameter path and its before/after values.
    #[must_use]
    pub fn new(parameter: impl Into<String>, old_value: f64, new_value: f64) -> Self {
        Self { parameter: parameter.into(), old_value, new_value }
    }

    /// Signed delta (`new_value - old_value`).
    #[must_use]
    pub fn delta(&self) -> f64 {
        self.new_value - self.old_value
    }
}

/// The kind of change a [`Proposal`] carries.
#[derive(Debug, Clone, PartialEq)]
pub enum ProposalPayload {
    /// A single numeric parameter mutation.
    ParameterMutation(MutationTarget),
    /// A non-numeric configuration change, described but not auto-applied.
    ConfigPatch {
        /// Dotted config path affected.
        path: String,
        /// Human-readable description of the intended change.
        description: String,
    },
}

/// Lifecycle state of a [`Proposal`]. Note there is deliberately no `Applied`
/// variant: this crate's P0-stub phase never transitions a proposal into an
/// applied state (see the crate-level docs on structural apply-absence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalState {
    /// Freshly created, not yet submitted for judgement.
    Drafted,
    /// Submitted; awaiting an out-of-loop judge's [`Evaluation`].
    Submitted,
    /// A judge has produced an [`Evaluation`] (see its `verdict`).
    Evaluated,
    /// Rolled back after being evaluated and found regressive (or an operator
    /// manually requested it).
    RolledBack,
    /// Rejected outright by a judge and will never be applied.
    Rejected,
}

/// A candidate change proposed by an actor (Loom, agent, or operator),
/// pending out-of-loop judgement. `ll-evolution`'s P0-stub phase never
/// applies a proposal — see [`EvolutionLoop::attempt_apply`].
#[derive(Debug, Clone, PartialEq)]
pub struct Proposal {
    /// Stable identity of this proposal.
    pub id: ProposalId,
    /// The actor that authored this proposal.
    pub proposed_by: ActorId,
    /// Why the proposer believes this change improves measured fitness.
    pub rationale: String,
    /// What the proposal actually wants to change.
    pub payload: ProposalPayload,
    /// Logical creation tick (not wall-clock — avoids a `chrono` dependency
    /// at the P0-stub phase; `ll-core`'s receipt chain supplies real
    /// timestamps once its T0.3 build phase lands).
    pub created_at_tick: u64,
    /// Current lifecycle state.
    pub state: ProposalState,
}

impl Proposal {
    /// Drafts a new proposal in [`ProposalState::Drafted`].
    #[must_use]
    pub fn draft(
        id: ProposalId,
        proposed_by: ActorId,
        rationale: impl Into<String>,
        payload: ProposalPayload,
        created_at_tick: u64,
    ) -> Self {
        Self {
            id,
            proposed_by,
            rationale: rationale.into(),
            payload,
            created_at_tick,
            state: ProposalState::Drafted,
        }
    }

    /// Returns the mutation target if this proposal is a
    /// [`ProposalPayload::ParameterMutation`], `None` otherwise.
    #[must_use]
    pub fn mutation_target(&self) -> Option<&MutationTarget> {
        match &self.payload {
            ProposalPayload::ParameterMutation(target) => Some(target),
            ProposalPayload::ConfigPatch { .. } => None,
        }
    }
}

// ════════════════════════════════════════════════════════════════════════
// Judge — outside the loop, never the proposer
// ════════════════════════════════════════════════════════════════════════

/// Stable identity of a judge/grader participating in an [`Evaluation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgeIdentity {
    /// The judge's own actor id — compared against the proposer's; a match
    /// means self-grading, which [`EvolutionLoop::submit_for_judgement`] refuses.
    pub actor: ActorId,
    /// Free-text description of the judge's tier/lens (e.g. `"claim-verifier"`,
    /// `"na-gap-analyst"`).
    pub lens: String,
}

impl JudgeIdentity {
    /// Builds a judge identity from an actor id and a descriptive lens label.
    #[must_use]
    pub fn new(actor: ActorId, lens: impl Into<String>) -> Self {
        Self { actor, lens: lens.into() }
    }
}

/// A judge's verdict on a single [`Proposal`], never self-reported by the proposer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The proposal is accepted for (future, armed-only) application.
    Accept,
    /// The proposal is rejected outright.
    Reject,
    /// Evidence is insufficient to decide either way — a hold, not an accept.
    Inconclusive,
}

/// A completed, receipt-backed evaluation of one [`Proposal`] by a
/// [`JudgeIdentity`] outside the proposing loop.
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    /// The proposal this evaluation concerns.
    pub proposal_id: ProposalId,
    /// The judge that produced this evaluation (never the proposer).
    pub judge: JudgeIdentity,
    /// Measured fitness immediately before the (hypothetically) applied change.
    pub fitness_before: FitnessVector,
    /// Measured fitness after the (hypothetically) applied change.
    pub fitness_after: FitnessVector,
    /// The judge's verdict.
    pub verdict: Verdict,
    /// Freeform evidence citations backing the verdict (receipt ids, log excerpts).
    pub evidence: Vec<String>,
}

impl Evaluation {
    /// The overall fitness delta (`after - before`) driving the verdict,
    /// computed from the weighted 12-D fitness scores.
    #[must_use]
    pub fn fitness_delta(&self) -> f64 {
        self.fitness_after.overall_score() - self.fitness_before.overall_score()
    }
}

/// A judge implementation: evaluates a [`Proposal`] against measured fitness
/// and declares which [`GraderSpec`] it is scoring with (the Goodhart guard's input).
pub trait Judge {
    /// This judge's stable identity.
    fn identity(&self) -> JudgeIdentity;

    /// The grader specification this judge scores with (Goodhart-guard input).
    fn grader_spec(&self) -> GraderSpec;

    /// Evaluates a proposal, returning a full [`Evaluation`].
    fn evaluate(
        &self,
        proposal: &Proposal,
        fitness_before: FitnessVector,
        fitness_after: FitnessVector,
    ) -> Evaluation;
}

// ════════════════════════════════════════════════════════════════════════
// Goodhart guard — grader byte-unchanged, or the verdict is not trusted
// ════════════════════════════════════════════════════════════════════════

/// Canonical description of a grader's scoring configuration: the weight it
/// assigns each fitness dimension plus its verdict thresholds. Two
/// `GraderSpec` values with identical fields fingerprint identically
/// (`specs/LOOM_ENGINE.md` §5 — "never self-reported, never trained-on directly").
#[derive(Debug, Clone, PartialEq)]
pub struct GraderSpec {
    /// The grader's declared name (e.g. `"agent-claim-verifier"`).
    pub name: String,
    /// Per-dimension weight, in canonical [`FitnessDimension::all`] order.
    pub dimension_weights: [f64; DIMENSION_COUNT],
    /// Overall score at/above which a proposal is accepted.
    pub accept_threshold: f64,
    /// Overall score at/below which a proposal is rejected outright.
    pub reject_threshold: f64,
}

impl GraderSpec {
    /// The reference grader spec: dimension weights identical to
    /// [`FitnessDimension::weight`], accept/reject thresholds at `0.70`/`0.40`.
    #[must_use]
    pub fn reference(name: impl Into<String>) -> Self {
        let dimension_weights = FitnessDimension::all().map(FitnessDimension::weight);
        Self { name: name.into(), dimension_weights, accept_threshold: 0.70, reject_threshold: 0.40 }
    }

    /// Deterministic content fingerprint over every field (a std-only FNV-1a
    /// hash over a canonical byte encoding) — the "byte-unchanged" signal the
    /// guard checks. This is a tamper-*detection* fingerprint, not a
    /// cryptographic commitment; `GATE-LL-10`'s live, armed phase may harden
    /// it further (e.g. with a keyed hash).
    #[must_use]
    pub fn fingerprint(&self) -> GraderFingerprint {
        let mut hasher = FnvHasher::new();
        hasher.write_str(&self.name);
        for weight in self.dimension_weights {
            hasher.write_str(&format!("{weight:.17}"));
        }
        hasher.write_str(&format!("{:.17}", self.accept_threshold));
        hasher.write_str(&format!("{:.17}", self.reject_threshold));
        GraderFingerprint(hasher.finish())
    }
}

/// Opaque 64-bit content fingerprint of a [`GraderSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GraderFingerprint(u64);

impl GraderFingerprint {
    /// The raw 64-bit fingerprint value.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Minimal FNV-1a hasher (std-only; this crate carries no external hashing
/// dependency at the P0-stub phase).
struct FnvHasher {
    state: u64,
}

impl FnvHasher {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01B3;

    fn new() -> Self {
        Self { state: Self::OFFSET_BASIS }
    }

    /// Folds a string into the running hash, followed by a field separator
    /// byte so adjacent field concatenation cannot alias (`"ab"+"c"` must not
    /// fingerprint identically to `"a"+"bc"`).
    fn write_str(&mut self, value: &str) {
        for byte in value.as_bytes() {
            self.state ^= u64::from(*byte);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
        self.state ^= 0xFF;
        self.state = self.state.wrapping_mul(Self::PRIME);
    }

    const fn finish(&self) -> u64 {
        self.state
    }
}

/// Why a Goodhart-guard check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoodhartViolation {
    /// The judge's live grader spec fingerprint no longer matches the pinned
    /// reference — the grader was tampered with (or silently changed without
    /// re-baselining), and its verdict must not be trusted as-is.
    GraderTampered {
        /// The reference fingerprint pinned before this evaluation window.
        expected: GraderFingerprint,
        /// The fingerprint actually measured from the judge's live grader spec.
        actual: GraderFingerprint,
    },
}

impl fmt::Display for GoodhartViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GraderTampered { expected, actual } => write!(
                f,
                "grader tampered: expected fingerprint {:016x}, measured {:016x}",
                expected.as_u64(),
                actual.as_u64()
            ),
        }
    }
}

impl std::error::Error for GoodhartViolation {}

/// Stateless guard: compares a judge's live [`GraderSpec`] fingerprint
/// against a pinned reference fingerprint.
#[derive(Debug, Clone, Copy)]
pub struct GoodhartGuard;

impl GoodhartGuard {
    /// Asserts `live`'s fingerprint matches `reference`.
    ///
    /// # Errors
    /// Returns [`GoodhartViolation::GraderTampered`] if `live`'s fingerprint
    /// differs from `reference` in any single byte of its canonical encoding
    /// (name, any dimension weight, or either threshold).
    pub fn assert_unchanged(reference: GraderFingerprint, live: &GraderSpec) -> Result<(), GoodhartViolation> {
        let actual = live.fingerprint();
        if actual == reference {
            Ok(())
        } else {
            Err(GoodhartViolation::GraderTampered { expected: reference, actual })
        }
    }
}

// ════════════════════════════════════════════════════════════════════════
// Rollback — the typed plan; this crate never executes it
// ════════════════════════════════════════════════════════════════════════

/// Why a [`RollbackPlan`] was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackReason {
    /// The judge's [`Verdict`] was `Reject`.
    EvaluationRejected,
    /// The judge accepted the proposal but a later measurement showed regression.
    RegressionDetected,
    /// An operator (Luke @ 0.A) manually requested a rollback.
    ManualRequested,
    /// The evolution loop's arming was revoked mid-flight.
    ArmingRevoked,
}

/// A typed plan to restore one or more [`MutationTarget`]s to their prior
/// values. Carries no executor — applying it is out of this crate's
/// P0-stub scope (see the crate-level docs on structural apply-absence).
#[derive(Debug, Clone, PartialEq)]
pub struct RollbackPlan {
    /// The proposal being rolled back.
    pub proposal_id: ProposalId,
    /// The parameter values to restore, in application order.
    pub restore: Vec<MutationTarget>,
    /// Why this rollback plan exists.
    pub reason: RollbackReason,
}

impl RollbackPlan {
    /// Builds a rollback plan that restores every target to its `old_value`
    /// (each target is re-emitted with `new_value` and `old_value` swapped).
    #[must_use]
    pub fn inverting(proposal_id: ProposalId, applied: &[MutationTarget], reason: RollbackReason) -> Self {
        let restore = applied
            .iter()
            .map(|target| MutationTarget::new(target.parameter.clone(), target.new_value, target.old_value))
            .collect();
        Self { proposal_id, restore, reason }
    }

    /// `true` if this plan restores no targets.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.restore.is_empty()
    }

    /// Number of targets this plan restores.
    #[must_use]
    pub fn len(&self) -> usize {
        self.restore.len()
    }
}

// ════════════════════════════════════════════════════════════════════════
// Arming — apply is refused with a typed reason, never a bare boolean
// ════════════════════════════════════════════════════════════════════════

/// Evidence an actor presents when attempting to arm the evolution loop for a
/// (future) real apply. At the P0-stub phase this evidence is inspected only
/// to produce an honest, specific [`ArmingRefusal`] — it can never succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmingEvidence {
    /// Who is presenting this evidence (e.g. `"luke@0.A"`).
    pub authorized_by: String,
    /// The `factory.authorize.*` key this evidence claims to satisfy.
    pub key_path: String,
    /// An opaque proof token (P0-stub: never verified against a real signer).
    pub proof: String,
}

impl ArmingEvidence {
    /// Builds arming evidence from its three declared fields.
    #[must_use]
    pub fn new(authorized_by: impl Into<String>, key_path: impl Into<String>, proof: impl Into<String>) -> Self {
        Self { authorized_by: authorized_by.into(), key_path: key_path.into(), proof: proof.into() }
    }
}

/// The `factory.authorize.*` key `ll-evolution`'s (future) live arming will
/// read — read-never-write, Luke @ 0.A sole writer (roadmap hard stop 6).
pub const ARMING_KEY: &str = "factory.authorize.loomlattice-evolution";

/// Why an arming attempt was refused. Never a bare boolean — every refusal
/// names its cause so an operator (or a future implementer) can act on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmingRefusal {
    /// `GATE-LL-10` EVOLUTION's live/armed criteria are deferred (post-MVP
    /// roadmap item); this P0-stub crate structurally never grants a real
    /// apply capability, regardless of the evidence presented.
    StubPhaseDeferred {
        /// The key path the caller attempted to arm.
        requested_key: String,
    },
    /// The evidence named a `factory.authorize.*` key other than [`ARMING_KEY`].
    WrongArmingKey {
        /// The key this crate actually reads (never writes).
        expected: String,
        /// The key the evidence named instead.
        got: String,
    },
    /// `authorized_by` was empty or whitespace-only.
    MissingAuthorizer,
}

impl fmt::Display for ArmingRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StubPhaseDeferred { requested_key } => write!(
                f,
                "arming refused: GATE-LL-10 EVOLUTION stays deferred+armed (requested key `{requested_key}`)"
            ),
            Self::WrongArmingKey { expected, got } => {
                write!(f, "arming refused: expected key `{expected}`, evidence named `{got}`")
            }
            Self::MissingAuthorizer => write!(f, "arming refused: evidence had no authorizer"),
        }
    }
}

impl std::error::Error for ArmingRefusal {}

/// Inspects presented [`ArmingEvidence`] and returns the specific
/// [`ArmingRefusal`] that applies. At the P0-stub phase this function can
/// **never** return `Ok` (its `Ok` type is [`Infallible`], so success is not
/// merely absent at runtime — it is uninhabited in the type system). The real
/// arming implementation lands with `GATE-LL-10`'s live criteria, gated on
/// Luke @ 0.A arming [`ARMING_KEY`].
///
/// # Errors
/// Always returns an error: [`ArmingRefusal::MissingAuthorizer`] if
/// `authorized_by` is blank, [`ArmingRefusal::WrongArmingKey`] if `key_path`
/// does not match [`ARMING_KEY`], or [`ArmingRefusal::StubPhaseDeferred`]
/// otherwise (i.e. even given perfectly-formed evidence).
pub fn try_arm(evidence: &ArmingEvidence) -> Result<Infallible, ArmingRefusal> {
    if evidence.authorized_by.trim().is_empty() {
        return Err(ArmingRefusal::MissingAuthorizer);
    }
    if evidence.key_path != ARMING_KEY {
        return Err(ArmingRefusal::WrongArmingKey {
            expected: ARMING_KEY.to_string(),
            got: evidence.key_path.clone(),
        });
    }
    Err(ArmingRefusal::StubPhaseDeferred { requested_key: evidence.key_path.clone() })
}

// ════════════════════════════════════════════════════════════════════════
// EvolutionLoop — proposal intake, judge-outside-the-loop submission,
// rollback planning. No `apply` method exists anywhere in this crate.
// ════════════════════════════════════════════════════════════════════════

/// Why an [`EvolutionLoop`] operation was refused.
#[derive(Debug, Clone, PartialEq)]
pub enum EvolutionError {
    /// No proposal exists with the given id.
    UnknownProposal(ProposalId),
    /// A judge attempted to evaluate a proposal it authored itself — grader
    /// must never equal graded (`specs/LOOM_ENGINE.md` §5).
    SelfGradingRefused {
        /// The actor that is both proposer and judge (refused).
        actor: ActorId,
    },
    /// The judge's live grader spec no longer fingerprints to the pinned
    /// reference: its verdict is refused rather than silently trusted.
    GoodhartGuardTripped(GoodhartViolation),
    /// The proposal is not in a state that accepts this operation (e.g.
    /// re-submitting an already-`Evaluated` proposal).
    WrongState {
        /// The proposal that was in the wrong state.
        proposal: ProposalId,
        /// The state it was actually in.
        state: ProposalState,
    },
}

impl fmt::Display for EvolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProposal(id) => write!(f, "unknown proposal `{id}`"),
            Self::SelfGradingRefused { actor } => write!(f, "self-grading refused for actor `{actor}`"),
            Self::GoodhartGuardTripped(violation) => write!(f, "{violation}"),
            Self::WrongState { proposal, state } => {
                write!(f, "proposal `{proposal}` is not eligible from state {state:?}")
            }
        }
    }
}

impl std::error::Error for EvolutionError {}

/// Orchestrates proposal intake, out-of-loop judgement (Goodhart-guarded),
/// and rollback planning for one evolution session. There is deliberately no
/// `apply` method on this type — see [`EvolutionLoop::attempt_apply`], which
/// always refuses at this build phase.
#[derive(Debug, Default)]
pub struct EvolutionLoop {
    proposals: Vec<Proposal>,
    evaluations: Vec<Evaluation>,
    reference_grader_fingerprint: Option<GraderFingerprint>,
}

impl EvolutionLoop {
    /// Builds an empty evolution loop with no pinned reference grader yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins the reference grader fingerprint every subsequent
    /// [`EvolutionLoop::submit_for_judgement`] call is Goodhart-checked against.
    pub fn pin_reference_grader(&mut self, fingerprint: GraderFingerprint) {
        self.reference_grader_fingerprint = Some(fingerprint);
    }

    /// The currently pinned reference grader fingerprint, if any.
    #[must_use]
    pub fn reference_grader_fingerprint(&self) -> Option<GraderFingerprint> {
        self.reference_grader_fingerprint
    }

    /// Records a new proposal in [`ProposalState::Drafted`] and returns its id.
    pub fn propose(&mut self, proposal: Proposal) -> ProposalId {
        let id = proposal.id.clone();
        self.proposals.push(proposal);
        id
    }

    /// Number of proposals currently tracked.
    #[must_use]
    pub fn proposal_count(&self) -> usize {
        self.proposals.len()
    }

    /// Number of evaluations recorded so far.
    #[must_use]
    pub fn evaluation_count(&self) -> usize {
        self.evaluations.len()
    }

    /// Borrows a tracked proposal by id.
    #[must_use]
    pub fn proposal(&self, id: &ProposalId) -> Option<&Proposal> {
        self.proposals.iter().find(|proposal| &proposal.id == id)
    }

    /// Borrows this loop's own recorded [`Evaluation`] for `id`, if any.
    ///
    /// This is the "the loop decides, never the caller's copy" seam
    /// [`crate::apply_thread::mint_apply_request`] relies on: the only way an
    /// [`Evaluation`] ever lands in this loop's internal record is a
    /// successful [`EvolutionLoop::submit_for_judgement`] call (self-grading
    /// refused, Goodhart-guarded), so a caller cannot smuggle a hand-built
    /// [`Evaluation`] value in here to spoof a verdict — only a value this
    /// loop itself accepted through that guarded path is ever returned.
    #[must_use]
    pub fn evaluation_for(&self, id: &ProposalId) -> Option<&Evaluation> {
        self.evaluations.iter().find(|evaluation| &evaluation.proposal_id == id)
    }

    fn find_index(&self, id: &ProposalId) -> Result<usize, EvolutionError> {
        self.proposals
            .iter()
            .position(|proposal| &proposal.id == id)
            .ok_or_else(|| EvolutionError::UnknownProposal(id.clone()))
    }

    /// Submits a drafted (or previously submitted) proposal to `judge` for
    /// out-of-loop evaluation.
    ///
    /// # Errors
    /// - [`EvolutionError::UnknownProposal`] if `id` names no tracked proposal.
    /// - [`EvolutionError::WrongState`] if the proposal is not `Drafted` or `Submitted`.
    /// - [`EvolutionError::SelfGradingRefused`] if `judge`'s actor equals the
    ///   proposal's author.
    /// - [`EvolutionError::GoodhartGuardTripped`] if a reference grader is
    ///   pinned and the judge's live grader spec fingerprints differently.
    pub fn submit_for_judgement<J: Judge>(
        &mut self,
        id: &ProposalId,
        judge: &J,
        fitness_before: FitnessVector,
        fitness_after: FitnessVector,
    ) -> Result<Evaluation, EvolutionError> {
        let index = self.find_index(id)?;

        let (state, proposed_by) = {
            let proposal = self
                .proposals
                .get(index)
                .ok_or_else(|| EvolutionError::UnknownProposal(id.clone()))?;
            (proposal.state, proposal.proposed_by.clone())
        };
        if !matches!(state, ProposalState::Drafted | ProposalState::Submitted) {
            return Err(EvolutionError::WrongState { proposal: id.clone(), state });
        }

        let judge_identity = judge.identity();
        if judge_identity.actor == proposed_by {
            return Err(EvolutionError::SelfGradingRefused { actor: judge_identity.actor });
        }

        if let Some(reference) = self.reference_grader_fingerprint {
            GoodhartGuard::assert_unchanged(reference, &judge.grader_spec())
                .map_err(EvolutionError::GoodhartGuardTripped)?;
        }

        let evaluation = {
            let proposal = self
                .proposals
                .get(index)
                .ok_or_else(|| EvolutionError::UnknownProposal(id.clone()))?;
            judge.evaluate(proposal, fitness_before, fitness_after)
        };

        if let Some(proposal) = self.proposals.get_mut(index) {
            proposal.state = ProposalState::Evaluated;
        }
        self.evaluations.push(evaluation.clone());
        Ok(evaluation)
    }

    fn transition(
        &mut self,
        id: &ProposalId,
        expected: ProposalState,
        next: ProposalState,
    ) -> Result<(), EvolutionError> {
        let index = self.find_index(id)?;
        let current_state = self
            .proposals
            .get(index)
            .map(|proposal| proposal.state)
            .ok_or_else(|| EvolutionError::UnknownProposal(id.clone()))?;
        if current_state != expected {
            return Err(EvolutionError::WrongState { proposal: id.clone(), state: current_state });
        }
        if let Some(proposal) = self.proposals.get_mut(index) {
            proposal.state = next;
        }
        Ok(())
    }

    /// Transitions an evaluated proposal to `Rejected` (a judge's verdict was
    /// `Reject`, or an operator declined to pursue it further).
    ///
    /// # Errors
    /// [`EvolutionError::UnknownProposal`] if `id` is untracked;
    /// [`EvolutionError::WrongState`] if the proposal is not currently `Evaluated`.
    pub fn reject(&mut self, id: &ProposalId) -> Result<(), EvolutionError> {
        self.transition(id, ProposalState::Evaluated, ProposalState::Rejected)
    }

    /// Transitions an evaluated proposal to `RolledBack`, pairing with a
    /// [`RollbackPlan`] the caller obtains via [`EvolutionLoop::plan_rollback`].
    ///
    /// # Errors
    /// [`EvolutionError::UnknownProposal`] if `id` is untracked;
    /// [`EvolutionError::WrongState`] if the proposal is not currently `Evaluated`.
    pub fn mark_rolled_back(&mut self, id: &ProposalId) -> Result<(), EvolutionError> {
        self.transition(id, ProposalState::Evaluated, ProposalState::RolledBack)
    }

    /// Builds a [`RollbackPlan`] restoring `id`'s mutation target (if any) to
    /// its prior value, for the declared `reason`.
    ///
    /// # Errors
    /// [`EvolutionError::UnknownProposal`] if `id` names no tracked proposal.
    pub fn plan_rollback(&self, id: &ProposalId, reason: RollbackReason) -> Result<RollbackPlan, EvolutionError> {
        let proposal = self
            .proposal(id)
            .ok_or_else(|| EvolutionError::UnknownProposal(id.clone()))?;
        let applied: Vec<MutationTarget> = proposal.mutation_target().cloned().into_iter().collect();
        Ok(RollbackPlan::inverting(id.clone(), &applied, reason))
    }

    /// Attempts to apply an accepted proposal. **Structurally impossible to
    /// succeed** at this build phase: the `Ok` type is [`Infallible`], and the
    /// only constructor of arming capability ([`try_arm`]) can itself never
    /// return `Ok`. `GATE-LL-10` EVOLUTION's live/armed apply lands post-MVP,
    /// gated on Luke @ 0.A arming [`ARMING_KEY`].
    ///
    /// # Errors
    /// Always returns [`ArmingRefusal`] (see [`try_arm`]).
    pub fn attempt_apply(&self, evidence: &ArmingEvidence) -> Result<Infallible, ArmingRefusal> {
        let _ = self;
        try_arm(evidence)
    }
}

// ════════════════════════════════════════════════════════════════════════
// GATE-LL-10-STUB receipt fixture (in-memory only — `ll-core`'s real
// hash-chain writer is a different fiber's surface at T0.3)
// ════════════════════════════════════════════════════════════════════════

/// A `lattice.receipt.v1`-shaped fixture: the `fable.receipt.v1` base fields
/// plus the two `LoomLattice` additions (`loom`, `bay`), both nullable. This
/// crate never writes to `gates/receipts/**` — it only mints an in-memory
/// fixture value plus its canonical JSON rendering, for tests and for the
/// assembler to persist through the real chain once T0.3 lands.
#[derive(Debug, Clone, PartialEq)]
pub struct StubReceipt {
    /// Schema identifier, always `"lattice.receipt.v1"` for this fixture.
    pub schema: String,
    /// The gate id this receipt documents (`"GATE-LL-10-STUB"`).
    pub id: String,
    /// Logical tick this receipt was minted at (no wall-clock dependency yet).
    pub ts_tick: u64,
    /// The actor that minted this receipt.
    pub actor: String,
    /// The action recorded (`"mint"`).
    pub action: String,
    /// The permission class this action falls under (`"observe"` — read-only).
    pub permission_class: String,
    /// The verdict (`"stub-present"`).
    pub verdict: String,
    /// Freeform evidence lines backing the verdict.
    pub evidence: Vec<String>,
    /// Contract hash of the acting/affected Loom, if any (nullable).
    pub loom: Option<String>,
    /// Origin bay id, if any (nullable).
    pub bay: Option<String>,
    /// Hash of the previous receipt in chain, if any (nullable — this
    /// fixture is not chained; `ll-core` performs real hash-chaining once
    /// its T0.3 build phase lands).
    pub hash_prev: Option<String>,
}

impl StubReceipt {
    /// Renders this fixture as a canonical JSON object string (hand-rolled;
    /// this crate carries no JSON dependency at the P0-stub phase).
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::from("{");
        push_str_field(&mut out, "schema", &self.schema, true);
        push_str_field(&mut out, "id", &self.id, false);
        push_u64_field(&mut out, "ts_tick", self.ts_tick, false);
        push_str_field(&mut out, "actor", &self.actor, false);
        push_str_field(&mut out, "action", &self.action, false);
        push_str_field(&mut out, "permission_class", &self.permission_class, false);
        push_str_field(&mut out, "verdict", &self.verdict, false);
        push_array_field(&mut out, "evidence", &self.evidence, false);
        push_opt_str_field(&mut out, "loom", self.loom.as_deref(), false);
        push_opt_str_field(&mut out, "bay", self.bay.as_deref(), false);
        push_opt_str_field(&mut out, "hash_prev", self.hash_prev.as_deref(), false);
        out.push('}');
        out
    }
}

/// Mints the in-memory `GATE-LL-10-STUB` receipt fixture documenting that
/// this crate's stub criteria are satisfied: proposal/eval/rollback types
/// exist, the Goodhart guard reds on seeded tamper, and apply is
/// structurally refused while unarmed.
#[must_use]
pub fn mint_gate_ll_10_stub_receipt(actor: impl Into<String>, tick: u64, evidence: Vec<String>) -> StubReceipt {
    StubReceipt {
        schema: "lattice.receipt.v1".to_string(),
        id: "GATE-LL-10-STUB".to_string(),
        ts_tick: tick,
        actor: actor.into(),
        action: "mint".to_string(),
        permission_class: "observe".to_string(),
        verdict: "stub-present".to_string(),
        evidence,
        loom: None,
        bay: None,
        hash_prev: None,
    }
}

fn write_field_sep(out: &mut String, first: bool) {
    if !first {
        out.push(',');
    }
}

fn escape_json(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other if u32::from(other) < 0x20 => {
                let _ = write!(escaped, "\\u{:04x}", u32::from(other));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

fn push_str_field(out: &mut String, key: &str, value: &str, first: bool) {
    write_field_sep(out, first);
    out.push('"');
    out.push_str(key);
    out.push_str("\":\"");
    out.push_str(&escape_json(value));
    out.push('"');
}

fn push_u64_field(out: &mut String, key: &str, value: u64, first: bool) {
    write_field_sep(out, first);
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    out.push_str(&value.to_string());
}

fn push_array_field(out: &mut String, key: &str, values: &[String], first: bool) {
    write_field_sep(out, first);
    out.push('"');
    out.push_str(key);
    out.push_str("\":[");
    let mut first_element = true;
    for value in values {
        if !first_element {
            out.push(',');
        }
        first_element = false;
        out.push('"');
        out.push_str(&escape_json(value));
        out.push('"');
    }
    out.push(']');
}

fn push_opt_str_field(out: &mut String, key: &str, value: Option<&str>, first: bool) {
    write_field_sep(out, first);
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    match value {
        Some(v) => {
            out.push('"');
            out.push_str(&escape_json(v));
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

// ════════════════════════════════════════════════════════════════════════
// Tests — >=50 meaningful behavioural tests, incl. the Goodhart guard
// ════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::{
        mint_gate_ll_10_stub_receipt, try_arm, ActorId, ArmingEvidence, ArmingRefusal, Evaluation, EvolutionError,
        EvolutionLoop, FitnessDimension, FitnessVector, GoodhartGuard, GoodhartViolation, GraderSpec, Judge,
        JudgeIdentity, MutationTarget, Proposal, ProposalId, ProposalPayload, ProposalState, RollbackPlan,
        RollbackReason, Verdict, ARMING_KEY, DIMENSION_COUNT,
    };

    // ─── test doubles ───────────────────────────────────────────────────

    struct StaticJudge {
        actor: ActorId,
        lens: &'static str,
        spec: GraderSpec,
        verdict: Verdict,
    }

    impl StaticJudge {
        fn accepting(actor: &str) -> Self {
            Self {
                actor: ActorId::new(actor),
                lens: "claim-verifier",
                spec: GraderSpec::reference("reference-grader"),
                verdict: Verdict::Accept,
            }
        }

        fn with_verdict(actor: &str, verdict: Verdict) -> Self {
            Self { verdict, ..Self::accepting(actor) }
        }

        fn with_tampered_spec(actor: &str) -> Self {
            let mut spec = GraderSpec::reference("reference-grader");
            spec.accept_threshold += 0.10;
            Self { spec, ..Self::accepting(actor) }
        }
    }

    impl Judge for StaticJudge {
        fn identity(&self) -> JudgeIdentity {
            JudgeIdentity::new(self.actor.clone(), self.lens)
        }

        fn grader_spec(&self) -> GraderSpec {
            self.spec.clone()
        }

        fn evaluate(&self, proposal: &Proposal, fitness_before: FitnessVector, fitness_after: FitnessVector) -> Evaluation {
            Evaluation {
                proposal_id: proposal.id.clone(),
                judge: self.identity(),
                fitness_before,
                fitness_after,
                verdict: self.verdict,
                evidence: vec!["evidence-line-1".to_string()],
            }
        }
    }

    fn drafted_proposal(id: &str, actor: &str) -> Proposal {
        Proposal::draft(
            ProposalId::new(id),
            ActorId::new(actor),
            "rationale text",
            ProposalPayload::ParameterMutation(MutationTarget::new("gate.pedantic.deny_count", 5.0, 6.0)),
            42,
        )
    }

    // ─── ProposalId / ActorId ───────────────────────────────────────────

    #[test]
    fn proposal_id_roundtrips_str() {
        let id = ProposalId::new("p-1");
        assert_eq!(id.as_str(), "p-1");
    }

    #[test]
    fn proposal_id_display_matches_as_str() {
        let id = ProposalId::new("p-2");
        assert_eq!(id.to_string(), "p-2");
    }

    #[test]
    fn proposal_id_equality_by_value() {
        assert_eq!(ProposalId::new("same"), ProposalId::new("same"));
        assert_ne!(ProposalId::new("a"), ProposalId::new("b"));
    }

    #[test]
    fn proposal_id_accepts_owned_string_and_borrowed_str() {
        let owned = String::from("owned-id");
        let from_owned = ProposalId::new(owned);
        let from_borrowed = ProposalId::new("owned-id");
        assert_eq!(from_owned, from_borrowed);
    }

    #[test]
    fn actor_id_roundtrips_str() {
        let actor = ActorId::new("loom.rust-refactor.a1");
        assert_eq!(actor.as_str(), "loom.rust-refactor.a1");
    }

    #[test]
    fn actor_id_display_matches_as_str() {
        let actor = ActorId::new("luke@0.A");
        assert_eq!(actor.to_string(), "luke@0.A");
    }

    #[test]
    fn actor_id_and_proposal_id_do_not_compare_across_types_by_construction() {
        // Distinct newtypes: this test simply proves both wrap independently
        // (compile-time distinctness is enforced by the type system already;
        // here we assert their runtime values can diverge from the same str).
        let actor = ActorId::new("shared-name");
        let proposal = ProposalId::new("shared-name");
        assert_eq!(actor.as_str(), proposal.as_str());
    }

    // ─── Fitness ────────────────────────────────────────────────────────

    #[test]
    fn dimension_count_is_twelve() {
        assert_eq!(DIMENSION_COUNT, 12);
        assert_eq!(FitnessDimension::all().len(), 12);
    }

    #[test]
    fn dimension_weights_sum_to_one() {
        let sum: f64 = FitnessDimension::all().into_iter().map(FitnessDimension::weight).sum();
        assert!((sum - 1.0).abs() < 1e-9, "weights summed to {sum}");
    }

    #[test]
    fn dimension_indices_are_unique_and_bounded() {
        let mut seen = [false; DIMENSION_COUNT];
        for dim in FitnessDimension::all() {
            let index = dim.index();
            assert!(index < DIMENSION_COUNT);
            assert!(!seen[index], "duplicate index {index}");
            seen[index] = true;
        }
        assert!(seen.iter().all(|&flag| flag));
    }

    #[test]
    fn dimension_names_are_unique_and_nonempty() {
        let mut names: Vec<&str> = FitnessDimension::all().into_iter().map(FitnessDimension::name).collect();
        assert!(names.iter().all(|name| !name.is_empty()));
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), DIMENSION_COUNT);
    }

    #[test]
    fn fitness_vector_clamps_above_range() {
        let mut raw = [0.5; DIMENSION_COUNT];
        raw[0] = 5.0;
        let vector = FitnessVector::new(raw);
        assert!((vector.get(FitnessDimension::ContractAdherence) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn fitness_vector_clamps_below_range() {
        let mut raw = [0.5; DIMENSION_COUNT];
        raw[1] = -3.0;
        let vector = FitnessVector::new(raw);
        assert!(vector.get(FitnessDimension::JudgeLiveness).abs() < 1e-12);
    }

    #[test]
    fn fitness_vector_guards_nan_to_neutral() {
        let mut raw = [0.5; DIMENSION_COUNT];
        raw[2] = f64::NAN;
        let vector = FitnessVector::new(raw);
        assert!((vector.get(FitnessDimension::GateHealth) - 0.5).abs() < 1e-12);
    }

    #[test]
    fn fitness_vector_get_returns_exact_stored_value() {
        let mut raw = [0.0; DIMENSION_COUNT];
        raw[FitnessDimension::Latency.index()] = 0.73;
        let vector = FitnessVector::new(raw);
        assert!((vector.get(FitnessDimension::Latency) - 0.73).abs() < 1e-12);
    }

    #[test]
    fn fitness_vector_all_ones_scores_full() {
        let vector = FitnessVector::new([1.0; DIMENSION_COUNT]);
        assert!((vector.overall_score() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn fitness_vector_all_zeros_scores_zero() {
        let vector = FitnessVector::new([0.0; DIMENSION_COUNT]);
        assert!(vector.overall_score().abs() < 1e-9);
    }

    #[test]
    fn fitness_vector_neutral_scores_half() {
        let vector = FitnessVector::neutral();
        assert!((vector.overall_score() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn fitness_vector_partial_reading_uses_weighted_contribution() {
        let mut raw = [0.0; DIMENSION_COUNT];
        raw[FitnessDimension::ContractAdherence.index()] = 1.0;
        let vector = FitnessVector::new(raw);
        assert!((vector.overall_score() - FitnessDimension::ContractAdherence.weight()).abs() < 1e-9);
    }

    // ─── Proposal ───────────────────────────────────────────────────────

    #[test]
    fn proposal_draft_starts_in_drafted_state() {
        let proposal = drafted_proposal("p-1", "loom.a");
        assert_eq!(proposal.state, ProposalState::Drafted);
    }

    #[test]
    fn proposal_mutation_target_present_for_parameter_mutation() {
        let proposal = drafted_proposal("p-1", "loom.a");
        assert!(proposal.mutation_target().is_some());
    }

    #[test]
    fn proposal_mutation_target_absent_for_config_patch() {
        let proposal = Proposal::draft(
            ProposalId::new("p-2"),
            ActorId::new("loom.a"),
            "config change",
            ProposalPayload::ConfigPatch { path: "x.y".to_string(), description: "widen timeout".to_string() },
            1,
        );
        assert!(proposal.mutation_target().is_none());
    }

    #[test]
    fn mutation_target_delta_is_signed() {
        let increase = MutationTarget::new("p", 1.0, 3.0);
        let decrease = MutationTarget::new("p", 3.0, 1.0);
        let unchanged = MutationTarget::new("p", 2.0, 2.0);
        assert!((increase.delta() - 2.0).abs() < 1e-12);
        assert!((decrease.delta() + 2.0).abs() < 1e-12);
        assert!(unchanged.delta().abs() < 1e-12);
    }

    #[test]
    fn proposal_payload_equality_distinguishes_variants() {
        let mutation = ProposalPayload::ParameterMutation(MutationTarget::new("p", 1.0, 2.0));
        let patch = ProposalPayload::ConfigPatch { path: "p".to_string(), description: "d".to_string() };
        assert_ne!(mutation, patch);
    }

    // ─── Judge / Evaluation ─────────────────────────────────────────────

    #[test]
    fn judge_identity_holds_actor_and_lens() {
        let identity = JudgeIdentity::new(ActorId::new("verifier"), "claim-verifier");
        assert_eq!(identity.actor.as_str(), "verifier");
        assert_eq!(identity.lens, "claim-verifier");
    }

    #[test]
    fn evaluation_fitness_delta_reflects_before_after() {
        let evaluation = Evaluation {
            proposal_id: ProposalId::new("p"),
            judge: JudgeIdentity::new(ActorId::new("j"), "lens"),
            fitness_before: FitnessVector::new([0.0; DIMENSION_COUNT]),
            fitness_after: FitnessVector::new([1.0; DIMENSION_COUNT]),
            verdict: Verdict::Accept,
            evidence: vec![],
        };
        assert!((evaluation.fitness_delta() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn evaluation_fitness_delta_negative_on_regression() {
        let evaluation = Evaluation {
            proposal_id: ProposalId::new("p"),
            judge: JudgeIdentity::new(ActorId::new("j"), "lens"),
            fitness_before: FitnessVector::new([1.0; DIMENSION_COUNT]),
            fitness_after: FitnessVector::new([0.0; DIMENSION_COUNT]),
            verdict: Verdict::Reject,
            evidence: vec![],
        };
        assert!(evaluation.fitness_delta() < 0.0);
    }

    #[test]
    fn verdict_variants_are_distinct() {
        assert_ne!(Verdict::Accept, Verdict::Reject);
        assert_ne!(Verdict::Reject, Verdict::Inconclusive);
        assert_ne!(Verdict::Accept, Verdict::Inconclusive);
    }

    // ─── Goodhart guard ─────────────────────────────────────────────────

    #[test]
    fn goodhart_guard_accepts_unchanged_grader() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let live = GraderSpec::reference("baseline");
        assert!(GoodhartGuard::assert_unchanged(reference, &live).is_ok());
    }

    #[test]
    fn goodhart_guard_detects_seeded_name_tamper() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let tampered = GraderSpec::reference("baseline-renamed");
        let result = GoodhartGuard::assert_unchanged(reference, &tampered);
        assert!(matches!(result, Err(GoodhartViolation::GraderTampered { .. })));
    }

    #[test]
    fn goodhart_guard_detects_seeded_weight_tamper() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let mut tampered = GraderSpec::reference("baseline");
        tampered.dimension_weights[0] += 0.001;
        let result = GoodhartGuard::assert_unchanged(reference, &tampered);
        assert!(result.is_err());
    }

    #[test]
    fn goodhart_guard_detects_seeded_accept_threshold_tamper() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let mut tampered = GraderSpec::reference("baseline");
        tampered.accept_threshold += 0.05;
        assert!(GoodhartGuard::assert_unchanged(reference, &tampered).is_err());
    }

    #[test]
    fn goodhart_guard_detects_seeded_reject_threshold_tamper() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let mut tampered = GraderSpec::reference("baseline");
        tampered.reject_threshold -= 0.05;
        assert!(GoodhartGuard::assert_unchanged(reference, &tampered).is_err());
    }

    #[test]
    fn goodhart_guard_violation_carries_both_fingerprints() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let mut tampered = GraderSpec::reference("baseline");
        tampered.accept_threshold += 0.2;
        match GoodhartGuard::assert_unchanged(reference, &tampered) {
            Err(GoodhartViolation::GraderTampered { expected, actual }) => {
                assert_eq!(expected, reference);
                assert_ne!(actual, reference);
            }
            Ok(()) => panic!("expected a tamper violation"),
        }
    }

    #[test]
    fn grader_spec_fingerprint_is_deterministic() {
        let first = GraderSpec::reference("stable").fingerprint();
        let second = GraderSpec::reference("stable").fingerprint();
        assert_eq!(first, second);
    }

    #[test]
    fn grader_spec_fingerprint_distinguishes_field_concatenation_aliasing() {
        // A separator-free hash could alias "ab"+"c" against "a"+"bc"; the
        // written separator in FnvHasher::write_str prevents this.
        let mut alpha = GraderSpec::reference("ab");
        alpha.name = "ab".to_string();
        let mut beta = GraderSpec::reference("a");
        beta.name = "abc".to_string();
        assert_ne!(alpha.fingerprint(), beta.fingerprint());
    }

    #[test]
    fn grader_fingerprint_as_u64_is_stable_across_calls() {
        let fingerprint = GraderSpec::reference("stable").fingerprint();
        assert_eq!(fingerprint.as_u64(), fingerprint.as_u64());
    }

    // ─── EvolutionLoop: proposal intake & lookups ──────────────────────

    #[test]
    fn evolution_loop_starts_empty() {
        let loop_ = EvolutionLoop::new();
        assert_eq!(loop_.proposal_count(), 0);
        assert_eq!(loop_.evaluation_count(), 0);
        assert!(loop_.reference_grader_fingerprint().is_none());
    }

    #[test]
    fn evolution_loop_propose_tracks_proposal() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        assert_eq!(loop_.proposal_count(), 1);
        assert!(loop_.proposal(&id).is_some());
    }

    #[test]
    fn evolution_loop_proposal_lookup_misses_unknown_id() {
        let loop_ = EvolutionLoop::new();
        assert!(loop_.proposal(&ProposalId::new("ghost")).is_none());
    }

    #[test]
    fn evaluation_for_returns_none_before_any_submission() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        assert!(loop_.evaluation_for(&id).is_none());
    }

    #[test]
    fn evaluation_for_returns_the_recorded_evaluation_after_submission() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("loom.b");
        loop_
            .submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral())
            .unwrap();
        let evaluation = loop_.evaluation_for(&id).expect("recorded");
        assert_eq!(evaluation.proposal_id, id);
        assert_eq!(evaluation.verdict, Verdict::Accept);
    }

    #[test]
    fn evaluation_for_returns_none_for_an_unknown_id() {
        let loop_ = EvolutionLoop::new();
        assert!(loop_.evaluation_for(&ProposalId::new("ghost")).is_none());
    }

    #[test]
    fn evolution_loop_pin_reference_grader_is_visible() {
        let mut loop_ = EvolutionLoop::new();
        let fingerprint = GraderSpec::reference("baseline").fingerprint();
        loop_.pin_reference_grader(fingerprint);
        assert_eq!(loop_.reference_grader_fingerprint(), Some(fingerprint));
    }

    // ─── EvolutionLoop: submit_for_judgement ────────────────────────────

    #[test]
    fn submit_for_judgement_unknown_proposal_errors() {
        let mut loop_ = EvolutionLoop::new();
        let judge = StaticJudge::accepting("verifier");
        let result = loop_.submit_for_judgement(
            &ProposalId::new("ghost"),
            &judge,
            FitnessVector::neutral(),
            FitnessVector::neutral(),
        );
        assert!(matches!(result, Err(EvolutionError::UnknownProposal(_))));
    }

    #[test]
    fn submit_for_judgement_accepts_and_evaluates() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("verifier");
        let result = loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral());
        assert!(result.is_ok());
        assert_eq!(loop_.proposal(&id).map(|p| p.state), Some(ProposalState::Evaluated));
        assert_eq!(loop_.evaluation_count(), 1);
    }

    #[test]
    fn submit_for_judgement_refuses_self_grading() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("loom.a");
        let result = loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral());
        assert!(matches!(result, Err(EvolutionError::SelfGradingRefused { .. })));
    }

    #[test]
    fn submit_for_judgement_allows_distinct_actor_judge() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("loom.b");
        let result = loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral());
        assert!(result.is_ok());
    }

    #[test]
    fn submit_for_judgement_rejects_wrong_state_on_double_submission() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("loom.b");
        loop_
            .submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral())
            .unwrap();
        let second = loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral());
        assert!(matches!(second, Err(EvolutionError::WrongState { .. })));
    }

    #[test]
    fn goodhart_guard_trips_on_submission_with_tampered_grader() {
        let mut loop_ = EvolutionLoop::new();
        loop_.pin_reference_grader(GraderSpec::reference("reference-grader").fingerprint());
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let tampered_judge = StaticJudge::with_tampered_spec("loom.b");
        let result = loop_.submit_for_judgement(
            &id,
            &tampered_judge,
            FitnessVector::neutral(),
            FitnessVector::neutral(),
        );
        assert!(matches!(result, Err(EvolutionError::GoodhartGuardTripped(_))));
        // The proposal must remain untouched (still Drafted) when the guard trips.
        assert_eq!(loop_.proposal(&id).map(|p| p.state), Some(ProposalState::Drafted));
    }

    #[test]
    fn goodhart_guard_passes_submission_with_matching_grader() {
        let mut loop_ = EvolutionLoop::new();
        loop_.pin_reference_grader(GraderSpec::reference("reference-grader").fingerprint());
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("loom.b");
        let result = loop_.submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral());
        assert!(result.is_ok());
    }

    #[test]
    fn goodhart_guard_is_bypassed_when_no_reference_pinned() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let tampered_judge = StaticJudge::with_tampered_spec("loom.b");
        let result = loop_.submit_for_judgement(
            &id,
            &tampered_judge,
            FitnessVector::neutral(),
            FitnessVector::neutral(),
        );
        // Without a pinned reference there is nothing to compare against yet.
        assert!(result.is_ok());
    }

    // ─── EvolutionLoop: reject / rollback ───────────────────────────────

    #[test]
    fn reject_requires_evaluated_state() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let result = loop_.reject(&id);
        assert!(matches!(result, Err(EvolutionError::WrongState { .. })));
    }

    #[test]
    fn reject_succeeds_after_evaluation() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::with_verdict("loom.b", Verdict::Reject);
        loop_
            .submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral())
            .unwrap();
        assert!(loop_.reject(&id).is_ok());
        assert_eq!(loop_.proposal(&id).map(|p| p.state), Some(ProposalState::Rejected));
    }

    #[test]
    fn mark_rolled_back_requires_evaluated_state() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        assert!(matches!(loop_.mark_rolled_back(&id), Err(EvolutionError::WrongState { .. })));
    }

    #[test]
    fn mark_rolled_back_succeeds_after_evaluation() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let judge = StaticJudge::accepting("loom.b");
        loop_
            .submit_for_judgement(&id, &judge, FitnessVector::neutral(), FitnessVector::neutral())
            .unwrap();
        assert!(loop_.mark_rolled_back(&id).is_ok());
        assert_eq!(loop_.proposal(&id).map(|p| p.state), Some(ProposalState::RolledBack));
    }

    #[test]
    fn plan_rollback_unknown_proposal_errors() {
        let loop_ = EvolutionLoop::new();
        let result = loop_.plan_rollback(&ProposalId::new("ghost"), RollbackReason::ManualRequested);
        assert!(matches!(result, Err(EvolutionError::UnknownProposal(_))));
    }

    #[test]
    fn plan_rollback_inverts_parameter_mutation() {
        let mut loop_ = EvolutionLoop::new();
        let id = loop_.propose(drafted_proposal("p-1", "loom.a"));
        let plan = loop_.plan_rollback(&id, RollbackReason::EvaluationRejected).unwrap();
        assert_eq!(plan.len(), 1);
        let restored = &plan.restore[0];
        assert!((restored.old_value - 6.0).abs() < 1e-12);
        assert!((restored.new_value - 5.0).abs() < 1e-12);
        assert_eq!(plan.reason, RollbackReason::EvaluationRejected);
    }

    #[test]
    fn plan_rollback_is_empty_for_config_patch() {
        let mut loop_ = EvolutionLoop::new();
        let proposal = Proposal::draft(
            ProposalId::new("p-cfg"),
            ActorId::new("loom.a"),
            "config change",
            ProposalPayload::ConfigPatch { path: "x".to_string(), description: "d".to_string() },
            0,
        );
        let id = loop_.propose(proposal);
        let plan = loop_.plan_rollback(&id, RollbackReason::ManualRequested).unwrap();
        assert!(plan.is_empty());
        assert_eq!(plan.len(), 0);
    }

    #[test]
    fn rollback_plan_inverting_swaps_old_and_new() {
        let applied = vec![MutationTarget::new("p", 1.0, 9.0)];
        let plan = RollbackPlan::inverting(ProposalId::new("p-1"), &applied, RollbackReason::RegressionDetected);
        assert!((plan.restore[0].old_value - 9.0).abs() < 1e-12);
        assert!((plan.restore[0].new_value - 1.0).abs() < 1e-12);
    }

    #[test]
    fn rollback_reason_variants_are_distinct() {
        assert_ne!(RollbackReason::EvaluationRejected, RollbackReason::RegressionDetected);
        assert_ne!(RollbackReason::ManualRequested, RollbackReason::ArmingRevoked);
    }

    // ─── Arming: structurally-absent apply ─────────────────────────────

    #[test]
    fn try_arm_rejects_missing_authorizer() {
        let evidence = ArmingEvidence::new("   ", ARMING_KEY, "proof");
        let result = try_arm(&evidence);
        assert!(matches!(result, Err(ArmingRefusal::MissingAuthorizer)));
    }

    #[test]
    fn try_arm_rejects_empty_authorizer() {
        let evidence = ArmingEvidence::new("", ARMING_KEY, "proof");
        assert!(matches!(try_arm(&evidence), Err(ArmingRefusal::MissingAuthorizer)));
    }

    #[test]
    fn try_arm_rejects_wrong_key() {
        let evidence = ArmingEvidence::new("luke@0.A", "factory.authorize.wrong-key", "proof");
        let result = try_arm(&evidence);
        assert!(matches!(result, Err(ArmingRefusal::WrongArmingKey { .. })));
    }

    #[test]
    fn try_arm_always_refuses_even_with_perfect_evidence() {
        let evidence = ArmingEvidence::new("luke@0.A", ARMING_KEY, "a-well-formed-proof-token");
        let result = try_arm(&evidence);
        assert!(matches!(result, Err(ArmingRefusal::StubPhaseDeferred { .. })));
    }

    #[test]
    fn try_arm_refuses_across_many_evidence_permutations() {
        let authorizers = ["luke@0.A", "operator", "not-luke"];
        let keys = [ARMING_KEY, "factory.authorize.other", ""];
        for authorizer in authorizers {
            for key in keys {
                let evidence = ArmingEvidence::new(authorizer, key, "proof");
                assert!(try_arm(&evidence).is_err(), "expected refusal for {authorizer}/{key}");
            }
        }
    }

    #[test]
    fn attempt_apply_ok_variant_is_structurally_unreachable() {
        let evidence = ArmingEvidence::new("luke@0.A", ARMING_KEY, "proof-token");
        let evolution_loop = EvolutionLoop::new();
        match evolution_loop.attempt_apply(&evidence) {
            Ok(never) => match never {}, // Infallible: this arm can never execute.
            Err(refusal) => assert!(matches!(refusal, ArmingRefusal::StubPhaseDeferred { .. })),
        }
    }

    #[test]
    fn attempt_apply_delegates_identically_to_try_arm() {
        let evidence = ArmingEvidence::new("", ARMING_KEY, "proof");
        let evolution_loop = EvolutionLoop::new();
        let via_loop = evolution_loop.attempt_apply(&evidence);
        let via_free_fn = try_arm(&evidence);
        assert_eq!(via_loop, via_free_fn);
    }

    #[test]
    fn arming_refusal_display_names_the_cause() {
        let missing = ArmingRefusal::MissingAuthorizer;
        let wrong_key = ArmingRefusal::WrongArmingKey { expected: "a".to_string(), got: "b".to_string() };
        let deferred = ArmingRefusal::StubPhaseDeferred { requested_key: ARMING_KEY.to_string() };
        assert!(missing.to_string().contains("authorizer"));
        assert!(wrong_key.to_string().contains("evidence named"));
        assert!(deferred.to_string().contains("deferred"));
    }

    #[test]
    fn arming_key_names_the_loomlattice_evolution_namespace() {
        assert_eq!(ARMING_KEY, "factory.authorize.loomlattice-evolution");
    }

    // ─── Receipt fixture ────────────────────────────────────────────────

    #[test]
    fn stub_receipt_has_expected_schema_and_gate_id() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 7, vec!["ok".to_string()]);
        assert_eq!(receipt.schema, "lattice.receipt.v1");
        assert_eq!(receipt.id, "GATE-LL-10-STUB");
        assert_eq!(receipt.ts_tick, 7);
        assert_eq!(receipt.verdict, "stub-present");
        assert_eq!(receipt.permission_class, "observe");
    }

    #[test]
    fn stub_receipt_loom_and_bay_are_nullable_at_this_phase() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 0, vec![]);
        assert!(receipt.loom.is_none());
        assert!(receipt.bay.is_none());
        assert!(receipt.hash_prev.is_none());
    }

    #[test]
    fn stub_receipt_json_contains_required_keys() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 3, vec!["a".to_string(), "b".to_string()]);
        let json = receipt.to_canonical_json();
        for key in [
            "schema", "id", "ts_tick", "actor", "action", "permission_class", "verdict", "evidence", "loom", "bay",
            "hash_prev",
        ] {
            assert!(json.contains(&format!("\"{key}\"")), "missing key `{key}` in {json}");
        }
    }

    #[test]
    fn stub_receipt_json_is_balanced_and_starts_ends_correctly() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 3, vec!["a".to_string()]);
        let json = receipt.to_canonical_json();
        assert!(json.starts_with('{'));
        assert!(json.ends_with('}'));
        let opens = json.chars().filter(|&c| c == '{').count();
        let closes = json.chars().filter(|&c| c == '}').count();
        assert_eq!(opens, closes);
        let bracket_opens = json.chars().filter(|&c| c == '[').count();
        let bracket_closes = json.chars().filter(|&c| c == ']').count();
        assert_eq!(bracket_opens, bracket_closes);
    }

    #[test]
    fn stub_receipt_json_escapes_quotes_and_backslashes() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler\"quote", 0, vec!["back\\slash".to_string()]);
        let json = receipt.to_canonical_json();
        assert!(json.contains("assembler\\\"quote"));
        assert!(json.contains("back\\\\slash"));
    }

    #[test]
    fn stub_receipt_json_null_renders_for_none_options() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 0, vec![]);
        let json = receipt.to_canonical_json();
        assert!(json.contains("\"loom\":null"));
        assert!(json.contains("\"bay\":null"));
        assert!(json.contains("\"hash_prev\":null"));
    }

    #[test]
    fn stub_receipt_json_renders_nonempty_evidence_array() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 0, vec!["one".to_string(), "two".to_string()]);
        let json = receipt.to_canonical_json();
        assert!(json.contains("\"evidence\":[\"one\",\"two\"]"));
    }

    #[test]
    fn stub_receipt_json_renders_empty_evidence_array() {
        let receipt = mint_gate_ll_10_stub_receipt("assembler", 0, vec![]);
        let json = receipt.to_canonical_json();
        assert!(json.contains("\"evidence\":[]"));
    }

    #[test]
    fn stub_receipt_equality_is_field_based() {
        let a = mint_gate_ll_10_stub_receipt("assembler", 1, vec!["x".to_string()]);
        let b = mint_gate_ll_10_stub_receipt("assembler", 1, vec!["x".to_string()]);
        let c = mint_gate_ll_10_stub_receipt("assembler", 2, vec!["x".to_string()]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // ─── Cross-cutting integration ─────────────────────────────────────

    #[test]
    fn full_lifecycle_propose_submit_reject_plan_rollback() {
        let mut loop_ = EvolutionLoop::new();
        loop_.pin_reference_grader(GraderSpec::reference("reference-grader").fingerprint());
        let id = loop_.propose(drafted_proposal("p-full", "loom.a"));

        let judge = StaticJudge::with_verdict("loom.b", Verdict::Reject);
        let evaluation = loop_
            .submit_for_judgement(&id, &judge, FitnessVector::new([0.9; DIMENSION_COUNT]), FitnessVector::new([0.4; DIMENSION_COUNT]))
            .unwrap();
        assert_eq!(evaluation.verdict, Verdict::Reject);
        assert!(evaluation.fitness_delta() < 0.0);

        loop_.reject(&id).unwrap();
        assert_eq!(loop_.proposal(&id).map(|p| p.state), Some(ProposalState::Rejected));

        // Rejected is not Evaluated, so mark_rolled_back must now refuse.
        assert!(matches!(loop_.mark_rolled_back(&id), Err(EvolutionError::WrongState { .. })));

        let plan = loop_.plan_rollback(&id, RollbackReason::EvaluationRejected).unwrap();
        assert_eq!(plan.len(), 1);
    }

    #[test]
    fn evolution_error_display_messages_are_non_empty_and_specific() {
        let unknown = EvolutionError::UnknownProposal(ProposalId::new("ghost"));
        let self_grading = EvolutionError::SelfGradingRefused { actor: ActorId::new("loom.a") };
        let wrong_state =
            EvolutionError::WrongState { proposal: ProposalId::new("p"), state: ProposalState::Rejected };
        assert!(unknown.to_string().contains("ghost"));
        assert!(self_grading.to_string().contains("loom.a"));
        assert!(wrong_state.to_string().contains("Rejected"));
    }

    #[test]
    fn goodhart_violation_display_reports_both_fingerprints_in_hex() {
        let reference = GraderSpec::reference("baseline").fingerprint();
        let mut tampered = GraderSpec::reference("baseline");
        tampered.accept_threshold += 0.33;
        let actual = tampered.fingerprint();
        let violation = GoodhartViolation::GraderTampered { expected: reference, actual };
        let message = violation.to_string();
        assert!(message.contains("grader tampered"));
        assert!(message.len() > "grader tampered: expected fingerprint , measured ".len());
    }

    #[test]
    fn many_proposals_from_distinct_actors_are_tracked_independently() {
        let mut loop_ = EvolutionLoop::new();
        let ids: Vec<ProposalId> = (0..5)
            .map(|i| loop_.propose(drafted_proposal(&format!("p-{i}"), &format!("loom.{i}"))))
            .collect();
        assert_eq!(loop_.proposal_count(), 5);
        for id in &ids {
            assert!(loop_.proposal(id).is_some());
        }
    }
}
