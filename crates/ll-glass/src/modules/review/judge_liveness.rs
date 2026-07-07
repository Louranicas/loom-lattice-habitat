//! Review Glass — `judge_liveness`: seat classification, the refute-rate
//! floor, and the fail-closed seal-decision gate (fiber **T4.7**, R-16/NA-6,
//! `P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §8). Topic
//! `lattice://review/judge_liveness`.
//!
//! # The twice-vindicated lesson, made structural
//!
//! At both P2 and P3 a live cross-family SHO seat caught HIGH findings (a
//! caller-controlled bay-envelope trust bypass; an installer TOCTOU pair)
//! that the same-family judge scored PASS/LOW; each time fail-closed §11.2
//! step 5 withheld the seal until remediation + re-judge. This module turns
//! that ritual behaviour into code: a judge seat that produces no live
//! output — because nobody occupies it, its evidence has aged out, or it
//! has rendered zero verdicts this window — REFUSES the seal outright.
//!
//! # `DegradedRender` vs [`SealRefused`] (the type-level distinction this
//! module's own contract requires)
//!
//! [`render`] always succeeds (barring a genuine [`RenderError`] module
//! bug) and paints an honest [`ModuleFrame`] — including a degraded one
//! (Amber/Red rows, a non-quiet headline) exactly like every sibling Glass
//! module ([`super::super::hermes::rungs`], [`super::super::hermes::
//! bridges`]) renders a dead rung/bridge without ever failing to produce a
//! frame at all. That is the crate's ordinary `DegradedRender` path: a
//! frame that shows something is wrong, but a frame nonetheless.
//!
//! [`decide_seal`] is a **different function serving a different law**. Per
//! the framework's own §11.4: *"Boundary vs §11.2 step-5: REFUSE governs an
//! empty or stale judge seat (no live judge output ⇒ no seal, fail-closed);
//! this degraded path applies only when a live same-family judge actually
//! runs in Zen's place — a degraded receipt is still a real judgment, never
//! a skipped one."* [`SealDecision::Refused`] is that REFUSE: a hard,
//! structural outcome distinct from any [`ModuleFrame`] — there is no way
//! to "render" a refused seal as merely degraded, because a missing judge
//! is a **failure**, not a degradation (§11.2 step 5: *"a phase is NOT
//! sealed if ... any judge is unseated/stale (fail-closed per R-16: a
//! starved judge REFUSES the seal, never rubber-stamps it)"*).
//!
//! # As built (T4.7)
//!
//! - [`JudgeLiveness`]: the four-state seat classification (`Live` /
//!   `Starved` / `Unseated` / `Stale`), computed by
//!   [`JudgeSeatStatus::classify`].
//! - The refute-rate floor ([`JudgeSeatStatus::meets_refute_floor`]): a
//!   judge that never refutes anything across enough sampled verdicts is
//!   itself "saturated/dead" (§8) — checked independently of seatedness, so
//!   a `Live` seat can still fail it.
//! - The `judge_saturated` alarm (alongside `judge_unseated`/`judge_stale`/
//!   `judge_starved`) in [`render`]'s ISA-18.2 alarm table.
//! - [`decide_seal`]: the fail-closed gate itself, minting a
//!   `lattice.receipt.v1` judge-liveness receipt into the caller's
//!   [`ReceiptChain`] on **every** call — permitted or refused alike (a
//!   refusal that left no receipt trail would itself be the exact silent
//!   failure the habitat's "no-green-without-receipt" law exists to
//!   prevent).

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

/// A seated judge's evidence aged at or beyond this many milliseconds
/// classifies its seat [`JudgeLiveness::Stale`] (30 minutes: long enough
/// that an ordinary per-phase judging pass has clearly finished producing
/// fresh verdicts, short enough that a genuinely dead cross-family seat is
/// caught before the next seal request).
pub const STALE_EVIDENCE_AGE_MS: u64 = 1_800_000;

/// The minimum number of verdicts a seat must have rendered in the current
/// judging window before [`JudgeSeatStatus::meets_refute_floor`] is
/// enforced. A freshly seated judge with only one or two verdicts so far
/// has not yet had a fair sample size to refute anything in; the floor
/// stays silent until this many verdicts have accumulated.
pub const MIN_VERDICTS_FOR_REFUTE_FLOOR: u32 = 5;

/// The `lattice.receipt.v1` `action` value [`decide_seal`] mints when the
/// seal is permitted.
pub const SEAL_PERMITTED_ACTION: &str = "review.judge_liveness.seal_permitted";

/// The `lattice.receipt.v1` `action` value [`decide_seal`] mints when the
/// seal is permitted **only** because an explicit [`DegradedAuthorization`]
/// waived a normally-[`REQUIRED_JUDGE_SEATS`] seat that was absent from the
/// tracked census (framework §11.4: "a degraded receipt is still a real
/// judgment, never a skipped one" — this distinct action string is that
/// receipt's honest stamp).
pub const SEAL_PERMITTED_DEGRADED_ACTION: &str = "review.judge_liveness.seal_permitted_degraded";

/// The `lattice.receipt.v1` `action` value [`decide_seal`] mints when the
/// seal is refused.
pub const SEAL_REFUSED_ACTION: &str = "review.judge_liveness.seal_refused";

/// Judge seats [`decide_seal`] treats as **required**: if none of `seats`
/// carries this `judge_id`, that is a [`SealRefusalReason::RequiredSeatMissing`]
/// — a hard refusal distinct from [`SealRefusalReason::Unseated`] (which
/// covers a seat that *is* tracked but currently unoccupied). Today this is
/// a single-element set (`"cross-family-sho"` — the P2/P3/P4 cross-family
/// SHO seat that has three times now caught a HIGH a same-family judge
/// missed) expressed as a slice so a future required seat can be added
/// without an API break.
///
/// # Why this exists (P4 HIGH-2)
///
/// Before this constant existed, [`decide_seal`] only ever iterated the
/// seats it was *handed* — a caller who simply omitted the cross-family
/// seat from `seats` entirely (never even an `Unseated` entry for it) got a
/// [`SealDecision::Permitted`] with no error, no alarm, nothing distinguishing
/// it from a seal where the cross-family judge genuinely ran and passed. That
/// silently reopened exactly the same-family-only blind spot the cross-family
/// seat exists to close. [`decide_seal`] now refuses whenever a seat named
/// here is missing from the census outright, unless the caller supplies an
/// explicit, typed [`DegradedAuthorization`] naming that seat (framework
/// §11.4's legitimate "Zen pane down, same-family judges substitute"
/// degraded path) — see [`decide_seal`]'s own doc for the full decision
/// table.
pub const REQUIRED_JUDGE_SEATS: &[&str] = &["cross-family-sho"];

/// A judge seat's liveness classification, per §8's four states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JudgeLiveness {
    /// The seat is occupied, its evidence is fresh, and it has rendered at
    /// least one verdict this window.
    Live,
    /// The seat is occupied and its evidence is fresh, but it has rendered
    /// zero verdicts this window.
    Starved,
    /// No judge currently occupies this seat at all.
    Unseated,
    /// The seat is occupied but its most recent evidence has aged past
    /// [`STALE_EVIDENCE_AGE_MS`].
    Stale,
}

impl JudgeLiveness {
    /// Returns the canonical lowercase wire string for this classification.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Starved => "starved",
            Self::Unseated => "unseated",
            Self::Stale => "stale",
        }
    }
}

impl std::fmt::Display for JudgeLiveness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One judge seat's render- and seal-facing facts, as observed by the
/// daemon's judging pipeline. A pure data snapshot — the caller owns the
/// clock (`evidence_age_ms` is supplied pre-computed, exactly like every
/// other Glass module's `age_ms` inputs; see the crate's own IO boundary
/// law).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgeSeatStatus {
    /// Stable identifier for this judge seat (e.g. `"tester"`,
    /// `"security-same-family"`, `"claim-verifier"`, `"cross-family-sho"`).
    pub judge_id: String,
    /// `false` if no judge currently occupies this seat at all.
    pub seated: bool,
    /// Milliseconds since this seat's most-recently-recorded verdict
    /// evidence.
    pub evidence_age_ms: u64,
    /// Total verdicts this seat has rendered within the current judging
    /// window.
    pub total_verdicts: u32,
    /// Of `total_verdicts`, how many were refutes (a disagreement or
    /// blocking finding) — the refute-rate floor's numerator.
    pub refuted_verdicts: u32,
}

impl JudgeSeatStatus {
    /// Builds a judge seat status entry.
    #[must_use]
    pub fn new(
        judge_id: impl Into<String>,
        seated: bool,
        evidence_age_ms: u64,
        total_verdicts: u32,
        refuted_verdicts: u32,
    ) -> Self {
        Self {
            judge_id: judge_id.into(),
            seated,
            evidence_age_ms,
            total_verdicts,
            refuted_verdicts,
        }
    }

    /// Classifies this seat's liveness per §8's precedence: unseated first
    /// (nothing else matters if nobody occupies the seat), then stale
    /// evidence, then zero verdicts (starved), else live.
    #[must_use]
    pub fn classify(&self) -> JudgeLiveness {
        if !self.seated {
            JudgeLiveness::Unseated
        } else if self.evidence_age_ms >= STALE_EVIDENCE_AGE_MS {
            JudgeLiveness::Stale
        } else if self.total_verdicts == 0 {
            JudgeLiveness::Starved
        } else {
            JudgeLiveness::Live
        }
    }

    /// Returns this seat's refute rate (`refuted_verdicts / total_verdicts`,
    /// or `0.0` when it has rendered no verdicts yet).
    #[must_use]
    pub fn refute_rate(&self) -> f64 {
        if self.total_verdicts == 0 {
            0.0
        } else {
            f64::from(self.refuted_verdicts) / f64::from(self.total_verdicts)
        }
    }

    /// Returns `true` if this seat meets the refute-rate floor: either it
    /// has not yet accumulated [`MIN_VERDICTS_FOR_REFUTE_FLOOR`] verdicts
    /// (too small a sample to judge), or it has refuted at least one of
    /// them. A seat that has judged at least the minimum sample and
    /// refuted **none** of it fails the floor — "a judge that never
    /// refutes anything is saturated/dead" (§8).
    #[must_use]
    pub fn meets_refute_floor(&self) -> bool {
        self.total_verdicts < MIN_VERDICTS_FOR_REFUTE_FLOOR || self.refuted_verdicts > 0
    }

    /// Returns `true` if this seat is [`JudgeLiveness::Live`] yet still
    /// fails [`Self::meets_refute_floor`] — a rubber-stamp seat that is
    /// technically live but provides no real signal.
    #[must_use]
    pub fn is_saturated(&self) -> bool {
        self.classify() == JudgeLiveness::Live && !self.meets_refute_floor()
    }

    /// Returns `true` if this seat is ready to permit a seal: `Live` and
    /// meeting the refute-rate floor. This is the sole per-seat condition
    /// [`decide_seal`] checks.
    #[must_use]
    pub fn ready_to_permit(&self) -> bool {
        self.classify() == JudgeLiveness::Live && self.meets_refute_floor()
    }
}

/// The pure state `judge_liveness` renders from: every tracked judge seat's
/// status, plus this module's own topic-frame staleness (a property of
/// this Glass tile's own feed, independent of any individual seat's own
/// [`JudgeLiveness::Stale`] classification — the same two-axis distinction
/// [`super::super::hermes::bridges`] draws between a breaker's `Open` state
/// and the tile's own [`Staleness`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgeLivenessState {
    /// The tracked judge seats' statuses (honestly a subset when the
    /// daemon has not yet reported on every seat — never padded to a fixed
    /// count).
    pub seats: Vec<JudgeSeatStatus>,
    /// This module's own topic-frame staleness.
    pub staleness: Staleness,
}

/// Loads this module's `module.toml` contract (embedded at compile time).
///
/// # Errors
///
/// Returns [`ContractError`] if the embedded `module.toml` text fails
/// validation — a defect in this crate, never a runtime condition.
pub fn contract() -> Result<ModuleContract, ContractError> {
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/review/judge_liveness/module.toml"))
}

/// Renders `state` against `contract` into a [`ModuleFrame`] — the
/// `DegradedRender` path (see module docs): always succeeds, and paints an
/// honest Amber/Red frame when one or more seats are not fully live, but
/// never refuses to render at all. Contrast [`decide_seal`], the separate
/// hard-refusal gate this module also exposes.
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &JudgeLivenessState) -> Result<ModuleFrame, RenderError> {
    let total = state.seats.len();
    let unseated_count = state.seats.iter().filter(|seat| seat.classify() == JudgeLiveness::Unseated).count();
    let stale_count = state.seats.iter().filter(|seat| seat.classify() == JudgeLiveness::Stale).count();
    let starved_count = state.seats.iter().filter(|seat| seat.classify() == JudgeLiveness::Starved).count();
    let saturated_count = state.seats.iter().filter(|seat| seat.is_saturated()).count();
    let ready_count = state.seats.iter().filter(|seat| seat.ready_to_permit()).count();

    let mut alarms = Vec::new();
    if unseated_count > 0 {
        alarms.push(ActiveAlarm::new("judge_unseated", format!("{unseated_count} seat(s)")));
    }
    if stale_count > 0 {
        alarms.push(ActiveAlarm::new("judge_stale", format!("{stale_count} seat(s)")));
    }
    if starved_count > 0 {
        alarms.push(ActiveAlarm::new("judge_starved", format!("{starved_count} seat(s)")));
    }
    if saturated_count > 0 {
        alarms.push(ActiveAlarm::new("judge_saturated", format!("{saturated_count} seat(s)")));
    }

    let headline = format!("{ready_count}/{total} judge seat(s) ready");
    // Honest-severity law: an unseated or stale seat is the "empty/stale
    // judge seat" §11.4 REFUSE condition — this headline paints Red, not
    // merely a degraded Grey/Cyan, because that condition would hard-block
    // a seal, not just look untidy. A starved or saturated (but seated)
    // seat is Amber: concerning, but not yet a structural absence.
    let computed_color = if unseated_count > 0 || stale_count > 0 {
        Color::Red
    } else if starved_count > 0 || saturated_count > 0 {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .seats
        .iter()
        .map(|seat| {
            let liveness = seat.classify();
            let color = match liveness {
                JudgeLiveness::Unseated | JudgeLiveness::Stale => Color::Red,
                JudgeLiveness::Starved => Color::Amber,
                JudgeLiveness::Live if seat.is_saturated() => Color::Amber,
                JudgeLiveness::Live => Color::DimWhite,
            };
            let value = format!("{liveness} {}/{} refuted", seat.refuted_verdicts, seat.total_verdicts);
            ActionableRow::new(seat.judge_id.clone(), value, color, state.staleness)
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// One reason [`decide_seal`] refused a seal: the offending seat's id (when
/// applicable) and the specific classification or floor failure that
/// triggered the refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealRefusalReason {
    /// No judge occupies this seat at all.
    Unseated {
        /// The empty seat's id.
        judge_id: String,
    },
    /// This seat's evidence has aged past [`STALE_EVIDENCE_AGE_MS`].
    Stale {
        /// The stale seat's id.
        judge_id: String,
        /// The seat's evidence age in milliseconds.
        evidence_age_ms: u64,
    },
    /// This seat is occupied but has rendered zero verdicts in the current
    /// judging window.
    Starved {
        /// The starved seat's id.
        judge_id: String,
    },
    /// This seat is [`JudgeLiveness::Live`] but fails the refute-rate
    /// floor — "saturated/dead" (§8).
    RefuteFloorNotMet {
        /// The saturated seat's id.
        judge_id: String,
        /// The seat's total verdicts in the current judging window.
        total_verdicts: u32,
    },
    /// [`decide_seal`] was called with an empty seat list: no judge seats
    /// are being tracked at all. This is refused for the same reason a
    /// single unseated seat is — a vacuous "no seats, therefore nothing
    /// failed" pass would be exactly the fail-open the whole module exists
    /// to close.
    NoSeatsTracked,
    /// A seat named in [`REQUIRED_JUDGE_SEATS`] does not appear **at all**
    /// in the tracked `seats` census — distinct from
    /// [`SealRefusalReason::Unseated`] (which covers a required seat that
    /// *is* tracked but currently unoccupied). Refused unless the caller
    /// supplied an explicit [`DegradedAuthorization`] waiving this seat
    /// (framework §11.4).
    RequiredSeatMissing {
        /// The required seat id that was absent from the census.
        judge_id: String,
    },
}

impl SealRefusalReason {
    /// Returns the offending seat's judge id, or `None` for
    /// [`SealRefusalReason::NoSeatsTracked`] (which names no single seat).
    #[must_use]
    pub fn judge_id(&self) -> Option<&str> {
        match self {
            Self::Unseated { judge_id }
            | Self::Stale { judge_id, .. }
            | Self::Starved { judge_id }
            | Self::RefuteFloorNotMet { judge_id, .. }
            | Self::RequiredSeatMissing { judge_id } => Some(judge_id.as_str()),
            Self::NoSeatsTracked => None,
        }
    }
}

impl std::fmt::Display for SealRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unseated { judge_id } => write!(f, "{judge_id}: unseated"),
            Self::Stale { judge_id, evidence_age_ms } => {
                write!(f, "{judge_id}: stale (evidence {evidence_age_ms}ms old)")
            }
            Self::Starved { judge_id } => write!(f, "{judge_id}: starved (zero verdicts this window)"),
            Self::RefuteFloorNotMet { judge_id, total_verdicts } => {
                write!(f, "{judge_id}: refute-rate floor not met ({total_verdicts} verdicts, 0 refuted)")
            }
            Self::NoSeatsTracked => write!(f, "no judge seats are being tracked at all"),
            Self::RequiredSeatMissing { judge_id } => {
                write!(f, "{judge_id}: required judge seat is absent from the census (no DegradedAuthorization supplied)")
            }
        }
    }
}

/// An explicit, typed authorization to seal without one or more of
/// [`REQUIRED_JUDGE_SEATS`] present, per framework §11.4's legitimate
/// degraded path: *"if the cross-family (Zen) pane is down, the same-family
/// judges run in its place and the receipt is stamped HONEST-DEGRADED."*
///
/// This is deliberately **not** a `bool` — a bare "allow degraded: true"
/// flag could be flipped by accident or by a caller that never meant to
/// invoke the degraded path at all. Constructing a `DegradedAuthorization`
/// requires naming exactly which required seat(s) are being waived and
/// why, so the fact of a degraded seal cannot be smuggled in silently: the
/// type itself is the record of the decision, not a string flag
/// [`decide_seal`] has to interpret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradedAuthorization {
    waived_required_seats: Vec<String>,
    justification: String,
}

impl DegradedAuthorization {
    /// Builds a degraded authorization naming the required seat(s) it
    /// waives and a human-readable justification (e.g. `"Zen cross-family
    /// pane unreachable; tester+security+claim-verifier substituted for
    /// this window"`).
    #[must_use]
    pub fn new(
        waived_required_seats: impl IntoIterator<Item = impl Into<String>>,
        justification: impl Into<String>,
    ) -> Self {
        Self {
            waived_required_seats: waived_required_seats.into_iter().map(Into::into).collect(),
            justification: justification.into(),
        }
    }

    /// Returns `true` if this authorization waives `judge_id`.
    #[must_use]
    pub fn waives(&self, judge_id: &str) -> bool {
        self.waived_required_seats.iter().any(|id| id == judge_id)
    }

    /// The required seat ids this authorization waives.
    #[must_use]
    pub fn waived_required_seats(&self) -> &[String] {
        &self.waived_required_seats
    }

    /// The human-readable justification this authorization was built with.
    #[must_use]
    pub fn justification(&self) -> &str {
        &self.justification
    }
}

/// A minted proof that [`decide_seal`] permitted the seal: every tracked
/// judge seat was ready ([`JudgeSeatStatus::ready_to_permit`]). The
/// **only** way to obtain one is a successful [`decide_seal`] call
/// resolving to [`SealDecision::Permitted`] — its field is private and this
/// module exposes no public constructor for it (mirrors
/// [`ll_comms::attention::silence::SilenceReceipt`]'s "no code path can
/// fabricate this" token pattern: a compile-time guarantee, not a runtime
/// check that could be forgotten).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealPermitted {
    receipt_id: ReceiptId,
    degraded: bool,
}

impl SealPermitted {
    /// The [`ReceiptId`] of the judge-liveness receipt minted for this
    /// permit.
    #[must_use]
    pub fn receipt_id(&self) -> &ReceiptId {
        &self.receipt_id
    }

    /// `true` if this permit exists **only** because an explicit
    /// [`DegradedAuthorization`] waived a [`REQUIRED_JUDGE_SEATS`] seat that
    /// was absent from the tracked census (framework §11.4:
    /// HONEST-DEGRADED). The minted receipt's `action` is
    /// [`SEAL_PERMITTED_DEGRADED_ACTION`] rather than
    /// [`SEAL_PERMITTED_ACTION`] exactly when this is `true`.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.degraded
    }
}

/// A minted proof that [`decide_seal`] refused the seal: a hard,
/// structural refusal — never a [`ModuleFrame`] rendered "degraded" (see
/// the module docs' `DegradedRender` vs `SealRefused` distinction). The
/// **only** way to obtain one is a call to [`decide_seal`] that resolves to
/// [`SealDecision::Refused`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRefused {
    receipt_id: ReceiptId,
    reasons: Vec<SealRefusalReason>,
}

impl SealRefused {
    /// The [`ReceiptId`] of the judge-liveness receipt minted for this
    /// refusal.
    #[must_use]
    pub fn receipt_id(&self) -> &ReceiptId {
        &self.receipt_id
    }

    /// Every reason this seal was refused, in the same order as the
    /// `seats` slice [`decide_seal`] was called with.
    #[must_use]
    pub fn reasons(&self) -> &[SealRefusalReason] {
        &self.reasons
    }
}

impl std::fmt::Display for SealRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "seal refused: ")?;
        for (index, reason) in self.reasons.iter().enumerate() {
            if index > 0 {
                write!(f, "; ")?;
            }
            write!(f, "{reason}")?;
        }
        Ok(())
    }
}

impl std::error::Error for SealRefused {}

/// The outcome of [`decide_seal`]: either the seal may proceed
/// ([`SealDecision::Permitted`]) or it is hard-refused
/// ([`SealDecision::Refused`]). Both variants carry the [`ReceiptId`] of
/// the judge-liveness receipt [`decide_seal`] minted for that outcome —
/// there is no third, receipt-less path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealDecision {
    /// The seal may proceed (framework §11.2 step 5).
    Permitted(SealPermitted),
    /// The seal is refused outright (framework §11.4: REFUSE, never
    /// degraded).
    Refused(SealRefused),
}

impl SealDecision {
    /// Returns `true` if this decision permitted the seal.
    #[must_use]
    pub fn is_permitted(&self) -> bool {
        matches!(self, Self::Permitted(_))
    }

    /// Returns the [`ReceiptId`] minted for this decision, whichever
    /// outcome it was.
    #[must_use]
    pub fn receipt_id(&self) -> &ReceiptId {
        match self {
            Self::Permitted(permitted) => permitted.receipt_id(),
            Self::Refused(refused) => refused.receipt_id(),
        }
    }
}

/// Errors [`decide_seal`] returns when minting or appending the
/// judge-liveness receipt itself fails. This is an **infrastructure**
/// failure (e.g. a malformed `ts`), entirely distinct from an ordinary
/// business [`SealDecision::Refused`] outcome — the latter is a successful
/// call that happens to refuse the seal (and still mints a receipt); this
/// is a call that could not mint a receipt at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SealDecisionError {
    /// Building or appending the `lattice.receipt.v1` judge-liveness
    /// receipt failed.
    #[error("judge-liveness receipt mint failed: {0}")]
    Receipt(#[from] CoreError),
}

/// Decides whether a seal request may proceed against `seats`' current
/// judge-liveness state, and mints a `lattice.receipt.v1` judge-liveness
/// receipt into `chain` recording the decision — on **both** outcomes.
///
/// The seal is permitted if and only if `seats` is non-empty, every seat in
/// it is ready ([`JudgeSeatStatus::ready_to_permit`]: `Live` and meeting the
/// refute-rate floor), **and** every seat named in [`REQUIRED_JUDGE_SEATS`]
/// actually appears in `seats` (or is explicitly waived — see below).
/// Otherwise every offending seat (an empty `seats` slice, any not-ready
/// tracked seat, or a required seat missing outright) is recorded as a
/// [`SealRefusalReason`] and the seal is refused — see the module docs for
/// why this is a hard [`SealRefused`], never a rendered "degraded" frame.
///
/// # `RequiredSeatMissing` vs `Unseated` (P4 HIGH-2)
///
/// A required seat that never appears in `seats` at all is
/// [`SealRefusalReason::RequiredSeatMissing`] — structurally distinct from
/// [`SealRefusalReason::Unseated`], which covers a seat that *is* tracked
/// but currently unoccupied (`JudgeSeatStatus::seated == false`). Before this
/// distinction existed, simply omitting the cross-family seat from `seats`
/// entirely produced a silent [`SealDecision::Permitted`] — this function
/// now refuses that case by default.
///
/// `degraded` is the framework §11.4 escape hatch: pass
/// `Some(&DegradedAuthorization::new(["cross-family-sho"], "reason"))` to
/// permit the seal anyway when the Zen cross-family pane is genuinely down
/// and same-family judges have substituted for it. Doing so still mints a
/// **permitted** receipt, but with `action` =
/// [`SEAL_PERMITTED_DEGRADED_ACTION`] rather than [`SEAL_PERMITTED_ACTION`],
/// and [`SealPermitted::is_degraded`] returns `true` — the degraded
/// judgment is real and recorded, never merely absent. Passing `None` (or a
/// `DegradedAuthorization` that does not name the missing seat) leaves the
/// hard refusal in force.
///
/// # Errors
///
/// Returns [`SealDecisionError::Receipt`] if constructing or appending the
/// judge-liveness receipt fails (e.g. `ts` is not a well-formed RFC 3339
/// timestamp, or `actor`/the resulting `action` is empty) — an
/// infrastructure failure distinct from an ordinary business
/// [`SealDecision::Refused`] outcome.
pub fn decide_seal(
    seats: &[JudgeSeatStatus],
    chain: &mut ReceiptChain,
    actor: impl Into<String>,
    ts: impl Into<String>,
    degraded: Option<&DegradedAuthorization>,
) -> Result<SealDecision, SealDecisionError> {
    let mut reasons = Vec::new();
    if seats.is_empty() {
        reasons.push(SealRefusalReason::NoSeatsTracked);
    }
    for seat in seats {
        match seat.classify() {
            JudgeLiveness::Unseated => reasons.push(SealRefusalReason::Unseated { judge_id: seat.judge_id.clone() }),
            JudgeLiveness::Stale => reasons.push(SealRefusalReason::Stale {
                judge_id: seat.judge_id.clone(),
                evidence_age_ms: seat.evidence_age_ms,
            }),
            JudgeLiveness::Starved => reasons.push(SealRefusalReason::Starved { judge_id: seat.judge_id.clone() }),
            JudgeLiveness::Live => {
                if !seat.meets_refute_floor() {
                    reasons.push(SealRefusalReason::RefuteFloorNotMet {
                        judge_id: seat.judge_id.clone(),
                        total_verdicts: seat.total_verdicts,
                    });
                }
            }
        }
    }

    // Required-seat presence (P4 HIGH-2): a seat absent from `seats`
    // entirely is a distinct failure from `Unseated` (which covers a
    // tracked-but-unoccupied seat). Waived only by an explicit,
    // seat-naming `DegradedAuthorization` -- never by a bare bool.
    let mut degraded_waived_seats: Vec<&str> = Vec::new();
    for required_id in REQUIRED_JUDGE_SEATS {
        let present = seats.iter().any(|seat| seat.judge_id == *required_id);
        if present {
            continue;
        }
        match degraded {
            Some(authorization) if authorization.waives(required_id) => degraded_waived_seats.push(required_id),
            _ => reasons.push(SealRefusalReason::RequiredSeatMissing {
                judge_id: (*required_id).to_string(),
            }),
        }
    }

    let permitted = reasons.is_empty();
    let is_degraded = permitted && !degraded_waived_seats.is_empty();
    let action = match (permitted, is_degraded) {
        (true, true) => SEAL_PERMITTED_DEGRADED_ACTION,
        (true, false) => SEAL_PERMITTED_ACTION,
        (false, _) => SEAL_REFUSED_ACTION,
    };
    let verdict = if permitted { Verdict::Pass } else { Verdict::Blocked };

    let mut evidence = vec![Evidence::new("seat_count", seats.len().to_string())];
    for reason in &reasons {
        evidence.push(Evidence::new("refusal_reason", reason.to_string()));
    }
    if is_degraded {
        for waived_id in &degraded_waived_seats {
            evidence.push(Evidence::new("degraded_waived_seat", (*waived_id).to_string()));
        }
        if let Some(authorization) = degraded {
            evidence.push(Evidence::new("degraded_justification", authorization.justification().to_string()));
        }
    }

    let receipt_id = ReceiptId::new(format!("judge-liveness-{:04}", chain.len()))?;
    let receipt = LatticeReceipt::new(
        receipt_id.clone(),
        ts,
        actor,
        action,
        PermissionClass::ProcessControl,
        verdict,
        evidence,
    )?;
    chain.append(receipt)?;

    if permitted {
        Ok(SealDecision::Permitted(SealPermitted { receipt_id, degraded: is_degraded }))
    } else {
        Ok(SealDecision::Refused(SealRefused { receipt_id, reasons }))
    }
}

/// The healthy fixture: four canonical seats (`tester`,
/// `security-same-family`, `claim-verifier`, `cross-family-sho`), all
/// `Live` and comfortably meeting the refute-rate floor.
#[must_use]
pub fn fixture_healthy() -> JudgeLivenessState {
    JudgeLivenessState {
        seats: vec![
            JudgeSeatStatus::new("tester", true, 60_000, 20, 4),
            JudgeSeatStatus::new("security-same-family", true, 60_000, 15, 2),
            JudgeSeatStatus::new("claim-verifier", true, 60_000, 18, 3),
            JudgeSeatStatus::new("cross-family-sho", true, 60_000, 6, 1),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: the cross-family SHO seat is occupied but has not
/// yet rendered a verdict this window (`Starved`) — under the alarm budget
/// (only `judge_starved` fires).
#[must_use]
pub fn fixture_degraded() -> JudgeLivenessState {
    JudgeLivenessState {
        seats: vec![
            JudgeSeatStatus::new("tester", true, 60_000, 20, 4),
            JudgeSeatStatus::new("security-same-family", true, 60_000, 15, 2),
            JudgeSeatStatus::new("claim-verifier", true, 60_000, 18, 3),
            JudgeSeatStatus::new("cross-family-sho", true, 0, 0, 0),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> JudgeLivenessState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: one seat of each failure kind at once — `tester`
/// unseated, `security-same-family` stale, `claim-verifier` starved, and
/// `cross-family-sho` live-but-saturated — all four registered alarms fire
/// at once.
#[must_use]
pub fn fixture_flood() -> JudgeLivenessState {
    JudgeLivenessState {
        seats: vec![
            JudgeSeatStatus::new("tester", false, 0, 0, 0),
            JudgeSeatStatus::new("security-same-family", true, STALE_EVIDENCE_AGE_MS, 10, 2),
            JudgeSeatStatus::new("claim-verifier", true, 0, 0, 0),
            JudgeSeatStatus::new("cross-family-sho", true, 0, 12, 0),
        ],
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod fixtures_tests {
    use super::{
        contract, decide_seal, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render,
        DegradedAuthorization, JudgeLiveness, JudgeLivenessState, JudgeSeatStatus, SealDecision, SealDecisionError,
        SealRefusalReason, MIN_VERDICTS_FOR_REFUTE_FLOOR, SEAL_PERMITTED_ACTION, SEAL_PERMITTED_DEGRADED_ACTION,
        SEAL_REFUSED_ACTION, STALE_EVIDENCE_AGE_MS,
    };
    use crate::contract::AlarmPriority;
    use crate::renderkit::{Color, Staleness};
    use ll_core::ReceiptChain;

    fn live_seat(id: &str) -> JudgeSeatStatus {
        JudgeSeatStatus::new(id, true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1)
    }

    // ---- contract sanity ---------------------------------------------------

    #[test]
    fn contract_registers_four_alarms_on_the_right_topic() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
        assert_eq!(contract.topic(), "lattice://review/judge_liveness");
    }

    // ---- render: fixture behaviour ------------------------------------------

    #[test]
    fn healthy_fixture_is_quiet_with_all_four_seats_ready() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "4/4 judge seat(s) ready");
    }

    #[test]
    fn healthy_fixture_has_four_rows_all_dim_white() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert_eq!(frame.rows.len(), 4);
        assert!(frame.rows.iter().all(|row| row.color == Color::DimWhite));
    }

    #[test]
    fn degraded_fixture_fires_only_judge_starved_under_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.alarms.suppressed_count, 0);
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["judge_starved"]);
    }

    #[test]
    fn degraded_fixture_headline_is_amber_not_red() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.headline_color, Color::Amber);
    }

    #[test]
    fn degraded_fixture_starved_row_is_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        let starved_row = frame.rows.iter().find(|r| r.text.contains("starved")).expect("one starved row");
        assert_eq!(starved_row.color, Color::Amber);
    }

    #[test]
    fn degraded_fixture_reports_three_of_four_ready() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.headline, "3/4 judge seat(s) ready");
    }

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
        assert_eq!(frame.alarms.shown[0].id, "judge_unseated");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn flood_fixture_headline_is_red_not_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.headline_color, Color::Red);
    }

    #[test]
    fn flood_fixture_zero_seats_are_ready() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.headline, "0/4 judge seat(s) ready");
    }

    #[test]
    fn flood_fixture_every_condition_is_present_among_the_four_seats() {
        let state = fixture_flood();
        let classes: Vec<JudgeLiveness> = state.seats.iter().map(JudgeSeatStatus::classify).collect();
        assert!(classes.contains(&JudgeLiveness::Unseated));
        assert!(classes.contains(&JudgeLiveness::Stale));
        assert!(classes.contains(&JudgeLiveness::Starved));
        assert!(state.seats.iter().any(JudgeSeatStatus::is_saturated));
    }

    #[test]
    fn empty_seats_render_quiet_with_no_rows() {
        let contract = contract().expect("valid");
        let state = JudgeLivenessState { seats: Vec::new(), staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows.is_empty());
        assert!(frame.is_quiet());
        assert_eq!(frame.headline, "0/0 judge seat(s) ready");
    }

    #[test]
    fn a_single_tracked_seat_is_never_padded_to_four_rows() {
        let contract = contract().expect("valid");
        let state = JudgeLivenessState { seats: vec![live_seat("solo-judge")], staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows.len(), 1);
        assert_eq!(frame.headline, "1/1 judge seat(s) ready");
    }

    #[test]
    fn row_text_includes_liveness_label_and_refute_counts() {
        let contract = contract().expect("valid");
        let state = JudgeLivenessState {
            seats: vec![JudgeSeatStatus::new("j1", true, 0, 8, 2)],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("live"));
        assert!(frame.rows[0].text.contains("2/8 refuted"));
    }

    #[test]
    fn render_is_deterministic_across_repeated_calls() {
        let contract = contract().expect("valid");
        let state = fixture_flood();
        let first = render(&contract, &state).expect("valid");
        let second = render(&contract, &state).expect("valid");
        assert_eq!(first, second);
    }

    // ---- classify(): the four-state precedence ------------------------------

    #[test]
    fn unseated_when_not_seated() {
        let seat = JudgeSeatStatus::new("j", false, 0, 10, 5);
        assert_eq!(seat.classify(), JudgeLiveness::Unseated);
    }

    #[test]
    fn stale_when_evidence_at_exactly_the_threshold() {
        let seat = JudgeSeatStatus::new("j", true, STALE_EVIDENCE_AGE_MS, 10, 5);
        assert_eq!(seat.classify(), JudgeLiveness::Stale);
    }

    #[test]
    fn not_yet_stale_just_under_the_threshold() {
        let seat = JudgeSeatStatus::new("j", true, STALE_EVIDENCE_AGE_MS - 1, 0, 0);
        assert_eq!(seat.classify(), JudgeLiveness::Starved);
    }

    #[test]
    fn starved_when_seated_fresh_and_zero_verdicts() {
        let seat = JudgeSeatStatus::new("j", true, 0, 0, 0);
        assert_eq!(seat.classify(), JudgeLiveness::Starved);
    }

    #[test]
    fn live_when_seated_fresh_and_has_at_least_one_verdict() {
        let seat = JudgeSeatStatus::new("j", true, 0, 1, 0);
        assert_eq!(seat.classify(), JudgeLiveness::Live);
    }

    #[test]
    fn unseated_takes_precedence_over_stale_evidence() {
        let seat = JudgeSeatStatus::new("j", false, STALE_EVIDENCE_AGE_MS * 10, 10, 5);
        assert_eq!(seat.classify(), JudgeLiveness::Unseated);
    }

    #[test]
    fn stale_takes_precedence_over_zero_verdicts() {
        let seat = JudgeSeatStatus::new("j", true, STALE_EVIDENCE_AGE_MS, 0, 0);
        assert_eq!(seat.classify(), JudgeLiveness::Stale);
    }

    #[test]
    fn judge_liveness_as_str_covers_all_four_variants_distinctly() {
        let all = [JudgeLiveness::Live, JudgeLiveness::Starved, JudgeLiveness::Unseated, JudgeLiveness::Stale];
        let mut seen = std::collections::HashSet::new();
        for variant in all {
            assert!(seen.insert(variant.as_str()));
        }
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn judge_liveness_display_matches_as_str() {
        assert_eq!(JudgeLiveness::Starved.to_string(), "starved");
    }

    #[test]
    fn judge_seat_status_new_sets_all_five_fields() {
        let seat = JudgeSeatStatus::new("j-1", true, 42, 9, 3);
        assert_eq!(seat.judge_id, "j-1");
        assert!(seat.seated);
        assert_eq!(seat.evidence_age_ms, 42);
        assert_eq!(seat.total_verdicts, 9);
        assert_eq!(seat.refuted_verdicts, 3);
    }

    // ---- refute-rate floor: manual sweep (this crate carries no proptest
    // dependency; `tests/flood.rs`'s own convention is a manual sweep over
    // the public API instead) --------------------------------------------

    #[test]
    fn refute_rate_floor_property_below_min_sample_always_meets_regardless_of_refutes() {
        for total in 0..MIN_VERDICTS_FOR_REFUTE_FLOOR {
            for refuted in 0..=total {
                let seat = JudgeSeatStatus::new("j", true, 0, total, refuted);
                assert!(seat.meets_refute_floor(), "total={total} refuted={refuted}");
            }
        }
    }

    #[test]
    fn refute_rate_floor_property_at_or_above_min_sample_requires_at_least_one_refute() {
        for total in MIN_VERDICTS_FOR_REFUTE_FLOOR..(MIN_VERDICTS_FOR_REFUTE_FLOOR + 20) {
            let zero_refuted = JudgeSeatStatus::new("j", true, 0, total, 0);
            assert!(!zero_refuted.meets_refute_floor(), "total={total} refuted=0 must fail the floor");
            for refuted in 1..=total {
                let some_refuted = JudgeSeatStatus::new("j", true, 0, total, refuted);
                assert!(some_refuted.meets_refute_floor(), "total={total} refuted={refuted}");
            }
        }
    }

    #[test]
    fn refute_rate_zero_when_no_verdicts() {
        let seat = JudgeSeatStatus::new("j", true, 0, 0, 0);
        assert!((seat.refute_rate() - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn refute_rate_computes_the_correct_fraction() {
        let seat = JudgeSeatStatus::new("j", true, 0, 8, 2);
        assert!((seat.refute_rate() - 0.25).abs() < f64::EPSILON);
    }

    #[test]
    fn refute_rate_is_one_when_every_verdict_refuted() {
        let seat = JudgeSeatStatus::new("j", true, 0, 4, 4);
        assert!((seat.refute_rate() - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn is_saturated_false_for_an_unseated_seat_even_with_zero_refutes() {
        let seat = JudgeSeatStatus::new("j", false, 0, 10, 0);
        assert!(!seat.is_saturated(), "is_saturated only applies to Live seats");
    }

    #[test]
    fn is_saturated_true_when_live_and_floor_not_met() {
        let seat = JudgeSeatStatus::new("j", true, 0, 20, 0);
        assert!(seat.is_saturated());
    }

    #[test]
    fn is_saturated_false_when_live_and_floor_met() {
        let seat = JudgeSeatStatus::new("j", true, 0, 20, 1);
        assert!(!seat.is_saturated());
    }

    #[test]
    fn ready_to_permit_true_only_when_live_and_floor_met() {
        assert!(JudgeSeatStatus::new("j", true, 0, MIN_VERDICTS_FOR_REFUTE_FLOOR, 1).ready_to_permit());
    }

    #[test]
    fn ready_to_permit_false_when_live_but_saturated() {
        assert!(!JudgeSeatStatus::new("j", true, 0, 20, 0).ready_to_permit());
    }

    #[test]
    fn ready_to_permit_false_when_unseated() {
        assert!(!JudgeSeatStatus::new("j", false, 0, 20, 5).ready_to_permit());
    }

    #[test]
    fn ready_to_permit_false_when_stale() {
        assert!(!JudgeSeatStatus::new("j", true, STALE_EVIDENCE_AGE_MS, 20, 5).ready_to_permit());
    }

    #[test]
    fn ready_to_permit_false_when_starved() {
        assert!(!JudgeSeatStatus::new("j", true, 0, 0, 0).ready_to_permit());
    }

    // ---- decide_seal(): the fail-closed gate --------------------------------

    // The former `decide_seal_permits_when_all_seats_are_ready` blessed a
    // Permitted seal from {tester, security, claim-verifier} alone -- no
    // cross-family seat tracked at all. P4 HIGH-2: that is now split into
    // the three cases the required-seat law actually distinguishes.

    #[test]
    fn decide_seal_refuses_when_cross_family_seat_missing_and_no_degraded_auth() {
        // (a) missing required seat + no degraded authorization -> hard
        // refusal naming RequiredSeatMissing, never a silent Permitted.
        let seats = vec![live_seat("tester"), live_seat("security"), live_seat("claim-verifier")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted(), "omitting cross-family-sho entirely must refuse, not silently permit");
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        assert!(refused.reasons().iter().any(|r| matches!(
            r,
            SealRefusalReason::RequiredSeatMissing { judge_id } if judge_id == "cross-family-sho"
        )));
    }

    #[test]
    fn decide_seal_permits_degraded_with_explicit_authorization_when_cross_family_seat_missing() {
        // (b) missing required seat + explicit DegradedAuthorization ->
        // Permitted, but stamped degraded (framework §11.4).
        let seats = vec![live_seat("tester"), live_seat("security"), live_seat("claim-verifier")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let auth = DegradedAuthorization::new(["cross-family-sho"], "Zen pane unreachable this window");
        let decision =
            decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", Some(&auth)).expect("valid");
        assert!(decision.is_permitted(), "an explicit degraded authorization must permit the seal");
        let SealDecision::Permitted(permitted) = decision else {
            panic!("expected Permitted");
        };
        assert!(permitted.is_degraded(), "the permit must be stamped degraded, not indistinguishable from clean");
        let minted = chain.receipts().last().expect("one receipt minted");
        assert_eq!(minted.action, SEAL_PERMITTED_DEGRADED_ACTION);
        assert!(minted.evidence.iter().any(|e| e.kind == "degraded_waived_seat" && e.value == "cross-family-sho"));
        assert!(minted.evidence.iter().any(|e| e.kind == "degraded_justification"));
    }

    #[test]
    fn decide_seal_permits_cleanly_when_full_seat_set_includes_cross_family_sho() {
        // (c) full seat set including cross-family-sho, all ready -> clean
        // Permitted, not degraded.
        let seats = vec![
            live_seat("tester"),
            live_seat("security"),
            live_seat("claim-verifier"),
            live_seat("cross-family-sho"),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(decision.is_permitted());
        let SealDecision::Permitted(permitted) = decision else {
            panic!("expected Permitted");
        };
        assert!(!permitted.is_degraded(), "a full, ready seat set must never be stamped degraded");
        let minted = chain.receipts().last().expect("one receipt minted");
        assert_eq!(minted.action, SEAL_PERMITTED_ACTION);
    }

    #[test]
    fn decide_seal_distinguishes_a_tracked_unseated_cross_family_seat_from_a_missing_one() {
        // A required seat that IS present in the census (just unseated) is
        // `Unseated`, never `RequiredSeatMissing` -- the two failure modes
        // stay structurally distinct.
        let seats = vec![live_seat("tester"), JudgeSeatStatus::new("cross-family-sho", false, 0, 0, 0)];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted());
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        assert!(refused.reasons().iter().any(|r| matches!(r, SealRefusalReason::Unseated { .. })));
        assert!(
            !refused.reasons().iter().any(|r| matches!(r, SealRefusalReason::RequiredSeatMissing { .. })),
            "a tracked-but-unseated required seat is Unseated, not RequiredSeatMissing"
        );
    }

    #[test]
    fn decide_seal_degraded_auth_does_not_rescue_a_tracked_but_unseated_required_seat() {
        // DegradedAuthorization only waives an *absent* required seat, never
        // a present-but-not-ready one -- the escape hatch is narrowly scoped
        // to the presence check, not a general "trust me" override.
        let seats = vec![live_seat("tester"), JudgeSeatStatus::new("cross-family-sho", false, 0, 0, 0)];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let auth = DegradedAuthorization::new(["cross-family-sho"], "attempted rescue");
        let decision =
            decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", Some(&auth)).expect("valid");
        assert!(!decision.is_permitted(), "an unseated tracked seat must still refuse even with a degraded auth");
    }

    #[test]
    fn decide_seal_degraded_auth_is_inert_when_the_required_seat_is_already_present_and_ready() {
        // Supplying a DegradedAuthorization that names a seat which turns
        // out not to be missing must not stamp the permit degraded -- the
        // waiver only ever fires when it is actually needed.
        let seats = vec![
            live_seat("tester"),
            live_seat("security"),
            live_seat("claim-verifier"),
            live_seat("cross-family-sho"),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let auth = DegradedAuthorization::new(["cross-family-sho"], "unnecessary, seat is present");
        let decision =
            decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", Some(&auth)).expect("valid");
        let SealDecision::Permitted(permitted) = decision else {
            panic!("expected Permitted");
        };
        assert!(!permitted.is_degraded(), "an unused waiver must not stamp the receipt degraded");
    }

    #[test]
    fn decide_seal_degraded_auth_naming_an_unrelated_id_has_no_effect() {
        // A DegradedAuthorization naming a seat id that is not in
        // REQUIRED_JUDGE_SEATS at all does nothing -- the missing
        // cross-family-sho seat is still refused.
        let seats = vec![live_seat("tester")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let auth = DegradedAuthorization::new(["some-unrelated-seat"], "irrelevant");
        let decision =
            decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", Some(&auth)).expect("valid");
        assert!(!decision.is_permitted());
    }

    #[test]
    fn degraded_authorization_waives_only_the_seats_it_names() {
        let auth = DegradedAuthorization::new(["cross-family-sho", "another-seat"], "reason");
        assert!(auth.waives("cross-family-sho"));
        assert!(auth.waives("another-seat"));
        assert!(!auth.waives("tester"));
        assert_eq!(auth.waived_required_seats(), &["cross-family-sho".to_string(), "another-seat".to_string()]);
        assert_eq!(auth.justification(), "reason");
    }

    #[test]
    fn decide_seal_refuses_when_any_seat_is_unseated() {
        let seats = vec![
            live_seat("tester"),
            live_seat("cross-family-sho"),
            JudgeSeatStatus::new("security", false, 0, 0, 0),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted());
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        assert!(matches!(refused.reasons()[0], SealRefusalReason::Unseated { .. }));
    }

    #[test]
    fn decide_seal_refuses_when_any_seat_is_stale() {
        let seats = vec![
            live_seat("tester"),
            live_seat("cross-family-sho"),
            JudgeSeatStatus::new("stale-judge", true, STALE_EVIDENCE_AGE_MS, 10, 3),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted());
    }

    #[test]
    fn decide_seal_refuses_when_any_seat_is_starved() {
        let seats = vec![
            live_seat("tester"),
            live_seat("cross-family-sho"),
            JudgeSeatStatus::new("starved-judge", true, 0, 0, 0),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted());
    }

    #[test]
    fn decide_seal_refuses_when_a_live_seat_fails_the_refute_floor() {
        let seats = vec![
            live_seat("tester"),
            live_seat("cross-family-sho"),
            JudgeSeatStatus::new("rubber-stamp", true, 0, 30, 0),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted());
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        assert!(refused.reasons().iter().any(|r| matches!(r, SealRefusalReason::RefuteFloorNotMet { .. })));
    }

    #[test]
    fn decide_seal_refuses_on_an_empty_seat_list_never_vacuously_permits() {
        let seats: Vec<JudgeSeatStatus> = Vec::new();
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert!(!decision.is_permitted(), "an empty judge census must never vacuously pass");
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        assert_eq!(
            refused.reasons(),
            &[
                SealRefusalReason::NoSeatsTracked,
                SealRefusalReason::RequiredSeatMissing { judge_id: "cross-family-sho".to_string() }
            ]
        );
    }

    #[test]
    fn decide_seal_records_every_offending_seat_not_just_the_first() {
        let seats = vec![
            JudgeSeatStatus::new("j1", false, 0, 0, 0),
            JudgeSeatStatus::new("j2", true, STALE_EVIDENCE_AGE_MS, 10, 3),
            JudgeSeatStatus::new("j3", true, 0, 0, 0),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        // 3 per-seat reasons (j1 unseated, j2 stale, j3 starved) plus the
        // missing-cross-family-sho required-seat reason (none of j1/j2/j3
        // is named "cross-family-sho").
        assert_eq!(refused.reasons().len(), 4);
    }

    #[test]
    fn decide_seal_mints_a_pass_receipt_on_permitted_outcome() {
        let seats = vec![live_seat("tester"), live_seat("cross-family-sho")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let before = chain.len();
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert_eq!(chain.len(), before + 1);
        let minted = chain.receipts().last().expect("one receipt minted");
        assert_eq!(minted.verdict, ll_core::Verdict::Pass);
        assert_eq!(minted.action, SEAL_PERMITTED_ACTION);
        assert_eq!(&minted.id, decision.receipt_id());
    }

    #[test]
    fn decide_seal_mints_a_blocked_receipt_on_refused_outcome() {
        let seats: Vec<JudgeSeatStatus> = Vec::new();
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let before = chain.len();
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert_eq!(chain.len(), before + 1);
        let minted = chain.receipts().last().expect("one receipt minted");
        assert_eq!(minted.verdict, ll_core::Verdict::Blocked);
        assert_eq!(minted.action, SEAL_REFUSED_ACTION);
        assert_eq!(&minted.id, decision.receipt_id());
    }

    #[test]
    fn decide_seal_receipt_is_hash_chained_to_the_previous_entry() {
        let seats = vec![live_seat("tester")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("first decision");
        let first_hash = chain.receipts()[0].hash_self.clone().expect("sealed");
        decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:01:00Z", None).expect("second decision");
        assert_eq!(chain.receipts()[1].hash_prev, Some(first_hash));
    }

    #[test]
    fn decide_seal_is_called_on_every_seal_decision_both_outcomes_mint_exactly_one_receipt() {
        let ready = vec![live_seat("tester"), live_seat("cross-family-sho")];
        let not_ready: Vec<JudgeSeatStatus> = Vec::new();
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let permitted =
            decide_seal(&ready, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("permitted");
        assert!(permitted.is_permitted());
        let refused =
            decide_seal(&not_ready, &mut chain, "conductor", "2026-07-07T00:01:00Z", None).expect("refused");
        assert!(!refused.is_permitted());
        assert_eq!(chain.len(), 2, "both the permitted and the refused call mint exactly one receipt each");
    }

    #[test]
    fn decide_seal_error_wraps_a_malformed_timestamp_as_an_infrastructure_failure() {
        let seats = vec![live_seat("tester")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let err = decide_seal(&seats, &mut chain, "conductor", "not-a-timestamp", None).expect_err("must fail");
        assert!(matches!(err, SealDecisionError::Receipt(ll_core::CoreError::InvalidTimestamp(_))));
    }

    #[test]
    fn decide_seal_error_leaves_the_chain_unmodified() {
        let seats = vec![live_seat("tester")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let before = chain.len();
        let _ = decide_seal(&seats, &mut chain, "conductor", "not-a-timestamp", None);
        assert_eq!(chain.len(), before, "a failed mint must not partially append");
    }

    #[test]
    fn seal_refusal_reason_judge_id_is_none_only_for_no_seats_tracked() {
        assert_eq!(SealRefusalReason::NoSeatsTracked.judge_id(), None);
        assert_eq!(SealRefusalReason::Unseated { judge_id: "j".to_string() }.judge_id(), Some("j"));
        assert_eq!(
            SealRefusalReason::Starved { judge_id: "k".to_string() }.judge_id(),
            Some("k")
        );
        assert_eq!(
            SealRefusalReason::RequiredSeatMissing { judge_id: "cross-family-sho".to_string() }.judge_id(),
            Some("cross-family-sho")
        );
    }

    #[test]
    fn seal_refusal_reason_display_names_the_judge() {
        let reason = SealRefusalReason::Unseated { judge_id: "cross-family-sho".to_string() };
        assert!(reason.to_string().contains("cross-family-sho"));
        assert!(reason.to_string().contains("unseated"));
    }

    #[test]
    fn seal_refusal_reason_required_seat_missing_display_names_the_seat() {
        let reason = SealRefusalReason::RequiredSeatMissing { judge_id: "cross-family-sho".to_string() };
        assert!(reason.to_string().contains("cross-family-sho"));
        assert!(reason.to_string().contains("required"));
    }

    #[test]
    fn seal_refused_display_joins_every_reason() {
        let seats: Vec<JudgeSeatStatus> = vec![
            JudgeSeatStatus::new("j1", false, 0, 0, 0),
            JudgeSeatStatus::new("j2", true, 0, 0, 0),
        ];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        let SealDecision::Refused(refused) = decision else {
            panic!("expected Refused");
        };
        let text = refused.to_string();
        assert!(text.contains("j1"));
        assert!(text.contains("j2"));
        assert!(text.contains(';'));
    }

    #[test]
    fn seal_decision_receipt_id_accessor_matches_the_inner_token() {
        let seats = vec![live_seat("tester"), live_seat("cross-family-sho")];
        let mut chain = ReceiptChain::new(1_000).expect("valid");
        let decision = decide_seal(&seats, &mut chain, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        let SealDecision::Permitted(permitted) = &decision else {
            panic!("expected Permitted");
        };
        assert_eq!(decision.receipt_id(), permitted.receipt_id());
    }

    #[test]
    fn decide_seal_is_deterministic_for_the_same_starting_chain_state() {
        let seats = vec![live_seat("tester"), live_seat("security")];
        let mut chain_a = ReceiptChain::new(1_000).expect("valid");
        let mut chain_b = ReceiptChain::new(1_000).expect("valid");
        let decision_a =
            decide_seal(&seats, &mut chain_a, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        let decision_b =
            decide_seal(&seats, &mut chain_b, "conductor", "2026-07-07T00:00:00Z", None).expect("valid");
        assert_eq!(decision_a.is_permitted(), decision_b.is_permitted());
        assert_eq!(decision_a.receipt_id(), decision_b.receipt_id());
    }
}
