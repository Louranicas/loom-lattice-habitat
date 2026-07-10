//! `ll-router::advisory` — T7.6 (R-19/NA-10, `PLAN_loomlattice-
//! habitat_20260705.md` T7.6, `GAP_AND_NA_ANALYSIS_LL20260705.md` NA-10): the
//! bounded, advisory-until-verified afferent from ORAC field state / RALPH
//! evolution telemetry into the scheduler/router — never auto-actuating,
//! every counsel admission receipted, disabled outside the habitat profile
//! (R-9).
//!
//! # Why this exists (NA-10)
//!
//! The na-gap-analyst's finding: "LLH feeds ORAC's learning loops, reads the
//! field only to *paint* the Spine, never to act" — a one-way metabolic
//! donation with no return path. The remediation is explicitly **bounded**:
//! field/RALPH telemetry may *advise* the scheduler/router (receipted,
//! advisory-until-verified — reusing the exact TIERWRIGHT counsel pattern
//! [`crate::route`] already ships), never actuate anything directly. This
//! module is that bound, expressed as a type that structurally cannot
//! exceed it.
//!
//! # Three injected seams, no live wiring here
//!
//! Mirroring `ll_cli::profiles::resolve`'s `EnvReader`/`RealEnv` idiom (the
//! established "injected witness" shape in this workspace) this module
//! defines three small traits plus fixture implementations for hermetic,
//! offline tests:
//!
//! - [`TelemetrySource`] — reads bounded ORAC field / RALPH readings for one
//!   [`crate::registry::TaskFamily`]. The live `:8133` bridge is a later
//!   live-lane concern (this crate opens no socket, per this fiber's brief);
//!   [`FixedTelemetry`] is the hermetic fixture.
//! - [`ProfileWitness`] — detects whether the runtime is presently under the
//!   habitat profile (R-9's "federation features tagged habitat-profile-only"
//!   law, the same signal shape as `ll_comms::bridges::pv2_registration::
//!   HABITAT_PROFILE`, expressed locally here since `ll-router` depends on
//!   neither `ll-comms` nor `ll-cli`). [`FixedProfileWitness`] is the
//!   hermetic fixture; [`EnvProfileWitness`] is a real, std-only candidate
//!   detector (the authoritative live-profile signal is still a later
//!   daemon-edge wiring task's decision, exactly as `cmd::model` already
//!   defers `RouterProfile` selection today).
//! - [`AdvisoryClock`] — supplies the RFC 3339 timestamp each admission
//!   receipt needs. No production implementation ships in THIS crate (a
//!   wall clock is IO the workspace deliberately keeps out of libraries that
//!   don't already need it); a later daemon/CLI-layer caller composes one
//!   (e.g. reusing `ll_cli::timeutil::now_rfc3339`). [`FixedClock`] is the
//!   hermetic fixture this module's own tests use.
//!
//! # Never-auto-actuates (spine acceptance, non-negotiable)
//!
//! [`AdvisoryAfferent`] implements [`crate::route::CounselSource`] — the
//! *only* seam through which its advice can ever reach [`crate::route::route`].
//! [`crate::route::CounselAdvice`], the type [`AdvisoryAfferent::advise`]
//! returns, carries exactly one field (`preferred_model_id: String`) and
//! defines no method whatsoever beyond derived `Debug`/`Clone`/`PartialEq` —
//! there is no `.actuate()`, no `SendPermit` access, no route-override call
//! anywhere on it (see the module's own `compile_fail` doctest below). Even
//! behaviorally, [`crate::route::route`] independently re-validates that a
//! recommendation names a member of the already floor-filtered `qualifying`
//! set before ever honoring it — this module's own [`best_advice`] mirrors
//! that same discipline one layer earlier, so an adversarial telemetry
//! reading naming a candidate outside `qualifying` is never even considered,
//! let alone acted on (see
//! `tests::advisory_afferent_ignores_a_reading_for_a_model_outside_the_qualifying_set`
//! and the `advisory_afferent_property_*` tests).
//!
//! ```compile_fail
//! # use ll_router::route::CounselAdvice;
//! let advice = CounselAdvice { preferred_model_id: "m".to_string() };
//! // CounselAdvice carries exactly one field (`preferred_model_id: String`)
//! // and defines no method surface at all -- there is no `.actuate()`, no
//! // `.send_permit()`, no route-override call reachable on this type, so
//! // this cannot compile.
//! let _ = advice.actuate();
//! ```
//!
//! ```compile_fail
//! # use ll_router::advisory::FieldTelemetryReading;
//! // FieldTelemetryReading's fields are private; the only public
//! // constructor is `FieldTelemetryReading::new`, which validates a
//! // [0.0, 1.0] bound on both readings and rejects a blank model id -- there
//! // is no struct-literal bypass smuggling an out-of-band value in, so this
//! // cannot compile.
//! let _bypass = FieldTelemetryReading {
//!     model_id: "m".to_string(),
//!     field_coherence: 99.0,
//!     ralph_stability: 99.0,
//! };
//! ```
//!
//! # Habitat-profile gating is defense-in-depth, not a single gate
//!
//! [`crate::route::route`] already refuses to consult ANY [`crate::route::CounselSource`]
//! outside [`crate::route::RouterProfile::Habitat`] (R-9's outer gate).
//! [`AdvisoryAfferent::advise`] additionally consults its OWN injected
//! [`ProfileWitness`] before it ever calls [`TelemetrySource::readings`] —
//! two independent gates, either of which alone disables the afferent (see
//! `tests::advisory_afferent_disabled_outside_habitat_profile_never_reads_telemetry`,
//! which proves telemetry is never even read, not merely that advice is
//! discarded afterward).
//!
//! # Every counsel admission is receipted
//!
//! Unlike [`crate::receipt`]'s free-function `build_*`/`mint_*` pair (which
//! take an externally-owned `&mut `[`ReceiptChain`]), [`CounselSource::advise`]'s
//! signature is fixed at `&self` with no room for a chain parameter — so
//! [`AdvisoryAfferent`] owns its OWN dedicated advisory-receipt
//! [`ReceiptChain`] internally, behind a [`std::sync::Mutex`] (mirroring
//! `ll_daemon::nav`'s own `Mutex<ReceiptChain>` precedent for a
//! shared/interior-mutable chain), and mints through it via the exact same
//! [`LatticeReceipt::new`] + [`ReceiptChain::append`] pair every other
//! receipt-minting module in this workspace uses — never a bespoke hash
//! chain, never a second writer. Every call to [`AdvisoryAfferent::advise`]
//! mints exactly one admission receipt (`Pass` when the profile allows
//! consultation, `Skipped` when it is disabled — an honest "intentionally
//! not run", never a fabricated success), carrying the
//! [`ADVISORY_UNTIL_VERIFIED_MARKER`] provenance marker. If minting itself
//! fails for any reason (e.g. an injected [`AdvisoryClock`] misbehaving in a
//! test), [`AdvisoryAfferent::advise`] fails closed and returns `None` —
//! advice is never handed back without its receipt.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use ll_core::{AppendOutcome, CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use thiserror::Error;

use crate::registry::TaskFamily;
use crate::route::{CounselAdvice, CounselCandidate, CounselSource};

/// The `action` every receipt [`AdvisoryAfferent`] mints records.
pub const ADVISORY_RECEIPT_ACTION: &str = "router.advisory.counsel";

/// The evidence `kind` [`AdvisoryAfferent`] uses to carry the
/// advisory-until-verified provenance marker.
pub const ADVISORY_STATUS_EVIDENCE_KIND: &str = "status";

/// The evidence `value` marking every admission receipt as
/// advisory-until-verified — this afferent never claims its counsel has been
/// independently confirmed.
pub const ADVISORY_UNTIL_VERIFIED_MARKER: &str = "advisory-until-verified";

/// The evidence value [`AdvisoryAfferent`] records when its [`ProfileWitness`]
/// reports the habitat profile is active.
pub const ADVISORY_HABITAT_PROFILE_VALUE: &str = "habitat";

/// The evidence value [`AdvisoryAfferent`] records when its [`ProfileWitness`]
/// reports the habitat profile is NOT active (telemetry consultation
/// disabled for this admission).
pub const ADVISORY_STANDALONE_PROFILE_VALUE: &str = "standalone";

/// The environment variable [`EnvProfileWitness`] checks. Distinct from
/// `ll_cli::profiles::resolve::KEYMAP_PACK_ENV_VAR` (a different concern)
/// and from `ll_comms::bridges::pv2_registration::HABITAT_PROFILE` (a wire
/// field name, not an env var) — this crate's own, independently declared
/// signal.
pub const ADVISORY_PROFILE_ENV_VAR: &str = "LATTICE_ROUTER_PROFILE";

/// Errors this module's fallible constructors return.
#[derive(Debug, Clone, Error)]
pub enum AdvisoryError {
    /// A [`FieldTelemetryReading`]'s `model_id` was blank.
    #[error("telemetry reading model_id must not be empty")]
    EmptyModelId,
    /// A [`FieldTelemetryReading`] field was outside the valid `[0.0, 1.0]`
    /// range (or non-finite).
    #[error("telemetry reading field '{field}' value {value} is out of the valid [0.0, 1.0] range")]
    ReadingOutOfRange {
        /// The offending field's name (`"field_coherence"` or
        /// `"ralph_stability"`).
        field: &'static str,
        /// The offending (out-of-range or non-finite) value.
        value: f64,
    },
    /// An [`AdvisoryAfferent`] was built with a blank `actor`.
    #[error("advisory afferent actor must not be empty")]
    EmptyActor,
    /// The afferent's in-memory receipt ledger reached its capacity bound.
    /// Minting refuses rather than growing without limit in a long-lived
    /// process; [`CounselSource::advise`]'s fail-closed law then degrades
    /// the afferent to "no counsel" (routing continues on the default
    /// pick) until the process restarts.
    #[error("advisory receipt ledger reached its capacity bound of {capacity} receipts")]
    LedgerFull {
        /// The capacity bound that was hit.
        capacity: usize,
    },
    /// The underlying `ll-core` receipt/chain machinery rejected an
    /// operation (e.g. a zero checkpoint interval, or a malformed
    /// timestamp from an injected [`AdvisoryClock`]).
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl PartialEq for AdvisoryError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::EmptyModelId, Self::EmptyModelId) | (Self::EmptyActor, Self::EmptyActor) => true,
            (Self::LedgerFull { capacity: a }, Self::LedgerFull { capacity: b }) => a == b,
            (Self::ReadingOutOfRange { field: af, value: av }, Self::ReadingOutOfRange { field: bf, value: bv }) => {
                af == bf && av.to_bits() == bv.to_bits()
            }
            (Self::Core(a), Self::Core(b)) => a == b,
            _ => false,
        }
    }
}

/// Returns `true` if `value` is finite and within the closed `[0.0, 1.0]`
/// range.
fn is_unit_interval(value: f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

/// One bounded telemetry reading this afferent may consult when forming
/// counsel — a summary of ORAC field state / RALPH evolution telemetry for
/// one model id, for one [`TaskFamily`] (R-19/NA-10).
///
/// Deliberately carries NO capability-floor or raw-score field (mirrors
/// [`crate::route::CounselCandidate`]'s own "no floor" type-level
/// guarantee): this type cannot smuggle floor data into a counsel decision
/// even if a live bridge later populated it dishonestly. Fields are private;
/// the only constructor is [`Self::new`], which validates both readings —
/// see the module's own `compile_fail` doctest.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldTelemetryReading {
    model_id: String,
    field_coherence: f64,
    ralph_stability: f64,
}

impl FieldTelemetryReading {
    /// Builds a new, validated telemetry reading.
    ///
    /// # Errors
    ///
    /// Returns [`AdvisoryError::EmptyModelId`] if `model_id` is blank, or
    /// [`AdvisoryError::ReadingOutOfRange`] if `field_coherence` or
    /// `ralph_stability` is non-finite or outside `[0.0, 1.0]`.
    pub fn new(model_id: impl Into<String>, field_coherence: f64, ralph_stability: f64) -> Result<Self, AdvisoryError> {
        let model_id = model_id.into();
        if model_id.trim().is_empty() {
            return Err(AdvisoryError::EmptyModelId);
        }
        if !is_unit_interval(field_coherence) {
            return Err(AdvisoryError::ReadingOutOfRange { field: "field_coherence", value: field_coherence });
        }
        if !is_unit_interval(ralph_stability) {
            return Err(AdvisoryError::ReadingOutOfRange { field: "ralph_stability", value: ralph_stability });
        }
        Ok(Self { model_id, field_coherence, ralph_stability })
    }

    /// Returns this reading's model id.
    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    /// Returns this reading's ORAC field coherence value.
    #[must_use]
    pub fn field_coherence(&self) -> f64 {
        self.field_coherence
    }

    /// Returns this reading's RALPH evolution stability value.
    #[must_use]
    pub fn ralph_stability(&self) -> f64 {
        self.ralph_stability
    }

    /// The combined advisory score [`best_advice`] ranks candidates by: the
    /// unweighted average of [`Self::field_coherence`] and
    /// [`Self::ralph_stability`], computed via FMA
    /// (`field_coherence.mul_add(0.5, ralph_stability * 0.5)`).
    fn combined_score(&self) -> f64 {
        self.field_coherence.mul_add(0.5, self.ralph_stability * 0.5)
    }
}

/// The injected ORAC field / RALPH telemetry read seam. A live `:8133`
/// bridge implementation is a later live-lane concern (this crate opens no
/// socket); [`FixedTelemetry`] is the hermetic fixture this module's own
/// tests drive.
pub trait TelemetrySource {
    /// Returns every bounded telemetry reading this source presently has for
    /// `task_family` (order unspecified; [`best_advice`] only ever consults a
    /// reading whose `model_id` names a member of the qualifying set it was
    /// shown). An honest "nothing observed yet" returns an empty `Vec` —
    /// never a fabricated reading.
    fn readings(&self, task_family: TaskFamily) -> Vec<FieldTelemetryReading>;
}

/// A hermetic, deterministic [`TelemetrySource`] fixture: readings are fixed
/// per [`TaskFamily`] at construction time, never touching a network.
#[derive(Debug, Clone, Default)]
pub struct FixedTelemetry {
    by_family: BTreeMap<TaskFamily, Vec<FieldTelemetryReading>>,
}

impl FixedTelemetry {
    /// Builds an empty fixture (no readings for any task family yet).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: sets (replacing any prior entry) the readings this fixture
    /// returns for `task_family`.
    #[must_use]
    pub fn with_readings(mut self, task_family: TaskFamily, readings: Vec<FieldTelemetryReading>) -> Self {
        self.by_family.insert(task_family, readings);
        self
    }
}

impl TelemetrySource for FixedTelemetry {
    fn readings(&self, task_family: TaskFamily) -> Vec<FieldTelemetryReading> {
        self.by_family.get(&task_family).cloned().unwrap_or_default()
    }
}

/// The injected habitat-profile detection seam (R-9): mirrors
/// `ll_cli::profiles::resolve::EnvReader`'s "injected witness" shape.
/// [`AdvisoryAfferent::advise`] consults this BEFORE ever calling
/// [`TelemetrySource::readings`] — a second, independent gate alongside
/// [`crate::route::route`]'s own [`crate::route::RouterProfile`] check.
pub trait ProfileWitness {
    /// Returns `true` if this witness detects the runtime is presently
    /// operating under the habitat profile (the deployment mode in which
    /// federation/network-facing features are enabled, per R-9).
    fn is_habitat_profile(&self) -> bool;
}

/// A fixed-answer [`ProfileWitness`] fixture, for hermetic tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedProfileWitness(pub bool);

impl ProfileWitness for FixedProfileWitness {
    fn is_habitat_profile(&self) -> bool {
        self.0
    }
}

/// A real, std-only [`ProfileWitness`]: reports `true` only when
/// [`ADVISORY_PROFILE_ENV_VAR`] is set (trimmed, case-insensitively) to
/// [`ADVISORY_HABITAT_PROFILE_VALUE`]. A candidate detector, not the
/// workspace's sole authority — exactly as `cmd::model` today still defers
/// live [`crate::route::RouterProfile`] selection to "a later daemon-edge
/// phase" rather than auto-detecting it, this witness is offered for that
/// same later wiring to adopt or replace.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvProfileWitness;

impl ProfileWitness for EnvProfileWitness {
    fn is_habitat_profile(&self) -> bool {
        std::env::var(ADVISORY_PROFILE_ENV_VAR).is_ok_and(|raw| raw.trim().eq_ignore_ascii_case(ADVISORY_HABITAT_PROFILE_VALUE))
    }
}

/// The injected wall-clock seam [`AdvisoryAfferent`] uses to timestamp each
/// admission receipt. No production implementation ships in this crate (see
/// the module docs); [`FixedClock`] is the hermetic fixture this module's own
/// tests drive.
pub trait AdvisoryClock {
    /// Returns the current time as a `lattice.receipt.v1`-valid RFC 3339 UTC
    /// timestamp.
    fn now_rfc3339(&self) -> String;
}

/// A fixed-answer [`AdvisoryClock`] fixture, for hermetic, deterministic
/// tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedClock(String);

impl FixedClock {
    /// Builds a clock that always returns `ts` verbatim.
    #[must_use]
    pub fn new(ts: impl Into<String>) -> Self {
        Self(ts.into())
    }
}

impl AdvisoryClock for FixedClock {
    fn now_rfc3339(&self) -> String {
        self.0.clone()
    }
}

/// Ranks `qualifying` (already floor-filtered, per
/// [`crate::route::CounselSource::advise`]'s own contract) by
/// [`FieldTelemetryReading::combined_score`] among `readings`, returning the
/// highest-scoring candidate that has a matching reading — or `None` if no
/// reading names any qualifying candidate at all. A reading for a model NOT
/// present in `qualifying` is never consulted (it is simply never looked
/// up), and ties keep `qualifying`'s own deterministic order (first-found
/// wins, since only a STRICTLY greater score replaces the running best).
#[must_use]
fn best_advice(qualifying: &[CounselCandidate], readings: &[FieldTelemetryReading]) -> Option<CounselAdvice> {
    let mut best: Option<(&CounselCandidate, f64)> = None;
    for candidate in qualifying {
        let Some(reading) = readings.iter().find(|r| r.model_id() == candidate.model_id) else {
            continue;
        };
        let score = reading.combined_score();
        let better = match best {
            Some((_, best_score)) => score > best_score,
            None => true,
        };
        if better {
            best = Some((candidate, score));
        }
    }
    best.map(|(candidate, _)| CounselAdvice { preferred_model_id: candidate.model_id.clone() })
}

/// The bounded, advisory-until-verified afferent (R-19/NA-10, T7.6,
/// GATE-LL-7): implements [`CounselSource`] over an injected
/// [`TelemetrySource`], gated by an injected [`ProfileWitness`], receipting
/// every admission through an internally-owned [`ReceiptChain`] timestamped
/// by an injected [`AdvisoryClock`]. See the module docs for the full design
/// rationale.
pub struct AdvisoryAfferent {
    telemetry: Box<dyn TelemetrySource>,
    profile: Box<dyn ProfileWitness>,
    clock: Box<dyn AdvisoryClock>,
    actor: String,
    ledger: Mutex<ReceiptChain>,
    ledger_capacity: usize,
}

/// The default bound on [`AdvisoryAfferent`]'s in-memory receipt ledger
/// (mirrors `ll-daemon`'s `MAX_RUNTIME_RECEIPTS` posture): every `advise`
/// call mints one receipt, so an unbounded ledger in a long-lived routing
/// process grows without limit. At the bound, minting refuses
/// ([`AdvisoryError::LedgerFull`]) and the fail-closed `advise` law
/// degrades the afferent to "no counsel" rather than dropping ledger
/// entries (the chain's verifiability is the point — silently pruning
/// admitted receipts would falsify the audit trail).
pub const MAX_ADVISORY_RECEIPTS: usize = 100_000;

impl AdvisoryAfferent {
    /// Builds a new advisory afferent.
    ///
    /// # Errors
    ///
    /// Returns [`AdvisoryError::EmptyActor`] if `actor` is blank, or
    /// [`AdvisoryError::Core`] if `checkpoint_interval` is zero (delegated to
    /// [`ReceiptChain::new`]).
    pub fn new(
        telemetry: Box<dyn TelemetrySource>,
        profile: Box<dyn ProfileWitness>,
        clock: Box<dyn AdvisoryClock>,
        actor: impl Into<String>,
        checkpoint_interval: usize,
    ) -> Result<Self, AdvisoryError> {
        let actor = actor.into();
        if actor.trim().is_empty() {
            return Err(AdvisoryError::EmptyActor);
        }
        let chain = ReceiptChain::new(checkpoint_interval)?;
        Ok(Self {
            telemetry,
            profile,
            clock,
            actor,
            ledger: Mutex::new(chain),
            ledger_capacity: MAX_ADVISORY_RECEIPTS,
        })
    }

    /// Test-only override of the ledger-capacity bound, so the refusal
    /// mechanism is provable without minting [`MAX_ADVISORY_RECEIPTS`]
    /// real receipts.
    #[cfg(test)]
    fn set_ledger_capacity(&mut self, capacity: usize) {
        self.ledger_capacity = capacity;
    }

    /// Returns `true` if this afferent's injected [`ProfileWitness`] presently
    /// reports the habitat profile.
    #[must_use]
    pub fn is_habitat_profile(&self) -> bool {
        self.profile.is_habitat_profile()
    }

    /// Returns every admission receipt minted so far, in mint order.
    #[must_use]
    pub fn receipts(&self) -> Vec<LatticeReceipt> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner).receipts().to_vec()
    }

    /// Returns the number of admission receipts minted so far (including any
    /// Merkle-checkpoint anchors).
    #[must_use]
    pub fn receipt_count(&self) -> usize {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Returns `true` if every admission receipt minted so far still
    /// verifies against this afferent's internal hash chain. Returns `false`
    /// before any admission has been minted (an empty chain has nothing to
    /// verify — matches [`ReceiptChain::verify_full`]'s own refusal rather
    /// than fabricating a vacuous `true`).
    #[must_use]
    pub fn chain_verifies(&self) -> bool {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner).verify_full().is_ok()
    }

    /// Mints and appends one admission receipt recording this call to
    /// [`CounselSource::advise`].
    ///
    /// # Errors
    ///
    /// Returns [`AdvisoryError::LedgerFull`] if the ledger has reached its
    /// capacity bound (the caller's fail-closed law then degrades this
    /// afferent to "no counsel"), or [`AdvisoryError::Core`] if
    /// [`ReceiptId::new`], [`LatticeReceipt::new`], or
    /// [`ReceiptChain::append`] reject the built receipt (e.g. a malformed
    /// timestamp from this afferent's injected [`AdvisoryClock`]).
    fn mint_admission(
        &self,
        task_family: TaskFamily,
        is_habitat: bool,
        telemetry_considered: usize,
        advice: Option<&CounselAdvice>,
    ) -> Result<AppendOutcome, AdvisoryError> {
        let mut chain = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        let index = chain.len();
        if index >= self.ledger_capacity {
            return Err(AdvisoryError::LedgerFull { capacity: self.ledger_capacity });
        }
        let receipt_id = ReceiptId::new(format!("router-advisory-{task_family}-{index}"))?;
        let ts = self.clock.now_rfc3339();
        let verdict = if is_habitat { Verdict::Pass } else { Verdict::Skipped };
        let profile_value = if is_habitat { ADVISORY_HABITAT_PROFILE_VALUE } else { ADVISORY_STANDALONE_PROFILE_VALUE };
        let mut evidence = vec![
            Evidence::new("task_family", task_family.as_str()),
            Evidence::new("profile", profile_value),
            Evidence::new("telemetry_considered", telemetry_considered.to_string()),
            Evidence::new(ADVISORY_STATUS_EVIDENCE_KIND, ADVISORY_UNTIL_VERIFIED_MARKER),
        ];
        if let Some(advice) = advice {
            evidence.push(Evidence::new("recommended_model_id", advice.preferred_model_id.clone()));
        }
        let receipt = LatticeReceipt::new(receipt_id, ts, self.actor.clone(), ADVISORY_RECEIPT_ACTION, PermissionClass::Read, verdict, evidence)?;
        Ok(chain.append(receipt)?)
    }
}

impl fmt::Debug for AdvisoryAfferent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdvisoryAfferent")
            .field("actor", &self.actor)
            .field("receipt_count", &self.receipt_count())
            .finish_non_exhaustive()
    }
}

impl CounselSource for AdvisoryAfferent {
    /// Consults telemetry (only if BOTH this afferent's own [`ProfileWitness`]
    /// and the outer [`crate::route::route`] call agree the habitat profile
    /// is active) and returns a re-ranking recommendation among `qualifying`,
    /// or `None`. Every call mints exactly one admission receipt; if minting
    /// fails, this fails closed and returns `None` regardless of what advice
    /// would otherwise have been given (see the module docs).
    fn advise(&self, task_family: TaskFamily, qualifying: &[CounselCandidate]) -> Option<CounselAdvice> {
        let is_habitat = self.profile.is_habitat_profile();
        let readings = if is_habitat { self.telemetry.readings(task_family) } else { Vec::new() };
        let advice = if is_habitat { best_advice(qualifying, &readings) } else { None };
        match self.mint_admission(task_family, is_habitat, readings.len(), advice.as_ref()) {
            Ok(_) => advice,
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use ll_core::Verdict;

    use super::{
        best_advice, AdvisoryAfferent, AdvisoryClock, AdvisoryError, FieldTelemetryReading, FixedClock, FixedProfileWitness,
        FixedTelemetry, ProfileWitness, TelemetrySource, ADVISORY_HABITAT_PROFILE_VALUE, ADVISORY_PROFILE_ENV_VAR,
        ADVISORY_RECEIPT_ACTION, ADVISORY_STANDALONE_PROFILE_VALUE, ADVISORY_STATUS_EVIDENCE_KIND, ADVISORY_UNTIL_VERIFIED_MARKER,
    };
    use crate::registry::{CapabilityScore, ModelEntry, ModelRegistry, ProviderFamily, TaskFamily};
    use crate::route::{route, CounselAdvice, CounselCandidate, CounselSource, RouterProfile};

    fn ts() -> &'static str {
        "2026-07-08T00:00:00Z"
    }

    fn reading(model_id: &str, field_coherence: f64, ralph_stability: f64) -> FieldTelemetryReading {
        FieldTelemetryReading::new(model_id, field_coherence, ralph_stability).expect("valid reading")
    }

    fn candidate(model_id: &str) -> CounselCandidate {
        CounselCandidate { model_id: model_id.to_string(), provider_family: ProviderFamily::Local }
    }

    fn afferent(telemetry: FixedTelemetry, habitat: bool) -> AdvisoryAfferent {
        AdvisoryAfferent::new(Box::new(telemetry), Box::new(FixedProfileWitness(habitat)), Box::new(FixedClock::new(ts())), "test-actor", 1_000_000)
            .expect("valid afferent")
    }

    /// A [`TelemetrySource`] wrapper that counts how many times
    /// [`TelemetrySource::readings`] was actually called, via a shared
    /// [`Rc`]`<`[`Cell`]`<usize>>` handle a test can inspect after the source
    /// has been boxed and moved into an [`AdvisoryAfferent`].
    #[derive(Debug, Clone, Default)]
    struct CountingTelemetry {
        inner: FixedTelemetry,
        calls: Rc<Cell<usize>>,
    }

    impl CountingTelemetry {
        fn calls(&self) -> usize {
            self.calls.get()
        }
    }

    impl TelemetrySource for CountingTelemetry {
        fn readings(&self, task_family: TaskFamily) -> Vec<FieldTelemetryReading> {
            self.calls.set(self.calls.get() + 1);
            self.inner.readings(task_family)
        }
    }

    // ==== FieldTelemetryReading ================================================

    #[test]
    fn field_telemetry_reading_accepts_the_full_valid_range() {
        assert!(FieldTelemetryReading::new("m", 0.0, 0.0).is_ok());
        assert!(FieldTelemetryReading::new("m", 1.0, 1.0).is_ok());
        assert!(FieldTelemetryReading::new("m", 0.5, 0.5).is_ok());
    }

    #[test]
    fn field_telemetry_reading_rejects_empty_model_id() {
        let err = FieldTelemetryReading::new("", 0.5, 0.5).expect_err("must fail");
        assert_eq!(err, AdvisoryError::EmptyModelId);
    }

    #[test]
    fn field_telemetry_reading_rejects_whitespace_only_model_id() {
        assert!(FieldTelemetryReading::new("   ", 0.5, 0.5).is_err());
    }

    #[test]
    fn field_telemetry_reading_rejects_field_coherence_above_one() {
        let err = FieldTelemetryReading::new("m", 1.01, 0.5).expect_err("must fail");
        assert_eq!(err, AdvisoryError::ReadingOutOfRange { field: "field_coherence", value: 1.01 });
    }

    #[test]
    fn field_telemetry_reading_rejects_field_coherence_negative() {
        assert!(FieldTelemetryReading::new("m", -0.01, 0.5).is_err());
    }

    #[test]
    fn field_telemetry_reading_rejects_ralph_stability_above_one() {
        let err = FieldTelemetryReading::new("m", 0.5, 1.5).expect_err("must fail");
        assert_eq!(err, AdvisoryError::ReadingOutOfRange { field: "ralph_stability", value: 1.5 });
    }

    #[test]
    fn field_telemetry_reading_rejects_ralph_stability_negative() {
        assert!(FieldTelemetryReading::new("m", 0.5, -0.5).is_err());
    }

    #[test]
    fn field_telemetry_reading_rejects_nan_field_coherence() {
        assert!(FieldTelemetryReading::new("m", f64::NAN, 0.5).is_err());
    }

    #[test]
    fn field_telemetry_reading_rejects_infinite_ralph_stability() {
        assert!(FieldTelemetryReading::new("m", 0.5, f64::INFINITY).is_err());
    }

    #[test]
    fn field_telemetry_reading_accessors_return_verbatim_values() {
        let r = reading("m1", 0.7, 0.3);
        assert_eq!(r.model_id(), "m1");
        assert!((r.field_coherence() - 0.7).abs() < 1e-9);
        assert!((r.ralph_stability() - 0.3).abs() < 1e-9);
    }

    #[test]
    fn field_telemetry_reading_combined_score_is_the_average() {
        let r = reading("m1", 1.0, 0.0);
        assert!((r.combined_score() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn field_telemetry_reading_combined_score_of_all_ones_is_one() {
        let r = reading("m1", 1.0, 1.0);
        assert!((r.combined_score() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn field_telemetry_reading_combined_score_of_all_zeros_is_zero() {
        let r = reading("m1", 0.0, 0.0);
        assert!(r.combined_score().abs() < 1e-9);
    }

    #[test]
    fn field_telemetry_reading_is_cloneable_and_equal_to_its_clone() {
        let r = reading("m1", 0.4, 0.6);
        assert_eq!(r.clone(), r);
    }

    #[test]
    fn field_telemetry_reading_debug_contains_the_model_id() {
        let r = reading("special-model", 0.4, 0.6);
        assert!(format!("{r:?}").contains("special-model"));
    }

    // ==== AdvisoryError ==========================================================

    #[test]
    fn advisory_error_empty_model_id_message() {
        assert!(AdvisoryError::EmptyModelId.to_string().contains("model_id"));
    }

    #[test]
    fn advisory_error_empty_actor_message() {
        assert!(AdvisoryError::EmptyActor.to_string().contains("actor"));
    }

    #[test]
    fn advisory_error_reading_out_of_range_message_includes_field_and_value() {
        let err = AdvisoryError::ReadingOutOfRange { field: "field_coherence", value: 5.0 };
        assert!(err.to_string().contains("field_coherence"));
        assert!(err.to_string().contains('5'));
    }

    #[test]
    fn advisory_error_partial_eq_distinguishes_variants() {
        assert_ne!(AdvisoryError::EmptyModelId, AdvisoryError::EmptyActor);
    }

    #[test]
    fn advisory_error_partial_eq_nan_value_is_reflexive() {
        let a = AdvisoryError::ReadingOutOfRange { field: "field_coherence", value: f64::NAN };
        let b = AdvisoryError::ReadingOutOfRange { field: "field_coherence", value: f64::NAN };
        assert_eq!(a, b);
    }

    #[test]
    fn advisory_error_core_variant_displays_the_wrapped_error() {
        let core_err = ll_core::CoreError::EmptyChain;
        let wrapped: AdvisoryError = core_err.clone().into();
        assert_eq!(wrapped.to_string(), core_err.to_string());
    }

    #[test]
    fn advisory_error_core_variant_partial_eq_delegates_to_core_error() {
        let a: AdvisoryError = ll_core::CoreError::EmptyChain.into();
        let b: AdvisoryError = ll_core::CoreError::EmptyChain.into();
        assert_eq!(a, b);
    }

    // ==== FixedTelemetry ==========================================================

    #[test]
    fn fixed_telemetry_returns_empty_for_an_unconfigured_family() {
        let telemetry = FixedTelemetry::new();
        assert!(telemetry.readings(TaskFamily::RustEdit).is_empty());
    }

    #[test]
    fn fixed_telemetry_returns_configured_readings() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.9, 0.9)]);
        let readings = telemetry.readings(TaskFamily::RustEdit);
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].model_id(), "m1");
    }

    #[test]
    fn fixed_telemetry_readings_for_a_different_family_stay_empty() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.9, 0.9)]);
        assert!(telemetry.readings(TaskFamily::Review).is_empty());
    }

    #[test]
    fn fixed_telemetry_with_readings_replaces_a_prior_entry_for_the_same_family() {
        let telemetry = FixedTelemetry::new()
            .with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.1, 0.1)])
            .with_readings(TaskFamily::RustEdit, vec![reading("m2", 0.9, 0.9)]);
        let readings = telemetry.readings(TaskFamily::RustEdit);
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].model_id(), "m2");
    }

    #[test]
    fn fixed_telemetry_is_cloneable() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.5, 0.5)]);
        let cloned = telemetry.clone();
        assert_eq!(cloned.readings(TaskFamily::RustEdit).len(), 1);
    }

    // ==== ProfileWitness ==========================================================

    #[test]
    fn fixed_profile_witness_true_reports_habitat() {
        assert!(FixedProfileWitness(true).is_habitat_profile());
    }

    #[test]
    fn fixed_profile_witness_false_reports_not_habitat() {
        assert!(!FixedProfileWitness(false).is_habitat_profile());
    }

    #[test]
    fn env_profile_witness_defaults_false_when_unset() {
        std::env::remove_var(ADVISORY_PROFILE_ENV_VAR);
        assert!(!super::EnvProfileWitness.is_habitat_profile());
    }

    #[test]
    fn env_profile_witness_true_when_set_to_habitat() {
        std::env::set_var(ADVISORY_PROFILE_ENV_VAR, "habitat");
        assert!(super::EnvProfileWitness.is_habitat_profile());
        std::env::remove_var(ADVISORY_PROFILE_ENV_VAR);
    }

    #[test]
    fn env_profile_witness_is_case_insensitive() {
        std::env::set_var(ADVISORY_PROFILE_ENV_VAR, "HABITAT");
        assert!(super::EnvProfileWitness.is_habitat_profile());
        std::env::remove_var(ADVISORY_PROFILE_ENV_VAR);
    }

    #[test]
    fn env_profile_witness_trims_whitespace() {
        std::env::set_var(ADVISORY_PROFILE_ENV_VAR, "  habitat  ");
        assert!(super::EnvProfileWitness.is_habitat_profile());
        std::env::remove_var(ADVISORY_PROFILE_ENV_VAR);
    }

    #[test]
    fn env_profile_witness_false_for_an_unrelated_value() {
        std::env::set_var(ADVISORY_PROFILE_ENV_VAR, "standalone");
        assert!(!super::EnvProfileWitness.is_habitat_profile());
        std::env::remove_var(ADVISORY_PROFILE_ENV_VAR);
    }

    // ==== FixedClock ==============================================================

    #[test]
    fn fixed_clock_returns_the_configured_timestamp() {
        let clock = FixedClock::new("2026-01-01T00:00:00Z");
        assert_eq!(clock.now_rfc3339(), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn fixed_clock_is_stable_across_repeated_calls() {
        let clock = FixedClock::new(ts());
        assert_eq!(clock.now_rfc3339(), clock.now_rfc3339());
    }

    // ==== best_advice =============================================================

    #[test]
    fn best_advice_returns_none_over_an_empty_qualifying_set() {
        assert!(best_advice(&[], &[reading("m1", 1.0, 1.0)]).is_none());
    }

    #[test]
    fn best_advice_returns_none_when_no_reading_matches_a_qualifying_candidate() {
        let qualifying = vec![candidate("m1")];
        let readings = vec![reading("m2", 1.0, 1.0)];
        assert!(best_advice(&qualifying, &readings).is_none());
    }

    #[test]
    fn best_advice_recommends_the_only_matching_qualifying_candidate() {
        let qualifying = vec![candidate("m1")];
        let readings = vec![reading("m1", 0.9, 0.9)];
        let advice = best_advice(&qualifying, &readings).expect("advises");
        assert_eq!(advice.preferred_model_id, "m1");
    }

    #[test]
    fn best_advice_recommends_the_higher_scoring_of_two_qualifying_candidates() {
        let qualifying = vec![candidate("low"), candidate("high")];
        let readings = vec![reading("low", 0.2, 0.2), reading("high", 0.9, 0.9)];
        let advice = best_advice(&qualifying, &readings).expect("advises");
        assert_eq!(advice.preferred_model_id, "high");
    }

    #[test]
    fn best_advice_ignores_a_reading_for_a_model_outside_the_qualifying_set() {
        let qualifying = vec![candidate("qualified")];
        let readings = vec![reading("qualified", 0.1, 0.1), reading("outsider", 1.0, 1.0)];
        let advice = best_advice(&qualifying, &readings).expect("advises");
        assert_eq!(advice.preferred_model_id, "qualified", "an outsider's reading must never be recommended");
    }

    #[test]
    fn best_advice_tie_break_prefers_the_first_qualifying_entry() {
        let qualifying = vec![candidate("first"), candidate("second")];
        let readings = vec![reading("first", 0.5, 0.5), reading("second", 0.5, 0.5)];
        let advice = best_advice(&qualifying, &readings).expect("advises");
        assert_eq!(advice.preferred_model_id, "first");
    }

    #[test]
    fn best_advice_is_deterministic_across_repeated_calls() {
        let qualifying = vec![candidate("a"), candidate("b"), candidate("c")];
        let readings = vec![reading("a", 0.3, 0.3), reading("b", 0.9, 0.1), reading("c", 0.1, 0.9)];
        let first = best_advice(&qualifying, &readings);
        let second = best_advice(&qualifying, &readings);
        assert_eq!(first, second);
    }

    // ==== AdvisoryAfferent::new ===================================================

    #[test]
    fn new_rejects_a_blank_actor() {
        let err =
            AdvisoryAfferent::new(Box::new(FixedTelemetry::new()), Box::new(FixedProfileWitness(true)), Box::new(FixedClock::new(ts())), "", 1_000)
                .expect_err("must fail");
        assert_eq!(err, AdvisoryError::EmptyActor);
    }

    #[test]
    fn new_rejects_a_whitespace_only_actor() {
        let err = AdvisoryAfferent::new(
            Box::new(FixedTelemetry::new()),
            Box::new(FixedProfileWitness(true)),
            Box::new(FixedClock::new(ts())),
            "   ",
            1_000,
        )
        .expect_err("must fail");
        assert_eq!(err, AdvisoryError::EmptyActor);
    }

    #[test]
    fn new_rejects_a_zero_checkpoint_interval() {
        let err = AdvisoryAfferent::new(
            Box::new(FixedTelemetry::new()),
            Box::new(FixedProfileWitness(true)),
            Box::new(FixedClock::new(ts())),
            "actor",
            0,
        )
        .expect_err("must fail");
        assert!(matches!(err, AdvisoryError::Core(ll_core::CoreError::InvalidCheckpointInterval(0))));
    }

    #[test]
    fn new_succeeds_with_valid_inputs() {
        assert!(AdvisoryAfferent::new(
            Box::new(FixedTelemetry::new()),
            Box::new(FixedProfileWitness(true)),
            Box::new(FixedClock::new(ts())),
            "actor",
            1_000,
        )
        .is_ok());
    }

    #[test]
    fn receipt_count_is_zero_before_any_advise_call() {
        let a = afferent(FixedTelemetry::new(), true);
        assert_eq!(a.receipt_count(), 0);
    }

    #[test]
    fn chain_verifies_is_false_before_any_advise_call() {
        let a = afferent(FixedTelemetry::new(), true);
        assert!(!a.chain_verifies());
    }

    #[test]
    fn is_habitat_profile_reflects_the_injected_witness() {
        assert!(afferent(FixedTelemetry::new(), true).is_habitat_profile());
        assert!(!afferent(FixedTelemetry::new(), false).is_habitat_profile());
    }

    #[test]
    fn debug_format_contains_the_actor_and_does_not_panic() {
        let a = afferent(FixedTelemetry::new(), true);
        assert!(format!("{a:?}").contains("test-actor"));
    }

    // ==== AdvisoryAfferent::advise (CounselSource) ================================

    #[test]
    fn advise_returns_none_when_disabled_outside_the_habitat_profile() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 1.0, 1.0)]);
        let a = afferent(telemetry, false);
        assert!(a.advise(TaskFamily::RustEdit, &[candidate("m1")]).is_none());
    }

    #[test]
    fn advise_never_reads_telemetry_when_disabled_by_its_own_profile_witness() {
        let counting = CountingTelemetry::default();
        let handle = counting.clone();
        let a = AdvisoryAfferent::new(Box::new(counting), Box::new(FixedProfileWitness(false)), Box::new(FixedClock::new(ts())), "actor", 1_000)
            .expect("valid");
        let _ = a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(handle.calls(), 0, "telemetry must never be read when the afferent's own profile witness reports disabled");
    }

    #[test]
    fn advise_reads_telemetry_exactly_once_when_enabled() {
        let counting = CountingTelemetry::default();
        let handle = counting.clone();
        let a = AdvisoryAfferent::new(Box::new(counting), Box::new(FixedProfileWitness(true)), Box::new(FixedClock::new(ts())), "actor", 1_000)
            .expect("valid");
        let _ = a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(handle.calls(), 1);
    }

    #[test]
    fn advise_mints_exactly_one_receipt_per_call() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(a.receipt_count(), 1);
        a.advise(TaskFamily::Review, &[candidate("m1")]);
        assert_eq!(a.receipt_count(), 2);
    }

    #[test]
    fn advise_disabled_admission_receipt_has_skipped_verdict() {
        let a = afferent(FixedTelemetry::new(), false);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(a.receipts()[0].verdict, Verdict::Skipped);
    }

    #[test]
    fn advise_enabled_admission_receipt_has_pass_verdict() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(a.receipts()[0].verdict, Verdict::Pass);
    }

    #[test]
    fn advise_receipt_action_constant_is_stable() {
        assert_eq!(ADVISORY_RECEIPT_ACTION, "router.advisory.counsel");
    }

    #[test]
    fn advise_receipt_action_matches_the_constant() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(a.receipts()[0].action, ADVISORY_RECEIPT_ACTION);
    }

    #[test]
    fn advise_receipt_permission_class_is_read() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(a.receipts()[0].permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn advise_receipt_evidence_carries_the_advisory_until_verified_marker() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        let receipt = &a.receipts()[0];
        assert!(receipt
            .evidence
            .iter()
            .any(|e| e.kind == ADVISORY_STATUS_EVIDENCE_KIND && e.value == ADVISORY_UNTIL_VERIFIED_MARKER));
    }

    #[test]
    fn advise_receipt_evidence_carries_the_task_family() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::DocsGraph, &[candidate("m1")]);
        let receipt = &a.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "task_family" && e.value == "docs-graph"));
    }

    #[test]
    fn advise_receipt_evidence_profile_is_habitat_when_enabled() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        let receipt = &a.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "profile" && e.value == ADVISORY_HABITAT_PROFILE_VALUE));
    }

    #[test]
    fn advise_receipt_evidence_profile_is_standalone_when_disabled() {
        let a = afferent(FixedTelemetry::new(), false);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        let receipt = &a.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "profile" && e.value == ADVISORY_STANDALONE_PROFILE_VALUE));
    }

    #[test]
    fn advise_receipt_evidence_telemetry_considered_matches_readings_len() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("a", 0.5, 0.5), reading("b", 0.6, 0.6)]);
        let a = afferent(telemetry, true);
        a.advise(TaskFamily::RustEdit, &[candidate("a")]);
        let receipt = &a.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "telemetry_considered" && e.value == "2"));
    }

    #[test]
    fn advise_receipt_evidence_telemetry_considered_is_zero_when_disabled() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("a", 0.5, 0.5)]);
        let a = afferent(telemetry, false);
        a.advise(TaskFamily::RustEdit, &[candidate("a")]);
        let receipt = &a.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "telemetry_considered" && e.value == "0"));
    }

    #[test]
    fn advise_receipt_omits_recommended_model_id_when_no_advice_was_given() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        let receipt = &a.receipts()[0];
        assert!(!receipt.evidence.iter().any(|e| e.kind == "recommended_model_id"));
    }

    #[test]
    fn advise_receipt_includes_recommended_model_id_when_advice_was_given() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.9, 0.9)]);
        let a = afferent(telemetry, true);
        let advice = a.advise(TaskFamily::RustEdit, &[candidate("m1")]).expect("advises");
        assert_eq!(advice.preferred_model_id, "m1");
        let receipt = &a.receipts()[0];
        assert!(receipt.evidence.iter().any(|e| e.kind == "recommended_model_id" && e.value == "m1"));
    }

    #[test]
    fn advise_recommends_the_highest_combined_score_qualifying_candidate() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("low", 0.1, 0.1), reading("high", 0.95, 0.95)]);
        let a = afferent(telemetry, true);
        let advice = a.advise(TaskFamily::RustEdit, &[candidate("low"), candidate("high")]).expect("advises");
        assert_eq!(advice.preferred_model_id, "high");
    }

    #[test]
    fn advise_ignores_a_reading_for_a_model_outside_the_qualifying_set() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("outsider", 1.0, 1.0)]);
        let a = afferent(telemetry, true);
        assert!(a.advise(TaskFamily::RustEdit, &[candidate("qualified")]).is_none());
    }

    #[test]
    fn advise_returns_none_when_no_reading_matches_any_qualifying_candidate() {
        let a = afferent(FixedTelemetry::new(), true);
        assert!(a.advise(TaskFamily::RustEdit, &[candidate("m1"), candidate("m2")]).is_none());
    }

    #[test]
    fn advise_is_deterministic_given_the_same_inputs() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.7, 0.3)]);
        let a = afferent(telemetry, true);
        let first = a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        let second = a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert_eq!(first, second);
    }

    #[test]
    fn advise_chain_verifies_after_multiple_calls() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        a.advise(TaskFamily::Review, &[candidate("m1")]);
        a.advise(TaskFamily::DocsGraph, &[candidate("m1")]);
        assert!(a.chain_verifies());
    }

    #[test]
    fn advise_receipt_ids_are_unique_across_calls() {
        let a = afferent(FixedTelemetry::new(), true);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        let receipts = a.receipts();
        assert_ne!(receipts[0].id, receipts[1].id);
    }

    #[test]
    fn advise_mints_a_checkpoint_anchor_at_the_configured_interval() {
        let a = AdvisoryAfferent::new(Box::new(FixedTelemetry::new()), Box::new(FixedProfileWitness(true)), Box::new(FixedClock::new(ts())), "actor", 2)
            .expect("valid");
        a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        a.advise(TaskFamily::Review, &[candidate("m1")]);
        // 2 admissions at interval 2 => 1 Merkle anchor appended => 3 total.
        assert_eq!(a.receipt_count(), 3);
    }

    #[test]
    fn advise_fails_closed_and_returns_none_when_the_injected_clock_yields_a_malformed_timestamp() {
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("m1", 0.9, 0.9)]);
        let a = AdvisoryAfferent::new(
            Box::new(telemetry),
            Box::new(FixedProfileWitness(true)),
            Box::new(FixedClock::new("not-a-timestamp")),
            "actor",
            1_000,
        )
        .expect("valid");
        let advice = a.advise(TaskFamily::RustEdit, &[candidate("m1")]);
        assert!(advice.is_none(), "an unreceiptable admission must never hand back advice");
        assert_eq!(a.receipt_count(), 0, "a failed mint must never partially append");
    }

    // ==== Integration with crate::route::route ====================================

    #[test]
    fn route_applies_afferent_counsel_when_it_recommends_a_qualifying_model() {
        let registry = ModelRegistry::default_fixture();
        // gpt-fixture-flagship qualifies for rust-edit (second-best); rig
        // telemetry to favor it strongly over the default top pick.
        let telemetry = FixedTelemetry::new().with_readings(
            TaskFamily::RustEdit,
            vec![reading("claude-fixture-flagship", 0.1, 0.1), reading("gpt-fixture-flagship", 0.99, 0.99)],
        );
        let a = afferent(telemetry, true);
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&a)).expect("routes");
        assert_eq!(decision.model_id, "gpt-fixture-flagship");
        assert!(decision.counsel_applied);
    }

    #[test]
    fn route_never_consults_the_afferent_at_all_under_the_standalone_router_profile() {
        let registry = ModelRegistry::default_fixture();
        let counting = CountingTelemetry::default();
        let handle = counting.clone();
        let a = AdvisoryAfferent::new(Box::new(counting), Box::new(FixedProfileWitness(true)), Box::new(FixedClock::new(ts())), "actor", 1_000)
            .expect("valid");
        let _ = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, Some(&a));
        assert_eq!(handle.calls(), 0, "route() itself must never call advise() outside RouterProfile::Habitat");
    }

    #[test]
    fn route_never_consults_the_afferent_when_its_own_profile_witness_disagrees_even_under_habitat_router_profile() {
        let registry = ModelRegistry::default_fixture();
        let counting = CountingTelemetry::default();
        let handle = counting.clone();
        let a = AdvisoryAfferent::new(Box::new(counting), Box::new(FixedProfileWitness(false)), Box::new(FixedClock::new(ts())), "actor", 1_000)
            .expect("valid");
        let _ = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&a));
        assert_eq!(handle.calls(), 0, "the afferent's own gate must hold even when route()'s outer gate is open");
    }

    #[test]
    fn route_can_never_flip_a_refusal_into_a_success_via_this_afferent() {
        let registry = ModelRegistry::empty();
        let telemetry = FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("anything", 1.0, 1.0)]);
        let a = afferent(telemetry, true);
        let without = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, None);
        let with = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&a));
        assert_eq!(without.is_err(), with.is_err());
        assert!(with.is_err());
    }

    #[test]
    fn route_counsel_applied_is_false_when_the_afferent_has_no_matching_reading() {
        let registry = ModelRegistry::default_fixture();
        let a = afferent(FixedTelemetry::new(), true);
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Habitat, Some(&a)).expect("routes");
        assert!(!decision.counsel_applied);
    }

    #[test]
    fn advisory_afferent_property_never_causes_a_below_floor_model_to_be_chosen() {
        // Property test (spine acceptance: never-auto-actuates, behavioral
        // half): however aggressively telemetry is rigged, the chosen
        // model's score stays >= the SAME floor `route` would have used
        // with no counsel at all, for every task family and every model id
        // (qualifying or not) named by an adversarial single-reading
        // telemetry source.
        let registry = ModelRegistry::default_fixture();
        let candidate_ids = ["claude-fixture-flagship", "gpt-fixture-flagship", "gemini-fixture-flagship", "grok-fixture-flagship", "local-fixture-oss"];
        for task_family in TaskFamily::ALL {
            let baseline = route(task_family, &registry, RouterProfile::Standalone, None);
            for candidate_id in candidate_ids {
                let telemetry = FixedTelemetry::new().with_readings(task_family, vec![reading(candidate_id, 1.0, 1.0)]);
                let a = afferent(telemetry, true);
                let advised = route(task_family, &registry, RouterProfile::Habitat, Some(&a));
                match (&baseline, &advised) {
                    (Ok(base_decision), Ok(advised_decision)) => {
                        assert!(
                            advised_decision.score.value() >= base_decision.floor.value(),
                            "task={task_family} candidate={candidate_id}"
                        );
                    }
                    (Err(_), Err(_)) => {}
                    _ => panic!("the afferent changed a refusal into a success or vice versa (task={task_family} candidate={candidate_id})"),
                }
            }
        }
    }

    // ==== Never-auto-actuates: structural (type-shape) proofs ======================

    #[test]
    fn counsel_advice_type_is_constructible_with_exactly_its_one_documented_field() {
        // A structural proof-by-exhaustive-construction: `CounselAdvice` can
        // be built with EXACTLY this one field. If a future edit to
        // `route.rs` ever added a second (e.g. an actuation-capable) field,
        // this struct literal would need updating -- forcing this test to
        // be revisited, which is the point: this module can never emit more
        // than `CounselAdvice` structurally allows.
        let advice = CounselAdvice { preferred_model_id: "m".to_string() };
        assert_eq!(advice.preferred_model_id, "m");
    }

    #[test]
    fn counsel_candidate_type_has_no_floor_or_score_field_reachable_from_this_module() {
        let c = candidate("m");
        assert_eq!(c.model_id, "m");
        assert_eq!(c.provider_family, ProviderFamily::Local);
    }

    #[test]
    fn advisory_afferent_advice_can_only_ever_be_a_counsel_advice_or_none() {
        // Type-level property: `CounselSource::advise`'s return type is
        // `Option<CounselAdvice>` -- there is no other variant this module's
        // `impl CounselSource for AdvisoryAfferent` could ever return, so
        // the only two reachable outcomes are "a plain CounselAdvice" and
        // "nothing" (this `if let` covers the type's entire shape).
        let a = afferent(FixedTelemetry::new(), true);
        if let Some(advice) = a.advise(TaskFamily::RustEdit, &[candidate("m1")]) {
            assert!(!advice.preferred_model_id.is_empty());
        }
    }

    // ==== Model registry entries used in fixture-adjacent tests still validate ====

    #[test]
    fn capability_score_helper_still_validates_zero_to_one() {
        assert!(CapabilityScore::new(0.5).is_ok());
        assert!(ModelEntry::new("m", ProviderFamily::Local, std::collections::BTreeMap::new(), ts()).is_ok());
    }

    // ==== LLBUG-038: the receipt ledger is bounded ====

    #[test]
    fn advise_degrades_to_no_counsel_once_the_ledger_capacity_is_reached() {
        let telemetry =
            FixedTelemetry::new().with_readings(TaskFamily::RustEdit, vec![reading("model-a", 0.9, 0.9)]);
        let mut afferent = afferent(telemetry, true);
        afferent.set_ledger_capacity(3);
        let qualifying = [candidate("model-a")];

        // Below the bound: counsel flows and every call mints a receipt.
        for expected_count in 1..=3 {
            let advice = afferent.advise(TaskFamily::RustEdit, &qualifying);
            assert!(advice.is_some(), "counsel must flow below the ledger bound");
            assert_eq!(afferent.receipt_count(), expected_count);
        }

        // At the bound: minting refuses, the fail-closed law degrades the
        // afferent to "no counsel", and the ledger stops growing.
        for _ in 0..2 {
            assert!(afferent.advise(TaskFamily::RustEdit, &qualifying).is_none());
            assert_eq!(afferent.receipt_count(), 3);
        }

        // The already-minted chain stays fully verifiable: bounding is a
        // refusal to grow, never a silent prune of admitted receipts.
        assert!(afferent.chain_verifies());
    }

    #[test]
    fn ledger_full_error_reports_the_capacity_that_was_hit() {
        let err = AdvisoryError::LedgerFull { capacity: 7 };
        assert_eq!(err.to_string(), "advisory receipt ledger reached its capacity bound of 7 receipts");
        assert_eq!(err, AdvisoryError::LedgerFull { capacity: 7 });
        assert_ne!(err, AdvisoryError::LedgerFull { capacity: 8 });
    }
}
