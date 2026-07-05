//! The read-only `stellar-bee` afferent mirror (`DESIGN_P1.md` T1.7,
//! R-12/NA-2, GATE-LL-1): mirrors the parent habitat session's observable
//! signal stream into `lattice://mirror/stellar-bee`, computes a
//! signal-density gauge (events/min over a sliding window), and enforces
//! GATE-LL-1's signal-density floor — the gate evaluation **refuses** below
//! the floor, so an empty (or too-quiet) mirrored session structurally
//! cannot pass.
//!
//! # Zero control path back (binding law)
//!
//! This module has **no handle to `stellar-bee`'s control surface at all**.
//! It never imports [`crate::publisher`] or [`crate::socket`] (the daemon's
//! own emit/dispatch surfaces), and the one trait it defines for reading the
//! mirrored session — [`MirrorSource`] — carries exactly one method,
//! `poll(&self)`, an immutable-borrow read. There is no `send`/`write`/
//! `command`/`act` method anywhere in this module's public surface, so no
//! caller holding only what this module exposes can ever act back toward
//! the mirrored session; see the `mirror_source_bound_admits_no_write_capability_type_level`
//! and `mirror_source_trait_object_exposes_only_a_poll_method` tests for the
//! compile-time/type-level and structural proofs respectively. The only
//! *write* this module performs anywhere is [`publish_mirror_frame`], and
//! that write targets this daemon's own [`crate::hub::TopicHub`] (forward
//! data flow into the local daemon), never `stellar-bee` itself — the
//! zero-control-path law binds the *direction* of data flow, not the
//! existence of any write at all.
//!
//! # Honesty ledger: local `lattice.receipt.v1`-shaped receipt
//!
//! [`DensityFloorReceipt`] mirrors `ll_core::LatticeReceipt`'s wire shape
//! (`schema`/`id`/`ts`/`actor`/`action`/`permission_class`/`verdict`/
//! `evidence[]`) field-for-field rather than depending on `ll-core`
//! directly, because `crates/ll-daemon/Cargo.toml` does not (yet) declare
//! `ll-core` as a dependency, and that file sits outside this fiber's
//! (T1.7) write lease (`DESIGN_P1.md` §3: T1.1 owns `crates/ll-daemon/**`
//! except this module). This is the same cross-fiber contract `ll-protocol`
//! itself documents at genesis for not depending on `ll-core`
//! ("a fiber whose upstream crate has not yet landed ... uses its own
//! module-local types rather than adding a cross-crate dependency out of
//! DAG build order"). The field names/semantics below match
//! `ll_core::LatticeReceipt` exactly so a follow-up pass that adds the
//! `ll-core` dependency to this crate can swap this local type for the real
//! one mechanically, with no behavioral change.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::hub::{HubError, TopicHub};
use crate::topics::FrameState;

/// The wire topic name this module mirrors into (`DESIGN_P1.md` §1 registry
/// row, minted by T1.7): `"lattice://mirror/stellar-bee"`.
pub const MIRROR_TOPIC: &str = "lattice://mirror/stellar-bee";

/// The sliding window (milliseconds) [`density_per_minute`] defaults to when
/// no fiber-specific window is supplied: one minute, chosen so the raw
/// signal count over the window IS the events-per-minute figure with no
/// scaling arithmetic to reason about at the default setting.
pub const DEFAULT_WINDOW_MS: u64 = 60_000;

/// GATE-LL-1's default signal-density floor: `3.0` events/minute. This is a
/// P1 ARCHITECT placeholder within spec envelope (`DESIGN_P1.md` §7 honesty
/// ledger pattern) — a low bar chosen only to guarantee the binding
/// property "an empty session cannot pass" while not demanding unrealistic
/// chatter from a genuinely quiet-but-alive session; it is expected to be
/// calibrated against real burn-in data at the attended bring-up (§5).
pub const GATE_LL_1_DEFAULT_FLOOR_PER_MIN: f64 = 3.0;

/// The `lattice.receipt.v1` schema constant this module's receipts carry.
pub const DENSITY_FLOOR_RECEIPT_SCHEMA: &str = "lattice.receipt.v1";

/// The receipt `action` this module mints: `"gate.ll-1.signal-density-floor"`.
pub const DENSITY_FLOOR_RECEIPT_ACTION: &str = "gate.ll-1.signal-density-floor";

/// The five canonical `lattice.receipt.v1` verdict wire strings (mirrors
/// `ll_core::Verdict`'s enum exactly).
const VALID_RECEIPT_VERDICTS: [&str; 5] = ["pass", "fail", "partial", "skipped", "blocked"];

/// The six canonical `lattice.receipt.v1` permission-class wire strings
/// (mirrors `ll_core::PermissionClass`'s enum exactly).
const VALID_PERMISSION_CLASSES: [&str; 6] = [
    "read",
    "local_write",
    "process_control",
    "external_write",
    "armed",
    "evolution_apply",
];

/// One signal observed from the mirrored `stellar-bee` session, reduced to
/// its age at the moment [`MirrorSource::poll`] produced it.
///
/// Deliberately carries **only** an age, never a raw wall-clock timestamp or
/// the signal's content: the density gauge and gate floor this module
/// implements need nothing else, and keeping the type this thin means every
/// pure function below is fully deterministic under test (no reliance on a
/// live clock) while still being exactly what a real reader would compute
/// from its own session-local clock in production.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorSignal {
    /// Milliseconds elapsed since this signal was observed, as of the
    /// moment [`MirrorSource::poll`] returned it.
    pub age_ms: u64,
}

impl MirrorSignal {
    /// Builds a signal observed `age_ms` milliseconds ago.
    #[must_use]
    pub fn new(age_ms: u64) -> Self {
        Self { age_ms }
    }
}

/// A read-only source of the parent `stellar-bee` session's observable
/// signal stream.
///
/// Exactly one method, taking `&self` (an immutable borrow): there is no
/// way to reach a write/command/control capability through this trait, and
/// nothing else in this module ever asks for one — see the module-level
/// "zero control path back" section.
pub trait MirrorSource {
    /// Returns every signal currently observable from the mirrored session,
    /// each carrying its age in milliseconds.
    fn poll(&self) -> Vec<MirrorSignal>;
}

/// An in-memory [`MirrorSource`] fixture: the primary test/burn-in double
/// for anything that needs to feed a [`SessionMirror`] a controlled signal
/// stream without reaching a live habitat session.
#[derive(Debug, Clone, Default)]
pub struct FixtureMirrorSource {
    signals: Vec<MirrorSignal>,
}

impl FixtureMirrorSource {
    /// Builds a fixture source reporting no signals at all — the "empty
    /// session" negative control GATE-LL-1 must refuse.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a fixture source from an explicit list of signal ages
    /// (milliseconds).
    #[must_use]
    pub fn from_ages_ms(ages_ms: impl IntoIterator<Item = u64>) -> Self {
        Self {
            signals: ages_ms.into_iter().map(MirrorSignal::new).collect(),
        }
    }

    /// Builds a fixture source reporting `count` signals, all freshly
    /// observed (`age_ms == 0`) — a convenient "healthy, chatty session"
    /// double.
    #[must_use]
    pub fn healthy_with_count(count: usize) -> Self {
        Self::from_ages_ms(std::iter::repeat_n(0_u64, count))
    }
}

impl MirrorSource for FixtureMirrorSource {
    fn poll(&self) -> Vec<MirrorSignal> {
        self.signals.clone()
    }
}

/// Computes the signal density, in events per minute, of `signals` over a
/// `window_ms`-wide sliding window: the count of signals whose `age_ms` is
/// within the window, scaled to a per-minute rate.
///
/// Boundary law: `age_ms == window_ms` is **inside** the window (`<=`, not
/// `<`) — a signal observed exactly at the window edge still counts as
/// present, mirroring this module's "pass" boundary being inclusive (see
/// [`evaluate_density_floor`]); this is a distinct boundary convention from
/// [`crate::topics::classify_age`]'s staleness threshold (which is
/// exclusive), because the two answer different questions ("is this
/// signal recent enough to count" vs "has this frame gone silent too
/// long").
///
/// A `window_ms` of `0` always yields `0.0` (there is no window to count
/// within) rather than dividing by zero.
#[must_use]
pub fn density_per_minute(signals: &[MirrorSignal], window_ms: u64) -> f64 {
    if window_ms == 0 {
        return 0.0;
    }
    let count = signals
        .iter()
        .filter(|signal| signal.age_ms <= window_ms)
        .count();
    let count_per_window = f64::from(u32::try_from(count).unwrap_or(u32::MAX));
    // window_ms is always a small, human-scale duration (seconds-to-minutes)
    // chosen by this module's own constants/tests, never anywhere near
    // u64::MAX, so the precision loss clippy::cast_precision_loss warns
    // about is not reachable in practice at these magnitudes.
    #[allow(clippy::cast_precision_loss)]
    let window_ms_f64 = window_ms as f64;
    count_per_window * (60_000.0 / window_ms_f64)
}

/// A validated GATE-LL-1 signal-density floor: the minimum events/minute a
/// mirrored session must sustain for the gate evaluation to pass.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DensityFloor {
    events_per_minute: f64,
}

impl DensityFloor {
    /// Builds a validated density floor.
    ///
    /// # Errors
    ///
    /// Returns [`MirrorError::InvalidDensityFloor`] if `events_per_minute`
    /// is not finite or is not strictly positive (a floor of `0` or less
    /// would let an empty session pass, violating GATE-LL-1's binding
    /// property).
    pub fn new(events_per_minute: f64) -> Result<Self, MirrorError> {
        if !events_per_minute.is_finite() || events_per_minute <= 0.0 {
            return Err(MirrorError::InvalidDensityFloor(events_per_minute));
        }
        Ok(Self { events_per_minute })
    }

    /// The GATE-LL-1 default floor ([`GATE_LL_1_DEFAULT_FLOOR_PER_MIN`]).
    /// Constructed directly (not via [`Self::new`]) so this function never
    /// needs `unwrap`/`expect` on a constant already known to be finite and
    /// positive; `default_floor_matches_a_validated_constructor_call`
    /// pins the equivalence.
    #[must_use]
    pub fn gate_ll_1_default() -> Self {
        Self {
            events_per_minute: GATE_LL_1_DEFAULT_FLOOR_PER_MIN,
        }
    }

    /// Returns the floor value in events per minute.
    #[must_use]
    pub fn events_per_minute(&self) -> f64 {
        self.events_per_minute
    }
}

/// The outcome of one GATE-LL-1 signal-density-floor evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum DensityGateVerdict {
    /// The mirrored session's signal density met or exceeded the floor.
    Pass,
    /// The mirrored session's signal density fell below the floor — GATE-LL-1
    /// **refuses**. `reason` is a human-readable explanation suitable for
    /// direct inclusion in a receipt or an on-screen refusal message.
    Refuse {
        /// Explanation of the refusal (includes the observed density and
        /// the floor it fell short of).
        reason: String,
    },
}

impl DensityGateVerdict {
    /// Returns `true` for [`DensityGateVerdict::Pass`].
    #[must_use]
    pub fn is_pass(&self) -> bool {
        matches!(self, DensityGateVerdict::Pass)
    }

    /// Returns the refusal reason, or `None` if this verdict passed.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            DensityGateVerdict::Pass => None,
            DensityGateVerdict::Refuse { reason } => Some(reason.as_str()),
        }
    }

    /// Returns the wire-level `lattice.receipt.v1` verdict string this
    /// gate outcome mints a receipt with: `"pass"` or `"blocked"` (a refusal
    /// is a *blocked* action, not a *failed* one — the evaluation never ran
    /// to a failing conclusion, it was refused entry, matching
    /// `ll_core::Verdict::Blocked`'s documented meaning: "the receipted
    /// action was blocked before it could run").
    #[must_use]
    pub fn wire_verdict(&self) -> &'static str {
        if self.is_pass() {
            "pass"
        } else {
            "blocked"
        }
    }
}

/// Evaluates GATE-LL-1's signal-density floor: `density_per_minute >=
/// floor.events_per_minute()` passes (boundary inclusive — exactly at the
/// floor is enough), anything below refuses.
///
/// Because [`DensityFloor::new`] rejects non-positive floors, a
/// `density_per_minute` of `0.0` (the empty-session case) always refuses
/// against any validly constructed floor — "an empty session cannot pass"
/// is therefore a structural consequence of this function plus
/// [`DensityFloor`]'s validation, not a special case handled here.
#[must_use]
pub fn evaluate_density_floor(density_per_minute: f64, floor: &DensityFloor) -> DensityGateVerdict {
    let floor_per_minute = floor.events_per_minute();
    if density_per_minute >= floor_per_minute {
        DensityGateVerdict::Pass
    } else {
        DensityGateVerdict::Refuse {
            reason: format!(
                "signal density {density_per_minute:.3}/min below GATE-LL-1 floor \
                 {floor_per_minute:.3}/min — an empty or too-quiet mirrored session cannot pass"
            ),
        }
    }
}

/// A complete GATE-LL-1 signal-density-floor report: the observed signal
/// count and density, the floor it was checked against, the resulting gate
/// verdict, and the [`FrameState`] the mirror topic should render.
#[derive(Debug, Clone, PartialEq)]
pub struct MirrorReport {
    /// How many signals [`MirrorSource::poll`] returned this cycle.
    pub signal_count: usize,
    /// The sliding window (milliseconds) density was computed over.
    pub window_ms: u64,
    /// The observed signal density, in events per minute.
    pub density_per_minute: f64,
    /// The floor `density_per_minute` was checked against, in events per
    /// minute.
    pub floor_per_minute: f64,
    /// The GATE-LL-1 evaluation outcome.
    pub verdict: DensityGateVerdict,
    /// The [`FrameState`] the `lattice://mirror/stellar-bee` topic should
    /// carry for this report.
    pub frame_state: FrameState,
}

/// Builds a [`MirrorReport`] from a raw signal batch: computes density,
/// evaluates the gate floor, and classifies the topic frame state —
/// [`FrameState::Down`] for a wholly empty session (no signals observed at
/// all — the mirrored session looks absent, not merely quiet),
/// [`FrameState::Degraded`] for a non-empty session whose density still
/// falls below the floor, and [`FrameState::Live`] once the floor is met.
/// [`FrameState::Stale`] is never assigned here — staleness is the topic
/// hub's own freshness classification ([`crate::topics::classify_age`]),
/// applied uniformly to every producer's frames after publish, not
/// something a producer decides for itself.
#[must_use]
pub fn build_report(signals: &[MirrorSignal], window_ms: u64, floor: &DensityFloor) -> MirrorReport {
    let density = density_per_minute(signals, window_ms);
    let verdict = evaluate_density_floor(density, floor);
    let frame_state = if signals.is_empty() {
        FrameState::Down
    } else if verdict.is_pass() {
        FrameState::Live
    } else {
        FrameState::Degraded
    };
    MirrorReport {
        signal_count: signals.len(),
        window_ms,
        density_per_minute: density,
        floor_per_minute: floor.events_per_minute(),
        verdict,
        frame_state,
    }
}

/// Renders `report` as the `lattice://mirror/stellar-bee` topic payload
/// shape: `{signal_count, window_ms, density_per_minute, floor_per_minute,
/// gate_verdict, gate_reason}` (`gate_reason` is JSON `null` on a pass).
#[must_use]
pub fn to_topic_payload(report: &MirrorReport) -> Value {
    json!({
        "signal_count": report.signal_count,
        "window_ms": report.window_ms,
        "density_per_minute": report.density_per_minute,
        "floor_per_minute": report.floor_per_minute,
        "gate_verdict": report.verdict.wire_verdict(),
        "gate_reason": report.verdict.reason(),
    })
}

/// Publishes `report` onto the daemon's [`TopicHub`] under [`MIRROR_TOPIC`].
///
/// This is the only write this module ever performs, and it targets this
/// daemon's own hub — never `stellar-bee` itself. Every other daemon
/// producer (probes, later fibers) feeds the same hub the same way
/// (`crate::hub` module docs); the mirror is simply one more producer of
/// exactly one topic, per the one-helper-one-JSON law.
///
/// # Errors
///
/// Returns [`HubError`] if [`MIRROR_TOPIC`] is somehow unregistered or
/// reserved. Neither is possible given the frozen T1.1 registry (a
/// `mirror_topic_row_is_registered_active_and_matches_the_constant` test
/// pins this), but [`TopicHub::publish`]'s real signature is honored rather
/// than assumed infallible.
pub fn publish_mirror_frame(hub: &TopicHub, report: &MirrorReport) -> Result<u64, HubError> {
    hub.publish(MIRROR_TOPIC, report.frame_state, to_topic_payload(report))
}

/// One evidence entry inside a [`DensityFloorReceipt`] — mirrors
/// `ll_core::Evidence`'s wire shape (`kind`/`value`) field-for-field (see
/// the module-level honesty-ledger note on why this crate does not import
/// `ll-core` directly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DensityFloorEvidence {
    /// The evidence kind (e.g. `"density_per_minute"`).
    pub kind: String,
    /// The evidence value (e.g. a formatted density figure).
    pub value: String,
}

impl DensityFloorEvidence {
    /// Builds a new evidence entry.
    #[must_use]
    pub fn new(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            value: value.into(),
        }
    }

    /// Returns `true` if both `kind` and `value` are non-blank — mirrors
    /// `ll_core::Evidence::is_well_formed`'s rule exactly.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        !self.kind.trim().is_empty() && !self.value.trim().is_empty()
    }
}

/// A local `lattice.receipt.v1`-shaped receipt recording one GATE-LL-1
/// signal-density-floor evaluation (see the module-level honesty-ledger
/// note on why this is a local shape rather than `ll_core::LatticeReceipt`
/// directly).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DensityFloorReceipt {
    /// Always [`DENSITY_FLOOR_RECEIPT_SCHEMA`] (enforced by
    /// [`validate_density_floor_receipt`]).
    pub schema: String,
    /// This receipt's unique identifier.
    pub id: String,
    /// RFC 3339 UTC timestamp of the evaluation.
    pub ts: String,
    /// Who/what performed the evaluation.
    pub actor: String,
    /// Always [`DENSITY_FLOOR_RECEIPT_ACTION`].
    pub action: String,
    /// The permission class the evaluation belongs to (always `"read"` —
    /// evaluating the gate never mutates anything).
    pub permission_class: String,
    /// The evaluation's verdict wire string (`"pass"` or `"blocked"`).
    pub verdict: String,
    /// Evidence backing the verdict.
    pub evidence: Vec<DensityFloorEvidence>,
}

/// Mints a `signal-density-floor` receipt for `report`.
///
/// # Errors
///
/// Returns [`MirrorError::EmptyField`] if `id`, `ts`, or `actor` is blank.
pub fn mint_signal_density_floor_receipt(
    report: &MirrorReport,
    id: impl Into<String>,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<DensityFloorReceipt, MirrorError> {
    let id = id.into();
    let ts = ts.into();
    let actor = actor.into();
    if id.trim().is_empty() {
        return Err(MirrorError::EmptyField("id"));
    }
    if ts.trim().is_empty() {
        return Err(MirrorError::EmptyField("ts"));
    }
    if actor.trim().is_empty() {
        return Err(MirrorError::EmptyField("actor"));
    }
    let signal_count = report.signal_count;
    let window_ms = report.window_ms;
    let density_per_minute = report.density_per_minute;
    let floor_per_minute = report.floor_per_minute;
    let mut evidence = vec![
        DensityFloorEvidence::new("signal_count", signal_count.to_string()),
        DensityFloorEvidence::new("window_ms", window_ms.to_string()),
        DensityFloorEvidence::new("density_per_minute", format!("{density_per_minute:.6}")),
        DensityFloorEvidence::new("floor_per_minute", format!("{floor_per_minute:.6}")),
        DensityFloorEvidence::new("frame_state", report.frame_state.wire_name()),
    ];
    if let Some(reason) = report.verdict.reason() {
        evidence.push(DensityFloorEvidence::new("refusal_reason", reason));
    }
    Ok(DensityFloorReceipt {
        schema: DENSITY_FLOOR_RECEIPT_SCHEMA.to_owned(),
        id,
        ts,
        actor,
        action: DENSITY_FLOOR_RECEIPT_ACTION.to_owned(),
        permission_class: "read".to_owned(),
        verdict: report.verdict.wire_verdict().to_owned(),
        evidence,
    })
}

/// Validates a [`DensityFloorReceipt`]'s required fields and evidence
/// entries against the `lattice.receipt.v1` shape.
///
/// # Errors
///
/// Returns [`MirrorError::SchemaMismatch`] if `schema` is not
/// [`DENSITY_FLOOR_RECEIPT_SCHEMA`], [`MirrorError::EmptyField`] if `id`/
/// `ts`/`actor`/`action` is blank or an evidence entry is malformed,
/// [`MirrorError::InvalidVerdict`] if `verdict` is not one of the five
/// canonical wire strings, or [`MirrorError::InvalidPermissionClass`] if
/// `permission_class` is not one of the six canonical wire strings.
pub fn validate_density_floor_receipt(receipt: &DensityFloorReceipt) -> Result<(), MirrorError> {
    if receipt.schema != DENSITY_FLOOR_RECEIPT_SCHEMA {
        return Err(MirrorError::SchemaMismatch(receipt.schema.clone()));
    }
    if receipt.id.trim().is_empty() {
        return Err(MirrorError::EmptyField("id"));
    }
    if receipt.ts.trim().is_empty() {
        return Err(MirrorError::EmptyField("ts"));
    }
    if receipt.actor.trim().is_empty() {
        return Err(MirrorError::EmptyField("actor"));
    }
    if receipt.action.trim().is_empty() {
        return Err(MirrorError::EmptyField("action"));
    }
    if !VALID_RECEIPT_VERDICTS.contains(&receipt.verdict.as_str()) {
        return Err(MirrorError::InvalidVerdict(receipt.verdict.clone()));
    }
    if !VALID_PERMISSION_CLASSES.contains(&receipt.permission_class.as_str()) {
        return Err(MirrorError::InvalidPermissionClass(receipt.permission_class.clone()));
    }
    for entry in &receipt.evidence {
        if !entry.is_well_formed() {
            return Err(MirrorError::EmptyField("evidence"));
        }
    }
    Ok(())
}

impl DensityFloorReceipt {
    /// Serializes this receipt to pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`MirrorError::JsonSerialize`] if serialization fails.
    pub fn to_json(&self) -> Result<String, MirrorError> {
        serde_json::to_string_pretty(self).map_err(|err| MirrorError::JsonSerialize(err.to_string()))
    }

    /// Parses and validates a receipt from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`MirrorError::JsonParse`] if `json` does not parse as a
    /// well-formed [`DensityFloorReceipt`], or a
    /// [`validate_density_floor_receipt`] error if it parses but fails
    /// validation.
    pub fn from_json(json: &str) -> Result<Self, MirrorError> {
        let receipt: Self = serde_json::from_str(json).map_err(|err| MirrorError::JsonParse(err.to_string()))?;
        validate_density_floor_receipt(&receipt)?;
        Ok(receipt)
    }
}

/// A mirror-module failure: an invalid density floor, a blank/invalid
/// receipt field, or a JSON (de)serialization failure.
#[derive(Debug, Clone, PartialEq)]
pub enum MirrorError {
    /// [`DensityFloor::new`] was given a non-finite or non-positive value.
    InvalidDensityFloor(f64),
    /// A required receipt field (named here) was blank.
    EmptyField(&'static str),
    /// A receipt's `schema` field did not equal
    /// [`DENSITY_FLOOR_RECEIPT_SCHEMA`].
    SchemaMismatch(String),
    /// A receipt's `verdict` field was not one of the five canonical wire
    /// strings.
    InvalidVerdict(String),
    /// A receipt's `permission_class` field was not one of the six
    /// canonical wire strings.
    InvalidPermissionClass(String),
    /// Serializing a receipt to JSON failed.
    JsonSerialize(String),
    /// Parsing a receipt from JSON failed.
    JsonParse(String),
}

impl core::fmt::Display for MirrorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MirrorError::InvalidDensityFloor(value) => {
                write!(f, "invalid GATE-LL-1 density floor: {value} (must be finite and > 0)")
            }
            MirrorError::EmptyField(field) => write!(f, "receipt field '{field}' is blank"),
            MirrorError::SchemaMismatch(found) => {
                write!(f, "expected schema '{DENSITY_FLOOR_RECEIPT_SCHEMA}', found '{found}'")
            }
            MirrorError::InvalidVerdict(found) => write!(f, "invalid verdict '{found}'"),
            MirrorError::InvalidPermissionClass(found) => {
                write!(f, "invalid permission_class '{found}'")
            }
            MirrorError::JsonSerialize(reason) => write!(f, "receipt json serialize failed: {reason}"),
            MirrorError::JsonParse(reason) => write!(f, "receipt json parse failed: {reason}"),
        }
    }
}

impl std::error::Error for MirrorError {}

/// Ties a [`MirrorSource`] to a sliding window and a [`DensityFloor`],
/// producing [`MirrorReport`]s on demand.
///
/// The struct's only data-bearing field is `source: S`, bounded solely by
/// [`MirrorSource`] — there is no field, constructor, or method anywhere on
/// this type that accepts a [`crate::publisher::TerminalSubstrate`] or any
/// other write/control handle, which is what makes "zero control path
/// back" a property of this type's shape rather than a convention callers
/// must remember to honor.
#[derive(Debug, Clone)]
pub struct SessionMirror<S: MirrorSource> {
    source: S,
    window_ms: u64,
    floor: DensityFloor,
}

impl<S: MirrorSource> SessionMirror<S> {
    /// Builds a mirror over `source`, checked against `floor`, using
    /// [`DEFAULT_WINDOW_MS`] until [`Self::with_window_ms`] overrides it.
    #[must_use]
    pub fn new(source: S, floor: DensityFloor) -> Self {
        Self {
            source,
            window_ms: DEFAULT_WINDOW_MS,
            floor,
        }
    }

    /// Overrides the sliding window (milliseconds), returning `self` for
    /// chaining.
    #[must_use]
    pub fn with_window_ms(mut self, window_ms: u64) -> Self {
        self.window_ms = window_ms;
        self
    }

    /// Polls `source` and builds a fresh [`MirrorReport`].
    #[must_use]
    pub fn poll_report(&self) -> MirrorReport {
        let signals = self.source.poll();
        build_report(&signals, self.window_ms, &self.floor)
    }

    /// Returns the sliding window this mirror computes density over.
    #[must_use]
    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// Returns the density floor this mirror checks reports against.
    #[must_use]
    pub fn floor(&self) -> DensityFloor {
        self.floor
    }
}

#[cfg(test)]
mod mirror_density_tests {
    use super::{
        build_report, density_per_minute, evaluate_density_floor, mint_signal_density_floor_receipt,
        publish_mirror_frame, to_topic_payload, validate_density_floor_receipt, DensityFloor,
        DensityFloorReceipt, DensityGateVerdict, FixtureMirrorSource, MirrorError,
        MirrorSignal, MirrorSource, SessionMirror, DENSITY_FLOOR_RECEIPT_ACTION,
        DENSITY_FLOOR_RECEIPT_SCHEMA, DEFAULT_WINDOW_MS, GATE_LL_1_DEFAULT_FLOOR_PER_MIN, MIRROR_TOPIC,
    };
    use crate::hub::TopicHub;
    use crate::topics::{find_topic, FrameState};

    /// Floating-point comparisons in this module compare *computed* rates,
    /// not literal constants a `==`/`assert_eq!` would be safe against —
    /// `clippy::float_cmp` correctly flags exact equality on such values, so
    /// every f64 assertion below goes through this epsilon helper instead.
    fn approx_eq(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    // ── MirrorSignal ────────────────────────────────────────────────────

    #[test]
    fn mirror_signal_new_sets_age_ms() {
        let signal = MirrorSignal::new(42);
        assert_eq!(signal.age_ms, 42);
    }

    #[test]
    fn mirror_signal_equality_is_structural() {
        assert_eq!(MirrorSignal::new(5), MirrorSignal::new(5));
        assert_ne!(MirrorSignal::new(5), MirrorSignal::new(6));
    }

    // ── MirrorSource / FixtureMirrorSource ──────────────────────────────

    #[test]
    fn fixture_empty_source_polls_no_signals() {
        let source = FixtureMirrorSource::empty();
        assert!(source.poll().is_empty());
    }

    #[test]
    fn fixture_from_ages_ms_builds_expected_signals() {
        let source = FixtureMirrorSource::from_ages_ms([0, 1000, 2000]);
        let signals = source.poll();
        assert_eq!(signals.len(), 3);
        assert_eq!(signals[0].age_ms, 0);
        assert_eq!(signals[2].age_ms, 2000);
    }

    #[test]
    fn fixture_healthy_with_count_produces_that_many_fresh_signals() {
        let source = FixtureMirrorSource::healthy_with_count(7);
        let signals = source.poll();
        assert_eq!(signals.len(), 7);
        assert!(signals.iter().all(|signal| signal.age_ms == 0));
    }

    #[test]
    fn fixture_poll_is_idempotent_read_only() {
        // Calling poll() twice must return identical data — reading never
        // mutates the fixture's own state (the essential "read-only"
        // property a real reader must also uphold).
        let source = FixtureMirrorSource::from_ages_ms([10, 20]);
        assert_eq!(source.poll(), source.poll());
    }

    #[test]
    fn mirror_source_trait_object_exposes_only_a_poll_method() {
        // Compile-time-adjacent proof by usage (the same idiom
        // `crate::degrade::ReadOnlyKv` uses): a `dyn MirrorSource` trait
        // object can only be asked to `poll`. If a write/command method
        // ever existed on the trait it would be reachable here too; today
        // this is the only call this line can make.
        let source: Box<dyn MirrorSource> = Box::new(FixtureMirrorSource::empty());
        assert!(source.poll().is_empty());
    }

    #[test]
    fn mirror_source_bound_admits_no_write_capability_type_level() {
        // Type-level proof: `SessionMirror<S>` only ever requires `S:
        // MirrorSource`. This local generic function pins that bound —
        // if `SessionMirror::new` ever additionally required, say,
        // `crate::publisher::TerminalSubstrate` (a write/emit capability)
        // to construct a working mirror, this function's bound would have
        // to grow to name that trait too, and it does not (and per
        // DESIGN_P1.md T1.7 law never will).
        fn assert_bound<T: MirrorSource>(source: T) -> SessionMirror<T> {
            SessionMirror::new(source, DensityFloor::gate_ll_1_default())
        }
        let mirror = assert_bound(FixtureMirrorSource::empty());
        assert!(!mirror.poll_report().verdict.is_pass());
    }

    // ── density_per_minute ───────────────────────────────────────────────

    #[test]
    fn density_per_minute_is_zero_for_no_signals() {
        assert!(approx_eq(density_per_minute(&[], DEFAULT_WINDOW_MS), 0.0));
    }

    #[test]
    fn density_per_minute_at_default_window_equals_raw_count() {
        let signals = vec![MirrorSignal::new(0), MirrorSignal::new(1000), MirrorSignal::new(59_999)];
        assert!(approx_eq(density_per_minute(&signals, DEFAULT_WINDOW_MS), 3.0));
    }

    #[test]
    fn density_per_minute_excludes_signals_older_than_the_window() {
        let signals = vec![MirrorSignal::new(0), MirrorSignal::new(70_000)];
        assert!(approx_eq(density_per_minute(&signals, DEFAULT_WINDOW_MS), 1.0));
    }

    #[test]
    fn density_per_minute_boundary_age_equal_to_window_is_included() {
        let signals = vec![MirrorSignal::new(DEFAULT_WINDOW_MS)];
        assert!(approx_eq(density_per_minute(&signals, DEFAULT_WINDOW_MS), 1.0));
    }

    #[test]
    fn density_per_minute_one_ms_past_the_window_is_excluded() {
        let signals = vec![MirrorSignal::new(DEFAULT_WINDOW_MS + 1)];
        assert!(approx_eq(density_per_minute(&signals, DEFAULT_WINDOW_MS), 0.0));
    }

    #[test]
    fn density_per_minute_scales_a_thirty_second_window_by_two() {
        let signals = vec![MirrorSignal::new(0), MirrorSignal::new(1000)];
        // 2 signals within a 30s window => 4 events/min at the scaled rate.
        assert!(approx_eq(density_per_minute(&signals, 30_000), 4.0));
    }

    #[test]
    fn density_per_minute_zero_window_is_always_zero() {
        let signals = vec![MirrorSignal::new(0), MirrorSignal::new(0)];
        assert!(approx_eq(density_per_minute(&signals, 0), 0.0));
    }

    #[test]
    fn density_per_minute_all_signals_excluded_is_zero() {
        let signals = vec![MirrorSignal::new(100_000), MirrorSignal::new(200_000)];
        assert!(approx_eq(density_per_minute(&signals, DEFAULT_WINDOW_MS), 0.0));
    }

    #[test]
    fn density_per_minute_handles_a_large_signal_batch() {
        let signals = FixtureMirrorSource::healthy_with_count(1000).poll();
        assert!(approx_eq(density_per_minute(&signals, DEFAULT_WINDOW_MS), 1000.0));
    }

    // ── DensityFloor ─────────────────────────────────────────────────────

    #[test]
    fn density_floor_new_accepts_a_positive_value() {
        let floor = DensityFloor::new(5.0).expect("valid floor");
        assert!(approx_eq(floor.events_per_minute(), 5.0));
    }

    #[test]
    fn density_floor_new_rejects_zero() {
        let err = DensityFloor::new(0.0).expect_err("zero floor must be rejected");
        assert_eq!(err, MirrorError::InvalidDensityFloor(0.0));
    }

    #[test]
    fn density_floor_new_rejects_negative() {
        let err = DensityFloor::new(-1.0).expect_err("negative floor must be rejected");
        assert!(matches!(err, MirrorError::InvalidDensityFloor(_)));
    }

    #[test]
    fn density_floor_new_rejects_nan() {
        let err = DensityFloor::new(f64::NAN).expect_err("NaN floor must be rejected");
        assert!(matches!(err, MirrorError::InvalidDensityFloor(_)));
    }

    #[test]
    fn density_floor_new_rejects_infinity() {
        let err = DensityFloor::new(f64::INFINITY).expect_err("infinite floor must be rejected");
        assert!(matches!(err, MirrorError::InvalidDensityFloor(_)));
    }

    #[test]
    fn density_floor_gate_ll_1_default_matches_the_published_constant() {
        let floor = DensityFloor::gate_ll_1_default();
        assert!(approx_eq(floor.events_per_minute(), GATE_LL_1_DEFAULT_FLOOR_PER_MIN));
    }

    #[test]
    fn default_floor_matches_a_validated_constructor_call() {
        // Pins the invariant `gate_ll_1_default` relies on to skip
        // `DensityFloor::new`'s own validation: the published constant IS
        // independently valid input to that constructor.
        let via_new = DensityFloor::new(GATE_LL_1_DEFAULT_FLOOR_PER_MIN).expect("constant is valid");
        let default = DensityFloor::gate_ll_1_default();
        assert!(approx_eq(via_new.events_per_minute(), default.events_per_minute()));
    }

    #[test]
    fn density_floor_is_copy() {
        let floor = DensityFloor::gate_ll_1_default();
        let copy = floor;
        assert!(approx_eq(floor.events_per_minute(), copy.events_per_minute()));
    }

    // ── evaluate_density_floor ───────────────────────────────────────────

    #[test]
    fn evaluate_density_floor_passes_when_density_exceeds_the_floor() {
        let floor = DensityFloor::new(3.0).expect("valid");
        let verdict = evaluate_density_floor(10.0, &floor);
        assert!(verdict.is_pass());
        assert!(verdict.reason().is_none());
    }

    #[test]
    fn evaluate_density_floor_passes_exactly_at_the_boundary() {
        let floor = DensityFloor::new(3.0).expect("valid");
        let verdict = evaluate_density_floor(3.0, &floor);
        assert!(verdict.is_pass(), "boundary is inclusive: >=, not >");
    }

    #[test]
    fn evaluate_density_floor_refuses_just_below_the_boundary() {
        let floor = DensityFloor::new(3.0).expect("valid");
        let verdict = evaluate_density_floor(2.999, &floor);
        assert!(!verdict.is_pass());
    }

    #[test]
    fn evaluate_density_floor_refuses_zero_density_against_any_valid_floor() {
        let floor = DensityFloor::new(0.001).expect("valid, tiny floor");
        let verdict = evaluate_density_floor(0.0, &floor);
        assert!(!verdict.is_pass(), "an empty session cannot pass GATE-LL-1");
    }

    #[test]
    fn evaluate_density_floor_refuse_reason_names_the_density_and_floor() {
        let floor = DensityFloor::new(3.0).expect("valid");
        let verdict = evaluate_density_floor(1.5, &floor);
        let reason = verdict.reason().expect("refused");
        assert!(reason.contains("1.500"));
        assert!(reason.contains("3.000"));
        assert!(reason.contains("GATE-LL-1"));
    }

    #[test]
    fn density_gate_verdict_wire_verdict_is_pass_or_blocked() {
        assert_eq!(DensityGateVerdict::Pass.wire_verdict(), "pass");
        let refuse = DensityGateVerdict::Refuse {
            reason: "x".to_owned(),
        };
        assert_eq!(refuse.wire_verdict(), "blocked");
    }

    #[test]
    fn density_gate_verdict_equality_is_structural() {
        assert_eq!(DensityGateVerdict::Pass, DensityGateVerdict::Pass);
        let a = DensityGateVerdict::Refuse { reason: "x".to_owned() };
        let b = DensityGateVerdict::Refuse { reason: "x".to_owned() };
        assert_eq!(a, b);
    }

    // ── build_report / MirrorReport ──────────────────────────────────────

    #[test]
    fn build_report_empty_session_is_down_and_refuses() {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        assert_eq!(report.signal_count, 0);
        assert_eq!(report.frame_state, FrameState::Down);
        assert!(!report.verdict.is_pass(), "an empty session cannot pass");
    }

    #[test]
    fn build_report_below_floor_but_nonempty_is_degraded() {
        let floor = DensityFloor::new(10.0).expect("valid");
        let signals = vec![MirrorSignal::new(0)];
        let report = build_report(&signals, DEFAULT_WINDOW_MS, &floor);
        assert_eq!(report.signal_count, 1);
        assert_eq!(report.frame_state, FrameState::Degraded);
        assert!(!report.verdict.is_pass());
    }

    #[test]
    fn build_report_above_floor_is_live_and_passes() {
        let floor = DensityFloor::new(3.0).expect("valid");
        let signals = FixtureMirrorSource::healthy_with_count(5).poll();
        let report = build_report(&signals, DEFAULT_WINDOW_MS, &floor);
        assert_eq!(report.frame_state, FrameState::Live);
        assert!(report.verdict.is_pass());
    }

    #[test]
    fn build_report_carries_the_window_and_floor_it_was_computed_with() {
        let floor = DensityFloor::new(7.0).expect("valid");
        let signals = FixtureMirrorSource::healthy_with_count(2).poll();
        let report = build_report(&signals, 30_000, &floor);
        assert_eq!(report.window_ms, 30_000);
        assert!(approx_eq(report.floor_per_minute, 7.0));
    }

    #[test]
    fn build_report_nonempty_but_zero_window_is_degraded_not_down() {
        // Non-empty session, but a zero window means density collapses to
        // 0.0 by construction — distinct from the wholly-empty case: the
        // session IS observably present (signal_count > 0), it just has no
        // window to measure within, so this is Degraded, not Down.
        let floor = DensityFloor::gate_ll_1_default();
        let signals = vec![MirrorSignal::new(0)];
        let report = build_report(&signals, 0, &floor);
        assert_eq!(report.signal_count, 1);
        assert_eq!(report.frame_state, FrameState::Degraded);
    }

    // ── to_topic_payload ─────────────────────────────────────────────────

    #[test]
    fn to_topic_payload_contains_every_expected_key() {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&FixtureMirrorSource::healthy_with_count(5).poll(), DEFAULT_WINDOW_MS, &floor);
        let payload = to_topic_payload(&report);
        let object = payload.as_object().expect("object payload");
        for key in ["signal_count", "window_ms", "density_per_minute", "floor_per_minute", "gate_verdict", "gate_reason"] {
            assert!(object.contains_key(key), "missing key '{key}'");
        }
    }

    #[test]
    fn to_topic_payload_gate_reason_is_null_on_pass() {
        let floor = DensityFloor::new(1.0).expect("valid");
        let report = build_report(&FixtureMirrorSource::healthy_with_count(5).poll(), DEFAULT_WINDOW_MS, &floor);
        let payload = to_topic_payload(&report);
        assert_eq!(payload["gate_reason"], serde_json::Value::Null);
        assert_eq!(payload["gate_verdict"], "pass");
    }

    #[test]
    fn to_topic_payload_gate_reason_is_a_string_on_refuse() {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        let payload = to_topic_payload(&report);
        assert!(payload["gate_reason"].is_string());
        assert_eq!(payload["gate_verdict"], "blocked");
    }

    #[test]
    fn to_topic_payload_signal_count_matches_report() {
        let floor = DensityFloor::gate_ll_1_default();
        let signals = FixtureMirrorSource::healthy_with_count(4).poll();
        let report = build_report(&signals, DEFAULT_WINDOW_MS, &floor);
        let payload = to_topic_payload(&report);
        assert_eq!(payload["signal_count"], 4);
    }

    // ── publish_mirror_frame / TopicHub integration ─────────────────────

    #[test]
    fn mirror_topic_row_is_registered_active_and_matches_the_constant() {
        let spec = find_topic(MIRROR_TOPIC).expect("registered");
        assert_eq!(spec.name, MIRROR_TOPIC);
        assert!(!spec.reserved);
        assert_eq!(spec.minted_by, "T1.7");
    }

    #[test]
    fn publish_mirror_frame_lands_on_the_hub_under_the_mirror_topic() {
        let hub = TopicHub::new();
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&FixtureMirrorSource::healthy_with_count(5).poll(), DEFAULT_WINDOW_MS, &floor);
        publish_mirror_frame(&hub, &report).expect("publishes");
        let frame = hub.latest(MIRROR_TOPIC).expect("frame present");
        assert_eq!(frame.topic, MIRROR_TOPIC);
        assert_eq!(frame.state, FrameState::Live);
    }

    #[test]
    fn publish_mirror_frame_carries_degraded_state_through_the_hub() {
        let hub = TopicHub::new();
        let floor = DensityFloor::new(1000.0).expect("valid, high floor");
        let report = build_report(&[MirrorSignal::new(0)], DEFAULT_WINDOW_MS, &floor);
        publish_mirror_frame(&hub, &report).expect("publishes");
        let frame = hub.latest(MIRROR_TOPIC).expect("frame present");
        assert_eq!(frame.state, FrameState::Degraded);
    }

    #[test]
    fn publish_mirror_frame_carries_down_state_for_an_empty_session() {
        let hub = TopicHub::new();
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        publish_mirror_frame(&hub, &report).expect("publishes");
        let frame = hub.latest(MIRROR_TOPIC).expect("frame present");
        assert_eq!(frame.state, FrameState::Down);
    }

    #[test]
    fn publish_mirror_frame_sequence_increments_across_publishes() {
        let hub = TopicHub::new();
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&FixtureMirrorSource::healthy_with_count(5).poll(), DEFAULT_WINDOW_MS, &floor);
        let first = publish_mirror_frame(&hub, &report).expect("first publish");
        let second = publish_mirror_frame(&hub, &report).expect("second publish");
        assert_eq!(first, 1);
        assert_eq!(second, 2);
    }

    #[test]
    fn publish_mirror_frame_payload_round_trips_the_signal_count() {
        let hub = TopicHub::new();
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&FixtureMirrorSource::healthy_with_count(9).poll(), DEFAULT_WINDOW_MS, &floor);
        publish_mirror_frame(&hub, &report).expect("publishes");
        let frame = hub.latest(MIRROR_TOPIC).expect("frame present");
        // `TopicHub::latest` returns the raw `TopicFrame`, whose `payload`
        // field IS the topic payload this module published (the `{state,
        // age_ms, data}` nesting only happens inside `TopicFrame::to_event`,
        // which nothing in this path calls) — so the published shape is
        // reachable directly, not under a `data` sub-key.
        assert_eq!(frame.payload["signal_count"], 9);
    }

    // ── SessionMirror ────────────────────────────────────────────────────

    #[test]
    fn session_mirror_new_defaults_to_the_default_window() {
        let mirror = SessionMirror::new(FixtureMirrorSource::empty(), DensityFloor::gate_ll_1_default());
        assert_eq!(mirror.window_ms(), DEFAULT_WINDOW_MS);
    }

    #[test]
    fn session_mirror_with_window_ms_overrides_the_window() {
        let mirror = SessionMirror::new(FixtureMirrorSource::empty(), DensityFloor::gate_ll_1_default())
            .with_window_ms(15_000);
        assert_eq!(mirror.window_ms(), 15_000);
    }

    #[test]
    fn session_mirror_floor_accessor_reflects_construction() {
        let floor = DensityFloor::new(9.0).expect("valid");
        let mirror = SessionMirror::new(FixtureMirrorSource::empty(), floor);
        assert!(approx_eq(mirror.floor().events_per_minute(), 9.0));
    }

    #[test]
    fn session_mirror_poll_report_end_to_end_healthy_source_passes() {
        let mirror = SessionMirror::new(
            FixtureMirrorSource::healthy_with_count(10),
            DensityFloor::new(3.0).expect("valid"),
        );
        let report = mirror.poll_report();
        assert!(report.verdict.is_pass());
        assert_eq!(report.frame_state, FrameState::Live);
    }

    #[test]
    fn session_mirror_poll_report_end_to_end_empty_source_refuses() {
        let mirror = SessionMirror::new(FixtureMirrorSource::empty(), DensityFloor::gate_ll_1_default());
        let report = mirror.poll_report();
        assert!(!report.verdict.is_pass());
        assert_eq!(report.frame_state, FrameState::Down);
        assert_eq!(report.signal_count, 0);
    }

    #[test]
    fn session_mirror_poll_report_uses_the_overridden_window() {
        // Two signals at ages 0 and 20_000ms: at the default 60s window
        // both count (density 2/min); at a 10s window only the fresher one
        // counts (density 6/min at the scaled rate) — this pins that
        // `with_window_ms` actually changes what `poll_report` computes.
        let source = FixtureMirrorSource::from_ages_ms([0, 20_000]);
        let mirror = SessionMirror::new(source, DensityFloor::new(1.0).expect("valid")).with_window_ms(10_000);
        let report = mirror.poll_report();
        assert!(approx_eq(report.density_per_minute, 6.0));
    }

    // ── DensityFloorEvidence ─────────────────────────────────────────────

    #[test]
    fn density_floor_evidence_new_sets_kind_and_value() {
        let evidence = crate::mirror::DensityFloorEvidence::new("kind", "value");
        assert_eq!(evidence.kind, "kind");
        assert_eq!(evidence.value, "value");
    }

    #[test]
    fn density_floor_evidence_is_well_formed_true_for_populated_fields() {
        assert!(crate::mirror::DensityFloorEvidence::new("k", "v").is_well_formed());
    }

    #[test]
    fn density_floor_evidence_is_well_formed_false_for_blank_kind() {
        assert!(!crate::mirror::DensityFloorEvidence::new("   ", "v").is_well_formed());
    }

    #[test]
    fn density_floor_evidence_is_well_formed_false_for_blank_value() {
        assert!(!crate::mirror::DensityFloorEvidence::new("k", "").is_well_formed());
    }

    // ── mint_signal_density_floor_receipt ───────────────────────────────

    fn sample_pass_receipt() -> DensityFloorReceipt {
        let floor = DensityFloor::new(3.0).expect("valid");
        let report = build_report(&FixtureMirrorSource::healthy_with_count(10).poll(), DEFAULT_WINDOW_MS, &floor);
        mint_signal_density_floor_receipt(&report, "receipt-1", "2026-07-06T00:00:00Z", "ll-daemon::mirror")
            .expect("mints")
    }

    fn sample_refuse_receipt() -> DensityFloorReceipt {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        mint_signal_density_floor_receipt(&report, "receipt-2", "2026-07-06T00:00:01Z", "ll-daemon::mirror")
            .expect("mints")
    }

    #[test]
    fn mint_receipt_sets_the_schema_constant() {
        assert_eq!(sample_pass_receipt().schema, DENSITY_FLOOR_RECEIPT_SCHEMA);
    }

    #[test]
    fn mint_receipt_sets_the_action_constant() {
        assert_eq!(sample_pass_receipt().action, DENSITY_FLOOR_RECEIPT_ACTION);
    }

    #[test]
    fn mint_receipt_permission_class_is_always_read() {
        assert_eq!(sample_pass_receipt().permission_class, "read");
        assert_eq!(sample_refuse_receipt().permission_class, "read");
    }

    #[test]
    fn mint_receipt_verdict_is_pass_for_a_passing_report() {
        assert_eq!(sample_pass_receipt().verdict, "pass");
    }

    #[test]
    fn mint_receipt_verdict_is_blocked_for_a_refused_report() {
        assert_eq!(sample_refuse_receipt().verdict, "blocked");
    }

    #[test]
    fn mint_receipt_evidence_includes_the_core_density_facts() {
        let receipt = sample_pass_receipt();
        let kinds: Vec<&str> = receipt.evidence.iter().map(|e| e.kind.as_str()).collect();
        for expected in ["signal_count", "window_ms", "density_per_minute", "floor_per_minute", "frame_state"] {
            assert!(kinds.contains(&expected), "missing evidence kind '{expected}'");
        }
    }

    #[test]
    fn mint_receipt_evidence_includes_refusal_reason_only_when_refused() {
        assert!(sample_refuse_receipt().evidence.iter().any(|e| e.kind == "refusal_reason"));
        assert!(!sample_pass_receipt().evidence.iter().any(|e| e.kind == "refusal_reason"));
    }

    #[test]
    fn mint_receipt_rejects_blank_id() {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        let err = mint_signal_density_floor_receipt(&report, "  ", "2026-07-06T00:00:00Z", "actor")
            .expect_err("blank id must be rejected");
        assert_eq!(err, MirrorError::EmptyField("id"));
    }

    #[test]
    fn mint_receipt_rejects_blank_ts() {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        let err = mint_signal_density_floor_receipt(&report, "receipt-1", "", "actor")
            .expect_err("blank ts must be rejected");
        assert_eq!(err, MirrorError::EmptyField("ts"));
    }

    #[test]
    fn mint_receipt_rejects_blank_actor() {
        let floor = DensityFloor::gate_ll_1_default();
        let report = build_report(&[], DEFAULT_WINDOW_MS, &floor);
        let err = mint_signal_density_floor_receipt(&report, "receipt-1", "2026-07-06T00:00:00Z", "")
            .expect_err("blank actor must be rejected");
        assert_eq!(err, MirrorError::EmptyField("actor"));
    }

    // ── validate_density_floor_receipt ──────────────────────────────────

    #[test]
    fn validate_receipt_passes_for_a_well_formed_receipt() {
        assert!(validate_density_floor_receipt(&sample_pass_receipt()).is_ok());
        assert!(validate_density_floor_receipt(&sample_refuse_receipt()).is_ok());
    }

    #[test]
    fn validate_receipt_rejects_tampered_schema() {
        let mut receipt = sample_pass_receipt();
        receipt.schema = "fable.receipt.v1".to_owned();
        let err = validate_density_floor_receipt(&receipt).expect_err("must fail");
        assert_eq!(err, MirrorError::SchemaMismatch("fable.receipt.v1".to_owned()));
    }

    #[test]
    fn validate_receipt_rejects_blank_id() {
        let mut receipt = sample_pass_receipt();
        receipt.id = String::new();
        assert_eq!(validate_density_floor_receipt(&receipt), Err(MirrorError::EmptyField("id")));
    }

    #[test]
    fn validate_receipt_rejects_blank_action() {
        let mut receipt = sample_pass_receipt();
        receipt.action = "   ".to_owned();
        assert_eq!(validate_density_floor_receipt(&receipt), Err(MirrorError::EmptyField("action")));
    }

    #[test]
    fn validate_receipt_rejects_unknown_verdict() {
        let mut receipt = sample_pass_receipt();
        receipt.verdict = "maybe".to_owned();
        let err = validate_density_floor_receipt(&receipt).expect_err("must fail");
        assert_eq!(err, MirrorError::InvalidVerdict("maybe".to_owned()));
    }

    #[test]
    fn validate_receipt_rejects_unknown_permission_class() {
        let mut receipt = sample_pass_receipt();
        receipt.permission_class = "root".to_owned();
        let err = validate_density_floor_receipt(&receipt).expect_err("must fail");
        assert_eq!(err, MirrorError::InvalidPermissionClass("root".to_owned()));
    }

    #[test]
    fn validate_receipt_rejects_malformed_evidence_entry() {
        let mut receipt = sample_pass_receipt();
        receipt.evidence.push(crate::mirror::DensityFloorEvidence::new("", "value"));
        let err = validate_density_floor_receipt(&receipt).expect_err("must fail");
        assert_eq!(err, MirrorError::EmptyField("evidence"));
    }

    // ── to_json / from_json ─────────────────────────────────────────────

    #[test]
    fn receipt_to_json_then_from_json_round_trips_a_pass_receipt() {
        let receipt = sample_pass_receipt();
        let json = receipt.to_json().expect("serializes");
        let back = DensityFloorReceipt::from_json(&json).expect("deserializes");
        assert_eq!(back, receipt);
    }

    #[test]
    fn receipt_to_json_then_from_json_round_trips_a_refuse_receipt() {
        let receipt = sample_refuse_receipt();
        let json = receipt.to_json().expect("serializes");
        let back = DensityFloorReceipt::from_json(&json).expect("deserializes");
        assert_eq!(back, receipt);
    }

    #[test]
    fn receipt_from_json_rejects_malformed_json() {
        let err = DensityFloorReceipt::from_json("{not valid json").expect_err("must fail");
        assert!(matches!(err, MirrorError::JsonParse(_)));
    }

    #[test]
    fn receipt_from_json_rejects_a_receipt_that_fails_validation() {
        let mut receipt = sample_pass_receipt();
        receipt.schema = "wrong".to_owned();
        let json = serde_json::to_string(&receipt).expect("serializes even though invalid");
        let err = DensityFloorReceipt::from_json(&json).expect_err("must fail validation");
        assert!(matches!(err, MirrorError::SchemaMismatch(_)));
    }

    // ── MirrorError ──────────────────────────────────────────────────────

    #[test]
    fn mirror_error_display_messages_are_stable() {
        assert_eq!(
            MirrorError::EmptyField("id").to_string(),
            "receipt field 'id' is blank"
        );
        assert_eq!(
            MirrorError::InvalidVerdict("x".to_owned()).to_string(),
            "invalid verdict 'x'"
        );
        assert_eq!(
            MirrorError::InvalidPermissionClass("x".to_owned()).to_string(),
            "invalid permission_class 'x'"
        );
        assert_eq!(
            MirrorError::SchemaMismatch("x".to_owned()).to_string(),
            format!("expected schema '{DENSITY_FLOOR_RECEIPT_SCHEMA}', found 'x'")
        );
        assert_eq!(
            MirrorError::JsonSerialize("x".to_owned()).to_string(),
            "receipt json serialize failed: x"
        );
        assert_eq!(
            MirrorError::JsonParse("x".to_owned()).to_string(),
            "receipt json parse failed: x"
        );
        assert!(MirrorError::InvalidDensityFloor(0.0).to_string().contains("invalid GATE-LL-1 density floor"));
    }
}
