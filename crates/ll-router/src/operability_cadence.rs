//! `ll-router::operability_cadence` — T7.5 (R-18/NA-8/C1,
//! `PLAN_loomlattice-habitat_20260705.md` T7.5,
//! `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2 P7-1, GATE-LL-7): the
//! operability-eval "pulse" — the na-gap-analyst's NA-8 finding was that the
//! headline operability claim is proven **once**, at P7, against a moving
//! surface (CLI drift, manual drift, model-population drift), then silently
//! decays after the seal. This module lands the three convergent
//! remediations R-18 names, together:
//!
//! 1. **Cadence-as-data** ([`CadenceSchedule`]/[`check_cadence`]): "is an
//!    eval run due" is a value computed from a schedule, an injected clock,
//!    and the last run's timestamp — never a once-at-build-time snapshot.
//! 2. **Manual↔schema parity** ([`SchemaSource`]/[`check_manual_schema_parity`]):
//!    every noun the machine-readable CLI schema (`lattice agent schema`,
//!    T7.4) reports must still be documented in `docs/agent-guide.md`'s
//!    prose — catches manual drift the moment the CLI surface outgrows it.
//! 3. **Newest-model-family slot** ([`newest_model_family`]/
//!    [`validate_newest_model_family_slot`]): the model registry must carry
//!    an entry for whichever [`crate::registry::ProviderFamily`] this build
//!    tracks as newest — catches model-population drift.
//!
//! # The tick-clock scar, applied here (load-bearing law)
//!
//! [`check_cadence`] takes `Option<&dyn CadenceClock>`, and **absent clock
//! => fail-safe: nothing is ever due** ([`CadenceOutcome::NoClock`]). This is
//! the exact same law `ll_loom::capsule_decay::Clock`'s own module docs
//! establish (itself named after the `injection.db causal_chain` incident
//! this workspace carries scar tissue for — a per-tick counter mistaken for
//! a real-session clock, so a staleness policy "resolved" active work using
//! fabricated elapsed time). A missing or synthetic time source must never
//! be silently treated as elapsed real time; this module's cadence check
//! honors that exactly, one crate over.
//!
//! # `SchemaSource`: a trait here, live wiring at a later CLI layer
//!
//! `ll-router` cannot depend on `ll-cli` (this crate's own `Cargo.toml`
//! shows the dependency edge runs the other way — `ll-cli` depends on
//! `ll-router`, never the reverse), so this module cannot call
//! `ll_cli::cmd::agent`'s real, introspected `lattice agent schema` grammar
//! directly. Mirroring [`crate::evals::TranscriptSource`],
//! [`crate::adapter::ProviderAdapter`], and [`crate::route::CounselSource`]'s
//! own "trait plus a hermetic fixture here, no live transport in this
//! crate" idiom, [`SchemaSource`] is that seam: this module supplies the
//! parity-checking engine and [`FixedSchemaNouns`], the fixture every test
//! below drives; a later CLI-layer caller composes a real implementation
//! reading `lattice agent schema`'s own noun list.
//!
//! # Receipts: one writer, never a bare bool (GATE-LL-7)
//!
//! [`mint_cadence_receipt`] mints ONLY through [`ll_core::ReceiptChain`]
//! (this workspace's one-writer receipt seam), following the exact
//! `build_*`/`mint_*` split [`crate::receipt::mint_route_receipt`] and
//! [`crate::evals::mint_eval_run_receipt`] already establish in this crate:
//! a due run mints `Pass`, a not-yet-due run mints `Skipped`, and the
//! tick-clock-scar fail-safe degrade mints `Blocked` — an honest halt still
//! gets a receipt, never a fabricated success and never a silent no-op.

use std::collections::BTreeSet;

use ll_core::{AppendOutcome, CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use thiserror::Error;

use crate::evals::extract_lattice_nouns;
use crate::registry::{ModelRegistry, ProviderFamily};

/// Errors this module's fallible constructors/validators return. Deliberately
/// distinct from [`ll_core::CoreError`] — the receipt-minting functions
/// below return [`CoreError`] directly (the same convention
/// [`crate::receipt::build_route_receipt`]/[`crate::evals::build_eval_run_receipt`]
/// already establish), so this enum only ever covers this module's own two
/// independent validators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CadenceError {
    /// A [`CadenceSchedule`] was built with a zero-millisecond interval — a
    /// schedule that is always instantly due again is not a cadence at all,
    /// so this is rejected at construction rather than silently spinning
    /// forever.
    #[error("cadence interval_ms must be greater than zero")]
    ZeroInterval,
    /// [`validate_newest_model_family_slot`] found no
    /// [`crate::registry::ModelEntry`] in the registry for
    /// [`newest_model_family`] — NA-8's model-population-drift guard: the
    /// eval matrix's slot for the newest tracked provider family is
    /// unfilled.
    #[error(
        "model registry carries no entry for the newest model family '{family}' (NA-8: the \
         eval matrix's newest-model-family slot is unfilled)"
    )]
    MissingNewestFamilySlot {
        /// The provider family with no matching registry entry.
        family: ProviderFamily,
    },
}

// ---- Cadence clock + schedule (the tick-clock scar, applied here) --------

/// The injected wall-clock seam this module's cadence scheduling consults —
/// numeric epoch-millisecond time, mirroring `ll_loom::capsule_decay::Clock`
/// (the same "the daemon/CLI layer owns the real wall clock, this crate
/// only ever compares two readings' deltas" boundary law that trait's own
/// docs establish), and deliberately distinct from
/// [`crate::advisory::AdvisoryClock`]'s RFC 3339 string (a receipt-timestamp
/// concern, not a schedule-math one). See the module docs' "tick-clock
/// scar" section for why `Option<&dyn CadenceClock>` — never an assumed
/// clock — is the shape every caller in this module uses.
pub trait CadenceClock {
    /// Returns the current wall-clock time in milliseconds since the Unix
    /// epoch (or any consistent, monotonically-nondecreasing origin the
    /// real implementation uses — this trait only compares two readings'
    /// deltas, never interprets the epoch itself).
    fn now_ms(&self) -> u64;
}

/// A fixed-answer [`CadenceClock`] fixture, for hermetic, deterministic
/// tests. No production implementation ships in this crate (see the
/// trait's own docs); a later daemon/CLI-layer caller composes a real one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedCadenceClock(u64);

impl FixedCadenceClock {
    /// Builds a clock that always reports `now_ms` verbatim.
    #[must_use]
    pub fn new(now_ms: u64) -> Self {
        Self(now_ms)
    }
}

impl CadenceClock for FixedCadenceClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

/// A cadence schedule, expressed **as data** (R-18/NA-8): a fixed
/// millisecond interval between operability-eval runs, so "when should this
/// run again" is a value [`check_cadence`] computes from (`Self`, an
/// injected [`CadenceClock`], and the last run's timestamp) rather than a
/// once-at-P7 snapshot decision baked into a single receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CadenceSchedule {
    interval_ms: u64,
}

impl CadenceSchedule {
    /// Builds a new cadence schedule.
    ///
    /// # Errors
    ///
    /// Returns [`CadenceError::ZeroInterval`] if `interval_ms` is zero.
    pub fn new(interval_ms: u64) -> Result<Self, CadenceError> {
        if interval_ms == 0 {
            return Err(CadenceError::ZeroInterval);
        }
        Ok(Self { interval_ms })
    }

    /// Returns this schedule's interval, in milliseconds.
    #[must_use]
    pub fn interval_ms(self) -> u64 {
        self.interval_ms
    }
}

/// The outcome of one [`check_cadence`] call: never a fabricated "due" — see
/// [`Self::NoClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadenceOutcome {
    /// A run is due now.
    Due,
    /// A run is not yet due.
    NotDue {
        /// The epoch-millisecond timestamp at which this schedule next
        /// becomes due.
        next_due_ms: u64,
    },
    /// No [`CadenceClock`] was supplied — the tick-clock-scar fail-safe:
    /// this outcome is never [`Self::Due`], regardless of what `last_run_ms`
    /// was passed to [`check_cadence`].
    NoClock,
}

impl CadenceOutcome {
    /// Returns `true` only for [`Self::Due`].
    #[must_use]
    pub fn is_due(self) -> bool {
        matches!(self, Self::Due)
    }
}

/// Checks whether an operability-eval run is due under `schedule`, given
/// `clock` (the injected wall clock; `None` is always a legitimate input —
/// see the tick-clock-scar law on [`CadenceClock`]) and `last_run_ms` (the
/// epoch-millisecond timestamp of the last completed run, or `None` if this
/// schedule has never run before — which is always immediately
/// [`CadenceOutcome::Due`]: an honest first-run baseline, not a fabricated
/// staleness claim). Uses saturating arithmetic throughout, so neither an
/// extreme `interval_ms`/`last_run_ms` nor a `clock` reading that runs
/// *before* `last_run_ms` (a rollback/confused clock) can overflow or
/// manufacture a spurious [`CadenceOutcome::Due`].
#[must_use]
pub fn check_cadence(schedule: CadenceSchedule, clock: Option<&dyn CadenceClock>, last_run_ms: Option<u64>) -> CadenceOutcome {
    let Some(clock) = clock else {
        // TICK-CLOCK SCAR: absent clock => fail-safe, nothing is ever due.
        return CadenceOutcome::NoClock;
    };
    let Some(last_run_ms) = last_run_ms else {
        return CadenceOutcome::Due;
    };
    let next_due_ms = last_run_ms.saturating_add(schedule.interval_ms());
    if clock.now_ms() >= next_due_ms {
        CadenceOutcome::Due
    } else {
        CadenceOutcome::NotDue { next_due_ms }
    }
}

// ---- Receipts: one writer, never a bare bool (GATE-LL-7) -------------------

/// The `action` every receipt [`build_cadence_receipt`]/[`mint_cadence_receipt`]
/// mint records — the "operability-cadence receipt" GATE-LL-7 names.
pub const CADENCE_RECEIPT_ACTION: &str = "router.operability_cadence.check";

fn verdict_for(outcome: CadenceOutcome) -> Verdict {
    match outcome {
        CadenceOutcome::Due => Verdict::Pass,
        CadenceOutcome::NotDue { .. } => Verdict::Skipped,
        CadenceOutcome::NoClock => Verdict::Blocked,
    }
}

fn evidence_for(schedule: CadenceSchedule, outcome: CadenceOutcome) -> Vec<Evidence> {
    let mut evidence = vec![
        Evidence::new("interval_ms", schedule.interval_ms().to_string()),
        Evidence::new("due", outcome.is_due().to_string()),
    ];
    match outcome {
        CadenceOutcome::Due | CadenceOutcome::NoClock => {}
        CadenceOutcome::NotDue { next_due_ms } => evidence.push(Evidence::new("next_due_ms", next_due_ms.to_string())),
    }
    if matches!(outcome, CadenceOutcome::NoClock) {
        evidence.push(Evidence::new("reason", "no_clock"));
    }
    evidence
}

/// Builds (without appending) the `lattice.receipt.v1` receipt for one
/// [`check_cadence`] outcome: `Pass` when a run is due, `Skipped` when a run
/// is scheduled but not yet due, or `Blocked` for the tick-clock-scar
/// fail-safe [`CadenceOutcome::NoClock`] degrade — the same "an honest halt
/// still gets a receipt" law [`crate::receipt::build_route_receipt`] and
/// [`crate::evals::build_eval_run_receipt`] already establish.
///
/// # Errors
///
/// Returns [`CoreError`] if the underlying [`LatticeReceipt::new`] call
/// rejects the built fields (e.g. `id`/`ts`/`actor` invalid).
pub fn build_cadence_receipt(
    schedule: CadenceSchedule,
    outcome: CadenceOutcome,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<LatticeReceipt, CoreError> {
    let evidence = evidence_for(schedule, outcome);
    LatticeReceipt::new(id, ts, actor, CADENCE_RECEIPT_ACTION, PermissionClass::Read, verdict_for(outcome), evidence)
}

/// Mints and appends one [`check_cadence`] outcome's receipt onto `chain` —
/// the ONLY writer this module ever appends through.
///
/// # Errors
///
/// Returns [`CoreError`] if [`build_cadence_receipt`] fails, or if
/// [`ReceiptChain::append`] rejects the built receipt.
pub fn mint_cadence_receipt(
    chain: &mut ReceiptChain,
    schedule: CadenceSchedule,
    outcome: CadenceOutcome,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<AppendOutcome, CoreError> {
    let receipt = build_cadence_receipt(schedule, outcome, id, ts, actor)?;
    chain.append(receipt)
}

// ---- Manual <-> schema parity (NA-8) ---------------------------------------

/// The injected schema-noun-source seam (NA-8's "manual↔schema parity"
/// remediation): a caller supplies the set of noun names the
/// machine-readable CLI schema (`lattice agent schema`, T7.4,
/// `ll_cli::cmd::agent`) currently reports. See the module docs'
/// "`SchemaSource`" section for why this crate defines only the trait plus
/// a hermetic fixture, never a live introspection call.
pub trait SchemaSource {
    /// Returns every noun name the schema currently reports, in any order.
    fn schema_nouns(&self) -> BTreeSet<String>;
}

/// A fixed-answer [`SchemaSource`] fixture, for hermetic, deterministic
/// tests. No production implementation ships in this crate (see the
/// trait's own docs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixedSchemaNouns(BTreeSet<String>);

impl FixedSchemaNouns {
    /// Builds a fixture reporting exactly `nouns` (duplicates collapse, per
    /// [`BTreeSet`]'s own semantics).
    #[must_use]
    pub fn new<I, S>(nouns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(nouns.into_iter().map(Into::into).collect())
    }
}

impl SchemaSource for FixedSchemaNouns {
    fn schema_nouns(&self) -> BTreeSet<String> {
        self.0.clone()
    }
}

/// One [`check_manual_schema_parity`] result: which nouns are documented in
/// the manual's prose (via `lattice <noun>` mentions,
/// [`crate::evals::extract_lattice_nouns`]) but absent from the schema, and
/// vice versa.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParityReport {
    /// Nouns the schema reports that no `lattice <noun>` mention in the
    /// manual documents — real drift the manual has not kept up with
    /// (NA-8). Drives [`Self::is_parity`].
    pub schema_only: BTreeSet<String>,
    /// Nouns the manual mentions via `lattice <noun>` that the schema does
    /// not report — informational only; never affects [`Self::is_parity`]
    /// (a manual may legitimately narrate more than the schema introspects,
    /// e.g. a still-private verb).
    pub manual_only: BTreeSet<String>,
}

impl ParityReport {
    /// Returns `true` only if [`Self::schema_only`] is empty — every noun
    /// the schema reports is documented somewhere in the manual.
    #[must_use]
    pub fn is_parity(&self) -> bool {
        self.schema_only.is_empty()
    }
}

/// Checks manual↔schema parity (R-18/NA-8/C1): every noun `schema` reports
/// must appear as a `lattice <noun>` mention somewhere in `manual_text`
/// (`docs/agent-guide.md`'s own prose, via
/// [`crate::evals::extract_lattice_nouns`]'s already-established permissive
/// scanner) — otherwise the manual has drifted behind the live CLI surface.
#[must_use]
pub fn check_manual_schema_parity(manual_text: &str, schema: &dyn SchemaSource) -> ParityReport {
    let documented = extract_lattice_nouns(manual_text);
    let schema_nouns = schema.schema_nouns();
    let schema_only = schema_nouns.difference(&documented).cloned().collect();
    let manual_only = documented.difference(&schema_nouns).cloned().collect();
    ParityReport { schema_only, manual_only }
}

// ---- Newest-model-family slot (NA-8) ---------------------------------------

/// Returns the [`ProviderFamily`] this build's eval matrix designates as
/// "newest" — structurally, the last-declared entry of
/// [`ProviderFamily::ALL`] (NA-8: as this enum gains a variant over time —
/// model-population drift — this function tracks the addition
/// automatically; no second place needs a manual update to stay in sync).
#[must_use]
pub fn newest_model_family() -> ProviderFamily {
    let [.., last] = ProviderFamily::ALL;
    last
}

/// Validates that `registry` carries at least one
/// [`crate::registry::ModelEntry`] for [`newest_model_family`] — NA-8's "the
/// headline operability claim silently decays as the model population
/// drifts" antidote: a registry that has fallen behind the newest tracked
/// provider family fails loudly here rather than silently scoring an
/// increasingly stale population forever.
///
/// # Errors
///
/// Returns [`CadenceError::MissingNewestFamilySlot`] if no entry in
/// `registry` carries [`newest_model_family`].
pub fn validate_newest_model_family_slot(registry: &ModelRegistry) -> Result<(), CadenceError> {
    let newest = newest_model_family();
    if registry.entries().iter().any(|entry| entry.family() == newest) {
        Ok(())
    } else {
        Err(CadenceError::MissingNewestFamilySlot { family: newest })
    }
}

// ---- The combined check (all three remediations, one call) ----------------

/// One combined cadence check (R-18/NA-8/C1): the three remediations this
/// module lands together — cadence timing, manual↔schema parity, and the
/// newest-model-family slot — reported from a single call rather than three
/// uncorrelated call sites a caller could accidentally only wire two of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadenceCheck {
    /// Whether an operability-eval run is due under the injected
    /// schedule/clock.
    pub cadence: CadenceOutcome,
    /// The manual↔schema parity result.
    pub parity: ParityReport,
    /// Whether [`validate_newest_model_family_slot`] passed.
    pub newest_family_slot_ok: bool,
}

impl CadenceCheck {
    /// Returns `true` only if both drift guards are clean (parity holds and
    /// the newest-family slot is filled) — deliberately independent of
    /// [`CadenceOutcome::is_due`]: a check can be "all clear" on drift while
    /// still not yet due to run again.
    #[must_use]
    pub fn drift_clear(&self) -> bool {
        self.parity.is_parity() && self.newest_family_slot_ok
    }
}

/// Runs all three NA-8 remediations in one call: [`check_cadence`],
/// [`check_manual_schema_parity`], and [`validate_newest_model_family_slot`].
#[must_use]
pub fn run_cadence_check(
    schedule: CadenceSchedule,
    clock: Option<&dyn CadenceClock>,
    last_run_ms: Option<u64>,
    manual_text: &str,
    schema: &dyn SchemaSource,
    registry: &ModelRegistry,
) -> CadenceCheck {
    CadenceCheck {
        cadence: check_cadence(schedule, clock, last_run_ms),
        parity: check_manual_schema_parity(manual_text, schema),
        newest_family_slot_ok: validate_newest_model_family_slot(registry).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        check_cadence, check_manual_schema_parity, mint_cadence_receipt, newest_model_family, run_cadence_check,
        validate_newest_model_family_slot, CadenceCheck, CadenceClock, CadenceError, CadenceOutcome, CadenceSchedule,
        FixedCadenceClock, FixedSchemaNouns, ParityReport, SchemaSource, CADENCE_RECEIPT_ACTION,
    };
    use crate::registry::{ModelEntry, ModelRegistry, ProviderFamily};
    use ll_core::{ReceiptChain, ReceiptId, Verdict};

    fn ts() -> &'static str {
        "2026-07-08T00:00:00Z"
    }

    fn id(label: &str) -> ReceiptId {
        ReceiptId::new(format!("cadence-test-{label}")).expect("valid id")
    }

    fn entry_with_family(model_id: &str, family: ProviderFamily) -> ModelEntry {
        ModelEntry::new(model_id, family, std::collections::BTreeMap::new(), ts()).expect("valid entry")
    }

    fn repo_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("repo root")
            .to_path_buf()
    }

    fn real_guide_text() -> String {
        std::fs::read_to_string(repo_root().join("docs").join("agent-guide.md")).expect("read the real agent guide")
    }

    // ==== FixedCadenceClock / CadenceClock ====================================

    #[test]
    fn fixed_cadence_clock_returns_the_constructed_value() {
        let clock = FixedCadenceClock::new(42);
        assert_eq!(clock.now_ms(), 42);
    }

    #[test]
    fn fixed_cadence_clock_is_stable_across_repeated_calls() {
        let clock = FixedCadenceClock::new(1_000);
        assert_eq!(clock.now_ms(), clock.now_ms());
    }

    #[test]
    fn fixed_cadence_clock_debug_contains_type_name() {
        assert!(format!("{:?}", FixedCadenceClock::new(1)).contains("FixedCadenceClock"));
    }

    #[test]
    fn fixed_cadence_clock_equality() {
        assert_eq!(FixedCadenceClock::new(5), FixedCadenceClock::new(5));
        assert_ne!(FixedCadenceClock::new(5), FixedCadenceClock::new(6));
    }

    // ==== CadenceSchedule ======================================================

    #[test]
    fn cadence_schedule_new_rejects_zero_interval() {
        let err = CadenceSchedule::new(0).expect_err("must fail");
        assert_eq!(err, CadenceError::ZeroInterval);
    }

    #[test]
    fn cadence_schedule_new_accepts_a_positive_interval() {
        assert!(CadenceSchedule::new(1).is_ok());
    }

    #[test]
    fn cadence_schedule_interval_ms_roundtrips() {
        let schedule = CadenceSchedule::new(60_000).expect("valid");
        assert_eq!(schedule.interval_ms(), 60_000);
    }

    #[test]
    fn cadence_schedule_is_copy() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let copied = schedule;
        assert_eq!(schedule.interval_ms(), copied.interval_ms());
    }

    #[test]
    fn cadence_schedule_partial_eq() {
        let a = CadenceSchedule::new(1_000).expect("valid");
        let b = CadenceSchedule::new(1_000).expect("valid");
        let c = CadenceSchedule::new(2_000).expect("valid");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    // ==== check_cadence (tick-clock scar law) =================================

    #[test]
    fn check_cadence_with_no_clock_is_no_clock_even_with_a_last_run() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        assert_eq!(check_cadence(schedule, None, Some(0)), CadenceOutcome::NoClock);
    }

    #[test]
    fn check_cadence_with_no_clock_is_no_clock_with_no_last_run_either() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        assert_eq!(check_cadence(schedule, None, None), CadenceOutcome::NoClock);
    }

    #[test]
    fn check_cadence_no_clock_is_never_due() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        assert!(!check_cadence(schedule, None, None).is_due());
    }

    #[test]
    fn check_cadence_with_no_last_run_and_a_real_clock_is_due() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        assert_eq!(check_cadence(schedule, Some(&clock), None), CadenceOutcome::Due);
    }

    #[test]
    fn check_cadence_exactly_at_the_next_due_boundary_is_due() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(2_000);
        assert_eq!(check_cadence(schedule, Some(&clock), Some(1_000)), CadenceOutcome::Due);
    }

    #[test]
    fn check_cadence_one_ms_before_the_next_due_boundary_is_not_due() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(1_999);
        assert_eq!(check_cadence(schedule, Some(&clock), Some(1_000)), CadenceOutcome::NotDue { next_due_ms: 2_000 });
    }

    #[test]
    fn check_cadence_far_past_next_due_is_due() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(1_000_000);
        assert_eq!(check_cadence(schedule, Some(&clock), Some(1_000)), CadenceOutcome::Due);
    }

    #[test]
    fn check_cadence_reports_the_correct_next_due_ms_when_not_due() {
        let schedule = CadenceSchedule::new(500).expect("valid");
        let clock = FixedCadenceClock::new(100);
        let outcome = check_cadence(schedule, Some(&clock), Some(0));
        assert_eq!(outcome, CadenceOutcome::NotDue { next_due_ms: 500 });
    }

    #[test]
    fn check_cadence_a_clock_reading_before_last_run_never_fabricates_due() {
        // A rollback/confused clock (now < last_run) must never manufacture
        // staleness -- the tick-clock scar's spirit applied to a reversed
        // reading, not only an absent one.
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(500);
        let outcome = check_cadence(schedule, Some(&clock), Some(10_000));
        assert!(!outcome.is_due());
    }

    #[test]
    fn check_cadence_saturates_on_extreme_inputs_without_panicking() {
        let schedule = CadenceSchedule::new(u64::MAX).expect("valid");
        let clock = FixedCadenceClock::new(u64::MAX);
        // Must not panic on overflow; the exact outcome is not the point.
        let _ = check_cadence(schedule, Some(&clock), Some(u64::MAX));
    }

    #[test]
    fn check_cadence_zero_elapsed_with_a_real_clock_is_not_due() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        assert_eq!(check_cadence(schedule, Some(&clock), Some(0)), CadenceOutcome::NotDue { next_due_ms: 1_000 });
    }

    // ==== CadenceOutcome =======================================================

    #[test]
    fn cadence_outcome_is_due_true_only_for_due() {
        assert!(CadenceOutcome::Due.is_due());
    }

    #[test]
    fn cadence_outcome_is_due_false_for_not_due() {
        assert!(!CadenceOutcome::NotDue { next_due_ms: 1 }.is_due());
    }

    #[test]
    fn cadence_outcome_is_due_false_for_no_clock() {
        assert!(!CadenceOutcome::NoClock.is_due());
    }

    #[test]
    fn cadence_outcome_is_copy_and_eq() {
        let a = CadenceOutcome::Due;
        let copied = a;
        assert_eq!(a, copied);
    }

    // ==== Receipts (build_cadence_receipt / mint_cadence_receipt) =============

    #[test]
    fn build_receipt_for_due_has_pass_verdict() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("due-verdict"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn build_receipt_for_not_due_has_skipped_verdict() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let outcome = CadenceOutcome::NotDue { next_due_ms: 5_000 };
        let receipt = super::build_cadence_receipt(schedule, outcome, id("not-due-verdict"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Skipped);
    }

    #[test]
    fn build_receipt_for_no_clock_has_blocked_verdict() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::NoClock, id("no-clock-verdict"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Blocked);
    }

    #[test]
    fn build_receipt_uses_the_cadence_receipt_action() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("action"), ts(), "tester").expect("builds");
        assert_eq!(receipt.action, CADENCE_RECEIPT_ACTION);
    }

    #[test]
    fn build_receipt_evidence_includes_interval_ms() {
        let schedule = CadenceSchedule::new(1_234).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("interval"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "interval_ms" && e.value == "1234"));
    }

    #[test]
    fn build_receipt_due_evidence_marks_due_true() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("due-true"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "due" && e.value == "true"));
    }

    #[test]
    fn build_receipt_not_due_evidence_marks_due_false() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let outcome = CadenceOutcome::NotDue { next_due_ms: 2_000 };
        let receipt = super::build_cadence_receipt(schedule, outcome, id("due-false"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "due" && e.value == "false"));
    }

    #[test]
    fn build_receipt_not_due_evidence_includes_next_due_ms() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let outcome = CadenceOutcome::NotDue { next_due_ms: 9_999 };
        let receipt = super::build_cadence_receipt(schedule, outcome, id("next-due"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "next_due_ms" && e.value == "9999"));
    }

    #[test]
    fn build_receipt_due_evidence_omits_next_due_ms() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("no-next-due"), ts(), "tester").expect("builds");
        assert!(!receipt.evidence.iter().any(|e| e.kind == "next_due_ms"));
    }

    #[test]
    fn build_receipt_no_clock_evidence_includes_reason() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::NoClock, id("reason"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "reason" && e.value == "no_clock"));
    }

    #[test]
    fn build_receipt_due_evidence_omits_reason() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("no-reason"), ts(), "tester").expect("builds");
        assert!(!receipt.evidence.iter().any(|e| e.kind == "reason"));
    }

    #[test]
    fn build_receipt_permission_class_is_read() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("perm"), ts(), "tester").expect("builds");
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn build_receipt_schema_is_lattice_receipt_v1() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let receipt = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("schema"), ts(), "tester").expect("builds");
        assert_eq!(receipt.schema, ll_core::LATTICE_RECEIPT_SCHEMA);
    }

    #[test]
    fn build_receipt_rejects_a_blank_actor() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let err = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("blank-actor"), ts(), "").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::MissingField { field: "actor" }));
    }

    #[test]
    fn build_receipt_rejects_a_blank_ts() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let err = super::build_cadence_receipt(schedule, CadenceOutcome::Due, id("blank-ts"), "", "tester").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn mint_receipt_appends_onto_the_chain() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let outcome = mint_cadence_receipt(&mut chain, schedule, CadenceOutcome::Due, id("mint-1"), ts(), "tester").expect("mints");
        assert_eq!(outcome.index, 0);
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn mint_receipt_chain_verifies_after_minting() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_cadence_receipt(&mut chain, schedule, CadenceOutcome::Due, id("mint-verify"), ts(), "tester").expect("mints");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_receipt_sequential_receipts_hash_link_together() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_cadence_receipt(&mut chain, schedule, CadenceOutcome::Due, id("link-a"), ts(), "tester").expect("mints");
        mint_cadence_receipt(&mut chain, schedule, CadenceOutcome::NoClock, id("link-b"), ts(), "tester").expect("mints");
        let first_hash = chain.receipts()[0].hash_self.clone().expect("sealed");
        assert_eq!(chain.receipts()[1].hash_prev, Some(first_hash));
    }

    #[test]
    fn cadence_receipt_action_constant_is_stable() {
        assert_eq!(CADENCE_RECEIPT_ACTION, "router.operability_cadence.check");
    }

    // ==== FixedSchemaNouns / SchemaSource ======================================

    #[test]
    fn fixed_schema_nouns_new_from_str_slice() {
        let schema = FixedSchemaNouns::new(["bay", "loom"]);
        assert_eq!(schema.schema_nouns().len(), 2);
    }

    #[test]
    fn fixed_schema_nouns_new_from_vec_of_string() {
        let schema = FixedSchemaNouns::new(vec!["bay".to_string(), "loom".to_string()]);
        assert!(schema.schema_nouns().contains("bay"));
    }

    #[test]
    fn fixed_schema_nouns_empty_is_empty() {
        let schema = FixedSchemaNouns::new(Vec::<String>::new());
        assert!(schema.schema_nouns().is_empty());
    }

    #[test]
    fn fixed_schema_nouns_dedups_repeated_entries() {
        let schema = FixedSchemaNouns::new(["bay", "bay", "bay"]);
        assert_eq!(schema.schema_nouns().len(), 1);
    }

    #[test]
    fn fixed_schema_nouns_default_is_empty() {
        assert!(FixedSchemaNouns::default().schema_nouns().is_empty());
    }

    // ==== ParityReport / check_manual_schema_parity ===========================

    #[test]
    fn parity_identical_sets_is_parity_true() {
        let manual = "run `lattice bay` then `lattice loom`.";
        let schema = FixedSchemaNouns::new(["bay", "loom"]);
        let report = check_manual_schema_parity(manual, &schema);
        assert!(report.is_parity());
        assert!(report.schema_only.is_empty());
    }

    #[test]
    fn parity_seeded_drift_extra_schema_noun_reds() {
        let manual = "run `lattice bay` then `lattice loom`.";
        let schema = FixedSchemaNouns::new(["bay", "loom", "underwater-basket-weaving"]);
        let report = check_manual_schema_parity(manual, &schema);
        assert!(!report.is_parity());
        assert!(report.schema_only.contains("underwater-basket-weaving"));
    }

    #[test]
    fn parity_manual_only_extra_noun_does_not_affect_is_parity() {
        let manual = "run `lattice bay` then `lattice loom` then `lattice future-noun`.";
        let schema = FixedSchemaNouns::new(["bay", "loom"]);
        let report = check_manual_schema_parity(manual, &schema);
        assert!(report.is_parity());
        assert!(report.manual_only.contains("future-noun"));
    }

    #[test]
    fn parity_empty_manual_and_empty_schema_is_parity_true() {
        let schema = FixedSchemaNouns::new(Vec::<String>::new());
        let report = check_manual_schema_parity("", &schema);
        assert!(report.is_parity());
        assert!(report.manual_only.is_empty());
    }

    #[test]
    fn parity_strips_markdown_punctuation_around_the_noun() {
        let manual = "See `lattice bay` (validated) and `lattice loom`, too.";
        let schema = FixedSchemaNouns::new(["bay", "loom"]);
        let report = check_manual_schema_parity(manual, &schema);
        assert!(report.is_parity());
    }

    #[test]
    fn parity_multiple_schema_only_nouns_are_all_reported() {
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay", "ghost-one", "ghost-two"]);
        let report = check_manual_schema_parity(manual, &schema);
        assert_eq!(report.schema_only.len(), 2);
        assert!(report.schema_only.contains("ghost-one"));
        assert!(report.schema_only.contains("ghost-two"));
    }

    #[test]
    fn parity_report_default_is_empty_and_is_parity_true() {
        let report = ParityReport::default();
        assert!(report.is_parity());
        assert!(report.manual_only.is_empty());
    }

    #[test]
    fn parity_report_clone_eq() {
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay"]);
        let report = check_manual_schema_parity(manual, &schema);
        assert_eq!(report.clone(), report);
    }

    #[test]
    fn parity_is_order_independent_because_it_uses_a_btreeset() {
        let manual = "run `lattice loom` then `lattice bay`.";
        let schema_a = FixedSchemaNouns::new(["bay", "loom"]);
        let schema_b = FixedSchemaNouns::new(["loom", "bay"]);
        assert_eq!(check_manual_schema_parity(manual, &schema_a), check_manual_schema_parity(manual, &schema_b));
    }

    #[test]
    fn parity_greens_against_the_real_on_disk_guide_for_the_verified_documented_subset() {
        // NA-8 grounding: exercises the parity engine against the REAL,
        // on-disk docs/agent-guide.md (not a synthetic fixture) with a
        // schema-noun fixture scoped to the subset independently verified
        // (`rg 'lattice bay'` etc. against this exact file) to already
        // appear as a `lattice <noun>` mention in the guide today. A live
        // schema-introspection wiring (this crate cannot depend on
        // `ll-cli`, see the module docs) is a later CLI-layer composition;
        // this fixture is the honest, disclosed stand-in.
        // NOTE: "schema" is deliberately excluded -- the guide always writes
        // it as `lattice agent schema` (a verb under the `agent` noun), so
        // the word immediately following "lattice" is "agent", never
        // "schema" itself; including "schema" here would be a false-drift
        // fixture bug, not a real absence.
        let guide_text = real_guide_text();
        let schema = FixedSchemaNouns::new(["bay", "loom", "pane", "wait", "dispatch", "receipt", "agent", "skill", "model", "memory", "graph"]);
        let report = check_manual_schema_parity(&guide_text, &schema);
        assert!(report.is_parity(), "unexpected schema_only drift: {:?}", report.schema_only);
    }

    #[test]
    fn parity_reds_on_seeded_drift_against_the_real_guide() {
        let guide_text = real_guide_text();
        let schema = FixedSchemaNouns::new([
            "bay",
            "loom",
            "pane",
            "wait",
            "dispatch",
            "receipt",
            "agent",
            "skill",
            "model",
            "memory",
            "graph",
            "underwater-basket-weaving-noun",
        ]);
        let report = check_manual_schema_parity(&guide_text, &schema);
        assert!(!report.is_parity());
        assert!(report.schema_only.contains("underwater-basket-weaving-noun"));
    }

    // ==== newest_model_family / validate_newest_model_family_slot =============

    #[test]
    fn newest_model_family_is_the_last_declared_provider_family_variant() {
        assert_eq!(newest_model_family(), ProviderFamily::Local);
    }

    #[test]
    fn newest_model_family_is_stable_across_repeated_calls() {
        assert_eq!(newest_model_family(), newest_model_family());
    }

    #[test]
    fn validate_newest_model_family_slot_passes_for_the_default_fixture_registry() {
        let registry = ModelRegistry::default_fixture();
        assert!(validate_newest_model_family_slot(&registry).is_ok());
    }

    #[test]
    fn validate_newest_model_family_slot_fails_for_a_registry_missing_the_newest_family() {
        let registry = ModelRegistry::new(vec![
            entry_with_family("m1", ProviderFamily::Anthropic),
            entry_with_family("m2", ProviderFamily::OpenAi),
        ])
        .expect("valid registry");
        let err = validate_newest_model_family_slot(&registry).expect_err("must fail");
        assert_eq!(err, CadenceError::MissingNewestFamilySlot { family: ProviderFamily::Local });
    }

    #[test]
    fn validate_newest_model_family_slot_fails_for_an_empty_registry() {
        let registry = ModelRegistry::empty();
        assert!(validate_newest_model_family_slot(&registry).is_err());
    }

    #[test]
    fn validate_newest_model_family_slot_error_names_the_missing_family() {
        let registry = ModelRegistry::new(vec![entry_with_family("m1", ProviderFamily::Anthropic)]).expect("valid registry");
        let err = validate_newest_model_family_slot(&registry).expect_err("must fail");
        assert!(err.to_string().contains("local"));
    }

    #[test]
    fn validate_newest_model_family_slot_passes_when_only_the_newest_family_is_present() {
        let registry = ModelRegistry::new(vec![entry_with_family("m1", ProviderFamily::Local)]).expect("valid registry");
        assert!(validate_newest_model_family_slot(&registry).is_ok());
    }

    #[test]
    fn missing_newest_family_slot_error_display_mentions_na8() {
        let err = CadenceError::MissingNewestFamilySlot { family: ProviderFamily::Local };
        assert!(err.to_string().contains("NA-8"));
    }

    // ==== CadenceCheck / run_cadence_check =====================================

    #[test]
    fn run_cadence_check_drift_clear_true_when_everything_passes() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay"]);
        let registry = ModelRegistry::default_fixture();
        let check = run_cadence_check(schedule, Some(&clock), None, manual, &schema, &registry);
        assert!(check.drift_clear());
    }

    #[test]
    fn run_cadence_check_drift_clear_false_when_parity_fails() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay", "ghost-noun"]);
        let registry = ModelRegistry::default_fixture();
        let check = run_cadence_check(schedule, Some(&clock), None, manual, &schema, &registry);
        assert!(!check.drift_clear());
    }

    #[test]
    fn run_cadence_check_drift_clear_false_when_newest_family_slot_fails() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay"]);
        let registry = ModelRegistry::new(vec![entry_with_family("m1", ProviderFamily::Anthropic)]).expect("valid registry");
        let check = run_cadence_check(schedule, Some(&clock), None, manual, &schema, &registry);
        assert!(!check.drift_clear());
    }

    #[test]
    fn run_cadence_check_drift_clear_is_independent_of_the_cadence_due_state() {
        let schedule = CadenceSchedule::new(1_000_000_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay"]);
        let registry = ModelRegistry::default_fixture();
        // last_run_ms = Some(0) with a huge interval => NotDue, but drift is
        // still clear -- the two concerns are orthogonal.
        let check = run_cadence_check(schedule, Some(&clock), Some(0), manual, &schema, &registry);
        assert!(!check.cadence.is_due());
        assert!(check.drift_clear());
    }

    #[test]
    fn run_cadence_check_reports_the_cadence_outcome() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let manual = "";
        let schema = FixedSchemaNouns::new(Vec::<String>::new());
        let registry = ModelRegistry::default_fixture();
        let check = run_cadence_check(schedule, None, None, manual, &schema, &registry);
        assert_eq!(check.cadence, CadenceOutcome::NoClock);
    }

    #[test]
    fn cadence_check_clone_eq() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let clock = FixedCadenceClock::new(0);
        let manual = "run `lattice bay`.";
        let schema = FixedSchemaNouns::new(["bay"]);
        let registry = ModelRegistry::default_fixture();
        let check = run_cadence_check(schedule, Some(&clock), None, manual, &schema, &registry);
        assert_eq!(check.clone(), check);
    }

    #[test]
    fn cadence_check_debug_names_its_fields() {
        let schedule = CadenceSchedule::new(1_000).expect("valid");
        let manual = "";
        let schema = FixedSchemaNouns::new(Vec::<String>::new());
        let registry = ModelRegistry::default_fixture();
        let check: CadenceCheck = run_cadence_check(schedule, None, None, manual, &schema, &registry);
        assert!(format!("{check:?}").contains("CadenceCheck"));
    }

    // ==== CadenceError ==========================================================

    #[test]
    fn cadence_error_zero_interval_display() {
        assert!(CadenceError::ZeroInterval.to_string().contains("interval_ms"));
    }

    #[test]
    fn cadence_error_missing_newest_family_slot_display_includes_family() {
        let err = CadenceError::MissingNewestFamilySlot { family: ProviderFamily::Xai };
        assert!(err.to_string().contains("xai"));
    }

    #[test]
    fn cadence_error_partial_eq_distinguishes_variants() {
        assert_ne!(
            CadenceError::ZeroInterval,
            CadenceError::MissingNewestFamilySlot { family: ProviderFamily::Local }
        );
    }

    #[test]
    fn cadence_error_debug_names_the_variant() {
        assert!(format!("{:?}", CadenceError::ZeroInterval).contains("ZeroInterval"));
    }

    #[test]
    fn cadence_error_clone_eq() {
        let err = CadenceError::MissingNewestFamilySlot { family: ProviderFamily::Google };
        assert_eq!(err.clone(), err);
    }
}
