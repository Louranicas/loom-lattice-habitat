//! Per-module fleeting-transition counters (R-20/NA-11, `DESIGN_P1.md` T1.8
//! row: "sub-hysteresis transients — counted, never rendered"). This is the
//! ISA-18.2 "chattering alarm" log: a raw sample that disturbs an
//! already-committed [`crate::renderkit::hysteresis::Hysteresis3`] stable
//! state without ever surviving its 3-sample debounce is a **fleeting
//! transition** — real signal a module must not silently drop, but also
//! must never paint as its own alarm/row (that is exactly what hysteresis
//! debouncing exists to prevent). This module gives every glass module one
//! place to accumulate that signal ([`FleetingCounter`]), a single quiet
//! aggregate readout for it ([`FleetingFooter`], always
//! [`crate::renderkit::color::Color::DimWhite`], never an alarm color),
//! and exactly one escalation path when the *rate* of fleeting transitions
//! crosses a threshold: a normal, contract-registered
//! [`crate::renderkit::budget::ActiveAlarm`] that a module renders through
//! the ordinary alarm-budget pipeline like any other alarm
//! ([`FleetingCounter::rate_alarm`]).
//!
//! # Boundary law
//!
//! Like the rest of `ll-glass`, this module owns no clock and performs no
//! IO: every time-derived value (`at_ms`) is supplied by the caller (the
//! daemon owns the clock). [`FleetingCounter`] is a pure accumulator over
//! caller-supplied observations.
//!
//! # Cross-fiber contract
//!
//! This is the ONLY file the T1.8 fiber owns in `ll-glass`
//! (`DESIGN_P1.md` §3 fiber-ownership table): it consumes
//! [`crate::renderkit::hysteresis::HysteresisOutcome`],
//! [`crate::renderkit::budget::ActiveAlarm`], and
//! [`crate::renderkit::color::Color`] without editing any file those types
//! live in, and it is wired into this crate by exactly one `mod fleeting;`
//! declaration in `lib.rs` (the one-wiring-line law, `DESIGN_P1.md` §3
//! footnote).

use std::collections::VecDeque;

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};

use crate::renderkit::budget::ActiveAlarm;
use crate::renderkit::color::Color;
use crate::renderkit::hysteresis::{Hysteresis3, HysteresisOutcome};

/// The default sliding-window span (milliseconds) a [`FleetingCounter`]
/// measures its chattering rate over, absent an explicit override via
/// [`FleetingCounter::new`].
pub const DEFAULT_WINDOW_MS: u64 = 10_000;

/// The default number of fleeting transitions within [`DEFAULT_WINDOW_MS`]
/// that constitutes "chattering" and trips [`FleetingCounter::rate_alarm`],
/// absent an explicit override via [`FleetingCounter::new`].
pub const DEFAULT_RATE_THRESHOLD: u32 = 5;

/// The `action` string every receipt minted by
/// [`fleeting_fixture_receipt`] carries.
pub const FLEETING_FIXTURE_ACTION: &str = "ll_glass.fleeting_counter.fixture";

/// The classification of a single push into a debounced value: whether it
/// was ordinary settling activity ([`FleetingObservation::Quiet`]) or a
/// sub-threshold transient disturbing an already-committed stable state
/// ([`FleetingObservation::Fleeting`]).
///
/// Returned by [`FleetingCounter::observe`] so a caller can, if it wishes,
/// react to a single observation without re-deriving the classification
/// itself; the counter's own accumulated state (`total`/the sliding
/// window) is the authoritative record either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FleetingObservation {
    /// No committed stable state was disturbed by this push: either the
    /// window held (agreed with the existing stable value), legitimately
    /// transitioned to a new stable value, or there was no prior stable
    /// state yet to disturb (the initial fill is settling, not chatter).
    Quiet,
    /// A stable state already existed before this push, and the push's
    /// window did not (yet) unanimously agree — a sub-threshold transient.
    /// Counted by [`FleetingCounter`], never rendered as its own alarm or
    /// row.
    Fleeting,
}

impl FleetingObservation {
    /// Returns `true` for [`FleetingObservation::Fleeting`].
    #[must_use]
    pub fn is_fleeting(self) -> bool {
        matches!(self, Self::Fleeting)
    }
}

/// A read-only aggregate summary a module appends to its rendered frame's
/// footer — the ONLY place an individual fleeting transition's existence
/// surfaces at all, and even then only as a count, never as its own
/// alarm/row. Built by [`FleetingCounter::footer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FleetingFooter {
    /// The lifetime total of fleeting transitions this counter has
    /// observed.
    pub total: u64,
    /// The number of fleeting transitions observed within the counter's
    /// sliding window, as of the timestamp this footer was built for.
    pub window_count: u32,
    /// The sliding-window span (milliseconds) `window_count` was measured
    /// over.
    pub window_ms: u64,
    /// `true` if `window_count` has reached the counter's rate threshold
    /// (the ISA-18.2 chattering-alarm condition).
    pub chattering: bool,
}

impl FleetingFooter {
    /// Renders this footer's fixed-format summary text.
    ///
    /// The format is deliberately plain (no color codes, no alarm
    /// vocabulary beyond a literal `RATE-ALARM` marker when chattering):
    /// this text is a count, not an alarm row.
    #[must_use]
    pub fn render(&self) -> String {
        if self.chattering {
            format!(
                "⌁{} fleeting ({}/{}ms RATE-ALARM)",
                self.total, self.window_count, self.window_ms
            )
        } else {
            format!("⌁{} fleeting", self.total)
        }
    }

    /// The color this footer always paints: [`Color::DimWhite`],
    /// regardless of [`FleetingFooter::chattering`]. A footer is a count,
    /// never an alarm — the escalation path for chattering is the
    /// counter's own [`ActiveAlarm`] (see [`FleetingCounter::rate_alarm`]),
    /// which a module renders through the ordinary alarm-budget pipeline
    /// instead. This is the structural half of "sub-threshold transients
    /// counted, never rendered": the aggregate readout itself can never
    /// escalate to an attention-bearing color.
    #[must_use]
    pub fn color(self) -> Color {
        Color::DimWhite
    }
}

/// A per-module fleeting-transition counter: observes pushes into a
/// [`Hysteresis3`] window and accumulates the sub-threshold transients
/// (ISA-18.2 chattering-alarm log) without ever rendering them
/// individually. See the module docs for the full rendering law.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetingCounter {
    alarm_id: String,
    window_ms: u64,
    rate_threshold: u32,
    total: u64,
    events: VecDeque<u64>,
}

impl FleetingCounter {
    /// Builds a counter with an explicit sliding-window span and rate
    /// threshold, escalating via `alarm_id` when chattering.
    ///
    /// `alarm_id` MUST be registered in the owning module's `module.toml`
    /// ISA-18.2 alarm table (the same mandatory-registration law every
    /// other alarm in the render kit obeys, `crate::contract`) before the
    /// [`ActiveAlarm`] this counter can produce is ever passed through
    /// [`crate::renderkit::budget::collapse`] — this constructor does not
    /// itself register or validate the id.
    #[must_use]
    pub fn new(alarm_id: impl Into<String>, window_ms: u64, rate_threshold: u32) -> Self {
        Self {
            alarm_id: alarm_id.into(),
            window_ms,
            rate_threshold,
            total: 0,
            events: VecDeque::new(),
        }
    }

    /// Builds a counter using [`DEFAULT_WINDOW_MS`] and
    /// [`DEFAULT_RATE_THRESHOLD`].
    #[must_use]
    pub fn with_defaults(alarm_id: impl Into<String>) -> Self {
        Self::new(alarm_id, DEFAULT_WINDOW_MS, DEFAULT_RATE_THRESHOLD)
    }

    /// Returns this counter's registered escalation alarm id.
    #[must_use]
    pub fn alarm_id(&self) -> &str {
        &self.alarm_id
    }

    /// Returns the sliding-window span (milliseconds) this counter
    /// measures its chattering rate over.
    #[must_use]
    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// Returns the rate threshold (fleeting transitions within the window)
    /// that trips [`FleetingCounter::is_chattering`].
    #[must_use]
    pub fn rate_threshold(&self) -> u32 {
        self.rate_threshold
    }

    /// Returns the lifetime total of fleeting transitions observed.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Records one push's classification.
    ///
    /// `had_prior_stable` is whatever
    /// `hysteresis.stable().is_some()` read **before** the caller called
    /// [`Hysteresis3::push`] — `Hysteresis3`'s own doc comment names this
    /// exact pattern ("a downstream counter... can observe sub-threshold
    /// transients without reimplementing the debounce") so this function
    /// never re-derives the debounce logic itself, only classifies its
    /// outcome. `outcome` is the [`HysteresisOutcome`] that same push
    /// produced. `at_ms` is the caller-owned clock reading for this push.
    ///
    /// A push is [`FleetingObservation::Fleeting`] exactly when a stable
    /// state already existed and this push's outcome is
    /// [`HysteresisOutcome::Pending`] — including a push that is on its
    /// way to a **legitimate** transition (its first two disagreeing
    /// samples still momentarily contradicted the currently-rendered
    /// stable value, so they are genuinely sub-threshold chatter from the
    /// render kit's point of view, even though the *third* agreeing push
    /// that finally commits the new value is not). Any push before a
    /// stable state has ever been established, or a push that holds or
    /// commits a transition, is [`FleetingObservation::Quiet`].
    pub fn observe<T>(
        &mut self,
        had_prior_stable: bool,
        outcome: &HysteresisOutcome<T>,
        at_ms: u64,
    ) -> FleetingObservation {
        self.prune(at_ms);
        let fleeting = had_prior_stable && matches!(outcome, HysteresisOutcome::Pending);
        if fleeting {
            self.total = self.total.saturating_add(1);
            self.events.push_back(at_ms);
            FleetingObservation::Fleeting
        } else {
            FleetingObservation::Quiet
        }
    }

    /// Evicts window entries now outside `window_ms` of `at_ms`. An entry
    /// newer than `at_ms` (an out-of-order caller) is treated
    /// conservatively as still-current (age `0`) rather than causing an
    /// underflow.
    fn prune(&mut self, at_ms: u64) {
        while let Some(&oldest) = self.events.front() {
            if at_ms.saturating_sub(oldest) > self.window_ms {
                self.events.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns the number of fleeting transitions within the sliding
    /// window ending at `at_ms`. Never mutates the counter — a query at an
    /// `at_ms` earlier than the most recent [`FleetingCounter::observe`]
    /// call still returns an honest count over whatever events remain
    /// on record (an entry newer than `at_ms` is conservatively counted as
    /// in-window rather than causing an underflow).
    #[must_use]
    pub fn window_count(&self, at_ms: u64) -> u32 {
        let count = self
            .events
            .iter()
            .filter(|&&ts| at_ms.saturating_sub(ts) <= self.window_ms)
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Returns `true` if the sliding-window count at `at_ms` has reached
    /// this counter's rate threshold — the ISA-18.2 chattering-alarm
    /// condition.
    #[must_use]
    pub fn is_chattering(&self, at_ms: u64) -> bool {
        self.window_count(at_ms) >= self.rate_threshold
    }

    /// Builds this counter's read-only footer summary as of `at_ms` — the
    /// only rendering surface a fleeting transition ever reaches, and even
    /// then only as a quiet-dark aggregate (see [`FleetingFooter`]).
    #[must_use]
    pub fn footer(&self, at_ms: u64) -> FleetingFooter {
        let window_count = self.window_count(at_ms);
        FleetingFooter {
            total: self.total,
            window_count,
            window_ms: self.window_ms,
            chattering: window_count >= self.rate_threshold,
        }
    }

    /// Returns the rate-alarm [`ActiveAlarm`] for this counter's registered
    /// [`FleetingCounter::alarm_id`] if [`FleetingCounter::is_chattering`]
    /// at `at_ms`, or `None` otherwise.
    ///
    /// The returned alarm still must be resolved against the owning
    /// module's [`crate::contract::ModuleContract`] via
    /// [`crate::renderkit::budget::collapse`] like any other alarm — this
    /// function does not itself register or validate the id (that
    /// mandatory-registration law lives in `crate::contract` and
    /// `crate::renderkit::budget`, which this module consumes but does not
    /// fork).
    #[must_use]
    pub fn rate_alarm(&self, at_ms: u64) -> Option<ActiveAlarm> {
        let window_count = self.window_count(at_ms);
        if window_count >= self.rate_threshold {
            Some(ActiveAlarm::new(
                self.alarm_id.clone(),
                format!("{window_count} fleeting transitions in {}ms", self.window_ms),
            ))
        } else {
            None
        }
    }
}

/// A complete fleeting-counter fixture scenario: a [`FleetingCounter`]
/// after a scripted sequence of pushes, paired with the timestamp
/// (milliseconds) the scenario's last push landed at — the caller-supplied
/// "now" a [`FleetingCounter::footer`]/[`FleetingCounter::rate_alarm`]
/// query should use. Mirrors [`crate::fixtures::GlassFixture`]'s bundling
/// pattern (contract/state + everything needed to drive the pipeline in
/// one call), reused by this module's own tests and by
/// [`fleeting_fixture_receipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetingFixture {
    /// The counter after the scenario's scripted pushes.
    pub counter: FleetingCounter,
    /// The timestamp (milliseconds) of the scenario's last push.
    pub at_ms: u64,
}

/// The stable alarm id every fixture in this module registers its rate
/// alarm under (a real module wires its own id at construction; the
/// fixtures use one fixed id so a fixture-consuming test can register it
/// once).
pub const FLEETING_FIXTURE_ALARM_ID: &str = "fleeting_chatter";

/// Drives one push through both a [`Hysteresis3`] window and a
/// [`FleetingCounter`], returning the outcome — the shared step both
/// fixture builders below use so their scripted sequences read as plain
/// sample lists rather than repeated boilerplate.
fn push_sample(hysteresis: &mut Hysteresis3<u8>, counter: &mut FleetingCounter, sample: u8, at_ms: u64) {
    let had_prior_stable = hysteresis.stable().is_some();
    let outcome = hysteresis.push(sample);
    counter.observe(had_prior_stable, &outcome, at_ms);
}

/// The quiet fixture: a [`Hysteresis3`] window that settles once on a
/// single value and then holds — no chatter, so
/// [`FleetingCounter::total`] stays `0` and the counter never trips its
/// rate alarm. The scenario `DESIGN_P1.md` T1.8 names implicitly as the
/// baseline every fleeting-counter behaviour must be checked against
/// ("sub-threshold transients counted, never rendered" has to start from
/// "nothing to count").
#[must_use]
pub fn quiet_fixture() -> FleetingFixture {
    let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
    let mut counter = FleetingCounter::with_defaults(FLEETING_FIXTURE_ALARM_ID);
    let mut at_ms = 0u64;
    for _ in 0..5 {
        push_sample(&mut hysteresis, &mut counter, 1, at_ms);
        at_ms += 1_000;
    }
    FleetingFixture { counter, at_ms }
}

/// The chattering fixture: after an initial settle onto a stable baseline,
/// a rapid two-value flicker — spaced well within
/// [`DEFAULT_WINDOW_MS`] — never lets 3 consecutive samples agree, so
/// every one of those pushes is a fleeting transition and the counter
/// crosses [`DEFAULT_RATE_THRESHOLD`] before the scenario ends. This is
/// the exact scenario `DESIGN_P1.md` T1.8 names: "rate alarm fires on
/// chattering fixture".
#[must_use]
pub fn chattering_fixture() -> FleetingFixture {
    let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
    let mut counter = FleetingCounter::with_defaults(FLEETING_FIXTURE_ALARM_ID);
    let mut at_ms = 0u64;
    // Settle onto a stable baseline (3 agreeing samples) before the flicker
    // starts, so every subsequent disagreeing push has a committed stable
    // state to disturb.
    for _ in 0..3 {
        push_sample(&mut hysteresis, &mut counter, 1, at_ms);
        at_ms += 100;
    }
    // Alternate 2/1 forever: the 3-slot window is never unanimous again
    // (it is always [x, y, x] for x != y), so this never re-settles and
    // every push after the first is a fleeting transition.
    for sample in [2u8, 1, 2, 1, 2, 1, 2, 1] {
        push_sample(&mut hysteresis, &mut counter, sample, at_ms);
        at_ms += 100;
    }
    FleetingFixture { counter, at_ms }
}

/// Mints the GATE-LL-1 "fleeting-counter fixture receipt"
/// (`DESIGN_P1.md` §5 item 8): a `lattice.receipt.v1` receipt recording a
/// [`FleetingFixture`]'s outcome as evidence, so the gate can point at a
/// durable, chain-linkable artifact for "sub-threshold transients counted,
/// never rendered; rate alarm fires on chattering fixture" rather than
/// only a transient test-run log.
///
/// `receipt_id` and `ts` are caller-supplied (this crate owns no clock and
/// mints no ids of its own, per the crate boundary law); `scenario` is a
/// free-text label (e.g. `"quiet"` or `"chattering"`) recorded as
/// evidence, not interpreted by this function. The minted receipt always
/// carries [`Verdict::Pass`] — it records that the fixture was
/// successfully captured, not a judgement of whether `scenario` matches
/// its evidence (that comparison is the caller's, e.g. a test's, to make).
///
/// # Errors
///
/// Returns [`CoreError`] if `receipt_id` fails
/// [`ReceiptId::new`]'s validation, or if `ts` is not a well-formed RFC
/// 3339 timestamp (the same conditions [`LatticeReceipt::new`] can fail
/// under; this function never supplies a blank `actor`/`action`, and every
/// evidence entry it builds has a non-blank `kind`/`value`).
pub fn fleeting_fixture_receipt(
    receipt_id: &str,
    ts: &str,
    scenario: &str,
    fixture: &FleetingFixture,
) -> Result<LatticeReceipt, CoreError> {
    let footer = fixture.counter.footer(fixture.at_ms);
    let evidence = vec![
        Evidence::new("scenario", scenario.to_string()),
        Evidence::new("fleeting_alarm_id", fixture.counter.alarm_id().to_string()),
        Evidence::new("fleeting_total", footer.total.to_string()),
        Evidence::new("fleeting_window_count", footer.window_count.to_string()),
        Evidence::new("fleeting_window_ms", footer.window_ms.to_string()),
        Evidence::new("fleeting_chattering", footer.chattering.to_string()),
    ];
    LatticeReceipt::new(
        ReceiptId::new(receipt_id)?,
        ts,
        "ll-glass::fleeting",
        FLEETING_FIXTURE_ACTION,
        PermissionClass::Read,
        Verdict::Pass,
        evidence,
    )
}

#[cfg(test)]
mod tests {
    use super::{
        chattering_fixture, fleeting_fixture_receipt, quiet_fixture, FleetingCounter, FleetingObservation,
        DEFAULT_RATE_THRESHOLD, DEFAULT_WINDOW_MS, FLEETING_FIXTURE_ACTION, FLEETING_FIXTURE_ALARM_ID,
    };
    use crate::contract::{AlarmDef, AlarmPriority, ModuleContract};
    use crate::renderkit::budget::{collapse, ALARM_BUDGET};
    use crate::renderkit::color::Color;
    use crate::renderkit::hysteresis::{Hysteresis3, HysteresisOutcome};

    // ---- FleetingObservation -------------------------------------------

    #[test]
    fn observation_is_fleeting_true_for_fleeting_variant() {
        assert!(FleetingObservation::Fleeting.is_fleeting());
    }

    #[test]
    fn observation_is_fleeting_false_for_quiet_variant() {
        assert!(!FleetingObservation::Quiet.is_fleeting());
    }

    #[test]
    fn observation_variants_are_distinguishable() {
        assert_ne!(FleetingObservation::Quiet, FleetingObservation::Fleeting);
    }

    // ---- construction ----------------------------------------------------

    #[test]
    fn new_counter_starts_with_zero_total() {
        let counter = FleetingCounter::new("a", 1_000, 3);
        assert_eq!(counter.total(), 0);
    }

    #[test]
    fn new_counter_has_zero_window_count_at_any_timestamp() {
        let counter = FleetingCounter::new("a", 1_000, 3);
        assert_eq!(counter.window_count(0), 0);
        assert_eq!(counter.window_count(999_999), 0);
    }

    #[test]
    fn new_counter_is_never_chattering() {
        let counter = FleetingCounter::new("a", 1_000, 3);
        assert!(!counter.is_chattering(0));
        assert!(!counter.is_chattering(1_000_000));
    }

    #[test]
    fn with_defaults_uses_default_window_and_threshold() {
        let counter = FleetingCounter::with_defaults("a");
        assert_eq!(counter.window_ms(), DEFAULT_WINDOW_MS);
        assert_eq!(counter.rate_threshold(), DEFAULT_RATE_THRESHOLD);
    }

    #[test]
    fn new_stores_the_configured_window_and_threshold() {
        let counter = FleetingCounter::new("a", 42, 7);
        assert_eq!(counter.window_ms(), 42);
        assert_eq!(counter.rate_threshold(), 7);
    }

    #[test]
    fn alarm_id_returns_the_configured_id() {
        let counter = FleetingCounter::new("svc_chatter", 1_000, 3);
        assert_eq!(counter.alarm_id(), "svc_chatter");
    }

    #[test]
    fn alarm_id_accepts_an_owned_string_too() {
        let counter = FleetingCounter::new(String::from("owned_id"), 1_000, 3);
        assert_eq!(counter.alarm_id(), "owned_id");
    }

    // ---- observe() classification (direct, no Hysteresis3 needed) --------

    #[test]
    fn observe_pending_without_prior_stable_is_quiet() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        let observation = counter.observe(false, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Quiet);
        assert_eq!(counter.total(), 0);
    }

    #[test]
    fn observe_pending_with_prior_stable_is_fleeting() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        let observation = counter.observe(true, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Fleeting);
        assert_eq!(counter.total(), 1);
    }

    #[test]
    fn observe_holding_with_prior_stable_is_quiet() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome: HysteresisOutcome<u8> = HysteresisOutcome::Holding;
        let observation = counter.observe(true, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Quiet);
        assert_eq!(counter.total(), 0);
    }

    #[test]
    fn observe_holding_without_prior_stable_is_quiet() {
        // Holding without a prior stable state is nonsensical in practice
        // (Hysteresis3 never returns Holding before a stable value exists)
        // but must still classify safely as Quiet, not panic or miscount.
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome: HysteresisOutcome<u8> = HysteresisOutcome::Holding;
        let observation = counter.observe(false, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Quiet);
    }

    #[test]
    fn observe_transitioned_with_prior_stable_is_quiet() {
        // A push that commits a NEW stable value is not "fleeting" even
        // though it disagreed with the OLD stable value: this push is the
        // legitimate transition itself, not noise around one.
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome = HysteresisOutcome::Transitioned(9u8);
        let observation = counter.observe(true, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Quiet);
        assert_eq!(counter.total(), 0);
    }

    #[test]
    fn observe_transitioned_without_prior_stable_is_quiet() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome = HysteresisOutcome::Transitioned(1u8);
        let observation = counter.observe(false, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Quiet);
    }

    #[test]
    fn observe_accumulates_total_across_repeated_fleeting_pushes() {
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        let outcome: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for i in 0..4 {
            counter.observe(true, &outcome, i * 10);
        }
        assert_eq!(counter.total(), 4);
    }

    #[test]
    fn observe_total_never_decreases_as_events_age_out_of_the_window() {
        let mut counter = FleetingCounter::new("a", 100, 100);
        let outcome: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &outcome, 0);
        counter.observe(true, &outcome, 10_000); // well past the 100ms window
        assert_eq!(counter.total(), 2, "total is a lifetime count, never pruned");
    }

    #[test]
    fn observe_is_generic_over_a_second_sample_type() {
        // Mirrors hysteresis.rs's own "generic over a second sample type"
        // test: FleetingCounter::observe places no trait bound on T beyond
        // what HysteresisOutcome<T> already requires to be constructed.
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let outcome = HysteresisOutcome::Transitioned(AlarmPriority::High);
        let observation = counter.observe(true, &outcome, 0);
        assert_eq!(observation, FleetingObservation::Quiet);
    }

    #[test]
    fn observe_returns_the_classification_it_also_records() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        assert!(counter.observe(true, &pending, 0).is_fleeting());
        let holding: HysteresisOutcome<u8> = HysteresisOutcome::Holding;
        assert!(!counter.observe(true, &holding, 1).is_fleeting());
    }

    // ---- observe() driven through a real Hysteresis3 ----------------------

    #[test]
    fn real_hysteresis_first_two_pushes_never_count_as_fleeting() {
        let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        for at_ms in [0u64, 100] {
            let had_prior_stable = hysteresis.stable().is_some();
            let outcome = hysteresis.push(1);
            counter.observe(had_prior_stable, &outcome, at_ms);
        }
        assert_eq!(counter.total(), 0);
    }

    #[test]
    fn real_hysteresis_settling_push_is_not_fleeting() {
        let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        for at_ms in [0u64, 100, 200] {
            let had_prior_stable = hysteresis.stable().is_some();
            let outcome = hysteresis.push(1);
            counter.observe(had_prior_stable, &outcome, at_ms);
        }
        assert_eq!(hysteresis.stable(), Some(&1u8));
        assert_eq!(counter.total(), 0);
    }

    #[test]
    fn real_hysteresis_a_single_flicker_after_settling_counts_the_disturbance_and_its_recovery() {
        // Mirrors hysteresis.rs's own `a_single_flicker_never_transitions`
        // test: a lone off-value sample keeps the 3-slot window
        // non-unanimous for TWO pushes (the flicker itself, then the
        // recovery sample sliding it back out) before the window is fully
        // unanimous on the old stable value again — both of those pushes
        // genuinely disagreed with the still-rendered stable value at the
        // moment they arrived, so both are fleeting.
        let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        for (sample, at_ms) in [(1u8, 0u64), (1, 100), (1, 200), (9, 300), (1, 400)] {
            let had_prior_stable = hysteresis.stable().is_some();
            let outcome = hysteresis.push(sample);
            counter.observe(had_prior_stable, &outcome, at_ms);
        }
        assert_eq!(hysteresis.stable(), Some(&1u8), "a single flicker must not flip stable state");
        assert_eq!(counter.total(), 2, "the flicker sample and its recovery sample both disagreed transiently");
    }

    #[test]
    fn real_hysteresis_the_holding_pushes_after_settling_never_count() {
        let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        for at_ms in [0u64, 100, 200, 300, 400, 500] {
            let had_prior_stable = hysteresis.stable().is_some();
            let outcome = hysteresis.push(3);
            counter.observe(had_prior_stable, &outcome, at_ms);
        }
        assert_eq!(counter.total(), 0, "holding at the same stable value is never fleeting");
    }

    #[test]
    fn real_hysteresis_a_full_legitimate_transition_counts_only_its_disagreeing_pushes() {
        let mut hysteresis: Hysteresis3<u8> = Hysteresis3::new();
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        // Settle on 1.
        for at_ms in [0u64, 100, 200] {
            let had_prior_stable = hysteresis.stable().is_some();
            let outcome = hysteresis.push(1);
            counter.observe(had_prior_stable, &outcome, at_ms);
        }
        assert_eq!(counter.total(), 0);
        // Transition to 2: first two pushes disagree with the still-stable
        // 1 (fleeting), the third commits (not fleeting).
        for at_ms in [300u64, 400, 500] {
            let had_prior_stable = hysteresis.stable().is_some();
            let outcome = hysteresis.push(2);
            counter.observe(had_prior_stable, &outcome, at_ms);
        }
        assert_eq!(hysteresis.stable(), Some(&2u8));
        assert_eq!(counter.total(), 2, "the two pre-transition disagreements were real chatter");
    }

    // ---- window_count() / is_chattering() ---------------------------------

    #[test]
    fn window_count_zero_with_no_observations() {
        let counter = FleetingCounter::new("a", 1_000, 3);
        assert_eq!(counter.window_count(5_000), 0);
    }

    #[test]
    fn window_count_counts_events_within_the_window() {
        let mut counter = FleetingCounter::new("a", 1_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 500);
        assert_eq!(counter.window_count(600), 2);
    }

    #[test]
    fn window_count_excludes_events_older_than_the_window() {
        let mut counter = FleetingCounter::new("a", 1_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        assert_eq!(counter.window_count(2_000), 0, "age 2000 > window 1000");
    }

    #[test]
    fn window_count_includes_an_event_exactly_at_the_window_boundary() {
        let mut counter = FleetingCounter::new("a", 1_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        assert_eq!(counter.window_count(1_000), 1, "age == window_ms is still in-window");
    }

    #[test]
    fn window_count_excludes_an_event_one_ms_past_the_boundary() {
        let mut counter = FleetingCounter::new("a", 1_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        assert_eq!(counter.window_count(1_001), 0);
    }

    #[test]
    fn window_count_never_exceeds_total() {
        let mut counter = FleetingCounter::new("a", 1_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for at_ms in [0u64, 100, 200] {
            counter.observe(true, &pending, at_ms);
        }
        assert!(u64::from(counter.window_count(200)) <= counter.total());
    }

    #[test]
    fn window_count_does_not_underflow_for_a_query_before_the_event() {
        let mut counter = FleetingCounter::new("a", 1_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 5_000);
        // Query at an earlier timestamp than the recorded event: the
        // saturating age computation must not panic, and conservatively
        // still counts the event as in-window.
        assert_eq!(counter.window_count(0), 1);
    }

    #[test]
    fn is_chattering_false_below_threshold() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 10);
        assert!(!counter.is_chattering(20));
    }

    #[test]
    fn is_chattering_true_exactly_at_threshold() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for at_ms in [0u64, 10, 20] {
            counter.observe(true, &pending, at_ms);
        }
        assert!(counter.is_chattering(20));
    }

    #[test]
    fn is_chattering_true_above_threshold() {
        let mut counter = FleetingCounter::new("a", 10_000, 3);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for at_ms in [0u64, 10, 20, 30, 40] {
            counter.observe(true, &pending, at_ms);
        }
        assert!(counter.is_chattering(40));
    }

    #[test]
    fn is_chattering_becomes_false_again_once_events_age_out() {
        let mut counter = FleetingCounter::new("a", 1_000, 3);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for at_ms in [0u64, 100, 200] {
            counter.observe(true, &pending, at_ms);
        }
        assert!(counter.is_chattering(200));
        assert!(!counter.is_chattering(1_500), "all three events are now older than the window");
    }

    // ---- footer() ----------------------------------------------------------

    #[test]
    fn footer_total_matches_counter_total() {
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 10);
        assert_eq!(counter.footer(10).total, counter.total());
    }

    #[test]
    fn footer_window_count_matches_window_count() {
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        assert_eq!(counter.footer(0).window_count, counter.window_count(0));
    }

    #[test]
    fn footer_window_ms_matches_configured_span() {
        let counter = FleetingCounter::new("a", 4_242, 100);
        assert_eq!(counter.footer(0).window_ms, 4_242);
    }

    #[test]
    fn footer_chattering_flag_matches_is_chattering() {
        let mut counter = FleetingCounter::new("a", 10_000, 2);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 10);
        assert_eq!(counter.footer(10).chattering, counter.is_chattering(10));
        assert!(counter.footer(10).chattering);
    }

    #[test]
    fn footer_render_quiet_form_has_no_rate_alarm_marker() {
        let counter = FleetingCounter::new("a", 10_000, 100);
        let text = counter.footer(0).render();
        assert!(!text.contains("RATE-ALARM"));
        assert!(text.contains('0'));
    }

    #[test]
    fn footer_render_includes_the_rate_alarm_marker_when_chattering() {
        let mut counter = FleetingCounter::new("a", 10_000, 2);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 10);
        let text = counter.footer(10).render();
        assert!(text.contains("RATE-ALARM"));
    }

    #[test]
    fn footer_render_reports_the_lifetime_total_digit() {
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for at_ms in [0u64, 10, 20] {
            counter.observe(true, &pending, at_ms);
        }
        assert!(counter.footer(20).render().contains('3'));
    }

    #[test]
    fn footer_color_is_dim_white_when_quiet() {
        let counter = FleetingCounter::new("a", 10_000, 100);
        assert_eq!(counter.footer(0).color(), Color::DimWhite);
    }

    #[test]
    fn footer_color_is_dim_white_even_when_chattering() {
        // The structural half of "counted, never rendered": the aggregate
        // footer itself can never escalate to an attention-bearing color,
        // no matter how severe the chattering gets.
        let mut counter = FleetingCounter::new("a", 10_000, 2);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 10);
        let footer = counter.footer(10);
        assert!(footer.chattering);
        assert_eq!(footer.color(), Color::DimWhite);
        assert!(!footer.color().is_attention_bearing());
    }

    #[test]
    fn footer_render_is_deterministic_for_the_same_state() {
        let mut counter = FleetingCounter::new("a", 10_000, 100);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        assert_eq!(counter.footer(50).render(), counter.footer(50).render());
    }

    // ---- rate_alarm() -------------------------------------------------------

    #[test]
    fn rate_alarm_none_when_not_chattering() {
        let counter = FleetingCounter::new("svc_chatter", 10_000, 100);
        assert!(counter.rate_alarm(0).is_none());
    }

    #[test]
    fn rate_alarm_some_when_chattering() {
        let mut counter = FleetingCounter::new("svc_chatter", 10_000, 2);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        counter.observe(true, &pending, 10);
        assert!(counter.rate_alarm(10).is_some());
    }

    #[test]
    fn rate_alarm_uses_the_configured_alarm_id() {
        let mut counter = FleetingCounter::new("svc_chatter", 10_000, 1);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        let alarm = counter.rate_alarm(0).expect("must alarm");
        assert_eq!(alarm.id, "svc_chatter");
    }

    #[test]
    fn rate_alarm_detail_mentions_the_window_count_and_span() {
        let mut counter = FleetingCounter::new("svc_chatter", 5_000, 1);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        let alarm = counter.rate_alarm(0).expect("must alarm");
        assert!(alarm.detail.contains('1'));
        assert!(alarm.detail.contains("5000"));
    }

    #[test]
    fn rate_alarm_resolves_against_a_contract_that_registers_its_id() {
        let contract = ModuleContract::new(
            "m",
            "M",
            "lattice://m",
            vec![AlarmDef {
                id: "svc_chatter".to_string(),
                priority: AlarmPriority::High,
                message: "chattering transitions".to_string(),
            }],
        )
        .expect("valid contract");
        let mut counter = FleetingCounter::new("svc_chatter", 10_000, 1);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        let alarm = counter.rate_alarm(0).expect("must alarm");
        let result = collapse(&contract, &[alarm]).expect("registered id must resolve");
        assert_eq!(result.shown.len(), 1);
        assert_eq!(result.shown[0].color, Color::Red);
    }

    #[test]
    fn rate_alarm_is_refused_by_collapse_when_its_id_is_not_registered() {
        let contract = ModuleContract::new(
            "m",
            "M",
            "lattice://m",
            vec![AlarmDef {
                id: "unrelated".to_string(),
                priority: AlarmPriority::Low,
                message: "not the fleeting alarm".to_string(),
            }],
        )
        .expect("valid contract");
        let mut counter = FleetingCounter::new("svc_chatter", 10_000, 1);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        let alarm = counter.rate_alarm(0).expect("must alarm");
        assert!(collapse(&contract, &[alarm]).is_err(), "unregistered alarm ids are never silently rendered");
    }

    #[test]
    fn rate_alarm_still_obeys_the_alarm_budget_collapse_alongside_other_alarms() {
        let contract = ModuleContract::new(
            "m",
            "M",
            "lattice://m",
            vec![
                AlarmDef {
                    id: "svc_chatter".to_string(),
                    priority: AlarmPriority::High,
                    message: "chattering".to_string(),
                },
                AlarmDef {
                    id: "c1".to_string(),
                    priority: AlarmPriority::Critical,
                    message: "c1".to_string(),
                },
                AlarmDef {
                    id: "c2".to_string(),
                    priority: AlarmPriority::Critical,
                    message: "c2".to_string(),
                },
                AlarmDef {
                    id: "c3".to_string(),
                    priority: AlarmPriority::Critical,
                    message: "c3".to_string(),
                },
            ],
        )
        .expect("valid contract");
        let mut counter = FleetingCounter::new("svc_chatter", 10_000, 1);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        counter.observe(true, &pending, 0);
        let alarm = counter.rate_alarm(0).expect("must alarm");
        let active = vec![
            alarm,
            crate::renderkit::budget::ActiveAlarm::new("c1", ""),
            crate::renderkit::budget::ActiveAlarm::new("c2", ""),
            crate::renderkit::budget::ActiveAlarm::new("c3", ""),
        ];
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.shown.len(), ALARM_BUDGET);
        assert!(result.suppressed_note().is_some());
    }

    // ---- fixtures: quiet_fixture() / chattering_fixture() ------------------

    #[test]
    fn quiet_fixture_has_zero_total() {
        let fixture = quiet_fixture();
        assert_eq!(fixture.counter.total(), 0);
    }

    #[test]
    fn quiet_fixture_is_not_chattering() {
        let fixture = quiet_fixture();
        assert!(!fixture.counter.is_chattering(fixture.at_ms));
    }

    #[test]
    fn quiet_fixture_footer_renders_without_the_rate_alarm_marker() {
        let fixture = quiet_fixture();
        let text = fixture.counter.footer(fixture.at_ms).render();
        assert!(!text.contains("RATE-ALARM"));
    }

    #[test]
    fn quiet_fixture_rate_alarm_is_none() {
        let fixture = quiet_fixture();
        assert!(fixture.counter.rate_alarm(fixture.at_ms).is_none());
    }

    #[test]
    fn quiet_fixture_uses_the_fixed_fixture_alarm_id() {
        let fixture = quiet_fixture();
        assert_eq!(fixture.counter.alarm_id(), FLEETING_FIXTURE_ALARM_ID);
    }

    #[test]
    fn chattering_fixture_total_is_positive() {
        let fixture = chattering_fixture();
        assert!(fixture.counter.total() > 0);
    }

    #[test]
    fn chattering_fixture_reaches_the_default_rate_threshold() {
        let fixture = chattering_fixture();
        assert!(fixture.counter.total() >= u64::from(DEFAULT_RATE_THRESHOLD));
    }

    #[test]
    fn chattering_fixture_is_chattering_at_its_own_timestamp() {
        let fixture = chattering_fixture();
        assert!(fixture.counter.is_chattering(fixture.at_ms));
    }

    #[test]
    fn chattering_fixture_footer_reports_chattering_true() {
        let fixture = chattering_fixture();
        assert!(fixture.counter.footer(fixture.at_ms).chattering);
    }

    #[test]
    fn chattering_fixture_footer_renders_the_rate_alarm_marker() {
        let fixture = chattering_fixture();
        assert!(fixture.counter.footer(fixture.at_ms).render().contains("RATE-ALARM"));
    }

    #[test]
    fn chattering_fixture_rate_alarm_is_some() {
        let fixture = chattering_fixture();
        assert!(fixture.counter.rate_alarm(fixture.at_ms).is_some());
    }

    #[test]
    fn chattering_fixture_footer_color_is_still_dim_white() {
        let fixture = chattering_fixture();
        assert_eq!(fixture.counter.footer(fixture.at_ms).color(), Color::DimWhite);
    }

    #[test]
    fn quiet_and_chattering_fixtures_share_the_same_alarm_id() {
        let quiet = quiet_fixture();
        let chattering = chattering_fixture();
        assert_eq!(quiet.counter.alarm_id(), chattering.counter.alarm_id());
    }

    #[test]
    fn quiet_and_chattering_fixtures_produce_distinct_totals() {
        let quiet = quiet_fixture();
        let chattering = chattering_fixture();
        assert_ne!(quiet.counter.total(), chattering.counter.total());
    }

    // ---- fleeting_fixture_receipt() -----------------------------------------

    #[test]
    fn fixture_receipt_builds_successfully_for_the_quiet_scenario() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("receipt-fleeting-quiet-0001", "2026-07-06T04:44:00Z", "quiet", &fixture);
        assert!(receipt.is_ok());
    }

    #[test]
    fn fixture_receipt_builds_successfully_for_the_chattering_scenario() {
        let fixture = chattering_fixture();
        let receipt = fleeting_fixture_receipt(
            "receipt-fleeting-chattering-0001",
            "2026-07-06T04:44:00Z",
            "chattering",
            &fixture,
        );
        assert!(receipt.is_ok());
    }

    #[test]
    fn fixture_receipt_carries_the_lattice_receipt_schema() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        assert_eq!(receipt.schema, ll_core::LATTICE_RECEIPT_SCHEMA);
    }

    #[test]
    fn fixture_receipt_carries_the_fixture_action_constant() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        assert_eq!(receipt.action, FLEETING_FIXTURE_ACTION);
    }

    #[test]
    fn fixture_receipt_records_chattering_false_for_the_quiet_fixture() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        let chattering = receipt
            .evidence
            .iter()
            .find(|e| e.kind == "fleeting_chattering")
            .expect("chattering evidence present");
        assert_eq!(chattering.value, "false");
    }

    #[test]
    fn fixture_receipt_records_chattering_true_for_the_chattering_fixture() {
        let fixture = chattering_fixture();
        let receipt =
            fleeting_fixture_receipt("r-2", "2026-07-06T04:44:00Z", "chattering", &fixture).expect("valid");
        let chattering = receipt
            .evidence
            .iter()
            .find(|e| e.kind == "fleeting_chattering")
            .expect("chattering evidence present");
        assert_eq!(chattering.value, "true");
    }

    #[test]
    fn fixture_receipt_evidence_includes_the_scenario_label() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        let scenario = receipt.evidence.iter().find(|e| e.kind == "scenario").expect("scenario evidence present");
        assert_eq!(scenario.value, "quiet");
    }

    #[test]
    fn fixture_receipt_evidence_includes_the_lifetime_total() {
        let fixture = chattering_fixture();
        let receipt =
            fleeting_fixture_receipt("r-2", "2026-07-06T04:44:00Z", "chattering", &fixture).expect("valid");
        let total = receipt.evidence.iter().find(|e| e.kind == "fleeting_total").expect("total evidence present");
        assert_eq!(total.value, fixture.counter.total().to_string());
    }

    #[test]
    fn fixture_receipt_evidence_includes_the_alarm_id() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        let alarm_id = receipt
            .evidence
            .iter()
            .find(|e| e.kind == "fleeting_alarm_id")
            .expect("alarm id evidence present");
        assert_eq!(alarm_id.value, FLEETING_FIXTURE_ALARM_ID);
    }

    #[test]
    fn fixture_receipt_every_evidence_entry_is_well_formed() {
        let fixture = chattering_fixture();
        let receipt =
            fleeting_fixture_receipt("r-2", "2026-07-06T04:44:00Z", "chattering", &fixture).expect("valid");
        for entry in &receipt.evidence {
            assert!(entry.is_well_formed());
        }
    }

    #[test]
    fn fixture_receipt_rejects_an_empty_receipt_id() {
        let fixture = quiet_fixture();
        let err = fleeting_fixture_receipt("", "2026-07-06T04:44:00Z", "quiet", &fixture).expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::EmptyId { kind: "receipt_id" }));
    }

    #[test]
    fn fixture_receipt_rejects_a_malformed_timestamp() {
        let fixture = quiet_fixture();
        let err = fleeting_fixture_receipt("r-1", "not-a-timestamp", "quiet", &fixture).expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn fixture_receipt_validates_against_lattice_receipt_v1() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        assert!(receipt.validate().is_ok());
    }

    #[test]
    fn fixture_receipt_json_round_trips() {
        let fixture = chattering_fixture();
        let receipt =
            fleeting_fixture_receipt("r-2", "2026-07-06T04:44:00Z", "chattering", &fixture).expect("valid");
        let json = receipt.to_json().expect("serialize");
        let back = ll_core::LatticeReceipt::from_json(&json).expect("deserialize");
        assert_eq!(back, receipt);
    }

    #[test]
    fn fixture_receipt_permission_class_is_read() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn fixture_receipt_verdict_is_pass() {
        let fixture = quiet_fixture();
        let receipt = fleeting_fixture_receipt("r-1", "2026-07-06T04:44:00Z", "quiet", &fixture).expect("valid");
        assert_eq!(receipt.verdict, ll_core::Verdict::Pass);
    }

    #[test]
    fn fixture_receipt_two_distinct_scenarios_mint_distinct_receipts() {
        let quiet = quiet_fixture();
        let chattering = chattering_fixture();
        let a = fleeting_fixture_receipt("r-a", "2026-07-06T04:44:00Z", "quiet", &quiet).expect("valid");
        let b = fleeting_fixture_receipt("r-b", "2026-07-06T04:44:00Z", "chattering", &chattering).expect("valid");
        assert_ne!(a, b);
    }

    // ---- misc structural / determinism properties --------------------------

    #[test]
    fn two_counters_given_identical_observations_reach_identical_state() {
        let mut a = FleetingCounter::new("x", 1_000, 3);
        let mut b = FleetingCounter::new("x", 1_000, 3);
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for at_ms in [0u64, 10, 20] {
            a.observe(true, &pending, at_ms);
            b.observe(true, &pending, at_ms);
        }
        assert_eq!(a, b);
    }

    #[test]
    fn counters_with_different_alarm_ids_are_not_equal_even_with_identical_history() {
        let a = FleetingCounter::new("x", 1_000, 3);
        let b = FleetingCounter::new("y", 1_000, 3);
        assert_ne!(a, b);
    }

    #[test]
    fn with_defaults_counter_trips_chattering_at_exactly_the_default_rate_threshold() {
        let mut counter = FleetingCounter::with_defaults("a");
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for i in 0..DEFAULT_RATE_THRESHOLD {
            counter.observe(true, &pending, u64::from(i));
        }
        assert!(counter.is_chattering(u64::from(DEFAULT_RATE_THRESHOLD - 1)));
    }

    #[test]
    fn with_defaults_counter_events_spaced_beyond_the_default_window_never_chatter() {
        let mut counter = FleetingCounter::with_defaults("a");
        let pending: HysteresisOutcome<u8> = HysteresisOutcome::Pending;
        for i in 0..DEFAULT_RATE_THRESHOLD {
            counter.observe(true, &pending, u64::from(i) * (DEFAULT_WINDOW_MS + 1));
        }
        let last_at_ms = u64::from(DEFAULT_RATE_THRESHOLD - 1) * (DEFAULT_WINDOW_MS + 1);
        assert!(!counter.is_chattering(last_at_ms));
    }

    #[test]
    fn fixture_alarm_id_constant_is_non_empty() {
        assert!(!FLEETING_FIXTURE_ALARM_ID.is_empty());
    }

    #[test]
    fn fixture_action_constant_is_non_empty_and_namespaced() {
        assert!(!FLEETING_FIXTURE_ACTION.is_empty());
        assert!(FLEETING_FIXTURE_ACTION.starts_with("ll_glass."));
    }
}
