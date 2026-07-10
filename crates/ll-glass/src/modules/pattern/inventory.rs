//! Pattern Glass — `inventory`: the fabric pattern-inventory + pin-set
//! surface, per `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6/§7 and
//! `SPEC_p5-ops-resolutions_LL20260707.md` §4. Topic
//! `lattice://pattern/inventory`.
//!
//! # Composition, never a live `ll-fabric` dependency
//!
//! Unlike [`super::super::hermes`]/[`super::super::warden`] (which read
//! `ll-comms`'s own frozen shared TYPES directly), this module never depends
//! on `ll-fabric` at all: [`PatternRow`] is a small, plain, already-extracted
//! record a caller (the daemon/CLI wiring, T5.5) builds from
//! `ll_fabric::store::FabricStore`/`ll_fabric::pins::PinStatus` data —
//! exactly the "one JSON helper" law's shape (`DESIGN_P1.md` §1): this crate
//! renders the helper's output, it never calls the helper's crate itself.
//!
//! # The two alarm laws this module renders (P5-7, T5.4's own laws, restated
//! for Glass)
//!
//! - **Unpinned (or drifted) pattern in a gate context -> RED.** This is a
//!   scanner-defect surface, never a warning
//!   ([`PatternRow::is_unpinned_in_gate`],
//!   `pattern_unpinned_in_gate` — `critical`).
//! - **No run within cadence -> DEGRADED amber, never green.** There is no
//!   green in [`crate::renderkit::Color`] at all
//!   ([`PatternRow::is_stale_run`], `pattern_stale_run` — `medium`).
//!
//! A drifted pin (content changed since it was pinned) is additionally
//! surfaced on its own, `high`-priority alarm
//! ([`PatternRow::is_drifted`], `pattern_drifted`) even outside a gate
//! context, since "someone once vouched for this content and it silently
//! changed" is inherently suspicious — distinct from a pattern that was
//! simply never pinned at all.

use crate::contract::{ContractError, ModuleContract};
use crate::modules::support::{build_frame, resolve_headline_color, suppress_alarms_when_stale, ModuleFrame};
use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness, MAX_ACTIONABLE_ROWS};

/// The maximum number of pattern rows this module renders per frame before
/// the overflow alarm fires (mirrors `command::attention_inbox`'s /
/// `warden::consent_audit`'s own top-N convention, sized to
/// [`MAX_ACTIONABLE_ROWS`]).
pub const TOP_PATTERN_ROWS: usize = MAX_ACTIONABLE_ROWS;

/// A pattern is considered to have run within cadence if its last run's age
/// is at most this many milliseconds (documentation-only convention, like
/// `module.toml`'s `cadence_ms` comment — never read by
/// [`ModuleContract::from_toml_str`]). 24 hours: a fabric pattern that has
/// not run in a full day is a legitimate "hasn't been exercised lately"
/// signal, not an aggressive per-minute threshold.
pub const RUN_CADENCE_MS: u64 = 86_400_000;

/// A pattern's resolved pin status — mirrors `ll_fabric::pins::PinStatus`'s
/// three-state vocabulary (`Pinned`/`Unpinned`/`Drifted`) as a small,
/// dependency-free enum this crate owns (per this module's "never a live
/// `ll-fabric` dependency" law).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatternPinState {
    /// The pattern's current content-hash matches its recorded pin.
    Pinned,
    /// No pin is recorded for this pattern at all.
    Unpinned,
    /// A pin IS recorded, but the pattern's content-hash no longer matches
    /// it (the body changed since it was pinned) — treated as strictly more
    /// dangerous than plain [`Self::Unpinned`], per `ll-fabric`'s own law.
    Drifted,
}

impl PatternPinState {
    /// Returns the canonical lower-case wire string for this pin state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Unpinned => "unpinned",
            Self::Drifted => "drifted",
        }
    }

    /// Returns `true` only for [`Self::Pinned`].
    #[must_use]
    pub fn is_pinned(self) -> bool {
        matches!(self, Self::Pinned)
    }
}

impl std::fmt::Display for PatternPinState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One fabric pattern's render-facing row: `pattern`, `content_hash`,
/// `pin_state` ("pinned?"), `last_model`, `last_receipt` (the literal T5.5
/// row shape) plus `gate_context` (whether this reading was taken in a gate
/// context — the scanner-defect law's own input) and `last_run_age_ms` (the
/// "no run > cadence" law's own input; `None` means never run at all,
/// treated identically to "older than cadence").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternRow {
    /// The pattern's name.
    pub pattern: String,
    /// The pattern's current content-hash.
    pub content_hash: String,
    /// The pattern's resolved pin status.
    pub pin_state: PatternPinState,
    /// `true` if this reading was taken in an automated gate/CI context
    /// (`ll_fabric::context::RunContext::Gate`), `false` for an
    /// advisory/human-directed context.
    pub gate_context: bool,
    /// The model identifier that performed this pattern's last run, if any.
    pub last_model: Option<String>,
    /// The receipt id this pattern's last run minted, if any.
    pub last_receipt: Option<String>,
    /// Milliseconds since this pattern last ran, if it has ever run at all.
    /// `None` (never run) is treated as maximally stale — strictly worse
    /// than any finite age.
    pub last_run_age_ms: Option<u64>,
}

impl PatternRow {
    /// Builds a new pattern row.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pattern: impl Into<String>,
        content_hash: impl Into<String>,
        pin_state: PatternPinState,
        gate_context: bool,
        last_model: Option<String>,
        last_receipt: Option<String>,
        last_run_age_ms: Option<u64>,
    ) -> Self {
        Self {
            pattern: pattern.into(),
            content_hash: content_hash.into(),
            pin_state,
            gate_context,
            last_model,
            last_receipt,
            last_run_age_ms,
        }
    }

    /// Returns `true` if this row is an unpinned (or drifted) pattern
    /// reaching a gate context — the scanner-defect law
    /// (`pattern_unpinned_in_gate`, `critical`, paints RED).
    #[must_use]
    pub fn is_unpinned_in_gate(&self) -> bool {
        self.gate_context && !self.pin_state.is_pinned()
    }

    /// Returns `true` if this row's pin has drifted (`pattern_drifted`,
    /// `high`) — regardless of gate context.
    #[must_use]
    pub fn is_drifted(&self) -> bool {
        matches!(self.pin_state, PatternPinState::Drifted)
    }

    /// Returns `true` if this pattern has not run within [`RUN_CADENCE_MS`]
    /// (or has never run at all) — the "no run > cadence" law
    /// (`pattern_stale_run`, `medium`, paints amber, never green).
    #[must_use]
    pub fn is_stale_run(&self) -> bool {
        self.last_run_age_ms.is_none_or(|age| age > RUN_CADENCE_MS)
    }
}

/// The pure state `inventory` renders from: every tracked pattern row, plus
/// this module's own topic-frame staleness (the S1008517 one-helper-one-JSON
/// law: every row in one frame shares one staleness classification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternGlassState {
    /// The tracked pattern rows, in the order they should render (row-budget
    /// truncation, if any, keeps the first [`TOP_PATTERN_ROWS`]).
    pub rows: Vec<PatternRow>,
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
    ModuleContract::from_toml_str(include_str!("../../../modules-fixtures/pattern/inventory/module.toml"))
}

/// Resolves the color one row paints, from its own signals only (never the
/// module-wide staleness — that is layered on top by
/// [`crate::renderkit::rows::render_rows`] via [`ActionableRow::staleness`]).
/// Priority order (most severe first): unpinned-in-gate (RED) > drifted or
/// stale-run (amber) > quiet.
fn row_color(row: &PatternRow) -> Color {
    if row.is_unpinned_in_gate() {
        Color::Red
    } else if row.is_drifted() || row.is_stale_run() {
        Color::Amber
    } else {
        Color::DimWhite
    }
}

/// Renders `state` against `contract` into a [`ModuleFrame`].
///
/// # Errors
///
/// See [`build_frame`].
pub fn render(contract: &ModuleContract, state: &PatternGlassState) -> Result<ModuleFrame, RenderError> {
    let unpinned_in_gate_count = state.rows.iter().filter(|row| row.is_unpinned_in_gate()).count();
    let drifted_count = state.rows.iter().filter(|row| row.is_drifted()).count();
    let stale_run_count = state.rows.iter().filter(|row| row.is_stale_run()).count();
    let pinned_count = state.rows.iter().filter(|row| row.pin_state.is_pinned()).count();

    let mut alarms = Vec::new();
    if unpinned_in_gate_count > 0 {
        alarms.push(ActiveAlarm::new("pattern_unpinned_in_gate", format!("{unpinned_in_gate_count} pattern(s)")));
    }
    if drifted_count > 0 {
        alarms.push(ActiveAlarm::new("pattern_drifted", format!("{drifted_count} pattern(s)")));
    }
    if stale_run_count > 0 {
        alarms.push(ActiveAlarm::new("pattern_stale_run", format!("{stale_run_count} pattern(s)")));
    }
    if state.rows.len() > TOP_PATTERN_ROWS {
        alarms.push(ActiveAlarm::new("pattern_feed_overflow", format!("{} pattern(s)", state.rows.len())));
    }

    let headline = format!("{} pattern(s), {pinned_count} pinned", state.rows.len());
    let computed_color = if unpinned_in_gate_count > 0 {
        Color::Red
    } else if drifted_count > 0 || stale_run_count > 0 {
        Color::Amber
    } else {
        Color::DimWhite
    };
    let headline_color = resolve_headline_color(computed_color, state.staleness);

    let rows: Vec<ActionableRow> = state
        .rows
        .iter()
        .take(TOP_PATTERN_ROWS)
        .map(|row| {
            let model = row.last_model.as_deref().unwrap_or("-");
            let receipt = row.last_receipt.as_deref().unwrap_or("-");
            ActionableRow::new(
                row.pattern.clone(),
                format!("{} \u{b7} hash={} \u{b7} model={model} \u{b7} receipt={receipt}", row.pin_state, short_hash(&row.content_hash)),
                row_color(row),
                state.staleness,
            )
        })
        .collect();

    let alarms = suppress_alarms_when_stale(alarms, state.staleness);
    build_frame(contract, headline, headline_color, &rows, &alarms)
}

/// Shortens a content-hash to its first 12 hex characters for row-text
/// display (a full 64-character SHA-256 digest would dominate a single
/// actionable-row line); returns `hash` unchanged if it is already shorter.
fn short_hash(hash: &str) -> &str {
    hash.get(0..12).unwrap_or(hash)
}

/// The healthy fixture: two pinned patterns, both run recently, no gate
/// context concerns.
#[must_use]
pub fn fixture_healthy() -> PatternGlassState {
    PatternGlassState {
        rows: vec![
            PatternRow::new(
                "summarize",
                "a".repeat(64),
                PatternPinState::Pinned,
                true,
                Some("claude-sonnet-5".to_string()),
                Some("r-1".to_string()),
                Some(0),
            ),
            PatternRow::new(
                "extract_wisdom",
                "b".repeat(64),
                PatternPinState::Pinned,
                true,
                Some("claude-sonnet-5".to_string()),
                Some("r-2".to_string()),
                Some(60_000),
            ),
        ],
        staleness: Staleness::Fresh,
    }
}

/// The degraded fixture: one pinned pattern that has not run within cadence
/// (amber, never green).
#[must_use]
pub fn fixture_degraded() -> PatternGlassState {
    PatternGlassState {
        rows: vec![PatternRow::new(
            "summarize",
            "a".repeat(64),
            PatternPinState::Pinned,
            true,
            Some("claude-sonnet-5".to_string()),
            Some("r-1".to_string()),
            Some(RUN_CADENCE_MS + 1),
        )],
        staleness: Staleness::Fresh,
    }
}

/// The stale fixture: this module's own topic frame has aged past its
/// stale threshold.
#[must_use]
pub fn fixture_stale() -> PatternGlassState {
    let mut state = fixture_degraded();
    state.staleness = Staleness::Stale;
    state
}

/// The flood fixture: an unpinned pattern in a gate context (RED, scanner
/// defect), a drifted pattern (high), a stale-run pattern (medium), and
/// enough additional pinned/fresh rows to exceed [`TOP_PATTERN_ROWS`] — all
/// four registered alarms fire at once (`ALARM_BUDGET` then collapses to the
/// top three).
#[must_use]
pub fn fixture_flood() -> PatternGlassState {
    let mut rows = vec![
        PatternRow::new(
            "unvetted_prompt",
            "c".repeat(64),
            PatternPinState::Unpinned,
            true,
            None,
            None,
            None,
        ),
        PatternRow::new(
            "drifted_pattern",
            "d".repeat(64),
            PatternPinState::Drifted,
            false,
            Some("claude-sonnet-5".to_string()),
            Some("r-3".to_string()),
            Some(0),
        ),
        PatternRow::new(
            "stale_pattern",
            "e".repeat(64),
            PatternPinState::Pinned,
            false,
            Some("claude-sonnet-5".to_string()),
            Some("r-4".to_string()),
            Some(RUN_CADENCE_MS + 1),
        ),
    ];
    for i in 0..TOP_PATTERN_ROWS {
        rows.push(PatternRow::new(
            format!("healthy-{i}"),
            "f".repeat(64),
            PatternPinState::Pinned,
            true,
            Some("claude-sonnet-5".to_string()),
            Some(format!("r-h-{i}")),
            Some(0),
        ));
    }
    PatternGlassState {
        rows,
        staleness: Staleness::Fresh,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        contract, fixture_degraded, fixture_flood, fixture_healthy, fixture_stale, render, short_hash, PatternGlassState,
        PatternPinState, PatternRow, RUN_CADENCE_MS, TOP_PATTERN_ROWS,
    };
    use crate::contract::AlarmPriority;
    use crate::renderkit::{Color, Staleness};

    fn pinned_row(name: &str) -> PatternRow {
        PatternRow::new(name, "a".repeat(64), PatternPinState::Pinned, true, None, None, Some(0))
    }

    // ---- PatternPinState ----------------------------------------------------

    #[test]
    fn pin_state_as_str_matches_wire_strings() {
        assert_eq!(PatternPinState::Pinned.as_str(), "pinned");
        assert_eq!(PatternPinState::Unpinned.as_str(), "unpinned");
        assert_eq!(PatternPinState::Drifted.as_str(), "drifted");
    }

    #[test]
    fn pin_state_display_matches_as_str() {
        assert_eq!(PatternPinState::Drifted.to_string(), "drifted");
    }

    #[test]
    fn pin_state_is_pinned_true_only_for_pinned() {
        assert!(PatternPinState::Pinned.is_pinned());
        assert!(!PatternPinState::Unpinned.is_pinned());
        assert!(!PatternPinState::Drifted.is_pinned());
    }

    #[test]
    fn pin_state_variants_are_pairwise_distinct() {
        assert_ne!(PatternPinState::Pinned, PatternPinState::Unpinned);
        assert_ne!(PatternPinState::Unpinned, PatternPinState::Drifted);
        assert_ne!(PatternPinState::Pinned, PatternPinState::Drifted);
    }

    #[test]
    fn pin_state_is_copy() {
        let a = PatternPinState::Pinned;
        let b = a;
        assert_eq!(a, b);
    }

    // ---- PatternRow: is_unpinned_in_gate --------------------------------------

    #[test]
    fn unpinned_in_gate_true_for_unpinned_pattern_in_gate_context() {
        let row = PatternRow::new("x", "h", PatternPinState::Unpinned, true, None, None, None);
        assert!(row.is_unpinned_in_gate());
    }

    #[test]
    fn unpinned_in_gate_true_for_drifted_pattern_in_gate_context() {
        let row = PatternRow::new("x", "h", PatternPinState::Drifted, true, None, None, None);
        assert!(row.is_unpinned_in_gate());
    }

    #[test]
    fn unpinned_in_gate_false_for_pinned_pattern_in_gate_context() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, true, None, None, None);
        assert!(!row.is_unpinned_in_gate());
    }

    #[test]
    fn unpinned_in_gate_false_for_unpinned_pattern_in_advisory_context() {
        let row = PatternRow::new("x", "h", PatternPinState::Unpinned, false, None, None, None);
        assert!(!row.is_unpinned_in_gate());
    }

    #[test]
    fn unpinned_in_gate_false_for_drifted_pattern_in_advisory_context() {
        let row = PatternRow::new("x", "h", PatternPinState::Drifted, false, None, None, None);
        assert!(!row.is_unpinned_in_gate());
    }

    #[test]
    fn unpinned_in_gate_false_for_pinned_pattern_in_advisory_context() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, None);
        assert!(!row.is_unpinned_in_gate());
    }

    // ---- PatternRow: is_drifted -----------------------------------------------

    #[test]
    fn is_drifted_true_only_for_drifted_state() {
        assert!(PatternRow::new("x", "h", PatternPinState::Drifted, false, None, None, None).is_drifted());
        assert!(!PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, None).is_drifted());
        assert!(!PatternRow::new("x", "h", PatternPinState::Unpinned, false, None, None, None).is_drifted());
    }

    #[test]
    fn is_drifted_is_independent_of_gate_context() {
        let gated = PatternRow::new("x", "h", PatternPinState::Drifted, true, None, None, None);
        let advisory = PatternRow::new("x", "h", PatternPinState::Drifted, false, None, None, None);
        assert!(gated.is_drifted());
        assert!(advisory.is_drifted());
    }

    // ---- PatternRow: is_stale_run -----------------------------------------------

    #[test]
    fn stale_run_false_at_zero_age() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, Some(0));
        assert!(!row.is_stale_run());
    }

    #[test]
    fn stale_run_false_exactly_at_cadence_boundary() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, Some(RUN_CADENCE_MS));
        assert!(!row.is_stale_run());
    }

    #[test]
    fn stale_run_true_just_past_cadence_boundary() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, Some(RUN_CADENCE_MS + 1));
        assert!(row.is_stale_run());
    }

    #[test]
    fn stale_run_true_when_never_run() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, None);
        assert!(row.is_stale_run());
    }

    #[test]
    fn stale_run_true_for_a_very_old_run() {
        let row = PatternRow::new("x", "h", PatternPinState::Pinned, false, None, None, Some(u64::MAX));
        assert!(row.is_stale_run());
    }

    // ---- short_hash -------------------------------------------------------------

    #[test]
    fn short_hash_truncates_a_full_digest_to_twelve_chars() {
        let hash = "a".repeat(64);
        assert_eq!(short_hash(&hash).len(), 12);
    }

    #[test]
    fn short_hash_leaves_a_shorter_string_unchanged() {
        assert_eq!(short_hash("abc"), "abc");
    }

    #[test]
    fn short_hash_handles_empty_string() {
        assert_eq!(short_hash(""), "");
    }

    // ---- contract() ---------------------------------------------------------------

    #[test]
    fn contract_parses_and_registers_four_alarms() {
        let contract = contract().expect("valid");
        assert_eq!(contract.alarm_count(), 4);
    }

    #[test]
    fn contract_topic_is_pattern_inventory() {
        let contract = contract().expect("valid");
        assert_eq!(contract.topic(), "lattice://pattern/inventory");
    }

    #[test]
    fn contract_registers_every_alarm_id_this_module_can_fire() {
        let contract = contract().expect("valid");
        for id in ["pattern_unpinned_in_gate", "pattern_drifted", "pattern_stale_run", "pattern_feed_overflow"] {
            assert!(contract.is_registered(id), "missing alarm id '{id}'");
        }
    }

    #[test]
    fn contract_unpinned_in_gate_alarm_is_critical_priority() {
        let contract = contract().expect("valid");
        let def = contract.alarm("pattern_unpinned_in_gate").expect("registered");
        assert_eq!(def.priority, AlarmPriority::Critical);
    }

    #[test]
    fn contract_drifted_alarm_is_high_priority() {
        let contract = contract().expect("valid");
        let def = contract.alarm("pattern_drifted").expect("registered");
        assert_eq!(def.priority, AlarmPriority::High);
    }

    #[test]
    fn contract_stale_run_alarm_is_medium_priority() {
        let contract = contract().expect("valid");
        let def = contract.alarm("pattern_stale_run").expect("registered");
        assert_eq!(def.priority, AlarmPriority::Medium);
    }

    #[test]
    fn contract_feed_overflow_alarm_is_low_priority() {
        let contract = contract().expect("valid");
        let def = contract.alarm("pattern_feed_overflow").expect("registered");
        assert_eq!(def.priority, AlarmPriority::Low);
    }

    // ---- render(): healthy fixture --------------------------------------------

    #[test]
    fn healthy_fixture_renders_quiet() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn healthy_fixture_headline_reports_pinned_count() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.headline.contains("2 pattern(s)"));
        assert!(frame.headline.contains("2 pinned"));
    }

    #[test]
    fn healthy_fixture_rows_are_all_dim_white() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows.iter().all(|row| row.color == Color::DimWhite));
    }

    #[test]
    fn healthy_fixture_row_text_includes_pattern_name() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows[0].text.contains("summarize"));
    }

    #[test]
    fn healthy_fixture_row_text_includes_model_and_receipt() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows[0].text.contains("claude-sonnet-5"));
        assert!(frame.rows[0].text.contains("r-1"));
    }

    #[test]
    fn healthy_fixture_row_text_includes_pinned_label() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_healthy()).expect("valid");
        assert!(frame.rows[0].text.contains("pinned"));
    }

    // ---- render(): degraded fixture --------------------------------------------

    #[test]
    fn degraded_fixture_headline_paints_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.headline_color, Color::Amber);
    }

    #[test]
    fn degraded_fixture_never_paints_green() {
        // Structural: there is no green in the Color grammar at all, but
        // this test pins the *specific* non-green color a stale-run pattern
        // actually gets.
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_ne!(frame.headline_color.as_str(), "green");
        assert_eq!(frame.headline_color, Color::Amber);
    }

    #[test]
    fn degraded_fixture_fires_only_the_stale_run_alarm() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["pattern_stale_run"]);
    }

    #[test]
    fn degraded_fixture_row_is_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Amber);
    }

    #[test]
    fn degraded_fixture_has_attention() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_degraded()).expect("valid");
        assert!(frame.has_attention());
    }

    // ---- render(): stale fixture (frame-level staleness) ------------------------

    #[test]
    fn stale_fixture_forces_grey_never_green_and_drops_alarms() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert_eq!(frame.headline_color, Color::Grey);
        assert!(frame.rows.iter().all(|row| row.color == Color::Grey));
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn stale_fixture_row_carries_the_stale_glyph() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_stale()).expect("valid");
        assert!(frame.rows[0].text.contains("stale"));
    }

    // ---- render(): flood fixture --------------------------------------------

    #[test]
    fn flood_fixture_collapses_to_top_three_with_one_suppressed() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 3);
        assert_eq!(frame.alarms.suppressed_count, 1);
    }

    #[test]
    fn flood_fixture_highest_priority_shown_first_is_unpinned_in_gate() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.alarms.shown[0].id, "pattern_unpinned_in_gate");
        assert_eq!(frame.alarms.shown[0].priority, AlarmPriority::Critical);
    }

    #[test]
    fn flood_fixture_suppresses_the_lowest_priority_alarm() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"pattern_feed_overflow"), "the lowest-priority alarm must be the one suppressed");
    }

    #[test]
    fn flood_fixture_first_row_unpinned_in_gate_is_red() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Red);
    }

    #[test]
    fn flood_fixture_second_row_drifted_is_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows[1].color, Color::Amber);
    }

    #[test]
    fn flood_fixture_third_row_stale_run_is_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows[2].color, Color::Amber);
    }

    #[test]
    fn flood_fixture_rows_are_capped_at_the_row_budget() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.rows.len(), TOP_PATTERN_ROWS);
    }

    #[test]
    fn flood_fixture_headline_paints_red_not_amber() {
        let contract = contract().expect("valid");
        let frame = render(&contract, &fixture_flood()).expect("valid");
        assert_eq!(frame.headline_color, Color::Red);
    }

    // ---- render(): direct construction (beyond the four canned fixtures) ---------

    #[test]
    fn empty_state_renders_fully_quiet() {
        let contract = contract().expect("valid");
        let state = PatternGlassState { rows: Vec::new(), staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.is_quiet());
        assert!(frame.rows.is_empty());
    }

    #[test]
    fn empty_state_headline_reports_zero_patterns() {
        let contract = contract().expect("valid");
        let state = PatternGlassState { rows: Vec::new(), staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.headline.contains("0 pattern(s)"));
    }

    #[test]
    fn a_single_unpinned_pattern_in_advisory_context_never_reddens() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("adv", "h", PatternPinState::Unpinned, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.headline_color, Color::DimWhite);
        assert_eq!(frame.rows[0].color, Color::DimWhite);
    }

    #[test]
    fn a_single_unpinned_pattern_in_advisory_context_fires_no_alarm() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("adv", "h", PatternPinState::Unpinned, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.is_empty());
    }

    #[test]
    fn overflow_alarm_fires_only_once_row_budget_is_exceeded() {
        let contract = contract().expect("valid");
        let rows: Vec<PatternRow> = (0..=TOP_PATTERN_ROWS).map(|i| pinned_row(&format!("p{i}"))).collect();
        let state = PatternGlassState { rows, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"pattern_feed_overflow"));
        assert_eq!(frame.rows.len(), TOP_PATTERN_ROWS);
    }

    #[test]
    fn overflow_alarm_does_not_fire_at_exactly_the_row_budget() {
        let contract = contract().expect("valid");
        let rows: Vec<PatternRow> = (0..TOP_PATTERN_ROWS).map(|i| pinned_row(&format!("p{i}"))).collect();
        let state = PatternGlassState { rows, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(!ids.contains(&"pattern_feed_overflow"));
    }

    #[test]
    fn a_drifted_pattern_alone_fires_only_the_drifted_alarm() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("d", "h", PatternPinState::Drifted, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["pattern_drifted"]);
    }

    #[test]
    fn a_drifted_pattern_in_a_gate_context_fires_both_unpinned_in_gate_and_drifted() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("d", "h", PatternPinState::Drifted, true, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        let ids: Vec<&str> = frame.alarms.shown.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"pattern_unpinned_in_gate"));
        assert!(ids.contains(&"pattern_drifted"));
    }

    #[test]
    fn a_drifted_pattern_in_a_gate_context_row_is_red_not_amber() {
        // Row-level priority: unpinned-in-gate outranks plain drift.
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("d", "h", PatternPinState::Drifted, true, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert_eq!(frame.rows[0].color, Color::Red);
    }

    #[test]
    fn all_pinned_and_recently_run_rows_never_fire_any_alarm() {
        let contract = contract().expect("valid");
        let rows: Vec<PatternRow> = (0..5).map(|i| pinned_row(&format!("p{i}"))).collect();
        let state = PatternGlassState { rows, staleness: Staleness::Fresh };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.alarms.shown.is_empty());
        assert!(frame.is_quiet());
    }

    #[test]
    fn missing_last_model_and_receipt_render_the_placeholder_dash() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("p", "h", PatternPinState::Pinned, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("model=-"));
        assert!(frame.rows[0].text.contains("receipt=-"));
    }

    #[test]
    fn a_row_content_hash_is_rendered_shortened() {
        let contract = contract().expect("valid");
        let full_hash = "1234567890abcdef".repeat(4);
        let state = PatternGlassState {
            rows: vec![PatternRow::new("p", full_hash.clone(), PatternPinState::Pinned, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(!frame.rows[0].text.contains(&full_hash), "the full 64-char hash must not dominate the row");
        assert!(frame.rows[0].text.contains(&full_hash[0..12]));
    }

    #[test]
    fn unpinned_state_row_text_shows_unpinned_label() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("p", "h", PatternPinState::Unpinned, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("unpinned"));
    }

    #[test]
    fn drifted_state_row_text_shows_drifted_label() {
        let contract = contract().expect("valid");
        let state = PatternGlassState {
            rows: vec![PatternRow::new("p", "h", PatternPinState::Drifted, false, None, None, Some(0))],
            staleness: Staleness::Fresh,
        };
        let frame = render(&contract, &state).expect("valid");
        assert!(frame.rows[0].text.contains("drifted"));
    }

    #[test]
    fn render_is_deterministic_for_the_same_state() {
        let contract = contract().expect("valid");
        let a = render(&contract, &fixture_healthy()).expect("valid");
        let b = render(&contract, &fixture_healthy()).expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn render_propagates_too_many_rows_error_is_never_reachable_via_public_fixtures() {
        // build_frame's row cap is enforced AFTER truncation to
        // TOP_PATTERN_ROWS inside render(), so no fixture in this module can
        // ever trip RenderError::TooManyRows -- this test pins that
        // structural guarantee for the canned fixtures.
        let contract = contract().expect("valid");
        assert!(render(&contract, &fixture_healthy()).is_ok());
        assert!(render(&contract, &fixture_degraded()).is_ok());
        assert!(render(&contract, &fixture_stale()).is_ok());
        assert!(render(&contract, &fixture_flood()).is_ok());
    }

    #[test]
    fn pattern_glass_state_is_clonable_and_comparable() {
        let a = fixture_healthy();
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn pattern_row_is_clonable_and_comparable() {
        let a = pinned_row("p");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_pattern_rows_are_not_equal() {
        let a = pinned_row("p1");
        let b = pinned_row("p2");
        assert_ne!(a, b);
    }
}
