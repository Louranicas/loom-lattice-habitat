//! Shared rendering scaffolding for the bay Glass modules
//! ([`crate::modules::command`], [`crate::modules::dev`],
//! [`crate::modules::fleet`]) built by the T1.4 fiber (`DESIGN_P1.md` T1.4
//! row, `specs/TAB_TOPOLOGY_AND_GLASS.md` §5). Every concrete module
//! composes its own typed state into a [`ModuleFrame`] through
//! [`build_frame`], reusing the render kit's row-budget
//! ([`crate::renderkit::rows::render_rows`]) and alarm-budget
//! ([`crate::renderkit::budget::collapse`]) pipelines rather than
//! reimplementing them — this file adds a shared per-module envelope on top
//! of those frozen (T1.2, B1-sealed) primitives, it does not fork them
//! (`DESIGN_P1.md` §2 cross-fiber contract).
//!
//! # One helper, one JSON
//!
//! Per the S1008517 anti-storm law (`DESIGN_P1.md` §1), every glass module
//! subscribes to exactly one daemon topic, so a module's entire frame
//! shares one staleness classification. [`resolve_headline_color`] and each
//! module's own row construction apply that single staleness consistently
//! rather than letting individual rows disagree about how stale the
//! module's one topic currently is.

use crate::contract::ModuleContract;
use crate::renderkit::{
    collapse, render_rows, ActionableRow, ActiveAlarm, AlarmBudgetResult, Color, RenderError,
    RenderedRow, Staleness,
};

/// A rendered bay-glass module frame: a one-line headline (the module's own
/// scalar/summary content, e.g. a dot row or a depth/age line), its
/// resolved actionable rows, and its budget-collapsed alarm set. Every
/// concrete glass module in [`crate::modules`] produces one of these from
/// its own typed state via [`build_frame`].
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleFrame {
    /// The module's own one-line summary text (empty for a module whose
    /// entire content is row-shaped).
    pub headline: String,
    /// The color the headline paints.
    pub headline_color: Color,
    /// The module's resolved actionable rows.
    pub rows: Vec<RenderedRow>,
    /// The module's budget-collapsed active alarms.
    pub alarms: AlarmBudgetResult,
}

impl ModuleFrame {
    /// Returns `true` if the module is fully quiet-dark: every row, the
    /// headline, and every shown alarm paint [`Color::DimWhite`] — the
    /// ISA-18.2 "healthy = no color" state
    /// (`specs/TAB_TOPOLOGY_AND_GLASS.md` §3 "Quiet-dark cockpit"). A shown
    /// `Journal`-priority alarm paints `DimWhite`
    /// ([`crate::renderkit::color::Color::from_alarm_priority`]) and so does
    /// not, by itself, break quiet — it is a non-actionable diagnostic, not
    /// an attention item (mirrors
    /// [`crate::renderkit::spine::AttentionCounts`]'s exclusion of
    /// `Journal` from its rollup).
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.headline_color == Color::DimWhite
            && self.rows.iter().all(|row| row.color == Color::DimWhite)
            && self.alarms.shown.iter().all(|alarm| alarm.color == Color::DimWhite)
    }

    /// Returns `true` if any row, the headline, or any shown alarm paints
    /// an attention-bearing color (`Amber`/`Red`/`Violet`) — the logical
    /// negation of [`ModuleFrame::is_quiet`], expressed directly rather than
    /// via `!is_quiet()` so a future non-exhaustive addition to either
    /// method cannot silently drift the two out of sync.
    #[must_use]
    pub fn has_attention(&self) -> bool {
        self.headline_color.is_attention_bearing()
            || self.rows.iter().any(|row| row.color.is_attention_bearing())
            || self.alarms.shown.iter().any(|alarm| alarm.color.is_attention_bearing())
    }
}

/// Builds a [`ModuleFrame`] from a headline, candidate rows, and candidate
/// active alarms — the one shared assembly point every concrete glass
/// module's own `render` function calls after translating its typed state
/// into these render-kit primitives.
///
/// # Errors
///
/// Returns [`RenderError::TooManyRows`] if `rows` exceeds the Universal
/// Spine's per-module row budget, or [`RenderError::UnregisteredAlarm`] if
/// any `alarms` entry references an id absent from `contract`'s ISA-18.2
/// alarm table.
pub fn build_frame(
    contract: &ModuleContract,
    headline: impl Into<String>,
    headline_color: Color,
    rows: &[ActionableRow],
    alarms: &[ActiveAlarm],
) -> Result<ModuleFrame, RenderError> {
    Ok(ModuleFrame {
        headline: headline.into(),
        headline_color,
        rows: render_rows(rows)?,
        alarms: collapse(contract, alarms)?,
    })
}

/// Suppresses every candidate alarm when a module's own topic-frame
/// staleness is [`Staleness::Stale`]: the daemon cannot currently verify a
/// threshold condition it no longer has fresh data for, so a stale frame
/// asserts nothing rather than continuing to advertise a possibly-outdated
/// alarm (mirrors [`crate::fixtures::stale`]'s own convention of supplying
/// an empty active-alarm list for its stale scenario). Every concrete
/// module's `render` function should route its candidate alarm list through
/// this before calling [`build_frame`].
#[must_use]
pub fn suppress_alarms_when_stale(
    alarms: Vec<ActiveAlarm>,
    staleness: Staleness,
) -> Vec<ActiveAlarm> {
    if staleness.is_stale() {
        Vec::new()
    } else {
        alarms
    }
}

/// Resolves a module's headline color against its topic-frame staleness:
/// stale data is always forced to [`Color::Grey`], regardless of what
/// threshold logic computed for `computed` — the same law
/// [`crate::renderkit::rows::render_rows`] already enforces per row
/// (`specs/TAB_TOPOLOGY_AND_GLASS.md` §3: "stale never renders green"; here,
/// stale never keeps advertising its last-known alarm color either).
#[must_use]
pub fn resolve_headline_color(computed: Color, staleness: Staleness) -> Color {
    if staleness.is_stale() {
        staleness.color()
    } else {
        computed
    }
}

/// Lattice-wide attention class (the Herdr attention math driving the
/// Universal Spine's line-3 rollup, `specs/TAB_TOPOLOGY_AND_GLASS.md` §2:
/// `"ATTN ⛔0 ✋0 ◐3"`): blocked, needs-human, done-unseen, declared in
/// ascending [`Ord`] severity so a descending sort puts the most severe
/// class first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttentionClass {
    /// Done but unseen (◐) — least severe of the three.
    DoneUnseen,
    /// Needs a human (✋).
    NeedsHuman,
    /// Blocked (⛔) — most severe.
    Blocked,
}

impl AttentionClass {
    /// Returns this class's Herdr attention glyph.
    #[must_use]
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Blocked => "⛔",
            Self::NeedsHuman => "✋",
            Self::DoneUnseen => "◐",
        }
    }

    /// Returns the color this attention class paints.
    #[must_use]
    pub fn color(self) -> Color {
        match self {
            Self::Blocked => Color::Red,
            Self::NeedsHuman => Color::Amber,
            Self::DoneUnseen => Color::Cyan,
        }
    }
}

/// A seated loom's state glyph, shared by the Dev Glass `loom_seats` module
/// and the Fleet Glass `seats` module (`DESIGN_P1.md` T1.6 row's glyph set
/// `"⛔✋◐▶✓?"` — reused here since both modules render "a loom seat's state
/// glyph" per `specs/TAB_TOPOLOGY_AND_GLASS.md` §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeatState {
    /// Blocked (⛔).
    Blocked,
    /// Needs a human (✋).
    NeedsHuman,
    /// Done but unseen (◐).
    DoneUnseen,
    /// Actively running (▶).
    Running,
    /// Complete/acknowledged (✓).
    Complete,
    /// Unknown/unclassified (`?`).
    Unknown,
}

impl SeatState {
    /// Returns this state's navigator glyph.
    #[must_use]
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Blocked => "⛔",
            Self::NeedsHuman => "✋",
            Self::DoneUnseen => "◐",
            Self::Running => "▶",
            Self::Complete => "✓",
            Self::Unknown => "?",
        }
    }

    /// Returns the color this seat state paints.
    #[must_use]
    pub fn color(self) -> Color {
        match self {
            Self::Blocked => Color::Red,
            Self::NeedsHuman => Color::Amber,
            Self::DoneUnseen => Color::Cyan,
            Self::Running | Self::Complete => Color::DimWhite,
            Self::Unknown => Color::Grey,
        }
    }
}

/// Truncates `line` to at most `max_chars` Unicode scalar values, appending
/// a single `…` marker when truncation actually shortened the text (never
/// appended when `line` already fit within `max_chars`).
#[must_use]
pub fn truncate_line(line: &str, max_chars: usize) -> String {
    if line.chars().count() <= max_chars {
        return line.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let truncated: String = line.chars().take(keep).collect();
    format!("{truncated}…")
}

#[cfg(test)]
mod fixtures_tests {
    use super::{build_frame, truncate_line, AttentionClass, ModuleFrame, SeatState};
    use crate::contract::{AlarmDef, AlarmPriority, ModuleContract};
    use crate::renderkit::{ActionableRow, ActiveAlarm, Color, RenderError, Staleness};

    fn contract() -> ModuleContract {
        ModuleContract::new(
            "support-test",
            "Support Test",
            "lattice://support-test",
            vec![AlarmDef {
                id: "a1".to_string(),
                priority: AlarmPriority::High,
                message: "m".to_string(),
            }],
        )
        .expect("valid contract")
    }

    #[test]
    fn build_frame_assembles_headline_rows_and_alarms() {
        let contract = contract();
        let rows = vec![ActionableRow::new("r1", "v1", Color::DimWhite, Staleness::Fresh)];
        let alarms = vec![ActiveAlarm::new("a1", "")];
        let frame = build_frame(&contract, "hello", Color::DimWhite, &rows, &alarms).expect("valid");
        assert_eq!(frame.headline, "hello");
        assert_eq!(frame.rows.len(), 1);
        assert_eq!(frame.alarms.shown.len(), 1);
    }

    #[test]
    fn suppress_alarms_when_stale_empties_the_list_when_stale() {
        let alarms = vec![ActiveAlarm::new("a1", "")];
        let result = super::suppress_alarms_when_stale(alarms, Staleness::Stale);
        assert!(result.is_empty());
    }

    #[test]
    fn suppress_alarms_when_stale_passes_through_when_fresh() {
        let alarms = vec![ActiveAlarm::new("a1", "")];
        let result = super::suppress_alarms_when_stale(alarms.clone(), Staleness::Fresh);
        assert_eq!(result, alarms);
    }

    #[test]
    fn suppress_alarms_when_stale_passes_through_when_aging() {
        let alarms = vec![ActiveAlarm::new("a1", "")];
        let result = super::suppress_alarms_when_stale(alarms.clone(), Staleness::Aging);
        assert_eq!(result, alarms);
    }

    #[test]
    fn suppress_alarms_when_stale_is_a_no_op_on_an_already_empty_list() {
        let result = super::suppress_alarms_when_stale(Vec::new(), Staleness::Stale);
        assert!(result.is_empty());
    }

    #[test]
    fn build_frame_propagates_unregistered_alarm_error() {
        let contract = contract();
        let alarms = vec![ActiveAlarm::new("ghost", "")];
        let err = build_frame(&contract, "", Color::DimWhite, &[], &alarms).expect_err("must refuse");
        assert!(matches!(err, RenderError::UnregisteredAlarm(id) if id == "ghost"));
    }

    #[test]
    fn build_frame_propagates_too_many_rows_error() {
        let contract = contract();
        let rows: Vec<ActionableRow> = (0..10)
            .map(|i| ActionableRow::new(format!("r{i}"), "v", Color::DimWhite, Staleness::Fresh))
            .collect();
        let err = build_frame(&contract, "", Color::DimWhite, &rows, &[]).expect_err("must refuse");
        assert!(matches!(err, RenderError::TooManyRows { .. }));
    }

    #[test]
    fn module_frame_is_quiet_true_when_everything_dim_and_no_alarms() {
        let contract = contract();
        let rows = vec![ActionableRow::new("r1", "v1", Color::DimWhite, Staleness::Fresh)];
        let frame = build_frame(&contract, "", Color::DimWhite, &rows, &[]).expect("valid");
        assert!(frame.is_quiet());
        assert!(!frame.has_attention());
    }

    #[test]
    fn module_frame_is_quiet_false_when_headline_paints_attention() {
        let contract = contract();
        let frame = build_frame(&contract, "note", Color::Amber, &[], &[]).expect("valid");
        assert!(!frame.is_quiet());
        assert!(frame.has_attention());
    }

    #[test]
    fn module_frame_has_attention_true_when_an_alarm_is_shown() {
        let contract = contract();
        let alarms = vec![ActiveAlarm::new("a1", "")];
        let frame = build_frame(&contract, "", Color::DimWhite, &[], &alarms).expect("valid");
        assert!(frame.has_attention());
    }

    #[test]
    fn a_shown_journal_priority_alarm_does_not_break_quiet() {
        let contract = ModuleContract::new(
            "journal-test",
            "Journal Test",
            "lattice://journal-test",
            vec![AlarmDef {
                id: "j1".to_string(),
                priority: AlarmPriority::Journal,
                message: "diagnostic".to_string(),
            }],
        )
        .expect("valid contract");
        let alarms = vec![ActiveAlarm::new("j1", "")];
        let frame = build_frame(&contract, "", Color::DimWhite, &[], &alarms).expect("valid");
        assert_eq!(frame.alarms.shown.len(), 1);
        assert!(frame.is_quiet(), "a journal-priority alarm is a diagnostic, not attention");
        assert!(!frame.has_attention());
    }

    #[test]
    fn module_frame_has_attention_true_when_a_row_paints_attention() {
        let contract = contract();
        let rows = vec![ActionableRow::new("r1", "v1", Color::Red, Staleness::Fresh)];
        let frame = build_frame(&contract, "", Color::DimWhite, &rows, &[]).expect("valid");
        assert!(frame.has_attention());
    }

    #[test]
    fn resolve_headline_color_forces_grey_when_stale() {
        let resolved = super::resolve_headline_color(Color::Red, Staleness::Stale);
        assert_eq!(resolved, Color::Grey);
    }

    #[test]
    fn resolve_headline_color_keeps_computed_color_when_fresh() {
        let resolved = super::resolve_headline_color(Color::Red, Staleness::Fresh);
        assert_eq!(resolved, Color::Red);
    }

    #[test]
    fn resolve_headline_color_keeps_computed_color_when_aging() {
        let resolved = super::resolve_headline_color(Color::Amber, Staleness::Aging);
        assert_eq!(resolved, Color::Amber);
    }

    #[test]
    fn attention_class_ordering_places_blocked_highest() {
        assert!(AttentionClass::Blocked > AttentionClass::NeedsHuman);
        assert!(AttentionClass::NeedsHuman > AttentionClass::DoneUnseen);
    }

    #[test]
    fn attention_class_glyphs_are_pairwise_distinct() {
        let glyphs = [
            AttentionClass::Blocked.glyph(),
            AttentionClass::NeedsHuman.glyph(),
            AttentionClass::DoneUnseen.glyph(),
        ];
        let unique: std::collections::HashSet<_> = glyphs.iter().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn attention_class_colors_match_the_fixed_grammar() {
        assert_eq!(AttentionClass::Blocked.color(), Color::Red);
        assert_eq!(AttentionClass::NeedsHuman.color(), Color::Amber);
        assert_eq!(AttentionClass::DoneUnseen.color(), Color::Cyan);
    }

    #[test]
    fn seat_state_glyphs_match_the_navigator_glyph_set() {
        assert_eq!(SeatState::Blocked.glyph(), "⛔");
        assert_eq!(SeatState::NeedsHuman.glyph(), "✋");
        assert_eq!(SeatState::DoneUnseen.glyph(), "◐");
        assert_eq!(SeatState::Running.glyph(), "▶");
        assert_eq!(SeatState::Complete.glyph(), "✓");
        assert_eq!(SeatState::Unknown.glyph(), "?");
    }

    #[test]
    fn seat_state_unknown_is_grey_not_an_alarm_color() {
        let color = SeatState::Unknown.color();
        assert_eq!(color, Color::Grey);
        assert!(!color.is_attention_bearing());
    }

    #[test]
    fn seat_state_running_and_complete_are_quiet_dim_white() {
        assert_eq!(SeatState::Running.color(), Color::DimWhite);
        assert_eq!(SeatState::Complete.color(), Color::DimWhite);
    }

    #[test]
    fn truncate_line_leaves_short_lines_unchanged() {
        assert_eq!(truncate_line("short", 10), "short");
    }

    #[test]
    fn truncate_line_leaves_exact_boundary_unchanged() {
        assert_eq!(truncate_line("exact", 5), "exact");
    }

    #[test]
    fn truncate_line_shortens_and_marks_overlong_lines() {
        let out = truncate_line("this line is far too long", 10);
        assert_eq!(out.chars().count(), 10);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn truncate_line_zero_budget_renders_only_the_marker() {
        assert_eq!(truncate_line("anything", 0), "…");
    }

    #[test]
    fn truncate_line_never_adds_a_marker_when_it_did_not_truncate() {
        let out = truncate_line("fits", 4);
        assert!(!out.contains('…'));
    }

    #[test]
    fn module_frame_debug_and_clone_are_available() {
        let frame = ModuleFrame {
            headline: "h".to_string(),
            headline_color: Color::DimWhite,
            rows: Vec::new(),
            alarms: crate::renderkit::AlarmBudgetResult {
                shown: Vec::new(),
                suppressed_count: 0,
            },
        };
        let cloned = frame.clone();
        assert_eq!(format!("{frame:?}"), format!("{cloned:?}"));
    }
}
