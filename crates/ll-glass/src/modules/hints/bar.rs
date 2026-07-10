//! Hints Bar — context chords for the focused bay/slot
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §4, T6.4: "Hints bar —
//! context chords for the focused bay/slot, rendered from the
//! `ResolvedKeymap`"). Renders one single-line footer from a caller-chosen
//! subset of a [`super::view::KeymapView`]'s bindings — the actions that
//! are contextually relevant to whatever the human is currently focused on
//! (e.g. inside a pane: focus/pane/tab actions; inside the sidebar:
//! sidebar-navigation actions). Which actions are "in context" for a given
//! focus is a caller decision (the daemon/CLI wiring layer, outside this
//! fiber's lease) — this module only renders whatever ordered
//! [`HintsBarState::focus_actions`] list it is handed.

use crate::modules::hints::view::{ChordHint, ValidatedKeymapView, ViewError};
use crate::modules::support::truncate_line;
use crate::renderkit::{Color, Staleness};

/// The default one-line character budget a Hints Bar renders within (a
/// generous terminal-line width; callers with a narrower footer pane pass
/// their own budget to [`render_hints_bar`] instead).
pub const DEFAULT_BAR_WIDTH: usize = 96;

/// The separator placed between consecutive rendered chord hints on one
/// bar line.
pub const HINT_SEPARATOR: &str = " \u{b7} ";

/// The pure state a Hints Bar renders from: the currently focused bay/slot
/// labels, the resolved keymap it draws chords from, which of that
/// keymap's actions are contextually relevant right now, and this bar's
/// own topic-frame staleness.
///
/// # Type-enforced trust boundary (Round-2)
///
/// `keymap` is a [`ValidatedKeymapView`], not a plain
/// [`crate::modules::hints::view::KeymapView`] — a live cross-family SHO
/// re-verify found that Round-1's validation was optional-by-convention
/// (documented as an assumption, never checked). Since [`HintsBarState`]
/// cannot be constructed without ALREADY holding a validated view, and
/// [`render_hints_bar`] only ever accepts `&HintsBarState`, an unvalidated
/// keymap can no longer reach this render path at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintsBarState {
    /// The focused bay's display label (e.g. `"Bay 3 — Dev"`).
    pub bay_label: String,
    /// The focused slot's display label (e.g. `"TopRight"`).
    pub slot_label: String,
    /// The resolved keymap this bar draws chords from — already validated
    /// (see this struct's own "Type-enforced trust boundary" doc section).
    pub keymap: ValidatedKeymapView,
    /// The ordered action labels contextually relevant to the current
    /// focus (caller-selected — see the module docs).
    pub focus_actions: Vec<String>,
    /// This bar's own topic-frame staleness.
    pub staleness: Staleness,
}

impl HintsBarState {
    /// Builds a new Hints Bar state from an ALREADY-VALIDATED keymap view.
    #[must_use]
    pub fn new(
        bay_label: impl Into<String>,
        slot_label: impl Into<String>,
        keymap: ValidatedKeymapView,
        focus_actions: Vec<String>,
        staleness: Staleness,
    ) -> Self {
        Self { bay_label: bay_label.into(), slot_label: slot_label.into(), keymap, focus_actions, staleness }
    }
}

/// One rendered Hints Bar frame: a single display line plus the color it
/// paints and how many of [`HintsBarState::focus_actions`] could not be
/// resolved against the supplied keymap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HintsBarFrame {
    /// The bar's fully composed, budget-truncated display text.
    pub text: String,
    /// The color to paint `text` with.
    pub color: Color,
    /// The number of `focus_actions` entries this keymap had no binding
    /// for — an unresolved focus action is a caller/keymap-completeness
    /// defect surface, never silently dropped without a signal.
    pub unresolved_count: usize,
}

/// The separator placed between the focused bay/slot header and the rest
/// of a rendered Hints Bar line — deliberately distinct from
/// [`HINT_SEPARATOR`] so a single-hint line's rendered text never
/// (mis)contains a stray [`HINT_SEPARATOR`] occurrence from its header
/// alone.
const HEADER_SEPARATOR: &str = " \u{2014} ";

/// Renders `state` into a [`HintsBarFrame`] truncated to `max_chars`.
///
/// # Trust boundary (type-enforced, Round-2)
///
/// `state.keymap` is a [`ValidatedKeymapView`] — see
/// [`HintsBarState`]'s own "Type-enforced trust boundary" doc section for
/// why this function no longer merely ASSUMES `state.keymap` passed
/// [`crate::modules::hints::view::KeymapView::validated`]; it is
/// impossible to hand this function a `state` whose keymap did not.
///
/// Resolution order: every entry in [`HintsBarState::focus_actions`] is
/// looked up against [`HintsBarState::keymap`]; resolved entries render as
/// `"<chord> <action>"` joined by [`HINT_SEPARATOR`], and unresolved
/// entries are counted (never silently dropped). Staleness always forces
/// [`Color::Grey`] and appends [`Staleness::glyph`] to the text, exactly as
/// [`crate::renderkit::rows::render_rows`] does for a single row —
/// untrustworthy data must not keep advertising its last known color. The
/// glyph's own width is reserved out of `max_chars` *before* the body is
/// truncated, so a near-budget line's staleness annotation is never itself
/// the part that gets truncated away.
#[must_use]
pub fn render_hints_bar(state: &HintsBarState, max_chars: usize) -> HintsBarFrame {
    let mut resolved: Vec<&ChordHint> = Vec::with_capacity(state.focus_actions.len());
    let mut unresolved_count = 0usize;
    for label in &state.focus_actions {
        match state.keymap.find(label) {
            Some(hint) => resolved.push(hint),
            None => unresolved_count += 1,
        }
    }

    let color = if state.staleness.is_stale() {
        state.staleness.color()
    } else if unresolved_count > 0 {
        Color::Amber
    } else {
        Color::DimWhite
    };

    let body = if state.focus_actions.is_empty() {
        format!("{}{HEADER_SEPARATOR}{}: no context hints", state.bay_label, state.slot_label)
    } else if resolved.is_empty() {
        format!("{}{HEADER_SEPARATOR}{}: {unresolved_count} chord(s) unresolved", state.bay_label, state.slot_label)
    } else {
        let joined: Vec<String> = resolved.iter().map(|hint| hint.display_short()).collect();
        format!("{}{HEADER_SEPARATOR}{}: {}", state.bay_label, state.slot_label, joined.join(HINT_SEPARATOR))
    };

    let glyph = state.staleness.glyph();
    let (body_budget, suffix) = if glyph.is_empty() {
        (max_chars, String::new())
    } else {
        (max_chars.saturating_sub(glyph.chars().count() + 1), format!(" {glyph}"))
    };

    let mut text = truncate_line(&body, body_budget);
    text.push_str(&suffix);

    HintsBarFrame { text, color, unresolved_count }
}

/// The healthy fixture: every focus action resolves against the keymap
/// (`DimWhite`, fresh).
///
/// # Errors
///
/// Returns [`ViewError`] if the fixture's own hard-coded literal ever
/// regressed to a malformed shape (it never should — this is a
/// belt-and-braces `Result` rather than a fixture-construction
/// `.expect()`, honoring the crate's own "no `.expect()` outside
/// `#[cfg(test)]`" law, since this function is `pub` and not itself
/// test-gated). Building [`HintsBarState`] now REQUIRES a
/// [`ValidatedKeymapView`] (see that struct's "Type-enforced trust
/// boundary" doc section), so this fixture validates its own literal via
/// [`ValidatedKeymapView::new`] rather than the unvalidated
/// [`crate::modules::hints::view::KeymapView::new`].
pub fn fixture_healthy() -> Result<HintsBarState, ViewError> {
    let keymap = ValidatedKeymapView::new(
        "lattice-gold",
        vec![
            ChordHint::new("move-focus-left", "Alt+h"),
            ChordHint::new("move-focus-right", "Alt+l"),
            ChordHint::new("next-tab", "Alt+n"),
            ChordHint::new("open-help-overlay", "Alt+/"),
        ],
    )?;
    Ok(HintsBarState::new(
        "Bay 3 — Dev",
        "TopRight",
        keymap,
        vec!["move-focus-left".to_string(), "move-focus-right".to_string(), "open-help-overlay".to_string()],
        Staleness::Fresh,
    ))
}

/// The degraded fixture: one focus action is not bound in the keymap
/// (`Amber`, fresh — an incomplete resolution, not a stale one).
///
/// # Errors
///
/// Propagates [`fixture_healthy`]'s [`ViewError`], if any (see that
/// function's own doc comment).
pub fn fixture_degraded() -> Result<HintsBarState, ViewError> {
    let mut state = fixture_healthy()?;
    state.focus_actions.push("open-loom-board".to_string());
    Ok(state)
}

/// The stale fixture: this bar's own topic frame has aged past its stale
/// threshold (forces `Grey`, regardless of resolution completeness).
///
/// # Errors
///
/// Propagates [`fixture_degraded`]'s [`ViewError`], if any.
pub fn fixture_stale() -> Result<HintsBarState, ViewError> {
    let mut state = fixture_degraded()?;
    state.staleness = Staleness::Stale;
    Ok(state)
}

/// The empty-focus fixture: the caller supplied no contextually relevant
/// actions at all (e.g. focus sits on an unclassified pane) — distinct
/// from an unresolved lookup, since nothing was even attempted.
///
/// # Errors
///
/// Propagates [`fixture_healthy`]'s [`ViewError`], if any.
pub fn fixture_empty_focus() -> Result<HintsBarState, ViewError> {
    let mut state = fixture_healthy()?;
    state.focus_actions.clear();
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::{
        fixture_degraded, fixture_empty_focus, fixture_healthy, fixture_stale, render_hints_bar, HintsBarState,
        DEFAULT_BAR_WIDTH,
    };
    use crate::modules::hints::view::{ChordHint, ValidatedKeymapView};
    use crate::renderkit::{Color, Staleness};

    /// A well-formed, empty [`ValidatedKeymapView`] fixture for tests that
    /// don't care about its contents. `#[cfg(test)]`-only `.expect()` is
    /// house-lawful here.
    fn empty_validated_keymap() -> ValidatedKeymapView {
        ValidatedKeymapView::new("lattice-gold", Vec::new()).expect("empty bindings are always well-formed")
    }

    // ---- HintsBarState::new -------------------------------------------------

    #[test]
    fn new_stores_every_field() {
        let state = HintsBarState::new("Bay 1", "Left", empty_validated_keymap(), vec!["next-tab".to_string()], Staleness::Fresh);
        assert_eq!(state.bay_label, "Bay 1");
        assert_eq!(state.slot_label, "Left");
        assert_eq!(state.focus_actions, vec!["next-tab".to_string()]);
        assert_eq!(state.staleness, Staleness::Fresh);
    }

    // ---- render_hints_bar: healthy -------------------------------------------

    #[test]
    fn healthy_fixture_renders_dim_white() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.color, Color::DimWhite);
    }

    #[test]
    fn healthy_fixture_has_no_unresolved_actions() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.unresolved_count, 0);
    }

    #[test]
    fn healthy_fixture_text_includes_bay_and_slot_labels() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(frame.text.contains("Bay 3 — Dev"));
        assert!(frame.text.contains("TopRight"));
    }

    #[test]
    fn healthy_fixture_text_includes_every_resolved_chord() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(frame.text.contains("Alt+h move-focus-left"));
        assert!(frame.text.contains("Alt+l move-focus-right"));
        assert!(frame.text.contains("Alt+/ open-help-overlay"));
    }

    #[test]
    fn healthy_fixture_carries_no_staleness_glyph() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(!frame.text.contains('⟨'));
    }

    // ---- render_hints_bar: degraded (unresolved action) ----------------------

    #[test]
    fn degraded_fixture_renders_amber() {
        let frame = render_hints_bar(&fixture_degraded().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.color, Color::Amber);
    }

    #[test]
    fn degraded_fixture_counts_exactly_one_unresolved_action() {
        let frame = render_hints_bar(&fixture_degraded().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.unresolved_count, 1);
    }

    #[test]
    fn degraded_fixture_still_renders_the_resolved_chords() {
        let frame = render_hints_bar(&fixture_degraded().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(frame.text.contains("Alt+h move-focus-left"));
    }

    #[test]
    fn degraded_fixture_never_paints_green() {
        let frame = render_hints_bar(&fixture_degraded().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_ne!(frame.color.as_str(), "green");
    }

    // ---- render_hints_bar: stale ----------------------------------------------

    #[test]
    fn stale_fixture_forces_grey_even_though_it_has_an_unresolved_action() {
        let frame = render_hints_bar(&fixture_stale().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.color, Color::Grey);
    }

    #[test]
    fn stale_fixture_still_reports_unresolved_count() {
        let frame = render_hints_bar(&fixture_stale().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.unresolved_count, 1);
    }

    #[test]
    fn stale_fixture_carries_the_stale_glyph() {
        let frame = render_hints_bar(&fixture_stale().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(frame.text.contains("⟨stale⟩"));
    }

    // ---- render_hints_bar: empty focus -----------------------------------------

    #[test]
    fn empty_focus_fixture_renders_dim_white() {
        let frame = render_hints_bar(&fixture_empty_focus().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.color, Color::DimWhite);
    }

    #[test]
    fn empty_focus_fixture_has_zero_unresolved_count() {
        let frame = render_hints_bar(&fixture_empty_focus().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(frame.unresolved_count, 0);
    }

    #[test]
    fn empty_focus_fixture_text_says_no_context_hints() {
        let frame = render_hints_bar(&fixture_empty_focus().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(frame.text.contains("no context hints"));
    }

    // ---- render_hints_bar: fully-unresolved focus -------------------------------

    #[test]
    fn fully_unresolved_focus_reports_the_unresolved_count_in_text() {
        let state = HintsBarState::new(
            "Bay 5",
            "Glass",
            empty_validated_keymap(),
            vec!["next-tab".to_string(), "prev-tab".to_string()],
            Staleness::Fresh,
        );
        let frame = render_hints_bar(&state, super::DEFAULT_BAR_WIDTH);
        assert_eq!(frame.unresolved_count, 2);
        assert!(frame.text.contains("2 chord(s) unresolved"));
    }

    #[test]
    fn fully_unresolved_focus_renders_amber() {
        let state =
            HintsBarState::new("Bay 5", "Glass", empty_validated_keymap(), vec!["next-tab".to_string()], Staleness::Fresh);
        let frame = render_hints_bar(&state, super::DEFAULT_BAR_WIDTH);
        assert_eq!(frame.color, Color::Amber);
    }

    // ---- render_hints_bar: truncation ------------------------------------------

    #[test]
    fn a_narrow_budget_truncates_the_line_and_marks_it() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), 20);
        assert_eq!(frame.text.chars().count(), 20);
        assert!(frame.text.ends_with('…'));
    }

    #[test]
    fn a_generous_budget_never_truncates_a_short_line() {
        let frame = render_hints_bar(&fixture_empty_focus().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(!frame.text.contains('…'));
    }

    #[test]
    fn zero_width_budget_renders_only_the_truncation_marker() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), 0);
        assert_eq!(frame.text, "…");
    }

    // ---- determinism + misc -----------------------------------------------------

    #[test]
    fn render_is_deterministic_for_the_same_state() {
        let a = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        let b = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert_eq!(a, b);
    }

    #[test]
    fn hints_bar_state_is_clonable_and_comparable() {
        let a = fixture_healthy().expect("well-formed fixture");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn default_bar_width_is_a_generous_terminal_line() {
        assert_eq!(DEFAULT_BAR_WIDTH, 96);
    }

    #[test]
    fn hint_separator_is_non_empty() {
        assert!(!super::HINT_SEPARATOR.is_empty());
    }

    #[test]
    fn resolved_entries_are_joined_by_the_hint_separator() {
        let frame = render_hints_bar(&fixture_healthy().expect("well-formed fixture"), DEFAULT_BAR_WIDTH);
        assert!(frame.text.contains(super::HINT_SEPARATOR));
    }

    #[test]
    fn a_single_resolved_action_renders_without_any_separator() {
        let keymap = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")])
            .expect("well-formed keymap");
        let state = HintsBarState::new("Bay 1", "Left", keymap, vec!["next-tab".to_string()], Staleness::Fresh);
        let frame = render_hints_bar(&state, DEFAULT_BAR_WIDTH);
        assert!(!frame.text.contains(super::HINT_SEPARATOR));
        assert!(frame.text.contains("Alt+n next-tab"));
    }

    #[test]
    fn preserves_the_focus_actions_order_in_the_rendered_text() {
        let keymap = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("a", "Alt+a"), ChordHint::new("b", "Alt+b")])
            .expect("well-formed keymap");
        let state =
            HintsBarState::new("Bay 1", "Left", keymap, vec!["b".to_string(), "a".to_string()], Staleness::Fresh);
        let frame = render_hints_bar(&state, DEFAULT_BAR_WIDTH);
        let b_pos = frame.text.find("Alt+b b").expect("b present");
        let a_pos = frame.text.find("Alt+a a").expect("a present");
        assert!(b_pos < a_pos, "focus_actions order must be preserved: {}", frame.text);
    }

    // ---- render-path trust boundary (P6 MED false-chords fix + Round-2) -----

    #[test]
    fn fixture_healthy_keymap_is_well_formed_per_keymap_view_validated() {
        // `fixture_healthy` now REQUIRES its keymap to pass
        // `ValidatedKeymapView::new` internally (it returns `Err` rather
        // than building a `HintsBarState` at all if the literal ever
        // regressed) -- this test is a live, redundancy-as-a-feature
        // regression check that the fixture still succeeds, backing the
        // render path's now TYPE-enforced trust boundary (see
        // `HintsBarState`'s "Type-enforced trust boundary" doc section).
        let state = fixture_healthy();
        assert!(state.is_ok(), "fixture_healthy's keymap must be well-formed: {state:?}");
    }

    #[test]
    fn hints_bar_state_cannot_be_built_from_a_malformed_keymap_the_validation_step_refuses_first() {
        // The Round-2 fix's core guarantee, exercised end to end: a
        // malformed pack (duplicate `action_label`) never reaches
        // `HintsBarState::new` -- `ValidatedKeymapView::new` refuses it
        // first, so there is no path from malformed data to
        // `render_hints_bar` at all, compiler-enforced by
        // `HintsBarState.keymap`'s type.
        let malformed = ValidatedKeymapView::new(
            "custom",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("next-tab", "Ctrl+n")],
        );
        assert!(malformed.is_err(), "a malformed keymap must never validate");
    }
}
