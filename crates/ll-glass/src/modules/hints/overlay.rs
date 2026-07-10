//! `?` Overlay — the per-bay chord cheatsheet
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §4, T6.4: "`?` overlays — a
//! per-bay chord cheatsheet (text-snapshot tested)"). Renders a resolved
//! [`super::view::KeymapView`], grouped into caller-declared
//! [`CheatsheetSection`]s, into a deterministic, multi-line text block a
//! test can assert byte-for-byte (the "text-snapshot tested" acceptance —
//! no live UI, no live zellij).

use crate::modules::hints::view::{ChordHint, ValidatedKeymapView, ViewError};

/// One titled group of actions on a cheatsheet (e.g. `"Navigation"` ->
/// `["move-focus-left", "move-focus-right", ...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheatsheetSection {
    /// The section's display title.
    pub title: String,
    /// The action labels listed under this section, in display order.
    pub action_labels: Vec<String>,
}

impl CheatsheetSection {
    /// Builds a new cheatsheet section.
    #[must_use]
    pub fn new(title: impl Into<String>, action_labels: Vec<String>) -> Self {
        Self { title: title.into(), action_labels }
    }
}

/// One bay's `?` overlay cheatsheet: a display label plus the ordered
/// sections it groups its chords into. The keymap those sections resolve
/// against is supplied separately to [`render_overlay`] (a cheatsheet's
/// grouping is stable across a keymap-pack switch; only the resolved
/// chords change).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BayCheatsheet {
    /// The bay this cheatsheet describes (e.g. `"Bay 3 — Dev"`).
    pub bay_label: String,
    /// The cheatsheet's ordered sections.
    pub sections: Vec<CheatsheetSection>,
}

impl BayCheatsheet {
    /// Builds a new bay cheatsheet.
    #[must_use]
    pub fn new(bay_label: impl Into<String>, sections: Vec<CheatsheetSection>) -> Self {
        Self { bay_label: bay_label.into(), sections }
    }
}

/// One rendered `?` overlay: its display lines (already assembled, ready to
/// print top to bottom) plus how many listed action labels could not be
/// resolved against the supplied keymap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayFrame {
    /// The overlay's fully composed display lines, in render order.
    pub lines: Vec<String>,
    /// The number of action labels this cheatsheet listed that the
    /// supplied keymap had no binding for — rendered inline as `"??"`
    /// rows, never silently dropped.
    pub unresolved_count: usize,
}

/// The footer line every rendered overlay ends with.
const CLOSE_HINT: &str = "Press ? again to close.";

/// Renders `cheatsheet` against `keymap` into an [`OverlayFrame`].
///
/// # Trust boundary (type-enforced, Round-2)
///
/// `keymap` is a [`ValidatedKeymapView`], not a plain
/// [`crate::modules::hints::view::KeymapView`] — a live cross-family SHO
/// re-verify found that Round-1's validation was optional-by-convention
/// (this function only documented the "assumed validated" assumption,
/// never checked it, so a caller could always skip
/// [`crate::modules::hints::view::KeymapView::validated`] and reach this
/// render path anyway with a malformed
/// [`crate::modules::hints::view::KeymapView`]). Since [`ValidatedKeymapView`] can ONLY be
/// produced by passing validation (see that type's own doc comment), and
/// this is now the only type this function accepts, an unvalidated keymap
/// can no longer reach this render path at all — compiler-enforced, not
/// merely documented.
///
/// Layout: one header line (`"<bay> — chord cheatsheet (<pack>)"`), then
/// for each section a blank separator line, a `"<title>:"` line, and one
/// indented row per listed action — `"  <chord>  <action>"` when resolved,
/// or `"  ??  <action> (unresolved)"` when the keymap has no binding for
/// it. A trailing blank line plus [`CLOSE_HINT`] closes the overlay.
#[must_use]
pub fn render_overlay(cheatsheet: &BayCheatsheet, keymap: &ValidatedKeymapView) -> OverlayFrame {
    let mut lines = vec![format!("{} \u{2014} chord cheatsheet ({})", cheatsheet.bay_label, keymap.pack_label)];
    let mut unresolved_count = 0usize;

    for section in &cheatsheet.sections {
        lines.push(String::new());
        lines.push(format!("{}:", section.title));
        for label in &section.action_labels {
            if let Some(hint) = keymap.find(label) {
                lines.push(format!("  {}  {}", hint.chord_label, hint.action_label));
            } else {
                lines.push(format!("  ??  {label} (unresolved)"));
                unresolved_count += 1;
            }
        }
    }

    lines.push(String::new());
    lines.push(CLOSE_HINT.to_string());

    OverlayFrame { lines, unresolved_count }
}

/// The Dev Glass bay's canonical cheatsheet grouping (navigation, tabs,
/// panes, system) — a representative fixture, not the only shape a caller
/// may build.
#[must_use]
pub fn fixture_dev_bay_cheatsheet() -> BayCheatsheet {
    BayCheatsheet::new(
        "Bay 3 \u{2014} Dev",
        vec![
            CheatsheetSection::new(
                "Navigation",
                vec![
                    "move-focus-left".to_string(),
                    "move-focus-right".to_string(),
                    "move-focus-up".to_string(),
                    "move-focus-down".to_string(),
                ],
            ),
            CheatsheetSection::new(
                "Tabs",
                vec!["next-tab".to_string(), "prev-tab".to_string(), "new-tab".to_string(), "close-tab".to_string()],
            ),
            CheatsheetSection::new(
                "Panes",
                vec![
                    "new-pane".to_string(),
                    "close-pane".to_string(),
                    "toggle-floating-pane".to_string(),
                    "toggle-pane-fullscreen".to_string(),
                ],
            ),
            CheatsheetSection::new(
                "System",
                vec![
                    "open-command-palette".to_string(),
                    "open-help-overlay".to_string(),
                    "toggle-keymap-lock".to_string(),
                    "quit-lattice".to_string(),
                ],
            ),
        ],
    )
}

/// A plain-data restatement of the `lattice-gold` pack's full 25-entry
/// `(action, chord)` table (mirrors `ll_cli::profiles::pack::PackId::
/// LatticeGold`'s `LATTICE_GOLD_ENTRIES`, restated here per this module's
/// injected-view-model law — see [`super::view`]'s module docs). Builds via
/// [`ValidatedKeymapView::new`] — [`render_overlay`]'s only accepted type
/// (see its own "Trust boundary" doc section) — rather than the
/// unvalidated [`crate::modules::hints::view::KeymapView::new`].
///
/// # Errors
///
/// Returns [`ViewError`] if this fixture's own hard-coded literal ever
/// regressed to a malformed shape (it never should — a belt-and-braces
/// `Result` rather than a fixture-construction `.expect()`, honoring the
/// crate's "no `.expect()` outside `#[cfg(test)]`" law, since this
/// function is `pub` and not itself test-gated).
pub fn fixture_keymap_lattice_gold() -> Result<ValidatedKeymapView, ViewError> {
    ValidatedKeymapView::new(
        "lattice-gold",
        vec![
            ChordHint::new("move-focus-left", "Alt+h"),
            ChordHint::new("move-focus-right", "Alt+l"),
            ChordHint::new("move-focus-up", "Alt+k"),
            ChordHint::new("move-focus-down", "Alt+j"),
            ChordHint::new("next-tab", "Alt+n"),
            ChordHint::new("prev-tab", "Alt+b"),
            ChordHint::new("new-tab", "Alt+t"),
            ChordHint::new("close-tab", "Alt+w"),
            ChordHint::new("rename-tab", "Alt+r"),
            ChordHint::new("new-pane", "Alt+Enter"),
            ChordHint::new("close-pane", "Alt+x"),
            ChordHint::new("toggle-floating-pane", "Alt+f"),
            ChordHint::new("toggle-pane-fullscreen", "Alt+z"),
            ChordHint::new("open-command-palette", "Alt+Space"),
            ChordHint::new("open-help-overlay", "Alt+/"),
            ChordHint::new("toggle-keymap-lock", "Alt+Escape"),
            ChordHint::new("scroll-up", "Alt+u"),
            ChordHint::new("scroll-down", "Alt+d"),
            ChordHint::new("enter-search-mode", "Alt+s"),
            ChordHint::new("enter-copy-mode", "Alt+c"),
            ChordHint::new("detach-session", "Alt+e"),
            ChordHint::new("quit-lattice", "Alt+q"),
            ChordHint::new("toggle-sidebar", "Alt+v"),
            ChordHint::new("jump-to-last-focus", "Alt+o"),
            ChordHint::new("open-loom-board", "Alt+m"),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::{
        fixture_dev_bay_cheatsheet, fixture_keymap_lattice_gold, render_overlay, BayCheatsheet, CheatsheetSection,
        CLOSE_HINT,
    };
    use crate::modules::hints::view::{ChordHint, ValidatedKeymapView};

    /// A well-formed, empty [`ValidatedKeymapView`] fixture for tests that
    /// don't care about its contents.
    fn empty_validated_keymap() -> ValidatedKeymapView {
        ValidatedKeymapView::new("lattice-gold", Vec::new()).expect("empty bindings are always well-formed")
    }

    // ---- CheatsheetSection / BayCheatsheet construction ----------------------

    #[test]
    fn cheatsheet_section_new_stores_title_and_labels() {
        let section = CheatsheetSection::new("Navigation", vec!["move-focus-left".to_string()]);
        assert_eq!(section.title, "Navigation");
        assert_eq!(section.action_labels, vec!["move-focus-left".to_string()]);
    }

    #[test]
    fn bay_cheatsheet_new_stores_label_and_sections() {
        let sheet = BayCheatsheet::new("Bay 1", vec![CheatsheetSection::new("System", Vec::new())]);
        assert_eq!(sheet.bay_label, "Bay 1");
        assert_eq!(sheet.sections.len(), 1);
    }

    // ---- render_overlay: exact text-snapshot ------------------------------------

    #[test]
    fn dev_bay_cheatsheet_renders_the_exact_expected_snapshot() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let frame = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        let expected: Vec<&str> = vec![
            "Bay 3 \u{2014} Dev \u{2014} chord cheatsheet (lattice-gold)",
            "",
            "Navigation:",
            "  Alt+h  move-focus-left",
            "  Alt+l  move-focus-right",
            "  Alt+k  move-focus-up",
            "  Alt+j  move-focus-down",
            "",
            "Tabs:",
            "  Alt+n  next-tab",
            "  Alt+b  prev-tab",
            "  Alt+t  new-tab",
            "  Alt+w  close-tab",
            "",
            "Panes:",
            "  Alt+Enter  new-pane",
            "  Alt+x  close-pane",
            "  Alt+f  toggle-floating-pane",
            "  Alt+z  toggle-pane-fullscreen",
            "",
            "System:",
            "  Alt+Space  open-command-palette",
            "  Alt+/  open-help-overlay",
            "  Alt+Escape  toggle-keymap-lock",
            "  Alt+q  quit-lattice",
            "",
            "Press ? again to close.",
        ];
        assert_eq!(frame.lines, expected);
    }

    #[test]
    fn dev_bay_cheatsheet_has_no_unresolved_actions() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let frame = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        assert_eq!(frame.unresolved_count, 0);
    }

    #[test]
    fn dev_bay_cheatsheet_header_names_the_bay_and_pack() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let frame = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        assert!(frame.lines[0].contains("Bay 3"));
        assert!(frame.lines[0].contains("lattice-gold"));
    }

    #[test]
    fn dev_bay_cheatsheet_ends_with_the_close_hint() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let frame = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        assert_eq!(frame.lines.last(), Some(&CLOSE_HINT.to_string()));
    }

    // ---- render_overlay: unresolved actions -------------------------------------

    #[test]
    fn an_unresolved_action_renders_a_question_mark_row() {
        let cheatsheet =
            BayCheatsheet::new("Bay 9", vec![CheatsheetSection::new("Ghost", vec!["not-a-real-action".to_string()])]);
        let frame = render_overlay(&cheatsheet, &empty_validated_keymap());
        assert!(frame.lines.contains(&"  ??  not-a-real-action (unresolved)".to_string()));
    }

    #[test]
    fn an_unresolved_action_increments_the_unresolved_count() {
        let cheatsheet =
            BayCheatsheet::new("Bay 9", vec![CheatsheetSection::new("Ghost", vec!["not-a-real-action".to_string()])]);
        let frame = render_overlay(&cheatsheet, &empty_validated_keymap());
        assert_eq!(frame.unresolved_count, 1);
    }

    #[test]
    fn multiple_unresolved_actions_are_all_counted() {
        let cheatsheet = BayCheatsheet::new(
            "Bay 9",
            vec![CheatsheetSection::new("Ghost", vec!["a".to_string(), "b".to_string(), "c".to_string()])],
        );
        let frame = render_overlay(&cheatsheet, &empty_validated_keymap());
        assert_eq!(frame.unresolved_count, 3);
    }

    #[test]
    fn a_mix_of_resolved_and_unresolved_actions_counts_only_the_unresolved_ones() {
        let cheatsheet = BayCheatsheet::new(
            "Bay 9",
            vec![CheatsheetSection::new("Mixed", vec!["next-tab".to_string(), "ghost-action".to_string()])],
        );
        let keymap = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")])
            .expect("well-formed keymap");
        let frame = render_overlay(&cheatsheet, &keymap);
        assert_eq!(frame.unresolved_count, 1);
        assert!(frame.lines.contains(&"  Alt+n  next-tab".to_string()));
        assert!(frame.lines.contains(&"  ??  ghost-action (unresolved)".to_string()));
    }

    // ---- render_overlay: structural edge cases ----------------------------------

    #[test]
    fn a_cheatsheet_with_no_sections_still_renders_the_header_and_footer() {
        let cheatsheet = BayCheatsheet::new("Bay 1", Vec::new());
        let frame = render_overlay(&cheatsheet, &empty_validated_keymap());
        assert_eq!(frame.lines, vec!["Bay 1 \u{2014} chord cheatsheet (lattice-gold)", "", "Press ? again to close."]);
    }

    #[test]
    fn a_section_with_no_action_labels_still_renders_its_title() {
        let cheatsheet = BayCheatsheet::new("Bay 1", vec![CheatsheetSection::new("Empty", Vec::new())]);
        let frame = render_overlay(&cheatsheet, &empty_validated_keymap());
        assert!(frame.lines.contains(&"Empty:".to_string()));
    }

    #[test]
    fn sections_are_separated_by_exactly_one_blank_line() {
        let cheatsheet = BayCheatsheet::new(
            "Bay 1",
            vec![
                CheatsheetSection::new("First", vec!["a".to_string()]),
                CheatsheetSection::new("Second", vec!["b".to_string()]),
            ],
        );
        let frame = render_overlay(&cheatsheet, &empty_validated_keymap());
        let first_idx = frame.lines.iter().position(|l| l == "First:").expect("present");
        assert_eq!(frame.lines[first_idx - 1], "");
    }

    #[test]
    fn render_overlay_is_deterministic_for_the_same_inputs() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let a = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        let b = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        assert_eq!(a, b);
    }

    #[test]
    fn preserves_action_order_within_a_section() {
        let cheatsheet = BayCheatsheet::new(
            "Bay 1",
            vec![CheatsheetSection::new("Order", vec!["b".to_string(), "a".to_string()])],
        );
        let keymap = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("a", "Alt+a"), ChordHint::new("b", "Alt+b")])
            .expect("well-formed keymap");
        let frame = render_overlay(&cheatsheet, &keymap);
        let b_pos = frame.lines.iter().position(|l| l.contains("Alt+b")).expect("present");
        let a_pos = frame.lines.iter().position(|l| l.contains("Alt+a")).expect("present");
        assert!(b_pos < a_pos);
    }

    #[test]
    fn preserves_section_order() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let frame = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        let nav_idx = frame.lines.iter().position(|l| l == "Navigation:").expect("present");
        let tabs_idx = frame.lines.iter().position(|l| l == "Tabs:").expect("present");
        assert!(nav_idx < tabs_idx);
    }

    // ---- fixture sanity ---------------------------------------------------------

    #[test]
    fn fixture_keymap_lattice_gold_has_all_twenty_five_bindings() {
        assert_eq!(fixture_keymap_lattice_gold().expect("well-formed fixture").len(), 25);
    }

    #[test]
    fn fixture_keymap_lattice_gold_move_focus_left_is_alt_h() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let hint = keymap.find("move-focus-left").expect("bound");
        assert_eq!(hint.chord_label, "Alt+h");
    }

    #[test]
    fn fixture_dev_bay_cheatsheet_has_four_sections() {
        assert_eq!(fixture_dev_bay_cheatsheet().sections.len(), 4);
    }

    #[test]
    fn overlay_frame_lines_are_clonable_and_comparable() {
        let keymap = fixture_keymap_lattice_gold().expect("well-formed fixture");
        let a = render_overlay(&fixture_dev_bay_cheatsheet(), &keymap);
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- render-path trust boundary (P6 MED false-chords fix + Round-2) -----

    #[test]
    fn fixture_keymap_lattice_gold_is_well_formed_per_keymap_view_validated() {
        // `fixture_keymap_lattice_gold` now REQUIRES its literal to pass
        // `ValidatedKeymapView::new` internally -- this is a live
        // regression check that it still succeeds, backing the render
        // path's now TYPE-enforced trust boundary.
        let keymap = fixture_keymap_lattice_gold();
        assert!(keymap.is_ok(), "fixture_keymap_lattice_gold must be well-formed: {keymap:?}");
    }

    #[test]
    fn render_overlay_cannot_be_called_with_a_malformed_keymap_the_validation_step_refuses_first() {
        // The Round-2 fix's core guarantee, exercised end to end: a
        // malformed pack (duplicate `action_label`) never reaches
        // `render_overlay` -- `ValidatedKeymapView::new` refuses it first,
        // and `render_overlay`'s signature accepts no other type.
        let malformed = ValidatedKeymapView::new(
            "custom",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("next-tab", "Ctrl+n")],
        );
        assert!(malformed.is_err(), "a malformed keymap must never validate");
    }
}
