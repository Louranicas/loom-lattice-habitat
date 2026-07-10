//! [`find_conflicts`] — diffs a keymap [`crate::profiles::pack::Pack`]
//! against one [`crate::profiles::editor::Editor`]'s default chords,
//! naming the exact colliding [`crate::profiles::chord::Chord`] for every
//! hit (`SPEC_p6-nav-and-profiles_LL20260708.md` §2, plan acceptance A4:
//! "conflict report names exact chords").

use std::fmt;

use crate::profiles::action::Action;
use crate::profiles::chord::Chord;
use crate::profiles::editor::Editor;
use crate::profiles::pack::Pack;

/// One collision: `pack` binds `action` to `chord`, and `editor` already
/// binds that exact same `chord` to its own `editor_binding` by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conflict {
    /// The lattice action the pack bound to the colliding chord.
    pub action: Action,
    /// The exact chord both the pack and the editor bind.
    pub chord: Chord,
    /// The editor's own label for its default binding of `chord`.
    pub editor_binding: &'static str,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "chord={} lattice_action={} collides_with_editor_binding='{}'",
            self.chord, self.action, self.editor_binding
        )
    }
}

/// Diffs `pack` against `editor`'s default chords, returning every
/// collision found (in `pack`'s own entry order). An empty result means
/// `pack` shares no chord with any of `editor`'s known defaults.
#[must_use]
pub fn find_conflicts(pack: &Pack, editor: Editor) -> Vec<Conflict> {
    let defaults = editor.default_chords();
    let mut conflicts = Vec::new();
    for (action, chord) in pack.entries() {
        for (label, editor_chord) in defaults {
            if editor_chord == chord {
                conflicts.push(Conflict {
                    action: *action,
                    chord: *chord,
                    editor_binding: label,
                });
            }
        }
    }
    conflicts
}

#[cfg(test)]
mod tests {
    use super::find_conflicts;
    use crate::profiles::action::Action;
    use crate::profiles::chord::Chord;
    use crate::profiles::editor::Editor;
    use crate::profiles::pack::PackId;

    // ---- ground-truth conflict counts (see this module's + `pack`'s docs
    // for the deliberate design behind each collision/non-collision) ------

    #[test]
    fn lattice_gold_has_zero_conflicts_with_every_editor() {
        for editor in [Editor::Nvim, Editor::LazyGit, Editor::Tmux] {
            let conflicts = find_conflicts(PackId::LatticeGold.pack(), editor);
            assert!(conflicts.is_empty(), "lattice-gold vs {editor}: expected 0, got {}", conflicts.len());
        }
    }

    #[test]
    fn mouse_first_has_zero_conflicts_with_every_editor() {
        for editor in [Editor::Nvim, Editor::LazyGit, Editor::Tmux] {
            let conflicts = find_conflicts(PackId::MouseFirst.pack(), editor);
            assert!(conflicts.is_empty(), "mouse-first vs {editor}: expected 0, got {}", conflicts.len());
        }
    }

    #[test]
    fn zellij_native_vs_nvim_has_exactly_four_conflicts() {
        let conflicts = find_conflicts(PackId::ZellijNative.pack(), Editor::Nvim);
        assert_eq!(conflicts.len(), 4);
    }

    #[test]
    fn zellij_native_vs_lazygit_has_zero_conflicts() {
        assert!(find_conflicts(PackId::ZellijNative.pack(), Editor::LazyGit).is_empty());
    }

    #[test]
    fn zellij_native_vs_tmux_has_exactly_one_conflict() {
        let conflicts = find_conflicts(PackId::ZellijNative.pack(), Editor::Tmux);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].action, Action::ToggleSidebar);
        assert_eq!(conflicts[0].chord, Chord::with_ctrl("b"));
        assert_eq!(conflicts[0].editor_binding, "prefix");
    }

    #[test]
    fn tmux_compat_vs_nvim_has_exactly_one_conflict_on_ctrl_b() {
        let conflicts = find_conflicts(PackId::TmuxCompat.pack(), Editor::Nvim);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].chord, Chord::with_ctrl("b"));
        assert_eq!(conflicts[0].editor_binding, "page-up");
    }

    #[test]
    fn tmux_compat_vs_lazygit_has_zero_conflicts() {
        assert!(find_conflicts(PackId::TmuxCompat.pack(), Editor::LazyGit).is_empty());
    }

    #[test]
    fn tmux_compat_vs_tmux_names_the_exact_prefix_chord() {
        let conflicts = find_conflicts(PackId::TmuxCompat.pack(), Editor::Tmux);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].action, Action::ToggleSidebar);
        assert_eq!(conflicts[0].chord, Chord::with_ctrl("b"));
        assert_eq!(conflicts[0].editor_binding, "prefix");
    }

    #[test]
    fn vim_first_vs_nvim_has_exactly_six_conflicts() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::Nvim);
        assert_eq!(conflicts.len(), 6);
    }

    #[test]
    fn vim_first_vs_nvim_names_close_tab_colliding_with_window_command_prefix() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::Nvim);
        assert!(conflicts.iter().any(|c| c.action == Action::CloseTab
            && c.chord == Chord::with_ctrl("w")
            && c.editor_binding == "window-command-prefix"));
    }

    #[test]
    fn vim_first_vs_nvim_names_scroll_up_colliding_with_scroll_up_half_page() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::Nvim);
        assert!(conflicts
            .iter()
            .any(|c| c.action == Action::ScrollUp && c.chord == Chord::with_ctrl("u") && c.editor_binding == "scroll-up-half-page"));
    }

    #[test]
    fn vim_first_vs_nvim_names_open_help_overlay_colliding_with_search_backward() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::Nvim);
        assert!(conflicts
            .iter()
            .any(|c| c.action == Action::OpenHelpOverlay && c.chord == Chord::plain("?") && c.editor_binding == "search-backward"));
    }

    #[test]
    fn vim_first_vs_lazygit_has_exactly_one_conflict_on_help() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::LazyGit);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].action, Action::OpenHelpOverlay);
        assert_eq!(conflicts[0].chord, Chord::plain("?"));
        assert_eq!(conflicts[0].editor_binding, "help");
    }

    #[test]
    fn vim_first_vs_tmux_has_zero_conflicts() {
        assert!(find_conflicts(PackId::VimFirst.pack(), Editor::Tmux).is_empty());
    }

    #[test]
    fn conflict_display_names_the_exact_chord_action_and_editor_binding() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::LazyGit);
        let text = conflicts[0].to_string();
        assert!(text.contains('?'), "must name the exact chord: {text}");
        assert!(text.contains("open-help-overlay"), "must name the action: {text}");
        assert!(text.contains("help"), "must name the editor binding: {text}");
    }

    #[test]
    fn conflict_is_copy_and_equatable() {
        let conflicts = find_conflicts(PackId::VimFirst.pack(), Editor::LazyGit);
        let a = conflicts[0];
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn find_conflicts_never_reports_an_action_the_pack_does_not_bind() {
        // Every reported conflict's action must be one of the pack's own
        // entries (a structural sanity check independent of the specific
        // counts above).
        for id in crate::profiles::pack::PackId::ALL {
            let pack = id.pack();
            for editor in [Editor::Nvim, Editor::LazyGit, Editor::Tmux] {
                for conflict in find_conflicts(pack, editor) {
                    assert_eq!(pack.chord_for(conflict.action), Some(conflict.chord));
                }
            }
        }
    }

    #[test]
    fn find_conflicts_result_length_matches_the_full_pack_by_editor_matrix() {
        let expected = [
            (PackId::LatticeGold, Editor::Nvim, 0),
            (PackId::LatticeGold, Editor::LazyGit, 0),
            (PackId::LatticeGold, Editor::Tmux, 0),
            (PackId::ZellijNative, Editor::Nvim, 4),
            (PackId::ZellijNative, Editor::LazyGit, 0),
            (PackId::ZellijNative, Editor::Tmux, 1),
            (PackId::TmuxCompat, Editor::Nvim, 1),
            (PackId::TmuxCompat, Editor::LazyGit, 0),
            (PackId::TmuxCompat, Editor::Tmux, 1),
            (PackId::VimFirst, Editor::Nvim, 6),
            (PackId::VimFirst, Editor::LazyGit, 1),
            (PackId::VimFirst, Editor::Tmux, 0),
            (PackId::MouseFirst, Editor::Nvim, 0),
            (PackId::MouseFirst, Editor::LazyGit, 0),
            (PackId::MouseFirst, Editor::Tmux, 0),
        ];
        for (pack_id, editor, want) in expected {
            let got = find_conflicts(pack_id.pack(), editor).len();
            assert_eq!(got, want, "{pack_id} vs {editor}: expected {want}, got {got}");
        }
    }
}
