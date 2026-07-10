//! [`Action`] — the closed vocabulary of keymap-bindable lattice actions
//! every [`crate::profiles::pack::Pack`] maps to a
//! [`crate::profiles::chord::Chord`].
//!
//! This is a *labeling* enum: it names what a chord means, never how it is
//! dispatched. Wiring a lattice-navigation [`Action`] to a live effect (the
//! daemon's `SendPermit`-gated `NavAction` grammar) is P6-N2/T6.2's job, out
//! of this fiber's lease (`SPEC_p6-nav-and-profiles_LL20260708.md` §1) — a
//! `keymap`/`profile` pack table here only ever produces a *report* (a
//! resolved chord, or a named conflict), never an emitted action.

use std::fmt;

/// One lattice action a keymap chord may be bound to. The set is closed (no
/// `Other(String)` escape hatch): every [`crate::profiles::pack::Pack`]
/// table is checked for *totality* (binds every [`Action::ALL`] entry
/// exactly once — [`crate::profiles::pack::Pack::is_total`]) precisely
/// because the vocabulary itself cannot silently grow at a call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Move focus to the pane/bay left of the current one.
    MoveFocusLeft,
    /// Move focus to the pane/bay right of the current one.
    MoveFocusRight,
    /// Move focus to the pane/bay above the current one.
    MoveFocusUp,
    /// Move focus to the pane/bay below the current one.
    MoveFocusDown,
    /// Switch to the next tab.
    NextTab,
    /// Switch to the previous tab.
    PrevTab,
    /// Open a new tab.
    NewTab,
    /// Close the current tab.
    CloseTab,
    /// Rename the current tab.
    RenameTab,
    /// Open a new pane.
    NewPane,
    /// Close the current pane.
    ClosePane,
    /// Toggle the current pane between floating and tiled.
    ToggleFloatingPane,
    /// Toggle the current pane's fullscreen state.
    TogglePaneFullscreen,
    /// Open the command palette.
    OpenCommandPalette,
    /// Open the `?` help overlay.
    OpenHelpOverlay,
    /// Toggle the autolock keymap-passthrough state (T6.3 consumes this
    /// label; the lock engine itself is out of this fiber's lease).
    ToggleKeymapLock,
    /// Scroll the focused pane's scrollback up.
    ScrollUp,
    /// Scroll the focused pane's scrollback down.
    ScrollDown,
    /// Enter scrollback search mode.
    EnterSearchMode,
    /// Enter copy mode.
    EnterCopyMode,
    /// Detach the current session.
    DetachSession,
    /// Quit the lattice front end.
    QuitLattice,
    /// Toggle the Lattice Sidebar.
    ToggleSidebar,
    /// Jump back to the last-focused pane/bay (a jumplist-style back-jump).
    JumpToLastFocus,
    /// Open the Loom Board overview.
    OpenLoomBoard,
}

impl Action {
    /// Every [`Action`] variant, in the fixed order used throughout this
    /// module (pack-table completeness checks, editor-conflict scans, and
    /// this module's own tests all iterate this same order).
    pub const ALL: [Action; 25] = [
        Action::MoveFocusLeft,
        Action::MoveFocusRight,
        Action::MoveFocusUp,
        Action::MoveFocusDown,
        Action::NextTab,
        Action::PrevTab,
        Action::NewTab,
        Action::CloseTab,
        Action::RenameTab,
        Action::NewPane,
        Action::ClosePane,
        Action::ToggleFloatingPane,
        Action::TogglePaneFullscreen,
        Action::OpenCommandPalette,
        Action::OpenHelpOverlay,
        Action::ToggleKeymapLock,
        Action::ScrollUp,
        Action::ScrollDown,
        Action::EnterSearchMode,
        Action::EnterCopyMode,
        Action::DetachSession,
        Action::QuitLattice,
        Action::ToggleSidebar,
        Action::JumpToLastFocus,
        Action::OpenLoomBoard,
    ];

    /// Returns the canonical `kebab-case` label for this action.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MoveFocusLeft => "move-focus-left",
            Self::MoveFocusRight => "move-focus-right",
            Self::MoveFocusUp => "move-focus-up",
            Self::MoveFocusDown => "move-focus-down",
            Self::NextTab => "next-tab",
            Self::PrevTab => "prev-tab",
            Self::NewTab => "new-tab",
            Self::CloseTab => "close-tab",
            Self::RenameTab => "rename-tab",
            Self::NewPane => "new-pane",
            Self::ClosePane => "close-pane",
            Self::ToggleFloatingPane => "toggle-floating-pane",
            Self::TogglePaneFullscreen => "toggle-pane-fullscreen",
            Self::OpenCommandPalette => "open-command-palette",
            Self::OpenHelpOverlay => "open-help-overlay",
            Self::ToggleKeymapLock => "toggle-keymap-lock",
            Self::ScrollUp => "scroll-up",
            Self::ScrollDown => "scroll-down",
            Self::EnterSearchMode => "enter-search-mode",
            Self::EnterCopyMode => "enter-copy-mode",
            Self::DetachSession => "detach-session",
            Self::QuitLattice => "quit-lattice",
            Self::ToggleSidebar => "toggle-sidebar",
            Self::JumpToLastFocus => "jump-to-last-focus",
            Self::OpenLoomBoard => "open-loom-board",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::Action;

    #[test]
    fn all_has_exactly_twenty_five_entries() {
        assert_eq!(Action::ALL.len(), 25);
    }

    #[test]
    fn all_entries_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for action in Action::ALL {
            assert!(seen.insert(action), "duplicate action in Action::ALL: {action:?}");
        }
        assert_eq!(seen.len(), 25);
    }

    #[test]
    fn as_str_values_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for action in Action::ALL {
            assert!(seen.insert(action.as_str()), "duplicate as_str for {action:?}");
        }
    }

    #[test]
    fn as_str_is_kebab_case_ascii_lowercase() {
        for action in Action::ALL {
            let label = action.as_str();
            assert!(label.chars().all(|c| c.is_ascii_lowercase() || c == '-'), "not kebab-case: {label}");
            assert!(!label.starts_with('-') && !label.ends_with('-'), "leading/trailing hyphen: {label}");
        }
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", Action::MoveFocusLeft), "move-focus-left");
        assert_eq!(format!("{}", Action::OpenLoomBoard), "open-loom-board");
    }

    #[test]
    fn action_is_copy() {
        let a = Action::NextTab;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn action_move_focus_left_label() {
        assert_eq!(Action::MoveFocusLeft.as_str(), "move-focus-left");
    }

    #[test]
    fn action_toggle_keymap_lock_label() {
        assert_eq!(Action::ToggleKeymapLock.as_str(), "toggle-keymap-lock");
    }

    #[test]
    fn action_open_help_overlay_label() {
        assert_eq!(Action::OpenHelpOverlay.as_str(), "open-help-overlay");
    }

    #[test]
    fn action_jump_to_last_focus_label() {
        assert_eq!(Action::JumpToLastFocus.as_str(), "jump-to-last-focus");
    }

    #[test]
    fn action_debug_format_is_non_empty() {
        assert!(!format!("{:?}", Action::ScrollUp).is_empty());
    }

    #[test]
    fn action_hash_is_consistent_with_eq() {
        let mut set = HashSet::new();
        set.insert(Action::CloseTab);
        assert!(set.contains(&Action::CloseTab));
        assert!(!set.contains(&Action::NewTab));
    }
}
