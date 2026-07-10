//! [`PackId`]/[`Pack`] — the five keymap packs this SSOT ships **as data**
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §2): `lattice-gold` (the
//! native default, chosen to collide with none of the three studied
//! editors' own defaults), `zellij-native`, `tmux-compat`, `vim-first`
//! (embraces vim's own `hjkl`/`?`/`/`/`Ctrl+u`/`Ctrl+d` muscle memory —
//! genuinely colliding with `nvim`'s own defaults, by design, so
//! `lattice keymap conflicts --editor nvim` has real findings to report
//! against it), and `mouse-first` (keyboard is a fallback only; every
//! binding uses the rare `Ctrl+Alt` combination specifically to avoid
//! colliding with any studied editor default).
//!
//! Every pack is *total*: it binds every [`Action::ALL`] entry to exactly
//! one [`Chord`], and no two actions in the same pack share a chord
//! ([`Pack::is_total`] / [`Pack::has_distinct_chords`], both exercised in
//! this module's own tests for all five packs).

use std::collections::HashSet;

use crate::profiles::action::Action;
use crate::profiles::chord::Chord;
use crate::profiles::error::ProfileError;

const LATTICE_GOLD_ENTRIES: &[(Action, Chord)] = &[
    (Action::MoveFocusLeft, Chord::with_alt("h")),
    (Action::MoveFocusRight, Chord::with_alt("l")),
    (Action::MoveFocusUp, Chord::with_alt("k")),
    (Action::MoveFocusDown, Chord::with_alt("j")),
    (Action::NextTab, Chord::with_alt("n")),
    (Action::PrevTab, Chord::with_alt("b")),
    (Action::NewTab, Chord::with_alt("t")),
    (Action::CloseTab, Chord::with_alt("w")),
    (Action::RenameTab, Chord::with_alt("r")),
    (Action::NewPane, Chord::with_alt("Enter")),
    (Action::ClosePane, Chord::with_alt("x")),
    (Action::ToggleFloatingPane, Chord::with_alt("f")),
    (Action::TogglePaneFullscreen, Chord::with_alt("z")),
    (Action::OpenCommandPalette, Chord::with_alt("Space")),
    (Action::OpenHelpOverlay, Chord::with_alt("/")),
    (Action::ToggleKeymapLock, Chord::with_alt("Escape")),
    (Action::ScrollUp, Chord::with_alt("u")),
    (Action::ScrollDown, Chord::with_alt("d")),
    (Action::EnterSearchMode, Chord::with_alt("s")),
    (Action::EnterCopyMode, Chord::with_alt("c")),
    (Action::DetachSession, Chord::with_alt("e")),
    (Action::QuitLattice, Chord::with_alt("q")),
    (Action::ToggleSidebar, Chord::with_alt("v")),
    (Action::JumpToLastFocus, Chord::with_alt("o")),
    (Action::OpenLoomBoard, Chord::with_alt("m")),
];

const ZELLIJ_NATIVE_ENTRIES: &[(Action, Chord)] = &[
    (Action::MoveFocusLeft, Chord::with_ctrl("Left")),
    (Action::MoveFocusRight, Chord::with_ctrl("Right")),
    (Action::MoveFocusUp, Chord::with_ctrl("Up")),
    (Action::MoveFocusDown, Chord::with_ctrl("Down")),
    (Action::NextTab, Chord::with_ctrl("Tab")),
    (Action::PrevTab, Chord::with_ctrl_shift("Tab")),
    (Action::NewTab, Chord::with_ctrl("t")),
    (Action::CloseTab, Chord::with_ctrl("w")),
    (Action::RenameTab, Chord::with_ctrl_shift("r")),
    (Action::NewPane, Chord::with_ctrl("n")),
    (Action::ClosePane, Chord::with_ctrl("p")),
    (Action::ToggleFloatingPane, Chord::with_ctrl_shift("f")),
    (Action::TogglePaneFullscreen, Chord::with_ctrl_shift("z")),
    (Action::OpenCommandPalette, Chord::with_ctrl_shift("p")),
    (Action::OpenHelpOverlay, Chord::with_ctrl_shift("/")),
    (Action::ToggleKeymapLock, Chord::with_ctrl("g")),
    (Action::ScrollUp, Chord::with_ctrl_shift("Up")),
    (Action::ScrollDown, Chord::with_ctrl_shift("Down")),
    (Action::EnterSearchMode, Chord::with_ctrl("f")),
    (Action::EnterCopyMode, Chord::with_ctrl_shift("c")),
    (Action::DetachSession, Chord::with_ctrl("o")),
    (Action::QuitLattice, Chord::with_ctrl("q")),
    (Action::ToggleSidebar, Chord::with_ctrl("b")),
    (Action::JumpToLastFocus, Chord::with_ctrl_shift("o")),
    (Action::OpenLoomBoard, Chord::with_ctrl_shift("m")),
];

const TMUX_COMPAT_ENTRIES: &[(Action, Chord)] = &[
    (Action::MoveFocusLeft, Chord::with_alt("Left")),
    (Action::MoveFocusRight, Chord::with_alt("Right")),
    (Action::MoveFocusUp, Chord::with_alt("Up")),
    (Action::MoveFocusDown, Chord::with_alt("Down")),
    (Action::NextTab, Chord::with_ctrl("n")),
    (Action::PrevTab, Chord::with_ctrl("p")),
    (Action::NewTab, Chord::with_ctrl_shift("c")),
    (Action::CloseTab, Chord::with_ctrl_shift("w")),
    (Action::RenameTab, Chord::with_ctrl_shift(",")),
    (Action::NewPane, Chord::with_ctrl_shift("%")),
    (Action::ClosePane, Chord::with_ctrl_shift("x")),
    (Action::ToggleFloatingPane, Chord::with_ctrl_shift("Space")),
    (Action::TogglePaneFullscreen, Chord::with_ctrl_shift("z")),
    (Action::OpenCommandPalette, Chord::with_ctrl_shift(":")),
    (Action::OpenHelpOverlay, Chord::with_ctrl_shift("?")),
    (Action::ToggleKeymapLock, Chord::with_ctrl_alt("l")),
    (Action::ScrollUp, Chord::with_ctrl_shift("Up")),
    (Action::ScrollDown, Chord::with_ctrl_shift("Down")),
    (Action::EnterSearchMode, Chord::with_ctrl_shift("f")),
    (Action::EnterCopyMode, Chord::with_ctrl_shift("[")),
    (Action::DetachSession, Chord::with_ctrl_shift("d")),
    (Action::QuitLattice, Chord::with_ctrl_shift("q")),
    // Deliberate: tmux-compat reuses tmux's own famous prefix chord for the
    // Sidebar toggle (a "muscle memory" nod for tmux refugees) -- this is
    // the SSOT's intentional, documented self-collision fixture: both
    // `lattice keymap conflicts --editor tmux` (against the tmux prefix)
    // and, coincidentally, `--editor nvim` (whose own `page-up` default is
    // also `Ctrl+b`) report it (see this module's + `conflict`'s tests).
    (Action::ToggleSidebar, Chord::with_ctrl("b")),
    (Action::JumpToLastFocus, Chord::with_ctrl_shift(";")),
    (Action::OpenLoomBoard, Chord::with_ctrl_shift("o")),
];

const VIM_FIRST_ENTRIES: &[(Action, Chord)] = &[
    (Action::MoveFocusLeft, Chord::plain("h")),
    (Action::MoveFocusRight, Chord::plain("l")),
    (Action::MoveFocusUp, Chord::plain("k")),
    (Action::MoveFocusDown, Chord::plain("j")),
    (Action::NextTab, Chord::with_shift("l")),
    (Action::PrevTab, Chord::with_shift("h")),
    (Action::NewTab, Chord::with_ctrl("t")),
    // Deliberate: vim-first's own tab-close chord happens to equal nvim's
    // real `Ctrl+w` window-command-prefix default -- another intentional,
    // documented collision fixture (this pack embraces vim muscle memory
    // even at the cost of shadowing nvim's own bindings when nvim runs
    // inside a pane).
    (Action::CloseTab, Chord::with_ctrl("w")),
    (Action::RenameTab, Chord::with_ctrl_shift("r")),
    (Action::NewPane, Chord::with_ctrl("n")),
    (Action::ClosePane, Chord::with_ctrl("q")),
    (Action::ToggleFloatingPane, Chord::with_ctrl_shift("f")),
    (Action::TogglePaneFullscreen, Chord::with_ctrl_shift("z")),
    (Action::OpenCommandPalette, Chord::with_shift(";")),
    (Action::OpenHelpOverlay, Chord::plain("?")),
    (Action::ToggleKeymapLock, Chord::with_ctrl_alt("l")),
    (Action::ScrollUp, Chord::with_ctrl("u")),
    (Action::ScrollDown, Chord::with_ctrl("d")),
    (Action::EnterSearchMode, Chord::plain("/")),
    (Action::EnterCopyMode, Chord::plain("v")),
    (Action::DetachSession, Chord::with_ctrl_shift("d")),
    (Action::QuitLattice, Chord::with_ctrl_shift("q")),
    (Action::ToggleSidebar, Chord::with_ctrl_shift("e")),
    (Action::JumpToLastFocus, Chord::with_ctrl("o")),
    (Action::OpenLoomBoard, Chord::with_ctrl_shift("m")),
];

const MOUSE_FIRST_ENTRIES: &[(Action, Chord)] = &[
    (Action::MoveFocusLeft, Chord::with_ctrl_alt("Left")),
    (Action::MoveFocusRight, Chord::with_ctrl_alt("Right")),
    (Action::MoveFocusUp, Chord::with_ctrl_alt("Up")),
    (Action::MoveFocusDown, Chord::with_ctrl_alt("Down")),
    (Action::NextTab, Chord::with_ctrl_alt("n")),
    (Action::PrevTab, Chord::with_ctrl_alt("p")),
    (Action::NewTab, Chord::with_ctrl_alt("t")),
    (Action::CloseTab, Chord::with_ctrl_alt("w")),
    (Action::RenameTab, Chord::with_ctrl_alt("r")),
    (Action::NewPane, Chord::with_ctrl_alt("Enter")),
    (Action::ClosePane, Chord::with_ctrl_alt("x")),
    (Action::ToggleFloatingPane, Chord::with_ctrl_alt("f")),
    (Action::TogglePaneFullscreen, Chord::with_ctrl_alt("z")),
    (Action::OpenCommandPalette, Chord::with_ctrl_alt("Space")),
    (Action::OpenHelpOverlay, Chord::with_ctrl_alt("/")),
    (Action::ToggleKeymapLock, Chord::with_ctrl_alt("l")),
    (Action::ScrollUp, Chord::with_ctrl_alt("u")),
    (Action::ScrollDown, Chord::with_ctrl_alt("d")),
    (Action::EnterSearchMode, Chord::with_ctrl_alt("s")),
    (Action::EnterCopyMode, Chord::with_ctrl_alt("c")),
    (Action::DetachSession, Chord::with_ctrl_alt("e")),
    (Action::QuitLattice, Chord::with_ctrl_alt("q")),
    (Action::ToggleSidebar, Chord::with_ctrl_alt("v")),
    (Action::JumpToLastFocus, Chord::with_ctrl_alt("o")),
    (Action::OpenLoomBoard, Chord::with_ctrl_alt("m")),
];

/// One of the five keymap pack identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackId {
    /// The native lattice default (Alt+letter throughout; collides with
    /// none of the three studied editors' own defaults).
    LatticeGold,
    /// A generic multiplexer-flavored pack (Ctrl+arrow/letter throughout).
    ZellijNative,
    /// A tmux-muscle-memory pack (reuses tmux's own famous `Ctrl+b` prefix
    /// for one binding, by design — see [`TMUX_COMPAT_ENTRIES`]'s comment).
    TmuxCompat,
    /// A vim-muscle-memory pack (bare `hjkl`, `?`, `/`, `Ctrl+u`/`Ctrl+d` —
    /// genuinely collides with `nvim`'s own defaults, by design).
    VimFirst,
    /// A keyboard-is-a-fallback pack (every binding uses the rare
    /// `Ctrl+Alt` combination, specifically to avoid colliding with any
    /// studied editor default).
    MouseFirst,
}

impl PackId {
    /// Every [`PackId`] variant, in a fixed order.
    pub const ALL: [PackId; 5] =
        [PackId::LatticeGold, PackId::ZellijNative, PackId::TmuxCompat, PackId::VimFirst, PackId::MouseFirst];

    /// Returns the canonical CLI-facing / config-file-facing label for this
    /// pack id.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LatticeGold => "lattice-gold",
            Self::ZellijNative => "zellij-native",
            Self::TmuxCompat => "tmux-compat",
            Self::VimFirst => "vim-first",
            Self::MouseFirst => "mouse-first",
        }
    }

    /// Parses a pack id from its canonical label.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::UnknownPack`] if `raw` does not name one of
    /// the five known packs.
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        match raw {
            "lattice-gold" => Ok(Self::LatticeGold),
            "zellij-native" => Ok(Self::ZellijNative),
            "tmux-compat" => Ok(Self::TmuxCompat),
            "vim-first" => Ok(Self::VimFirst),
            "mouse-first" => Ok(Self::MouseFirst),
            other => Err(ProfileError::UnknownPack(other.to_string())),
        }
    }

    /// The pack [`resolve::resolve`](crate::profiles::resolve::resolve)
    /// falls back to when neither the environment variable nor the config
    /// file names one.
    #[must_use]
    pub fn default_pack() -> Self {
        Self::LatticeGold
    }

    /// Returns this pack id's static [`Pack`] data.
    #[must_use]
    pub fn pack(self) -> &'static Pack {
        match self {
            Self::LatticeGold => &PACKS[0],
            Self::ZellijNative => &PACKS[1],
            Self::TmuxCompat => &PACKS[2],
            Self::VimFirst => &PACKS[3],
            Self::MouseFirst => &PACKS[4],
        }
    }
}

impl std::fmt::Display for PackId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One keymap pack: an id plus its `(Action, Chord)` table.
#[derive(Debug, Clone, Copy)]
pub struct Pack {
    id: PackId,
    entries: &'static [(Action, Chord)],
}

impl Pack {
    /// Builds a [`Pack`] from its id and static entry table.
    #[must_use]
    const fn new(id: PackId, entries: &'static [(Action, Chord)]) -> Self {
        Self { id, entries }
    }

    /// This pack's id.
    #[must_use]
    pub fn id(&self) -> PackId {
        self.id
    }

    /// This pack's `(Action, Chord)` table, in declaration order.
    #[must_use]
    pub fn entries(&self) -> &'static [(Action, Chord)] {
        self.entries
    }

    /// Looks up the chord this pack binds `action` to, if any.
    #[must_use]
    pub fn chord_for(&self, action: Action) -> Option<Chord> {
        self.entries.iter().find(|(a, _)| *a == action).map(|(_, chord)| *chord)
    }

    /// Returns `true` if this pack binds every [`Action::ALL`] entry
    /// exactly once (a total, checkable mapping — the completeness
    /// property every shipped pack must hold).
    #[must_use]
    pub fn is_total(&self) -> bool {
        let bound: HashSet<Action> = self.entries.iter().map(|(a, _)| *a).collect();
        bound.len() == self.entries.len() && Action::ALL.iter().all(|a| bound.contains(a))
    }

    /// Returns `true` if no two actions in this pack share the same
    /// [`Chord`] (a usable keymap never double-binds a physical
    /// keypress).
    #[must_use]
    pub fn has_distinct_chords(&self) -> bool {
        let chords: HashSet<Chord> = self.entries.iter().map(|(_, c)| *c).collect();
        chords.len() == self.entries.len()
    }
}

const PACKS: [Pack; 5] = [
    Pack::new(PackId::LatticeGold, LATTICE_GOLD_ENTRIES),
    Pack::new(PackId::ZellijNative, ZELLIJ_NATIVE_ENTRIES),
    Pack::new(PackId::TmuxCompat, TMUX_COMPAT_ENTRIES),
    Pack::new(PackId::VimFirst, VIM_FIRST_ENTRIES),
    Pack::new(PackId::MouseFirst, MOUSE_FIRST_ENTRIES),
];

#[cfg(test)]
mod tests {
    use super::{PackId, PACKS};
    use crate::profiles::action::Action;
    use crate::profiles::chord::Chord;

    #[test]
    fn all_has_exactly_five_entries() {
        assert_eq!(PackId::ALL.len(), 5);
    }

    #[test]
    fn parse_roundtrips_every_variant() {
        for id in PackId::ALL {
            assert_eq!(PackId::parse(id.as_str()).expect("valid"), id);
        }
    }

    #[test]
    fn parse_rejects_unknown_pack() {
        let err = PackId::parse("emacs-evil").expect_err("must fail");
        assert!(matches!(err, crate::profiles::error::ProfileError::UnknownPack(ref s) if s == "emacs-evil"));
    }

    #[test]
    fn parse_rejects_empty_string() {
        assert!(PackId::parse("").is_err());
    }

    #[test]
    fn default_pack_is_lattice_gold() {
        assert_eq!(PackId::default_pack(), PackId::LatticeGold);
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", PackId::VimFirst), "vim-first");
    }

    #[test]
    fn pack_id_is_pairwise_distinct_as_str() {
        use std::collections::HashSet;
        let mut seen = HashSet::new();
        for id in PackId::ALL {
            assert!(seen.insert(id.as_str()));
        }
    }

    #[test]
    fn every_pack_id_resolves_to_a_pack_with_the_same_id() {
        for id in PackId::ALL {
            assert_eq!(id.pack().id(), id);
        }
    }

    #[test]
    fn every_shipped_pack_is_total() {
        for pack in &PACKS {
            assert!(pack.is_total(), "pack {:?} is not total", pack.id());
        }
    }

    #[test]
    fn every_shipped_pack_has_distinct_chords() {
        for pack in &PACKS {
            assert!(pack.has_distinct_chords(), "pack {:?} double-binds a chord", pack.id());
        }
    }

    #[test]
    fn every_shipped_pack_has_exactly_twenty_five_entries() {
        for pack in &PACKS {
            assert_eq!(pack.entries().len(), 25, "pack {:?}", pack.id());
        }
    }

    #[test]
    fn chord_for_returns_none_for_nothing_missing_since_packs_are_total() {
        // A total pack's chord_for never returns None for any Action::ALL
        // member -- this is is_total's own operational meaning, checked
        // directly here rather than only via the HashSet-based predicate.
        for pack in &PACKS {
            for action in Action::ALL {
                assert!(pack.chord_for(action).is_some(), "pack {:?} missing {action:?}", pack.id());
            }
        }
    }

    #[test]
    fn lattice_gold_move_focus_left_is_alt_h() {
        assert_eq!(PackId::LatticeGold.pack().chord_for(Action::MoveFocusLeft), Some(Chord::with_alt("h")));
    }

    #[test]
    fn zellij_native_toggle_keymap_lock_is_ctrl_g() {
        assert_eq!(PackId::ZellijNative.pack().chord_for(Action::ToggleKeymapLock), Some(Chord::with_ctrl("g")));
    }

    #[test]
    fn tmux_compat_toggle_sidebar_is_ctrl_b() {
        assert_eq!(PackId::TmuxCompat.pack().chord_for(Action::ToggleSidebar), Some(Chord::with_ctrl("b")));
    }

    #[test]
    fn vim_first_move_focus_left_is_bare_h() {
        assert_eq!(PackId::VimFirst.pack().chord_for(Action::MoveFocusLeft), Some(Chord::plain("h")));
    }

    #[test]
    fn mouse_first_every_chord_uses_ctrl_and_alt() {
        for (_, chord) in PackId::MouseFirst.pack().entries() {
            assert!(chord.ctrl() && chord.alt(), "mouse-first chord {chord} is not Ctrl+Alt");
        }
    }

    #[test]
    fn lattice_gold_every_chord_uses_alt_only() {
        for (_, chord) in PackId::LatticeGold.pack().entries() {
            assert!(
                chord.alt() && !chord.ctrl() && !chord.shift() && !chord.meta(),
                "lattice-gold chord {chord} is not pure Alt"
            );
        }
    }

    #[test]
    fn pack_is_copy() {
        let a = *PackId::LatticeGold.pack();
        let b = a;
        assert_eq!(a.id(), b.id());
    }
}
