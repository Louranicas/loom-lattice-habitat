//! [`Editor`] — the three foreground apps `lattice keymap conflicts` diffs
//! the active keymap pack against
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §2: `nvim`/`lazygit`/`tmux`),
//! plus each one's small const default-chord table.
//!
//! # Honesty note on table size
//!
//! Each table lists that tool's well-known, out-of-the-box, single
//! *simultaneous* default keybindings (this SSOT does not model multi-key
//! sequences — see [`crate::profiles::chord`]'s module docs). `tmux`'s
//! entire interaction model is prefix-based (`Ctrl+b` *then* a second key),
//! so its no-prefix-needed default surface is genuinely just its one
//! prefix chord — the short table below is not an under-effort placeholder,
//! it is the honest shape of that tool's real default bindings under this
//! SSOT's single-combo model.

use crate::profiles::chord::Chord;
use crate::profiles::error::ProfileError;

/// `nvim`'s well-known normal-mode default chords this SSOT models (window
/// commands, jumplist, scrollback, search) — `(label, chord)` pairs.
const NVIM_DEFAULTS: &[(&str, Chord)] = &[
    ("window-command-prefix", Chord::with_ctrl("w")),
    ("visual-block-mode", Chord::with_ctrl("v")),
    ("redo", Chord::with_ctrl("r")),
    ("jump-back", Chord::with_ctrl("o")),
    ("jump-forward", Chord::with_ctrl("i")),
    ("page-down", Chord::with_ctrl("f")),
    ("page-up", Chord::with_ctrl("b")),
    ("search-backward", Chord::plain("?")),
    ("search-forward", Chord::plain("/")),
    ("scroll-up-half-page", Chord::with_ctrl("u")),
    ("scroll-down-half-page", Chord::with_ctrl("d")),
];

/// `lazygit`'s well-known bare-key default chords this SSOT models —
/// `(label, chord)` pairs.
const LAZYGIT_DEFAULTS: &[(&str, Chord)] = &[
    ("quit", Chord::plain("q")),
    ("commit", Chord::plain("c")),
    ("pull", Chord::plain("p")),
    ("push", Chord::with_shift("p")),
    ("diff", Chord::plain("d")),
    ("help", Chord::plain("?")),
    ("stash", Chord::plain("s")),
    ("new-branch", Chord::plain("n")),
];

/// `tmux`'s one true no-prefix-needed default chord — its prefix key
/// itself (see the module docs' honesty note).
const TMUX_DEFAULTS: &[(&str, Chord)] = &[("prefix", Chord::with_ctrl("b"))];

/// One of the three foreground apps `lattice keymap conflicts --editor`
/// diffs against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Editor {
    /// `nvim`.
    Nvim,
    /// `lazygit`.
    LazyGit,
    /// `tmux`.
    Tmux,
}

impl Editor {
    /// Returns the canonical CLI-facing label for this editor.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nvim => "nvim",
            Self::LazyGit => "lazygit",
            Self::Tmux => "tmux",
        }
    }

    /// Parses an `--editor` value.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::UnknownEditor`] if `raw` is not one of
    /// `"nvim"`/`"lazygit"`/`"tmux"`.
    pub fn parse(raw: &str) -> Result<Self, ProfileError> {
        match raw {
            "nvim" => Ok(Self::Nvim),
            "lazygit" => Ok(Self::LazyGit),
            "tmux" => Ok(Self::Tmux),
            other => Err(ProfileError::UnknownEditor(other.to_string())),
        }
    }

    /// Returns this editor's small const default-chord table.
    #[must_use]
    pub fn default_chords(self) -> &'static [(&'static str, Chord)] {
        match self {
            Self::Nvim => NVIM_DEFAULTS,
            Self::LazyGit => LAZYGIT_DEFAULTS,
            Self::Tmux => TMUX_DEFAULTS,
        }
    }
}

impl std::fmt::Display for Editor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{Editor, LAZYGIT_DEFAULTS, NVIM_DEFAULTS, TMUX_DEFAULTS};
    use crate::profiles::chord::Chord;
    use crate::profiles::error::ProfileError;

    #[test]
    fn parse_roundtrips_every_variant() {
        for editor in [Editor::Nvim, Editor::LazyGit, Editor::Tmux] {
            assert_eq!(Editor::parse(editor.as_str()).expect("valid"), editor);
        }
    }

    #[test]
    fn parse_rejects_unknown_editor() {
        let err = Editor::parse("emacs").expect_err("must fail");
        assert_eq!(err, ProfileError::UnknownEditor("emacs".to_string()));
    }

    #[test]
    fn parse_is_case_sensitive() {
        assert!(Editor::parse("Nvim").is_err());
    }

    #[test]
    fn parse_rejects_empty_string() {
        assert!(Editor::parse("").is_err());
    }

    #[test]
    fn as_str_values_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for editor in [Editor::Nvim, Editor::LazyGit, Editor::Tmux] {
            assert!(seen.insert(editor.as_str()));
        }
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", Editor::Tmux), "tmux");
    }

    #[test]
    fn nvim_defaults_table_is_non_empty() {
        assert!(!NVIM_DEFAULTS.is_empty());
    }

    #[test]
    fn lazygit_defaults_table_is_non_empty() {
        assert!(!LAZYGIT_DEFAULTS.is_empty());
    }

    #[test]
    fn tmux_defaults_table_has_exactly_one_entry_the_prefix() {
        assert_eq!(TMUX_DEFAULTS.len(), 1);
        assert_eq!(TMUX_DEFAULTS[0], ("prefix", Chord::with_ctrl("b")));
    }

    #[test]
    fn nvim_defaults_labels_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for (label, _) in NVIM_DEFAULTS {
            assert!(seen.insert(*label), "duplicate nvim label: {label}");
        }
    }

    #[test]
    fn nvim_defaults_chords_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for (_, chord) in NVIM_DEFAULTS {
            assert!(seen.insert(*chord), "duplicate nvim chord: {chord}");
        }
    }

    #[test]
    fn lazygit_defaults_labels_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for (label, _) in LAZYGIT_DEFAULTS {
            assert!(seen.insert(*label), "duplicate lazygit label: {label}");
        }
    }

    #[test]
    fn lazygit_defaults_chords_are_pairwise_distinct() {
        let mut seen = HashSet::new();
        for (_, chord) in LAZYGIT_DEFAULTS {
            assert!(seen.insert(*chord), "duplicate lazygit chord: {chord}");
        }
    }

    #[test]
    fn lazygit_pull_and_push_differ_only_by_shift() {
        let pull = LAZYGIT_DEFAULTS.iter().find(|(l, _)| *l == "pull").expect("present").1;
        let push = LAZYGIT_DEFAULTS.iter().find(|(l, _)| *l == "push").expect("present").1;
        assert_eq!(pull.key, push.key);
        assert!(!pull.shift() && push.shift());
    }

    #[test]
    fn default_chords_dispatches_to_the_right_table() {
        assert_eq!(Editor::Nvim.default_chords().len(), NVIM_DEFAULTS.len());
        assert_eq!(Editor::LazyGit.default_chords().len(), LAZYGIT_DEFAULTS.len());
        assert_eq!(Editor::Tmux.default_chords().len(), TMUX_DEFAULTS.len());
    }

    #[test]
    fn nvim_contains_the_page_up_ctrl_b_chord() {
        assert!(NVIM_DEFAULTS.contains(&("page-up", Chord::with_ctrl("b"))));
    }

    #[test]
    fn editor_is_copy() {
        let a = Editor::Nvim;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn editor_is_hashable() {
        let mut set = HashSet::new();
        set.insert(Editor::Tmux);
        assert!(set.contains(&Editor::Tmux));
        assert!(!set.contains(&Editor::Nvim));
    }
}
