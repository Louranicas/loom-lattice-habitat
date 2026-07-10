//! [`Chord`] — a single simultaneous key combination (modifiers plus one
//! key) a keymap pack or an editor's own default binds to something.
//!
//! Deliberately does **not** model multi-key sequences (e.g. tmux's
//! `Ctrl+b` *then* `d`): every [`Chord`] in this SSOT is one simultaneous
//! combination, which keeps [`crate::profiles::conflict::find_conflicts`]'s
//! diff a plain equality check with no ordering ambiguity. A prefix-style
//! tool (tmux) is represented here by its one true no-prefix-needed default
//! chord (its prefix key itself) — see [`crate::profiles::editor`]'s module
//! docs for why that table is intentionally small.

use std::fmt;

/// A modifier-key bitset (`Ctrl`/`Alt`/`Shift`/`Meta`) a [`Chord`] holds
/// alongside its `key`. Represented as one packed byte — not four separate
/// `bool` fields, and not four separate `bool` constructor parameters —
/// specifically so [`Chord`] and every constructor in this module stay
/// under `clippy::pedantic`'s `struct_excessive_bools`/
/// `fn_params_excessive_bools` thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Modifiers(u8);

impl Modifiers {
    /// No modifiers held.
    pub const NONE: Self = Self(0);
    /// The Control modifier.
    pub const CTRL: Self = Self(0b0001);
    /// The Alt/Option modifier.
    pub const ALT: Self = Self(0b0010);
    /// The Shift modifier.
    pub const SHIFT: Self = Self(0b0100);
    /// The Meta/Super/Cmd modifier.
    pub const META: Self = Self(0b1000);

    /// Combines two modifier sets (the bits present in either).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if every bit set in `other` is also set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns `true` if this set holds no modifier bits at all.
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == 0
    }
}

impl std::ops::BitOr for Modifiers {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// One simultaneous key combination: a [`Modifiers`] set plus one named
/// key. `key` is the key's canonical label (`"h"`, `"Tab"`, `"Left"`,
/// `"Enter"`, `"Space"`, `"Escape"`, `"?"`, `"/"`, ...) — single characters
/// are lowercase by convention; an uppercase *letter* gesture (e.g. a
/// capital-`P` binding) is represented as `Modifiers::SHIFT` plus
/// `key: "p"`, never as `key: "P"`, so two representations of "the same
/// physical keypress" can never silently diverge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Chord {
    modifiers: Modifiers,
    /// The key's canonical label.
    pub key: &'static str,
}

impl Chord {
    /// Builds a [`Chord`] from an explicit modifier set plus `key`.
    #[must_use]
    pub const fn new(key: &'static str, modifiers: Modifiers) -> Self {
        Self { modifiers, key }
    }

    /// A bare key with no modifiers held.
    #[must_use]
    pub const fn plain(key: &'static str) -> Self {
        Self::new(key, Modifiers::NONE)
    }

    /// `Ctrl+key`.
    #[must_use]
    pub const fn with_ctrl(key: &'static str) -> Self {
        Self::new(key, Modifiers::CTRL)
    }

    /// `Alt+key`.
    #[must_use]
    pub const fn with_alt(key: &'static str) -> Self {
        Self::new(key, Modifiers::ALT)
    }

    /// `Shift+key`.
    #[must_use]
    pub const fn with_shift(key: &'static str) -> Self {
        Self::new(key, Modifiers::SHIFT)
    }

    /// `Ctrl+Shift+key`.
    #[must_use]
    pub const fn with_ctrl_shift(key: &'static str) -> Self {
        Self::new(key, Modifiers::CTRL.union(Modifiers::SHIFT))
    }

    /// `Ctrl+Alt+key`.
    #[must_use]
    pub const fn with_ctrl_alt(key: &'static str) -> Self {
        Self::new(key, Modifiers::CTRL.union(Modifiers::ALT))
    }

    /// Returns this chord's modifier set.
    #[must_use]
    pub fn modifiers(&self) -> Modifiers {
        self.modifiers
    }

    /// Returns `true` if the Control modifier is held.
    #[must_use]
    pub fn ctrl(&self) -> bool {
        self.modifiers.contains(Modifiers::CTRL)
    }

    /// Returns `true` if the Alt/Option modifier is held.
    #[must_use]
    pub fn alt(&self) -> bool {
        self.modifiers.contains(Modifiers::ALT)
    }

    /// Returns `true` if the Shift modifier is held.
    #[must_use]
    pub fn shift(&self) -> bool {
        self.modifiers.contains(Modifiers::SHIFT)
    }

    /// Returns `true` if the Meta/Super/Cmd modifier is held.
    #[must_use]
    pub fn meta(&self) -> bool {
        self.modifiers.contains(Modifiers::META)
    }

    /// Returns `true` if this chord holds no modifiers at all.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        self.modifiers.is_none()
    }
}

impl fmt::Display for Chord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<&str> = Vec::with_capacity(5);
        if self.ctrl() {
            parts.push("Ctrl");
        }
        if self.alt() {
            parts.push("Alt");
        }
        if self.shift() {
            parts.push("Shift");
        }
        if self.meta() {
            parts.push("Meta");
        }
        parts.push(self.key);
        write!(f, "{}", parts.join("+"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Chord, Modifiers};

    #[test]
    fn plain_holds_no_modifiers() {
        let c = Chord::plain("h");
        assert!(c.is_bare());
        assert_eq!(c.key, "h");
    }

    #[test]
    fn with_ctrl_sets_only_ctrl() {
        let c = Chord::with_ctrl("w");
        assert!(c.ctrl() && !c.alt() && !c.shift() && !c.meta());
    }

    #[test]
    fn with_alt_sets_only_alt() {
        let c = Chord::with_alt("h");
        assert!(!c.ctrl() && c.alt() && !c.shift() && !c.meta());
    }

    #[test]
    fn with_shift_sets_only_shift() {
        let c = Chord::with_shift("l");
        assert!(!c.ctrl() && !c.alt() && c.shift() && !c.meta());
    }

    #[test]
    fn with_ctrl_shift_sets_both() {
        let c = Chord::with_ctrl_shift("r");
        assert!(c.ctrl() && c.shift() && !c.alt() && !c.meta());
    }

    #[test]
    fn with_ctrl_alt_sets_both() {
        let c = Chord::with_ctrl_alt("l");
        assert!(c.ctrl() && c.alt() && !c.shift() && !c.meta());
    }

    #[test]
    fn is_bare_true_for_plain() {
        assert!(Chord::plain("q").is_bare());
    }

    #[test]
    fn is_bare_false_when_any_modifier_set() {
        assert!(!Chord::with_ctrl("q").is_bare());
        assert!(!Chord::with_alt("q").is_bare());
        assert!(!Chord::with_shift("q").is_bare());
        assert!(!Chord::new("q", Modifiers::META).is_bare());
    }

    #[test]
    fn display_plain_is_just_the_key() {
        assert_eq!(Chord::plain("h").to_string(), "h");
    }

    #[test]
    fn display_single_modifier() {
        assert_eq!(Chord::with_ctrl("w").to_string(), "Ctrl+w");
        assert_eq!(Chord::with_alt("h").to_string(), "Alt+h");
    }

    #[test]
    fn display_multiple_modifiers_are_in_ctrl_alt_shift_meta_order() {
        let c = Chord::new("x", Modifiers::CTRL.union(Modifiers::ALT).union(Modifiers::SHIFT).union(Modifiers::META));
        assert_eq!(c.to_string(), "Ctrl+Alt+Shift+Meta+x");
    }

    #[test]
    fn display_ctrl_shift() {
        assert_eq!(Chord::with_ctrl_shift("r").to_string(), "Ctrl+Shift+r");
    }

    #[test]
    fn equality_is_by_value_not_identity() {
        assert_eq!(Chord::with_ctrl("w"), Chord::new("w", Modifiers::CTRL));
    }

    #[test]
    fn inequality_when_key_differs() {
        assert_ne!(Chord::plain("h"), Chord::plain("l"));
    }

    #[test]
    fn inequality_when_modifiers_differ() {
        assert_ne!(Chord::plain("p"), Chord::with_ctrl("p"));
        assert_ne!(Chord::with_ctrl("p"), Chord::with_ctrl_shift("p"));
    }

    #[test]
    fn chord_is_copy() {
        let a = Chord::with_alt("h");
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn chord_is_hashable() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(Chord::with_ctrl("b"));
        assert!(set.contains(&Chord::with_ctrl("b")));
        assert!(!set.contains(&Chord::plain("b")));
    }

    #[test]
    fn special_key_labels_render_verbatim() {
        assert_eq!(Chord::with_alt("Enter").to_string(), "Alt+Enter");
        assert_eq!(Chord::with_alt("Space").to_string(), "Alt+Space");
        assert_eq!(Chord::plain("?").to_string(), "?");
    }

    #[test]
    fn modifiers_returns_the_full_set() {
        assert_eq!(Chord::with_ctrl_alt("l").modifiers(), Modifiers::CTRL.union(Modifiers::ALT));
    }

    // ---- Modifiers ------------------------------------------------------------

    #[test]
    fn modifiers_none_is_none() {
        assert!(Modifiers::NONE.is_none());
    }

    #[test]
    fn modifiers_single_bit_is_not_none() {
        assert!(!Modifiers::CTRL.is_none());
    }

    #[test]
    fn modifiers_union_contains_both_inputs() {
        let combined = Modifiers::CTRL.union(Modifiers::ALT);
        assert!(combined.contains(Modifiers::CTRL));
        assert!(combined.contains(Modifiers::ALT));
        assert!(!combined.contains(Modifiers::SHIFT));
    }

    #[test]
    fn modifiers_bitor_operator_matches_union() {
        assert_eq!(Modifiers::CTRL | Modifiers::SHIFT, Modifiers::CTRL.union(Modifiers::SHIFT));
    }

    #[test]
    fn modifiers_none_contains_only_none() {
        assert!(Modifiers::NONE.contains(Modifiers::NONE));
        assert!(!Modifiers::NONE.contains(Modifiers::CTRL));
    }

    #[test]
    fn modifiers_union_is_idempotent() {
        assert_eq!(Modifiers::CTRL.union(Modifiers::CTRL), Modifiers::CTRL);
    }

    #[test]
    fn modifiers_is_copy_and_equatable() {
        let a = Modifiers::ALT;
        let b = a;
        assert_eq!(a, b);
    }
}
