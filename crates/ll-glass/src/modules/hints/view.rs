//! The injected keymap view-model every [`super::bar`]/[`super::overlay`]
//! render function consumes — plain, dependency-free data, never a live
//! `ll_cli::profiles::resolve::ResolvedKeymap` reference.
//!
//! # Boundary law (why this is a separate, local type)
//!
//! `ll-glass`'s crate-DAG boundary law (`DESIGN_P0.md` §1, restated at the
//! top of `crates/ll-glass/Cargo.toml`: "render kit is pure `state ->
//! frame` — ... ll-glass depends at most on ll-core/ll-protocol", plus the
//! one documented P4 exception for `ll-comms`'s read-only shared types)
//! caps this crate's dependency edges deliberately. `ll-cli` sits on the
//! far side of that boundary in the *opposite* direction — it is the CLI
//! *binary* crate (`SPEC_p6-nav-and-profiles_LL20260708.md` §2's keymap
//! SSOT owner), already carrying `clap`, `ll-daemon`, `ll-just`,
//! `ll-runbook`, `ll-fabric` in its own dependency closure (see
//! `crates/ll-cli/Cargo.toml`). None of that closure currently reaches
//! back into `ll-glass`, so a `ll-glass -> ll-cli` edge would not be a hard
//! *cycle* today — but it would be exactly the "ugly edge" this crate's own
//! boundary law was written to forbid: every `glass-spine`/
//! `lattice-navigator` WASM consumer (`crates/glass-spine/Cargo.toml`'s own
//! comment: "WASM pkgs depend ONLY on their render-model crate (ll-glass/
//! ll-navigator) + zellij-tile") would suddenly drag the full CLI binary's
//! dependency closure into a `wasm32-wasip1` build for a discoverability
//! footer bar. So [`super::bar`]/[`super::overlay`] never depend on
//! `ll-cli`; [`KeymapView`] is this crate's own small, plain view-model a
//! caller (the daemon/CLI wiring layer, outside this fiber's T6.4 lease)
//! builds from a resolved `ll_cli::profiles::resolve::ResolvedKeymap` +
//! its `ll_cli::profiles::pack::Pack` — one [`ChordHint`] per
//! `(Action, Chord)` entry, `action_label` set to
//! `ll_cli::profiles::action::Action::as_str()` and `chord_label` set to
//! the `ll_cli::profiles::chord::Chord`'s own [`std::fmt::Display`] output
//! (e.g. `"Alt+h"`), reproduced here as plain strings so this crate never
//! forks (or depends on) either type.
//!
//! # Trust boundary (why `KeymapView::validated`/[`ValidatedKeymapView`] exist)
//!
//! [`KeymapView`] is a plain injected view-model — the `ll-cli`/daemon
//! wiring layer on the far side of the boundary above builds it from the
//! real, resolved `ResolvedKeymap` and is responsible for that resolution
//! being correct. `ll-glass` itself has no way to check a `chord_label`
//! against the pane's actual live keybinding — it never sees the real
//! keymap. What it CAN and DOES check, since `super::bar::render_hints_bar`
//! and `super::overlay::render_overlay` render this data directly onto a
//! human's screen, is that the injected view-model is well-FORMED: no
//! duplicate `action_label`s (the [`KeymapView::find`] first-match
//! ambiguity a malformed/compromised caller could otherwise exploit — two
//! bindings claiming the same action, the wrong one always winning the
//! lookup) and every `chord_label`/`action_label` is a plausible, plain
//! display string rather than e.g. control characters or shell
//! metacharacters a caller could use to socially engineer a human into a
//! hostile keypress or corrupt the rendered chrome. [`KeymapView::validated`]
//! is that structural check; [`KeymapView::new`] remains the unvalidated
//! constructor for internal/test fixtures that don't need it.
//!
//! ## Round-2: the check is now enforced BY TYPE, not by convention
//!
//! A live cross-family SHO re-verify found that despite the check existing,
//! nothing forced a caller to actually run it: `super::bar::render_hints_bar`/
//! `super::overlay::render_overlay` documented the "assumed validated"
//! assumption in prose, but both still accepted a plain, possibly-
//! unvalidated [`KeymapView`] — a caller could always skip [`KeymapView::validated`]
//! and reach the render path anyway. [`KeymapView::validated`] now returns
//! [`ValidatedKeymapView`] — a newtype ONLY [`KeymapView::validated`] (or
//! [`ValidatedKeymapView::new`]/[`ValidatedKeymapView::from_view`], its two
//! validating constructors) can produce — and both render functions now
//! take `&ValidatedKeymapView` in place of `&KeymapView`. An unvalidated
//! view therefore cannot reach either render path: the compiler refuses to
//! build a caller that tries, rather than the render path merely
//! documenting an assumption it does not check.

use std::collections::HashSet;

use thiserror::Error;

/// The modifier tokens [`is_valid_chord_label`] accepts before the final
/// `+`-separated key token (case-sensitive, matching this codebase's own
/// display convention, e.g. `"Alt+h"` never `"ALT+h"`).
const CHORD_MODIFIERS: [&str; 5] = ["Ctrl", "Alt", "Shift", "Super", "Cmd"];

/// The multi-character named keys [`is_valid_chord_label`] accepts as a
/// chord's final token, alongside a single ASCII alphanumeric character, a
/// single conservative punctuation glyph, or an `F1`-`F24` function-key
/// token — the fixed, closed vocabulary every built-in `lattice-gold`
/// binding (`super::overlay::fixture_keymap_lattice_gold`) is drawn from.
const CHORD_NAMED_KEYS: [&str; 15] = [
    "Enter", "Space", "Escape", "Tab", "Backspace", "Delete", "Insert", "Home", "End", "PageUp", "PageDown", "Up",
    "Down", "Left", "Right",
];

/// The single-character punctuation glyphs [`is_valid_chord_label`] accepts
/// as a chord's final token (e.g. `"Alt+/"` for `open-help-overlay`) —
/// deliberately a short, curated allow-list rather than "anything that
/// isn't a control character", since an allow-list can never leak a shell
/// metacharacter or control sequence by omission.
const CHORD_SAFE_SYMBOLS: [char; 11] = ['/', '-', '=', ',', '.', ';', '\'', '`', '[', ']', '\\'];

/// Returns `true` if `token` is a valid FINAL key token in a chord label:
/// one of [`CHORD_NAMED_KEYS`], an `F1`-`F24` function-key token, or a
/// single character that is either ASCII alphanumeric or one of
/// [`CHORD_SAFE_SYMBOLS`].
#[must_use]
fn is_valid_chord_key_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if CHORD_NAMED_KEYS.contains(&token) {
        return true;
    }
    if let Some(digits) = token.strip_prefix('F') {
        return !digits.is_empty()
            && digits.len() <= 2
            && digits.chars().all(|ch| ch.is_ascii_digit())
            && digits.parse::<u32>().is_ok_and(|n| (1..=24).contains(&n));
    }
    let mut chars = token.chars();
    match (chars.next(), chars.next()) {
        (Some(only), None) => only.is_ascii_alphanumeric() || CHORD_SAFE_SYMBOLS.contains(&only),
        _ => false,
    }
}

/// Validates `label` against a conservative, hand-rolled chord grammar (no
/// `regex` dependency — `ll-glass`'s own no-new-external-dep law): zero or
/// more [`CHORD_MODIFIERS`] tokens, each followed by `+`, then exactly one
/// final key token satisfying [`is_valid_chord_key_token`]. Because every
/// accepted token comes from a fixed allow-list, a control character or
/// shell metacharacter anywhere in `label` can never validate — there is no
/// blacklist to bypass.
#[must_use]
pub fn is_valid_chord_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = label.split('+').collect();
    let Some((&key, modifiers)) = tokens.split_last() else {
        return false;
    };
    modifiers.iter().all(|token| CHORD_MODIFIERS.contains(token)) && is_valid_chord_key_token(key)
}

/// Returns `true` if `label` is non-empty ASCII `kebab-case`: only lowercase
/// ASCII letters, ASCII digits, and `-`, starting and ending with an
/// alphanumeric character (never a bare or doubled hyphen at either edge).
#[must_use]
pub fn is_kebab_case_ascii(label: &str) -> bool {
    if label.is_empty() || !label.is_ascii() {
        return false;
    }
    let bytes = label.as_bytes();
    let starts_alnum = bytes.first().is_some_and(u8::is_ascii_alphanumeric);
    let ends_alnum = bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    starts_alnum && ends_alnum && label.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
}

/// The structural defect [`KeymapView::validated`] refused, naming the
/// offending value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ViewError {
    /// Two or more bindings shared the same `action_label` — the
    /// [`KeymapView::find`] first-match ambiguity this validation closes.
    #[error("duplicate action_label '{0}' in keymap view (first-match lookup ambiguity)")]
    DuplicateActionLabel(String),
    /// An `action_label` failed [`is_kebab_case_ascii`].
    #[error("invalid action_label '{0}': must be non-empty ASCII kebab-case")]
    InvalidActionLabel(String),
    /// A `chord_label` failed [`is_valid_chord_label`].
    #[error("invalid chord_label '{0}': does not match the conservative chord grammar")]
    InvalidChordLabel(String),
}

/// One resolved action-to-chord binding, already stringified by the caller
/// from a resolved keymap pack (see the module docs' injected-view-model
/// boundary law for the exact source shape).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChordHint {
    /// The bound action's canonical `kebab-case` label (e.g.
    /// `"move-focus-left"` — mirrors `ll_cli::profiles::action::Action::
    /// as_str()`'s own vocabulary, reproduced as a plain string).
    pub action_label: String,
    /// The chord's display label (e.g. `"Alt+h"` — mirrors
    /// `ll_cli::profiles::chord::Chord`'s own [`std::fmt::Display`] output,
    /// reproduced as a plain string).
    pub chord_label: String,
}

impl ChordHint {
    /// Builds a new resolved chord hint from its action and chord labels.
    #[must_use]
    pub fn new(action_label: impl Into<String>, chord_label: impl Into<String>) -> Self {
        Self { action_label: action_label.into(), chord_label: chord_label.into() }
    }

    /// Renders this hint's short display form: `"<chord> <action>"` (e.g.
    /// `"Alt+h move-focus-left"`).
    #[must_use]
    pub fn display_short(&self) -> String {
        format!("{} {}", self.chord_label, self.action_label)
    }
}

/// A resolved keymap's bindings, as plain caller-supplied data (never a
/// live `ll_cli::profiles::resolve::ResolvedKeymap` reference — see the
/// module docs' boundary law).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeymapView {
    /// The resolved pack's canonical label (e.g. `"lattice-gold"` — mirrors
    /// `ll_cli::profiles::pack::PackId::as_str()`).
    pub pack_label: String,
    /// The resolved pack's `(action, chord)` bindings, in the caller's
    /// chosen order (typically the pack's own declaration order).
    pub bindings: Vec<ChordHint>,
}

impl KeymapView {
    /// Builds a new keymap view from a pack label and its bindings,
    /// UNVALIDATED — no check for duplicate `action_label`s or
    /// well-formed `chord_label`/`action_label` strings. For internal/test
    /// fixtures only; anything that renders onto a human's screen
    /// ([`super::bar::render_hints_bar`], [`super::overlay::render_overlay`])
    /// should build its view via [`KeymapView::validated`] instead — see
    /// the module docs' "Trust boundary" section.
    #[must_use]
    pub fn new(pack_label: impl Into<String>, bindings: Vec<ChordHint>) -> Self {
        Self { pack_label: pack_label.into(), bindings }
    }

    /// Builds a new, VALIDATED keymap view: rejects a duplicate
    /// `action_label` (the [`KeymapView::find`] first-match ambiguity — see
    /// the module docs' "Trust boundary" section), an `action_label` that
    /// is not [`is_kebab_case_ascii`], or a `chord_label` that is not
    /// [`is_valid_chord_label`]. This is the constructor the daemon/CLI
    /// wiring layer should use when building a view from a real resolved
    /// keymap — the returned [`ValidatedKeymapView`] is the ONLY type
    /// [`super::bar::render_hints_bar`]/[`super::overlay::render_overlay`]
    /// accept (see the module docs' "Round-2" section), so an unvalidated
    /// view cannot reach either render path.
    ///
    /// # Errors
    ///
    /// Returns the first [`ViewError`] found, checked per binding in
    /// declaration order (action-label shape, then chord-label shape, then
    /// the duplicate-action check).
    pub fn validated(pack_label: impl Into<String>, bindings: Vec<ChordHint>) -> Result<ValidatedKeymapView, ViewError> {
        let mut seen_actions: HashSet<&str> = HashSet::with_capacity(bindings.len());
        for binding in &bindings {
            if !is_kebab_case_ascii(&binding.action_label) {
                return Err(ViewError::InvalidActionLabel(binding.action_label.clone()));
            }
            if !is_valid_chord_label(&binding.chord_label) {
                return Err(ViewError::InvalidChordLabel(binding.chord_label.clone()));
            }
            if !seen_actions.insert(binding.action_label.as_str()) {
                return Err(ViewError::DuplicateActionLabel(binding.action_label.clone()));
            }
        }
        Ok(ValidatedKeymapView(Self::new(pack_label, bindings)))
    }

    /// Looks up the resolved [`ChordHint`] for `action_label`, if this view
    /// carries a binding for it.
    #[must_use]
    pub fn find(&self, action_label: &str) -> Option<&ChordHint> {
        self.bindings.iter().find(|binding| binding.action_label == action_label)
    }

    /// Returns `true` if this view carries no bindings at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Returns the number of bindings this view carries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }
}

/// A [`KeymapView`] proven well-formed by [`KeymapView::validated`] (or
/// [`ValidatedKeymapView::new`]/[`ValidatedKeymapView::from_view`], its two
/// validating constructors) — see the module docs' "Round-2" section for
/// why this exists as a distinct type rather than a boolean flag or a
/// documentation convention: it is the ONLY type
/// [`super::bar::render_hints_bar`]/[`super::overlay::render_overlay`]
/// accept, so a caller CANNOT construct one without passing validation,
/// and therefore cannot reach either render path with unvalidated data.
///
/// Dereferences to the wrapped [`KeymapView`] ([`std::ops::Deref`]), so
/// every existing read-only accessor (`.pack_label`, `.bindings`,
/// [`KeymapView::find`], [`KeymapView::is_empty`], [`KeymapView::len`])
/// keeps working unchanged once a caller holds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedKeymapView(KeymapView);

impl ValidatedKeymapView {
    /// Validates a fresh `pack_label`/`bindings` pair and wraps the result
    /// — identical to [`KeymapView::validated`], offered here too so a
    /// caller that only imports [`ValidatedKeymapView`] doesn't also need
    /// [`KeymapView`] in scope.
    ///
    /// # Errors
    ///
    /// Returns the first [`ViewError`] [`KeymapView::validated`] finds.
    pub fn new(pack_label: impl Into<String>, bindings: Vec<ChordHint>) -> Result<Self, ViewError> {
        KeymapView::validated(pack_label, bindings)
    }

    /// Validates an already-built [`KeymapView`] and wraps it — the
    /// conversion a caller holding a plain, unvalidated [`KeymapView`] (the
    /// pre-validation data carrier) uses to obtain the one type the render
    /// path accepts.
    ///
    /// # Errors
    ///
    /// Returns the first [`ViewError`] [`KeymapView::validated`] finds.
    pub fn from_view(view: KeymapView) -> Result<Self, ViewError> {
        KeymapView::validated(view.pack_label, view.bindings)
    }

    /// Borrows the validated, wrapped [`KeymapView`] directly.
    #[must_use]
    pub fn as_view(&self) -> &KeymapView {
        &self.0
    }

    /// Consumes this [`ValidatedKeymapView`], returning the wrapped, plain
    /// [`KeymapView`] (e.g. for a caller that needs to rebuild a modified,
    /// re-validated view from the same data).
    #[must_use]
    pub fn into_inner(self) -> KeymapView {
        self.0
    }
}

impl std::ops::Deref for ValidatedKeymapView {
    type Target = KeymapView;

    fn deref(&self) -> &KeymapView {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::{is_kebab_case_ascii, is_valid_chord_label, ChordHint, KeymapView, ValidatedKeymapView, ViewError};

    // ---- ChordHint --------------------------------------------------------

    #[test]
    fn chord_hint_new_stores_both_labels() {
        let hint = ChordHint::new("move-focus-left", "Alt+h");
        assert_eq!(hint.action_label, "move-focus-left");
        assert_eq!(hint.chord_label, "Alt+h");
    }

    #[test]
    fn chord_hint_new_accepts_owned_strings_too() {
        let hint = ChordHint::new("next-tab".to_string(), "Alt+n".to_string());
        assert_eq!(hint.action_label, "next-tab");
    }

    #[test]
    fn chord_hint_display_short_joins_chord_then_action() {
        let hint = ChordHint::new("move-focus-left", "Alt+h");
        assert_eq!(hint.display_short(), "Alt+h move-focus-left");
    }

    #[test]
    fn chord_hint_equality_is_structural() {
        let a = ChordHint::new("quit-lattice", "Alt+q");
        let b = ChordHint::new("quit-lattice", "Alt+q");
        assert_eq!(a, b);
    }

    #[test]
    fn chord_hint_inequality_when_action_differs() {
        let a = ChordHint::new("quit-lattice", "Alt+q");
        let b = ChordHint::new("next-tab", "Alt+q");
        assert_ne!(a, b);
    }

    #[test]
    fn chord_hint_inequality_when_chord_differs() {
        let a = ChordHint::new("quit-lattice", "Alt+q");
        let b = ChordHint::new("quit-lattice", "Ctrl+q");
        assert_ne!(a, b);
    }

    #[test]
    fn chord_hint_is_clonable() {
        let a = ChordHint::new("new-pane", "Alt+Enter");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn chord_hint_is_hashable_for_set_membership() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(ChordHint::new("new-pane", "Alt+Enter"));
        assert!(set.contains(&ChordHint::new("new-pane", "Alt+Enter")));
        assert!(!set.contains(&ChordHint::new("close-pane", "Alt+x")));
    }

    #[test]
    fn chord_hint_debug_format_is_non_empty() {
        let hint = ChordHint::new("scroll-up", "Alt+u");
        assert!(!format!("{hint:?}").is_empty());
    }

    // ---- KeymapView ---------------------------------------------------------

    #[test]
    fn keymap_view_new_stores_pack_label_and_bindings() {
        let view = KeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")]);
        assert_eq!(view.pack_label, "lattice-gold");
        assert_eq!(view.bindings.len(), 1);
    }

    #[test]
    fn keymap_view_find_returns_the_matching_binding() {
        let view = KeymapView::new(
            "lattice-gold",
            vec![ChordHint::new("move-focus-left", "Alt+h"), ChordHint::new("next-tab", "Alt+n")],
        );
        let found = view.find("next-tab").expect("must be found");
        assert_eq!(found.chord_label, "Alt+n");
    }

    #[test]
    fn keymap_view_find_returns_none_for_unbound_action() {
        let view = KeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")]);
        assert!(view.find("quit-lattice").is_none());
    }

    #[test]
    fn keymap_view_find_returns_the_first_match_when_duplicated() {
        let view = KeymapView::new(
            "custom",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("next-tab", "Ctrl+n")],
        );
        let found = view.find("next-tab").expect("must be found");
        assert_eq!(found.chord_label, "Alt+n");
    }

    #[test]
    fn keymap_view_is_empty_true_for_no_bindings() {
        let view = KeymapView::new("lattice-gold", Vec::new());
        assert!(view.is_empty());
        assert_eq!(view.len(), 0);
    }

    #[test]
    fn keymap_view_is_empty_false_when_bindings_present() {
        let view = KeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")]);
        assert!(!view.is_empty());
    }

    #[test]
    fn keymap_view_len_matches_binding_count() {
        let view = KeymapView::new(
            "lattice-gold",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("prev-tab", "Alt+b")],
        );
        assert_eq!(view.len(), 2);
    }

    #[test]
    fn keymap_view_is_clonable_and_comparable() {
        let a = KeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")]);
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn keymap_view_find_on_an_empty_view_is_none() {
        let view = KeymapView::new("lattice-gold", Vec::new());
        assert!(view.find("anything").is_none());
    }

    #[test]
    fn distinct_keymap_views_are_not_equal() {
        let a = KeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")]);
        let b = KeymapView::new("zellij-native", vec![ChordHint::new("next-tab", "Ctrl+Tab")]);
        assert_ne!(a, b);
    }

    // ---- is_valid_chord_label (P6 MED false-chords fix) --------------------

    #[test]
    fn chord_label_accepts_a_bare_alphanumeric_key() {
        assert!(is_valid_chord_label("a"));
        assert!(is_valid_chord_label("9"));
    }

    #[test]
    fn chord_label_accepts_a_single_modifier_plus_key() {
        assert!(is_valid_chord_label("Alt+h"));
        assert!(is_valid_chord_label("Ctrl+n"));
    }

    #[test]
    fn chord_label_accepts_multiple_stacked_modifiers() {
        assert!(is_valid_chord_label("Ctrl+Alt+Delete"));
    }

    #[test]
    fn chord_label_accepts_every_named_key() {
        for key in ["Enter", "Space", "Escape", "Tab", "Backspace", "Delete", "Up", "Down", "Left", "Right"] {
            assert!(is_valid_chord_label(&format!("Alt+{key}")), "Alt+{key} must be valid");
        }
    }

    #[test]
    fn chord_label_accepts_a_curated_punctuation_glyph() {
        assert!(is_valid_chord_label("Alt+/"));
    }

    #[test]
    fn chord_label_accepts_a_function_key() {
        assert!(is_valid_chord_label("F1"));
        assert!(is_valid_chord_label("Ctrl+F12"));
    }

    #[test]
    fn chord_label_rejects_an_out_of_range_function_key() {
        assert!(!is_valid_chord_label("F99"));
        assert!(!is_valid_chord_label("F0"));
    }

    #[test]
    fn chord_label_rejects_an_unknown_modifier_token() {
        assert!(!is_valid_chord_label("Meta+h"));
    }

    #[test]
    fn chord_label_rejects_an_unknown_multi_character_final_key() {
        assert!(!is_valid_chord_label("Alt+banana"));
    }

    #[test]
    fn chord_label_rejects_the_empty_string() {
        assert!(!is_valid_chord_label(""));
    }

    #[test]
    fn chord_label_rejects_a_bare_plus_or_dangling_plus() {
        assert!(!is_valid_chord_label("+"));
        assert!(!is_valid_chord_label("Alt+"));
        assert!(!is_valid_chord_label("+h"));
    }

    #[test]
    fn chord_label_rejects_a_control_character() {
        assert!(!is_valid_chord_label("Alt+\u{7}")); // BEL
        assert!(!is_valid_chord_label("Alt+\n"));
    }

    #[test]
    fn chord_label_rejects_common_shell_metacharacters() {
        for hostile in ["Alt+;rm -rf ~", "Alt+$(whoami)", "Alt+`id`", "Alt+h && rm", "Alt+h|cat"] {
            assert!(!is_valid_chord_label(hostile), "{hostile} must be rejected");
        }
    }

    // ---- is_kebab_case_ascii ------------------------------------------------

    #[test]
    fn kebab_case_accepts_a_realistic_action_label() {
        assert!(is_kebab_case_ascii("move-focus-left"));
        assert!(is_kebab_case_ascii("toggle-keymap-lock"));
    }

    #[test]
    fn kebab_case_accepts_a_single_word() {
        assert!(is_kebab_case_ascii("quit"));
    }

    #[test]
    fn kebab_case_rejects_the_empty_string() {
        assert!(!is_kebab_case_ascii(""));
    }

    #[test]
    fn kebab_case_rejects_uppercase() {
        assert!(!is_kebab_case_ascii("Move-Focus-Left"));
    }

    #[test]
    fn kebab_case_rejects_a_leading_or_trailing_hyphen() {
        assert!(!is_kebab_case_ascii("-next-tab"));
        assert!(!is_kebab_case_ascii("next-tab-"));
    }

    #[test]
    fn kebab_case_rejects_whitespace_and_shell_metacharacters() {
        assert!(!is_kebab_case_ascii("next tab"));
        assert!(!is_kebab_case_ascii("next;tab"));
        assert!(!is_kebab_case_ascii("next$tab"));
    }

    #[test]
    fn kebab_case_rejects_non_ascii() {
        assert!(!is_kebab_case_ascii("mo\u{e9}ve-focus"));
    }

    // ---- KeymapView::validated (P6 MED false-chords fix) --------------------

    #[test]
    fn validated_rejects_duplicate_action_labels() {
        let result = KeymapView::validated(
            "custom",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("next-tab", "Ctrl+n")],
        );
        assert_eq!(result, Err(ViewError::DuplicateActionLabel("next-tab".to_string())));
    }

    #[test]
    fn validated_rejects_a_chord_label_with_a_shell_metacharacter() {
        let result = KeymapView::validated("custom", vec![ChordHint::new("next-tab", "Alt+;rm -rf ~")]);
        assert!(matches!(result, Err(ViewError::InvalidChordLabel(_))));
    }

    #[test]
    fn validated_rejects_a_chord_label_with_a_control_character() {
        let result = KeymapView::validated("custom", vec![ChordHint::new("next-tab", "Alt+\u{7}")]);
        assert!(matches!(result, Err(ViewError::InvalidChordLabel(_))));
    }

    #[test]
    fn validated_rejects_a_non_kebab_case_action_label() {
        let result = KeymapView::validated("custom", vec![ChordHint::new("Next Tab", "Alt+n")]);
        assert!(matches!(result, Err(ViewError::InvalidActionLabel(_))));
    }

    #[test]
    fn validated_accepts_a_well_formed_pack_and_round_trips() {
        let view = KeymapView::validated(
            "lattice-gold",
            vec![ChordHint::new("move-focus-left", "Alt+h"), ChordHint::new("next-tab", "Alt+n")],
        )
        .expect("well-formed pack must validate");
        assert_eq!(view.pack_label, "lattice-gold");
        assert_eq!(view.len(), 2);
    }

    #[test]
    fn validated_view_find_still_returns_the_right_binding() {
        let view = KeymapView::validated(
            "lattice-gold",
            vec![ChordHint::new("move-focus-left", "Alt+h"), ChordHint::new("next-tab", "Alt+n")],
        )
        .expect("well-formed pack must validate");
        let found = view.find("next-tab").expect("must be found");
        assert_eq!(found.chord_label, "Alt+n");
    }

    #[test]
    fn validated_accepts_the_empty_bindings_list() {
        let view = KeymapView::validated("lattice-gold", Vec::new()).expect("empty bindings are well-formed");
        assert!(view.is_empty());
    }

    #[test]
    fn view_error_display_names_the_offending_value() {
        let err = ViewError::DuplicateActionLabel("next-tab".to_string());
        let text = err.to_string();
        assert!(text.contains("next-tab"));
        assert!(text.contains("duplicate"));
    }

    // ---- ValidatedKeymapView (Round-2: type-enforced trust boundary) --------

    #[test]
    fn validated_keymap_view_new_rejects_a_duplicate_action_label_the_same_way_keymap_view_validated_does() {
        let result = ValidatedKeymapView::new(
            "custom",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("next-tab", "Ctrl+n")],
        );
        assert_eq!(result, Err(ViewError::DuplicateActionLabel("next-tab".to_string())));
    }

    #[test]
    fn validated_keymap_view_new_accepts_a_well_formed_pack() {
        let validated = ValidatedKeymapView::new(
            "lattice-gold",
            vec![ChordHint::new("move-focus-left", "Alt+h"), ChordHint::new("next-tab", "Alt+n")],
        )
        .expect("well-formed pack must validate");
        assert_eq!(validated.pack_label, "lattice-gold");
        assert_eq!(validated.len(), 2);
    }

    #[test]
    fn validated_keymap_view_from_view_validates_an_already_built_keymap_view() {
        let view = KeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")]);
        let validated = ValidatedKeymapView::from_view(view).expect("well-formed view must validate");
        assert_eq!(validated.pack_label, "lattice-gold");
    }

    #[test]
    fn validated_keymap_view_from_view_rejects_a_malformed_already_built_keymap_view() {
        // The exact scenario the Round-2 fix closes: a caller holding a
        // plain, UNVALIDATED `KeymapView` (built via `KeymapView::new`, the
        // documented internal/test-only escape hatch) still cannot reach
        // `ValidatedKeymapView` -- and therefore cannot reach either render
        // function -- without passing the same structural checks.
        let malformed = KeymapView::new(
            "custom",
            vec![ChordHint::new("next-tab", "Alt+n"), ChordHint::new("next-tab", "Ctrl+n")],
        );
        let result = ValidatedKeymapView::from_view(malformed);
        assert_eq!(result, Err(ViewError::DuplicateActionLabel("next-tab".to_string())));
    }

    #[test]
    fn validated_keymap_view_derefs_to_the_same_find_lookup_as_the_plain_keymap_view() {
        let validated = ValidatedKeymapView::new(
            "lattice-gold",
            vec![ChordHint::new("move-focus-left", "Alt+h"), ChordHint::new("next-tab", "Alt+n")],
        )
        .expect("well-formed pack must validate");
        let found = validated.find("next-tab").expect("must be found");
        assert_eq!(found.chord_label, "Alt+n");
        assert!(!validated.is_empty());
    }

    #[test]
    fn validated_keymap_view_as_view_borrows_the_wrapped_keymap_view() {
        let validated = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")])
            .expect("well-formed pack must validate");
        let borrowed: &KeymapView = validated.as_view();
        assert_eq!(borrowed.pack_label, "lattice-gold");
    }

    #[test]
    fn validated_keymap_view_into_inner_returns_the_wrapped_keymap_view() {
        let validated = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")])
            .expect("well-formed pack must validate");
        let inner: KeymapView = validated.into_inner();
        assert_eq!(inner.pack_label, "lattice-gold");
    }

    #[test]
    fn validated_keymap_view_is_clonable_and_comparable() {
        let a = ValidatedKeymapView::new("lattice-gold", vec![ChordHint::new("next-tab", "Alt+n")])
            .expect("well-formed pack must validate");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn keymap_view_validated_and_validated_keymap_view_new_agree_on_the_same_input() {
        let bindings = vec![ChordHint::new("move-focus-left", "Alt+h")];
        let via_keymap_view = KeymapView::validated("lattice-gold", bindings.clone()).expect("must validate");
        let via_validated_new = ValidatedKeymapView::new("lattice-gold", bindings).expect("must validate");
        assert_eq!(via_keymap_view, via_validated_new);
    }
}
