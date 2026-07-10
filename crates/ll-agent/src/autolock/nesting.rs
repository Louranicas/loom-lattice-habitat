//! Nested-multiplexer detection (`SPEC_p6-nav-and-profiles_LL20260708.md`
//! §3, P6-N5): if `$ZELLIJ`/`$TMUX`/`$STY` indicate the foreground context
//! is itself running inside another terminal multiplexer, autolock WARNS —
//! it never hard-fails, because a human may deliberately intend to nest
//! (SPEC: "warn (don't hard-fail — the human may intend it)").
//!
//! Reads happen behind the same injected boundary as the foreground-command
//! read (see [`crate::autolock::probe::ForegroundProbe`]): nothing in this
//! module ever touches a live environment variable — every signal arrives
//! as data on [`NestedMuxSignals`], which the injected probe populates.

use std::fmt;

/// The raw nested-multiplexer environment signals for one foreground
/// reading. Each field mirrors one well-known multiplexer's marker
/// environment variable; `Some(value)` means the injected probe observed
/// that variable set (with `value` its content) for the foreground
/// context, `None` means it was observed absent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NestedMuxSignals {
    /// The observed value of `$ZELLIJ`, if the injected probe saw it set.
    pub zellij: Option<String>,
    /// The observed value of `$TMUX`, if the injected probe saw it set.
    pub tmux: Option<String>,
    /// The observed value of `$STY` (GNU Screen's session marker), if the
    /// injected probe saw it set.
    pub sty: Option<String>,
}

impl NestedMuxSignals {
    /// Builds a signal set with every marker absent — the "no nesting
    /// observed" baseline.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Returns a copy of `self` with `$ZELLIJ` set to `value`.
    #[must_use]
    pub fn with_zellij(mut self, value: impl Into<String>) -> Self {
        self.zellij = Some(value.into());
        self
    }

    /// Returns a copy of `self` with `$TMUX` set to `value`.
    #[must_use]
    pub fn with_tmux(mut self, value: impl Into<String>) -> Self {
        self.tmux = Some(value.into());
        self
    }

    /// Returns a copy of `self` with `$STY` set to `value`.
    #[must_use]
    pub fn with_sty(mut self, value: impl Into<String>) -> Self {
        self.sty = Some(value.into());
        self
    }

    /// Returns `true` if any nested-multiplexer marker is present.
    #[must_use]
    pub fn is_nested(&self) -> bool {
        self.zellij.is_some() || self.tmux.is_some() || self.sty.is_some()
    }

    /// Returns every [`NestedMultiplexerKind`] whose marker is present, in
    /// a stable `[Zellij, Tmux, Screen]` order.
    #[must_use]
    pub fn detected_kinds(&self) -> Vec<NestedMultiplexerKind> {
        let mut kinds = Vec::new();
        if self.zellij.is_some() {
            kinds.push(NestedMultiplexerKind::Zellij);
        }
        if self.tmux.is_some() {
            kinds.push(NestedMultiplexerKind::Tmux);
        }
        if self.sty.is_some() {
            kinds.push(NestedMultiplexerKind::Screen);
        }
        kinds
    }
}

/// A terminal multiplexer whose marker environment variable
/// [`NestedMuxSignals`] can observe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NestedMultiplexerKind {
    /// Zellij, marked by `$ZELLIJ`.
    Zellij,
    /// tmux, marked by `$TMUX`.
    Tmux,
    /// GNU Screen, marked by `$STY`.
    Screen,
}

impl NestedMultiplexerKind {
    /// The environment variable name this kind's marker uses.
    #[must_use]
    pub fn env_var(self) -> &'static str {
        match self {
            Self::Zellij => "ZELLIJ",
            Self::Tmux => "TMUX",
            Self::Screen => "STY",
        }
    }

    /// The human-facing multiplexer name.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Zellij => "zellij",
            Self::Tmux => "tmux",
            Self::Screen => "screen",
        }
    }
}

impl fmt::Display for NestedMultiplexerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A non-fatal advisory: the foreground context looks like it is nested
/// inside one or more other terminal multiplexers. Never hard-fails (SPEC
/// §3) — callers observe this alongside a [`crate::autolock::engine::
/// LockTransition`], they never reject or abort on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestingWarning {
    kinds: Vec<NestedMultiplexerKind>,
}

impl NestingWarning {
    /// The multiplexer kinds this warning was raised for, in detection
    /// order.
    #[must_use]
    pub fn kinds(&self) -> &[NestedMultiplexerKind] {
        &self.kinds
    }

    /// A human-facing advisory message naming every detected multiplexer.
    #[must_use]
    pub fn message(&self) -> String {
        let names: Vec<&str> = self.kinds.iter().map(|kind| kind.label()).collect();
        format!(
            "nested multiplexer detected ({}) — chords may not reach the outer lattice pane",
            names.join(", ")
        )
    }
}

impl fmt::Display for NestingWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

/// Evaluates `signals` and returns a [`NestingWarning`] if any
/// nested-multiplexer marker is present, else `None`. Pure function — WARN,
/// never hard-fail (SPEC §3: "the human may intend it").
#[must_use]
pub fn detect_nesting(signals: &NestedMuxSignals) -> Option<NestingWarning> {
    let kinds = signals.detected_kinds();
    if kinds.is_empty() {
        None
    } else {
        Some(NestingWarning { kinds })
    }
}

#[cfg(test)]
mod tests {
    use super::{detect_nesting, NestedMultiplexerKind, NestedMuxSignals};

    // ---- NestedMuxSignals ---------------------------------------------

    #[test]
    fn none_has_no_signals() {
        let signals = NestedMuxSignals::none();
        assert!(signals.zellij.is_none());
        assert!(signals.tmux.is_none());
        assert!(signals.sty.is_none());
    }

    #[test]
    fn none_is_not_nested() {
        assert!(!NestedMuxSignals::none().is_nested());
    }

    #[test]
    fn default_equals_none() {
        assert_eq!(NestedMuxSignals::default(), NestedMuxSignals::none());
    }

    #[test]
    fn with_zellij_sets_only_zellij() {
        let signals = NestedMuxSignals::none().with_zellij("session-1");
        assert_eq!(signals.zellij.as_deref(), Some("session-1"));
        assert!(signals.tmux.is_none());
        assert!(signals.sty.is_none());
    }

    #[test]
    fn with_tmux_sets_only_tmux() {
        let signals = NestedMuxSignals::none().with_tmux("/tmp/tmux-1000/default,123,0");
        assert!(signals.tmux.is_some());
        assert!(signals.zellij.is_none());
        assert!(signals.sty.is_none());
    }

    #[test]
    fn with_sty_sets_only_sty() {
        let signals = NestedMuxSignals::none().with_sty("1234.pts-0.host");
        assert!(signals.sty.is_some());
        assert!(signals.zellij.is_none());
        assert!(signals.tmux.is_none());
    }

    #[test]
    fn with_all_three_sets_all_three() {
        let signals = NestedMuxSignals::none()
            .with_zellij("a")
            .with_tmux("b")
            .with_sty("c");
        assert!(signals.zellij.is_some() && signals.tmux.is_some() && signals.sty.is_some());
    }

    #[test]
    fn is_nested_true_when_zellij_set() {
        assert!(NestedMuxSignals::none().with_zellij("x").is_nested());
    }

    #[test]
    fn is_nested_true_when_tmux_set() {
        assert!(NestedMuxSignals::none().with_tmux("x").is_nested());
    }

    #[test]
    fn is_nested_true_when_sty_set() {
        assert!(NestedMuxSignals::none().with_sty("x").is_nested());
    }

    #[test]
    fn is_nested_false_when_all_absent() {
        assert!(!NestedMuxSignals::none().is_nested());
    }

    #[test]
    fn detected_kinds_empty_when_none() {
        assert!(NestedMuxSignals::none().detected_kinds().is_empty());
    }

    #[test]
    fn detected_kinds_contains_zellij_when_set() {
        let kinds = NestedMuxSignals::none().with_zellij("x").detected_kinds();
        assert_eq!(kinds, vec![NestedMultiplexerKind::Zellij]);
    }

    #[test]
    fn detected_kinds_can_contain_multiple_in_stable_order() {
        let kinds = NestedMuxSignals::none().with_sty("x").with_zellij("y").detected_kinds();
        assert_eq!(kinds, vec![NestedMultiplexerKind::Zellij, NestedMultiplexerKind::Screen]);
    }

    #[test]
    fn detected_kinds_all_three_in_zellij_tmux_screen_order() {
        let kinds = NestedMuxSignals::none()
            .with_tmux("a")
            .with_sty("b")
            .with_zellij("c")
            .detected_kinds();
        assert_eq!(
            kinds,
            vec![NestedMultiplexerKind::Zellij, NestedMultiplexerKind::Tmux, NestedMultiplexerKind::Screen]
        );
    }

    // ---- NestedMultiplexerKind ------------------------------------------

    #[test]
    fn env_var_zellij() {
        assert_eq!(NestedMultiplexerKind::Zellij.env_var(), "ZELLIJ");
    }

    #[test]
    fn env_var_tmux() {
        assert_eq!(NestedMultiplexerKind::Tmux.env_var(), "TMUX");
    }

    #[test]
    fn env_var_screen() {
        assert_eq!(NestedMultiplexerKind::Screen.env_var(), "STY");
    }

    #[test]
    fn display_matches_label() {
        assert_eq!(NestedMultiplexerKind::Zellij.to_string(), "zellij");
        assert_eq!(NestedMultiplexerKind::Tmux.to_string(), "tmux");
        assert_eq!(NestedMultiplexerKind::Screen.to_string(), "screen");
    }

    #[test]
    fn kinds_are_distinguishable_via_equality() {
        assert_ne!(NestedMultiplexerKind::Zellij, NestedMultiplexerKind::Tmux);
    }

    // ---- detect_nesting ---------------------------------------------------

    #[test]
    fn detect_nesting_returns_none_for_clean_signals() {
        assert!(detect_nesting(&NestedMuxSignals::none()).is_none());
    }

    #[test]
    fn detect_nesting_returns_warning_for_zellij_signal() {
        let warning = detect_nesting(&NestedMuxSignals::none().with_zellij("x")).expect("must warn");
        assert_eq!(warning.kinds(), &[NestedMultiplexerKind::Zellij]);
    }

    #[test]
    fn detect_nesting_returns_warning_for_tmux_signal() {
        let warning = detect_nesting(&NestedMuxSignals::none().with_tmux("x")).expect("must warn");
        assert_eq!(warning.kinds(), &[NestedMultiplexerKind::Tmux]);
    }

    #[test]
    fn detect_nesting_returns_warning_for_sty_signal() {
        let warning = detect_nesting(&NestedMuxSignals::none().with_sty("x")).expect("must warn");
        assert_eq!(warning.kinds(), &[NestedMultiplexerKind::Screen]);
    }

    #[test]
    fn detect_nesting_warning_lists_all_detected_kinds() {
        let signals = NestedMuxSignals::none().with_zellij("a").with_tmux("b");
        let warning = detect_nesting(&signals).expect("must warn");
        assert_eq!(warning.kinds().len(), 2);
    }

    #[test]
    fn nesting_warning_message_mentions_each_detected_multiplexer_label() {
        let signals = NestedMuxSignals::none().with_zellij("a").with_sty("b");
        let warning = detect_nesting(&signals).expect("must warn");
        let message = warning.message();
        assert!(message.contains("zellij"));
        assert!(message.contains("screen"));
    }

    #[test]
    fn nesting_warning_display_matches_message() {
        let warning = detect_nesting(&NestedMuxSignals::none().with_tmux("a")).expect("must warn");
        assert_eq!(warning.to_string(), warning.message());
    }

    #[test]
    fn nesting_warning_is_advisory_never_an_error_type() {
        // detect_nesting's return type is Option<NestingWarning>, not
        // Result<(), NestingWarning> -- a nested context is data to surface,
        // never a reason to fail an operation (SPEC §3: "warn, don't
        // hard-fail"). This test pins that shape: the presence of nesting is
        // observable without any caller needing `?`/error-propagation.
        let observed: Option<super::NestingWarning> = detect_nesting(&NestedMuxSignals::none().with_zellij("a"));
        assert!(observed.is_some());
    }
}
