//! The autolock engage/release state machine
//! (`SPEC_p6-nav-and-profiles_LL20260708.md` §3, acceptance A5): entering a
//! [`crate::autolock::manifest::LockManifest`]-matched foreground
//! application locks the pane's keymap passthrough to that app; leaving it
//! releases. State is an explicit enum throughout (SPEC/house law: "state
//! machine explicit (no bool soup)") — no caller anywhere in this module
//! reasons about the lock via a bare `bool`.

use crate::autolock::manifest::{LockManifest, LockRule};
use crate::autolock::nesting::{detect_nesting, NestingWarning};
use crate::autolock::probe::{ForegroundProbe, ProbeReading};

/// The pane's current autolock state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    /// No matched application owns the keys; chords route to the lattice
    /// as normal.
    Unlocked,
    /// A matched application owns the keys; chords pass through to it.
    Locked {
        /// The [`LockRule::app_id`] the pane's keymap is currently locked
        /// to.
        app_id: String,
    },
}

impl LockState {
    /// Returns `true` if this state is [`LockState::Locked`].
    #[must_use]
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked { .. })
    }

    /// Returns the locked application's id, or `None` when
    /// [`LockState::Unlocked`].
    #[must_use]
    pub fn locked_app(&self) -> Option<&str> {
        match self {
            Self::Unlocked => None,
            Self::Locked { app_id } => Some(app_id.as_str()),
        }
    }
}

/// The result of one [`AutolockEngine::observe_command`] call: what changed
/// (if anything) between the engine's previous [`LockState`] and its new
/// one. Every variant is named for the transition it represents — there is
/// deliberately no single `changed: bool` field a caller would have to pair
/// with a separately-read `state()` to reconstruct what happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockTransition {
    /// The engine was [`LockState::Unlocked`] and remains
    /// [`LockState::Unlocked`] — the observed command matched no rule.
    NoOp,
    /// The engine was [`LockState::Unlocked`]; the observed command
    /// matched a rule for the first time — the lock now engages.
    Engaged {
        /// The application the lock engaged to.
        app_id: String,
    },
    /// The engine was already [`LockState::Locked`] to `app_id`; the
    /// observed command still matches that same application — the lock
    /// holds steady.
    Held {
        /// The application the lock remains held to.
        app_id: String,
    },
    /// The engine was [`LockState::Locked`] to `from`; the observed
    /// command now matches a DIFFERENT application `to` — the lock
    /// switches directly, with no intervening unlocked frame.
    Switched {
        /// The application the lock is switching away from.
        from: String,
        /// The application the lock is switching to.
        to: String,
    },
    /// The engine was [`LockState::Locked`] to `app_id`; the observed
    /// command no longer matches any rule — the lock releases.
    Released {
        /// The application the lock released from.
        app_id: String,
    },
    /// [`AutolockEngine::observe_probe`] received [`ProbeReading::Unavailable`]
    /// — the probe could not determine the foreground state at all (an
    /// error, not a genuine empty reading). Fail-closed (P6 MED fix): the
    /// engine's [`LockState`] is left completely UNCHANGED — a
    /// [`LockState::Locked`] engine HOLDS its lock rather than releasing
    /// it. Deliberately a distinct variant from [`LockTransition::Held`]
    /// so a caller can tell "the probe re-confirmed the same locked app"
    /// apart from "the probe could not tell us anything, so we refused to
    /// release".
    ProbeUnavailable {
        /// The application still locked when the probe failed, or `None`
        /// if the engine was already [`LockState::Unlocked`] (nothing to
        /// hold).
        held_app_id: Option<String>,
    },
}

impl LockTransition {
    /// Returns `true` if this transition actually changed the engine's
    /// [`LockState`] (i.e. is not [`LockTransition::NoOp`],
    /// [`LockTransition::Held`], or [`LockTransition::ProbeUnavailable`] —
    /// none of these three ever change [`LockState`]).
    #[must_use]
    pub fn changed_state(&self) -> bool {
        matches!(self, Self::Engaged { .. } | Self::Switched { .. } | Self::Released { .. })
    }
}

/// The combined result of one [`AutolockEngine::observe`] call: the lock
/// transition plus any nested-multiplexer advisory sampled from the same
/// [`crate::autolock::probe::ForegroundSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutolockObservation {
    /// What happened to the lock on this observation.
    pub transition: LockTransition,
    /// The nested-multiplexer advisory for this observation, if any
    /// [`crate::autolock::nesting::NestedMuxSignals`] marker was present.
    /// Never causes a hard failure (SPEC §3).
    pub nesting: Option<NestingWarning>,
}

/// The autolock engage/release state machine. Holds a
/// [`crate::autolock::manifest::LockManifest`] and the current
/// [`LockState`]; each observation of the pane's foreground command may
/// transition the state, per [`LockTransition`].
#[derive(Debug, Clone)]
pub struct AutolockEngine {
    manifest: LockManifest,
    state: LockState,
}

impl AutolockEngine {
    /// Builds a new engine bound to `manifest`, starting
    /// [`LockState::Unlocked`].
    #[must_use]
    pub fn new(manifest: LockManifest) -> Self {
        Self {
            manifest,
            state: LockState::Unlocked,
        }
    }

    /// The engine's current state.
    #[must_use]
    pub fn state(&self) -> &LockState {
        &self.state
    }

    /// The manifest this engine matches foreground commands against.
    #[must_use]
    pub fn manifest(&self) -> &LockManifest {
        &self.manifest
    }

    /// Returns `true` if the engine currently holds a lock.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.state.is_locked()
    }

    /// Forces the engine back to [`LockState::Unlocked`] unconditionally,
    /// without producing a [`LockTransition`] (e.g. for a caller resetting
    /// engine state between unrelated pane lifetimes). Ordinary
    /// engage/release flow should go through [`AutolockEngine::observe`] or
    /// [`AutolockEngine::observe_command`] instead.
    pub fn reset(&mut self) {
        self.state = LockState::Unlocked;
    }

    /// Observes one foreground-command reading and advances the state
    /// machine accordingly, returning the [`LockTransition`] that
    /// occurred. `foreground_command` is matched against
    /// [`AutolockEngine::manifest`] via
    /// [`LockManifest::match_command`] — `None` (or a command matching no
    /// rule) is treated identically: "nothing locks the keys right now".
    pub fn observe_command(&mut self, foreground_command: Option<&str>) -> LockTransition {
        let matched: Option<&LockRule> =
            foreground_command.and_then(|command| self.manifest.match_command(command));
        let transition = match (&self.state, matched) {
            (LockState::Unlocked, None) => LockTransition::NoOp,
            (LockState::Unlocked, Some(rule)) => LockTransition::Engaged {
                app_id: rule.app_id.clone(),
            },
            (LockState::Locked { app_id }, Some(rule)) if *app_id == rule.app_id => LockTransition::Held {
                app_id: app_id.clone(),
            },
            (LockState::Locked { app_id }, Some(rule)) => LockTransition::Switched {
                from: app_id.clone(),
                to: rule.app_id.clone(),
            },
            (LockState::Locked { app_id }, None) => LockTransition::Released {
                app_id: app_id.clone(),
            },
        };
        self.state = match &transition {
            LockTransition::NoOp | LockTransition::Released { .. } => LockState::Unlocked,
            LockTransition::Engaged { app_id } | LockTransition::Held { app_id } => LockState::Locked {
                app_id: app_id.clone(),
            },
            LockTransition::Switched { to, .. } => LockState::Locked { app_id: to.clone() },
            // `observe_command`'s own match above never produces this
            // variant (only `observe_probe` does, on `ProbeReading::Unavailable`,
            // and it returns before reaching this method) -- present only
            // so this match stays exhaustive as `LockTransition` grows.
            // Fail-closed even in the unreachable case: leave state as-is.
            LockTransition::ProbeUnavailable { .. } => self.state.clone(),
        };
        transition
    }

    /// Observes one tri-state [`ProbeReading`] and advances the state
    /// machine accordingly — the fail-closed counterpart to
    /// [`AutolockEngine::observe_command`]'s legacy `Option<&str>` API.
    ///
    /// # Security
    ///
    /// [`ProbeReading::Command`] and [`ProbeReading::Empty`] behave exactly
    /// as [`AutolockEngine::observe_command`] with `Some(cmd)`/`None`
    /// respectively. [`ProbeReading::Unavailable`] (the probe could not
    /// determine the foreground state at all) is handled FAIL-CLOSED: the
    /// engine's [`LockState`] is left completely unchanged — a
    /// [`LockState::Locked`] engine HOLDS rather than releasing (the P6 MED
    /// finding this closes: collapsing a probe error to `None` made a
    /// buggy or hostile probe able to silently unlock a pane that was
    /// still genuinely locked).
    pub fn observe_probe(&mut self, reading: &ProbeReading) -> LockTransition {
        match reading {
            ProbeReading::Command(command) => self.observe_command(Some(command.as_str())),
            ProbeReading::Empty => self.observe_command(None),
            ProbeReading::Unavailable => LockTransition::ProbeUnavailable {
                held_app_id: self.state.locked_app().map(str::to_string),
            },
        }
    }

    /// Samples `probe` for one [`crate::autolock::probe::ForegroundSnapshot`],
    /// advances the lock state machine from its tri-state
    /// [`crate::autolock::probe::ForegroundSnapshot::reading`] (see
    /// [`AutolockEngine::observe_probe`] — fail-closed on a probe error),
    /// and evaluates its `nested` field for a nested-multiplexer advisory
    /// (see [`crate::autolock::nesting::detect_nesting`]) — the single
    /// entry point that drives both SPEC §3 concerns from one injected
    /// reading.
    pub fn observe<P: ForegroundProbe>(&mut self, probe: &P) -> AutolockObservation {
        let snapshot = probe.snapshot();
        let transition = self.observe_probe(&snapshot.reading());
        let nesting = detect_nesting(&snapshot.nested);
        AutolockObservation { transition, nesting }
    }
}

#[cfg(test)]
mod tests {
    use super::{AutolockEngine, LockState, LockTransition};
    use crate::autolock::manifest::LockManifest;
    use crate::autolock::nesting::NestedMuxSignals;
    use crate::autolock::probe::{ForegroundSnapshot, ProbeReading, SequenceForegroundProbe, StaticForegroundProbe};

    fn default_engine() -> AutolockEngine {
        AutolockEngine::new(LockManifest::default_manifest())
    }

    // ---- LockState ------------------------------------------------------

    #[test]
    fn lock_state_is_locked_false_for_unlocked() {
        assert!(!LockState::Unlocked.is_locked());
    }

    #[test]
    fn lock_state_is_locked_true_for_locked() {
        assert!(LockState::Locked { app_id: "nvim".to_string() }.is_locked());
    }

    #[test]
    fn lock_state_locked_app_none_for_unlocked() {
        assert!(LockState::Unlocked.locked_app().is_none());
    }

    #[test]
    fn lock_state_locked_app_returns_app_id_for_locked() {
        assert_eq!(LockState::Locked { app_id: "nvim".to_string() }.locked_app(), Some("nvim"));
    }

    // ---- LockTransition::changed_state -------------------------------

    #[test]
    fn transition_noop_did_not_change_state() {
        assert!(!LockTransition::NoOp.changed_state());
    }

    #[test]
    fn transition_engaged_changed_state() {
        assert!(LockTransition::Engaged { app_id: "nvim".to_string() }.changed_state());
    }

    #[test]
    fn transition_held_did_not_change_state() {
        assert!(!LockTransition::Held { app_id: "nvim".to_string() }.changed_state());
    }

    #[test]
    fn transition_switched_changed_state() {
        assert!(LockTransition::Switched {
            from: "nvim".to_string(),
            to: "lazygit".to_string()
        }
        .changed_state());
    }

    #[test]
    fn transition_released_changed_state() {
        assert!(LockTransition::Released { app_id: "nvim".to_string() }.changed_state());
    }

    #[test]
    fn transition_equality_distinguishes_engaged_vs_held() {
        let engaged = LockTransition::Engaged { app_id: "nvim".to_string() };
        let held = LockTransition::Held { app_id: "nvim".to_string() };
        assert_ne!(engaged, held);
    }

    // ---- AutolockEngine::new / accessors -------------------------------

    #[test]
    fn new_engine_starts_unlocked() {
        assert_eq!(*default_engine().state(), LockState::Unlocked);
    }

    #[test]
    fn new_engine_is_locked_false_initially() {
        assert!(!default_engine().is_locked());
    }

    #[test]
    fn manifest_accessor_returns_constructed_manifest() {
        let manifest = LockManifest::empty().with_rule(super::LockRule::exact("x", "x"));
        let engine = AutolockEngine::new(manifest.clone());
        assert_eq!(*engine.manifest(), manifest);
    }

    #[test]
    fn reset_forces_locked_engine_back_to_unlocked() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        assert!(engine.is_locked());
        engine.reset();
        assert!(!engine.is_locked());
    }

    // ---- observe_command: the core state machine -----------------------

    #[test]
    fn observe_command_none_while_unlocked_is_noop() {
        let mut engine = default_engine();
        assert_eq!(engine.observe_command(None), LockTransition::NoOp);
        assert_eq!(*engine.state(), LockState::Unlocked);
    }

    #[test]
    fn observe_command_unmatched_while_unlocked_is_noop() {
        let mut engine = default_engine();
        assert_eq!(engine.observe_command(Some("zsh")), LockTransition::NoOp);
    }

    #[test]
    fn observe_command_matched_while_unlocked_engages() {
        let mut engine = default_engine();
        let transition = engine.observe_command(Some("nvim"));
        assert_eq!(transition, LockTransition::Engaged { app_id: "nvim".to_string() });
    }

    #[test]
    fn engage_transition_sets_state_to_locked_with_matched_app() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        assert_eq!(engine.state().locked_app(), Some("nvim"));
    }

    #[test]
    fn observe_command_same_app_while_locked_holds() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_command(Some("nvim src/main.rs"));
        assert_eq!(transition, LockTransition::Held { app_id: "nvim".to_string() });
    }

    #[test]
    fn hold_transition_keeps_state_locked_to_same_app() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        engine.observe_command(Some("nvim"));
        assert_eq!(engine.state().locked_app(), Some("nvim"));
    }

    #[test]
    fn observe_command_different_matched_app_while_locked_switches() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_command(Some("lazygit"));
        assert_eq!(
            transition,
            LockTransition::Switched {
                from: "nvim".to_string(),
                to: "lazygit".to_string()
            }
        );
    }

    #[test]
    fn switch_transition_updates_state_to_new_app() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        engine.observe_command(Some("lazygit"));
        assert_eq!(engine.state().locked_app(), Some("lazygit"));
    }

    #[test]
    fn observe_command_unmatched_while_locked_releases() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_command(Some("zsh"));
        assert_eq!(transition, LockTransition::Released { app_id: "nvim".to_string() });
    }

    #[test]
    fn observe_command_none_while_locked_releases() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_command(None);
        assert_eq!(transition, LockTransition::Released { app_id: "nvim".to_string() });
    }

    #[test]
    fn release_transition_resets_state_to_unlocked() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        engine.observe_command(None);
        assert_eq!(*engine.state(), LockState::Unlocked);
    }

    #[test]
    fn observe_command_treats_empty_string_as_no_command() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_command(Some(""));
        assert_eq!(transition, LockTransition::Released { app_id: "nvim".to_string() });
    }

    #[test]
    fn observe_command_treats_whitespace_only_as_no_command() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_command(Some("   "));
        assert_eq!(transition, LockTransition::Released { app_id: "nvim".to_string() });
    }

    #[test]
    fn engine_with_empty_manifest_never_locks() {
        let mut engine = AutolockEngine::new(LockManifest::empty());
        assert_eq!(engine.observe_command(Some("nvim")), LockTransition::NoOp);
        assert!(!engine.is_locked());
    }

    #[test]
    fn engine_default_manifest_locks_on_nvim() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        assert!(engine.is_locked());
    }

    #[test]
    fn engine_default_manifest_releases_when_leaving_nvim_to_plain_shell() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        engine.observe_command(Some("zsh"));
        assert!(!engine.is_locked());
    }

    #[test]
    fn repeated_engage_release_cycles_are_stable() {
        let mut engine = default_engine();
        for _ in 0..5 {
            assert!(engine.observe_command(Some("nvim")).changed_state());
            assert!(engine.observe_command(None).changed_state());
        }
        assert_eq!(*engine.state(), LockState::Unlocked);
    }

    // ---- full lifecycles via fixture sequences (SPEC acceptance A5) -----

    #[test]
    fn full_lifecycle_engage_hold_release_via_fixture_sequence() {
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim"),
            ForegroundSnapshot::new("nvim src/main.rs"),
            ForegroundSnapshot::empty(),
        ]);
        let mut engine = default_engine();

        let first = engine.observe(&probe);
        assert_eq!(first.transition, LockTransition::Engaged { app_id: "nvim".to_string() });

        let second = engine.observe(&probe);
        assert_eq!(second.transition, LockTransition::Held { app_id: "nvim".to_string() });

        let third = engine.observe(&probe);
        assert_eq!(third.transition, LockTransition::Released { app_id: "nvim".to_string() });
        assert!(!engine.is_locked());
    }

    #[test]
    fn full_lifecycle_engage_switch_release_via_fixture_sequence() {
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim"),
            ForegroundSnapshot::new("lazygit"),
            ForegroundSnapshot::empty(),
        ]);
        let mut engine = default_engine();

        assert!(engine.observe(&probe).transition.changed_state());
        let switched = engine.observe(&probe);
        assert_eq!(
            switched.transition,
            LockTransition::Switched {
                from: "nvim".to_string(),
                to: "lazygit".to_string()
            }
        );
        let released = engine.observe(&probe);
        assert_eq!(released.transition, LockTransition::Released { app_id: "lazygit".to_string() });
    }

    // ---- observe(): combining lock transition + nesting warning -------

    #[test]
    fn observe_with_probe_drives_transition_from_snapshot() {
        let probe = StaticForegroundProbe::new(ForegroundSnapshot::new("codex"));
        let mut engine = default_engine();
        let observation = engine.observe(&probe);
        assert_eq!(observation.transition, LockTransition::Engaged { app_id: "codex".to_string() });
    }

    #[test]
    fn observe_with_probe_returns_none_nesting_for_clean_signals() {
        let probe = StaticForegroundProbe::new(ForegroundSnapshot::new("codex"));
        let mut engine = default_engine();
        assert!(engine.observe(&probe).nesting.is_none());
    }

    #[test]
    fn observe_with_probe_returns_warning_when_zellij_nested() {
        let probe = StaticForegroundProbe::new(
            ForegroundSnapshot::new("codex").with_nested(NestedMuxSignals::none().with_zellij("inner")),
        );
        let mut engine = default_engine();
        let observation = engine.observe(&probe);
        assert!(observation.nesting.is_some());
    }

    #[test]
    fn observe_with_probe_combines_lock_engage_and_nesting_warning_in_the_same_call() {
        let probe = StaticForegroundProbe::new(
            ForegroundSnapshot::new("nvim").with_nested(NestedMuxSignals::none().with_tmux("inner")),
        );
        let mut engine = default_engine();
        let observation = engine.observe(&probe);
        assert_eq!(observation.transition, LockTransition::Engaged { app_id: "nvim".to_string() });
        assert!(observation.nesting.is_some());
    }

    #[test]
    fn observe_sequence_of_probes_reflects_engage_then_release_with_nesting_independent() {
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim").with_nested(NestedMuxSignals::none().with_zellij("inner")),
            ForegroundSnapshot::empty(),
        ]);
        let mut engine = default_engine();

        let first = engine.observe(&probe);
        assert!(first.transition.changed_state());
        assert!(first.nesting.is_some());

        let second = engine.observe(&probe);
        assert_eq!(second.transition, LockTransition::Released { app_id: "nvim".to_string() });
        assert!(second.nesting.is_none());
    }

    #[test]
    fn nested_multiplexer_warning_never_prevents_a_lock_engage() {
        // SPEC §3: nesting WARNS, it never hard-fails -- proves the lock
        // engages exactly as it would without any nested-mux signal.
        let clean = StaticForegroundProbe::new(ForegroundSnapshot::new("nvim"));
        let nested = StaticForegroundProbe::new(
            ForegroundSnapshot::new("nvim").with_nested(NestedMuxSignals::none().with_sty("x")),
        );
        let mut engine_clean = default_engine();
        let mut engine_nested = default_engine();
        assert_eq!(engine_clean.observe(&clean).transition, engine_nested.observe(&nested).transition);
    }

    // ---- observe_probe / observe: fail-closed on Unavailable (P6 MED fix) --

    #[test]
    fn observe_probe_unavailable_while_locked_holds_the_lock_not_releases() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        assert!(engine.is_locked());

        let transition = engine.observe_probe(&ProbeReading::Unavailable);
        assert_eq!(transition, LockTransition::ProbeUnavailable { held_app_id: Some("nvim".to_string()) });
        assert_eq!(*engine.state(), LockState::Locked { app_id: "nvim".to_string() }, "a probe failure must never release a held lock");
    }

    #[test]
    fn observe_probe_unavailable_while_unlocked_stays_unlocked() {
        let mut engine = default_engine();
        assert!(!engine.is_locked());

        let transition = engine.observe_probe(&ProbeReading::Unavailable);
        assert_eq!(transition, LockTransition::ProbeUnavailable { held_app_id: None });
        assert_eq!(*engine.state(), LockState::Unlocked);
    }

    #[test]
    fn observe_probe_unavailable_transition_never_reports_changed_state() {
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_probe(&ProbeReading::Unavailable);
        assert!(!transition.changed_state());
    }

    #[test]
    fn observe_probe_empty_reading_while_locked_releases() {
        // A POSITIVE empty reading (the probe succeeded, genuinely no
        // matching fg app) is NOT the same as `Unavailable` -- it still
        // releases exactly as `observe_command(None)` always has.
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));
        let transition = engine.observe_probe(&ProbeReading::Empty);
        assert_eq!(transition, LockTransition::Released { app_id: "nvim".to_string() });
        assert_eq!(*engine.state(), LockState::Unlocked);
    }

    #[test]
    fn observe_probe_command_reading_behaves_like_observe_command() {
        let mut engine = default_engine();
        let transition = engine.observe_probe(&ProbeReading::Command("nvim".to_string()));
        assert_eq!(transition, LockTransition::Engaged { app_id: "nvim".to_string() });
    }

    #[test]
    fn observe_with_an_unavailable_probe_holds_a_locked_engine_via_the_snapshot_seam() {
        // The full wiring (`ForegroundProbe` -> `ForegroundSnapshot::reading`
        // -> `observe_probe`), not just the direct `observe_probe` call.
        let mut engine = default_engine();
        engine.observe_command(Some("nvim"));

        let failing_probe = StaticForegroundProbe::new(ForegroundSnapshot::unavailable());
        let observation = engine.observe(&failing_probe);

        assert_eq!(
            observation.transition,
            LockTransition::ProbeUnavailable { held_app_id: Some("nvim".to_string()) }
        );
        assert!(engine.is_locked(), "nvim must still be locked after a probe failure");
        assert_eq!(engine.state().locked_app(), Some("nvim"));
    }

    #[test]
    fn observe_sequence_probe_error_then_recovery_never_lost_the_lock() {
        // A probe that fails once, then recovers to confirm the same app
        // is still there -- the lock must never have blipped open.
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim"),
            ForegroundSnapshot::unavailable(),
            ForegroundSnapshot::new("nvim src/main.rs"),
        ]);
        let mut engine = default_engine();

        let engaged = engine.observe(&probe);
        assert_eq!(engaged.transition, LockTransition::Engaged { app_id: "nvim".to_string() });

        let held_through_failure = engine.observe(&probe);
        assert_eq!(
            held_through_failure.transition,
            LockTransition::ProbeUnavailable { held_app_id: Some("nvim".to_string()) }
        );
        assert!(engine.is_locked(), "the lock must survive an intervening probe failure");

        let reconfirmed = engine.observe(&probe);
        assert_eq!(reconfirmed.transition, LockTransition::Held { app_id: "nvim".to_string() });
    }

    // ---- default-manifest fixtures: argv0 lock-DoS closure (P6 LOW fix) ---

    #[test]
    fn engine_does_not_lock_when_claude_code_is_a_git_log_search_argument() {
        let probe = StaticForegroundProbe::new(ForegroundSnapshot::new("git log claude-code"));
        let mut engine = default_engine();
        assert_eq!(engine.observe(&probe).transition, LockTransition::NoOp);
        assert!(!engine.is_locked());
    }

    #[test]
    fn engine_locks_on_nvim_when_nvim_is_argv0() {
        let probe = StaticForegroundProbe::new(ForegroundSnapshot::new("nvim file"));
        let mut engine = default_engine();
        let observation = engine.observe(&probe);
        assert_eq!(observation.transition, LockTransition::Engaged { app_id: "nvim".to_string() });
        assert!(engine.is_locked());
    }
}
