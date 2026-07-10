//! Autolock + nested-multiplexer detection.
//!
//! `SPEC_p6-nav-and-profiles_LL20260708.md` §3 (P6-N5, T6.3): a fg-process
//! guard that locks a pane's keymap passthrough to a matched foreground
//! application (`nvim`, `lazygit`, agent TUIs, `less`, `fzf`, ...) and WARNS
//! — never hard-fails — when the foreground context looks like it is
//! itself nested inside another terminal multiplexer (`$ZELLIJ`/`$TMUX`/
//! `$STY`).
//!
//! Greenfield inside `ll-agent` (SPEC §3: "`ll-agent` today is a single
//! `lib.rs` ... with no fg-process/tty seam — so autolock is greenfield").
//! Nothing here ever drives a live process or reads a live environment
//! variable: every external effect is behind the injected
//! [`probe::ForegroundProbe`] trait (the same discipline as `ll-daemon`'s
//! `CommandRunner`, `publisher.rs:144`). Production wiring supplies the
//! real implementation at the daemon/agent edge; tests in THIS crate inject
//! fixtures exclusively (`probe::StaticForegroundProbe`,
//! `probe::SequenceForegroundProbe`).
//!
//! # Module map
//!
//! - [`manifest`] — [`LockManifest`]/[`LockRule`]/[`MatchKind`]: which
//!   foreground commands must own the keys, as versioned, extensible,
//!   regex-free data.
//! - [`probe`] — [`ForegroundProbe`] and its fixtures
//!   ([`StaticForegroundProbe`], [`SequenceForegroundProbe`]).
//! - [`nesting`] — [`NestedMuxSignals`]/[`NestingWarning`]/
//!   [`detect_nesting`]: the nested-multiplexer advisory (WARN, never
//!   hard-fail).
//! - [`engine`] — [`AutolockEngine`]: the explicit engage/release/switch
//!   state machine (SPEC acceptance A5: "lock engages AND releases on
//!   fg-process FIXTURES; state machine explicit (no bool soup)").

pub mod engine;
pub mod manifest;
pub mod nesting;
pub mod probe;

pub use engine::{AutolockEngine, AutolockObservation, LockState, LockTransition};
pub use manifest::{LockManifest, LockRule, MatchKind, LOCK_MANIFEST_VERSION};
pub use nesting::{detect_nesting, NestedMultiplexerKind, NestedMuxSignals, NestingWarning};
pub use probe::{ForegroundProbe, ForegroundSnapshot, SequenceForegroundProbe, StaticForegroundProbe};

#[cfg(test)]
mod tests {
    //! Integration-flavoured tests exercising the module's public
    //! re-exports together, distinct from each submodule's own unit tests.

    use super::{
        AutolockEngine, ForegroundSnapshot, LockManifest, LockState, LockTransition,
        NestedMuxSignals, SequenceForegroundProbe,
    };

    #[test]
    fn public_reexports_compose_a_full_autolock_lifecycle() {
        let manifest = LockManifest::default_manifest();
        let mut engine = AutolockEngine::new(manifest);
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim").with_nested(NestedMuxSignals::none().with_zellij("inner")),
            ForegroundSnapshot::empty(),
        ]);

        let first = engine.observe(&probe);
        assert_eq!(first.transition, LockTransition::Engaged { app_id: "nvim".to_string() });
        assert!(first.nesting.is_some());
        assert_eq!(*engine.state(), LockState::Locked { app_id: "nvim".to_string() });

        let second = engine.observe(&probe);
        assert_eq!(second.transition, LockTransition::Released { app_id: "nvim".to_string() });
        assert_eq!(*engine.state(), LockState::Unlocked);
    }

    #[test]
    fn module_level_default_manifest_reexport_is_reachable() {
        assert!(!LockManifest::default_manifest().rules().is_empty());
    }
}
