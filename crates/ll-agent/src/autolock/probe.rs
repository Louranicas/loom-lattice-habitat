//! The foreground-process probe seam — [`ForegroundProbe`] — plus its test
//! doubles. Same discipline as `ll-daemon`'s `CommandRunner`
//! (`publisher.rs:144`, "no fiber/test drives a live Zellij session"),
//! extended here to foreground-process/environment reads: **no fiber/test
//! in this crate ever calls a live syscall, spawns `ps`, or reads a live
//! environment variable.** The real implementation that reads a pane's
//! actual foreground command and nested-multiplexer environment lives at
//! the daemon/agent edge (`SPEC_p6-nav-and-profiles_LL20260708.md` §3: "the
//! real impl reads it at the daemon/agent edge") — out of this greenfield
//! crate's scope. Everything here is the injected trait plus fixtures.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use crate::autolock::nesting::NestedMuxSignals;

/// A tri-state classification of one foreground-command reading,
/// distinguishing a POSITIVE "no foreground command" ([`ProbeReading::Empty`])
/// from "the probe could not determine the foreground state at all"
/// ([`ProbeReading::Unavailable`]).
///
/// This is the fix for a real P6 MED finding: collapsing both cases to a
/// bare `None` made [`crate::autolock::engine::AutolockEngine`] fail OPEN
/// -- a probe read error looked identical to "nothing is in the
/// foreground", so a buggy or hostile probe returning no reading while
/// `nvim` was genuinely still in the foreground would silently RELEASE the
/// lock. [`crate::autolock::engine::AutolockEngine::observe_probe`] treats
/// [`ProbeReading::Unavailable`] fail-closed instead: a locked engine HOLDS
/// its lock rather than releasing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeReading {
    /// A foreground command is running.
    Command(String),
    /// The probe positively determined there is no foreground command (a
    /// bare shell prompt) -- a genuine empty reading, safe to treat as "no
    /// app owns the keys right now".
    Empty,
    /// The probe could not determine the foreground state at all (e.g. an
    /// I/O error reading `/proc`, permission denied, or any other read
    /// failure). Distinct from [`ProbeReading::Empty`] by construction --
    /// never treat this as "no app in foreground".
    Unavailable,
}

impl ProbeReading {
    /// Returns the command string if this reading is
    /// [`ProbeReading::Command`], `None` for [`ProbeReading::Empty`] or
    /// [`ProbeReading::Unavailable`] -- the same shape
    /// [`AutolockEngine::observe_command`]'s legacy `Option<&str>` API
    /// takes, for callers that only need the positive-path behavior.
    ///
    /// [`AutolockEngine::observe_command`]: crate::autolock::engine::AutolockEngine::observe_command
    #[must_use]
    pub fn as_command(&self) -> Option<&str> {
        match self {
            Self::Command(command) => Some(command.as_str()),
            Self::Empty | Self::Unavailable => None,
        }
    }
}

/// A single "what is true about this pane right now" reading: the
/// foreground command (if any) and the nested-multiplexer environment
/// signals, sampled together behind the same injected boundary (SPEC §3:
/// "env read behind the same injected boundary").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForegroundSnapshot {
    /// The pane's current foreground command line, if one is running.
    /// `None` means EITHER the pane is at a bare shell prompt OR the probe
    /// could not determine a foreground process -- [`ForegroundSnapshot::reading`]
    /// is how a caller tells those two apart; prefer it over reading this
    /// field directly whenever the distinction matters (it always matters
    /// for [`crate::autolock::engine::AutolockEngine::observe`]).
    pub command: Option<String>,
    /// The nested-multiplexer environment signals observed alongside
    /// `command`.
    pub nested: NestedMuxSignals,
    /// `true` if this snapshot represents a probe FAILURE (could not
    /// determine the foreground state) rather than a positive "no command"
    /// reading. Private by construction -- built only via
    /// [`ForegroundSnapshot::unavailable`] -- so [`ForegroundSnapshot::reading`]
    /// is the only way to observe it; never set directly.
    unavailable: bool,
}

impl ForegroundSnapshot {
    /// Builds a snapshot with `command` set and no nested-multiplexer
    /// signals.
    #[must_use]
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            command: Some(command.into()),
            nested: NestedMuxSignals::none(),
            unavailable: false,
        }
    }

    /// Builds the "nothing in the foreground, no nesting" baseline
    /// snapshot -- a POSITIVE empty reading (the probe successfully
    /// determined there is no foreground command), NOT a probe failure.
    /// See [`ForegroundSnapshot::unavailable`] for the failure case.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a snapshot representing "the probe could not determine the
    /// foreground state at all" (an I/O error, permission denied, or any
    /// other probe failure) -- distinct from [`ForegroundSnapshot::empty`]
    /// (a POSITIVE "no foreground command" reading).
    /// [`crate::autolock::engine::AutolockEngine::observe`] treats this
    /// fail-closed: a locked engine HOLDS its lock rather than releasing
    /// it. See [`ProbeReading::Unavailable`].
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            command: None,
            nested: NestedMuxSignals::none(),
            unavailable: true,
        }
    }

    /// Returns a copy of `self` with `nested` replaced.
    #[must_use]
    pub fn with_nested(mut self, nested: NestedMuxSignals) -> Self {
        self.nested = nested;
        self
    }

    /// Classifies this snapshot's command field into the tri-state
    /// [`ProbeReading`] the autolock engine's fail-closed path
    /// ([`crate::autolock::engine::AutolockEngine::observe_probe`])
    /// consumes: a genuine command, a POSITIVE empty reading, or
    /// [`ProbeReading::Unavailable`] (the probe could not determine the
    /// state at all -- must never be treated as [`ProbeReading::Empty`]).
    #[must_use]
    pub fn reading(&self) -> ProbeReading {
        if self.unavailable {
            ProbeReading::Unavailable
        } else if let Some(command) = &self.command {
            ProbeReading::Command(command.clone())
        } else {
            ProbeReading::Empty
        }
    }
}

/// Returns the pane's current foreground state. The sole seam through which
/// [`crate::autolock::engine::AutolockEngine`] observes the outside world —
/// no implementor defined in this crate ever calls a live syscall or reads
/// a live environment variable; production wiring supplies a real
/// implementation at the daemon/agent edge, tests inject fixtures
/// exclusively.
pub trait ForegroundProbe {
    /// Samples the current [`ForegroundSnapshot`].
    fn snapshot(&self) -> ForegroundSnapshot;
}

/// A probe that always returns the same fixed snapshot on every call — the
/// simplest fixture, for scenarios that do not need a transition sequence
/// (e.g. "the pane is permanently in `nvim`").
#[derive(Debug, Clone, Default)]
pub struct StaticForegroundProbe(ForegroundSnapshot);

impl StaticForegroundProbe {
    /// Builds a probe that always returns `snapshot`.
    #[must_use]
    pub fn new(snapshot: ForegroundSnapshot) -> Self {
        Self(snapshot)
    }
}

impl ForegroundProbe for StaticForegroundProbe {
    fn snapshot(&self) -> ForegroundSnapshot {
        self.0.clone()
    }
}

/// A probe that replays a fixed, pre-scripted sequence of snapshots, one
/// per [`ForegroundProbe::snapshot`] call — the primary fixture for testing
/// fg-process TRANSITIONS (SPEC §3 acceptance A5: "lock engages/releases on
/// fg-process fixtures"). Once the sequence is exhausted, every further
/// call returns [`ForegroundSnapshot::empty`] (a safe, inert default)
/// rather than panicking, so a test that over-calls the probe fails on its
/// own assertions rather than on an unexpected panic.
#[derive(Debug)]
pub struct SequenceForegroundProbe {
    remaining: Mutex<VecDeque<ForegroundSnapshot>>,
}

impl SequenceForegroundProbe {
    /// Builds a probe that replays `sequence` in order, one snapshot per
    /// call.
    pub fn new(sequence: impl IntoIterator<Item = ForegroundSnapshot>) -> Self {
        Self {
            remaining: Mutex::new(sequence.into_iter().collect()),
        }
    }

    /// The number of snapshots not yet consumed.
    #[must_use]
    pub fn remaining_len(&self) -> usize {
        self.remaining.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl ForegroundProbe for SequenceForegroundProbe {
    fn snapshot(&self) -> ForegroundSnapshot {
        self.remaining
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::{ForegroundProbe, ForegroundSnapshot, ProbeReading, SequenceForegroundProbe, StaticForegroundProbe};
    use crate::autolock::nesting::NestedMuxSignals;

    // ---- ForegroundSnapshot -----------------------------------------------

    #[test]
    fn empty_has_no_command() {
        assert!(ForegroundSnapshot::empty().command.is_none());
    }

    #[test]
    fn empty_has_no_nested_signals() {
        assert!(!ForegroundSnapshot::empty().nested.is_nested());
    }

    #[test]
    fn new_sets_command() {
        let snapshot = ForegroundSnapshot::new("nvim");
        assert_eq!(snapshot.command.as_deref(), Some("nvim"));
    }

    #[test]
    fn new_has_no_nested_signals_by_default() {
        assert!(!ForegroundSnapshot::new("nvim").nested.is_nested());
    }

    #[test]
    fn with_nested_sets_signals() {
        let snapshot = ForegroundSnapshot::new("nvim").with_nested(NestedMuxSignals::none().with_tmux("x"));
        assert!(snapshot.nested.is_nested());
    }

    #[test]
    fn default_matches_empty() {
        assert_eq!(ForegroundSnapshot::default(), ForegroundSnapshot::empty());
    }

    // ---- unavailable() / reading() (P6 MED fail-open regression) ---------

    #[test]
    fn unavailable_has_no_command() {
        assert!(ForegroundSnapshot::unavailable().command.is_none());
    }

    #[test]
    fn unavailable_is_not_equal_to_empty() {
        // Both have `command: None`, but they must be structurally
        // distinguishable -- an unavailable reading is not the same value
        // as a positive empty reading.
        assert_ne!(ForegroundSnapshot::unavailable(), ForegroundSnapshot::empty());
    }

    #[test]
    fn reading_of_a_command_snapshot_is_the_command_variant() {
        assert_eq!(ForegroundSnapshot::new("nvim").reading(), ProbeReading::Command("nvim".to_string()));
    }

    #[test]
    fn reading_of_empty_is_the_empty_variant() {
        assert_eq!(ForegroundSnapshot::empty().reading(), ProbeReading::Empty);
    }

    #[test]
    fn reading_of_unavailable_is_the_unavailable_variant() {
        assert_eq!(ForegroundSnapshot::unavailable().reading(), ProbeReading::Unavailable);
    }

    #[test]
    fn reading_of_unavailable_is_never_confused_with_empty() {
        // The exact fail-open this type closes: a probe error must never
        // classify as `Empty`.
        assert_ne!(ForegroundSnapshot::unavailable().reading(), ProbeReading::Empty);
    }

    #[test]
    fn probe_reading_as_command_returns_the_command_for_command_variant() {
        assert_eq!(ProbeReading::Command("nvim".to_string()).as_command(), Some("nvim"));
    }

    #[test]
    fn probe_reading_as_command_is_none_for_empty() {
        assert_eq!(ProbeReading::Empty.as_command(), None);
    }

    #[test]
    fn probe_reading_as_command_is_none_for_unavailable() {
        assert_eq!(ProbeReading::Unavailable.as_command(), None);
    }

    // ---- StaticForegroundProbe ----------------------------------------

    #[test]
    fn static_probe_returns_same_snapshot_every_call() {
        let probe = StaticForegroundProbe::new(ForegroundSnapshot::new("lazygit"));
        assert_eq!(probe.snapshot(), probe.snapshot());
        assert_eq!(probe.snapshot().command.as_deref(), Some("lazygit"));
    }

    #[test]
    fn static_probe_default_is_empty_snapshot() {
        let probe = StaticForegroundProbe::default();
        assert_eq!(probe.snapshot(), ForegroundSnapshot::empty());
    }

    #[test]
    fn static_probe_clone_produces_independent_copy_returning_same_data() {
        let probe = StaticForegroundProbe::new(ForegroundSnapshot::new("fzf"));
        let cloned = probe.clone();
        assert_eq!(probe.snapshot(), cloned.snapshot());
    }

    // ---- SequenceForegroundProbe --------------------------------------

    #[test]
    fn sequence_probe_returns_snapshots_in_order() {
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim"),
            ForegroundSnapshot::empty(),
        ]);
        assert_eq!(probe.snapshot().command.as_deref(), Some("nvim"));
        assert_eq!(probe.snapshot().command, None);
    }

    #[test]
    fn sequence_probe_remaining_len_decreases_after_each_call() {
        let probe = SequenceForegroundProbe::new(vec![ForegroundSnapshot::new("nvim"), ForegroundSnapshot::empty()]);
        assert_eq!(probe.remaining_len(), 2);
        probe.snapshot();
        assert_eq!(probe.remaining_len(), 1);
        probe.snapshot();
        assert_eq!(probe.remaining_len(), 0);
    }

    #[test]
    fn sequence_probe_returns_empty_snapshot_after_exhaustion() {
        let probe = SequenceForegroundProbe::new(vec![ForegroundSnapshot::new("nvim")]);
        probe.snapshot();
        assert_eq!(probe.snapshot(), ForegroundSnapshot::empty());
        assert_eq!(probe.snapshot(), ForegroundSnapshot::empty());
    }

    #[test]
    fn sequence_probe_empty_sequence_returns_empty_immediately() {
        let probe = SequenceForegroundProbe::new(Vec::new());
        assert_eq!(probe.snapshot(), ForegroundSnapshot::empty());
    }

    #[test]
    fn sequence_probe_handles_single_element_sequence() {
        let probe = SequenceForegroundProbe::new(vec![ForegroundSnapshot::new("codex")]);
        assert_eq!(probe.snapshot().command.as_deref(), Some("codex"));
        assert_eq!(probe.remaining_len(), 0);
    }

    #[test]
    fn sequence_probe_new_accepts_a_vecdeque_iterator() {
        use std::collections::VecDeque;
        let mut deque = VecDeque::new();
        deque.push_back(ForegroundSnapshot::new("pi"));
        let probe = SequenceForegroundProbe::new(deque);
        assert_eq!(probe.snapshot().command.as_deref(), Some("pi"));
    }

    #[test]
    fn sequence_probe_preserves_nested_signals_per_snapshot() {
        let probe = SequenceForegroundProbe::new(vec![
            ForegroundSnapshot::new("nvim").with_nested(NestedMuxSignals::none().with_zellij("a")),
        ]);
        assert!(probe.snapshot().nested.is_nested());
    }

    #[test]
    fn sequence_probe_does_not_panic_when_over_consumed() {
        let probe = SequenceForegroundProbe::new(Vec::new());
        for _ in 0..5 {
            assert_eq!(probe.snapshot(), ForegroundSnapshot::empty());
        }
    }
}
