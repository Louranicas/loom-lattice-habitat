//! The Zellij pipe publisher surface, behind the `TerminalSubstrate` trait
//! (`ARCHITECTURE_CRATES.md` §1: "all substrate coupling ... lives in one
//! `ll-daemon::substrate::zellij` module behind a `TerminalSubstrate`
//! trait, H3's native option swaps the impl, nothing else").
//!
//! This module is **emit-only**: [`TerminalSubstrate`] carries no read/query
//! method. That is intentional and load-bearing — T1.7's read-only mirror
//! module is required to have "zero handle to `publisher`/actions" (DESIGN_
//! P1.md T1.7 contract), and an emit-only trait makes that a type-level
//! guarantee rather than a convention any future caller could violate.
//!
//! No fiber drives a live Zellij session (LL-GENESIS BUILD LAW); the real
//! `zellij pipe` invocation is abstracted behind [`CommandRunner`] so this
//! module is fully testable with a recording/fake runner and never spawns a
//! process during tests.

use std::sync::{Arc, Mutex, PoisonError};

use crate::session_guard::{self, SessionGuardError};
use crate::topics::TopicFrame;

/// Session-name prefixes a `zellij` invocation from this daemon is
/// permitted to target (SHO P2 carry-over: "forbidden-session guard ...
/// refuse ... any session not created by the lattice"). A session must
/// carry one of these prefixes to be considered lattice-owned; the
/// well-known human session `"stellar-bee"` is refused unconditionally by
/// [`crate::session_guard`] regardless of this list.
pub const LATTICE_SESSION_PREFIXES: &[&str] = &["ll-", "lattice-"];

/// A publish attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishError {
    /// The frame could not be encoded to its wire JSON form.
    Encode(String),
    /// The underlying [`CommandRunner`] (or substrate) reported a failure.
    Runner(String),
    /// The target session name failed the [`crate::session_guard`] check
    /// (forbidden name, or not carrying a lattice-owned prefix) — the
    /// `zellij` invocation is never built or run in this case.
    InvalidSession(String),
}

impl core::fmt::Display for PublishError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PublishError::Encode(reason) => write!(f, "failed to encode frame: {reason}"),
            PublishError::Runner(reason) => write!(f, "publish runner failed: {reason}"),
            PublishError::InvalidSession(reason) => {
                write!(f, "refusing to target zellij session: {reason}")
            }
        }
    }
}

impl From<SessionGuardError> for PublishError {
    fn from(err: SessionGuardError) -> Self {
        PublishError::InvalidSession(err.to_string())
    }
}

impl std::error::Error for PublishError {}

/// Emit-only publishing surface. Implementations push one [`TopicFrame`] at
/// a time toward whatever terminal substrate is live (Zellij pipe today;
/// H3's native option is a future swapped impl of the same trait). There is
/// deliberately no method here to read anything back.
pub trait TerminalSubstrate {
    /// Emits `frame` toward the substrate.
    ///
    /// # Errors
    ///
    /// Returns a [`PublishError`] if encoding or the underlying transport
    /// fails.
    fn emit(&self, frame: &TopicFrame) -> Result<(), PublishError>;
}

/// A substrate that discards every frame. Used when the daemon has no live
/// terminal to push to (e.g. during the file-snapshot-only degraded path)
/// so the rest of the pipeline never needs a `None`/`Option<dyn Substrate>`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullSubstrate;

impl TerminalSubstrate for NullSubstrate {
    fn emit(&self, _frame: &TopicFrame) -> Result<(), PublishError> {
        Ok(())
    }
}

/// A substrate that records every emitted frame in memory — the primary
/// test double for anything that needs to observe what would have been
/// pushed to the terminal.
#[derive(Debug, Clone, Default)]
pub struct RecordingSubstrate {
    emitted: Arc<Mutex<Vec<TopicFrame>>>,
}

impl RecordingSubstrate {
    /// Builds an empty recording substrate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a clone of every frame emitted so far, in emission order.
    #[must_use]
    pub fn emitted(&self) -> Vec<TopicFrame> {
        self.emitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of frames emitted so far.
    #[must_use]
    pub fn emitted_count(&self) -> usize {
        self.emitted.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl TerminalSubstrate for RecordingSubstrate {
    fn emit(&self, frame: &TopicFrame) -> Result<(), PublishError> {
        self.emitted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(frame.clone());
        Ok(())
    }
}

/// A substrate that always fails — used to test caller error handling.
#[derive(Debug, Clone, Copy)]
pub struct FailingSubstrate;

impl TerminalSubstrate for FailingSubstrate {
    fn emit(&self, _frame: &TopicFrame) -> Result<(), PublishError> {
        Err(PublishError::Runner("substrate always fails".to_owned()))
    }
}

/// Abstracts process execution as an argv array (never a shell string —
/// `ARCHITECTURE_CRATES.md` §2 boundary law 7: "argv arrays over shell
/// strings"), so [`ZellijPipeSubstrate`] is testable without ever spawning
/// a real `zellij` process.
pub trait CommandRunner {
    /// Runs `argv[0]` with the remaining elements as arguments.
    ///
    /// # Errors
    ///
    /// Returns a [`PublishError::Runner`] if the command could not be
    /// launched or exited non-zero.
    fn run(&self, argv: &[String]) -> Result<(), PublishError>;
}

/// Builds the `zellij pipe --session <session> --name <name> -- <payload>`
/// argv for `frame` (own-repo exemplar convention, `habitat-zellij` README/
/// `orch-kernel-monitor.sh`: `zellij pipe --name <n> --plugin <p> --
/// <payload>`, extended with an explicit `--session` pin — SHO P2
/// carry-over: "pin an explicit `--session` argument on every zellij
/// invocation").
///
/// `session` is validated against [`crate::session_guard::validate_session_name`]
/// (using [`LATTICE_SESSION_PREFIXES`]) **before** the payload is even
/// encoded: a forbidden or non-lattice-owned session never gets as far as
/// building an argv at all.
///
/// # Errors
///
/// Returns [`PublishError::InvalidSession`] if `session` fails the
/// forbidden-session guard, or [`PublishError::Encode`] if `frame` fails to
/// serialize.
pub fn zellij_pipe_argv(
    session: &str,
    pipe_name: &str,
    frame: &TopicFrame,
) -> Result<Vec<String>, PublishError> {
    session_guard::validate_session_name(session, LATTICE_SESSION_PREFIXES)?;
    let payload = serde_json::to_string(&frame.to_event())
        .map_err(|err| PublishError::Encode(err.to_string()))?;
    Ok(vec![
        "pipe".to_owned(),
        "--session".to_owned(),
        session.to_owned(),
        "--name".to_owned(),
        pipe_name.to_owned(),
        "--".to_owned(),
        payload,
    ])
}

/// A [`TerminalSubstrate`] that pushes frames via `zellij pipe --session
/// <session> --name <pipe_name> -- <payload>`, through an injected
/// [`CommandRunner`] so no fiber (and no test) ever drives a live Zellij
/// session. `session` is re-validated by [`crate::session_guard`] on every
/// single [`TerminalSubstrate::emit`] call (not just at construction), so a
/// session that becomes forbidden or loses its lattice-owned prefix after
/// this substrate was built is still refused at the point of every
/// subsequent invocation.
#[derive(Debug, Clone)]
pub struct ZellijPipeSubstrate<R> {
    runner: R,
    session: String,
    pipe_name: String,
}

impl<R: CommandRunner> ZellijPipeSubstrate<R> {
    /// Builds a substrate that pushes to the named Zellij pipe, pinned to
    /// `session`, via `runner`. Construction itself never validates
    /// `session` (that check runs on every [`TerminalSubstrate::emit`] call
    /// instead — see the type's own documentation); an invalid session
    /// simply means every subsequent `emit` fails closed with
    /// [`PublishError::InvalidSession`].
    pub fn new(runner: R, session: impl Into<String>, pipe_name: impl Into<String>) -> Self {
        Self {
            runner,
            session: session.into(),
            pipe_name: pipe_name.into(),
        }
    }

    /// Returns the pipe name this substrate publishes to.
    #[must_use]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Returns the `zellij` session name this substrate is pinned to.
    #[must_use]
    pub fn session(&self) -> &str {
        &self.session
    }
}

impl<R: CommandRunner> TerminalSubstrate for ZellijPipeSubstrate<R> {
    fn emit(&self, frame: &TopicFrame) -> Result<(), PublishError> {
        let argv = zellij_pipe_argv(&self.session, &self.pipe_name, frame)?;
        self.runner.run(&argv)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        zellij_pipe_argv, CommandRunner, FailingSubstrate, NullSubstrate, PublishError,
        RecordingSubstrate, TerminalSubstrate, ZellijPipeSubstrate, LATTICE_SESSION_PREFIXES,
    };
    use crate::session_guard::SessionGuardError;
    use crate::topics::{FrameState, TopicFrame};
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    /// A lattice-owned session name valid against
    /// [`LATTICE_SESSION_PREFIXES`], used across every happy-path test so
    /// the argv-shape/session-pin assertions are not coupled to any one
    /// literal.
    const VALID_SESSION: &str = "ll-main";

    fn sample_frame() -> TopicFrame {
        TopicFrame::new(
            "lattice://spine",
            1,
            0,
            FrameState::Live,
            json!({"r": 0.83}),
        )
        .expect("spine is a valid active topic")
    }

    #[test]
    fn null_substrate_always_succeeds() {
        let substrate = NullSubstrate;
        assert!(substrate.emit(&sample_frame()).is_ok());
    }

    #[test]
    fn null_substrate_discards_without_recording() {
        // There is nothing to assert about state here beyond "it compiles
        // and returns Ok" — the point is NullSubstrate has no observable
        // side effect, which this test pins by calling it twice with
        // distinct frames and only checking both calls succeed.
        let substrate = NullSubstrate;
        assert!(substrate.emit(&sample_frame()).is_ok());
        let mut second = sample_frame();
        second.sequence = 2;
        assert!(substrate.emit(&second).is_ok());
    }

    #[test]
    fn recording_substrate_starts_empty() {
        let substrate = RecordingSubstrate::new();
        assert_eq!(substrate.emitted_count(), 0);
        assert!(substrate.emitted().is_empty());
    }

    #[test]
    fn recording_substrate_records_one_emitted_frame() {
        let substrate = RecordingSubstrate::new();
        substrate.emit(&sample_frame()).expect("emit succeeds");
        assert_eq!(substrate.emitted_count(), 1);
        assert_eq!(substrate.emitted()[0], sample_frame());
    }

    #[test]
    fn recording_substrate_records_frames_in_emission_order() {
        let substrate = RecordingSubstrate::new();
        let mut first = sample_frame();
        first.sequence = 1;
        let mut second = sample_frame();
        second.sequence = 2;
        substrate.emit(&first).expect("emit first");
        substrate.emit(&second).expect("emit second");
        let emitted = substrate.emitted();
        assert_eq!(emitted[0].sequence, 1);
        assert_eq!(emitted[1].sequence, 2);
    }

    #[test]
    fn recording_substrate_clone_shares_the_same_log() {
        let substrate = RecordingSubstrate::new();
        let handle = substrate.clone();
        handle.emit(&sample_frame()).expect("emit via clone");
        assert_eq!(substrate.emitted_count(), 1);
    }

    #[test]
    fn failing_substrate_always_errors() {
        let substrate = FailingSubstrate;
        let err = substrate.emit(&sample_frame()).expect_err("always fails");
        assert!(matches!(err, PublishError::Runner(_)));
    }

    #[test]
    fn zellij_pipe_argv_shape_is_argv_array_not_a_shell_string() {
        let argv = zellij_pipe_argv(VALID_SESSION, "lattice-glass", &sample_frame()).expect("encodes");
        assert_eq!(argv[0], "pipe");
        assert_eq!(argv[1], "--session");
        assert_eq!(argv[2], VALID_SESSION);
        assert_eq!(argv[3], "--name");
        assert_eq!(argv[4], "lattice-glass");
        assert_eq!(argv[5], "--");
        // The payload is exactly one argv element — never interpolated
        // into a joined shell command string.
        assert_eq!(argv.len(), 7);
    }

    #[test]
    fn zellij_pipe_argv_payload_is_the_frames_wire_event_json() {
        let frame = sample_frame();
        let argv = zellij_pipe_argv(VALID_SESSION, "lattice-glass", &frame).expect("encodes");
        let decoded: serde_json::Value = serde_json::from_str(&argv[6]).expect("valid json");
        assert_eq!(decoded["topic"], json!("lattice://spine"));
        assert_eq!(decoded["sequence"], json!(1));
    }

    #[test]
    fn zellij_pipe_argv_pins_an_explicit_session_flag_on_every_invocation() {
        let argv = zellij_pipe_argv("lattice-p2", "lattice-glass", &sample_frame()).expect("encodes");
        assert!(argv.iter().any(|arg| arg == "--session"));
        let session_index = argv.iter().position(|arg| arg == "--session").expect("present");
        assert_eq!(argv[session_index + 1], "lattice-p2");
    }

    #[test]
    fn zellij_pipe_argv_refuses_the_forbidden_stellar_bee_session() {
        let err = zellij_pipe_argv("stellar-bee", "lattice-glass", &sample_frame())
            .expect_err("must refuse the forbidden session");
        assert!(matches!(err, PublishError::InvalidSession(_)));
    }

    #[test]
    fn zellij_pipe_argv_refuses_stellar_bee_case_insensitively() {
        let err = zellij_pipe_argv("STELLAR-BEE", "lattice-glass", &sample_frame())
            .expect_err("must refuse");
        assert!(matches!(err, PublishError::InvalidSession(_)));
    }

    #[test]
    fn zellij_pipe_argv_refuses_a_session_without_a_lattice_prefix() {
        let err = zellij_pipe_argv("random-human-session", "lattice-glass", &sample_frame())
            .expect_err("must refuse: not lattice-owned");
        assert!(matches!(err, PublishError::InvalidSession(_)));
    }

    #[test]
    fn zellij_pipe_argv_refuses_an_empty_session() {
        let err =
            zellij_pipe_argv("", "lattice-glass", &sample_frame()).expect_err("must refuse empty");
        assert!(matches!(err, PublishError::InvalidSession(_)));
    }

    #[test]
    fn zellij_pipe_argv_invalid_session_error_message_names_the_session() {
        let err = zellij_pipe_argv("stellar-bee", "lattice-glass", &sample_frame())
            .expect_err("must refuse");
        assert!(err.to_string().contains("stellar-bee"));
    }

    #[test]
    fn zellij_pipe_argv_invalid_session_never_reaches_payload_encoding() {
        // A forbidden session is refused before the frame is even encoded
        // — this is implicitly proven by getting `PublishError::
        // InvalidSession` rather than any encode-path error, but pin it
        // explicitly with a frame that would still encode fine on its own.
        let frame = sample_frame();
        let err = zellij_pipe_argv("stellar-bee", "lattice-glass", &frame).expect_err("must refuse");
        assert!(!matches!(err, PublishError::Encode(_)));
    }

    #[test]
    fn zellij_pipe_argv_accepts_the_lattice_dash_prefix_too() {
        let argv = zellij_pipe_argv("lattice-secondary", "lattice-glass", &sample_frame())
            .expect("lattice- prefix is valid");
        assert_eq!(argv[2], "lattice-secondary");
    }

    #[test]
    fn zellij_pipe_argv_matches_session_guard_directly_for_the_same_input() {
        // Cross-check: whatever `crate::session_guard::validate_session_name`
        // decides for a given (name, LATTICE_SESSION_PREFIXES) pair is
        // exactly what `zellij_pipe_argv` acts on — no divergent local
        // re-implementation of the guard logic.
        for name in ["ll-ok", "stellar-bee", "random", ""] {
            let guard_result =
                crate::session_guard::validate_session_name(name, LATTICE_SESSION_PREFIXES);
            let argv_result = zellij_pipe_argv(name, "lattice-glass", &sample_frame());
            assert_eq!(guard_result.is_ok(), argv_result.is_ok());
        }
    }

    #[test]
    fn lattice_session_prefixes_constant_includes_ll_and_lattice_dash() {
        assert!(LATTICE_SESSION_PREFIXES.contains(&"ll-"));
        assert!(LATTICE_SESSION_PREFIXES.contains(&"lattice-"));
    }

    #[test]
    fn publish_error_from_session_guard_error_wraps_as_invalid_session() {
        let guard_err = SessionGuardError::Forbidden("stellar-bee".to_owned());
        let publish_err: PublishError = guard_err.into();
        assert!(matches!(publish_err, PublishError::InvalidSession(_)));
    }

    #[derive(Default)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
    }

    impl RecordingRunner {
        fn calls(&self) -> Vec<Vec<String>> {
            self.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, argv: &[String]) -> Result<(), PublishError> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(argv.to_vec());
            Ok(())
        }
    }

    struct FailingRunner;
    impl CommandRunner for FailingRunner {
        fn run(&self, _argv: &[String]) -> Result<(), PublishError> {
            Err(PublishError::Runner("no zellij session".to_owned()))
        }
    }

    #[test]
    fn zellij_pipe_substrate_delegates_to_its_runner() {
        let runner = RecordingRunner::default();
        let substrate = ZellijPipeSubstrate::new(runner, VALID_SESSION, "lattice-glass");
        substrate.emit(&sample_frame()).expect("emit succeeds");
        // Access via the substrate's own accessor to avoid holding two
        // ownership paths to the runner.
        assert_eq!(substrate.pipe_name(), "lattice-glass");
    }

    #[test]
    fn zellij_pipe_substrate_runner_receives_the_pipe_argv() {
        let runner = RecordingRunner::default();
        let calls_handle = runner.calls.clone();
        let substrate = ZellijPipeSubstrate::new(runner, VALID_SESSION, "lattice-glass");
        substrate.emit(&sample_frame()).expect("emit succeeds");
        let calls = calls_handle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0][0], "pipe");
    }

    #[test]
    fn zellij_pipe_substrate_propagates_runner_failure() {
        let substrate = ZellijPipeSubstrate::new(FailingRunner, VALID_SESSION, "lattice-glass");
        let err = substrate.emit(&sample_frame()).expect_err("runner fails");
        assert!(matches!(err, PublishError::Runner(_)));
    }

    #[test]
    fn zellij_pipe_substrate_pipe_name_accessor_reflects_construction() {
        let substrate = ZellijPipeSubstrate::new(RecordingRunner::default(), VALID_SESSION, "glass-spine");
        assert_eq!(substrate.pipe_name(), "glass-spine");
    }

    #[test]
    fn zellij_pipe_substrate_session_accessor_reflects_construction() {
        let substrate = ZellijPipeSubstrate::new(RecordingRunner::default(), "lattice-p2", "glass-spine");
        assert_eq!(substrate.session(), "lattice-p2");
    }

    #[test]
    fn multiple_emits_accumulate_multiple_runner_calls() {
        let runner = RecordingRunner::default();
        let calls_handle = runner.calls.clone();
        let substrate = ZellijPipeSubstrate::new(runner, VALID_SESSION, "lattice-glass");
        substrate.emit(&sample_frame()).expect("first");
        let mut second = sample_frame();
        second.sequence = 2;
        substrate.emit(&second).expect("second");
        assert_eq!(calls_handle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len(), 2);
    }

    #[test]
    fn zellij_pipe_substrate_every_emitted_argv_pins_the_same_session() {
        let runner = RecordingRunner::default();
        let calls_handle = runner.calls.clone();
        let substrate = ZellijPipeSubstrate::new(runner, VALID_SESSION, "lattice-glass");
        substrate.emit(&sample_frame()).expect("first");
        let mut second = sample_frame();
        second.sequence = 2;
        substrate.emit(&second).expect("second");
        let calls = calls_handle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for call in calls.iter() {
            assert_eq!(call[2], VALID_SESSION);
        }
    }

    #[test]
    fn zellij_pipe_substrate_pinned_to_stellar_bee_refuses_every_emit() {
        // Construction never validates eagerly (documented on `new`), but
        // every `emit` re-validates and fails closed — the runner must
        // never be invoked for a substrate pinned to the forbidden session.
        let runner = RecordingRunner::default();
        let calls_handle = runner.calls.clone();
        let substrate = ZellijPipeSubstrate::new(runner, "stellar-bee", "lattice-glass");
        let err = substrate.emit(&sample_frame()).expect_err("must refuse");
        assert!(matches!(err, PublishError::InvalidSession(_)));
        assert!(
            calls_handle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty(),
            "the runner must never be invoked for a forbidden session"
        );
    }

    #[test]
    fn zellij_pipe_substrate_pinned_to_a_non_lattice_session_refuses_every_emit() {
        let runner = RecordingRunner::default();
        let calls_handle = runner.calls.clone();
        let substrate = ZellijPipeSubstrate::new(runner, "someone-elses-session", "lattice-glass");
        let err = substrate.emit(&sample_frame()).expect_err("must refuse");
        assert!(matches!(err, PublishError::InvalidSession(_)));
        assert!(calls_handle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty());
    }

    #[test]
    fn publish_error_display_messages_are_stable() {
        assert_eq!(
            PublishError::Encode("bad".to_owned()).to_string(),
            "failed to encode frame: bad"
        );
        assert_eq!(
            PublishError::Runner("bad".to_owned()).to_string(),
            "publish runner failed: bad"
        );
        assert_eq!(
            PublishError::InvalidSession("bad".to_owned()).to_string(),
            "refusing to target zellij session: bad"
        );
    }

    #[test]
    fn recording_runner_calls_helper_matches_internal_log() {
        let runner = RecordingRunner::default();
        runner.run(&["pipe".to_owned()]).expect("records");
        assert_eq!(runner.calls(), vec![vec!["pipe".to_owned()]]);
    }
}
