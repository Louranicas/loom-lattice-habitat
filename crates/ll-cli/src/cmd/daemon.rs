//! `lattice daemon <verb>` (T2.d IMPLEMENTS this B4 leaf) — process-lifecycle
//! control over the `lattice-daemon` process itself: `start`/`status`/`stop`
//! are real now; `reload-config` remains an honest "not implemented at this
//! phase" stub (out of this task's scope). [`run_up`] is the identical
//! logic behind `lattice daemon start`, exposed as its own function for the
//! (not-yet-wired) top-level `lattice up` alias — `bin/lattice.rs`'s
//! `TopCommand` enum is out of this task's file lease (`ll-cli/cmd/mod.rs`'s
//! own module docs: "B4 fills exactly one module's body without touching
//! this file, `bin/lattice.rs`, `lib.rs`, or any `Cargo.toml`"), so a future
//! fiber adds `TopCommand::Up { .. } => cmd::daemon::run_up(json)` without
//! this module needing to change at all.
//!
//! # Why this never links `ll-daemon` as a real dependency
//!
//! `ll-daemon` is only a **dev-dependency** of this crate (`Cargo.toml`'s
//! own comment: "keeps the production DAG shallow: ll-cli never links
//! against the daemon's dispatch table"). This module therefore never
//! imports `ll_daemon::*` from production code — it re-derives the tiny
//! pieces of shared convention it needs (the PID file name, the
//! Absent/Stale/Listening presence classification) locally, the same
//! "restate, don't import" precedent `crate::client::SOCKET_FILE_NAME`
//! already establishes for `ll_daemon::socket::SOCKET_FILE_NAME`. Starting
//! the daemon means spawning the compiled `lattice-daemon` **binary** as a
//! child process (never linking its `runtime::bind_and_serve` in-process);
//! stopping it means reading the PID file through a no-follow descriptor,
//! verifying that PID against the listener's kernel peer credentials, and
//! signaling the pinned process through a Linux pidfd.
//!
//! Test-only exception: this crate's `[dev-dependencies]` already carry
//! `ll-daemon` (for `tests/json_parity.rs`), so `#[cfg(test)]` code in this
//! module uses `ll_daemon::runtime::bind_and_serve` directly as an
//! in-process daemon fixture — never the compiled binary, never a real
//! `std::process::Command` spawn of anything but throwaway helper
//! processes this module's own tests own end-to-end.
//!
//! # Honest-degraded law
//!
//! Every verb here reports exactly what it observed: `status`/`stop` never
//! claim a daemon is running (or successfully stopped) without a real
//! connect probe (and, for `stop`, a real post-signal re-probe) backing
//! that claim.

use std::ffi::OsStr;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
#[cfg(test)]
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use clap::Subcommand;
use serde_json::json;

use crate::client::default_socket_path;
use crate::cmd::not_implemented;

/// `lattice daemon <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum DaemonAction {
    /// Start the daemon if it is not already running: spawns the compiled
    /// `lattice-daemon` binary and waits for it to accept connections.
    Start,
    /// Report the daemon's own runtime status — a real, honest connect
    /// probe against `lattice.sock`, never a fabricated "running".
    Status,
    /// Gracefully stop the daemon after binding its PID file to the live
    /// listener's kernel credentials, then wait for the socket to disappear.
    Stop,
    /// Reload the daemon's configuration (not implemented at this phase).
    ReloadConfig,
}

/// Runs `lattice daemon <verb>`.
#[must_use]
pub fn run(json_flag: bool, action: &DaemonAction) -> ExitCode {
    match action {
        DaemonAction::Start => handle_start(json_flag),
        DaemonAction::Status => handle_status(json_flag),
        DaemonAction::Stop => handle_stop(json_flag),
        DaemonAction::ReloadConfig => not_implemented("daemon", "reload-config"),
    }
}

/// The shared implementation behind the future top-level `lattice up`
/// alias — identical to `lattice daemon start` (see this module's docs for
/// why the top-level wiring itself is out of this task's file lease).
#[must_use]
pub fn run_up(json_flag: bool) -> ExitCode {
    handle_start(json_flag)
}

// ── presence probing (re-derived from `ll_daemon::degrade::DaemonPresence`
//    — see this module's docs for why it is not imported) ────────────────

/// The presence of a daemon at a socket path, as observed by a read-only
/// connect probe — never a wire-protocol call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Presence {
    /// No socket file exists at the path at all.
    Absent,
    /// A socket file exists but nothing answers `connect(2)` on it (a dead
    /// daemon that did not clean up, or one that was killed forcefully).
    Stale,
    /// A socket file exists and something accepted the connect probe.
    Listening,
}

impl Presence {
    /// The machine-readable wire name (`"absent"`/`"stale"`/`"listening"`).
    fn wire_name(self) -> &'static str {
        match self {
            Presence::Absent => "absent",
            Presence::Stale => "stale",
            Presence::Listening => "listening",
        }
    }
}

/// Probes whether a daemon is present at `socket_path`, without sending any
/// protocol bytes — connect-and-immediately-drop is enough to distinguish
/// the three states.
fn probe_presence(socket_path: &Path) -> Presence {
    if std::fs::symlink_metadata(socket_path).is_err() {
        return Presence::Absent;
    }
    match UnixStream::connect(socket_path) {
        Ok(stream) => {
            drop(stream);
            Presence::Listening
        }
        Err(_err) => Presence::Stale,
    }
}

/// Polls `probe_presence(socket_path)` every `poll_interval` until it
/// equals `target` or `timeout` elapses. Returns the last-observed
/// presence either way, so a timed-out caller can still report exactly
/// what it saw rather than fabricating the hoped-for state.
fn wait_for_presence(socket_path: &Path, target: Presence, timeout: Duration, poll_interval: Duration) -> Presence {
    let start = Instant::now();
    loop {
        let observed = probe_presence(socket_path);
        if observed == target || start.elapsed() >= timeout {
            return observed;
        }
        std::thread::sleep(poll_interval);
    }
}

// ── PID file (re-derived from `ll_daemon::runtime::PID_FILE_NAME`) ──────

/// The PID file name `ll_daemon::runtime::bind_and_serve` writes alongside
/// `lattice.sock` at bind time (re-derived here — see this module's docs).
const PID_FILE_NAME: &str = "lattice-daemon.pid";

/// Maximum accepted daemon PID-file size before parsing.
const MAX_PIDFILE_BYTES: u64 = 32;

/// The outcome of reading a daemon's PID file (LOW fix: distinguishes
/// legitimately-absent from present-but-damaged, which `read_pid`'s old
/// `Option<u32>` collapsed into a single `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidFileState {
    /// No PID file exists at all — legitimately, no daemon has ever bound
    /// here (or a clean shutdown already removed it).
    Absent,
    /// A PID file exists but could not be read (I/O error other than "not
    /// found") or its contents did not parse as a `u32` — a damaged
    /// runtime artifact, never silently treated the same as "no daemon
    /// ever ran here".
    Corrupt,
    /// A PID file exists and parsed cleanly.
    Present(u32),
}

/// Reads back the PID a daemon bound under `socket_dir` wrote to its PID
/// file, distinguishing "no file" ([`PidFileState::Absent`]) from "a file
/// exists but is unreadable or does not parse as a `u32`"
/// ([`PidFileState::Corrupt`]).
fn read_pid(socket_dir: &Path) -> PidFileState {
    let dir_fd = match pin_existing_directory(socket_dir) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return PidFileState::Absent,
        Err(_) => return PidFileState::Corrupt,
    };
    let fd = match rustix::fs::openat(
        &dir_fd,
        PID_FILE_NAME,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return PidFileState::Absent,
        Err(_) => return PidFileState::Corrupt,
    };
    let stat = match rustix::fs::fstat(&fd) {
        Ok(stat)
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::RegularFile =>
        {
            stat
        }
        Ok(_) | Err(_) => return PidFileState::Corrupt,
    };
    if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > MAX_PIDFILE_BYTES {
        return PidFileState::Corrupt;
    }
    let mut bytes = Vec::new();
    if std::fs::File::from(fd)
        .take(MAX_PIDFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_PIDFILE_BYTES
    {
        return PidFileState::Corrupt;
    }
    let Ok(contents) = String::from_utf8(bytes) else {
        return PidFileState::Corrupt;
    };
    match contents
        .trim()
        .parse::<i32>()
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    {
        Some(pid) => PidFileState::Present(
            u32::try_from(pid.as_raw_nonzero().get()).unwrap_or(u32::MAX),
        ),
        None => PidFileState::Corrupt,
    }
}

fn pin_existing_directory(path: &Path) -> Result<OwnedFd, rustix::io::Errno> {
    let mut components = path.components().peekable();
    let mut fd = if matches!(components.peek(), Some(std::path::Component::RootDir)) {
        components.next();
        rustix::fs::open(
            "/",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?
    } else {
        rustix::fs::open(
            ".",
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?
    };
    for component in components {
        let name = match component {
            std::path::Component::Normal(name) => name,
            std::path::Component::ParentDir => OsStr::new(".."),
            std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => continue,
        };
        fd = rustix::fs::openat(
            &fd,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
    }
    Ok(fd)
}

// ── spawning the daemon binary ──────────────────────────────────────────

/// The daemon binary name `daemon start`/`up` spawns.
const DAEMON_BIN_NAME: &str = "lattice-daemon";

/// The environment variable that overrides [`resolve_daemon_binary`]'s
/// resolved path outright — an escape hatch for unusual deployment layouts
/// and this module's own tests.
const DAEMON_BIN_ENV: &str = "LATTICE_DAEMON_BIN";

/// Resolves the `lattice-daemon` binary path: `env_override` if set and
/// non-blank, else a `lattice-daemon` sibling of `exe_dir` if one exists
/// there (the layout `cargo build`'s shared `target/<profile>/` directory
/// produces — every workspace bin target lands in the same directory),
/// else the bare name `lattice-daemon` (resolved against `PATH` when
/// [`spawn_daemon`] runs it).
fn resolve_daemon_binary_in(env_override: Option<&str>, exe_dir: Option<&Path>) -> PathBuf {
    if let Some(value) = env_override {
        if !value.trim().is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(dir) = exe_dir {
        let sibling = dir.join(DAEMON_BIN_NAME);
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from(DAEMON_BIN_NAME)
}

/// Resolves the `lattice-daemon` binary path from the real process
/// environment ([`DAEMON_BIN_ENV`]) and the real running executable's
/// directory (`std::env::current_exe`).
fn resolve_daemon_binary() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    resolve_daemon_binary_in(std::env::var(DAEMON_BIN_ENV).ok().as_deref(), exe_dir.as_deref())
}

/// Spawns `binary` fully detached from this process's stdio — the daemon
/// logs to its own file (`ll_daemon::runtime`'s module docs), never
/// inherited stdio. Returns immediately; does not wait for the daemon to
/// finish binding (the caller polls [`probe_presence`] for that).
fn spawn_daemon(binary: &Path) -> std::io::Result<Child> {
    Command::new(binary)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// Test-only compatibility helper for the legacy command-based signal path.
#[cfg(test)]
fn send_terminate(pid: u32) -> std::io::Result<ExitStatus> {
    Command::new("kill").arg("-TERM").arg(pid.to_string()).status()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VerifiedSignalError {
    PeerMismatch { claimed: u32, actual: u32 },
    Other(String),
}

#[cfg(target_os = "linux")]
fn terminate_verified_peer(socket_path: &Path, claimed_pid: u32) -> Result<(), VerifiedSignalError> {
    let raw_pid = i32::try_from(claimed_pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| {
            VerifiedSignalError::Other(
                "pid file does not contain a positive platform PID".to_string(),
            )
        })?;
    // Open first: the pidfd pins this process before the socket identity is
    // checked, so PID reuse cannot redirect the eventual signal.
    let pidfd = rustix::process::pidfd_open(
        raw_pid,
        rustix::process::PidfdFlags::empty(),
    )
    .map_err(|error| VerifiedSignalError::Other(format!("pidfd_open failed: {error}")))?;
    let stream = UnixStream::connect(socket_path)
        .map_err(|error| VerifiedSignalError::Other(format!("socket reconnect failed: {error}")))?;
    let credentials = rustix::net::sockopt::get_socket_peercred(&stream)
        .map_err(|error| VerifiedSignalError::Other(format!("SO_PEERCRED failed: {error}")))?;
    let expected_uid = rustix::process::getuid();
    if credentials.uid != expected_uid {
        return Err(VerifiedSignalError::Other(format!(
            "listener uid {} does not match client uid {}",
            credentials.uid.as_raw(),
            expected_uid.as_raw()
        )));
    }
    let actual_pid =
        u32::try_from(credentials.pid.as_raw_nonzero().get()).unwrap_or(u32::MAX);
    if actual_pid != claimed_pid {
        return Err(VerifiedSignalError::PeerMismatch {
            claimed: claimed_pid,
            actual: actual_pid,
        });
    }
    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::Term)
        .map_err(|error| {
            VerifiedSignalError::Other(format!("pidfd_send_signal failed: {error}"))
        })
}

#[cfg(not(target_os = "linux"))]
fn terminate_verified_peer(
    _socket_path: &Path,
    _claimed_pid: u32,
) -> Result<(), VerifiedSignalError> {
    Err(VerifiedSignalError::Other(
        "verified daemon termination requires Linux SO_PEERCRED and pidfd support".to_string(),
    ))
}

// ── start ────────────────────────────────────────────────────────────────

/// How long `daemon start`/`up` waits for the daemon to become reachable
/// after spawning it.
const START_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `daemon stop` waits for the socket to disappear after sending
/// the terminate signal.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll cadence shared by the start/stop waits.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The outcome of a start attempt, independent of any printing/exit-code
/// concern — kept separate so the core logic is directly testable without
/// capturing stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StartOutcome {
    /// The daemon was already listening; nothing was spawned.
    AlreadyRunning,
    /// A daemon was spawned and became reachable within the timeout.
    Started,
    /// A daemon was spawned but never became reachable within the timeout
    /// (carries the last-observed presence).
    TimedOut(Presence),
    /// `Command::spawn` itself failed (carries the OS error's message).
    SpawnFailed(String),
}

/// Starts (or confirms already-running) a daemon at `socket_path`, spawning
/// `binary` if nothing answers yet, polling for up to `timeout`.
fn start_daemon_at(socket_path: &Path, binary: &Path, timeout: Duration, poll_interval: Duration) -> StartOutcome {
    if probe_presence(socket_path) == Presence::Listening {
        return StartOutcome::AlreadyRunning;
    }
    match spawn_daemon(binary) {
        Ok(_child) => match wait_for_presence(socket_path, Presence::Listening, timeout, poll_interval) {
            Presence::Listening => StartOutcome::Started,
            other => StartOutcome::TimedOut(other),
        },
        Err(err) => StartOutcome::SpawnFailed(err.to_string()),
    }
}

fn handle_start(json_flag: bool) -> ExitCode {
    let socket_path = match default_socket_path() {
        Ok(path) => path,
        Err(err) => return report_usage_error(json_flag, "start", &err.to_string()),
    };
    let binary = resolve_daemon_binary();
    let outcome = start_daemon_at(&socket_path, &binary, START_TIMEOUT, POLL_INTERVAL);
    match outcome {
        StartOutcome::AlreadyRunning => {
            emit(json_flag, "start", "already-running", &socket_path, None, None);
            ExitCode::SUCCESS
        }
        StartOutcome::Started => {
            emit(json_flag, "start", "started", &socket_path, None, None);
            ExitCode::SUCCESS
        }
        StartOutcome::TimedOut(presence) => {
            emit(
                json_flag,
                "start",
                "timed-out",
                &socket_path,
                None,
                Some(&format!(
                    "spawned '{}' but socket presence is still '{}' after {timeout:?}",
                    binary.display(),
                    presence.wire_name(),
                    timeout = START_TIMEOUT
                )),
            );
            ExitCode::from(2)
        }
        StartOutcome::SpawnFailed(reason) => {
            emit(
                json_flag,
                "start",
                "spawn-failed",
                &socket_path,
                None,
                Some(&format!("failed to spawn '{}': {reason}", binary.display())),
            );
            ExitCode::from(2)
        }
    }
}

// ── status ───────────────────────────────────────────────────────────────

fn handle_status(json_flag: bool) -> ExitCode {
    let socket_path = match default_socket_path() {
        Ok(path) => path,
        Err(err) => return report_usage_error(json_flag, "status", &err.to_string()),
    };
    let socket_dir = socket_dir_of(&socket_path);
    let presence = probe_presence(&socket_path);
    let (pid, note) = match read_pid(&socket_dir) {
        PidFileState::Present(pid) => (Some(pid), None),
        PidFileState::Absent => (None, None),
        PidFileState::Corrupt => (
            None,
            Some("pid file exists but could not be read or parsed (damaged runtime artifact)".to_string()),
        ),
    };
    emit(json_flag, "status", presence.wire_name(), &socket_path, pid, note.as_deref());
    if presence == Presence::Listening {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// ── stop ─────────────────────────────────────────────────────────────────

/// The outcome of a stop attempt, independent of any printing/exit-code
/// concern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StopOutcome {
    /// No socket file exists; nothing to stop.
    NotRunning,
    /// A socket file exists but nothing was listening; nothing to stop.
    StaleNotRunning,
    /// The daemon was listening but no PID file was found — refusing to
    /// guess a process to signal.
    NoPidfile,
    /// The daemon was listening but its PID file exists and could not be
    /// read or parsed (LOW fix: distinct from [`Self::NoPidfile`] — a
    /// damaged runtime artifact, not a legitimately-absent one) — refusing
    /// to guess a process to signal.
    PidfileCorrupt,
    /// `SIGTERM` was sent and the socket disappeared within the timeout.
    Stopped(u32),
    /// `SIGTERM` was sent but the socket was still present after the
    /// timeout.
    StopTimedOut(u32),
    /// The PID file did not name the process that owns the live listener.
    PidPeerMismatch { claimed: u32, actual: u32 },
    /// Kernel peer verification or pidfd signaling failed closed.
    VerifiedSignalFailed(u32, String),
}

/// Stops a daemon at `socket_path` (bound under `socket_dir`), reading its
/// PID file and signaling it if it appears to be running.
fn stop_daemon_at(socket_path: &Path, socket_dir: &Path, timeout: Duration, poll_interval: Duration) -> StopOutcome {
    match probe_presence(socket_path) {
        Presence::Absent => StopOutcome::NotRunning,
        Presence::Stale => StopOutcome::StaleNotRunning,
        Presence::Listening => match read_pid(socket_dir) {
            PidFileState::Absent => StopOutcome::NoPidfile,
            PidFileState::Corrupt => StopOutcome::PidfileCorrupt,
            PidFileState::Present(pid) => match terminate_verified_peer(socket_path, pid) {
                Ok(()) => {
                    match wait_for_presence(socket_path, Presence::Absent, timeout, poll_interval) {
                        Presence::Absent => StopOutcome::Stopped(pid),
                        _still_present => StopOutcome::StopTimedOut(pid),
                    }
                }
                Err(VerifiedSignalError::PeerMismatch { claimed, actual }) => {
                    StopOutcome::PidPeerMismatch { claimed, actual }
                }
                Err(VerifiedSignalError::Other(reason)) => {
                    StopOutcome::VerifiedSignalFailed(pid, reason)
                }
            },
        },
    }
}

fn socket_dir_of(socket_path: &Path) -> PathBuf {
    match socket_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn handle_stop(json_flag: bool) -> ExitCode {
    let socket_path = match default_socket_path() {
        Ok(path) => path,
        Err(err) => return report_usage_error(json_flag, "stop", &err.to_string()),
    };
    let socket_dir = socket_dir_of(&socket_path);
    match stop_daemon_at(&socket_path, &socket_dir, STOP_TIMEOUT, POLL_INTERVAL) {
        StopOutcome::NotRunning => {
            emit(json_flag, "stop", "not-running", &socket_path, None, None);
            ExitCode::SUCCESS
        }
        StopOutcome::StaleNotRunning => {
            emit(
                json_flag,
                "stop",
                "stale-not-running",
                &socket_path,
                None,
                Some("a socket file exists but nothing is listening; nothing to stop"),
            );
            ExitCode::SUCCESS
        }
        StopOutcome::NoPidfile => {
            emit(
                json_flag,
                "stop",
                "no-pidfile",
                &socket_path,
                None,
                Some("the daemon appears to be listening but no PID file was found; refusing to guess a PID to signal"),
            );
            ExitCode::from(2)
        }
        StopOutcome::PidfileCorrupt => {
            emit(
                json_flag,
                "stop",
                "pidfile-corrupt",
                &socket_path,
                None,
                Some(
                    "the daemon appears to be listening but its PID file could not be read or \
                     parsed; refusing to guess a PID to signal",
                ),
            );
            ExitCode::from(2)
        }
        StopOutcome::Stopped(pid) => {
            emit(json_flag, "stop", "stopped", &socket_path, Some(pid), None);
            ExitCode::SUCCESS
        }
        StopOutcome::StopTimedOut(pid) => {
            emit(
                json_flag,
                "stop",
                "timed-out",
                &socket_path,
                Some(pid),
                Some(&format!("sent SIGTERM to pid {pid} but the socket is still present after {STOP_TIMEOUT:?}")),
            );
            ExitCode::from(2)
        }
        StopOutcome::PidPeerMismatch { claimed, actual } => {
            emit(
                json_flag,
                "stop",
                "pid-peer-mismatch",
                &socket_path,
                Some(claimed),
                Some(&format!(
                    "PID file names {claimed}, but the live socket listener is process {actual}; refusing to signal"
                )),
            );
            ExitCode::from(2)
        }
        StopOutcome::VerifiedSignalFailed(pid, reason) => {
            emit(
                json_flag,
                "stop",
                "verified-signal-failed",
                &socket_path,
                Some(pid),
                Some(&format!(
                    "could not verify and signal the socket-owning daemon: {reason}"
                )),
            );
            ExitCode::from(2)
        }
    }
}

// ── output ───────────────────────────────────────────────────────────────

/// Prints one report line for `verb`, either as a single-line JSON object
/// (`--json`) or a human-first summary — the same "human-first, `--json` =
/// machine-readable" split every other `cmd::<noun>` leaf follows, though
/// (unlike the socket-backed nouns) this is not an exact protocol mirror:
/// `daemon.*` process-lifecycle verbs are not Socket API v1 methods at all
/// (this module's own docs), so there is no wire [`ll_protocol::Response`]
/// to mirror in the first place.
fn emit(json_flag: bool, verb: &str, state: &str, socket_path: &Path, pid: Option<u32>, note: Option<&str>) {
    if json_flag {
        let payload = json!({
            "verb": verb,
            "state": state,
            "socket_path": socket_path.display().to_string(),
            "pid": pid,
            "note": note,
        });
        println!("{payload}");
    } else {
        use std::fmt::Write as _;
        let mut line = format!("{verb}: {state} (socket={})", socket_path.display());
        if let Some(pid) = pid {
            let _ = write!(line, " pid={pid}");
        }
        if let Some(note) = note {
            let _ = write!(line, " — {note}");
        }
        println!("{line}");
    }
}

/// Reports a usage-level failure (e.g. `XDG_RUNTIME_DIR` unset) that
/// prevented even resolving the socket path — printed to stderr regardless
/// of `--json` (there is no socket path to report structurally around),
/// matching `bin/lattice.rs`'s own `with_client` convention for this exact
/// failure mode.
fn report_usage_error(_json_flag: bool, verb: &str, message: &str) -> ExitCode {
    eprintln!("lattice daemon {verb}: {message}");
    ExitCode::from(2)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::{
        probe_presence, read_pid, resolve_daemon_binary_in, run, run_up, send_terminate, socket_dir_of,
        start_daemon_at, stop_daemon_at, wait_for_presence, DaemonAction, PidFileState, Presence, StartOutcome,
        StopOutcome, DAEMON_BIN_NAME, PID_FILE_NAME,
    };

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let counter = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-daemon-cmd-test-{}-{}", std::process::id(), counter));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn write_pid(dir: &std::path::Path, pid: u32) {
        std::fs::write(dir.join(PID_FILE_NAME), pid.to_string()).expect("write pidfile");
    }

    fn spawn_socket_child(path: &std::path::Path) -> std::process::Child {
        let child = std::process::Command::new("python3")
            .args([
                "-c",
                "import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(8); time.sleep(30)",
                &path.display().to_string(),
            ])
            .spawn()
            .expect("spawn socket-owning child");
        assert_eq!(
            wait_for_presence(
                path,
                Presence::Listening,
                Duration::from_secs(3),
                Duration::from_millis(10),
            ),
            Presence::Listening
        );
        child
    }

    /// A panic-safe test fixture cleanup guard.
    struct ChildCleanup {
        child: std::process::Child,
        socket_path: PathBuf,
    }

    impl Drop for ChildCleanup {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    // ---- DaemonAction shape --------------------------------------------

    #[test]
    fn daemon_action_variants_are_equatable() {
        assert_eq!(DaemonAction::Status, DaemonAction::Status);
        assert_ne!(DaemonAction::Status, DaemonAction::Stop);
        assert_ne!(DaemonAction::Start, DaemonAction::Stop);
        assert_ne!(DaemonAction::Start, DaemonAction::ReloadConfig);
    }

    #[test]
    fn reload_config_is_still_not_implemented() {
        let code = run(true, &DaemonAction::ReloadConfig);
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::from(crate::cmd::NOT_IMPLEMENTED_EXIT_CODE))
        );
    }

    // ---- Presence -------------------------------------------------------

    #[test]
    fn presence_wire_names_are_stable() {
        assert_eq!(Presence::Absent.wire_name(), "absent");
        assert_eq!(Presence::Stale.wire_name(), "stale");
        assert_eq!(Presence::Listening.wire_name(), "listening");
    }

    #[test]
    fn presence_variants_are_equatable_and_distinct() {
        assert_eq!(Presence::Absent, Presence::Absent);
        assert_ne!(Presence::Absent, Presence::Stale);
        assert_ne!(Presence::Stale, Presence::Listening);
    }

    // ---- probe_presence ---------------------------------------------------

    #[test]
    fn probe_presence_is_absent_when_nothing_exists() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        assert_eq!(probe_presence(&path), Presence::Absent);
    }

    #[test]
    fn probe_presence_is_listening_for_a_bound_socket() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        assert_eq!(probe_presence(&path), Presence::Listening);
        drop(listener);
    }

    #[test]
    fn probe_presence_is_stale_for_an_unlistened_socket_file() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        drop(listener);
        assert!(path.exists(), "the socket file itself remains on disk");
        assert_eq!(probe_presence(&path), Presence::Stale);
    }

    #[test]
    fn probe_presence_is_stale_not_absent_for_a_non_socket_regular_file() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        std::fs::write(&path, b"not a socket").expect("write regular file");
        assert_eq!(probe_presence(&path), Presence::Stale);
    }

    // ---- wait_for_presence --------------------------------------------------

    #[test]
    fn wait_for_presence_returns_immediately_when_already_at_target() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let _listener = UnixListener::bind(&path).expect("bind");
        let started = std::time::Instant::now();
        let result = wait_for_presence(&path, Presence::Listening, Duration::from_secs(5), Duration::from_millis(10));
        assert_eq!(result, Presence::Listening);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn wait_for_presence_times_out_returning_the_last_observed_state() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let result = wait_for_presence(&path, Presence::Listening, Duration::from_millis(60), Duration::from_millis(10));
        assert_eq!(result, Presence::Absent);
    }

    #[test]
    fn wait_for_presence_detects_a_transition_that_happens_mid_poll() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let bind_path = path.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            UnixListener::bind(&bind_path).expect("bind")
        });
        let result = wait_for_presence(&path, Presence::Listening, Duration::from_secs(3), Duration::from_millis(10));
        assert_eq!(result, Presence::Listening);
        let listener = handle.join().expect("bind thread joins");
        drop(listener);
    }

    // ---- read_pid -----------------------------------------------------------

    #[test]
    fn read_pid_is_absent_when_no_pidfile_exists() {
        let dir = unique_test_dir();
        assert_eq!(read_pid(&dir), PidFileState::Absent);
    }

    #[test]
    fn read_pid_reads_back_a_written_pid() {
        let dir = unique_test_dir();
        write_pid(&dir, 4242);
        assert_eq!(read_pid(&dir), PidFileState::Present(4242));
    }

    #[test]
    fn read_pid_tolerates_trailing_whitespace() {
        let dir = unique_test_dir();
        std::fs::write(dir.join(PID_FILE_NAME), "123\n").expect("write");
        assert_eq!(read_pid(&dir), PidFileState::Present(123));
    }

    #[test]
    fn read_pid_is_corrupt_for_malformed_content() {
        // LOW regression: a damaged pidfile (garbage that doesn't parse as
        // a `u32`) must be distinguishable from "no pidfile at all" --
        // both used to collapse to the same `None`.
        let dir = unique_test_dir();
        std::fs::write(dir.join(PID_FILE_NAME), "not-a-pid").expect("write");
        assert_eq!(read_pid(&dir), PidFileState::Corrupt);
    }

    #[test]
    fn read_pid_is_corrupt_for_an_empty_file() {
        let dir = unique_test_dir();
        std::fs::write(dir.join(PID_FILE_NAME), "").expect("write");
        assert_eq!(read_pid(&dir), PidFileState::Corrupt);
    }

    #[test]
    fn read_pid_refuses_symlinked_files_and_parent_directories() {
        let dir = unique_test_dir();
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "4242").expect("write decoy");
        symlink(&decoy, dir.join(PID_FILE_NAME)).expect("create pidfile symlink");
        assert_eq!(read_pid(&dir), PidFileState::Corrupt);

        let base = unique_test_dir();
        let real = base.join("real");
        std::fs::create_dir(&real).expect("create real dir");
        write_pid(&real, 4242);
        let alias = base.join("alias");
        symlink(&real, &alias).expect("create parent symlink");
        assert_eq!(read_pid(&alias), PidFileState::Corrupt);
    }

    #[test]
    fn read_pid_refuses_zero_negative_and_oversized_platform_values() {
        for raw in ["0", "-1", "2147483648"] {
            let dir = unique_test_dir();
            std::fs::write(dir.join(PID_FILE_NAME), raw).expect("write invalid pid");
            assert_eq!(read_pid(&dir), PidFileState::Corrupt);
        }
    }

    #[test]
    fn read_pid_corrupt_and_absent_are_distinct_variants() {
        // The exact regression the LOW finding names: before the fix,
        // "malformed content" and "no pidfile" were both `None` -- this
        // pins that they are now genuinely different values, not just
        // differently-worded but equal outcomes.
        assert_ne!(PidFileState::Corrupt, PidFileState::Absent);
    }

    #[test]
    fn pid_file_name_matches_the_daemon_sides_convention() {
        assert_eq!(PID_FILE_NAME, ll_daemon::runtime::PID_FILE_NAME);
    }

    // ---- resolve_daemon_binary_in -------------------------------------------

    #[test]
    fn resolve_daemon_binary_honors_an_explicit_override() {
        let resolved = resolve_daemon_binary_in(Some("/opt/lattice/lattice-daemon"), None);
        assert_eq!(resolved, PathBuf::from("/opt/lattice/lattice-daemon"));
    }

    #[test]
    fn resolve_daemon_binary_falls_back_when_override_is_blank() {
        let dir = unique_test_dir();
        // A blank override must be treated exactly like no override at
        // all: falls through to checking for a sibling of `exe_dir`, which
        // this test creates so the fall-through is actually exercised
        // (not merely "no sibling either, so it falls all the way to the
        // bare name" — that path is covered separately).
        std::fs::write(dir.join(DAEMON_BIN_NAME), b"#!/bin/sh\n").expect("write fixture sibling");
        let resolved = resolve_daemon_binary_in(Some("   "), Some(&dir));
        assert_eq!(resolved, dir.join(DAEMON_BIN_NAME));
    }

    #[test]
    fn resolve_daemon_binary_falls_back_when_override_is_empty() {
        let resolved = resolve_daemon_binary_in(Some(""), None);
        assert_eq!(resolved, PathBuf::from(DAEMON_BIN_NAME));
    }

    #[test]
    fn resolve_daemon_binary_prefers_an_existing_sibling() {
        let dir = unique_test_dir();
        std::fs::write(dir.join(DAEMON_BIN_NAME), b"#!/bin/sh\n").expect("write fixture sibling");
        let resolved = resolve_daemon_binary_in(None, Some(&dir));
        assert_eq!(resolved, dir.join(DAEMON_BIN_NAME));
    }

    #[test]
    fn resolve_daemon_binary_ignores_a_nonexistent_sibling() {
        let dir = unique_test_dir();
        // no file written at dir.join(DAEMON_BIN_NAME)
        let resolved = resolve_daemon_binary_in(None, Some(&dir));
        assert_eq!(resolved, PathBuf::from(DAEMON_BIN_NAME));
    }

    #[test]
    fn resolve_daemon_binary_falls_back_to_the_bare_name_with_no_hints_at_all() {
        let resolved = resolve_daemon_binary_in(None, None);
        assert_eq!(resolved, PathBuf::from(DAEMON_BIN_NAME));
    }

    #[test]
    fn resolve_daemon_binary_override_wins_even_over_an_existing_sibling() {
        let dir = unique_test_dir();
        std::fs::write(dir.join(DAEMON_BIN_NAME), b"#!/bin/sh\n").expect("write fixture sibling");
        let resolved = resolve_daemon_binary_in(Some("/explicit/path/lattice-daemon"), Some(&dir));
        assert_eq!(resolved, PathBuf::from("/explicit/path/lattice-daemon"));
    }

    // ---- send_terminate (a real child process we own end-to-end) ----------

    #[test]
    fn send_terminate_kills_a_real_child_process_we_spawned() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn a throwaway sleep child");
        let pid = child.id();
        let status = send_terminate(pid).expect("kill command runs");
        assert!(status.success(), "kill -TERM must itself exit 0 for a live pid");
        let exit = child.wait().expect("child eventually exits");
        assert!(!exit.success(), "SIGTERM should end the child abnormally, not via a clean exit(0)");
    }

    #[test]
    fn send_terminate_reports_failure_for_a_pid_that_does_not_exist() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // pid 1 always exists on a real Linux system but this process (an
        // unprivileged test) is never permitted to signal it; a pid far
        // outside any plausible live range is used instead so the test
        // does not depend on real system permissions/process state.
        let implausible_pid = 2_147_483_600_u32;
        let status = send_terminate(implausible_pid).expect("kill command itself runs");
        assert!(!status.success(), "kill must fail for a pid that cannot exist");
    }

    // ---- socket_dir_of -------------------------------------------------------

    #[test]
    fn socket_dir_of_returns_the_parent_directory() {
        let path = PathBuf::from("/run/user/1000/lattice.sock");
        assert_eq!(socket_dir_of(&path), PathBuf::from("/run/user/1000"));
    }

    #[test]
    fn socket_dir_of_normalizes_a_bare_filename_to_current_dir() {
        let path = PathBuf::from("lattice.sock");
        assert_eq!(socket_dir_of(&path), PathBuf::from("."));
    }

    // ---- start_daemon_at ----------------------------------------------------

    #[test]
    fn start_daemon_at_reports_already_running_when_something_is_listening() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let _listener = UnixListener::bind(&path).expect("bind");
        let outcome = start_daemon_at(&path, &PathBuf::from("/does/not/matter"), Duration::from_secs(1), Duration::from_millis(10));
        assert_eq!(outcome, StartOutcome::AlreadyRunning);
    }

    #[test]
    fn start_daemon_at_reports_spawn_failed_for_a_nonexistent_binary() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let outcome = start_daemon_at(
            &path,
            &dir.join("definitely-not-a-real-binary-xyz"),
            Duration::from_millis(50),
            Duration::from_millis(10),
        );
        assert!(matches!(outcome, StartOutcome::SpawnFailed(_)));
    }

    #[test]
    fn start_daemon_at_times_out_when_the_spawned_process_never_binds() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        // "true" spawns successfully and exits immediately without ever
        // binding the socket — a real, successfully-spawned process that
        // simply never brings the daemon up.
        let outcome = start_daemon_at(&path, &PathBuf::from("true"), Duration::from_millis(80), Duration::from_millis(10));
        assert_eq!(outcome, StartOutcome::TimedOut(Presence::Absent));
    }

    #[test]
    fn start_daemon_at_reports_started_when_the_spawned_process_binds_in_time() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        // A tiny, real, standalone executable that stands in for "a daemon
        // binding a socket": a shebang script invoking python3's socket
        // module to bind exactly `path` and then idle. `start_daemon_at`
        // spawns its `binary` argument directly (no shell, no extra args —
        // `spawn_daemon`'s contract), so the script itself must be
        // directly executable, not a one-liner passed via `sh -c`.
        let script_path = dir.join("fake-daemon.sh");
        let script = format!(
            "#!/bin/sh\nexec python3 -c \"import socket,time; s=socket.socket(socket.AF_UNIX); s.bind('{}'); s.listen(1); time.sleep(30)\"\n",
            path.display()
        );
        std::fs::write(&script_path, script).expect("write fixture script");
        let mut permissions = std::fs::metadata(&script_path).expect("stat script").permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&script_path, permissions).expect("chmod +x fixture script");

        let outcome = start_daemon_at(&path, &script_path, Duration::from_secs(5), Duration::from_millis(20));
        assert_eq!(outcome, StartOutcome::Started);

        // Cleanup: this fixture process is not a real `lattice-daemon` and
        // never reacts to a signal — this test owns tearing it down
        // itself rather than leaving it running (LAWS: no stray processes
        // after tests). Best-effort by exact script path match only, never
        // a blanket pattern.
        let _ = std::process::Command::new("pkill")
            .args(["-f", &script_path.display().to_string()])
            .status();
    }

    // ---- stop_daemon_at -------------------------------------------------------

    #[test]
    fn stop_daemon_at_reports_not_running_when_absent() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let outcome = stop_daemon_at(&path, &dir, Duration::from_millis(50), Duration::from_millis(10));
        assert_eq!(outcome, StopOutcome::NotRunning);
    }

    #[test]
    fn stop_daemon_at_reports_stale_not_running_for_a_dead_socket_file() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        drop(listener);
        let outcome = stop_daemon_at(&path, &dir, Duration::from_millis(50), Duration::from_millis(10));
        assert_eq!(outcome, StopOutcome::StaleNotRunning);
    }

    #[test]
    fn stop_daemon_at_reports_no_pidfile_when_listening_without_one() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let _listener = UnixListener::bind(&path).expect("bind");
        let outcome = stop_daemon_at(&path, &dir, Duration::from_millis(50), Duration::from_millis(10));
        assert_eq!(outcome, StopOutcome::NoPidfile);
    }

    #[test]
    fn stop_daemon_at_reports_pidfile_corrupt_when_listening_with_an_unparsable_pidfile() {
        // LOW regression, at the `stop_daemon_at` consumer: a listening
        // daemon whose PID file is damaged (not merely absent) must be
        // reported distinctly (`PidfileCorrupt`, not `NoPidfile`) so an
        // operator can tell "nothing to signal" apart from "something is
        // wrong with the runtime state".
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let _listener = UnixListener::bind(&path).expect("bind");
        std::fs::write(dir.join(PID_FILE_NAME), "not-a-pid").expect("seed corrupt pidfile");
        let outcome = stop_daemon_at(&path, &dir, Duration::from_millis(50), Duration::from_millis(10));
        assert_eq!(outcome, StopOutcome::PidfileCorrupt);
    }

    #[test]
    fn stop_daemon_at_stops_a_real_child_process_it_owns() {
        // A real end-to-end proof that does not touch this test process's
        // own pid: spawn a throwaway child that itself binds the UDS
        // socket and just sleeps, point the pidfile at that child, and let
        // `stop_daemon_at` genuinely `kill -TERM` it.
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let mut child = spawn_socket_child(&path);
        write_pid(&dir, child.id());
        let watch_path = path.clone();
        let watcher = std::thread::spawn(move || {
            let _ = child.wait();
            let _ = std::fs::remove_file(&watch_path);
        });
        let outcome = stop_daemon_at(&path, &dir, Duration::from_secs(3), Duration::from_millis(10));
        watcher.join().expect("watcher thread joins");
        match outcome {
            StopOutcome::Stopped(_pid) => {}
            other => panic!("expected Stopped, got {other:?}"),
        }
    }

    #[test]
    fn stop_daemon_at_refuses_a_pid_that_does_not_own_the_listener() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let _listener = UnixListener::bind(&path).expect("bind");
        let mut child = std::process::Command::new("sleep").arg("30").spawn().expect("spawn victim");
        write_pid(&dir, child.id());
        let outcome = stop_daemon_at(&path, &dir, Duration::from_millis(50), Duration::from_millis(10));
        assert!(matches!(outcome, StopOutcome::PidPeerMismatch { .. }));
        assert!(
            child.try_wait().expect("inspect victim").is_none(),
            "mismatched process must not be signaled"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn stop_daemon_at_times_out_when_the_target_ignores_the_signal() {
        // The `StopTimedOut` path does not actually require the signaled
        // process to survive `SIGTERM` — it only requires the SOCKET FILE
        // to remain present, since `stop_daemon_at` waits for the socket
        // to disappear, not for the process to exit. A Unix socket inode
        // remains present after its owning child exits unless it is
        // explicitly unlinked.
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let child = spawn_socket_child(&path);
        write_pid(&dir, child.id());
        // A panic-safe cleanup guard (`ChildCleanup`, defined at module
        // scope below): even if the assertion below fails, `Drop` still
        // reaps the child and removes the socket, so this test never
        // leaks a stray process (LAWS: no stray processes after tests).
        let _cleanup = ChildCleanup {
            child,
            socket_path: path.clone(),
        };
        let outcome = stop_daemon_at(&path, &dir, Duration::from_millis(80), Duration::from_millis(10));
        assert!(matches!(outcome, StopOutcome::StopTimedOut(_)));
    }

    // ---- run / run_up dispatch smoke tests ----------------------------------

    #[test]
    fn run_up_and_daemon_start_share_behavior_when_runtime_dir_is_unset() {
        let _guard = env_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::remove_var("XDG_RUNTIME_DIR");
        let via_up = run_up(true);
        let via_daemon_start = run(true, &DaemonAction::Start);
        restore_env("XDG_RUNTIME_DIR", previous);
        assert_eq!(format!("{via_up:?}"), format!("{via_daemon_start:?}"));
    }

    #[test]
    fn status_reports_a_usage_error_when_runtime_dir_is_unset() {
        let _guard = env_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::remove_var("XDG_RUNTIME_DIR");
        let code = run(true, &DaemonAction::Status);
        restore_env("XDG_RUNTIME_DIR", previous);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::from(2)));
    }

    #[test]
    fn stop_reports_a_usage_error_when_runtime_dir_is_unset() {
        let _guard = env_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::remove_var("XDG_RUNTIME_DIR");
        let code = run(true, &DaemonAction::Stop);
        restore_env("XDG_RUNTIME_DIR", previous);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::from(2)));
    }

    #[test]
    fn status_reports_absent_against_a_real_but_empty_runtime_dir() {
        let _guard = env_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::set_var("XDG_RUNTIME_DIR", &dir);
        let code = run(true, &DaemonAction::Status);
        restore_env("XDG_RUNTIME_DIR", previous);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn stop_reports_success_against_a_real_but_empty_runtime_dir() {
        let _guard = env_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::set_var("XDG_RUNTIME_DIR", &dir);
        let code = run(true, &DaemonAction::Stop);
        restore_env("XDG_RUNTIME_DIR", previous);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    /// Serializes every test in this module that mutates `XDG_RUNTIME_DIR`
    /// (a process-global env var) so parallel `cargo test` execution never
    /// lets one test observe another's in-flight mutation (same idiom
    /// `bin/lattice-daemon.rs`'s own tests already establish for
    /// `LATTICE_DAEMON_LOG`).
    fn env_guard() -> &'static std::sync::Mutex<()> {
        static GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
        &GUARD
    }

    fn restore_env(key: &str, previous: Option<String>) {
        match previous {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }

    /// Serializes every test that either (a) spawns a real child process
    /// (`fork`+`exec` under the hood) or (b) does a bare `bind` -> `drop` ->
    /// `connect` cycle expecting the connect to fail.
    ///
    /// Rationale (found empirically while hardening this suite): `fork()`
    /// in a multi-threaded process only duplicates the calling thread;
    /// observed under this crate's default parallel `cargo test` execution
    /// (never in isolation, confirmed via dozens of single-threaded reruns)
    /// was a rare, non-reproducible-in-isolation false "Listening" report
    /// from `probe_presence` immediately after a `drop(listener)` on an
    /// entirely unrelated, freshly-allocated socket path — while a
    /// concurrent test elsewhere in this same binary was mid-`fork()` via
    /// `std::process::Command::spawn`. This is consistent with the known,
    /// documented class of rare cross-thread races `fork()` can produce in
    /// heavily multi-threaded processes (this module is the only one in
    /// this crate combining real subprocess spawning with rapid UDS
    /// bind/drop/connect cycles — `ll_daemon::degrade`'s nearly identical
    /// `probe_daemon_presence_is_stale_for_an_unlistened_socket_file` test,
    /// which spawns no subprocesses, has never reproduced it across
    /// hundreds of runs). Serializing every test that participates in
    /// either side of that interaction removes the overlap entirely; it
    /// does not change what any single test asserts.
    fn risky_op_guard() -> &'static std::sync::Mutex<()> {
        static GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
        &GUARD
    }

    // ---- a real end-to-end daemon fixture (dev-dependency only) ------------
    //
    // `ll-daemon` is a dev-dependency of this crate (for `tests/
    // json_parity.rs`); this module's own tests reuse that same dependency
    // to stand up a REAL `ll_daemon::runtime::DaemonHandle` in-process, the
    // way `client.rs`'s tests already reuse `ll_daemon::socket::serve_once`.
    // This is still never the compiled `lattice-daemon` **binary** (no
    // `std::process::Command` spawn of it anywhere in this crate's own
    // tests) — see this module's top docs.

    #[test]
    fn status_reports_listening_and_the_real_pid_against_a_live_daemon_fixture() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let cfg = ll_daemon::runtime::DaemonConfig::without_probes(dir.clone(), dir.join("d.log"));
        let handle = ll_daemon::runtime::bind_and_serve(&cfg).expect("binds and serves");
        let presence = probe_presence(handle.socket_path());
        assert_eq!(presence, Presence::Listening);
        let pid = read_pid(&dir);
        assert_eq!(pid, PidFileState::Present(std::process::id()));
        handle.shutdown();
    }

    #[test]
    fn status_reports_absent_after_the_live_daemon_fixture_shuts_down() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let cfg = ll_daemon::runtime::DaemonConfig::without_probes(dir.clone(), dir.join("d.log"));
        let handle = ll_daemon::runtime::bind_and_serve(&cfg).expect("binds and serves");
        let socket_path = handle.socket_path().to_path_buf();
        handle.shutdown();
        assert_eq!(probe_presence(&socket_path), Presence::Absent);
    }

    #[test]
    fn start_daemon_at_reports_already_running_against_a_live_daemon_fixture() {
        let _guard = risky_op_guard().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = unique_test_dir();
        let cfg = ll_daemon::runtime::DaemonConfig::without_probes(dir.clone(), dir.join("d.log"));
        let handle = ll_daemon::runtime::bind_and_serve(&cfg).expect("binds and serves");
        let outcome = start_daemon_at(
            handle.socket_path(),
            &PathBuf::from("/does/not/matter"),
            Duration::from_secs(1),
            Duration::from_millis(10),
        );
        assert_eq!(outcome, StartOutcome::AlreadyRunning);
        handle.shutdown();
    }

    // A single, deliberately isolated real-SIGTERM proof: `stop_daemon_at`
    // signals the pidfile's PID, which here is THIS test process's own PID
    // (because the fixture is `ll_daemon::runtime::bind_and_serve`, an
    // in-process library call, not a spawned child — its pidfile always
    // names the calling process). Sending `kill -TERM` to this process's
    // own PID is safe ONLY because `bind_and_serve` has already replaced
    // this process's SIGTERM disposition with signal-hook's flag-setting
    // handler (verified independently in `ll_daemon::runtime`'s own
    // `#[ignore]`d `a_real_sigterm_flips_the_shutdown_flag` test) — but it
    // is still process-wide, so (exactly as documented there) it would
    // also flip the shutdown flag of any OTHER live `bind_and_serve`
    // handle in this same test binary. `#[ignore]`d for the same reason.
    #[test]
    #[ignore = "sends a real process-wide SIGTERM to this test process's own pid; run in isolation with --test-threads=1"]
    fn stop_daemon_at_stops_a_live_daemon_fixture_via_a_real_self_directed_sigterm() {
        let dir = unique_test_dir();
        let cfg = ll_daemon::runtime::DaemonConfig::without_probes(dir.clone(), dir.join("d.log"));
        let handle = ll_daemon::runtime::bind_and_serve(&cfg).expect("binds and serves");
        let socket_path = handle.socket_path().to_path_buf();
        // Mimic `bin/lattice-daemon.rs`'s own main loop: a background
        // thread that notices the shutdown flag (flipped by the real
        // SIGTERM `stop_daemon_at` is about to send) and performs the real
        // shutdown sequence (socket unlink) in response.
        let shutdown_thread = std::thread::spawn(move || {
            while !handle.is_shutdown_requested() {
                std::thread::sleep(Duration::from_millis(5));
            }
            handle.shutdown();
        });
        let outcome = stop_daemon_at(&socket_path, &dir, Duration::from_secs(3), Duration::from_millis(10));
        shutdown_thread.join().expect("shutdown thread joins");
        match outcome {
            StopOutcome::Stopped(pid) => assert_eq!(pid, std::process::id()),
            other => panic!("expected Stopped, got {other:?}"),
        }
    }
}
