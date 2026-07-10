//! The `lattice-daemon` process runtime (T2.d): binds `lattice.sock` via
//! [`crate::socket::bind_secure`] (0600 socket, umask window closed, `/tmp`
//! fallback REFUSED — see [`crate::socket`]'s module docs for the SHO P2
//! carry-over this reuses verbatim), serves the T2.3 Socket API v1 dispatch
//! table (`crate::api::dispatch`) over a non-blocking accept loop, runs a
//! background honest-degraded probe sweep against
//! [`crate::probes::SERVICE_PROFILES`], logs every lifecycle event to a
//! FILE, and shuts down cleanly on `SIGTERM`/`SIGINT` (the accept loop
//! stops within one poll interval and the socket file is unlinked).
//!
//! # Why a file, never inherited stderr
//!
//! A long-running daemon's stderr is not a reliable place to look once the
//! terminal that launched it is gone (`feedback_devenv_daemon_stderr_sigpipe_
//! death.md`: routing daemon logs to inherited stderr risks a `SIGPIPE`
//! death the moment the reading end goes away). Every lifecycle line this
//! module emits — bind, ready, accepted connection, probe sweep failure,
//! shutdown — goes through [`FileLogger`], which owns its own file handle
//! opened in append mode; nothing here ever calls `eprintln!`/`println!`.
//!
//! # Why non-blocking accept + poll, not a self-pipe
//!
//! `UnixListener::accept` blocks indefinitely with no portable, `unsafe`-free
//! way to interrupt it early from another thread. This module instead sets
//! the listener non-blocking and polls it on a short, configurable cadence
//! (`DaemonConfig::accept_poll_interval`), checking the shared shutdown flag
//! between polls — the same technique the accept loop, the probe loop, and
//! `bin/lattice-daemon.rs`'s own `main` all use to stay responsive to a
//! shutdown request without spinning the CPU or touching `unsafe`.
//!
//! # Signal handling
//!
//! `SIGTERM`/`SIGINT` are handled via `signal_hook::flag::register`, a safe
//! wrapper this crate's `#![forbid(unsafe_code)]` is fully compatible with
//! (the crate's own internal syscall plumbing is `unsafe`, but this module
//! never writes `unsafe` itself — it only calls a safe public API). Both
//! signals set the exact same [`std::sync::atomic::AtomicBool`] that
//! [`DaemonHandle::request_shutdown`] sets directly, so the shutdown
//! *sequence* (accept loop stops, probe loop stops, socket unlinked) is
//! identical regardless of whether the flag flipped because of a delivered
//! signal or an explicit in-process call — this module's test suite
//! exercises that sequence through the explicit call (deterministic, safe
//! under `cargo test`'s default parallel execution — see this module's test
//! docs for why raising a real signal in the shared default suite would be
//! unsound) plus one `#[ignore]`d test that raises a genuine `SIGTERM` for
//! manual/serial verification of the wiring itself.
//!
//! # Probe transport injection
//!
//! The background sweep's network access (`crate::probes::TcpTransport`) is
//! only ever reached from production code (`bind_and_serve`). The sweep
//! *scheduling* logic (`spawn_probe_loop`) is generic over
//! [`crate::probes::Transport`] precisely so this module's own test suite
//! can prove the scheduling/aggregation/publish behavior against an
//! in-memory fake — never by actually opening a socket to a real habitat
//! service port (`probes.rs`'s own tests establish this same discipline
//! with its ephemeral-fixture-server pattern; this module follows suit with
//! a pure in-memory fake instead, since the scheduling loop cares only
//! about a `Transport`'s *classification*, not its wire protocol).

use std::io::{ErrorKind, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use signal_hook::consts::signal::{SIGINT, SIGTERM};
use signal_hook::flag as signal_flag;
use signal_hook::SigId;

use crate::api::{self, ApiState};
use crate::hub::TopicHub;
use crate::probes::{self, ProbeOutcome, ServiceState, TcpTransport, Transport, SERVICE_PROFILES};
use crate::socket::{self, SocketError};
use crate::topics::FrameState;

/// The `lattice://` topic the background probe sweep publishes its
/// aggregated service-health rows to (`DESIGN_P1.md` §1: `command/
/// fleet_vitals`, "Command Glass `fleet_vitals`" sole consumer).
const FLEET_VITALS_TOPIC: &str = "lattice://command/fleet_vitals";

/// The default cadence the accept loop polls its non-blocking listener at.
/// Short enough that a shutdown request is honored promptly; long enough
/// not to spin the CPU when idle.
pub const DEFAULT_ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// The default cadence between probe sweeps in production. Tests disable
/// the probe loop entirely (`DaemonConfig::probe_interval = None`) so
/// `cargo test` never reaches for the real `TcpTransport`.
pub const DEFAULT_PROBE_INTERVAL: Duration = Duration::from_secs(5);

/// The bounded chunk [`sleep_honoring_shutdown`] sleeps for between
/// shutdown-flag checks while waiting out a (possibly much longer) probe
/// interval.
const SHUTDOWN_POLL_CHUNK: Duration = Duration::from_millis(20);

/// Per-probe network timeout the background sweep applies to each
/// [`crate::probes::probe_service`] call.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum control connections with a live worker at once.
pub const MAX_ACTIVE_CONNECTIONS: usize = 32;

/// The PID file name written alongside `lattice.sock` at bind time and
/// removed at clean shutdown — the mechanism `ll-cli`'s `lattice daemon
/// stop` uses to learn which process to signal (it cannot link this crate
/// as a regular dependency, only a dev-dependency, so it re-derives this
/// same file name locally rather than importing [`PID_FILE_NAME`] — the
/// same "restate, don't import" precedent `ll_cli::client::SOCKET_FILE_NAME`
/// already establishes for `crate::socket::SOCKET_FILE_NAME`).
pub const PID_FILE_NAME: &str = "lattice-daemon.pid";

/// Returns the PID file path for a daemon bound under `socket_dir`:
/// `socket_dir` joined with [`PID_FILE_NAME`].
#[must_use]
pub fn pidfile_path(socket_dir: &Path) -> PathBuf {
    socket_dir.join(PID_FILE_NAME)
}

/// A daemon runtime setup or serve-time failure.
#[derive(Debug)]
pub enum RuntimeError {
    /// Binding the UDS socket failed (see [`SocketError`]).
    Socket(SocketError),
    /// Opening or writing the log file failed.
    Log(String),
    /// Installing a `SIGTERM`/`SIGINT` handler failed.
    Signal(String),
    /// The explicitly-requested observability plane refused to come up
    /// (OBS Wave 7 enablement is fail-closed: the daemon never silently
    /// runs without observation the operator asked for).
    Observe(String),
}

impl core::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RuntimeError::Socket(err) => write!(f, "runtime socket setup failed: {err}"),
            RuntimeError::Log(reason) => write!(f, "runtime log setup failed: {reason}"),
            RuntimeError::Signal(reason) => write!(f, "runtime signal setup failed: {reason}"),
            RuntimeError::Observe(reason) => write!(f, "runtime observe-plane setup failed: {reason}"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<SocketError> for RuntimeError {
    fn from(err: SocketError) -> Self {
        RuntimeError::Socket(err)
    }
}

/// Configuration a [`bind_and_serve`] call binds and serves against.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Directory `lattice.sock` is bound under; [`crate::socket::bind_secure`]
    /// creates it (and tightens it to owner-only `0700`) if it does not
    /// already exist.
    pub socket_dir: PathBuf,
    /// File every runtime lifecycle line is appended to.
    pub log_path: PathBuf,
    /// How often the accept loop polls its non-blocking listener for a
    /// pending shutdown request.
    pub accept_poll_interval: Duration,
    /// How often the background prober sweeps [`SERVICE_PROFILES`] (against
    /// the real [`TcpTransport`]) and republishes [`FLEET_VITALS_TOPIC`].
    /// `None` disables the probe loop entirely — the setting every test in
    /// this module uses when calling [`bind_and_serve`] directly, so
    /// `cargo test` never opens a real network connection from production
    /// code. The probe loop's own scheduling/aggregation/publish behavior
    /// is instead proven separately, against an in-memory fake transport
    /// (see this module's test docs).
    pub probe_interval: Option<Duration>,
    /// OBS Wave 7 staged enablement: `Some` starts the full observability
    /// plane ([`crate::observe::plane`]) and wires taps into the hub, the
    /// API dispatch path, and the wait/readback ledgers. **`None` (the
    /// default everywhere) is the byte-identical no-op posture** — the
    /// rollback state of `SPEC §18` row 7 is the default, not a fallback.
    pub observe: Option<crate::observe::ObserveConfig>,
    /// The authoritative `bay_id -> LoomEnvelope` registry the served
    /// [`ApiState`] resolves every `loom.seat` call's bay-envelope ceiling
    /// from (HIGH-1 fix: never a caller-supplied wire claim). Defaults to
    /// empty (fail-closed: every bay id is refused) via [`Self::new`]/
    /// [`Self::without_probes`]; production wiring
    /// (`bin/lattice-daemon.rs`) is expected to load the real `bays/`
    /// directory (`crate::bay_authority::load_bay_authority_dir`) and
    /// attach it via [`Self::with_bay_authority`].
    pub bay_authority: api::BayAuthority,
}

impl DaemonConfig {
    /// Builds a config for `socket_dir`/`log_path` with the production
    /// poll/probe defaults ([`DEFAULT_ACCEPT_POLL_INTERVAL`],
    /// [`DEFAULT_PROBE_INTERVAL`]) and an empty (fail-closed) bay
    /// authority.
    #[must_use]
    pub fn new(socket_dir: PathBuf, log_path: PathBuf) -> Self {
        Self {
            socket_dir,
            log_path,
            accept_poll_interval: DEFAULT_ACCEPT_POLL_INTERVAL,
            probe_interval: Some(DEFAULT_PROBE_INTERVAL),
            observe: None,
            bay_authority: api::BayAuthority::new(),
        }
    }

    /// Builds a config with the probe loop disabled outright (`None`) — the
    /// constructor every hermetic `bind_and_serve` test in this crate uses.
    #[must_use]
    pub fn without_probes(socket_dir: PathBuf, log_path: PathBuf) -> Self {
        let mut config = Self::new(socket_dir, log_path);
        config.probe_interval = None;
        config
    }

    /// Returns the socket path this config would bind: `socket_dir` joined
    /// with [`crate::socket::SOCKET_FILE_NAME`].
    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        socket::socket_path(&self.socket_dir)
    }

    /// OBS Wave 7: opts this daemon into the observability plane. Absent
    /// this call the plane never exists (default-off law).
    #[must_use]
    pub fn with_observe(mut self, observe: crate::observe::ObserveConfig) -> Self {
        self.observe = Some(observe);
        self
    }

    /// Attaches `bay_authority` as the authoritative bay-envelope registry
    /// the served [`ApiState`] will resolve `loom.seat` calls against.
    #[must_use]
    pub fn with_bay_authority(mut self, bay_authority: api::BayAuthority) -> Self {
        self.bay_authority = bay_authority;
        self
    }
}

/// Appends timestamped lines to a log file. Never the process's own stderr
/// (see this module's docs for why) — every line is a millisecond-
/// timestamped, newline-terminated, immediately-flushed write.
#[derive(Debug)]
struct FileLogger {
    file: Mutex<std::fs::File>,
}

impl FileLogger {
    /// Opens (creating its parent directory and the file itself if needed)
    /// a logger appending to `path`. The caller (`bind_and_serve`/
    /// `DaemonHandle`) is the sole owner of `path` itself thereafter — this
    /// type only ever needs the open file handle to append to.
    fn open(path: &Path) -> Result<Self, RuntimeError> {
        let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| RuntimeError::Log(format!("log path '{}' has no filename", path.display())))?;
        let dir_fd = crate::persist::fdio::pin_directory(parent, true).map_err(|err| {
            RuntimeError::Log(format!("securely opening log dir '{}': {err:?}", parent.display()))
        })?;
        let fd = rustix::fs::openat(
            &dir_fd,
            name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_bits_truncate(0o600),
        )
        .map_err(|err| RuntimeError::Log(format!("opening log file '{}': {err}", path.display())))?;
        rustix::fs::fchmod(&fd, rustix::fs::Mode::from_bits_truncate(0o600))
            .map_err(|err| RuntimeError::Log(format!("tightening log file '{}': {err}", path.display())))?;
        let file = std::fs::File::from(fd);
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    /// Appends one timestamped line. Never panics or propagates a write
    /// failure — a failed log write must not take down the daemon it is
    /// trying to describe; it is silently dropped (the honest-degraded law
    /// applies to external services, not to this best-effort diagnostic
    /// channel).
    fn log(&self, message: &str) {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis());
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = writeln!(file, "[{millis}] {message}");
        let _ = file.flush();
    }
}

/// A running daemon: the accept loop plus (optionally) the probe loop, both
/// stoppable via [`DaemonHandle::shutdown`] or a delivered `SIGTERM`/
/// `SIGINT`.
///
/// Deliberately does not derive `Debug`: [`ApiState`] (owned by the T2.3
/// fiber, out of this task's file lease) does not implement it either, and
/// this type has no need to be printed — tests that need to assert a
/// [`bind_and_serve`] failure match on the `Err` variant directly rather
/// than calling `Result::expect_err`/`unwrap_err` (both require `T: Debug`).
pub struct DaemonHandle {
    socket_path: PathBuf,
    log_path: PathBuf,
    pidfile_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    sigterm_id: Option<SigId>,
    sigint_id: Option<SigId>,
    accept_thread: Option<JoinHandle<()>>,
    probe_thread: Option<JoinHandle<()>>,
    observe_plane: Option<crate::observe::ObservePlaneHandle>,
    hub: TopicHub,
    state: Arc<ApiState>,
    connections_served: Arc<AtomicU64>,
    active_connections: Arc<AtomicUsize>,
}

impl DaemonHandle {
    /// Returns the UDS socket path this handle is serving.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns the file every lifecycle line has been logged to.
    #[must_use]
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Returns the PID file path this handle writes at bind time and
    /// removes at shutdown (see [`pidfile_path`]).
    #[must_use]
    pub fn pidfile_path(&self) -> &Path {
        &self.pidfile_path
    }

    /// Returns a handle to the shared topic hub this runtime serves against
    /// — the same state a connected client observes indirectly through the
    /// socket, exposed directly for tests/diagnostics.
    #[must_use]
    pub fn hub(&self) -> &TopicHub {
        &self.hub
    }

    /// Returns a handle to the shared Socket API v1 state.
    #[must_use]
    pub fn api_state(&self) -> &ApiState {
        &self.state
    }

    /// Returns the number of connections accepted so far.
    #[must_use]
    pub fn connections_served(&self) -> u64 {
        self.connections_served.load(Ordering::SeqCst)
    }

    /// Returns the number of control-connection workers currently active.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::SeqCst)
    }

    /// Returns `true` once a shutdown has been requested — explicitly via
    /// [`DaemonHandle::request_shutdown`], or by a delivered `SIGTERM`/
    /// `SIGINT` — regardless of whether the accept loop has finished
    /// unwinding yet.
    #[must_use]
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Requests a graceful shutdown without blocking for it to complete —
    /// the exact same flag a delivered `SIGTERM`/`SIGINT` would set.
    pub fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Consumes the handle: requests shutdown (idempotent if a signal
    /// already requested one), joins the accept loop and the probe loop (if
    /// one was running), unregisters the `SIGTERM`/`SIGINT` handlers this
    /// instance installed, and unlinks the socket file and the PID file.
    ///
    /// After this returns, [`crate::degrade::probe_daemon_presence`] against
    /// the same path reports [`crate::degrade::DaemonPresence::Absent`], not
    /// `Stale` — a clean shutdown never leaves a dead socket node (or a
    /// pointing-nowhere PID file) behind for the next process to trip over.
    pub fn shutdown(mut self) {
        self.request_shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.probe_thread.take() {
            let _ = handle.join();
        }
        // OBS-LIFE-003: the plane stops LAST among the workers so emits
        // from draining connection workers are still captured; its stop()
        // performs the final bounded flush + snapshot + socket unlink.
        if let Some(plane) = self.observe_plane.take() {
            plane.stop();
        }
        if let Some(id) = self.sigterm_id.take() {
            let _ = signal_hook::low_level::unregister(id);
        }
        if let Some(id) = self.sigint_id.take() {
            let _ = signal_hook::low_level::unregister(id);
        }
        let _ = std::fs::remove_file(&self.socket_path);
        let _ = std::fs::remove_file(&self.pidfile_path);
    }
}

/// Binds `lattice.sock` (via [`crate::socket::bind_secure`]) and starts
/// serving: the accept loop dispatches every connection through
/// [`crate::api::dispatch`] over a fresh [`crate::hub::TopicHub`]/
/// [`ApiState`] pair, `SIGTERM`/`SIGINT` are wired to request a graceful
/// shutdown, and — unless `cfg.probe_interval` is `None` — a background
/// sweep against the real [`TcpTransport`] republishes [`FLEET_VITALS_TOPIC`]
/// on that cadence.
///
/// # Errors
///
/// Returns [`RuntimeError::Socket`] if binding the socket fails (including
/// the umask/temp-dir-refusal law `bind_secure` already enforces — this
/// function adds no additional socket-path policy of its own),
/// [`RuntimeError::Log`] if the log file cannot be opened, or
/// [`RuntimeError::Signal`] if installing either signal handler fails.
pub fn bind_and_serve(cfg: &DaemonConfig) -> Result<DaemonHandle, RuntimeError> {
    let logger = Arc::new(FileLogger::open(&cfg.log_path)?);
    logger.log("lattice-daemon starting");

    let socket_path = cfg.socket_path();
    let listener = socket::bind_secure(&socket_path)?;
    listener
        .set_nonblocking(true)
        .map_err(|err| RuntimeError::Socket(SocketError::Io(err.to_string())))?;
    logger.log(&format!("bound socket at {}", socket_path.display()));

    // Best-effort: a PID file is a convenience for `lattice daemon stop`
    // (T2.d), not load-bearing for this process's own correctness, so a
    // write failure here is logged, never fatal.
    let pidfile_path = pidfile_path(&cfg.socket_dir);
    let pid_write = crate::persist::fdio::pin_directory(&cfg.socket_dir, false)
        .and_then(|dir_fd| {
            crate::persist::fdio::write_exclusive(
                &dir_fd,
                PID_FILE_NAME,
                &pidfile_path,
                std::process::id().to_string().as_bytes(),
            )
        });
    match pid_write {
        Ok(()) => logger.log(&format!("wrote pidfile at {}", pidfile_path.display())),
        Err(err) => logger.log(&format!("failed to write pidfile: {err:?}")),
    }

    // OBS Wave 7 staged enablement: fail-closed — if the operator asked
    // for observation and the plane cannot come up, startup FAILS rather
    // than silently running without it.
    let observe_plane = match &cfg.observe {
        None => None,
        Some(observe_cfg) => {
            let plane = crate::observe::ObservePlaneHandle::start(observe_cfg)
                .map_err(|err| RuntimeError::Observe(err.to_string()))?;
            logger.log(&format!("observe plane up at {}", plane.socket_path().display()));
            Some(plane)
        }
    };
    let hub = match &observe_plane {
        Some(plane) => TopicHub::new().with_observation(plane.p1_taps()),
        None => TopicHub::new(),
    };
    let mut state = ApiState::with_bay_authority(cfg.bay_authority.clone());
    if let Some(plane) = &observe_plane {
        state = state.with_observation(&plane.p3_taps());
    }
    let state = Arc::new(state);
    let dispatch_taps = observe_plane.as_ref().map(crate::observe::ObservePlaneHandle::p2_taps);
    let shutdown = Arc::new(AtomicBool::new(false));

    let sigterm_id = signal_flag::register(SIGTERM, Arc::clone(&shutdown))
        .map_err(|err| RuntimeError::Signal(format!("SIGTERM: {err}")))?;
    let sigint_id = signal_flag::register(SIGINT, Arc::clone(&shutdown))
        .map_err(|err| RuntimeError::Signal(format!("SIGINT: {err}")))?;

    let connections_served = Arc::new(AtomicU64::new(0));
    let active_connections = Arc::new(AtomicUsize::new(0));

    let accept_thread = spawn_accept_loop(
        listener,
        Arc::clone(&shutdown),
        hub.clone(),
        Arc::clone(&state),
        Arc::clone(&logger),
        Arc::clone(&connections_served),
        Arc::clone(&active_connections),
        cfg.accept_poll_interval,
        dispatch_taps,
    );

    let probe_thread = cfg.probe_interval.map(|interval| {
        spawn_probe_loop(TcpTransport, hub.clone(), Arc::clone(&shutdown), Arc::clone(&logger), interval)
    });

    logger.log("lattice-daemon ready");

    Ok(DaemonHandle {
        socket_path,
        log_path: cfg.log_path.clone(),
        pidfile_path,
        shutdown,
        sigterm_id: Some(sigterm_id),
        sigint_id: Some(sigint_id),
        accept_thread: Some(accept_thread),
        probe_thread,
        observe_plane,
        hub,
        state,
        connections_served,
        active_connections,
    })
}

struct ActiveConnectionGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Spawns the accept loop thread: polls `listener` (already set
/// non-blocking by the caller) until `shutdown` is observed, dispatching
/// each accepted connection to its own short-lived worker thread via
/// [`crate::socket::serve_connection`]/[`crate::api::dispatch`].
#[allow(clippy::too_many_arguments)]
fn spawn_accept_loop(
    listener: UnixListener,
    shutdown: Arc<AtomicBool>,
    hub: TopicHub,
    state: Arc<ApiState>,
    logger: Arc<FileLogger>,
    connections_served: Arc<AtomicU64>,
    active_connections: Arc<AtomicUsize>,
    poll_interval: Duration,
    dispatch_taps: Option<ll_observe::P2Taps>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, _addr)) => {
                    connections_served.fetch_add(1, Ordering::SeqCst);
                    let previously_active = active_connections.fetch_add(1, Ordering::SeqCst);
                    if previously_active >= MAX_ACTIVE_CONNECTIONS {
                        active_connections.fetch_sub(1, Ordering::SeqCst);
                        logger.log("connection refused: active connection limit reached");
                        continue;
                    }
                    let connection_hub = hub.clone();
                    let connection_state = Arc::clone(&state);
                    let connection_logger = Arc::clone(&logger);
                    let connection_taps = dispatch_taps.clone();
                    let connection_active = Arc::clone(&active_connections);
                    let spawn_result = thread::Builder::new().name("lattice-connection".to_string()).spawn(move || {
                        let _active_guard = ActiveConnectionGuard(connection_active);
                        let outcome = socket::serve_authenticated_connection(stream, |peer_actor, envelope| {
                            api::dispatch_peer_authenticated(
                                &connection_hub,
                                &connection_state,
                                envelope,
                                peer_actor,
                                connection_taps.as_ref(),
                            )
                        });
                        if let Err(err) = outcome {
                            connection_logger.log(&format!("connection error: {err}"));
                        }
                    });
                    if let Err(err) = spawn_result {
                        active_connections.fetch_sub(1, Ordering::SeqCst);
                        logger.log(&format!("connection worker spawn failed: {err}"));
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(poll_interval);
                }
                Err(err) => {
                    logger.log(&format!("accept error: {err}"));
                    thread::sleep(poll_interval);
                }
            }
        }
        logger.log("accept loop stopped");
    })
}

/// Spawns the probe loop thread: sweeps [`SERVICE_PROFILES`] through
/// `transport` every `interval`, republishing [`FLEET_VITALS_TOPIC`] with
/// the honest-degraded aggregate, until `shutdown` is observed. Generic
/// over [`Transport`] so this module's tests can supply an in-memory fake
/// instead of the real network-touching [`TcpTransport`] `bind_and_serve`
/// always uses in production.
fn spawn_probe_loop<T>(
    transport: T,
    hub: TopicHub,
    shutdown: Arc<AtomicBool>,
    logger: Arc<FileLogger>,
    interval: Duration,
) -> JoinHandle<()>
where
    T: Transport + Send + Sync + 'static,
{
    thread::spawn(move || {
        loop {
            if shutdown.load(Ordering::SeqCst) {
                break;
            }
            let outcomes: Vec<ProbeOutcome> = SERVICE_PROFILES
                .iter()
                .map(|profile| probes::probe_service(&transport, profile, PROBE_TIMEOUT))
                .collect();
            let payload = probe_outcomes_to_payload(&outcomes);
            let state = aggregate_frame_state(&outcomes);
            if let Err(err) = hub.publish(FLEET_VITALS_TOPIC, state, payload) {
                logger.log(&format!("fleet_vitals publish failed: {err}"));
            }
            sleep_honoring_shutdown(&shutdown, interval);
        }
        logger.log("probe loop stopped");
    })
}

/// Sleeps for `total`, but in small [`SHUTDOWN_POLL_CHUNK`] increments,
/// returning early the moment `shutdown` is observed — so the probe loop
/// reacts to a shutdown request promptly even when `total` (the configured
/// probe interval) is much longer than one poll chunk.
fn sleep_honoring_shutdown(shutdown: &AtomicBool, total: Duration) {
    let mut remaining = total;
    while remaining > Duration::ZERO {
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        let step = remaining.min(SHUTDOWN_POLL_CHUNK);
        thread::sleep(step);
        remaining -= step;
    }
}

/// Builds the `fleet_vitals` topic payload from one probe sweep: an array
/// of per-service rows, each carrying the honest-degraded classification —
/// never a fabricated healthy row for a service that did not answer.
fn probe_outcomes_to_payload(outcomes: &[ProbeOutcome]) -> Value {
    let rows: Vec<Value> = outcomes
        .iter()
        .map(|outcome| {
            serde_json::json!({
                "service": outcome.service,
                "state": outcome.state.wire_name(),
                "message": outcome.message,
                "latency_ms": outcome.latency_ms,
            })
        })
        .collect();
    serde_json::json!({ "services": rows })
}

/// Aggregates one sweep's per-service outcomes into the single
/// [`FrameState`] the `fleet_vitals` frame is published under: any service
/// reporting [`ServiceState::Down`] makes the whole frame `Down`; failing
/// that, any [`ServiceState::Degraded`] makes it `Degraded`; only a sweep
/// where every service reported [`ServiceState::Healthy`] renders `Live`.
fn aggregate_frame_state(outcomes: &[ProbeOutcome]) -> FrameState {
    if outcomes.iter().any(|outcome| outcome.state == ServiceState::Down) {
        FrameState::Down
    } else if outcomes.iter().any(|outcome| outcome.state == ServiceState::Degraded) {
        FrameState::Degraded
    } else {
        FrameState::Live
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use ll_protocol::{Envelope, MessageId};
    use serde_json::json;

    use super::{
        aggregate_frame_state, bind_and_serve, probe_outcomes_to_payload, sleep_honoring_shutdown,
        spawn_probe_loop, DaemonConfig, FileLogger, RuntimeError, DEFAULT_ACCEPT_POLL_INTERVAL,
        DEFAULT_PROBE_INTERVAL, SHUTDOWN_POLL_CHUNK,
    };
    use crate::degrade::{probe_daemon_presence, DaemonPresence};
    use crate::hub::TopicHub;
    use crate::probes::{HttpResponse, ProbeError, ProbeOutcome, ServiceState, Transport};
    use crate::topics::FrameState;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Every test gets its own socket/log directory so parallel `cargo
    /// test` runs never collide on the same socket path (the same idiom
    /// `socket.rs`/`client.rs`/`degrade.rs` already establish).
    fn unique_test_dir() -> PathBuf {
        let counter = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-daemon-runtime-test-{}-{}",
            std::process::id(),
            counter
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    /// A config with the probe loop disabled and a short accept-poll
    /// interval, so every test using it stays hermetic (never touches a
    /// live network) and fast (shutdown honored quickly).
    fn test_config() -> (PathBuf, DaemonConfig) {
        let dir = unique_test_dir();
        let mut cfg = DaemonConfig::without_probes(dir.clone(), dir.join("lattice-daemon.log"));
        cfg.accept_poll_interval = Duration::from_millis(5);
        (dir, cfg)
    }

    /// Polls `condition` until it is `true` or `timeout` elapses (never
    /// panics on timeout by itself — callers assert the condition
    /// afterward so a timeout produces a normal, informative test failure
    /// rather than a bespoke panic message).
    fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
        let start = Instant::now();
        while !condition() && start.elapsed() < timeout {
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn call_loom_list(socket_path: &std::path::Path) -> ll_protocol::Response {
        let mut stream = UnixStream::connect(socket_path).expect("client connects");
        let envelope = Envelope::new(MessageId::Number(1), "loom.list", json!(null)).expect("valid envelope");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        stream.write_all(line.as_bytes()).expect("write request");
        stream.shutdown(std::net::Shutdown::Write).expect("shutdown write half");
        let mut reader = BufReader::new(stream);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        serde_json::from_str(response_line.trim()).expect("valid response")
    }

    fn sample_outcome(service: &'static str, state: ServiceState) -> ProbeOutcome {
        ProbeOutcome {
            service,
            state,
            message: None,
            latency_ms: Some(1),
        }
    }

    /// An in-memory [`Transport`] fixture: never opens a real socket.
    /// Classifies every profile as [`ServiceState::Healthy`] except the
    /// ports listed in `down_ports`, which report a connect failure
    /// instead — lets [`spawn_probe_loop`]'s scheduling/aggregation/publish
    /// behavior be tested end-to-end without ever reaching a real habitat
    /// service port (the `probes.rs` module's own tests establish the same
    /// discipline with an ephemeral-fixture-server pattern; a pure fake is
    /// sufficient here because this module only cares about a `Transport`'s
    /// classification outcome, never its wire protocol).
    #[derive(Debug, Clone, Default)]
    struct FakeTransport {
        down_ports: Vec<u16>,
    }

    impl Transport for FakeTransport {
        fn get(&self, _host: &str, port: u16, _path: &str, _timeout: Duration) -> Result<HttpResponse, ProbeError> {
            if self.down_ports.contains(&port) {
                return Err(ProbeError::Connect("fake: connection refused".to_owned()));
            }
            // Every `SERVICE_PROFILES` entry now declares `HealthFormat::Json`
            // — including Reasoning Memory (port 8130), whose /health endpoint
            // is a JSON object with an explicit status field even though its
            // read/write records are TSV (see the profile's own comment). A
            // healthy fake response is therefore JSON for EVERY port; a fresh
            // sweep (absent an explicit `down_ports` entry) aggregates `Live`.
            // (The obsolete port-8130 → TSV special-case here modelled the old
            // `HealthFormat::Tsv` profile and, once that profile flipped to
            // JSON, made `classify_json` reject the TSV body and mis-render the
            // fleet frame `Degraded`.)
            Ok(HttpResponse {
                status: 200,
                body: r#"{"status":"healthy"}"#.to_owned(),
            })
        }
    }

    fn test_logger(dir: &std::path::Path) -> std::sync::Arc<FileLogger> {
        std::sync::Arc::new(FileLogger::open(&dir.join("probe-loop.log")).expect("opens logger"))
    }

    // ── DaemonConfig ────────────────────────────────────────────────────

    #[test]
    fn new_config_carries_production_defaults() {
        let dir = unique_test_dir();
        let cfg = DaemonConfig::new(dir.clone(), dir.join("d.log"));
        assert_eq!(cfg.accept_poll_interval, DEFAULT_ACCEPT_POLL_INTERVAL);
        assert_eq!(cfg.probe_interval, Some(DEFAULT_PROBE_INTERVAL));
    }

    #[test]
    fn without_probes_disables_the_probe_loop() {
        let dir = unique_test_dir();
        let cfg = DaemonConfig::without_probes(dir.clone(), dir.join("d.log"));
        assert_eq!(cfg.probe_interval, None);
    }

    #[test]
    fn without_probes_keeps_the_default_accept_poll_interval() {
        let dir = unique_test_dir();
        let cfg = DaemonConfig::without_probes(dir.clone(), dir.join("d.log"));
        assert_eq!(cfg.accept_poll_interval, DEFAULT_ACCEPT_POLL_INTERVAL);
    }

    #[test]
    fn socket_path_joins_the_canonical_file_name() {
        let dir = PathBuf::from("/run/user/1000");
        let cfg = DaemonConfig::new(dir.clone(), dir.join("d.log"));
        assert_eq!(cfg.socket_path(), dir.join("lattice.sock"));
    }

    #[test]
    fn config_is_cloneable() {
        let dir = unique_test_dir();
        let cfg = DaemonConfig::new(dir.clone(), dir.join("d.log"));
        let cloned = cfg.clone();
        assert_eq!(cloned.socket_dir, cfg.socket_dir);
        assert_eq!(cloned.log_path, cfg.log_path);
    }

    // ── bind_and_serve: socket setup ────────────────────────────────────

    #[test]
    fn bind_and_serve_creates_the_socket_file() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(handle.socket_path().exists());
        handle.shutdown();
    }

    #[test]
    fn bind_and_serve_sets_socket_mode_0600() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let mode = std::fs::metadata(handle.socket_path())
            .expect("stat socket")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        handle.shutdown();
    }

    #[test]
    fn bind_and_serve_tightens_the_parent_dir_to_0700() {
        let (dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let mode = std::fs::metadata(&dir).expect("stat parent").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        handle.shutdown();
    }

    #[test]
    fn bind_and_serve_reports_the_configured_socket_path() {
        let (_dir, cfg) = test_config();
        let expected = cfg.socket_path();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert_eq!(handle.socket_path(), expected);
        handle.shutdown();
    }

    #[test]
    fn bind_and_serve_over_a_stale_socket_succeeds() {
        let (_dir, cfg) = test_config();
        let first = bind_and_serve(&cfg).expect("first bind");
        first.shutdown();
        let second = bind_and_serve(&cfg).expect("re-bind over the now-unlinked socket");
        assert!(second.socket_path().exists());
        second.shutdown();
    }

    #[test]
    fn bind_and_serve_refuses_a_path_occupied_by_a_regular_file() {
        let (dir, cfg) = test_config();
        std::fs::write(cfg.socket_path(), b"occupied").expect("write blocking file");
        // `DaemonHandle` (the `Ok` type) does not implement `Debug` (see its
        // own docs), so a plain `match` stands in for
        // `Result::expect_err`/`unwrap_err`.
        match bind_and_serve(&cfg) {
            Err(err) => assert!(matches!(err, RuntimeError::Socket(_))),
            Ok(_handle) => panic!("must refuse a path occupied by a regular file"),
        }
        // and the blocking file itself is left untouched:
        assert!(dir.join("lattice.sock").exists());
    }

    // ── bind_and_serve: log file setup ──────────────────────────────────

    #[test]
    fn bind_and_serve_creates_the_log_file() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(handle.log_path().exists());
        handle.shutdown();
    }

    #[test]
    fn bind_and_serve_reports_the_configured_log_path() {
        let (_dir, cfg) = test_config();
        let expected = cfg.log_path.clone();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert_eq!(handle.log_path(), expected.as_path());
        handle.shutdown();
    }

    #[test]
    fn log_file_contains_a_starting_line() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let contents = std::fs::read_to_string(handle.log_path()).expect("read log");
        assert!(contents.contains("lattice-daemon starting"));
        handle.shutdown();
    }

    #[test]
    fn log_file_contains_a_bound_socket_line_with_the_path() {
        let (_dir, cfg) = test_config();
        let socket_path = cfg.socket_path();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let contents = std::fs::read_to_string(handle.log_path()).expect("read log");
        assert!(contents.contains(&socket_path.display().to_string()));
        handle.shutdown();
    }

    #[test]
    fn log_file_contains_a_ready_line() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let contents = std::fs::read_to_string(handle.log_path()).expect("read log");
        assert!(contents.contains("lattice-daemon ready"));
        handle.shutdown();
    }

    #[test]
    fn log_lines_are_timestamp_prefixed() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let contents = std::fs::read_to_string(handle.log_path()).expect("read log");
        let first_line = contents.lines().next().expect("at least one line");
        assert!(first_line.starts_with('['), "expected a '[<millis>]' prefix, got: {first_line}");
        assert!(first_line.contains(']'));
    }

    #[test]
    fn bind_and_serve_creates_a_missing_log_parent_directory() {
        let dir = unique_test_dir();
        let nested_log = dir.join("nested").join("logs").join("lattice-daemon.log");
        let mut cfg = DaemonConfig::without_probes(dir, nested_log.clone());
        cfg.accept_poll_interval = Duration::from_millis(5);
        let handle = bind_and_serve(&cfg).expect("creates missing parent + binds");
        assert!(nested_log.exists());
        handle.shutdown();
    }

    // ── DaemonHandle: state accessors ───────────────────────────────────

    #[test]
    fn connections_served_starts_at_zero() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert_eq!(handle.connections_served(), 0);
        handle.shutdown();
    }

    #[test]
    fn is_shutdown_requested_starts_false() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(!handle.is_shutdown_requested());
        handle.shutdown();
    }

    #[test]
    fn request_shutdown_flips_is_shutdown_requested() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        handle.request_shutdown();
        assert!(handle.is_shutdown_requested());
        handle.shutdown();
    }

    #[test]
    fn hub_starts_with_no_known_topics() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(handle.hub().known_topics().is_empty());
        handle.shutdown();
    }

    #[test]
    fn api_state_starts_with_no_looms_or_bays() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert_eq!(handle.api_state().loom_count(), 0);
        assert_eq!(handle.api_state().bay_count(), 0);
        handle.shutdown();
    }

    // ── the accept loop, over a real socket connection ──────────────────

    #[test]
    fn accept_loop_serves_a_real_client_connection() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let response = call_loom_list(handle.socket_path());
        assert!(response.is_success());
        handle.shutdown();
    }

    #[test]
    fn accept_loop_increments_connections_served() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let _ = call_loom_list(handle.socket_path());
        wait_until(Duration::from_secs(1), || handle.connections_served() >= 1);
        assert!(handle.connections_served() >= 1);
        handle.shutdown();
    }

    #[test]
    fn accept_loop_serves_multiple_sequential_connections() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        for _ in 0..5 {
            let response = call_loom_list(handle.socket_path());
            assert!(response.is_success());
        }
        wait_until(Duration::from_secs(1), || handle.connections_served() >= 5);
        assert!(handle.connections_served() >= 5);
        handle.shutdown();
    }

    #[test]
    fn accept_loop_reflects_state_shared_with_the_handles_api_state() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let contract_json = json!({
            "schema": "habitat.loom_contract.v1",
            "schema_version": "1.1.0",
            "contract_version": "0.1.0",
            "identity": {
                "loom_id": "loom-runtime-test",
                "loom_type": "sequential_stage",
                "campaign": "ll-genesis",
                "owner": "tester",
            },
            "genome_hash": "a".repeat(64),
            "capability_floor": "t1",
            "proof_floor": "p2_behavioral",
            "envelope": "local_write",
            "mutable_surfaces": [],
            "tools": [],
        })
        .to_string();
        let mut stream = UnixStream::connect(handle.socket_path()).expect("connects");
        let envelope = Envelope::new(
            MessageId::Number(1),
            ll_protocol::METHOD_LOOM_CREATE,
            json!({"contract_json": contract_json}),
        )
        .expect("valid envelope");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        stream.write_all(line.as_bytes()).expect("write request");
        stream.shutdown(std::net::Shutdown::Write).expect("shutdown write half");
        let mut reader = BufReader::new(stream);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: ll_protocol::Response = serde_json::from_str(response_line.trim()).expect("valid response");
        assert!(response.is_success());
        // the SAME ApiState the socket connection mutated is visible
        // through the handle directly — proving the accept loop's worker
        // threads and DaemonHandle::api_state() share one instance, not a
        // per-connection copy.
        wait_until(Duration::from_secs(1), || handle.api_state().loom_count() == 1);
        assert_eq!(handle.api_state().loom_count(), 1);
        handle.shutdown();
    }

    #[test]
    fn accept_loop_returns_method_not_found_for_an_unwired_method() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let mut stream = UnixStream::connect(handle.socket_path()).expect("connects");
        let envelope = Envelope::new(MessageId::Number(1), "daemon.status", json!(null)).expect("valid");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        stream.write_all(line.as_bytes()).expect("write request");
        stream.shutdown(std::net::Shutdown::Write).expect("shutdown write half");
        let mut reader = BufReader::new(stream);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: ll_protocol::Response = serde_json::from_str(response_line.trim()).expect("valid response");
        assert!(response.is_failure());
        handle.shutdown();
    }

    // ── shutdown: socket unlink + presence probing ──────────────────────

    #[test]
    fn shutdown_unlinks_the_socket_file() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let socket_path = handle.socket_path().to_path_buf();
        handle.shutdown();
        assert!(!socket_path.exists());
    }

    // ── pidfile: written at bind, removed at shutdown ───────────────────

    #[test]
    fn bind_and_serve_writes_a_pidfile() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(handle.pidfile_path().exists());
        handle.shutdown();
    }

    #[test]
    fn pidfile_path_joins_the_canonical_file_name() {
        let dir = PathBuf::from("/run/user/1000");
        assert_eq!(super::pidfile_path(&dir), dir.join("lattice-daemon.pid"));
    }

    #[test]
    fn pid_file_name_constant_is_stable() {
        assert_eq!(super::PID_FILE_NAME, "lattice-daemon.pid");
    }

    #[test]
    fn pidfile_contains_this_processs_own_pid() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let contents = std::fs::read_to_string(handle.pidfile_path()).expect("read pidfile");
        let pid: u32 = contents.trim().parse().expect("pidfile contains a valid pid");
        assert_eq!(pid, std::process::id());
        handle.shutdown();
    }

    #[test]
    fn pidfile_path_matches_the_configured_socket_dir() {
        let (dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert_eq!(handle.pidfile_path(), super::pidfile_path(&dir));
        handle.shutdown();
    }

    #[test]
    fn shutdown_removes_the_pidfile() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let pidfile_path = handle.pidfile_path().to_path_buf();
        handle.shutdown();
        assert!(!pidfile_path.exists());
    }

    #[test]
    fn a_rebind_after_clean_shutdown_writes_a_fresh_pidfile() {
        let (_dir, cfg) = test_config();
        let first = bind_and_serve(&cfg).expect("first bind");
        first.shutdown();
        let second = bind_and_serve(&cfg).expect("rebinds");
        assert!(second.pidfile_path().exists());
        second.shutdown();
    }

    #[test]
    fn shutdown_makes_daemon_presence_report_absent_not_stale() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let socket_path = handle.socket_path().to_path_buf();
        handle.shutdown();
        assert_eq!(probe_daemon_presence(&socket_path), DaemonPresence::Absent);
    }

    #[test]
    fn presence_before_shutdown_is_listening() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert_eq!(probe_daemon_presence(handle.socket_path()), DaemonPresence::Listening);
        handle.shutdown();
    }

    #[test]
    fn request_shutdown_then_shutdown_stops_the_accept_loop() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        handle.request_shutdown();
        // give the accept loop a poll cycle to observe the flag and exit
        // before we assert the connection is refused.
        thread::sleep(Duration::from_millis(50));
        let socket_path = handle.socket_path().to_path_buf();
        handle.shutdown();
        assert!(UnixStream::connect(&socket_path).is_err());
    }

    #[test]
    fn a_client_still_connected_when_shutdown_is_requested_does_not_hang_the_process() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        // Open a connection but never write/read anything on it; the
        // shutdown sequence must not depend on this connection ever
        // closing.
        let _lingering = UnixStream::connect(handle.socket_path()).expect("connects");
        handle.shutdown();
    }

    #[test]
    fn shutdown_can_be_called_immediately_after_bind_with_no_connections() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        handle.shutdown();
    }

    #[test]
    fn two_daemons_in_different_directories_do_not_interfere() {
        let (_dir_a, cfg_a) = test_config();
        let (_dir_b, cfg_b) = test_config();
        let handle_a = bind_and_serve(&cfg_a).expect("binds a");
        let handle_b = bind_and_serve(&cfg_b).expect("binds b");
        assert_ne!(handle_a.socket_path(), handle_b.socket_path());
        let response_a = call_loom_list(handle_a.socket_path());
        assert!(response_a.is_success());
        let socket_path_b = handle_b.socket_path().to_path_buf();
        handle_a.shutdown();
        // b is untouched by a's shutdown: its socket still answers.
        assert!(socket_path_b.exists());
        let response_b = call_loom_list(&socket_path_b);
        assert!(response_b.is_success());
        handle_b.shutdown();
    }

    // ── probe sweep helpers (pure functions, no network) ────────────────

    #[test]
    fn aggregate_frame_state_is_live_when_every_service_is_healthy() {
        let outcomes = vec![
            sample_outcome("a", ServiceState::Healthy),
            sample_outcome("b", ServiceState::Healthy),
        ];
        assert_eq!(aggregate_frame_state(&outcomes), FrameState::Live);
    }

    #[test]
    fn aggregate_frame_state_is_degraded_when_one_service_is_degraded() {
        let outcomes = vec![
            sample_outcome("a", ServiceState::Healthy),
            sample_outcome("b", ServiceState::Degraded),
        ];
        assert_eq!(aggregate_frame_state(&outcomes), FrameState::Degraded);
    }

    #[test]
    fn aggregate_frame_state_is_down_when_one_service_is_down() {
        let outcomes = vec![
            sample_outcome("a", ServiceState::Healthy),
            sample_outcome("b", ServiceState::Down),
        ];
        assert_eq!(aggregate_frame_state(&outcomes), FrameState::Down);
    }

    #[test]
    fn aggregate_frame_state_prefers_down_over_degraded() {
        let outcomes = vec![
            sample_outcome("a", ServiceState::Degraded),
            sample_outcome("b", ServiceState::Down),
        ];
        assert_eq!(aggregate_frame_state(&outcomes), FrameState::Down);
    }

    #[test]
    fn aggregate_frame_state_of_an_empty_sweep_is_live() {
        // vacuous truth: no service reported down or degraded because no
        // service was probed at all. Pinned here so a future emptying of
        // SERVICE_PROFILES would be a visible, deliberate change, not a
        // silent behavior shift.
        assert_eq!(aggregate_frame_state(&[]), FrameState::Live);
    }

    #[test]
    fn probe_outcomes_to_payload_includes_every_service() {
        let outcomes = vec![
            sample_outcome("a", ServiceState::Healthy),
            sample_outcome("b", ServiceState::Down),
        ];
        let payload = probe_outcomes_to_payload(&outcomes);
        let services = payload["services"].as_array().expect("array");
        assert_eq!(services.len(), 2);
    }

    #[test]
    fn probe_outcomes_to_payload_encodes_the_state_wire_name() {
        let outcomes = vec![sample_outcome("svc", ServiceState::Degraded)];
        let payload = probe_outcomes_to_payload(&outcomes);
        assert_eq!(payload["services"][0]["state"], "degraded");
    }

    #[test]
    fn probe_outcomes_to_payload_carries_the_service_id() {
        let outcomes = vec![sample_outcome("maintenance-engine", ServiceState::Healthy)];
        let payload = probe_outcomes_to_payload(&outcomes);
        assert_eq!(payload["services"][0]["service"], "maintenance-engine");
    }

    #[test]
    fn probe_outcomes_to_payload_carries_latency_when_present() {
        let outcomes = vec![sample_outcome("svc", ServiceState::Healthy)];
        let payload = probe_outcomes_to_payload(&outcomes);
        assert_eq!(payload["services"][0]["latency_ms"], 1);
    }

    #[test]
    fn probe_outcomes_to_payload_carries_null_latency_when_absent() {
        let outcome = ProbeOutcome {
            service: "svc",
            state: ServiceState::Down,
            message: Some("connect refused".to_owned()),
            latency_ms: None,
        };
        let payload = probe_outcomes_to_payload(&[outcome]);
        assert_eq!(payload["services"][0]["latency_ms"], serde_json::Value::Null);
    }

    #[test]
    fn probe_outcomes_to_payload_carries_the_message() {
        let outcome = ProbeOutcome {
            service: "svc",
            state: ServiceState::Down,
            message: Some("connect refused".to_owned()),
            latency_ms: None,
        };
        let payload = probe_outcomes_to_payload(&[outcome]);
        assert_eq!(payload["services"][0]["message"], "connect refused");
    }

    #[test]
    fn probe_outcomes_to_payload_of_an_empty_sweep_is_an_empty_array() {
        let payload = probe_outcomes_to_payload(&[]);
        assert_eq!(payload["services"], serde_json::json!([]));
    }

    // ── the probe loop's scheduling/publish behavior, against a fake
    //    transport (never a real socket — see this module's docs) ───────

    #[test]
    fn probe_loop_is_not_spawned_when_probe_interval_is_none() {
        let (_dir, cfg) = test_config();
        assert_eq!(cfg.probe_interval, None);
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(handle.hub().latest("lattice://command/fleet_vitals").is_none());
        handle.shutdown();
    }

    #[test]
    fn probe_loop_publishes_fleet_vitals_against_a_fake_transport() {
        let dir = unique_test_dir();
        let hub = TopicHub::new();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let logger = test_logger(&dir);
        let handle = spawn_probe_loop(
            FakeTransport::default(),
            hub.clone(),
            std::sync::Arc::clone(&shutdown),
            logger,
            Duration::from_millis(20),
        );
        wait_until(Duration::from_secs(2), || {
            hub.latest("lattice://command/fleet_vitals").is_some()
        });
        let frame = hub
            .latest("lattice://command/fleet_vitals")
            .expect("probe loop published at least one sweep");
        assert!(frame.payload["services"].is_array());
        assert_eq!(frame.state, FrameState::Live);
        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("probe loop thread joins");
    }

    #[test]
    fn probe_loop_publishes_down_state_when_the_fake_transport_reports_a_down_port() {
        let dir = unique_test_dir();
        let hub = TopicHub::new();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let logger = test_logger(&dir);
        let transport = FakeTransport { down_ports: vec![8180] };
        let handle = spawn_probe_loop(
            transport,
            hub.clone(),
            std::sync::Arc::clone(&shutdown),
            logger,
            Duration::from_millis(20),
        );
        wait_until(Duration::from_secs(2), || {
            hub.latest("lattice://command/fleet_vitals").is_some()
        });
        let frame = hub.latest("lattice://command/fleet_vitals").expect("published");
        assert_eq!(frame.state, FrameState::Down);
        let rows = frame.payload["services"].as_array().expect("array");
        let maintenance_row = rows
            .iter()
            .find(|row| row["service"] == "maintenance-engine")
            .expect("maintenance-engine row present");
        assert_eq!(maintenance_row["state"], "down");
        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("probe loop thread joins");
    }

    #[test]
    fn probe_loop_sweeps_more_than_once_before_shutdown() {
        let dir = unique_test_dir();
        let hub = TopicHub::new();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let logger = test_logger(&dir);
        let handle = spawn_probe_loop(
            FakeTransport::default(),
            hub.clone(),
            std::sync::Arc::clone(&shutdown),
            logger,
            Duration::from_millis(10),
        );
        let first = wait_for_sequence_at_least(&hub, 1, Duration::from_secs(2));
        let second = wait_for_sequence_at_least(&hub, first + 1, Duration::from_secs(2));
        assert!(second > first, "expected a second, later-sequenced sweep");
        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("probe loop thread joins");
    }

    fn wait_for_sequence_at_least(hub: &TopicHub, minimum: u64, timeout: Duration) -> u64 {
        let start = Instant::now();
        loop {
            if let Some(frame) = hub.latest("lattice://command/fleet_vitals") {
                if frame.sequence >= minimum {
                    return frame.sequence;
                }
            }
            assert!(start.elapsed() < timeout, "timed out waiting for sequence >= {minimum}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn probe_loop_reacts_to_shutdown_within_one_chunk_even_with_a_long_interval() {
        let dir = unique_test_dir();
        let hub = TopicHub::new();
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let logger = test_logger(&dir);
        // A long probe interval: if shutdown were only checked once per
        // full interval, joining below would need to wait that long. The
        // sleep_honoring_shutdown chunking law means it does not.
        let handle = spawn_probe_loop(
            FakeTransport::default(),
            hub.clone(),
            std::sync::Arc::clone(&shutdown),
            logger,
            Duration::from_mins(1),
        );
        wait_until(Duration::from_secs(2), || {
            hub.latest("lattice://command/fleet_vitals").is_some()
        });
        let started = Instant::now();
        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("probe loop thread joins promptly");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "join should complete well within the 60s interval, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn probe_loop_never_sweeps_after_shutdown_is_already_set_before_spawn() {
        let dir = unique_test_dir();
        let hub = TopicHub::new();
        let shutdown = std::sync::Arc::new(AtomicBool::new(true));
        let logger = test_logger(&dir);
        let handle = spawn_probe_loop(
            FakeTransport::default(),
            hub.clone(),
            std::sync::Arc::clone(&shutdown),
            logger,
            Duration::from_millis(10),
        );
        handle.join().expect("loop exits immediately");
        assert!(hub.latest("lattice://command/fleet_vitals").is_none());
    }

    // ── FakeTransport itself ─────────────────────────────────────────────

    #[test]
    fn fake_transport_reports_healthy_json_for_a_default_json_profile() {
        let transport = FakeTransport::default();
        let response = transport.get("127.0.0.1", 8180, "/api/health", Duration::from_secs(1)).expect("ok");
        assert_eq!(response.status, 200);
        assert!(response.body.contains("healthy"));
    }

    #[test]
    fn fake_transport_reports_healthy_json_for_the_reasoning_memory_port() {
        // Reasoning Memory's /health endpoint is a JSON object (its
        // `SERVICE_PROFILES` entry declares `HealthFormat::Json`), even though
        // its data records are TSV — so the fake models it as healthy JSON,
        // exactly like every other profile. (Previously this asserted a TSV
        // body, modelling the obsolete `HealthFormat::Tsv` profile; once the
        // real profile flipped to JSON, that TSV fake made `classify_json`
        // reject the body and mis-render the fleet frame `Degraded`.)
        let transport = FakeTransport::default();
        let response = transport.get("127.0.0.1", 8130, "/health", Duration::from_secs(1)).expect("ok");
        assert_eq!(response.status, 200);
        assert!(response.body.contains("healthy"));
        assert!(!response.body.contains('\t'), "8130's /health is JSON now, not TSV");
    }

    #[test]
    fn fake_transport_reports_connect_error_for_a_down_port() {
        let transport = FakeTransport { down_ports: vec![8143] };
        let err = transport
            .get("127.0.0.1", 8143, "/health", Duration::from_secs(1))
            .expect_err("must fail");
        assert!(matches!(err, ProbeError::Connect(_)));
    }

    #[test]
    fn fake_transport_leaves_non_listed_ports_healthy() {
        let transport = FakeTransport { down_ports: vec![8143] };
        let response = transport.get("127.0.0.1", 8180, "/api/health", Duration::from_secs(1)).expect("ok");
        assert_eq!(response.status, 200);
    }

    // ── sleep_honoring_shutdown ──────────────────────────────────────────

    #[test]
    fn sleep_honoring_shutdown_sleeps_out_the_full_duration_when_never_signaled() {
        let flag = AtomicBool::new(false);
        let started = Instant::now();
        sleep_honoring_shutdown(&flag, Duration::from_millis(30));
        assert!(started.elapsed() >= Duration::from_millis(25));
    }

    #[test]
    fn sleep_honoring_shutdown_returns_immediately_when_already_signaled() {
        let flag = AtomicBool::new(true);
        let started = Instant::now();
        sleep_honoring_shutdown(&flag, Duration::from_secs(10));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn sleep_honoring_shutdown_of_zero_duration_returns_immediately() {
        let flag = AtomicBool::new(false);
        let started = Instant::now();
        sleep_honoring_shutdown(&flag, Duration::ZERO);
        assert!(started.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn sleep_honoring_shutdown_handles_a_duration_shorter_than_one_chunk() {
        let flag = AtomicBool::new(false);
        let started = Instant::now();
        sleep_honoring_shutdown(&flag, Duration::from_millis(2));
        assert!(started.elapsed() < SHUTDOWN_POLL_CHUNK * 2);
    }

    // ── RuntimeError shape ───────────────────────────────────────────────

    #[test]
    fn runtime_error_display_messages_are_stable_and_non_empty() {
        let variants = [
            RuntimeError::Socket(crate::socket::SocketError::Bind("x".to_owned())),
            RuntimeError::Log("x".to_owned()),
            RuntimeError::Signal("x".to_owned()),
        ];
        for variant in &variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn runtime_error_from_socket_error_wraps_it() {
        let err: RuntimeError = crate::socket::SocketError::NoRuntimeDir.into();
        assert!(matches!(err, RuntimeError::Socket(crate::socket::SocketError::NoRuntimeDir)));
    }

    #[test]
    fn runtime_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_err: &E) {}
        assert_error(&RuntimeError::Log("x".to_owned()));
    }

    #[test]
    fn bind_and_serve_error_display_mentions_socket_when_socket_fails() {
        let (_dir, cfg) = test_config();
        std::fs::write(cfg.socket_path(), b"occupied").expect("write blocking file");
        match bind_and_serve(&cfg) {
            Err(err) => assert!(err.to_string().contains("socket")),
            Ok(_handle) => panic!("must refuse a path occupied by a regular file"),
        }
    }

    // ── one real end-to-end SIGTERM proof, deliberately isolated ────────
    //
    // `cargo test`'s default harness runs tests in parallel *threads
    // within one process*; `raise(SIGTERM)` is process-wide, so it would
    // also flip the shutdown flag of every OTHER DaemonHandle alive in any
    // concurrently-running test at that instant (each `bind_and_serve`
    // call installs its own chained signal-hook action). That is a real
    // flakiness hazard, not a hypothetical one, so this is the ONLY test
    // in this crate that raises a genuine OS signal, and it is `#[ignore]`d
    // by default. Run it deliberately, alone, to verify the wiring itself:
    // `cargo test -p ll-daemon --lib runtime::tests::a_real_sigterm -- --ignored --test-threads=1`.
    #[test]
    #[ignore = "raises a real process-wide SIGTERM; run in isolation with --test-threads=1"]
    fn a_real_sigterm_flips_the_shutdown_flag() {
        let (_dir, cfg) = test_config();
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        assert!(!handle.is_shutdown_requested());
        signal_hook::low_level::raise(signal_hook::consts::signal::SIGTERM).expect("raise succeeds");
        wait_until(Duration::from_secs(1), || handle.is_shutdown_requested());
        assert!(handle.is_shutdown_requested());
        handle.shutdown();
    }

    // ── OBS Wave 7: staged enablement (default-off law + full plane) ──────

    #[test]
    fn observe_default_off_binds_no_observer_socket() {
        let (dir, cfg) = test_config();
        assert!(cfg.observe.is_none(), "default config carries NO observe plane");
        let handle = bind_and_serve(&cfg).expect("binds and serves");
        let observer_path = crate::observe::observe_socket_path(&dir);
        assert!(!observer_path.exists(), "default-off: the observer socket must not exist");
        handle.shutdown();
    }

    #[test]
    fn observe_enabled_full_plane_end_to_end() {
        let (dir, mut cfg) = test_config();
        let log_dir = dir.join("observe-logs");
        let mut observe_cfg = crate::observe::ObserveConfig::new(log_dir.clone(), dir.clone());
        observe_cfg.aggregate_interval = Duration::from_millis(20);
        cfg.observe = Some(observe_cfg);
        let handle = bind_and_serve(&cfg).expect("binds and serves with the plane");

        // The observer socket exists at 0600 alongside the control socket.
        let observer_path = crate::observe::observe_socket_path(&dir);
        assert!(observer_path.exists());
        let mode = std::fs::metadata(&observer_path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // The control plane serves normally through dispatch_observed.
        let mut stream = UnixStream::connect(handle.socket_path()).expect("control connects");
        let envelope = Envelope::new(MessageId::Number(1), ll_protocol::METHOD_LOOM_LIST, json!(null))
            .expect("valid envelope");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        stream.write_all(line.as_bytes()).expect("write request");
        stream.shutdown(std::net::Shutdown::Write).expect("half-close");
        let mut response_line = String::new();
        BufReader::new(stream).read_line(&mut response_line).expect("read response");
        let response: ll_protocol::Response =
            serde_json::from_str(response_line.trim()).expect("valid response");
        assert!(response.is_success(), "observation never changes control behavior");

        // Domain activity flows through the plane: publish → sink + metrics.
        for _ in 0..5 {
            let _ = handle.hub().publish(
                crate::topics::TOPIC_REGISTRY[0].name,
                crate::topics::FrameState::Live,
                json!(1),
            );
        }
        let sink_file = log_dir.join(crate::observe::ACTIVE_FILE_NAME);
        wait_until(Duration::from_secs(3), || {
            std::fs::metadata(&sink_file).is_ok_and(|meta| meta.len() > 0)
        });
        let sink_len = std::fs::metadata(&sink_file).map_or(0, |meta| meta.len());
        assert!(sink_len > 0, "domain publishes must reach the JSONL sink");

        // The observer socket answers observe.metrics with a live snapshot.
        let mut observer = UnixStream::connect(&observer_path).expect("observer connects");
        observer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("client deadline");
        observer.write_all(b"{\"method\":\"observe.metrics\"}\n").expect("ask metrics");
        let mut metrics_line = String::new();
        BufReader::new(&mut observer).read_line(&mut metrics_line).expect("read metrics");
        let metrics: serde_json::Value = serde_json::from_str(metrics_line.trim()).expect("parses");
        assert_eq!(metrics["schema"], "lattice.observe.v1");
        assert_eq!(metrics["ok"], true);
        assert!(metrics["result"]["generation"].as_u64().unwrap_or(0) >= 1);
        assert!(
            metrics["result"]["records_total"].as_object().is_some_and(|map| !map.is_empty()),
            "published frames must be folded into the snapshot"
        );
        drop(observer);

        // Clean shutdown: observer socket unlinked, sink file retained.
        handle.shutdown();
        assert!(!observer_path.exists(), "OBS-UDS-012: shutdown removes the observer socket");
        assert!(sink_file.exists(), "the structured log survives shutdown");
    }

    #[test]
    fn observe_enabled_fails_closed_when_the_log_dir_is_hostile() {
        let (dir, mut cfg) = test_config();
        // A symlink squatting where the log dir should be: the sink's
        // fd-relative pin refuses it, and enablement must FAIL the whole
        // startup rather than run without the requested observation.
        let decoy = dir.join("decoy");
        std::fs::create_dir_all(&decoy).expect("decoy");
        let log_dir = dir.join("observe-logs");
        std::os::unix::fs::symlink(&decoy, &log_dir).expect("squat");
        cfg.observe = Some(crate::observe::ObserveConfig::new(log_dir, dir));
        match bind_and_serve(&cfg) {
            Ok(handle) => {
                handle.shutdown();
                panic!("enablement must be fail-closed on a hostile log dir");
            }
            Err(err) => assert!(matches!(err, RuntimeError::Observe(_))),
        }
    }
}
