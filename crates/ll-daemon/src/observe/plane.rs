//! OBS Wave 7 staged enablement: the assembled observability plane —
//! bus → single-owner aggregator → JSONL sink + snapshot cell → observer
//! socket — started as one unit by [`crate::runtime::bind_and_serve`] when
//! (and ONLY when) the daemon's config carries an [`ObserveConfig`].
//!
//! # Default-off law
//!
//! `DaemonConfig::observe` defaults to `None`: absent an explicit opt-in,
//! nothing here runs, no taps exist, and production behavior is
//! byte-identical to Waves 0–6 (the rollback posture of `SPEC §18` row 7
//! is the DEFAULT, not a fallback).
//!
//! # Ownership (`OBS-ARCH-003`/`005`)
//!
//! One aggregator thread is the SOLE consumer of the bus and the sole
//! writer to the sink and the [`SnapshotCell`]; producers (the taps handed
//! to the hub/API/ledgers) only ever `try_emit` and drop. The observer
//! socket reads immutable snapshot generations — it shares no lock with
//! any producer or with the control plane (`OBS-UDS-011`).
//!
//! # Shutdown (`OBS-LIFE-003`)
//!
//! [`ObservePlaneHandle::stop`]: sets the plane's own shutdown flag →
//! the observer loop stops accepting within one poll interval and the
//! socket is unlinked → the aggregator performs one final BOUNDED drain
//! (records loss honestly if the bound is hit — never an unbounded
//! flush-forever), publishes a final snapshot, and lets the sink drop
//! (every append was already flushed line-wise). Receipts are untouched —
//! they were never on this plane (`OBS-ARCH-004`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ll_observe::aggregate::{Aggregator, SnapshotCell};
use ll_observe::{BusReceiver, ObservationBus, ObservationHub, P1Taps, P2Taps, P3Taps};

use super::sink::JsonlSink;
use super::socket::{observe_socket_path, ObserveServer};
use crate::socket::SocketError;

/// How often the aggregator thread drains the bus and refreshes the
/// published snapshot generation.
pub const DEFAULT_AGGREGATE_INTERVAL: Duration = Duration::from_millis(250);

/// The per-tick drain bound: the aggregator never holds more than this
/// many records in flight per interval (back-pressure surfaces as bus
/// drops, which are counted — never as unbounded memory).
pub const DRAIN_BATCH: usize = 4_096;

/// How many bounded drain passes the final shutdown flush performs before
/// stopping and letting the remaining records count as (visible) loss.
pub const SHUTDOWN_FLUSH_PASSES: usize = 8;

/// Everything the plane needs to come up. Constructed by the operator
/// knob in `bin/lattice-daemon.rs` (or a test); never implicitly.
#[derive(Debug, Clone)]
pub struct ObserveConfig {
    /// Directory the JSONL sink pins (created `0700` if missing).
    pub log_dir: PathBuf,
    /// Directory `lattice-observe.sock` is bound under (normally the same
    /// runtime dir as the control socket).
    pub socket_dir: PathBuf,
    /// Bus capacity (clamped by the bus itself).
    pub bus_capacity: usize,
    /// Sink rotation threshold in bytes.
    pub max_file_bytes: u64,
    /// Sink retention bound (clamped by the sink itself).
    pub max_rotated_files: usize,
    /// Aggregator drain/snapshot cadence.
    pub aggregate_interval: Duration,
}

impl ObserveConfig {
    /// Production defaults for the given directories.
    #[must_use]
    pub fn new(log_dir: PathBuf, socket_dir: PathBuf) -> Self {
        Self {
            log_dir,
            socket_dir,
            bus_capacity: ll_observe::bus::DEFAULT_CAPACITY,
            max_file_bytes: super::sink::DEFAULT_MAX_FILE_BYTES,
            max_rotated_files: super::sink::DEFAULT_MAX_ROTATED_FILES,
            aggregate_interval: DEFAULT_AGGREGATE_INTERVAL,
        }
    }
}

/// The plane failed to come up. Enablement is fail-closed: the caller
/// (daemon startup) treats this as fatal rather than silently running
/// without the observability the operator explicitly asked for.
#[derive(Debug)]
pub enum PlaneError {
    /// The sink refused (directory pin, permissions, symlink squat).
    Sink(super::sink::SinkError),
    /// The observer socket refused to bind.
    Socket(SocketError),
    /// Constructing a tap family failed (static names — unreachable in
    /// practice, surfaced honestly anyway).
    Taps(String),
}

impl std::fmt::Display for PlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sink(err) => write!(f, "observe plane: sink: {err}"),
            Self::Socket(err) => write!(f, "observe plane: socket: {err}"),
            Self::Taps(reason) => write!(f, "observe plane: taps: {reason}"),
        }
    }
}

impl std::error::Error for PlaneError {}

/// The running plane: the taps to hand to producers, the threads to join,
/// and the shutdown door.
pub struct ObservePlaneHandle {
    p1: P1Taps,
    p2: P2Taps,
    p3: P3Taps,
    cell: Arc<SnapshotCell>,
    server: Arc<ObserveServer>,
    shutdown: Arc<AtomicBool>,
    aggregator_thread: Option<JoinHandle<()>>,
    observer_thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ObservePlaneHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservePlaneHandle")
            .field("socket", &self.server.path())
            .field("shutdown", &self.shutdown.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

/// Milliseconds since the Unix epoch (0 if the clock is before it —
/// absence resolves down, never to a fabricated time).
fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl ObservePlaneHandle {
    /// Brings the whole plane up: sink pinned, socket bound (`0600` under
    /// a `0700` parent via the hardened door), aggregator + observer
    /// threads running, taps ready to hand out.
    ///
    /// # Errors
    ///
    /// Returns [`PlaneError`] if the sink directory, the socket bind, or
    /// tap construction refuses — enablement never half-starts.
    pub fn start(config: &ObserveConfig) -> Result<Self, PlaneError> {
        let sink =
            JsonlSink::create(&config.log_dir, config.max_file_bytes, config.max_rotated_files)
                .map_err(PlaneError::Sink)?;

        let socket_path = observe_socket_path(&config.socket_dir);
        let server = Arc::new(ObserveServer::bind(&socket_path).map_err(PlaneError::Socket)?);
        server.set_nonblocking(true).map_err(PlaneError::Socket)?;

        let (tx, rx) = ObservationBus::bounded(config.bus_capacity);
        let dropped = tx.dropped_counter();
        let hub = ObservationHub::enabled(tx);
        let rejected = hub.rejected_counter();
        let p1 = P1Taps::new(&hub).map_err(|err| PlaneError::Taps(format!("{err:?}")))?;
        let p2 = P2Taps::new(&hub).map_err(|err| PlaneError::Taps(format!("{err:?}")))?;
        let p3 = P3Taps::new(&hub).map_err(|err| PlaneError::Taps(format!("{err:?}")))?;

        let mut aggregator = Aggregator::new(format!("boot-{}", std::process::id()), dropped, rejected);
        ll_observe::declare_band_families(&mut aggregator);
        let cell = Arc::new(SnapshotCell::new(aggregator.snapshot(wall_now_ms())));

        let shutdown = Arc::new(AtomicBool::new(false));
        let aggregator_thread = spawn_aggregator_loop(
            rx,
            aggregator,
            sink,
            Arc::clone(&cell),
            Arc::clone(&server),
            Arc::clone(&shutdown),
            config.aggregate_interval,
        );
        let observer_thread = spawn_observer_loop(
            Arc::clone(&server),
            Arc::clone(&cell),
            Arc::clone(&shutdown),
            config.aggregate_interval,
        );

        Ok(Self {
            p1,
            p2,
            p3,
            cell,
            server,
            shutdown,
            aggregator_thread: Some(aggregator_thread),
            observer_thread: Some(observer_thread),
        })
    }

    /// The P1 (hub) tap family — clone into the `TopicHub`.
    #[must_use]
    pub fn p1_taps(&self) -> P1Taps {
        self.p1.clone()
    }

    /// The P2 (API/runtime) tap family — clone into the accept loop.
    #[must_use]
    pub fn p2_taps(&self) -> P2Taps {
        self.p2.clone()
    }

    /// The P3 (waits/readback/agent) tap family — clone into `ApiState`.
    #[must_use]
    pub fn p3_taps(&self) -> P3Taps {
        self.p3.clone()
    }

    /// The published snapshot cell (test/diagnostic read access).
    #[must_use]
    pub fn snapshot_cell(&self) -> Arc<SnapshotCell> {
        Arc::clone(&self.cell)
    }

    /// The observer socket path this plane bound.
    #[must_use]
    pub fn socket_path(&self) -> PathBuf {
        self.server.path().to_path_buf()
    }

    /// Clean shutdown (`OBS-LIFE-003`): stop accepting, unlink the socket,
    /// final bounded drain + snapshot, join both threads.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.observer_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.aggregator_thread.take() {
            let _ = handle.join();
        }
        // The socket file: the observer loop already stopped accepting;
        // unlink here so "clean shutdown removes the socket" holds even
        // though the server's own Drop would also do it best-effort.
        let _ = std::fs::remove_file(self.server.path());
    }
}

/// The single-owner aggregator loop: drain (bounded) → fold → sink →
/// publish snapshot → project sink health, every `interval`, until
/// shutdown; then one final bounded flush.
fn spawn_aggregator_loop(
    rx: BusReceiver,
    mut aggregator: Aggregator,
    mut sink: JsonlSink,
    cell: Arc<SnapshotCell>,
    server: Arc<ObserveServer>,
    shutdown: Arc<AtomicBool>,
    interval: Duration,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        loop {
            let stop = shutdown.load(Ordering::SeqCst);
            let mut passes = if stop { SHUTDOWN_FLUSH_PASSES } else { 1 };
            while passes > 0 {
                let records = rx.drain(DRAIN_BATCH);
                let drained = records.len();
                for record in records {
                    aggregator.fold(&record);
                    let _ = sink.append(&record);
                }
                if drained < DRAIN_BATCH {
                    break; // bus is empty (or nearly); no need for more passes
                }
                passes -= 1;
            }
            cell.publish(aggregator.snapshot(wall_now_ms()));
            server.set_sink_health(sink.health());
            if stop {
                return; // final flush + final snapshot done
            }
            std::thread::sleep(interval);
        }
    })
}

/// The observer accept loop: non-blocking poll; each accepted connection
/// is served on its own short-lived thread (bounded by the server's
/// client budget + per-connection lifetime caps).
fn spawn_observer_loop(
    server: Arc<ObserveServer>,
    cell: Arc<SnapshotCell>,
    shutdown: Arc<AtomicBool>,
    poll_interval: Duration,
) -> JoinHandle<()> {
    std::thread::spawn(move || loop {
        if shutdown.load(Ordering::SeqCst) {
            return;
        }
        match server.accept_pending() {
            Ok(Some(stream)) => {
                if server.try_reserve_client() {
                    let connection_server = Arc::clone(&server);
                    let failure_server = Arc::clone(&server);
                    let connection_cell = Arc::clone(&cell);
                    let result = std::thread::Builder::new()
                        .name("lattice-observer-client".to_string())
                        .spawn(move || {
                            let _outcome = connection_server.serve_reserved(stream, &connection_cell);
                        });
                    if result.is_err() {
                        failure_server.release_reserved_client();
                    }
                } else {
                    let _outcome = server.refuse_over_capacity(stream);
                }
            }
            Ok(None) | Err(_) => std::thread::sleep(poll_interval),
        }
    })
}
