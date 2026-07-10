//! OBS Wave 5 (`SPEC §12`): the read-only observer Unix socket —
//! `${XDG_RUNTIME_DIR}/lattice-observe.sock`.
//!
//! # Separation from the control socket (`OBS-UDS-011`)
//!
//! This is a SEPARATE listener with its own accept path, client budget and
//! deadlines: observer load can saturate its own [`MAX_ACTIVE_CLIENTS`]
//! bound and the control socket (`lattice.sock`) never notices. It speaks
//! its own minimal envelope, NOT the control protocol — there is no
//! observer equivalent of `loom.create`, seat, dispatch, receipt append,
//! hook install, lifecycle, stop, or attention actuation (`SPEC §12.2`):
//! the method table below is a closed read-only allowlist and everything
//! else is refused (`OBS-UDS-008`).
//!
//! # Bounds and deadlines
//!
//! - Requests are read through a hard [`MAX_REQUEST_BYTES`] window BEFORE
//!   any allocation grows past it (`OBS-UDS-004`) — an over-long line is
//!   answered with a bounded error, not buffered.
//! - At most [`MAX_ACTIVE_CLIENTS`] concurrent connections; the next one
//!   is refused immediately with a bounded error (`OBS-UDS-005`).
//! - Read AND write deadlines of [`IO_DEADLINE_SECS`] seconds on every
//!   accepted stream (`OBS-UDS-006`).
//! - Every response envelope carries the explicit schema version
//!   (`OBS-UDS-007`); snapshot responses carry the aggregator generation
//!   plus the loss counters (`OBS-UDS-009`).
//!
//! # Permissions and lifecycle
//!
//! Binding reuses the control socket's hardened door
//! ([`crate::socket::bind_secure`]): parent directory verified/created
//! `0700`, stale SOCKET removed, a non-socket occupant REFUSED without
//! unlinking (`OBS-CTL-007`), socket tightened to `0600` (`OBS-UDS-002`).
//! Accepted peers are also checked against the daemon uid using the control
//! socket's `SO_PEERCRED` verification on Linux (`OBS-UDS-003`/
//! `OBS-CTL-006`), in addition to the `0700` parent + `0600` socket modes.
//! Shutdown unlinks the socket ([`ObserveServer::shutdown`],
//! `OBS-UDS-012`); `Drop` also unlinks best-effort.
//!
//! Nothing in production binds this socket yet — staged enablement is
//! Wave 7 (`SPEC §18` row 5: "Disable sinks/listener; control unaffected").

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use ll_observe::aggregate::{SinkHealth, SnapshotCell};
use ll_observe::{SCHEMA_NAME};
use serde_json::{json, Value};

use crate::socket::{bind_secure, SocketError};

/// The observer socket filename under the runtime directory (`SPEC §12.1`).
pub const OBSERVE_SOCKET_FILE_NAME: &str = "lattice-observe.sock";

/// Hard request frame bound, enforced before allocation (`OBS-UDS-004`).
pub const MAX_REQUEST_BYTES: u64 = 4096;

/// Hard concurrent-client bound (`OBS-UDS-005`).
pub const MAX_ACTIVE_CLIENTS: usize = 4;

/// Read/write deadline applied to every accepted stream (`OBS-UDS-006`).
pub const IO_DEADLINE_SECS: u64 = 2;

/// Hard cap on requests served per connection (Wave-7 review finding 3):
/// bounds how long a fast pipelining client can hold one of the
/// [`MAX_ACTIVE_CLIENTS`] slots. A well-behaved client simply reconnects.
pub const MAX_REQUESTS_PER_CONNECTION: usize = 256;

/// Wall-clock lifetime bound per connection (Wave-7 review finding 3):
/// the per-read deadline alone lets a byte-DRIPPING client hold a slot for
/// hours (one byte per just-under-2s read); this absolute deadline is
/// checked between reads (each blocking ≤ [`IO_DEADLINE_SECS`]), so a
/// connection lives at most this long plus one read timeout.
pub const CONNECTION_DEADLINE_SECS: u64 = 30;

/// The closed read-only method allowlist (`OBS-UDS-008`, `SPEC §12.2`).
pub const OBSERVE_METHODS: [&str; 4] =
    ["observe.schema", "observe.health", "observe.metrics", "observe.components"];

/// Methods named by the spec but deferred after the snapshot set — refused
/// with an HONEST `deferred_unavailable`, never a fake empty success
/// (`SPEC §12.2`: "May be deferred after snapshot methods").
pub const DEFERRED_METHODS: [&str; 2] = ["observe.logs.tail", "observe.subscribe"];

/// The observer socket path inside `runtime_dir`.
#[must_use]
pub fn observe_socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(OBSERVE_SOCKET_FILE_NAME)
}

/// The bound observer listener plus its self-health counters
/// (`observe.health` reports these — the observer observes itself).
#[derive(Debug)]
pub struct ObserveServer {
    path: PathBuf,
    listener: UnixListener,
    active_clients: AtomicUsize,
    served_total: AtomicU64,
    refused_over_capacity: AtomicU64,
    refused_method: AtomicU64,
    /// The sink health the daemon last reported into this server (the
    /// socket cannot see the sink directly; the owner projects it in).
    sink_health: std::sync::Mutex<SinkHealth>,
}

impl ObserveServer {
    /// Binds the observer socket at `path` through the hardened door:
    /// `0700` parent, stale-socket clearing that REFUSES a non-socket
    /// occupant, `0600` socket mode.
    ///
    /// # Errors
    ///
    /// Propagates [`crate::socket::bind_secure`]'s errors unchanged
    /// (occupied path, bind failure, permission tightening failure).
    pub fn bind(path: &Path) -> Result<Self, SocketError> {
        let listener = bind_secure(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            listener,
            active_clients: AtomicUsize::new(0),
            served_total: AtomicU64::new(0),
            refused_over_capacity: AtomicU64::new(0),
            refused_method: AtomicU64::new(0),
            sink_health: std::sync::Mutex::new(SinkHealth::NotConfigured),
        })
    }

    /// Projects the owning daemon's current sink health into
    /// `observe.health` responses. Poisoning is absorbed (health reporting
    /// must never panic the reporter).
    pub fn set_sink_health(&self, health: SinkHealth) {
        let mut guard = self.sink_health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = health;
    }

    /// Accepts and serves exactly ONE connection to completion: bounded
    /// request lines in, one bounded response line each, until EOF or a
    /// deadline expires. Over-capacity connections receive one bounded
    /// refusal line and are closed without dispatching anything.
    ///
    /// # Errors
    ///
    /// Returns [`SocketError::Accept`] if `accept(2)` fails, or
    /// [`SocketError::Io`] if setting stream deadlines fails. Per-request
    /// I/O errors after that terminate the connection quietly (the peer
    /// walked away; the observer must not amplify it).
    pub fn serve_once(&self, cell: &SnapshotCell) -> Result<(), SocketError> {
        let (stream, _addr) = self.listener.accept().map_err(|err| SocketError::Accept(err.to_string()))?;
        self.serve_accepted(stream, cell)
    }

    /// Switches the listener's blocking mode — the plane's poll-based
    /// accept loop (`observe::plane`) runs it non-blocking so a pending
    /// shutdown is observed within one poll interval.
    ///
    /// # Errors
    ///
    /// Returns [`SocketError::Io`] if the mode change fails.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), SocketError> {
        self.listener.set_nonblocking(nonblocking).map_err(|err| SocketError::Io(err.to_string()))
    }

    /// Non-blocking accept: `Ok(None)` when no connection is pending.
    ///
    /// # Errors
    ///
    /// Returns [`SocketError::Accept`] for any accept failure other than
    /// `WouldBlock`.
    pub fn accept_pending(&self) -> Result<Option<UnixStream>, SocketError> {
        match self.listener.accept() {
            Ok((stream, _addr)) => Ok(Some(stream)),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(SocketError::Accept(err.to_string())),
        }
    }

    /// Serves one ALREADY-ACCEPTED connection to completion (deadlines,
    /// slot budget, bounded request loop) — the shared tail of
    /// [`Self::serve_once`] and the plane's accept loop.
    ///
    /// # Errors
    ///
    /// Returns [`SocketError::Io`] if setting stream deadlines fails.
    /// Per-request I/O errors after that terminate the connection quietly.
    pub fn serve_accepted(&self, stream: UnixStream, cell: &SnapshotCell) -> Result<(), SocketError> {
        if !self.try_reserve_client() {
            return self.refuse_over_capacity(stream);
        }
        self.serve_reserved(stream, cell)
    }

    pub(super) fn try_reserve_client(&self) -> bool {
        self.active_clients
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                (active < MAX_ACTIVE_CLIENTS).then_some(active + 1)
            })
            .is_ok()
    }

    pub(super) fn release_reserved_client(&self) {
        self.active_clients.fetch_sub(1, Ordering::SeqCst);
    }

    pub(super) fn refuse_over_capacity(&self, mut stream: UnixStream) -> Result<(), SocketError> {
        crate::socket::verify_peer_uid(&stream)?;
        configure_stream(&stream)?;
        self.refused_over_capacity.fetch_add(1, Ordering::Relaxed);
        let refusal = error_envelope("over_capacity", "active client limit reached");
        let _write = stream.write_all(refusal.as_bytes());
        Ok(())
    }

    pub(super) fn serve_reserved(&self, stream: UnixStream, cell: &SnapshotCell) -> Result<(), SocketError> {
        // Structural decrement: the guard releases the pre-reserved slot
        // on completion, error, or panic.
        let _slot = ActiveClientGuard(&self.active_clients);
        crate::socket::verify_peer_uid(&stream)?;
        configure_stream(&stream)?;
        self.serve_stream(stream, cell)
    }

    /// The per-connection request/response loop — bounded in frame size,
    /// request count, AND wall-clock lifetime.
    fn serve_stream(&self, stream: UnixStream, cell: &SnapshotCell) -> Result<(), SocketError> {
        let read_half = stream.try_clone().map_err(|err| SocketError::Io(err.to_string()))?;
        let mut reader = BufReader::new(read_half);
        let mut writer = stream;
        let connection_deadline =
            std::time::Instant::now() + Duration::from_secs(CONNECTION_DEADLINE_SECS);
        let mut served = 0_usize;
        loop {
            match read_bounded_line(&mut reader, MAX_REQUEST_BYTES, connection_deadline) {
                LineRead::Eof | LineRead::IoClosed => return Ok(()),
                LineRead::TooSlow => {
                    let refusal =
                        error_envelope("connection_deadline", "connection exceeded its lifetime bound");
                    let _write = writer.write_all(refusal.as_bytes());
                    return Ok(());
                }
                LineRead::TooLarge => {
                    let refusal = error_envelope("frame_too_large", "request exceeds MAX_REQUEST_BYTES");
                    let _write = writer.write_all(refusal.as_bytes());
                    return Ok(()); // cannot resync a half-read frame; close
                }
                LineRead::Line(line) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let response = self.dispatch(trimmed, cell);
                    if writer.write_all(response.as_bytes()).is_err() {
                        return Ok(());
                    }
                    served += 1;
                    if served >= MAX_REQUESTS_PER_CONNECTION {
                        let refusal = error_envelope(
                            "connection_request_cap",
                            "per-connection request cap reached; reconnect",
                        );
                        let _write = writer.write_all(refusal.as_bytes());
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Dispatches one request line against the closed allowlist.
    fn dispatch(&self, line: &str, cell: &SnapshotCell) -> String {
        let Ok(request) = serde_json::from_str::<Value>(line) else {
            return error_envelope("parse_error", "request is not a JSON object");
        };
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            return error_envelope("parse_error", "request has no string `method`");
        };
        if DEFERRED_METHODS.contains(&method) {
            self.refused_method.fetch_add(1, Ordering::Relaxed);
            return error_envelope("deferred_unavailable", "method is specified but not yet implemented");
        }
        if !OBSERVE_METHODS.contains(&method) {
            self.refused_method.fetch_add(1, Ordering::Relaxed);
            return error_envelope("unknown_or_mutating_method", "observer methods are read-only and closed");
        }
        self.served_total.fetch_add(1, Ordering::Relaxed);
        let result = match method {
            "observe.schema" => json!({
                "schema": SCHEMA_NAME,
                "methods": OBSERVE_METHODS,
                "deferred": DEFERRED_METHODS,
                "max_request_bytes": MAX_REQUEST_BYTES,
                "max_active_clients": MAX_ACTIVE_CLIENTS,
            }),
            "observe.health" => {
                let sink = *self.sink_health.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                json!({
                    "active_clients": self.active_clients.load(Ordering::SeqCst),
                    "served_total": self.served_total.load(Ordering::Relaxed),
                    "refused_over_capacity": self.refused_over_capacity.load(Ordering::Relaxed),
                    "refused_method": self.refused_method.load(Ordering::Relaxed),
                    "sink_health": sink,
                })
            }
            "observe.metrics" => {
                // The full immutable snapshot: carries generation, dropped
                // and rejected totals — loss state travels WITH the data
                // (OBS-UDS-009). A serialization failure (unreachable for
                // this closed type) is an honest ERROR, never ok:null.
                match serde_json::to_value(cell.read().as_ref()) {
                    Ok(snapshot) => snapshot,
                    Err(_) => {
                        return error_envelope(
                            "internal_serialization",
                            "snapshot failed to serialize",
                        );
                    }
                }
            }
            "observe.components" => {
                let snapshot = cell.read();
                json!({
                    "generation": snapshot.generation,
                    "freshness": snapshot.freshness,
                    "coverage": snapshot.coverage,
                })
            }
            _ => json!(null), // unreachable: allowlist matched above
        };
        let mut out = json!({
            "schema": SCHEMA_NAME,
            "ok": true,
            "method": method,
            "result": result,
        })
        .to_string();
        out.push('\n');
        out
    }

    /// Removes the socket from the filesystem and consumes the server —
    /// clean shutdown per `OBS-UDS-012` (new work is impossible once the
    /// path is gone and the listener is dropped).
    ///
    /// # Errors
    ///
    /// Returns [`SocketError::Io`] if the unlink fails for any reason
    /// other than the path already being gone.
    pub fn shutdown(self) -> Result<(), SocketError> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SocketError::Io(err.to_string())),
        }
    }

    /// The path this server is bound at.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Requests served successfully since bind.
    #[must_use]
    pub fn served_total(&self) -> u64 {
        self.served_total.load(Ordering::Relaxed)
    }

    /// Connections refused because the client budget was exhausted.
    #[must_use]
    pub fn refused_over_capacity(&self) -> u64 {
        self.refused_over_capacity.load(Ordering::Relaxed)
    }

    /// Requests refused for naming an unknown, mutating, or deferred method.
    #[must_use]
    pub fn refused_method(&self) -> u64 {
        self.refused_method.load(Ordering::Relaxed)
    }

    /// Test-only: pre-loads the active-client counter so the over-capacity
    /// refusal path can be exercised without racing real threads.
    #[cfg(test)]
    fn force_active_clients(&self, n: usize) {
        self.active_clients.store(n, Ordering::SeqCst);
    }
}

fn configure_stream(stream: &UnixStream) -> Result<(), SocketError> {
    // A stream accepted from a non-blocking listener must be forced back to
    // blocking so the bounded read/write timeouts apply.
    stream.set_nonblocking(false).map_err(|err| SocketError::Io(err.to_string()))?;
    let deadline = Some(Duration::from_secs(IO_DEADLINE_SECS));
    stream.set_read_timeout(deadline).map_err(|err| SocketError::Io(err.to_string()))?;
    stream.set_write_timeout(deadline).map_err(|err| SocketError::Io(err.to_string()))
}

impl Drop for ObserveServer {
    /// Best-effort unlink so a normally-dropped server never leaves a stale
    /// socket; the explicit [`ObserveServer::shutdown`] is the checked
    /// path (`OBS-UDS-012`).
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// RAII slot release for [`ObserveServer::serve_once`]: decrements the
/// active-client counter on every exit path, panic included.
struct ActiveClientGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveClientGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One bounded-line read outcome.
enum LineRead {
    /// The peer closed cleanly (or mid-line — either way there is no
    /// complete frame left to serve).
    Eof,
    /// A read failed (deadline expiry, reset) — close quietly.
    IoClosed,
    /// The accumulated frame hit `max` bytes with no newline: the frame
    /// bound refused it BEFORE the buffer could grow past the bound.
    TooLarge,
    /// The connection's wall-clock deadline passed mid-read: a
    /// byte-dripping peer cannot hold a client slot past
    /// [`CONNECTION_DEADLINE_SECS`] (+ one read timeout).
    TooSlow,
    /// One complete line (newline stripped), length `< max`.
    Line(String),
}

/// Reads one newline-terminated line, never accumulating more than `max`
/// bytes (`OBS-UDS-004`: the bound is enforced while reading, not after) —
/// unlike `BufRead::read_line`, which would happily buffer an unbounded
/// frame first. Buffered bytes beyond the current line stay in `reader`
/// for the next call, so pipelined requests are preserved. The `deadline`
/// is re-checked after every blocking read (each bounded by the stream's
/// [`IO_DEADLINE_SECS`] timeout), so slow-drip liveness is wall-clock
/// bounded.
fn read_bounded_line(reader: &mut impl BufRead, max: u64, deadline: std::time::Instant) -> LineRead {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let mut line: Vec<u8> = Vec::new();
    loop {
        if std::time::Instant::now() >= deadline {
            return LineRead::TooSlow;
        }
        let buf = match reader.fill_buf() {
            Ok([]) => return LineRead::Eof,
            Ok(buf) => buf,
            Err(_) => return LineRead::IoClosed,
        };
        if let Some(newline_at) = buf.iter().position(|byte| *byte == b'\n') {
            if line.len().saturating_add(newline_at) >= max {
                return LineRead::TooLarge;
            }
            line.extend_from_slice(&buf[..newline_at]);
            reader.consume(newline_at + 1);
            let text = String::from_utf8_lossy(&line).into_owned();
            return LineRead::Line(text);
        }
        if line.len().saturating_add(buf.len()) >= max {
            return LineRead::TooLarge;
        }
        line.extend_from_slice(buf);
        let consumed = buf.len();
        reader.consume(consumed);
    }
}

/// One bounded, schema-versioned error line (`OBS-UDS-006`/`007`): a fixed
/// code from a closed set plus a short static message — never the raw
/// request, never a payload echo.
fn error_envelope(code: &str, message: &str) -> String {
    let mut out = json!({
        "schema": SCHEMA_NAME,
        "ok": false,
        "error": { "code": code, "message": message },
    })
    .to_string();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use ll_observe::aggregate::{Aggregator, SinkHealth, SnapshotCell};
    use serde_json::Value;

    use super::{
        observe_socket_path, ObserveServer, DEFERRED_METHODS, MAX_ACTIVE_CLIENTS,
        MAX_REQUEST_BYTES, OBSERVE_METHODS, OBSERVE_SOCKET_FILE_NAME,
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-daemon-observe-sock-test-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("create scratch dir: {err}"));
        dir
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn test_cell() -> SnapshotCell {
        let mut aggregator = Aggregator::new(
            "boot-test".into(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );
        SnapshotCell::new(aggregator.snapshot(42))
    }

    /// Binds a server in `dir`, serves `connections` sequentially on a
    /// background thread, and returns (server, path).
    fn served(dir: &std::path::Path, connections: usize) -> (Arc<ObserveServer>, PathBuf) {
        let path = observe_socket_path(dir);
        let server = Arc::new(ObserveServer::bind(&path).expect("binds"));
        let cell = test_cell();
        let background = Arc::clone(&server);
        std::thread::spawn(move || {
            for _ in 0..connections {
                let _serve = background.serve_once(&cell);
            }
        });
        (server, path)
    }

    fn request(path: &std::path::Path, lines: &[&str]) -> Vec<Value> {
        let mut stream = UnixStream::connect(path).expect("connects");
        // A client-side deadline so a test mismatch fails loudly instead of
        // hanging the whole suite on a never-served connection.
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("read deadline");
        for line in lines {
            stream.write_all(line.as_bytes()).expect("writes");
            stream.write_all(b"\n").expect("writes newline");
        }
        stream.shutdown(std::net::Shutdown::Write).expect("half-close");
        BufReader::new(stream)
            .lines()
            .map(|line| serde_json::from_str(&line.expect("reads")).expect("parses"))
            .collect()
    }

    // ---- binding, permissions, lifecycle ----------------------------------

    #[test]
    fn bind_creates_the_socket_at_0600() {
        let dir = scratch_dir("bind");
        let path = observe_socket_path(&dir);
        let server = ObserveServer::bind(&path).expect("binds");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "OBS-UDS-002");
        assert_eq!(server.path(), path);
        cleanup(&dir);
    }

    #[test]
    fn bind_refuses_a_non_socket_occupant_without_unlinking_it() {
        let dir = scratch_dir("occupied");
        let path = observe_socket_path(&dir);
        std::fs::write(&path, b"squatter").expect("squat");
        assert!(ObserveServer::bind(&path).is_err(), "OBS-CTL-007");
        assert_eq!(std::fs::read(&path).expect("still there"), b"squatter");
        cleanup(&dir);
    }

    #[test]
    fn bind_clears_a_stale_socket_left_by_a_crashed_server() {
        let dir = scratch_dir("stale");
        let path = observe_socket_path(&dir);
        // A raw listener dropped without unlinking models a SIGKILLed
        // daemon (ObserveServer's own Drop would clean up politely).
        drop(std::os::unix::net::UnixListener::bind(&path).expect("raw bind"));
        assert!(path.exists(), "crash leaves the socket file behind");
        let second = ObserveServer::bind(&path);
        assert!(second.is_ok(), "a STALE SOCKET is safe to clear");
        cleanup(&dir);
    }

    #[test]
    fn a_dropped_server_unlinks_its_socket_best_effort() {
        let dir = scratch_dir("drop-unlink");
        let path = observe_socket_path(&dir);
        drop(ObserveServer::bind(&path).expect("binds"));
        assert!(!path.exists(), "Drop cleans up without an explicit shutdown");
        cleanup(&dir);
    }

    #[test]
    fn shutdown_removes_the_socket_file() {
        let dir = scratch_dir("shutdown");
        let path = observe_socket_path(&dir);
        let server = ObserveServer::bind(&path).expect("binds");
        server.shutdown().expect("shuts down");
        assert!(!path.exists(), "OBS-UDS-012");
        cleanup(&dir);
    }

    #[test]
    fn socket_file_name_matches_the_spec() {
        assert_eq!(OBSERVE_SOCKET_FILE_NAME, "lattice-observe.sock");
        let path = observe_socket_path(std::path::Path::new("/run/user/1000"));
        assert_eq!(path, std::path::Path::new("/run/user/1000/lattice-observe.sock"));
    }

    // ---- the closed read-only method set ----------------------------------

    #[test]
    fn observe_schema_reports_version_methods_and_bounds() {
        let dir = scratch_dir("schema");
        let (_server, path) = served(&dir, 1);
        let responses = request(&path, &[r#"{"method":"observe.schema"}"#]);
        assert_eq!(responses.len(), 1);
        let r = &responses[0];
        assert_eq!(r["schema"], "lattice.observe.v1", "OBS-UDS-007");
        assert_eq!(r["ok"], true);
        assert_eq!(r["result"]["max_request_bytes"], MAX_REQUEST_BYTES);
        assert_eq!(r["result"]["max_active_clients"], MAX_ACTIVE_CLIENTS);
        let methods = r["result"]["methods"].as_array().expect("methods");
        assert_eq!(methods.len(), OBSERVE_METHODS.len());
        cleanup(&dir);
    }

    #[test]
    fn observe_metrics_returns_the_snapshot_with_generation_and_loss_state() {
        let dir = scratch_dir("metrics");
        let (_server, path) = served(&dir, 1);
        let responses = request(&path, &[r#"{"method":"observe.metrics"}"#]);
        let result = &responses[0]["result"];
        assert!(result["generation"].is_u64(), "OBS-UDS-009: generation required");
        assert!(result["dropped_total"].is_u64(), "loss state travels with the data");
        assert!(result["rejected_total"].is_u64());
        assert_eq!(result["boot_id"], "boot-test");
        cleanup(&dir);
    }

    #[test]
    fn observe_components_projects_freshness_and_coverage() {
        let dir = scratch_dir("components");
        let (_server, path) = served(&dir, 1);
        let responses = request(&path, &[r#"{"method":"observe.components"}"#]);
        let result = &responses[0]["result"];
        assert!(result["generation"].is_u64());
        assert!(result.get("freshness").is_some());
        assert!(result.get("coverage").is_some());
        cleanup(&dir);
    }

    #[test]
    fn observe_health_reports_self_counters_and_sink_health() {
        let dir = scratch_dir("health");
        let (server, path) = served(&dir, 1);
        server.set_sink_health(SinkHealth::Degraded);
        let responses = request(&path, &[r#"{"method":"observe.health"}"#]);
        let result = &responses[0]["result"];
        assert_eq!(result["sink_health"], "degraded");
        assert!(result["served_total"].is_u64());
        assert!(result["refused_method"].is_u64());
        cleanup(&dir);
    }

    #[test]
    fn unknown_and_mutating_methods_are_refused() {
        let dir = scratch_dir("refuse");
        let (server, path) = served(&dir, 1);
        let responses = request(
            &path,
            &[r#"{"method":"loom.create"}"#, r#"{"method":"daemon.stop"}"#, r#"{"method":"nonsense"}"#],
        );
        assert_eq!(responses.len(), 3);
        for r in &responses {
            assert_eq!(r["ok"], false, "OBS-UDS-008");
            assert_eq!(r["error"]["code"], "unknown_or_mutating_method");
            assert_eq!(r["schema"], "lattice.observe.v1");
        }
        assert_eq!(server.refused_method(), 3);
        assert_eq!(server.served_total(), 0);
        cleanup(&dir);
    }

    #[test]
    fn deferred_methods_are_refused_honestly_not_faked() {
        let dir = scratch_dir("deferred");
        let (_server, path) = served(&dir, DEFERRED_METHODS.len());
        for method in DEFERRED_METHODS {
            let line = format!(r#"{{"method":"{method}"}}"#);
            let responses = request(&path, &[&line]);
            assert_eq!(responses[0]["ok"], false);
            assert_eq!(responses[0]["error"]["code"], "deferred_unavailable");
        }
        cleanup(&dir);
    }

    #[test]
    fn malformed_json_and_missing_method_yield_bounded_parse_errors() {
        let dir = scratch_dir("parse");
        let (_server, path) = served(&dir, 1);
        let responses = request(&path, &["this is not json", r#"{"no_method":true}"#]);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0]["error"]["code"], "parse_error");
        assert_eq!(responses[1]["error"]["code"], "parse_error");
        cleanup(&dir);
    }

    #[test]
    fn refusals_never_echo_the_request_content() {
        let dir = scratch_dir("no-echo");
        let (_server, path) = served(&dir, 1);
        let marker = "zx-secret-marker-9187";
        let line = format!(r#"{{"method":"{marker}"}}"#);
        let responses = request(&path, &[&line]);
        let raw = responses[0].to_string();
        assert!(!raw.contains(marker), "bounded error responses carry no payload echo");
        cleanup(&dir);
    }

    #[test]
    fn pipelined_requests_on_one_connection_are_all_served_in_order() {
        let dir = scratch_dir("pipeline");
        let (server, path) = served(&dir, 1);
        let responses = request(
            &path,
            &["", r#"{"method":"observe.schema"}"#, r#"{"method":"observe.health"}"#],
        );
        assert_eq!(responses.len(), 2, "blank keep-alive line is skipped");
        assert_eq!(responses[0]["method"], "observe.schema");
        assert_eq!(responses[1]["method"], "observe.health");
        assert_eq!(server.served_total(), 2);
        cleanup(&dir);
    }

    #[test]
    fn an_oversized_frame_is_refused_before_buffering_it() {
        let dir = scratch_dir("frame");
        let (_server, path) = served(&dir, 1);
        let oversized = "x".repeat(usize::try_from(MAX_REQUEST_BYTES).expect("fits") + 100);
        let responses = request(&path, &[&oversized]);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0]["error"]["code"], "frame_too_large", "OBS-UDS-004");
        cleanup(&dir);
    }

    #[test]
    fn over_capacity_connections_get_one_bounded_refusal() {
        let dir = scratch_dir("capacity");
        let path = observe_socket_path(&dir);
        let server = Arc::new(ObserveServer::bind(&path).expect("binds"));
        server.force_active_clients(MAX_ACTIVE_CLIENTS);
        let cell = test_cell();
        let background = Arc::clone(&server);
        let handle = std::thread::spawn(move || background.serve_once(&cell));
        let mut stream = UnixStream::connect(&path).expect("connects");
        stream.write_all(b"{\"method\":\"observe.schema\"}\n").expect("writes");
        let mut line = String::new();
        BufReader::new(&mut stream).read_line(&mut line).expect("reads refusal");
        let parsed: Value = serde_json::from_str(&line).expect("parses");
        assert_eq!(parsed["error"]["code"], "over_capacity", "OBS-UDS-005");
        handle.join().expect("serve thread").expect("serve ok");
        assert_eq!(server.refused_over_capacity(), 1);
        cleanup(&dir);
    }

    #[test]
    fn every_response_carries_the_schema_version() {
        let dir = scratch_dir("versioned");
        let (_server, path) = served(&dir, 1);
        let responses = request(
            &path,
            &[r#"{"method":"observe.metrics"}"#, "junk", r#"{"method":"observe.subscribe"}"#],
        );
        for r in &responses {
            assert_eq!(r["schema"], "lattice.observe.v1", "OBS-UDS-007: every envelope");
        }
        cleanup(&dir);
    }

    #[test]
    fn method_tables_are_disjoint_and_read_only_shaped() {
        for method in OBSERVE_METHODS {
            assert!(method.starts_with("observe."), "allowlist is namespaced read-only");
            assert!(!DEFERRED_METHODS.contains(&method));
        }
        for method in DEFERRED_METHODS {
            assert!(method.starts_with("observe."));
        }
    }
}
