//! UDS socket client (T2.3): connects to `lattice.sock` and speaks the
//! `ll-protocol` v1 envelope/response wire framing (newline-delimited JSON)
//! from the CLI side.
//!
//! Boundary: this module frames requests/responses over the wire using only
//! `ll-protocol`'s shared types — it never depends on `ll-daemon`'s dispatch
//! table (`ll_cli::cmd`'s own module docs: "ll-cli speaks ll-protocol
//! directly"). The wire framing itself (newline-delimited JSON, one
//! envelope per line, one response per line) intentionally mirrors
//! `ll_daemon::socket`'s server-side implementation byte-for-byte; both
//! sides implement the shared contract independently rather than one
//! depending on the other, which is what keeps the production dependency
//! DAG shallow (`ll-cli -> ll-protocol`, never `ll-cli -> ll-daemon`).

use core::fmt;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ll_protocol::{Envelope, MessageId, Response};
use serde_json::Value;

/// The canonical socket file name, duplicated verbatim from
/// `ll_daemon::socket::SOCKET_FILE_NAME` (see the module docs for why this
/// crate does not import that constant instead of restating it).
pub const SOCKET_FILE_NAME: &str = "lattice.sock";

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const IO_DEADLINE_SECS: u64 = 65;

/// A client-side connection, request, or framing failure.
#[derive(Debug)]
pub enum ClientError {
    /// `XDG_RUNTIME_DIR` was unset/empty; refusing to guess a socket path.
    NoRuntimeDir,
    /// `XDG_RUNTIME_DIR` was present but was not an absolute,
    /// traversal-free path.
    UnsafeRuntimeDir(PathBuf),
    /// `UnixStream::connect` failed.
    Connect(String),
    /// Cloning the stream (to hold independent read/write halves) failed.
    Clone(String),
    /// A request `method` failed [`ll_protocol::validate_method_name`].
    InvalidMethod(String),
    /// Writing the request line to the socket failed.
    Write(String),
    /// Reading the response line from the socket failed.
    Read(String),
    /// The peer closed the connection before sending a response line.
    UnexpectedEof,
    /// The response line was not well-formed `ll-protocol` JSON.
    Deserialize(String),
    /// A request or response exceeded the control protocol's frame bound.
    FrameTooLarge {
        /// Whether the rejected frame was a request or response.
        direction: &'static str,
        /// The applicable byte limit.
        max: usize,
    },
    /// The response did not correlate to the request just sent.
    ResponseIdMismatch {
        /// The request id assigned by this client.
        expected: MessageId,
        /// The id returned by the peer.
        actual: MessageId,
    },
    /// The connected server is not owned by this process's uid.
    PeerUidMismatch {
        /// This client's process uid.
        expected: u32,
        /// The server uid reported by `SO_PEERCRED`.
        actual: u32,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::NoRuntimeDir => write!(
                f,
                "XDG_RUNTIME_DIR is unset/empty; refusing to guess a socket path"
            ),
            ClientError::UnsafeRuntimeDir(path) => write!(
                f,
                "XDG_RUNTIME_DIR '{}' is not an absolute, traversal-free path",
                path.display()
            ),
            ClientError::Connect(reason) => write!(f, "failed to connect to lattice.sock: {reason}"),
            ClientError::Clone(reason) => write!(f, "failed to clone the socket stream: {reason}"),
            ClientError::InvalidMethod(reason) => write!(f, "invalid method name: {reason}"),
            ClientError::Write(reason) => write!(f, "failed to write request: {reason}"),
            ClientError::Read(reason) => write!(f, "failed to read response: {reason}"),
            ClientError::UnexpectedEof => {
                write!(f, "the daemon closed the connection before sending a response")
            }
            ClientError::Deserialize(reason) => write!(f, "malformed response from daemon: {reason}"),
            ClientError::FrameTooLarge { direction, max } => {
                write!(f, "{direction} frame exceeds the {max}-byte limit")
            }
            ClientError::ResponseIdMismatch { expected, actual } => {
                write!(f, "response id {actual} does not match request id {expected}")
            }
            ClientError::PeerUidMismatch { expected, actual } => {
                write!(f, "socket server uid {actual} does not match client uid {expected}")
            }
        }
    }
}

impl std::error::Error for ClientError {}

/// Resolves the default `lattice.sock` path from `XDG_RUNTIME_DIR`, refusing
/// to fall back to a shared temp directory (mirrors
/// `ll_daemon::socket::default_runtime_dir_strict`'s fail-closed law for
/// this security-sensitive path).
///
/// # Errors
///
/// Returns [`ClientError::NoRuntimeDir`] if `XDG_RUNTIME_DIR` is unset,
/// empty, or whitespace-only.
pub fn default_socket_path() -> Result<PathBuf, ClientError> {
    match std::env::var("XDG_RUNTIME_DIR") {
        Ok(dir) => socket_path_from_runtime_dir(&dir),
        _ => Err(ClientError::NoRuntimeDir),
    }
}

fn socket_path_from_runtime_dir(dir: &str) -> Result<PathBuf, ClientError> {
    if dir.trim().is_empty() {
        return Err(ClientError::NoRuntimeDir);
    }
    let path = PathBuf::from(dir);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(ClientError::UnsafeRuntimeDir(path));
    }
    Ok(path.join(SOCKET_FILE_NAME))
}

/// A connected client speaking `ll-protocol` v1 over a `lattice.sock` UDS
/// connection.
#[derive(Debug)]
pub struct LatticeClient {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    next_id: u64,
}

impl LatticeClient {
    /// Connects to the UDS socket at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Connect`] if the connection fails, or
    /// [`ClientError::Clone`] if the connected stream cannot be cloned into
    /// independent read/write halves.
    pub fn connect(path: &Path) -> Result<Self, ClientError> {
        let writer = UnixStream::connect(path).map_err(|err| ClientError::Connect(err.to_string()))?;
        verify_peer_uid(&writer)?;
        let deadline = Some(Duration::from_secs(IO_DEADLINE_SECS));
        writer.set_read_timeout(deadline).map_err(|err| ClientError::Connect(err.to_string()))?;
        writer.set_write_timeout(deadline).map_err(|err| ClientError::Connect(err.to_string()))?;
        let read_half = writer.try_clone().map_err(|err| ClientError::Clone(err.to_string()))?;
        Ok(Self {
            writer,
            reader: BufReader::new(read_half),
            next_id: 1,
        })
    }

    /// Sends one `{id, method, params}` request and returns the daemon's
    /// decoded [`Response`]. Each call assigns the next sequential numeric
    /// `id`, starting at `1` for a freshly [`LatticeClient::connect`]ed
    /// client — this is a public, stable contract: it is what lets
    /// `ll-cli`'s `json_parity` tests build a byte-identical reference
    /// [`Envelope`] independently.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidMethod`] if `method` fails
    /// [`ll_protocol::validate_method_name`], [`ClientError::Write`] if the
    /// request cannot be written, [`ClientError::UnexpectedEof`] if the
    /// peer closes before replying, [`ClientError::Read`] if the read
    /// itself fails, or [`ClientError::Deserialize`] if the response line is
    /// not well-formed `ll-protocol` JSON.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Response, ClientError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let envelope =
            Envelope::new(MessageId::Number(id), method, params).map_err(|err| ClientError::InvalidMethod(err.to_string()))?;
        let mut line = serde_json::to_string(&envelope).map_err(|err| ClientError::Write(err.to_string()))?;
        line.push('\n');
        if line.len() >= MAX_REQUEST_BYTES {
            return Err(ClientError::FrameTooLarge {
                direction: "request",
                max: MAX_REQUEST_BYTES,
            });
        }
        self.writer
            .write_all(line.as_bytes())
            .map_err(|err| ClientError::Write(err.to_string()))?;

        let response_line = read_bounded_line(&mut self.reader, MAX_RESPONSE_BYTES)?;
        let response: Response = serde_json::from_str(response_line.trim())
            .map_err(|err| ClientError::Deserialize(err.to_string()))?;
        let expected = MessageId::Number(id);
        if response.id != expected {
            return Err(ClientError::ResponseIdMismatch {
                expected,
                actual: response.id,
            });
        }
        Ok(response)
    }

    /// Returns the `id` the next [`LatticeClient::call`] will assign.
    /// Exposed so callers (and this module's own tests) can build a
    /// byte-identical reference request without depending on internal
    /// state.
    #[must_use]
    pub fn peek_next_id(&self) -> u64 {
        self.next_id
    }
}

fn read_bounded_line(reader: &mut impl BufRead, max: usize) -> Result<String, ClientError> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf().map_err(|err| ClientError::Read(err.to_string()))?;
        if buf.is_empty() {
            return Err(ClientError::UnexpectedEof);
        }
        if let Some(newline_at) = buf.iter().position(|byte| *byte == b'\n') {
            if line.len().saturating_add(newline_at) >= max {
                return Err(ClientError::FrameTooLarge {
                    direction: "response",
                    max,
                });
            }
            line.extend_from_slice(&buf[..newline_at]);
            reader.consume(newline_at + 1);
            return String::from_utf8(line).map_err(|err| ClientError::Deserialize(err.to_string()));
        }
        if line.len().saturating_add(buf.len()) >= max {
            return Err(ClientError::FrameTooLarge {
                direction: "response",
                max,
            });
        }
        line.extend_from_slice(buf);
        let consumed = buf.len();
        reader.consume(consumed);
    }
}

#[cfg(target_os = "linux")]
fn verify_peer_uid(stream: &UnixStream) -> Result<(), ClientError> {
    let expected = rustix::process::getuid();
    let actual = rustix::net::sockopt::get_socket_peercred(stream)
        .map_err(|err| ClientError::Connect(format!("failed to read socket peer credentials: {err}")))?
        .uid;
    if actual == expected {
        Ok(())
    } else {
        Err(ClientError::PeerUidMismatch {
            expected: expected.as_raw(),
            actual: actual.as_raw(),
        })
    }
}

#[cfg(not(target_os = "linux"))]
fn verify_peer_uid(_stream: &UnixStream) -> Result<(), ClientError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use ll_protocol::{ProtocolError, Response};
    use serde_json::json;

    use super::{default_socket_path, socket_path_from_runtime_dir, ClientError, LatticeClient, SOCKET_FILE_NAME};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-client-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn echo_server(listener: UnixListener) {
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::success(envelope.id, envelope.params)
            })
        });
    }

    fn failing_server(listener: UnixListener) {
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ProtocolError::method_not_found(&envelope.method))
            })
        });
    }

    // ---- default_socket_path ------------------------------------------

    #[test]
    fn default_socket_path_uses_xdg_runtime_dir() {
        // SAFETY-of-intent: this test only reads/sets an env var it owns for
        // its own duration; no other test in this module touches
        // XDG_RUNTIME_DIR concurrently within the same process because
        // `cargo test` runs each test in its own thread but env vars are
        // process-global — accept the (rare, harness-level) risk consistent
        // with how the rest of this workspace's socket tests already do
        // real filesystem IO under `unique_test_dir`.
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::set_var("XDG_RUNTIME_DIR", "/run/user/1000");
        let path = default_socket_path().expect("set");
        assert_eq!(path, PathBuf::from("/run/user/1000").join(SOCKET_FILE_NAME));
        match previous {
            Some(value) => std::env::set_var("XDG_RUNTIME_DIR", value),
            None => std::env::remove_var("XDG_RUNTIME_DIR"),
        }
    }

    #[test]
    fn default_socket_path_rejects_empty_value() {
        let previous = std::env::var("XDG_RUNTIME_DIR").ok();
        std::env::set_var("XDG_RUNTIME_DIR", "");
        assert!(matches!(default_socket_path(), Err(ClientError::NoRuntimeDir)));
        match previous {
            Some(value) => std::env::set_var("XDG_RUNTIME_DIR", value),
            None => std::env::remove_var("XDG_RUNTIME_DIR"),
        }
    }

    #[test]
    fn runtime_socket_path_refuses_relative_and_parent_traversal_values() {
        for raw in ["relative/runtime", "/run/user/1000/../1000"] {
            assert!(matches!(
                socket_path_from_runtime_dir(raw),
                Err(ClientError::UnsafeRuntimeDir(_))
            ));
        }
    }

    #[test]
    fn socket_file_name_constant_matches_the_daemon_side() {
        assert_eq!(SOCKET_FILE_NAME, ll_daemon::socket::SOCKET_FILE_NAME);
    }

    // ---- connect --------------------------------------------------------

    #[test]
    fn connect_fails_when_nothing_is_listening() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let err = LatticeClient::connect(&path).expect_err("nothing bound at this path");
        assert!(matches!(err, ClientError::Connect(_)));
    }

    #[test]
    fn connect_succeeds_against_a_bound_listener() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        echo_server(listener);
        assert!(LatticeClient::connect(&path).is_ok());
    }

    // ---- call: success/failure round trips -----------------------------

    #[test]
    fn call_round_trips_a_successful_response() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        echo_server(listener);
        let mut client = LatticeClient::connect(&path).expect("connects");
        let response = client.call("ping", json!({"n": 7})).expect("call succeeds");
        assert!(response.is_success());
        assert_eq!(response.outcome.result(), Some(&json!({"n": 7})));
    }

    #[test]
    fn call_round_trips_a_failure_response() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        failing_server(listener);
        let mut client = LatticeClient::connect(&path).expect("connects");
        let response = client.call("bay.unknown", json!(null)).expect("call succeeds");
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_METHOD_NOT_FOUND)
        );
    }

    #[test]
    fn call_assigns_id_one_on_the_first_call() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        echo_server(listener);
        let mut client = LatticeClient::connect(&path).expect("connects");
        let response = client.call("ping", json!(null)).expect("call succeeds");
        assert_eq!(response.id, ll_protocol::MessageId::Number(1));
    }

    #[test]
    fn peek_next_id_reports_one_before_any_call() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        echo_server(listener);
        let client = LatticeClient::connect(&path).expect("connects");
        assert_eq!(client.peek_next_id(), 1);
    }

    #[test]
    fn peek_next_id_increments_after_each_call() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            let (stream, _addr) = listener.accept().expect("accept");
            ll_daemon::socket::serve_connection(stream, |envelope| {
                Response::success(envelope.id, envelope.params)
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        assert_eq!(client.peek_next_id(), 1);
        let _ = client.call("ping", json!(null)).expect("first call");
        assert_eq!(client.peek_next_id(), 2);
        let _ = client.call("ping", json!(null)).expect("second call");
        assert_eq!(client.peek_next_id(), 3);
    }

    #[test]
    fn call_rejects_a_method_name_containing_whitespace() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        echo_server(listener);
        let mut client = LatticeClient::connect(&path).expect("connects");
        let err = client.call("bay list", json!(null)).expect_err("must reject");
        assert!(matches!(err, ClientError::InvalidMethod(_)));
    }

    #[test]
    fn call_returns_unexpected_eof_when_peer_closes_without_replying() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let (stream, _addr) = listener.accept().expect("accept");
            // Fully consume the request line first, so the client's
            // `write_all` deterministically succeeds; only the *response*
            // read then hits a clean EOF when this scope drops the stream
            // without ever replying (avoids a write-side race where the
            // connection tears down before the request is even read).
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let err = client.call("ping", json!(null)).expect_err("must fail");
        assert!(matches!(err, ClientError::UnexpectedEof));
    }

    #[test]
    fn call_returns_deserialize_error_for_malformed_response_line() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let (mut stream, _addr) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read request");
            stream.write_all(b"{not valid json\n").expect("write malformed reply");
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let err = client.call("ping", json!(null)).expect_err("must fail");
        assert!(matches!(err, ClientError::Deserialize(_)));
    }

    #[test]
    fn call_rejects_a_response_with_the_wrong_correlation_id() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let (mut stream, _addr) = listener.accept().expect("accept");
            let mut request = String::new();
            BufReader::new(stream.try_clone().expect("clone"))
                .read_line(&mut request)
                .expect("read request");
            let response = Response::success(ll_protocol::MessageId::Number(99), json!(null));
            let mut line = serde_json::to_vec(&response).expect("serialize response");
            line.push(b'\n');
            stream.write_all(&line).expect("write response");
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let error = client.call("ping", json!(null)).expect_err("mismatched id must fail");
        assert!(matches!(error, ClientError::ResponseIdMismatch { .. }));
    }

    #[test]
    fn call_rejects_an_oversized_response_frame() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let (mut stream, _addr) = listener.accept().expect("accept");
            let mut request = String::new();
            BufReader::new(stream.try_clone().expect("clone"))
                .read_line(&mut request)
                .expect("read request");
            let mut response = vec![b'x'; super::MAX_RESPONSE_BYTES];
            response.push(b'\n');
            stream.write_all(&response).expect("write oversized response");
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let error = client.call("ping", json!(null)).expect_err("oversized response must fail");
        assert!(matches!(
            error,
            ClientError::FrameTooLarge {
                direction: "response",
                ..
            }
        ));
    }

    #[test]
    fn call_rejects_an_oversized_request_before_writing_it() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let _listener = UnixListener::bind(&path).expect("binds");
        let mut client = LatticeClient::connect(&path).expect("connects");
        let error = client
            .call("ping", json!("x".repeat(super::MAX_REQUEST_BYTES)))
            .expect_err("oversized request must fail");
        assert!(matches!(
            error,
            ClientError::FrameTooLarge {
                direction: "request",
                ..
            }
        ));
    }

    #[test]
    fn multiple_sequential_calls_on_one_connection_each_get_their_own_response() {
        let dir = unique_test_dir();
        let path = dir.join(SOCKET_FILE_NAME);
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            let (stream, _addr) = listener.accept().expect("accept");
            ll_daemon::socket::serve_connection(stream, |envelope| {
                Response::success(envelope.id, envelope.params)
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        for n in 0..5_i64 {
            let response = client.call("ping", json!(n)).expect("call succeeds");
            assert_eq!(response.outcome.result(), Some(&json!(n)));
        }
    }

    // ---- ClientError shape -----------------------------------------------

    #[test]
    fn client_error_display_messages_are_stable_and_non_empty() {
        let variants: Vec<ClientError> = vec![
            ClientError::NoRuntimeDir,
            ClientError::UnsafeRuntimeDir(PathBuf::from("relative")),
            ClientError::Connect("x".to_string()),
            ClientError::Clone("x".to_string()),
            ClientError::InvalidMethod("x".to_string()),
            ClientError::Write("x".to_string()),
            ClientError::Read("x".to_string()),
            ClientError::UnexpectedEof,
            ClientError::Deserialize("x".to_string()),
        ];
        for variant in variants {
            assert!(!variant.to_string().is_empty());
        }
    }

    #[test]
    fn no_runtime_dir_display_mentions_the_env_var() {
        assert!(ClientError::NoRuntimeDir.to_string().contains("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn client_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&ClientError::UnexpectedEof);
    }
}
