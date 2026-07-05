//! The UDS protocol door: binds `lattice.sock` under `XDG_RUNTIME_DIR` at
//! mode `0600`, and frames the `ll-protocol` v1 envelope/response wire
//! shapes as newline-delimited JSON over the connection
//! (`ARCHITECTURE_CRATES.md` §4: "Socket (`lattice.sock`): JSON envelope
//! `{id, method, params}`, `PROTOCOL_VERSION` negotiated").
//!
//! This module owns the wire-level accept/frame/permission mechanics only;
//! dispatch (what a `method` actually does) is supplied by the caller as a
//! closure — no business logic lives here (`ARCHITECTURE_CRATES.md` §2
//! boundary law: "`ll-daemon` owns all shared runtime state; every other
//! component is a client" — but the *routing table* itself belongs to
//! whichever later fiber wires real methods).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use ll_protocol::{Envelope, MessageId, ProtocolError, Response};

/// The canonical socket file name (`DESIGN_P1.md` §1/`ARCHITECTURE_CRATES.md`
/// §3/§4): `lattice.sock`.
pub const SOCKET_FILE_NAME: &str = "lattice.sock";

/// A socket setup or IO failure.
#[derive(Debug)]
pub enum SocketError {
    /// The socket path was already occupied by a non-socket file (refused
    /// to remove it — only a stale UDS socket file is ever cleaned up).
    PathOccupiedByNonSocket(PathBuf),
    /// `bind(2)` (or the surrounding filesystem setup) failed.
    Bind(String),
    /// `accept(2)` failed.
    Accept(String),
    /// A read or write on an accepted connection failed.
    Io(String),
}

impl core::fmt::Display for SocketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SocketError::PathOccupiedByNonSocket(path) => {
                write!(f, "'{}' exists and is not a socket; refusing to remove it", path.display())
            }
            SocketError::Bind(reason) => write!(f, "socket bind failed: {reason}"),
            SocketError::Accept(reason) => write!(f, "socket accept failed: {reason}"),
            SocketError::Io(reason) => write!(f, "socket io failed: {reason}"),
        }
    }
}

impl std::error::Error for SocketError {}

/// Resolves the runtime directory the socket lives under.
///
/// Honest fallback law: an unset/empty `XDG_RUNTIME_DIR` is not silently
/// invented as some other magic path — it falls back to
/// [`std::env::temp_dir`], which is itself an explicit, documented,
/// inspectable choice (never a fabricated "looks right" default).
#[must_use]
pub fn resolve_runtime_dir(xdg_runtime_dir: Option<&str>) -> PathBuf {
    match xdg_runtime_dir {
        Some(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
        _ => std::env::temp_dir(),
    }
}

/// Resolves the runtime directory from the real process environment
/// (`XDG_RUNTIME_DIR`), applying the same honest fallback as
/// [`resolve_runtime_dir`].
#[must_use]
pub fn default_runtime_dir() -> PathBuf {
    resolve_runtime_dir(std::env::var("XDG_RUNTIME_DIR").ok().as_deref())
}

/// Joins `runtime_dir` with [`SOCKET_FILE_NAME`].
#[must_use]
pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(SOCKET_FILE_NAME)
}

/// Removes a stale socket file at `path` if (and only if) it is a UDS
/// socket. Returns [`SocketError::PathOccupiedByNonSocket`] if something
/// else occupies the path (never deletes an arbitrary file).
///
/// # Errors
///
/// Returns [`SocketError::PathOccupiedByNonSocket`] if `path` exists and is
/// not a socket, or [`SocketError::Io`] if removing a stale socket file
/// fails.
pub fn clear_stale_socket(path: &Path) -> Result<(), SocketError> {
    match std::fs::symlink_metadata(path) {
        Err(_) => Ok(()), // nothing there; nothing to clear
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|err| SocketError::Io(err.to_string()))
        }
        Ok(_) => Err(SocketError::PathOccupiedByNonSocket(path.to_path_buf())),
    }
}

/// Binds a [`UnixListener`] at `path`, clearing a stale socket file first
/// (see [`clear_stale_socket`]) and then tightening permissions to `0600`
/// (LL-GENESIS BUILD LAW: "UDS `lattice.sock` (0600 perms ...)").
///
/// # Errors
///
/// Returns [`SocketError::PathOccupiedByNonSocket`] if a non-socket file
/// already occupies `path`, [`SocketError::Bind`] if the bind syscall
/// fails, or [`SocketError::Io`] if reading/setting permissions fails.
pub fn bind(path: &Path) -> Result<UnixListener, SocketError> {
    clear_stale_socket(path)?;
    let listener = UnixListener::bind(path).map_err(|err| SocketError::Bind(err.to_string()))?;
    let metadata =
        std::fs::metadata(path).map_err(|err| SocketError::Io(err.to_string()))?;
    let mut permissions = metadata.permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions)
        .map_err(|err| SocketError::Io(err.to_string()))?;
    Ok(listener)
}

/// Reads one line from `reader`, parses it as an [`Envelope`], and returns
/// the [`Response`] `dispatch` computes for it. Returns `Ok(None)` on a
/// clean EOF (the peer closed the connection).
///
/// A line that fails to parse as a well-formed [`Envelope`] yields a
/// [`Response::failure`] carrying a [`ProtocolError::parse_error`] rather
/// than aborting the connection — one malformed line does not need to kill
/// an otherwise-live connection.
///
/// # Errors
///
/// Returns [`SocketError::Io`] if the underlying read/write fails.
pub fn serve_one_message<F>(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    dispatch: F,
) -> Result<bool, SocketError>
where
    F: Fn(Envelope) -> Response,
{
    let mut line = String::new();
    let bytes_read = reader
        .read_line(&mut line)
        .map_err(|err| SocketError::Io(err.to_string()))?;
    if bytes_read == 0 {
        return Ok(false); // EOF
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(true); // blank keep-alive line; nothing to dispatch
    }
    let response = match serde_json::from_str::<Envelope>(trimmed) {
        Ok(envelope) => dispatch(envelope),
        Err(err) => Response::failure(
            MessageId::Number(0),
            ProtocolError::parse_error(err.to_string()),
        ),
    };
    let mut out = serde_json::to_string(&response).map_err(|err| SocketError::Io(err.to_string()))?;
    out.push('\n');
    writer
        .write_all(out.as_bytes())
        .map_err(|err| SocketError::Io(err.to_string()))?;
    Ok(true)
}

/// Serves every newline-delimited [`Envelope`] on `stream` until the peer
/// closes the connection, dispatching each through `dispatch`.
///
/// # Errors
///
/// Returns [`SocketError::Io`] if cloning the stream or any read/write
/// fails.
pub fn serve_connection<F>(stream: UnixStream, dispatch: F) -> Result<(), SocketError>
where
    F: Fn(Envelope) -> Response,
{
    let read_half = stream.try_clone().map_err(|err| SocketError::Io(err.to_string()))?;
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;
    while serve_one_message(&mut reader, &mut writer, &dispatch)? {}
    Ok(())
}

/// Accepts exactly one connection on `listener` and serves it via
/// [`serve_connection`]. Convenience for tests and single-shot tooling; the
/// long-running daemon accept loop (later phase) calls `listener.accept()`
/// itself and dispatches each connection to its own thread.
///
/// # Errors
///
/// Returns [`SocketError::Accept`] if `accept(2)` fails, or propagates
/// [`serve_connection`]'s errors.
pub fn serve_once<F>(listener: &UnixListener, dispatch: F) -> Result<(), SocketError>
where
    F: Fn(Envelope) -> Response,
{
    let (stream, _address) = listener.accept().map_err(|err| SocketError::Accept(err.to_string()))?;
    serve_connection(stream, dispatch)
}

#[cfg(test)]
mod tests {
    use super::{
        bind, clear_stale_socket, default_runtime_dir, resolve_runtime_dir, serve_once,
        socket_path, SocketError, SOCKET_FILE_NAME,
    };
    use ll_protocol::{Envelope, MessageId, ProtocolError, Response};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6): every
    /// socket test gets its own directory so parallel `cargo test` runs
    /// never collide on the same socket path.
    fn unique_test_dir() -> PathBuf {
        let counter = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-daemon-socket-test-{}-{}",
            std::process::id(),
            counter
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn echo_dispatch(envelope: Envelope) -> Response {
        Response::success(envelope.id, envelope.params)
    }

    // ── runtime dir / path resolution ──────────────────────────────────

    #[test]
    fn resolve_runtime_dir_uses_the_supplied_value() {
        let dir = resolve_runtime_dir(Some("/run/user/1000"));
        assert_eq!(dir, PathBuf::from("/run/user/1000"));
    }

    #[test]
    fn resolve_runtime_dir_falls_back_on_none() {
        let dir = resolve_runtime_dir(None);
        assert_eq!(dir, std::env::temp_dir());
    }

    #[test]
    fn resolve_runtime_dir_falls_back_on_empty_string() {
        let dir = resolve_runtime_dir(Some(""));
        assert_eq!(dir, std::env::temp_dir());
    }

    #[test]
    fn resolve_runtime_dir_falls_back_on_whitespace_only_string() {
        let dir = resolve_runtime_dir(Some("   "));
        assert_eq!(dir, std::env::temp_dir());
    }

    #[test]
    fn default_runtime_dir_returns_a_path() {
        // Whatever the real process environment carries, this must not
        // panic and must return a usable path.
        let dir = default_runtime_dir();
        assert!(!dir.as_os_str().is_empty());
    }

    #[test]
    fn socket_path_joins_the_canonical_file_name() {
        let dir = PathBuf::from("/run/user/1000");
        assert_eq!(socket_path(&dir), PathBuf::from("/run/user/1000/lattice.sock"));
    }

    #[test]
    fn socket_file_name_constant_is_lattice_sock() {
        assert_eq!(SOCKET_FILE_NAME, "lattice.sock");
    }

    // ── clear_stale_socket ──────────────────────────────────────────────

    #[test]
    fn clear_stale_socket_is_a_no_op_when_nothing_exists() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        assert!(clear_stale_socket(&path).is_ok());
    }

    #[test]
    fn clear_stale_socket_refuses_a_regular_file() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        std::fs::write(&path, b"not a socket").expect("write regular file");
        let err = clear_stale_socket(&path).expect_err("must refuse a non-socket path");
        assert!(matches!(err, SocketError::PathOccupiedByNonSocket(_)));
        assert!(path.exists(), "the regular file must not be removed");
    }

    #[test]
    fn clear_stale_socket_removes_a_stale_socket_file() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("first bind creates the socket");
        drop(listener); // the file is now a stale (unlistened) socket node
        assert!(path.exists());
        assert!(clear_stale_socket(&path).is_ok());
        assert!(!path.exists());
    }

    // ── bind: permissions + stale-socket recovery ──────────────────────

    #[test]
    fn bind_creates_the_socket_file() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind(&path).expect("binds");
        assert!(path.exists());
    }

    #[test]
    fn bind_sets_mode_0600() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind(&path).expect("binds");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn bind_over_a_stale_socket_succeeds() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let first = bind(&path).expect("first bind");
        drop(first);
        let second = bind(&path).expect("re-bind over the stale socket file");
        drop(second);
    }

    #[test]
    fn bind_refuses_a_path_occupied_by_a_regular_file() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        std::fs::write(&path, b"occupied").expect("write regular file");
        let err = bind(&path).expect_err("must refuse");
        assert!(matches!(err, SocketError::PathOccupiedByNonSocket(_)));
    }

    #[test]
    fn bind_fails_when_the_parent_directory_does_not_exist() {
        let path = PathBuf::from("/nonexistent-ll-daemon-test-dir-xyz/lattice.sock");
        let err = bind(&path).expect_err("missing parent dir must fail");
        assert!(matches!(err, SocketError::Bind(_)));
    }

    // ── wire round trip ─────────────────────────────────────────────────

    #[test]
    fn serve_once_echoes_params_back_as_result() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("binds");
        let handle = thread::spawn(move || serve_once(&listener, echo_dispatch));
        let mut client = UnixStream::connect(&path).expect("client connects");
        let envelope = Envelope::new(1u64, "ping", serde_json::json!({"n": 7})).expect("valid envelope");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        client.write_all(line.as_bytes()).expect("write request");
        // Shut down the write half BEFORE reading: this is a real
        // kernel-level half-close (unlike merely dropping a duplicated fd,
        // which would leave the connection open for as long as any other
        // fd referencing it — e.g. a `try_clone()` reader — survives, and
        // would hang the server's `read_line` loop forever).
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write half");
        let mut reader = BufReader::new(&client);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: Response = serde_json::from_str(response_line.trim()).expect("valid response");
        assert!(response.is_success());
        assert_eq!(response.id, MessageId::Number(1));
        assert_eq!(response.outcome.result(), Some(&serde_json::json!({"n": 7})));
        drop(reader);
        drop(client);
        handle.join().expect("server thread joins").expect("server serves cleanly");
    }

    #[test]
    fn serve_once_returns_parse_error_response_for_malformed_json() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("binds");
        let handle = thread::spawn(move || serve_once(&listener, echo_dispatch));
        let mut client = UnixStream::connect(&path).expect("client connects");
        client.write_all(b"{not valid json\n").expect("write malformed line");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write half");
        let mut reader = BufReader::new(&client);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: Response = serde_json::from_str(response_line.trim()).expect("valid response envelope");
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_PARSE_ERROR)
        );
        drop(reader);
        drop(client);
        handle.join().expect("server thread joins").expect("server serves cleanly");
    }

    #[test]
    fn serve_once_can_serve_a_dispatch_returning_failure() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("binds");
        let handle = thread::spawn(move || {
            serve_once(&listener, |envelope: Envelope| {
                Response::failure(envelope.id, ProtocolError::method_not_found(&envelope.method))
            })
        });
        let mut client = UnixStream::connect(&path).expect("client connects");
        let envelope = Envelope::new(9u64, "bay.unknown", serde_json::json!(null)).expect("valid");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        client.write_all(line.as_bytes()).expect("write request");
        client
            .shutdown(std::net::Shutdown::Write)
            .expect("shutdown write half");
        let mut reader = BufReader::new(&client);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: Response = serde_json::from_str(response_line.trim()).expect("valid response");
        assert!(response.is_failure());
        drop(reader);
        drop(client);
        handle.join().expect("server thread joins").expect("server serves cleanly");
    }

    #[test]
    fn serve_connection_handles_multiple_sequential_requests_on_one_connection() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("binds");
        let handle = thread::spawn(move || {
            let (stream, _addr) = listener.accept().expect("accept");
            super::serve_connection(stream, echo_dispatch)
        });
        let mut client = UnixStream::connect(&path).expect("client connects");
        for n in 0..3_u64 {
            let envelope = Envelope::new(n, "ping", serde_json::json!(n)).expect("valid");
            let mut line = serde_json::to_string(&envelope).expect("serializes");
            line.push('\n');
            client.write_all(line.as_bytes()).expect("write request");
        }
        client.shutdown(std::net::Shutdown::Write).expect("shutdown write half");
        let mut reader = BufReader::new(client.try_clone().expect("clone"));
        for expected in 0..3_u64 {
            let mut response_line = String::new();
            reader.read_line(&mut response_line).expect("read response");
            let response: Response = serde_json::from_str(response_line.trim()).expect("valid response");
            assert_eq!(response.id, MessageId::Number(expected));
        }
        handle.join().expect("server thread joins").expect("server serves cleanly");
    }

    #[test]
    fn serve_once_returns_ok_when_peer_closes_without_sending_anything() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("binds");
        let handle = thread::spawn(move || serve_once(&listener, echo_dispatch));
        let client = UnixStream::connect(&path).expect("client connects");
        drop(client); // immediate close, no bytes sent
        let result = handle.join().expect("server thread joins");
        assert!(result.is_ok());
    }

    #[test]
    fn socket_error_display_messages_are_stable() {
        assert_eq!(SocketError::Bind("x".to_owned()).to_string(), "socket bind failed: x");
        assert_eq!(SocketError::Accept("x".to_owned()).to_string(), "socket accept failed: x");
        assert_eq!(SocketError::Io("x".to_owned()).to_string(), "socket io failed: x");
        let path = PathBuf::from("/tmp/occupied");
        assert_eq!(
            SocketError::PathOccupiedByNonSocket(path.clone()).to_string(),
            format!("'{}' exists and is not a socket; refusing to remove it", path.display())
        );
    }
}
