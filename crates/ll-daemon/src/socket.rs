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
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ll_protocol::{validate_method_name, Envelope, MessageId, ProtocolError, Response};

/// The canonical socket file name (`DESIGN_P1.md` §1/`ARCHITECTURE_CRATES.md`
/// §3/§4): `lattice.sock`.
pub const SOCKET_FILE_NAME: &str = "lattice.sock";

/// Maximum encoded request frame accepted by the control socket.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// Maximum encoded response frame emitted by the control socket.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum requests served on one connection before the peer reconnects.
pub const MAX_REQUESTS_PER_CONNECTION: usize = 256;

/// Read and write deadline for socket I/O. Handler deadlines are enforced
/// separately by the API layer.
pub const IO_DEADLINE_SECS: u64 = 30;

/// A socket setup or IO failure.
#[derive(Debug, PartialEq, Eq)]
pub enum SocketError {
    /// The socket path was already occupied by a non-socket file (refused
    /// to remove it — only a stale UDS socket file is ever cleaned up).
    PathOccupiedByNonSocket(PathBuf),
    /// A live listener already owns the requested socket path.
    SocketAlreadyActive(PathBuf),
    /// `bind(2)` (or the surrounding filesystem setup) failed.
    Bind(String),
    /// `accept(2)` failed.
    Accept(String),
    /// A read or write on an accepted connection failed.
    Io(String),
    /// `XDG_RUNTIME_DIR` was unset/empty and the strict resolver refuses to
    /// invent a fallback location for a security-sensitive socket (SHO P2
    /// carry-over: never silently bind in `/tmp`).
    NoRuntimeDir,
    /// `XDG_RUNTIME_DIR` was present but was not an absolute, traversal-free
    /// path suitable for a security-sensitive socket.
    UnsafeRuntimeDir(PathBuf),
    /// The runtime directory is not owned by the daemon process's uid.
    RuntimeDirOwnerMismatch {
        /// The daemon process's uid.
        expected: u32,
        /// The directory owner's uid.
        actual: u32,
    },
    /// An accepted peer is not owned by the daemon process's uid.
    PeerUidMismatch {
        /// The daemon process's uid.
        expected: u32,
        /// The uid reported by `SO_PEERCRED` for the peer.
        actual: u32,
    },
}

impl core::fmt::Display for SocketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SocketError::PathOccupiedByNonSocket(path) => {
                write!(f, "'{}' exists and is not a socket; refusing to remove it", path.display())
            }
            SocketError::SocketAlreadyActive(path) => {
                write!(f, "'{}' already has a live listener; refusing to unlink it", path.display())
            }
            SocketError::Bind(reason) => write!(f, "socket bind failed: {reason}"),
            SocketError::Accept(reason) => write!(f, "socket accept failed: {reason}"),
            SocketError::Io(reason) => write!(f, "socket io failed: {reason}"),
            SocketError::NoRuntimeDir => write!(
                f,
                "XDG_RUNTIME_DIR is unset/empty; refusing to fall back to a shared \
                 temp directory for a security-sensitive socket"
            ),
            SocketError::UnsafeRuntimeDir(path) => write!(
                f,
                "XDG_RUNTIME_DIR '{}' is not an absolute, traversal-free path",
                path.display()
            ),
            SocketError::RuntimeDirOwnerMismatch { expected, actual } => write!(
                f,
                "runtime directory uid {actual} does not match daemon uid {expected}"
            ),
            SocketError::PeerUidMismatch { expected, actual } => {
                write!(f, "socket peer uid {actual} does not match daemon uid {expected}")
            }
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
///
/// This permissive resolver remains for non-security-sensitive callers
/// (e.g. scratch/diagnostic paths). The real `lattice.sock` bind path never
/// uses it — see [`resolve_runtime_dir_strict`]/[`bind_secure`], which
/// refuse the temp-dir fallback outright (SHO P2 carry-over: a `/tmp`
/// fallback for the UDS control socket is a shared, world-writable
/// directory on most systems — silently binding there is a real exposure,
/// not a graceful degradation).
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

/// Resolves the runtime directory the socket lives under, **refusing** the
/// `std::env::temp_dir` fallback that [`resolve_runtime_dir`] uses.
///
/// An unset, empty, or whitespace-only `XDG_RUNTIME_DIR` is a fail-closed
/// condition here: [`SocketError::NoRuntimeDir`] is returned instead of
/// silently choosing a shared temp directory. This is the resolver
/// [`bind_secure`] uses for the real UDS control socket.
///
/// # Errors
///
/// Returns [`SocketError::NoRuntimeDir`] if `xdg_runtime_dir` is `None` or
/// contains only whitespace.
pub fn resolve_runtime_dir_strict(xdg_runtime_dir: Option<&str>) -> Result<PathBuf, SocketError> {
    match xdg_runtime_dir {
        Some(dir) if !dir.trim().is_empty() => {
            let path = PathBuf::from(dir);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                return Err(SocketError::UnsafeRuntimeDir(path));
            }
            Ok(path)
        }
        _ => Err(SocketError::NoRuntimeDir),
    }
}

/// Resolves the runtime directory from the real process environment
/// (`XDG_RUNTIME_DIR`), applying the same fail-closed law as
/// [`resolve_runtime_dir_strict`].
///
/// # Errors
///
/// Returns [`SocketError::NoRuntimeDir`] if `XDG_RUNTIME_DIR` is unset,
/// empty, or whitespace-only in the real process environment.
pub fn default_runtime_dir_strict() -> Result<PathBuf, SocketError> {
    resolve_runtime_dir_strict(std::env::var("XDG_RUNTIME_DIR").ok().as_deref())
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
    let before = match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SocketError::Io(err.to_string())),
        Ok(metadata) => metadata,
    };
    if !before.file_type().is_socket() {
        return Err(SocketError::PathOccupiedByNonSocket(path.to_path_buf()));
    }
    match UnixStream::connect(path) {
        Ok(_) => return Err(SocketError::SocketAlreadyActive(path.to_path_buf())),
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SocketError::Io(format!("could not establish whether socket is stale: {err}"))),
    }
    let after = match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SocketError::Io(err.to_string())),
        Ok(metadata) => metadata,
    };
    if !after.file_type().is_socket() || before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(SocketError::Io("socket path changed during stale-socket verification".to_string()));
    }
    std::fs::remove_file(path).map_err(|err| SocketError::Io(err.to_string()))
}

/// The owner-only directory mode [`bind_secure`] enforces on the socket's
/// parent directory before ever calling `bind(2)`.
const SECURE_PARENT_DIR_MODE: u32 = 0o700;

/// Ensures `dir` exists and carries mode [`SECURE_PARENT_DIR_MODE`] (owner
/// `rwx`, no group/other bits at all), tightening it even if the directory
/// already existed with looser permissions.
///
/// This is the structural half of the umask fix: `std::os::unix::net::
/// UnixListener::bind` creates the socket inode with a mode governed by the
/// process umask, and this crate is `#![forbid(unsafe_code)]` so it cannot
/// call `libc::umask` directly to close that window. Locking the *parent
/// directory* down to owner-only **before** the bind call closes the same
/// hole structurally: no other user can traverse into the directory to
/// reach the socket path at all, no matter what transient mode the freshly
/// created socket file itself briefly carries.
fn ensure_secure_parent_dir(dir: &Path) -> Result<(), SocketError> {
    if dir.components().any(|component| matches!(component, std::path::Component::ParentDir)) {
        return Err(SocketError::Bind(format!(
            "runtime dir '{}' contains a parent traversal",
            dir.display()
        )));
    }
    let pinned = crate::persist::fdio::pin_directory(dir, true).map_err(|err| {
        SocketError::Bind(format!("failed to securely open runtime dir '{}': {err:?}", dir.display()))
    })?;
    let stat = rustix::fs::fstat(&pinned).map_err(|err| SocketError::Io(err.to_string()))?;
    let expected = rustix::process::getuid().as_raw();
    if stat.st_uid != expected {
        return Err(SocketError::RuntimeDirOwnerMismatch {
            expected,
            actual: stat.st_uid,
        });
    }
    rustix::fs::fchmod(&pinned, rustix::fs::Mode::from_bits_truncate(SECURE_PARENT_DIR_MODE))
        .map_err(|err| SocketError::Io(err.to_string()))
}

/// Returns the directory `path` should be created under before binding,
/// normalizing the "no parent component" case (`Path::new("lattice.sock")
/// .parent()` yields `Some("")`, an empty relative path) to `.` (the
/// current directory) rather than trying to secure a nonsensical empty
/// path.
fn secure_parent_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Binds a [`UnixListener`] at `path` with the umask-window closed: the
/// parent directory is created/tightened to owner-only
/// ([`SECURE_PARENT_DIR_MODE`]) **before** `bind(2)` runs, so no other user
/// can ever reach the socket path during the brief window between file
/// creation and this function's own `0600` `chmod` on the socket itself
/// (SHO P2 carry-over: "close the umask window ... the socket is NEVER
/// world-readable even transiently").
///
/// # Errors
///
/// Returns [`SocketError::Bind`] if the parent directory cannot be created,
/// [`SocketError::Io`] if tightening the parent directory's permissions or
/// the socket's own permissions fails, [`SocketError::PathOccupiedByNonSocket`]
/// if a non-socket file already occupies `path`, or [`SocketError::Bind`] if
/// the bind syscall itself fails.
pub fn bind_secure(path: &Path) -> Result<UnixListener, SocketError> {
    ensure_secure_parent_dir(&secure_parent_of(path))?;
    clear_stale_socket(path)?;
    let listener = UnixListener::bind(path).map_err(|err| SocketError::Bind(err.to_string()))?;
    let mut permissions = std::fs::metadata(path)
        .map_err(|err| SocketError::Io(err.to_string()))?
        .permissions();
    permissions.set_mode(0o600);
    std::fs::set_permissions(path, permissions).map_err(|err| SocketError::Io(err.to_string()))?;
    Ok(listener)
}

#[cfg(test)]
fn bind(path: &Path) -> Result<UnixListener, SocketError> {
    bind_secure(path)
}

/// Verifies that an accepted stream belongs to the same uid as this daemon.
#[cfg(target_os = "linux")]
pub(crate) fn verify_peer_uid(stream: &UnixStream) -> Result<(), SocketError> {
    let expected = rustix::process::getuid();
    let actual = rustix::net::sockopt::get_socket_peercred(stream)
        .map_err(|err| SocketError::Io(format!("failed to read socket peer credentials: {err}")))?
        .uid;
    if actual == expected {
        Ok(())
    } else {
        Err(SocketError::PeerUidMismatch {
            expected: expected.as_raw(),
            actual: actual.as_raw(),
        })
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn verify_peer_uid(_stream: &UnixStream) -> Result<(), SocketError> {
    Ok(())
}

/// Returns an actor label grounded in the accepted socket's kernel peer
/// credentials. Linux supplies both uid and pid via `SO_PEERCRED`; other
/// Unix targets retain the owner-only socket guarantee and identify the
/// local uid without claiming a peer pid the kernel API did not provide.
#[cfg(target_os = "linux")]
fn authenticated_peer_actor(stream: &UnixStream) -> Result<String, SocketError> {
    let expected = rustix::process::getuid();
    let credentials = rustix::net::sockopt::get_socket_peercred(stream)
        .map_err(|err| SocketError::Io(format!("failed to read socket peer credentials: {err}")))?;
    if credentials.uid != expected {
        return Err(SocketError::PeerUidMismatch {
            expected: expected.as_raw(),
            actual: credentials.uid.as_raw(),
        });
    }
    Ok(format!(
        "uds:uid={}:pid={}",
        credentials.uid.as_raw(),
        credentials.pid.as_raw_nonzero().get()
    ))
}

#[cfg(not(target_os = "linux"))]
fn authenticated_peer_actor(stream: &UnixStream) -> Result<String, SocketError> {
    verify_peer_uid(stream)?;
    Ok(format!("uds:uid={}", rustix::process::getuid().as_raw()))
}

enum BoundedLine {
    Eof,
    TooLarge,
    Line(String),
}

fn read_bounded_line(reader: &mut impl BufRead, max: usize) -> Result<BoundedLine, SocketError> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf().map_err(|err| SocketError::Io(err.to_string()))?;
        if buf.is_empty() {
            return Ok(BoundedLine::Eof);
        }
        if let Some(newline_at) = buf.iter().position(|byte| *byte == b'\n') {
            if line.len().saturating_add(newline_at) >= max {
                return Ok(BoundedLine::TooLarge);
            }
            line.extend_from_slice(&buf[..newline_at]);
            reader.consume(newline_at + 1);
            return String::from_utf8(line)
                .map(BoundedLine::Line)
                .map_err(|err| SocketError::Io(format!("request frame is not UTF-8: {err}")));
        }
        if line.len().saturating_add(buf.len()) >= max {
            return Ok(BoundedLine::TooLarge);
        }
        line.extend_from_slice(buf);
        let consumed = buf.len();
        reader.consume(consumed);
    }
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
    let line = match read_bounded_line(reader, MAX_REQUEST_BYTES)? {
        BoundedLine::Eof => return Ok(false),
        BoundedLine::TooLarge => {
            let response = Response::failure(
                MessageId::Number(0),
                ProtocolError::parse_error("request frame exceeds MAX_REQUEST_BYTES"),
            );
            let mut out = serde_json::to_string(&response).map_err(|err| SocketError::Io(err.to_string()))?;
            out.push('\n');
            writer.write_all(out.as_bytes()).map_err(|err| SocketError::Io(err.to_string()))?;
            return Ok(false);
        }
        BoundedLine::Line(line) => line,
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(true); // blank keep-alive line; nothing to dispatch
    }
    let response = match serde_json::from_str::<Envelope>(trimmed) {
        Ok(envelope) if validate_method_name(&envelope.method).is_ok() => dispatch(envelope),
        Ok(envelope) => Response::failure(
            envelope.id,
            ProtocolError::parse_error("invalid method name"),
        ),
        Err(err) => Response::failure(
            MessageId::Number(0),
            ProtocolError::parse_error(err.to_string()),
        ),
    };
    let response_id = response.id.clone();
    let mut out = serde_json::to_string(&response).map_err(|err| SocketError::Io(err.to_string()))?;
    if out.len() >= MAX_RESPONSE_BYTES {
        out = serde_json::to_string(&Response::failure(
            response_id,
            ProtocolError::internal("response exceeds MAX_RESPONSE_BYTES"),
        ))
        .map_err(|err| SocketError::Io(err.to_string()))?;
    }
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
    serve_authenticated_connection(stream, |_peer_actor, envelope| dispatch(envelope))
}

/// Serves one connection while supplying every dispatch with the
/// kernel-authenticated peer actor derived when the connection was
/// accepted. This is the runtime path for receipt-bearing methods: callers
/// cannot choose the identity ultimately written into a receipt.
pub(crate) fn serve_authenticated_connection<F>(stream: UnixStream, dispatch: F) -> Result<(), SocketError>
where
    F: Fn(&str, Envelope) -> Response,
{
    let peer_actor = authenticated_peer_actor(&stream)?;
    stream.set_nonblocking(false).map_err(|err| SocketError::Io(err.to_string()))?;
    let deadline = Some(Duration::from_secs(IO_DEADLINE_SECS));
    stream.set_read_timeout(deadline).map_err(|err| SocketError::Io(err.to_string()))?;
    stream.set_write_timeout(deadline).map_err(|err| SocketError::Io(err.to_string()))?;
    let read_half = stream.try_clone().map_err(|err| SocketError::Io(err.to_string()))?;
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;
    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        if !serve_one_message(&mut reader, &mut writer, |envelope| dispatch(&peer_actor, envelope))? {
            return Ok(());
        }
    }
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
        bind, bind_secure, clear_stale_socket, default_runtime_dir, default_runtime_dir_strict,
        ensure_secure_parent_dir, resolve_runtime_dir, resolve_runtime_dir_strict, secure_parent_of,
        serve_once, socket_path, SocketError, SECURE_PARENT_DIR_MODE, SOCKET_FILE_NAME,
    };
    use ll_protocol::{Envelope, MessageId, ProtocolError, Response};
    use std::io::{BufRead, BufReader, Write};
    use std::ops::Deref;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::thread;

    #[derive(Debug)]
    struct TestDir(tempfile::TempDir);

    impl AsRef<Path> for TestDir {
        fn as_ref(&self) -> &Path {
            self.0.path()
        }
    }

    impl Deref for TestDir {
        type Target = Path;

        fn deref(&self) -> &Self::Target {
            self.0.path()
        }
    }

    /// The `unique_test_dir` idiom (`ARCHITECTURE_CRATES.md` §6): every
    /// socket test gets its own directory so parallel `cargo test` runs
    /// never collide on the same socket path.
    fn unique_test_dir() -> TestDir {
        let prefix = format!("ll-daemon-socket-test-{}-", std::process::id());
        TestDir(
            tempfile::Builder::new()
                .prefix(&prefix)
                .tempdir()
                .expect("create randomized socket test dir"),
        )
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
        // The strict twin refuses the exact same input rather than
        // silently reaching for the shared temp directory (SHO P2
        // carry-over) — pinning both behaviors side by side at the point
        // where they diverge.
        assert_eq!(resolve_runtime_dir_strict(None), Err(SocketError::NoRuntimeDir));
    }

    #[test]
    fn resolve_runtime_dir_falls_back_on_empty_string() {
        let dir = resolve_runtime_dir(Some(""));
        assert_eq!(dir, std::env::temp_dir());
        assert_eq!(resolve_runtime_dir_strict(Some("")), Err(SocketError::NoRuntimeDir));
    }

    #[test]
    fn resolve_runtime_dir_falls_back_on_whitespace_only_string() {
        let dir = resolve_runtime_dir(Some("   "));
        assert_eq!(dir, std::env::temp_dir());
        assert_eq!(resolve_runtime_dir_strict(Some("   ")), Err(SocketError::NoRuntimeDir));
    }

    #[test]
    fn default_runtime_dir_returns_a_path() {
        // Whatever the real process environment carries, this must not
        // panic and must return a usable path.
        let dir = default_runtime_dir();
        assert!(!dir.as_os_str().is_empty());
    }

    // ── strict runtime dir resolver (refuses temp_dir fallback) ────────

    #[test]
    fn resolve_runtime_dir_strict_uses_the_supplied_value() {
        let dir = resolve_runtime_dir_strict(Some("/run/user/1000")).expect("valid value accepted");
        assert_eq!(dir, PathBuf::from("/run/user/1000"));
    }

    #[test]
    fn resolve_runtime_dir_strict_refuses_none() {
        let err = resolve_runtime_dir_strict(None).expect_err("must refuse");
        assert_eq!(err, SocketError::NoRuntimeDir);
    }

    #[test]
    fn resolve_runtime_dir_strict_refuses_empty_string() {
        let err = resolve_runtime_dir_strict(Some("")).expect_err("must refuse");
        assert_eq!(err, SocketError::NoRuntimeDir);
    }

    #[test]
    fn resolve_runtime_dir_strict_refuses_whitespace_only_string() {
        let err = resolve_runtime_dir_strict(Some("   ")).expect_err("must refuse");
        assert_eq!(err, SocketError::NoRuntimeDir);
    }

    #[test]
    fn resolve_runtime_dir_strict_never_returns_the_shared_temp_dir() {
        // Even if the temp dir happens to be a plausible-looking runtime
        // path, the strict resolver must never invent it as a fallback.
        for input in [None, Some(""), Some("   "), Some("\t\n")] {
            let err = resolve_runtime_dir_strict(input).expect_err("must refuse");
            assert_eq!(err, SocketError::NoRuntimeDir);
        }
    }

    #[test]
    fn resolve_runtime_dir_strict_refuses_relative_and_parent_traversal_paths() {
        for raw in ["relative/path", "/run/user/1000/../1000"] {
            let err = resolve_runtime_dir_strict(Some(raw)).expect_err("unsafe path must be refused");
            assert!(matches!(err, SocketError::UnsafeRuntimeDir(_)));
        }
    }

    #[test]
    fn default_runtime_dir_strict_matches_the_env_backed_call() {
        // Whatever XDG_RUNTIME_DIR carries in this real process, the
        // strict/permissive pair must agree except in the refusal case.
        let strict = default_runtime_dir_strict();
        match std::env::var("XDG_RUNTIME_DIR") {
            Ok(value) if !value.trim().is_empty() => {
                assert_eq!(strict, resolve_runtime_dir_strict(Some(&value)));
            }
            _ => {
                assert_eq!(strict, Err(SocketError::NoRuntimeDir));
            }
        }
    }

    #[test]
    fn no_runtime_dir_error_display_is_stable_and_explanatory() {
        let text = SocketError::NoRuntimeDir.to_string();
        assert!(text.contains("XDG_RUNTIME_DIR"));
        assert!(!text.is_empty());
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

    #[test]
    fn unique_test_dir_removes_its_tree_on_drop() {
        let path = {
            let dir = unique_test_dir();
            let path = dir.to_path_buf();
            std::fs::write(dir.join("fixture"), b"temporary").expect("write fixture");
            assert!(path.exists());
            path
        };
        assert!(
            !path.exists(),
            "test directory must be removed when its guard drops"
        );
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

    #[test]
    fn clear_stale_socket_refuses_to_unlink_a_live_listener() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind(&path).expect("listener binds");
        let err = clear_stale_socket(&path).expect_err("live listener must be preserved");
        assert!(matches!(err, SocketError::SocketAlreadyActive(_)));
        assert!(path.exists());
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

    // ── bind_secure: umask window closed ───────────────────────────────

    #[test]
    fn secure_parent_of_returns_the_actual_parent_for_a_nested_path() {
        let path = PathBuf::from("/run/user/1000/lattice.sock");
        assert_eq!(secure_parent_of(&path), PathBuf::from("/run/user/1000"));
    }

    #[test]
    fn secure_parent_of_normalizes_a_bare_filename_to_current_dir() {
        // `Path::new("lattice.sock").parent()` yields `Some("")`, an empty
        // relative path — this must resolve to `.`, never to an empty
        // (nonsensical) directory argument for `create_dir_all`/`chmod`.
        let path = PathBuf::from("lattice.sock");
        assert_eq!(secure_parent_of(&path), PathBuf::from("."));
    }

    #[test]
    fn secure_parent_of_handles_a_deeply_nested_path() {
        let path = PathBuf::from("/a/b/c/d/lattice.sock");
        assert_eq!(secure_parent_of(&path), PathBuf::from("/a/b/c/d"));
    }

    #[test]
    fn bind_secure_creates_the_socket_file() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind_secure(&path).expect("binds securely");
        assert!(path.exists());
    }

    #[test]
    fn bind_secure_sets_socket_mode_0600() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind_secure(&path).expect("binds securely");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn bind_secure_sets_parent_dir_mode_0700() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind_secure(&path).expect("binds securely");
        let mode = std::fs::metadata(&dir).expect("stat parent").permissions().mode();
        assert_eq!(mode & 0o777, SECURE_PARENT_DIR_MODE);
    }

    #[test]
    fn bind_secure_parent_dir_has_no_group_or_other_bits() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let _listener = bind_secure(&path).expect("binds securely");
        let mode = std::fs::metadata(&dir).expect("stat parent").permissions().mode();
        assert_eq!(mode & 0o077, 0, "group/other bits must be fully cleared");
    }

    #[test]
    fn bind_secure_tightens_a_preexisting_looser_parent_dir() {
        let dir = unique_test_dir();
        // Simulate a parent directory that pre-existed with a looser mode
        // (e.g. inherited from a permissive umask) before the daemon ever
        // ran — the fix must tighten it, not merely accept whatever mode
        // it finds.
        let mut permissions = std::fs::metadata(&dir).expect("stat").permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&dir, permissions).expect("loosen for the test");
        let path = socket_path(&dir);
        let _listener = bind_secure(&path).expect("binds securely");
        let mode = std::fs::metadata(&dir).expect("stat parent").permissions().mode();
        assert_eq!(mode & 0o777, SECURE_PARENT_DIR_MODE, "must have been tightened to owner-only");
    }

    #[test]
    fn bind_secure_creates_a_missing_parent_directory() {
        // Unlike `bind` (which fails outright when the parent is missing),
        // `bind_secure` establishes its own owner-only directory rather
        // than depending on some other, potentially-looser-permissioned
        // path having been prepared by someone else.
        let base = unique_test_dir();
        let nested = base.join("nested").join("runtime");
        assert!(!nested.exists());
        let path = socket_path(&nested);
        let _listener = bind_secure(&path).expect("creates the missing parent and binds");
        assert!(nested.exists());
        let mode = std::fs::metadata(&nested).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, SECURE_PARENT_DIR_MODE);
    }

    #[test]
    fn bind_secure_over_a_stale_socket_succeeds() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let first = bind_secure(&path).expect("first secure bind");
        drop(first);
        let second = bind_secure(&path).expect("re-bind over the stale socket file");
        drop(second);
    }

    #[test]
    fn bind_secure_refuses_a_path_occupied_by_a_regular_file() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        std::fs::write(&path, b"occupied").expect("write regular file");
        let err = bind_secure(&path).expect_err("must refuse");
        assert!(matches!(err, SocketError::PathOccupiedByNonSocket(_)));
    }

    #[test]
    fn bind_secure_fails_when_a_path_component_is_a_regular_file_not_a_dir() {
        let dir = unique_test_dir();
        let blocking_file = dir.join("blocked");
        std::fs::write(&blocking_file, b"not a directory").expect("write blocking file");
        let path = blocking_file.join("lattice.sock");
        let err = bind_secure(&path).expect_err("must fail: parent component is a regular file");
        assert!(matches!(err, SocketError::Bind(_)));
    }

    #[test]
    fn bind_secure_then_serve_once_round_trips_over_the_wire() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind_secure(&path).expect("binds securely");
        let handle = thread::spawn(move || serve_once(&listener, echo_dispatch));
        let mut client = UnixStream::connect(&path).expect("client connects");
        let envelope = Envelope::new(3u64, "ping", serde_json::json!({"ok": true})).expect("valid");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        client.write_all(line.as_bytes()).expect("write request");
        client.shutdown(std::net::Shutdown::Write).expect("shutdown write half");
        let mut reader = BufReader::new(&client);
        let mut response_line = String::new();
        reader.read_line(&mut response_line).expect("read response");
        let response: Response = serde_json::from_str(response_line.trim()).expect("valid response");
        assert!(response.is_success());
        drop(reader);
        drop(client);
        handle.join().expect("server thread joins").expect("server serves cleanly");
    }

    #[test]
    fn ensure_secure_parent_dir_is_idempotent() {
        let base = unique_test_dir();
        let dir = base.join("idempotent-check");
        ensure_secure_parent_dir(&dir).expect("first call creates+secures");
        ensure_secure_parent_dir(&dir).expect("second call is a no-op success");
        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, SECURE_PARENT_DIR_MODE);
    }

    #[test]
    fn secure_parent_dir_mode_constant_is_owner_only() {
        assert_eq!(SECURE_PARENT_DIR_MODE, 0o700);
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
    fn serve_one_message_refuses_an_oversized_frame_without_dispatching() {
        use std::cell::Cell;
        use std::io::Cursor;

        let mut input = vec![b'x'; super::MAX_REQUEST_BYTES];
        input.push(b'\n');
        let mut reader = Cursor::new(input);
        let mut writer = Vec::new();
        let dispatched = Cell::new(false);
        let keep_serving = super::serve_one_message(&mut reader, &mut writer, |envelope| {
            dispatched.set(true);
            echo_dispatch(envelope)
        })
        .expect("bounded refusal is a protocol response");
        assert!(!keep_serving);
        assert!(!dispatched.get());
        let response: Response = serde_json::from_slice(&writer).expect("valid refusal response");
        assert!(response.is_failure());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn authenticated_connection_supplies_kernel_peer_identity() {
        let dir = unique_test_dir();
        let path = socket_path(&dir);
        let listener = bind(&path).expect("binds");
        let handle = thread::spawn(move || {
            let (stream, _addr) = listener.accept().expect("accept");
            super::serve_authenticated_connection(stream, |actor, envelope| {
                Response::success(envelope.id, serde_json::json!({"actor": actor}))
            })
        });
        let mut client = UnixStream::connect(&path).expect("client connects");
        let envelope = Envelope::new(1u64, "ping", serde_json::json!(null)).expect("valid");
        let mut line = serde_json::to_string(&envelope).expect("serializes");
        line.push('\n');
        client.write_all(line.as_bytes()).expect("write request");
        client.shutdown(std::net::Shutdown::Write).expect("half close");
        let mut response_line = String::new();
        BufReader::new(client).read_line(&mut response_line).expect("read response");
        let response: Response = serde_json::from_str(response_line.trim()).expect("valid response");
        let expected = format!(
            "uds:uid={}:pid={}",
            rustix::process::getuid().as_raw(),
            std::process::id()
        );
        assert_eq!(response.outcome.result().and_then(|value| value["actor"].as_str()), Some(expected.as_str()));
        handle.join().expect("server joins").expect("server succeeds");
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
