//! Daemon-down behavior + file-snapshot cache (`DESIGN_P1.md` T1.1 contract:
//! "degrade.rs (daemon-down behavior + file-snapshot cache; KV strictly
//! read-only)").
//!
//! Three concerns live here:
//!
//! 1. [`CachedFrame`] — the honest wrapper that forces any frame served
//!    from the snapshot cache (rather than the live [`crate::hub::TopicHub`])
//!    to render [`crate::topics::FrameState::Stale`], matching
//!    `TAB_TOPOLOGY_AND_GLASS.md` §7's "Service death (habitat-wide): Spine
//!    survives on cached probes + atuin KV; explicitly marked `⟨cache⟩`".
//! 2. [`write_snapshot`]/[`read_snapshot`] — a plain JSON file the daemon
//!    can persist its last-known-good topic state to, so a restart (or a
//!    reader that cannot reach the socket) has something honest to serve.
//! 3. [`probe_daemon_presence`] — a read-only liveness check against the
//!    socket path itself (never a KV write, never a service touch).
//! 4. [`ReadOnlyKv`] — a get-only trait so any KV-backed producer (e.g. the
//!    later `campaigns` topic) is type-level incapable of writing atuin KV
//!    from this daemon (LL-GENESIS BUILD LAW: "never write atuin kv").

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::topics::{FrameState, TopicFrame};

const MAX_DEGRADE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// A snapshot/cache read-write failure.
#[derive(Debug)]
pub enum DegradeError {
    /// The snapshot file could not be read or written.
    Io(String),
    /// The snapshot file's contents did not decode as the expected shape.
    Decode(String),
}

impl core::fmt::Display for DegradeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DegradeError::Io(reason) => write!(f, "snapshot io failed: {reason}"),
            DegradeError::Decode(reason) => write!(f, "snapshot decode failed: {reason}"),
        }
    }
}

impl std::error::Error for DegradeError {}

/// A frame plus whether it came from the live hub or the on-disk cache.
///
/// Constructing a [`CachedFrame::cached`] always forces
/// [`FrameState::Stale`] onto the wrapped frame — cached data is never
/// permitted to render green, no matter what state it carried when it was
/// written (the `shortcut-over-ground-truth` law, transitively enforced at
/// the type level rather than left to every call site to remember).
#[derive(Debug, Clone, PartialEq)]
pub struct CachedFrame {
    /// The frame itself (its `state` is forced to
    /// [`FrameState::Stale`] whenever `from_cache` is `true`).
    pub frame: TopicFrame,
    /// `true` if this frame was served from the on-disk snapshot rather
    /// than the live hub.
    pub from_cache: bool,
}

impl CachedFrame {
    /// Wraps a frame read live from the hub (not from cache).
    #[must_use]
    pub fn live(frame: TopicFrame) -> Self {
        Self {
            frame,
            from_cache: false,
        }
    }

    /// Wraps a frame served from the on-disk snapshot cache, forcing its
    /// state to [`FrameState::Stale`].
    #[must_use]
    pub fn cached(mut frame: TopicFrame) -> Self {
        frame.state = FrameState::Stale;
        Self {
            frame,
            from_cache: true,
        }
    }
}

/// Resolves the frame to serve for one topic: the live hub frame if one
/// exists, else the cached snapshot frame (forced to
/// [`FrameState::Stale`]), else `None`.
#[must_use]
pub fn resolve_frame(hub_frame: Option<TopicFrame>, snapshot: Option<&TopicFrame>) -> Option<CachedFrame> {
    match hub_frame {
        Some(frame) => Some(CachedFrame::live(frame)),
        None => snapshot.cloned().map(CachedFrame::cached),
    }
}

/// Writes `frames` to `path` as a single JSON object keyed by topic name
/// (`BTreeMap` for deterministic, diffable output).
///
/// # Errors
///
/// Returns [`DegradeError::Io`] if the file cannot be created/written, or
/// [`DegradeError::Decode`] if `frames` fails to serialize (should not
/// normally occur — [`TopicFrame`]'s payload is always valid JSON).
pub fn write_snapshot(path: &Path, frames: &BTreeMap<String, TopicFrame>) -> Result<(), DegradeError> {
    let text = serde_json::to_string_pretty(frames).map_err(|err| DegradeError::Decode(err.to_string()))?;
    let parent = path.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let filename = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| DegradeError::Io(format!("snapshot path '{}' has no UTF-8 filename", path.display())))?;
    let dir_fd = crate::persist::fdio::pin_directory(parent, true)
        .map_err(|err| DegradeError::Io(format!("{err:?}")))?;
    crate::persist::fdio::write_exclusive(&dir_fd, filename, path, text.as_bytes())
        .map_err(|err| DegradeError::Io(format!("{err:?}")))
}

/// Reads back a snapshot written by [`write_snapshot`].
///
/// # Errors
///
/// Returns [`DegradeError::Io`] if the file cannot be read, or
/// [`DegradeError::Decode`] if its contents do not parse as the expected
/// `BTreeMap<String, TopicFrame>` shape.
pub fn read_snapshot(path: &Path) -> Result<BTreeMap<String, TopicFrame>, DegradeError> {
    let parent = path.parent().filter(|value| !value.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let filename = path
        .file_name()
        .ok_or_else(|| DegradeError::Io(format!("snapshot path '{}' has no filename", path.display())))?;
    let dir_fd = crate::persist::fdio::pin_directory(parent, false)
        .map_err(|err| DegradeError::Io(format!("{err:?}")))?;
    let bytes = crate::persist::fdio::read_bounded_no_follow(
        &dir_fd,
        filename,
        path,
        MAX_DEGRADE_SNAPSHOT_BYTES,
    )
    .map_err(|err| DegradeError::Io(format!("{err:?}")))?
    .ok_or_else(|| DegradeError::Io(format!("snapshot '{}' does not exist", path.display())))?;
    let text = String::from_utf8(bytes).map_err(|err| DegradeError::Decode(err.to_string()))?;
    serde_json::from_str(&text).map_err(|err| DegradeError::Decode(err.to_string()))
}

/// Whether a daemon appears to be present at a given socket path, as
/// observed purely by filesystem state + a single read-only connect probe
/// (never a KV write, never a service touch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonPresence {
    /// No socket file exists at the path at all.
    Absent,
    /// A socket file exists but nothing answers `connect(2)` on it (the
    /// daemon died without cleaning up — the classic "stale socket").
    Stale,
    /// A socket file exists and something accepted the connect probe.
    Listening,
}

/// Probes whether a daemon is present at `socket_path`, without sending any
/// protocol bytes — connect-and-immediately-drop is enough to distinguish
/// "nothing there", "stale (refused)", and "something is listening".
#[must_use]
pub fn probe_daemon_presence(socket_path: &Path) -> DaemonPresence {
    if std::fs::symlink_metadata(socket_path).is_err() {
        return DaemonPresence::Absent;
    }
    match UnixStream::connect(socket_path) {
        Ok(stream) => {
            drop(stream);
            DaemonPresence::Listening
        }
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => DaemonPresence::Stale,
        // Any other connect failure (permission denied, etc.) is still
        // honestly "not confirmed listening" — fold it into Stale rather
        // than fabricating Listening.
        Err(_) => DaemonPresence::Stale,
    }
}

/// A read-only key-value getter. Deliberately carries **no** write/set
/// method: LL-GENESIS BUILD LAW forbids this daemon from ever writing atuin
/// KV, and this trait makes "read-only" a type-level property rather than
/// a convention a future caller could accidentally violate.
pub trait ReadOnlyKv {
    /// Returns the current value of `key`, or `None` if absent.
    fn get(&self, key: &str) -> Option<String>;
}

/// An in-memory [`ReadOnlyKv`] fixture for tests (and, later, the
/// snapshot-backed fallback view when the real KV backend is unreachable).
#[derive(Debug, Clone, Default)]
pub struct InMemoryKv {
    values: BTreeMap<String, String>,
}

impl InMemoryKv {
    /// Builds a KV fixture from an explicit key/value list.
    #[must_use]
    pub fn from_entries(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            values: entries.into_iter().collect(),
        }
    }
}

impl ReadOnlyKv for InMemoryKv {
    fn get(&self, key: &str) -> Option<String> {
        self.values.get(key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        probe_daemon_presence, read_snapshot, resolve_frame, write_snapshot, CachedFrame,
        DaemonPresence, DegradeError, InMemoryKv, ReadOnlyKv,
    };
    use crate::topics::{FrameState, TopicFrame};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let counter = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ll-daemon-degrade-test-{}-{}",
            std::process::id(),
            counter
        ));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn sample_frame(topic: &str, sequence: u64) -> TopicFrame {
        TopicFrame::new(topic, sequence, 0, FrameState::Live, json!({"n": sequence}))
            .expect("registered topic")
    }

    // ── CachedFrame ─────────────────────────────────────────────────────

    #[test]
    fn live_wrapper_preserves_the_frames_state() {
        let frame = sample_frame("lattice://spine", 1);
        let cached = CachedFrame::live(frame.clone());
        assert_eq!(cached.frame.state, FrameState::Live);
        assert!(!cached.from_cache);
        assert_eq!(cached.frame.payload, frame.payload);
    }

    #[test]
    fn cached_wrapper_forces_stale_state() {
        let frame = sample_frame("lattice://spine", 1);
        let cached = CachedFrame::cached(frame);
        assert_eq!(cached.frame.state, FrameState::Stale);
        assert!(cached.from_cache);
    }

    #[test]
    fn cached_wrapper_forces_stale_even_when_source_was_down() {
        let mut frame = sample_frame("lattice://spine", 1);
        frame.state = FrameState::Down;
        let cached = CachedFrame::cached(frame);
        assert_eq!(cached.frame.state, FrameState::Stale, "cache never renders anything but stale");
    }

    #[test]
    fn cached_wrapper_preserves_payload_and_sequence() {
        let frame = sample_frame("lattice://spine", 42);
        let cached = CachedFrame::cached(frame);
        assert_eq!(cached.frame.sequence, 42);
        assert_eq!(cached.frame.payload, json!({"n": 42}));
    }

    // ── resolve_frame ────────────────────────────────────────────────────

    #[test]
    fn resolve_frame_prefers_the_live_hub_frame() {
        let live = sample_frame("lattice://spine", 5);
        let snapshot = sample_frame("lattice://spine", 1);
        let resolved = resolve_frame(Some(live.clone()), Some(&snapshot)).expect("some frame");
        assert!(!resolved.from_cache);
        assert_eq!(resolved.frame.sequence, 5);
    }

    #[test]
    fn resolve_frame_falls_back_to_snapshot_when_hub_has_nothing() {
        let snapshot = sample_frame("lattice://spine", 1);
        let resolved = resolve_frame(None, Some(&snapshot)).expect("falls back");
        assert!(resolved.from_cache);
        assert_eq!(resolved.frame.state, FrameState::Stale);
    }

    #[test]
    fn resolve_frame_is_none_when_neither_source_has_data() {
        assert!(resolve_frame(None, None).is_none());
    }

    // ── snapshot round trip ──────────────────────────────────────────────

    #[test]
    fn write_then_read_snapshot_round_trips() {
        let dir = unique_test_dir();
        let path = dir.join("snapshot.json");
        let mut frames = BTreeMap::new();
        frames.insert("lattice://spine".to_owned(), sample_frame("lattice://spine", 3));
        frames.insert(
            "lattice://navigator".to_owned(),
            sample_frame("lattice://navigator", 9),
        );
        write_snapshot(&path, &frames).expect("writes");
        let restored = read_snapshot(&path).expect("reads back");
        assert_eq!(restored, frames);
    }

    #[test]
    fn write_snapshot_produces_readable_json_on_disk() {
        let dir = unique_test_dir();
        let path = dir.join("snapshot.json");
        let mut frames = BTreeMap::new();
        frames.insert("lattice://spine".to_owned(), sample_frame("lattice://spine", 1));
        write_snapshot(&path, &frames).expect("writes");
        let raw = std::fs::read_to_string(&path).expect("readable file");
        assert!(raw.contains("lattice://spine"));
    }

    #[test]
    fn read_snapshot_of_missing_file_is_an_io_error() {
        let dir = unique_test_dir();
        let path = dir.join("does-not-exist.json");
        let err = read_snapshot(&path).expect_err("missing file must error");
        assert!(matches!(err, DegradeError::Io(_)));
    }

    #[test]
    fn read_snapshot_of_malformed_json_is_a_decode_error() {
        let dir = unique_test_dir();
        let path = dir.join("bad.json");
        std::fs::write(&path, b"not json").expect("write malformed file");
        let err = read_snapshot(&path).expect_err("malformed json must error");
        assert!(matches!(err, DegradeError::Decode(_)));
    }

    #[test]
    fn empty_snapshot_round_trips_as_an_empty_map() {
        let dir = unique_test_dir();
        let path = dir.join("empty.json");
        write_snapshot(&path, &BTreeMap::new()).expect("writes empty map");
        let restored = read_snapshot(&path).expect("reads back");
        assert!(restored.is_empty());
    }

    #[test]
    fn overwriting_a_snapshot_replaces_its_contents() {
        let dir = unique_test_dir();
        let path = dir.join("snapshot.json");
        let mut first = BTreeMap::new();
        first.insert("lattice://spine".to_owned(), sample_frame("lattice://spine", 1));
        write_snapshot(&path, &first).expect("first write");
        let mut second = BTreeMap::new();
        second.insert("lattice://navigator".to_owned(), sample_frame("lattice://navigator", 2));
        write_snapshot(&path, &second).expect("second write overwrites");
        let restored = read_snapshot(&path).expect("reads back");
        assert_eq!(restored, second);
    }

    // ── daemon presence ─────────────────────────────────────────────────

    #[test]
    fn probe_daemon_presence_is_absent_when_nothing_exists() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        assert_eq!(probe_daemon_presence(&path), DaemonPresence::Absent);
    }

    #[test]
    fn probe_daemon_presence_is_stale_for_an_unlistened_socket_file() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        drop(listener); // file remains, nothing listening
        assert_eq!(probe_daemon_presence(&path), DaemonPresence::Stale);
    }

    #[test]
    fn probe_daemon_presence_is_listening_for_a_live_listener() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        assert_eq!(probe_daemon_presence(&path), DaemonPresence::Listening);
        drop(listener);
    }

    #[test]
    fn probe_daemon_presence_is_stale_not_absent_for_a_non_socket_regular_file() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        std::fs::write(&path, b"not a socket").expect("write regular file");
        assert_eq!(probe_daemon_presence(&path), DaemonPresence::Stale);
    }

    // ── ReadOnlyKv ──────────────────────────────────────────────────────

    #[test]
    fn in_memory_kv_returns_none_for_missing_key() {
        let kv = InMemoryKv::default();
        assert_eq!(kv.get("missing"), None);
    }

    #[test]
    fn in_memory_kv_returns_the_stored_value() {
        let kv = InMemoryKv::from_entries([("factory.authorize.example".to_owned(), "armed".to_owned())]);
        assert_eq!(kv.get("factory.authorize.example"), Some("armed".to_owned()));
    }

    #[test]
    fn in_memory_kv_from_entries_accepts_multiple_pairs() {
        let kv = InMemoryKv::from_entries([
            ("a".to_owned(), "1".to_owned()),
            ("b".to_owned(), "2".to_owned()),
        ]);
        assert_eq!(kv.get("a"), Some("1".to_owned()));
        assert_eq!(kv.get("b"), Some("2".to_owned()));
    }

    #[test]
    fn read_only_kv_trait_object_only_exposes_get() {
        // Compile-time proof, not a runtime assertion: a `dyn ReadOnlyKv`
        // can only be asked to `get`. If a `set`/`put` method ever existed
        // it would be reachable here too — this test exists so a future
        // signature change to the trait is at least forced through this
        // call site.
        let kv: Box<dyn ReadOnlyKv> = Box::new(InMemoryKv::default());
        assert_eq!(kv.get("anything"), None);
    }

    #[test]
    fn degrade_error_display_messages_are_stable() {
        assert_eq!(DegradeError::Io("x".to_owned()).to_string(), "snapshot io failed: x");
        assert_eq!(
            DegradeError::Decode("x".to_owned()).to_string(),
            "snapshot decode failed: x"
        );
    }
}
