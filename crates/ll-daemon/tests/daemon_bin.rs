//! In-process integration tests for the `lattice-daemon` process runtime
//! (T2.d): startup, socket permissions, client round trips over a real UDS
//! connection, and clean shutdown — exercised entirely through `ll_daemon`'s
//! **public** API (`ll_daemon::runtime`, `ll_daemon::socket`,
//! `ll_daemon::degrade`), the way an external consumer of this crate would.
//!
//! This file never spawns the `lattice-daemon` **binary** as a child
//! process (no `std::process::Command`): every "daemon" here is a real
//! [`ll_daemon::runtime::DaemonHandle`] running in-process, on its own
//! background threads, within this test binary — exactly what
//! `bin/lattice-daemon.rs`'s `main` does, minus the outer `while` loop that
//! only exists to keep a real OS process alive. Every test that creates a
//! handle unconditionally calls [`ll_daemon::runtime::DaemonHandle::
//! shutdown`] before returning (including on the failure paths that matter
//! here), so no background thread outlives this test binary's own run —
//! there are no stray processes, and no stray daemon threads left polling a
//! socket nobody is using anymore.
//!
//! Runtime-internal scheduling/aggregation behavior (the probe loop's
//! transport injection, the exact shutdown-chunking cadence, etc.) is
//! covered by `ll_daemon::runtime`'s own `#[cfg(test)]` unit suite, which
//! can reach private items this file cannot; this file's job is the
//! black-box contract.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ll_daemon::degrade::{probe_daemon_presence, DaemonPresence};
use ll_daemon::runtime::{bind_and_serve, DaemonConfig, RuntimeError};
use ll_protocol::{Envelope, MessageId, Response};
use serde_json::json;

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Every test gets its own socket/log directory so parallel `cargo test`
/// runs never collide on the same socket path.
///
/// Returns a `Result` rather than unwrapping internally: this is a plain
/// helper function, not itself `#[test]`-attributed, so `clippy.toml`'s
/// `allow-expect-in-tests`/`allow-unwrap-in-tests` do NOT exempt it (that
/// exemption is keyed off the calling item literally carrying `#[test]`/
/// `#[cfg(test)]`, which a bare helper in an integration-test file does
/// not) — every caller here is a `#[test]` fn itself, so it `.expect()`s
/// the `Result` this returns at the call site instead (same idiom
/// `ll-cli/tests/bay_cli.rs`'s `workspace_root` already establishes).
fn unique_test_dir() -> std::io::Result<PathBuf> {
    let counter = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ll-daemon-daemon-bin-test-{}-{}",
        std::process::id(),
        counter
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// A hermetic config: probe loop disabled (never touches a real network
/// from this black-box suite) and a short accept-poll interval (shutdown
/// honored quickly). See [`unique_test_dir`]'s docs for why this returns a
/// `Result` instead of unwrapping internally.
fn hermetic_config() -> std::io::Result<(PathBuf, DaemonConfig)> {
    let dir = unique_test_dir()?;
    let mut cfg = DaemonConfig::without_probes(dir.clone(), dir.join("lattice-daemon.log"));
    cfg.accept_poll_interval = Duration::from_millis(5);
    Ok((dir, cfg))
}

fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() && start.elapsed() < timeout {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Sends one `{id, method, params}` request over a fresh connection to
/// `socket_path` and returns the decoded [`Response`] — the same
/// newline-delimited JSON framing `ll-cli`'s real `LatticeClient` uses,
/// reimplemented here with nothing but `std` so this integration suite
/// depends on no other workspace crate beyond `ll-protocol`/`ll-daemon`
/// themselves. See [`unique_test_dir`]'s docs for why this returns a
/// `Result` instead of unwrapping internally.
fn call(
    socket_path: &std::path::Path,
    method: &str,
    params: serde_json::Value,
) -> Result<Response, Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(socket_path)?;
    let envelope = Envelope::new(MessageId::Number(1), method, params)?;
    let mut line = serde_json::to_string(&envelope)?;
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader.read_line(&mut response_line)?;
    Ok(serde_json::from_str(response_line.trim())?)
}

// ── startup ──────────────────────────────────────────────────────────────

#[test]
fn daemon_binds_a_socket_file_that_exists() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    assert!(handle.socket_path().exists());
    handle.shutdown();
}

#[test]
fn daemon_socket_is_mode_0600() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let mode = std::fs::metadata(handle.socket_path())
        .expect("stat socket")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "socket must never be group/other accessible");
    handle.shutdown();
}

#[test]
fn daemon_socket_parent_dir_is_mode_0700() {
    let (dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let mode = std::fs::metadata(&dir).expect("stat parent").permissions().mode();
    assert_eq!(mode & 0o777, 0o700, "the umask window must be closed structurally");
    handle.shutdown();
}

#[test]
fn daemon_log_file_exists_after_startup() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    assert!(handle.log_path().exists(), "lifecycle events must go to a FILE, not inherited stderr");
    handle.shutdown();
}

#[test]
fn daemon_log_file_records_the_bind_and_ready_lifecycle() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let log = std::fs::read_to_string(handle.log_path()).expect("read log");
    assert!(log.contains("starting"));
    assert!(log.contains("ready"));
    handle.shutdown();
}

#[test]
fn daemon_refuses_a_socket_path_occupied_by_a_regular_file() {
    let (dir, cfg) = hermetic_config().expect("hermetic config");
    std::fs::write(cfg.socket_path(), b"not a socket").expect("write blocking file");
    // `DaemonHandle` (the `Ok` type) does not implement `Debug`, so a plain
    // `match` stands in for `Result::expect_err`/`unwrap_err`.
    match bind_and_serve(&cfg) {
        Err(err) => assert!(matches!(err, RuntimeError::Socket(_))),
        Ok(_handle) => panic!("must refuse a path occupied by a regular file"),
    }
    assert!(dir.join("lattice.sock").exists(), "the blocking file must be left alone");
}

#[test]
fn daemon_config_socket_path_matches_the_bound_handles_socket_path() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let expected = cfg.socket_path();
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    assert_eq!(handle.socket_path(), expected);
    handle.shutdown();
}

// ── presence probing across the lifecycle ───────────────────────────────

#[test]
fn presence_is_absent_before_any_daemon_binds() {
    let dir = unique_test_dir().expect("create unique test dir");
    let socket_path = dir.join("lattice.sock");
    assert_eq!(probe_daemon_presence(&socket_path), DaemonPresence::Absent);
}

#[test]
fn presence_is_listening_while_the_daemon_is_up() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    assert_eq!(probe_daemon_presence(handle.socket_path()), DaemonPresence::Listening);
    handle.shutdown();
}

#[test]
fn presence_is_absent_not_stale_after_a_clean_shutdown() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let socket_path = handle.socket_path().to_path_buf();
    handle.shutdown();
    assert_eq!(
        probe_daemon_presence(&socket_path),
        DaemonPresence::Absent,
        "a clean shutdown must unlink the socket, never leave a dead node behind"
    );
}

// ── client round trips over the real accept loop ────────────────────────

#[test]
fn a_client_can_connect_and_receive_a_successful_response() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let response = call(handle.socket_path(), "loom.list", json!(null)).expect("call succeeds");
    assert!(response.is_success());
    handle.shutdown();
}

#[test]
fn an_unwired_method_returns_a_failure_response_not_a_dropped_connection() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let response = call(handle.socket_path(), "daemon.status", json!(null)).expect("call succeeds");
    assert!(response.is_failure());
    handle.shutdown();
}

#[test]
fn a_malformed_request_line_gets_a_parse_error_response() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let mut stream = UnixStream::connect(handle.socket_path()).expect("connects");
    stream.write_all(b"{not valid json\n").expect("write malformed line");
    stream.shutdown(std::net::Shutdown::Write).expect("shutdown write half");
    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader.read_line(&mut response_line).expect("read response");
    let response: Response = serde_json::from_str(response_line.trim()).expect("valid response envelope");
    assert!(response.is_failure());
    handle.shutdown();
}

#[test]
fn a_full_loom_create_then_seat_then_state_sequence_round_trips() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    // HIGH-1: `loom.seat` now resolves the bay's envelope from the
    // daemon's authoritative registry, never from the caller's own
    // `bay_envelope` wire claim — this black-box round trip supplies a
    // fixture registry declaring exactly the bay id/envelope this test
    // seats into, standing in for a loaded `bays/<id>.toml` manifest.
    let cfg = cfg.with_bay_authority(std::collections::BTreeMap::from([(
        "bay-command".to_string(),
        ll_loom::LoomEnvelope::LocalWrite,
    )]));
    let handle = bind_and_serve(&cfg).expect("binds and serves");

    let contract_json = json!({
        "schema": "habitat.loom_contract.v1",
        "schema_version": "1.1.0",
        "contract_version": "0.1.0",
        "identity": {
            "loom_id": "loom-daemon-bin-test",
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

    let create = call(
        handle.socket_path(),
        ll_protocol::METHOD_LOOM_CREATE,
        json!({"contract_json": contract_json}),
    )
    .expect("call succeeds");
    assert!(create.is_success());

    let seat = call(
        handle.socket_path(),
        ll_protocol::METHOD_LOOM_SEAT,
        json!({
            "loom_id": "loom-daemon-bin-test",
            "bay_id": "bay-command",
            "seat_id": "seat-1",
            "memory_token": "mem-abc",
            "bay_envelope": "local_write",
            "actor": "tester",
            "ts": "2026-07-06T12:00:00Z",
        }),
    )
    .expect("call succeeds");
    assert!(seat.is_success());

    let state = call(
        handle.socket_path(),
        ll_protocol::METHOD_LOOM_STATE,
        json!({"loom_id": "loom-daemon-bin-test"}),
    )
    .expect("call succeeds");
    assert!(state.is_success());
    assert_eq!(
        state.outcome.result().expect("success result")["state"],
        "seated"
    );

    handle.shutdown();
}

#[test]
fn ten_sequential_client_connections_all_succeed() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    for _ in 0..10 {
        let response = call(handle.socket_path(), "loom.list", json!(null)).expect("call succeeds");
        assert!(response.is_success());
    }
    handle.shutdown();
}

#[test]
fn connections_served_counter_reaches_the_expected_count() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    for _ in 0..3 {
        let _ = call(handle.socket_path(), "loom.list", json!(null)).expect("call succeeds");
    }
    wait_until(Duration::from_secs(2), || handle.connections_served() >= 3);
    assert!(handle.connections_served() >= 3);
    handle.shutdown();
}

// ── shutdown behavior ────────────────────────────────────────────────────

#[test]
fn after_shutdown_a_new_connection_attempt_fails() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let socket_path = handle.socket_path().to_path_buf();
    handle.shutdown();
    assert!(UnixStream::connect(&socket_path).is_err());
}

#[test]
fn shutdown_after_request_shutdown_still_completes_cleanly() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    handle.request_shutdown();
    std::thread::sleep(Duration::from_millis(50));
    handle.shutdown();
}

#[test]
fn a_daemon_can_rebind_the_same_socket_dir_after_a_prior_clean_shutdown() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let first = bind_and_serve(&cfg).expect("first bind");
    first.shutdown();
    let second = bind_and_serve(&cfg).expect("rebinds cleanly");
    let response = call(second.socket_path(), "loom.list", json!(null)).expect("call succeeds");
    assert!(response.is_success());
    second.shutdown();
}

#[test]
fn shutdown_with_a_connection_still_open_does_not_hang() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    let _lingering = UnixStream::connect(handle.socket_path()).expect("connects, never used");
    let started = Instant::now();
    handle.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown must not block indefinitely on a lingering client"
    );
}

// ── multiple independent daemons ─────────────────────────────────────────

#[test]
fn two_daemons_in_independent_directories_serve_independently() {
    let (_dir_a, cfg_a) = hermetic_config().expect("hermetic config");
    let (_dir_b, cfg_b) = hermetic_config().expect("hermetic config");
    let handle_a = bind_and_serve(&cfg_a).expect("binds a");
    let handle_b = bind_and_serve(&cfg_b).expect("binds b");

    assert_ne!(handle_a.socket_path(), handle_b.socket_path());
    assert!(call(handle_a.socket_path(), "loom.list", json!(null))
        .expect("call succeeds")
        .is_success());
    assert!(call(handle_b.socket_path(), "loom.list", json!(null))
        .expect("call succeeds")
        .is_success());

    let socket_path_b = handle_b.socket_path().to_path_buf();
    handle_a.shutdown();
    assert!(socket_path_b.exists(), "shutting down a must never touch b's socket");
    assert!(call(&socket_path_b, "loom.list", json!(null))
        .expect("call succeeds")
        .is_success());
    handle_b.shutdown();
}

// ── the probe loop stays off unless configured on ───────────────────────

#[test]
fn fleet_vitals_topic_is_never_published_when_probes_are_disabled() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    assert_eq!(cfg.probe_interval, None);
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    // give any (incorrectly-spawned) background sweep a chance to run
    // before asserting its absence.
    std::thread::sleep(Duration::from_millis(50));
    assert!(handle.hub().latest("lattice://command/fleet_vitals").is_none());
    handle.shutdown();
}

#[test]
fn api_state_and_hub_are_empty_immediately_after_a_fresh_bind() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    assert_eq!(handle.api_state().loom_count(), 0);
    assert_eq!(handle.api_state().bay_count(), 0);
    assert!(handle.hub().known_topics().is_empty());
    handle.shutdown();
}

#[test]
fn is_shutdown_requested_reflects_an_explicit_request() {
    let (_dir, cfg) = hermetic_config().expect("hermetic config");
    let handle = bind_and_serve(&cfg).expect("binds and serves");
    assert!(!handle.is_shutdown_requested());
    handle.request_shutdown();
    assert!(handle.is_shutdown_requested());
    handle.shutdown();
}
