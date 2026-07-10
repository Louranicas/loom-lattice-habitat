//! `json_parity` (T2.3, validation command: `cargo test -p ll-cli
//! json_parity`) — proves the CLI's `--json` output is an EXACT protocol
//! mirror of the daemon's socket response, byte-comparable.
//!
//! Three layers of proof, from least to most infrastructure:
//!
//! 1. **No live socket needed** (the minimum bar the acceptance criteria
//!    names): for every implemented method, dispatch an [`Envelope`]
//!    in-process via `ll_daemon::api::dispatch` and assert
//!    `ll_cli::output::render_json` reproduces `serde_json::to_string`'s own
//!    output for that [`Response`] exactly — i.e. `render_json` is a pure,
//!    unmodified mirror function, never a reshaping/relabeling step.
//! 2. **A real (test-scoped, ephemeral) socket, raw byte capture**: bind a
//!    throwaway `lattice.sock`, serve it via `ll_daemon`'s own socket
//!    module, and compare `render_json` of the parsed [`Response`] against
//!    the literal bytes that came off the wire for that exact call.
//! 3. **The actual compiled `lattice` binary**, spawned as a subprocess
//!    against the same ephemeral socket (mirroring `tests/bay_cli.rs`'s
//!    established pattern), for a handful of read-only/idempotent verbs —
//!    the strongest, most literal proof that `cmd::<noun>::run`'s `--json`
//!    branch produces byte-identical text to a direct socket dispatch.
//!
//! Helper-function convention (mirrors `tests/bay_cli.rs`'s own documented
//! rule): plain helper functions return `Result`/propagate failures rather
//! than calling `.unwrap()`/`.expect()` internally — `clippy.toml`'s
//! `allow-unwrap-in-tests` exempts only `#[test]` functions themselves, so
//! every fallible helper call is unwrapped at its `#[test]` call site.

// Everything lives inside a `json_parity` module (rather than as bare
// top-level items) so that `cargo test -p ll-cli json_parity` — the
// acceptance criteria's literal validation command — selects every test
// here by substring match against its fully qualified name
// (`json_parity::<test>`), not just whichever file cargo happens to be
// running.
mod json_parity {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    use ll_daemon::api::{dispatch, ApiState};
    use ll_daemon::hub::TopicHub;
    use ll_protocol::{
        Envelope, Response, METHOD_BAY_GET, METHOD_BAY_LIST, METHOD_DISPATCH_DRAIN, METHOD_DISPATCH_RUN,
        METHOD_DISPATCH_STATUS, METHOD_EVENTS_SUBSCRIBE, METHOD_LOOM_CREATE, METHOD_LOOM_LIST,
        METHOD_LOOM_SEAT, METHOD_LOOM_STATE, METHOD_PANE_LIST, METHOD_WAIT_LOOM,
    };
    use serde_json::{json, Value};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_test_dir() -> std::io::Result<PathBuf> {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("ll-cli-json-parity-test-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn contract_json(loom_id: &str) -> String {
    json!({
        "schema": "habitat.loom_contract.v1",
        "schema_version": "1.1.0",
        "contract_version": "0.1.0",
        "identity": {
            "loom_id": loom_id,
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
    .to_string()
}

fn seat_params(loom_id: &str, bay_id: &str) -> Value {
    json!({
        "loom_id": loom_id,
        "bay_id": bay_id,
        "seat_id": "seat-1",
        "memory_token": "mem-abc",
        "bay_envelope": "local_write",
        "actor": "tester",
        "ts": "2026-07-06T12:00:00Z",
    })
}

// ── layer 1: no live socket needed ─────────────────────────────────────────

/// Dispatches `method`/`params` against a fresh, throwaway hub+state and
/// asserts `ll_cli::output::render_json` reproduces `serde_json::to_string`
/// for the resulting [`Response`] byte-for-byte. No socket of any kind is
/// bound for this assertion.
///
/// # Errors
///
/// Returns a description string if `method` fails method-name validation or
/// the resulting [`Response`] somehow fails to serialize (unreachable for
/// this workspace's own types, but propagated rather than panicked, per the
/// module docs' helper-function convention).
fn assert_render_json_is_a_pure_wire_mirror(method: &str, params: Value) -> Result<Response, String> {
    let hub = TopicHub::new();
    let state = ApiState::new();
    let envelope = Envelope::new(1u64, method, params).map_err(|err| err.to_string())?;
    let response = dispatch(&hub, &state, envelope);
    let wire_bytes = serde_json::to_string(&response).map_err(|err| err.to_string())?;
    assert_eq!(
        ll_cli::output::render_json(&response),
        wire_bytes,
        "render_json must reproduce the wire bytes exactly for method '{method}'"
    );
    Ok(response)
}

#[test]
fn loom_list_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_LOOM_LIST, json!(null)).unwrap();
}

#[test]
fn loom_create_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(
        METHOD_LOOM_CREATE,
        json!({"contract_json": contract_json("loom-mirror-create")}),
    )
    .unwrap();
}

#[test]
fn loom_state_json_is_a_pure_wire_mirror_on_an_unknown_loom() {
    let response = assert_render_json_is_a_pure_wire_mirror(METHOD_LOOM_STATE, json!({"loom_id": "ghost"})).unwrap();
    assert!(response.is_failure(), "unknown loom must fail, not fabricate a state");
}

#[test]
fn loom_seat_json_is_a_pure_wire_mirror_on_an_unknown_loom() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_LOOM_SEAT, seat_params("ghost", "bay-command")).unwrap();
}

#[test]
fn pane_list_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_PANE_LIST, json!(null)).unwrap();
}

#[test]
fn bay_list_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_BAY_LIST, json!(null)).unwrap();
}

#[test]
fn bay_get_json_is_a_pure_wire_mirror_on_an_unknown_bay() {
    let response = assert_render_json_is_a_pure_wire_mirror(METHOD_BAY_GET, json!({"bay_id": "bay-ghost"})).unwrap();
    assert!(response.is_failure());
}

#[test]
fn wait_loom_json_is_a_pure_wire_mirror_on_an_unknown_loom() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_WAIT_LOOM, json!({"loom_id": "ghost", "until": "seated"}))
        .unwrap();
}

#[test]
fn dispatch_status_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_DISPATCH_STATUS, json!(null)).unwrap();
}

#[test]
fn dispatch_run_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_DISPATCH_RUN, json!({"target": "bay:command", "task": "gate"}))
        .unwrap();
}

#[test]
fn dispatch_drain_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_DISPATCH_DRAIN, json!(null)).unwrap();
}

#[test]
fn events_subscribe_json_is_a_pure_wire_mirror() {
    assert_render_json_is_a_pure_wire_mirror(METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://spine"]}))
        .unwrap();
}

#[test]
fn unknown_method_json_is_a_pure_wire_mirror() {
    let response = assert_render_json_is_a_pure_wire_mirror("not.a.real.method", json!(null)).unwrap();
    assert!(response.is_failure());
    assert_eq!(
        response.outcome.error().map(|e| e.code),
        Some(ll_protocol::CODE_METHOD_NOT_FOUND)
    );
}

#[test]
fn receipt_list_json_is_a_pure_wire_mirror_and_is_not_wired() {
    let response = assert_render_json_is_a_pure_wire_mirror(ll_protocol::METHOD_RECEIPT_LIST, json!(null)).unwrap();
    assert!(response.is_failure(), "receipt.* is B4 scope, never a fabricated success");
}

#[test]
fn malformed_params_json_is_a_pure_wire_mirror() {
    let response = assert_render_json_is_a_pure_wire_mirror(METHOD_LOOM_STATE, json!({"nonsense": true})).unwrap();
    assert!(response.is_failure());
    assert_eq!(
        response.outcome.error().map(|e| e.code),
        Some(ll_protocol::CODE_INVALID_PARAMS)
    );
}

    // ---- P5/T5.5: status.substrate ---------------------------------------------

    /// `status.substrate` is not one of `ll-protocol`'s own `METHOD_*`
    /// constants (P5-1, `SPEC_p5-ops-resolutions_LL20260707.md` §1) — this
    /// suite uses the literal wire string, matching
    /// `ll_daemon::api::METHOD_STATUS_SUBSTRATE` /
    /// `ll_cli::cmd::status::METHOD_STATUS_SUBSTRATE` byte-for-byte.
    const METHOD_STATUS_SUBSTRATE: &str = "status.substrate";

    #[test]
    fn status_substrate_json_is_a_pure_wire_mirror() {
        let response = assert_render_json_is_a_pure_wire_mirror(METHOD_STATUS_SUBSTRATE, json!(null)).unwrap();
        assert!(response.is_success(), "status.substrate must never wire-fail on no params");
    }

    #[test]
    fn status_substrate_json_result_carries_the_services_and_substrates_sections() {
        let response = assert_render_json_is_a_pure_wire_mirror(METHOD_STATUS_SUBSTRATE, json!(null)).unwrap();
        let result = response.outcome.result().unwrap().clone();
        assert!(result.get("services").is_some());
        assert!(result.get("substrates").is_some());
    }

// ── layer 2: a real ephemeral socket, raw byte capture ────────────────────

/// Binds an ephemeral `lattice.sock` served by `ll_daemon`'s own socket
/// module (dispatching through a fresh, per-test `TopicHub`/`ApiState`) and
/// returns the socket path. The listener thread accepts connections for as
/// long as the test process runs; each call opens (and this test file
/// closes) its own short-lived connection, mirroring how both `LatticeClient`
/// and the real `lattice` binary use the socket.
///
/// The served `ApiState` is seeded with a fixture authoritative bay
/// registry (`bay-command`/`bay-e2e`, both `local_write`) standing in for a
/// loaded `bays/<id>.toml` manifest (HIGH-1: `loom.seat` no longer trusts a
/// caller-supplied `bay_envelope` claim for an unknown bay id) — every seat
/// call this suite makes targets one of these two fixture ids.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if the directory cannot be
/// created or the listener cannot bind.
fn spawn_daemon() -> std::io::Result<PathBuf> {
    let dir = unique_test_dir()?;
    let path = dir.join("lattice.sock");
    let listener = UnixListener::bind(&path)?;
    let hub = TopicHub::new();
    let bay_authority = std::collections::BTreeMap::from([
        ("bay-command".to_string(), ll_loom::LoomEnvelope::LocalWrite),
        ("bay-e2e".to_string(), ll_loom::LoomEnvelope::LocalWrite),
    ]);
    let state = Arc::new(ApiState::with_bay_authority(bay_authority));
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let hub = hub.clone();
            let state = Arc::clone(&state);
            let _ = ll_daemon::socket::serve_connection(stream, move |envelope| dispatch(&hub, &state, envelope));
        }
    });
    Ok(path)
}

/// Opens a fresh connection to `path`, sends one `{id, method, params}`
/// request, and returns both the parsed [`Response`] and the raw (trimmed)
/// response line exactly as it came off the wire.
///
/// # Errors
///
/// Returns a description string if connecting, building the envelope,
/// writing the request, reading the response, or parsing it fails.
fn raw_call(path: &Path, id: u64, method: &str, params: Value) -> Result<(Response, String), String> {
    let mut stream = UnixStream::connect(path).map_err(|err| err.to_string())?;
    let envelope = Envelope::new(id, method, params).map_err(|err| err.to_string())?;
    let mut line = serde_json::to_string(&envelope).map_err(|err| err.to_string())?;
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|err| err.to_string())?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|err| err.to_string())?;
    let mut reader = BufReader::new(&stream);
    let mut response_line = String::new();
    reader.read_line(&mut response_line).map_err(|err| err.to_string())?;
    let trimmed = response_line.trim().to_string();
    let response: Response = serde_json::from_str(&trimmed).map_err(|err| err.to_string())?;
    Ok((response, trimmed))
}

#[test]
fn raw_socket_response_matches_render_json_for_loom_list() {
    let path = spawn_daemon().unwrap();
    let (response, wire) = raw_call(&path, 1, METHOD_LOOM_LIST, json!(null)).unwrap();
    assert_eq!(ll_cli::output::render_json(&response), wire);
}

#[test]
fn raw_socket_response_matches_render_json_across_a_create_seat_state_sequence() {
    let path = spawn_daemon().unwrap();
    let contract = contract_json("loom-e2e-1");
    let (create_response, create_wire) =
        raw_call(&path, 1, METHOD_LOOM_CREATE, json!({"contract_json": contract})).unwrap();
    assert!(create_response.is_success());
    assert_eq!(ll_cli::output::render_json(&create_response), create_wire);

    let (seat_response, seat_wire) =
        raw_call(&path, 2, METHOD_LOOM_SEAT, seat_params("loom-e2e-1", "bay-command")).unwrap();
    assert!(seat_response.is_success());
    assert_eq!(ll_cli::output::render_json(&seat_response), seat_wire);

    let (state_response, state_wire) =
        raw_call(&path, 3, METHOD_LOOM_STATE, json!({"loom_id": "loom-e2e-1"})).unwrap();
    assert_eq!(ll_cli::output::render_json(&state_response), state_wire);
    assert_eq!(state_response.outcome.result().unwrap()["state"], "seated");
}

#[test]
fn raw_socket_response_matches_render_json_for_bay_get_after_seating() {
    let path = spawn_daemon().unwrap();
    let contract = contract_json("loom-e2e-2");
    raw_call(&path, 1, METHOD_LOOM_CREATE, json!({"contract_json": contract})).unwrap();
    raw_call(&path, 2, METHOD_LOOM_SEAT, seat_params("loom-e2e-2", "bay-e2e")).unwrap();
    let (response, wire) = raw_call(&path, 3, METHOD_BAY_GET, json!({"bay_id": "bay-e2e"})).unwrap();
    assert!(response.is_success());
    assert_eq!(ll_cli::output::render_json(&response), wire);
}

#[test]
fn raw_socket_response_matches_render_json_for_wait_loom_after_seating() {
    let path = spawn_daemon().unwrap();
    let contract = contract_json("loom-e2e-3");
    raw_call(&path, 1, METHOD_LOOM_CREATE, json!({"contract_json": contract})).unwrap();
    raw_call(&path, 2, METHOD_LOOM_SEAT, seat_params("loom-e2e-3", "bay-e2e")).unwrap();
    let (response, wire) = raw_call(
        &path,
        3,
        METHOD_WAIT_LOOM,
        json!({"loom_id": "loom-e2e-3", "until": "seated"}),
    )
    .unwrap();
    assert_eq!(response.outcome.result().unwrap()["reached"], true);
    assert_eq!(ll_cli::output::render_json(&response), wire);
}

#[test]
fn raw_socket_response_matches_render_json_across_dispatch_run_status_drain() {
    let path = spawn_daemon().unwrap();
    let (run_response, run_wire) = raw_call(&path, 1, METHOD_DISPATCH_RUN, json!({"target": "t", "task": "x"})).unwrap();
    assert_eq!(ll_cli::output::render_json(&run_response), run_wire);

    let (status_response, status_wire) = raw_call(&path, 2, METHOD_DISPATCH_STATUS, json!(null)).unwrap();
    assert_eq!(status_response.outcome.result().unwrap()["pending"], true);
    assert_eq!(ll_cli::output::render_json(&status_response), status_wire);

    let (drain_response, drain_wire) = raw_call(&path, 3, METHOD_DISPATCH_DRAIN, json!(null)).unwrap();
    assert_eq!(drain_response.outcome.result().unwrap()["drained"], true);
    assert_eq!(ll_cli::output::render_json(&drain_response), drain_wire);
}

#[test]
fn raw_socket_response_matches_render_json_for_a_protocol_error() {
    let path = spawn_daemon().unwrap();
    let (response, wire) = raw_call(&path, 1, "bogus.method", json!(null)).unwrap();
    assert!(response.is_failure());
    assert_eq!(ll_cli::output::render_json(&response), wire);
}

#[test]
fn raw_socket_response_matches_render_json_for_status_substrate() {
    let path = spawn_daemon().unwrap();
    let (response, wire) = raw_call(&path, 1, METHOD_STATUS_SUBSTRATE, json!(null)).unwrap();
    assert!(response.is_success());
    assert_eq!(ll_cli::output::render_json(&response), wire);
}

// ── layer 3: the real compiled `lattice` binary ───────────────────────────

fn lattice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lattice")
}

/// Spawns `lattice --json <args>` against the daemon at `socket_dir`,
/// returning its trimmed stdout.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] if the process cannot even be
/// spawned.
fn run_cli_json(socket_dir: &Path, args: &[&str]) -> std::io::Result<String> {
    let mut full_args = vec!["--json"];
    full_args.extend_from_slice(args);
    let output = Command::new(lattice_bin())
        .args(&full_args)
        .env("XDG_RUNTIME_DIR", socket_dir)
        .output()?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[test]
fn cli_loom_list_json_matches_a_raw_socket_call() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["loom", "list"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_LOOM_LIST, json!(null)).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_bay_list_json_matches_a_raw_socket_call() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["bay", "list"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_BAY_LIST, json!(null)).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_pane_list_json_matches_a_raw_socket_call() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["pane", "list"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_PANE_LIST, json!(null)).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_dispatch_status_json_matches_a_raw_socket_call() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["dispatch", "status"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_DISPATCH_STATUS, json!(null)).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_events_subscribe_json_matches_a_raw_socket_call() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["events", "subscribe", "--topics", "lattice://spine"]).unwrap();
    let (_response, wire) =
        raw_call(&path, 1, METHOD_EVENTS_SUBSCRIBE, json!({"topics": ["lattice://spine"]})).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_loom_state_json_matches_a_raw_socket_call_for_an_unknown_loom() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["loom", "state", "ghost"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_LOOM_STATE, json!({"loom_id": "ghost"})).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_bay_get_json_matches_a_raw_socket_call_for_an_unknown_bay() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["bay", "get", "bay-ghost"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_BAY_GET, json!({"bay_id": "bay-ghost"})).unwrap();
    assert_eq!(cli_output, wire);
}

#[test]
fn cli_status_json_matches_a_raw_socket_call() {
    let path = spawn_daemon().unwrap();
    let socket_dir = path.parent().unwrap();
    let cli_output = run_cli_json(socket_dir, &["status"]).unwrap();
    let (_response, wire) = raw_call(&path, 1, METHOD_STATUS_SUBSTRATE, json!(null)).unwrap();
    assert_eq!(cli_output, wire);
}
} // mod json_parity
