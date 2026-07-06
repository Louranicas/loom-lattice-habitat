//! `wait_parity` (T3.5, validation command: `cargo test -p ll-cli
//! wait_parity`) — proves the CLI's `--json` output for the four new T3.5
//! methods (`wait.pane`, `wait.output`, `readback.subscribe`,
//! `readback.dump`) is an EXACT protocol mirror of the daemon's socket
//! response, byte-comparable. Follows the exact three-layer pattern
//! `tests/json_parity.rs` established for the P2 methods; kept in its own
//! file (rather than appended to `json_parity.rs`) per this fiber's file
//! lease to avoid touching that file at all.

mod wait_parity {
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
        Envelope, Response, METHOD_READBACK_DUMP, METHOD_READBACK_SUBSCRIBE, METHOD_WAIT_OUTPUT,
        METHOD_WAIT_PANE,
    };
    use serde_json::{json, Value};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> std::io::Result<PathBuf> {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-wait-parity-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn wait_pane_params(pane_id: &str, until: &str, timeout_ms: u64) -> Value {
        json!({
            "pane_id": pane_id,
            "until": until,
            "timeout_ms": timeout_ms,
            "actor": "tester",
            "ts": "2026-07-06T12:00:00Z",
        })
    }

    fn wait_output_params(pane_id: &str, contains: &str, timeout_ms: u64) -> Value {
        json!({
            "pane_id": pane_id,
            "contains": contains,
            "timeout_ms": timeout_ms,
            "actor": "tester",
            "ts": "2026-07-06T12:00:00Z",
        })
    }

    // ── layer 1: no live socket needed ─────────────────────────────────────

    /// Dispatches `method`/`params` against a fresh, throwaway hub+state and
    /// asserts `ll_cli::output::render_json` reproduces `serde_json::to_string`
    /// for the resulting [`Response`] byte-for-byte. Mirrors
    /// `tests/json_parity.rs::assert_render_json_is_a_pure_wire_mirror`
    /// exactly (duplicated rather than shared, per this fiber's file lease —
    /// it must not edit `tests/json_parity.rs`).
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
    fn wait_pane_json_is_a_pure_wire_mirror_on_a_fast_timeout() {
        // A tiny timeout keeps this test fast: no pane will ever be seated
        // under this ledger, so the call reliably times out (a receipted
        // outcome, not an error) well within the test harness's patience.
        let response = assert_render_json_is_a_pure_wire_mirror(METHOD_WAIT_PANE, wait_pane_params("pane-ghost", "working", 5)).unwrap();
        assert!(response.is_success());
        assert_eq!(response.outcome.result().unwrap()["timed_out"], true);
    }

    #[test]
    fn wait_output_json_is_a_pure_wire_mirror_on_a_fast_timeout() {
        let response =
            assert_render_json_is_a_pure_wire_mirror(METHOD_WAIT_OUTPUT, wait_output_params("pane-ghost", "done", 5)).unwrap();
        assert!(response.is_success());
        assert_eq!(response.outcome.result().unwrap()["timed_out"], true);
    }

    #[test]
    fn wait_pane_malformed_params_json_is_a_pure_wire_mirror() {
        let response = assert_render_json_is_a_pure_wire_mirror(METHOD_WAIT_PANE, json!({"nonsense": true})).unwrap();
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    #[test]
    fn readback_subscribe_json_is_a_pure_wire_mirror() {
        let response = assert_render_json_is_a_pure_wire_mirror(
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://spine"}),
        )
        .unwrap();
        assert!(response.is_success());
    }

    #[test]
    fn readback_subscribe_rejects_an_unknown_topic_json_is_a_pure_wire_mirror() {
        let response = assert_render_json_is_a_pure_wire_mirror(
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://bogus"}),
        )
        .unwrap();
        assert!(response.is_failure());
    }

    #[test]
    fn readback_dump_json_is_a_pure_wire_mirror_on_an_unknown_capture() {
        let response = assert_render_json_is_a_pure_wire_mirror(
            METHOD_READBACK_DUMP,
            json!({"capture_id": "cap-ghost", "actor": "tester", "ts": "2026-07-06T12:00:00Z"}),
        )
        .unwrap();
        assert!(response.is_failure());
        assert_eq!(response.outcome.error().unwrap().code, 8);
    }

    #[test]
    fn readback_dump_malformed_params_json_is_a_pure_wire_mirror() {
        let response = assert_render_json_is_a_pure_wire_mirror(METHOD_READBACK_DUMP, json!({"nonsense": true})).unwrap();
        assert!(response.is_failure());
        assert_eq!(
            response.outcome.error().map(|e| e.code),
            Some(ll_protocol::CODE_INVALID_PARAMS)
        );
    }

    // ── layer 2: a real ephemeral socket, raw byte capture ────────────────

    /// Binds an ephemeral `lattice.sock` served by `ll_daemon`'s own socket
    /// module (dispatching through a fresh, per-test `TopicHub`/`ApiState`)
    /// and returns the socket path. Mirrors `tests/json_parity.rs::spawn_daemon`
    /// (a fresh, empty bay authority is fine here -- none of these tests seat
    /// a loom).
    fn spawn_daemon() -> std::io::Result<PathBuf> {
        let dir = unique_test_dir()?;
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path)?;
        let hub = TopicHub::new();
        let state = Arc::new(ApiState::new());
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
    /// request, and returns both the parsed [`Response`] and the raw
    /// (trimmed) response line exactly as it came off the wire. Mirrors
    /// `tests/json_parity.rs::raw_call`.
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
    fn raw_socket_response_matches_render_json_for_wait_pane_timeout() {
        let path = spawn_daemon().unwrap();
        let (response, wire) = raw_call(&path, 1, METHOD_WAIT_PANE, wait_pane_params("pane-ghost", "working", 5)).unwrap();
        assert!(response.is_success());
        assert_eq!(ll_cli::output::render_json(&response), wire);
    }

    #[test]
    fn raw_socket_response_matches_render_json_for_wait_output_timeout() {
        let path = spawn_daemon().unwrap();
        let (response, wire) = raw_call(&path, 1, METHOD_WAIT_OUTPUT, wait_output_params("pane-ghost", "done", 5)).unwrap();
        assert!(response.is_success());
        assert_eq!(ll_cli::output::render_json(&response), wire);
    }

    #[test]
    fn raw_socket_response_matches_render_json_across_readback_subscribe_then_dump() {
        let path = spawn_daemon().unwrap();
        let (subscribe_response, subscribe_wire) = raw_call(
            &path,
            1,
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://spine"}),
        )
        .unwrap();
        assert!(subscribe_response.is_success());
        assert_eq!(ll_cli::output::render_json(&subscribe_response), subscribe_wire);

        let (dump_response, dump_wire) = raw_call(
            &path,
            2,
            METHOD_READBACK_DUMP,
            json!({"capture_id": "cap-1", "actor": "tester", "ts": "2026-07-06T12:00:00Z"}),
        )
        .unwrap();
        assert!(dump_response.is_success());
        assert_eq!(ll_cli::output::render_json(&dump_response), dump_wire);
        assert_eq!(dump_response.outcome.result().unwrap()["frames"], json!([]));
    }

    #[test]
    fn raw_socket_response_matches_render_json_for_readback_dump_on_an_unknown_capture() {
        let path = spawn_daemon().unwrap();
        let (response, wire) = raw_call(
            &path,
            1,
            METHOD_READBACK_DUMP,
            json!({"capture_id": "cap-ghost", "actor": "tester", "ts": "2026-07-06T12:00:00Z"}),
        )
        .unwrap();
        assert!(response.is_failure());
        assert_eq!(ll_cli::output::render_json(&response), wire);
    }

    // ── layer 3: the real compiled `lattice` binary ───────────────────────

    fn lattice_bin() -> &'static str {
        env!("CARGO_BIN_EXE_lattice")
    }

    /// Spawns `lattice --json <args>` against the daemon at `socket_dir`,
    /// returning its trimmed stdout. Mirrors
    /// `tests/json_parity.rs::run_cli_json`.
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
    fn cli_wait_pane_json_matches_a_raw_socket_call() {
        // `wait.pane` mints a receipt into the daemon's shared chain, so its
        // response text is state-dependent (`receipt_id` advances with every
        // call against the SAME daemon instance). To keep this a true
        // byte-for-byte comparison, the CLI's call and the raw comparison
        // call each get their OWN freshly booted daemon (each starting from
        // an empty chain, so both independently mint `wait-0000`) rather
        // than sharing one daemon and observing its second call.
        let cli_path = spawn_daemon().unwrap();
        let cli_socket_dir = cli_path.parent().unwrap();
        let cli_output = run_cli_json(
            cli_socket_dir,
            &[
                "wait",
                "pane",
                "pane-ghost",
                "--until",
                "working",
                "--timeout-ms",
                "5",
                "--actor",
                "tester",
                "--ts",
                "2026-07-06T12:00:00Z",
            ],
        )
        .unwrap();
        let raw_path = spawn_daemon().unwrap();
        let (_response, wire) = raw_call(&raw_path, 1, METHOD_WAIT_PANE, wait_pane_params("pane-ghost", "working", 5)).unwrap();
        assert_eq!(cli_output, wire);
    }

    #[test]
    fn cli_readback_subscribe_json_matches_a_raw_socket_call() {
        let path = spawn_daemon().unwrap();
        let socket_dir = path.parent().unwrap();
        let cli_output = run_cli_json(socket_dir, &["readback", "subscribe", "cap-1", "--topic", "lattice://spine"]).unwrap();
        let (_response, wire) = raw_call(
            &path,
            1,
            METHOD_READBACK_SUBSCRIBE,
            json!({"capture_id": "cap-1", "topic": "lattice://spine"}),
        )
        .unwrap();
        assert_eq!(cli_output, wire);
    }
} // mod wait_parity
