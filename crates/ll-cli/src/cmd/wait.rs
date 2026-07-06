//! `lattice wait loom|pane|output` — Socket API v1 `wait.*` (T2.3/T3.5).
//!
//! # Two different waiting disciplines, by design
//!
//! [`WaitAction::Loom`] (T2.3) targets [`ll_protocol::METHOD_WAIT_LOOM`], a
//! single-shot state check (`ll_daemon::api` has no background lifecycle
//! driver for looms at this phase — see its module docs). A genuinely
//! blocking wait is implemented **here**, client-side, as a bounded poll
//! loop over repeated calls to that method.
//!
//! [`WaitAction::Pane`]/[`WaitAction::Output`] (T3.5) target
//! [`ll_protocol::METHOD_WAIT_PANE`]/[`ll_protocol::METHOD_WAIT_OUTPUT`],
//! which are genuine **server-side**, event-driven blocking waits
//! (`ll_daemon::waits::WaitLedger`, a `Condvar`-backed wait — never a
//! busy-poll). This leaf therefore makes exactly **one** call for either of
//! those two verbs: the daemon itself blocks the connection's worker thread
//! up to `--timeout-ms`, then returns a receipted outcome either way. Adding
//! a client-side poll loop on top of an already-blocking server call would
//! be redundant busy-work, not extra safety — the "no busy-poll" law this
//! module honors applies on both sides of the wire.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Subcommand;
use ll_protocol::{
    Response, WaitLoomParams, WaitLoomResult, WaitOutputParams, WaitPaneParams, METHOD_WAIT_LOOM,
    METHOD_WAIT_OUTPUT, METHOD_WAIT_PANE,
};
use serde_json::{json, Value};

use crate::client::LatticeClient;
use crate::output;

/// The default poll interval, in milliseconds, when `--timeout-ms` is set
/// but `--poll-interval-ms` is not (`wait loom` only).
const DEFAULT_POLL_INTERVAL_MS: u64 = 200;

/// The default server-side block timeout, in milliseconds, for `wait pane`/
/// `wait output` when `--timeout-ms` is not supplied — bounds every
/// server-side wait so a caller can never accidentally hang a daemon worker
/// thread indefinitely.
const DEFAULT_SERVER_TIMEOUT_MS: u64 = 30_000;

/// The default actor recorded on a `wait.pane`/`wait.output`/
/// `readback.dump` receipt when `--actor` is not supplied.
const DEFAULT_ACTOR: &str = "lattice-cli";

/// `lattice wait <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum WaitAction {
    /// Wait for a loom to reach a target lifecycle state (client-side bounded poll).
    Loom {
        /// The loom to wait on.
        loom_id: String,
        /// The target lifecycle state (canonical wire string).
        #[arg(long)]
        until: String,
        /// If set, poll (client-side) until the target state is reached or
        /// this many milliseconds elapse; if unset, check exactly once.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// The client-side poll cadence in milliseconds, used only when
        /// `--timeout-ms` is also set.
        #[arg(long, default_value_t = DEFAULT_POLL_INTERVAL_MS)]
        poll_interval_ms: u64,
    },
    /// Block (server-side, event-driven — one call) until a pane/seat
    /// reaches a target wire state.
    Pane {
        /// The pane/seat to wait on.
        pane_id: String,
        /// The target wire state string (e.g. `"working"`, `"idle"`).
        #[arg(long)]
        until: String,
        /// How long the daemon may block this connection before minting a
        /// `"wait.timeout"` receipt and returning.
        #[arg(long, default_value_t = DEFAULT_SERVER_TIMEOUT_MS)]
        timeout_ms: u64,
        /// Who/what issued this wait (recorded on the minted receipt).
        #[arg(long, default_value = DEFAULT_ACTOR)]
        actor: String,
        /// An RFC 3339 UTC timestamp for the minted receipt.
        #[arg(long)]
        ts: String,
    },
    /// Block (server-side, event-driven — one call) until a pane's latest
    /// captured output line contains a substring.
    Output {
        /// The pane to wait on.
        pane_id: String,
        /// The substring the pane's latest output line must contain.
        #[arg(long)]
        contains: String,
        /// How long the daemon may block this connection before minting a
        /// `"wait.timeout"` receipt and returning.
        #[arg(long, default_value_t = DEFAULT_SERVER_TIMEOUT_MS)]
        timeout_ms: u64,
        /// Who/what issued this wait (recorded on the minted receipt).
        #[arg(long, default_value = DEFAULT_ACTOR)]
        actor: String,
        /// An RFC 3339 UTC timestamp for the minted receipt.
        #[arg(long)]
        ts: String,
    },
}

/// Runs `lattice wait <verb>`, delegating to the matching Socket API v1
/// `wait.*` method over `client`.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: WaitAction) -> ExitCode {
    match action {
        WaitAction::Loom {
            loom_id,
            until,
            timeout_ms,
            poll_interval_ms,
        } => run_wait_loom(client, json, &loom_id, &until, timeout_ms, poll_interval_ms),
        WaitAction::Pane {
            pane_id,
            until,
            timeout_ms,
            actor,
            ts,
        } => {
            let params = serde_json::to_value(WaitPaneParams {
                pane_id,
                until,
                timeout_ms,
                actor,
                ts,
            })
            .unwrap_or(json!({}));
            run_server_wait(client, json, METHOD_WAIT_PANE, params)
        }
        WaitAction::Output {
            pane_id,
            contains,
            timeout_ms,
            actor,
            ts,
        } => {
            let params = serde_json::to_value(WaitOutputParams {
                pane_id,
                contains,
                timeout_ms,
                actor,
                ts,
            })
            .unwrap_or(json!({}));
            run_server_wait(client, json, METHOD_WAIT_OUTPUT, params)
        }
    }
}

/// Makes exactly ONE call to a server-side blocking wait method
/// (`wait.pane`/`wait.output`) and renders its response: the daemon itself
/// blocks up to the request's `timeout_ms`, so this leaf never adds its own
/// client-side poll loop on top (see this module's docs).
fn run_server_wait(client: &mut LatticeClient, json: bool, method: &str, params: Value) -> ExitCode {
    let response = match client.call(method, params) {
        Ok(response) => response,
        Err(err) => {
            eprintln!("lattice: {err}");
            return ExitCode::from(2);
        }
    };
    println!("{}", output::render(&response, json));
    if response.is_success() && wait_result_reached(&response) {
        ExitCode::SUCCESS
    } else {
        // Either a protocol-level failure, or an honest "timed out" outcome
        // -- both are reported as a non-zero exit, distinguishable from each
        // other only by inspecting the rendered response (never fabricated
        // as the same as success).
        ExitCode::FAILURE
    }
}

/// Returns `true` if `response` is a successful result carrying
/// `"reached": true` — shared by [`WaitAction::Pane`]/[`WaitAction::Output`]
/// since both [`ll_protocol::WaitPaneResult`]/[`ll_protocol::WaitOutputResult`]
/// carry the same `reached` field name.
fn wait_result_reached(response: &Response) -> bool {
    response
        .outcome
        .result()
        .and_then(|value| value.get("reached"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn run_wait_loom(
    client: &mut LatticeClient,
    json: bool,
    loom_id: &str,
    until: &str,
    timeout_ms: Option<u64>,
    poll_interval_ms: u64,
) -> ExitCode {
    let params = serde_json::to_value(WaitLoomParams {
        loom_id: loom_id.to_string(),
        until: until.to_string(),
        timeout_ms,
    })
    .unwrap_or(json!({}));

    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));

    loop {
        let response = match client.call(METHOD_WAIT_LOOM, params.clone()) {
            Ok(response) => response,
            Err(err) => {
                eprintln!("lattice: {err}");
                return ExitCode::from(2);
            }
        };
        if !response.is_success() || reached(&response) || deadline.is_none() {
            return render_and_finish(&response, json);
        }
        let Some(deadline) = deadline else {
            return render_and_finish(&response, json);
        };
        if Instant::now() >= deadline {
            return render_and_finish(&response, json);
        }
        std::thread::sleep(Duration::from_millis(poll_interval_ms));
    }
}

/// Returns `true` if `response` is a successful [`WaitLoomResult`] with
/// `reached == true`.
fn reached(response: &Response) -> bool {
    response
        .outcome
        .result()
        .and_then(|value| serde_json::from_value::<WaitLoomResult>(value.clone()).ok())
        .is_some_and(|result| result.reached)
}

fn render_and_finish(response: &Response, json: bool) -> ExitCode {
    println!("{}", output::render(response, json));
    if response.is_success() && reached(response) {
        ExitCode::SUCCESS
    } else if response.is_success() {
        // The call itself succeeded but the target state was never reached
        // within the (optional) timeout — an honest, non-fabricated
        // "still waiting" outcome, not the same as a protocol error.
        ExitCode::FAILURE
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use ll_protocol::{ProtocolError, Response};
    use serde_json::json;

    use super::{run, WaitAction};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-wait-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn serve_sequence(dir: &std::path::Path, results: Vec<serde_json::Value>) {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        let results = Arc::new(Mutex::new(results.into_iter()));
        thread::spawn(move || {
            for _ in 0..100 {
                let Ok((stream, _addr)) = listener.accept() else {
                    return;
                };
                let results = Arc::clone(&results);
                let _ = ll_daemon::socket::serve_connection(stream, move |envelope| {
                    let mut guard = results.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    match guard.next() {
                        Some(result) => Response::success(envelope.id, result),
                        None => Response::success(envelope.id, json!({"loom_id": "x", "state": "?", "reached": false})),
                    }
                });
            }
        });
    }

    #[test]
    fn wait_without_timeout_makes_exactly_one_call() {
        let dir = unique_test_dir();
        serve_sequence(&dir, vec![json!({"loom_id": "loom-1", "state": "drafted", "reached": false})]);
        let path = dir.join("lattice.sock");
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Loom {
                loom_id: "loom-1".to_string(),
                until: "seated".to_string(),
                timeout_ms: None,
                poll_interval_ms: 10,
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
        assert_eq!(client.peek_next_id(), 2, "exactly one call must have been made");
    }

    #[test]
    fn wait_reports_success_immediately_when_already_reached() {
        let dir = unique_test_dir();
        serve_sequence(&dir, vec![json!({"loom_id": "loom-1", "state": "seated", "reached": true})]);
        let path = dir.join("lattice.sock");
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Loom {
                loom_id: "loom-1".to_string(),
                until: "seated".to_string(),
                timeout_ms: Some(5_000),
                poll_interval_ms: 10,
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn wait_polls_until_reached_within_the_timeout() {
        let dir = unique_test_dir();
        serve_sequence(
            &dir,
            vec![
                json!({"loom_id": "loom-1", "state": "drafted", "reached": false}),
                json!({"loom_id": "loom-1", "state": "drafted", "reached": false}),
                json!({"loom_id": "loom-1", "state": "seated", "reached": true}),
            ],
        );
        let path = dir.join("lattice.sock");
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Loom {
                loom_id: "loom-1".to_string(),
                until: "seated".to_string(),
                timeout_ms: Some(5_000),
                poll_interval_ms: 5,
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
        assert_eq!(client.peek_next_id(), 4, "must have polled 3 times");
    }

    #[test]
    fn wait_times_out_and_reports_failure_if_never_reached() {
        let dir = unique_test_dir();
        serve_sequence(
            &dir,
            (0..50)
                .map(|_| json!({"loom_id": "loom-1", "state": "drafted", "reached": false}))
                .collect(),
        );
        let path = dir.join("lattice.sock");
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Loom {
                loom_id: "loom-1".to_string(),
                until: "seated".to_string(),
                timeout_ms: Some(30),
                poll_interval_ms: 5,
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn wait_stops_immediately_on_a_protocol_error_response() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ProtocolError::new(2, "loom does not exist"))
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Loom {
                loom_id: "ghost".to_string(),
                until: "seated".to_string(),
                timeout_ms: Some(5_000),
                poll_interval_ms: 5,
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn wait_action_variants_are_equatable() {
        let a = WaitAction::Loom {
            loom_id: "x".to_string(),
            until: "seated".to_string(),
            timeout_ms: None,
            poll_interval_ms: 200,
        };
        let b = a.clone();
        assert_eq!(a, b);
    }

    // ---- wait pane / wait output: single server-blocking call ------------

    fn connected_client_returning(dir: &std::path::Path, result: serde_json::Value) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, move |envelope| Response::success(envelope.id, result.clone()))
        });
        LatticeClient::connect(&path).expect("connects")
    }

    #[test]
    fn wait_pane_makes_exactly_one_call_when_already_reached() {
        let dir = unique_test_dir();
        let mut client =
            connected_client_returning(&dir, json!({"pane_id": "p1", "reached": true, "timed_out": false, "receipt_id": "wait-0000"}));
        let code = run(
            &mut client,
            true,
            WaitAction::Pane {
                pane_id: "p1".to_string(),
                until: "working".to_string(),
                timeout_ms: 5_000,
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
        assert_eq!(client.peek_next_id(), 2, "exactly one call must have been made");
    }

    #[test]
    fn wait_pane_reports_failure_when_the_server_reports_a_timeout() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(
            &dir,
            json!({"pane_id": "p1", "reached": false, "timed_out": true, "receipt_id": "wait-0001"}),
        );
        let code = run(
            &mut client,
            true,
            WaitAction::Pane {
                pane_id: "p1".to_string(),
                until: "working".to_string(),
                timeout_ms: 10,
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
        assert_eq!(client.peek_next_id(), 2, "still exactly one call -- no client-side retry");
    }

    #[test]
    fn wait_pane_stops_immediately_on_a_protocol_error_response() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ProtocolError::new(8, "capture not known"))
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Pane {
                pane_id: "p1".to_string(),
                until: "working".to_string(),
                timeout_ms: 10,
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn wait_output_makes_exactly_one_call_when_already_reached() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(
            &dir,
            json!({"pane_id": "p2", "reached": true, "timed_out": false, "receipt_id": "wait-0002"}),
        );
        let code = run(
            &mut client,
            true,
            WaitAction::Output {
                pane_id: "p2".to_string(),
                contains: "done".to_string(),
                timeout_ms: 5_000,
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
        assert_eq!(client.peek_next_id(), 2);
    }

    #[test]
    fn wait_output_reports_failure_when_the_server_reports_a_timeout() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(
            &dir,
            json!({"pane_id": "p2", "reached": false, "timed_out": true, "receipt_id": "wait-0003"}),
        );
        let code = run(
            &mut client,
            true,
            WaitAction::Output {
                pane_id: "p2".to_string(),
                contains: "done".to_string(),
                timeout_ms: 10,
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn wait_output_reports_exit_code_two_when_the_daemon_closes_without_replying() {
        use std::io::{BufRead, BufReader};

        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            let (stream, _addr) = listener.accept().expect("accept");
            // Consume the request, then drop the stream without replying --
            // the client's `call` observes a clean EOF, not a response.
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            WaitAction::Output {
                pane_id: "p1".to_string(),
                contains: "done".to_string(),
                timeout_ms: 10,
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::from(2)));
    }

    #[test]
    fn wait_result_reached_defaults_to_false_when_the_field_is_missing() {
        let response = Response::success(1u64, json!({"pane_id": "p1"}));
        assert!(!super::wait_result_reached(&response));
    }

    #[test]
    fn wait_result_reached_is_true_only_when_the_field_is_literally_true() {
        let response = Response::success(1u64, json!({"reached": true}));
        assert!(super::wait_result_reached(&response));
        let response = Response::success(1u64, json!({"reached": "true"}));
        assert!(!super::wait_result_reached(&response));
    }

    #[test]
    fn wait_pane_and_output_actions_are_equatable() {
        let pane_a = WaitAction::Pane {
            pane_id: "p1".to_string(),
            until: "working".to_string(),
            timeout_ms: 1_000,
            actor: "tester".to_string(),
            ts: "2026-07-06T00:00:00Z".to_string(),
        };
        assert_eq!(pane_a.clone(), pane_a);
        let output_a = WaitAction::Output {
            pane_id: "p1".to_string(),
            contains: "done".to_string(),
            timeout_ms: 1_000,
            actor: "tester".to_string(),
            ts: "2026-07-06T00:00:00Z".to_string(),
        };
        assert_ne!(pane_a, output_a);
    }

    #[test]
    fn wait_pane_default_timeout_is_used_when_clap_default_value_t_applies() {
        // `#[arg(long, default_value_t = DEFAULT_SERVER_TIMEOUT_MS)]` is only
        // exercised by clap's own parser (owned by `bin/lattice.rs`, not this
        // library crate), so this test instead pins the constant's value
        // directly against the wire params this leaf would send if a caller
        // omitted `--timeout-ms` and clap filled in the default.
        let params = serde_json::to_value(ll_protocol::WaitPaneParams {
            pane_id: "p1".to_string(),
            until: "working".to_string(),
            timeout_ms: super::DEFAULT_SERVER_TIMEOUT_MS,
            actor: super::DEFAULT_ACTOR.to_string(),
            ts: "2026-07-06T00:00:00Z".to_string(),
        })
        .unwrap();
        assert_eq!(params["timeout_ms"], 30_000);
        assert_eq!(params["actor"], "lattice-cli");
    }
}
