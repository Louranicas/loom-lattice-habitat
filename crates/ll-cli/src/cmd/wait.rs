//! `lattice wait loom <l> --until <state>` — Socket API v1 `wait.loom`
//! (T2.3).
//!
//! Honest scope note: [`ll_protocol::METHOD_WAIT_LOOM`] is a single-shot
//! state check (`ll_daemon::api` has no background lifecycle driver at this
//! phase — see its module docs). A genuinely blocking wait is implemented
//! **here**, client-side, as a bounded poll loop over repeated calls to that
//! method: when `--timeout-ms` is supplied, this leaf polls at
//! `--poll-interval-ms` cadence until either the target state is reached or
//! the timeout elapses, then renders the final response either way. Without
//! `--timeout-ms` it makes exactly one call (an instantaneous state check) —
//! never fabricated as "waited".

use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Subcommand;
use ll_protocol::{Response, WaitLoomParams, WaitLoomResult, METHOD_WAIT_LOOM};
use serde_json::json;

use crate::client::LatticeClient;
use crate::output;

/// The default poll interval, in milliseconds, when `--timeout-ms` is set
/// but `--poll-interval-ms` is not.
const DEFAULT_POLL_INTERVAL_MS: u64 = 200;

/// `lattice wait <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum WaitAction {
    /// Wait for a loom to reach a target lifecycle state.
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
}

/// Runs `lattice wait <verb>`, delegating to [`METHOD_WAIT_LOOM`] over
/// `client` and, when a timeout is supplied, bounded-polling client-side
/// until the target state is reached or the timeout elapses.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: WaitAction) -> ExitCode {
    match action {
        WaitAction::Loom {
            loom_id,
            until,
            timeout_ms,
            poll_interval_ms,
        } => run_wait_loom(client, json, &loom_id, &until, timeout_ms, poll_interval_ms),
    }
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
}
