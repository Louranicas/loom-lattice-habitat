//! `lattice loom <verb>` — Socket API v1 `loom.*` methods (T2.3).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::LoomId;
use ll_protocol::{
    LoomCreateParams, LoomListParams, LoomSeatParams, LoomStateParams, METHOD_LOOM_CREATE,
    METHOD_LOOM_LIST, METHOD_LOOM_SEAT, METHOD_LOOM_STATE,
};
use serde_json::json;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// `lattice loom <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum LoomAction {
    /// List known looms, optionally filtered.
    List {
        /// Restrict to looms currently seated in this bay.
        #[arg(long)]
        bay: Option<String>,
        /// Restrict to looms currently in this lifecycle state.
        #[arg(long)]
        state: Option<String>,
    },
    /// Create (draft) a loom from a `LoomContract` v1 JSON file.
    Create {
        /// Path to a `LoomContract` v1 JSON document.
        #[arg(long)]
        contract: PathBuf,
    },
    /// Seat a drafted loom into a bay.
    Seat {
        /// The loom to seat.
        loom_id: String,
        /// The bay to seat it into.
        #[arg(long)]
        bay: String,
        /// The seat slot within that bay.
        #[arg(long, default_value = "seat-1")]
        seat: String,
        /// An opaque memory-continuity handle.
        #[arg(long)]
        memory_token: String,
        /// The bay's permission-envelope ceiling
        /// (`read`/`local_write`/`process_control`).
        #[arg(long, default_value = "read")]
        envelope: String,
        /// Who/what performed this seating action.
        #[arg(long, default_value = "lattice-cli")]
        actor: String,
        /// An RFC 3339 UTC timestamp for the minted receipt.
        #[arg(long)]
        ts: String,
    },
    /// Read a loom's current lifecycle state.
    State {
        /// The loom to query.
        loom_id: String,
    },
}

/// Runs `lattice loom <verb>`, delegating to the Socket API v1 `loom.*`
/// methods over `client`.
///
/// # Errors
///
/// This function does not itself return `Result` (the CLI's error channel
/// is its process [`ExitCode`] + stderr message, per the front-door
/// convention `bin/lattice.rs` already established for `bay validate`); a
/// connection/framing failure prints to stderr and returns exit code `2`, a
/// client-side identifier-validation failure prints to stderr and returns
/// exit code `2`, and a protocol-level failure response is rendered (per
/// `json`) and reported as [`ExitCode::FAILURE`].
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: LoomAction) -> ExitCode {
    match action {
        LoomAction::List { bay, state } => {
            let params = serde_json::to_value(LoomListParams { bay, state }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_LOOM_LIST, params)
        }
        LoomAction::Create { contract } => run_create(client, json, &contract),
        LoomAction::Seat {
            loom_id,
            bay,
            seat,
            memory_token,
            envelope,
            actor,
            ts,
        } => run_seat(client, json, loom_id, bay, seat, memory_token, envelope, actor, ts),
        LoomAction::State { loom_id } => {
            let params = serde_json::to_value(LoomStateParams { loom_id }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_LOOM_STATE, params)
        }
    }
}

fn run_create(client: &mut LatticeClient, json: bool, contract: &std::path::Path) -> ExitCode {
    match std::fs::read_to_string(contract) {
        Ok(contract_json) => {
            let params = serde_json::to_value(LoomCreateParams { contract_json }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_LOOM_CREATE, params)
        }
        Err(err) => {
            eprintln!("lattice loom create: failed to read {}: {err}", contract.display());
            ExitCode::from(2)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_seat(
    client: &mut LatticeClient,
    json: bool,
    loom_id: String,
    bay: String,
    seat: String,
    memory_token: String,
    envelope: String,
    actor: String,
    ts: String,
) -> ExitCode {
    if let Err(err) = LoomId::new(loom_id.clone()) {
        eprintln!("lattice loom seat: invalid loom id: {err}");
        return ExitCode::from(2);
    }
    let params = serde_json::to_value(LoomSeatParams {
        loom_id,
        bay_id: bay,
        seat_id: seat,
        memory_token,
        bay_envelope: envelope,
        actor,
        ts,
    })
    .unwrap_or(json!({}));
    dispatch_and_render(client, json, METHOD_LOOM_SEAT, params)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use ll_protocol::Response;
    use serde_json::json;

    use super::{run, LoomAction};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-loom-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn connected_echo_client(dir: &std::path::Path) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::success(envelope.id, envelope.params)
            })
        });
        LatticeClient::connect(&path).expect("connects")
    }

    fn connected_failing_client(dir: &std::path::Path, code: i32) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, move |envelope| {
                Response::failure(envelope.id, ll_protocol::ProtocolError::new(code, "boom"))
            })
        });
        LatticeClient::connect(&path).expect("connects")
    }

    #[test]
    fn list_dispatches_and_reports_success_on_a_successful_response() {
        let dir = unique_test_dir();
        let mut client = connected_echo_client(&dir);
        let code = run(&mut client, true, LoomAction::List { bay: None, state: None });
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn list_reports_failure_on_a_protocol_failure_response() {
        let dir = unique_test_dir();
        let mut client = connected_failing_client(&dir, -1);
        let code = run(&mut client, true, LoomAction::List { bay: None, state: None });
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn state_query_round_trips_through_the_socket() {
        let dir = unique_test_dir();
        let mut client = connected_echo_client(&dir);
        let code = run(
            &mut client,
            true,
            LoomAction::State {
                loom_id: "loom-1".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn create_fails_cleanly_when_the_contract_file_does_not_exist() {
        let dir = unique_test_dir();
        let mut client = connected_echo_client(&dir);
        let code = run(
            &mut client,
            true,
            LoomAction::Create {
                contract: dir.join("does-not-exist.json"),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::from(2)));
    }

    #[test]
    fn create_reads_the_contract_file_and_dispatches() {
        let dir = unique_test_dir();
        let contract_path = dir.join("contract.json");
        let mut file = std::fs::File::create(&contract_path).expect("create fixture");
        write!(file, "{}", json!({"schema": "habitat.loom_contract.v1"})).expect("write fixture");
        let mut client = connected_echo_client(&dir);
        let code = run(
            &mut client,
            true,
            LoomAction::Create {
                contract: contract_path,
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn seat_rejects_an_invalid_loom_id_before_touching_the_socket() {
        let dir = unique_test_dir();
        let mut client = connected_echo_client(&dir);
        let code = run(
            &mut client,
            true,
            LoomAction::Seat {
                loom_id: "loom one".to_string(),
                bay: "bay-command".to_string(),
                seat: "seat-1".to_string(),
                memory_token: "mem".to_string(),
                envelope: "read".to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T12:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::from(2)));
    }

    #[test]
    fn seat_dispatches_a_valid_request() {
        let dir = unique_test_dir();
        let mut client = connected_echo_client(&dir);
        let code = run(
            &mut client,
            false,
            LoomAction::Seat {
                loom_id: "loom-1".to_string(),
                bay: "bay-command".to_string(),
                seat: "seat-1".to_string(),
                memory_token: "mem".to_string(),
                envelope: "read".to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T12:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn loom_action_variants_carry_the_expected_fields() {
        let action = LoomAction::List {
            bay: Some("bay-command".to_string()),
            state: None,
        };
        assert_eq!(
            action,
            LoomAction::List {
                bay: Some("bay-command".to_string()),
                state: None,
            }
        );
    }
}
