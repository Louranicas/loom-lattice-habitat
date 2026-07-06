//! `lattice dispatch <verb>` — Socket API v1 `dispatch.*` methods (T2.3).
//!
//! Honest scope note: `dispatch run` genuinely records intake onto the
//! daemon's shared dispatch-queue topic (a real, sequenced, testable side
//! effect — `ll_daemon::api::handle_dispatch_run`) without ever claiming the
//! dispatched task ran or completed.

use std::process::ExitCode;

use clap::Subcommand;
use ll_protocol::{
    DispatchDrainParams, DispatchRunParams, DispatchStatusParams, METHOD_DISPATCH_DRAIN,
    METHOD_DISPATCH_RUN, METHOD_DISPATCH_STATUS,
};
use serde_json::json;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// `lattice dispatch <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum DispatchAction {
    /// Submit a dispatch intent onto the shared dispatch-queue topic.
    Run {
        /// The dispatch target (a bay id, `loom:<name>`, or pane id).
        target: String,
        /// The task text to dispatch.
        task: String,
    },
    /// Read the dispatch-queue topic's current frame without consuming it.
    Status,
    /// Consume (drain) the dispatch-queue topic's pending frame.
    Drain,
}

/// Runs `lattice dispatch <verb>`, delegating to the Socket API v1
/// `dispatch.*` methods over `client`.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: DispatchAction) -> ExitCode {
    match action {
        DispatchAction::Run { target, task } => {
            let params = serde_json::to_value(DispatchRunParams { target, task }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_DISPATCH_RUN, params)
        }
        DispatchAction::Status => {
            let params = serde_json::to_value(DispatchStatusParams::default()).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_DISPATCH_STATUS, params)
        }
        DispatchAction::Drain => {
            let params = serde_json::to_value(DispatchDrainParams::default()).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_DISPATCH_DRAIN, params)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use ll_protocol::Response;
    use serde_json::json;

    use super::{run, DispatchAction};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-dispatch-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    fn connected_client(dir: &std::path::Path, result: serde_json::Value) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, move |envelope| Response::success(envelope.id, result.clone()))
        });
        LatticeClient::connect(&path).expect("connects")
    }

    #[test]
    fn run_dispatches_target_and_task() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"accepted": true, "sequence": 1}));
        let code = run(
            &mut client,
            true,
            DispatchAction::Run {
                target: "bay:command".to_string(),
                task: "gate".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn status_dispatches_with_no_params() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"pending": false, "age_ms": null}));
        let code = run(&mut client, true, DispatchAction::Status);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn drain_dispatches_with_no_params() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"drained": false, "payload": null}));
        let code = run(&mut client, false, DispatchAction::Drain);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn run_reports_failure_on_a_protocol_error() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ll_protocol::ProtocolError::internal("boom"))
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            DispatchAction::Run {
                target: "t".to_string(),
                task: "x".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn dispatch_action_variants_are_equatable() {
        assert_eq!(DispatchAction::Status, DispatchAction::Status);
        assert_ne!(DispatchAction::Status, DispatchAction::Drain);
    }
}
