//! `lattice pane <verb>` — Socket API v1 `pane.*` methods (T2.3).
//!
//! Honest scope note: at this phase the daemon has no live pane producer
//! wired into `lattice://fleet/seats` (`ll_daemon::api::handle_pane_list`
//! reflects whatever has actually been published to that topic — empty,
//! `"unknown"` source state, until a later phase's probe/publisher lands).
//! `lattice pane list` is the only verb wired at T2.3.

use std::process::ExitCode;

use clap::Subcommand;
use ll_protocol::{PaneListParams, METHOD_PANE_LIST};
use serde_json::json;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// `lattice pane <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum PaneAction {
    /// List the daemon's best-known pane/seat rows, optionally filtered.
    List {
        /// Restrict to panes in this bay.
        #[arg(long)]
        bay: Option<String>,
    },
}

/// Runs `lattice pane <verb>`, delegating to the Socket API v1 `pane.*`
/// methods over `client`.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: PaneAction) -> ExitCode {
    match action {
        PaneAction::List { bay } => {
            let params = serde_json::to_value(PaneListParams { bay }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_PANE_LIST, params)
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

    use super::{run, PaneAction};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-pane-test-{}-{n}", std::process::id()));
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
    fn list_with_no_bay_filter_dispatches_and_succeeds() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, serde_json::json!({"panes": [], "source_state": "unknown"}));
        let code = run(&mut client, true, PaneAction::List { bay: None });
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn list_with_bay_filter_dispatches() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, serde_json::json!({"panes": [], "source_state": "unknown"}));
        let code = run(
            &mut client,
            false,
            PaneAction::List {
                bay: Some("bay-command".to_string()),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn list_reports_failure_on_a_protocol_error_response() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ll_protocol::ProtocolError::internal("boom"))
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(&mut client, true, PaneAction::List { bay: None });
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn list_reports_connection_error_when_nothing_is_listening() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        assert!(LatticeClient::connect(&path).is_err());
    }

    #[test]
    fn pane_action_variants_are_equatable() {
        assert_eq!(PaneAction::List { bay: None }, PaneAction::List { bay: None });
        assert_ne!(
            PaneAction::List { bay: None },
            PaneAction::List {
                bay: Some("x".to_string())
            }
        );
    }
}
