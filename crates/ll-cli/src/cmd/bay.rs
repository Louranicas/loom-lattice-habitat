//! `lattice bay <verb>` — Socket API v1 `bay.*` methods (T2.3).
//!
//! Distinct from [`crate::bay`] (the P0/T0.5 bay-**manifest** validator
//! wired to `lattice bay validate [--all]`): this module answers the
//! socket-backed `bay.list`/`bay.get` verbs, which read the daemon's live
//! in-memory bay registry (populated by `loom.seat` calls — see
//! `ll_daemon::api`'s module docs), not the on-disk manifest files. `bin/
//! lattice.rs` wires both verb families under the same `bay` noun.

use std::process::ExitCode;

use clap::Subcommand;
use ll_protocol::{BayGetParams, BayListParams, METHOD_BAY_GET, METHOD_BAY_LIST};
use serde_json::json;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// `lattice bay <verb>` (the Socket API v1 subset — see the module docs for
/// how this differs from [`crate::bay`]'s manifest-validation verbs).
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum BaySocketAction {
    /// List bays the daemon has learned about (a bay becomes known the
    /// first time a loom is seated into it).
    List,
    /// Read one bay's summary.
    Get {
        /// The bay to read.
        bay_id: String,
    },
}

/// Runs `lattice bay list`/`lattice bay get <id>`, delegating to the Socket
/// API v1 `bay.*` methods over `client`.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: BaySocketAction) -> ExitCode {
    match action {
        BaySocketAction::List => {
            let params = serde_json::to_value(BayListParams::default()).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_BAY_LIST, params)
        }
        BaySocketAction::Get { bay_id } => {
            let params = serde_json::to_value(BayGetParams { bay_id }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_BAY_GET, params)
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

    use super::{run, BaySocketAction};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-bay-test-{}-{n}", std::process::id()));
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
    fn list_dispatches_and_succeeds() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"bays": []}));
        let code = run(&mut client, true, BaySocketAction::List);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn get_dispatches_with_the_bay_id() {
        let dir = unique_test_dir();
        let mut client = connected_client(
            &dir,
            json!({"bay": {"bay_id": "bay-command", "envelope": "read", "occupant_loom_ids": []}}),
        );
        let code = run(
            &mut client,
            false,
            BaySocketAction::Get {
                bay_id: "bay-command".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn get_reports_failure_for_an_unknown_bay() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ll_protocol::ProtocolError::new(6, "not known"))
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(
            &mut client,
            true,
            BaySocketAction::Get {
                bay_id: "bay-ghost".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn bay_socket_action_variants_are_equatable() {
        assert_eq!(BaySocketAction::List, BaySocketAction::List);
        assert_ne!(
            BaySocketAction::List,
            BaySocketAction::Get {
                bay_id: "x".to_string()
            }
        );
    }
}
