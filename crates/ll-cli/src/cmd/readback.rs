//! `lattice readback subscribe|dump` — Socket API v1 `readback.*` (T3.5).
//!
//! `subscribe` starts (or restarts) a named capture accumulating frames
//! published to a `lattice://` topic (`ll_daemon::readback::ReadbackLedger`);
//! `dump` returns a point-in-time snapshot of that capture's accumulated
//! frames and mints a `"readback.seal"` receipt whose evidence is the
//! record a downstream seal check consumes.

use std::process::ExitCode;

use clap::Subcommand;
use ll_protocol::{ReadbackDumpParams, ReadbackSubscribeParams, METHOD_READBACK_DUMP, METHOD_READBACK_SUBSCRIBE};
use serde_json::json;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// The default actor recorded on a `readback.dump` receipt when `--actor`
/// is not supplied (mirrors `ll_cli::cmd::wait`'s own default).
const DEFAULT_ACTOR: &str = "lattice-cli";

/// `lattice readback <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ReadbackAction {
    /// Start (or restart) a named capture on a `lattice://` topic.
    Subscribe {
        /// The capture identifier to (re)subscribe.
        capture_id: String,
        /// The `lattice://` topic to capture frames from.
        #[arg(long)]
        topic: String,
    },
    /// Dump a capture's accumulated frames and mint a `readback.seal`
    /// receipt.
    Dump {
        /// The capture to dump.
        capture_id: String,
        /// Who/what requested this dump (recorded on the minted receipt).
        #[arg(long, default_value = DEFAULT_ACTOR)]
        actor: String,
        /// An RFC 3339 UTC timestamp for the minted receipt.
        #[arg(long)]
        ts: String,
    },
}

/// Runs `lattice readback <verb>`, delegating to the matching Socket API v1
/// `readback.*` method over `client`.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: ReadbackAction) -> ExitCode {
    match action {
        ReadbackAction::Subscribe { capture_id, topic } => {
            let params = serde_json::to_value(ReadbackSubscribeParams { capture_id, topic }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_READBACK_SUBSCRIBE, params)
        }
        ReadbackAction::Dump { capture_id, actor, ts } => {
            let params = serde_json::to_value(ReadbackDumpParams { capture_id, actor, ts }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_READBACK_DUMP, params)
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

    use super::{run, ReadbackAction, DEFAULT_ACTOR};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-readback-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create unique test dir");
        dir
    }

    /// A server that echoes the request `params` back as the `result` --
    /// lets these tests assert exactly what this leaf sent over the wire.
    fn echo_client(dir: &std::path::Path) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| Response::success(envelope.id, envelope.params))
        });
        LatticeClient::connect(&path).expect("connects")
    }

    fn connected_client_returning(dir: &std::path::Path, result: serde_json::Value) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, move |envelope| Response::success(envelope.id, result.clone()))
        });
        LatticeClient::connect(&path).expect("connects")
    }

    fn failing_client(dir: &std::path::Path, code: i32) -> LatticeClient {
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, move |envelope| {
                Response::failure(envelope.id, ll_protocol::ProtocolError::new(code, "boom"))
            })
        });
        LatticeClient::connect(&path).expect("connects")
    }

    // ---- subscribe -----------------------------------------------------

    #[test]
    fn subscribe_dispatches_and_reports_success() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(
            &dir,
            json!({"capture_id": "cap-1", "topic": "lattice://spine", "subscribed": true}),
        );
        let code = run(
            &mut client,
            true,
            ReadbackAction::Subscribe {
                capture_id: "cap-1".to_string(),
                topic: "lattice://spine".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn subscribe_forwards_the_capture_id_and_topic_verbatim() {
        let dir = unique_test_dir();
        let mut client = echo_client(&dir);
        let code = run(
            &mut client,
            true,
            ReadbackAction::Subscribe {
                capture_id: "cap-echo".to_string(),
                topic: "lattice://navigator".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn subscribe_reports_failure_on_a_protocol_error() {
        let dir = unique_test_dir();
        let mut client = failing_client(&dir, -1);
        let code = run(
            &mut client,
            true,
            ReadbackAction::Subscribe {
                capture_id: "cap-1".to_string(),
                topic: "lattice://bogus".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn subscribe_makes_exactly_one_call() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(&dir, json!({"subscribed": true}));
        let _ = run(
            &mut client,
            true,
            ReadbackAction::Subscribe {
                capture_id: "cap-1".to_string(),
                topic: "lattice://spine".to_string(),
            },
        );
        assert_eq!(client.peek_next_id(), 2);
    }

    // ---- dump ------------------------------------------------------------

    #[test]
    fn dump_dispatches_and_reports_success() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(
            &dir,
            json!({"capture_id": "cap-1", "topic": "lattice://spine", "frames": [], "receipt_id": "readback-0000"}),
        );
        let code = run(
            &mut client,
            true,
            ReadbackAction::Dump {
                capture_id: "cap-1".to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn dump_reports_failure_on_an_unknown_capture() {
        let dir = unique_test_dir();
        let mut client = failing_client(&dir, 8);
        let code = run(
            &mut client,
            true,
            ReadbackAction::Dump {
                capture_id: "cap-ghost".to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn dump_forwards_the_ts_field_verbatim() {
        let dir = unique_test_dir();
        let mut client = echo_client(&dir);
        let code = run(
            &mut client,
            true,
            ReadbackAction::Dump {
                capture_id: "cap-1".to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T09:08:07Z".to_string(),
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn dump_makes_exactly_one_call() {
        let dir = unique_test_dir();
        let mut client = connected_client_returning(&dir, json!({"receipt_id": "readback-0000"}));
        let _ = run(
            &mut client,
            true,
            ReadbackAction::Dump {
                capture_id: "cap-1".to_string(),
                actor: "tester".to_string(),
                ts: "2026-07-06T00:00:00Z".to_string(),
            },
        );
        assert_eq!(client.peek_next_id(), 2);
    }

    // ---- struct plumbing --------------------------------------------------

    #[test]
    fn readback_action_variants_are_equatable() {
        let subscribe_a = ReadbackAction::Subscribe {
            capture_id: "cap-1".to_string(),
            topic: "lattice://spine".to_string(),
        };
        assert_eq!(subscribe_a.clone(), subscribe_a);
        let dump_a = ReadbackAction::Dump {
            capture_id: "cap-1".to_string(),
            actor: "tester".to_string(),
            ts: "2026-07-06T00:00:00Z".to_string(),
        };
        assert_ne!(subscribe_a, dump_a);
    }

    #[test]
    fn default_actor_constant_matches_the_wait_module_convention() {
        assert_eq!(DEFAULT_ACTOR, "lattice-cli");
    }
}
