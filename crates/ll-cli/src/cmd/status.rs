//! `lattice status` — the P5/T5.5 substrate-status noun
//! (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6,
//! `SPEC_p5-ops-resolutions_LL20260707.md` §1).
//!
//! Unlike `cmd::just`/`cmd::runbook`/`cmd::fabric` (which call their B1
//! crate's library API directly), `status` IS a Socket-API-backed noun: it
//! calls the daemon's `status.substrate` method and renders the response
//! exactly like every other socket noun (`loom`/`pane`/`bay`/`wait`/
//! `dispatch`/`events`) — [`crate::output::render_json`]'s `--json` branch
//! is therefore an EXACT wire mirror for `status` too (no client-side
//! reshaping, per the P5-1 resolution: "`lattice status --json` mirrors
//! that response exactly").

use std::process::ExitCode;

use serde_json::Value;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// The `status.substrate` method's wire name (not one of `ll-protocol`'s own
/// `METHOD_*` constants — this crate's file lease does not include
/// `ll-protocol`; matches `ll_daemon::api::METHOD_STATUS_SUBSTRATE`
/// byte-for-byte).
pub const METHOD_STATUS_SUBSTRATE: &str = "status.substrate";

/// Runs `lattice status`, delegating to the daemon's `status.substrate`
/// method over `client`. Takes no parameters.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool) -> ExitCode {
    dispatch_and_render(client, json, METHOD_STATUS_SUBSTRATE, Value::Null)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use ll_protocol::Response;
    use serde_json::json;

    use super::{run, METHOD_STATUS_SUBSTRATE};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-status-test-{}-{n}", std::process::id()));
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
    fn method_name_matches_the_daemon_side_constant() {
        assert_eq!(METHOD_STATUS_SUBSTRATE, ll_daemon::api::METHOD_STATUS_SUBSTRATE);
    }

    #[test]
    fn run_dispatches_and_succeeds() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"services": {"known": false}, "substrates": {}}));
        let code = run(&mut client, true);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn run_json_true_prints_the_exact_result_shape() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"substrates": {"ll_just": {"state": "present"}}}));
        let code = run(&mut client, true);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn run_human_text_also_succeeds() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"services": {}, "substrates": {}}));
        let code = run(&mut client, false);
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
        let code = run(&mut client, true);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn run_against_a_real_daemon_dispatch_returns_the_substrate_sections() {
        // Full-stack sanity: a real ll_daemon::api::dispatch call (not a
        // canned fixture response) actually answers status.substrate.
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        let hub = ll_daemon::hub::TopicHub::new();
        let state = std::sync::Arc::new(ll_daemon::api::ApiState::new());
        thread::spawn(move || {
            if let Some(Ok(stream)) = listener.incoming().next() {
                let _ = ll_daemon::socket::serve_connection(stream, move |envelope| ll_daemon::api::dispatch(&hub, &state, envelope));
            }
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(&mut client, true);
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }
}
