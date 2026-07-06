//! `lattice events subscribe` — Socket API v1 `events.subscribe` (T2.3).

use std::process::ExitCode;

use clap::Subcommand;
use ll_protocol::{EventsSubscribeParams, METHOD_EVENTS_SUBSCRIBE};
use serde_json::json;

use crate::client::LatticeClient;
use crate::cmd::dispatch_and_render;

/// `lattice events <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum EventsAction {
    /// Subscribe to one or more `lattice://` topics (acknowledges + returns
    /// a current snapshot; does not itself establish a push stream at this
    /// phase — see [`ll_protocol::METHOD_EVENTS_SUBSCRIBE`]'s docs).
    Subscribe {
        /// Comma-separated topic names, e.g. `lattice://spine,lattice://navigator`.
        #[arg(long, value_delimiter = ',')]
        topics: Vec<String>,
    },
}

/// Runs `lattice events <verb>`, delegating to [`METHOD_EVENTS_SUBSCRIBE`]
/// over `client`.
#[must_use]
pub fn run(client: &mut LatticeClient, json: bool, action: EventsAction) -> ExitCode {
    match action {
        EventsAction::Subscribe { topics } => {
            let params = serde_json::to_value(EventsSubscribeParams { topics }).unwrap_or(json!({}));
            dispatch_and_render(client, json, METHOD_EVENTS_SUBSCRIBE, params)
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

    use super::{run, EventsAction};
    use crate::client::LatticeClient;

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-events-test-{}-{n}", std::process::id()));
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
    fn subscribe_with_topics_dispatches() {
        let dir = unique_test_dir();
        let mut client = connected_client(
            &dir,
            json!({"subscribed": ["lattice://spine"], "unknown": [], "snapshot": []}),
        );
        let code = run(
            &mut client,
            true,
            EventsAction::Subscribe {
                topics: vec!["lattice://spine".to_string()],
            },
        );
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn subscribe_with_no_topics_dispatches() {
        let dir = unique_test_dir();
        let mut client = connected_client(&dir, json!({"subscribed": [], "unknown": [], "snapshot": []}));
        let code = run(&mut client, false, EventsAction::Subscribe { topics: vec![] });
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::SUCCESS));
    }

    #[test]
    fn subscribe_reports_failure_on_a_protocol_error() {
        let dir = unique_test_dir();
        let path = dir.join("lattice.sock");
        let listener = UnixListener::bind(&path).expect("binds");
        thread::spawn(move || {
            ll_daemon::socket::serve_once(&listener, |envelope| {
                Response::failure(envelope.id, ll_protocol::ProtocolError::internal("boom"))
            })
        });
        let mut client = LatticeClient::connect(&path).expect("connects");
        let code = run(&mut client, true, EventsAction::Subscribe { topics: vec![] });
        assert_eq!(format!("{code:?}"), format!("{:?}", std::process::ExitCode::FAILURE));
    }

    #[test]
    fn events_action_variants_are_equatable() {
        let a = EventsAction::Subscribe {
            topics: vec!["a".to_string()],
        };
        let b = a.clone();
        assert_eq!(a, b);
        assert_ne!(a, EventsAction::Subscribe { topics: vec![] });
    }
}
