//! CLI leaf modules — one per noun. `bin/lattice.rs`'s clap tree declares
//! the noun-verb grammar and delegates each leaf to `cmd::<noun>::run`.
//!
//! T2.3 IMPLEMENTS (real Socket API v1 methods, `ll_daemon::api`):
//! [`loom`], [`pane`], [`bay`], [`wait`], [`dispatch`], [`events`].
//!
//! T3.5 ADDS: [`readback`] (`readback.subscribe`/`readback.dump`) plus new
//! `wait.pane`/`wait.output` verbs inside the existing [`wait`] module (both
//! genuine server-side, event-driven blocking waits — see [`wait`]'s own
//! module docs).
//!
//! B4 STUBS (frozen leaf list — B4 fills exactly one module's body without
//! touching this file, `bin/lattice.rs`, `lib.rs`, or any `Cargo.toml`; see
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §8's `receipt`/`agent`/
//! `skill`/`daemon` nouns): [`receipt`], [`agent`], [`skill`], [`daemon`].
//! Every stub leaf returns an honest "not implemented at this phase" error —
//! never a fabricated success — per the habitat's honest-degraded law.

pub mod agent;
pub mod bay;
pub mod daemon;
pub mod dispatch;
pub mod events;
pub mod loom;
pub mod pane;
pub mod readback;
pub mod receipt;
pub mod skill;
pub mod wait;

use std::process::ExitCode;

use ll_protocol::Response;
use serde_json::Value;

use crate::client::LatticeClient;
use crate::output;

/// The exit code every B4 stub leaf in this module returns: distinct from
/// success (`0`), a validation failure (`1`, the bay-manifest convention),
/// and a usage/connection error (`2`, the bay-manifest convention) — so a
/// caller (human or script) can tell "not built at this phase" apart from
/// "ran and failed" or "could not even run".
pub const NOT_IMPLEMENTED_EXIT_CODE: u8 = 3;

/// Calls `method` with `params` over `client`, prints the rendered response
/// via [`output::render`], and maps the outcome to an [`ExitCode`]:
/// [`ExitCode::SUCCESS`] on a successful [`Response`], [`ExitCode::FAILURE`]
/// on a protocol-level failure response, or `2` if the call itself could
/// not be completed (a connection/framing failure — [`crate::client::ClientError`]).
///
/// Shared by every socket-backed noun leaf ([`loom`], [`pane`], [`bay`],
/// [`wait`], [`dispatch`], [`events`]) so the "call, render, map exit code"
/// sequence is expressed exactly once.
pub(crate) fn dispatch_and_render(client: &mut LatticeClient, json: bool, method: &str, params: Value) -> ExitCode {
    match client.call(method, params) {
        Ok(response) => {
            println!("{}", output::render(&response, json));
            exit_code_for(&response)
        }
        Err(err) => {
            eprintln!("lattice: {err}");
            ExitCode::from(2)
        }
    }
}

/// Maps a [`Response`] to the process exit code a completed call reports:
/// [`ExitCode::SUCCESS`] for a successful response, [`ExitCode::FAILURE`]
/// for a protocol-level failure response.
fn exit_code_for(response: &Response) -> ExitCode {
    if response.is_success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Prints an honest "not implemented at this phase" message for a B4 stub
/// leaf and returns [`NOT_IMPLEMENTED_EXIT_CODE`] — never a fabricated
/// success. Shared by [`receipt`], [`agent`], [`skill`], [`daemon`].
pub(crate) fn not_implemented(noun: &str, verb: &str) -> ExitCode {
    eprintln!(
        "lattice {noun} {verb}: not implemented at this phase (Socket API v1 T2.3 scope excludes \
         `{noun}.*`; see ll_cli::cmd::{noun} module docs)"
    );
    ExitCode::from(NOT_IMPLEMENTED_EXIT_CODE)
}

#[cfg(test)]
mod tests {
    use super::{not_implemented, NOT_IMPLEMENTED_EXIT_CODE};

    #[test]
    fn not_implemented_exit_code_is_distinct_from_success_and_usage_error() {
        assert_ne!(NOT_IMPLEMENTED_EXIT_CODE, 0);
        assert_ne!(NOT_IMPLEMENTED_EXIT_CODE, 1);
        assert_ne!(NOT_IMPLEMENTED_EXIT_CODE, 2);
    }

    #[test]
    fn not_implemented_returns_the_stub_exit_code() {
        let code: std::process::ExitCode = not_implemented("receipt", "list");
        // ExitCode does not expose its internal value for direct comparison
        // in stable Rust, so this test instead pins the documented contract
        // via the constant used to build it (see the stub leaves' own tests
        // for a `{:?}`-based comparison against `ExitCode::from`).
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::from(NOT_IMPLEMENTED_EXIT_CODE))
        );
    }

    #[test]
    fn every_leaf_module_is_reachable_from_the_crate_root() {
        // A compile-time reachability check: if any of these paths did not
        // exist, this module would fail to compile.
        let _ = crate::cmd::loom::LoomAction::State {
            loom_id: "x".to_string(),
        };
        let _ = crate::cmd::pane::PaneAction::List { bay: None };
        let _ = crate::cmd::bay::BaySocketAction::List;
        let _ = crate::cmd::wait::WaitAction::Loom {
            loom_id: "x".to_string(),
            until: "seated".to_string(),
            timeout_ms: None,
            poll_interval_ms: 200,
        };
        let _ = crate::cmd::wait::WaitAction::Pane {
            pane_id: "x".to_string(),
            until: "working".to_string(),
            timeout_ms: 1_000,
            actor: "tester".to_string(),
            ts: "2026-07-06T00:00:00Z".to_string(),
        };
        let _ = crate::cmd::wait::WaitAction::Output {
            pane_id: "x".to_string(),
            contains: "done".to_string(),
            timeout_ms: 1_000,
            actor: "tester".to_string(),
            ts: "2026-07-06T00:00:00Z".to_string(),
        };
        let _ = crate::cmd::readback::ReadbackAction::Subscribe {
            capture_id: "cap-1".to_string(),
            topic: "lattice://spine".to_string(),
        };
        let _ = crate::cmd::dispatch::DispatchAction::Status;
        let _ = crate::cmd::events::EventsAction::Subscribe { topics: vec![] };
        let _ = crate::cmd::receipt::ReceiptAction::List;
        let _ = crate::cmd::agent::AgentAction::List;
        let _ = crate::cmd::skill::SkillAction::Show;
        let _ = crate::cmd::daemon::DaemonAction::Status;
    }
}
