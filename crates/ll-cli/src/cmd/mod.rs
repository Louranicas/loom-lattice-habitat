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
//!
//! P5/T5.5 ADDS (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §6,
//! `SPEC_p5-ops-resolutions_LL20260707.md` §3's pinned grammar): [`just`],
//! [`runbook`], [`fabric`] (each calling its B1 crate's library API
//! directly — never over the daemon socket) and [`status`] (a genuine
//! Socket-API-backed noun: `status.substrate`, per P5-1).
//!
//! P6/T6.1 ADDS (`SPEC_p6-nav-and-profiles_LL20260708.md` §2): [`profile`]
//! (`profile detect`) and [`keymap`] (`keymap conflicts|apply|revert`),
//! both composing [`crate::profiles`]'s keymap registry SSOT directly —
//! local-file, like [`just`]/[`runbook`]/[`fabric`], never over the daemon
//! socket.
//!
//! P6/T6.2 ADDS (`SPEC_p6-nav-and-profiles_LL20260708.md` §1.3/§4): [`nav`]
//! (`nav go|jumplist|palette|loom-board`) — the ONE noun that links
//! `ll-daemon` in production (see [`nav`]'s own module docs for the
//! disclosed rationale), delegating `go`/`jumplist` to the real
//! `ll_daemon::nav` action-grammar seam; `palette`/`loom-board` render the
//! frozen `ll-navigator::drill` host-chord constants directly.
//!
//! P7/T7.1-T7.6 ADDS (`SPEC_p6-p8-completion-and-seal_LL20260707.md` §2,
//! `PLAN_loomlattice-habitat_20260705.md` T7.1-T7.6, composition-root
//! landing W-SHARED / conductor ruling A1 / spine seq 3043): [`model`]
//! (`model list|show|route` — T7.2 registry/route), [`memory`] (`memory
//! recall|remember` — T7.1/T7.2 capsule recall), [`graph`] (`graph
//! export|audit` — T7.1 NA-1 metabolism gate), and [`metabolize`]
//! (`metabolize --re-audit [--dry-run]` — P7-4 Clock seam, GATE-LL-6). The
//! P7 completion pass wired all four nouns into `bin/lattice.rs`'s clap
//! tree: every verb reaches its real registry/adapter/recall/audit/re-audit
//! logic (in `ll-router`/`ll-memory`/`ll-loom`), never a stub — see each
//! module's own docs for its full contract.
//!
//! P8/T8.2 ADDS (`SPEC_p6-p8-completion-and-seal_LL20260707.md` §2,
//! GATE-LL-8 "REMOTE"): [`snapshot`] (`snapshot create|restore|verify` —
//! composing `ll_daemon::persist::snapshot` directly) and [`watch`]
//! (`watch start|stop|observe|approve` — composing
//! `ll_daemon::persist::watch::WatchHandle`, structurally incapable of
//! mutating anything; `approve` always refuses). Both are local-file nouns
//! at this build phase (never the daemon socket) — see [`snapshot`]'s own
//! module docs for the honest, disclosed reason.
//!
//! ULTRAMAP/P0 ADDS (`DESIGN_ULTRAMAP_P0.md` §18, fiber F14): [`ultramap`]
//! (`ultramap resolve --symbol X [--json]` and `ultramap audit --since
//! <commit> [--list-dangling] [--json]`) — composes `ll-ultramap`'s
//! Versioned federation lens directly over the repository discovered at
//! the current working directory, local-file, never the daemon socket. See
//! [`ultramap`]'s own module docs for the full contract (exit codes,
//! `--json` parity, default surface paths).

pub mod agent;
pub mod bay;
pub mod daemon;
pub mod dispatch;
pub mod events;
pub mod fabric;
pub mod graph;
pub mod just;
pub mod keymap;
pub mod loom;
pub mod memory;
pub mod metabolize;
pub mod model;
pub mod nav;
pub mod pane;
pub mod profile;
pub mod readback;
pub mod receipt;
pub mod runbook;
pub mod skill;
pub mod snapshot;
pub mod status;
pub mod ultramap;
pub mod wait;
pub mod watch;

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

/// T7.4 (LLM-operability pack): formats an error message with an explicit,
/// actionable next-step hint appended — `"{context}: {err} (hint: {hint})"`
/// — so a caller (human or agent) reading stderr is never left with a bare
/// failure and no path forward. Mirrors the wording
/// [`ll_router::route::RouteRefusal::next_action_hint`] already renders on
/// `cmd::model`'s `route` verb (`"REFUSED '...': {reason} (hint: {hint})"`)
/// so every noun's error surface speaks the same "reason, then hint"
/// idiom. Shared by the local-file nouns whose error paths benefit from it
/// (`cmd::memory`, `cmd::graph`, `cmd::model`); the socket-backed nouns'
/// [`dispatch_and_render`] error path is unchanged (a connection/protocol
/// failure has no noun-specific next step beyond what
/// [`crate::client::ClientError`]'s own `Display` already says).
pub(crate) fn error_with_hint(context: &str, err: impl std::fmt::Display, hint: &str) -> String {
    format!("{context}: {err} (hint: {hint})")
}

#[cfg(test)]
mod tests {
    use super::{error_with_hint, not_implemented, NOT_IMPLEMENTED_EXIT_CODE};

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
        let _ = crate::cmd::profile::ProfileAction::Detect;
        let _ = crate::cmd::keymap::KeymapAction::Revert;
        let _ = crate::cmd::nav::NavVerb::Palette;
        let _ = crate::cmd::model::ModelAction::List;
        let _ = crate::cmd::memory::MemoryAction::Recall {
            query: "x".to_string(),
        };
        let _ = crate::cmd::graph::GraphAction::Export;
        let _ = crate::cmd::ultramap::UltramapAction::Resolve {
            symbol: "x".to_string(),
            force_resolve: false,
            tier: None,
            no_emit: false,
        };
        // `metabolize` has no verb sub-enum (a flag pair on the noun
        // itself, per its own module docs) -- reachability is a function
        // pointer, never invoked here (calling it would touch the real
        // cwd-relative default capsule store from this shared test binary).
        let _: fn(bool, bool, bool) -> std::process::ExitCode = crate::cmd::metabolize::run;
    }

    // ---- error_with_hint (T7.4) --------------------------------------------

    #[test]
    fn error_with_hint_includes_the_context() {
        let msg = error_with_hint("lattice memory remember", "boom", "try again");
        assert!(msg.contains("lattice memory remember"));
    }

    #[test]
    fn error_with_hint_includes_the_underlying_error_display() {
        let msg = error_with_hint("ctx", "boom", "try again");
        assert!(msg.contains("boom"));
    }

    #[test]
    fn error_with_hint_wraps_the_hint_in_the_hint_marker() {
        let msg = error_with_hint("ctx", "boom", "try again");
        assert!(msg.contains("(hint: try again)"));
    }

    #[test]
    fn error_with_hint_orders_context_before_error_before_hint() {
        let msg = error_with_hint("CTX", "ERR", "HINT");
        let ctx_pos = msg.find("CTX").expect("context present");
        let err_pos = msg.find("ERR").expect("error present");
        let hint_pos = msg.find("HINT").expect("hint present");
        assert!(ctx_pos < err_pos);
        assert!(err_pos < hint_pos);
    }

    #[test]
    fn error_with_hint_accepts_a_real_error_type_via_display() {
        let err = std::io::Error::other("disk full");
        let msg = error_with_hint("lattice graph export", err, "check disk space");
        assert!(msg.contains("disk full"));
        assert!(msg.contains("check disk space"));
    }

    #[test]
    fn error_with_hint_never_panics_on_an_empty_hint() {
        let msg = error_with_hint("ctx", "err", "");
        assert!(msg.contains("(hint: )"));
    }
}
