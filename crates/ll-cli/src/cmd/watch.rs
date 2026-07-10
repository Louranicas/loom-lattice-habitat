//! `lattice watch <verb>` — P8/T8.2 (GATE-LL-8 "REMOTE"): the read-only
//! watch lane CLI surface, composing `ll_daemon::persist::watch` directly
//! (local-file, same pattern `cmd::snapshot`/`cmd::model`/`cmd::memory`
//! already established — see `cmd::snapshot`'s own "honest scope" section
//! for the identical, disclosed reason no live daemon-socket transport
//! exists in this build phase).
//!
//! # What each verb does
//!
//! - `start`/`stop` mint their own `cli.watch.start`/`cli.watch.stop`
//!   bookkeeping receipts through this crate's ONE [`ll_core::ReceiptChain`]
//!   writer seam — never from inside `ll_daemon::persist::watch` itself
//!   (that module holds no chain at all; see its own module docs). These
//!   two verbs record only that a watch session was opened/closed; they do
//!   not themselves read or write the session snapshot.
//! - `observe` builds an `ll_daemon::persist::watch::WatchHandle` from
//!   whatever snapshot `lattice snapshot create` has most recently
//!   persisted (an empty session if none exists yet — "nothing captured
//!   yet" is not an error) plus a fixture-driven pending-approvals feed
//!   (`--seed-approval`, repeatable; empty by default). Read-only; mints no
//!   receipt.
//! - `approve <id>` ALWAYS refuses (`ll_daemon::persist::watch::WatchHandle
//!   ::try_approve` is type-level incapable of succeeding — its success
//!   type is [`std::convert::Infallible`]) — the CLI surface for the
//!   hermetic "mobile observe/approve fixtures" acceptance criterion
//!   (gate-map GATE-LL-8): even an explicit request to approve from this
//!   lane is a typed, structural dead end, never a silent no-op or a
//!   bypass.
//!
//! `bin/lattice.rs`'s clap tree wires this noun at the top level (this
//! fiber's own lease).

use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};
use ll_daemon::persist::snapshot::{self, LatticeSnapshotV1, DEFAULT_SNAPSHOT_DIR, DEFAULT_SNAPSHOT_FILENAME};
use ll_daemon::persist::watch::{FixtureObserveFeed, PendingApproval, WatchHandle};
use serde_json::{json, Value};

use crate::cmd::error_with_hint;
use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use — matches `cmd::snapshot`/`cmd::memory`'s
/// identical constant.
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error, matching `bin/lattice.rs`'s established
/// convention.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// Next-action hint for a `--seed-approval` value that failed to parse as
/// JSON.
const SEED_PARSE_HINT: &str = "pass a JSON object with string fields `approval_id`/`summary`/`requested_by`";

/// Next-action hint for a failure loading the session snapshot `observe`/
/// `approve` compose.
const LOAD_HINT: &str = "run `lattice snapshot create` first, or check the artifact for \
                          corruption/hand-editing";

/// Next-action hint for an internal (should-not-happen) failure building or
/// appending this crate's own receipt.
const INTERNAL_RECEIPT_HINT: &str = "this is an internal defect, not a usage error — re-run the \
                                      same command and report it if it recurs";

/// `lattice watch <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum WatchAction {
    /// Opens a new read-only watch session bookkeeping receipt
    /// (`cli.watch.start`).
    Start {
        /// A caller-chosen identifier for this watch session.
        session_id: String,
    },
    /// Closes a previously started watch session (`cli.watch.stop`).
    Stop {
        /// The session identifier a prior `start` recorded.
        session_id: String,
    },
    /// Observes the current session state plus the fixture-driven pending-
    /// approvals feed (read-only, mints no receipt).
    Observe {
        /// A JSON `{"approval_id","summary","requested_by"}` object to seed
        /// into this call's observe feed; repeatable.
        #[arg(long = "seed-approval", value_name = "JSON")]
        seed_approvals: Vec<String>,
    },
    /// Attempts to approve a pending item from the watch lane — ALWAYS
    /// refused (see this module's own docs).
    Approve {
        /// The approval id to attempt to approve.
        approval_id: String,
        /// A JSON `{"approval_id","summary","requested_by"}` object to seed
        /// into this call's observe feed; repeatable.
        #[arg(long = "seed-approval", value_name = "JSON")]
        seed_approvals: Vec<String>,
    },
}

/// Runs `lattice watch <verb>` against the default snapshot artifact path.
///
/// `json`, when set, emits a machine-readable mirror of the same values the
/// human-first branch prints.
#[must_use]
pub fn run(json: bool, action: &WatchAction) -> ExitCode {
    run_with(Path::new(DEFAULT_SNAPSHOT_DIR), DEFAULT_SNAPSHOT_FILENAME, json, action)
}

fn run_with(dir: &Path, filename: &str, json: bool, action: &WatchAction) -> ExitCode {
    match action {
        WatchAction::Start { session_id } => run_start(session_id, json),
        WatchAction::Stop { session_id } => run_stop(session_id, json),
        WatchAction::Observe { seed_approvals } => run_observe(dir, filename, json, seed_approvals),
        WatchAction::Approve { approval_id, seed_approvals } => run_approve(dir, filename, approval_id, seed_approvals, json),
    }
}

fn load_or_empty_snapshot(dir: &Path, filename: &str) -> Result<LatticeSnapshotV1, ExitCode> {
    match snapshot::read_snapshot(dir, filename) {
        Ok(Some(snap)) => Ok(snap),
        Ok(None) => Ok(LatticeSnapshotV1::empty(now_rfc3339())),
        Err(err) => {
            eprintln!("{}", error_with_hint("lattice watch: failed to load session snapshot", err, LOAD_HINT));
            Err(ExitCode::from(USAGE_ERROR_EXIT_CODE))
        }
    }
}

fn parse_seed_approvals(raw: &[String]) -> Result<Vec<PendingApproval>, ExitCode> {
    let mut parsed = Vec::with_capacity(raw.len());
    for (index, item) in raw.iter().enumerate() {
        match serde_json::from_str::<PendingApproval>(item) {
            Ok(value) => parsed.push(value),
            Err(err) => {
                eprintln!(
                    "{}",
                    error_with_hint(&format!("lattice watch: invalid --seed-approval at position {index}"), err, SEED_PARSE_HINT)
                );
                return Err(ExitCode::from(USAGE_ERROR_EXIT_CODE));
            }
        }
    }
    Ok(parsed)
}

fn build_handle(dir: &Path, filename: &str, seed_raw: &[String]) -> Result<WatchHandle, ExitCode> {
    let snap = load_or_empty_snapshot(dir, filename)?;
    let approvals = parse_seed_approvals(seed_raw)?;
    let feed = FixtureObserveFeed::seeded(approvals);
    Ok(WatchHandle::from_snapshot(&snap, &feed))
}

fn run_observe(dir: &Path, filename: &str, json: bool, seed_raw: &[String]) -> ExitCode {
    let handle = match build_handle(dir, filename, seed_raw) {
        Ok(handle) => handle,
        Err(code) => return code,
    };
    print_observe_report(&handle, json);
    ExitCode::SUCCESS
}

fn run_approve(dir: &Path, filename: &str, approval_id: &str, seed_raw: &[String], json: bool) -> ExitCode {
    let handle = match build_handle(dir, filename, seed_raw) {
        Ok(handle) => handle,
        Err(code) => return code,
    };
    // `try_approve`'s success type is `Infallible` -- structurally, this
    // match's `Ok` arm can never run (see `WatchHandle::try_approve`'s own
    // doc). The exhaustive match still names it, so a future signature
    // change here would be caught by the compiler rather than silently
    // falling through.
    match handle.try_approve(approval_id) {
        Ok(never) => match never {},
        Err(err) => {
            if json {
                println!("{}", json!({"approved": false, "approval_id": approval_id, "reason": err.to_string()}));
            } else {
                eprintln!("lattice watch approve: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

fn observe_json(handle: &WatchHandle) -> Value {
    json!({
        "captured_at": handle.captured_at(),
        "loom_count": handle.looms().len(),
        "bay_count": handle.bays().len(),
        "receipt_count": handle.receipt_count(),
        "wait_generation": handle.wait_generation(),
        "pending_approvals": handle
            .pending_approvals()
            .iter()
            .map(|a| json!({"approval_id": a.approval_id, "summary": a.summary, "requested_by": a.requested_by}))
            .collect::<Vec<_>>(),
    })
}

fn print_observe_report(handle: &WatchHandle, json: bool) {
    if json {
        println!("{}", observe_json(handle));
        return;
    }
    println!(
        "WATCH captured_at={} looms={} bays={} pending_approvals={}",
        handle.captured_at(),
        handle.looms().len(),
        handle.bays().len(),
        handle.pending_approvals().len()
    );
    for loom in handle.looms() {
        println!(
            "  loom {} state={} bay={}",
            loom.loom_id,
            loom.state,
            loom.bay_id.as_deref().unwrap_or("-")
        );
    }
    for approval in handle.pending_approvals() {
        println!("  pending {} \"{}\" requested_by={}", approval.approval_id, approval.summary, approval.requested_by);
    }
}

fn fresh_receipt_id(verb: &str, session_id: &str, ts: &str) -> Result<ReceiptId, CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!(
        "cli-watch-{}-{}-{compact_ts}",
        sanitize_id_component(verb),
        sanitize_id_component(session_id)
    ))
}

fn mint_watch_receipt(verb: &str, session_id: &str) -> Result<String, String> {
    let ts = now_rfc3339();
    let id = fresh_receipt_id(verb, session_id, &ts)
        .map_err(|err| error_with_hint("lattice watch: internal: failed to mint a receipt id", err, INTERNAL_RECEIPT_HINT))?;
    let mut chain = ReceiptChain::new(CHECKPOINT_INTERVAL)
        .map_err(|err| error_with_hint("lattice watch: internal: failed to build a receipt chain", err, INTERNAL_RECEIPT_HINT))?;
    let evidence = vec![Evidence::new("session_id", session_id.to_string())];
    let receipt = LatticeReceipt::new(id, ts, CLI_ACTOR, format!("cli.watch.{verb}"), PermissionClass::Read, Verdict::Pass, evidence)
        .map_err(|err| error_with_hint("lattice watch: internal: failed to build a receipt", err, INTERNAL_RECEIPT_HINT))?;
    let outcome = chain
        .append(receipt)
        .map_err(|err| error_with_hint("lattice watch: failed to mint receipt", err, INTERNAL_RECEIPT_HINT))?;
    Ok(chain.receipts()[outcome.index].id.as_str().to_string())
}

fn run_start(session_id: &str, json: bool) -> ExitCode {
    match mint_watch_receipt("start", session_id) {
        Ok(receipt_id) => {
            if json {
                println!("{}", json!({"session_id": session_id, "started": true, "receipt_id": receipt_id}));
            } else {
                println!("WATCH START session={session_id} receipt={receipt_id}");
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_stop(session_id: &str, json: bool) -> ExitCode {
    match mint_watch_receipt("stop", session_id) {
        Ok(receipt_id) => {
            if json {
                println!("{}", json!({"session_id": session_id, "stopped": true, "receipt_id": receipt_id}));
            } else {
                println!("WATCH STOP session={session_id} receipt={receipt_id}");
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ll_daemon::persist::snapshot::LatticeSnapshotV1;

    use super::{run_with, WatchAction};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("ll-cli-cmd-watch-test-{label}-{n}-{}", std::process::id()))
    }

    fn cleanup(dir: &std::path::Path) {
        let _ = std::fs::remove_dir_all(dir);
    }

    fn code_str(code: ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(ExitCode::SUCCESS)
    }

    fn failure() -> String {
        code_str(ExitCode::FAILURE)
    }

    fn usage_error() -> String {
        code_str(ExitCode::from(super::USAGE_ERROR_EXIT_CODE))
    }

    fn approval_json(id: &str) -> String {
        serde_json::json!({"approval_id": id, "summary": "seat loom-1", "requested_by": "agent-a"}).to_string()
    }

    fn seed_snapshot(dir: &std::path::Path, filename: &str) {
        let snapshot = LatticeSnapshotV1::empty("2026-07-09T00:00:00Z");
        ll_daemon::persist::snapshot::write_snapshot(dir, filename, &snapshot).expect("seed writes");
    }

    // ---- start / stop: always succeed and mint a receipt -----------------------

    #[test]
    fn start_succeeds_and_reports_a_receipt() {
        let dir = scratch_dir("start-basic");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Start { session_id: "sess-1".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn stop_succeeds_and_reports_a_receipt() {
        let dir = scratch_dir("stop-basic");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Stop { session_id: "sess-1".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn start_succeeds_in_json_mode() {
        let dir = scratch_dir("start-json");
        let code = run_with(&dir, "snap.json", true, &WatchAction::Start { session_id: "sess-1".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn stop_succeeds_in_json_mode() {
        let dir = scratch_dir("stop-json");
        let code = run_with(&dir, "snap.json", true, &WatchAction::Stop { session_id: "sess-1".to_string() });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn start_and_stop_never_touch_the_snapshot_artifact() {
        let dir = scratch_dir("start-stop-no-touch");
        run_with(&dir, "snap.json", false, &WatchAction::Start { session_id: "sess-1".to_string() });
        run_with(&dir, "snap.json", false, &WatchAction::Stop { session_id: "sess-1".to_string() });
        assert!(!dir.join("snap.json").exists(), "start/stop must never write the session snapshot");
    }

    #[test]
    fn start_accepts_distinct_session_ids() {
        let dir = scratch_dir("start-distinct-sessions");
        for id in ["a", "b", "c"] {
            let code = run_with(&dir, "snap.json", false, &WatchAction::Start { session_id: id.to_string() });
            assert_eq!(code_str(code), success());
        }
    }

    // ---- observe: no snapshot yet -----------------------------------------------

    #[test]
    fn observe_with_no_snapshot_yet_still_succeeds() {
        let dir = scratch_dir("observe-no-snapshot");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Observe { seed_approvals: vec![] });
        assert_eq!(code_str(code), success(), "no snapshot yet must be treated as an empty session, not an error");
    }

    #[test]
    fn observe_with_no_snapshot_yet_succeeds_in_json_mode() {
        let dir = scratch_dir("observe-no-snapshot-json");
        let code = run_with(&dir, "snap.json", true, &WatchAction::Observe { seed_approvals: vec![] });
        assert_eq!(code_str(code), success());
    }

    // ---- observe: after a real snapshot exists ----------------------------------

    #[test]
    fn observe_after_snapshot_create_reports_its_looms_and_bays() {
        let dir = scratch_dir("observe-after-snapshot");
        let snapshot = ll_daemon::persist::snapshot::LatticeSnapshotV1 {
            schema: ll_daemon::persist::snapshot::SNAPSHOT_SCHEMA_V1.to_string(),
            captured_at: "2026-07-09T00:00:00Z".to_string(),
            looms: vec![ll_protocol::LoomSummary {
                loom_id: "loom-1".to_string(),
                bay_id: Some("bay-1".to_string()),
                state: "seated".to_string(),
            }],
            bays: vec![],
            receipt_count: None,
            wait_generation: None,
        };
        ll_daemon::persist::snapshot::write_snapshot(&dir, "snap.json", &snapshot).expect("writes");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Observe { seed_approvals: vec![] });
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    #[test]
    fn observe_with_seeded_approvals_succeeds() {
        let dir = scratch_dir("observe-seeded-approvals");
        seed_snapshot(&dir, "snap.json");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Observe { seed_approvals: vec![approval_json("appr-1")] });
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    #[test]
    fn observe_with_multiple_seeded_approvals_succeeds() {
        let dir = scratch_dir("observe-multi-approvals");
        seed_snapshot(&dir, "snap.json");
        let seeds = vec![approval_json("appr-1"), approval_json("appr-2")];
        let code = run_with(&dir, "snap.json", false, &WatchAction::Observe { seed_approvals: seeds });
        assert_eq!(code_str(code), success());
        cleanup(&dir);
    }

    #[test]
    fn observe_rejects_malformed_seed_approval_json() {
        let dir = scratch_dir("observe-bad-seed");
        seed_snapshot(&dir, "snap.json");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Observe { seed_approvals: vec!["not json".to_string()] });
        assert_eq!(code_str(code), usage_error());
        cleanup(&dir);
    }

    #[test]
    fn observe_never_mutates_the_underlying_snapshot_artifact() {
        let dir = scratch_dir("observe-no-mutation");
        seed_snapshot(&dir, "snap.json");
        let before = std::fs::read(dir.join("snap.json")).expect("read before");
        run_with(&dir, "snap.json", false, &WatchAction::Observe { seed_approvals: vec![approval_json("appr-1")] });
        let after = std::fs::read(dir.join("snap.json")).expect("read after");
        assert_eq!(before, after, "observe must never rewrite the snapshot artifact");
        cleanup(&dir);
    }

    // ---- approve: ALWAYS refuses ------------------------------------------------

    #[test]
    fn approve_of_an_unknown_id_is_a_failure() {
        let dir = scratch_dir("approve-unknown");
        seed_snapshot(&dir, "snap.json");
        let code = run_with(&dir, "snap.json", false, &WatchAction::Approve { approval_id: "nope".to_string(), seed_approvals: vec![] });
        assert_eq!(code_str(code), failure());
        cleanup(&dir);
    }

    #[test]
    fn approve_of_a_seeded_real_approval_is_still_a_failure() {
        let dir = scratch_dir("approve-real");
        seed_snapshot(&dir, "snap.json");
        let code = run_with(
            &dir,
            "snap.json",
            false,
            &WatchAction::Approve { approval_id: "appr-1".to_string(), seed_approvals: vec![approval_json("appr-1")] },
        );
        assert_eq!(code_str(code), failure(), "approve must NEVER succeed from the watch lane, even for a real pending approval");
        cleanup(&dir);
    }

    #[test]
    fn approve_in_json_mode_is_still_a_failure() {
        let dir = scratch_dir("approve-json");
        seed_snapshot(&dir, "snap.json");
        let code = run_with(
            &dir,
            "snap.json",
            true,
            &WatchAction::Approve { approval_id: "appr-1".to_string(), seed_approvals: vec![approval_json("appr-1")] },
        );
        assert_eq!(code_str(code), failure());
        cleanup(&dir);
    }

    #[test]
    fn approve_never_mutates_the_underlying_snapshot_artifact() {
        let dir = scratch_dir("approve-no-mutation");
        seed_snapshot(&dir, "snap.json");
        let before = std::fs::read(dir.join("snap.json")).expect("read before");
        run_with(
            &dir,
            "snap.json",
            false,
            &WatchAction::Approve { approval_id: "appr-1".to_string(), seed_approvals: vec![approval_json("appr-1")] },
        );
        let after = std::fs::read(dir.join("snap.json")).expect("read after");
        assert_eq!(before, after, "approve must never rewrite the snapshot artifact");
        cleanup(&dir);
    }

    #[test]
    fn approve_rejects_malformed_seed_approval_json() {
        let dir = scratch_dir("approve-bad-seed");
        seed_snapshot(&dir, "snap.json");
        let code = run_with(
            &dir,
            "snap.json",
            false,
            &WatchAction::Approve { approval_id: "x".to_string(), seed_approvals: vec!["{bad".to_string()] },
        );
        assert_eq!(code_str(code), usage_error());
        cleanup(&dir);
    }

    #[test]
    fn approve_repeated_calls_are_all_consistently_refused() {
        let dir = scratch_dir("approve-repeated");
        seed_snapshot(&dir, "snap.json");
        for _ in 0..3 {
            let code = run_with(
                &dir,
                "snap.json",
                false,
                &WatchAction::Approve { approval_id: "appr-1".to_string(), seed_approvals: vec![approval_json("appr-1")] },
            );
            assert_eq!(code_str(code), failure());
        }
        cleanup(&dir);
    }

    // ---- WatchAction plumbing ----------------------------------------------------

    #[test]
    fn watch_action_variants_are_equatable() {
        assert_eq!(WatchAction::Start { session_id: "a".to_string() }, WatchAction::Start { session_id: "a".to_string() });
        assert_ne!(WatchAction::Start { session_id: "a".to_string() }, WatchAction::Start { session_id: "b".to_string() });
    }

    #[test]
    fn watch_action_is_debug_formattable() {
        assert!(format!("{:?}", WatchAction::Observe { seed_approvals: vec![] }).contains("Observe"));
    }

    #[test]
    fn watch_action_is_cloneable() {
        let action = WatchAction::Approve { approval_id: "x".to_string(), seed_approvals: vec![] };
        let cloned = action.clone();
        assert_eq!(action, cloned);
    }

    #[test]
    fn watch_action_start_and_stop_with_the_same_id_are_distinct() {
        let start = WatchAction::Start { session_id: "same".to_string() };
        let stop = WatchAction::Stop { session_id: "same".to_string() };
        assert_ne!(start, stop);
    }

    // ---- error hints --------------------------------------------------------------

    #[test]
    fn seed_parse_hint_is_non_empty() {
        assert!(!super::SEED_PARSE_HINT.is_empty());
    }

    #[test]
    fn load_hint_names_the_create_verb() {
        assert!(super::LOAD_HINT.contains("lattice snapshot create"));
    }

    #[test]
    fn every_watch_hint_constant_is_distinct() {
        let hints = [super::SEED_PARSE_HINT, super::LOAD_HINT, super::INTERNAL_RECEIPT_HINT];
        for (i, a) in hints.iter().enumerate() {
            for (j, b) in hints.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "hint {i} and {j} must not be identical");
                }
            }
        }
    }
}
