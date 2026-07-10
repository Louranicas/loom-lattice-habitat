//! Integration tests for the P8/T8.2 `snapshot`/`watch` nouns wired into
//! the compiled `lattice` binary's clap tree (`SPEC_p6-p8-completion-and-
//! seal_LL20260707.md` §2, GATE-LL-8 "REMOTE"). These spawn the actual
//! compiled binary (`CARGO_BIN_EXE_lattice`, mirroring `tests/
//! local_nouns_cli.rs`'s established P7 subprocess pattern) with
//! `current_dir` pointed at a fresh, per-test scratch directory — both
//! nouns resolve their state relative to the process's current working
//! directory (`.lattice/daemon/...`), never a daemon socket, so each test
//! needs its own isolated cwd to avoid cross-test interference. Test names
//! throughout this file carry the substring `persist_remote` per the P8
//! spine's `validation_cmd` selector convention (mirrored here at the CLI
//! level alongside `ll-daemon`'s own `persist_remote`-named unit tests).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

fn lattice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lattice")
}

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates and returns a fresh scratch directory, propagating any I/O
/// failure via `Result` rather than panicking internally (helper functions
/// unwrap at the `#[test]` call site — `clippy.toml`'s
/// `allow-unwrap-in-tests` exempts only `#[test]` functions themselves).
fn scratch_dir(label: &str) -> std::io::Result<PathBuf> {
    let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ll-cli-persist-remote-cli-test-{label}-{n}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Spawns the compiled `lattice` binary with `current_dir` set to `dir`,
/// propagating any spawn failure via `Result`.
fn run(dir: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(lattice_bin()).args(args).current_dir(dir).output()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn loom_json(id: &str) -> String {
    serde_json::json!({"loom_id": id, "bay_id": null, "state": "drafted"}).to_string()
}

fn bay_json(id: &str) -> String {
    serde_json::json!({"bay_id": id, "envelope": "read", "occupant_loom_ids": []}).to_string()
}

fn approval_json(id: &str) -> String {
    serde_json::json!({"approval_id": id, "summary": "seat loom-1 into bay-1", "requested_by": "agent-a"}).to_string()
}

// ── --help reachability (the scoped-verify requirement) ─────────────────────

#[test]
fn persist_remote_cli_lattice_watch_help_answers_successfully() {
    let dir = scratch_dir("watch-help").unwrap();
    let output = run(&dir, &["watch", "--help"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("start"));
    assert!(text.contains("observe"));
    assert!(text.contains("approve"));
}

#[test]
fn persist_remote_cli_lattice_snapshot_help_answers_successfully() {
    let dir = scratch_dir("snapshot-help").unwrap();
    let output = run(&dir, &["snapshot", "--help"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("create"));
    assert!(text.contains("restore"));
    assert!(text.contains("verify"));
}

#[test]
fn persist_remote_cli_lattice_top_level_help_lists_both_new_nouns() {
    let dir = scratch_dir("top-help").unwrap();
    let output = run(&dir, &["--help"]).unwrap();
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("snapshot"));
    assert!(text.contains("watch"));
}

// ── snapshot: create / restore / verify ──────────────────────────────────────

#[test]
fn persist_remote_cli_snapshot_create_then_restore_round_trips() {
    let dir = scratch_dir("snapshot-create-restore").unwrap();
    let create = run(&dir, &["snapshot", "create", "--loom", &loom_json("loom-1"), "--bay", &bay_json("bay-1")]).unwrap();
    assert!(create.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&create), stderr(&create));
    assert!(stdout(&create).contains("receipt:"));
    assert!(dir.join(".lattice/daemon/session.snapshot.json").exists());

    let restore = run(&dir, &["snapshot", "restore"]).unwrap();
    assert!(restore.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&restore), stderr(&restore));
    let text = stdout(&restore);
    assert!(text.contains("looms=1"));
    assert!(text.contains("bays=1"));
}

#[test]
fn persist_remote_cli_snapshot_create_json_mode_mints_a_receipt_id() {
    let dir = scratch_dir("snapshot-create-json").unwrap();
    let output = run(&dir, &["--json", "snapshot", "create"]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("\"receipt_id\""));
}

#[test]
fn persist_remote_cli_snapshot_create_dry_run_writes_nothing() {
    let dir = scratch_dir("snapshot-create-dry-run").unwrap();
    let output = run(&dir, &["snapshot", "create", "--dry-run"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(!dir.join(".lattice/daemon/session.snapshot.json").exists());
    assert!(!stdout(&output).contains("receipt:"));
}

#[test]
fn persist_remote_cli_snapshot_restore_of_a_missing_snapshot_is_a_failure() {
    let dir = scratch_dir("snapshot-restore-missing").unwrap();
    let output = run(&dir, &["snapshot", "restore"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("hint"));
}

#[test]
fn persist_remote_cli_snapshot_verify_of_a_freshly_created_snapshot_succeeds() {
    let dir = scratch_dir("snapshot-verify-fresh").unwrap();
    run(&dir, &["snapshot", "create"]).unwrap();
    let output = run(&dir, &["snapshot", "verify"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(stdout(&output).contains("VERIFIED"));
}

#[test]
fn persist_remote_cli_snapshot_verify_json_mode_reports_canonical_true() {
    let dir = scratch_dir("snapshot-verify-json").unwrap();
    run(&dir, &["snapshot", "create"]).unwrap();
    let output = run(&dir, &["--json", "snapshot", "verify"]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("\"canonical\":true"));
}

#[test]
fn persist_remote_cli_snapshot_create_rejects_malformed_loom_json() {
    let dir = scratch_dir("snapshot-create-bad-loom").unwrap();
    let output = run(&dir, &["snapshot", "create", "--loom", "not-json"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("hint"));
}

#[test]
fn persist_remote_cli_snapshot_create_overwrite_then_restore_reflects_the_latest() {
    let dir = scratch_dir("snapshot-overwrite").unwrap();
    run(&dir, &["snapshot", "create", "--loom", &loom_json("loom-1")]).unwrap();
    run(&dir, &["snapshot", "create", "--loom", &loom_json("loom-1"), "--loom", &loom_json("loom-2")]).unwrap();
    let output = run(&dir, &["snapshot", "restore"]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("looms=2"));
}

// ── watch: start / stop ───────────────────────────────────────────────────

#[test]
fn persist_remote_cli_watch_start_then_stop_both_succeed() {
    let dir = scratch_dir("watch-start-stop").unwrap();
    let start = run(&dir, &["watch", "start", "sess-1"]).unwrap();
    assert!(start.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&start), stderr(&start));
    assert!(stdout(&start).contains("receipt="));

    let stop = run(&dir, &["watch", "stop", "sess-1"]).unwrap();
    assert!(stop.status.success());
    assert!(stdout(&stop).contains("receipt="));
}

#[test]
fn persist_remote_cli_watch_start_json_mode_reports_started_true() {
    let dir = scratch_dir("watch-start-json").unwrap();
    let output = run(&dir, &["--json", "watch", "start", "sess-2"]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("\"started\":true"));
}

#[test]
fn persist_remote_cli_watch_start_never_creates_the_snapshot_artifact() {
    let dir = scratch_dir("watch-start-no-snapshot").unwrap();
    run(&dir, &["watch", "start", "sess-1"]).unwrap();
    assert!(!dir.join(".lattice/daemon/session.snapshot.json").exists());
}

// ── watch: observe ────────────────────────────────────────────────────────

#[test]
fn persist_remote_cli_watch_observe_with_no_snapshot_yet_still_succeeds() {
    let dir = scratch_dir("watch-observe-empty").unwrap();
    let output = run(&dir, &["watch", "observe"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(stdout(&output).contains("looms=0"));
}

#[test]
fn persist_remote_cli_watch_observe_after_snapshot_create_reports_the_captured_looms() {
    let dir = scratch_dir("watch-observe-after-create").unwrap();
    run(&dir, &["snapshot", "create", "--loom", &loom_json("loom-1")]).unwrap();
    let output = run(&dir, &["watch", "observe"]).unwrap();
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("looms=1"));
    assert!(text.contains("loom-1"));
}

#[test]
fn persist_remote_cli_watch_observe_with_seeded_approval_reports_it() {
    let dir = scratch_dir("watch-observe-seeded").unwrap();
    let output = run(&dir, &["watch", "observe", "--seed-approval", &approval_json("appr-1")]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("appr-1"));
    assert!(text.contains("pending_approvals=1"));
}

#[test]
fn persist_remote_cli_watch_observe_json_mode_carries_pending_approvals_array() {
    let dir = scratch_dir("watch-observe-json").unwrap();
    let output = run(&dir, &["--json", "watch", "observe", "--seed-approval", &approval_json("appr-1")]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("\"pending_approvals\""));
}

#[test]
fn persist_remote_cli_watch_observe_never_creates_the_snapshot_artifact() {
    let dir = scratch_dir("watch-observe-no-write").unwrap();
    run(&dir, &["watch", "observe"]).unwrap();
    assert!(!dir.join(".lattice/daemon/session.snapshot.json").exists());
}

#[test]
fn persist_remote_cli_watch_observe_rejects_malformed_seed_approval() {
    let dir = scratch_dir("watch-observe-bad-seed").unwrap();
    let output = run(&dir, &["watch", "observe", "--seed-approval", "not-json"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("hint"));
}

// ── watch: approve ALWAYS refuses (the hermetic acceptance criterion) ───────

#[test]
fn persist_remote_cli_watch_approve_of_a_real_seeded_approval_is_still_refused() {
    let dir = scratch_dir("watch-approve-real").unwrap();
    let output = run(&dir, &["watch", "approve", "appr-1", "--seed-approval", &approval_json("appr-1")]).unwrap();
    assert!(!output.status.success(), "approve must NEVER succeed from the watch lane, even for a real pending approval");
    assert!(stderr(&output).contains("appr-1"));
}

#[test]
fn persist_remote_cli_watch_approve_of_an_unknown_id_is_also_refused() {
    let dir = scratch_dir("watch-approve-unknown").unwrap();
    let output = run(&dir, &["watch", "approve", "ghost-approval"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("ghost-approval"));
}

#[test]
fn persist_remote_cli_watch_approve_json_mode_reports_approved_false() {
    let dir = scratch_dir("watch-approve-json").unwrap();
    let output = run(&dir, &["--json", "watch", "approve", "appr-1", "--seed-approval", &approval_json("appr-1")]).unwrap();
    assert!(!output.status.success());
    assert!(stdout(&output).contains("\"approved\":false"));
}

#[test]
fn persist_remote_cli_watch_approve_never_mutates_a_preexisting_snapshot() {
    let dir = scratch_dir("watch-approve-no-mutation").unwrap();
    run(&dir, &["snapshot", "create", "--loom", &loom_json("loom-1")]).unwrap();
    let before = std::fs::read(dir.join(".lattice/daemon/session.snapshot.json")).unwrap();
    run(&dir, &["watch", "approve", "appr-1", "--seed-approval", &approval_json("appr-1")]).unwrap();
    let after = std::fs::read(dir.join(".lattice/daemon/session.snapshot.json")).unwrap();
    assert_eq!(before, after, "approve must never rewrite the snapshot artifact");
}

// ── cross-noun: snapshot -> watch share the same on-disk artifact ──────────

#[test]
fn persist_remote_cli_snapshot_and_watch_share_the_same_on_disk_session_state() {
    let dir = scratch_dir("snapshot-watch-shared-state").unwrap();
    let loom_in_bay_a = serde_json::json!({"loom_id": "loom-a", "bay_id": "bay-a", "state": "seated"}).to_string();
    run(&dir, &["snapshot", "create", "--loom", &loom_in_bay_a, "--bay", &bay_json("bay-a")]).unwrap();
    let restore = run(&dir, &["snapshot", "restore"]).unwrap();
    let observe = run(&dir, &["watch", "observe"]).unwrap();
    assert!(restore.status.success());
    assert!(observe.status.success());
    assert!(stdout(&restore).contains("looms=1"));
    assert!(stdout(&observe).contains("looms=1"));
    assert!(stdout(&observe).contains("bay-a"));
}
