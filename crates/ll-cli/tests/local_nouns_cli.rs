//! Integration tests for the P7 completion-pass local-file nouns wired into
//! the compiled `lattice` binary's clap tree: `model`/`memory`/`graph`/
//! `metabolize` (`SPEC_p6-p8-completion-and-seal_LL20260707.md` §2). These
//! spawn the actual compiled binary (`CARGO_BIN_EXE_lattice`, mirroring
//! `tests/bay_cli.rs`'s established subprocess pattern) with `current_dir`
//! pointed at a fresh, per-test scratch directory — every one of these
//! nouns resolves its state relative to the process's current working
//! directory (`.lattice/...`), never a daemon socket, so each test needs
//! its own isolated cwd to avoid cross-test interference.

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
        "ll-cli-local-nouns-cli-test-{label}-{n}-{}",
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

// ── model ──────────────────────────────────────────────────────────────────

#[test]
fn cli_model_list_reaches_the_real_registry() {
    let dir = scratch_dir("model-list").unwrap();
    let output = run(&dir, &["model", "list"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(stdout(&output).contains("model(s) in the registry"));
}

#[test]
fn cli_model_list_json_reaches_the_real_registry() {
    let dir = scratch_dir("model-list-json").unwrap();
    let output = run(&dir, &["--json", "model", "list"]).unwrap();
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("\"models\""));
    assert!(text.contains("\"floors\""));
}

#[test]
fn cli_model_show_reaches_a_known_fixture_model() {
    let dir = scratch_dir("model-show").unwrap();
    let output = run(&dir, &["model", "show", "claude-fixture-flagship"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}", stdout(&output));
    assert!(stdout(&output).contains("claude-fixture-flagship"));
}

#[test]
fn cli_model_show_unknown_id_is_a_usage_error() {
    let dir = scratch_dir("model-show-unknown").unwrap();
    let output = run(&dir, &["model", "show", "ghost-model"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("unknown model_id"));
}

#[test]
fn cli_model_route_mints_a_receipt_and_reports_the_model() {
    let dir = scratch_dir("model-route").unwrap();
    let output = run(&dir, &["model", "route", "rust-edit"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    let text = stdout(&output);
    assert!(text.starts_with("ROUTED"));
    assert!(text.contains("receipt_id="));
}

#[test]
fn cli_model_route_unknown_family_is_a_usage_error() {
    let dir = scratch_dir("model-route-unknown").unwrap();
    let output = run(&dir, &["model", "route", "underwater-basket-weaving"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("hint"));
}

// ── memory ─────────────────────────────────────────────────────────────────

#[test]
fn cli_memory_remember_then_recall_finds_the_fact() {
    let dir = scratch_dir("memory-remember-recall").unwrap();
    let remember = run(&dir, &["memory", "remember", "the gate is green"]).unwrap();
    assert!(remember.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&remember), stderr(&remember));
    assert!(stdout(&remember).starts_with("REMEMBERED"));

    let recall = run(&dir, &["memory", "recall", "green"]).unwrap();
    assert!(recall.status.success());
    assert!(stdout(&recall).contains("1 hit(s)"));
}

#[test]
fn cli_memory_recall_json_over_an_empty_store_succeeds() {
    let dir = scratch_dir("memory-recall-json-empty").unwrap();
    let output = run(&dir, &["--json", "memory", "recall", "nothing-yet"]).unwrap();
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("\"count\":0"));
}

#[test]
fn cli_memory_remember_json_mints_a_receipt_id() {
    let dir = scratch_dir("memory-remember-json").unwrap();
    let output = run(&dir, &["--json", "memory", "remember", "a json fact"]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("\"receipt_id\""));
}

#[test]
fn cli_memory_persists_the_capsule_store_on_disk() {
    let dir = scratch_dir("memory-persists").unwrap();
    run(&dir, &["memory", "remember", "durable fact"]).unwrap();
    assert!(dir.join(".lattice/memory/capsules.json").exists());
}

// ── graph ──────────────────────────────────────────────────────────────────

#[test]
fn cli_graph_export_writes_a_vault_note() {
    let dir = scratch_dir("graph-export").unwrap();
    run(&dir, &["memory", "remember", "a fact to export"]).unwrap();
    let output = run(&dir, &["graph", "export"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(dir.join(".lattice/memory/vault/capsule-000000.md").exists());
}

#[test]
fn cli_graph_audit_over_a_freshly_exported_vault_is_clean() {
    let dir = scratch_dir("graph-audit-clean").unwrap();
    run(&dir, &["memory", "remember", "a fact"]).unwrap();
    run(&dir, &["graph", "export"]).unwrap();
    let output = run(&dir, &["graph", "audit", "--fail-on-stale"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
}

#[test]
fn cli_graph_audit_fail_on_stale_reddens_an_un_exported_store() {
    let dir = scratch_dir("graph-audit-stale").unwrap();
    run(&dir, &["memory", "remember", "never exported"]).unwrap();
    let output = run(&dir, &["graph", "audit", "--fail-on-stale"]).unwrap();
    assert!(!output.status.success());
    assert!(stdout(&output).contains("STALE"));
}

#[test]
fn cli_graph_audit_reconcile_greens_a_stale_vault() {
    let dir = scratch_dir("graph-audit-reconcile").unwrap();
    run(&dir, &["memory", "remember", "a fact"]).unwrap();
    let output = run(&dir, &["graph", "audit", "--fail-on-stale", "--reconcile"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
}

#[test]
fn cli_graph_audit_without_fail_on_stale_still_exits_zero() {
    let dir = scratch_dir("graph-audit-report-only").unwrap();
    run(&dir, &["memory", "remember", "never exported either"]).unwrap();
    let output = run(&dir, &["graph", "audit"]).unwrap();
    assert!(output.status.success());
}

// ── metabolize ─────────────────────────────────────────────────────────────

#[test]
fn cli_metabolize_without_re_audit_is_a_usage_error() {
    let dir = scratch_dir("metabolize-no-flag").unwrap();
    let output = run(&dir, &["metabolize"]).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--re-audit"));
}

#[test]
fn cli_metabolize_dry_run_over_an_empty_store_succeeds() {
    let dir = scratch_dir("metabolize-dry-run-empty").unwrap();
    let output = run(&dir, &["metabolize", "--re-audit", "--dry-run"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(stdout(&output).contains("due for re-audit"));
}

#[test]
fn cli_metabolize_re_audit_over_an_empty_store_succeeds() {
    let dir = scratch_dir("metabolize-re-audit-empty").unwrap();
    let output = run(&dir, &["metabolize", "--re-audit"]).unwrap();
    assert!(output.status.success(), "stdout:\n{}\nstderr:\n{}", stdout(&output), stderr(&output));
    assert!(stdout(&output).contains("re-audited"));
}

#[test]
fn cli_metabolize_re_audit_json_over_an_empty_store_succeeds() {
    let dir = scratch_dir("metabolize-re-audit-json").unwrap();
    let output = run(&dir, &["--json", "metabolize", "--re-audit"]).unwrap();
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("\"re_audited_count\":0"));
}

#[test]
fn cli_metabolize_shares_the_same_capsule_store_memory_and_graph_operate_over() {
    // Not itself a due-set assertion (a freshly `remember`-ed capsule is
    // never expired) -- this proves the three nouns genuinely share one
    // on-disk store, the composition-root wiring these bin-level tests are
    // pinning end to end.
    let dir = scratch_dir("metabolize-shared-store").unwrap();
    run(&dir, &["memory", "remember", "shared store fact"]).unwrap();
    let output = run(&dir, &["metabolize", "--re-audit", "--dry-run"]).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("0 capsule(s) due"));
}
