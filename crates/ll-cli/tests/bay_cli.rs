//! Integration tests for the `lattice bay validate` CLI surface (T0.5). These spawn the actual
//! compiled `lattice` binary (`CARGO_BIN_EXE_lattice`, provided by cargo — no extra test-harness
//! dependency needed) so the end-to-end behaviour the gate's `validation_cmd` exercises
//! (`cargo run -p ll-cli -- bay validate --all`) is genuinely proven, not just its library
//! internals.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn lattice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lattice")
}

/// Returns the workspace root, propagating any I/O failure via `Result` rather than panicking
/// internally — callers (all `#[test]` functions) `.unwrap()` at the call site instead, which
/// is what `clippy.toml`'s `allow-unwrap-in-tests` actually exempts (a plain helper function is
/// not itself considered "in tests").
fn workspace_root() -> std::io::Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize()
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// Spawns the compiled `lattice` binary, propagating any spawn failure via `Result` — see
/// [`workspace_root`] for why this helper does not panic internally.
fn run(args: &[&str], current_dir: Option<&Path>) -> std::io::Result<Output> {
    let mut cmd = Command::new(lattice_bin());
    cmd.args(args);
    if let Some(dir) = current_dir {
        cmd.current_dir(dir);
    }
    cmd.output()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn cli_bay_validate_all_against_real_bays_dir_succeeds() {
    // Mirrors the gate's validation_cmd verbatim: `cargo run -p ll-cli -- bay validate --all`
    // invoked from the workspace root, relying on the `--dir bays` default.
    let root = workspace_root().unwrap();
    let output = run(&["bay", "validate", "--all"], Some(&root)).unwrap();
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout(&output),
        stderr(&output)
    );
    assert!(stdout(&output).contains("11/11 bay manifests valid"));
}

#[test]
fn cli_bay_validate_all_reports_zero_fail_lines_on_real_bays_dir() {
    let root = workspace_root().unwrap();
    let output = run(&["bay", "validate", "--all"], Some(&root)).unwrap();
    let text = stdout(&output);
    assert!(!text.contains("FAIL"), "unexpected FAIL in:\n{text}");
}

#[test]
fn cli_bay_validate_all_rejects_directory_containing_invalid_fixture() {
    let dir = fixtures_dir().join("bays-invalid");
    let dir_str = dir.to_str().unwrap();
    let output = run(&["bay", "validate", "--all", "--dir", dir_str], None).unwrap();
    assert!(!output.status.success(), "an all-invalid directory must not exit 0");
    let text = stdout(&output);
    assert!(text.contains("FAIL"));
    // Actionable: the printed report must name at least one concrete rule violated.
    assert!(
        text.contains("alarm_budget") || text.contains("looms") || text.contains("glass.modules")
            || text.contains("id"),
        "report must be actionable, not just \"invalid\":\n{text}"
    );
}

#[test]
fn cli_bay_validate_single_valid_file_succeeds() {
    let path = fixtures_dir().join("bays-valid/sample.toml");
    let path_str = path.to_str().unwrap();
    let output = run(&["bay", "validate", path_str], None).unwrap();
    assert!(output.status.success(), "stdout:\n{}", stdout(&output));
    assert!(stdout(&output).contains("OK"));
}

#[test]
fn cli_bay_validate_single_missing_field_fixture_fails_actionably() {
    let path = fixtures_dir().join("bays-invalid/missing-field.toml");
    let path_str = path.to_str().unwrap();
    let output = run(&["bay", "validate", path_str], None).unwrap();
    assert!(!output.status.success());
    let text = stdout(&output);
    assert!(text.contains("FAIL"));
}

#[test]
fn cli_bay_validate_single_wrong_seat_count_fixture_names_the_rule() {
    let path = fixtures_dir().join("bays-invalid/wrong-seat-count.toml");
    let path_str = path.to_str().unwrap();
    let output = run(&["bay", "validate", path_str], None).unwrap();
    assert!(!output.status.success());
    assert!(stdout(&output).contains("looms"));
}

#[test]
fn cli_bay_validate_single_bad_alarm_budget_fixture_names_the_bound() {
    let path = fixtures_dir().join("bays-invalid/bad-alarm-budget.toml");
    let path_str = path.to_str().unwrap();
    let output = run(&["bay", "validate", path_str], None).unwrap();
    assert!(!output.status.success());
    assert!(stdout(&output).contains("alarm_budget"));
}

#[test]
fn cli_bay_validate_single_id_mismatch_fixture_names_both_ids() {
    let path = fixtures_dir().join("bays-invalid/id-mismatch.toml");
    let path_str = path.to_str().unwrap();
    let output = run(&["bay", "validate", path_str], None).unwrap();
    assert!(!output.status.success());
    let text = stdout(&output);
    assert!(text.contains("id-mismatch"));
    assert!(text.contains("some-other-bay"));
}

#[test]
fn cli_bay_validate_without_all_or_file_prints_usage_error() {
    let output = run(&["bay", "validate"], None).unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--all"));
}

#[test]
fn cli_bay_validate_all_on_missing_directory_errors_without_panicking() {
    let output = run(
        &["bay", "validate", "--all", "--dir", "/definitely/not/a/real/dir"],
        None,
    )
    .unwrap();
    assert!(!output.status.success());
    assert!(!stderr(&output).is_empty());
}

#[test]
fn cli_help_lists_bay_subcommand() {
    let output = run(&["--help"], None).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("bay"));
}

#[test]
fn cli_bay_validate_help_lists_all_flag() {
    let output = run(&["bay", "validate", "--help"], None).unwrap();
    assert!(output.status.success());
    assert!(stdout(&output).contains("--all"));
}

#[test]
fn cli_bay_validate_all_reports_every_bay_id_on_success() {
    let root = workspace_root().unwrap();
    let output = run(&["bay", "validate", "--all"], Some(&root)).unwrap();
    let text = stdout(&output);
    for id in [
        "orchestrator",
        "watcher",
        "workspace-1",
        "workspace-2",
        "fleet-alpha",
        "fleet-beta",
        "fleet-gamma",
        "social-research",
        "hermes",
        "zen",
        "fabric",
    ] {
        assert!(text.contains(id), "missing id `{id}` in report:\n{text}");
    }
}
