//! Integration tests for the `ll-gate-scan` binary itself — the actual
//! callable surface `just gate` will invoke (per the T0.6 contract: "Export
//! a scan binary/API the justfile can call").

use std::path::PathBuf;
use std::process::Command;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ll-gate-scan"))
}

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

#[test]
fn exits_zero_on_clean_fixture_tree() {
    let output = Command::new(binary())
        .arg(fixtures_root().join("clean"))
        .output()
        .expect("run ll-gate-scan");
    assert!(output.status.success(), "expected exit 0 on a clean tree");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("clean"), "stdout was: {stdout}");
}

#[test]
fn exits_nonzero_on_seeded_violation_file() {
    let output = Command::new(binary())
        .arg(fixtures_root().join("violations/unwrap_expect/bad.rs"))
        .output()
        .expect("run ll-gate-scan");
    assert!(!output.status.success(), "expected a nonzero exit on a seeded violation");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("unwrap-expect-in-prod"), "stdout was: {stdout}");
}

#[test]
fn reports_pattern_slug_for_focus_next_pane() {
    let output = Command::new(binary())
        .arg(fixtures_root().join("violations/focus_next_pane/bad.sh"))
        .output()
        .expect("run ll-gate-scan");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("focus-next-pane"), "stdout was: {stdout}");
}

#[test]
fn accepts_multiple_path_arguments() {
    let output = Command::new(binary())
        .arg(fixtures_root().join("violations/curl_sf_jq/bad.sh"))
        .arg(fixtures_root().join("violations/unpinned_fabric/bad.sh"))
        .output()
        .expect("run ll-gate-scan");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("curl-sf-pipe-jq"));
    assert!(stdout.contains("unpinned-fabric-pattern"));
}

#[test]
fn no_arguments_defaults_to_current_directory_and_does_not_crash() {
    let output = Command::new(binary())
        .current_dir(fixtures_root().join("clean"))
        .output()
        .expect("run ll-gate-scan");
    assert!(output.status.success());
}

#[test]
fn clean_control_fixtures_all_exit_zero() {
    let controls = [
        "violations/unwrap_expect/clean_control.rs",
        "violations/silent_swallow/clean_control.rs",
        "violations/focus_next_pane/clean_control.sh",
        "violations/unpinned_fabric/clean_control.sh",
        "violations/curl_sf_jq/clean_control.sh",
        "violations/stringly_ids/clean_control.rs",
    ];
    for control in controls {
        let output = Command::new(binary())
            .arg(fixtures_root().join(control))
            .output()
            .unwrap_or_else(|e| panic!("run ll-gate-scan on {control}: {e}"));
        assert!(output.status.success(), "{control} should exit 0, stdout: {}", String::from_utf8_lossy(&output.stdout));
    }
}
