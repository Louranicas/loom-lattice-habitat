//! Integration tests over the committed fixture corpus
//! (`crates/ll-gate/fixtures/**`, owned by this fiber per `DESIGN_P0.md`'s
//! ownership map). This is the direct proof of the T0.6 acceptance
//! criterion: "scanner runs in gate; seeded violations fail; clean tree
//! passes" — run against real files on disk, not just in-memory strings.

use ll_gate::{scan_path, PatternId};
use std::path::PathBuf;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

#[test]
fn clean_fixture_tree_passes() {
    let report = scan_path(&fixtures_root().join("clean")).expect("scan clean fixtures");
    assert!(
        report.is_clean(),
        "the clean fixture tree must have zero violations, found: {:?}",
        report.violations
    );
    assert_eq!(report.files_scanned, 2);
}

#[test]
fn unwrap_expect_bad_fixture_is_flagged() {
    let report = scan_path(&fixtures_root().join("violations/unwrap_expect/bad.rs")).expect("scan");
    assert_eq!(report.count_for(PatternId::UnwrapExpectInProd), 2);
}

#[test]
fn unwrap_expect_clean_control_passes() {
    let report =
        scan_path(&fixtures_root().join("violations/unwrap_expect/clean_control.rs")).expect("scan");
    assert_eq!(report.count_for(PatternId::UnwrapExpectInProd), 0);
}

#[test]
fn silent_swallow_bad_fixture_is_flagged() {
    let report = scan_path(&fixtures_root().join("violations/silent_swallow/bad.rs")).expect("scan");
    // .ok(), let _ =, unwrap_or(true), unwrap_or("healthy") — four distinct
    // seeded occurrences across the fixture's four functions.
    assert_eq!(report.count_for(PatternId::SilentSwallow), 4);
}

#[test]
fn silent_swallow_clean_control_passes() {
    let report =
        scan_path(&fixtures_root().join("violations/silent_swallow/clean_control.rs")).expect("scan");
    assert_eq!(report.count_for(PatternId::SilentSwallow), 0);
}

#[test]
fn focus_next_pane_bad_fixture_is_flagged() {
    let report = scan_path(&fixtures_root().join("violations/focus_next_pane/bad.sh")).expect("scan");
    assert_eq!(report.count_for(PatternId::FocusNextPane), 1);
}

#[test]
fn focus_next_pane_clean_control_passes() {
    let report =
        scan_path(&fixtures_root().join("violations/focus_next_pane/clean_control.sh")).expect("scan");
    assert_eq!(report.count_for(PatternId::FocusNextPane), 0);
}

#[test]
fn unpinned_fabric_bad_fixture_is_flagged() {
    let report = scan_path(&fixtures_root().join("violations/unpinned_fabric/bad.sh")).expect("scan");
    assert_eq!(report.count_for(PatternId::UnpinnedFabricPattern), 2);
}

#[test]
fn unpinned_fabric_clean_control_passes() {
    let report =
        scan_path(&fixtures_root().join("violations/unpinned_fabric/clean_control.sh")).expect("scan");
    assert_eq!(report.count_for(PatternId::UnpinnedFabricPattern), 0);
}

#[test]
fn curl_sf_jq_bad_fixture_is_flagged() {
    let report = scan_path(&fixtures_root().join("violations/curl_sf_jq/bad.sh")).expect("scan");
    assert_eq!(report.count_for(PatternId::CurlSfPipeJq), 1);
}

#[test]
fn curl_sf_jq_clean_control_passes() {
    let report = scan_path(&fixtures_root().join("violations/curl_sf_jq/clean_control.sh")).expect("scan");
    assert_eq!(report.count_for(PatternId::CurlSfPipeJq), 0);
}

#[test]
fn stringly_ids_bad_fixture_is_flagged() {
    let report = scan_path(&fixtures_root().join("violations/stringly_ids/bad.rs")).expect("scan");
    assert_eq!(report.count_for(PatternId::StringlyIdAtBoundary), 2);
}

#[test]
fn stringly_ids_clean_control_passes() {
    let report =
        scan_path(&fixtures_root().join("violations/stringly_ids/clean_control.rs")).expect("scan");
    assert_eq!(report.count_for(PatternId::StringlyIdAtBoundary), 0);
}

#[test]
fn whole_violations_corpus_scan_is_not_clean() {
    // A sanity check that scanning the *whole* violations/ tree in one pass
    // still finds every seeded defect (the walker + engine correctly
    // aggregate across many files, mixed .rs/.sh, in one call).
    let report = scan_path(&fixtures_root().join("violations")).expect("scan");
    assert!(!report.is_clean());
    for pattern in PatternId::all() {
        assert!(
            report.count_for(pattern) > 0,
            "expected at least one seeded violation for {pattern}"
        );
    }
}
