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

// ── T6.2 coverage extension: the daemon nav action-grammar module ─────────
//
// `SPEC_p6-nav-and-profiles_LL20260708.md` §1.2 requires this scanner's
// `FocusNextPane` coverage be extended to the new `ll-daemon::nav` action
// grammar module (belt and braces alongside `NavAction`'s own closed-enum
// type-level ban, `crates/ll-daemon/src/nav.rs`'s own hermetic tests). Two
// halves: (1) a hand-authored bad/clean_control fixture pair shaped like a
// `CommandRunner`-driven `zellij action` argv builder (the same *kind* of
// code `nav.rs` is), proving the scanner still catches the banned verb in
// that shape; (2) a live scan of the actual shipped `nav.rs` file, pinning
// that the real module stays clean as a standing regression guard.

#[test]
fn daemon_nav_bad_fixture_is_flagged() {
    let report =
        scan_path(&fixtures_root().join("violations/focus_next_pane/daemon_nav_bad.rs")).expect("scan");
    assert_eq!(report.count_for(PatternId::FocusNextPane), 1);
}

#[test]
fn daemon_nav_clean_control_passes() {
    let report = scan_path(&fixtures_root().join("violations/focus_next_pane/daemon_nav_clean_control.rs"))
        .expect("scan");
    assert_eq!(report.count_for(PatternId::FocusNextPane), 0);
}

#[test]
fn daemon_nav_bad_fixture_names_the_kebab_marker_in_its_message() {
    let report =
        scan_path(&fixtures_root().join("violations/focus_next_pane/daemon_nav_bad.rs")).expect("scan");
    let hit = &report.violations[0];
    assert!(hit.message.contains("move-focus"), "message should recommend the directional alternative");
}

/// The path to the real, shipped `ll-daemon::nav` module — resolved
/// relative to this crate's own manifest dir (`../ll-daemon/src/nav.rs`),
/// never a copy or a re-derived excerpt.
fn daemon_nav_module_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ll-daemon/src/nav.rs")
}

#[test]
fn daemon_nav_shipped_module_scan_is_clean() {
    // The live regression pin (T6.2 acceptance A1): the actual shipped
    // `ll-daemon/src/nav.rs` — not a fixture standing in for it — must
    // scan with zero FocusNextPane violations. `nav.rs`'s own hermetic
    // tests seed `"focus-next-pane"`/`"focus_next_pane"`/`"FocusNextPane"`
    // substrings only inside `#[cfg(test)]` blocks (the scanner's own
    // documented test-context exemption, `engine.rs::scan_rust_file`), so
    // a genuinely clean production module still passes this scan.
    let path = daemon_nav_module_path();
    assert!(path.is_file(), "expected to find the shipped nav module at {}", path.display());
    let report = scan_path(&path).expect("scan the real shipped module");
    assert_eq!(
        report.count_for(PatternId::FocusNextPane),
        0,
        "the shipped ll-daemon::nav module must never contain a live focus-next-pane occurrence: {:?}",
        report.violations
    );
    assert_eq!(report.files_scanned, 1);
}

#[test]
fn daemon_nav_shipped_module_scan_is_fully_clean_across_all_patterns() {
    // A stronger sibling of the above: the real nav.rs module must also be
    // clean of every OTHER T0.6 pattern this scanner enforces (no
    // unwrap/expect outside tests, no silent-swallow, no stringly-typed
    // id boundary, etc.) -- not just the one this test suite's own
    // acceptance criterion names.
    let report = scan_path(&daemon_nav_module_path()).expect("scan the real shipped module");
    assert!(
        report.is_clean(),
        "the shipped ll-daemon::nav module must be clean of every scanned pattern: {:?}",
        report.violations
    );
}
