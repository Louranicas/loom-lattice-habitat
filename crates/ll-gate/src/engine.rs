//! Orchestrates the six T0.6 pattern detectors over a filesystem tree,
//! choosing the masking strategy each detector needs (see [`crate::mask`]).

use crate::context::test_context_lines;
use crate::mask::{classify_file, mask_comments_only_rust, mask_rust, mask_shell, FileKind};
use crate::patterns::{
    curl_sf_jq, focus_next_pane, silent_swallow, stringly_ids, unpinned_fabric, unwrap_expect,
};
use crate::violation::ScanReport;
use crate::walker::collect_files;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Scans one `.rs` file with every pattern, then drops any hit that falls
/// inside a `#[cfg(test)]` block.
///
/// This exemption is deliberately uniform across all six patterns, not just
/// `unwrap`/`expect`: test code legitimately needs to *exercise* these exact
/// banned shapes as fixtures (this scanner's own test suite is the proof —
/// see the `own_crate_source_tree_is_clean` test below), so the same
/// `#[cfg(test)]` carve-out `clippy.toml` grants for `unwrap`/`expect`
/// applies to every pattern here. Production code (the marker-definition
/// constants in `focus_next_pane`/`unpinned_fabric`/`curl_sf_jq`, all real
/// executable logic) is NOT inside a test block and stays fully in scope —
/// see those modules' own docs for how their production code avoids
/// self-matching.
fn scan_rust_file(path: &Path, raw_source: &str, report: &mut ScanReport) {
    let full_masked = mask_rust(raw_source);
    let content_masked = mask_comments_only_rust(raw_source);
    let test_lines = test_context_lines(&full_masked);

    let mut found = Vec::new();
    found.extend(unwrap_expect::scan(path, &full_masked));
    found.extend(silent_swallow::scan(path, raw_source, &full_masked));
    found.extend(focus_next_pane::scan(path, &content_masked));
    found.extend(unpinned_fabric::scan(path, &content_masked));
    found.extend(curl_sf_jq::scan(path, &content_masked));
    found.extend(stringly_ids::scan(path, &full_masked));

    for violation in found {
        let idx = violation.line.saturating_sub(1);
        if test_lines.get(idx) == Some(&true) {
            continue;
        }
        report.violations.push(violation);
    }
}

fn scan_shell_file(path: &Path, raw_source: &str, report: &mut ScanReport) {
    let masked = mask_shell(raw_source);
    report.violations.extend(focus_next_pane::scan(path, &masked));
    report.violations.extend(unpinned_fabric::scan(path, &masked));
    report.violations.extend(curl_sf_jq::scan(path, &masked));
}

fn scan_other_file(path: &Path, raw_source: &str, report: &mut ScanReport) {
    report.violations.extend(focus_next_pane::scan(path, raw_source));
    report.violations.extend(unpinned_fabric::scan(path, raw_source));
    report.violations.extend(curl_sf_jq::scan(path, raw_source));
}

fn scan_one_file(path: &Path, report: &mut ScanReport) {
    let Ok(raw_source) = fs::read_to_string(path) else {
        // Non-UTF8 / unreadable files (binaries, permission-denied) are
        // silently out of scope for a text anti-pattern scanner — that is
        // not the same failure mode as the tree itself being unreadable
        // (see `collect_files`, which does propagate that as an `io::Error`).
        return;
    };
    report.files_scanned += 1;
    match classify_file(path) {
        FileKind::Rust => scan_rust_file(path, &raw_source, report),
        FileKind::Shell => scan_shell_file(path, &raw_source, report),
        FileKind::Other => scan_other_file(path, &raw_source, report),
    }
}

/// Scans `root` (a file, or a directory walked recursively) for every
/// applicable anti-pattern, returning the aggregate [`ScanReport`].
///
/// # Errors
///
/// Returns an [`io::Error`] if `root` itself cannot be listed. A single
/// unreadable file *inside* the tree is skipped, not fatal.
pub fn scan_path(root: &Path) -> io::Result<ScanReport> {
    let mut report = ScanReport::default();
    for file in collect_files(root)? {
        scan_one_file(&file, &mut report);
    }
    report.sort_stable();
    Ok(report)
}

/// Scans multiple roots, aggregating into a single [`ScanReport`].
///
/// # Errors
///
/// Returns an [`io::Error`] on the first root that cannot be listed.
pub fn scan_paths(roots: &[PathBuf]) -> io::Result<ScanReport> {
    let mut report = ScanReport::default();
    for root in roots {
        let sub = scan_path(root)?;
        report.violations.extend(sub.violations);
        report.files_scanned += sub.files_scanned;
    }
    report.sort_stable();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{scan_path, scan_paths};
    use crate::violation::PatternId;
    use std::fs;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    fn scratch_dir(name: &str) -> PathBuf {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("ll-gate-engine-tests")
            .join(name);
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create scratch dir");
        base
    }

    fn write_file(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        let mut f = fs::File::create(path).expect("create file");
        f.write_all(contents.as_bytes()).expect("write file");
    }

    #[test]
    fn clean_tree_produces_zero_violations() {
        let dir = scratch_dir("clean_tree");
        write_file(
            &dir.join("lib.rs"),
            "pub fn seat(bay_id: BayId) -> Result<(), String> {\n    Ok(())\n}\n",
        );
        write_file(&dir.join("deploy.sh"), "#!/usr/bin/env bash\ncurl -s http://x | jq .\n");
        let report = scan_path(&dir).expect("scan");
        assert!(report.is_clean(), "expected clean tree, got: {:?}", report.violations);
        assert_eq!(report.files_scanned, 2);
    }

    #[test]
    fn tree_with_unwrap_violation_is_flagged() {
        let dir = scratch_dir("with_unwrap");
        write_file(&dir.join("lib.rs"), "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n");
        let report = scan_path(&dir).expect("scan");
        assert!(!report.is_clean());
        assert_eq!(report.count_for(PatternId::UnwrapExpectInProd), 1);
    }

    #[test]
    fn focus_next_pane_outside_test_context_is_flagged_in_rust_file() {
        let dir = scratch_dir("focus_next_pane_prod");
        write_file(
            &dir.join("lib.rs"),
            "pub fn run() {\n    let action = \"focus-next-pane\";\n    println!(\"{action}\");\n}\n",
        );
        let report = scan_path(&dir).expect("scan");
        assert_eq!(report.count_for(PatternId::FocusNextPane), 1);
    }

    #[test]
    fn focus_next_pane_inside_cfg_test_block_is_exempt_in_rust_file() {
        let dir = scratch_dir("focus_next_pane_test_fixture");
        write_file(
            &dir.join("lib.rs"),
            "\
pub fn run() {}
#[cfg(test)]
mod tests {
    #[test]
    fn fixture() {
        let banned = \"focus-next-pane\";
        assert_eq!(banned, \"focus-next-pane\");
    }
}
",
        );
        let report = scan_path(&dir).expect("scan");
        assert_eq!(
            report.count_for(PatternId::FocusNextPane),
            0,
            "test fixtures demonstrating the banned string must be exempt: {:?}",
            report.violations
        );
    }

    #[test]
    fn curl_sf_inside_cfg_test_block_is_exempt_in_rust_file() {
        let dir = scratch_dir("curl_sf_test_fixture");
        write_file(
            &dir.join("lib.rs"),
            "\
pub fn run() {}
#[cfg(test)]
mod tests {
    #[test]
    fn fixture() {
        let line = \"curl -sf http://example.com\";
        assert!(line.contains(\"sf\"));
    }
}
",
        );
        let report = scan_path(&dir).expect("scan");
        assert_eq!(report.count_for(PatternId::CurlSfPipeJq), 0);
    }

    #[test]
    fn tree_with_focus_next_pane_in_script_is_flagged() {
        let dir = scratch_dir("with_focus_next_pane");
        write_file(&dir.join("run.sh"), "zellij action focus-next-pane\n");
        let report = scan_path(&dir).expect("scan");
        assert_eq!(report.count_for(PatternId::FocusNextPane), 1);
    }

    #[test]
    fn skips_target_and_git_directories_during_scan() {
        let dir = scratch_dir("skip_dirs");
        write_file(&dir.join("kept.rs"), "pub fn ping() {}\n");
        write_file(&dir.join("target/generated.rs"), "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n");
        write_file(&dir.join(".git/hook.sh"), "curl -sf http://x\n");
        let report = scan_path(&dir).expect("scan");
        assert!(report.is_clean());
        assert_eq!(report.files_scanned, 1);
    }

    #[test]
    fn scan_paths_aggregates_multiple_roots() {
        let dir_a = scratch_dir("multi_root_a");
        let dir_b = scratch_dir("multi_root_b");
        write_file(&dir_a.join("a.rs"), "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n");
        write_file(&dir_b.join("b.sh"), "curl -sf http://x\n");
        let report = scan_paths(&[dir_a, dir_b]).expect("scan");
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.count_for(PatternId::UnwrapExpectInProd), 1);
        assert_eq!(report.count_for(PatternId::CurlSfPipeJq), 1);
    }

    #[test]
    fn nonexistent_root_returns_error() {
        let dir = scratch_dir("nonexistent_root_parent");
        let missing = dir.join("does-not-exist");
        assert!(scan_path(&missing).is_err());
    }

    #[test]
    fn own_crate_source_tree_is_clean() {
        // The meta-test: `ll-gate`'s own implementation must obey every one
        // of the six patterns it enforces on everyone else. Masking (blank
        // string/comment content) plus the split-literal marker technique in
        // the three "content-visible" patterns fully resolve this for five
        // of the six patterns — proven below by requiring every remaining
        // hit to be `FocusNextPane` and nothing else.
        //
        // `FocusNextPane` has one irreducible, honestly-documented
        // exception: this scanner's own vocabulary — the `PatternId`
        // variant, the `focus_next_pane` module path, and its canonical
        // `"focus-next-pane"` slug string — are, by construction, spelled
        // identically to the text they detect. Naming a rule after the
        // thing it bans (exactly like this very repo's own `CLAUDE.md`
        // discussing `focus-next-pane` in prose) is not the same defect as
        // *invoking* the banned action, and a text scanner cannot tell
        // "this is the rule's own name" apart from "this is a real
        // invocation" for a bare Rust identifier (unlike a comment or
        // string literal, which masking already handles). So: every hit is
        // asserted to be `FocusNextPane`, confined to exactly the four
        // files that make up this pattern's own definition/wiring surface —
        // any hit elsewhere, or of any other pattern, anywhere, still fails
        // this test.
        let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let report = scan_path(&src_dir).expect("scan");

        let expected_self_reference_files = [
            src_dir.join("engine.rs"),
            src_dir.join("violation.rs"),
            src_dir.join("patterns").join("mod.rs"),
            src_dir.join("patterns").join("focus_next_pane.rs"),
        ];

        for violation in &report.violations {
            assert_eq!(
                violation.pattern,
                PatternId::FocusNextPane,
                "only FocusNextPane's own vocabulary may self-match; found a real defect: {violation:?}"
            );
            assert!(
                expected_self_reference_files.contains(&violation.file),
                "FocusNextPane self-reference found outside its own definition surface: {violation:?}"
            );
        }
        assert!(!report.violations.is_empty(), "expected the known, documented self-references to still be present");
        assert!(report.files_scanned >= 10);
    }

    #[test]
    fn single_rust_file_root_is_scanned_directly() {
        let dir = scratch_dir("single_file_root");
        let file = dir.join("only.rs");
        write_file(&file, "fn f(x: Option<i32>) -> i32 { x.unwrap() }\n");
        let report = scan_path(&file).expect("scan");
        assert_eq!(report.files_scanned, 1);
        assert!(!report.is_clean());
    }

    #[test]
    fn kdl_file_is_scanned_for_universal_patterns_only() {
        let dir = scratch_dir("kdl_universal");
        write_file(&dir.join("layout.kdl"), "bind \"Ctrl p\" { FocusNextPane; }\n");
        let report = scan_path(&dir).expect("scan");
        assert_eq!(report.count_for(PatternId::FocusNextPane), 1);
    }
}
