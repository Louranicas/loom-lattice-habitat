//! Pattern 4 — unpinned fabric pattern invocation. The build law pins
//! fabric `1.4.454` with a content-hash policy (spine G8: "pin fabric
//! 1.4.454, pattern content-hash policy, dry-run default"): a `fabric run`/
//! `fabric --pattern` invocation missing its `--hash`/`--pinned` proof, or
//! an explicit `fabric@` version other than the pin, is a defect.
//!
//! Same string-literal caveat as [`crate::patterns::focus_next_pane`]:
//! applies to comments-only masked Rust source (or shell/other files
//! unmasked/`#`-masked) so a defect built as a runtime string is still
//! visible, and every marker constant below is split across two literal
//! halves so this module's own source never contains the contiguous
//! invocation text (which would otherwise self-match under comments-only
//! masking, since that mode deliberately preserves string content).

use crate::text::find_chars;
use crate::violation::{PatternId, Violation};
use std::path::Path;

const PINNED_VERSION: &str = "1.4.454";

fn fabric_run_marker() -> String {
    format!("{}{}", "fabric ", "run")
}

fn fabric_pattern_flag_marker() -> String {
    format!("{}{}", "fabric --", "pattern")
}

fn version_mark_marker() -> String {
    format!("{}{}", "fabric", "@")
}

const HASH_FLAG: &str = "--hash";
const PINNED_FLAG: &str = "--pinned";

/// Scans one file's masked lines for unpinned fabric invocations.
#[must_use]
pub fn scan(file: &Path, masked_source: &str) -> Vec<Violation> {
    let fabric_run = fabric_run_marker();
    let fabric_pattern_flag = fabric_pattern_flag_marker();
    let version_mark = version_mark_marker();
    let mut hits = Vec::new();

    for (idx, line) in masked_source.split('\n').enumerate() {
        let chars: Vec<char> = line.chars().collect();

        let invokes =
            find_chars(&chars, &fabric_run).is_some() || find_chars(&chars, &fabric_pattern_flag).is_some();
        if invokes {
            let pinned = find_chars(&chars, HASH_FLAG).is_some() || find_chars(&chars, PINNED_FLAG).is_some();
            if !pinned {
                hits.push(Violation::new(
                    PatternId::UnpinnedFabricPattern,
                    file,
                    idx + 1,
                    "fabric invocation missing `--hash`/`--pinned` content-hash proof",
                    line.trim(),
                ));
            }
        }

        if let Some(at_idx) = find_chars(&chars, &version_mark) {
            let version = read_version(&chars, at_idx + version_mark.chars().count());
            if !version.is_empty() && version != PINNED_VERSION {
                hits.push(Violation::new(
                    PatternId::UnpinnedFabricPattern,
                    file,
                    idx + 1,
                    format!("fabric pinned to `{version}`, expected `{PINNED_VERSION}`"),
                    line.trim(),
                ));
            }
        }
    }

    hits
}

/// Reads a bare `X.Y.Z`-shaped version token starting at char index `start`.
fn read_version(chars: &[char], start: usize) -> String {
    let mut out = String::new();
    let mut idx = start;
    while idx < chars.len() {
        let c = chars[idx];
        if c.is_ascii_digit() || c == '.' {
            out.push(c);
            idx += 1;
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::scan;
    use crate::violation::PatternId;
    use std::path::Path;

    fn scan_line(line: &str) -> Vec<crate::violation::Violation> {
        scan(Path::new("f.sh"), &format!("{line}\n"))
    }

    #[test]
    fn flags_fabric_run_without_hash() {
        let hits = scan_line("fabric run my-pattern --input data.json");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, PatternId::UnpinnedFabricPattern);
    }

    #[test]
    fn does_not_flag_fabric_run_with_hash_flag() {
        let hits = scan_line("fabric run my-pattern --hash abc123");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_fabric_run_with_pinned_flag() {
        let hits = scan_line("fabric run my-pattern --pinned");
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_fabric_pattern_flag_form_without_hash() {
        let hits = scan_line("fabric --pattern summarize --input notes.txt");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn does_not_flag_pinned_version_marker() {
        let hits = scan_line("using fabric@1.4.454 in CI");
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_mismatched_version_marker() {
        let hits = scan_line("using fabric@1.4.0 in CI");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].message.contains("1.4.0"));
    }

    #[test]
    fn version_reader_stops_at_non_digit_non_dot() {
        let hits = scan_line("using fabric@1.4.454-rc1 in CI");
        // "1.4.454" parses cleanly before the "-rc1" suffix, so it still
        // matches the pin exactly and is not flagged.
        assert!(hits.is_empty());
    }

    #[test]
    fn no_fabric_mention_is_clean() {
        let hits = scan_line("curl -s http://example.com | jq .");
        assert!(hits.is_empty());
    }

    #[test]
    fn multiple_violations_in_one_file_are_all_reported() {
        let src = "fabric run a\nfabric run b\n";
        let hits = scan(Path::new("f.sh"), src);
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn run_and_version_defects_on_same_line_both_reported() {
        let hits = scan_line("fabric run x with fabric@2.0.0");
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn empty_file_has_no_violations() {
        assert!(scan(Path::new("f.sh"), "").is_empty());
    }
}
