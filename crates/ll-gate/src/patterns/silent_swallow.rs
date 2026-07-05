//! Pattern 2 — "silent swallow": discarding a fallible result without
//! surfacing the failure. Three concrete sub-signatures, per boundary law
//! #4 (`specs/ARCHITECTURE_CRATES.md` §2): `.ok()` on a meaningful call, a
//! fully discarded `let _ = ...;` binding, and `.unwrap_or(<success
//! sentinel>)` masking a failure as if it had succeeded.
//!
//! This module's own `scan` does no test-context filtering itself — that
//! carve-out is applied once, uniformly across all six patterns, by
//! [`crate::engine`] (the same `#[cfg(test)]` exemption `clippy.toml` grants
//! `unwrap`/`expect`, extended here because test fixtures legitimately need
//! to *exercise* these exact shapes — this scanner's own test suite is the
//! proof). Calling `scan` directly, as this module's unit tests below do,
//! sees every raw hit with no exemption at all.
//!
//! `.ok()`/`let _ =` are looked up on *fully masked* source (comments and
//! string/char literal contents blanked) so a mention inside documentation
//! never self-matches. `.unwrap_or(...)` is different: its defect signature
//! depends on the *argument value*, which may itself be a quoted sentinel
//! (`"healthy"`) — so its call site is located on the fully masked text
//! (safe against comment/string false-positives) but its argument text is
//! then re-read from the *raw* line at the same char offsets (masking never
//! changes length, so the offsets still line up).

use crate::text::find_chars;
use crate::violation::{PatternId, Violation};
use std::path::Path;

const OK_CALL: &str = ".ok()";
const DISCARD_LET: &str = "let _ =";
const UNWRAP_OR_CALL: &str = ".unwrap_or(";

/// Argument tokens (already lower-cased, no surrounding whitespace) that
/// mean "treat this failure as a success" when passed to `.unwrap_or(...)`.
const SENTINELS: [&str; 8] = [
    "true",
    "200",
    "\"ok\"",
    "\"healthy\"",
    "\"success\"",
    "healthy",
    "success",
    "status::healthy",
];

/// Scans one file's masked + raw lines for the three silent-swallow
/// sub-patterns.
#[must_use]
pub fn scan(file: &Path, raw_source: &str, masked_source: &str) -> Vec<Violation> {
    let raw_lines: Vec<&str> = raw_source.split('\n').collect();
    let mut hits = Vec::new();

    for (idx, masked_line) in masked_source.split('\n').enumerate() {
        let masked_chars: Vec<char> = masked_line.chars().collect();

        if find_chars(&masked_chars, OK_CALL).is_some() {
            hits.push(Violation::new(
                PatternId::SilentSwallow,
                file,
                idx + 1,
                "`.ok()` silently discards a Result's error — surface or propagate it",
                masked_line.trim(),
            ));
        }

        if find_chars(&masked_chars, DISCARD_LET).is_some() {
            hits.push(Violation::new(
                PatternId::SilentSwallow,
                file,
                idx + 1,
                "`let _ = ...;` fully discards a binding — name it (`let _ignored = ..`) or handle it",
                masked_line.trim(),
            ));
        }

        if let Some(call_start) = find_chars(&masked_chars, UNWRAP_OR_CALL) {
            let raw_line = raw_lines.get(idx).copied().unwrap_or("");
            let raw_chars: Vec<char> = raw_line.chars().collect();
            let arg_start = call_start + UNWRAP_OR_CALL.chars().count();
            if let Some(arg) = extract_call_argument(&raw_chars, arg_start) {
                let normalized = arg.trim().to_ascii_lowercase();
                if SENTINELS.contains(&normalized.as_str()) {
                    hits.push(Violation::new(
                        PatternId::SilentSwallow,
                        file,
                        idx + 1,
                        format!("`.unwrap_or({arg})` masks a failure behind a success sentinel"),
                        raw_line.trim(),
                    ));
                }
            }
        }
    }

    hits
}

/// Extracts the argument text of a single-line call whose `(` has already
/// been consumed, starting at `arg_start`, respecting nested parens.
/// Returns `None` when unterminated on this line — multi-line `unwrap_or`
/// arguments are a known, documented v0 limitation.
fn extract_call_argument(chars: &[char], arg_start: usize) -> Option<String> {
    let mut depth: i32 = 1;
    let mut idx = arg_start;
    while idx < chars.len() {
        match chars[idx] {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(chars[arg_start..idx].iter().collect());
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::scan;
    use crate::mask::mask_rust;
    use crate::violation::{PatternId, Violation};
    use std::path::Path;

    fn scan_str(src: &str) -> Vec<Violation> {
        let masked = mask_rust(src);
        scan(Path::new("f.rs"), src, &masked)
    }

    #[test]
    fn detects_ok_call() {
        let hits = scan_str("fn f(x: Result<i32, ()>) { x.ok(); }\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, PatternId::SilentSwallow);
    }

    #[test]
    fn does_not_flag_is_ok() {
        let hits = scan_str("fn f(x: Result<i32, ()>) -> bool { x.is_ok() }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn detects_fully_discarded_let() {
        let hits = scan_str("fn f(x: Result<i32, ()>) { let _ = x; }\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn does_not_flag_named_underscore_prefixed_binding() {
        let hits = scan_str("fn f(x: Result<i32, ()>) { let _named = x; }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn detects_unwrap_or_true_sentinel() {
        let hits = scan_str("fn f(x: Result<bool, ()>) -> bool { x.unwrap_or(true) }\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn detects_unwrap_or_quoted_healthy_sentinel() {
        let hits = scan_str("fn f(x: Result<&str, ()>) -> &str { x.unwrap_or(\"healthy\") }\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn does_not_flag_unwrap_or_zero() {
        let hits = scan_str("fn f(x: Result<i32, ()>) -> i32 { x.unwrap_or(0) }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_unwrap_or_false() {
        let hits = scan_str("fn f(x: Result<bool, ()>) -> bool { x.unwrap_or(false) }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_unwrap_or_default() {
        let hits = scan_str("fn f(x: Option<i32>) -> i32 { x.unwrap_or_default() }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_unwrap_or_with_non_sentinel_string() {
        let hits = scan_str("fn f(x: Result<&str, ()>) -> &str { x.unwrap_or(\"value\") }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn detects_unwrap_or_enum_sentinel_case_insensitively() {
        let hits = scan_str("fn f(x: Result<Status, ()>) -> Status { x.unwrap_or(Status::Healthy) }\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn nested_parens_in_unwrap_or_argument_do_not_confuse_extraction() {
        let hits = scan_str("fn f(x: Result<Status, ()>) -> Status { x.unwrap_or(Status::from_default()) }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn ok_and_unwrap_or_both_detected_on_separate_lines() {
        let src = "fn a(x: Result<i32, ()>) { x.ok(); }\nfn b(y: Result<bool, ()>) -> bool { y.unwrap_or(true) }\n";
        let hits = scan_str(src);
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn masked_comment_mention_of_ok_call_is_not_flagged() {
        let hits = scan_str("// remember: never call .ok() carelessly\nfn f() {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn masked_comment_mention_of_let_underscore_is_not_flagged() {
        let hits = scan_str("// old code used: let _ = compute();\nfn f() {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn unterminated_unwrap_or_on_line_is_ignored_not_panicking() {
        let hits = scan_str("fn f(x: Result<i32, ()>) -> i32 { x.unwrap_or(\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn empty_file_has_no_violations() {
        assert!(scan_str("").is_empty());
    }
}
