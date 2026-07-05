//! Pattern 1 — `.unwrap(`/`.expect(` calls outside test code.
//!
//! The workspace lint wall already denies `clippy::unwrap_used` /
//! `clippy::expect_used`; this gives `just gate` an independent,
//! lint-agnostic proof of the same law, driven off the same
//! `#[cfg(test)]` carve-out `clippy.toml` grants. Operates on *fully
//! masked* source ([`crate::mask::mask_rust`]) so a mention of either
//! marker inside a doc comment or log string never self-matches.

use crate::context::test_context_lines;
use crate::violation::{PatternId, Violation};
use std::path::Path;

const UNWRAP_CALL: &str = ".unwrap(";
const EXPECT_CALL: &str = ".expect(";

/// Scans one file's fully masked Rust source for `.unwrap(`/`.expect(` call
/// sites that fall outside a `#[cfg(test)]` block.
#[must_use]
pub fn scan(file: &Path, masked_source: &str) -> Vec<Violation> {
    let test_lines = test_context_lines(masked_source);
    let mut hits = Vec::new();
    for (idx, line) in masked_source.split('\n').enumerate() {
        if test_lines.get(idx) == Some(&true) {
            continue;
        }
        if line.contains(UNWRAP_CALL) {
            hits.push(Violation::new(
                PatternId::UnwrapExpectInProd,
                file,
                idx + 1,
                "`.unwrap(` call outside #[cfg(test)] — propagate the error instead",
                line.trim(),
            ));
        }
        if line.contains(EXPECT_CALL) {
            hits.push(Violation::new(
                PatternId::UnwrapExpectInProd,
                file,
                idx + 1,
                "`.expect(` call outside #[cfg(test)] — propagate the error instead",
                line.trim(),
            ));
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::scan;
    use crate::mask::mask_rust;
    use crate::violation::PatternId;
    use std::path::Path;

    fn scan_str(src: &str) -> Vec<crate::violation::Violation> {
        scan(Path::new("f.rs"), &mask_rust(src))
    }

    #[test]
    fn detects_unwrap_outside_tests() {
        let hits = scan_str("fn f(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, PatternId::UnwrapExpectInProd);
        assert_eq!(hits[0].line, 2);
    }

    #[test]
    fn detects_expect_outside_tests() {
        let hits = scan_str("fn f(x: Option<i32>) -> i32 {\n    x.expect(\"boom\")\n}\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 2);
    }

    #[test]
    fn skips_unwrap_inside_cfg_test_module() {
        let src = "\
fn prod() {}
#[cfg(test)]
mod tests {
    fn t() {
        let v: Option<i32> = Some(1);
        assert_eq!(v.unwrap(), 1);
    }
}
";
        let hits = scan_str(src);
        assert!(hits.is_empty());
    }

    #[test]
    fn counts_multiple_violations_in_one_file() {
        let src = "fn a(x: Option<i32>) -> i32 { x.unwrap() }\nfn b(y: Option<i32>) -> i32 { y.expect(\"e\") }\n";
        let hits = scan_str(src);
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn does_not_flag_unwrap_or_default() {
        let hits = scan_str("fn f(x: Option<i32>) -> i32 { x.unwrap_or_default() }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_is_ok_or_ok_calls() {
        let hits = scan_str("fn f(x: Result<i32, ()>) -> bool { x.is_ok() }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn masked_comment_mention_is_not_flagged() {
        // The literal ".unwrap(" appears only inside a line comment; full
        // masking must blank it before this scanner ever sees it.
        let hits = scan_str("// never call .unwrap( in prod\nfn f() {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn masked_string_mention_is_not_flagged() {
        let hits = scan_str("fn f() -> &'static str { \".unwrap(\" }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn reports_trimmed_excerpt() {
        let hits = scan_str("    x.unwrap();\n");
        assert_eq!(hits[0].excerpt, "x.unwrap();");
    }

    #[test]
    fn empty_file_has_no_violations() {
        assert!(scan_str("").is_empty());
    }

    #[test]
    fn cfg_test_fn_without_mod_is_exempted() {
        let src = "\
#[cfg(test)]
fn direct_test() {
    let v: Option<i32> = Some(1);
    assert_eq!(v.unwrap(), 1);
}
";
        assert!(scan_str(src).is_empty());
    }
}
