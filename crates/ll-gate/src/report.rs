//! Human-readable rendering of a [`crate::violation::ScanReport`] for the
//! CLI and `just gate`.

use crate::violation::ScanReport;
use std::fmt::Write as _;

/// Writes formatted `args` onto `out`, in place of `out.push_str(&format!(..))`
/// (which `clippy::format_push_string` rightly dislikes: it allocates twice).
///
/// `String`'s [`std::fmt::Write`] implementation is documented as
/// infallible, so the `Result` this returns can never actually be `Err(_)`
/// in practice; it is still observed explicitly (never `.unwrap()`,
/// `.expect(`, `.ok()`, or a bare `let _ =`) so a byte is never silently
/// lost if that documented guarantee ever changed.
fn append(out: &mut String, args: std::fmt::Arguments<'_>) {
    if out.write_fmt(args).is_err() {
        out.push_str("\n[ll-gate: a report line was dropped by an unexpected formatting error]\n");
    }
}

/// Renders a [`ScanReport`] as the multi-line text `ll-gate-scan` prints.
#[must_use]
pub fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    if report.is_clean() {
        append(
            &mut out,
            format_args!("ll-gate: {} file(s) scanned, 0 violations — clean\n", report.files_scanned),
        );
        return out;
    }
    append(
        &mut out,
        format_args!(
            "ll-gate: {} file(s) scanned, {} violation(s):\n",
            report.files_scanned,
            report.violations.len()
        ),
    );
    for violation in &report.violations {
        append(
            &mut out,
            format_args!(
                "  [{}] {}:{}: {}\n      {}\n",
                violation.pattern,
                violation.file.display(),
                violation.line,
                violation.message,
                violation.excerpt
            ),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::render_text;
    use crate::violation::{PatternId, ScanReport, Violation};
    use std::path::Path;

    #[test]
    fn clean_report_renders_clean_message() {
        let report = ScanReport {
            violations: Vec::new(),
            files_scanned: 5,
        };
        let text = render_text(&report);
        assert!(text.contains("5 file(s) scanned"));
        assert!(text.contains("clean"));
    }

    #[test]
    fn dirty_report_lists_every_violation() {
        let mut report = ScanReport {
            violations: vec![
                Violation::new(PatternId::FocusNextPane, Path::new("a.sh"), 3, "bad", "excerpt-a"),
                Violation::new(PatternId::CurlSfPipeJq, Path::new("b.sh"), 9, "worse", "excerpt-b"),
            ],
            files_scanned: 2,
        };
        report.sort_stable();
        let text = render_text(&report);
        assert!(text.contains("a.sh:3"));
        assert!(text.contains("b.sh:9"));
        assert!(text.contains("focus-next-pane"));
        assert!(text.contains("curl-sf-pipe-jq"));
        assert!(text.contains("2 violation(s)"));
    }

    #[test]
    fn dirty_report_includes_excerpt_text() {
        let report = ScanReport {
            violations: vec![Violation::new(
                PatternId::SilentSwallow,
                Path::new("f.rs"),
                1,
                "msg",
                "let _ = x;",
            )],
            files_scanned: 1,
        };
        let text = render_text(&report);
        assert!(text.contains("let _ = x;"));
    }

    #[test]
    fn clean_report_does_not_mention_violation_count_word() {
        let report = ScanReport {
            violations: Vec::new(),
            files_scanned: 0,
        };
        let text = render_text(&report);
        assert!(!text.contains("violation(s):"));
    }
}
