//! Violation + report types shared by every pattern detector and by the
//! `ll-gate-scan` CLI.

use std::fmt;
use std::path::{Path, PathBuf};

/// Stable identifier for one of the six T0.6 anti-pattern families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternId {
    /// `.unwrap(`/`.expect(` calls outside `#[cfg(test)]`.
    UnwrapExpectInProd,
    /// `.ok()` / `let _ = ...;` / `.unwrap_or(<success sentinel>)`.
    SilentSwallow,
    /// The banned `focus-next-pane` zellij action (any spelling).
    FocusNextPane,
    /// A `fabric` invocation missing its `--hash`/`--pinned` proof, or an
    /// explicit `fabric@` version that does not match the pin.
    UnpinnedFabricPattern,
    /// `curl -sf`/`curl -fs` — silent + fail-fast hides the HTTP status.
    CurlSfPipeJq,
    /// A `pub fn` parameter named `..._id` typed as a bare `String`/`&str`.
    StringlyIdAtBoundary,
}

impl PatternId {
    /// The short, machine-stable slug used in CLI output and receipts.
    #[must_use]
    pub fn slug(self) -> &'static str {
        match self {
            Self::UnwrapExpectInProd => "unwrap-expect-in-prod",
            Self::SilentSwallow => "silent-swallow",
            Self::FocusNextPane => "focus-next-pane",
            Self::UnpinnedFabricPattern => "unpinned-fabric-pattern",
            Self::CurlSfPipeJq => "curl-sf-pipe-jq",
            Self::StringlyIdAtBoundary => "stringly-id-at-boundary",
        }
    }

    /// Every pattern the T0.6 scanner implements, in a stable order.
    #[must_use]
    pub fn all() -> [Self; 6] {
        [
            Self::UnwrapExpectInProd,
            Self::SilentSwallow,
            Self::FocusNextPane,
            Self::UnpinnedFabricPattern,
            Self::CurlSfPipeJq,
            Self::StringlyIdAtBoundary,
        ]
    }
}

impl fmt::Display for PatternId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// One detected occurrence of a banned pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Which pattern family matched.
    pub pattern: PatternId,
    /// File the match was found in.
    pub file: PathBuf,
    /// 1-indexed line number of the match.
    pub line: usize,
    /// Human-readable explanation, safe to print directly.
    pub message: String,
    /// The (trimmed) offending line text, for operator context.
    pub excerpt: String,
}

impl Violation {
    /// Builds a new violation record.
    #[must_use]
    pub fn new(
        pattern: PatternId,
        file: &Path,
        line: usize,
        message: impl Into<String>,
        excerpt: impl Into<String>,
    ) -> Self {
        Self {
            pattern,
            file: file.to_path_buf(),
            line,
            message: message.into(),
            excerpt: excerpt.into(),
        }
    }
}

/// The result of scanning one or more files/directories.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Every violation found, in file-then-line order.
    pub violations: Vec<Violation>,
    /// Number of files actually inspected (after walker skip rules).
    pub files_scanned: usize,
}

impl ScanReport {
    /// True when the scan found zero violations (`just gate` should pass).
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }

    /// Count of violations belonging to one pattern family.
    #[must_use]
    pub fn count_for(&self, pattern: PatternId) -> usize {
        self.violations.iter().filter(|v| v.pattern == pattern).count()
    }

    /// Sorts violations by file path, then by line number, for stable,
    /// reproducible output.
    pub fn sort_stable(&mut self) {
        self.violations
            .sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    }
}

#[cfg(test)]
mod tests {
    use super::{PatternId, ScanReport, Violation};
    use std::path::Path;

    fn sample(pattern: PatternId, file: &str, line: usize) -> Violation {
        Violation::new(pattern, Path::new(file), line, "msg", "excerpt")
    }

    #[test]
    fn slug_values_are_stable() {
        assert_eq!(PatternId::UnwrapExpectInProd.slug(), "unwrap-expect-in-prod");
        assert_eq!(PatternId::SilentSwallow.slug(), "silent-swallow");
        assert_eq!(PatternId::FocusNextPane.slug(), "focus-next-pane");
        assert_eq!(PatternId::UnpinnedFabricPattern.slug(), "unpinned-fabric-pattern");
        assert_eq!(PatternId::CurlSfPipeJq.slug(), "curl-sf-pipe-jq");
        assert_eq!(PatternId::StringlyIdAtBoundary.slug(), "stringly-id-at-boundary");
    }

    #[test]
    fn display_matches_slug() {
        assert_eq!(format!("{}", PatternId::SilentSwallow), "silent-swallow");
    }

    #[test]
    fn all_returns_six_distinct_patterns() {
        let all = PatternId::all();
        assert_eq!(all.len(), 6);
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "pattern list must have no duplicates");
                }
            }
        }
    }

    #[test]
    fn empty_report_is_clean() {
        let report = ScanReport::default();
        assert!(report.is_clean());
    }

    #[test]
    fn report_with_violation_is_not_clean() {
        let mut report = ScanReport::default();
        report.violations.push(sample(PatternId::SilentSwallow, "a.rs", 1));
        assert!(!report.is_clean());
    }

    #[test]
    fn count_for_counts_only_matching_pattern() {
        let mut report = ScanReport::default();
        report.violations.push(sample(PatternId::SilentSwallow, "a.rs", 1));
        report.violations.push(sample(PatternId::SilentSwallow, "a.rs", 2));
        report.violations.push(sample(PatternId::FocusNextPane, "b.rs", 3));
        assert_eq!(report.count_for(PatternId::SilentSwallow), 2);
        assert_eq!(report.count_for(PatternId::FocusNextPane), 1);
        assert_eq!(report.count_for(PatternId::CurlSfPipeJq), 0);
    }

    #[test]
    fn sort_stable_orders_by_file_then_line() {
        let mut report = ScanReport::default();
        report.violations.push(sample(PatternId::SilentSwallow, "b.rs", 5));
        report.violations.push(sample(PatternId::SilentSwallow, "a.rs", 9));
        report.violations.push(sample(PatternId::SilentSwallow, "a.rs", 2));
        report.sort_stable();
        let files_and_lines: Vec<(String, usize)> = report
            .violations
            .iter()
            .map(|v| (v.file.display().to_string(), v.line))
            .collect();
        assert_eq!(
            files_and_lines,
            vec![
                ("a.rs".to_string(), 2),
                ("a.rs".to_string(), 9),
                ("b.rs".to_string(), 5),
            ]
        );
    }

    #[test]
    fn violation_new_stores_fields_verbatim() {
        let v = Violation::new(PatternId::CurlSfPipeJq, Path::new("x.sh"), 7, "boom", "curl -sf x");
        assert_eq!(v.pattern, PatternId::CurlSfPipeJq);
        assert_eq!(v.file, Path::new("x.sh"));
        assert_eq!(v.line, 7);
        assert_eq!(v.message, "boom");
        assert_eq!(v.excerpt, "curl -sf x");
    }

    #[test]
    fn files_scanned_defaults_to_zero() {
        let report = ScanReport::default();
        assert_eq!(report.files_scanned, 0);
    }
}
