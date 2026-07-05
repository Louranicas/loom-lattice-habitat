//! Pattern 5 — `curl -sf`/`curl -fs`. Banned per `CLAUDE.md`'s anti-pattern
//! table (`curl -sf | jq` -> `curl -s | jq`): `-f` (fail-fast) combined with
//! `-s` (silent) means a non-2xx response produces *no output and no error
//! context at all* — the caller can't tell "empty body" from "the service
//! is down". The correct idiom is `curl -s` (no `-f`) with the caller
//! checking the status/body explicitly.
//!
//! Same string-literal note as the other two universal patterns: marker
//! constants are split across two literal halves so this module's own
//! source never contains the contiguous banned invocation text.

use crate::text::find_chars;
use crate::violation::{PatternId, Violation};
use std::path::Path;

fn sf_marker() -> String {
    format!("{}{}", "curl -s", "f")
}

fn fs_marker() -> String {
    format!("{}{}", "curl -f", "s")
}

/// Scans one file's masked lines for the banned `curl -sf`/`curl -fs` combo.
#[must_use]
pub fn scan(file: &Path, masked_source: &str) -> Vec<Violation> {
    let markers = [sf_marker(), fs_marker()];
    let mut hits = Vec::new();
    for (idx, line) in masked_source.split('\n').enumerate() {
        let chars: Vec<char> = line.chars().collect();
        for marker in &markers {
            if find_chars(&chars, marker).is_some() {
                hits.push(Violation::new(
                    PatternId::CurlSfPipeJq,
                    file,
                    idx + 1,
                    "curl invoked with the combined silent+fail-fast flags (-s together with -f) \
                     swallows the HTTP status entirely — drop -f and check the status explicitly",
                    line.trim(),
                ));
            }
        }
    }
    hits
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
    fn flags_curl_dash_sf() {
        let hits = scan_line("curl -sf http://localhost:8080/health | jq .");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, PatternId::CurlSfPipeJq);
    }

    #[test]
    fn flags_curl_dash_fs_flag_order() {
        let hits = scan_line("curl -fs http://localhost:8080/health | jq .");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn does_not_flag_curl_dash_s_alone() {
        let hits = scan_line("curl -s http://localhost:8080/health | jq .");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_curl_dash_f_alone() {
        let hits = scan_line("curl -f http://localhost:8080/health");
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_even_without_jq_pipe() {
        let hits = scan_line("curl -sf http://localhost:8080/health -o /dev/null");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn multiple_lines_all_counted() {
        let src = "curl -sf http://a\ncurl -fs http://b\n";
        let hits = scan(Path::new("f.sh"), src);
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn no_curl_mention_is_clean() {
        let hits = scan_line("echo hello world");
        assert!(hits.is_empty());
    }

    #[test]
    fn empty_file_has_no_violations() {
        assert!(scan(Path::new("f.sh"), "").is_empty());
    }
}
