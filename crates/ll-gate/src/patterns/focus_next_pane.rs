//! Pattern 3 — the banned `focus-next-pane` zellij action. `CLAUDE.md`:
//! "directional `move-focus`, never `focus-next-pane`" — panes must be
//! addressed deterministically, never by an ambiguous "next" cursor.
//!
//! Applies to every scanned file (Rust, shell/justfile, KDL/docs) since the
//! action name can legitimately appear embedded in a string literal built at
//! runtime (`Command::new("zellij").arg("action").arg("focus-next-pane")`),
//! a shell one-liner, or a KDL keybinding. For `.rs` files the caller passes
//! *comments-only* masked source ([`crate::mask::mask_comments_only_rust`])
//! so a doc-comment mention of the banned name is not itself flagged, while
//! a real string-literal invocation still is.
//!
//! The three marker strings below are built at runtime by concatenating two
//! literal halves. This is deliberate, not decorative: it keeps the *raw
//! source of this very file* from containing the contiguous banned
//! substring, so `ll-gate`'s own self-clean-scan test (which — for this
//! pattern only — cannot mask string-literal content away, see the module
//! doc above) never flags this module's own detection code.

use crate::text::find_chars;
use crate::violation::{PatternId, Violation};
use std::path::Path;

fn kebab_marker() -> String {
    format!("{}{}", "focus-next", "-pane")
}

fn snake_marker() -> String {
    format!("{}{}", "focus_next", "_pane")
}

fn pascal_marker() -> String {
    format!("{}{}", "FocusNext", "Pane")
}

/// Scans one file's masked lines for any spelling of the banned action.
#[must_use]
pub fn scan(file: &Path, masked_source: &str) -> Vec<Violation> {
    let markers = [kebab_marker(), snake_marker(), pascal_marker()];
    let mut hits = Vec::new();
    for (idx, line) in masked_source.split('\n').enumerate() {
        let chars: Vec<char> = line.chars().collect();
        for marker in &markers {
            if find_chars(&chars, marker).is_some() {
                hits.push(Violation::new(
                    PatternId::FocusNextPane,
                    file,
                    idx + 1,
                    format!("`{marker}` is banned — use directional `move-focus` instead"),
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
    use crate::mask::mask_comments_only_rust;
    use crate::violation::PatternId;
    use std::path::Path;

    fn scan_rust(src: &str) -> Vec<crate::violation::Violation> {
        scan(Path::new("f.rs"), &mask_comments_only_rust(src))
    }

    #[test]
    fn detects_kebab_form_in_shell_line() {
        let hits = scan(Path::new("f.sh"), "zellij action focus-next-pane\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, PatternId::FocusNextPane);
    }

    #[test]
    fn detects_snake_form() {
        let hits = scan(Path::new("f.rs"), "call focus_next_pane here\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn detects_pascal_form() {
        let hits = scan(Path::new("f.kdl"), "bind \"Ctrl p\" { FocusNextPane; }\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn does_not_flag_focus_next_alone() {
        let hits = scan(Path::new("f.sh"), "zellij action focus-next\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn detected_when_embedded_in_rust_string_literal() {
        let hits = scan_rust("fn f() { cmd.arg(\"focus-next-pane\"); }\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn not_flagged_when_only_mentioned_in_comment() {
        let hits = scan_rust("// never emit focus-next-pane from here\nfn f() {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn multiple_occurrences_all_counted() {
        let hits = scan(
            Path::new("f.sh"),
            "zellij action focus-next-pane\nzellij action focus-next-pane\n",
        );
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn clean_file_with_move_focus_has_no_violations() {
        let hits = scan(Path::new("f.sh"), "zellij action move-focus right\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn markers_are_all_distinct_and_non_empty() {
        assert_ne!(super::kebab_marker(), super::snake_marker());
        assert_ne!(super::kebab_marker(), super::pascal_marker());
        assert!(!super::kebab_marker().is_empty());
    }
}
