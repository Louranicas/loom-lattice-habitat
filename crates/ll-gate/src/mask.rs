//! Comment/string masking — run before any pattern search so raw text
//! sitting inside comments or (for the "full" variant) string/char literals
//! never produces a match. Masking never changes line count or character
//! count: masked characters become a single space each and every original
//! newline survives, so a char index found in masked text stays valid when
//! used to index the corresponding raw text (`ll_gate::text` depends on
//! this).
//!
//! Two Rust masking strengths exist because the six T0.6 patterns split into
//! two families:
//! - "full" masking ([`mask_rust`]) blanks comments AND string/char literal
//!   *contents* — right for patterns about genuine executable syntax
//!   (`.unwrap(`, `.expect(`, `.ok()`, `let _ =`, `pub fn` signatures) that
//!   must never fire on a pattern merely *mentioned* in a doc comment or a
//!   log message.
//! - "comments-only" masking ([`mask_comments_only_rust`]) blanks comments
//!   but preserves string/char literal contents — right for patterns whose
//!   defect signature legitimately lives inside a literal (a banned action
//!   name passed to `Command::arg("...")`, an unpinned fabric invocation
//!   string) — masking those away would blind the scanner to real defects.

use std::path::Path;

/// The lexical family of a scanned file, used to select a masking strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `.rs` source: full Rust comment/string/char-literal masking rules.
    Rust,
    /// Shell-family text: `justfile`, `*.just`, `*.sh` — `#`-comment masking.
    Shell,
    /// Anything else (`.kdl`, `.toml`, `.md`, ...): no masking, raw text.
    Other,
}

/// Classifies a path into a [`FileKind`] from its file name / extension.
#[must_use]
pub fn classify_file(path: &Path) -> FileKind {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if name.eq_ignore_ascii_case("justfile") {
        return FileKind::Shell;
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("rs") => FileKind::Rust,
        Some(ext) if ext.eq_ignore_ascii_case("sh") || ext.eq_ignore_ascii_case("just") => {
            FileKind::Shell
        }
        _ => FileKind::Other,
    }
}

/// Full masking: comments AND string/char literal contents blanked.
#[must_use]
pub fn mask_rust(source: &str) -> String {
    mask_rust_impl(source, true)
}

/// Comments-only masking: string/char literal *contents* are preserved.
#[must_use]
pub fn mask_comments_only_rust(source: &str) -> String {
    mask_rust_impl(source, false)
}

/// Masks `#`-led shell comments (except a leading shebang line); string
/// contents are always preserved (shell has no separate "blank strings too"
/// mode — the patterns that read shell files all need literal content).
#[must_use]
pub fn mask_shell(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for (idx, line) in source.split_inclusive('\n').enumerate() {
        if idx == 0 && line.starts_with("#!") {
            out.push_str(line);
            continue;
        }
        match line.find('#') {
            Some(hash_byte) => {
                out.push_str(&line[..hash_byte]);
                for ch in line[hash_byte..].chars() {
                    out.push(if ch == '\n' { '\n' } else { ' ' });
                }
            }
            None => out.push_str(line),
        }
    }
    out
}

fn mask_char(c: char, blank: bool) -> char {
    if blank {
        if c == '\n' {
            '\n'
        } else {
            ' '
        }
    } else {
        c
    }
}

#[allow(clippy::too_many_lines)]
fn mask_rust_impl(source: &str, blank_literals: bool) -> String {
    let chars: Vec<char> = source.chars().collect();
    let n = chars.len();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut block_depth: u32 = 0;

    while i < n {
        let c = chars[i];

        if block_depth > 0 {
            if c == '/' && i + 1 < n && chars[i + 1] == '*' {
                block_depth += 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if c == '*' && i + 1 < n && chars[i + 1] == '/' {
                block_depth -= 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            out.push(if c == '\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }

        if c == '/' && i + 1 < n && chars[i + 1] == '/' {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i < n && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }

        if c == '/' && i + 1 < n && chars[i + 1] == '*' {
            block_depth = 1;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }

        if c == 'r' {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < n && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < n && chars[j] == '"' {
                i = mask_raw_string(&chars, i, j, hashes, n, &mut out, blank_literals);
                continue;
            }
        }

        if c == '"' {
            out.push(mask_char(c, blank_literals));
            i += 1;
            while i < n {
                let cc = chars[i];
                if cc == '\\' && i + 1 < n {
                    out.push(mask_char(cc, blank_literals));
                    out.push(mask_char(chars[i + 1], blank_literals));
                    i += 2;
                    continue;
                }
                if cc == '"' {
                    out.push(mask_char(cc, blank_literals));
                    i += 1;
                    break;
                }
                out.push(mask_char(cc, blank_literals));
                i += 1;
            }
            continue;
        }

        if c == '\'' {
            if let Some(close) = char_literal_close(&chars, i) {
                for &ch in &chars[i..=close] {
                    out.push(mask_char(ch, blank_literals));
                }
                i = close + 1;
                continue;
            }
            out.push(c);
            i += 1;
            continue;
        }

        out.push(c);
        i += 1;
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn mask_raw_string(
    chars: &[char],
    start: usize,
    quote_pos: usize,
    hashes: usize,
    n: usize,
    out: &mut String,
    blank_literals: bool,
) -> usize {
    for &ch in &chars[start..=quote_pos] {
        out.push(mask_char(ch, blank_literals));
    }
    let mut k = quote_pos + 1;
    while k < n {
        if chars[k] == '"' {
            let mut m = k + 1;
            let mut matched = 0usize;
            while m < n && chars[m] == '#' && matched < hashes {
                matched += 1;
                m += 1;
            }
            if matched == hashes {
                for &ch in &chars[k..m] {
                    out.push(mask_char(ch, blank_literals));
                }
                return m;
            }
        }
        out.push(mask_char(chars[k], blank_literals));
        k += 1;
    }
    k
}

/// Attempts to interpret `chars[quote_pos]` (a `'`) as the opening delimiter
/// of a Rust char literal and returns the index of its closing `'`.
/// Returns `None` when the token is a lifetime (`'a`, `'static`) instead.
fn char_literal_close(chars: &[char], quote_pos: usize) -> Option<usize> {
    let n = chars.len();
    let first = quote_pos + 1;
    if first >= n {
        return None;
    }
    if chars[first] == '\\' {
        let esc = first + 1;
        if esc >= n {
            return None;
        }
        return match chars[esc] {
            'u' => {
                let mut m = esc + 1;
                if m >= n || chars[m] != '{' {
                    return None;
                }
                while m < n && chars[m] != '}' {
                    m += 1;
                }
                if m < n && m + 1 < n && chars[m + 1] == '\'' {
                    Some(m + 1)
                } else {
                    None
                }
            }
            'x' => {
                let close = esc + 3;
                if close < n && chars[close] == '\'' {
                    Some(close)
                } else {
                    None
                }
            }
            _ => {
                let close = esc + 1;
                if close < n && chars[close] == '\'' {
                    Some(close)
                } else {
                    None
                }
            }
        };
    }
    if chars[first] != '\'' && first + 1 < n && chars[first + 1] == '\'' {
        return Some(first + 1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_file, mask_comments_only_rust, mask_rust, mask_shell, FileKind};
    use std::path::Path;

    fn line_count(s: &str) -> usize {
        s.split('\n').count()
    }

    #[test]
    fn classifies_rust_extension() {
        assert_eq!(classify_file(Path::new("foo.rs")), FileKind::Rust);
    }

    #[test]
    fn classifies_shell_extension() {
        assert_eq!(classify_file(Path::new("script.sh")), FileKind::Shell);
    }

    #[test]
    fn classifies_dot_just_extension() {
        assert_eq!(classify_file(Path::new("recipes.just")), FileKind::Shell);
    }

    #[test]
    fn classifies_bare_justfile_by_name() {
        assert_eq!(classify_file(Path::new("justfile")), FileKind::Shell);
        assert_eq!(classify_file(Path::new("Justfile")), FileKind::Shell);
    }

    #[test]
    fn classifies_unknown_extension_as_other() {
        assert_eq!(classify_file(Path::new("layout.kdl")), FileKind::Other);
        assert_eq!(classify_file(Path::new("README.md")), FileKind::Other);
    }

    #[test]
    fn classifies_extensionless_non_justfile_as_other() {
        assert_eq!(classify_file(Path::new("LICENSE")), FileKind::Other);
    }

    #[test]
    fn mask_rust_strips_line_comment() {
        let masked = mask_rust("let x = 1; // a comment about .unwrap(\n");
        assert!(!masked.contains(".unwrap("));
        assert!(masked.contains("let x = 1;"));
    }

    #[test]
    fn mask_rust_strips_block_comment() {
        let masked = mask_rust("/* block .expect( comment */ let y = 2;");
        assert!(!masked.contains(".expect("));
        assert!(masked.contains("let y = 2;"));
    }

    #[test]
    fn mask_rust_handles_nested_block_comment() {
        let masked = mask_rust("/* outer /* inner */ still comment */ code();");
        assert!(masked.contains("code();"));
        assert!(!masked.contains("still comment"));
    }

    #[test]
    fn mask_rust_blanks_string_contents_in_full_mode() {
        let masked = mask_rust(r#"let s = "focus-next-pane";"#);
        assert!(!masked.contains("focus-next-pane"));
        assert!(masked.contains("let s ="));
    }

    #[test]
    fn mask_comments_only_preserves_string_contents() {
        let masked = mask_comments_only_rust(r#"let s = "focus-next-pane";"#);
        assert!(masked.contains("focus-next-pane"));
    }

    #[test]
    fn mask_comments_only_still_strips_comments() {
        let masked = mask_comments_only_rust("// focus-next-pane in prose\nlet x = 1;");
        assert!(!masked.contains("focus-next-pane"));
        assert!(masked.contains("let x = 1;"));
    }

    #[test]
    fn mask_rust_handles_escaped_quote_in_string() {
        let masked = mask_comments_only_rust(r#"let s = "she said \"hi\"";"#);
        // The escaped quotes must not prematurely end the string, so the
        // trailing semicolon must remain visible right after the string.
        assert!(masked.trim_end().ends_with(';'));
    }

    #[test]
    fn mask_rust_preserves_lifetime_annotations() {
        let masked = mask_rust("fn f(x: &'a str) {}");
        assert!(masked.contains("&'a str"));
    }

    #[test]
    fn mask_rust_blanks_char_literal_content() {
        let masked = mask_rust("let c = 'x';");
        assert!(!masked.contains('x'));
        assert!(masked.contains("let c ="));
    }

    #[test]
    fn mask_rust_handles_escaped_char_literal() {
        let masked = mask_rust(r"let c = '\n'; let d = 1;");
        assert!(masked.contains("let d = 1;"));
    }

    #[test]
    fn mask_rust_handles_raw_string() {
        let masked = mask_rust(r##"let s = r#"focus-next-pane"#;"##);
        assert!(!masked.contains("focus-next-pane"));
        assert!(masked.contains("let s ="));
    }

    #[test]
    fn mask_comments_only_preserves_raw_string_contents() {
        let masked = mask_comments_only_rust(r##"let s = r#"focus-next-pane"#;"##);
        assert!(masked.contains("focus-next-pane"));
    }

    #[test]
    fn mask_preserves_line_count() {
        let src = "line one\nline two\nline three\n";
        assert_eq!(line_count(&mask_rust(src)), line_count(src));
        assert_eq!(line_count(&mask_comments_only_rust(src)), line_count(src));
    }

    #[test]
    fn mask_rust_url_inside_string_not_treated_as_comment() {
        // In full mode the whole string is blanked anyway, but this proves
        // the state machine doesn't crash or desync on "//" inside a string.
        let masked = mask_rust(r#"let url = "http://example.com"; let x = 9;"#);
        assert!(masked.contains("let x = 9;"));
    }

    #[test]
    fn mask_shell_preserves_shebang() {
        let masked = mask_shell("#!/usr/bin/env bash\necho hi\n");
        assert!(masked.starts_with("#!/usr/bin/env bash"));
    }

    #[test]
    fn mask_shell_strips_trailing_comment() {
        let masked = mask_shell("curl -s http://x # a comment\n");
        assert!(!masked.contains("a comment"));
        assert!(masked.contains("curl -s http://x"));
    }

    #[test]
    fn mask_shell_leaves_comment_free_lines_untouched() {
        let src = "echo hello\n";
        assert_eq!(mask_shell(src), src);
    }

    #[test]
    fn mask_shell_preserves_line_count() {
        let src = "a\nb\nc\n";
        assert_eq!(line_count(&mask_shell(src)), line_count(src));
    }
}
