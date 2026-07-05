//! Pattern 6 — stringly-typed IDs at a public API boundary.
//! `specs/ARCHITECTURE_CRATES.md` commits `ll-core` to newtype IDs (`BayId`,
//! `LoomId`, `SeatId`, `ReceiptId`, ...); a `pub fn` parameter named `..._id`
//! typed as a bare `String`/`&str` reopens exactly the stringly-typed-ID
//! hole those newtypes exist to close.
//!
//! Operates on fully masked Rust source ([`crate::mask::mask_rust`]) as one
//! whole-file char stream (not line-by-line) because a signature can span
//! multiple lines; line numbers are recovered by counting newlines up to
//! the match.

use crate::violation::{PatternId, Violation};
use std::path::Path;

const PUB_FN: &str = "pub fn ";

/// Scans a whole (masked) file for `pub fn` signatures with a bare
/// `String`/`&str` parameter named `..._id`.
#[must_use]
pub fn scan(file: &Path, masked_source: &str) -> Vec<Violation> {
    let chars: Vec<char> = masked_source.chars().collect();
    let mut hits = Vec::new();
    let mut search_from = 0usize;

    while let Some(fn_start) = find_from(&chars, PUB_FN, search_from) {
        let after_keyword = fn_start + PUB_FN.chars().count();
        let Some((params, params_end)) = extract_param_list(&chars, after_keyword) else {
            break;
        };
        search_from = params_end;
        let line_no = line_number_at(&chars, fn_start);
        for param in split_top_level(&params, ',') {
            if let Some(violation) = check_param(param.trim(), file, line_no) {
                hits.push(violation);
            }
        }
    }

    hits
}

fn find_from(chars: &[char], needle: &str, from: usize) -> Option<usize> {
    crate::text::find_chars_from(chars, needle, from)
}

/// Finds the parameter-list parens after a `pub fn` name (skipping an
/// optional `<...>` generic parameter list first) and returns the inner
/// text plus the char index right after the closing `)`.
fn extract_param_list(chars: &[char], from: usize) -> Option<(Vec<char>, usize)> {
    let mut idx = from;
    while idx < chars.len() && chars[idx] != '(' && chars[idx] != '<' {
        idx += 1;
    }
    if idx < chars.len() && chars[idx] == '<' {
        let mut depth = 0i32;
        while idx < chars.len() {
            match chars[idx] {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        idx += 1;
                        break;
                    }
                }
                _ => {}
            }
            idx += 1;
        }
        while idx < chars.len() && chars[idx] != '(' {
            idx += 1;
        }
    }
    if idx >= chars.len() || chars[idx] != '(' {
        return None;
    }
    idx += 1;
    let mut depth = 0i32;
    let start = idx;
    while idx < chars.len() {
        match chars[idx] {
            '(' | '<' | '[' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Some((chars[start..idx].to_vec(), idx + 1));
                }
                depth -= 1;
            }
            '>' | ']' => depth -= 1,
            _ => {}
        }
        idx += 1;
    }
    None
}

/// Splits `chars` on top-level occurrences of `sep` (depth 0 w.r.t.
/// `(`/`<`/`[`), used to break a parameter list into individual parameters.
fn split_top_level(chars: &[char], sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for &c in chars {
        match c {
            '(' | '<' | '[' => {
                depth += 1;
                current.push(c);
            }
            ')' | '>' | ']' => {
                depth -= 1;
                current.push(c);
            }
            other if other == sep && depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            other => current.push(other),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
}

fn line_number_at(chars: &[char], idx: usize) -> usize {
    chars[..idx].iter().filter(|c| **c == '\n').count() + 1
}

fn check_param(param: &str, file: &Path, line_no: usize) -> Option<Violation> {
    if param.is_empty() {
        return None;
    }
    let trimmed_self = param.trim_start_matches('&').trim_start_matches("mut ").trim();
    if trimmed_self == "self" {
        return None;
    }
    let (name_part, type_part) = param.split_once(':')?;
    let name = name_part.trim().trim_start_matches("mut ").trim();
    if !name.ends_with("_id") {
        return None;
    }
    let raw_type = type_part.trim();
    let ty = normalize_type(raw_type);
    if ty == "String" || ty == "str" {
        return Some(Violation::new(
            PatternId::StringlyIdAtBoundary,
            file,
            line_no,
            format!(
                "parameter `{name}` is a bare `{raw_type}` — use a typed ID (BayId/LoomId/SeatId/ReceiptId/...)"
            ),
            param.to_string(),
        ));
    }
    None
}

/// Strips a leading reference/lifetime/`mut` so `&'a str` / `&mut str` /
/// `&str` / `String` all compare against a bare `str`/`String` marker.
fn normalize_type(ty: &str) -> String {
    let mut t = ty.trim();
    if let Some(stripped) = t.strip_prefix('&') {
        t = stripped.trim();
        if t.starts_with('\'') {
            if let Some(space_idx) = t.find(char::is_whitespace) {
                t = t[space_idx..].trim();
            }
        }
        t = t.trim_start_matches("mut ").trim();
    }
    t.to_string()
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
    fn flags_bare_string_id_param() {
        let hits = scan_str("pub fn seat(bay_id: String) {}\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, PatternId::StringlyIdAtBoundary);
    }

    #[test]
    fn flags_bare_str_ref_id_param() {
        let hits = scan_str("pub fn seat(loom_id: &str) {}\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn does_not_flag_typed_id_param() {
        let hits = scan_str("pub fn seat(bay_id: BayId) {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn does_not_flag_private_fn_with_stringly_id() {
        let hits = scan_str("fn seat(bay_id: String) {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn skips_self_param() {
        let hits = scan_str("pub fn seat(&self, bay_id: BayId) {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn only_flags_offending_param_among_several() {
        let hits = scan_str("pub fn seat(bay: BayId, seat_id: String, count: u32) {}\n");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].excerpt.contains("seat_id"));
    }

    #[test]
    fn handles_generic_function_signature() {
        let hits = scan_str("pub fn seat<T: Clone>(seat_id: String, extra: T) {}\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn ignores_return_type_mentioning_id() {
        let hits = scan_str("pub fn make_id(name: BayId) -> String { String::new() }\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn flags_lifetime_annotated_str_ref() {
        let hits = scan_str("pub fn seat(loom_id: &'a str) {}\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn flags_mut_str_ref() {
        let hits = scan_str("pub fn seat(loom_id: &mut str) {}\n");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn multi_line_signature_is_detected() {
        let src = "pub fn seat(\n    bay_id: String,\n    count: u32,\n) {}\n";
        let hits = scan_str(src);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn plural_ids_suffix_is_not_flagged() {
        let hits = scan_str("pub fn seat_many(seat_ids: Vec<String>) {}\n");
        assert!(hits.is_empty());
    }

    #[test]
    fn multiple_pub_fns_each_scanned() {
        let src = "pub fn a(bay_id: String) {}\npub fn b(loom_id: LoomId) {}\n";
        let hits = scan_str(src);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn no_pub_fn_present_yields_no_violations() {
        assert!(scan_str("fn helper() {}\n").is_empty());
    }

    #[test]
    fn empty_file_has_no_violations() {
        assert!(scan_str("").is_empty());
    }

    #[test]
    fn pub_fn_with_no_params_is_clean() {
        assert!(scan_str("pub fn ping() {}\n").is_empty());
    }
}
