//! Small char-indexed text-matching helpers shared by every pattern module.
//!
//! Everything here operates on `&[char]` rather than raw byte offsets, so an
//! index found in a *masked* line (see [`crate::mask`]) stays valid when used
//! to index the corresponding *raw* line: masking always replaces one `char`
//! with exactly one `char` (never merging or splitting), so the two vectors
//! stay the same length and position-for-position aligned.

/// Finds the first occurrence of `needle` in `haystack` at or after char
/// index `from`, returning the char index where the match starts.
///
/// Returns `None` when `needle` is empty, `from` is past the end of
/// `haystack`, or no match exists.
#[must_use]
pub fn find_chars_from(haystack: &[char], needle: &str, from: usize) -> Option<usize> {
    let needle_chars: Vec<char> = needle.chars().collect();
    if needle_chars.is_empty() || from > haystack.len() || haystack.len() - from < needle_chars.len() {
        return None;
    }
    let last_start = haystack.len() - needle_chars.len();
    for start in from..=last_start {
        let mut matched = true;
        for (offset, needle_char) in needle_chars.iter().enumerate() {
            if haystack[start + offset] != *needle_char {
                matched = false;
                break;
            }
        }
        if matched {
            return Some(start);
        }
    }
    None
}

/// Finds the first occurrence of `needle` anywhere in `haystack`.
#[must_use]
pub fn find_chars(haystack: &[char], needle: &str) -> Option<usize> {
    find_chars_from(haystack, needle, 0)
}

/// Counts every occurrence of `needle` in `haystack` (non-overlapping,
/// scanning forward from just past each match).
#[must_use]
pub fn count_chars(haystack: &[char], needle: &str) -> usize {
    let mut count = 0usize;
    let mut from = 0usize;
    let step = needle.chars().count().max(1);
    while let Some(pos) = find_chars_from(haystack, needle, from) {
        count += 1;
        from = pos + step;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::{count_chars, find_chars, find_chars_from};

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    #[test]
    fn finds_needle_at_start() {
        let hay = chars("hello world");
        assert_eq!(find_chars(&hay, "hello"), Some(0));
    }

    #[test]
    fn finds_needle_in_middle() {
        let hay = chars("hello world");
        assert_eq!(find_chars(&hay, "wor"), Some(6));
    }

    #[test]
    fn returns_none_when_absent() {
        let hay = chars("hello world");
        assert_eq!(find_chars(&hay, "xyz"), None);
    }

    #[test]
    fn returns_none_for_empty_needle() {
        let hay = chars("hello");
        assert_eq!(find_chars(&hay, ""), None);
    }

    #[test]
    fn returns_none_when_needle_longer_than_haystack() {
        let hay = chars("hi");
        assert_eq!(find_chars(&hay, "hello there"), None);
    }

    #[test]
    fn find_from_respects_offset() {
        let hay = chars("aaa");
        assert_eq!(find_chars_from(&hay, "a", 1), Some(1));
        assert_eq!(find_chars_from(&hay, "a", 3), None);
    }

    #[test]
    fn find_from_offset_past_end_returns_none() {
        let hay = chars("abc");
        assert_eq!(find_chars_from(&hay, "a", 10), None);
    }

    #[test]
    fn finds_exact_full_match() {
        let hay = chars("exact");
        assert_eq!(find_chars(&hay, "exact"), Some(0));
    }

    #[test]
    fn does_not_match_partial_overlap_with_extra_char() {
        // ".is_ok()" must not be discovered by a ".ok()" search anywhere
        // inside it — this is the exact precision the silent-swallow
        // scanner depends on.
        let hay = chars(".is_ok()");
        assert_eq!(find_chars(&hay, ".ok()"), None);
    }

    #[test]
    fn counts_multiple_non_overlapping_matches() {
        let hay = chars("ababab");
        assert_eq!(count_chars(&hay, "ab"), 3);
    }

    #[test]
    fn counts_zero_when_absent() {
        let hay = chars("xyz");
        assert_eq!(count_chars(&hay, "ab"), 0);
    }

    #[test]
    fn counts_single_occurrence() {
        let hay = chars("one needle here");
        assert_eq!(count_chars(&hay, "needle"), 1);
    }
}
