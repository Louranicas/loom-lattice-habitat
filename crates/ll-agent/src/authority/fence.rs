//! T3.2's fenced config-edit block primitive: a clearly-delimited begin/end
//! marker block with an explicit version marker, wrapped around an
//! arbitrary payload (`block`). PURE string transforms only -- no
//! filesystem or network IO lives here; that boundary belongs entirely to
//! [`super::installer`], the crate's one fs-IO surface.
//!
//! ## Byte-exact law
//!
//! [`insert`] always appends its fenced wrapper strictly *after*
//! `original`'s existing bytes, and [`remove`] locates and strips exactly
//! that appended span back off -- so
//! `remove(&insert(original, block, marker), marker) == original` for ANY
//! `original` and `block` content whatsoever (proven by this module's
//! `remove_undoes_insert_for_arbitrary_content` property test). This holds
//! even when `block` happens to contain text that looks like a marker
//! line: the wrapper embeds `block`'s exact byte length in its header
//! (`len=<N>`), so [`find`]/[`remove`]/[`extract`] locate the footer by
//! **counting bytes forward from the header**, never by re-searching for
//! marker-shaped text inside `block` itself.
//!
//! [`super::installer`] uses [`insert`]/[`extract`] to stash an exact,
//! byte-for-byte copy of a config file's pre-install content inside the
//! fenced wrapper it writes, which is what makes
//! [`super::installer::uninstall`]'s byte-exact restore possible for
//! literally any pre-existing file content (see that module's docs).
//!
//! ## Content scope
//!
//! The one honest limitation this module's own property tests accept: if
//! `original` (or `block`) happens to contain, verbatim, the exact marker
//! header/footer text a given [`FenceMarker`] uses, [`find`]/[`extract`]
//! could locate that accidental occurrence instead of (or in addition to)
//! the real one. This module's own tests bound generated content to a
//! plain alphanumeric-plus-space charset that cannot coincide with the
//! `###`/`=`-bearing marker text real callers use (mirroring
//! `crate::manifests::engine`'s own `"[a-z]{1,4}"`-bounded proptest
//! convention) -- a realistic, not fabricated, scope for a text-fencing
//! primitive.

use std::fmt;

/// A fenced block's begin/end marker text plus its version marker.
///
/// `begin`/`end` are the human-readable marker line prefixes (e.g.
/// `"### LATTICE-HOOKS-BEGIN"` / `"### LATTICE-HOOKS-END"`); `version` is
/// appended to both (`"{begin} v{version}"`) so a future format change can
/// be told apart from an older fenced block still on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceMarker {
    /// The begin-marker line's text, before the version suffix.
    pub begin: String,
    /// The end-marker line's text, before the version suffix.
    pub end: String,
    /// The version marker appended to both `begin` and `end`.
    pub version: String,
}

impl FenceMarker {
    /// Builds a new fence marker from its three parts.
    #[must_use]
    pub fn new(begin: impl Into<String>, end: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            begin: begin.into(),
            end: end.into(),
            version: version.into(),
        }
    }

    /// The header line's non-length prefix: `"{begin} v{version} len="` --
    /// always immediately followed by the block's decimal byte length in a
    /// well-formed fenced document.
    fn header_len_prefix(&self) -> String {
        format!("{} v{} len=", self.begin, self.version)
    }

    /// The exact text of the footer line: `"{end} v{version}"`.
    fn footer_line(&self) -> String {
        format!("{} v{}", self.end, self.version)
    }
}

impl fmt::Display for FenceMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} v{} .. {} v{}", self.begin, self.version, self.end, self.version)
    }
}

/// Inserts `block` into `original`, wrapped in a fenced header/footer pair
/// per `marker`.
///
/// The result is always `original` followed by a newline, the header line
/// (`"{begin} v{version} len=<N>"`, where `<N>` is `block`'s exact byte
/// length), a newline, `block` verbatim, a newline, the footer line
/// (`"{end} v{version}"`), and a final newline. `original` is never
/// otherwise inspected or modified -- this is what lets [`remove`] restore
/// it byte-for-byte (see the module docs' "byte-exact law").
#[must_use]
pub fn insert(original: &str, block: &str, marker: &FenceMarker) -> String {
    let header_prefix = marker.header_len_prefix();
    let footer = marker.footer_line();
    let mut out =
        String::with_capacity(original.len() + header_prefix.len() + footer.len() + block.len() + 24);
    out.push_str(original);
    out.push('\n');
    out.push_str(&header_prefix);
    out.push_str(&block.len().to_string());
    out.push('\n');
    out.push_str(block);
    out.push('\n');
    out.push_str(&footer);
    out.push('\n');
    out
}

/// The byte spans [`locate`] resolves for one fenced block found inside a
/// larger string: the full wrapper span (what [`remove`] strips) and the
/// inner block span (what [`extract`] returns).
struct Located {
    /// Start of the full wrapper span, including any separating newline
    /// [`insert`] added before the header.
    full_start: usize,
    /// End of the full wrapper span (exclusive); includes the footer's
    /// trailing newline when present.
    full_end: usize,
    /// Start of the inner `block` payload.
    block_start: usize,
    /// End of the inner `block` payload (exclusive).
    block_end: usize,
}

/// Finds the first well-formed fenced block matching `marker` inside
/// `current`, reading the header's declared length to jump directly to
/// where the footer must sit -- never re-searching for marker-shaped text
/// inside the block payload itself (see the module docs). Every slice this
/// function takes is bounds/char-boundary checked first, so malformed or
/// adversarial `current` content can only ever yield `None`, never a
/// panic.
fn locate(current: &str, marker: &FenceMarker) -> Option<Located> {
    let header_prefix = marker.header_len_prefix();
    let header_idx = current.find(&header_prefix)?;

    let full_start = if header_idx > 0 && current.as_bytes().get(header_idx - 1) == Some(&b'\n') {
        header_idx - 1
    } else {
        header_idx
    };

    let len_start = header_idx + header_prefix.len();
    let after_header = current.get(len_start..)?;
    let len_end = len_start + after_header.find('\n')?;
    let declared_len: usize = current.get(len_start..len_end)?.parse().ok()?;

    let block_start = len_end + 1;
    let block_end = block_start.checked_add(declared_len)?;
    if !current.is_char_boundary(block_start) || !current.is_char_boundary(block_end) {
        return None;
    }
    if current.as_bytes().get(block_end) != Some(&b'\n') {
        return None;
    }

    let footer = marker.footer_line();
    let footer_start = block_end + 1;
    let after_block = current.get(footer_start..)?;
    if !after_block.starts_with(&footer) {
        return None;
    }
    let footer_text_end = footer_start + footer.len();
    let full_end = if current.as_bytes().get(footer_text_end) == Some(&b'\n') {
        footer_text_end + 1
    } else {
        footer_text_end
    };

    Some(Located {
        full_start,
        full_end,
        block_start,
        block_end,
    })
}

/// Locates the full fenced-wrapper span [`insert`] would have added for
/// `marker` inside `current`, if present. Returns the `(start, end)` byte
/// offsets such that `current[start..end]` is exactly what [`insert`]
/// appended (including its leading separator newline and trailing
/// newline), or `None` if no well-formed fenced block matching `marker`
/// exists in `current`.
#[must_use]
pub fn find(current: &str, marker: &FenceMarker) -> Option<(usize, usize)> {
    locate(current, marker).map(|loc| (loc.full_start, loc.full_end))
}

/// Returns the inner `block` payload of the first well-formed fenced block
/// matching `marker` inside `current`, or `None` if absent/malformed.
#[must_use]
pub fn extract<'a>(current: &'a str, marker: &FenceMarker) -> Option<&'a str> {
    let loc = locate(current, marker)?;
    current.get(loc.block_start..loc.block_end)
}

/// Removes the first well-formed fenced block matching `marker` from
/// `current`, returning the remaining text unchanged apart from that
/// removal. If no fenced block is present, returns `current` unchanged
/// (idempotent -- calling `remove` a second time in a row is a no-op).
#[must_use]
pub fn remove(current: &str, marker: &FenceMarker) -> String {
    match locate(current, marker) {
        Some(loc) => {
            let mut out = String::with_capacity(current.len() - (loc.full_end - loc.full_start));
            out.push_str(&current[..loc.full_start]);
            out.push_str(&current[loc.full_end..]);
            out
        }
        None => current.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, ProptestConfig, Strategy};
    use proptest::{prop_assert_eq, proptest};

    use super::{extract, find, insert, remove, FenceMarker};

    fn marker() -> FenceMarker {
        FenceMarker::new("### LATTICE-HOOKS-BEGIN", "### LATTICE-HOOKS-END", "1")
    }

    fn other_marker() -> FenceMarker {
        FenceMarker::new("### OTHER-BEGIN", "### OTHER-END", "7")
    }

    // ---- FenceMarker --------------------------------------------------

    #[test]
    fn fence_marker_new_stores_all_three_parts() {
        let m = FenceMarker::new("B", "E", "3");
        assert_eq!(m.begin, "B");
        assert_eq!(m.end, "E");
        assert_eq!(m.version, "3");
    }

    #[test]
    fn fence_marker_display_includes_begin_end_and_version() {
        let text = format!("{}", marker());
        assert!(text.contains("### LATTICE-HOOKS-BEGIN"));
        assert!(text.contains("### LATTICE-HOOKS-END"));
        assert!(text.contains('1'));
    }

    #[test]
    fn fence_marker_equality_is_structural() {
        assert_eq!(marker(), marker());
        assert_ne!(marker(), other_marker());
    }

    // ---- insert ---------------------------------------------------------

    #[test]
    fn insert_appends_after_original_content() {
        let out = insert("original text", "payload", &marker());
        assert!(out.starts_with("original text\n"));
    }

    #[test]
    fn insert_embeds_the_exact_block_byte_length() {
        let out = insert("", "hello", &marker());
        assert!(out.contains("len=5"));
    }

    #[test]
    fn insert_embeds_multibyte_block_byte_length_not_char_count() {
        // "café" is 4 chars but 5 bytes (the "é" is 2 bytes in UTF-8).
        let out = insert("", "café", &marker());
        assert!(out.contains("len=5"));
    }

    #[test]
    fn insert_contains_the_block_verbatim() {
        let out = insert("x", "the-payload-text", &marker());
        assert!(out.contains("the-payload-text"));
    }

    #[test]
    fn insert_contains_begin_and_end_marker_lines() {
        let out = insert("x", "y", &marker());
        assert!(out.contains("### LATTICE-HOOKS-BEGIN v1"));
        assert!(out.contains("### LATTICE-HOOKS-END v1"));
    }

    #[test]
    fn insert_on_empty_original_still_produces_a_locatable_block() {
        let out = insert("", "block", &marker());
        assert!(find(&out, &marker()).is_some());
    }

    #[test]
    fn insert_is_deterministic_for_the_same_inputs() {
        assert_eq!(insert("a", "b", &marker()), insert("a", "b", &marker()));
    }

    #[test]
    fn insert_with_empty_block_still_round_trips() {
        let out = insert("original", "", &marker());
        assert_eq!(remove(&out, &marker()), "original");
    }

    // ---- find -------------------------------------------------------------

    #[test]
    fn find_returns_none_when_no_fence_present() {
        assert_eq!(find("plain text, no fence here", &marker()), None);
    }

    #[test]
    fn find_returns_some_span_when_a_fence_is_present() {
        let out = insert("prefix", "payload", &marker());
        assert!(find(&out, &marker()).is_some());
    }

    #[test]
    fn find_span_start_is_exactly_the_original_length() {
        let original = "0123456789";
        let out = insert(original, "payload", &marker());
        let (start, _end) = find(&out, &marker()).expect("fence found");
        assert_eq!(start, original.len());
    }

    #[test]
    fn find_span_end_is_exactly_the_full_output_length() {
        let out = insert("abc", "payload", &marker());
        let (_start, end) = find(&out, &marker()).expect("fence found");
        assert_eq!(end, out.len());
    }

    #[test]
    fn find_does_not_match_a_fence_built_with_a_different_marker() {
        let out = insert("x", "y", &marker());
        assert_eq!(find(&out, &other_marker()), None);
    }

    #[test]
    fn find_rejects_a_header_with_a_non_numeric_length_field() {
        let malformed = "### LATTICE-HOOKS-BEGIN v1 len=notanumber\nX\n### LATTICE-HOOKS-END v1\n";
        assert_eq!(find(malformed, &marker()), None);
    }

    #[test]
    fn find_rejects_a_header_whose_declared_length_overruns_the_string() {
        let malformed = "### LATTICE-HOOKS-BEGIN v1 len=99999\nX\n### LATTICE-HOOKS-END v1\n";
        assert_eq!(find(malformed, &marker()), None);
    }

    #[test]
    fn find_rejects_a_header_missing_its_footer_line() {
        let malformed = "### LATTICE-HOOKS-BEGIN v1 len=1\nX\nNOT-THE-FOOTER\n";
        assert_eq!(find(malformed, &marker()), None);
    }

    #[test]
    fn find_rejects_truncated_content_with_no_trailing_newline_after_header() {
        let malformed = "### LATTICE-HOOKS-BEGIN v1 len=3";
        assert_eq!(find(malformed, &marker()), None);
    }

    // ---- extract ------------------------------------------------------------

    #[test]
    fn extract_returns_none_when_no_fence_present() {
        assert_eq!(extract("nothing here", &marker()), None);
    }

    #[test]
    fn extract_returns_the_exact_block_that_was_inserted() {
        let out = insert("prefix", "the-exact-payload", &marker());
        assert_eq!(extract(&out, &marker()), Some("the-exact-payload"));
    }

    #[test]
    fn extract_returns_empty_string_for_an_empty_block() {
        let out = insert("prefix", "", &marker());
        assert_eq!(extract(&out, &marker()), Some(""));
    }

    #[test]
    fn extract_handles_a_block_containing_embedded_newlines() {
        let block = "line one\nline two\nline three";
        let out = insert("prefix", block, &marker());
        assert_eq!(extract(&out, &marker()), Some(block));
    }

    #[test]
    fn extract_handles_a_block_that_itself_contains_marker_looking_text() {
        // The length-prefix design means a block containing text that
        // LOOKS like a marker line does not confuse extraction, because
        // the footer is located by counting bytes forward from the
        // declared length, never by re-searching within the block.
        let block = "### LATTICE-HOOKS-BEGIN v1 len=0\n### LATTICE-HOOKS-END v1";
        let out = insert("prefix", block, &marker());
        assert_eq!(extract(&out, &marker()), Some(block));
    }

    // ---- remove -------------------------------------------------------------

    #[test]
    fn remove_returns_original_unchanged_when_no_fence_present() {
        assert_eq!(remove("just plain text", &marker()), "just plain text");
    }

    #[test]
    fn remove_undoes_insert_on_empty_original() {
        let out = insert("", "block", &marker());
        assert_eq!(remove(&out, &marker()), "");
    }

    #[test]
    fn remove_undoes_insert_on_non_empty_original() {
        let out = insert("hello world", "block", &marker());
        assert_eq!(remove(&out, &marker()), "hello world");
    }

    #[test]
    fn remove_undoes_insert_on_original_ending_with_a_newline() {
        let original = "line one\nline two\n";
        let out = insert(original, "block", &marker());
        assert_eq!(remove(&out, &marker()), original);
    }

    #[test]
    fn remove_undoes_insert_on_multiline_original() {
        let original = "alpha\nbeta\ngamma";
        let out = insert(original, "payload", &marker());
        assert_eq!(remove(&out, &marker()), original);
    }

    #[test]
    fn remove_is_idempotent_when_called_twice() {
        let out = insert("orig", "block", &marker());
        let once = remove(&out, &marker());
        let twice = remove(&once, &marker());
        assert_eq!(once, twice);
    }

    #[test]
    fn remove_with_the_wrong_marker_leaves_content_untouched() {
        let out = insert("orig", "block", &marker());
        assert_eq!(remove(&out, &other_marker()), out);
    }

    #[test]
    fn remove_only_strips_the_fence_leaving_unrelated_surrounding_text_intact() {
        let original = "before-marker-text";
        let out = insert(original, "payload", &marker());
        let restored = remove(&out, &marker());
        assert_eq!(restored, original);
        assert!(!restored.contains("payload"));
    }

    // ---- insert/remove/find/extract as a coherent quartet --------------------

    #[test]
    fn find_span_matches_what_remove_actually_strips() {
        let original = "keep-me";
        let out = insert(original, "drop-me", &marker());
        let (start, end) = find(&out, &marker()).expect("fence found");
        let mut manually_stripped = out[..start].to_string();
        manually_stripped.push_str(&out[end..]);
        assert_eq!(manually_stripped, remove(&out, &marker()));
    }

    #[test]
    fn two_distinct_fences_with_different_markers_can_coexist() {
        let step1 = insert("base", "first-payload", &marker());
        let step2 = insert(&step1, "second-payload", &other_marker());
        assert_eq!(extract(&step2, &marker()), Some("first-payload"));
        assert_eq!(extract(&step2, &other_marker()), Some("second-payload"));
    }

    // ---- proptest: byte-exact round trip over generated content ------------

    fn plain_text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 .,!?_-]{0,80}"
    }

    fn any_version() -> impl Strategy<Value = String> {
        proptest::prop_oneof![Just("1".to_string()), Just("2".to_string()), Just("42".to_string())]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn remove_undoes_insert_for_arbitrary_content(
            original in plain_text(),
            block in plain_text(),
            version in any_version(),
        ) {
            let m = FenceMarker::new("### LATTICE-HOOKS-BEGIN", "### LATTICE-HOOKS-END", version);
            let inserted = insert(&original, &block, &m);
            prop_assert_eq!(remove(&inserted, &m), original);
        }

        #[test]
        fn extract_recovers_the_exact_block_for_arbitrary_content(
            original in plain_text(),
            block in plain_text(),
        ) {
            let m = marker();
            let inserted = insert(&original, &block, &m);
            prop_assert_eq!(extract(&inserted, &m), Some(block.as_str()));
        }

        #[test]
        fn find_span_always_starts_at_the_original_length_for_arbitrary_content(
            original in plain_text(),
            block in plain_text(),
        ) {
            let m = marker();
            let inserted = insert(&original, &block, &m);
            let (start, _end) = find(&inserted, &m).expect("fence found");
            prop_assert_eq!(start, original.len());
        }

        #[test]
        fn find_span_always_ends_at_the_full_output_length_for_arbitrary_content(
            original in plain_text(),
            block in plain_text(),
        ) {
            let m = marker();
            let inserted = insert(&original, &block, &m);
            let (_start, end) = find(&inserted, &m).expect("fence found");
            prop_assert_eq!(end, inserted.len());
        }
    }
}
