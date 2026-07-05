//! Pure text formatting of a rendered [`SpineFrame`] for the plugin's
//! `render()` callback — kept separate from `src/main.rs` so this logic is
//! exercised on the host without any `zellij-tile` dependency at all
//! (`DESIGN_P1.md` T1.3 contract: "put render/protocol logic in testable
//! non-wasm-gated modules").

use ll_glass::renderkit::SpineFrame;

/// Renders `frame`'s 4 fixed-order lines as ANSI-painted display strings,
/// each truncated (by Unicode scalar value, never by byte index) to fit
/// within `cols` columns.
///
/// A `cols` of `0` is clamped up to `1` so a pathologically narrow pane
/// still receives non-empty output rather than a run of empty strings.
/// Truncation counts Unicode scalar values (`char`s) rather than bytes, so
/// a multi-byte glyph such as the `⟨stale⟩` staleness annotation is never
/// split mid-codepoint.
#[must_use]
pub fn format_spine_frame(frame: &SpineFrame, cols: usize) -> Vec<String> {
    let width = cols.max(1);
    frame
        .lines
        .iter()
        .map(|line| {
            let truncated = truncate_to_width(&line.text, width);
            line.color.paint(&truncated)
        })
        .collect()
}

/// Truncates `text` to at most `width` Unicode scalar values, returning it
/// unchanged if it already fits.
fn truncate_to_width(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        text.to_owned()
    } else {
        text.chars().take(width).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{format_spine_frame, truncate_to_width};
    use ll_glass::renderkit::{Color, SpineFrame, SpineLine};

    fn frame_with(lines: [(&str, Color); 4]) -> SpineFrame {
        let [a, b, c, d] = lines;
        SpineFrame {
            lines: [
                SpineLine { text: a.0.to_owned(), color: a.1 },
                SpineLine { text: b.0.to_owned(), color: b.1 },
                SpineLine { text: c.0.to_owned(), color: c.1 },
                SpineLine { text: d.0.to_owned(), color: d.1 },
            ],
        }
    }

    #[test]
    fn formats_exactly_four_lines() {
        let frame = frame_with([
            ("SESSION s-1", Color::DimWhite),
            ("ATTN quiet", Color::DimWhite),
            ("RECEIPT none", Color::Grey),
            ("", Color::DimWhite),
        ]);
        let lines = format_spine_frame(&frame, 80);
        assert_eq!(lines.len(), 4);
    }

    #[test]
    fn each_line_is_wrapped_in_its_colors_ansi_escape() {
        let frame = frame_with([
            ("x", Color::Red),
            ("y", Color::DimWhite),
            ("z", Color::Grey),
            ("w", Color::Amber),
        ]);
        let lines = format_spine_frame(&frame, 80);
        assert!(lines[0].starts_with(Color::Red.ansi_fg()));
        assert!(lines[0].ends_with("\x1b[0m"));
    }

    #[test]
    fn short_text_within_width_is_unchanged() {
        let frame = frame_with([
            ("hi", Color::DimWhite),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
        ]);
        let lines = format_spine_frame(&frame, 80);
        assert_eq!(lines[0], Color::DimWhite.paint("hi"));
    }

    #[test]
    fn truncate_to_width_leaves_short_text_unchanged() {
        assert_eq!(truncate_to_width("hello", 10), "hello");
    }

    #[test]
    fn truncate_to_width_cuts_long_text_down_to_width() {
        assert_eq!(truncate_to_width("hello world", 5), "hello");
    }

    #[test]
    fn truncate_to_width_at_exact_boundary_is_unchanged() {
        assert_eq!(truncate_to_width("hello", 5), "hello");
    }

    #[test]
    fn truncate_to_width_zero_produces_empty_string() {
        assert_eq!(truncate_to_width("hello", 0), "");
    }

    #[test]
    fn truncate_never_splits_a_multi_byte_glyph() {
        // "⟨stale⟩" -- each bracket is a multi-byte UTF-8 codepoint; slicing
        // by byte index at an odd boundary would panic. Truncating by char
        // count must never do that.
        let text = "RECEIPT r-1 ⟨stale⟩";
        let truncated = truncate_to_width(text, 13);
        assert_eq!(truncated.chars().count(), 13);
        // The result must itself be valid UTF-8 (guaranteed by construction
        // via `.collect::<String>()` over `char`s) and must not contain a
        // lone surrogate half of the bracket glyph.
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[test]
    fn format_spine_frame_clamps_zero_cols_to_one() {
        let frame = frame_with([
            ("abc", Color::DimWhite),
            ("def", Color::DimWhite),
            ("ghi", Color::DimWhite),
            ("jkl", Color::DimWhite),
        ]);
        let lines = format_spine_frame(&frame, 0);
        // Each line's painted text portion (stripped of the fixed-length
        // ANSI wrapper) should carry exactly one character.
        for (line, expected_first) in lines.iter().zip(['a', 'd', 'g', 'j']) {
            assert!(line.contains(expected_first));
        }
    }

    #[test]
    fn empty_line_text_formats_to_an_empty_painted_string() {
        let frame = frame_with([
            ("", Color::DimWhite),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
        ]);
        let lines = format_spine_frame(&frame, 40);
        // ANSI wrapper with no inner text: fg-code + reset only.
        assert_eq!(lines[0], Color::DimWhite.paint(""));
    }

    #[test]
    fn distinct_colors_produce_distinct_wrappers_for_identical_text() {
        let frame = frame_with([
            ("same", Color::Red),
            ("same", Color::Cyan),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
        ]);
        let lines = format_spine_frame(&frame, 40);
        assert_ne!(lines[0], lines[1]);
    }

    #[test]
    fn ascii_text_wider_than_cols_is_truncated_in_the_final_output() {
        let long = "x".repeat(200);
        let frame = frame_with([
            (long.as_str(), Color::DimWhite),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
            ("", Color::DimWhite),
        ]);
        let lines = format_spine_frame(&frame, 10);
        // Painted wrapper = ansi_fg + up to 10 'x' + reset.
        let expected = Color::DimWhite.paint(&"x".repeat(10));
        assert_eq!(lines[0], expected);
    }
}
