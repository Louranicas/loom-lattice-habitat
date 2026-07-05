//! Compact braille-density sparklines (`DESIGN_P1.md` T1.2 example:
//! `` `▁▂▄▂` ``) — an 8-level bar rendering of a small numeric series,
//! normalized to the series' own min/max so every module's sparkline uses
//! the full glyph range regardless of its underlying value scale.

/// The fixed 8-level glyph ladder, lowest to highest.
const LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// The number of distinct levels in the sparkline glyph ladder.
pub const SPARKLINE_LEVELS: usize = LEVELS.len();

/// Renders `values` as a single-line sparkline string using the fixed
/// 8-level glyph set, normalized against the series' own minimum and
/// maximum.
///
/// - Empty input renders an empty string.
/// - A series where every value is equal (zero span) renders the lowest
///   level for every sample — a flat series carries no contrast to show,
///   which is not the same claim as "this is a high value".
/// - Non-finite values (`NaN`/`inf`) are treated as the lowest level rather
///   than propagating a non-finite comparison result.
#[must_use]
pub fn braille_sparkline(values: &[f64]) -> String {
    if values.is_empty() {
        return String::new();
    }
    let finite = || values.iter().copied().filter(|v| v.is_finite());
    let min = finite().fold(f64::INFINITY, f64::min);
    let max = finite().fold(f64::NEG_INFINITY, f64::max);
    let span = max - min;

    values
        .iter()
        .map(|&value| LEVELS[level_index(value, min, span)])
        .collect()
}

/// Computes the 0-based glyph index for one sample, given the series'
/// minimum and span (`max - min`). Never panics: the result is always
/// clamped into `0..SPARKLINE_LEVELS`.
///
/// `SPARKLINE_LEVELS` is a small fixed constant (8), so the `usize -> f64`
/// widening below never loses precision, and `normalized` is clamped to
/// `0.0..=1.0` before the `f64 -> usize` narrowing, so that cast can never
/// truncate a fractional bit pattern into a wildly wrong (or negative)
/// index — it is additionally re-clamped by `.min(...)` below regardless.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn level_index(value: f64, min: f64, span: f64) -> usize {
    if !value.is_finite() || span <= f64::EPSILON {
        return 0;
    }
    let normalized = ((value - min) / span).clamp(0.0, 1.0);
    let scaled = normalized * (SPARKLINE_LEVELS - 1) as f64;
    let index = scaled.round() as usize;
    index.min(SPARKLINE_LEVELS - 1)
}

#[cfg(test)]
mod tests {
    use super::{braille_sparkline, SPARKLINE_LEVELS};

    #[test]
    fn empty_series_renders_empty_string() {
        assert_eq!(braille_sparkline(&[]), "");
    }

    #[test]
    fn single_value_renders_one_glyph() {
        let out = braille_sparkline(&[5.0]);
        assert_eq!(out.chars().count(), 1);
    }

    #[test]
    fn flat_series_renders_lowest_level_repeated() {
        let out = braille_sparkline(&[3.0, 3.0, 3.0]);
        assert_eq!(out, "▁▁▁");
    }

    #[test]
    fn ascending_series_uses_full_range_low_to_high() {
        let out = braille_sparkline(&[0.0, 1.0]);
        let chars: Vec<char> = out.chars().collect();
        assert_eq!(chars[0], '▁');
        assert_eq!(chars[1], '█');
    }

    #[test]
    fn descending_series_uses_full_range_high_to_low() {
        let out = braille_sparkline(&[1.0, 0.0]);
        let chars: Vec<char> = out.chars().collect();
        assert_eq!(chars[0], '█');
        assert_eq!(chars[1], '▁');
    }

    #[test]
    fn midpoint_value_lands_near_the_middle_glyph() {
        let out = braille_sparkline(&[0.0, 0.5, 1.0]);
        let chars: Vec<char> = out.chars().collect();
        let mid_index = super::LEVELS.iter().position(|&c| c == chars[1]).expect("known glyph");
        // The middle sample should land roughly halfway up the ladder.
        assert!((3..=4).contains(&mid_index), "mid_index was {mid_index}");
    }

    #[test]
    fn output_length_matches_input_length() {
        let values = [1.0, 2.0, 3.0, 4.0, 5.0];
        let out = braille_sparkline(&values);
        assert_eq!(out.chars().count(), values.len());
    }

    #[test]
    fn every_glyph_used_is_from_the_fixed_ladder() {
        let values = [10.0, 20.0, 5.0, 40.0, 40.0, 1.0];
        let out = braille_sparkline(&values);
        for ch in out.chars() {
            assert!(super::LEVELS.contains(&ch));
        }
    }

    #[test]
    fn nan_sample_renders_lowest_level_not_a_panic() {
        let out = braille_sparkline(&[1.0, f64::NAN, 2.0]);
        let chars: Vec<char> = out.chars().collect();
        assert_eq!(chars.len(), 3);
        assert_eq!(chars[1], '▁');
    }

    #[test]
    fn infinite_sample_renders_lowest_level_not_a_panic() {
        let out = braille_sparkline(&[1.0, f64::INFINITY, 2.0]);
        assert_eq!(out.chars().count(), 3);
    }

    #[test]
    fn negative_values_are_normalized_correctly() {
        let out = braille_sparkline(&[-10.0, 0.0, 10.0]);
        let chars: Vec<char> = out.chars().collect();
        assert_eq!(chars[0], '▁');
        assert_eq!(chars[2], '█');
    }

    #[test]
    fn sparkline_levels_constant_matches_ladder_length() {
        assert_eq!(SPARKLINE_LEVELS, 8);
    }

    #[test]
    fn all_equal_negative_values_still_render_lowest_level() {
        let out = braille_sparkline(&[-5.0, -5.0]);
        assert_eq!(out, "▁▁");
    }
}
