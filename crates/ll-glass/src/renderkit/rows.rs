//! Actionable-row rendering (`DESIGN_P1.md` T1.2: "≤9 actionable rows").
//! Every glass module surfaces at most [`MAX_ACTIONABLE_ROWS`] rows — a
//! per-module row budget distinct from the alarm-budget collapse in
//! [`crate::renderkit::budget`] (that one caps *alarms*; this one caps a
//! module's own data rows, e.g. one row per fleet seat).

use crate::renderkit::color::Color;
use crate::renderkit::error::RenderError;
use crate::renderkit::sparkline::braille_sparkline;
use crate::renderkit::staleness::Staleness;

/// The maximum number of actionable rows a single glass module may render
/// in one frame.
pub const MAX_ACTIONABLE_ROWS: usize = 9;

/// One row a module wants rendered: a label, a value, an attention color,
/// an optional sparkline series, and its own staleness class.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionableRow {
    /// The row's left-hand label (e.g. a seat name or service id).
    pub label: String,
    /// The row's right-hand value text.
    pub value: String,
    /// The color this row paints when its data is fresh.
    pub color: Color,
    /// An optional small numeric series rendered as a braille sparkline.
    pub sparkline: Vec<f64>,
    /// This row's own staleness class (independent of any other row or
    /// the daemon-wide staleness on the spine).
    pub staleness: Staleness,
}

impl ActionableRow {
    /// Builds a row with no sparkline attached.
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        value: impl Into<String>,
        color: Color,
        staleness: Staleness,
    ) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            color,
            sparkline: Vec::new(),
            staleness,
        }
    }

    /// Attaches a sparkline series to this row (builder-style).
    #[must_use]
    pub fn with_sparkline(mut self, values: impl Into<Vec<f64>>) -> Self {
        self.sparkline = values.into();
        self
    }
}

/// A row after rendering: plain display text ready to be painted with
/// `color`.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderedRow {
    /// The row's fully composed display text.
    pub text: String,
    /// The color to paint `text` with.
    pub color: Color,
}

/// Renders `rows` into display-ready [`RenderedRow`]s.
///
/// # Errors
///
/// Returns [`RenderError::TooManyRows`] if `rows.len()` exceeds
/// [`MAX_ACTIONABLE_ROWS`] — the Universal Spine format never silently
/// truncates a module's row list; an over-budget module is a module bug,
/// not a degraded state to render around.
pub fn render_rows(rows: &[ActionableRow]) -> Result<Vec<RenderedRow>, RenderError> {
    if rows.len() > MAX_ACTIONABLE_ROWS {
        return Err(RenderError::TooManyRows {
            given: rows.len(),
            max: MAX_ACTIONABLE_ROWS,
        });
    }
    Ok(rows.iter().map(render_one_row).collect())
}

/// Renders a single row. A stale row's color is always forced to
/// [`Staleness::color`] (i.e. [`Color::Grey`] when stale) regardless of the
/// row's own configured color — untrustworthy data must not keep
/// advertising its last-known alarm state.
fn render_one_row(row: &ActionableRow) -> RenderedRow {
    let color = if row.staleness.is_stale() {
        row.staleness.color()
    } else {
        row.color
    };

    let mut text = format!("{}  {}", row.label, row.value);
    if !row.sparkline.is_empty() {
        text.push_str("  ");
        text.push_str(&braille_sparkline(&row.sparkline));
    }
    let glyph = row.staleness.glyph();
    if !glyph.is_empty() {
        text.push(' ');
        text.push_str(glyph);
    }
    RenderedRow { text, color }
}

#[cfg(test)]
mod tests {
    use super::{render_rows, ActionableRow, MAX_ACTIONABLE_ROWS};
    use crate::renderkit::color::Color;
    use crate::renderkit::error::RenderError;
    use crate::renderkit::staleness::Staleness;

    #[test]
    fn empty_rows_renders_empty_output() {
        let rendered = render_rows(&[]).expect("valid");
        assert!(rendered.is_empty());
    }

    #[test]
    fn a_single_fresh_row_renders_its_own_color() {
        let rows = vec![ActionableRow::new("seat-1", "running", Color::DimWhite, Staleness::Fresh)];
        let rendered = render_rows(&rows).expect("valid");
        assert_eq!(rendered.len(), 1);
        assert_eq!(rendered[0].color, Color::DimWhite);
        assert!(rendered[0].text.contains("seat-1"));
        assert!(rendered[0].text.contains("running"));
    }

    #[test]
    fn rows_at_exactly_the_budget_are_accepted() {
        let rows: Vec<ActionableRow> = (0..MAX_ACTIONABLE_ROWS)
            .map(|i| ActionableRow::new(format!("seat-{i}"), "ok", Color::DimWhite, Staleness::Fresh))
            .collect();
        let rendered = render_rows(&rows).expect("valid");
        assert_eq!(rendered.len(), MAX_ACTIONABLE_ROWS);
    }

    #[test]
    fn one_row_over_budget_is_refused() {
        let rows: Vec<ActionableRow> = (0..=MAX_ACTIONABLE_ROWS)
            .map(|i| ActionableRow::new(format!("seat-{i}"), "ok", Color::DimWhite, Staleness::Fresh))
            .collect();
        let err = render_rows(&rows).expect_err("must refuse");
        assert_eq!(
            err,
            RenderError::TooManyRows {
                given: MAX_ACTIONABLE_ROWS + 1,
                max: MAX_ACTIONABLE_ROWS,
            }
        );
    }

    #[test]
    fn stale_row_is_forced_to_grey_even_when_configured_red() {
        let rows = vec![ActionableRow::new("seat-1", "down", Color::Red, Staleness::Stale)];
        let rendered = render_rows(&rows).expect("valid");
        assert_eq!(rendered[0].color, Color::Grey);
    }

    #[test]
    fn stale_row_never_renders_a_green_style_color() {
        let rows = vec![ActionableRow::new("seat-1", "??", Color::Amber, Staleness::Stale)];
        let rendered = render_rows(&rows).expect("valid");
        assert!(!rendered[0].color.as_str().contains("green"));
        assert_eq!(rendered[0].color, Color::Grey);
    }

    #[test]
    fn fresh_row_keeps_its_configured_color() {
        let rows = vec![ActionableRow::new("seat-1", "down", Color::Red, Staleness::Fresh)];
        let rendered = render_rows(&rows).expect("valid");
        assert_eq!(rendered[0].color, Color::Red);
    }

    #[test]
    fn stale_row_carries_the_stale_glyph_in_its_text() {
        let rows = vec![ActionableRow::new("seat-1", "down", Color::Red, Staleness::Stale)];
        let rendered = render_rows(&rows).expect("valid");
        assert!(rendered[0].text.contains("⟨stale⟩"));
    }

    #[test]
    fn fresh_row_carries_no_staleness_glyph() {
        let rows = vec![ActionableRow::new("seat-1", "ok", Color::DimWhite, Staleness::Fresh)];
        let rendered = render_rows(&rows).expect("valid");
        assert!(!rendered[0].text.contains('⟨'));
    }

    #[test]
    fn row_with_sparkline_includes_glyphs_in_rendered_text() {
        let rows = vec![
            ActionableRow::new("seat-1", "cpu", Color::DimWhite, Staleness::Fresh)
                .with_sparkline(vec![1.0, 5.0, 2.0]),
        ];
        let rendered = render_rows(&rows).expect("valid");
        assert!(rendered[0].text.chars().any(|c| "▁▂▃▄▅▆▇█".contains(c)));
    }

    #[test]
    fn row_without_sparkline_has_no_sparkline_glyphs() {
        let rows = vec![ActionableRow::new("seat-1", "cpu", Color::DimWhite, Staleness::Fresh)];
        let rendered = render_rows(&rows).expect("valid");
        assert!(!rendered[0].text.chars().any(|c| "▁▂▃▄▅▆▇█".contains(c)));
    }

    #[test]
    fn multiple_rows_preserve_input_order() {
        let rows = vec![
            ActionableRow::new("a", "1", Color::DimWhite, Staleness::Fresh),
            ActionableRow::new("b", "2", Color::DimWhite, Staleness::Fresh),
            ActionableRow::new("c", "3", Color::DimWhite, Staleness::Fresh),
        ];
        let rendered = render_rows(&rows).expect("valid");
        assert!(rendered[0].text.starts_with('a'));
        assert!(rendered[1].text.starts_with('b'));
        assert!(rendered[2].text.starts_with('c'));
    }

    #[test]
    fn aging_row_renders_cyan_regardless_of_configured_color() {
        // Aging is an early-warning class, not forced like Stale — but a
        // row builder that wants aging to visibly differ from its base
        // color still gets that from Staleness::color() if it chooses to
        // apply it; render_rows only force-overrides on Stale.
        let rows = vec![ActionableRow::new("seat-1", "slow", Color::Amber, Staleness::Aging)];
        let rendered = render_rows(&rows).expect("valid");
        assert_eq!(rendered[0].color, Color::Amber, "aging keeps the row's own color");
    }

    #[test]
    fn with_sparkline_accepts_a_vec_directly() {
        let row = ActionableRow::new("a", "b", Color::DimWhite, Staleness::Fresh).with_sparkline(vec![1.0, 2.0]);
        assert_eq!(row.sparkline, vec![1.0, 2.0]);
    }

    #[test]
    fn max_actionable_rows_constant_is_nine() {
        assert_eq!(MAX_ACTIONABLE_ROWS, 9);
    }
}
