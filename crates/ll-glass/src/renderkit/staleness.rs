//! Staleness classification and glyphs (honest-probes law, `DESIGN_P1.md`
//! §1: "stale (age > 3x cadence) never renders green"). Since
//! [`crate::renderkit::color::Color`] has no green member at all, this is
//! enforced structurally — but this module still forces stale data to
//! paint [`Color::Grey`] (never an alarm color it happened to be showing a
//! moment ago), because a reading you cannot currently trust should not go
//! on masquerading as its last known alarm state either.

use serde::{Deserialize, Serialize};

use crate::renderkit::color::Color;

/// The honest-probes staleness multiplier: data older than this many
/// cadence intervals is classified `Stale`.
pub const STALE_MULTIPLIER: u64 = 3;

/// The staleness class of one piece of data, computed from its age
/// relative to its topic's expected push cadence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Staleness {
    /// Age is within one cadence interval — the data is current.
    Fresh,
    /// Age is beyond one cadence interval but not yet past the stale
    /// threshold — an honest early warning that still renders un-alarmed.
    Aging,
    /// Age exceeds [`STALE_MULTIPLIER`] times the topic's cadence.
    Stale,
}

impl Staleness {
    /// Classifies an age against a topic's expected cadence.
    ///
    /// A `cadence_ms` of `0` means "no known cadence" and is treated
    /// conservatively as [`Staleness::Stale`] (never divides by zero, and
    /// never silently assumes freshness for a topic with no declared
    /// schedule).
    #[must_use]
    pub fn from_age(age_ms: u64, cadence_ms: u64) -> Self {
        if cadence_ms == 0 {
            return Self::Stale;
        }
        if age_ms > cadence_ms.saturating_mul(STALE_MULTIPLIER) {
            Self::Stale
        } else if age_ms > cadence_ms {
            Self::Aging
        } else {
            Self::Fresh
        }
    }

    /// Returns the glyph annotation for this staleness class. `Fresh`
    /// renders no glyph at all (quiet-dark, nothing to say).
    #[must_use]
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Fresh => "",
            Self::Aging => "⟨aging⟩",
            Self::Stale => "⟨stale⟩",
        }
    }

    /// Returns the color this staleness class forces onto a row/line,
    /// regardless of what color the underlying data might otherwise have
    /// painted. `Stale` always resolves to [`Color::Grey`] — never a
    /// leftover alarm color, and (structurally, since [`Color`] has no
    /// green) never green.
    #[must_use]
    pub fn color(self) -> Color {
        match self {
            Self::Fresh => Color::DimWhite,
            Self::Aging => Color::Cyan,
            Self::Stale => Color::Grey,
        }
    }

    /// Returns `true` if this class is [`Staleness::Stale`].
    #[must_use]
    pub fn is_stale(self) -> bool {
        matches!(self, Self::Stale)
    }

    /// Appends this staleness's glyph (if any) to `label`, separated by a
    /// single space. Returns `label` unchanged if there is no glyph.
    #[must_use]
    pub fn annotate(self, label: &str) -> String {
        let glyph = self.glyph();
        if glyph.is_empty() {
            label.to_string()
        } else {
            format!("{label} {glyph}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Staleness, STALE_MULTIPLIER};
    use crate::renderkit::color::Color;

    #[test]
    fn zero_age_is_fresh() {
        assert_eq!(Staleness::from_age(0, 1000), Staleness::Fresh);
    }

    #[test]
    fn age_at_cadence_boundary_is_fresh() {
        assert_eq!(Staleness::from_age(1000, 1000), Staleness::Fresh);
    }

    #[test]
    fn age_just_past_cadence_is_aging() {
        assert_eq!(Staleness::from_age(1001, 1000), Staleness::Aging);
    }

    #[test]
    fn age_at_stale_boundary_is_aging_not_stale() {
        // age == cadence * STALE_MULTIPLIER is still <= the threshold, so
        // it is the last "aging" sample, not yet stale.
        assert_eq!(Staleness::from_age(3000, 1000), Staleness::Aging);
    }

    #[test]
    fn age_just_past_stale_boundary_is_stale() {
        assert_eq!(Staleness::from_age(3001, 1000), Staleness::Stale);
    }

    #[test]
    fn zero_cadence_is_always_stale() {
        assert_eq!(Staleness::from_age(0, 0), Staleness::Stale);
        assert_eq!(Staleness::from_age(1_000_000, 0), Staleness::Stale);
    }

    #[test]
    fn huge_age_past_a_huge_cadence_is_stale_without_overflow() {
        // cadence * STALE_MULTIPLIER (3 * MAX/4) stays comfortably below
        // u64::MAX here, so this exercises the ordinary (non-saturating)
        // path at extreme magnitude.
        let staleness = Staleness::from_age(u64::MAX, u64::MAX / 4);
        assert_eq!(staleness, Staleness::Stale);
    }

    #[test]
    fn cadence_multiply_saturates_instead_of_overflowing() {
        // cadence * STALE_MULTIPLIER (3 * MAX/2) would overflow u64; the
        // saturating multiply clamps to u64::MAX instead of panicking or
        // wrapping. age_ms == u64::MAX is then not *greater than* the
        // saturated threshold, so the honest (non-panicking) answer here
        // is `Aging`, not `Stale` — this test pins that saturating
        // behavior explicitly rather than assuming an unverified value.
        let staleness = Staleness::from_age(u64::MAX, u64::MAX / 2);
        assert_eq!(staleness, Staleness::Aging);
    }

    #[test]
    fn stale_multiplier_is_three_per_honest_probes_law() {
        assert_eq!(STALE_MULTIPLIER, 3);
    }

    #[test]
    fn fresh_glyph_is_empty() {
        assert_eq!(Staleness::Fresh.glyph(), "");
    }

    #[test]
    fn stale_glyph_matches_the_spec_literal() {
        assert_eq!(Staleness::Stale.glyph(), "⟨stale⟩");
    }

    #[test]
    fn aging_glyph_is_non_empty_and_distinct_from_stale() {
        assert!(!Staleness::Aging.glyph().is_empty());
        assert_ne!(Staleness::Aging.glyph(), Staleness::Stale.glyph());
    }

    #[test]
    fn stale_never_renders_green_it_renders_grey() {
        // There is no green in the Color grammar at all; this test pins
        // the concrete color stale actually gets, so the property can't
        // silently regress to some other non-grey color either.
        assert_eq!(Staleness::Stale.color(), Color::Grey);
        assert!(!Staleness::Stale.color().as_str().contains("green"));
    }

    #[test]
    fn fresh_renders_dim_white_quiet_dark() {
        assert_eq!(Staleness::Fresh.color(), Color::DimWhite);
    }

    #[test]
    fn aging_renders_cyan_not_an_alarm_color() {
        let color = Staleness::Aging.color();
        assert_eq!(color, Color::Cyan);
        assert!(!color.is_attention_bearing());
    }

    #[test]
    fn is_stale_true_only_for_stale_variant() {
        assert!(!Staleness::Fresh.is_stale());
        assert!(!Staleness::Aging.is_stale());
        assert!(Staleness::Stale.is_stale());
    }

    #[test]
    fn annotate_returns_label_unchanged_when_fresh() {
        assert_eq!(Staleness::Fresh.annotate("RECEIPT r-1"), "RECEIPT r-1");
    }

    #[test]
    fn annotate_appends_glyph_when_stale() {
        assert_eq!(Staleness::Stale.annotate("RECEIPT r-1"), "RECEIPT r-1 ⟨stale⟩");
    }

    #[test]
    fn json_round_trips_every_variant() {
        for variant in [Staleness::Fresh, Staleness::Aging, Staleness::Stale] {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: Staleness = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn json_wire_names_are_snake_case() {
        let json = serde_json::to_string(&Staleness::Fresh).expect("serialize");
        assert_eq!(json, "\"fresh\"");
    }
}
