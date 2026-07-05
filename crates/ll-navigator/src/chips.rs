//! LOOMS-section filter chips (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md`
//! §7: `"Filter chips all|⛔|✋|◐|▶ (Herdr's all affordance, extended)"`;
//! `DESIGN_P1.md` §4: `"Filter chips | f cycles all→⛔→✋→◐→▶ (plugin-local) |
//! chip row highlight"`).
//!
//! Filter chips apply **only** to the LOOMS section — the BAYS section is
//! never filtered (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7: the
//! `all|⛔|✋|◐|▶` row sits directly under the `▾ LOOMS` header, not `▾ BAYS`).

use crate::sections::{AttentionClass, LoomRow, LoomsSection};

/// One filter chip in the LOOMS section's row: `all|⛔|✋|◐|▶`. There is
/// deliberately no chip for [`AttentionClass::Idle`] or
/// [`AttentionClass::Unknown`] — the spec's chip row names exactly these
/// five, matching the framework §7 mock verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterChip {
    /// Show every loom row regardless of state.
    All,
    /// Show only [`AttentionClass::Blocked`] rows.
    Blocked,
    /// Show only [`AttentionClass::NeedsHuman`] rows.
    NeedsHuman,
    /// Show only [`AttentionClass::DoneUnseen`] rows.
    DoneUnseen,
    /// Show only [`AttentionClass::Working`] rows.
    Working,
}

impl Default for FilterChip {
    /// The chip row's resting state is `all` — a freshly opened Sidebar
    /// shows every loom row until the operator narrows it.
    fn default() -> Self {
        Self::All
    }
}

impl FilterChip {
    /// The fixed `f`-cycle order: `all→⛔→✋→◐→▶`, wrapping back to `all`.
    pub const CYCLE_ORDER: [FilterChip; 5] =
        [Self::All, Self::Blocked, Self::NeedsHuman, Self::DoneUnseen, Self::Working];

    /// Returns the chip's display glyph (`"all"` for [`Self::All`], the
    /// matching [`AttentionClass`] glyph otherwise).
    #[must_use]
    pub fn glyph(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Blocked => AttentionClass::Blocked.glyph(),
            Self::NeedsHuman => AttentionClass::NeedsHuman.glyph(),
            Self::DoneUnseen => AttentionClass::DoneUnseen.glyph(),
            Self::Working => AttentionClass::Working.glyph(),
        }
    }

    /// Returns the chip's canonical `snake_case` wire/debug name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Blocked => "blocked",
            Self::NeedsHuman => "needs_human",
            Self::DoneUnseen => "done_unseen",
            Self::Working => "working",
        }
    }

    /// Returns `true` if `state` passes this chip's filter.
    #[must_use]
    pub fn matches(self, state: AttentionClass) -> bool {
        match self {
            Self::All => true,
            Self::Blocked => state == AttentionClass::Blocked,
            Self::NeedsHuman => state == AttentionClass::NeedsHuman,
            Self::DoneUnseen => state == AttentionClass::DoneUnseen,
            Self::Working => state == AttentionClass::Working,
        }
    }

    /// Cycles to the next chip in [`Self::CYCLE_ORDER`], wrapping from
    /// [`Self::Working`] back to [`Self::All`] (the `f` key,
    /// `DESIGN_P1.md` §4).
    #[must_use]
    pub fn cycle_next(self) -> Self {
        let order = Self::CYCLE_ORDER;
        let current_index = order.iter().position(|chip| *chip == self).unwrap_or(0);
        order[(current_index + 1) % order.len()]
    }

    /// Cycles to the previous chip in [`Self::CYCLE_ORDER`], wrapping from
    /// [`Self::All`] back to [`Self::Working`] — the reverse direction, for
    /// a shift-modified key binding.
    #[must_use]
    pub fn cycle_prev(self) -> Self {
        let order = Self::CYCLE_ORDER;
        let current_index = order.iter().position(|chip| *chip == self).unwrap_or(0);
        let previous_index = (current_index + order.len() - 1) % order.len();
        order[previous_index]
    }
}

/// Returns every row in `section` that `chip` admits, preserving the
/// section's original row order.
#[must_use]
pub fn filter_looms(section: &LoomsSection, chip: FilterChip) -> Vec<&LoomRow> {
    section.rows.iter().filter(|row| chip.matches(row.state)).collect()
}

/// Renders the LOOMS section's chip row (`"all|⛔|✋|◐|▶"`), bracketing the
/// currently-active chip (`DESIGN_P1.md` §4: `"chip row highlight"`).
#[must_use]
pub fn chip_row_text(current: FilterChip) -> String {
    FilterChip::CYCLE_ORDER
        .iter()
        .map(|chip| {
            if *chip == current {
                format!("[{}]", chip.glyph())
            } else {
                chip.glyph().to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("|")
}

#[cfg(test)]
mod sidebar_tests {
    use super::{chip_row_text, filter_looms, FilterChip};
    use crate::sections::{AttentionClass, BayPosition, LoomRow, LoomsSection};
    use ll_core::LoomId;

    fn loom_row(name: &str, state: AttentionClass) -> LoomRow {
        LoomRow::new(
            LoomId::new(name).expect("valid loom id fixture"),
            name,
            state,
            "claude",
            Some(BayPosition::new(1).expect("valid position fixture")),
        )
    }

    #[test]
    fn all_five_chip_glyphs_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for chip in FilterChip::CYCLE_ORDER {
            assert!(seen.insert(chip.glyph()));
        }
        assert_eq!(seen.len(), 5);
    }

    #[test]
    fn all_glyph_is_the_literal_word_all() {
        assert_eq!(FilterChip::All.glyph(), "all");
    }

    #[test]
    fn non_all_chip_glyphs_match_their_attention_class_glyph() {
        assert_eq!(FilterChip::Blocked.glyph(), AttentionClass::Blocked.glyph());
        assert_eq!(FilterChip::NeedsHuman.glyph(), AttentionClass::NeedsHuman.glyph());
        assert_eq!(FilterChip::DoneUnseen.glyph(), AttentionClass::DoneUnseen.glyph());
        assert_eq!(FilterChip::Working.glyph(), AttentionClass::Working.glyph());
    }

    #[test]
    fn all_chip_matches_every_attention_class() {
        for class in AttentionClass::ALL {
            assert!(FilterChip::All.matches(class));
        }
    }

    #[test]
    fn blocked_chip_matches_only_blocked() {
        assert!(FilterChip::Blocked.matches(AttentionClass::Blocked));
        for class in AttentionClass::ALL {
            if class != AttentionClass::Blocked {
                assert!(!FilterChip::Blocked.matches(class));
            }
        }
    }

    #[test]
    fn needs_human_chip_matches_only_needs_human() {
        assert!(FilterChip::NeedsHuman.matches(AttentionClass::NeedsHuman));
        assert!(!FilterChip::NeedsHuman.matches(AttentionClass::Blocked));
    }

    #[test]
    fn done_unseen_chip_matches_only_done_unseen() {
        assert!(FilterChip::DoneUnseen.matches(AttentionClass::DoneUnseen));
        assert!(!FilterChip::DoneUnseen.matches(AttentionClass::Working));
    }

    #[test]
    fn working_chip_matches_only_working() {
        assert!(FilterChip::Working.matches(AttentionClass::Working));
        assert!(!FilterChip::Working.matches(AttentionClass::Idle));
    }

    #[test]
    fn no_chip_ever_matches_idle_except_all() {
        for chip in FilterChip::CYCLE_ORDER {
            let matches_idle = chip.matches(AttentionClass::Idle);
            assert_eq!(matches_idle, chip == FilterChip::All);
        }
    }

    #[test]
    fn no_chip_ever_matches_unknown_except_all() {
        for chip in FilterChip::CYCLE_ORDER {
            let matches_unknown = chip.matches(AttentionClass::Unknown);
            assert_eq!(matches_unknown, chip == FilterChip::All);
        }
    }

    #[test]
    fn cycle_next_follows_the_spec_order_all_blocked_needs_human_done_unseen_working() {
        assert_eq!(FilterChip::All.cycle_next(), FilterChip::Blocked);
        assert_eq!(FilterChip::Blocked.cycle_next(), FilterChip::NeedsHuman);
        assert_eq!(FilterChip::NeedsHuman.cycle_next(), FilterChip::DoneUnseen);
        assert_eq!(FilterChip::DoneUnseen.cycle_next(), FilterChip::Working);
    }

    #[test]
    fn cycle_next_wraps_from_working_back_to_all() {
        assert_eq!(FilterChip::Working.cycle_next(), FilterChip::All);
    }

    #[test]
    fn five_cycle_next_calls_return_to_the_start() {
        let mut chip = FilterChip::All;
        for _ in 0..5 {
            chip = chip.cycle_next();
        }
        assert_eq!(chip, FilterChip::All);
    }

    #[test]
    fn cycle_prev_is_the_exact_inverse_of_cycle_next() {
        for chip in FilterChip::CYCLE_ORDER {
            assert_eq!(chip.cycle_next().cycle_prev(), chip);
        }
    }

    #[test]
    fn cycle_prev_wraps_from_all_back_to_working() {
        assert_eq!(FilterChip::All.cycle_prev(), FilterChip::Working);
    }

    #[test]
    fn filter_looms_all_returns_every_row() {
        let section = LoomsSection::new(vec![
            loom_row("a", AttentionClass::Blocked),
            loom_row("b", AttentionClass::Idle),
        ]);
        assert_eq!(filter_looms(&section, FilterChip::All).len(), 2);
    }

    #[test]
    fn filter_looms_blocked_returns_only_blocked_rows() {
        let section = LoomsSection::new(vec![
            loom_row("a", AttentionClass::Blocked),
            loom_row("b", AttentionClass::Working),
            loom_row("c", AttentionClass::Blocked),
        ]);
        let filtered = filter_looms(&section, FilterChip::Blocked);
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|row| row.state == AttentionClass::Blocked));
    }

    #[test]
    fn filter_looms_preserves_original_row_order() {
        let section = LoomsSection::new(vec![
            loom_row("first", AttentionClass::Working),
            loom_row("second", AttentionClass::Working),
        ]);
        let filtered = filter_looms(&section, FilterChip::Working);
        assert_eq!(filtered[0].name, "first");
        assert_eq!(filtered[1].name, "second");
    }

    #[test]
    fn filter_looms_on_empty_section_returns_empty() {
        let section = LoomsSection::default();
        assert!(filter_looms(&section, FilterChip::All).is_empty());
    }

    #[test]
    fn filter_looms_returns_empty_when_no_row_matches_the_chip() {
        let section = LoomsSection::new(vec![loom_row("a", AttentionClass::Idle)]);
        assert!(filter_looms(&section, FilterChip::Blocked).is_empty());
    }

    #[test]
    fn chip_row_text_matches_the_spec_glyph_order() {
        let text = chip_row_text(FilterChip::All);
        // Strip the bracket highlight before comparing shape.
        let plain = text.replace(['[', ']'], "");
        assert_eq!(plain, "all|⛔|✋|◐|▶");
    }

    #[test]
    fn chip_row_text_brackets_exactly_the_current_chip() {
        let text = chip_row_text(FilterChip::DoneUnseen);
        assert!(text.contains("[◐]"));
        assert!(!text.contains("[all]"));
        assert!(!text.contains("[⛔]"));
    }

    #[test]
    fn chip_row_text_is_pipe_separated_into_five_fields() {
        let text = chip_row_text(FilterChip::Working);
        assert_eq!(text.split('|').count(), 5);
    }

    #[test]
    fn as_str_values_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for chip in FilterChip::CYCLE_ORDER {
            assert!(seen.insert(chip.as_str()));
        }
        assert_eq!(seen.len(), 5);
    }

    #[test]
    fn default_chip_is_all() {
        assert_eq!(FilterChip::default(), FilterChip::All);
    }
}
