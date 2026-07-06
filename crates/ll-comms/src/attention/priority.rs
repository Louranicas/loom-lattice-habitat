//! `Priority` — the shared attention-level type (T3.3).
//!
//! [`Priority`] is a total-ordered attention level, `Info < Notice < Warn <
//! Alarm`. It is the single source of truth every rollup, badge, and inbox
//! computation in [`super`] reads `Ord` from — [`super::rollup::rollup`]'s
//! "parent priority = MAX of children" law is defined entirely in terms of
//! this type's derived [`Ord`], so [`Priority`]'s declaration order (and
//! nothing else) is what "max" means across the whole attention surface.
//!
//! Frozen cross-fiber contract (`DESIGN_P3.md` §4): [`crate::reception`]
//! (T3.6) and [`crate::attention_budget`] (T3.7) both read this type;
//! changing its variant set or order is a breaking change to both.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A total-ordered attention level.
///
/// Ascending order (the derived [`Ord`] this crate's rollup law is defined
/// over): [`Self::Info`] < [`Self::Notice`] < [`Self::Warn`] < [`Self::Alarm`].
/// Serializes to a lowercase `snake_case` wire string (`"info"`, `"notice"`,
/// `"warn"`, `"alarm"`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Informational only; no action expected. The lowest priority level —
    /// [`super::rollup::rollup`] returns this for an empty child set.
    #[default]
    Info,
    /// Worth noticing; no urgency.
    Notice,
    /// Needs attention soon.
    Warn,
    /// Needs attention now; the highest priority level.
    Alarm,
}

impl Priority {
    /// The full ordered set of priority levels, ascending
    /// (`[Info, Notice, Warn, Alarm]`).
    pub const ALL: [Self; 4] = [Self::Info, Self::Notice, Self::Warn, Self::Alarm];

    /// Returns the canonical `snake_case` wire string for this priority.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warn => "warn",
            Self::Alarm => "alarm",
        }
    }

    /// Returns the lowest priority level ([`Self::Info`]) — the value
    /// [`super::rollup::rollup`] returns over an empty child set.
    #[must_use]
    pub const fn lowest() -> Self {
        Self::Info
    }

    /// Returns the highest priority level ([`Self::Alarm`]).
    #[must_use]
    pub const fn highest() -> Self {
        Self::Alarm
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::Priority;

    // ---- total order --------------------------------------------------

    #[test]
    fn info_is_less_than_notice() {
        assert!(Priority::Info < Priority::Notice);
    }

    #[test]
    fn notice_is_less_than_warn() {
        assert!(Priority::Notice < Priority::Warn);
    }

    #[test]
    fn warn_is_less_than_alarm() {
        assert!(Priority::Warn < Priority::Alarm);
    }

    #[test]
    fn info_is_less_than_alarm_transitively() {
        assert!(Priority::Info < Priority::Alarm);
    }

    #[test]
    fn ordering_is_reflexive_equal() {
        assert_eq!(Priority::Warn.cmp(&Priority::Warn), std::cmp::Ordering::Equal);
    }

    #[test]
    fn all_four_variants_are_pairwise_distinct() {
        let mut set: HashSet<Priority> = HashSet::new();
        for p in Priority::ALL {
            assert!(set.insert(p), "duplicate variant in ALL");
        }
        assert_eq!(set.len(), 4);
    }

    #[test]
    fn all_is_sorted_ascending() {
        let all = Priority::ALL;
        for window in all.windows(2) {
            assert!(window[0] < window[1]);
        }
    }

    #[test]
    fn max_of_all_variants_is_alarm() {
        let max = Priority::ALL.into_iter().max().expect("non-empty");
        assert_eq!(max, Priority::Alarm);
    }

    #[test]
    fn min_of_all_variants_is_info() {
        let min = Priority::ALL.into_iter().min().expect("non-empty");
        assert_eq!(min, Priority::Info);
    }

    // ---- lowest/highest -------------------------------------------------

    #[test]
    fn lowest_is_info() {
        assert_eq!(Priority::lowest(), Priority::Info);
    }

    #[test]
    fn highest_is_alarm() {
        assert_eq!(Priority::highest(), Priority::Alarm);
    }

    #[test]
    fn default_is_lowest() {
        assert_eq!(Priority::default(), Priority::lowest());
    }

    // ---- wire strings ----------------------------------------------------

    #[test]
    fn as_str_matches_snake_case_wire_strings() {
        assert_eq!(Priority::Info.as_str(), "info");
        assert_eq!(Priority::Notice.as_str(), "notice");
        assert_eq!(Priority::Warn.as_str(), "warn");
        assert_eq!(Priority::Alarm.as_str(), "alarm");
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(format!("{}", Priority::Warn), Priority::Warn.as_str());
    }

    // ---- serde -------------------------------------------------------------

    #[test]
    fn serde_json_uses_snake_case_wire_strings() {
        assert_eq!(serde_json::to_string(&Priority::Notice).expect("serialize"), "\"notice\"");
        assert_eq!(serde_json::to_string(&Priority::Alarm).expect("serialize"), "\"alarm\"");
    }

    #[test]
    fn serde_json_roundtrips_every_variant() {
        for p in Priority::ALL {
            let json = serde_json::to_string(&p).expect("serialize");
            let back: Priority = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, p);
        }
    }

    #[test]
    fn serde_json_rejects_unknown_variant() {
        let result: Result<Priority, _> = serde_json::from_str("\"critical\"");
        assert!(result.is_err());
    }

    #[test]
    fn serde_json_rejects_non_snake_case_variant_name() {
        // The Rust variant name itself ("Alarm") must not parse — only the
        // snake_case wire string ("alarm") is accepted.
        let result: Result<Priority, _> = serde_json::from_str("\"Alarm\"");
        assert!(result.is_err());
    }

    // ---- Copy/Clone/Hash usability -----------------------------------------

    #[test]
    fn priority_is_copy() {
        let p = Priority::Warn;
        let copy = p;
        assert_eq!(p, copy);
    }

    #[test]
    fn priority_is_hashable_for_set_membership() {
        let mut set: HashSet<Priority> = HashSet::new();
        set.insert(Priority::Warn);
        set.insert(Priority::Warn);
        set.insert(Priority::Alarm);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn sort_orders_ascending_by_derived_ord() {
        let mut shuffled = vec![Priority::Alarm, Priority::Info, Priority::Warn, Priority::Notice];
        shuffled.sort();
        assert_eq!(shuffled, Priority::ALL.to_vec());
    }
}
