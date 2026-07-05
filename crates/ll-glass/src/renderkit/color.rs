//! The lattice's fixed six-color render grammar
//! (`DESIGN_P1.md` T1.2: "fixed color grammar dim-white/cyan/amber/red/
//! violet/grey"). ISA-18.2 management-by-exception paints the healthy
//! state as **quiet-dark** — [`Color`] has no green variant at all, so
//! "stale never renders green" is a property of the type, not a runtime
//! check that could be forgotten.

use serde::{Deserialize, Serialize};

use crate::contract::AlarmPriority;

/// ANSI reset sequence appended after every [`Color::paint`] call.
const ANSI_RESET: &str = "\x1b[0m";

/// The lattice's fixed render-color grammar. There are exactly six members;
/// there is deliberately no "green"/"ok" member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Color {
    /// Baseline / healthy / quiet-dark — the ISA-18.2 "no color for
    /// normal" state. This is what a healthy fixture renders in.
    DimWhite,
    /// Informational, benign activity (e.g. a `Low`-priority alarm, or an
    /// "aging but not yet stale" data point).
    Cyan,
    /// Caution / medium-priority attention.
    Amber,
    /// Critical or high-priority attention.
    Red,
    /// Special-class attention: arming-key states, campaign/lease markers
    /// (§1 registry: "arming-key states (violet)").
    Violet,
    /// Degraded or stale — the data cannot be trusted right now, but this
    /// is explicitly NOT an alarm color.
    Grey,
}

impl Color {
    /// Returns the canonical lowercase-with-underscores wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DimWhite => "dim_white",
            Self::Cyan => "cyan",
            Self::Amber => "amber",
            Self::Red => "red",
            Self::Violet => "violet",
            Self::Grey => "grey",
        }
    }

    /// Returns the ANSI foreground escape sequence for this color, for
    /// terminals that render `ll-glass` output directly (e.g. a plain
    /// pane, ahead of a richer zellij-tile UI landing later).
    #[must_use]
    pub fn ansi_fg(self) -> &'static str {
        match self {
            Self::DimWhite => "\x1b[2;37m",
            Self::Cyan => "\x1b[36m",
            Self::Amber => "\x1b[33m",
            Self::Red => "\x1b[31m",
            Self::Violet => "\x1b[35m",
            Self::Grey => "\x1b[90m",
        }
    }

    /// Wraps `text` in this color's ANSI escape sequence, followed by a
    /// reset.
    #[must_use]
    pub fn paint(self, text: &str) -> String {
        format!("{}{text}{ANSI_RESET}", self.ansi_fg())
    }

    /// Maps an [`AlarmPriority`] to the color grammar. `Critical`/`High`
    /// both paint `Red` (ISA-18.2 groups both as demanding action); `Medium`
    /// paints `Amber`; `Low` paints `Cyan`; `Journal` (non-actionable,
    /// diagnostic) paints `DimWhite` (quiet).
    #[must_use]
    pub fn from_alarm_priority(priority: AlarmPriority) -> Self {
        match priority {
            AlarmPriority::Critical | AlarmPriority::High => Self::Red,
            AlarmPriority::Medium => Self::Amber,
            AlarmPriority::Low => Self::Cyan,
            AlarmPriority::Journal => Self::DimWhite,
        }
    }

    /// Returns `true` for the alarm-bearing colors (`Amber`, `Red`,
    /// `Violet`) — the colors that mean "look here", as opposed to the
    /// quiescent/informational/uncertain colors (`DimWhite`, `Cyan`,
    /// `Grey`).
    #[must_use]
    pub fn is_attention_bearing(self) -> bool {
        matches!(self, Self::Amber | Self::Red | Self::Violet)
    }
}

impl std::fmt::Display for Color {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::Color;
    use crate::contract::AlarmPriority;

    const ALL: [Color; 6] = [
        Color::DimWhite,
        Color::Cyan,
        Color::Amber,
        Color::Red,
        Color::Violet,
        Color::Grey,
    ];

    #[test]
    fn there_are_exactly_six_colors_and_none_is_green() {
        assert_eq!(ALL.len(), 6);
        for color in ALL {
            assert!(!color.as_str().contains("green"));
        }
    }

    #[test]
    fn as_str_values_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for color in ALL {
            assert!(seen.insert(color.as_str()), "duplicate as_str for {color}");
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(Color::Amber.to_string(), "amber");
    }

    #[test]
    fn paint_wraps_text_with_ansi_and_reset() {
        let painted = Color::Red.paint("ALERT");
        assert!(painted.starts_with("\x1b["));
        assert!(painted.ends_with("\x1b[0m"));
        assert!(painted.contains("ALERT"));
    }

    #[test]
    fn each_color_has_a_distinct_ansi_code() {
        let mut seen = std::collections::HashSet::new();
        for color in ALL {
            assert!(seen.insert(color.ansi_fg()));
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn from_alarm_priority_critical_and_high_both_map_red() {
        assert_eq!(Color::from_alarm_priority(AlarmPriority::Critical), Color::Red);
        assert_eq!(Color::from_alarm_priority(AlarmPriority::High), Color::Red);
    }

    #[test]
    fn from_alarm_priority_medium_maps_amber() {
        assert_eq!(Color::from_alarm_priority(AlarmPriority::Medium), Color::Amber);
    }

    #[test]
    fn from_alarm_priority_low_maps_cyan() {
        assert_eq!(Color::from_alarm_priority(AlarmPriority::Low), Color::Cyan);
    }

    #[test]
    fn from_alarm_priority_journal_maps_dim_white_quiet() {
        assert_eq!(Color::from_alarm_priority(AlarmPriority::Journal), Color::DimWhite);
    }

    #[test]
    fn is_attention_bearing_true_only_for_amber_red_violet() {
        assert!(!Color::DimWhite.is_attention_bearing());
        assert!(!Color::Cyan.is_attention_bearing());
        assert!(Color::Amber.is_attention_bearing());
        assert!(Color::Red.is_attention_bearing());
        assert!(Color::Violet.is_attention_bearing());
        assert!(!Color::Grey.is_attention_bearing());
    }

    #[test]
    fn json_round_trips_every_color() {
        for color in ALL {
            let json = serde_json::to_string(&color).expect("serialize");
            let back: Color = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, color);
        }
    }

    #[test]
    fn json_wire_names_are_snake_case() {
        let json = serde_json::to_string(&Color::DimWhite).expect("serialize");
        assert_eq!(json, "\"dim_white\"");
    }

    #[test]
    fn colors_are_hashable_for_set_membership() {
        let mut set = std::collections::HashSet::new();
        set.insert(Color::Red);
        set.insert(Color::Red);
        set.insert(Color::Amber);
        assert_eq!(set.len(), 2);
    }
}
