//! Keyboard-fallback drill/navigation math (spike truth (b), sealed
//! `934304a`: "Plugin-initiated focus/tab-switch **NOT honored** by the
//! substrate ... downgrade AUTHORIZED"; `DESIGN_P1.md` §4: "ALL
//! navigator/glass drill actions use the keyboard-fallback grammar").
//!
//! # Structural enforcement
//!
//! Every function in this module returns plain data — a [`DrillHint`], a
//! chord `String`, a [`DrillTarget`] reference — never a host action. There
//! is no function anywhere in this crate that could call a host
//! `switch_tab_to`/`focus_*` action even if a caller wanted it to: the
//! *type* of "drill" here is "render this chord", full stop. That is what
//! it means for this crate to honor spike truth (b) structurally rather
//! than by runtime discipline alone (the same technique
//! [`crate::sections::AttentionClass`]'s missing "green" gives
//! `ll-glass`'s `Color`).

use std::fmt;

use crate::chips::{filter_looms, FilterChip};
use crate::sections::{BayPosition, BayRow, BaysSection, LoomRow, LoomsSection};

/// One of a bay's four deterministic work-area slots plus the Glass rail
/// (`NAVIGATION_CONTROL.md` §1: `Bay (tab) -> Slot (left|topright|botright|glass)`;
/// `Alt+g` then `l/t/b/g`, `NAVIGATION_CONTROL.md` §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Slot {
    /// The left work-area pane (loom seat).
    Left,
    /// The top-right monitor pane.
    TopRight,
    /// The bottom-right shell/test pane.
    BotRight,
    /// The Glass rail.
    Glass,
}

impl Slot {
    /// Returns this slot's `Alt+g` sub-chord letter.
    #[must_use]
    pub fn letter(self) -> char {
        match self {
            Self::Left => 'l',
            Self::TopRight => 't',
            Self::BotRight => 'b',
            Self::Glass => 'g',
        }
    }

    /// Parses a slot letter (`l`/`t`/`b`/`g`) back into a [`Slot`].
    #[must_use]
    pub fn parse_letter(letter: char) -> Option<Self> {
        match letter {
            'l' => Some(Self::Left),
            't' => Some(Self::TopRight),
            'b' => Some(Self::BotRight),
            'g' => Some(Self::Glass),
            _ => None,
        }
    }
}

/// A rendered keyboard-fallback hint: the raw host chord plus the fully
/// composed, display-ready hint text a Sidebar/Glass row shows in place of
/// ever performing a focus/tab-switch action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillHint {
    /// The raw host keybind chord (e.g. `"Alt+4"`).
    pub chord: String,
    /// The fully composed, display-ready hint (e.g. `"→ Alt+4"`).
    pub rendered: String,
}

impl DrillHint {
    fn new(chord: impl Into<String>) -> Self {
        let chord = chord.into();
        let rendered = format!("→ {chord}");
        Self { chord, rendered }
    }
}

/// Returns the fixed `Alt+N` chord for a bay position (`DESIGN_P1.md` §4:
/// bays 1-9 use `Alt+1`..`Alt+9`; bay 10 uses `Alt+0`; bay 11 uses `Alt+-`).
#[must_use]
pub fn bay_chord(position: BayPosition) -> String {
    let n = position.get();
    if n <= 9 {
        format!("Alt+{n}")
    } else if n == 10 {
        "Alt+0".to_owned()
    } else {
        "Alt+-".to_owned()
    }
}

/// Renders the drill hint for jumping directly to `position`'s bay.
#[must_use]
pub fn drill_to_bay(position: BayPosition) -> DrillHint {
    DrillHint::new(bay_chord(position))
}

/// Renders the drill hint for jumping to `position`'s bay and then to
/// `slot` within it (e.g. `"→ Alt+4 [Alt+g t]"`,
/// `NAVIGATION_CONTROL.md` §2).
#[must_use]
pub fn drill_to_slot(position: BayPosition, slot: Slot) -> DrillHint {
    let chord = format!("{} [Alt+g {}]", bay_chord(position), slot.letter());
    DrillHint::new(chord)
}

/// The last-bay toggle chord (`` Alt+` ``, `DESIGN_P1.md` §4 /
/// `NAVIGATION_CONTROL.md` §2: "the missing-tmux-feature").
pub const LAST_BAY_TOGGLE_CHORD: &str = "Alt+`";

/// Returns the last-bay-toggle drill hint.
#[must_use]
pub fn last_bay_toggle_hint() -> DrillHint {
    DrillHint::new(LAST_BAY_TOGGLE_CHORD)
}

/// The Command Palette chord (`DESIGN_P1.md` §4).
pub const PALETTE_CHORD: &str = "Alt+Space";

/// Returns the Command Palette's footer hint text (`DESIGN_P1.md` §4:
/// `"⌥Space palette"` footer hint).
#[must_use]
pub fn palette_footer_hint() -> &'static str {
    "⌥Space palette"
}

/// The Sidebar collapse/expand chord — a **host** keybind; the plugin never
/// self-moves (`DESIGN_P1.md` §4: `"Alt+b (HOST keybind — plugin never
/// self-moves)"`).
pub const SIDEBAR_COLLAPSE_CHORD: &str = "Alt+b";

/// A second-key row action reserved by the Sidebar's row grammar
/// (`DESIGN_P1.md` §4: `r` read, `s` send, `R` reseat, `a` ack). At P1
/// every variant is a **disabled stub** — the engine backing these actions
/// lands P2/P3 — so [`RowAction::is_enabled_at_p1`] always returns
/// `false`; no function in this module (or crate) can dispatch one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RowAction {
    /// Read the target loom's last output.
    Read,
    /// Send input to the target loom.
    Send,
    /// Re-seat the target loom onto a different actuator.
    Reseat,
    /// Acknowledge the target loom's attention state.
    Ack,
}

impl RowAction {
    /// All four reserved row-action keys, in `r/s/R/a` spec order.
    pub const ALL: [RowAction; 4] = [Self::Read, Self::Send, Self::Reseat, Self::Ack];

    /// Returns this action's second-key keybind.
    #[must_use]
    pub fn key(self) -> char {
        match self {
            Self::Read => 'r',
            Self::Send => 's',
            Self::Reseat => 'R',
            Self::Ack => 'a',
        }
    }

    /// Parses a second-key press into a [`RowAction`], or `None` if `key`
    /// is not one of the reserved row-action keys.
    #[must_use]
    pub fn parse_key(key: char) -> Option<Self> {
        match key {
            'r' => Some(Self::Read),
            's' => Some(Self::Send),
            'R' => Some(Self::Reseat),
            'a' => Some(Self::Ack),
            _ => None,
        }
    }

    /// Returns this action's display label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Send => "send",
            Self::Reseat => "reseat",
            Self::Ack => "ack",
        }
    }

    /// Whether this action is enabled at P1. Always `false` — the engine
    /// backing these actions lands P2/P3 (`DESIGN_P1.md` §4: "P1 renders as
    /// disabled stubs (engine lands P2/P3)").
    #[must_use]
    pub fn is_enabled_at_p1(self) -> bool {
        match self {
            Self::Read | Self::Send | Self::Reseat | Self::Ack => false,
        }
    }
}

/// One target the Sidebar's row cursor can currently be pointing at: a BAYS
/// row or a (possibly filtered) LOOMS row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrillTarget<'a> {
    /// The cursor targets a bay row.
    Bay(&'a BayRow),
    /// The cursor targets a loom-seat row.
    Loom(&'a LoomRow),
}

impl DrillTarget<'_> {
    /// Renders this target's keyboard-fallback drill hint (`DESIGN_P1.md`
    /// §4: "Navigator drill (row Enter/click) | renders the target's bay
    /// chord ... — never emits a switch action"). Returns `None` for a
    /// loom row with no known [`LoomRow::bay_position`] (an unseated seat
    /// has no bay to drill to yet).
    #[must_use]
    pub fn hint(&self) -> Option<DrillHint> {
        match self {
            Self::Bay(row) => Some(drill_to_bay(row.position)),
            Self::Loom(row) => row.bay_position.map(drill_to_bay),
        }
    }

    /// Returns `true` if this target's own attention class is
    /// attention-bearing (used to decide whether a drill hint should render
    /// emphasized, e.g. amber, per `DESIGN_P1.md` §4: "inline, amber if
    /// attention-bearing").
    #[must_use]
    pub fn is_attention_bearing(&self) -> bool {
        match self {
            Self::Bay(row) => row.rollup.is_attention_bearing(),
            Self::Loom(row) => row.state.is_attention_bearing(),
        }
    }
}

/// Returns the total number of cursor-addressable rows: every BAYS row
/// (unfiltered — filter chips apply only to the LOOMS section, per
/// `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7) plus every LOOMS row
/// `chip` currently admits.
#[must_use]
pub fn total_row_count(bays: &BaysSection, looms: &LoomsSection, chip: FilterChip) -> usize {
    bays.rows.len() + filter_looms(looms, chip).len()
}

/// Clamps `cursor` into `[0, total.saturating_sub(1)]`. A `total` of zero
/// always clamps to `0` — an empty rail has nothing to select, but the
/// cursor value itself never underflows.
#[must_use]
pub fn clamp_cursor(cursor: usize, total: usize) -> usize {
    if total == 0 {
        0
    } else {
        cursor.min(total - 1)
    }
}

/// Resolves `cursor` into the [`DrillTarget`] it currently points at: BAYS
/// rows first (in their stored order), then the `chip`-filtered LOOMS rows.
/// Returns `None` if `cursor` is out of range for the combined row count
/// (callers normally pre-clamp via [`clamp_cursor`], but this function is
/// itself total and never panics on an out-of-range value).
#[must_use]
pub fn resolve_drill_target<'a>(
    bays: &'a BaysSection,
    looms: &'a LoomsSection,
    chip: FilterChip,
    cursor: usize,
) -> Option<DrillTarget<'a>> {
    if cursor < bays.rows.len() {
        return bays.rows.get(cursor).map(DrillTarget::Bay);
    }
    let loom_index = cursor - bays.rows.len();
    filter_looms(looms, chip).into_iter().nth(loom_index).map(DrillTarget::Loom)
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Left => "left",
            Self::TopRight => "topright",
            Self::BotRight => "botright",
            Self::Glass => "glass",
        })
    }
}

#[cfg(test)]
mod sidebar_tests {
    use super::{
        bay_chord, clamp_cursor, drill_to_bay, drill_to_slot, last_bay_toggle_hint,
        palette_footer_hint, resolve_drill_target, total_row_count, DrillTarget, RowAction, Slot,
        LAST_BAY_TOGGLE_CHORD, PALETTE_CHORD, SIDEBAR_COLLAPSE_CHORD,
    };
    use crate::chips::FilterChip;
    use crate::sections::{AttentionClass, AttentionCounts, BayPosition, BayRow, BaysSection, LoomRow, LoomsSection};
    use ll_core::{BayId, LoomId};

    fn pos(n: u8) -> BayPosition {
        BayPosition::new(n).expect("valid position fixture")
    }

    fn bay_row(name: &str, position: u8) -> BayRow {
        BayRow::new(
            BayId::new(name).expect("valid bay id fixture"),
            pos(position),
            name,
            AttentionClass::Idle,
            "ctx",
            AttentionCounts::default(),
            false,
        )
    }

    fn loom_row(name: &str, state: AttentionClass, bay_position: Option<u8>) -> LoomRow {
        LoomRow::new(
            LoomId::new(name).expect("valid loom id fixture"),
            name,
            state,
            "claude",
            bay_position.map(pos),
        )
    }

    // ---- chords ----

    #[test]
    fn bay_chord_bays_one_through_nine_use_alt_n() {
        for n in 1..=9u8 {
            assert_eq!(bay_chord(pos(n)), format!("Alt+{n}"));
        }
    }

    #[test]
    fn bay_chord_bay_ten_is_alt_zero() {
        assert_eq!(bay_chord(pos(10)), "Alt+0");
    }

    #[test]
    fn bay_chord_bay_eleven_is_alt_minus() {
        assert_eq!(bay_chord(pos(11)), "Alt+-");
    }

    #[test]
    fn drill_to_bay_renders_the_arrow_prefixed_chord() {
        let hint = drill_to_bay(pos(4));
        assert_eq!(hint.chord, "Alt+4");
        assert_eq!(hint.rendered, "→ Alt+4");
    }

    #[test]
    fn drill_to_slot_composes_bay_and_slot_sub_chord() {
        let hint = drill_to_slot(pos(4), Slot::TopRight);
        assert_eq!(hint.chord, "Alt+4 [Alt+g t]");
        assert_eq!(hint.rendered, "→ Alt+4 [Alt+g t]");
    }

    #[test]
    fn slot_letters_are_pairwise_distinct() {
        let letters = [Slot::Left.letter(), Slot::TopRight.letter(), Slot::BotRight.letter(), Slot::Glass.letter()];
        let unique: std::collections::HashSet<_> = letters.iter().copied().collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn slot_parse_letter_round_trips_every_slot() {
        for slot in [Slot::Left, Slot::TopRight, Slot::BotRight, Slot::Glass] {
            assert_eq!(Slot::parse_letter(slot.letter()), Some(slot));
        }
    }

    #[test]
    fn slot_parse_letter_rejects_unknown_letter() {
        assert_eq!(Slot::parse_letter('x'), None);
    }

    #[test]
    fn slot_display_matches_lowercase_name() {
        assert_eq!(Slot::TopRight.to_string(), "topright");
    }

    #[test]
    fn last_bay_toggle_hint_uses_the_fixed_chord() {
        let hint = last_bay_toggle_hint();
        assert_eq!(hint.chord, LAST_BAY_TOGGLE_CHORD);
        assert_eq!(hint.rendered, "→ Alt+`");
    }

    #[test]
    fn palette_chord_and_footer_hint_are_fixed_constants() {
        assert_eq!(PALETTE_CHORD, "Alt+Space");
        assert_eq!(palette_footer_hint(), "⌥Space palette");
    }

    #[test]
    fn sidebar_collapse_chord_is_alt_b() {
        assert_eq!(SIDEBAR_COLLAPSE_CHORD, "Alt+b");
    }

    // ---- RowAction ----

    #[test]
    fn row_action_keys_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for action in RowAction::ALL {
            assert!(seen.insert(action.key()));
        }
        assert_eq!(seen.len(), 4);
    }

    #[test]
    fn row_action_parse_key_round_trips_every_action() {
        for action in RowAction::ALL {
            assert_eq!(RowAction::parse_key(action.key()), Some(action));
        }
    }

    #[test]
    fn row_action_parse_key_rejects_unreserved_key() {
        assert_eq!(RowAction::parse_key('x'), None);
    }

    #[test]
    fn row_action_r_s_reseat_ack_match_the_spec_letters() {
        assert_eq!(RowAction::Read.key(), 'r');
        assert_eq!(RowAction::Send.key(), 's');
        assert_eq!(RowAction::Reseat.key(), 'R');
        assert_eq!(RowAction::Ack.key(), 'a');
    }

    #[test]
    fn every_row_action_is_disabled_at_p1() {
        for action in RowAction::ALL {
            assert!(!action.is_enabled_at_p1());
        }
    }

    #[test]
    fn row_action_labels_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for action in RowAction::ALL {
            assert!(seen.insert(action.label()));
        }
        assert_eq!(seen.len(), 4);
    }

    // ---- cursor math ----

    #[test]
    fn clamp_cursor_passes_through_an_in_range_value() {
        assert_eq!(clamp_cursor(2, 5), 2);
    }

    #[test]
    fn clamp_cursor_caps_an_over_range_value_at_the_last_index() {
        assert_eq!(clamp_cursor(99, 5), 4);
    }

    #[test]
    fn clamp_cursor_on_zero_total_is_always_zero() {
        assert_eq!(clamp_cursor(0, 0), 0);
        assert_eq!(clamp_cursor(50, 0), 0);
    }

    #[test]
    fn clamp_cursor_at_exact_last_index_is_unchanged() {
        assert_eq!(clamp_cursor(4, 5), 4);
    }

    // ---- resolve_drill_target / total_row_count ----

    #[test]
    fn total_row_count_sums_unfiltered_bays_and_filtered_looms() {
        let bays = BaysSection::new(vec![bay_row("a", 1), bay_row("b", 2)]);
        let looms = LoomsSection::new(vec![
            loom_row("x", AttentionClass::Blocked, Some(1)),
            loom_row("y", AttentionClass::Working, Some(2)),
        ]);
        assert_eq!(total_row_count(&bays, &looms, FilterChip::All), 4);
        assert_eq!(total_row_count(&bays, &looms, FilterChip::Blocked), 3);
    }

    #[test]
    fn resolve_drill_target_first_indices_are_bays_in_order() {
        let bays = BaysSection::new(vec![bay_row("a", 1), bay_row("b", 2)]);
        let looms = LoomsSection::default();
        let first = resolve_drill_target(&bays, &looms, FilterChip::All, 0).expect("present");
        let second = resolve_drill_target(&bays, &looms, FilterChip::All, 1).expect("present");
        assert!(matches!(first, DrillTarget::Bay(row) if row.name == "a"));
        assert!(matches!(second, DrillTarget::Bay(row) if row.name == "b"));
    }

    #[test]
    fn resolve_drill_target_after_bays_indexes_into_filtered_looms() {
        let bays = BaysSection::new(vec![bay_row("a", 1)]);
        let looms = LoomsSection::new(vec![
            loom_row("x", AttentionClass::Blocked, Some(1)),
            loom_row("y", AttentionClass::Working, Some(1)),
        ]);
        let target = resolve_drill_target(&bays, &looms, FilterChip::All, 1).expect("present");
        assert!(matches!(target, DrillTarget::Loom(row) if row.name == "x"));
    }

    #[test]
    fn resolve_drill_target_respects_the_active_filter() {
        let bays = BaysSection::default();
        let looms = LoomsSection::new(vec![
            loom_row("x", AttentionClass::Blocked, Some(1)),
            loom_row("y", AttentionClass::Working, Some(1)),
        ]);
        // With the Working filter active, index 0 must land on "y", not "x".
        let target = resolve_drill_target(&bays, &looms, FilterChip::Working, 0).expect("present");
        assert!(matches!(target, DrillTarget::Loom(row) if row.name == "y"));
    }

    #[test]
    fn resolve_drill_target_out_of_range_returns_none() {
        let bays = BaysSection::new(vec![bay_row("a", 1)]);
        let looms = LoomsSection::default();
        assert!(resolve_drill_target(&bays, &looms, FilterChip::All, 5).is_none());
    }

    #[test]
    fn resolve_drill_target_on_empty_sections_returns_none() {
        let bays = BaysSection::default();
        let looms = LoomsSection::default();
        assert!(resolve_drill_target(&bays, &looms, FilterChip::All, 0).is_none());
    }

    // ---- DrillTarget::hint / is_attention_bearing ----

    #[test]
    fn bay_target_hint_uses_the_bay_position_chord() {
        let row = bay_row("a", 6);
        let target = DrillTarget::Bay(&row);
        assert_eq!(target.hint().expect("present").chord, "Alt+6");
    }

    #[test]
    fn loom_target_hint_uses_its_seated_bay_position() {
        let row = loom_row("x", AttentionClass::Blocked, Some(3));
        let target = DrillTarget::Loom(&row);
        assert_eq!(target.hint().expect("present").chord, "Alt+3");
    }

    #[test]
    fn unseated_loom_target_hint_is_none() {
        let row = loom_row("x", AttentionClass::Unknown, None);
        let target = DrillTarget::Loom(&row);
        assert!(target.hint().is_none());
    }

    #[test]
    fn drill_target_never_offers_a_switch_action_only_data() {
        // Structural property: a DrillHint carries only Strings -- there is
        // no action/callback field anywhere on this type to invoke.
        let row = bay_row("a", 1);
        let target = DrillTarget::Bay(&row);
        let hint = target.hint().expect("present");
        assert!(!hint.chord.is_empty());
        assert!(hint.rendered.starts_with('→'));
    }

    #[test]
    fn bay_target_is_attention_bearing_reflects_its_rollup() {
        let mut row = bay_row("a", 1);
        row.rollup = AttentionClass::NeedsHuman;
        let target = DrillTarget::Bay(&row);
        assert!(target.is_attention_bearing());
    }

    #[test]
    fn loom_target_is_attention_bearing_reflects_its_state() {
        let row = loom_row("x", AttentionClass::Working, Some(1));
        let target = DrillTarget::Loom(&row);
        assert!(!target.is_attention_bearing());
    }
}
