//! The Lattice Sidebar's two rail sections — BAYS and LOOMS
//! (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7, `DESIGN_P1.md` T1.6):
//! the aggregate-attention rollup law, per-row attention classes, and the
//! pure data model both the WASM plugin (`lattice-navigator`) and the wire
//! decoder ([`crate::topic`]) build on.
//!
//! # Boundary law
//!
//! Like `ll-glass`, this crate owns **no state** and performs **no IO** —
//! every type here is plain in-memory data and every function is a pure
//! transform. Per the crate-DAG law (`DESIGN_P0.md` §1: "`ll-glass`/
//! `ll-navigator` depend at most on `ll-core`/`ll-protocol`") this module
//! cannot reuse `ll-glass`'s `Color`/`Staleness` types, so the Sidebar rail
//! renders through its own six-glyph attention vocabulary instead of a
//! color grammar — a deliberate, documented ARCHITECT decision (see
//! [`AttentionClass`]), the same kind of open naming choice
//! `DESIGN_P1.md` §7 flags for its own leeway items.

use std::fmt;

use ll_core::{BayId, LoomId};

/// The Sidebar's fixed six-glyph attention vocabulary — used identically by
/// the BAYS section's aggregate-attention dot and the LOOMS section's
/// per-seat state glyph (`glyph name state·actuator`,
/// `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7).
///
/// # Rollup priority (ARCHITECT decision, property-tested in
/// [`sidebar_tests`])
///
/// [`rollup`] resolves a bay's aggregate dot as the *highest-priority*
/// member class, via [`AttentionClass::priority`]. The chosen ordering,
/// most to least urgent, is: [`Blocked`](AttentionClass::Blocked) >
/// [`NeedsHuman`](AttentionClass::NeedsHuman) >
/// [`Unknown`](AttentionClass::Unknown) >
/// [`DoneUnseen`](AttentionClass::DoneUnseen) >
/// [`Working`](AttentionClass::Working) > [`Idle`](AttentionClass::Idle).
/// `Unknown` outranks `DoneUnseen` deliberately: an undecodable/unrecognized
/// state is treated as *more* concerning than a known, merely-unreviewed
/// backlog item, but still less urgent than an established, actionable
/// problem (`Blocked`/`NeedsHuman`). This ordering is total and the six
/// priorities are pairwise distinct, so [`rollup`] never has to break a tie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttentionClass {
    /// `⛔` — blocked; cannot proceed without intervention.
    Blocked,
    /// `✋` — needs a human decision.
    NeedsHuman,
    /// `◐` — finished but not yet reviewed ("done-unseen").
    DoneUnseen,
    /// `▶` — actively working; normal, no action needed.
    Working,
    /// `✓` — idle; normal, nothing to do.
    Idle,
    /// `?` — state could not be determined or was not recognized.
    Unknown,
}

impl AttentionClass {
    /// All six variants, in an arbitrary (non-priority) enumeration order —
    /// used by exhaustive property tests and by callers that want to list
    /// every class (e.g. a legend).
    pub const ALL: [AttentionClass; 6] = [
        Self::Blocked,
        Self::NeedsHuman,
        Self::DoneUnseen,
        Self::Working,
        Self::Idle,
        Self::Unknown,
    ];

    /// Returns the Sidebar glyph for this class.
    #[must_use]
    pub fn glyph(self) -> &'static str {
        match self {
            Self::Blocked => "⛔",
            Self::NeedsHuman => "✋",
            Self::DoneUnseen => "◐",
            Self::Working => "▶",
            Self::Idle => "✓",
            Self::Unknown => "?",
        }
    }

    /// Returns the canonical `snake_case` wire name (used by [`crate::topic`]
    /// to decode/encode this class over `lattice://navigator`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::NeedsHuman => "needs_human",
            Self::DoneUnseen => "done_unseen",
            Self::Working => "working",
            Self::Idle => "idle",
            Self::Unknown => "unknown",
        }
    }

    /// Returns the short display word used in the LOOMS section's
    /// `state·actuator` idiom (e.g. `"blocked·claude"`).
    ///
    /// [`DoneUnseen`](Self::DoneUnseen) renders as `"done"` (not
    /// `"done_unseen"`) to match the framework §7 mock's
    /// `"◐ qmp  done·codex"` row exactly; every other variant's display
    /// word equals its wire name.
    #[must_use]
    pub fn display_word(self) -> &'static str {
        match self {
            Self::DoneUnseen => "done",
            other => other.as_str(),
        }
    }

    /// Parses an [`AttentionClass`] from its wire string ([`Self::as_str`]
    /// values).
    ///
    /// # Errors
    ///
    /// Returns [`AttentionClassParseError`] if `raw` is not one of the six
    /// recognized wire names.
    pub fn parse(raw: &str) -> Result<Self, AttentionClassParseError> {
        match raw {
            "blocked" => Ok(Self::Blocked),
            "needs_human" => Ok(Self::NeedsHuman),
            "done_unseen" => Ok(Self::DoneUnseen),
            "working" => Ok(Self::Working),
            "idle" => Ok(Self::Idle),
            "unknown" => Ok(Self::Unknown),
            other => Err(AttentionClassParseError(other.to_owned())),
        }
    }

    /// Returns this class's rollup priority (higher = more urgent). See the
    /// type-level docs for the full ordering and its rationale. The six
    /// values are pairwise distinct.
    #[must_use]
    pub fn priority(&self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Working => 1,
            Self::DoneUnseen => 2,
            Self::Unknown => 3,
            Self::NeedsHuman => 4,
            Self::Blocked => 5,
        }
    }

    /// Returns `true` for the classes that mean "look here"
    /// ([`Blocked`](Self::Blocked), [`NeedsHuman`](Self::NeedsHuman),
    /// [`DoneUnseen`](Self::DoneUnseen), [`Unknown`](Self::Unknown)), as
    /// opposed to the two quiescent classes
    /// ([`Working`](Self::Working), [`Idle`](Self::Idle)) that a healthy,
    /// quiet-dark rail never flags.
    #[must_use]
    pub fn is_attention_bearing(self) -> bool {
        !matches!(self, Self::Working | Self::Idle)
    }
}

impl fmt::Display for AttentionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An unrecognized [`AttentionClass`] wire name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionClassParseError(pub String);

impl fmt::Display for AttentionClassParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unrecognized attention class wire name '{}'", self.0)
    }
}

impl std::error::Error for AttentionClassParseError {}

/// The rollup law (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7:
/// "aggregate-attention dot ... rollup law"; `DESIGN_P1.md` T1.6:
/// "aggregate-attention dot rollup law = max of member priorities"): a
/// bay's single aggregate class is the highest-[`AttentionClass::priority`]
/// class among its members.
///
/// An empty member list rolls up to [`AttentionClass::Idle`] — an empty bay
/// (no seats) has nothing to report and must render quiet-dark, never a
/// fabricated attention state.
#[must_use]
pub fn rollup(members: &[AttentionClass]) -> AttentionClass {
    members
        .iter()
        .copied()
        .max_by_key(AttentionClass::priority)
        .unwrap_or(AttentionClass::Idle)
}

/// Per-class counts within one bay (or across the whole lattice), used for
/// [`BayRow::attention_badge`] and quiet-dark classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AttentionCounts {
    /// Count of [`AttentionClass::Blocked`] members.
    pub blocked: usize,
    /// Count of [`AttentionClass::NeedsHuman`] members.
    pub needs_human: usize,
    /// Count of [`AttentionClass::DoneUnseen`] members.
    pub done_unseen: usize,
    /// Count of [`AttentionClass::Working`] members.
    pub working: usize,
    /// Count of [`AttentionClass::Idle`] members.
    pub idle: usize,
    /// Count of [`AttentionClass::Unknown`] members.
    pub unknown: usize,
}

impl AttentionCounts {
    /// Tallies `members` into per-class counts.
    #[must_use]
    pub fn from_members(members: &[AttentionClass]) -> Self {
        let mut counts = Self::default();
        for member in members {
            match member {
                AttentionClass::Blocked => counts.blocked += 1,
                AttentionClass::NeedsHuman => counts.needs_human += 1,
                AttentionClass::DoneUnseen => counts.done_unseen += 1,
                AttentionClass::Working => counts.working += 1,
                AttentionClass::Idle => counts.idle += 1,
                AttentionClass::Unknown => counts.unknown += 1,
            }
        }
        counts
    }

    /// Returns the count for one specific class.
    #[must_use]
    pub fn count_for(self, class: AttentionClass) -> usize {
        match class {
            AttentionClass::Blocked => self.blocked,
            AttentionClass::NeedsHuman => self.needs_human,
            AttentionClass::DoneUnseen => self.done_unseen,
            AttentionClass::Working => self.working,
            AttentionClass::Idle => self.idle,
            AttentionClass::Unknown => self.unknown,
        }
    }

    /// Returns the sum of every count.
    #[must_use]
    pub fn total(self) -> usize {
        self.blocked + self.needs_human + self.done_unseen + self.working + self.idle + self.unknown
    }

    /// Returns the sum of only the attention-bearing counts (blocked,
    /// needs-human, done-unseen, unknown) — [`Working`](AttentionClass::Working)
    /// and [`Idle`](AttentionClass::Idle) never count against quiet.
    #[must_use]
    pub fn attention_bearing_total(self) -> usize {
        self.blocked + self.needs_human + self.done_unseen + self.unknown
    }

    /// Returns `true` if no attention-bearing count is nonzero — the
    /// "healthy = quiet-dark" state.
    #[must_use]
    pub fn is_quiet(self) -> bool {
        self.attention_bearing_total() == 0
    }
}

/// A bay's fixed 1-based slot in the 11-bay gold topology (`Alt+1`..`Alt+9`,
/// `Alt+0` for 10, `` Alt+` `` is the *toggle*, not a bay — bay 11 uses
/// `Alt+-`). Distinct from [`ll_core::BayId`]: the id names *which* bay this
/// is, the position says *where* it sits for the keyboard-fallback grammar
/// (`DESIGN_P1.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BayPosition(u8);

impl BayPosition {
    /// The lowest valid bay position.
    pub const MIN: u8 = 1;
    /// The highest valid bay position (the gold-11 topology).
    pub const MAX: u8 = 11;

    /// Builds a [`BayPosition`], validating `raw` is within
    /// `[`[`Self::MIN`]`, `[`Self::MAX`]`]`.
    ///
    /// # Errors
    ///
    /// Returns [`BayPositionError`] if `raw` is `0` or greater than
    /// [`Self::MAX`].
    pub fn new(raw: u8) -> Result<Self, BayPositionError> {
        if (Self::MIN..=Self::MAX).contains(&raw) {
            Ok(Self(raw))
        } else {
            Err(BayPositionError { given: raw })
        }
    }

    /// Returns the raw 1-based position.
    #[must_use]
    pub fn get(self) -> u8 {
        self.0
    }
}

/// A bay position outside the valid `1..=11` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BayPositionError {
    /// The out-of-range value that was given.
    pub given: u8,
}

impl fmt::Display for BayPositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bay position must be within {}..={} (got {})",
            BayPosition::MIN,
            BayPosition::MAX,
            self.given
        )
    }
}

impl std::error::Error for BayPositionError {}

/// One row of the BAYS section: the 11 bays with aggregate-attention dot
/// (rollup law), name, context line, counts, and current-bay marker
/// (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BayRow {
    /// The bay's typed identifier.
    pub bay_id: BayId,
    /// The bay's fixed 1-based slot in the gold-11 topology.
    pub position: BayPosition,
    /// The bay's friendly display name (e.g. `"orchestrator"`).
    pub name: String,
    /// The rollup law's aggregate-attention class for this bay.
    pub rollup: AttentionClass,
    /// The bay's context line (workspaces: `repo · branch · dirty±ahead/behind`;
    /// fleets: task counts; others: purpose glyph) — opaque display text the
    /// daemon composes; this crate never inspects its content.
    pub context_line: String,
    /// Per-class member counts within this bay.
    pub counts: AttentionCounts,
    /// `true` if this is the bay the operator is currently attached to.
    pub is_current: bool,
}

impl BayRow {
    /// Builds a [`BayRow`].
    #[must_use]
    pub fn new(
        bay_id: BayId,
        position: BayPosition,
        name: impl Into<String>,
        rollup: AttentionClass,
        context_line: impl Into<String>,
        counts: AttentionCounts,
        is_current: bool,
    ) -> Self {
        Self {
            bay_id,
            position,
            name: name.into(),
            rollup,
            context_line: context_line.into(),
            counts,
            is_current,
        }
    }

    /// Returns the row's attention badge (e.g. `"⛔1"`), or `None` when the
    /// rollup is not attention-bearing ([`AttentionClass::Working`]/
    /// [`AttentionClass::Idle`]) or the matching count happens to be zero.
    #[must_use]
    pub fn attention_badge(&self) -> Option<String> {
        if !self.rollup.is_attention_bearing() {
            return None;
        }
        let count = self.counts.count_for(self.rollup);
        if count == 0 {
            None
        } else {
            Some(format!("{}{count}", self.rollup.glyph()))
        }
    }
}

/// The BAYS section: every bay in the lattice, in gold-11 order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BaysSection {
    /// The section's rows, in the order the daemon supplied them.
    pub rows: Vec<BayRow>,
}

impl BaysSection {
    /// Builds a [`BaysSection`] from `rows`.
    #[must_use]
    pub fn new(rows: Vec<BayRow>) -> Self {
        Self { rows }
    }

    /// Returns the section header text (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md`
    /// §7: "section headers carry counts").
    #[must_use]
    pub fn header_text(&self) -> String {
        format!("BAYS {}", self.rows.len())
    }

    /// Returns `true` if no row's rollup is attention-bearing — the
    /// "healthy = quiet-dark" state for the whole section.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.rows.iter().all(|row| !row.rollup.is_attention_bearing())
    }

    /// Returns the row marked [`BayRow::is_current`], if any (the first
    /// such row if more than one is marked — the wire producer is expected
    /// to mark at most one, but this accessor does not itself error on a
    /// malformed multi-current frame).
    #[must_use]
    pub fn current_bay(&self) -> Option<&BayRow> {
        self.rows.iter().find(|row| row.is_current)
    }

    /// Returns the row at `position`, if present.
    #[must_use]
    pub fn find_by_position(&self, position: BayPosition) -> Option<&BayRow> {
        self.rows.iter().find(|row| row.position == position)
    }
}

/// One row of the LOOMS section: every seat lattice-wide as
/// `glyph name state·actuator` (`CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md`
/// §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoomRow {
    /// The loom seat's typed identifier.
    pub loom_id: LoomId,
    /// The seat's friendly display name.
    pub name: String,
    /// The seat's current attention class.
    pub state: AttentionClass,
    /// The seat's actuator name (e.g. `"claude"`, `"codex"`, `"opencode"` —
    /// the Herdr `working·claude` idiom, kept verbatim).
    pub actuator: String,
    /// The bay this seat is currently seated in, if any — needed to resolve
    /// this row's keyboard-fallback drill chord ([`crate::drill`]); `None`
    /// for a lattice-wide seat that is not currently seated in any bay.
    pub bay_position: Option<BayPosition>,
}

impl LoomRow {
    /// Builds a [`LoomRow`].
    #[must_use]
    pub fn new(
        loom_id: LoomId,
        name: impl Into<String>,
        state: AttentionClass,
        actuator: impl Into<String>,
        bay_position: Option<BayPosition>,
    ) -> Self {
        Self {
            loom_id,
            name: name.into(),
            state,
            actuator: actuator.into(),
            bay_position,
        }
    }

    /// Renders this row's `glyph name  state·actuator` display line, per
    /// the framework §7 mock (e.g. `"⛔ llm-proxy  blocked·claude"`).
    #[must_use]
    pub fn display_line(&self) -> String {
        format!(
            "{} {}  {}·{}",
            self.state.glyph(),
            self.name,
            self.state.display_word(),
            self.actuator
        )
    }
}

/// The LOOMS section: every seat lattice-wide.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoomsSection {
    /// The section's rows, in the order the daemon supplied them.
    pub rows: Vec<LoomRow>,
}

impl LoomsSection {
    /// Builds a [`LoomsSection`] from `rows`.
    #[must_use]
    pub fn new(rows: Vec<LoomRow>) -> Self {
        Self { rows }
    }

    /// Returns the section header text (counts, per framework §7).
    #[must_use]
    pub fn header_text(&self) -> String {
        format!("LOOMS {}", self.rows.len())
    }

    /// Returns `true` if no row's state is attention-bearing.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.rows.iter().all(|row| !row.state.is_attention_bearing())
    }
}

#[cfg(test)]
mod sidebar_tests {
    use super::{
        rollup, AttentionClass, AttentionClassParseError, AttentionCounts, BayPosition,
        BayPositionError, BayRow, BaysSection, LoomRow, LoomsSection,
    };
    use ll_core::{BayId, LoomId};

    fn bay_id(raw: &str) -> BayId {
        BayId::new(raw).expect("valid bay id fixture")
    }

    fn loom_id(raw: &str) -> LoomId {
        LoomId::new(raw).expect("valid loom id fixture")
    }

    fn pos(n: u8) -> BayPosition {
        BayPosition::new(n).expect("valid bay position fixture")
    }

    // ---- AttentionClass ----

    #[test]
    fn all_six_glyphs_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for class in AttentionClass::ALL {
            assert!(seen.insert(class.glyph()), "duplicate glyph for {class:?}");
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn all_six_wire_names_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for class in AttentionClass::ALL {
            assert!(seen.insert(class.as_str()));
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn all_six_priorities_are_pairwise_distinct() {
        let mut seen = std::collections::HashSet::new();
        for class in AttentionClass::ALL {
            assert!(seen.insert(class.priority()), "duplicate priority for {class:?}");
        }
        assert_eq!(seen.len(), 6);
    }

    #[test]
    fn parse_round_trips_every_wire_name() {
        for class in AttentionClass::ALL {
            let parsed = AttentionClass::parse(class.as_str()).expect("valid");
            assert_eq!(parsed, class);
        }
    }

    #[test]
    fn parse_rejects_unknown_name() {
        let err = AttentionClass::parse("sparkly").expect_err("must fail");
        assert_eq!(err, AttentionClassParseError("sparkly".to_owned()));
    }

    #[test]
    fn parse_error_display_names_the_offending_value() {
        let err = AttentionClass::parse("bogus").expect_err("must fail");
        assert!(err.to_string().contains("bogus"));
    }

    #[test]
    fn display_matches_as_str() {
        assert_eq!(AttentionClass::Blocked.to_string(), "blocked");
    }

    #[test]
    fn done_unseen_display_word_is_done_not_done_unseen() {
        assert_eq!(AttentionClass::DoneUnseen.display_word(), "done");
        assert_eq!(AttentionClass::DoneUnseen.as_str(), "done_unseen");
    }

    #[test]
    fn other_display_words_equal_their_wire_names() {
        assert_eq!(AttentionClass::Blocked.display_word(), "blocked");
        assert_eq!(AttentionClass::Working.display_word(), "working");
        assert_eq!(AttentionClass::Idle.display_word(), "idle");
        assert_eq!(AttentionClass::NeedsHuman.display_word(), "needs_human");
        assert_eq!(AttentionClass::Unknown.display_word(), "unknown");
    }

    #[test]
    fn is_attention_bearing_true_for_blocked_needs_human_done_unseen_unknown() {
        assert!(AttentionClass::Blocked.is_attention_bearing());
        assert!(AttentionClass::NeedsHuman.is_attention_bearing());
        assert!(AttentionClass::DoneUnseen.is_attention_bearing());
        assert!(AttentionClass::Unknown.is_attention_bearing());
    }

    #[test]
    fn is_attention_bearing_false_for_working_and_idle() {
        assert!(!AttentionClass::Working.is_attention_bearing());
        assert!(!AttentionClass::Idle.is_attention_bearing());
    }

    #[test]
    fn blocked_outranks_every_other_class() {
        for class in AttentionClass::ALL {
            if class != AttentionClass::Blocked {
                assert!(AttentionClass::Blocked.priority() > class.priority());
            }
        }
    }

    #[test]
    fn idle_is_outranked_by_every_other_class() {
        for class in AttentionClass::ALL {
            if class != AttentionClass::Idle {
                assert!(class.priority() > AttentionClass::Idle.priority());
            }
        }
    }

    // ---- rollup law (property-tested exhaustively over the 6-class space) ----

    #[test]
    fn rollup_of_empty_members_is_idle() {
        assert_eq!(rollup(&[]), AttentionClass::Idle);
    }

    #[test]
    fn rollup_of_single_member_equals_that_member() {
        for class in AttentionClass::ALL {
            assert_eq!(rollup(&[class]), class);
        }
    }

    #[test]
    fn rollup_property_result_always_has_the_max_priority_present() {
        // Exhaustive over every ordered pair (36 combinations): the rollup
        // must always equal whichever of the two inputs has the higher
        // priority (ties are impossible; priorities are pairwise distinct).
        for a in AttentionClass::ALL {
            for b in AttentionClass::ALL {
                let expected = if a.priority() >= b.priority() { a } else { b };
                assert_eq!(rollup(&[a, b]), expected, "rollup({a:?}, {b:?})");
            }
        }
    }

    #[test]
    fn rollup_property_is_order_independent_over_all_pairs() {
        for a in AttentionClass::ALL {
            for b in AttentionClass::ALL {
                assert_eq!(rollup(&[a, b]), rollup(&[b, a]));
            }
        }
    }

    #[test]
    fn rollup_property_is_idempotent_under_duplication() {
        for class in AttentionClass::ALL {
            assert_eq!(rollup(&[class, class, class]), class);
        }
    }

    #[test]
    fn rollup_property_blocked_is_absorbing_over_all_triples() {
        // Exhaustive over 6*6 = 36 (a, b) pairs with Blocked always present:
        // any bay containing even one Blocked member must roll up Blocked.
        for a in AttentionClass::ALL {
            for b in AttentionClass::ALL {
                assert_eq!(rollup(&[AttentionClass::Blocked, a, b]), AttentionClass::Blocked);
            }
        }
    }

    #[test]
    fn rollup_property_all_idle_members_stay_idle() {
        assert_eq!(rollup(&[AttentionClass::Idle; 5]), AttentionClass::Idle);
    }

    #[test]
    fn rollup_property_monotonic_replacing_a_member_never_decreases_result() {
        // Exhaustive: for every base member and every replacement, swapping
        // in a higher-or-equal-priority replacement can only raise (or hold)
        // the rollup, never lower it.
        for base in AttentionClass::ALL {
            for replacement in AttentionClass::ALL {
                let before = rollup(&[base]);
                let after = rollup(&[base, replacement]);
                assert!(after.priority() >= before.priority());
            }
        }
    }

    #[test]
    fn rollup_property_result_is_always_one_of_the_inputs_or_idle_for_empty() {
        for a in AttentionClass::ALL {
            for b in AttentionClass::ALL {
                for c in AttentionClass::ALL {
                    let result = rollup(&[a, b, c]);
                    assert!(result == a || result == b || result == c);
                }
            }
        }
    }

    // ---- AttentionCounts ----

    #[test]
    fn from_members_tallies_each_class_independently() {
        let members = [
            AttentionClass::Blocked,
            AttentionClass::Blocked,
            AttentionClass::Working,
            AttentionClass::Idle,
            AttentionClass::Idle,
            AttentionClass::Idle,
        ];
        let counts = AttentionCounts::from_members(&members);
        assert_eq!(counts.blocked, 2);
        assert_eq!(counts.working, 1);
        assert_eq!(counts.idle, 3);
        assert_eq!(counts.needs_human, 0);
        assert_eq!(counts.done_unseen, 0);
        assert_eq!(counts.unknown, 0);
    }

    #[test]
    fn count_for_matches_from_members_for_every_class() {
        let members = [AttentionClass::NeedsHuman, AttentionClass::Unknown, AttentionClass::Unknown];
        let counts = AttentionCounts::from_members(&members);
        for class in AttentionClass::ALL {
            let expected = members.iter().filter(|m| **m == class).count();
            assert_eq!(counts.count_for(class), expected);
        }
    }

    #[test]
    fn total_sums_every_count() {
        let counts = AttentionCounts {
            blocked: 1,
            needs_human: 2,
            done_unseen: 3,
            working: 4,
            idle: 5,
            unknown: 6,
        };
        assert_eq!(counts.total(), 21);
    }

    #[test]
    fn attention_bearing_total_excludes_working_and_idle() {
        let counts = AttentionCounts {
            blocked: 1,
            needs_human: 1,
            done_unseen: 1,
            working: 100,
            idle: 100,
            unknown: 1,
        };
        assert_eq!(counts.attention_bearing_total(), 4);
    }

    #[test]
    fn default_counts_are_quiet() {
        assert!(AttentionCounts::default().is_quiet());
    }

    #[test]
    fn all_working_and_idle_counts_are_still_quiet() {
        let counts = AttentionCounts {
            working: 5,
            idle: 5,
            ..AttentionCounts::default()
        };
        assert!(counts.is_quiet());
    }

    #[test]
    fn a_single_blocked_count_breaks_quiet() {
        let counts = AttentionCounts {
            blocked: 1,
            ..AttentionCounts::default()
        };
        assert!(!counts.is_quiet());
    }

    // ---- BayPosition ----

    #[test]
    fn bay_position_accepts_the_full_valid_range() {
        for n in BayPosition::MIN..=BayPosition::MAX {
            assert_eq!(BayPosition::new(n).expect("valid").get(), n);
        }
    }

    #[test]
    fn bay_position_rejects_zero() {
        let err = BayPosition::new(0).expect_err("must fail");
        assert_eq!(err, BayPositionError { given: 0 });
    }

    #[test]
    fn bay_position_rejects_twelve() {
        let err = BayPosition::new(12).expect_err("must fail");
        assert_eq!(err, BayPositionError { given: 12 });
    }

    #[test]
    fn bay_position_error_display_names_min_max_and_given() {
        let err = BayPosition::new(0).expect_err("must fail");
        let text = err.to_string();
        assert!(text.contains('1'));
        assert!(text.contains("11"));
        assert!(text.contains('0'));
    }

    #[test]
    fn bay_position_ordering_matches_numeric_order() {
        assert!(pos(1) < pos(2));
        assert!(pos(11) > pos(10));
    }

    // ---- BayRow / BaysSection ----

    fn bay_row(name: &str, position: u8, rollup_class: AttentionClass, counts: AttentionCounts, current: bool) -> BayRow {
        BayRow::new(bay_id(name), pos(position), name, rollup_class, "ctx", counts, current)
    }

    #[test]
    fn attention_badge_is_none_when_rollup_is_working_or_idle() {
        let row = bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false);
        assert!(row.attention_badge().is_none());
        let row = bay_row("b", 2, AttentionClass::Working, AttentionCounts::default(), false);
        assert!(row.attention_badge().is_none());
    }

    #[test]
    fn attention_badge_shows_glyph_and_count_when_attention_bearing() {
        let counts = AttentionCounts {
            blocked: 3,
            ..AttentionCounts::default()
        };
        let row = bay_row("fleet-alpha", 5, AttentionClass::Blocked, counts, false);
        assert_eq!(row.attention_badge(), Some("⛔3".to_owned()));
    }

    #[test]
    fn attention_badge_is_none_when_matching_count_is_zero_despite_attention_bearing_rollup() {
        // Defensive: an inconsistent producer claiming a Blocked rollup with
        // a zero blocked count must not fabricate a badge.
        let row = bay_row("x", 1, AttentionClass::Blocked, AttentionCounts::default(), false);
        assert!(row.attention_badge().is_none());
    }

    #[test]
    fn bays_section_header_text_reports_row_count() {
        let section = BaysSection::new(vec![
            bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false),
            bay_row("b", 2, AttentionClass::Idle, AttentionCounts::default(), false),
        ]);
        assert_eq!(section.header_text(), "BAYS 2");
    }

    #[test]
    fn bays_section_is_quiet_true_when_every_rollup_is_working_or_idle() {
        let section = BaysSection::new(vec![
            bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false),
            bay_row("b", 2, AttentionClass::Working, AttentionCounts::default(), false),
        ]);
        assert!(section.is_quiet());
    }

    #[test]
    fn bays_section_is_quiet_false_when_any_rollup_is_attention_bearing() {
        let section = BaysSection::new(vec![
            bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false),
            bay_row("b", 2, AttentionClass::NeedsHuman, AttentionCounts::default(), false),
        ]);
        assert!(!section.is_quiet());
    }

    #[test]
    fn empty_bays_section_is_quiet() {
        assert!(BaysSection::default().is_quiet());
    }

    #[test]
    fn current_bay_returns_the_marked_row() {
        let section = BaysSection::new(vec![
            bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false),
            bay_row("b", 2, AttentionClass::Idle, AttentionCounts::default(), true),
        ]);
        assert_eq!(section.current_bay().map(|r| r.name.as_str()), Some("b"));
    }

    #[test]
    fn current_bay_is_none_when_nothing_is_marked() {
        let section = BaysSection::new(vec![bay_row("a", 1, AttentionClass::Idle, AttentionCounts::default(), false)]);
        assert!(section.current_bay().is_none());
    }

    #[test]
    fn find_by_position_locates_the_matching_row() {
        let section = BaysSection::new(vec![
            bay_row("a", 3, AttentionClass::Idle, AttentionCounts::default(), false),
            bay_row("b", 7, AttentionClass::Idle, AttentionCounts::default(), false),
        ]);
        assert_eq!(section.find_by_position(pos(7)).map(|r| r.name.as_str()), Some("b"));
    }

    #[test]
    fn find_by_position_returns_none_for_an_absent_position() {
        let section = BaysSection::new(vec![bay_row("a", 3, AttentionClass::Idle, AttentionCounts::default(), false)]);
        assert!(section.find_by_position(pos(9)).is_none());
    }

    // ---- LoomRow / LoomsSection ----

    fn loom_row(name: &str, state: AttentionClass, actuator: &str) -> LoomRow {
        LoomRow::new(loom_id(name), name, state, actuator, Some(pos(1)))
    }

    #[test]
    fn display_line_matches_the_framework_mock_shape() {
        let row = loom_row("llm-proxy", AttentionClass::Blocked, "claude");
        assert_eq!(row.display_line(), "⛔ llm-proxy  blocked·claude");
    }

    #[test]
    fn display_line_uses_done_word_for_done_unseen_state() {
        let row = loom_row("qmp", AttentionClass::DoneUnseen, "codex");
        assert_eq!(row.display_line(), "◐ qmp  done·codex");
    }

    #[test]
    fn display_line_uses_idle_word_and_glyph() {
        let row = loom_row("explore", AttentionClass::Idle, "opencode");
        assert_eq!(row.display_line(), "✓ explore  idle·opencode");
    }

    #[test]
    fn looms_section_header_text_reports_row_count() {
        let section = LoomsSection::new(vec![loom_row("a", AttentionClass::Idle, "claude")]);
        assert_eq!(section.header_text(), "LOOMS 1");
    }

    #[test]
    fn looms_section_is_quiet_true_when_all_working_or_idle() {
        let section = LoomsSection::new(vec![
            loom_row("a", AttentionClass::Working, "claude"),
            loom_row("b", AttentionClass::Idle, "codex"),
        ]);
        assert!(section.is_quiet());
    }

    #[test]
    fn looms_section_is_quiet_false_when_any_row_is_attention_bearing() {
        let section = LoomsSection::new(vec![
            loom_row("a", AttentionClass::Working, "claude"),
            loom_row("b", AttentionClass::Blocked, "codex"),
        ]);
        assert!(!section.is_quiet());
    }

    #[test]
    fn empty_looms_section_is_quiet() {
        assert!(LoomsSection::default().is_quiet());
    }

    #[test]
    fn loom_row_bay_position_can_be_absent() {
        let row = LoomRow::new(loom_id("unseated"), "unseated", AttentionClass::Unknown, "none", None);
        assert!(row.bay_position.is_none());
    }
}
