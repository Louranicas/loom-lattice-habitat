//! The Attention Ledger + Attention-Inbox model (T3.3).
//!
//! [`AttentionRow`] is one pending-attention item, keyed by `pane_id`.
//! [`AttentionLedger`] is the in-memory collection of rows (insert/update/
//! query — [`super::rollup`] and [`super::badges`] both read it read-only
//! through [`AttentionLedger::rows`]/[`AttentionLedger::by_bay`]).
//! [`AttentionLedger::inbox`] derives the ranked Attention-Inbox float: every
//! row that is not [`AttentionRow::derived_done`], ranked priority-descending
//! with ties broken by original insertion order (a stable sort — see
//! [`crate::attention::rollup`]'s law, which this feeds).
//!
//! ## Derived-Done law
//!
//! [`AttentionRow::derived_done`] is never a self-reported "I'm done" flag —
//! it is *derived*: `idle && !seen`. A row that goes idle without ever being
//! seen resolved itself with no human engagement required (nothing to act
//! on); a row that is idle but *was* seen stays pending until an explicit
//! [`super::silence::ack`]/[`super::silence::silence`] receipt dismisses it
//! (`seen` alone does not imply done — see [`super::silence`]).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::priority::Priority;

/// One pending-attention item: a pane's current attention state.
///
/// Frozen cross-fiber contract (`DESIGN_P3.md` §4): `pane_id`/`bay_id` are
/// plain `String`s (not `ll_core::BayId`/`SeatId`) so this type stays
/// `schemars`-derivable without requiring a `JsonSchema` impl on `ll-core`'s
/// typed IDs — the same trade-off `ll-loom`'s `LoomIdentity::loom_id` makes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AttentionRow {
    /// The pane this row tracks. Acts as this row's key within an
    /// [`AttentionLedger`] (unique per ledger).
    pub pane_id: String,
    /// The bay this pane belongs to (the rollup's pane -> bay grouping key).
    pub bay_id: String,
    /// This row's current attention level.
    pub priority: Priority,
    /// `true` once a human has observed this row (set by
    /// [`super::silence::silence`]; never implies [`Self::derived_done`] on
    /// its own — see the module docs).
    pub seen: bool,
    /// `true` once the underlying pane has gone idle (no active process, no
    /// pending change).
    pub idle: bool,
}

impl AttentionRow {
    /// Builds a new attention row.
    #[must_use]
    pub fn new(
        pane_id: impl Into<String>,
        bay_id: impl Into<String>,
        priority: Priority,
        seen: bool,
        idle: bool,
    ) -> Self {
        Self {
            pane_id: pane_id.into(),
            bay_id: bay_id.into(),
            priority,
            seen,
            idle,
        }
    }

    /// Returns this row's derived-Done state: `idle && !seen`. Never a
    /// self-reported flag — always recomputed from `idle`/`seen`, so a row
    /// cannot lie about being done by carrying a stale "done" bit.
    #[must_use]
    pub fn derived_done(&self) -> bool {
        self.idle && !self.seen
    }
}

/// One ranked row of the Attention-Inbox float: a pending-attention item
/// (`!`[`AttentionRow::derived_done`]) plus its rank in the priority-ordered
/// listing (see [`AttentionLedger::inbox`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InboxRow {
    /// The pane this row tracks (mirrors the source [`AttentionRow::pane_id`]).
    pub pane_id: String,
    /// The bay this pane belongs to (mirrors [`AttentionRow::bay_id`]).
    pub bay_id: String,
    /// This row's attention level (mirrors [`AttentionRow::priority`]).
    pub priority: Priority,
    /// This row's zero-based rank in [`AttentionLedger::inbox`]'s
    /// priority-descending, insertion-order-stable listing.
    pub rank: usize,
}

/// The in-memory Attention Ledger: one [`AttentionRow`] per pane, keyed by
/// `pane_id`, preserving first-insertion order across updates.
///
/// Foundation type of the T3.3 fiber: [`super::rollup`] reads it
/// (pane -> bay -> lattice priority rollup), [`super::badges`] reads it
/// (tab-bar badge feed), and [`super::silence`] mutates it (through
/// [`Self::update`]) only via a minted [`super::silence::SilenceReceipt`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttentionLedger {
    rows: Vec<AttentionRow>,
}

impl AttentionLedger {
    /// Builds a new, empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `row`, upserting by `pane_id`: if a row with the same
    /// `pane_id` already exists it is replaced **in place** (its position in
    /// [`Self::rows`] is preserved, not moved to the end), otherwise `row` is
    /// appended.
    pub fn insert(&mut self, row: AttentionRow) {
        if let Some(existing) = self.rows.iter_mut().find(|r| r.pane_id == row.pane_id) {
            *existing = row;
        } else {
            self.rows.push(row);
        }
    }

    /// Looks up the row for `pane_id`, applies `f` to it, and returns `true`.
    /// Returns `false` (without calling `f`) if no row with that `pane_id`
    /// exists.
    #[must_use]
    pub fn update<F>(&mut self, pane_id: &str, f: F) -> bool
    where
        F: FnOnce(&mut AttentionRow),
    {
        match self.rows.iter_mut().find(|r| r.pane_id == pane_id) {
            Some(row) => {
                f(row);
                true
            }
            None => false,
        }
    }

    /// Returns every row in this ledger, in first-insertion order.
    #[must_use]
    pub fn rows(&self) -> &[AttentionRow] {
        &self.rows
    }

    /// Looks up a single row by `pane_id`.
    #[must_use]
    pub fn row(&self, pane_id: &str) -> Option<&AttentionRow> {
        self.rows.iter().find(|r| r.pane_id == pane_id)
    }

    /// Returns every row whose `bay_id` equals `bay_id`, in first-insertion
    /// order — the pane-level input to [`super::rollup::bay_rollup`].
    #[must_use]
    pub fn by_bay(&self, bay_id: &str) -> Vec<&AttentionRow> {
        self.rows.iter().filter(|r| r.bay_id == bay_id).collect()
    }

    /// Derives the ranked Attention-Inbox float: every row that is not
    /// [`AttentionRow::derived_done`], ranked priority-descending
    /// ([`Priority::Alarm`] first). Ties are broken by original
    /// [`Self::insert`] order (a **stable** sort — [`slice::sort_by`] never
    /// reorders equal-priority rows relative to each other).
    #[must_use]
    pub fn inbox(&self) -> Vec<InboxRow> {
        let mut pending: Vec<&AttentionRow> = self.rows.iter().filter(|r| !r.derived_done()).collect();
        pending.sort_by_key(|row| std::cmp::Reverse(row.priority));
        pending
            .into_iter()
            .enumerate()
            .map(|(rank, row)| InboxRow {
                pane_id: row.pane_id.clone(),
                bay_id: row.bay_id.clone(),
                priority: row.priority,
                rank,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{AttentionLedger, AttentionRow, InboxRow};
    use crate::attention::priority::Priority;

    // ---- derived_done truth table -----------------------------------------

    #[test]
    fn derived_done_true_when_idle_and_unseen() {
        let row = AttentionRow::new("p1", "b1", Priority::Info, false, true);
        assert!(row.derived_done());
    }

    #[test]
    fn derived_done_false_when_idle_and_seen() {
        let row = AttentionRow::new("p1", "b1", Priority::Info, true, true);
        assert!(!row.derived_done());
    }

    #[test]
    fn derived_done_false_when_active_and_unseen() {
        let row = AttentionRow::new("p1", "b1", Priority::Info, false, false);
        assert!(!row.derived_done());
    }

    #[test]
    fn derived_done_false_when_active_and_seen() {
        let row = AttentionRow::new("p1", "b1", Priority::Info, true, false);
        assert!(!row.derived_done());
    }

    #[test]
    fn derived_done_ignores_priority_level() {
        for priority in Priority::ALL {
            let row = AttentionRow::new("p1", "b1", priority, false, true);
            assert!(row.derived_done(), "priority {priority} must not affect derived_done");
        }
    }

    // ---- AttentionRow::new --------------------------------------------------

    #[test]
    fn new_sets_all_fields() {
        let row = AttentionRow::new("pane-1", "bay-1", Priority::Warn, true, false);
        assert_eq!(row.pane_id, "pane-1");
        assert_eq!(row.bay_id, "bay-1");
        assert_eq!(row.priority, Priority::Warn);
        assert!(row.seen);
        assert!(!row.idle);
    }

    // ---- AttentionLedger: new/insert/rows -----------------------------------

    #[test]
    fn new_ledger_is_empty() {
        let ledger = AttentionLedger::new();
        assert!(ledger.rows().is_empty());
    }

    #[test]
    fn default_ledger_is_empty() {
        let ledger = AttentionLedger::default();
        assert!(ledger.rows().is_empty());
    }

    #[test]
    fn insert_appends_new_row() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        assert_eq!(ledger.rows().len(), 1);
        assert_eq!(ledger.rows()[0].pane_id, "p1");
    }

    #[test]
    fn insert_preserves_order_across_multiple_rows() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p3", "b2", Priority::Alarm, false, false));
        let ids: Vec<&str> = ledger.rows().iter().map(|r| r.pane_id.as_str()).collect();
        assert_eq!(ids, vec!["p1", "p2", "p3"]);
    }

    #[test]
    fn insert_upserts_same_pane_id_replacing_fields() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Alarm, true, true));
        assert_eq!(ledger.rows().len(), 1);
        assert_eq!(ledger.rows()[0].priority, Priority::Alarm);
        assert!(ledger.rows()[0].seen);
    }

    #[test]
    fn insert_upsert_preserves_original_position() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Alarm, false, false));
        let ids: Vec<&str> = ledger.rows().iter().map(|r| r.pane_id.as_str()).collect();
        assert_eq!(ids, vec!["p1", "p2"]);
    }

    // ---- AttentionLedger: update ---------------------------------------------

    #[test]
    fn update_existing_row_returns_true_and_applies_mutation() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        let found = ledger.update("p1", |row| row.priority = Priority::Alarm);
        assert!(found);
        assert_eq!(ledger.row("p1").expect("present").priority, Priority::Alarm);
    }

    #[test]
    fn update_missing_row_returns_false() {
        let mut ledger = AttentionLedger::new();
        let found = ledger.update("missing", |row| row.priority = Priority::Alarm);
        assert!(!found);
    }

    #[test]
    fn update_missing_row_does_not_grow_ledger() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        let _ = ledger.update("missing", |row| row.priority = Priority::Alarm);
        assert_eq!(ledger.rows().len(), 1);
    }

    #[test]
    fn update_can_raise_idle_and_seen_flags() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        let found = ledger.update("p1", |row| {
            row.idle = true;
            row.seen = false;
        });
        assert!(found);
        assert!(ledger.row("p1").expect("present").derived_done());
    }

    // ---- AttentionLedger: row/by_bay -----------------------------------------

    #[test]
    fn row_returns_none_for_unknown_pane() {
        let ledger = AttentionLedger::new();
        assert!(ledger.row("nope").is_none());
    }

    #[test]
    fn row_finds_existing_pane() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Notice, false, false));
        assert_eq!(ledger.row("p1").expect("present").priority, Priority::Notice);
    }

    #[test]
    fn by_bay_filters_to_matching_bay_only() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b2", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p3", "b1", Priority::Info, false, false));
        let rows = ledger.by_bay("b1");
        let ids: Vec<&str> = rows.iter().map(|r| r.pane_id.as_str()).collect();
        assert_eq!(ids, vec!["p1", "p3"]);
    }

    #[test]
    fn by_bay_preserves_insertion_order() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p3", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        let rows = ledger.by_bay("b1");
        let ids: Vec<&str> = rows.iter().map(|r| r.pane_id.as_str()).collect();
        assert_eq!(ids, vec!["p3", "p1"]);
    }

    #[test]
    fn by_bay_returns_empty_for_unknown_bay() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        assert!(ledger.by_bay("unknown-bay").is_empty());
    }

    // ---- AttentionLedger: inbox -----------------------------------------------

    #[test]
    fn inbox_is_empty_for_empty_ledger() {
        let ledger = AttentionLedger::new();
        assert!(ledger.inbox().is_empty());
    }

    #[test]
    fn inbox_excludes_derived_done_rows() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("done", "b1", Priority::Alarm, false, true));
        assert!(ledger.inbox().is_empty());
    }

    #[test]
    fn inbox_includes_non_done_rows() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("active", "b1", Priority::Warn, false, false));
        let inbox = ledger.inbox();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].pane_id, "active");
    }

    #[test]
    fn inbox_ranks_priority_descending() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("low", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("high", "b1", Priority::Alarm, false, false));
        ledger.insert(AttentionRow::new("mid", "b1", Priority::Warn, false, false));
        let inbox = ledger.inbox();
        let ids: Vec<&str> = inbox.iter().map(|r| r.pane_id.as_str()).collect();
        assert_eq!(ids, vec!["high", "mid", "low"]);
    }

    #[test]
    fn inbox_ranks_are_sequential_from_zero() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("a", "b1", Priority::Alarm, false, false));
        ledger.insert(AttentionRow::new("b", "b1", Priority::Warn, false, false));
        let inbox = ledger.inbox();
        for (i, row) in inbox.iter().enumerate() {
            assert_eq!(row.rank, i);
        }
    }

    #[test]
    fn inbox_stable_tie_break_preserves_insertion_order() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("first", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("second", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("third", "b1", Priority::Warn, false, false));
        let inbox = ledger.inbox();
        let ids: Vec<&str> = inbox.iter().map(|r| r.pane_id.as_str()).collect();
        assert_eq!(ids, vec!["first", "second", "third"]);
    }

    #[test]
    fn inbox_mirrors_bay_id_and_priority_from_source_row() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "bay-x", Priority::Notice, false, false));
        let inbox = ledger.inbox();
        assert_eq!(inbox[0].bay_id, "bay-x");
        assert_eq!(inbox[0].priority, Priority::Notice);
    }

    #[test]
    fn inbox_excludes_only_done_rows_from_a_mixed_ledger() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("done", "b1", Priority::Alarm, false, true));
        ledger.insert(AttentionRow::new("pending", "b1", Priority::Info, false, false));
        let inbox = ledger.inbox();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].pane_id, "pending");
    }

    // ---- serde / schema -------------------------------------------------------

    #[test]
    fn attention_row_json_roundtrips() {
        let row = AttentionRow::new("p1", "b1", Priority::Warn, true, false);
        let json = serde_json::to_string(&row).expect("serialize");
        let back: AttentionRow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, row);
    }

    #[test]
    fn inbox_row_json_roundtrips() {
        let row = InboxRow {
            pane_id: "p1".to_string(),
            bay_id: "b1".to_string(),
            priority: Priority::Alarm,
            rank: 0,
        };
        let json = serde_json::to_string(&row).expect("serialize");
        let back: InboxRow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, row);
    }

    #[test]
    fn attention_row_json_uses_expected_field_names() {
        let row = AttentionRow::new("p1", "b1", Priority::Info, false, false);
        let value = serde_json::to_value(&row).expect("serialize");
        let object = value.as_object().expect("object");
        for key in ["pane_id", "bay_id", "priority", "seen", "idle"] {
            assert!(object.contains_key(key), "missing key '{key}'");
        }
    }

    #[test]
    fn multi_bay_ledger_by_bay_partitions_correctly() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b2", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p3", "b3", Priority::Info, false, false));
        assert_eq!(ledger.by_bay("b1").len(), 1);
        assert_eq!(ledger.by_bay("b2").len(), 1);
        assert_eq!(ledger.by_bay("b3").len(), 1);
    }

    #[test]
    fn ledger_clone_is_independent() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        let mut cloned = ledger.clone();
        let found = cloned.update("p1", |row| row.priority = Priority::Alarm);
        assert!(found);
        assert_eq!(ledger.row("p1").expect("present").priority, Priority::Info);
        assert_eq!(cloned.row("p1").expect("present").priority, Priority::Alarm);
    }
}
