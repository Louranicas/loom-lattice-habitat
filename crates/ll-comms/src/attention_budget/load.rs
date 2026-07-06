//! T3.7 fills this module: the lattice-wide attention-load budget.
//!
//! Planned surface (see `DESIGN_P3.md` §T3.7):
//! - `LoadBudget { capacity, ... }` + `AttentionLoad` — aggregates in-budget
//!   attention indications lattice-wide (reads `crate::attention` ledger/
//!   rollup types). `remaining()` / `is_over()` express the budget headroom
//!   [`super::saturation`] alarms on.

use crate::attention::{lattice_rollup, AttentionLedger, Priority};

/// A fixed lattice-wide attention-load budget: the maximum number of
/// in-budget (pending, non-derived-done) attention indications the lattice
/// may carry before [`super::saturation::evaluate`] trips.
///
/// "At capacity" already counts as over budget — see [`AttentionLoad::is_over`]
/// (fail-closed: a budget is a ceiling, not a floor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadBudget {
    capacity: usize,
}

impl LoadBudget {
    /// Builds a new load budget with the given `capacity`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self { capacity }
    }

    /// Returns this budget's capacity: the maximum in-budget indication
    /// count the lattice may carry before saturating.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// The lattice-wide attention-load aggregate: how many in-budget
/// (non-[`crate::attention::AttentionRow::derived_done`]) indications are
/// pending right now, broken down by [`Priority`], measured against a
/// captured [`LoadBudget`].
///
/// Built once per snapshot via [`Self::aggregate`] — this type does not
/// itself watch a live ledger; re-aggregate after the ledger changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionLoad {
    budget: LoadBudget,
    total: usize,
    per_priority: [usize; 4],
    highest: Priority,
}

impl AttentionLoad {
    /// Aggregates every pending (non-derived-done) row in `ledger`
    /// lattice-wide, against `budget`.
    #[must_use]
    pub fn aggregate(ledger: &AttentionLedger, budget: LoadBudget) -> Self {
        let mut per_priority = [0usize; 4];
        for row in ledger.rows() {
            if row.derived_done() {
                continue;
            }
            if let Some(index) = Priority::ALL.iter().position(|&candidate| candidate == row.priority) {
                if let Some(slot) = per_priority.get_mut(index) {
                    *slot += 1;
                }
            }
        }
        let total = per_priority.iter().sum();
        Self {
            budget,
            total,
            per_priority,
            highest: lattice_rollup(ledger),
        }
    }

    /// Returns the [`LoadBudget`] this load was aggregated against.
    #[must_use]
    pub fn budget(&self) -> LoadBudget {
        self.budget
    }

    /// Returns the total count of in-budget (pending, non-derived-done)
    /// indications lattice-wide.
    #[must_use]
    pub fn total(&self) -> usize {
        self.total
    }

    /// Returns the count of pending indications at exactly `priority`.
    #[must_use]
    pub fn count_at(&self, priority: Priority) -> usize {
        Priority::ALL
            .iter()
            .position(|&candidate| candidate == priority)
            .and_then(|index| self.per_priority.get(index).copied())
            .unwrap_or(0)
    }

    /// Returns the highest rolled-up [`Priority`] across the whole ledger
    /// ([`crate::attention::lattice_rollup`] — includes derived-done rows,
    /// matching that rollup's own law: it is defined purely over `Priority`
    /// values, not derived-done state).
    #[must_use]
    pub fn highest_priority(&self) -> Priority {
        self.highest
    }

    /// Returns the remaining budget headroom (`capacity - total`); negative
    /// once [`Self::is_over`].
    #[must_use]
    pub fn remaining(&self) -> isize {
        let capacity = isize::try_from(self.budget.capacity).unwrap_or(isize::MAX);
        let total = isize::try_from(self.total).unwrap_or(isize::MAX);
        capacity.saturating_sub(total)
    }

    /// Returns `true` once total pending load meets or exceeds budget
    /// capacity — the same "at capacity counts as over" fail-closed rule
    /// [`super::saturation::evaluate`] applies.
    #[must_use]
    pub fn is_over(&self) -> bool {
        self.total >= self.budget.capacity
    }
}

#[cfg(test)]
mod tests {
    use super::{AttentionLoad, LoadBudget};
    use crate::attention::{AttentionLedger, AttentionRow, Priority};

    fn row(pane_id: &str, bay_id: &str, priority: Priority, seen: bool, idle: bool) -> AttentionRow {
        AttentionRow::new(pane_id, bay_id, priority, seen, idle)
    }

    // ---- LoadBudget -----------------------------------------------------------

    #[test]
    fn new_sets_capacity() {
        let budget = LoadBudget::new(10);
        assert_eq!(budget.capacity(), 10);
    }

    #[test]
    fn capacity_zero_is_a_valid_budget() {
        let budget = LoadBudget::new(0);
        assert_eq!(budget.capacity(), 0);
    }

    // ---- AttentionLoad::aggregate: counting ------------------------------------

    #[test]
    fn aggregate_empty_ledger_has_zero_total() {
        let ledger = AttentionLedger::new();
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.total(), 0);
    }

    #[test]
    fn aggregate_counts_pending_rows_only() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Warn, false, false)); // pending
        ledger.insert(row("p2", "b1", Priority::Alarm, false, true)); // derived_done
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.total(), 1);
    }

    #[test]
    fn aggregate_excludes_all_derived_done_rows() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Alarm, false, true));
        ledger.insert(row("p2", "b1", Priority::Warn, false, true));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.total(), 0);
    }

    #[test]
    fn aggregate_total_equals_sum_of_per_priority_counts() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        ledger.insert(row("p2", "b1", Priority::Warn, false, false));
        ledger.insert(row("p3", "b2", Priority::Warn, false, false));
        ledger.insert(row("p4", "b2", Priority::Alarm, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        let sum: usize = Priority::ALL.iter().map(|&p| load.count_at(p)).sum();
        assert_eq!(load.total(), sum);
        assert_eq!(load.total(), 4);
    }

    #[test]
    fn count_at_returns_correct_per_priority_breakdown() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Warn, false, false));
        ledger.insert(row("p2", "b1", Priority::Warn, false, false));
        ledger.insert(row("p3", "b1", Priority::Alarm, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.count_at(Priority::Warn), 2);
        assert_eq!(load.count_at(Priority::Alarm), 1);
        assert_eq!(load.count_at(Priority::Info), 0);
        assert_eq!(load.count_at(Priority::Notice), 0);
    }

    #[test]
    fn aggregate_across_multiple_bays_sums_lattice_wide() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "bay-a", Priority::Info, false, false));
        ledger.insert(row("p2", "bay-b", Priority::Info, false, false));
        ledger.insert(row("p3", "bay-c", Priority::Info, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.total(), 3);
    }

    // ---- AttentionLoad::highest_priority ---------------------------------------

    #[test]
    fn highest_priority_matches_lattice_rollup() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        ledger.insert(row("p2", "b1", Priority::Alarm, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.highest_priority(), crate::attention::lattice_rollup(&ledger));
    }

    #[test]
    fn highest_priority_of_empty_ledger_is_lowest() {
        let ledger = AttentionLedger::new();
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.highest_priority(), Priority::lowest());
    }

    #[test]
    fn highest_priority_still_reflects_a_derived_done_alarm_row() {
        // lattice_rollup's own law: it is defined purely over Priority
        // values, so a done row still contributes its priority to the max,
        // even though it contributes nothing to total pending load.
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Alarm, false, true));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.highest_priority(), Priority::Alarm);
        assert_eq!(load.total(), 0, "the row is derived_done, so it contributes 0 to total load");
    }

    // ---- AttentionLoad::remaining -----------------------------------------------

    #[test]
    fn remaining_positive_when_under_budget() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert_eq!(load.remaining(), 9);
    }

    #[test]
    fn remaining_zero_when_exactly_at_capacity() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        ledger.insert(row("p2", "b1", Priority::Info, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(2));
        assert_eq!(load.remaining(), 0);
    }

    #[test]
    fn remaining_negative_when_over_capacity() {
        let mut ledger = AttentionLedger::new();
        for i in 0..5 {
            ledger.insert(row(&format!("p{i}"), "b1", Priority::Info, false, false));
        }
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(2));
        assert_eq!(load.remaining(), -3);
    }

    #[test]
    fn remaining_is_zero_when_capacity_and_total_are_both_zero() {
        let ledger = AttentionLedger::new();
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(0));
        assert_eq!(load.remaining(), 0);
    }

    // ---- AttentionLoad::is_over ---------------------------------------------------

    #[test]
    fn is_over_false_when_under_budget() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(10));
        assert!(!load.is_over());
    }

    #[test]
    fn is_over_true_when_exactly_at_capacity() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(1));
        assert!(load.is_over());
    }

    #[test]
    fn is_over_true_when_over_capacity() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(row("p1", "b1", Priority::Info, false, false));
        ledger.insert(row("p2", "b1", Priority::Info, false, false));
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(1));
        assert!(load.is_over());
    }

    #[test]
    fn is_over_true_for_empty_ledger_against_zero_capacity_budget() {
        // 0 pending vs 0 capacity: total (0) >= capacity (0) is true per the
        // fail-closed "at capacity counts as over" rule.
        let ledger = AttentionLedger::new();
        let load = AttentionLoad::aggregate(&ledger, LoadBudget::new(0));
        assert!(load.is_over());
    }

    // ---- budget accessor --------------------------------------------------------

    #[test]
    fn budget_accessor_returns_the_original_budget() {
        let ledger = AttentionLedger::new();
        let budget = LoadBudget::new(42);
        let load = AttentionLoad::aggregate(&ledger, budget);
        assert_eq!(load.budget().capacity(), 42);
    }
}
