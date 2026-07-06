//! The pane -> bay -> lattice priority rollup (T3.3).
//!
//! ## LAW (PROPERTY-TESTED, `GATE-LL-3` / `tests/rollup_law.rs`)
//!
//! A parent's priority is the **MAX of its children**, and the rollup is
//! **monotone** under child updates: raising any child's priority never
//! lowers the parent's rolled-up priority. [`rollup`] is the single
//! primitive both levels ([`bay_rollup`] and [`lattice_rollup`]) are built
//! from, so the law only needs to be proven once, at that primitive, plus a
//! grouping-invariance property tying the two levels together (MAX is
//! associative/idempotent: the max of per-bay maxes equals the max over
//! every row directly — see the `lattice_rollup_equals_flat_max_over_rows`
//! proptest in `tests/rollup_law.rs`).

use super::ledger::AttentionLedger;
use super::priority::Priority;

/// Rolls up `children` to a single [`Priority`]: the **maximum** priority
/// present, or [`Priority::lowest`] if `children` is empty.
///
/// This is the rollup law's entire definition — [`bay_rollup`] and
/// [`lattice_rollup`] are both expressed purely in terms of this function,
/// so proving the law here (parent = MAX of children, monotone under
/// updates) proves it at every level.
#[must_use]
pub fn rollup(children: &[Priority]) -> Priority {
    children.iter().copied().max().unwrap_or_else(Priority::lowest)
}

/// Rolls up every pane in `bay_id` (via [`AttentionLedger::by_bay`]) to that
/// bay's single [`Priority`] — the pane -> bay level of the rollup.
#[must_use]
pub fn bay_rollup(ledger: &AttentionLedger, bay_id: &str) -> Priority {
    let children: Vec<Priority> = ledger.by_bay(bay_id).iter().map(|row| row.priority).collect();
    rollup(&children)
}

/// Rolls up every bay present in `ledger` (via [`bay_rollup`]) to a single
/// lattice-wide [`Priority`] — the bay -> lattice level of the rollup.
///
/// Returns [`Priority::lowest`] for an empty ledger. Bays are visited in
/// first-seen order (by [`AttentionLedger::rows`] insertion order); order
/// does not affect the result since [`rollup`] is a commutative maximum.
#[must_use]
pub fn lattice_rollup(ledger: &AttentionLedger) -> Priority {
    let mut bay_ids: Vec<&str> = Vec::new();
    for row in ledger.rows() {
        if !bay_ids.contains(&row.bay_id.as_str()) {
            bay_ids.push(row.bay_id.as_str());
        }
    }
    let bay_priorities: Vec<Priority> = bay_ids.into_iter().map(|bay_id| bay_rollup(ledger, bay_id)).collect();
    rollup(&bay_priorities)
}

#[cfg(test)]
mod tests {
    use super::{bay_rollup, lattice_rollup, rollup};
    use crate::attention::ledger::{AttentionLedger, AttentionRow};
    use crate::attention::priority::Priority;

    // ---- rollup(): the primitive -------------------------------------------

    #[test]
    fn rollup_of_empty_slice_is_lowest() {
        assert_eq!(rollup(&[]), Priority::lowest());
    }

    #[test]
    fn rollup_of_single_element_is_that_element() {
        for p in Priority::ALL {
            assert_eq!(rollup(&[p]), p);
        }
    }

    #[test]
    fn rollup_of_identical_elements_is_that_element() {
        assert_eq!(rollup(&[Priority::Warn, Priority::Warn, Priority::Warn]), Priority::Warn);
    }

    #[test]
    fn rollup_is_the_maximum_regardless_of_position() {
        assert_eq!(rollup(&[Priority::Alarm, Priority::Info, Priority::Warn]), Priority::Alarm);
        assert_eq!(rollup(&[Priority::Info, Priority::Warn, Priority::Alarm]), Priority::Alarm);
        assert_eq!(rollup(&[Priority::Warn, Priority::Alarm, Priority::Info]), Priority::Alarm);
    }

    #[test]
    fn rollup_all_lowest_children_yields_lowest() {
        assert_eq!(rollup(&[Priority::Info, Priority::Info]), Priority::Info);
    }

    #[test]
    fn rollup_one_alarm_among_many_lower_still_yields_alarm() {
        let children = vec![Priority::Info, Priority::Notice, Priority::Alarm, Priority::Notice, Priority::Info];
        assert_eq!(rollup(&children), Priority::Alarm);
    }

    #[test]
    fn rollup_all_four_variants_present_yields_alarm() {
        assert_eq!(rollup(&Priority::ALL), Priority::Alarm);
    }

    // ---- bay_rollup() -------------------------------------------------------

    #[test]
    fn bay_rollup_of_empty_bay_is_lowest() {
        let ledger = AttentionLedger::new();
        assert_eq!(bay_rollup(&ledger, "no-such-bay"), Priority::lowest());
    }

    #[test]
    fn bay_rollup_of_single_pane_is_that_panes_priority() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        assert_eq!(bay_rollup(&ledger, "b1"), Priority::Warn);
    }

    #[test]
    fn bay_rollup_is_max_of_panes_in_that_bay() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Alarm, false, false));
        ledger.insert(AttentionRow::new("p3", "b1", Priority::Notice, false, false));
        assert_eq!(bay_rollup(&ledger, "b1"), Priority::Alarm);
    }

    #[test]
    fn bay_rollup_unaffected_by_panes_in_other_bays() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b2", Priority::Alarm, false, false));
        assert_eq!(bay_rollup(&ledger, "b1"), Priority::Info);
    }

    #[test]
    fn bay_rollup_raising_a_child_never_lowers_the_bay_rollup() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        let before = bay_rollup(&ledger, "b1");
        let found = ledger.update("p1", |row| row.priority = Priority::Alarm);
        assert!(found);
        let after = bay_rollup(&ledger, "b1");
        assert!(after >= before);
        assert_eq!(after, Priority::Alarm);
    }

    // ---- lattice_rollup() -----------------------------------------------------

    #[test]
    fn lattice_rollup_of_empty_ledger_is_lowest() {
        let ledger = AttentionLedger::new();
        assert_eq!(lattice_rollup(&ledger), Priority::lowest());
    }

    #[test]
    fn lattice_rollup_of_single_bay_equals_that_bays_rollup() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Notice, false, false));
        assert_eq!(lattice_rollup(&ledger), bay_rollup(&ledger, "b1"));
    }

    #[test]
    fn lattice_rollup_is_max_across_all_bays() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b2", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p3", "b3", Priority::Alarm, false, false));
        assert_eq!(lattice_rollup(&ledger), Priority::Alarm);
    }

    #[test]
    fn lattice_rollup_equals_flat_max_over_every_row_directly() {
        // Grouping invariance: the two-level pane->bay->lattice rollup must
        // agree with a single flat max over every row's priority, because
        // MAX is associative/idempotent under grouping.
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Notice, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p3", "b2", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p4", "b3", Priority::Info, false, false));
        let flat: Vec<Priority> = ledger.rows().iter().map(|r| r.priority).collect();
        assert_eq!(lattice_rollup(&ledger), rollup(&flat));
    }

    #[test]
    fn lattice_rollup_raising_a_child_in_any_bay_never_lowers_lattice_rollup() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Info, false, false));
        ledger.insert(AttentionRow::new("p2", "b2", Priority::Info, false, false));
        let before = lattice_rollup(&ledger);
        let found = ledger.update("p2", |row| row.priority = Priority::Warn);
        assert!(found);
        let after = lattice_rollup(&ledger);
        assert!(after >= before);
    }

    #[test]
    fn lattice_rollup_bay_ordering_does_not_affect_result() {
        let mut ledger_a = AttentionLedger::new();
        ledger_a.insert(AttentionRow::new("p1", "b1", Priority::Notice, false, false));
        ledger_a.insert(AttentionRow::new("p2", "b2", Priority::Alarm, false, false));

        let mut ledger_b = AttentionLedger::new();
        ledger_b.insert(AttentionRow::new("p2", "b2", Priority::Alarm, false, false));
        ledger_b.insert(AttentionRow::new("p1", "b1", Priority::Notice, false, false));

        assert_eq!(lattice_rollup(&ledger_a), lattice_rollup(&ledger_b));
    }

    #[test]
    fn lattice_rollup_ignores_derived_done_state() {
        // The rollup law is defined purely over Priority values; a done row
        // still contributes its priority to the max (badges, not rollup,
        // are the layer that filters by derived_done — see super::badges).
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Alarm, false, true));
        assert_eq!(lattice_rollup(&ledger), Priority::Alarm);
    }
}
