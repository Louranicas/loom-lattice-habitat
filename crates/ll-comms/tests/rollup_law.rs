//! `GATE-LL-3` T3.3 property tests: the pane -> bay -> lattice priority
//! rollup law.
//!
//! LAW: a parent's priority is the **MAX of its children**, and the rollup
//! is **monotone** under child updates (raising any child's priority never
//! lowers the parent's rolled-up priority). Proven here over generated
//! child-priority vectors, generated multi-bay ledgers, and generated
//! update sequences -- not just the fixed-example unit tests already living
//! alongside the implementation in `src/attention/rollup.rs`.

use ll_comms::attention::ledger::{AttentionLedger, AttentionRow};
use ll_comms::attention::priority::Priority;
use ll_comms::attention::rollup::{bay_rollup, lattice_rollup, rollup};
use proptest::prelude::{prop_oneof, Just, Strategy};
use proptest::{prop_assert, prop_assert_eq, proptest};

/// A [`Strategy`] generating any single [`Priority`] variant uniformly.
fn any_priority() -> impl Strategy<Value = Priority> {
    prop_oneof![
        Just(Priority::Info),
        Just(Priority::Notice),
        Just(Priority::Warn),
        Just(Priority::Alarm),
    ]
}

/// A [`Strategy`] generating a `Vec<Priority>` of 0-12 entries.
fn priority_vec() -> impl Strategy<Value = Vec<Priority>> {
    proptest::collection::vec(any_priority(), 0..12)
}

/// Builds a ledger with one row per `(pane_id, bay_id, priority)` triple,
/// pane ids and bay ids derived from their index so every row is distinct.
fn ledger_from_assignments(bay_of: &[usize], priorities: &[Priority]) -> AttentionLedger {
    let mut ledger = AttentionLedger::new();
    for (i, (&bay_index, &priority)) in bay_of.iter().zip(priorities.iter()).enumerate() {
        let pane_id = format!("pane-{i}");
        let bay_id = format!("bay-{bay_index}");
        ledger.insert(AttentionRow::new(pane_id, bay_id, priority, false, false));
    }
    ledger
}

proptest! {
    // ---- rollup(): parent = MAX of children --------------------------------

    #[test]
    fn rollup_equals_iterator_max_or_lowest_when_empty(children in priority_vec()) {
        let expected = children.iter().copied().max().unwrap_or(Priority::lowest());
        prop_assert_eq!(rollup(&children), expected);
    }

    #[test]
    fn rollup_is_always_greater_or_equal_to_every_child(children in priority_vec()) {
        let result = rollup(&children);
        for &child in &children {
            prop_assert!(result >= child);
        }
    }

    #[test]
    fn rollup_result_is_always_one_of_the_children_or_lowest_when_empty(children in priority_vec()) {
        let result = rollup(&children);
        if children.is_empty() {
            prop_assert_eq!(result, Priority::lowest());
        } else {
            prop_assert!(children.contains(&result));
        }
    }

    #[test]
    fn rollup_is_invariant_under_permutation(children in priority_vec()) {
        let mut shuffled = children.clone();
        shuffled.reverse();
        prop_assert_eq!(rollup(&children), rollup(&shuffled));
    }

    #[test]
    fn rollup_is_invariant_under_duplication(children in priority_vec()) {
        let mut duplicated = children.clone();
        duplicated.extend(children.iter().copied());
        prop_assert_eq!(rollup(&children), rollup(&duplicated));
    }

    // ---- rollup(): monotone under a single raised child -----------------------

    #[test]
    fn rollup_raising_one_child_never_lowers_the_result(
        children in proptest::collection::vec(any_priority(), 1..12),
        raise_index in 0usize..11,
        raised_to in any_priority(),
    ) {
        let index = raise_index % children.len();
        let before = rollup(&children);
        let mut raised = children.clone();
        if raised_to > raised[index] {
            raised[index] = raised_to;
        }
        let after = rollup(&raised);
        prop_assert!(after >= before);
    }

    // ---- bay_rollup()/lattice_rollup(): grouping invariance --------------------

    #[test]
    fn lattice_rollup_equals_flat_max_over_every_row(
        bay_of in proptest::collection::vec(0usize..4, 0..12),
        priorities in priority_vec(),
    ) {
        let n = bay_of.len().min(priorities.len());
        let ledger = ledger_from_assignments(&bay_of[..n], &priorities[..n]);
        let flat: Vec<Priority> = ledger.rows().iter().map(|r| r.priority).collect();
        prop_assert_eq!(lattice_rollup(&ledger), rollup(&flat));
    }

    #[test]
    fn bay_rollup_is_always_le_lattice_rollup(
        bay_of in proptest::collection::vec(0usize..4, 1..12),
        priorities in proptest::collection::vec(any_priority(), 1..12),
    ) {
        let n = bay_of.len().min(priorities.len());
        prop_assert!(n > 0);
        let ledger = ledger_from_assignments(&bay_of[..n], &priorities[..n]);
        let lattice = lattice_rollup(&ledger);
        for bay_index in 0..4 {
            let bay_id = format!("bay-{bay_index}");
            prop_assert!(bay_rollup(&ledger, &bay_id) <= lattice);
        }
    }

    // ---- lattice_rollup(): monotone under a single raised child ----------------

    #[test]
    fn lattice_rollup_raising_one_row_never_lowers_the_result(
        bay_of in proptest::collection::vec(0usize..4, 1..12),
        priorities in proptest::collection::vec(any_priority(), 1..12),
        raise_index in 0usize..11,
        raised_to in any_priority(),
    ) {
        let n = bay_of.len().min(priorities.len());
        prop_assert!(n > 0);
        let mut ledger = ledger_from_assignments(&bay_of[..n], &priorities[..n]);
        let before = lattice_rollup(&ledger);
        let index = raise_index % n;
        let pane_id = format!("pane-{index}");
        let found = ledger.update(&pane_id, |row| {
            if raised_to > row.priority {
                row.priority = raised_to;
            }
        });
        prop_assert!(found);
        let after = lattice_rollup(&ledger);
        prop_assert!(after >= before);
    }

    // ---- lattice_rollup(): monotone under a sequence of raising updates --------

    #[test]
    fn lattice_rollup_is_monotone_across_a_sequence_of_raising_updates(
        bay_of in proptest::collection::vec(0usize..4, 1..12),
        priorities in proptest::collection::vec(any_priority(), 1..12),
        raise_indices in proptest::collection::vec(0usize..11, 0..8),
        raise_targets in proptest::collection::vec(any_priority(), 0..8),
    ) {
        let n = bay_of.len().min(priorities.len());
        prop_assert!(n > 0);
        let mut ledger = ledger_from_assignments(&bay_of[..n], &priorities[..n]);
        let steps = raise_indices.len().min(raise_targets.len());
        let mut previous = lattice_rollup(&ledger);
        for step in 0..steps {
            let index = raise_indices[step] % n;
            let target = raise_targets[step];
            let pane_id = format!("pane-{index}");
            let found = ledger.update(&pane_id, |row| {
                if target > row.priority {
                    row.priority = target;
                }
            });
            prop_assert!(found);
            let current = lattice_rollup(&ledger);
            prop_assert!(current >= previous);
            previous = current;
        }
    }
}

// ---- fixed-example regression tests (not property-based) ----------------------

#[test]
fn empty_ledger_lattice_rollup_is_lowest() {
    let ledger = AttentionLedger::new();
    assert_eq!(lattice_rollup(&ledger), Priority::lowest());
}

#[test]
fn three_bay_worked_example_matches_hand_computed_max() {
    let mut ledger = AttentionLedger::new();
    ledger.insert(AttentionRow::new("p1", "bay-a", Priority::Info, false, false));
    ledger.insert(AttentionRow::new("p2", "bay-a", Priority::Notice, false, false));
    ledger.insert(AttentionRow::new("p3", "bay-b", Priority::Warn, false, false));
    ledger.insert(AttentionRow::new("p4", "bay-c", Priority::Info, false, false));
    assert_eq!(bay_rollup(&ledger, "bay-a"), Priority::Notice);
    assert_eq!(bay_rollup(&ledger, "bay-b"), Priority::Warn);
    assert_eq!(bay_rollup(&ledger, "bay-c"), Priority::Info);
    assert_eq!(lattice_rollup(&ledger), Priority::Warn);
}

#[test]
fn raising_the_lowest_bay_to_alarm_raises_the_lattice_to_alarm() {
    let mut ledger = AttentionLedger::new();
    ledger.insert(AttentionRow::new("p1", "bay-a", Priority::Info, false, false));
    ledger.insert(AttentionRow::new("p2", "bay-b", Priority::Warn, false, false));
    assert_eq!(lattice_rollup(&ledger), Priority::Warn);
    assert!(ledger.update("p1", |row| row.priority = Priority::Alarm));
    assert_eq!(lattice_rollup(&ledger), Priority::Alarm);
}
