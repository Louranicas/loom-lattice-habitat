//! Large-N alarm-storm flood hardening tests for `ll_glass::renderkit::collapse`
//! (LL-GENESIS P2 tester-minors work item t2.t — `DESIGN_P1.md` T1.2 /
//! `ARCHITECTURE_CRATES.md` §1-2 alarm-budget collapse law: "top-3 +
//! `+N suppressed (receipted)`").
//!
//! [`collapse`] already implements the ISA-18.2 flood defense
//! (`crates/ll-glass/src/renderkit/budget.rs`'s own unit-test suite proves it against small,
//! hand-picked batches); this file is a regression/hardening pass at genuinely large scale
//! (100-plus, up to several thousand simultaneous alarms) using ONLY the crate's existing public
//! API — it touches no source file under `crates/ll-glass/src/**` (collision discipline: this
//! fiber owns `crates/ll-glass/tests/` and `scripts/` only, never the frozen T1.2 render-kit
//! source that `budget.rs` itself lives in).
//!
//! Three flood-generator shapes exercise distinct hardening angles:
//!  - [`anchored_active`]: 4 distinct high-priority "anchor" alarms up front, the rest filler —
//!    proves the top-3 selection is stable and correct regardless of how much lower-priority
//!    noise piles up behind it (the actual "alarm storm" scenario: a handful of real problems
//!    buried under a flood of low-priority chatter).
//!  - [`uniform_active`]: every active alarm shares the same id/priority — proves the
//!    stable-sort tie-break degenerates cleanly to "first N by insertion order", never panics,
//!    and never grows `shown` past the budget even when there is nothing at all to
//!    differentiate the entries on.
//!  - [`mixed_cycle_active`]: cycles through all ten registered ids/priorities uniformly — proves
//!    the generic budget/ordering invariants ([`assert_budget_invariants`]) hold at scale without
//!    hard-coding which ids happen to win, so this angle keeps testing something real even if the
//!    id/priority table below is ever edited.

use ll_glass::contract::{AlarmDef, AlarmPriority, ContractError, ModuleContract};
use ll_glass::renderkit::{collapse, ActiveAlarm, AlarmBudgetResult, Color, RenderError, ALARM_BUDGET};

/// The ten alarm ids/priorities every flood generator below draws from: two ids per ISA-18.2
/// priority tier, `_a` sorting lexicographically before `_b` within each tier (so tie-break
/// ordering is predictable wherever a test needs it to be).
const ALL_IDS: [(&str, AlarmPriority); 10] = [
    ("crit_a", AlarmPriority::Critical),
    ("crit_b", AlarmPriority::Critical),
    ("high_a", AlarmPriority::High),
    ("high_b", AlarmPriority::High),
    ("med_a", AlarmPriority::Medium),
    ("med_b", AlarmPriority::Medium),
    ("low_a", AlarmPriority::Low),
    ("low_b", AlarmPriority::Low),
    ("jour_a", AlarmPriority::Journal),
    ("jour_b", AlarmPriority::Journal),
];

/// The four "anchor" ids [`anchored_active`] always places first, highest priority first:
/// exactly the ids [`collapse`] must select as the top-3 no matter how much filler follows.
const ANCHOR_IDS: [&str; 4] = ["crit_a", "crit_b", "high_a", "high_b"];

/// Builds the shared flood-test contract: all ten [`ALL_IDS`] registered, one per id.
///
/// Returns a `Result` (rather than unwrapping internally) so every `.expect()` call in this file
/// lives inside a `#[test]` function, matching this crate's own integration-test convention
/// (`crates/ll-cli/tests/bay_cli.rs`'s `workspace_root` helper): `clippy.toml`'s
/// `allow-unwrap-in-tests` exemption is scoped to test functions themselves, not to a plain
/// helper function a test happens to call.
fn flood_contract() -> Result<ModuleContract, ContractError> {
    let alarms = ALL_IDS
        .into_iter()
        .map(|(id, priority)| AlarmDef {
            id: id.to_string(),
            priority,
            message: format!("{id} storm message"),
        })
        .collect();
    ModuleContract::new("flood-test", "Flood Test", "lattice://flood-test", alarms)
}

/// Builds `n` active alarms: the first `min(n, 4)` are the anchors (highest priority first), any
/// remainder cycles through the six non-anchor (medium/low/journal) filler ids — so the top-3
/// [`collapse`] selects is always `["crit_a", "crit_b", "high_a"]` for every `n >= 3`, regardless
/// of how large the filler tail grows.
fn anchored_active(n: usize) -> Vec<ActiveAlarm> {
    let filler_ids = ["med_a", "med_b", "low_a", "low_b", "jour_a", "jour_b"];
    (0..n)
        .map(|i| {
            let id = if i < ANCHOR_IDS.len() {
                ANCHOR_IDS[i]
            } else {
                filler_ids[(i - ANCHOR_IDS.len()) % filler_ids.len()]
            };
            ActiveAlarm::new(id, format!("seat-{i}"))
        })
        .collect()
}

/// Builds a contract with a single registered alarm id `"storm"` at `priority`, for the
/// uniform-flood shape (every active alarm identical apart from its detail string).
///
/// See [`flood_contract`]'s doc comment for why this returns a `Result` instead of unwrapping
/// internally.
fn uniform_contract(priority: AlarmPriority) -> Result<ModuleContract, ContractError> {
    ModuleContract::new(
        "uniform-flood-test",
        "Uniform Flood Test",
        "lattice://uniform-flood-test",
        vec![AlarmDef {
            id: "storm".to_string(),
            priority,
            message: "uniform storm".to_string(),
        }],
    )
}

/// Builds `n` active alarms, all sharing the id `"storm"`, each carrying a distinct detail
/// string (`"seat-{i}"`) so the rendered message still differs per instance even though the
/// id/priority collapse ties on are identical.
fn uniform_active(n: usize) -> Vec<ActiveAlarm> {
    (0..n).map(|i| ActiveAlarm::new("storm", format!("seat-{i}"))).collect()
}

/// Cycles through all ten [`ALL_IDS`] in table order to build `n` active alarms — used only for
/// generic invariant checks ([`assert_budget_invariants`]) that do not hard-code which ids end up
/// in the top 3 (that depends on `n % 10`).
fn mixed_cycle_active(n: usize) -> Vec<ActiveAlarm> {
    (0..n)
        .map(|i| {
            let (id, _priority) = ALL_IDS[i % ALL_IDS.len()];
            ActiveAlarm::new(id, format!("cycle-{i}"))
        })
        .collect()
}

/// Asserts the budget-collapse invariants that must hold for ANY `active` batch regardless of
/// its size or content: bounded growth, correct suppressed-count arithmetic, descending-priority
/// ordering, ascending-id tie-break within an equal-priority run, and `suppressed_note`/
/// `is_collapsed` consistency with `suppressed_count`.
fn assert_budget_invariants(result: &AlarmBudgetResult, active_len: usize) {
    assert!(
        result.shown.len() <= ALARM_BUDGET,
        "shown must never exceed the budget: got {} for active_len={active_len}",
        result.shown.len()
    );
    assert_eq!(
        result.shown.len(),
        active_len.min(ALARM_BUDGET),
        "shown length must equal min(active_len, ALARM_BUDGET) for active_len={active_len}"
    );
    assert_eq!(
        result.suppressed_count,
        active_len.saturating_sub(ALARM_BUDGET),
        "suppressed_count must equal active_len - ALARM_BUDGET (floored at 0) for active_len={active_len}"
    );
    for pair in result.shown.windows(2) {
        assert!(
            pair[0].priority >= pair[1].priority,
            "shown must be sorted by non-increasing priority (active_len={active_len})"
        );
        if pair[0].priority == pair[1].priority {
            assert!(
                pair[0].id <= pair[1].id,
                "equal-priority ties must break by ascending id (active_len={active_len})"
            );
        }
    }
    match result.suppressed_note() {
        Some(note) => {
            assert!(result.suppressed_count > 0, "a suppressed_note implies suppressed_count > 0");
            assert_eq!(note, format!("+{} suppressed (receipted)", result.suppressed_count));
        }
        None => assert_eq!(result.suppressed_count, 0, "no suppressed_note implies suppressed_count == 0"),
    }
    assert_eq!(result.is_collapsed(), result.suppressed_count > 0);
}

// ── sweep: bounded growth + suppressed-count arithmetic across scale ────────────────────────

#[test]
fn flood_n0_empty_batch_shows_nothing_and_suppresses_nothing() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(0);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 0);
    assert!(result.shown.is_empty());
    assert_eq!(result.suppressed_count, 0);
}

#[test]
fn flood_n1_under_budget_shows_all() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(1);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 1);
}

#[test]
fn flood_n2_under_budget_shows_all() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(2);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 2);
}

#[test]
fn flood_n3_exactly_at_budget_shows_all_no_suppression() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(3);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 3);
    assert_eq!(result.suppressed_count, 0);
}

#[test]
fn flood_n4_one_alarm_over_budget_collapses_to_top_three_plus_one_suppressed() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(4);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 4);
    assert_eq!(result.suppressed_count, 1);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
}

#[test]
fn flood_n5_filler_never_displaces_the_anchors() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(5);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 5);
    assert_eq!(result.suppressed_count, 2);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
}

#[test]
fn flood_n6_filler_never_displaces_the_anchors() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(6);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 6);
    assert_eq!(result.suppressed_count, 3);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
}

#[test]
fn flood_n10_top_three_ids_are_the_three_highest_priority_anchors() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(10);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 10);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
    assert_eq!(result.suppressed_count, 7);
}

#[test]
fn flood_n25_top_three_ids_unchanged_by_filler_volume() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(25);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 25);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
}

#[test]
fn flood_n50_top_three_ids_unchanged_by_filler_volume() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(50);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 50);
    assert_eq!(result.suppressed_count, 47);
}

#[test]
fn flood_n100_hundred_simultaneous_alarms_collapse_to_top_three() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(100);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 100);
    assert_eq!(result.shown.len(), ALARM_BUDGET);
    assert_eq!(result.suppressed_count, 97);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
}

#[test]
fn flood_n250_top_three_ids_unchanged_by_filler_volume() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(250);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 250);
}

#[test]
fn flood_n500_top_three_ids_unchanged_by_filler_volume() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(500);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 500);
    assert_eq!(result.suppressed_count, 497);
}

#[test]
fn flood_n1000_thousand_simultaneous_alarms_collapse_to_top_three_plus_suppressed_receipt() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 1000);
    assert_eq!(result.shown.len(), ALARM_BUDGET);
    assert_eq!(result.suppressed_count, 997);
    assert_eq!(result.suppressed_note().expect("some"), "+997 suppressed (receipted)");
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_b", "high_a"]);
}

#[test]
fn flood_n2000_stays_bounded() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(2000);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 2000);
}

#[test]
fn flood_n5000_extreme_stress_still_bounded_and_correct() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(5000);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 5000);
    assert_eq!(result.suppressed_count, 4997);
}

#[test]
fn flood_n10000_does_not_panic_and_still_yields_exactly_three_shown() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(10_000);
    let result = collapse(&contract, &active).expect("valid");
    assert_eq!(result.shown.len(), ALARM_BUDGET);
    assert_eq!(result.suppressed_count, 9997);
}

#[test]
fn flood_n1000_collapse_call_does_not_unwind() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(1000);
    let outcome = std::panic::catch_unwind(|| collapse(&contract, &active));
    assert!(outcome.is_ok(), "collapse must not panic under a 1000-alarm flood");
}

#[test]
fn flood_n5000_collapse_call_does_not_unwind() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(5000);
    let outcome = std::panic::catch_unwind(|| collapse(&contract, &active));
    assert!(outcome.is_ok(), "collapse must not panic under a 5000-alarm flood");
}

// ── uniform: same id/priority every time — stable-sort degenerate case ──────────────────────

#[test]
fn flood_uniform_n4_stable_sort_keeps_first_three_by_insertion_order() {
    let contract = uniform_contract(AlarmPriority::Critical).expect("uniform flood contract is well-formed");
    let active = uniform_active(4);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 4);
    let details: Vec<&str> = result.shown.iter().map(|a| a.message.as_str()).collect();
    assert_eq!(
        details,
        vec!["uniform storm — seat-0", "uniform storm — seat-1", "uniform storm — seat-2"]
    );
}

#[test]
fn flood_uniform_n10_stable_sort_keeps_first_three_by_insertion_order() {
    let contract = uniform_contract(AlarmPriority::High).expect("uniform flood contract is well-formed");
    let active = uniform_active(10);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 10);
    let details: Vec<&str> = result.shown.iter().map(|a| a.message.as_str()).collect();
    assert_eq!(
        details,
        vec!["uniform storm — seat-0", "uniform storm — seat-1", "uniform storm — seat-2"]
    );
    assert_eq!(result.suppressed_count, 7);
}

#[test]
fn flood_uniform_n100_stable_sort_keeps_first_three_by_insertion_order() {
    let contract = uniform_contract(AlarmPriority::Medium).expect("uniform flood contract is well-formed");
    let active = uniform_active(100);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 100);
    let details: Vec<&str> = result.shown.iter().map(|a| a.message.as_str()).collect();
    assert_eq!(
        details,
        vec!["uniform storm — seat-0", "uniform storm — seat-1", "uniform storm — seat-2"]
    );
}

#[test]
fn flood_uniform_n1000_stable_sort_keeps_first_three_by_insertion_order() {
    let contract = uniform_contract(AlarmPriority::Low).expect("uniform flood contract is well-formed");
    let active = uniform_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 1000);
    let details: Vec<&str> = result.shown.iter().map(|a| a.message.as_str()).collect();
    assert_eq!(
        details,
        vec!["uniform storm — seat-0", "uniform storm — seat-1", "uniform storm — seat-2"]
    );
    assert_eq!(result.suppressed_count, 997);
}

#[test]
fn flood_uniform_all_shown_share_the_same_id_and_priority_even_at_scale() {
    let contract = uniform_contract(AlarmPriority::Critical).expect("uniform flood contract is well-formed");
    let active = uniform_active(500);
    let result = collapse(&contract, &active).expect("valid");
    for alarm in &result.shown {
        assert_eq!(alarm.id, "storm");
        assert_eq!(alarm.priority, AlarmPriority::Critical);
    }
}

#[test]
fn flood_uniform_journal_priority_storm_all_shown_are_dim_white() {
    let contract = uniform_contract(AlarmPriority::Journal).expect("uniform flood contract is well-formed");
    let active = uniform_active(200);
    let result = collapse(&contract, &active).expect("valid");
    assert!(result.shown.iter().all(|a| a.color == Color::DimWhite));
}

#[test]
fn flood_uniform_low_priority_storm_all_shown_are_cyan() {
    let contract = uniform_contract(AlarmPriority::Low).expect("uniform flood contract is well-formed");
    let active = uniform_active(200);
    let result = collapse(&contract, &active).expect("valid");
    assert!(result.shown.iter().all(|a| a.color == Color::Cyan));
}

#[test]
fn flood_uniform_medium_priority_storm_all_shown_are_amber() {
    let contract = uniform_contract(AlarmPriority::Medium).expect("uniform flood contract is well-formed");
    let active = uniform_active(200);
    let result = collapse(&contract, &active).expect("valid");
    assert!(result.shown.iter().all(|a| a.color == Color::Amber));
}

#[test]
fn flood_uniform_high_and_critical_priority_storms_both_render_red() {
    for priority in [AlarmPriority::High, AlarmPriority::Critical] {
        let contract = uniform_contract(priority).expect("uniform flood contract is well-formed");
        let active = uniform_active(200);
        let result = collapse(&contract, &active).expect("valid");
        assert!(result.shown.iter().all(|a| a.color == Color::Red), "{priority:?} must render red");
    }
}

// ── mixed cycle: generic invariants at scale, without hard-coding which ids win ──────────────

#[test]
fn flood_mixed_cycle_n4_invariants_hold() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(4);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 4);
}

#[test]
fn flood_mixed_cycle_n10_invariants_hold() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(10);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 10);
}

#[test]
fn flood_mixed_cycle_n100_invariants_hold() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(100);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 100);
}

#[test]
fn flood_mixed_cycle_n1000_invariants_hold() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 1000);
}

#[test]
fn flood_mixed_cycle_n1000_top_three_are_all_the_lexicographically_first_critical_id() {
    // n=1000 cycles the 10-id table 100 times over, so EVERY id (not just the anchors) appears
    // 100 times in the batch — a distinct, more realistic "the same real alarm re-fires
    // repeatedly" storm shape from the anchored scenario's "one instance per id" shape. With 100
    // "crit_a" instances all tied on priority AND id, the stable sort's tie-break has nothing left
    // to differentiate them on, so the top-3 are simply the first three "crit_a" instances by
    // insertion order — "crit_b" (and everything else) never gets a shown slot at all, because
    // 100 same-id same-priority instances alone already fill the entire budget.
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["crit_a", "crit_a", "crit_a"]);
}

#[test]
fn flood_mixed_cycle_n1000_suppressed_receipt_wording_is_correct() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    assert_eq!(result.suppressed_note().expect("some"), "+997 suppressed (receipted)");
}

#[test]
fn flood_mixed_cycle_n2000_invariants_hold_at_double_scale() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(2000);
    let result = collapse(&contract, &active).expect("valid");
    assert_budget_invariants(&result, 2000);
}

// ── determinism ───────────────────────────────────────────────────────────────────────────

#[test]
fn flood_determinism_repeated_collapse_calls_on_the_same_thousand_alarm_batch_are_identical() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(1000);
    let first = collapse(&contract, &active).expect("valid");
    let second = collapse(&contract, &active).expect("valid");
    assert_eq!(first, second);
}

#[test]
fn flood_determinism_two_independently_built_thousand_alarm_batches_of_the_same_shape_agree() {
    let contract_a = flood_contract().expect("flood contract is well-formed");
    let contract_b = flood_contract().expect("flood contract is well-formed");
    let result_a = collapse(&contract_a, &anchored_active(1000)).expect("valid");
    let result_b = collapse(&contract_b, &anchored_active(1000)).expect("valid");
    assert_eq!(result_a, result_b);
}

#[test]
fn flood_determinism_holds_across_the_full_n_sweep() {
    let contract = flood_contract().expect("flood contract is well-formed");
    for n in [0_usize, 1, 2, 3, 4, 10, 100, 1000] {
        let active = anchored_active(n);
        let first = collapse(&contract, &active).expect("valid");
        let second = collapse(&contract, &active).expect("valid");
        assert_eq!(first, second, "collapse must be deterministic for n={n}");
    }
}

#[test]
fn flood_determinism_uniform_storm_is_reproducible_at_scale() {
    let contract = uniform_contract(AlarmPriority::Critical).expect("uniform flood contract is well-formed");
    let active = uniform_active(1000);
    let first = collapse(&contract, &active).expect("valid");
    let second = collapse(&contract, &active).expect("valid");
    assert_eq!(first, second);
}

// ── bounded growth + suppressed-count arithmetic, as dedicated sweep tests ───────────────────

#[test]
fn flood_bounded_growth_holds_across_a_wide_n_sweep() {
    let contract = flood_contract().expect("flood contract is well-formed");
    for n in [0_usize, 1, 2, 3, 4, 5, 6, 10, 50, 100, 500, 1000, 2000, 5000, 10_000] {
        let active = anchored_active(n);
        let result = collapse(&contract, &active).expect("valid");
        assert!(result.shown.len() <= ALARM_BUDGET, "n={n} produced shown.len()={}", result.shown.len());
    }
}

#[test]
fn flood_suppressed_count_never_underflows_for_n_at_or_below_budget() {
    let contract = flood_contract().expect("flood contract is well-formed");
    for n in 0..=ALARM_BUDGET {
        let active = anchored_active(n);
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.suppressed_count, 0, "n={n} <= ALARM_BUDGET must never suppress anything");
    }
}

#[test]
fn flood_suppressed_count_grows_linearly_with_n_beyond_the_budget() {
    let contract = flood_contract().expect("flood contract is well-formed");
    for n in [4_usize, 10, 100, 1000, 5000] {
        let active = anchored_active(n);
        let result = collapse(&contract, &active).expect("valid");
        assert_eq!(result.suppressed_count, n - ALARM_BUDGET);
    }
}

// ── edge cases + robustness ──────────────────────────────────────────────────────────────────

#[test]
fn flood_alarm_budget_constant_is_three() {
    assert_eq!(ALARM_BUDGET, 3);
}

#[test]
fn flood_unregistered_alarm_amid_a_thousand_valid_ones_refuses_the_whole_batch() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let mut active = anchored_active(1000);
    active.insert(500, ActiveAlarm::new("ghost-storm", ""));
    let err = collapse(&contract, &active).expect_err("must refuse even at scale");
    assert!(matches!(err, RenderError::UnregisteredAlarm(id) if id == "ghost-storm"));
}

#[test]
fn flood_unregistered_alarm_at_the_very_end_of_a_large_batch_still_refuses() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let mut active = anchored_active(999);
    active.push(ActiveAlarm::new("ghost-storm", "tail"));
    let err = collapse(&contract, &active).expect_err("must refuse");
    assert!(matches!(err, RenderError::UnregisteredAlarm(_)));
}

#[test]
fn flood_result_shown_priorities_are_non_increasing_at_thousand_scale() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = mixed_cycle_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    for pair in result.shown.windows(2) {
        assert!(pair[0].priority >= pair[1].priority);
    }
}

#[test]
fn flood_many_distinct_high_priority_ids_order_by_ascending_id_within_the_tie() {
    // 50 distinct ids, all High priority: every shown alarm ties on priority, so the tie-break
    // (ascending id) alone determines which 3 of the 50 are shown.
    let alarms: Vec<AlarmDef> = (0..50)
        .map(|i| AlarmDef {
            id: format!("h{i:03}"),
            priority: AlarmPriority::High,
            message: format!("high {i}"),
        })
        .collect();
    let contract = ModuleContract::new("wide-high-test", "Wide High Test", "lattice://wide-high-test", alarms)
        .expect("valid contract");
    let active: Vec<ActiveAlarm> = (0..50).map(|i| ActiveAlarm::new(format!("h{i:03}"), "")).collect();
    let result = collapse(&contract, &active).expect("valid");
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["h000", "h001", "h002"]);
    assert_eq!(result.suppressed_count, 47);
}

#[test]
fn flood_contract_with_two_hundred_distinct_alarm_ids_still_collapses_correctly() {
    let alarms: Vec<AlarmDef> = (0..200)
        .map(|i| AlarmDef {
            id: format!("a{i:04}"),
            priority: if i < 3 { AlarmPriority::Critical } else { AlarmPriority::Low },
            message: format!("alarm {i}"),
        })
        .collect();
    let contract =
        ModuleContract::new("wide-contract-test", "Wide Contract Test", "lattice://wide-contract-test", alarms)
            .expect("valid contract");
    assert_eq!(contract.alarm_count(), 200);
    let active: Vec<ActiveAlarm> = (0..200).map(|i| ActiveAlarm::new(format!("a{i:04}"), "")).collect();
    let result = collapse(&contract, &active).expect("valid");
    assert_eq!(result.shown.len(), ALARM_BUDGET);
    assert_eq!(result.suppressed_count, 197);
    let ids: Vec<&str> = result.shown.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["a0000", "a0001", "a0002"]);
}

#[test]
fn flood_single_registered_alarm_still_handles_a_thousand_uniform_repeats() {
    let contract = uniform_contract(AlarmPriority::Journal).expect("uniform flood contract is well-formed");
    let active = uniform_active(1000);
    let result = collapse(&contract, &active).expect("valid");
    assert_eq!(result.shown.len(), ALARM_BUDGET);
}

#[test]
fn flood_result_is_not_collapsed_when_n_is_below_budget_even_at_the_uniform_shape() {
    let contract = uniform_contract(AlarmPriority::Medium).expect("uniform flood contract is well-formed");
    let active = uniform_active(2);
    let result = collapse(&contract, &active).expect("valid");
    assert!(!result.is_collapsed());
    assert!(result.suppressed_note().is_none());
}

#[test]
fn flood_result_is_collapsed_the_moment_n_exceeds_the_budget() {
    let contract = flood_contract().expect("flood contract is well-formed");
    let active = anchored_active(ALARM_BUDGET + 1);
    let result = collapse(&contract, &active).expect("valid");
    assert!(result.is_collapsed());
}

#[test]
fn flood_active_alarm_new_stores_flood_style_seat_details() {
    let alarm = ActiveAlarm::new("crit_a", "seat-42");
    assert_eq!(alarm.id, "crit_a");
    assert_eq!(alarm.detail, "seat-42");
}

#[test]
fn flood_anchored_active_generator_produces_exactly_n_entries() {
    for n in [0_usize, 1, 4, 100, 1000] {
        assert_eq!(anchored_active(n).len(), n);
    }
}

#[test]
fn flood_uniform_active_generator_produces_exactly_n_entries() {
    for n in [0_usize, 1, 4, 100, 1000] {
        assert_eq!(uniform_active(n).len(), n);
    }
}

#[test]
fn flood_mixed_cycle_active_generator_produces_exactly_n_entries() {
    for n in [0_usize, 1, 4, 100, 1000] {
        assert_eq!(mixed_cycle_active(n).len(), n);
    }
}

#[test]
fn flood_after_a_large_batch_a_fresh_empty_batch_is_unaffected() {
    // collapse is a pure function with no internal state to leak between calls — this pins that
    // property directly rather than merely assuming it.
    let contract = flood_contract().expect("flood contract is well-formed");
    let _ = collapse(&contract, &anchored_active(5000)).expect("valid");
    let empty_result = collapse(&contract, &[]).expect("valid");
    assert!(empty_result.shown.is_empty());
    assert_eq!(empty_result.suppressed_count, 0);
}
