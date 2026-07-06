//! T3.1: the deterministic rule-evaluation core --
//! [`evaluate`] turns a [`DetectionManifest`] plus a live [`PaneSnapshot`]
//! into a single [`AgentState`].
//!
//! Determinism law (`DESIGN_P3.md` §T3.1, GATE-LL-3): among every rule
//! whose matchers ALL match the snapshot, the rule with the numerically
//! HIGHEST `priority` wins; if two or more matching rules share the
//! highest priority, the one declared EARLIEST in the manifest's `rules`
//! list wins (a stable tie-break, independent of any hashing or the order
//! rules happen to be iterated). If no rule matches at all, the result is
//! [`AgentState::Unknown`] -- fail-closed, never a fabricated "safe" state.

use crate::manifests::rules::{DetectionManifest, Matcher, Region, Rule};
use crate::manifests::snapshot::{AgentState, PaneSnapshot};

/// The largest number of lines a `Vec`-shaped region ([`Region::
/// PromptBoxBody`], [`Region::BottomNonEmptyLines`]) will scan per matcher
/// evaluation.
///
/// Root-cause fix (cross-family security review, LL-GENESIS P3): without
/// this cap, a hostile snapshot with an unbounded `Vec<String>` region could
/// turn one classification call into attacker-sized CPU work. Lines beyond
/// this budget are simply never scanned -- an over-budget snapshot fails
/// BOUNDED (that matcher never sees the extra lines, so it may under-match
/// and the fail-closed `AgentState::Unknown` default still applies), never
/// attacker-sized. `512` is generous headroom over any realistic terminal
/// scrollback/composer-box line count.
const MAX_SCAN_LINES: usize = 512;

/// The largest number of bytes of a single region line/string this module
/// will compare against a matcher's `value`, per [`MAX_SCAN_LINES`]'s
/// module doc.
///
/// A line longer than this is treated as never matching (bounded, not
/// attacker-sized) rather than performing an unbounded string comparison.
/// `4096` (4 KiB) is far beyond any realistic single terminal line/OSC
/// title/spinner text.
const MAX_SCAN_BYTES: usize = 4096;

/// Evaluates every rule in `manifest` against `snapshot` and returns the
/// deterministically selected [`AgentState`].
///
/// See the module docs for the full determinism law. This function is a
/// pure computation over its two arguments: given the same `manifest` and
/// `snapshot`, it always returns the same [`AgentState`], regardless of
/// call order, thread, or platform (no hashing, no time, no randomness).
#[must_use]
pub fn evaluate(manifest: &DetectionManifest, snapshot: &PaneSnapshot) -> AgentState {
    let mut winner: Option<(i64, AgentState)> = None;
    for rule in &manifest.rules {
        if !rule_fires(rule, snapshot) {
            continue;
        }
        let should_replace = match winner {
            None => true,
            // Strictly greater only: since rules are visited in
            // declaration order, a later rule with an EQUAL priority to
            // the current winner must never displace it -- that is
            // exactly the stable "first declared wins" tie-break.
            Some((best_priority, _)) => rule.priority > best_priority,
        };
        if should_replace {
            winner = Some((rule.priority, rule.state));
        }
    }
    winner.map_or(AgentState::Unknown, |(_, state)| state)
}

/// Returns `true` if every one of `rule`'s matchers matches `snapshot`
/// (AND semantics -- a rule with matchers `[a, b]` fires only when both
/// `a` and `b` independently match, possibly against different lines of
/// the same or different regions).
fn rule_fires(rule: &Rule, snapshot: &PaneSnapshot) -> bool {
    rule.matchers.iter().all(|matcher| matcher_matches(matcher, snapshot))
}

/// The four structural comparison operations a [`Matcher`] may perform,
/// decoupled from the [`Matcher`] enum itself so the per-region dispatch
/// below stays a single, flat `match`.
enum MatchKind {
    /// [`Matcher::Equals`].
    Equals,
    /// [`Matcher::Contains`].
    Contains,
    /// [`Matcher::Prefix`].
    Prefix,
    /// [`Matcher::Suffix`].
    Suffix,
}

/// Returns `true` if `line` satisfies `kind` against `value`.
///
/// A `line` longer than [`MAX_SCAN_BYTES`] never matches -- bounded work,
/// not attacker-sized (see [`MAX_SCAN_BYTES`]'s module doc).
fn line_satisfies(kind: &MatchKind, line: &str, value: &str) -> bool {
    if line.len() > MAX_SCAN_BYTES {
        return false;
    }
    match kind {
        MatchKind::Equals => line == value,
        MatchKind::Contains => line.contains(value),
        MatchKind::Prefix => line.starts_with(value),
        MatchKind::Suffix => line.ends_with(value),
    }
}

/// Returns `true` if ANY line `region` currently holds in `snapshot`
/// satisfies `kind` against `value`. A region that is absent (`None`) or
/// empty (`[]`) never matches -- there is no "matches nothing" affordance
/// in [`Matcher`], only positive structural tests.
///
/// `Vec`-shaped regions scan at most [`MAX_SCAN_LINES`] lines (lines beyond
/// that budget are simply never examined); every scanned line is also
/// subject to [`line_satisfies`]'s own [`MAX_SCAN_BYTES`] per-line cap.
fn region_satisfies(region: Region, snapshot: &PaneSnapshot, kind: &MatchKind, value: &str) -> bool {
    match region {
        Region::OscTitle => snapshot
            .osc_title
            .as_deref()
            .is_some_and(|line| line_satisfies(kind, line, value)),
        Region::PromptBoxBody => snapshot
            .prompt_box_body
            .iter()
            .take(MAX_SCAN_LINES)
            .any(|line| line_satisfies(kind, line, value)),
        Region::BottomNonEmptyLines => snapshot
            .bottom_non_empty_lines
            .iter()
            .take(MAX_SCAN_LINES)
            .any(|line| line_satisfies(kind, line, value)),
        Region::SpinnerText => snapshot
            .spinner_text
            .as_deref()
            .is_some_and(|line| line_satisfies(kind, line, value)),
    }
}

/// Dispatches one [`Matcher`] to [`region_satisfies`] with its kind and
/// value extracted.
fn matcher_matches(matcher: &Matcher, snapshot: &PaneSnapshot) -> bool {
    match matcher {
        Matcher::Equals { region, value } => region_satisfies(*region, snapshot, &MatchKind::Equals, value),
        Matcher::Contains { region, value } => {
            region_satisfies(*region, snapshot, &MatchKind::Contains, value)
        }
        Matcher::Prefix { region, value } => region_satisfies(*region, snapshot, &MatchKind::Prefix, value),
        Matcher::Suffix { region, value } => region_satisfies(*region, snapshot, &MatchKind::Suffix, value),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_oneof, Just, Strategy};
    use proptest::{prop_assert, prop_assert_eq, proptest};

    use super::{evaluate, rule_fires};
    use crate::manifests::rules::{DetectionManifest, Matcher, Region, Rule};
    use crate::manifests::snapshot::{AgentState, PaneSnapshot};

    fn manifest(rules: Vec<Rule>) -> DetectionManifest {
        DetectionManifest {
            agent_id: "test".to_string(),
            rules,
        }
    }

    fn rule(priority: i64, state: AgentState, matchers: Vec<Matcher>) -> Rule {
        Rule {
            priority,
            state,
            matchers,
        }
    }

    fn contains(region: Region, value: &str) -> Matcher {
        Matcher::Contains {
            region,
            value: value.to_string(),
        }
    }

    fn equals(region: Region, value: &str) -> Matcher {
        Matcher::Equals {
            region,
            value: value.to_string(),
        }
    }

    fn prefix(region: Region, value: &str) -> Matcher {
        Matcher::Prefix {
            region,
            value: value.to_string(),
        }
    }

    fn suffix(region: Region, value: &str) -> Matcher {
        Matcher::Suffix {
            region,
            value: value.to_string(),
        }
    }

    fn snapshot_with_bottom(lines: &[&str]) -> PaneSnapshot {
        let mut snap = PaneSnapshot::blank();
        snap.bottom_non_empty_lines = lines.iter().map(|s| (*s).to_string()).collect();
        snap
    }

    // ---- basic matching per Region x kind ------------------------------

    #[test]
    fn equals_matches_exact_osc_title() {
        let m = manifest(vec![rule(1, AgentState::Working, vec![equals(Region::OscTitle, "claude")])]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("claude".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Working);
    }

    #[test]
    fn equals_does_not_match_partial_osc_title() {
        let m = manifest(vec![rule(1, AgentState::Working, vec![equals(Region::OscTitle, "claude")])]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("claude code".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Unknown);
    }

    #[test]
    fn contains_matches_substring_of_spinner_text() {
        let m = manifest(vec![rule(
            1,
            AgentState::Working,
            vec![contains(Region::SpinnerText, "Thinking")],
        )]);
        let mut snap = PaneSnapshot::blank();
        snap.spinner_text = Some("Still Thinking (3s)".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Working);
    }

    #[test]
    fn contains_does_not_match_absent_substring() {
        let m = manifest(vec![rule(
            1,
            AgentState::Working,
            vec![contains(Region::SpinnerText, "Thinking")],
        )]);
        let mut snap = PaneSnapshot::blank();
        snap.spinner_text = Some("Reasoning".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Unknown);
    }

    #[test]
    fn prefix_matches_leading_text_of_prompt_box_line() {
        let m = manifest(vec![rule(
            1,
            AgentState::Idle,
            vec![prefix(Region::PromptBoxBody, "Try \"")],
        )]);
        let mut snap = PaneSnapshot::blank();
        snap.prompt_box_body = vec!["Try \"fix the bug\"".to_string()];
        assert_eq!(evaluate(&m, &snap), AgentState::Idle);
    }

    #[test]
    fn prefix_does_not_match_when_text_is_not_leading() {
        let m = manifest(vec![rule(
            1,
            AgentState::Idle,
            vec![prefix(Region::PromptBoxBody, "Try \"")],
        )]);
        let mut snap = PaneSnapshot::blank();
        snap.prompt_box_body = vec!["please Try \"fix the bug\"".to_string()];
        assert_eq!(evaluate(&m, &snap), AgentState::Unknown);
    }

    #[test]
    fn suffix_matches_trailing_text_of_bottom_line() {
        let m = manifest(vec![rule(
            1,
            AgentState::AwaitingInput,
            vec![suffix(Region::BottomNonEmptyLines, "?")],
        )]);
        let snap = snapshot_with_bottom(&["What should I do next?"]);
        assert_eq!(evaluate(&m, &snap), AgentState::AwaitingInput);
    }

    #[test]
    fn suffix_does_not_match_when_text_is_not_trailing() {
        let m = manifest(vec![rule(
            1,
            AgentState::AwaitingInput,
            vec![suffix(Region::BottomNonEmptyLines, "?")],
        )]);
        let snap = snapshot_with_bottom(&["What? I don't understand."]);
        assert_eq!(evaluate(&m, &snap), AgentState::Unknown);
    }

    #[test]
    fn matcher_matches_any_line_not_just_the_first() {
        let m = manifest(vec![rule(
            1,
            AgentState::Blocked,
            vec![contains(Region::BottomNonEmptyLines, "Allow")],
        )]);
        let snap = snapshot_with_bottom(&["line one", "line two", "Allow this command?"]);
        assert_eq!(evaluate(&m, &snap), AgentState::Blocked);
    }

    #[test]
    fn absent_region_never_matches_any_matcher_kind() {
        let m = manifest(vec![rule(1, AgentState::Working, vec![equals(Region::OscTitle, "")])]);
        let snap = PaneSnapshot::blank();
        // osc_title is None, so even an equals("") test (which would match
        // an empty *string*) must not match an *absent* field.
        assert_eq!(evaluate(&m, &snap), AgentState::Unknown);
    }

    #[test]
    fn empty_region_vec_never_matches_any_matcher_kind() {
        let m = manifest(vec![rule(
            1,
            AgentState::Idle,
            vec![contains(Region::PromptBoxBody, "x")],
        )]);
        let snap = PaneSnapshot::blank();
        assert_eq!(evaluate(&m, &snap), AgentState::Unknown);
    }

    // ---- AND semantics across multiple matchers -------------------------

    #[test]
    fn rule_with_two_matchers_fires_only_when_both_match() {
        let m = manifest(vec![rule(
            1,
            AgentState::Blocked,
            vec![
                contains(Region::BottomNonEmptyLines, "Allow"),
                suffix(Region::BottomNonEmptyLines, "?"),
            ],
        )]);
        let both = snapshot_with_bottom(&["Allow this command?"]);
        assert_eq!(evaluate(&m, &both), AgentState::Blocked);

        let only_first = snapshot_with_bottom(&["Allow this command."]);
        assert_eq!(evaluate(&m, &only_first), AgentState::Unknown);

        let only_second = snapshot_with_bottom(&["Run this command?"]);
        assert_eq!(evaluate(&m, &only_second), AgentState::Unknown);
    }

    #[test]
    fn rule_with_two_matchers_may_match_across_different_lines() {
        let m = manifest(vec![rule(
            1,
            AgentState::Blocked,
            vec![
                contains(Region::BottomNonEmptyLines, "proceed?"),
                contains(Region::BottomNonEmptyLines, "1. Yes"),
            ],
        )]);
        let snap = snapshot_with_bottom(&["Do you want to proceed?", "1. Yes", "2. No"]);
        assert_eq!(evaluate(&m, &snap), AgentState::Blocked);
    }

    // ---- highest-priority-wins + stable tie-break ------------------------

    #[test]
    fn no_matching_rule_yields_unknown() {
        let m = manifest(vec![rule(1, AgentState::Working, vec![equals(Region::OscTitle, "x")])]);
        assert_eq!(evaluate(&m, &PaneSnapshot::blank()), AgentState::Unknown);
    }

    #[test]
    fn empty_rule_list_yields_unknown() {
        let m = manifest(vec![]);
        assert_eq!(evaluate(&m, &PaneSnapshot::blank()), AgentState::Unknown);
    }

    #[test]
    fn higher_priority_matching_rule_wins_over_lower_priority() {
        let m = manifest(vec![
            rule(10, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
            rule(90, AgentState::Blocked, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Blocked);
    }

    #[test]
    fn priority_wins_regardless_of_declaration_order() {
        // Same two rules as above, declared in the opposite order: the
        // higher-priority one still wins, proving the result depends on
        // `priority`, not on which rule happens to be visited first.
        let m = manifest(vec![
            rule(90, AgentState::Blocked, vec![equals(Region::OscTitle, "x")]),
            rule(10, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Blocked);
    }

    #[test]
    fn tied_priority_first_declared_rule_wins() {
        let m = manifest(vec![
            rule(50, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
            rule(50, AgentState::Done, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Idle, "first declared rule must win a tie");
    }

    #[test]
    fn tied_priority_tie_break_flips_when_declaration_order_flips() {
        let m = manifest(vec![
            rule(50, AgentState::Done, vec![equals(Region::OscTitle, "x")]),
            rule(50, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(
            evaluate(&m, &snap),
            AgentState::Done,
            "tie-break follows declaration order, not variant identity"
        );
    }

    #[test]
    fn three_way_tie_first_declared_wins() {
        let m = manifest(vec![
            rule(20, AgentState::Working, vec![equals(Region::OscTitle, "x")]),
            rule(20, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
            rule(20, AgentState::Done, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Working);
    }

    #[test]
    fn non_matching_higher_priority_rule_does_not_block_a_lower_priority_match() {
        let m = manifest(vec![
            rule(90, AgentState::Blocked, vec![equals(Region::OscTitle, "does-not-match")]),
            rule(10, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Idle);
    }

    #[test]
    fn negative_priorities_are_ordered_normally() {
        let m = manifest(vec![
            rule(-5, AgentState::Idle, vec![equals(Region::OscTitle, "x")]),
            rule(-1, AgentState::Blocked, vec![equals(Region::OscTitle, "x")]),
        ]);
        let mut snap = PaneSnapshot::blank();
        snap.osc_title = Some("x".to_string());
        assert_eq!(evaluate(&m, &snap), AgentState::Blocked);
    }

    #[test]
    fn evaluate_is_a_pure_function_repeated_calls_agree() {
        let m = manifest(vec![rule(
            1,
            AgentState::Working,
            vec![contains(Region::SpinnerText, "spin")],
        )]);
        let mut snap = PaneSnapshot::blank();
        snap.spinner_text = Some("spinning".to_string());
        let first = evaluate(&m, &snap);
        let second = evaluate(&m, &snap);
        assert_eq!(first, second);
    }

    // ---- proptest: determinism over generated rule sets ------------------

    fn any_state() -> impl Strategy<Value = AgentState> {
        prop_oneof![
            Just(AgentState::Working),
            Just(AgentState::Idle),
            Just(AgentState::AwaitingInput),
            Just(AgentState::Blocked),
            Just(AgentState::Done),
        ]
    }

    fn any_region() -> impl Strategy<Value = Region> {
        prop_oneof![
            Just(Region::OscTitle),
            Just(Region::PromptBoxBody),
            Just(Region::BottomNonEmptyLines),
            Just(Region::SpinnerText),
        ]
    }

    fn any_rule(priority: i64) -> impl Strategy<Value = Rule> {
        (any_state(), any_region(), "[a-z]{1,4}").prop_map(move |(state, region, value)| {
            rule(priority, state, vec![contains(region, &value)])
        })
    }

    proptest! {
        #[test]
        fn evaluate_is_deterministic_across_repeated_calls(
            priorities in proptest::collection::vec(-20i64..20, 1..6),
            title in proptest::option::of("[a-z]{1,4}"),
        ) {
            let rules: Vec<Rule> = priorities
                .iter()
                .map(|p| rule(*p, AgentState::Working, vec![contains(Region::OscTitle, "a")]))
                .collect();
            let m = manifest(rules);
            let mut snap = PaneSnapshot::blank();
            snap.osc_title = title;
            let first = evaluate(&m, &snap);
            let second = evaluate(&m, &snap);
            prop_assert_eq!(first, second);
        }

        #[test]
        fn winner_state_always_belongs_to_a_matching_rule(
            r1 in any_rule(10),
            r2 in any_rule(20),
            r3 in any_rule(30),
            title in "[a-z]{1,4}",
        ) {
            let rules = vec![r1.clone(), r2.clone(), r3.clone()];
            let m = manifest(rules);
            let mut snap = PaneSnapshot::blank();
            snap.osc_title = Some(title);
            let result = evaluate(&m, &snap);
            if result != AgentState::Unknown {
                let any_rule_has_that_state_and_fires = [&r1, &r2, &r3]
                    .into_iter()
                    .any(|r| r.state == result && rule_fires(r, &snap));
                prop_assert!(any_rule_has_that_state_and_fires);
            }
        }

        #[test]
        fn winner_is_never_lower_priority_than_any_other_matching_rule(
            r1 in any_rule(10),
            r2 in any_rule(20),
            r3 in any_rule(30),
            title in "[a-z]{1,4}",
        ) {
            let rules = vec![r1.clone(), r2.clone(), r3.clone()];
            let m = manifest(rules);
            let mut snap = PaneSnapshot::blank();
            snap.osc_title = Some(title);
            let result = evaluate(&m, &snap);
            let winner_priority = [&r1, &r2, &r3]
                .into_iter()
                .filter(|r| rule_fires(r, &snap) && r.state == result)
                .map(|r| r.priority)
                .max();
            for candidate in [&r1, &r2, &r3] {
                if !rule_fires(candidate, &snap) {
                    continue;
                }
                if let Some(best) = winner_priority {
                    prop_assert!(candidate.priority <= best);
                }
            }
        }
    }

    // ---- bounded-scan security regressions (cross-family SHO P3) ----------

    #[test]
    fn oversized_snapshot_region_fails_bounded_not_attacker_sized() {
        // A matching line planted PAST the MAX_SCAN_LINES budget must never
        // be observed -- the scan is bounded, so this evaluates to Unknown
        // (fail-closed) rather than performing attacker-sized work to find
        // it.
        let m = manifest(vec![rule(
            1,
            AgentState::Blocked,
            vec![contains(Region::BottomNonEmptyLines, "needle")],
        )]);
        let mut lines: Vec<String> = (0..super::MAX_SCAN_LINES).map(|i| format!("filler-{i}")).collect();
        lines.push("needle".to_string());
        let snap = snapshot_with_bottom(&lines.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(
            evaluate(&m, &snap),
            AgentState::Unknown,
            "a match beyond the scan-line budget must never be found"
        );
    }

    #[test]
    fn a_matching_line_within_the_scan_budget_still_matches() {
        // Regression guard: the bound must not accidentally suppress a
        // legitimate match that sits well within budget.
        let m = manifest(vec![rule(
            1,
            AgentState::Blocked,
            vec![contains(Region::BottomNonEmptyLines, "needle")],
        )]);
        let snap = snapshot_with_bottom(&["filler", "needle", "more filler"]);
        assert_eq!(evaluate(&m, &snap), AgentState::Blocked);
    }

    #[test]
    fn oversized_single_line_fails_bounded_never_matches() {
        // A single region line/string longer than MAX_SCAN_BYTES must never
        // match -- even a matcher whose `value` is a prefix of it -- rather
        // than performing an unbounded string comparison against it.
        let m = manifest(vec![rule(
            1,
            AgentState::Working,
            vec![contains(Region::SpinnerText, "spin")],
        )]);
        let mut snap = PaneSnapshot::blank();
        let huge = format!("spin{}", "x".repeat(super::MAX_SCAN_BYTES));
        assert!(huge.len() > super::MAX_SCAN_BYTES);
        snap.spinner_text = Some(huge);
        assert_eq!(
            evaluate(&m, &snap),
            AgentState::Unknown,
            "an over-budget single line/string must never match"
        );
    }

    #[test]
    fn a_line_exactly_at_the_scan_byte_cap_still_matches() {
        // Regression guard: the per-line byte cap must be `>`, not `>=`, so
        // a legitimate line exactly at the boundary is never suppressed.
        let m = manifest(vec![rule(
            1,
            AgentState::Working,
            vec![contains(Region::SpinnerText, "spin")],
        )]);
        let mut snap = PaneSnapshot::blank();
        let padding = super::MAX_SCAN_BYTES - "spin".len();
        let exact = format!("spin{}", "x".repeat(padding));
        assert_eq!(exact.len(), super::MAX_SCAN_BYTES);
        snap.spinner_text = Some(exact);
        assert_eq!(evaluate(&m, &snap), AgentState::Working);
    }
}
