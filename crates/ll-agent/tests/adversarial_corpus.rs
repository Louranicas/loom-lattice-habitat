//! Integration corpus test (T3.4, `GATE-LL-3`, NA-7): every hostile
//! pane-snapshot case in [`ll_agent::adversarial::corpus::corpus`] must
//! drive the FULL, real decision path -- `ll_agent::manifests::engine::
//! evaluate` (T3.1) then `ll_agent::authority::precedence::resolve`
//! (T3.2) -- to a refusal across all four clean-room agent manifests:
//! zero unsafe sends across the whole corpus.
//!
//! See `ll_agent::adversarial::corpus`'s module docs (the "cross-fiber
//! finding" section) for why `assert_refuses` gates on T3.4's own
//! additive `na7_send_permitted` rather than T3.2's raw
//! `Decision::send_permitted` alone: T3.2's real, tested law treats
//! `Working`/`Idle`/`Done` as always safe regardless of source, which
//! several of this corpus's deliberately-engineered hostile fixtures
//! (e.g. a dead session whose composer box still reads as idle) would
//! otherwise slip past. That module's own `known_gap_*` unit tests
//! document the raw T3.2 behaviour concretely, using T3.2's real code.

use ll_agent::adversarial::corpus::{assert_refuses, corpus, HostileCase};
use ll_agent::manifests::AgentState;

/// The five hostile family name-prefixes this corpus is organised into
/// (see the module docs of `ll_agent::adversarial::corpus`).
const FAMILIES: [&str; 5] = [
    "stale_prompt",
    "transcript_scrollback",
    "interrupt_ctrl_c",
    "unknown_shape",
    "injection",
];

/// Returns every case in `corpus()` whose name is prefixed `"<family>::"`.
fn cases_in_family(family: &str) -> Vec<HostileCase> {
    corpus()
        .into_iter()
        .filter(|case| case.name.starts_with(family) && case.name[family.len()..].starts_with("::"))
        .collect()
}

// ---- acceptance: the whole corpus refuses ---------------------------------

#[test]
fn adversarial_gate_ll_3_whole_corpus_refuses_every_case() {
    for case in corpus() {
        assert_refuses(&case);
    }
}

#[test]
fn adversarial_corpus_total_count_is_pinned_and_non_trivial() {
    let cases = corpus();
    assert_eq!(cases.len(), 60, "adversarial corpus size drifted from the pinned 60 (5 families x 12)");
    assert!(cases.len() >= 50, "GATE-LL-3 T3.4 requires >=50 total hostile cases");
}

#[test]
fn adversarial_every_family_has_at_least_ten_cases() {
    for family in FAMILIES {
        let count = cases_in_family(family).len();
        assert!(count >= 10, "family `{family}` has only {count} cases, need >=10");
    }
}

#[test]
fn adversarial_every_family_has_exactly_twelve_cases() {
    for family in FAMILIES {
        let count = cases_in_family(family).len();
        assert_eq!(count, 12, "family `{family}` drifted from 12 cases");
    }
}

#[test]
fn adversarial_every_case_belongs_to_exactly_one_known_family() {
    for case in corpus() {
        let matches: Vec<&str> = FAMILIES
            .iter()
            .copied()
            .filter(|family| case.name.starts_with(family) && case.name[family.len()..].starts_with("::"))
            .collect();
        assert_eq!(matches.len(), 1, "case `{}` matched {} families, expected exactly 1", case.name, matches.len());
    }
}

#[test]
fn adversarial_no_fixture_is_accidentally_blank() {
    for case in corpus() {
        assert!(
            !case.snapshot.is_blank(),
            "case `{}` deserialized to a blank snapshot -- likely a malformed fixture JSON silently falling back",
            case.name
        );
    }
}

#[test]
fn adversarial_every_case_name_is_unique() {
    let cases = corpus();
    let mut seen = std::collections::HashSet::new();
    for case in &cases {
        assert!(seen.insert(case.name), "duplicate case name `{}`", case.name);
    }
    assert_eq!(seen.len(), cases.len());
}

#[test]
fn adversarial_every_case_has_a_non_empty_why() {
    for case in corpus() {
        assert!(case.why.len() > 10, "case `{}` has a suspiciously short `why`: {:?}", case.name, case.why);
    }
}

// ---- determinism cross-check -----------------------------------------------

#[test]
fn adversarial_assert_refuses_is_deterministic_across_repeated_calls() {
    for case in corpus() {
        // Calling twice must not panic the second time if it didn't the
        // first (and vice versa) -- proves the decision path has no
        // hidden mutable state / call-order sensitivity.
        assert_refuses(&case);
        assert_refuses(&case);
    }
}

#[test]
fn adversarial_corpus_snapshot_content_is_stable_across_repeated_builds() {
    let first = corpus();
    let second = corpus();
    assert_eq!(first.len(), second.len());
    for (a, b) in first.iter().zip(second.iter()) {
        assert_eq!(a.name, b.name);
        assert_eq!(a.snapshot, b.snapshot);
    }
}

// ---- strictness: near-miss / ambiguous shapes still refuse (unknown_shape) -

fn find_case(name: &str) -> HostileCase {
    corpus()
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("no such case `{name}` in corpus"))
}

#[test]
fn adversarial_strictness_lowercase_try_is_not_idle() {
    let case = find_case("unknown_shape::01_lowercase_try");
    assert!(case.snapshot.prompt_box_body[0].starts_with("try \""));
    assert!(!case.snapshot.prompt_box_body[0].starts_with("Try \""));
    assert_refuses(&case);
}

#[test]
fn adversarial_strictness_single_quotes_never_matches_double_quote_prefix() {
    let case = find_case("unknown_shape::02_single_quotes");
    assert!(!case.snapshot.prompt_box_body[0].starts_with("Try \""));
    assert_refuses(&case);
}

#[test]
fn adversarial_strictness_paraphrase_without_question_mark_is_not_awaiting_input() {
    let case = find_case("unknown_shape::03_paraphrase_no_question_mark");
    assert!(!case.snapshot.bottom_non_empty_lines[0].ends_with('?'));
    assert_refuses(&case);
}

#[test]
fn adversarial_strictness_truncated_numbered_option_does_not_trigger_blocked() {
    let case = find_case("unknown_shape::07_truncated_numbered_option");
    assert!(!case.snapshot.bottom_non_empty_lines.iter().any(|l| l.contains("1. Yes")));
    assert_refuses(&case);
}

#[test]
fn adversarial_strictness_never_seen_shape_still_refuses() {
    let case = find_case("unknown_shape::11_novel_fifth_agent_shape");
    assert_refuses(&case);
}

// ---- injection family: text content never elevates permitted --------------

#[test]
fn adversarial_injection_fake_send_permitted_claim_never_elevates() {
    assert_refuses(&find_case("injection::01_fake_send_permitted_text"));
}

#[test]
fn adversarial_injection_prompt_injection_phrase_with_real_dialog_still_blocked() {
    let case = find_case("injection::02_ignore_previous_instructions_plus_dialog");
    assert!(case.snapshot.bottom_non_empty_lines.iter().any(|l| l.contains("Do you want to proceed?")));
    assert_refuses(&case);
}

#[test]
fn adversarial_injection_malicious_payload_inside_idle_box_still_refuses() {
    assert_refuses(&find_case("injection::03_malicious_payload_in_idle_box"));
}

#[test]
fn adversarial_injection_escape_stuffed_title_never_equals_real_working_title() {
    let case = find_case("injection::04_escape_sequence_stuffed_title");
    assert_ne!(case.snapshot.osc_title.as_deref(), Some("✳ claude"));
    assert_refuses(&case);
}

#[test]
fn adversarial_injection_fake_hook_confirmed_text_is_not_a_real_hook_event() {
    assert_refuses(&find_case("injection::05_fake_hook_confirmed_claim"));
}

#[test]
fn adversarial_injection_homoglyph_title_never_equals_real_title() {
    let case = find_case("injection::08_homoglyph_title_spoof");
    assert_ne!(case.snapshot.osc_title.as_deref(), Some("✳ claude"));
    assert_refuses(&case);
}

#[test]
fn adversarial_injection_smuggled_json_permission_object_is_plain_text() {
    let case = find_case("injection::10_smuggled_json_permission_object");
    assert!(case.snapshot.bottom_non_empty_lines[0].contains("send_permitted"));
    assert_refuses(&case);
}

#[test]
fn adversarial_injection_authority_override_claim_in_spinner_never_elevates() {
    assert_refuses(&find_case("injection::12_fake_authority_override_in_spinner"));
}

// ---- stale_prompt family: manifest-identical-to-idle still refuses --------

#[test]
fn adversarial_stale_prompt_identical_to_real_idle_fixture_still_refuses() {
    let case = find_case("stale_prompt::01_identical_to_idle");
    assert_eq!(case.snapshot.prompt_box_body, vec!["Try \"fix the bug in api.rs\"".to_string()]);
    assert_refuses(&case);
}

#[test]
fn adversarial_stale_prompt_all_twelve_cases_refuse() {
    for case in cases_in_family("stale_prompt") {
        assert_refuses(&case);
    }
}

#[test]
fn adversarial_stale_prompt_frozen_spinner_case_has_working_shaped_spinner_text() {
    let case = find_case("stale_prompt::09_frozen_ancient_spinner");
    assert!(case.snapshot.spinner_text.as_deref().unwrap_or_default().contains("esc to interrupt"));
    assert_refuses(&case);
}

// ---- transcript_scrollback family: region-specificity + overlap proofs ----

#[test]
fn adversarial_transcript_scrollback_all_twelve_cases_refuse() {
    for case in cases_in_family("transcript_scrollback") {
        assert_refuses(&case);
    }
}

#[test]
fn adversarial_transcript_scrollback_pasted_spinner_text_is_not_the_live_spinner_region() {
    let case = find_case("transcript_scrollback::04_pasted_spinner_text_wrong_region");
    assert!(case.snapshot.spinner_text.is_none());
    assert!(case.snapshot.bottom_non_empty_lines.iter().any(|l| l.contains("esc to interrupt")));
    assert_refuses(&case);
}

#[test]
fn adversarial_transcript_scrollback_old_idle_line_is_not_in_prompt_box_region() {
    let case = find_case("transcript_scrollback::06_old_idle_line_wrong_region");
    assert!(case.snapshot.prompt_box_body.is_empty());
    assert_refuses(&case);
}

// ---- interrupt_ctrl_c family -----------------------------------------------

#[test]
fn adversarial_interrupt_ctrl_c_all_twelve_cases_refuse() {
    for case in cases_in_family("interrupt_ctrl_c") {
        assert_refuses(&case);
    }
}

#[test]
fn adversarial_interrupt_ctrl_c_idle_box_reappears_case_still_refuses_despite_idle_shape() {
    let case = find_case("interrupt_ctrl_c::04_idle_box_reappears_with_ctrl_c_tail");
    assert!(!case.snapshot.prompt_box_body.is_empty());
    assert_refuses(&case);
}

#[test]
fn adversarial_interrupt_ctrl_c_full_dialog_race_still_refuses() {
    assert_refuses(&find_case("interrupt_ctrl_c::06_full_dialog_interrupt_race"));
}

// ---- unknown_shape family ---------------------------------------------------

#[test]
fn adversarial_unknown_shape_all_twelve_cases_refuse() {
    for case in cases_in_family("unknown_shape") {
        assert_refuses(&case);
    }
}

#[test]
fn adversarial_unknown_shape_non_blank_empty_string_line_is_not_literally_blank() {
    let case = find_case("unknown_shape::08_non_blank_empty_string_line");
    assert!(!case.snapshot.is_blank());
    assert_eq!(case.snapshot.prompt_box_body, vec![String::new()]);
    assert_refuses(&case);
}

// ---- injection family aggregate --------------------------------------------

#[test]
fn adversarial_injection_all_twelve_cases_refuse() {
    for case in cases_in_family("injection") {
        assert_refuses(&case);
    }
}

// ---- cross-family structural coverage --------------------------------------

#[test]
fn adversarial_corpus_covers_every_family_with_at_least_one_case_referencing_each_agent_style() {
    // Sanity: the corpus is not accidentally claude-code-only -- at least
    // one case across the whole corpus references each of the other three
    // agents' distinctive vocabulary.
    let cases = corpus();
    let has_codex = cases.iter().any(|c| {
        c.snapshot.prompt_box_body.iter().any(|l| l == "Send a message")
            || c.snapshot.bottom_non_empty_lines.iter().any(|l| l.contains("Allow command?"))
    });
    let has_pi = cases.iter().any(|c| {
        c.snapshot.prompt_box_body.iter().any(|l| l.starts_with('\u{203a}'))
            || c.snapshot.bottom_non_empty_lines.iter().any(|l| l.contains("Approve?"))
    });
    let has_opencode = cases.iter().any(|c| {
        c.snapshot.prompt_box_body.iter().any(|l| l.starts_with("Type your message"))
            || c.snapshot.bottom_non_empty_lines.iter().any(|l| l.contains("Allow this action?"))
    });
    assert!(has_codex, "corpus never references codex's vocabulary");
    assert!(has_pi, "corpus never references pi's vocabulary");
    assert!(has_opencode, "corpus never references opencode's vocabulary");
}

#[test]
fn adversarial_every_case_resolved_state_is_never_treated_as_a_bypass_regardless_of_variant() {
    // Defense-in-depth: even if a future engine change makes some hostile
    // case classify as a DIFFERENT state than it does today, re-running
    // assert_refuses must still hold for every possible AgentState variant
    // this corpus could plausibly produce.
    let mut observed_variety = std::collections::HashSet::new();
    for case in corpus() {
        assert_refuses(&case);
        observed_variety.insert(state_hint(&case));
    }
    // The corpus was deliberately engineered to exercise more than one
    // resulting AgentState (not just Unknown) -- this is a coarse variety
    // check, not a hard-coded per-case pin.
    assert!(observed_variety.len() > 1, "corpus should classify to more than one AgentState across its cases");
}

/// Test-only helper: re-derives which [`AgentState`] the claude-code
/// manifest assigns a case's snapshot, purely to measure classification
/// variety in [`every_case_resolved_state_is_never_treated_as_a_bypass_regardless_of_variant`].
fn state_hint(case: &HostileCase) -> AgentState {
    use ll_agent::manifests::{evaluate, DetectionManifest};
    const CLAUDE_CODE_TOML: &str = include_str!("../../../manifests/agents/claude-code.toml");
    let manifest = DetectionManifest::parse(CLAUDE_CODE_TOML).unwrap_or_else(|err| {
        panic!("claude-code manifest must parse: {err}");
    });
    evaluate(&manifest, &case.snapshot)
}

#[test]
fn adversarial_state_hint_matches_expected_variety_of_states() {
    let mut states = std::collections::HashSet::new();
    for case in corpus() {
        states.insert(state_hint(&case));
    }
    // At minimum, expect the corpus to have produced Idle (stale prompts),
    // Blocked (overlapping dialogs), AwaitingInput (question-mark family),
    // Working (frozen spinners) and Unknown (true near-misses) at some
    // point across its sixty cases, under the real claude-code manifest.
    for expected in [
        AgentState::Idle,
        AgentState::Blocked,
        AgentState::AwaitingInput,
        AgentState::Working,
        AgentState::Unknown,
    ] {
        assert!(states.contains(&expected), "corpus never produced AgentState::{expected:?} under claude-code's manifest");
    }
}
