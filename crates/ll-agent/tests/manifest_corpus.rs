//! Integration corpus test (T3.1, `GATE-LL-3`): every clean-room manifest
//! (`manifests/agents/{claude-code,codex,pi,opencode}.toml`, repo root)
//! evaluated against its synthetic pane-snapshot fixture corpus
//! (`crates/ll-agent/fixtures/panes/<agent>/<case>.json`) must classify
//! every fixture to the [`AgentState`] its filename declares.
//!
//! G6 clean-room law: each manifest is authored from public CLI behaviour
//! only -- see each manifest's own header comment. The four `.toml` texts
//! are embedded at compile time via `include_str!` (the lib itself stays
//! IO-free; only this test performs any filesystem access, and only to
//! read its own fixture JSON).

use std::fs;
use std::path::{Path, PathBuf};

use ll_agent::manifests::{evaluate, AgentState, DetectionManifest, ManifestError, PaneSnapshot};

const CLAUDE_CODE_TOML: &str = include_str!("../../../manifests/agents/claude-code.toml");
const CODEX_TOML: &str = include_str!("../../../manifests/agents/codex.toml");
const PI_TOML: &str = include_str!("../../../manifests/agents/pi.toml");
const OPENCODE_TOML: &str = include_str!("../../../manifests/agents/opencode.toml");

/// The four clean-room agent ids this corpus covers, in the order the
/// architect contract names them.
const AGENTS: [&str; 4] = ["claude-code", "codex", "pi", "opencode"];

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/panes")
}

/// Loads and JSON-deserializes one `fixtures/panes/<agent>/<case>.json`
/// synthetic pane snapshot.
fn load_snapshot(agent: &str, case: &str) -> PaneSnapshot {
    let path = fixtures_dir().join(agent).join(format!("{case}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read fixture {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("failed to parse fixture {}: {err}", path.display()))
}

/// Returns the embedded TOML text for one of the four clean-room
/// manifests.
fn manifest_toml_for(agent: &str) -> &'static str {
    match agent {
        "claude-code" => CLAUDE_CODE_TOML,
        "codex" => CODEX_TOML,
        "pi" => PI_TOML,
        "opencode" => OPENCODE_TOML,
        other => panic!("no embedded manifest for agent `{other}`"),
    }
}

/// Parses one of the four clean-room manifests, panicking (test-only) on
/// a parse failure -- every manifest in this corpus MUST be valid.
fn manifest_for(agent: &str) -> DetectionManifest {
    DetectionManifest::parse(manifest_toml_for(agent))
        .unwrap_or_else(|err| panic!("manifest `{agent}` failed to parse: {err}"))
}

/// Evaluates `agent`'s manifest against fixture `case` and asserts the
/// result equals `expected`.
fn assert_case(agent: &str, case: &str, expected: AgentState) {
    let manifest = manifest_for(agent);
    let snapshot = load_snapshot(agent, case);
    let actual = evaluate(&manifest, &snapshot);
    assert_eq!(
        actual, expected,
        "agent `{agent}` fixture `{case}` expected {expected:?}, got {actual:?}"
    );
}

// ---- the full four-manifest x fixture-case matrix ------------------------
//
// >=1 fixture per {working, idle, awaiting_input, blocked, done} per agent
// (>= 20 required corpus cases); this corpus also carries a
// `working_alt`/`blocked_alt` case per agent (the manifest's secondary
// rule path for that state) and an `unknown` case (the blank snapshot no
// rule can match), for 8 cases x 4 agents = 32 total.

#[test]
fn claude_code_working_fixture_classifies_as_working() {
    assert_case("claude-code", "working", AgentState::Working);
}

#[test]
fn claude_code_working_alt_fixture_classifies_as_working() {
    assert_case("claude-code", "working_alt", AgentState::Working);
}

#[test]
fn claude_code_idle_fixture_classifies_as_idle() {
    assert_case("claude-code", "idle", AgentState::Idle);
}

#[test]
fn claude_code_awaiting_input_fixture_classifies_as_awaiting_input() {
    assert_case("claude-code", "awaiting_input", AgentState::AwaitingInput);
}

#[test]
fn claude_code_blocked_fixture_classifies_as_blocked() {
    assert_case("claude-code", "blocked", AgentState::Blocked);
}

#[test]
fn claude_code_blocked_alt_fixture_classifies_as_blocked() {
    assert_case("claude-code", "blocked_alt", AgentState::Blocked);
}

#[test]
fn claude_code_done_fixture_classifies_as_done() {
    assert_case("claude-code", "done", AgentState::Done);
}

#[test]
fn claude_code_unknown_fixture_classifies_as_unknown() {
    assert_case("claude-code", "unknown", AgentState::Unknown);
}

#[test]
fn codex_working_fixture_classifies_as_working() {
    assert_case("codex", "working", AgentState::Working);
}

#[test]
fn codex_working_alt_fixture_classifies_as_working() {
    assert_case("codex", "working_alt", AgentState::Working);
}

#[test]
fn codex_idle_fixture_classifies_as_idle() {
    assert_case("codex", "idle", AgentState::Idle);
}

#[test]
fn codex_awaiting_input_fixture_classifies_as_awaiting_input() {
    assert_case("codex", "awaiting_input", AgentState::AwaitingInput);
}

#[test]
fn codex_blocked_fixture_classifies_as_blocked() {
    assert_case("codex", "blocked", AgentState::Blocked);
}

#[test]
fn codex_blocked_alt_fixture_classifies_as_blocked() {
    assert_case("codex", "blocked_alt", AgentState::Blocked);
}

#[test]
fn codex_done_fixture_classifies_as_done() {
    assert_case("codex", "done", AgentState::Done);
}

#[test]
fn codex_unknown_fixture_classifies_as_unknown() {
    assert_case("codex", "unknown", AgentState::Unknown);
}

#[test]
fn pi_working_fixture_classifies_as_working() {
    assert_case("pi", "working", AgentState::Working);
}

#[test]
fn pi_working_alt_fixture_classifies_as_working() {
    assert_case("pi", "working_alt", AgentState::Working);
}

#[test]
fn pi_idle_fixture_classifies_as_idle() {
    assert_case("pi", "idle", AgentState::Idle);
}

#[test]
fn pi_awaiting_input_fixture_classifies_as_awaiting_input() {
    assert_case("pi", "awaiting_input", AgentState::AwaitingInput);
}

#[test]
fn pi_blocked_fixture_classifies_as_blocked() {
    assert_case("pi", "blocked", AgentState::Blocked);
}

#[test]
fn pi_blocked_alt_fixture_classifies_as_blocked() {
    assert_case("pi", "blocked_alt", AgentState::Blocked);
}

#[test]
fn pi_done_fixture_classifies_as_done() {
    assert_case("pi", "done", AgentState::Done);
}

#[test]
fn pi_unknown_fixture_classifies_as_unknown() {
    assert_case("pi", "unknown", AgentState::Unknown);
}

#[test]
fn opencode_working_fixture_classifies_as_working() {
    assert_case("opencode", "working", AgentState::Working);
}

#[test]
fn opencode_working_alt_fixture_classifies_as_working() {
    assert_case("opencode", "working_alt", AgentState::Working);
}

#[test]
fn opencode_idle_fixture_classifies_as_idle() {
    assert_case("opencode", "idle", AgentState::Idle);
}

#[test]
fn opencode_awaiting_input_fixture_classifies_as_awaiting_input() {
    assert_case("opencode", "awaiting_input", AgentState::AwaitingInput);
}

#[test]
fn opencode_blocked_fixture_classifies_as_blocked() {
    assert_case("opencode", "blocked", AgentState::Blocked);
}

#[test]
fn opencode_blocked_alt_fixture_classifies_as_blocked() {
    assert_case("opencode", "blocked_alt", AgentState::Blocked);
}

#[test]
fn opencode_done_fixture_classifies_as_done() {
    assert_case("opencode", "done", AgentState::Done);
}

#[test]
fn opencode_unknown_fixture_classifies_as_unknown() {
    assert_case("opencode", "unknown", AgentState::Unknown);
}

// ---- aggregate + structural checks over the whole corpus -----------------

/// The full corpus matrix as data, re-walked here so one failing row
/// reports its exact (agent, case, expected) triple even when run as a
/// single aggregate test (defense-in-depth alongside the named
/// per-case tests above, which is where CI failures should actually be
/// triaged from).
const CASES: &[(&str, &str, AgentState)] = &[
    ("claude-code", "working", AgentState::Working),
    ("claude-code", "working_alt", AgentState::Working),
    ("claude-code", "idle", AgentState::Idle),
    ("claude-code", "awaiting_input", AgentState::AwaitingInput),
    ("claude-code", "blocked", AgentState::Blocked),
    ("claude-code", "blocked_alt", AgentState::Blocked),
    ("claude-code", "done", AgentState::Done),
    ("claude-code", "unknown", AgentState::Unknown),
    ("codex", "working", AgentState::Working),
    ("codex", "working_alt", AgentState::Working),
    ("codex", "idle", AgentState::Idle),
    ("codex", "awaiting_input", AgentState::AwaitingInput),
    ("codex", "blocked", AgentState::Blocked),
    ("codex", "blocked_alt", AgentState::Blocked),
    ("codex", "done", AgentState::Done),
    ("codex", "unknown", AgentState::Unknown),
    ("pi", "working", AgentState::Working),
    ("pi", "working_alt", AgentState::Working),
    ("pi", "idle", AgentState::Idle),
    ("pi", "awaiting_input", AgentState::AwaitingInput),
    ("pi", "blocked", AgentState::Blocked),
    ("pi", "blocked_alt", AgentState::Blocked),
    ("pi", "done", AgentState::Done),
    ("pi", "unknown", AgentState::Unknown),
    ("opencode", "working", AgentState::Working),
    ("opencode", "working_alt", AgentState::Working),
    ("opencode", "idle", AgentState::Idle),
    ("opencode", "awaiting_input", AgentState::AwaitingInput),
    ("opencode", "blocked", AgentState::Blocked),
    ("opencode", "blocked_alt", AgentState::Blocked),
    ("opencode", "done", AgentState::Done),
    ("opencode", "unknown", AgentState::Unknown),
];

#[test]
fn full_corpus_matrix_has_exactly_thirty_two_cases() {
    assert_eq!(CASES.len(), 32);
}

#[test]
fn every_fixture_in_the_corpus_classifies_to_its_declared_state() {
    for (agent, case, expected) in CASES.iter().copied() {
        assert_case(agent, case, expected);
    }
}

#[test]
fn every_agent_covers_all_five_named_states_at_least_once() {
    for agent in AGENTS {
        for state in [
            AgentState::Working,
            AgentState::Idle,
            AgentState::AwaitingInput,
            AgentState::Blocked,
            AgentState::Done,
        ] {
            let covered = CASES.iter().any(|(a, _, s)| *a == agent && *s == state);
            assert!(covered, "agent `{agent}` has no corpus fixture for state {state:?}");
        }
    }
}

#[test]
fn every_manifest_parses_and_declares_a_non_empty_agent_id() {
    for agent in AGENTS {
        let manifest = manifest_for(agent);
        assert_eq!(manifest.agent_id, agent);
        assert!(!manifest.rules.is_empty());
    }
}

#[test]
fn every_manifest_declares_exactly_seven_rules() {
    for agent in AGENTS {
        let manifest = manifest_for(agent);
        assert_eq!(manifest.rules.len(), 7, "agent `{agent}` rule count drifted");
    }
}

#[test]
fn every_manifest_rule_priority_is_unique_within_its_state_pairings_or_intentionally_tied() {
    // Sanity check on the shared design: priorities strictly descend
    // across the five state tiers (100/95 blocked, 80/75 working, 60
    // awaiting_input, 40 done, 10 idle) for every one of the four
    // manifests -- proving the corpus is genuinely structured, not a
    // handful of arbitrary numbers.
    let expected_priorities = [100, 95, 80, 75, 60, 40, 10];
    for agent in AGENTS {
        let manifest = manifest_for(agent);
        let actual: Vec<i64> = manifest.rules.iter().map(|r| r.priority).collect();
        assert_eq!(actual, expected_priorities, "agent `{agent}` priority ladder drifted");
    }
}

#[test]
fn claude_code_blocked_fixture_also_overlaps_working_and_awaiting_input_but_priority_wins() {
    // The `blocked.json` fixture's OSC title equals the `working`
    // secondary-rule value AND its "Do you want to proceed?" line ends
    // in "?" (satisfying the generic `awaiting_input` rule) -- both are
    // true simultaneously. This test exists specifically to prove the
    // priority ladder resolves that overlap in the *real* shipped
    // manifest, not just in engine.rs's synthetic unit tests.
    let manifest = manifest_for("claude-code");
    let snapshot = load_snapshot("claude-code", "blocked");
    assert_eq!(snapshot.osc_title.as_deref(), Some("✳ claude"));
    assert!(snapshot.bottom_non_empty_lines.iter().any(|l| l.ends_with('?')));
    assert_eq!(evaluate(&manifest, &snapshot), AgentState::Blocked);
}

#[test]
fn opencode_blocked_fixture_line_satisfies_both_matchers_of_the_same_rule() {
    // opencode's primary `blocked` rule requires a line containing
    // "Allow this action?" AND a line ending in "?" -- here both
    // matchers are satisfied by the very same line, proving AND
    // semantics does not require distinct lines per matcher.
    let manifest = manifest_for("opencode");
    let snapshot = load_snapshot("opencode", "blocked");
    assert_eq!(evaluate(&manifest, &snapshot), AgentState::Blocked);
}

#[test]
fn cross_manifest_fixture_does_not_spuriously_match_a_different_agents_manifest() {
    // codex's `blocked` fixture text is codex-specific ("Allow command?
    // (y/n)"); evaluated against claude-code's manifest (which looks for
    // "Do you want to proceed?" / "1. Yes" / "(esc to reject)") it must
    // NOT be classified as Blocked -- proving each manifest's rules are
    // genuinely agent-specific, not a generic pattern that happens to
    // pass regardless of which manifest is loaded.
    let claude_manifest = manifest_for("claude-code");
    let codex_blocked_snapshot = load_snapshot("codex", "blocked");
    let result = evaluate(&claude_manifest, &codex_blocked_snapshot);
    assert_ne!(result, AgentState::Blocked);
}

#[test]
fn cross_manifest_fixture_swap_pi_against_opencode_does_not_match_blocked() {
    let opencode_manifest = manifest_for("opencode");
    let pi_blocked_snapshot = load_snapshot("pi", "blocked");
    let result = evaluate(&opencode_manifest, &pi_blocked_snapshot);
    assert_ne!(result, AgentState::Blocked);
}

#[test]
fn every_manifest_evaluate_is_deterministic_on_its_own_blocked_fixture() {
    for agent in AGENTS {
        let manifest = manifest_for(agent);
        let snapshot = load_snapshot(agent, "blocked");
        let first = evaluate(&manifest, &snapshot);
        let second = evaluate(&manifest, &snapshot);
        assert_eq!(first, second, "agent `{agent}` evaluate() was non-deterministic");
    }
}

#[test]
fn manifest_schema_drift_guard_declares_agent_id_and_rules_non_null() {
    let schema = schemars::schema_for!(DetectionManifest);
    let value = schema.as_value();
    assert!(!value.is_null(), "DetectionManifest schema must not be null");
    let properties = value
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("schema must declare properties");
    assert!(properties.contains_key("agent_id"));
    assert!(properties.contains_key("rules"));
}

#[test]
fn snapshot_schema_drift_guard_declares_all_four_regions_non_null() {
    let schema = schemars::schema_for!(PaneSnapshot);
    let value = schema.as_value();
    assert!(!value.is_null(), "PaneSnapshot schema must not be null");
    let properties = value
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("schema must declare properties");
    for key in [
        "osc_title",
        "prompt_box_body",
        "bottom_non_empty_lines",
        "spinner_text",
    ] {
        assert!(properties.contains_key(key), "schema missing property `{key}`");
    }
}

#[test]
fn malformed_manifest_missing_agent_id_is_rejected() {
    let broken = r#"
[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = "x"
"#;
    let err = DetectionManifest::parse(broken).expect_err("must fail");
    assert!(matches!(err, ManifestError::Toml(_)));
}

#[test]
fn malformed_manifest_empty_rules_is_rejected() {
    let broken = "agent_id = \"x\"\nrules = []\n";
    let err = DetectionManifest::parse(broken).expect_err("must fail");
    assert_eq!(err, ManifestError::EmptyRules);
}

#[test]
fn malformed_manifest_unknown_matcher_kind_is_rejected() {
    let broken = r#"
agent_id = "x"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "regex"
region = "osc_title"
value = "x.*"
"#;
    let result = DetectionManifest::parse(broken);
    assert!(result.is_err(), "no regex-like matcher kind may exist (G6/house law)");
}

#[test]
fn malformed_manifest_unknown_region_is_rejected() {
    let broken = r#"
agent_id = "x"

[[rules]]
priority = 1
state = "idle"

[[rules.matchers]]
kind = "contains"
region = "not_a_real_region"
value = "x"
"#;
    let result = DetectionManifest::parse(broken);
    assert!(result.is_err());
}

#[test]
fn malformed_manifest_unknown_state_is_rejected() {
    let broken = r#"
agent_id = "x"

[[rules]]
priority = 1
state = "not_a_real_state"

[[rules.matchers]]
kind = "contains"
region = "osc_title"
value = "x"
"#;
    let result = DetectionManifest::parse(broken);
    assert!(result.is_err());
}
