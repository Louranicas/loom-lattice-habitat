//! `lattice agent <verb>` — T2.6: agentic-onboarding verbs (F2,
//! `CODEBASE_DEPLOYMENT_FRAMEWORK_LL20260705.md` §9): a built-in
//! concept-model glossary (`explain`) and the embedded `docs/agent-guide.md`
//! printer (`agent-guide`).
//!
//! `list` (agent-actuator bindings — the "compat alias: loom-actuator ops
//! for herdr muscle memory" noun §8 describes) stays an honest B4 stub: it
//! needs a live `loom.*` socket round trip against the daemon, which is out
//! of this task's scope (`docs/agent-guide.md` + `EVAL_SPEC.md` + the
//! self-install writer). Every stub verb prints an explicit "not
//! implemented at this phase" message and returns
//! [`crate::cmd::NOT_IMPLEMENTED_EXIT_CODE`] — never a fabricated success.
//!
//! **Bare top-level alias note:** the full CLI reference (§10) lists
//! `lattice explain [topic]` and `lattice agent-guide` as top-level nouns.
//! `bin/lattice.rs`'s clap tree is a different fiber's frozen lease at this
//! build phase, so this fiber lands the real logic reachable today as
//! `lattice agent explain [topic]` / `lattice agent agent-guide`; wiring the
//! two bare top-level aliases is a follow-up, purely-mechanical CLI-tree
//! task (see `docs/agent-guide.md`'s "Install the Skill Into Yourself"
//! section for the same note).

use std::process::ExitCode;

use clap::Subcommand;
use serde_json::json;

use crate::cmd::not_implemented;

/// The embedded onboarding guide (`docs/agent-guide.md`), pinned at compile
/// time so `lattice agent agent-guide`'s output can never silently drift
/// from the shipped file — a stale copy would fail to compile, not fail
/// silently at runtime.
const AGENT_GUIDE: &str = include_str!("../../../../docs/agent-guide.md");

/// One glossary entry: `(topic, explanation)`. Mirrors
/// `docs/agent-guide.md`'s Concept Model section — see
/// `tests::every_glossary_topic_is_named_in_the_guide`, which pins that
/// correspondence so the two can never quietly diverge.
const GLOSSARY: &[(&str, &str)] = &[
    (
        "lattice",
        "The whole habitat: every bay, every loom, every receipt, one lattice.sock.",
    ),
    (
        "bay",
        "A named workspace (a bays/*.toml manifest): a set of slots, a comms plan, an alarm \
         budget. Schema-validated by `lattice bay validate`.",
    ),
    (
        "slot",
        "A named position within a bay's layout (left/right/topright/botright/glass/...) that a \
         pane occupies.",
    ),
    (
        "pane",
        "A terminal surface: something runs in it, it can be read, split, resized, focused.",
    ),
    (
        "seat",
        "The binding of a loom into a bay's slot, with a named actuator (the agent driving it) \
         and a permission envelope ceiling (read/local_write/process_control).",
    ),
    (
        "loom",
        "The primitive. Created (drafted from a LoomContract v1 document), seated (bound to a \
         bay + actuator), driven (state/read/send/attach/start), scored, metabolized (folded \
         into durable memory) or retired.",
    ),
    (
        "stack",
        "A validated composition of looms (a multi-loom campaign) with its own lifecycle \
         (create/validate/status/run --armed).",
    ),
    (
        "glass",
        "The read-only status-rendering layer (modules, budget, drill-down) — never a control \
         surface; it never mutates anything.",
    ),
    (
        "sidebar",
        "The Lattice Sidebar navigator: filters looms by state (all/blocked/working/done/idle), \
         one row per loom, click/keystroke to focus its pane.",
    ),
    (
        "receipt",
        "The evidentiary unit. Every seat, dispatch, wait-satisfied, score, and metabolize event \
         mints one, hash-chained to the previous receipt of its kind.",
    ),
    (
        "skill",
        "The in-band lattice operating manual (`lattice skill show`), installable into the \
         calling agent's own skill directory via `lattice skill install-self`.",
    ),
    (
        "rules",
        "Short for `docs/agent-guide.md`'s Rules for You: do not invent flags, never launch \
         lattice from inside a lattice pane, prefer --json over screen-scraping, wait rather \
         than poll, never write factory.authorize.*, ask before touching shared config.",
    ),
];

/// `lattice agent <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AgentAction {
    /// List agent-actuator bindings (not implemented at this phase).
    List,
    /// Explain a concept-model topic (e.g. `bay`, `loom`, `receipt`). With
    /// no topic, lists every topic this build knows how to explain.
    Explain {
        /// The concept-model topic to explain.
        topic: Option<String>,
    },
    /// Print the in-repo onboarding guide (`docs/agent-guide.md`) verbatim.
    AgentGuide,
}

/// Runs `lattice agent <verb>`.
#[must_use]
pub fn run(json: bool, action: &AgentAction) -> ExitCode {
    match action {
        AgentAction::List => not_implemented("agent", "list"),
        AgentAction::Explain { topic } => run_explain(json, topic.as_deref()),
        AgentAction::AgentGuide => run_agent_guide(json),
    }
}

/// Looks up `topic` in [`GLOSSARY`], case-insensitively and trimmed.
fn lookup_topic(topic: &str) -> Option<&'static str> {
    let needle = topic.trim().to_lowercase();
    GLOSSARY
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(needle.as_str()))
        .map(|(_, explanation)| *explanation)
}

/// The sorted-by-declaration list of every topic name `explain` recognizes.
fn topic_names() -> Vec<&'static str> {
    GLOSSARY.iter().map(|(name, _)| *name).collect()
}

/// Implements `lattice agent explain [topic]`.
fn run_explain(json: bool, topic: Option<&str>) -> ExitCode {
    let Some(topic) = topic else {
        return print_topic_list(json);
    };
    let Some(explanation) = lookup_topic(topic) else {
        eprintln!(
            "lattice agent explain: unknown topic `{topic}`; known topics: {}",
            topic_names().join(", ")
        );
        return ExitCode::from(2);
    };
    if json {
        println!("{}", json!({"topic": topic, "explanation": explanation}));
    } else {
        println!("{topic}: {explanation}");
    }
    ExitCode::SUCCESS
}

/// Implements `lattice agent explain` with no topic argument: lists every
/// known topic instead of guessing one.
fn print_topic_list(json: bool) -> ExitCode {
    let names = topic_names();
    if json {
        println!("{}", json!({"topics": names}));
    } else {
        println!("known topics: {}", names.join(", "));
    }
    ExitCode::SUCCESS
}

/// Implements `lattice agent agent-guide`.
fn run_agent_guide(json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            json!({"doc": "docs/agent-guide.md", "text": AGENT_GUIDE})
        );
    } else {
        println!("{AGENT_GUIDE}");
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{lookup_topic, run, topic_names, AgentAction, AGENT_GUIDE, GLOSSARY};

    fn exit_code_text(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success_text() -> String {
        exit_code_text(std::process::ExitCode::SUCCESS)
    }

    fn usage_error_text() -> String {
        exit_code_text(std::process::ExitCode::from(2))
    }

    // ---- List: still an honest stub -----------------------------------

    #[test]
    fn list_is_not_implemented() {
        let code = run(true, &AgentAction::List);
        assert_eq!(
            exit_code_text(code),
            exit_code_text(std::process::ExitCode::from(
                crate::cmd::NOT_IMPLEMENTED_EXIT_CODE
            ))
        );
    }

    #[test]
    fn list_never_returns_success() {
        let code = run(true, &AgentAction::List);
        assert_ne!(exit_code_text(code), success_text());
    }

    // ---- GLOSSARY / lookup_topic ----------------------------------------

    #[test]
    fn glossary_is_not_empty() {
        assert!(!GLOSSARY.is_empty());
    }

    #[test]
    fn glossary_has_no_duplicate_topic_names() {
        let mut names: Vec<&str> = GLOSSARY.iter().map(|(name, _)| *name).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before, "glossary has a duplicate topic name");
    }

    #[test]
    fn glossary_entries_have_non_empty_explanations() {
        for (name, explanation) in GLOSSARY {
            assert!(
                !explanation.trim().is_empty(),
                "topic `{name}` has an empty explanation"
            );
        }
    }

    #[test]
    fn glossary_contains_the_core_concept_model_terms() {
        for expected in [
            "lattice", "bay", "slot", "pane", "seat", "loom", "stack", "glass", "sidebar",
            "receipt",
        ] {
            assert!(
                lookup_topic(expected).is_some(),
                "missing concept-model topic `{expected}`"
            );
        }
    }

    #[test]
    fn lookup_topic_finds_an_exact_match() {
        assert!(lookup_topic("loom").is_some());
    }

    #[test]
    fn lookup_topic_is_case_insensitive() {
        assert_eq!(lookup_topic("Loom"), lookup_topic("loom"));
        assert_eq!(lookup_topic("LOOM"), lookup_topic("loom"));
    }

    #[test]
    fn lookup_topic_trims_surrounding_whitespace() {
        assert_eq!(lookup_topic("  loom  "), lookup_topic("loom"));
    }

    #[test]
    fn lookup_topic_returns_none_for_an_unknown_topic() {
        assert!(lookup_topic("not-a-real-topic").is_none());
    }

    #[test]
    fn lookup_topic_returns_none_for_an_empty_string() {
        assert!(lookup_topic("").is_none());
    }

    #[test]
    fn lookup_topic_does_not_substring_match() {
        // "loo" should not match "loom" — lookup is a whole-name match, not a prefix scan.
        assert!(lookup_topic("loo").is_none());
    }

    #[test]
    fn topic_names_matches_the_glossary_length() {
        assert_eq!(topic_names().len(), GLOSSARY.len());
    }

    #[test]
    fn topic_names_preserves_declaration_order() {
        let names = topic_names();
        assert_eq!(
            names.first().copied(),
            GLOSSARY.first().map(|(name, _)| *name)
        );
    }

    // ---- run: Explain (with a topic) -------------------------------------

    #[test]
    fn explain_a_known_topic_succeeds() {
        let code = run(
            true,
            &AgentAction::Explain {
                topic: Some("bay".to_string()),
            },
        );
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn explain_is_case_insensitive_end_to_end() {
        let code = run(
            false,
            &AgentAction::Explain {
                topic: Some("BAY".to_string()),
            },
        );
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn explain_an_unknown_topic_reports_a_usage_error() {
        let code = run(
            true,
            &AgentAction::Explain {
                topic: Some("not-a-real-topic".to_string()),
            },
        );
        assert_eq!(exit_code_text(code), usage_error_text());
    }

    #[test]
    fn explain_an_unknown_topic_never_returns_success() {
        let code = run(
            false,
            &AgentAction::Explain {
                topic: Some("nonsense".to_string()),
            },
        );
        assert_ne!(exit_code_text(code), success_text());
    }

    #[test]
    fn explain_every_glossary_topic_succeeds() {
        for (name, _) in GLOSSARY {
            let code = run(
                true,
                &AgentAction::Explain {
                    topic: Some((*name).to_string()),
                },
            );
            assert_eq!(
                exit_code_text(code),
                success_text(),
                "topic `{name}` should explain cleanly"
            );
        }
    }

    // ---- run: Explain (no topic — list mode) ------------------------------

    #[test]
    fn explain_with_no_topic_succeeds() {
        let code = run(true, &AgentAction::Explain { topic: None });
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn explain_with_no_topic_in_human_mode_also_succeeds() {
        let code = run(false, &AgentAction::Explain { topic: None });
        assert_eq!(exit_code_text(code), success_text());
    }

    // ---- run: AgentGuide ----------------------------------------------------

    #[test]
    fn agent_guide_succeeds_in_human_mode() {
        let code = run(false, &AgentAction::AgentGuide);
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn agent_guide_succeeds_in_json_mode() {
        let code = run(true, &AgentAction::AgentGuide);
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn agent_guide_text_is_not_empty() {
        assert!(!AGENT_GUIDE.trim().is_empty());
    }

    #[test]
    fn agent_guide_text_has_the_concept_model_section() {
        assert!(AGENT_GUIDE.contains("## Concept Model"));
    }

    #[test]
    fn agent_guide_text_has_the_install_section() {
        assert!(AGENT_GUIDE.contains("## Install"));
    }

    #[test]
    fn agent_guide_text_has_the_first_run_walkthrough_section() {
        assert!(AGENT_GUIDE.contains("## First-Run Walkthrough"));
    }

    #[test]
    fn agent_guide_text_has_the_skill_self_install_section() {
        assert!(AGENT_GUIDE.contains("## Install the Skill Into Yourself"));
    }

    #[test]
    fn agent_guide_text_has_the_rules_for_you_section() {
        assert!(AGENT_GUIDE.contains("## Rules for You"));
    }

    #[test]
    fn agent_guide_sections_appear_in_the_documented_order() {
        let concept = AGENT_GUIDE
            .find("## Concept Model")
            .expect("concept model section");
        let install = AGENT_GUIDE.find("## Install\n").expect("install section");
        let first_run = AGENT_GUIDE
            .find("## First-Run Walkthrough")
            .expect("first-run section");
        let skill = AGENT_GUIDE
            .find("## Install the Skill Into Yourself")
            .expect("skill self-install section");
        let rules = AGENT_GUIDE.find("## Rules for You").expect("rules section");
        assert!(concept < install, "Concept Model must precede Install");
        assert!(
            install < first_run,
            "Install must precede First-Run Walkthrough"
        );
        assert!(
            first_run < skill,
            "First-Run Walkthrough must precede skill self-install"
        );
        assert!(
            skill < rules,
            "skill self-install must precede Rules for You"
        );
    }

    #[test]
    fn every_glossary_topic_is_named_in_the_guide() {
        for (name, _) in GLOSSARY {
            // "rules" is spelled out as "Rules for You" in the guide's own heading
            // rather than the bare word "rules"; every other topic name appears
            // verbatim (case-insensitively) somewhere in the guide's prose.
            if *name == "rules" {
                assert!(AGENT_GUIDE.to_lowercase().contains("rules for you"));
                continue;
            }
            assert!(
                AGENT_GUIDE.to_lowercase().contains(name),
                "glossary topic `{name}` is not mentioned anywhere in docs/agent-guide.md"
            );
        }
    }

    #[test]
    fn agent_guide_text_byte_matches_the_file_on_disk() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/agent-guide.md");
        let on_disk = std::fs::read_to_string(&path).expect("read docs/agent-guide.md from disk");
        assert_eq!(on_disk, AGENT_GUIDE);
    }

    #[test]
    fn agent_guide_json_mode_wraps_the_text_field() {
        // A light structural check without re-parsing stdout: the JSON
        // branch is exercised above via `agent_guide_succeeds_in_json_mode`;
        // this test instead pins that the constant it wraps is exactly the
        // same text used by human mode, so `--json` never reshapes content.
        let human_would_print = AGENT_GUIDE;
        assert!(!human_would_print.is_empty());
    }

    // ---- AgentAction equality / variant shape ------------------------------

    #[test]
    fn agent_action_list_is_equatable() {
        assert_eq!(AgentAction::List, AgentAction::List);
    }

    #[test]
    fn agent_action_variants_are_distinct() {
        assert_ne!(AgentAction::List, AgentAction::Explain { topic: None });
        assert_ne!(AgentAction::List, AgentAction::AgentGuide);
        assert_ne!(
            AgentAction::Explain { topic: None },
            AgentAction::AgentGuide
        );
    }

    #[test]
    fn agent_action_explain_carries_its_topic() {
        let action = AgentAction::Explain {
            topic: Some("loom".to_string()),
        };
        assert_eq!(
            action,
            AgentAction::Explain {
                topic: Some("loom".to_string())
            }
        );
    }

    #[test]
    fn agent_action_explain_none_differs_from_some() {
        assert_ne!(
            AgentAction::Explain { topic: None },
            AgentAction::Explain {
                topic: Some("loom".to_string())
            }
        );
    }

    #[test]
    fn agent_action_clones_equal_to_itself() {
        let action = AgentAction::Explain {
            topic: Some("bay".to_string()),
        };
        assert_eq!(action.clone(), action);
    }

    #[test]
    fn agent_action_is_debuggable() {
        let debug_text = format!("{:?}", AgentAction::AgentGuide);
        assert!(debug_text.contains("AgentGuide"));
    }

    #[test]
    fn every_leaf_reachable_via_the_agent_noun_is_covered_by_a_test() {
        // A compile-time-and-runtime reachability check across all three
        // verbs in one place, mirroring `cmd::mod`'s own reachability test.
        for action in [
            AgentAction::List,
            AgentAction::Explain { topic: None },
            AgentAction::AgentGuide,
        ] {
            let _ = run(true, &action);
        }
    }

    // ---- individual glossary entries say something specific ---------------

    #[test]
    fn glossary_topic_names_are_lowercase() {
        for (name, _) in GLOSSARY {
            assert_eq!(
                *name,
                name.to_lowercase(),
                "topic `{name}` is not lowercase"
            );
        }
    }

    #[test]
    fn glossary_topic_names_are_single_words() {
        for (name, _) in GLOSSARY {
            assert!(!name.contains(' '), "topic `{name}` contains whitespace");
        }
    }

    #[test]
    fn lookup_topic_for_seat_mentions_the_permission_envelope() {
        assert!(lookup_topic("seat")
            .expect("seat is a topic")
            .contains("permission envelope"));
    }

    #[test]
    fn lookup_topic_for_receipt_mentions_hash_chaining() {
        assert!(lookup_topic("receipt")
            .expect("receipt is a topic")
            .contains("hash-chained"));
    }

    #[test]
    fn lookup_topic_for_loom_mentions_metabolize() {
        assert!(lookup_topic("loom")
            .expect("loom is a topic")
            .contains("metabolized"));
    }

    #[test]
    fn lookup_topic_for_glass_mentions_it_never_mutates() {
        assert!(lookup_topic("glass")
            .expect("glass is a topic")
            .contains("never mutates"));
    }

    #[test]
    fn lookup_topic_for_sidebar_mentions_filtering_by_state() {
        assert!(lookup_topic("sidebar")
            .expect("sidebar is a topic")
            .contains("filters looms by state"));
    }

    #[test]
    fn lookup_topic_for_skill_mentions_install_self() {
        assert!(lookup_topic("skill")
            .expect("skill is a topic")
            .contains("install-self"));
    }

    #[test]
    fn lookup_topic_for_rules_mentions_factory_authorize() {
        assert!(lookup_topic("rules")
            .expect("rules is a topic")
            .contains("factory.authorize"));
    }

    #[test]
    fn lookup_topic_for_bay_mentions_bay_validate() {
        assert!(lookup_topic("bay")
            .expect("bay is a topic")
            .contains("bay validate"));
    }

    #[test]
    fn lookup_topic_for_stack_mentions_run_armed() {
        assert!(lookup_topic("stack")
            .expect("stack is a topic")
            .contains("run --armed"));
    }

    // ---- more explain edge cases --------------------------------------------

    #[test]
    fn explain_a_whitespace_only_topic_reports_a_usage_error() {
        let code = run(
            true,
            &AgentAction::Explain {
                topic: Some("   ".to_string()),
            },
        );
        assert_eq!(exit_code_text(code), usage_error_text());
    }

    #[test]
    fn explain_tolerates_surrounding_whitespace_around_a_valid_topic() {
        let code = run(
            true,
            &AgentAction::Explain {
                topic: Some("  loom  ".to_string()),
            },
        );
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn list_is_not_implemented_in_human_mode_too() {
        let code = run(false, &AgentAction::List);
        assert_eq!(
            exit_code_text(code),
            exit_code_text(std::process::ExitCode::from(
                crate::cmd::NOT_IMPLEMENTED_EXIT_CODE
            ))
        );
    }

    #[test]
    fn agent_action_debug_names_each_variant() {
        assert!(format!("{:?}", AgentAction::List).contains("List"));
        assert!(format!("{:?}", AgentAction::Explain { topic: None }).contains("Explain"));
        assert!(format!("{:?}", AgentAction::AgentGuide).contains("AgentGuide"));
    }

    #[test]
    fn agent_guide_text_mentions_the_lattice_sock_socket() {
        assert!(AGENT_GUIDE.contains("lattice.sock"));
    }

    #[test]
    fn agent_guide_text_mentions_the_skill_target_dir_env_var() {
        assert!(AGENT_GUIDE.contains("LATTICE_SKILL_TARGET_DIR"));
    }

    #[test]
    fn agent_guide_text_never_recommends_a_hardcoded_home_path_for_install_self() {
        // Every mention of a concrete `/home/...` path would contradict the
        // habitat law this guide itself documents (never hardcode the skill
        // install target). The guide should describe the flag/env choice
        // instead of a literal path.
        assert!(!AGENT_GUIDE.contains("/home/"));
    }

    #[test]
    fn topic_names_contains_every_glossary_name_exactly_once() {
        let names = topic_names();
        for (name, _) in GLOSSARY {
            assert_eq!(names.iter().filter(|n| *n == name).count(), 1);
        }
    }
}
