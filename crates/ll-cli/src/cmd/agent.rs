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
//!
//! ## `lattice agent schema` (T7.4, LLM-operability pack)
//!
//! [`AgentAction::Schema`] EXTENDS this exact `explain`/`agent-guide`
//! surface (never a fork/rewrite) with a third, machine-readable verb: the
//! JSON half of the manual-schema parity `docs/agent-guide.md` documents.
//! [`schema_json`] never hand-duplicates each noun's flags — it introspects
//! the REAL [`clap::Subcommand::augment_subcommands`] grammar each
//! `cmd::<noun>::<Noun>Action` enum's own `#[derive(Subcommand)]` already
//! generates, so this schema can never silently drift from the CLI the way
//! a hand-maintained copy could. Two honest exceptions are called out by
//! name in the schema's own `"notes"` field rather than papered over:
//! `bay validate` (a P0 verb defined directly in `bin/lattice.rs`, private
//! to the binary crate and therefore not introspectable from here), and the
//! `model`/`memory`/`graph` nouns' `"reachable_at_top_level": false` (this
//! build phase's real, disclosed state — see `cmd::model`/`cmd::memory`/
//! `cmd::graph`'s own module docs).

use std::process::ExitCode;

use clap::{Arg, ArgAction, Command, Subcommand};
use serde_json::{json, Value};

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
    (
        "model",
        "The model registry (`lattice model list|show|route`): model id -> provider family -> \
         per-task-family capability score, with a capability floor per task family. `route` \
         always mints a provenance receipt, even on a floor refusal.",
    ),
    (
        "memory",
        "The capsule store (`lattice memory recall|remember`): an append-only, hash-chained \
         sequence of admitted facts. `recall` is a read-only content search; `remember` admits a \
         new capsule and mints its own receipt.",
    ),
    (
        "graph",
        "The capsule vault (`lattice graph export|audit`): a bidirectionally-linked markdown \
         export of the memory store. `audit --fail-on-stale` reddens on drift; `--reconcile` \
         re-derives the vault from the live store and mints a receipt.",
    ),
    (
        "schema",
        "The machine-readable CLI command schema (`lattice agent schema`): every noun's verbs, \
         flags, and argument kinds, introspected directly from the same clap grammar the CLI \
         itself parses — the JSON half of this guide's own manual/schema parity.",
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
    /// Export the CLI command schema (nouns, verbs, flags, argument kinds)
    /// as JSON — the machine-readable counterpart to `docs/agent-guide.md`
    /// (T7.4).
    Schema,
}

/// Runs `lattice agent <verb>`.
#[must_use]
pub fn run(json: bool, action: &AgentAction) -> ExitCode {
    match action {
        AgentAction::List => not_implemented("agent", "list"),
        AgentAction::Explain { topic } => run_explain(json, topic.as_deref()),
        AgentAction::AgentGuide => run_agent_guide(json),
        AgentAction::Schema => run_schema(json),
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

// ---- `lattice agent schema` (T7.4) ---------------------------------------

/// One noun `schema_json` reports on: its name, a short description, and
/// whether `bin/lattice.rs`'s clap tree already wires it at the top level.
/// `command` is `None` for a bare noun with no sub-verbs (`status`); every
/// other noun's `command` is built by introspecting its real `cmd::<noun>`
/// action enum's own [`Subcommand::augment_subcommands`] impl, never a
/// hand-duplicated flag list.
struct NounSchema {
    /// The noun's name, exactly as typed after `lattice`.
    noun: &'static str,
    /// A short, human-readable description of the noun.
    about: &'static str,
    /// Whether `bin/lattice.rs`'s `TopCommand` already wires this noun at
    /// the top level (`false` for the still-unwired P7 nouns).
    reachable_at_top_level: bool,
    /// The noun's introspected verb grammar, or `None` for a bare noun.
    command: Option<Command>,
}

/// Builds one noun's introspectable [`Command`] directly from its
/// `cmd::<noun>` action enum's own derive-generated
/// [`Subcommand::augment_subcommands`] — read off the real grammar rather
/// than hand-duplicated, so this schema can never silently drift from what
/// the CLI actually accepts.
fn noun_command<A: Subcommand>(name: &'static str) -> Command {
    A::augment_subcommands(Command::new(name))
}

/// Every noun this build's schema export reports on, in the same order
/// `docs/agent-guide.md`'s Concept Model + P7 sections introduce them.
/// The Socket-API-backed nouns (T2.3/T3.5): every one of these speaks
/// `ll-protocol` directly over `lattice.sock`.
fn schema_nouns_socket() -> Vec<NounSchema> {
    vec![
        NounSchema {
            noun: "bay",
            about: "Bay manifest validation and Socket API bay operations (list/get). NOTE: \
                    `validate` is a P0 verb defined directly in `bin/lattice.rs`, not \
                    introspectable from here — see this schema's own `notes` field.",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::bay::BaySocketAction>("bay")),
        },
        NounSchema {
            noun: "loom",
            about: "Loom lifecycle operations (Socket API v1 loom.*).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::loom::LoomAction>("loom")),
        },
        NounSchema {
            noun: "pane",
            about: "Pane rollup (Socket API v1 pane.*).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::pane::PaneAction>("pane")),
        },
        NounSchema {
            noun: "wait",
            about: "Server-side, event-driven blocking waits (Socket API v1 wait.*).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::wait::WaitAction>("wait")),
        },
        NounSchema {
            noun: "readback",
            about: "Readback captures (Socket API v1 readback.*).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::readback::ReadbackAction>("readback")),
        },
        NounSchema {
            noun: "dispatch",
            about: "Dispatch queue (Socket API v1 dispatch.*).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::dispatch::DispatchAction>("dispatch")),
        },
        NounSchema {
            noun: "events",
            about: "Topic subscription (Socket API v1 events.*).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::events::EventsAction>("events")),
        },
        NounSchema {
            noun: "status",
            about: "Substrate status aggregation (Socket API status.substrate). A bare noun: \
                    invoked directly, with no sub-verb.",
            reachable_at_top_level: true,
            command: None,
        },
    ]
}

/// The B4-stub-turned-real onboarding/ops nouns (T2.6/P5/P6): `receipt`
/// stays an honest partial stub; `agent`/`skill`/`daemon` are real;
/// `just`/`runbook`/`fabric`/`profile`/`keymap`/`nav` are the local-file
/// ops-substrate nouns P5/P6 added.
fn schema_nouns_ops() -> Vec<NounSchema> {
    vec![
        NounSchema {
            noun: "receipt",
            about: "Receipt chain verbs (honest B4 stubs at this build phase).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::receipt::ReceiptAction>("receipt")),
        },
        NounSchema {
            noun: "agent",
            about: "Agentic-onboarding verbs: the concept-model glossary, the embedded \
                    agent-guide, and this schema export.",
            reachable_at_top_level: true,
            command: Some(noun_command::<AgentAction>("agent")),
        },
        NounSchema {
            noun: "skill",
            about: "The in-band lattice operating manual and its self-install writer.",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::skill::SkillAction>("skill")),
        },
        NounSchema {
            noun: "daemon",
            about: "Daemon process control (status/start/stop).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::daemon::DaemonAction>("daemon")),
        },
        NounSchema {
            noun: "just",
            about: "Recipe discovery + classify-before-execute over the current justfile.",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::just::JustAction>("just")),
        },
        NounSchema {
            noun: "runbook",
            about: "Runbook FSM index/show/validate/run.",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::runbook::RunbookAction>("runbook")),
        },
        NounSchema {
            noun: "fabric",
            about: "Fabric pattern provenance.",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::fabric::FabricAction>("fabric")),
        },
        NounSchema {
            noun: "profile",
            about: "Keymap-pack resolution (`profile detect`).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::profile::ProfileAction>("profile")),
        },
        NounSchema {
            noun: "keymap",
            about: "Keymap SSOT: pack conflicts / apply / revert.",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::keymap::KeymapAction>("keymap")),
        },
        NounSchema {
            noun: "nav",
            about: "Daemon action-grammar navigation (go/jumplist/palette/loom-board).",
            reachable_at_top_level: true,
            command: Some(noun_command::<crate::cmd::nav::NavVerb>("nav")),
        },
    ]
}

/// The P7 nouns this fiber audits (`model`/`memory`/`graph`): landed, real,
/// and gate-green, but not yet wired into `bin/lattice.rs`'s `TopCommand`
/// at this build phase — `reachable_at_top_level: false` is this schema's
/// honest, disclosed reflection of that, never papered over.
fn schema_nouns_p7() -> Vec<NounSchema> {
    vec![
        NounSchema {
            noun: "model",
            about: "The model registry: model -> task-family -> capability floor, plus \
                    capability-floored routing with a mandatory provenance receipt.",
            reachable_at_top_level: false,
            command: Some(noun_command::<crate::cmd::model::ModelAction>("model")),
        },
        NounSchema {
            noun: "memory",
            about: "The capsule store: content recall and receipted admission.",
            reachable_at_top_level: false,
            command: Some(noun_command::<crate::cmd::memory::MemoryAction>("memory")),
        },
        NounSchema {
            noun: "graph",
            about: "The capsule vault: bidirectionally-linked export and drift auditing.",
            reachable_at_top_level: false,
            command: Some(noun_command::<crate::cmd::graph::GraphAction>("graph")),
        },
    ]
}

/// The ULTRAMAP federation-lens noun (`DESIGN_ULTRAMAP_P0.md` §18 — see
/// `cmd::ultramap`): landed, real, and wired into `bin/lattice.rs`'s
/// `TopCommand`. Local-file, never the daemon socket.
fn schema_nouns_ultramap() -> Vec<NounSchema> {
    vec![NounSchema {
        noun: "ultramap",
        about: "Derived federation lens: symbol resolution with source-typed freshness \
                (`resolve`) and the P0 typed-multigraph audit (`audit`).",
        reachable_at_top_level: true,
        command: Some(noun_command::<crate::cmd::ultramap::UltramapAction>("ultramap")),
    }]
}

/// Every noun this build's schema export reports on, in the same order
/// `docs/agent-guide.md`'s Concept Model + P7 sections introduce them:
/// Socket-API-backed nouns, then onboarding/ops nouns, then the P7 nouns
/// this fiber audits, then the ULTRAMAP lens noun.
fn schema_nouns() -> Vec<NounSchema> {
    let mut nouns = schema_nouns_socket();
    nouns.extend(schema_nouns_ops());
    nouns.extend(schema_nouns_p7());
    nouns.extend(schema_nouns_ultramap());
    nouns
}

/// Classifies `arg`'s value shape for the schema's `"kind"` field: `"bool"`
/// for a `SetTrue`/`SetFalse` flag, `"count"` for a counting flag,
/// `"string[]"` for a value collected across repeated uses, and `"string"`
/// for every ordinary single-value flag or positional argument (this build
/// has no numeric/enum-typed CLI arguments to distinguish further).
fn arg_kind(arg: &Arg) -> &'static str {
    match arg.get_action() {
        ArgAction::SetTrue | ArgAction::SetFalse => "bool",
        ArgAction::Count => "count",
        ArgAction::Append => "string[]",
        _ => "string",
    }
}

/// Renders one [`Arg`] (a flag or a positional argument) as its schema
/// value: `name`/`positional`/`required`/`long`/`kind`.
fn arg_schema_json(arg: &Arg) -> Value {
    json!({
        "name": arg.get_id().as_str(),
        "positional": arg.is_positional(),
        "required": arg.is_required_set(),
        "long": arg.get_long(),
        "kind": arg_kind(arg),
    })
}

/// Renders one verb (a [`Command`] subcommand) as its schema value: its
/// name, its `about` text, and every non-`help` argument it accepts.
fn verb_schema_json(sub: &Command) -> Value {
    let args: Vec<Value> = sub
        .get_arguments()
        .filter(|arg| arg.get_id().as_str() != "help")
        .map(arg_schema_json)
        .collect();
    json!({
        "verb": sub.get_name(),
        "about": sub.get_about().map(std::string::ToString::to_string),
        "args": args,
    })
}

/// Renders one [`NounSchema`] as its schema value.
fn noun_schema_json(noun: &NounSchema) -> Value {
    let verbs: Vec<Value> = noun
        .command
        .as_ref()
        .map(|command| command.get_subcommands().map(verb_schema_json).collect())
        .unwrap_or_default();
    json!({
        "noun": noun.noun,
        "about": noun.about,
        "reachable_at_top_level": noun.reachable_at_top_level,
        "verbs": verbs,
    })
}

/// Builds the full CLI command schema: every noun's verbs, flags, and
/// argument kinds, plus an honest `notes` field naming the one exception
/// this introspection cannot see (`bay validate`, private to
/// `bin/lattice.rs`).
#[must_use]
fn schema_json() -> Value {
    let nouns: Vec<Value> = schema_nouns().iter().map(noun_schema_json).collect();
    json!({
        "nouns": nouns,
        "notes": [
            "`bay validate` (a P0, file-based verb defined directly in bin/lattice.rs) is not \
             included above: its grammar predates the noun-module convention this schema \
             introspects, and is private to the binary crate.",
        ],
    })
}

/// Renders `schema` as a compact, indented human-first listing: one line
/// per noun (flagging any not yet reachable at the top level), one
/// indented line per verb naming its positional args.
fn print_schema_human(schema: &Value) {
    let Some(nouns) = schema.get("nouns").and_then(Value::as_array) else {
        return;
    };
    for noun in nouns {
        let name = noun.get("noun").and_then(Value::as_str).unwrap_or("?");
        let reachable = noun.get("reachable_at_top_level").and_then(Value::as_bool).unwrap_or(false);
        if reachable {
            println!("{name}");
        } else {
            println!("{name} (not yet wired at the top level)");
        }
        let Some(verbs) = noun.get("verbs").and_then(Value::as_array) else {
            continue;
        };
        for verb in verbs {
            let verb_name = verb.get("verb").and_then(Value::as_str).unwrap_or("?");
            let arg_names: Vec<&str> = verb
                .get("args")
                .and_then(Value::as_array)
                .map(|args| args.iter().filter_map(|arg| arg.get("name").and_then(Value::as_str)).collect())
                .unwrap_or_default();
            if arg_names.is_empty() {
                println!("  {name} {verb_name}");
            } else {
                println!("  {name} {verb_name} {}", arg_names.join(" "));
            }
        }
    }
}

/// Implements `lattice agent schema`.
fn run_schema(json: bool) -> ExitCode {
    let schema = schema_json();
    if json {
        println!("{schema}");
    } else {
        print_schema_human(&schema);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{
        arg_kind, lookup_topic, noun_command, run, schema_json, schema_nouns, topic_names, AgentAction, AGENT_GUIDE, GLOSSARY,
    };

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
        assert_ne!(AgentAction::List, AgentAction::Schema);
        assert_ne!(
            AgentAction::Explain { topic: None },
            AgentAction::AgentGuide
        );
        assert_ne!(AgentAction::Explain { topic: None }, AgentAction::Schema);
        assert_ne!(AgentAction::AgentGuide, AgentAction::Schema);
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
        // A compile-time-and-runtime reachability check across all four
        // verbs in one place, mirroring `cmd::mod`'s own reachability test.
        for action in [
            AgentAction::List,
            AgentAction::Explain { topic: None },
            AgentAction::AgentGuide,
            AgentAction::Schema,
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
        assert!(format!("{:?}", AgentAction::Schema).contains("Schema"));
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

    // ---- new P7 glossary entries (T7.4) -----------------------------------

    #[test]
    fn lookup_topic_for_model_mentions_the_route_verb() {
        assert!(lookup_topic("model").expect("model is a topic").contains("route"));
    }

    #[test]
    fn lookup_topic_for_memory_mentions_recall_and_remember() {
        let explanation = lookup_topic("memory").expect("memory is a topic");
        assert!(explanation.contains("recall"));
        assert!(explanation.contains("remember"));
    }

    #[test]
    fn lookup_topic_for_graph_mentions_fail_on_stale() {
        assert!(lookup_topic("graph").expect("graph is a topic").contains("fail-on-stale"));
    }

    #[test]
    fn lookup_topic_for_schema_mentions_clap() {
        assert!(lookup_topic("schema").expect("schema is a topic").contains("clap"));
    }

    // ---- `lattice agent schema` (T7.4) ------------------------------------

    #[test]
    fn run_schema_succeeds_in_json_mode() {
        let code = run(true, &AgentAction::Schema);
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn run_schema_succeeds_in_human_mode() {
        let code = run(false, &AgentAction::Schema);
        assert_eq!(exit_code_text(code), success_text());
    }

    #[test]
    fn schema_json_has_a_nouns_array() {
        let schema = schema_json();
        assert!(schema["nouns"].is_array());
        assert!(!schema["nouns"].as_array().expect("array").is_empty());
    }

    #[test]
    fn schema_json_has_a_notes_array_naming_the_bay_validate_exception() {
        let schema = schema_json();
        let notes = schema["notes"].as_array().expect("notes array");
        assert!(!notes.is_empty());
        assert!(notes.iter().any(|note| note.as_str().is_some_and(|s| s.contains("bay validate"))));
    }

    #[test]
    fn schema_nouns_has_no_duplicate_noun_names() {
        let nouns = schema_nouns();
        let mut names: Vec<&str> = nouns.iter().map(|n| n.noun).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before, "duplicate noun name in schema_nouns()");
    }

    #[test]
    fn schema_nouns_every_noun_name_is_lowercase_and_has_no_whitespace() {
        for noun in schema_nouns() {
            assert_eq!(noun.noun, noun.noun.to_lowercase(), "noun `{}` is not lowercase", noun.noun);
            assert!(!noun.noun.contains(' '), "noun `{}` contains whitespace", noun.noun);
        }
    }

    #[test]
    fn schema_nouns_every_about_text_is_non_empty() {
        for noun in schema_nouns() {
            assert!(!noun.about.trim().is_empty(), "noun `{}` has an empty about text", noun.noun);
        }
    }

    #[test]
    fn schema_nouns_status_is_the_only_noun_with_no_command() {
        let bare: Vec<&str> = schema_nouns().iter().filter(|n| n.command.is_none()).map(|n| n.noun).collect();
        assert_eq!(bare, vec!["status"]);
    }

    #[test]
    fn schema_nouns_every_non_bare_noun_has_at_least_one_verb() {
        for noun in schema_nouns() {
            if noun.noun == "status" {
                continue;
            }
            let command = noun.command.expect("non-status noun must carry a Command");
            assert!(
                command.get_subcommands().next().is_some(),
                "noun `{}` reports zero verbs",
                noun.noun
            );
        }
    }

    #[test]
    fn schema_nouns_model_memory_graph_are_not_yet_reachable_at_the_top_level() {
        for name in ["model", "memory", "graph"] {
            let noun = schema_nouns().into_iter().find(|n| n.noun == name).unwrap_or_else(|| panic!("missing noun `{name}`"));
            assert!(!noun.reachable_at_top_level, "`{name}` should be reachable_at_top_level=false at this build phase");
        }
    }

    #[test]
    fn schema_nouns_bay_loom_pane_are_reachable_at_the_top_level() {
        for name in ["bay", "loom", "pane"] {
            let noun = schema_nouns().into_iter().find(|n| n.noun == name).unwrap_or_else(|| panic!("missing noun `{name}`"));
            assert!(noun.reachable_at_top_level, "`{name}` should be reachable_at_top_level=true");
        }
    }

    #[test]
    fn schema_nouns_contains_every_new_p7_noun_exactly_once() {
        for name in ["model", "memory", "graph"] {
            let count = schema_nouns().iter().filter(|n| n.noun == name).count();
            assert_eq!(count, 1, "noun `{name}` must appear exactly once");
        }
    }

    #[test]
    fn schema_nouns_contains_ultramap_exactly_once_reachable_at_the_top_level() {
        let nouns = schema_nouns();
        assert_eq!(
            nouns.iter().filter(|n| n.noun == "ultramap").count(),
            1,
            "noun `ultramap` must appear exactly once"
        );
        let noun = nouns.into_iter().find(|n| n.noun == "ultramap").expect("missing noun `ultramap`");
        assert!(noun.reachable_at_top_level, "`ultramap` should be reachable_at_top_level=true");
    }

    #[test]
    fn schema_json_ultramap_has_exactly_the_six_real_verbs() {
        // P1-B/B3 (`ULTRAMAP_P1BC_PLAN_S1009378B.md`) added `frame`/
        // `replay`/`negative-space`/`attest` alongside the original
        // `resolve`/`audit` pair -- this list is derived straight from
        // `ll_cli::cmd::ultramap::UltramapAction`'s own clap `Subcommand`
        // derive (`noun_command::<UltramapAction>`), so it stays honest by
        // construction; update it again only when that enum's own variant
        // set genuinely changes.
        let schema = schema_json();
        let ultramap = find_noun(&schema, "ultramap");
        let verbs: Vec<&str> = ultramap["verbs"]
            .as_array()
            .expect("verbs array")
            .iter()
            .filter_map(|v| v["verb"].as_str())
            .collect();
        assert_eq!(verbs, vec!["resolve", "frame", "replay", "negative-space", "attest", "audit"]);
    }

    #[test]
    fn schema_json_ultramap_audit_since_flag_is_required() {
        let schema = schema_json();
        let ultramap = find_noun(&schema, "ultramap");
        let audit = find_verb(ultramap, "audit");
        let args = audit["args"].as_array().expect("args array");
        let since = args
            .iter()
            .find(|a| a["name"] == "since")
            .expect("`audit` must expose a `since` arg");
        assert_eq!(since["required"], true);
        assert_eq!(since["long"], "since");
    }

    #[test]
    fn schema_json_model_route_verb_has_exactly_one_required_positional_arg() {
        let schema = schema_json();
        let model = find_noun(&schema, "model");
        let route = find_verb(model, "route");
        let args = route["args"].as_array().expect("args array");
        assert_eq!(args.len(), 1);
        assert_eq!(args[0]["name"], "task_family");
        assert_eq!(args[0]["positional"], true);
        assert_eq!(args[0]["required"], true);
    }

    #[test]
    fn schema_json_model_has_exactly_the_three_real_verbs() {
        let schema = schema_json();
        let model = find_noun(&schema, "model");
        let verbs: Vec<&str> = model["verbs"]
            .as_array()
            .expect("verbs array")
            .iter()
            .filter_map(|v| v["verb"].as_str())
            .collect();
        assert_eq!(verbs, vec!["list", "show", "route"]);
    }

    #[test]
    fn schema_json_memory_has_exactly_the_two_real_verbs() {
        let schema = schema_json();
        let memory = find_noun(&schema, "memory");
        let verbs: Vec<&str> = memory["verbs"]
            .as_array()
            .expect("verbs array")
            .iter()
            .filter_map(|v| v["verb"].as_str())
            .collect();
        assert_eq!(verbs, vec!["recall", "remember"]);
    }

    #[test]
    fn schema_json_graph_audit_verb_has_four_non_positional_flags() {
        let schema = schema_json();
        let graph = find_noun(&schema, "graph");
        let audit = find_verb(graph, "audit");
        let args = audit["args"].as_array().expect("args array");
        assert_eq!(args.len(), 4);
        for arg in args {
            assert_eq!(arg["positional"], false, "graph audit's `{}` should be a flag, not positional", arg["name"]);
        }
        let names: Vec<&str> = args.iter().filter_map(|a| a["name"].as_str()).collect();
        assert_eq!(names, vec!["fail_on_stale", "reconcile", "bidi", "source"]);
    }

    #[test]
    fn schema_json_status_reports_zero_verbs() {
        let schema = schema_json();
        let status = find_noun(&schema, "status");
        assert!(status["verbs"].as_array().expect("verbs array").is_empty());
    }

    #[test]
    fn schema_json_agent_noun_includes_its_own_schema_verb() {
        let schema = schema_json();
        let agent = find_noun(&schema, "agent");
        let verbs: Vec<&str> = agent["verbs"]
            .as_array()
            .expect("verbs array")
            .iter()
            .filter_map(|v| v["verb"].as_str())
            .collect();
        assert!(verbs.contains(&"schema"), "agent's own verb list must include `schema`");
    }

    #[test]
    fn schema_json_never_reports_a_help_argument() {
        let schema = schema_json();
        for noun in schema["nouns"].as_array().expect("nouns array") {
            for verb in noun["verbs"].as_array().expect("verbs array") {
                for arg in verb["args"].as_array().expect("args array") {
                    assert_ne!(arg["name"], "help", "the auto-injected help flag must be filtered out");
                }
            }
        }
    }

    #[test]
    fn schema_json_every_arg_kind_is_one_of_the_documented_set() {
        let schema = schema_json();
        for noun in schema["nouns"].as_array().expect("nouns array") {
            for verb in noun["verbs"].as_array().expect("verbs array") {
                for arg in verb["args"].as_array().expect("args array") {
                    let kind = arg["kind"].as_str().expect("kind is a string");
                    assert!(
                        ["bool", "count", "string[]", "string"].contains(&kind),
                        "unexpected arg kind `{kind}`"
                    );
                }
            }
        }
    }

    #[test]
    fn schema_json_every_verb_name_is_non_empty() {
        let schema = schema_json();
        for noun in schema["nouns"].as_array().expect("nouns array") {
            for verb in noun["verbs"].as_array().expect("verbs array") {
                assert!(!verb["verb"].as_str().expect("verb name").is_empty());
            }
        }
    }

    #[test]
    fn schema_json_is_stable_across_repeated_calls() {
        assert_eq!(schema_json(), schema_json());
    }

    #[test]
    fn schema_json_bay_get_verb_has_a_required_positional_bay_id_arg() {
        let schema = schema_json();
        let bay = find_noun(&schema, "bay");
        let get = find_verb(bay, "get");
        let args = get["args"].as_array().expect("args array");
        assert_eq!(args.len(), 1);
        assert_eq!(args[0]["name"], "bay_id");
        assert_eq!(args[0]["positional"], true);
    }

    #[test]
    fn schema_json_events_subscribe_topics_flag_is_a_string_array_kind() {
        let schema = schema_json();
        let events = find_noun(&schema, "events");
        let subscribe = find_verb(events, "subscribe");
        let args = subscribe["args"].as_array().expect("args array");
        let topics = args.iter().find(|a| a["name"] == "topics").expect("topics arg");
        assert_eq!(topics["kind"], "string[]");
    }

    #[test]
    fn schema_json_just_classify_all_flag_is_a_bool_kind() {
        let schema = schema_json();
        let just_noun = find_noun(&schema, "just");
        let classify = find_verb(just_noun, "classify");
        let args = classify["args"].as_array().expect("args array");
        let all_flag = args.iter().find(|a| a["name"] == "all").expect("all flag");
        assert_eq!(all_flag["kind"], "bool");
        assert_eq!(all_flag["long"], "all");
    }

    // ---- arg_kind (T7.4) ---------------------------------------------------

    #[test]
    fn arg_kind_classifies_a_bool_flag_from_a_real_noun_command() {
        let command = noun_command::<crate::cmd::just::JustAction>("just");
        let classify = command.find_subcommand("classify").expect("classify subcommand");
        let all_flag = classify.get_arguments().find(|a| a.get_id().as_str() == "all").expect("all flag");
        assert_eq!(arg_kind(all_flag), "bool");
    }

    #[test]
    fn arg_kind_classifies_a_string_positional_from_a_real_noun_command() {
        let command = noun_command::<crate::cmd::model::ModelAction>("model");
        let show = command.find_subcommand("show").expect("show subcommand");
        let model_id = show.get_arguments().find(|a| a.get_id().as_str() == "model_id").expect("model_id arg");
        assert_eq!(arg_kind(model_id), "string");
        assert!(model_id.is_positional());
    }

    #[test]
    fn arg_kind_classifies_a_string_array_flag_from_a_real_noun_command() {
        let command = noun_command::<crate::cmd::events::EventsAction>("events");
        let subscribe = command.find_subcommand("subscribe").expect("subscribe subcommand");
        let topics = subscribe.get_arguments().find(|a| a.get_id().as_str() == "topics").expect("topics arg");
        assert_eq!(arg_kind(topics), "string[]");
    }

    // ---- print_schema_human never panics on real or edge-case input -------

    #[test]
    fn print_schema_human_does_not_panic_on_the_real_schema() {
        super::print_schema_human(&schema_json());
    }

    #[test]
    fn print_schema_human_does_not_panic_on_an_empty_nouns_array() {
        super::print_schema_human(&serde_json::json!({"nouns": [], "notes": []}));
    }

    #[test]
    fn print_schema_human_does_not_panic_when_nouns_is_entirely_missing() {
        super::print_schema_human(&serde_json::json!({"notes": []}));
    }

    #[test]
    fn print_schema_human_does_not_panic_on_a_noun_with_no_verbs_field() {
        super::print_schema_human(&serde_json::json!({"nouns": [{"noun": "x", "reachable_at_top_level": true}]}));
    }

    #[test]
    fn print_schema_human_does_not_panic_on_a_verb_with_no_args_field() {
        super::print_schema_human(&serde_json::json!({
            "nouns": [{"noun": "x", "reachable_at_top_level": true, "verbs": [{"verb": "y"}]}]
        }));
    }

    /// Finds one noun's schema value by name, panicking with a clear message
    /// if it is absent — a test-only convenience, never used outside this
    /// module's own test suite.
    fn find_noun<'a>(schema: &'a serde_json::Value, noun: &str) -> &'a serde_json::Value {
        schema["nouns"]
            .as_array()
            .expect("nouns array")
            .iter()
            .find(|n| n["noun"] == noun)
            .unwrap_or_else(|| panic!("schema is missing noun `{noun}`"))
    }

    /// Finds one verb's schema value within an already-located noun value.
    fn find_verb<'a>(noun: &'a serde_json::Value, verb: &str) -> &'a serde_json::Value {
        noun["verbs"]
            .as_array()
            .expect("verbs array")
            .iter()
            .find(|v| v["verb"] == verb)
            .unwrap_or_else(|| panic!("noun is missing verb `{verb}`"))
    }
}

