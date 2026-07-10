//! `lattice just <verb>` — the P5/T5.5 recipe-classification-before-execution
//! noun (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §2/§6,
//! `SPEC_p5-ops-resolutions_LL20260707.md` §3's pinned grammar: `lattice just
//! list | classify [--all] | run <recipe> --receipt`).
//!
//! Unlike the Socket-API-backed nouns (`loom`/`pane`/`bay`/`wait`/`dispatch`/
//! `events`/`status`), this noun never touches the daemon socket at all: it
//! composes [`ll_just`]'s already-sealed discovery/classification/run-path
//! library API directly over the CURRENT WORKING DIRECTORY's own justfile
//! (P5-2's cwd-explicit provenance law — a classification always names
//! which justfile it came from, via [`ll_just::JustDump::source`]).
//!
//! # Classify-before-execute (P4/P5 law)
//!
//! [`JustAction::Run`] NEVER executes a recipe without first classifying
//! it: [`ll_just::Classification::into_run_path`] is the sole, type-enforced
//! entry point into a run, and an `unknown` classification has no run path
//! at all. A `mutating`/`armed` classification additionally requires an
//! [`ll_just::run::AdmissionGate`] decision this layer does not yet wire to
//! a live `ll-comms::consent::audit::admit` call (that live wiring is a
//! further, out-of-this-fiber's-lease actuation seam — P4 law 3: "no
//! parallel send/exec path", never live-wired by a B1/this fiber): this CLI
//! therefore REFUSES every mutating/armed run outright, fail-closed, rather
//! than fabricating an admission decision of its own.

use std::process::{Command, ExitCode};

use clap::Subcommand;
use ll_core::{Evidence, ReceiptChain, ReceiptId, Verdict};
use ll_just::{Classifier, JustDump};

use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot,
/// single-receipt chains use (large enough that no Merkle-checkpoint
/// receipt is ever minted at this volume).
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (dump load failed, `just` missing from
/// `PATH`, an unknown recipe name) — the same convention `bin/lattice.rs`'s
/// `bay validate` verb already established.
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// `lattice just <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum JustAction {
    /// List every recipe `just --dump --dump-format json` reports for the
    /// current working directory's justfile.
    List,
    /// Classify one recipe (or, with `--all`, every recipe) into the
    /// six-class taxonomy — a GATE, evaluated before any execution.
    Classify {
        /// The recipe to classify (ignored, and may be omitted, when `--all`
        /// is set).
        recipe: Option<String>,
        /// Classify every recipe in the dump instead of a single one.
        #[arg(long)]
        all: bool,
    },
    /// Classify `<recipe>`, then — only for an auto-runnable class
    /// (observe/quality/ops) AND only when `--receipt` is passed — actually
    /// run it and mint a receipt. Without `--receipt`, this previews the
    /// classification and refuses to execute anything (a safety default,
    /// never an accidental live run). A mutating/armed classification is
    /// always refused at this layer (see the module docs).
    Run {
        /// The recipe to run.
        recipe: String,
        /// Confirms this call may actually execute the recipe (for an
        /// auto-runnable class) and mint a receipt.
        #[arg(long)]
        receipt: bool,
    },
}

/// Abstracts discovering a `just --dump --dump-format json` document,
/// injected so hermetic tests never require the real `just` binary on
/// `PATH` (mirrors `ll_daemon::probes::Transport`'s own injected-IO-seam
/// idiom).
trait DumpSource {
    /// Returns the raw `just --dump --dump-format json` text.
    ///
    /// # Errors
    ///
    /// Returns a human-readable description if the underlying discovery
    /// fails (process spawn failure, non-zero exit, ...).
    fn dump_json(&self) -> Result<String, String>;
}

/// The real [`DumpSource`]: shells `just --dump --dump-format json` in the
/// current working directory. `ll-just` itself never does this (law 6 —
/// hermetic tests in that crate never shell out); this is the T5.5 wiring
/// layer's own job.
struct RealDumpSource;

impl DumpSource for RealDumpSource {
    fn dump_json(&self) -> Result<String, String> {
        let output = Command::new("just")
            .args(["--dump", "--dump-format", "json"])
            .output()
            .map_err(|err| format!("failed to spawn 'just': {err} (is it installed and on PATH?)"))?;
        if !output.status.success() {
            return Err(format!(
                "'just --dump --dump-format json' exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Abstracts actually executing one recipe, injected for the same
/// hermeticity reason as [`DumpSource`].
trait RecipeRunner {
    /// Runs `recipe` for real, returning `true` if it exited successfully.
    ///
    /// # Errors
    ///
    /// Returns a human-readable description if the recipe could not even be
    /// spawned.
    fn run_recipe(&self, recipe: &str) -> Result<bool, String>;
}

/// The real [`RecipeRunner`]: spawns `just <recipe>` in the current working
/// directory.
struct RealRecipeRunner;

impl RecipeRunner for RealRecipeRunner {
    fn run_recipe(&self, recipe: &str) -> Result<bool, String> {
        let status = Command::new("just")
            .arg(recipe)
            .status()
            .map_err(|err| format!("failed to spawn 'just {recipe}': {err}"))?;
        Ok(status.success())
    }
}

/// Runs `lattice just <verb>`.
#[must_use]
pub fn run(action: JustAction) -> ExitCode {
    run_with(&RealDumpSource, &RealRecipeRunner, action)
}

/// Loads and parses the current [`DumpSource`]'s document, mapping any
/// failure to a human-readable stderr line + [`USAGE_ERROR_EXIT_CODE`].
fn load_dump<D: DumpSource>(dump_source: &D) -> Result<JustDump, ExitCode> {
    let text = dump_source.dump_json().map_err(|err| {
        eprintln!("lattice just: {err}");
        ExitCode::from(USAGE_ERROR_EXIT_CODE)
    })?;
    JustDump::parse(&text).map_err(|err| {
        eprintln!("lattice just: failed to parse just --dump output: {err}");
        ExitCode::from(USAGE_ERROR_EXIT_CODE)
    })
}

fn run_with<D: DumpSource, R: RecipeRunner>(dump_source: &D, runner: &R, action: JustAction) -> ExitCode {
    match action {
        JustAction::List => run_list(dump_source),
        JustAction::Classify { recipe, all } => run_classify(dump_source, recipe.as_deref(), all),
        JustAction::Run { recipe, receipt } => run_run(dump_source, runner, &recipe, receipt),
    }
}

fn run_list<D: DumpSource>(dump_source: &D) -> ExitCode {
    let dump = match load_dump(dump_source) {
        Ok(dump) => dump,
        Err(code) => return code,
    };
    for name in dump.recipe_names() {
        println!("{name}");
    }
    println!("{} recipe(s) (source: {})", dump.recipe_count(), dump.source.as_deref().unwrap_or("<unknown>"));
    ExitCode::SUCCESS
}

fn print_classification(classification: &ll_just::Classification) {
    println!(
        "{}: {} [{}]",
        classification.recipe_name,
        classification.class,
        classification.reasons.join("; ")
    );
}

fn run_classify<D: DumpSource>(dump_source: &D, recipe: Option<&str>, all: bool) -> ExitCode {
    let dump = match load_dump(dump_source) {
        Ok(dump) => dump,
        Err(code) => return code,
    };
    let classifier = Classifier::new(&dump);
    if all {
        for (_, classification) in classifier.classify_all() {
            print_classification(&classification);
        }
        return ExitCode::SUCCESS;
    }
    let Some(recipe) = recipe else {
        eprintln!("lattice just classify: pass a recipe name, or --all");
        return ExitCode::from(USAGE_ERROR_EXIT_CODE);
    };
    match classifier.classify(recipe) {
        Ok(classification) => {
            print_classification(&classification);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lattice just classify: {err}");
            ExitCode::from(USAGE_ERROR_EXIT_CODE)
        }
    }
}

/// Builds a fresh receipt id for `recipe`'s run, from the current wall
/// clock's compact digits (never colliding across two calls made in
/// different seconds; a same-second re-run is the caller's own concern,
/// exactly like every other one-shot CLI receipt mint in this crate).
fn fresh_receipt_id(recipe: &str, ts: &str) -> Result<ReceiptId, ll_core::CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-just-{}-{compact_ts}", sanitize_id_component(recipe)))
}

fn run_run<D: DumpSource, R: RecipeRunner>(dump_source: &D, runner: &R, recipe: &str, receipt: bool) -> ExitCode {
    let dump = match load_dump(dump_source) {
        Ok(dump) => dump,
        Err(code) => return code,
    };
    let classifier = Classifier::new(&dump);
    let classification = match classifier.classify(recipe) {
        Ok(classification) => classification,
        Err(err) => {
            eprintln!("lattice just run: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };

    if !classification.class.is_auto_runnable() {
        eprintln!(
            "lattice just run: '{recipe}' classified '{}' — refused (fail-closed): no live admission gate is \
             wired at this layer for mutating/armed recipes; reasons: {}",
            classification.class,
            classification.reasons.join("; ")
        );
        return ExitCode::FAILURE;
    }

    if !receipt {
        println!(
            "PREVIEW '{recipe}' classified '{}' (auto-runnable); pass --receipt to actually run it and mint a receipt",
            classification.class
        );
        return ExitCode::SUCCESS;
    }

    let run_path = match classification.into_run_path() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("lattice just run: {err}");
            return ExitCode::FAILURE;
        }
    };
    let ll_just::RunPath::Safe(safe_runnable) = run_path else {
        // Unreachable given the is_auto_runnable() guard above (Mutating/
        // Armed always yields Gated) -- but handled explicitly, never
        // panicked, per the no-panic-in-lib-code law.
        eprintln!("lattice just run: internal: an auto-runnable classification unexpectedly required admission");
        return ExitCode::FAILURE;
    };

    let ran_ok = match runner.run_recipe(recipe) {
        Ok(ok) => ok,
        Err(err) => {
            eprintln!("lattice just run: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let verdict = if ran_ok { Verdict::Pass } else { Verdict::Fail };
    let evidence = vec![Evidence::new("exit_success", ran_ok.to_string())];
    let ts = now_rfc3339();
    let id = match fresh_receipt_id(recipe, &ts) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("lattice just run: internal: failed to mint a receipt id: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice just run: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };
    match safe_runnable.run(&mut chain, id, ts, CLI_ACTOR, ll_just::ExecutionOutcome::new(verdict).with_evidence(evidence)) {
        Ok(outcome) => {
            let receipt_id = chain.receipts()[outcome.index].id.as_str().to_string();
            println!("RAN '{recipe}' exit_success={ran_ok} receipt_id={receipt_id}");
            if ran_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("lattice just run: failed to mint receipt: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{fresh_receipt_id, load_dump, run_with, DumpSource, JustAction, RecipeRunner, USAGE_ERROR_EXIT_CODE};

    struct FixedDump(&'static str);
    impl DumpSource for FixedDump {
        fn dump_json(&self) -> Result<String, String> {
            Ok(self.0.to_string())
        }
    }

    struct FailingDump;
    impl DumpSource for FailingDump {
        fn dump_json(&self) -> Result<String, String> {
            Err("just: command not found".to_string())
        }
    }

    struct FixedRunner(bool);
    impl RecipeRunner for FixedRunner {
        fn run_recipe(&self, _recipe: &str) -> Result<bool, String> {
            Ok(self.0)
        }
    }

    struct FailingRunner;
    impl RecipeRunner for FailingRunner {
        fn run_recipe(&self, _recipe: &str) -> Result<bool, String> {
            Err("spawn failed".to_string())
        }
    }

    const SAMPLE: &str = r#"{
        "source": "/tmp/justfile",
        "recipes": {
            "brief": {"name": "brief", "doc": "Read-only cockpit.", "body": [["@ls -1 ."]]},
            "gate": {"name": "gate", "doc": "4-stage quality gate", "body": [["cargo clippy"]]},
            "deploy": {"name": "deploy", "doc": "actuates a deploy", "body": [["devenv restart svc"]]},
            "mystery": {"name": "mystery", "doc": "unclear doc words zzy", "body": [["@bin/opaque --zzy"]]}
        }
    }"#;

    fn code_str(code: std::process::ExitCode) -> String {
        format!("{code:?}")
    }

    fn success() -> String {
        code_str(std::process::ExitCode::SUCCESS)
    }

    fn failure() -> String {
        code_str(std::process::ExitCode::FAILURE)
    }

    fn usage_error() -> String {
        code_str(std::process::ExitCode::from(USAGE_ERROR_EXIT_CODE))
    }

    // ---- load_dump ------------------------------------------------------------

    #[test]
    fn load_dump_succeeds_for_well_formed_json() {
        assert!(load_dump(&FixedDump(SAMPLE)).is_ok());
    }

    #[test]
    fn load_dump_fails_when_the_source_errors() {
        assert!(load_dump(&FailingDump).is_err());
    }

    #[test]
    fn load_dump_fails_on_malformed_json() {
        assert!(load_dump(&FixedDump("not json")).is_err());
    }

    // ---- list ----------------------------------------------------------------

    #[test]
    fn list_succeeds_against_a_well_formed_dump() {
        let code = run_with(&FixedDump(SAMPLE), &FixedRunner(true), JustAction::List);
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn list_fails_when_the_dump_source_errors() {
        let code = run_with(&FailingDump, &FixedRunner(true), JustAction::List);
        assert_eq!(code_str(code), usage_error());
    }

    // ---- classify --------------------------------------------------------------

    #[test]
    fn classify_one_recipe_succeeds() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FixedRunner(true),
            JustAction::Classify { recipe: Some("gate".to_string()), all: false },
        );
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn classify_all_succeeds_and_ignores_recipe() {
        let code = run_with(&FixedDump(SAMPLE), &FixedRunner(true), JustAction::Classify { recipe: None, all: true });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn classify_without_recipe_or_all_is_a_usage_error() {
        let code = run_with(&FixedDump(SAMPLE), &FixedRunner(true), JustAction::Classify { recipe: None, all: false });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn classify_unknown_recipe_name_is_a_usage_error() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FixedRunner(true),
            JustAction::Classify { recipe: Some("does-not-exist".to_string()), all: false },
        );
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn classify_fails_when_the_dump_source_errors() {
        let code = run_with(&FailingDump, &FixedRunner(true), JustAction::Classify { recipe: None, all: true });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- run: preview (no --receipt) -------------------------------------------

    #[test]
    fn run_preview_of_an_observe_recipe_succeeds_without_executing() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FailingRunner, // would error if actually invoked -- proves it never was
            JustAction::Run { recipe: "brief".to_string(), receipt: false },
        );
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_preview_of_a_mutating_recipe_still_refuses() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FailingRunner,
            JustAction::Run { recipe: "deploy".to_string(), receipt: false },
        );
        assert_eq!(code_str(code), failure());
    }

    // ---- run: --receipt (auto-runnable classes) --------------------------------

    #[test]
    fn run_with_receipt_executes_an_observe_recipe_and_succeeds() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FixedRunner(true),
            JustAction::Run { recipe: "brief".to_string(), receipt: true },
        );
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_receipt_executes_a_quality_recipe_and_succeeds() {
        let code = run_with(&FixedDump(SAMPLE), &FixedRunner(true), JustAction::Run { recipe: "gate".to_string(), receipt: true });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_with_receipt_reports_failure_when_the_underlying_command_fails() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FixedRunner(false),
            JustAction::Run { recipe: "brief".to_string(), receipt: true },
        );
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn run_with_receipt_propagates_a_runner_spawn_failure_as_a_usage_error() {
        let code = run_with(&FixedDump(SAMPLE), &FailingRunner, JustAction::Run { recipe: "brief".to_string(), receipt: true });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- run: mutating/armed refusal (fail-closed, regardless of --receipt) ----

    #[test]
    fn run_a_mutating_recipe_with_receipt_is_still_refused() {
        let code = run_with(&FixedDump(SAMPLE), &FixedRunner(true), JustAction::Run { recipe: "deploy".to_string(), receipt: true });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn run_an_unknown_classified_recipe_is_refused() {
        let code = run_with(&FixedDump(SAMPLE), &FixedRunner(true), JustAction::Run { recipe: "mystery".to_string(), receipt: true });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn run_a_nonexistent_recipe_name_is_a_usage_error() {
        let code = run_with(
            &FixedDump(SAMPLE),
            &FixedRunner(true),
            JustAction::Run { recipe: "does-not-exist".to_string(), receipt: true },
        );
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn run_fails_when_the_dump_source_errors() {
        let code = run_with(&FailingDump, &FixedRunner(true), JustAction::Run { recipe: "brief".to_string(), receipt: true });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- fresh_receipt_id -----------------------------------------------------

    #[test]
    fn fresh_receipt_id_builds_a_valid_id_for_a_simple_recipe_name() {
        let id = fresh_receipt_id("gate", "2026-07-07T00:00:00Z").expect("valid");
        assert!(id.as_str().starts_with("cli-just-gate-"));
    }

    #[test]
    fn fresh_receipt_id_sanitizes_a_recipe_name_with_disallowed_characters() {
        let id = fresh_receipt_id("weird name!", "2026-07-07T00:00:00Z").expect("valid");
        assert!(id.as_str().starts_with("cli-just-weird-name-"));
    }

    #[test]
    fn fresh_receipt_id_differs_across_distinct_timestamps() {
        let a = fresh_receipt_id("gate", "2026-07-07T00:00:00Z").expect("valid");
        let b = fresh_receipt_id("gate", "2026-07-07T00:00:01Z").expect("valid");
        assert_ne!(a, b);
    }

    // ---- JustAction plumbing ----------------------------------------------------

    #[test]
    fn just_action_variants_are_equatable() {
        assert_eq!(JustAction::List, JustAction::List);
        assert_ne!(JustAction::List, JustAction::Classify { recipe: None, all: true });
    }

    #[test]
    fn just_action_run_variant_carries_its_fields() {
        let action = JustAction::Run { recipe: "gate".to_string(), receipt: true };
        let JustAction::Run { recipe, receipt } = action else { panic!("expected Run") };
        assert_eq!(recipe, "gate");
        assert!(receipt);
    }
}
