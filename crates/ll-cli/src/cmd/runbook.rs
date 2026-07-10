//! `lattice runbook <verb>` — the P5/T5.5 runbook FSM noun
//! (`P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §3/§6,
//! `SPEC_p5-ops-resolutions_LL20260707.md` §3's pinned grammar: `lattice
//! runbook index --roots <R> | show <id> | validate <id> | run <id>`).
//! Backs `scripts/gate-runbook-index.sh`'s `ll_try_lattice runbook index
//! --roots "$roots"` delegation (F3-owned; that script itself is out of
//! this fiber's file lease).
//!
//! Like `cmd::just`/`cmd::fabric` (and unlike the Socket-API-backed nouns),
//! this noun never touches the daemon: it composes [`ll_runbook`]'s
//! already-sealed indexer/FSM/gate/receipt API directly over a `--roots`
//! directory of runbook TOML files.
//!
//! `run` walks with [`ll_runbook::walk_default`] (no arm evidence) — this
//! layer has no live `factory.authorize.*` wiring, matching the P4/P5 law
//! that arming is resolved by the daemon's live lane, never fabricated
//! here. A run that halts at an armed step still mints an honest `Blocked`
//! receipt ([`ll_runbook::mint_run_receipt`]'s own law) — never a fabricated
//! `Pass`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ll_core::{ReceiptChain, ReceiptId};
use ll_runbook::{index_dir, mint_gate_receipts, mint_run_receipt, walk_default, Runbook};

use crate::timeutil::{now_rfc3339, sanitize_id_component};

/// The actor every receipt this noun mints records.
const CLI_ACTOR: &str = "lattice-cli";

/// The [`ReceiptChain`] checkpoint interval this noun's one-shot chains use.
const CHECKPOINT_INTERVAL: usize = 1_000_000;

/// Exit code for a usage/IO error (unreadable `--roots`, unknown runbook
/// id).
const USAGE_ERROR_EXIT_CODE: u8 = 2;

/// The default `--roots` directory every verb below falls back to when the
/// flag is omitted — matches `ll-runbook`'s own seed-runbook convention
/// (`runbooks/`) and `scripts/gate-runbook-index.sh`'s own default.
const DEFAULT_ROOTS: &str = "runbooks";

/// `lattice runbook <verb>`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum RunbookAction {
    /// Index every `*.toml` runbook under `--roots`, reporting valid
    /// runbooks and every missing-field finding.
    Index {
        /// The directory to index (recursively).
        #[arg(long, default_value = DEFAULT_ROOTS)]
        roots: PathBuf,
    },
    /// Show one runbook's fields.
    Show {
        /// The runbook id to show.
        id: String,
        /// The directory to search under.
        #[arg(long, default_value = DEFAULT_ROOTS)]
        roots: PathBuf,
    },
    /// Evaluate the five `GATE-RB-01..05` sub-gates for one runbook and
    /// mint their sub-receipts.
    Validate {
        /// The runbook id to validate.
        id: String,
        /// The directory to search under.
        #[arg(long, default_value = DEFAULT_ROOTS)]
        roots: PathBuf,
    },
    /// Walk one runbook's steps (no arm evidence) and mint its completion
    /// receipt.
    Run {
        /// The runbook id to run.
        id: String,
        /// The directory to search under.
        #[arg(long, default_value = DEFAULT_ROOTS)]
        roots: PathBuf,
    },
}

/// Indexes `roots` and returns the one runbook whose id is `id`, if it
/// parsed cleanly. A `roots` directory that cannot even be listed, or an id
/// absent from the valid-runbook set (whether truly absent or present but
/// invalid — `index` is the verb for that finer-grained forensics), is a
/// usage error.
fn find_runbook(roots: &Path, id: &str) -> Result<Runbook, String> {
    let report = index_dir(roots).map_err(|err| format!("failed to index '{}': {err}", roots.display()))?;
    report
        .valid_runbooks()
        .into_iter()
        .find(|(_, runbook)| runbook.id == id)
        .map(|(_, runbook)| runbook.clone())
        .ok_or_else(|| format!("no valid runbook with id '{id}' found under '{}'", roots.display()))
}

fn fresh_receipt_id(prefix: &str, id: &str, ts: &str) -> Result<ReceiptId, ll_core::CoreError> {
    let compact_ts: String = ts.chars().filter(char::is_ascii_alphanumeric).collect();
    ReceiptId::new(format!("cli-runbook-{prefix}-{}-{compact_ts}", sanitize_id_component(id)))
}

/// Runs `lattice runbook <verb>`.
#[must_use]
pub fn run(action: RunbookAction) -> ExitCode {
    match action {
        RunbookAction::Index { roots } => run_index(&roots),
        RunbookAction::Show { id, roots } => run_show(&roots, &id),
        RunbookAction::Validate { id, roots } => run_validate(&roots, &id),
        RunbookAction::Run { id, roots } => run_run(&roots, &id),
    }
}

fn run_index(roots: &Path) -> ExitCode {
    let report = match index_dir(roots) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("lattice runbook index: failed to index '{}': {err}", roots.display());
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    for (source, runbook) in report.valid_runbooks() {
        println!("VALID   {source} (id={})", runbook.id);
    }
    for finding in report.missing_field_findings() {
        println!("INVALID {finding}");
    }
    println!(
        "{} entr(y/ies) indexed under '{}': {} valid, {} invalid, {} hard error(s)",
        report.entries.len(),
        roots.display(),
        report.valid_runbooks().len(),
        report.invalid_count(),
        report.hard_error_count()
    );
    ExitCode::SUCCESS
}

fn run_show(roots: &Path, id: &str) -> ExitCode {
    let runbook = match find_runbook(roots, id) {
        Ok(runbook) => runbook,
        Err(err) => {
            eprintln!("lattice runbook show: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    println!("id: {}", runbook.id);
    println!("mutating: {}", runbook.mutating);
    println!("authority: who={} role={} arm_required={}", runbook.authority.who, runbook.authority.role, runbook.authority.arm_required);
    println!("boundary: scope={}", runbook.boundary.scope);
    println!("preconditions: {}", runbook.preconditions.len());
    println!("steps: {} ({} armed)", runbook.steps.len(), runbook.steps.iter().filter(|step| step.armed).count());
    println!("verification: {}", runbook.verification.len());
    println!("receipt: action={}", runbook.receipt.action);
    println!("rollback: {} step(s)", runbook.rollback.steps.len());
    println!("abort: safe_stop={}", runbook.abort.safe_stop);
    ExitCode::SUCCESS
}

fn run_validate(roots: &Path, id: &str) -> ExitCode {
    let runbook = match find_runbook(roots, id) {
        Ok(runbook) => runbook,
        Err(err) => {
            eprintln!("lattice runbook validate: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let walked = walk_default(&runbook);
    let report = ll_runbook::evaluate_all(&runbook, &walked);
    for outcome in report.outcomes() {
        if outcome.verdict.is_green() {
            println!("{}: GREEN", outcome.gate);
        } else {
            println!("{}: RED ({})", outcome.gate, outcome.reasons.join("; "));
        }
    }

    let ts = now_rfc3339();
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice runbook validate: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };
    match mint_gate_receipts(&mut chain, &report, &runbook.id, &ts, CLI_ACTOR) {
        Ok(outcomes) => {
            for outcome in &outcomes {
                println!("receipt: {}", chain.receipts()[outcome.index].id.as_str());
            }
        }
        Err(err) => {
            eprintln!("lattice runbook validate: failed to mint gate receipts: {err}");
            return ExitCode::FAILURE;
        }
    }

    if report.all_green() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_run(roots: &Path, id: &str) -> ExitCode {
    let runbook = match find_runbook(roots, id) {
        Ok(runbook) => runbook,
        Err(err) => {
            eprintln!("lattice runbook run: {err}");
            return ExitCode::from(USAGE_ERROR_EXIT_CODE);
        }
    };
    let walked = walk_default(&runbook);
    let is_complete = walked.is_complete();
    if let Some(halt) = &walked.halted_at {
        println!("BLOCKED at step '{}' (index {}) -- no arm evidence available at this layer", halt.step_id, halt.step_index);
    } else {
        println!("COMPLETE ({} step(s))", walked.completed_steps.len());
    }

    let ts = now_rfc3339();
    let id_for_receipt = match fresh_receipt_id("run", id, &ts) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("lattice runbook run: internal: failed to mint a receipt id: {err}");
            return ExitCode::FAILURE;
        }
    };
    let mut chain = match ReceiptChain::new(CHECKPOINT_INTERVAL) {
        Ok(chain) => chain,
        Err(err) => {
            eprintln!("lattice runbook run: internal: failed to build a receipt chain: {err}");
            return ExitCode::FAILURE;
        }
    };
    match mint_run_receipt(&mut chain, &runbook, &walked, id_for_receipt, ts, CLI_ACTOR) {
        Ok(outcome) => {
            println!("receipt: {}", chain.receipts()[outcome.index].id.as_str());
        }
        Err(err) => {
            eprintln!("lattice runbook run: failed to mint run receipt: {err}");
            return ExitCode::FAILURE;
        }
    }

    if is_complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{find_runbook, fresh_receipt_id, run, RunbookAction, USAGE_ERROR_EXIT_CODE};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ll-cli-cmd-runbook-test-{label}-{n}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    const WELL_FORMED: &str = r#"
        id = "seed"
        mutating = false

        [authority]
        who = "operator"
        role = "ops"

        [boundary]
        scope = "test scope"

        [[preconditions]]
        id = "p1"
        description = "pre one"
        checked_by_step = "step-1"

        [[steps]]
        id = "step-1"
        description = "do the thing"
        idempotent = true

        [[verification]]
        step_id = "step-1"
        description = "check it happened"
        evidence = "log line"

        [receipt]
        action = "runbook.seed.run"

        [rollback]
        description = "undo"

        [abort]
        description = "stop safely"
        safe_stop = true
    "#;

    const ARMED: &str = r#"
        id = "armed-seed"
        mutating = true
        preconditions = []

        [authority]
        who = "operator"
        role = "ops"
        arm_required = true
        arming_key = "factory.authorize.test"

        [boundary]
        scope = "test scope"

        [[steps]]
        id = "step-1"
        description = "do the thing"
        armed = true
        idempotent = true

        [[verification]]
        step_id = "step-1"
        description = "check it happened"
        evidence = "log line"

        [receipt]
        action = "runbook.armed-seed.run"

        [rollback]
        description = "undo"
        steps = ["undo it"]

        [abort]
        description = "stop safely"
        safe_stop = true
    "#;

    const INVALID: &str = "id = \"broken\"\n";

    const RED_GATE: &str = r#"
        id = "red-gate-seed"
        mutating = true
        preconditions = []

        [authority]
        who = "operator"
        role = "ops"

        [boundary]
        scope = "test scope"

        [[steps]]
        id = "step-1"
        description = "do the thing"
        idempotent = true

        [[verification]]
        step_id = "step-1"
        description = "check it happened"
        evidence = "log line"

        [receipt]
        action = "runbook.red-gate-seed.run"

        [rollback]
        description = "undo"

        [abort]
        description = "stop safely"
        safe_stop = false
    "#;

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

    // ---- find_runbook -----------------------------------------------------------

    #[test]
    fn find_runbook_locates_a_seeded_valid_runbook() {
        let dir = scratch_dir("find-valid");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let runbook = find_runbook(&dir, "seed").expect("found");
        assert_eq!(runbook.id, "seed");
    }

    #[test]
    fn find_runbook_errors_on_unknown_id() {
        let dir = scratch_dir("find-unknown");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        assert!(find_runbook(&dir, "ghost").is_err());
    }

    #[test]
    fn find_runbook_errors_when_roots_does_not_exist() {
        let dir = scratch_dir("find-missing-root").join("nope");
        assert!(find_runbook(&dir, "seed").is_err());
    }

    #[test]
    fn find_runbook_never_returns_an_invalid_runbook_by_id() {
        let dir = scratch_dir("find-invalid");
        fs::write(dir.join("broken.toml"), INVALID).expect("write broken");
        assert!(find_runbook(&dir, "broken").is_err());
    }

    // ---- fresh_receipt_id ---------------------------------------------------------

    #[test]
    fn fresh_receipt_id_builds_a_valid_id() {
        let id = fresh_receipt_id("run", "seed", "2026-07-07T00:00:00Z").expect("valid");
        assert!(id.as_str().starts_with("cli-runbook-run-seed-"));
    }

    #[test]
    fn fresh_receipt_id_sanitizes_the_runbook_id() {
        let id = fresh_receipt_id("run", "weird id!", "2026-07-07T00:00:00Z").expect("valid");
        assert!(id.as_str().contains("weird-id-"));
    }

    // ---- index --------------------------------------------------------------------

    #[test]
    fn index_succeeds_over_a_directory_of_seed_runbooks() {
        let dir = scratch_dir("index-ok");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let code = run(RunbookAction::Index { roots: dir });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn index_succeeds_even_when_some_entries_are_invalid() {
        // index is a report, not a gate: an invalid entry does not fail the
        // whole verb.
        let dir = scratch_dir("index-mixed");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        fs::write(dir.join("broken.toml"), INVALID).expect("write broken");
        let code = run(RunbookAction::Index { roots: dir });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn index_fails_when_roots_cannot_be_listed() {
        let dir = scratch_dir("index-missing-root").join("nope");
        let code = run(RunbookAction::Index { roots: dir });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn index_over_an_empty_directory_still_succeeds() {
        let dir = scratch_dir("index-empty");
        let code = run(RunbookAction::Index { roots: dir });
        assert_eq!(code_str(code), success());
    }

    // ---- show ---------------------------------------------------------------------

    #[test]
    fn show_succeeds_for_a_known_id() {
        let dir = scratch_dir("show-ok");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let code = run(RunbookAction::Show { id: "seed".to_string(), roots: dir });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn show_fails_for_an_unknown_id() {
        let dir = scratch_dir("show-unknown");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let code = run(RunbookAction::Show { id: "ghost".to_string(), roots: dir });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- validate -----------------------------------------------------------------

    #[test]
    fn validate_succeeds_for_a_green_runbook() {
        let dir = scratch_dir("validate-green");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let code = run(RunbookAction::Validate { id: "seed".to_string(), roots: dir });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn validate_fails_for_a_red_runbook() {
        let dir = scratch_dir("validate-red");
        fs::write(dir.join("red.toml"), RED_GATE).expect("write red");
        let code = run(RunbookAction::Validate { id: "red-gate-seed".to_string(), roots: dir });
        assert_eq!(code_str(code), failure());
    }

    #[test]
    fn validate_fails_for_an_unknown_id() {
        let dir = scratch_dir("validate-unknown");
        let code = run(RunbookAction::Validate { id: "ghost".to_string(), roots: dir });
        assert_eq!(code_str(code), usage_error());
    }

    // ---- run ----------------------------------------------------------------------

    #[test]
    fn run_succeeds_for_a_runbook_with_no_armed_steps() {
        let dir = scratch_dir("run-complete");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let code = run(RunbookAction::Run { id: "seed".to_string(), roots: dir });
        assert_eq!(code_str(code), success());
    }

    #[test]
    fn run_reports_blocked_for_a_runbook_with_an_armed_first_step() {
        let dir = scratch_dir("run-blocked");
        fs::write(dir.join("armed.toml"), ARMED).expect("write armed");
        let code = run(RunbookAction::Run { id: "armed-seed".to_string(), roots: dir });
        assert_eq!(code_str(code), failure(), "a halted (blocked) run must still mint a receipt but report non-success");
    }

    #[test]
    fn run_fails_for_an_unknown_id() {
        let dir = scratch_dir("run-unknown");
        let code = run(RunbookAction::Run { id: "ghost".to_string(), roots: dir });
        assert_eq!(code_str(code), usage_error());
    }

    #[test]
    fn running_the_same_runbook_twice_in_a_row_both_succeed() {
        let dir = scratch_dir("run-sequence");
        fs::write(dir.join("seed.toml"), WELL_FORMED).expect("write seed");
        let first = run(RunbookAction::Run { id: "seed".to_string(), roots: dir.clone() });
        let second = run(RunbookAction::Run { id: "seed".to_string(), roots: dir });
        assert_eq!(code_str(first), success());
        assert_eq!(code_str(second), success());
    }

    // ---- RunbookAction plumbing ------------------------------------------------------

    #[test]
    fn runbook_action_variants_are_equatable() {
        assert_eq!(
            RunbookAction::Index { roots: PathBuf::from("runbooks") },
            RunbookAction::Index { roots: PathBuf::from("runbooks") }
        );
        assert_ne!(
            RunbookAction::Index { roots: PathBuf::from("a") },
            RunbookAction::Index { roots: PathBuf::from("b") }
        );
    }

    #[test]
    fn runbook_action_show_carries_its_fields() {
        let action = RunbookAction::Show { id: "x".to_string(), roots: PathBuf::from("runbooks") };
        let RunbookAction::Show { id, roots } = action else { panic!("expected Show") };
        assert_eq!(id, "x");
        assert_eq!(roots, PathBuf::from("runbooks"));
    }
}
