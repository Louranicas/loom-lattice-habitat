//! Integration tests over the four real seed runbooks this repo ships at
//! `runbooks/` (`stack-recover`, `glass-degraded`, `daemon-restart`,
//! `burn-in-swap`) — the T5.2 acceptance criterion "each of the 4 seed
//! runbooks parse and exercise all five sub-gates".
//!
//! Each fixture is embedded at compile time via `include_str!` (never a
//! runtime shell-out, honoring the hermetic-tests law) so these tests can
//! never silently skip on a missing file — a moved/renamed seed runbook
//! fails to compile, not just to test.

use ll_runbook::fsm::walk_default;
use ll_runbook::gate_rb::{evaluate_all, GateId};
use ll_runbook::indexer::index_dir;
use ll_runbook::parse::{parse_runbook_toml, ParseOutcome};
use ll_runbook::schema::Runbook;
use std::path::PathBuf;

const STACK_RECOVER: &str = include_str!("../../../runbooks/stack-recover.toml");
const GLASS_DEGRADED: &str = include_str!("../../../runbooks/glass-degraded.toml");
const DAEMON_RESTART: &str = include_str!("../../../runbooks/daemon-restart.toml");
const BURN_IN_SWAP: &str = include_str!("../../../runbooks/burn-in-swap.toml");

fn must_parse(source: &str, text: &str) -> Runbook {
    let outcome = parse_runbook_toml(source, text).unwrap_or_else(|err| panic!("'{source}' must be well-formed TOML: {err}"));
    match outcome {
        ParseOutcome::Valid(runbook) => *runbook,
        ParseOutcome::Invalid(findings) => panic!("'{source}' has missing-field findings, expected none: {findings:?}"),
    }
}

#[test]
fn stack_recover_parses_with_no_missing_field_findings() {
    must_parse("stack-recover.toml", STACK_RECOVER);
}

#[test]
fn glass_degraded_parses_with_no_missing_field_findings() {
    must_parse("glass-degraded.toml", GLASS_DEGRADED);
}

#[test]
fn daemon_restart_parses_with_no_missing_field_findings() {
    must_parse("daemon-restart.toml", DAEMON_RESTART);
}

#[test]
fn burn_in_swap_parses_with_no_missing_field_findings() {
    must_parse("burn-in-swap.toml", BURN_IN_SWAP);
}

#[test]
fn stack_recover_id_and_mutating_flag_match_its_grounding() {
    let runbook = must_parse("stack-recover.toml", STACK_RECOVER);
    assert_eq!(runbook.id, "stack-recover");
    assert!(runbook.mutating);
    assert!(!runbook.authority.arm_required, "recovery is an unarmed operational action");
}

#[test]
fn glass_degraded_is_non_mutating() {
    let runbook = must_parse("glass-degraded.toml", GLASS_DEGRADED);
    assert!(!runbook.mutating, "triage-only runbooks never mutate state");
}

#[test]
fn daemon_restart_declares_a_genuinely_armed_step() {
    let runbook = must_parse("daemon-restart.toml", DAEMON_RESTART);
    assert!(runbook.authority.arm_required);
    assert_eq!(runbook.authority.arming_key.as_deref(), Some("factory.authorize.loomlattice-habitat"));
    assert!(runbook.steps.iter().any(|s| s.armed), "at least one step must be armed");
}

#[test]
fn burn_in_swap_boundary_names_stellar_bee_protection() {
    let runbook = must_parse("burn-in-swap.toml", BURN_IN_SWAP);
    assert!(runbook.boundary.scope.contains("stellar-bee"));
}

#[test]
fn stack_recover_default_walk_completes_since_it_has_no_armed_steps() {
    let runbook = must_parse("stack-recover.toml", STACK_RECOVER);
    let run = walk_default(&runbook);
    assert!(run.is_complete());
    assert_eq!(run.completed_steps.len(), runbook.steps.len());
}

#[test]
fn glass_degraded_default_walk_completes() {
    let runbook = must_parse("glass-degraded.toml", GLASS_DEGRADED);
    let run = walk_default(&runbook);
    assert!(run.is_complete());
}

#[test]
fn daemon_restart_default_walk_halts_at_its_armed_step() {
    let runbook = must_parse("daemon-restart.toml", DAEMON_RESTART);
    let run = walk_default(&runbook);
    assert!(!run.is_complete(), "the default (no arm evidence) walk must halt, never auto-cross the armed step");
    let halt = run.halted_at.expect("halted");
    assert_eq!(halt.step_id, "step-4");
}

#[test]
fn burn_in_swap_default_walk_completes() {
    let runbook = must_parse("burn-in-swap.toml", BURN_IN_SWAP);
    let run = walk_default(&runbook);
    assert!(run.is_complete());
}

#[test]
fn stack_recover_exercises_all_five_sub_gates_all_green() {
    let runbook = must_parse("stack-recover.toml", STACK_RECOVER);
    let run = walk_default(&runbook);
    let report = evaluate_all(&runbook, &run);
    assert_eq!(report.outcomes().len(), 5);
    assert!(report.all_green(), "expected stack-recover all green, got {:?}", report.outcomes());
}

#[test]
fn glass_degraded_exercises_all_five_sub_gates_all_green() {
    let runbook = must_parse("glass-degraded.toml", GLASS_DEGRADED);
    let run = walk_default(&runbook);
    let report = evaluate_all(&runbook, &run);
    assert_eq!(report.outcomes().len(), 5);
    assert!(report.all_green(), "expected glass-degraded all green, got {:?}", report.outcomes());
}

#[test]
fn burn_in_swap_exercises_all_five_sub_gates_all_green() {
    let runbook = must_parse("burn-in-swap.toml", BURN_IN_SWAP);
    let run = walk_default(&runbook);
    let report = evaluate_all(&runbook, &run);
    assert_eq!(report.outcomes().len(), 5);
    assert!(report.all_green(), "expected burn-in-swap all green, got {:?}", report.outcomes());
}

#[test]
fn daemon_restart_exercises_all_five_sub_gates_with_an_honest_rb05_red() {
    let runbook = must_parse("daemon-restart.toml", DAEMON_RESTART);
    let run = walk_default(&runbook);
    let report = evaluate_all(&runbook, &run);
    assert_eq!(report.outcomes().len(), 5);
    // RB-04 is vacuously green (the run paused at the armed step, so there
    // is nothing to receipt yet); RB-05 genuinely reds because
    // abort.safe_stop is honestly false (mid-step-4 is not a safe abort
    // point, per the daemon-kill drill grounding) — a real hazard the gate
    // catches, not a fabricated fixture.
    assert!(report.find(GateId::Rb01).expect("present").verdict.is_green());
    assert!(report.find(GateId::Rb02).expect("present").verdict.is_green());
    assert!(report.find(GateId::Rb03).expect("present").verdict.is_green());
    assert!(report.find(GateId::Rb04).expect("present").verdict.is_green());
    assert!(!report.find(GateId::Rb05).expect("present").verdict.is_green());
    assert_eq!(report.red_gates(), vec![GateId::Rb05]);
}

#[test]
fn indexing_the_real_runbooks_directory_finds_all_four_seed_runbooks_valid() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("runbooks");
    let report = index_dir(&root).expect("indexes the real runbooks directory");
    assert!(report.missing_field_findings().is_empty(), "seed runbooks must have zero missing-field findings: {:?}", report.missing_field_findings());
    let valid = report.valid_runbooks();
    let ids: Vec<&str> = valid.iter().map(|(_, runbook)| runbook.id.as_str()).collect();
    for expected in ["stack-recover", "glass-degraded", "daemon-restart", "burn-in-swap"] {
        assert!(ids.contains(&expected), "expected seed runbook '{expected}' among {ids:?}");
    }
    assert_eq!(report.hard_error_count(), 0);
    assert_eq!(report.invalid_count(), 0);
}

#[test]
fn every_seed_runbook_step_has_a_paired_verification() {
    for (source, text) in [
        ("stack-recover.toml", STACK_RECOVER),
        ("glass-degraded.toml", GLASS_DEGRADED),
        ("daemon-restart.toml", DAEMON_RESTART),
        ("burn-in-swap.toml", BURN_IN_SWAP),
    ] {
        let runbook = must_parse(source, text);
        for step in &runbook.steps {
            assert!(
                runbook.verification.iter().any(|v| v.step_id == step.id),
                "'{source}' step '{}' has no paired verification",
                step.id
            );
        }
    }
}

#[test]
fn every_seed_runbook_non_idempotent_step_carries_a_marker() {
    for (source, text) in [
        ("stack-recover.toml", STACK_RECOVER),
        ("glass-degraded.toml", GLASS_DEGRADED),
        ("daemon-restart.toml", DAEMON_RESTART),
        ("burn-in-swap.toml", BURN_IN_SWAP),
    ] {
        let runbook = must_parse(source, text);
        for step in &runbook.steps {
            if !step.idempotent {
                assert!(step.marker.is_some(), "'{source}' step '{}' is non-idempotent but carries no marker", step.id);
            }
        }
    }
}
