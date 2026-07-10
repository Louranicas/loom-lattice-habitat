//! Receipt minting — composes [`ll_core::ReceiptChain`]/[`ll_core::LatticeReceipt`]
//! for both a runbook run's own completion receipt and the
//! [`crate::gate_rb::GateReport`]'s five sub-gate receipts. This module
//! never re-implements hashing, chaining, or the `lattice.receipt.v1`
//! schema — every receipt below is built through [`ll_core::LatticeReceipt::new`]
//! and sealed through [`ll_core::ReceiptChain::append`], the same single
//! source of truth every other P4/P5 crate composes (P5 law 1).

use ll_core::{AppendOutcome, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use crate::error::RunbookError;
use crate::fsm::FsmRun;
use crate::gate_rb::GateReport;
use crate::schema::Runbook;

/// Builds (without appending) the `lattice.receipt.v1` receipt a
/// `runbook`'s own [`FsmRun`] would mint: `Pass` if the run completed,
/// `Blocked` if it halted at an armed step. Shared by
/// [`mint_run_receipt`] and [`crate::gate_rb::evaluate_rb04`] (which uses
/// this as its own "can this runbook's receipt intent actually mint?"
/// dry-run probe, never re-deriving the `lattice.receipt.v1` construction
/// rules itself).
///
/// # Errors
///
/// Returns [`RunbookError::InvalidReceiptAction`] if `runbook.receipt.action`
/// contains a Unicode control character (refused before it is passed
/// through to [`ll_core::LatticeReceipt::new`]), or [`RunbookError::Core`]
/// if `ll_core::LatticeReceipt::new` rejects the runbook's declared fields
/// (e.g. a blank `receipt.action`).
pub fn build_run_receipt(runbook: &Runbook, run: &FsmRun, id: ReceiptId, ts: impl Into<String>, actor: impl Into<String>) -> Result<LatticeReceipt, RunbookError> {
    if runbook.receipt.action.chars().any(char::is_control) {
        return Err(RunbookError::InvalidReceiptAction { action: runbook.receipt.action.clone() });
    }
    let permission_class = permission_class_for(runbook);
    let verdict = if run.is_complete() { Verdict::Pass } else { Verdict::Blocked };
    let mut evidence = vec![
        Evidence::new("runbook_id", runbook.id.clone()),
        Evidence::new("steps_completed", run.completed_steps.len().to_string()),
    ];
    if let Some(halt) = &run.halted_at {
        evidence.push(Evidence::new("halted_at_step", halt.step_id.clone()));
    }
    let receipt = LatticeReceipt::new(id, ts, actor, runbook.receipt.action.clone(), permission_class, verdict, evidence)?;
    Ok(receipt)
}

/// Mints and appends `runbook`'s run receipt onto `chain`.
///
/// # Errors
///
/// Returns [`RunbookError::InvalidReceiptAction`] or [`RunbookError::Core`]
/// if receipt construction fails (see [`build_run_receipt`]), or
/// [`ReceiptChain::append`]'s error if it rejects the built receipt (e.g.
/// the chain's previous receipt has no sealed hash — should not occur for a
/// chain this crate itself only ever appends to).
pub fn mint_run_receipt(
    chain: &mut ReceiptChain,
    runbook: &Runbook,
    run: &FsmRun,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<AppendOutcome, RunbookError> {
    let receipt = build_run_receipt(runbook, run, id, ts, actor)?;
    Ok(chain.append(receipt)?)
}

/// Mints and appends one `lattice.receipt.v1` sub-receipt per entry in
/// `report`, in `GATE-RB-01..05` order — the "seal step can mint
/// sub-receipts from" contract (P5 §8). Each sub-receipt's `verdict` is
/// `Pass` for a green gate and `Fail` for a red one; its evidence carries
/// the runbook id and every red reason (or a `"green"` marker).
///
/// # Errors
///
/// Returns [`RunbookError::Core`] if any sub-receipt fails to construct or
/// append (e.g. `runbook_id` containing a character outside the
/// `lattice.receipt.v1` identifier charset).
pub fn mint_gate_receipts(chain: &mut ReceiptChain, report: &GateReport, runbook_id: &str, ts: &str, actor: &str) -> Result<Vec<AppendOutcome>, RunbookError> {
    let mut outcomes = Vec::with_capacity(report.outcomes().len());
    for outcome in report.outcomes() {
        let verdict = if outcome.verdict.is_green() { Verdict::Pass } else { Verdict::Fail };
        let mut evidence = vec![Evidence::new("runbook_id", runbook_id.to_string())];
        if outcome.reasons.is_empty() {
            evidence.push(Evidence::new("result", "green"));
        } else {
            for (index, reason) in outcome.reasons.iter().enumerate() {
                evidence.push(Evidence::new(format!("reason_{index}"), reason.clone()));
            }
        }
        let id = ReceiptId::new(format!("{runbook_id}-{}-{ts}", outcome.gate.action_slug()))?;
        let action = format!("gate.{}", outcome.gate.action_slug());
        let receipt = LatticeReceipt::new(id, ts.to_string(), actor.to_string(), action, PermissionClass::Read, verdict, evidence)?;
        outcomes.push(chain.append(receipt)?);
    }
    Ok(outcomes)
}

/// The `permission_class` a runbook's own run receipt should carry: `Armed`
/// if the runbook requires arming, `ProcessControl` if it mutates state
/// without requiring arming, or `Read` for a purely observational runbook.
fn permission_class_for(runbook: &Runbook) -> PermissionClass {
    if runbook.authority.arm_required {
        PermissionClass::Armed
    } else if runbook.mutating {
        PermissionClass::ProcessControl
    } else {
        PermissionClass::Read
    }
}

#[cfg(test)]
mod tests {
    use super::{build_run_receipt, mint_gate_receipts, mint_run_receipt, permission_class_for};
    use crate::fsm::{walk_default, ArmedHalt, FsmRun};
    use crate::gate_rb::evaluate_all;
    use crate::schema::{Abort, Authority, Boundary, Precondition, ReceiptSpec, Rollback, Runbook, Step, Verification};
    use ll_core::{PermissionClass, ReceiptChain, ReceiptId, Verdict};

    fn well_formed_runbook() -> Runbook {
        Runbook {
            id: "seed".to_string(),
            mutating: false,
            authority: Authority {
                who: "operator".to_string(),
                role: "role".to_string(),
                arm_required: false,
                arming_key: None,
            },
            boundary: Boundary {
                scope: "scope".to_string(),
                allowed_paths: Vec::new(),
            },
            preconditions: vec![Precondition {
                id: "p1".to_string(),
                description: "d".to_string(),
                checked_by_step: Some("step-1".to_string()),
            }],
            steps: vec![Step {
                id: "step-1".to_string(),
                description: "d".to_string(),
                armed: false,
                idempotent: true,
                marker: None,
                requires: Vec::new(),
            }],
            verification: vec![Verification {
                step_id: "step-1".to_string(),
                description: "d".to_string(),
                evidence: Some("e".to_string()),
            }],
            receipt: ReceiptSpec {
                action: "runbook.seed.run".to_string(),
                note: None,
            },
            rollback: Rollback {
                description: "d".to_string(),
                steps: Vec::new(),
            },
            abort: Abort {
                description: "d".to_string(),
                safe_stop: true,
            },
        }
    }

    #[test]
    fn build_run_receipt_succeeds_for_a_well_formed_runbook() {
        let runbook = well_formed_runbook();
        let run = walk_default(&runbook);
        let receipt = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert_eq!(receipt.action, "runbook.seed.run");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn build_run_receipt_uses_blocked_verdict_when_run_halted() {
        let mut runbook = well_formed_runbook();
        runbook.steps[0].armed = true;
        runbook.authority.arm_required = true;
        let run = walk_default(&runbook);
        assert!(!run.is_complete());
        let receipt = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert_eq!(receipt.verdict, Verdict::Blocked);
    }

    #[test]
    fn build_run_receipt_records_halted_step_evidence() {
        let mut runbook = well_formed_runbook();
        runbook.steps[0].armed = true;
        runbook.authority.arm_required = true;
        let run = walk_default(&runbook);
        let receipt = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert!(receipt.evidence.iter().any(|e| e.kind == "halted_at_step" && e.value == "step-1"));
    }

    #[test]
    fn build_run_receipt_fails_when_receipt_action_is_blank() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = String::new();
        let run = walk_default(&runbook);
        let err = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect_err("must fail");
        assert!(matches!(err, crate::error::RunbookError::Core(_)));
    }

    // ---- Finding 4: control characters in a document-derived receipt action ----

    #[test]
    fn build_run_receipt_refuses_an_action_containing_a_newline() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = "runbook.seed.run\ninjected-log-line".to_string();
        let run = walk_default(&runbook);
        let err = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect_err("must fail");
        assert!(matches!(err, crate::error::RunbookError::InvalidReceiptAction { .. }), "expected InvalidReceiptAction, got {err:?}");
    }

    #[test]
    fn build_run_receipt_refuses_an_action_containing_an_ansi_escape() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = "runbook.seed.run\u{1b}[31mFAKE\u{1b}[0m".to_string();
        let run = walk_default(&runbook);
        let err = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect_err("must fail");
        assert!(matches!(err, crate::error::RunbookError::InvalidReceiptAction { .. }), "expected InvalidReceiptAction, got {err:?}");
    }

    #[test]
    fn build_run_receipt_refuses_an_action_containing_a_nul_byte() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = "runbook.seed.run\u{0}".to_string();
        let run = walk_default(&runbook);
        let err = build_run_receipt(&runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect_err("must fail");
        assert!(matches!(err, crate::error::RunbookError::InvalidReceiptAction { .. }), "expected InvalidReceiptAction, got {err:?}");
    }

    #[test]
    fn mint_run_receipt_propagates_the_invalid_receipt_action_error_and_appends_nothing() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = "runbook.seed.run\ninjected".to_string();
        let run = walk_default(&runbook);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        let err = mint_run_receipt(&mut chain, &runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester")
            .expect_err("must fail");
        assert!(matches!(err, crate::error::RunbookError::InvalidReceiptAction { .. }));
        assert!(chain.is_empty(), "a refused mint must never partially append a receipt");
    }

    #[test]
    fn gate_rb04_reports_red_when_the_completed_runbooks_receipt_action_has_a_control_character() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = "runbook.seed.run\ninjected".to_string();
        let run = walk_default(&runbook);
        assert!(run.is_complete());
        let out = crate::gate_rb::evaluate_rb04(&runbook, &run);
        assert!(!out.verdict.is_green(), "an unmintable receipt action must fail GATE-RB-04, never pass silently");
    }

    #[test]
    fn permission_class_is_armed_when_authority_requires_arming() {
        let mut runbook = well_formed_runbook();
        runbook.authority.arm_required = true;
        assert!(matches!(permission_class_for(&runbook), PermissionClass::Armed));
    }

    #[test]
    fn permission_class_is_process_control_for_mutating_unarmed_runbooks() {
        let mut runbook = well_formed_runbook();
        runbook.mutating = true;
        assert!(matches!(permission_class_for(&runbook), PermissionClass::ProcessControl));
    }

    #[test]
    fn permission_class_is_read_for_observational_runbooks() {
        let runbook = well_formed_runbook();
        assert!(matches!(permission_class_for(&runbook), PermissionClass::Read));
    }

    #[test]
    fn mint_run_receipt_appends_to_a_fresh_chain() {
        let runbook = well_formed_runbook();
        let run = walk_default(&runbook);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        let outcome = mint_run_receipt(&mut chain, &runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert_eq!(outcome.index, 0);
        assert_eq!(chain.len(), 1);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_run_receipt_links_hash_chain_across_two_runs() {
        let runbook = well_formed_runbook();
        let run = walk_default(&runbook);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        mint_run_receipt(&mut chain, &runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").expect("mints");
        mint_run_receipt(&mut chain, &runbook, &run, ReceiptId::new("r-2").expect("valid"), "2026-07-07T00:01:00Z", "tester").expect("mints");
        assert_eq!(chain.len(), 2);
        assert_eq!(chain.receipts()[1].hash_prev, chain.receipts()[0].hash_self);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_run_receipt_propagates_construction_errors() {
        let mut runbook = well_formed_runbook();
        runbook.receipt.action = String::new();
        let run = walk_default(&runbook);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        assert!(mint_run_receipt(&mut chain, &runbook, &run, ReceiptId::new("r-1").expect("valid"), "2026-07-07T00:00:00Z", "tester").is_err());
        assert!(chain.is_empty(), "a failed mint must not partially append");
    }

    #[test]
    fn mint_gate_receipts_appends_five_sub_receipts() {
        let runbook = well_formed_runbook();
        let run = walk_default(&runbook);
        let report = evaluate_all(&runbook, &run);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        let outcomes = mint_gate_receipts(&mut chain, &report, &runbook.id, "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert_eq!(outcomes.len(), 5);
        assert_eq!(chain.len(), 5);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_gate_receipts_records_green_marker_for_passing_gates() {
        let runbook = well_formed_runbook();
        let run = walk_default(&runbook);
        let report = evaluate_all(&runbook, &run);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        mint_gate_receipts(&mut chain, &report, &runbook.id, "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert!(chain.receipts().iter().all(|r| r.evidence.iter().any(|e| e.kind == "result" && e.value == "green")));
    }

    #[test]
    fn mint_gate_receipts_records_red_reasons_for_a_failing_gate() {
        let mut runbook = well_formed_runbook();
        runbook.abort.safe_stop = false;
        let run = FsmRun {
            completed_steps: vec!["step-1".to_string()],
            halted_at: None::<ArmedHalt>,
        };
        let report = evaluate_all(&runbook, &run);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        mint_gate_receipts(&mut chain, &report, &runbook.id, "2026-07-07T00:00:00Z", "tester").expect("mints");
        let rb05_receipt = chain.receipts().iter().find(|r| r.action == "gate.gate-rb-05").expect("rb05 present");
        assert!(rb05_receipt.evidence.iter().any(|e| e.kind == "reason_0"));
    }

    #[test]
    fn mint_gate_receipts_all_actions_are_gate_prefixed() {
        let runbook = well_formed_runbook();
        let run = walk_default(&runbook);
        let report = evaluate_all(&runbook, &run);
        let mut chain = ReceiptChain::new(10).expect("valid interval");
        mint_gate_receipts(&mut chain, &report, &runbook.id, "2026-07-07T00:00:00Z", "tester").expect("mints");
        assert!(chain.receipts().iter().all(|r| r.action.starts_with("gate.gate-rb-")));
    }
}
