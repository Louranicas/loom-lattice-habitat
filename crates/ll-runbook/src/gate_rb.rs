//! `GATE-RB-01..05` — the five sub-gates the ratified conductor mapping
//! (P5 §8, seq 3040) binds onto the runbook FSM's own fields:
//!
//! - **`GATE-RB-01`** authority+boundary — reds when either is blank, an
//!   armed step exists with no arming requirement declared, or arming is
//!   required with no `arming_key` to arm against.
//! - **`GATE-RB-02`** preconditions — reds when a precondition is declared
//!   but never checked, or a step depends on an unmet/unknown guard.
//! - **`GATE-RB-03`** steps+verification — reds when a step has no paired
//!   verification, or a verification entry carries no evidence.
//! - **`GATE-RB-04`** receipt — reds when a completed run's declared
//!   receipt intent cannot actually mint a `lattice.receipt.v1` receipt
//!   (composes [`crate::receipt::build_run_receipt`], never re-deriving the
//!   receipt-construction rules).
//! - **`GATE-RB-05`** rollback+abort — reds when a mutating runbook has no
//!   rollback steps, or its abort path cannot safely halt mid-step.
//!
//! Every check below operates over an already-validated
//! [`crate::schema::Runbook`] (semantic analysis) — the earlier,
//! structural "is this field even present" layer is
//! [`crate::parse::parse_runbook_toml`]'s [`crate::findings::MissingFieldFinding`]
//! findings, not this module's concern.

use crate::fsm::FsmRun;
use crate::receipt::build_run_receipt;
use crate::schema::Runbook;

/// A synthetic timestamp used only for [`evaluate_rb04`]'s dry-run receipt
/// probe — never a real receipt, never appended to any chain.
const DRY_RUN_TS: &str = "1970-01-01T00:00:00Z";
/// The synthetic actor used for [`evaluate_rb04`]'s dry-run receipt probe.
const DRY_RUN_ACTOR: &str = "gate-rb-04-dry-run";

/// One of the five ratified runbook sub-gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateId {
    /// authority+boundary.
    Rb01,
    /// preconditions.
    Rb02,
    /// steps+verification.
    Rb03,
    /// receipt.
    Rb04,
    /// rollback+abort.
    Rb05,
}

impl GateId {
    /// The five gates, in the ratified `RB-01..05` order.
    pub const ALL: [Self; 5] = [Self::Rb01, Self::Rb02, Self::Rb03, Self::Rb04, Self::Rb05];

    /// Returns the canonical gate name (e.g. `"GATE-RB-01"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rb01 => "GATE-RB-01",
            Self::Rb02 => "GATE-RB-02",
            Self::Rb03 => "GATE-RB-03",
            Self::Rb04 => "GATE-RB-04",
            Self::Rb05 => "GATE-RB-05",
        }
    }

    /// Returns the lowercase, receipt-action-safe slug for this gate (e.g.
    /// `"gate-rb-01"`), used by [`crate::receipt::mint_gate_receipts`].
    #[must_use]
    pub fn action_slug(self) -> &'static str {
        match self {
            Self::Rb01 => "gate-rb-01",
            Self::Rb02 => "gate-rb-02",
            Self::Rb03 => "gate-rb-03",
            Self::Rb04 => "gate-rb-04",
            Self::Rb05 => "gate-rb-05",
        }
    }
}

impl std::fmt::Display for GateId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a [`GateOutcome`] passed or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    /// No red condition was found.
    Green,
    /// At least one red condition was found (see the owning
    /// [`GateOutcome::reasons`]).
    Red,
}

impl GateVerdict {
    /// Returns `true` for [`GateVerdict::Green`].
    #[must_use]
    pub fn is_green(self) -> bool {
        matches!(self, Self::Green)
    }
}

/// The result of evaluating one [`GateId`] against a runbook (and, for
/// `GATE-RB-04`, its [`FsmRun`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateOutcome {
    /// Which gate this outcome is for.
    pub gate: GateId,
    /// Pass or fail.
    pub verdict: GateVerdict,
    /// Every red reason found (empty for a green outcome).
    pub reasons: Vec<String>,
}

fn outcome(gate: GateId, reasons: Vec<String>) -> GateOutcome {
    let verdict = if reasons.is_empty() { GateVerdict::Green } else { GateVerdict::Red };
    GateOutcome { gate, verdict, reasons }
}

/// All five [`GateOutcome`]s for one runbook (+ run), in `RB-01..05` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    outcomes: Vec<GateOutcome>,
}

impl GateReport {
    /// Returns the five outcomes, in `RB-01..05` order.
    #[must_use]
    pub fn outcomes(&self) -> &[GateOutcome] {
        &self.outcomes
    }

    /// Returns `true` if every gate is [`GateVerdict::Green`].
    #[must_use]
    pub fn all_green(&self) -> bool {
        self.outcomes.iter().all(|entry| entry.verdict.is_green())
    }

    /// Returns the [`GateId`]s that came back [`GateVerdict::Red`], in
    /// `RB-01..05` order.
    #[must_use]
    pub fn red_gates(&self) -> Vec<GateId> {
        self.outcomes.iter().filter(|entry| !entry.verdict.is_green()).map(|entry| entry.gate).collect()
    }

    /// Looks up the outcome for one specific gate.
    #[must_use]
    pub fn find(&self, gate: GateId) -> Option<&GateOutcome> {
        self.outcomes.iter().find(|entry| entry.gate == gate)
    }
}

/// `GATE-RB-01` — authority+boundary.
#[must_use]
pub fn evaluate_rb01(runbook: &Runbook) -> GateOutcome {
    let mut reasons = Vec::new();
    if runbook.authority.who.trim().is_empty() {
        reasons.push("authority.who is blank".to_string());
    }
    if runbook.authority.role.trim().is_empty() {
        reasons.push("authority.role is blank".to_string());
    }
    if runbook.boundary.scope.trim().is_empty() {
        reasons.push("boundary.scope is blank".to_string());
    }
    let any_armed = runbook.steps.iter().any(|step| step.armed);
    if any_armed && !runbook.authority.arm_required {
        reasons.push("an armed step exists but authority.arm_required is false: the armed step is reachable unarmed".to_string());
    }
    if runbook.authority.arm_required {
        let key_blank = runbook.authority.arming_key.as_deref().is_none_or(|key| key.trim().is_empty());
        if key_blank {
            reasons.push("authority.arm_required is true but no arming_key is declared".to_string());
        }
    }
    outcome(GateId::Rb01, reasons)
}

/// `GATE-RB-02` — preconditions.
#[must_use]
pub fn evaluate_rb02(runbook: &Runbook) -> GateOutcome {
    let mut reasons = Vec::new();
    for precondition in &runbook.preconditions {
        if precondition.checked_by_step.is_none() {
            reasons.push(format!("precondition '{}' is declared but never checked", precondition.id));
        }
    }
    for (step_index, step) in runbook.steps.iter().enumerate() {
        for required in &step.requires {
            check_guard(runbook, step, step_index, required, &mut reasons);
        }
    }
    outcome(GateId::Rb02, reasons)
}

fn check_guard(runbook: &Runbook, step: &crate::schema::Step, step_index: usize, required: &str, reasons: &mut Vec<String>) {
    let Some(precondition) = runbook.preconditions.iter().find(|p| p.id == required) else {
        reasons.push(format!("step '{}' requires unknown precondition '{required}'", step.id));
        return;
    };
    let Some(checker_id) = &precondition.checked_by_step else {
        reasons.push(format!("step '{}' requires precondition '{required}' which is never checked", step.id));
        return;
    };
    let checker_index = runbook.steps.iter().position(|candidate| &candidate.id == checker_id);
    match checker_index {
        None => reasons.push(format!("precondition '{required}' names checked_by_step '{checker_id}' which does not exist")),
        Some(checker_index) if checker_index >= step_index => {
            reasons.push(format!(
                "step '{}' runs with an unmet guard: precondition '{required}' is checked by '{checker_id}' at index {checker_index}, not before it",
                step.id
            ));
        }
        Some(_) => {}
    }
}

/// `GATE-RB-03` — steps+verification.
#[must_use]
pub fn evaluate_rb03(runbook: &Runbook) -> GateOutcome {
    let mut reasons = Vec::new();
    // Step-id uniqueness (LLBUG-018): this gate pairs each step to its
    // verification by `step_id`, GATE-RB-02's guard resolution matches
    // `checked_by_step`/`requires` by first `find`/`position`, and the FSM's
    // arm-gating authorizes crossing an armed step by its id. Two steps
    // sharing an id silently collapse every one of those id-keyed pairings —
    // one verification "covers" both duplicated steps, and arm evidence for
    // one id would authorize crossing the other — so a duplicate id is a real
    // weakening of the verification/arming coupling, not a cosmetic clash.
    // Reds the gate deterministically (sorted) so the runbook cannot seal
    // until the collision is resolved. Blank ids are excluded here: an empty
    // step id is already a structural `MissingFieldFinding` at parse time, so
    // a semantically-validated `Runbook` never reaches this gate with one.
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut duplicated: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for step in &runbook.steps {
        let id = step.id.trim();
        if !id.is_empty() && !seen.insert(id) {
            duplicated.insert(id);
        }
    }
    for id in duplicated {
        reasons.push(format!(
            "step id '{id}' is declared by more than one step: every id-keyed pairing (verification, guard, arm evidence) resolves ambiguously"
        ));
    }
    for step in &runbook.steps {
        if !runbook.verification.iter().any(|v| v.step_id == step.id) {
            reasons.push(format!("step '{}' has no paired verification", step.id));
        }
    }
    for verification in &runbook.verification {
        let blank = verification.evidence.as_deref().is_none_or(|value| value.trim().is_empty());
        if blank {
            reasons.push(format!("verification for '{}' passes without evidence", verification.step_id));
        }
    }
    outcome(GateId::Rb03, reasons)
}

/// `GATE-RB-04` — receipt. Only applies once `run` has completed (a
/// paused-at-armed-step run has nothing to receipt yet, so it is green by
/// default, not yet applicable).
#[must_use]
pub fn evaluate_rb04(runbook: &Runbook, run: &FsmRun) -> GateOutcome {
    let mut reasons = Vec::new();
    if run.is_complete() {
        match ll_core::ReceiptId::new("gate-rb-04-dry-run") {
            Ok(dry_run_id) => {
                if let Err(err) = build_run_receipt(runbook, run, dry_run_id, DRY_RUN_TS, DRY_RUN_ACTOR) {
                    reasons.push(format!("run completed but no receipt could be minted: {err}"));
                }
            }
            Err(err) => {
                // Unreachable in practice — `"gate-rb-04-dry-run"` is a
                // fixed literal that satisfies the `ll-core` identifier
                // charset (starts alphanumeric, only alnum/`-`, well under
                // the length cap). Recorded as red rather than panicking,
                // honoring the no-panic-in-lib-code law even on a path
                // that cannot fire.
                reasons.push(format!("internal: dry-run receipt id failed to construct: {err}"));
            }
        }
    }
    outcome(GateId::Rb04, reasons)
}

/// `GATE-RB-05` — rollback+abort.
#[must_use]
pub fn evaluate_rb05(runbook: &Runbook) -> GateOutcome {
    let mut reasons = Vec::new();
    if runbook.rollback.description.trim().is_empty() {
        reasons.push("rollback.description is blank".to_string());
    }
    if runbook.mutating && runbook.rollback.steps.is_empty() {
        reasons.push("runbook is mutating but rollback.steps is empty: rollback is missing on a mutating runbook".to_string());
    }
    if runbook.abort.description.trim().is_empty() {
        reasons.push("abort.description is blank".to_string());
    }
    if !runbook.abort.safe_stop {
        reasons.push("abort.safe_stop is false: abort cannot be guaranteed to safely halt mid-step".to_string());
    }
    outcome(GateId::Rb05, reasons)
}

/// Evaluates all five sub-gates for `runbook` against an already-computed
/// `run`.
#[must_use]
pub fn evaluate_all(runbook: &Runbook, run: &FsmRun) -> GateReport {
    GateReport {
        outcomes: vec![
            evaluate_rb01(runbook),
            evaluate_rb02(runbook),
            evaluate_rb03(runbook),
            evaluate_rb04(runbook, run),
            evaluate_rb05(runbook),
        ],
    }
}

/// Convenience wrapper: walks `runbook` with [`crate::fsm::walk_default`]
/// (no arm evidence) and evaluates all five sub-gates against that
/// default-recipe run.
#[must_use]
pub fn evaluate_static(runbook: &Runbook) -> GateReport {
    let run = crate::fsm::walk_default(runbook);
    evaluate_all(runbook, &run)
}

#[cfg(test)]
mod tests {
    use super::{evaluate_all, evaluate_rb01, evaluate_rb02, evaluate_rb03, evaluate_rb04, evaluate_rb05, evaluate_static, GateId, GateVerdict};
    use crate::fsm::walk_default;
    use crate::schema::{Abort, Authority, Boundary, Precondition, ReceiptSpec, Rollback, Runbook, Step, Verification};

    fn green_runbook() -> Runbook {
        Runbook {
            id: "seed".to_string(),
            mutating: true,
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
            steps: vec![
                Step {
                    id: "step-1".to_string(),
                    description: "d".to_string(),
                    armed: false,
                    idempotent: true,
                    marker: None,
                    requires: Vec::new(),
                },
                Step {
                    id: "step-2".to_string(),
                    description: "d".to_string(),
                    armed: false,
                    idempotent: true,
                    marker: None,
                    requires: vec!["p1".to_string()],
                },
            ],
            verification: vec![
                Verification {
                    step_id: "step-1".to_string(),
                    description: "d".to_string(),
                    evidence: Some("e".to_string()),
                },
                Verification {
                    step_id: "step-2".to_string(),
                    description: "d".to_string(),
                    evidence: Some("e".to_string()),
                },
            ],
            receipt: ReceiptSpec {
                action: "runbook.seed.run".to_string(),
                note: None,
            },
            rollback: Rollback {
                description: "d".to_string(),
                steps: vec!["undo".to_string()],
            },
            abort: Abort {
                description: "d".to_string(),
                safe_stop: true,
            },
        }
    }

    #[test]
    fn gate_id_as_str_matches_ratified_names() {
        assert_eq!(GateId::Rb01.as_str(), "GATE-RB-01");
        assert_eq!(GateId::Rb02.as_str(), "GATE-RB-02");
        assert_eq!(GateId::Rb03.as_str(), "GATE-RB-03");
        assert_eq!(GateId::Rb04.as_str(), "GATE-RB-04");
        assert_eq!(GateId::Rb05.as_str(), "GATE-RB-05");
    }

    #[test]
    fn gate_id_action_slug_is_lowercase() {
        assert_eq!(GateId::Rb01.action_slug(), "gate-rb-01");
    }

    #[test]
    fn gate_id_display_matches_as_str() {
        assert_eq!(GateId::Rb03.to_string(), "GATE-RB-03");
    }

    #[test]
    fn gate_id_all_lists_five_gates_in_order() {
        assert_eq!(GateId::ALL, [GateId::Rb01, GateId::Rb02, GateId::Rb03, GateId::Rb04, GateId::Rb05]);
    }

    #[test]
    fn gate_verdict_is_green_true_only_for_green() {
        assert!(GateVerdict::Green.is_green());
        assert!(!GateVerdict::Red.is_green());
    }

    #[test]
    fn green_runbook_passes_all_five_gates() {
        let runbook = green_runbook();
        let report = evaluate_static(&runbook);
        assert!(report.all_green(), "expected all green, got {:?}", report.outcomes());
        assert!(report.red_gates().is_empty());
    }

    #[test]
    fn rb01_reds_on_blank_authority_who() {
        let mut runbook = green_runbook();
        runbook.authority.who = String::new();
        let out = evaluate_rb01(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("who")));
    }

    #[test]
    fn rb01_reds_on_blank_boundary_scope() {
        let mut runbook = green_runbook();
        runbook.boundary.scope = String::new();
        let out = evaluate_rb01(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("scope")));
    }

    #[test]
    fn rb01_reds_when_armed_step_exists_but_authority_does_not_require_arming() {
        let mut runbook = green_runbook();
        runbook.steps[0].armed = true;
        let out = evaluate_rb01(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("reachable unarmed")));
    }

    #[test]
    fn rb01_reds_when_arm_required_but_no_arming_key() {
        let mut runbook = green_runbook();
        runbook.authority.arm_required = true;
        runbook.steps[0].armed = true;
        runbook.authority.arming_key = None;
        let out = evaluate_rb01(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("arming_key")));
    }

    #[test]
    fn rb01_green_when_armed_step_has_authority_and_key() {
        let mut runbook = green_runbook();
        runbook.authority.arm_required = true;
        runbook.authority.arming_key = Some("factory.authorize.test".to_string());
        runbook.steps[0].armed = true;
        let out = evaluate_rb01(&runbook);
        assert_eq!(out.verdict, GateVerdict::Green);
    }

    #[test]
    fn rb02_reds_on_precondition_declared_but_never_checked() {
        let mut runbook = green_runbook();
        runbook.preconditions[0].checked_by_step = None;
        let out = evaluate_rb02(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("never checked")));
    }

    #[test]
    fn rb02_reds_when_step_requires_unknown_precondition() {
        let mut runbook = green_runbook();
        runbook.steps[1].requires = vec!["no-such-precondition".to_string()];
        let out = evaluate_rb02(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("unknown precondition")));
    }

    #[test]
    fn rb02_reds_when_guard_checker_runs_after_the_dependent_step() {
        let mut runbook = green_runbook();
        // p1 is checked by step-1, but step-1 REQUIRES p1 too (checker not
        // strictly before the dependent step — same index).
        runbook.steps[0].requires = vec!["p1".to_string()];
        let out = evaluate_rb02(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("unmet guard")));
    }

    #[test]
    fn rb02_reds_when_checked_by_step_names_a_nonexistent_step() {
        let mut runbook = green_runbook();
        runbook.preconditions[0].checked_by_step = Some("no-such-step".to_string());
        let out = evaluate_rb02(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("does not exist")));
    }

    #[test]
    fn rb02_green_when_guard_checker_runs_strictly_before_dependent_step() {
        let runbook = green_runbook();
        let out = evaluate_rb02(&runbook);
        assert_eq!(out.verdict, GateVerdict::Green);
    }

    #[test]
    fn rb03_reds_on_step_with_no_paired_verification() {
        let mut runbook = green_runbook();
        runbook.verification.retain(|v| v.step_id != "step-2");
        let out = evaluate_rb03(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("no paired verification")));
    }

    #[test]
    fn rb03_reds_on_verification_with_no_evidence() {
        let mut runbook = green_runbook();
        runbook.verification[0].evidence = None;
        let out = evaluate_rb03(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("without evidence")));
    }

    #[test]
    fn rb03_reds_on_verification_with_blank_evidence() {
        let mut runbook = green_runbook();
        runbook.verification[0].evidence = Some("   ".to_string());
        let out = evaluate_rb03(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
    }

    #[test]
    fn rb03_reds_on_duplicate_step_id() {
        // LLBUG-018: two steps sharing an id must red the gate — the shared id
        // collapses verification pairing (and would collapse guard/arm-evidence
        // resolution) to a first-match that silently "covers" both steps.
        let mut runbook = green_runbook();
        runbook.steps[1].id = "step-1".to_string();
        let out = evaluate_rb03(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(
            out.reasons.iter().any(|r| r.contains("declared by more than one step")),
            "duplicate-id reason must be present: {:?}",
            out.reasons
        );
    }

    #[test]
    fn rb03_duplicate_step_id_reason_is_emitted_once_per_id_not_per_occurrence() {
        // Three steps, all id "dup": exactly ONE duplicate reason (the id is
        // reported once, deterministically, not once per extra occurrence).
        let mut runbook = green_runbook();
        for step in &mut runbook.steps {
            step.id = "dup".to_string();
        }
        runbook.steps.push(Step {
            id: "dup".to_string(),
            description: "d".to_string(),
            armed: false,
            idempotent: true,
            marker: None,
            requires: Vec::new(),
        });
        for verification in &mut runbook.verification {
            verification.step_id = "dup".to_string();
        }
        let out = evaluate_rb03(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        let dup_reasons = out.reasons.iter().filter(|r| r.contains("declared by more than one step")).count();
        assert_eq!(dup_reasons, 1, "one reason per duplicated id, not per occurrence: {:?}", out.reasons);
    }

    #[test]
    fn rb03_green_runbook_has_no_duplicate_id_reason() {
        // The all-unique green fixture must never emit the uniqueness reason.
        let runbook = green_runbook();
        let out = evaluate_rb03(&runbook);
        assert_eq!(out.verdict, GateVerdict::Green);
        assert!(!out.reasons.iter().any(|r| r.contains("declared by more than one step")));
    }

    #[test]
    fn rb04_green_when_run_not_yet_complete() {
        let mut runbook = green_runbook();
        runbook.steps[0].armed = true;
        runbook.authority.arm_required = true;
        let run = walk_default(&runbook);
        assert!(!run.is_complete());
        let out = evaluate_rb04(&runbook, &run);
        assert_eq!(out.verdict, GateVerdict::Green, "a paused run has nothing to receipt yet");
    }

    #[test]
    fn rb04_reds_when_completed_run_cannot_mint_a_receipt() {
        let mut runbook = green_runbook();
        runbook.receipt.action = String::new();
        let run = walk_default(&runbook);
        assert!(run.is_complete());
        let out = evaluate_rb04(&runbook, &run);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("no receipt could be minted")));
    }

    #[test]
    fn rb04_green_when_completed_run_mints_cleanly() {
        let runbook = green_runbook();
        let run = walk_default(&runbook);
        let out = evaluate_rb04(&runbook, &run);
        assert_eq!(out.verdict, GateVerdict::Green);
    }

    #[test]
    fn rb05_reds_when_mutating_runbook_has_no_rollback_steps() {
        let mut runbook = green_runbook();
        runbook.rollback.steps = Vec::new();
        let out = evaluate_rb05(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("rollback is missing")));
    }

    #[test]
    fn rb05_green_when_non_mutating_runbook_has_no_rollback_steps() {
        let mut runbook = green_runbook();
        runbook.mutating = false;
        runbook.rollback.steps = Vec::new();
        let out = evaluate_rb05(&runbook);
        assert_eq!(out.verdict, GateVerdict::Green);
    }

    #[test]
    fn rb05_reds_when_abort_safe_stop_is_false() {
        let mut runbook = green_runbook();
        runbook.abort.safe_stop = false;
        let out = evaluate_rb05(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
        assert!(out.reasons.iter().any(|r| r.contains("safely halt")));
    }

    #[test]
    fn rb05_reds_on_blank_rollback_description() {
        let mut runbook = green_runbook();
        runbook.rollback.description = String::new();
        let out = evaluate_rb05(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
    }

    #[test]
    fn rb05_reds_on_blank_abort_description() {
        let mut runbook = green_runbook();
        runbook.abort.description = String::new();
        let out = evaluate_rb05(&runbook);
        assert_eq!(out.verdict, GateVerdict::Red);
    }

    #[test]
    fn evaluate_all_returns_outcomes_in_ratified_order() {
        let runbook = green_runbook();
        let run = walk_default(&runbook);
        let report = evaluate_all(&runbook, &run);
        let ids: Vec<GateId> = report.outcomes().iter().map(|o| o.gate).collect();
        assert_eq!(ids, vec![GateId::Rb01, GateId::Rb02, GateId::Rb03, GateId::Rb04, GateId::Rb05]);
    }

    #[test]
    fn gate_report_find_locates_a_specific_gate() {
        let runbook = green_runbook();
        let report = evaluate_static(&runbook);
        let found = report.find(GateId::Rb03).expect("present");
        assert_eq!(found.gate, GateId::Rb03);
    }

    #[test]
    fn gate_report_find_returns_none_for_no_match_is_unreachable_but_defensive() {
        // GateReport always carries exactly the 5 ratified gates, so this
        // is really asserting find() never spuriously misses one.
        let runbook = green_runbook();
        let report = evaluate_static(&runbook);
        for gate in GateId::ALL {
            assert!(report.find(gate).is_some());
        }
    }

    #[test]
    fn gate_report_red_gates_lists_only_failing_gates() {
        let mut runbook = green_runbook();
        runbook.abort.safe_stop = false;
        let report = evaluate_static(&runbook);
        assert_eq!(report.red_gates(), vec![GateId::Rb05]);
    }

    #[test]
    fn gate_report_all_green_false_when_any_gate_is_red() {
        let mut runbook = green_runbook();
        runbook.boundary.scope = String::new();
        let report = evaluate_static(&runbook);
        assert!(!report.all_green());
    }

    #[test]
    fn multiple_gates_can_red_simultaneously() {
        let mut runbook = green_runbook();
        runbook.boundary.scope = String::new();
        runbook.abort.safe_stop = false;
        let report = evaluate_static(&runbook);
        let reds = report.red_gates();
        assert!(reds.contains(&GateId::Rb01));
        assert!(reds.contains(&GateId::Rb05));
        assert_eq!(reds.len(), 2);
    }
}
