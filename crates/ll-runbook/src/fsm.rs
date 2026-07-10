//! The runbook FSM's `steps` walk: `steps -> armed_pause -> steps` (never
//! `steps -> armed_pause -> [auto-continue]`). [`walk_default`] always halts
//! at the first `armed` [`crate::schema::Step`] it reaches — there is no
//! code path in this crate that lets a default walk cross an armed step.
//! Production code exposes no arming constructor or armed traversal at all;
//! the evidence-bearing traversal model exists only under `cfg(test)` until
//! an upstream consent authority can supply verified evidence.

#[cfg(test)]
use crate::error::RunbookError;
use crate::schema::Runbook;

/// Evidence that a human (or an upstream armed-actuation authority) has
/// explicitly authorized crossing one named armed [`crate::schema::Step`].
///
/// Every field is validated at construction time and immutable afterward —
/// there is no way to build a partially-blank or malformed
/// `ArmEvidence`, and no setter that could corrupt one after the fact.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(test)]
pub(crate) struct ArmEvidence {
    step_id: String,
    approver: String,
    arming_ref: String,
    ts: String,
}

#[cfg(test)]
impl ArmEvidence {
    /// Builds arm evidence for `step_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RunbookError::InvalidArmEvidence`] if `step_id`,
    /// `approver`, or `arming_ref` is blank/whitespace-only, or if `ts` is
    /// not a well-formed `lattice.receipt.v1` timestamp.
    pub fn new(
        step_id: impl Into<String>,
        approver: impl Into<String>,
        arming_ref: impl Into<String>,
        ts: impl Into<String>,
    ) -> Result<Self, RunbookError> {
        let step_id = step_id.into();
        let approver = approver.into();
        let arming_ref = arming_ref.into();
        let ts = ts.into();
        if step_id.trim().is_empty() {
            return Err(RunbookError::InvalidArmEvidence { field: "step_id" });
        }
        if approver.trim().is_empty() {
            return Err(RunbookError::InvalidArmEvidence { field: "approver" });
        }
        if arming_ref.trim().is_empty() {
            return Err(RunbookError::InvalidArmEvidence { field: "arming_ref" });
        }
        if !ll_core::is_valid_lattice_timestamp(&ts) {
            return Err(RunbookError::InvalidArmEvidence { field: "ts" });
        }
        Ok(Self {
            step_id,
            approver,
            arming_ref,
            ts,
        })
    }

    /// The step id this evidence authorizes crossing.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Who approved crossing the armed step.
    #[must_use]
    pub fn approver(&self) -> &str {
        &self.approver
    }

    /// A reference to the arming authority this evidence is grounded in
    /// (e.g. an arming-lease id or receipt id — resolved and checked
    /// upstream of this crate; `ll-runbook` only proves the FSM law, it is
    /// never itself the authority store).
    #[must_use]
    pub fn arming_ref(&self) -> &str {
        &self.arming_ref
    }

    /// When this evidence was recorded.
    #[must_use]
    pub fn ts(&self) -> &str {
        &self.ts
    }
}

/// Where a [`walk_default`]/[`walk_with_arming`] run stopped at an armed
/// step it could not cross.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmedHalt {
    /// Index into [`Runbook::steps`] of the step the walk halted at.
    pub step_index: usize,
    /// That step's id.
    pub step_id: String,
}

/// The outcome of walking a [`Runbook`]'s `steps` sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsmRun {
    /// The ids of every step the walk completed, in order.
    pub completed_steps: Vec<String>,
    /// Where the walk halted, if it did not reach the end of
    /// [`Runbook::steps`].
    pub halted_at: Option<ArmedHalt>,
}

impl FsmRun {
    /// Returns `true` if this run reached the end of the step sequence
    /// without halting at an armed step.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.halted_at.is_none()
    }
}

/// Walks `runbook`'s steps in order, treating each entry in `evidence` as
/// authorization to cross the one armed step whose id it names. An armed
/// step with no matching evidence halts the walk immediately — the walk
/// never "looks ahead" past an unauthorized armed step.
#[must_use]
#[cfg(test)]
pub(crate) fn walk_with_arming(runbook: &Runbook, evidence: &[ArmEvidence]) -> FsmRun {
    let mut completed = Vec::with_capacity(runbook.steps.len());
    for (index, step) in runbook.steps.iter().enumerate() {
        if step.armed {
            let unlocked = evidence.iter().any(|e| e.step_id() == step.id);
            if !unlocked {
                return FsmRun {
                    completed_steps: completed,
                    halted_at: Some(ArmedHalt {
                        step_index: index,
                        step_id: step.id.clone(),
                    }),
                };
            }
        }
        completed.push(step.id.clone());
    }
    FsmRun {
        completed_steps: completed,
        halted_at: None,
    }
}

/// Walks `runbook`'s steps with no arm evidence at all — the production
/// "default recipe" path. The first armed step always halts the walk; no
/// production API in this crate can cross it.
#[must_use]
pub fn walk_default(runbook: &Runbook) -> FsmRun {
    let mut completed = Vec::with_capacity(runbook.steps.len());
    for (index, step) in runbook.steps.iter().enumerate() {
        if step.armed {
            return FsmRun {
                completed_steps: completed,
                halted_at: Some(ArmedHalt {
                    step_index: index,
                    step_id: step.id.clone(),
                }),
            };
        }
        completed.push(step.id.clone());
    }
    FsmRun {
        completed_steps: completed,
        halted_at: None,
    }
}

#[cfg(test)]
mod tests {
    use super::{walk_default, walk_with_arming, ArmEvidence};
    use crate::error::RunbookError;
    use crate::schema::{Abort, Authority, Boundary, ReceiptSpec, Rollback, Runbook, Step};

    fn step(id: &str, armed: bool) -> Step {
        Step {
            id: id.to_string(),
            description: "d".to_string(),
            armed,
            idempotent: true,
            marker: None,
            requires: Vec::new(),
        }
    }

    fn runbook_with_steps(steps: Vec<Step>) -> Runbook {
        Runbook {
            id: "t".to_string(),
            mutating: true,
            authority: Authority {
                who: "operator".to_string(),
                role: "role".to_string(),
                arm_required: true,
                arming_key: Some("factory.authorize.test".to_string()),
            },
            boundary: Boundary {
                scope: "scope".to_string(),
                allowed_paths: Vec::new(),
            },
            preconditions: Vec::new(),
            steps,
            verification: Vec::new(),
            receipt: ReceiptSpec {
                action: "runbook.t.run".to_string(),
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
    fn arm_evidence_new_rejects_blank_step_id() {
        let err = ArmEvidence::new("", "approver", "ref", "2026-07-07T00:00:00Z").expect_err("must fail");
        assert_eq!(err, RunbookError::InvalidArmEvidence { field: "step_id" });
    }

    #[test]
    fn arm_evidence_new_rejects_whitespace_only_step_id() {
        let err = ArmEvidence::new("   ", "approver", "ref", "2026-07-07T00:00:00Z").expect_err("must fail");
        assert_eq!(err, RunbookError::InvalidArmEvidence { field: "step_id" });
    }

    #[test]
    fn arm_evidence_new_rejects_blank_approver() {
        let err = ArmEvidence::new("step-1", "", "ref", "2026-07-07T00:00:00Z").expect_err("must fail");
        assert_eq!(err, RunbookError::InvalidArmEvidence { field: "approver" });
    }

    #[test]
    fn arm_evidence_new_rejects_blank_arming_ref() {
        let err = ArmEvidence::new("step-1", "approver", "", "2026-07-07T00:00:00Z").expect_err("must fail");
        assert_eq!(err, RunbookError::InvalidArmEvidence { field: "arming_ref" });
    }

    #[test]
    fn arm_evidence_new_rejects_malformed_timestamp() {
        let err = ArmEvidence::new("step-1", "approver", "ref", "not-a-timestamp").expect_err("must fail");
        assert_eq!(err, RunbookError::InvalidArmEvidence { field: "ts" });
    }

    #[test]
    fn arm_evidence_new_accepts_well_formed_input() {
        let evidence = ArmEvidence::new("step-1", "luke", "factory.authorize.test", "2026-07-07T00:00:00Z").expect("valid");
        assert_eq!(evidence.step_id(), "step-1");
        assert_eq!(evidence.approver(), "luke");
        assert_eq!(evidence.arming_ref(), "factory.authorize.test");
        assert_eq!(evidence.ts(), "2026-07-07T00:00:00Z");
    }

    #[test]
    fn walk_default_completes_when_no_step_is_armed() {
        let runbook = runbook_with_steps(vec![step("step-1", false), step("step-2", false)]);
        let run = walk_default(&runbook);
        assert!(run.is_complete());
        assert_eq!(run.completed_steps, vec!["step-1".to_string(), "step-2".to_string()]);
        assert!(run.halted_at.is_none());
    }

    #[test]
    fn walk_default_halts_at_first_armed_step() {
        let runbook = runbook_with_steps(vec![step("step-1", false), step("step-2", true), step("step-3", false)]);
        let run = walk_default(&runbook);
        assert!(!run.is_complete());
        assert_eq!(run.completed_steps, vec!["step-1".to_string()]);
        let halt = run.halted_at.expect("halted");
        assert_eq!(halt.step_index, 1);
        assert_eq!(halt.step_id, "step-2");
    }

    #[test]
    fn walk_default_never_reaches_steps_after_an_armed_pause() {
        let runbook = runbook_with_steps(vec![step("step-1", true), step("step-2", false)]);
        let run = walk_default(&runbook);
        assert!(run.completed_steps.is_empty());
        assert_eq!(run.halted_at.expect("halted").step_id, "step-1");
    }

    #[test]
    fn walk_default_halts_at_an_armed_first_step() {
        let runbook = runbook_with_steps(vec![step("step-1", true)]);
        let run = walk_default(&runbook);
        assert!(!run.is_complete());
    }

    #[test]
    fn walk_default_on_an_empty_step_list_completes_trivially() {
        let runbook = runbook_with_steps(vec![]);
        let run = walk_default(&runbook);
        assert!(run.is_complete());
        assert!(run.completed_steps.is_empty());
    }

    #[test]
    fn walk_with_arming_crosses_the_matching_armed_step() {
        let runbook = runbook_with_steps(vec![step("step-1", false), step("step-2", true), step("step-3", false)]);
        let evidence = ArmEvidence::new("step-2", "luke", "factory.authorize.test", "2026-07-07T00:00:00Z").expect("valid");
        let run = walk_with_arming(&runbook, std::slice::from_ref(&evidence));
        assert!(run.is_complete());
        assert_eq!(run.completed_steps, vec!["step-1".to_string(), "step-2".to_string(), "step-3".to_string()]);
    }

    #[test]
    fn walk_with_arming_still_halts_when_evidence_names_a_different_step() {
        let runbook = runbook_with_steps(vec![step("step-1", false), step("step-2", true)]);
        let evidence = ArmEvidence::new("step-99", "luke", "factory.authorize.test", "2026-07-07T00:00:00Z").expect("valid");
        let run = walk_with_arming(&runbook, std::slice::from_ref(&evidence));
        assert!(!run.is_complete());
        assert_eq!(run.halted_at.expect("halted").step_id, "step-2");
    }

    #[test]
    fn walk_with_arming_halts_at_a_second_armed_step_lacking_its_own_evidence() {
        let runbook = runbook_with_steps(vec![step("step-1", true), step("step-2", true)]);
        let evidence = ArmEvidence::new("step-1", "luke", "factory.authorize.test", "2026-07-07T00:00:00Z").expect("valid");
        let run = walk_with_arming(&runbook, std::slice::from_ref(&evidence));
        assert!(!run.is_complete());
        assert_eq!(run.completed_steps, vec!["step-1".to_string()]);
        assert_eq!(run.halted_at.expect("halted").step_id, "step-2");
    }

    #[test]
    fn walk_with_arming_crosses_multiple_armed_steps_given_evidence_for_each() {
        let runbook = runbook_with_steps(vec![step("step-1", true), step("step-2", true)]);
        let e1 = ArmEvidence::new("step-1", "luke", "factory.authorize.test", "2026-07-07T00:00:00Z").expect("valid");
        let e2 = ArmEvidence::new("step-2", "luke", "factory.authorize.test", "2026-07-07T00:01:00Z").expect("valid");
        let run = walk_with_arming(&runbook, &[e1, e2]);
        assert!(run.is_complete());
        assert_eq!(run.completed_steps.len(), 2);
    }

    #[test]
    fn walk_with_arming_empty_evidence_slice_behaves_exactly_like_walk_default() {
        let runbook = runbook_with_steps(vec![step("step-1", false), step("step-2", true)]);
        let a = walk_default(&runbook);
        let b = walk_with_arming(&runbook, &[]);
        assert_eq!(a, b);
    }

    #[test]
    fn arm_evidence_equality_is_structural() {
        let a = ArmEvidence::new("step-1", "luke", "ref", "2026-07-07T00:00:00Z").expect("valid");
        let b = ArmEvidence::new("step-1", "luke", "ref", "2026-07-07T00:00:00Z").expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn arm_evidence_distinguishes_different_approvers() {
        let a = ArmEvidence::new("step-1", "luke", "ref", "2026-07-07T00:00:00Z").expect("valid");
        let b = ArmEvidence::new("step-1", "someone-else", "ref", "2026-07-07T00:00:00Z").expect("valid");
        assert_ne!(a, b);
    }

    #[test]
    fn fsm_run_is_complete_false_when_halted() {
        let runbook = runbook_with_steps(vec![step("step-1", true)]);
        let run = walk_default(&runbook);
        assert!(!run.is_complete());
    }

    #[test]
    fn fsm_run_is_complete_true_when_no_halt() {
        let runbook = runbook_with_steps(vec![step("step-1", false)]);
        let run = walk_default(&runbook);
        assert!(run.is_complete());
    }
}
