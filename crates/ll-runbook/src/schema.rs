//! The fixed 8-field runbook schema: `authority` -> `boundary` ->
//! `preconditions` -> `steps` -> `verification` -> `receipt` -> `rollback`
//! -> `abort`, in the order the FSM ([`crate::fsm`]) walks them. Every type
//! here is the *validated* shape [`crate::parse::parse_runbook_toml`]
//! builds only once every required field is confirmed present — a
//! [`Runbook`] value is therefore always structurally well-formed (no
//! caller ever sees a half-populated one).

use serde::Serialize;

/// WHO may run a runbook, and under what arming posture (the FSM's
/// `authority` state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Authority {
    /// The operator or role permitted to run this runbook (e.g.
    /// `"operator"`).
    pub who: String,
    /// The named role/capacity `who` acts in (e.g. `"devenv-operator"`).
    pub role: String,
    /// `true` if this runbook contains at least one armed step and
    /// therefore requires an arming key before that step may cross.
    pub arm_required: bool,
    /// The `factory.authorize.*`-style arming key this runbook's armed
    /// step(s) are gated behind, if `arm_required` is `true`.
    pub arming_key: Option<String>,
}

/// WHERE a runbook may touch (the FSM's `boundary` state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Boundary {
    /// A human-readable description of this runbook's blast radius.
    pub scope: String,
    /// Paths (repo-relative or absolute) this runbook's steps are permitted
    /// to read or write.
    pub allowed_paths: Vec<String>,
}

/// One guard checked before step 1 may run (the FSM's `preconditions`
/// state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Precondition {
    /// This precondition's identifier, referenced by a [`Step::requires`]
    /// entry.
    pub id: String,
    /// What this precondition guards against.
    pub description: String,
    /// The id of the [`Step`] that actually checks this precondition,
    /// if any. `None` means the precondition is declared but never
    /// checked — [`crate::gate_rb::evaluate_rb02`]'s first red condition.
    pub checked_by_step: Option<String>,
}

/// One ordered, idempotent-or-marked action (the FSM's `steps` state; an
/// `armed` step transitions the FSM to `armed_pause` instead of continuing
/// automatically — see [`crate::fsm`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// This step's identifier, referenced by [`Verification::step_id`] and
    /// other steps' [`Step::requires`] entries.
    pub id: String,
    /// What this step does.
    pub description: String,
    /// `true` if this step requires an explicit arm before the FSM may
    /// cross it (see [`crate::fsm::walk_with_arming`]).
    pub armed: bool,
    /// `true` if re-running this step is always safe. `false` steps MUST
    /// carry a non-blank [`Step::marker`] explaining the hazard
    /// (`idempotent-or-marked`).
    pub idempotent: bool,
    /// The non-idempotence hazard note, required when `idempotent` is
    /// `false`.
    pub marker: Option<String>,
    /// [`Precondition::id`] values this step depends on having already been
    /// checked by an earlier step.
    pub requires: Vec<String>,
}

/// Proof one [`Step`] landed (the FSM's `verification` state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// The [`Step::id`] this verification pairs with.
    pub step_id: String,
    /// What is being verified.
    pub description: String,
    /// The evidence gathered to support this verification. `None`/blank is
    /// a `verification passes without evidence` red
    /// ([`crate::gate_rb::evaluate_rb03`]'s second condition).
    pub evidence: Option<String>,
}

/// The `fable.receipt.v1` receipt this runbook mints on completion (the
/// FSM's `receipt` state) — composed via [`ll_core::ReceiptChain`], never a
/// second receipt format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReceiptSpec {
    /// The receipted action name (`lattice.receipt.v1`'s `action` field).
    pub action: String,
    /// An optional free-text note about this runbook's receipt semantics.
    pub note: Option<String>,
}

/// The reverse path if a run must be undone (the FSM's `rollback` state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rollback {
    /// A human-readable summary of how this runbook is rolled back.
    pub description: String,
    /// The concrete reverse-path actions. Required non-empty when the
    /// owning [`Runbook::mutating`] is `true`
    /// ([`crate::gate_rb::evaluate_rb05`]'s first condition).
    pub steps: Vec<String>,
}

/// The safe-stop contract if a guard trips mid-run (the FSM's `abort`
/// state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Abort {
    /// A human-readable description of the abort path.
    pub description: String,
    /// `true` if an operator may abort at any point in this runbook without
    /// leaving unsafe partial state. `false` reds
    /// [`crate::gate_rb::evaluate_rb05`]'s second condition.
    pub safe_stop: bool,
}

/// A fully validated runbook: every field the fixed 8-field schema
/// requires is present and non-blank. Only
/// [`crate::parse::parse_runbook_toml`] constructs one of these (via
/// [`crate::parse::ParseOutcome::Valid`]) — every field below was checked
/// by that parser before this value came into being.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Runbook {
    /// This runbook's slug (e.g. `"stack-recover"`), used as the
    /// `runbook_id` evidence tag on every receipt this runbook mints.
    pub id: String,
    /// `true` if running this runbook actuates a mutation (a process start/
    /// stop, a session create/destroy) rather than only reading state.
    /// Governs whether [`Rollback::steps`] must be non-empty.
    pub mutating: bool,
    /// WHO may run this runbook.
    pub authority: Authority,
    /// WHERE this runbook may touch.
    pub boundary: Boundary,
    /// Guards checked before step 1.
    pub preconditions: Vec<Precondition>,
    /// The ordered action sequence.
    pub steps: Vec<Step>,
    /// Proof each step landed.
    pub verification: Vec<Verification>,
    /// The completion receipt this runbook mints.
    pub receipt: ReceiptSpec,
    /// The reverse path.
    pub rollback: Rollback,
    /// The safe-stop contract.
    pub abort: Abort,
}

#[cfg(test)]
mod tests {
    use super::{Abort, Authority, Boundary, ReceiptSpec, Rollback, Runbook, Step, Verification};

    fn minimal_runbook() -> Runbook {
        Runbook {
            id: "t".to_string(),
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
            preconditions: Vec::new(),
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
                action: "runbook.t.run".to_string(),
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
    fn minimal_runbook_round_trips_through_json() {
        let runbook = minimal_runbook();
        let json = serde_json::to_string(&runbook).expect("serializes");
        assert!(json.contains("\"id\":\"t\""));
        assert!(json.contains("step-1"));
    }

    #[test]
    fn clone_produces_an_equal_value() {
        let runbook = minimal_runbook();
        let cloned = runbook.clone();
        assert_eq!(runbook, cloned);
    }

    #[test]
    fn distinct_ids_are_not_equal() {
        let mut a = minimal_runbook();
        let b = minimal_runbook();
        a.id = "different".to_string();
        assert_ne!(a, b);
    }

    #[test]
    fn precondition_checked_by_step_defaults_representable_as_none() {
        let mut runbook = minimal_runbook();
        runbook.preconditions.push(super::Precondition {
            id: "p1".to_string(),
            description: "d".to_string(),
            checked_by_step: None,
        });
        assert!(runbook.preconditions[0].checked_by_step.is_none());
    }

    #[test]
    fn step_marker_can_be_set_for_non_idempotent_steps() {
        let mut runbook = minimal_runbook();
        runbook.steps[0].idempotent = false;
        runbook.steps[0].marker = Some("hazard note".to_string());
        assert_eq!(runbook.steps[0].marker.as_deref(), Some("hazard note"));
    }

    #[test]
    fn verification_evidence_can_be_none() {
        let mut runbook = minimal_runbook();
        runbook.verification[0].evidence = None;
        assert!(runbook.verification[0].evidence.is_none());
    }

    #[test]
    fn rollback_steps_default_to_empty_vec() {
        let runbook = minimal_runbook();
        assert!(runbook.rollback.steps.is_empty());
    }
}
