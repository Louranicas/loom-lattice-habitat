//! `ll-router::receipt` — T7.2 (`SPEC_p6-p8-completion-and-seal_LL20260707.md`
//! §2 P7-1, conductor ruling A4): the model/route receipt — `{task_family,
//! chosen model, floor value, floor_met, registry benchmark timestamp,
//! counsel_applied flag}` — minted ONLY through [`ll_core::ReceiptChain`],
//! this workspace's one-writer receipt seam (never a second writer, never a
//! bare success bool where a receipt belongs — see
//! `crates/ll-cli/src/cmd/{just,runbook,fabric}.rs`,
//! `crates/ll-cli/src/timeutil.rs`, and `ll_runbook::receipt` for the exact
//! pattern this module follows: a pure `build_*` constructor plus a
//! `mint_*` wrapper that appends it).
//!
//! # No secrets, ever
//!
//! [`RouteOutcome`] is built from [`crate::route::RouteDecision`] /
//! [`crate::route::RouteRefusal`], neither of which carries a resolved
//! secret value or an environment variable's *contents* anywhere in their
//! fields (only [`crate::adapter::SecretHandle`] carries an env var NAME,
//! and that type is never threaded into a receipt at all) — see
//! `tests::mint_route_receipt_evidence_never_contains_a_secret_shaped_value`.
//!
//! # A refusal mints a `Blocked` receipt, never a fabricated `Pass`
//!
//! [`RouteOutcome::Refused`] mints with [`ll_core::Verdict::Blocked`] and no
//! `model_id`/`benchmark_ts` evidence (there is no chosen model) — the same
//! "an honest halt still gets a receipt" law `ll_runbook::mint_run_receipt`
//! already establishes for a blocked runbook run.

use ll_core::{AppendOutcome, CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use crate::route::{RouteDecision, RouteRefusal};

/// The `action` every receipt this module mints records.
pub const ROUTE_RECEIPT_ACTION: &str = "router.route.decision";

/// The outcome [`build_route_receipt`]/[`mint_route_receipt`] receipts:
/// either a successful [`RouteDecision`] or a typed [`RouteRefusal`].
#[derive(Debug, Clone, Copy)]
pub enum RouteOutcome<'a> {
    /// A successful routing decision.
    Decided(&'a RouteDecision),
    /// A typed, fail-closed routing refusal.
    Refused(&'a RouteRefusal),
}

/// Builds (without appending) the `lattice.receipt.v1` receipt for
/// `outcome`: `Pass` with full model/floor/counsel evidence for a
/// [`RouteOutcome::Decided`], or `Blocked` with only the task-family/floor
/// evidence a refusal can honestly carry for a [`RouteOutcome::Refused`].
///
/// # Errors
///
/// Returns [`CoreError`] if the underlying [`LatticeReceipt::new`] call
/// rejects the built fields (e.g. `id`/`ts`/`actor` invalid).
pub fn build_route_receipt(
    outcome: RouteOutcome<'_>,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<LatticeReceipt, CoreError> {
    let evidence = evidence_for(outcome);
    let verdict = match outcome {
        RouteOutcome::Decided(_) => Verdict::Pass,
        RouteOutcome::Refused(_) => Verdict::Blocked,
    };
    LatticeReceipt::new(id, ts, actor, ROUTE_RECEIPT_ACTION, PermissionClass::Read, verdict, evidence)
}

/// Mints and appends `outcome`'s route receipt onto `chain`.
///
/// # Errors
///
/// Returns [`CoreError`] if [`build_route_receipt`] fails, or if
/// [`ReceiptChain::append`] rejects the built receipt.
pub fn mint_route_receipt(
    chain: &mut ReceiptChain,
    outcome: RouteOutcome<'_>,
    id: ReceiptId,
    ts: impl Into<String>,
    actor: impl Into<String>,
) -> Result<AppendOutcome, CoreError> {
    let receipt = build_route_receipt(outcome, id, ts, actor)?;
    chain.append(receipt)
}

fn evidence_for(outcome: RouteOutcome<'_>) -> Vec<Evidence> {
    match outcome {
        RouteOutcome::Decided(decision) => vec![
            Evidence::new("task_family", decision.task_family.as_str()),
            Evidence::new("model_id", decision.model_id.clone()),
            Evidence::new("provider_family", decision.provider_family.as_str()),
            Evidence::new("score", decision.score.to_string()),
            Evidence::new("floor", decision.floor.to_string()),
            Evidence::new("floor_met", "true"),
            Evidence::new("benchmark_ts", decision.benchmark_ts.clone()),
            Evidence::new("counsel_applied", decision.counsel_applied.to_string()),
        ],
        RouteOutcome::Refused(refusal) => {
            let mut evidence = vec![
                Evidence::new("task_family", refusal.task_family.as_str()),
                Evidence::new("floor_met", "false"),
                Evidence::new("counsel_applied", "false"),
                Evidence::new("reason", refusal.reason.clone()),
                Evidence::new("next_action_hint", refusal.next_action_hint.clone()),
            ];
            if let Some(floor) = refusal.floor {
                evidence.push(Evidence::new("floor", floor.to_string()));
            }
            evidence
        }
    }
}

#[cfg(test)]
mod tests {
    use ll_core::{ReceiptChain, ReceiptId, Verdict};

    use super::{build_route_receipt, mint_route_receipt, RouteOutcome, ROUTE_RECEIPT_ACTION};
    use crate::registry::{CapabilityScore, ModelRegistry, TaskFamily};
    use crate::route::{route, RouterProfile};

    fn score(v: f64) -> CapabilityScore {
        CapabilityScore::new(v).expect("valid score")
    }

    fn ts() -> &'static str {
        "2026-07-08T00:00:00Z"
    }

    fn id(label: &str) -> ReceiptId {
        ReceiptId::new(format!("router-receipt-test-{label}")).expect("valid id")
    }

    // ---- build_route_receipt: Decided ----------------------------------------

    #[test]
    fn build_receipt_for_a_decision_has_pass_verdict() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-verdict"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn build_receipt_for_a_decision_uses_the_route_receipt_action() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-action"), ts(), "tester").expect("builds");
        assert_eq!(receipt.action, ROUTE_RECEIPT_ACTION);
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_includes_the_model_id() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-model"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "model_id" && e.value == decision.model_id));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_includes_the_task_family() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::Review, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-task"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "task_family" && e.value == "review"));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_records_floor_met_true() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-floor-met"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "floor_met" && e.value == "true"));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_includes_the_floor_value() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-floor-value"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "floor" && e.value == decision.floor.to_string()));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_includes_benchmark_timestamp() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-benchmark-ts"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "benchmark_ts" && e.value == decision.benchmark_ts));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_includes_counsel_applied_flag() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-counsel"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "counsel_applied" && e.value == decision.counsel_applied.to_string()));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_includes_provider_family() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-provider"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "provider_family" && e.value == decision.provider_family.as_str()));
    }

    // ---- build_route_receipt: Refused (spine acceptance) --------------------

    #[test]
    fn build_receipt_for_a_refusal_has_blocked_verdict() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-verdict"), ts(), "tester").expect("builds");
        assert_eq!(receipt.verdict, Verdict::Blocked);
    }

    #[test]
    fn build_receipt_for_a_refusal_never_carries_a_model_id() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-no-model"), ts(), "tester").expect("builds");
        assert!(!receipt.evidence.iter().any(|e| e.kind == "model_id"));
    }

    #[test]
    fn build_receipt_for_a_refusal_records_floor_met_false() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-floor-met"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "floor_met" && e.value == "false"));
    }

    #[test]
    fn build_receipt_for_a_refusal_evidence_includes_the_reason() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-reason"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "reason" && e.value == refusal.reason));
    }

    #[test]
    fn build_receipt_for_a_refusal_evidence_includes_the_next_action_hint() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-hint"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "next_action_hint" && e.value == refusal.next_action_hint));
    }

    #[test]
    fn build_receipt_for_a_refusal_with_no_floor_data_omits_the_floor_evidence_entry() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        assert!(refusal.floor.is_none());
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-no-floor"), ts(), "tester").expect("builds");
        assert!(!receipt.evidence.iter().any(|e| e.kind == "floor"));
    }

    #[test]
    fn build_receipt_for_a_refusal_with_floor_data_includes_the_floor_evidence_entry() {
        let registry = ModelRegistry::new(vec![
            {
                let mut scores = std::collections::BTreeMap::new();
                scores.insert(TaskFamily::RustEdit, score(0.05));
                crate::registry::ModelEntry::new("tiny", crate::registry::ProviderFamily::Local, scores, "2026-01-01T00:00:00Z").expect("valid")
            },
        ])
        .expect("valid");
        // A single-model registry's cutoff model always meets its own
        // floor (see registry.rs's own law), so build a REFUSAL by hand
        // instead: a RouteRefusal carrying `Some(floor)` directly.
        let refusal = crate::route::RouteRefusal {
            task_family: TaskFamily::RustEdit,
            floor: registry.capability_floor(TaskFamily::RustEdit),
            reason: "manufactured for this test".to_string(),
            next_action_hint: "n/a".to_string(),
        };
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-with-floor"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "floor"));
    }

    #[test]
    fn build_receipt_for_a_refusal_evidence_includes_the_task_family() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::DocsGraph, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-task-family"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "task_family" && e.value == "docs-graph"));
    }

    // ---- mint_route_receipt: appends onto a real chain -----------------------

    #[test]
    fn mint_route_receipt_appends_a_decision_onto_the_chain() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let outcome = mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("mint-decided"), ts(), "tester").expect("mints");
        assert_eq!(outcome.index, 0);
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn mint_route_receipt_appends_a_refusal_onto_the_chain() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let outcome = mint_route_receipt(&mut chain, RouteOutcome::Refused(&refusal), id("mint-refused"), ts(), "tester").expect("mints");
        assert_eq!(chain.receipts()[outcome.index].verdict, Verdict::Blocked);
    }

    #[test]
    fn mint_route_receipt_chain_verifies_after_minting() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("mint-verify"), ts(), "tester").expect("mints");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_route_receipt_can_append_multiple_outcomes_in_sequence() {
        let registry = ModelRegistry::default_fixture();
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        for (i, task_family) in TaskFamily::ALL.into_iter().enumerate() {
            let decision = route(task_family, &registry, RouterProfile::Standalone, None).expect("routes");
            mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id(&format!("mint-seq-{i}")), ts(), "tester").expect("mints");
        }
        assert_eq!(chain.len(), TaskFamily::ALL.len());
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn mint_route_receipt_propagates_invalid_actor() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let err = mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("mint-bad-actor"), ts(), "").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::MissingField { field: "actor" }));
    }

    // ---- secrets law: no secret-shaped value ever appears --------------------

    #[test]
    fn mint_route_receipt_evidence_never_contains_a_secret_shaped_value() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("secrets-check"), ts(), "tester").expect("builds");
        for e in &receipt.evidence {
            assert_ne!(e.kind, "secret");
            assert_ne!(e.kind, "env_var");
            assert!(!e.value.contains("API_KEY"), "evidence value unexpectedly named an API key env var: {}", e.value);
        }
    }

    #[test]
    fn route_outcome_is_copy() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let outcome = RouteOutcome::Decided(&decision);
        let copied = outcome;
        assert!(matches!(copied, RouteOutcome::Decided(_)));
    }

    #[test]
    fn route_receipt_action_constant_is_stable() {
        assert_eq!(ROUTE_RECEIPT_ACTION, "router.route.decision");
    }

    // ---- permission class / schema ------------------------------------------

    #[test]
    fn build_receipt_for_a_decision_permission_class_is_read() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("perm-decided"), ts(), "tester").expect("builds");
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn build_receipt_for_a_refusal_permission_class_is_read() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("perm-refused"), ts(), "tester").expect("builds");
        assert_eq!(receipt.permission_class, ll_core::PermissionClass::Read);
    }

    #[test]
    fn build_receipt_schema_is_the_lattice_receipt_v1_constant() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("schema-check"), ts(), "tester").expect("builds");
        assert_eq!(receipt.schema, ll_core::LATTICE_RECEIPT_SCHEMA);
    }

    // ---- input propagation ----------------------------------------------------

    #[test]
    fn build_receipt_ts_field_matches_input_ts() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("ts-check"), "2026-03-03T03:03:03Z", "tester").expect("builds");
        assert_eq!(receipt.ts, "2026-03-03T03:03:03Z");
    }

    #[test]
    fn build_receipt_actor_field_matches_input_actor() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("actor-check"), ts(), "some-other-actor").expect("builds");
        assert_eq!(receipt.actor, "some-other-actor");
    }

    #[test]
    fn build_receipt_id_field_matches_input_id() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt_id = id("id-check");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), receipt_id.clone(), ts(), "tester").expect("builds");
        assert_eq!(receipt.id, receipt_id);
    }

    #[test]
    fn build_receipt_rejects_a_blank_ts() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let err = build_route_receipt(RouteOutcome::Decided(&decision), id("blank-ts"), "", "tester").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn build_receipt_rejects_a_malformed_ts() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let err = build_route_receipt(RouteOutcome::Decided(&decision), id("malformed-ts"), "not-a-timestamp", "tester").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn build_receipt_for_a_refusal_rejects_a_blank_actor_too() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let err = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-blank-actor"), ts(), "").expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::MissingField { field: "actor" }));
    }

    // ---- every task family, decision and refusal evidence is correct --------

    #[test]
    fn build_receipt_for_a_decision_carries_the_right_task_family_evidence_for_every_family() {
        let registry = ModelRegistry::default_fixture();
        for task_family in TaskFamily::ALL {
            let decision = route(task_family, &registry, RouterProfile::Standalone, None).expect("routes");
            let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id(&format!("decided-loop-{task_family}")), ts(), "tester").expect("builds");
            assert!(
                receipt.evidence.iter().any(|e| e.kind == "task_family" && e.value == task_family.as_str()),
                "task={task_family}"
            );
        }
    }

    #[test]
    fn build_receipt_for_a_refusal_carries_the_right_task_family_evidence_for_every_family() {
        let registry = ModelRegistry::empty();
        for task_family in TaskFamily::ALL {
            let refusal = route(task_family, &registry, RouterProfile::Standalone, None).expect_err("refuses");
            let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id(&format!("refused-loop-{task_family}")), ts(), "tester").expect("builds");
            assert!(
                receipt.evidence.iter().any(|e| e.kind == "task_family" && e.value == task_family.as_str()),
                "task={task_family}"
            );
        }
    }

    #[test]
    fn build_receipt_for_a_refusal_counsel_applied_evidence_is_always_false() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-counsel-false"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "counsel_applied" && e.value == "false"));
    }

    #[test]
    fn build_receipt_evidence_kinds_for_a_decision_has_no_duplicates() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("decided-no-dupes"), ts(), "tester").expect("builds");
        let mut kinds: Vec<&str> = receipt.evidence.iter().map(|e| e.kind.as_str()).collect();
        let before = kinds.len();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), before);
    }

    #[test]
    fn build_receipt_evidence_kinds_for_a_refusal_has_no_duplicates() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let receipt = build_route_receipt(RouteOutcome::Refused(&refusal), id("refused-no-dupes"), ts(), "tester").expect("builds");
        let mut kinds: Vec<&str> = receipt.evidence.iter().map(|e| e.kind.as_str()).collect();
        let before = kinds.len();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), before);
    }

    // ---- mint_route_receipt: chain bookkeeping -------------------------------

    #[test]
    fn mint_route_receipt_first_append_has_index_zero() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let outcome = mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("index-zero"), ts(), "tester").expect("mints");
        assert_eq!(outcome.index, 0);
    }

    #[test]
    fn mint_route_receipt_second_append_has_index_one() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("index-one-a"), ts(), "tester").expect("mints");
        let outcome = mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("index-one-b"), ts(), "tester").expect("mints");
        assert_eq!(outcome.index, 1);
    }

    #[test]
    fn mint_route_receipt_no_checkpoint_minted_for_a_small_chain() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let outcome = mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("no-checkpoint"), ts(), "tester").expect("mints");
        assert!(outcome.checkpoint.is_none());
    }

    #[test]
    fn mint_route_receipt_first_append_links_to_genesis() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("genesis-link"), ts(), "tester").expect("mints");
        assert_eq!(chain.receipts()[0].hash_prev, Some(ll_core::genesis_hash()));
    }

    #[test]
    fn mint_route_receipt_sequential_receipts_hash_link_together() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("link-a"), ts(), "tester").expect("mints");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("link-b"), ts(), "tester").expect("mints");
        let first_hash = chain.receipts()[0].hash_self.clone().expect("sealed");
        assert_eq!(chain.receipts()[1].hash_prev, Some(first_hash));
    }

    #[test]
    fn mint_route_receipt_mixed_decided_and_refused_sequence_chain_verifies() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let empty_registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &empty_registry, RouterProfile::Standalone, None).expect_err("refuses");

        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("mixed-1"), ts(), "tester").expect("mints");
        mint_route_receipt(&mut chain, RouteOutcome::Refused(&refusal), id("mixed-2"), ts(), "tester").expect("mints");
        mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id("mixed-3"), ts(), "tester").expect("mints");

        assert_eq!(chain.len(), 3);
        assert!(chain.verify_full().is_ok());
        assert_eq!(chain.receipts()[0].verdict, Verdict::Pass);
        assert_eq!(chain.receipts()[1].verdict, Verdict::Blocked);
        assert_eq!(chain.receipts()[2].verdict, Verdict::Pass);
    }

    #[test]
    fn mint_route_receipt_id_is_recorded_verbatim_on_the_appended_receipt() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        let receipt_id = id("verbatim-id-check");
        let outcome = mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), receipt_id.clone(), ts(), "tester").expect("mints");
        assert_eq!(chain.receipts()[outcome.index].id, receipt_id);
    }

    // ---- RouteOutcome Debug -----------------------------------------------

    #[test]
    fn route_outcome_debug_decided_names_the_variant() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let outcome = RouteOutcome::Decided(&decision);
        assert!(format!("{outcome:?}").contains("Decided"));
    }

    #[test]
    fn route_outcome_debug_refused_names_the_variant() {
        let registry = ModelRegistry::empty();
        let refusal = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect_err("refuses");
        let outcome = RouteOutcome::Refused(&refusal);
        assert!(format!("{outcome:?}").contains("Refused"));
    }

    #[test]
    fn build_receipt_for_a_decision_evidence_score_matches_the_decision() {
        let registry = ModelRegistry::default_fixture();
        let decision = route(TaskFamily::RustEdit, &registry, RouterProfile::Standalone, None).expect("routes");
        let receipt = build_route_receipt(RouteOutcome::Decided(&decision), id("score-evidence"), ts(), "tester").expect("builds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "score" && e.value == decision.score.to_string()));
    }

    #[test]
    fn mint_route_receipt_appending_many_decisions_keeps_the_chain_verifying() {
        let registry = ModelRegistry::default_fixture();
        let mut chain = ReceiptChain::new(1_000_000).expect("valid chain");
        for i in 0..10 {
            let decision = route(TaskFamily::Review, &registry, RouterProfile::Standalone, None).expect("routes");
            mint_route_receipt(&mut chain, RouteOutcome::Decided(&decision), id(&format!("many-{i}")), ts(), "tester").expect("mints");
        }
        assert_eq!(chain.len(), 10);
        assert!(chain.verify_full().is_ok());
    }
}
