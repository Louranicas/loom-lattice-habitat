//! `ll-fabric`'s T5.4 orchestration: resolve a pattern's pin status, enforce
//! the gate-context law, render a dry-run plan with zero model calls, or
//! execute a live (model-invoking) run and mint exactly one
//! `{pattern,hash,model,in-hash,out-hash}` provenance receipt into a
//! caller-supplied `ll_core::ReceiptChain`.

use ll_core::{ReceiptChain, ReceiptId};

use crate::context::RunContext;
use crate::error::FabricError;
use crate::hashutil::content_hash;
use crate::model::ModelInvoker;
use crate::pattern::Pattern;
use crate::pins::{resolve, PinSet, PinStatus};
use crate::provenance::RunProvenance;

/// Receipt-minting metadata a caller supplies to [`run`]: the receipt's
/// identifier, timestamp, and acting identity — bundled as one value rather
/// than three trailing parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptMeta {
    /// The receipt's unique identifier.
    pub id: ReceiptId,
    /// RFC 3339 UTC timestamp of the run.
    pub ts: String,
    /// Who/what performed the run (the receipt's `actor`).
    pub actor: String,
}

impl ReceiptMeta {
    /// Builds a new receipt-metadata bundle.
    #[must_use]
    pub fn new(id: ReceiptId, ts: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            id,
            ts: ts.into(),
            actor: actor.into(),
        }
    }
}

/// The rendered plan a `--dry-run` fabric invocation produces: the resolved
/// pattern, its pin status, and the input's content-hash — with NO model
/// call made and NO receipt minted (a dry-run receipt would be a false
/// green: nothing observable actually happened yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunPlan {
    /// The pattern's name.
    pub pattern: String,
    /// The pattern's body text, as it would be rendered against the input.
    pub pattern_body: String,
    /// The pattern's resolved pin status.
    pub pin_status: PinStatus,
    /// The canonical content-hash of the input bytes.
    pub input_hash: String,
    /// The context this plan was rendered for.
    pub context: RunContext,
}

/// The outcome of a completed (non-dry-run) fabric pattern run: the raw
/// model output, the index the provenance receipt landed at in the chain,
/// and the provenance that was minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// The model's raw output bytes.
    pub output: Vec<u8>,
    /// The index [`ll_core::ReceiptChain::append`] returned for the minted
    /// provenance receipt.
    pub receipt_index: usize,
    /// The provenance record that was minted into the receipt.
    pub provenance: RunProvenance,
}

/// Resolves `pattern` against `pins` and checks the gate-context law,
/// without invoking any model. Shared by [`dry_run`] and [`run`] so both
/// paths agree on exactly one gating decision — the law from the schematics
/// (§2/§5): classification/gating happens BEFORE execution, as a gate, not a
/// logger.
///
/// Deliberately stricter than the literal "unpinned" wording: a
/// [`PinStatus::Drifted`] pattern (once pinned, content since changed) is
/// refused in a gate context exactly like [`PinStatus::Unpinned`] — a stale
/// pin is a strictly more dangerous state than never having been pinned at
/// all (someone vouched for OLD content that no longer matches).
///
/// # Errors
///
/// Returns [`FabricError::ScannerDefect`] if `context` is
/// [`RunContext::Gate`] and `pattern` is not [`PinStatus::Pinned`].
pub fn gate_check(pattern: &Pattern, pins: &PinSet, context: RunContext) -> Result<PinStatus, FabricError> {
    let status = resolve(pattern, pins);
    if context.is_gate() && !status.is_pinned() {
        return Err(FabricError::ScannerDefect {
            pattern: pattern.name().to_string(),
            pin_state: status.pin_state().to_string(),
        });
    }
    Ok(status)
}

/// Renders a dry-run plan for `pattern` against `input`: resolves the pin
/// status, enforces the gate-context law, and returns the plan. Makes ZERO
/// model calls and mints NO receipt.
///
/// # Errors
///
/// Returns [`FabricError::ScannerDefect`] under the same condition as
/// [`gate_check`].
pub fn dry_run(pattern: &Pattern, pins: &PinSet, context: RunContext, input: &[u8]) -> Result<DryRunPlan, FabricError> {
    let pin_status = gate_check(pattern, pins, context)?;
    Ok(DryRunPlan {
        pattern: pattern.name().to_string(),
        pattern_body: pattern.body().to_string(),
        pin_status,
        input_hash: content_hash(input),
        context,
    })
}

/// Executes a live (model-invoking) fabric pattern run: enforces the
/// gate-context law, invokes `model`, and mints exactly one
/// `{pattern,hash,model,in-hash,out-hash}` provenance receipt into `chain`
/// (composed via [`ll_core::ReceiptChain::append`] — never a second,
/// parallel receipt format, P5 law 1).
///
/// # Errors
///
/// Returns [`FabricError::ScannerDefect`] if `context` is
/// [`RunContext::Gate`] and `pattern` is not pinned; [`FabricError::Model`]
/// if the model invocation itself fails; or [`FabricError::Core`] if
/// minting or appending the receipt fails.
pub fn run<M: ModelInvoker>(
    pattern: &Pattern,
    pins: &PinSet,
    context: RunContext,
    input: &[u8],
    model: &M,
    chain: &mut ReceiptChain,
    meta: ReceiptMeta,
) -> Result<RunOutcome, FabricError> {
    let pin_status = gate_check(pattern, pins, context)?;
    let in_hash = content_hash(input);
    let output = model.invoke(pattern, input)?;
    let out_hash = content_hash(&output);
    let provenance = RunProvenance::new(pattern.name(), &pin_status, model.model_id(), in_hash, out_hash);
    let receipt = provenance.build_receipt(meta.id, meta.ts, meta.actor)?;
    let outcome = chain.append(receipt)?;
    Ok(RunOutcome {
        output,
        receipt_index: outcome.index,
        provenance,
    })
}

#[cfg(test)]
mod tests {
    use ll_core::ReceiptChain;

    use super::{dry_run, gate_check, run, ReceiptMeta};
    use crate::context::RunContext;
    use crate::error::FabricError;
    use crate::model::RecordedModel;
    use crate::pattern::Pattern;
    use crate::pins::{PinSet, PinStatus};

    fn pattern() -> Pattern {
        Pattern::new("summarize", "You are a summarizer.").expect("valid pattern")
    }

    fn pinned_pins(pattern: &Pattern) -> PinSet {
        let mut pins = PinSet::new();
        pins.insert(pattern.name(), pattern.content_hash()).expect("valid hash");
        pins
    }

    fn meta(id: &str) -> ReceiptMeta {
        ReceiptMeta::new(
            ll_core::ReceiptId::new(id).expect("valid id"),
            "2026-07-07T00:00:00Z",
            "tester",
        )
    }

    #[test]
    fn gate_check_allows_pinned_pattern_in_gate_context() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let status = gate_check(&p, &pins, RunContext::Gate).expect("must succeed");
        assert!(status.is_pinned());
    }

    #[test]
    fn gate_check_refuses_unpinned_pattern_in_gate_context() {
        let p = pattern();
        let pins = PinSet::new();
        let err = gate_check(&p, &pins, RunContext::Gate).expect_err("must refuse");
        assert_eq!(
            err,
            FabricError::ScannerDefect {
                pattern: "summarize".to_string(),
                pin_state: "unpinned".to_string()
            }
        );
    }

    #[test]
    fn gate_check_refuses_drifted_pattern_in_gate_context() {
        let p = pattern();
        let mut pins = PinSet::new();
        pins.insert(p.name(), "f".repeat(64)).expect("valid hash");
        let err = gate_check(&p, &pins, RunContext::Gate).expect_err("must refuse");
        assert_eq!(
            err,
            FabricError::ScannerDefect {
                pattern: "summarize".to_string(),
                pin_state: "drifted".to_string()
            }
        );
    }

    #[test]
    fn gate_check_allows_unpinned_pattern_in_advisory_context() {
        let p = pattern();
        let pins = PinSet::new();
        let status = gate_check(&p, &pins, RunContext::Advisory).expect("must succeed");
        assert!(!status.is_pinned());
    }

    #[test]
    fn gate_check_allows_drifted_pattern_in_advisory_context() {
        let p = pattern();
        let mut pins = PinSet::new();
        pins.insert(p.name(), "f".repeat(64)).expect("valid hash");
        let status = gate_check(&p, &pins, RunContext::Advisory).expect("must succeed");
        assert!(matches!(status, PinStatus::Drifted { .. }));
    }

    #[test]
    fn dry_run_renders_plan_without_error_for_pinned_pattern() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let plan = dry_run(&p, &pins, RunContext::Gate, b"input bytes").expect("must succeed");
        assert_eq!(plan.pattern, "summarize");
        assert_eq!(plan.pattern_body, p.body());
        assert!(plan.pin_status.is_pinned());
        assert_eq!(plan.input_hash, crate::hashutil::content_hash(b"input bytes"));
        assert_eq!(plan.context, RunContext::Gate);
    }

    #[test]
    fn dry_run_refuses_unpinned_pattern_in_gate_context() {
        let p = pattern();
        let pins = PinSet::new();
        let err = dry_run(&p, &pins, RunContext::Gate, b"input").expect_err("must refuse");
        assert!(matches!(err, FabricError::ScannerDefect { .. }));
    }

    #[test]
    fn dry_run_signature_carries_no_model_parameter() {
        // `dry_run`'s signature has no `ModelInvoker` parameter at all — the
        // type system, not a runtime flag, is what makes an accidental model
        // call impossible here (unlike `run`, which always takes one). This
        // test exists as a structural regression guard: if a future edit
        // ever threaded a model into `dry_run`, this call site would need to
        // change, forcing a deliberate decision rather than a silent drift.
        let p = pattern();
        let pins = pinned_pins(&p);
        let plan = dry_run(&p, &pins, RunContext::Advisory, b"input").expect("succeeds");
        assert_eq!(plan.pattern, "summarize");
    }

    #[test]
    fn dry_run_is_pure_and_repeatable_with_identical_output() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let a = dry_run(&p, &pins, RunContext::Gate, b"input").expect("succeeds");
        let b = dry_run(&p, &pins, RunContext::Gate, b"input").expect("succeeds");
        assert_eq!(a, b);
    }

    #[test]
    fn run_emits_a_receipt_for_a_pinned_pattern() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let model = RecordedModel::new("test-model").with_output("summarize", b"the summary".to_vec());
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let outcome = run(&p, &pins, RunContext::Gate, b"input", &model, &mut chain, meta("r-1")).expect("must succeed");
        assert_eq!(outcome.output, b"the summary");
        assert_eq!(chain.len(), 1);
        assert_eq!(outcome.provenance.provenance, "pinned");
    }

    #[test]
    fn run_refuses_unpinned_pattern_in_gate_context_and_mints_nothing() {
        let p = pattern();
        let pins = PinSet::new();
        let model = RecordedModel::new("test-model");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let err = run(&p, &pins, RunContext::Gate, b"input", &model, &mut chain, meta("r-1")).expect_err("must refuse");
        assert!(matches!(err, FabricError::ScannerDefect { .. }));
        assert_eq!(chain.len(), 0, "a refused run must mint no receipt");
    }

    #[test]
    fn run_allows_unpinned_pattern_in_advisory_context_marked_advisory() {
        let p = pattern();
        let pins = PinSet::new();
        let model = RecordedModel::new("test-model");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let outcome = run(&p, &pins, RunContext::Advisory, b"input", &model, &mut chain, meta("r-1")).expect("must succeed");
        assert_eq!(outcome.provenance.provenance, "advisory");
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn run_propagates_model_refusal_and_mints_nothing() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let model = RecordedModel::new("test-model").with_refusal("summarize", "policy");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let err = run(&p, &pins, RunContext::Gate, b"input", &model, &mut chain, meta("r-1")).expect_err("must fail");
        assert!(matches!(err, FabricError::Model(_)));
        assert_eq!(chain.len(), 0, "a model refusal must mint no receipt");
    }

    #[test]
    fn run_hash_fields_match_independently_recomputed_hashes() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let model = RecordedModel::new("test-model").with_output("summarize", b"output bytes".to_vec());
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        let outcome = run(&p, &pins, RunContext::Gate, b"the input", &model, &mut chain, meta("r-1")).expect("must succeed");
        assert_eq!(outcome.provenance.in_hash, crate::hashutil::content_hash(b"the input"));
        assert_eq!(outcome.provenance.out_hash, crate::hashutil::content_hash(b"output bytes"));
        assert_eq!(outcome.provenance.pattern_hash, p.content_hash());
        assert_eq!(outcome.provenance.model, "test-model");
        assert_eq!(outcome.provenance.pattern, "summarize");
    }

    #[test]
    fn run_appends_a_verifiable_receipt_into_the_chain() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let model = RecordedModel::new("test-model");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        run(&p, &pins, RunContext::Gate, b"input", &model, &mut chain, meta("r-1")).expect("must succeed");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn multiple_runs_chain_hash_linkage_correctly() {
        let p = pattern();
        let pins = pinned_pins(&p);
        let model = RecordedModel::new("test-model");
        let mut chain = ReceiptChain::new(1_000_000).expect("valid interval");
        run(&p, &pins, RunContext::Gate, b"input-1", &model, &mut chain, meta("r-1")).expect("succeeds");
        run(&p, &pins, RunContext::Gate, b"input-2", &model, &mut chain, meta("r-2")).expect("succeeds");
        assert_eq!(chain.len(), 2);
        assert!(chain.verify_full().is_ok());
        let first_hash_self = chain.receipts()[0].hash_self.clone();
        assert_eq!(chain.receipts()[1].hash_prev, first_hash_self);
    }

    #[test]
    fn receipt_meta_new_stores_fields() {
        let m = meta("r-42");
        assert_eq!(m.id.as_str(), "r-42");
        assert_eq!(m.ts, "2026-07-07T00:00:00Z");
        assert_eq!(m.actor, "tester");
    }
}
