//! Provenance: builds the `{pattern, hash, model, in-hash, out-hash}`
//! receipt every completed fabric run mints — composed via
//! `ll_core::LatticeReceipt` (P5 law 1: every P5 recipe/pattern/runbook
//! emits ONE receipt via this type, never a new receipt format).

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptId, Verdict};

use crate::pins::PinStatus;

/// The canonical `action` value every fabric-run receipt records in its
/// `lattice.receipt.v1` envelope.
pub const FABRIC_RUN_ACTION: &str = "fabric.pattern.run";

/// One resolved provenance record: what a completed (non-dry-run) fabric
/// pattern run actually did, before it is minted into a receipt. Carries
/// strictly more than the literal `{pattern,hash,model,in-hash,out-hash}`
/// acceptance shape — [`Self::pin_state`] is an additional diagnostic
/// distinguishing "never pinned" from "pinned once, now drifted" that rides
/// alongside the coarse `provenance` label, not in place of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunProvenance {
    /// The pattern's name.
    pub pattern: String,
    /// The pattern's content-hash relevant to this run (see
    /// [`PinStatus::hash`]).
    pub pattern_hash: String,
    /// The model identifier the invoker declared
    /// ([`crate::model::ModelInvoker::model_id`]).
    pub model: String,
    /// The canonical content-hash of the run's input bytes.
    pub in_hash: String,
    /// The canonical content-hash of the run's output bytes.
    pub out_hash: String,
    /// The coarse receipt-facing provenance label: `"pinned"` or
    /// `"advisory"` (see [`PinStatus::provenance_label`]).
    pub provenance: &'static str,
    /// The finer-grained pin-state diagnostic: `"pinned"`, `"unpinned"`, or
    /// `"drifted"` (see [`PinStatus::pin_state`]).
    pub pin_state: &'static str,
}

impl RunProvenance {
    /// Builds a provenance record from a resolved [`PinStatus`] plus the
    /// run's model/input/output facts.
    #[must_use]
    pub fn new(
        pattern: impl Into<String>,
        status: &PinStatus,
        model: impl Into<String>,
        in_hash: impl Into<String>,
        out_hash: impl Into<String>,
    ) -> Self {
        Self {
            pattern: pattern.into(),
            pattern_hash: status.hash().to_string(),
            model: model.into(),
            in_hash: in_hash.into(),
            out_hash: out_hash.into(),
            provenance: status.provenance_label(),
            pin_state: status.pin_state(),
        }
    }

    /// Builds the `evidence[]` entries this provenance mints into its
    /// receipt: `pattern`, `pattern_hash`, `model`, `in_hash`, `out_hash`,
    /// `provenance`, `pin_state` — a superset of the literal
    /// `{pattern,hash,model,in-hash,out-hash}` acceptance shape.
    #[must_use]
    pub fn to_evidence(&self) -> Vec<Evidence> {
        vec![
            Evidence::new("pattern", self.pattern.clone()),
            Evidence::new("pattern_hash", self.pattern_hash.clone()).with_hash(self.pattern_hash.clone()),
            Evidence::new("model", self.model.clone()),
            Evidence::new("in_hash", self.in_hash.clone()).with_hash(self.in_hash.clone()),
            Evidence::new("out_hash", self.out_hash.clone()).with_hash(self.out_hash.clone()),
            Evidence::new("provenance", self.provenance),
            Evidence::new("pin_state", self.pin_state),
        ]
    }

    /// Builds the `lattice.receipt.v1` receipt for this provenance,
    /// unsealed (pass it to `ll_core::ReceiptChain::append` to seal it into
    /// a chain — this function never mints a chain itself, so a caller
    /// composes exactly one existing hash-chain, never a second format).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] under the same conditions as
    /// [`LatticeReceipt::new`] (e.g. an empty/malformed `ts`/`actor`).
    pub fn build_receipt(
        &self,
        id: ReceiptId,
        ts: impl Into<String>,
        actor: impl Into<String>,
    ) -> Result<LatticeReceipt, CoreError> {
        LatticeReceipt::new(id, ts, actor, FABRIC_RUN_ACTION, PermissionClass::ExternalWrite, Verdict::Pass, self.to_evidence())
    }
}

#[cfg(test)]
mod tests {
    use ll_core::ReceiptId;

    use super::{RunProvenance, FABRIC_RUN_ACTION};
    use crate::pins::PinStatus;

    fn pinned_status() -> PinStatus {
        PinStatus::Pinned { hash: "a".repeat(64) }
    }

    fn unpinned_status() -> PinStatus {
        PinStatus::Unpinned { computed_hash: "b".repeat(64) }
    }

    fn drifted_status() -> PinStatus {
        PinStatus::Drifted {
            pinned_hash: "c".repeat(64),
            actual_hash: "d".repeat(64),
        }
    }

    #[test]
    fn new_carries_pinned_status_fields() {
        let status = pinned_status();
        let prov = RunProvenance::new("summarize", &status, "test-model", "in-hash", "out-hash");
        assert_eq!(prov.pattern, "summarize");
        assert_eq!(prov.pattern_hash, "a".repeat(64));
        assert_eq!(prov.model, "test-model");
        assert_eq!(prov.in_hash, "in-hash");
        assert_eq!(prov.out_hash, "out-hash");
        assert_eq!(prov.provenance, "pinned");
        assert_eq!(prov.pin_state, "pinned");
    }

    #[test]
    fn new_carries_unpinned_status_as_advisory() {
        let status = unpinned_status();
        let prov = RunProvenance::new("summarize", &status, "test-model", "in-hash", "out-hash");
        assert_eq!(prov.provenance, "advisory");
        assert_eq!(prov.pin_state, "unpinned");
        assert_eq!(prov.pattern_hash, "b".repeat(64));
    }

    #[test]
    fn new_carries_drifted_status_as_advisory_with_drifted_pin_state() {
        let status = drifted_status();
        let prov = RunProvenance::new("summarize", &status, "test-model", "in-hash", "out-hash");
        assert_eq!(prov.provenance, "advisory");
        assert_eq!(prov.pin_state, "drifted");
        // The drifted ACTUAL hash (current content), not the stale pinned one.
        assert_eq!(prov.pattern_hash, "d".repeat(64));
    }

    #[test]
    fn to_evidence_contains_all_five_acceptance_fields() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "test-model", "in-hash", "out-hash");
        let evidence = prov.to_evidence();
        let kinds: Vec<&str> = evidence.iter().map(|e| e.kind.as_str()).collect();
        for expected in ["pattern", "pattern_hash", "model", "in_hash", "out_hash"] {
            assert!(kinds.contains(&expected), "missing evidence kind '{expected}'");
        }
    }

    #[test]
    fn to_evidence_records_provenance_and_pin_state_separately() {
        let prov = RunProvenance::new("summarize", &drifted_status(), "test-model", "in-hash", "out-hash");
        let evidence = prov.to_evidence();
        let provenance_value = evidence.iter().find(|e| e.kind == "provenance").expect("present").value.clone();
        let pin_state_value = evidence.iter().find(|e| e.kind == "pin_state").expect("present").value.clone();
        assert_eq!(provenance_value, "advisory");
        assert_eq!(pin_state_value, "drifted");
    }

    #[test]
    fn to_evidence_pattern_value_matches_the_provenance_pattern_name() {
        let prov = RunProvenance::new("extract_wisdom", &pinned_status(), "m", "i", "o");
        let evidence = prov.to_evidence();
        let value = evidence.iter().find(|e| e.kind == "pattern").expect("present").value.clone();
        assert_eq!(value, "extract_wisdom");
    }

    #[test]
    fn to_evidence_hash_fields_carry_a_hash_attachment() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "m", "in-hash-value", "out-hash-value");
        let evidence = prov.to_evidence();
        let in_hash_entry = evidence.iter().find(|e| e.kind == "in_hash").expect("present");
        assert_eq!(in_hash_entry.hash, Some("in-hash-value".to_string()));
    }

    #[test]
    fn build_receipt_sets_the_canonical_action() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "m", "i", "o");
        let receipt = prov
            .build_receipt(ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester")
            .expect("builds");
        assert_eq!(receipt.action, FABRIC_RUN_ACTION);
    }

    #[test]
    fn build_receipt_carries_the_provenance_evidence() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "m", "i", "o");
        let receipt = prov
            .build_receipt(ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester")
            .expect("builds");
        assert_eq!(receipt.evidence.len(), 7);
    }

    #[test]
    fn build_receipt_leaves_hash_fields_unsealed() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "m", "i", "o");
        let receipt = prov
            .build_receipt(ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "tester")
            .expect("builds");
        assert_eq!(receipt.hash_prev, None);
        assert_eq!(receipt.hash_self, None);
    }

    #[test]
    fn build_receipt_rejects_invalid_timestamp() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "m", "i", "o");
        let err = prov
            .build_receipt(ReceiptId::new("r-1").expect("valid id"), "not-a-timestamp", "tester")
            .expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::InvalidTimestamp(_)));
    }

    #[test]
    fn build_receipt_rejects_empty_actor() {
        let prov = RunProvenance::new("summarize", &pinned_status(), "m", "i", "o");
        let err = prov
            .build_receipt(ReceiptId::new("r-1").expect("valid id"), "2026-07-07T00:00:00Z", "")
            .expect_err("must fail");
        assert!(matches!(err, ll_core::CoreError::MissingField { field: "actor" }));
    }
}
