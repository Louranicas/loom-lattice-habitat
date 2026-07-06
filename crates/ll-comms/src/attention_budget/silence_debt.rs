//! T3.7 fills this module: the silence-debt audit.
//!
//! Planned surface (see `DESIGN_P3.md` §T3.7):
//! - `SilenceDebtAudit` — accounts for attention items silenced/ignored past a
//!   threshold (the accrued "debt" of un-acted indications). `audit(...)`
//!   mints a `lattice.receipt.v1` (ll-core `ReceiptChain`) recording the debt.
//! - Acceptance: a silence-debt-audit receipt is minted.

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

/// The `lattice.receipt.v1` `action` value [`SilenceDebtAudit::audit`] mints.
pub const SILENCE_DEBT_AUDIT_ACTION: &str = "silence_debt.audit";

/// Accounts for attention items silenced/ignored past a configured
/// threshold: a running count of "debt" incremented one at a time via
/// [`Self::record_silenced`], with a per-pane breakdown, and a threshold at
/// which the debt is considered actionable ([`Self::is_past_threshold`]).
///
/// [`Self::audit`] mints a `"silence_debt.audit"` [`LatticeReceipt`]
/// recording the currently accrued debt into a caller-supplied
/// [`ReceiptChain`] — extending `GATE-LL-3`'s attention receipt discipline
/// (T3.3's `"attention.ack"` receipt) to a lattice-wide debt view. Auditing
/// never resets the debt on its own — see [`Self::clear`] for the separate,
/// explicit reset action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilenceDebtAudit {
    threshold: usize,
    debt: usize,
    by_pane: Vec<(String, usize)>,
}

impl SilenceDebtAudit {
    /// Builds a new, empty silence-debt audit with the given past-threshold
    /// `threshold` (a plain debt-count threshold — see
    /// [`Self::is_past_threshold`]).
    #[must_use]
    pub fn new(threshold: usize) -> Self {
        Self {
            threshold,
            debt: 0,
            by_pane: Vec::new(),
        }
    }

    /// Returns this audit's configured threshold.
    #[must_use]
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Returns the total accrued debt across every pane.
    #[must_use]
    pub fn debt(&self) -> usize {
        self.debt
    }

    /// Records that `pane_id` was silenced/ignored again without being
    /// resolved: increments both the total debt and that pane's own
    /// per-pane debt count by one.
    pub fn record_silenced(&mut self, pane_id: impl Into<String>) {
        let pane_id = pane_id.into();
        self.debt += 1;
        if let Some(entry) = self.by_pane.iter_mut().find(|entry| entry.0 == pane_id) {
            entry.1 += 1;
        } else {
            self.by_pane.push((pane_id, 1));
        }
    }

    /// Returns `true` once total accrued debt has reached or passed
    /// [`Self::threshold`].
    #[must_use]
    pub fn is_past_threshold(&self) -> bool {
        self.debt >= self.threshold
    }

    /// Returns every pane whose own per-pane debt has reached or passed
    /// [`Self::threshold`] — the panes actually driving a past-threshold
    /// audit, in first-recorded order.
    #[must_use]
    pub fn panes_past_threshold(&self) -> Vec<&str> {
        self.by_pane
            .iter()
            .filter(|entry| entry.1 >= self.threshold)
            .map(|entry| entry.0.as_str())
            .collect()
    }

    /// Clears all accrued debt back to zero. A separate, explicit action
    /// from [`Self::audit`] — an audit observes the debt; clearing is a
    /// deliberate reset a caller performs only after acting on what the
    /// audit surfaced.
    pub fn clear(&mut self) {
        self.debt = 0;
        self.by_pane.clear();
    }

    /// Mints a `"silence_debt.audit"` [`LatticeReceipt`] into `chain`
    /// recording the currently accrued debt: total debt, threshold, whether
    /// [`Self::is_past_threshold`], and a per-pane breakdown. Does **not**
    /// reset [`Self::debt`] (see [`Self::clear`]).
    ///
    /// Note: the returned [`LatticeReceipt`] reflects this audit's minted
    /// content as constructed (`hash_prev`/`hash_self` unset); the sealed
    /// copy — with hash-chain linkage populated — lives in `chain.receipts()`
    /// at the newly appended index, exactly as [`ReceiptChain::append`]
    /// documents.
    ///
    /// The receipt's [`Verdict`] is [`Verdict::Fail`] once
    /// [`Self::is_past_threshold`], [`Verdict::Pass`] otherwise — mirroring
    /// this workspace's "no green without receipt" law: a past-threshold
    /// audit is never receipted as a green pass.
    ///
    /// # Errors
    ///
    /// Returns a [`CoreError`] if `actor`/`ts` are blank or malformed, or if
    /// minting the [`ReceiptId`] or appending the receipt to `chain`
    /// otherwise fails.
    pub fn audit(
        &self,
        chain: &mut ReceiptChain,
        actor: impl Into<String>,
        ts: impl Into<String>,
    ) -> Result<LatticeReceipt, CoreError> {
        let receipt_id = ReceiptId::new(format!("silence-debt-audit-{:04}", chain.len()))?;
        let mut evidence = vec![
            Evidence::new("debt", self.debt.to_string()),
            Evidence::new("threshold", self.threshold.to_string()),
            Evidence::new("past_threshold", self.is_past_threshold().to_string()),
        ];
        for (pane_id, count) in &self.by_pane {
            evidence.push(Evidence::new(format!("pane:{pane_id}"), count.to_string()));
        }
        let verdict = if self.is_past_threshold() { Verdict::Fail } else { Verdict::Pass };
        let receipt = LatticeReceipt::new(
            receipt_id,
            ts,
            actor,
            SILENCE_DEBT_AUDIT_ACTION,
            PermissionClass::Read,
            verdict,
            evidence,
        )?;
        chain.append(receipt.clone())?;
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use ll_core::{CoreError, PermissionClass, ReceiptChain, Verdict};

    use super::{SilenceDebtAudit, SILENCE_DEBT_AUDIT_ACTION};

    const TS: &str = "2026-07-06T12:00:00Z";
    const ACTOR: &str = "silence-debt-test";

    fn new_chain() -> ReceiptChain {
        ReceiptChain::new(1_000).expect("valid interval")
    }

    // ---- construction -----------------------------------------------------------

    #[test]
    fn new_sets_threshold() {
        let audit = SilenceDebtAudit::new(5);
        assert_eq!(audit.threshold(), 5);
    }

    #[test]
    fn new_starts_with_zero_debt() {
        let audit = SilenceDebtAudit::new(5);
        assert_eq!(audit.debt(), 0);
    }

    #[test]
    fn new_starts_with_no_panes_past_threshold() {
        let audit = SilenceDebtAudit::new(0);
        assert!(audit.panes_past_threshold().is_empty());
    }

    // ---- record_silenced: accrual -------------------------------------------------

    #[test]
    fn record_silenced_increments_total_debt() {
        let mut audit = SilenceDebtAudit::new(5);
        audit.record_silenced("p1");
        assert_eq!(audit.debt(), 1);
    }

    #[test]
    fn record_silenced_tracks_per_pane_debt() {
        let mut audit = SilenceDebtAudit::new(5);
        audit.record_silenced("p1");
        audit.record_silenced("p1");
        assert!(audit.panes_past_threshold().is_empty(), "threshold 5, only 2 accrued");

        let mut low_threshold = SilenceDebtAudit::new(2);
        low_threshold.record_silenced("p1");
        low_threshold.record_silenced("p1");
        assert_eq!(low_threshold.panes_past_threshold(), vec!["p1"]);
    }

    #[test]
    fn record_silenced_same_pane_twice_accumulates_to_two() {
        let mut audit = SilenceDebtAudit::new(5);
        audit.record_silenced("p1");
        audit.record_silenced("p1");
        assert_eq!(audit.debt(), 2);
    }

    #[test]
    fn record_silenced_different_panes_tracked_separately() {
        let mut audit = SilenceDebtAudit::new(1);
        audit.record_silenced("p1");
        audit.record_silenced("p2");
        let mut panes = audit.panes_past_threshold();
        panes.sort_unstable();
        assert_eq!(panes, vec!["p1", "p2"]);
    }

    #[test]
    fn record_silenced_total_debt_is_sum_across_panes() {
        let mut audit = SilenceDebtAudit::new(10);
        audit.record_silenced("p1");
        audit.record_silenced("p2");
        audit.record_silenced("p1");
        assert_eq!(audit.debt(), 3);
    }

    // ---- is_past_threshold ------------------------------------------------------------

    #[test]
    fn is_past_threshold_false_below_threshold() {
        let mut audit = SilenceDebtAudit::new(3);
        audit.record_silenced("p1");
        assert!(!audit.is_past_threshold());
    }

    #[test]
    fn is_past_threshold_true_exactly_at_threshold() {
        let mut audit = SilenceDebtAudit::new(2);
        audit.record_silenced("p1");
        audit.record_silenced("p2");
        assert!(audit.is_past_threshold());
    }

    #[test]
    fn is_past_threshold_true_above_threshold() {
        let mut audit = SilenceDebtAudit::new(1);
        audit.record_silenced("p1");
        audit.record_silenced("p2");
        assert!(audit.is_past_threshold());
    }

    #[test]
    fn is_past_threshold_true_for_zero_threshold_even_with_no_debt() {
        let audit = SilenceDebtAudit::new(0);
        assert!(audit.is_past_threshold());
    }

    // ---- panes_past_threshold ---------------------------------------------------------

    #[test]
    fn panes_past_threshold_returns_only_qualifying_panes() {
        let mut audit = SilenceDebtAudit::new(2);
        audit.record_silenced("heavy");
        audit.record_silenced("heavy");
        audit.record_silenced("light");
        assert_eq!(audit.panes_past_threshold(), vec!["heavy"]);
    }

    #[test]
    fn panes_past_threshold_empty_when_none_qualify() {
        let mut audit = SilenceDebtAudit::new(5);
        audit.record_silenced("p1");
        assert!(audit.panes_past_threshold().is_empty());
    }

    // ---- audit(): receipt minting -----------------------------------------------------

    #[test]
    fn audit_mints_exactly_one_receipt() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let _receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn audit_receipt_action_is_silence_debt_audit() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert_eq!(receipt.action, SILENCE_DEBT_AUDIT_ACTION);
    }

    #[test]
    fn audit_receipt_permission_class_is_read() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert_eq!(receipt.permission_class, PermissionClass::Read);
    }

    #[test]
    fn audit_receipt_verdict_is_pass_when_under_threshold() {
        let mut audit = SilenceDebtAudit::new(10);
        audit.record_silenced("p1");
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert_eq!(receipt.verdict, Verdict::Pass);
    }

    #[test]
    fn audit_receipt_verdict_is_fail_when_past_threshold() {
        let mut audit = SilenceDebtAudit::new(1);
        audit.record_silenced("p1");
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert_eq!(receipt.verdict, Verdict::Fail);
    }

    #[test]
    fn audit_receipt_evidence_records_debt_value() {
        let mut audit = SilenceDebtAudit::new(10);
        audit.record_silenced("p1");
        audit.record_silenced("p1");
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        let debt_evidence = receipt.evidence.iter().find(|e| e.kind == "debt").expect("debt evidence present");
        assert_eq!(debt_evidence.value, "2");
    }

    #[test]
    fn audit_receipt_evidence_records_threshold_value() {
        let audit = SilenceDebtAudit::new(7);
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        let evidence = receipt.evidence.iter().find(|e| e.kind == "threshold").expect("threshold evidence present");
        assert_eq!(evidence.value, "7");
    }

    #[test]
    fn audit_receipt_evidence_records_past_threshold_flag() {
        let mut audit = SilenceDebtAudit::new(1);
        audit.record_silenced("p1");
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        let evidence = receipt.evidence.iter().find(|e| e.kind == "past_threshold").expect("present");
        assert_eq!(evidence.value, "true");
    }

    #[test]
    fn audit_receipt_evidence_includes_a_per_pane_breakdown_entry() {
        let mut audit = SilenceDebtAudit::new(10);
        audit.record_silenced("pane-x");
        let mut chain = new_chain();
        let receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert!(receipt.evidence.iter().any(|e| e.kind == "pane:pane-x" && e.value == "1"));
    }

    #[test]
    fn audit_does_not_reset_debt() {
        let mut audit = SilenceDebtAudit::new(10);
        audit.record_silenced("p1");
        let mut chain = new_chain();
        let _receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert_eq!(audit.debt(), 1);
    }

    #[test]
    fn audit_chain_verifies_after_audit() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let _receipt = audit.audit(&mut chain, ACTOR, TS).expect("audit succeeds");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn multiple_audits_mint_distinct_receipt_ids() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let r1 = audit.audit(&mut chain, ACTOR, TS).expect("first audit");
        let r2 = audit.audit(&mut chain, ACTOR, TS).expect("second audit");
        assert_ne!(r1.id, r2.id);
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn audit_rejects_blank_actor() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let err = audit.audit(&mut chain, "", TS).expect_err("must fail");
        assert_eq!(err, CoreError::MissingField { field: "actor" });
    }

    #[test]
    fn audit_rejects_malformed_timestamp() {
        let audit = SilenceDebtAudit::new(5);
        let mut chain = new_chain();
        let err = audit.audit(&mut chain, ACTOR, "not-a-timestamp").expect_err("must fail");
        assert!(matches!(err, CoreError::InvalidTimestamp(_)));
    }

    // ---- clear() ------------------------------------------------------------------------

    #[test]
    fn clear_resets_debt_to_zero() {
        let mut audit = SilenceDebtAudit::new(5);
        audit.record_silenced("p1");
        audit.clear();
        assert_eq!(audit.debt(), 0);
    }

    #[test]
    fn clear_resets_per_pane_breakdown() {
        let mut audit = SilenceDebtAudit::new(1);
        audit.record_silenced("p1");
        assert!(!audit.panes_past_threshold().is_empty());
        audit.clear();
        assert!(audit.panes_past_threshold().is_empty());
    }

    #[test]
    fn clear_then_record_starts_fresh() {
        let mut audit = SilenceDebtAudit::new(5);
        audit.record_silenced("p1");
        audit.clear();
        audit.record_silenced("p2");
        assert_eq!(audit.debt(), 1);
    }
}
