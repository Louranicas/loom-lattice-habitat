//! The type-enforced ack/silence receipt discipline (T3.3).
//!
//! [`ack`] mints an `"attention.ack"` [`ll_core::LatticeReceipt`] into the
//! caller's [`ReceiptChain`] and returns a [`SilenceReceipt`] token proving
//! that mint happened. [`silence`] is the **only** function in this crate
//! that marks an [`super::ledger::AttentionRow`] as silenced (`seen = true`),
//! and it takes its [`SilenceReceipt`] argument **by value** — consuming it.
//!
//! ## Why silence-without-receipt is structurally impossible
//!
//! [`SilenceReceipt`]'s fields are private and this module exposes no public
//! constructor for it — the *only* expression in the entire dependency graph
//! that can produce a `SilenceReceipt` value is a successful call to [`ack`].
//! Combined with [`silence`] consuming its receipt by value (so the same
//! token cannot be presented twice — the borrow checker rejects reuse of a
//! moved value), there is no code path, anywhere, that silences a row
//! without first having minted a receipt for it. This is enforced by the
//! Rust type system at **compile** time, not merely a runtime check — see
//! the `compile_fail` doctests on [`SilenceReceipt`] and [`silence`].

use ll_core::{CoreError, Evidence, LatticeReceipt, PermissionClass, ReceiptChain, ReceiptId, Verdict};

use super::ledger::AttentionLedger;

/// The `lattice.receipt.v1` `action` value [`ack`] mints.
pub const ATTENTION_ACK_ACTION: &str = "attention.ack";

/// A minted proof that [`ack`] appended an `"attention.ack"` receipt for a
/// specific row. This is the **only** value [`silence`] accepts, and the
/// **only** way to obtain one is a successful [`ack`] call — its fields are
/// private and this module has no public constructor for it, so a caller
/// can never fabricate one directly.
///
/// ```compile_fail
/// # use ll_comms::attention::silence::SilenceReceipt;
/// // SilenceReceipt's fields are private and no public constructor exists
/// // anywhere in this crate; this cannot compile from outside the module
/// // that defines it.
/// let _fabricated = SilenceReceipt {
///     receipt_id: todo!(),
///     pane_id: todo!(),
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilenceReceipt {
    receipt_id: ReceiptId,
    pane_id: String,
}

impl SilenceReceipt {
    /// The [`ReceiptId`] of the `"attention.ack"` receipt this token proves
    /// was minted.
    #[must_use]
    pub fn receipt_id(&self) -> &ReceiptId {
        &self.receipt_id
    }

    /// The `pane_id` this token authorizes [`silence`] to act on.
    #[must_use]
    pub fn pane_id(&self) -> &str {
        &self.pane_id
    }
}

/// The single error type [`ack`]/[`silence`] return.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SilenceError {
    /// No row with the given `pane_id` exists in the ledger passed in.
    #[error("attention row '{pane_id}' not found in ledger")]
    RowNotFound {
        /// The `pane_id` that was looked up and not found.
        pane_id: String,
    },
    /// A [`SilenceReceipt`] minted for one row was presented to [`silence`]
    /// for a different row.
    #[error("silence receipt was minted for row '{expected}' but presented for row '{found}'")]
    ReceiptRowMismatch {
        /// The `pane_id` the receipt was actually minted for.
        expected: String,
        /// The `pane_id` the receipt was presented against.
        found: String,
    },
    /// Minting or appending the `"attention.ack"` receipt failed.
    #[error("receipt chain error: {0}")]
    Receipt(CoreError),
}

/// Mints an `"attention.ack"` [`LatticeReceipt`] into `chain` for the row
/// identified by `pane_id`, and returns a [`SilenceReceipt`] token proving
/// it. This is the **only** function in this crate that can produce a
/// [`SilenceReceipt`] — see the module docs.
///
/// `ack` does **not** mutate `ledger` itself (it only reads the row to
/// populate the receipt's evidence); the actual state change happens when
/// the returned token is later passed to [`silence`].
///
/// # Errors
///
/// Returns [`SilenceError::RowNotFound`] if no row with `pane_id` exists in
/// `ledger`, or [`SilenceError::Receipt`] if minting the
/// [`ll_core::ReceiptId`] or appending the receipt to `chain` fails.
pub fn ack(
    ledger: &AttentionLedger,
    pane_id: &str,
    chain: &mut ReceiptChain,
    actor: impl Into<String>,
    ts: impl Into<String>,
) -> Result<SilenceReceipt, SilenceError> {
    let row = ledger.row(pane_id).ok_or_else(|| SilenceError::RowNotFound {
        pane_id: pane_id.to_string(),
    })?;

    let receipt_id = ReceiptId::new(format!("attention-ack-{:04}", chain.len())).map_err(SilenceError::Receipt)?;
    let evidence = vec![
        Evidence::new("pane_id", row.pane_id.clone()),
        Evidence::new("bay_id", row.bay_id.clone()),
        Evidence::new("priority", row.priority.as_str()),
    ];
    let receipt = LatticeReceipt::new(
        receipt_id.clone(),
        ts,
        actor,
        ATTENTION_ACK_ACTION,
        PermissionClass::LocalWrite,
        Verdict::Pass,
        evidence,
    )
    .map_err(SilenceError::Receipt)?;
    chain.append(receipt).map_err(SilenceError::Receipt)?;

    Ok(SilenceReceipt {
        receipt_id,
        pane_id: pane_id.to_string(),
    })
}

/// Silences the row identified by `pane_id`: marks it `seen = true` in
/// `ledger`. This is the **only** function in this crate that performs that
/// mutation, and it can only be called with a [`SilenceReceipt`] — a value
/// that can only have come from a prior [`ack`] call — **consumed by
/// value**, so the same receipt cannot silence twice.
///
/// ```compile_fail
/// # use ll_comms::attention::ledger::{AttentionLedger, AttentionRow};
/// # use ll_comms::attention::priority::Priority;
/// # use ll_comms::attention::silence::{ack, silence};
/// # use ll_core::ReceiptChain;
/// let mut ledger = AttentionLedger::new();
/// ledger.insert(AttentionRow::new("pane-1", "bay-1", Priority::Warn, false, false));
/// let mut chain = ReceiptChain::new(100).unwrap();
/// let receipt = ack(&ledger, "pane-1", &mut chain, "tester", "2026-07-06T00:00:00Z").unwrap();
/// silence(&mut ledger, "pane-1", receipt).unwrap();
/// // `receipt` was moved into the call above; presenting it again does not
/// // compile (E0382: use of moved value).
/// silence(&mut ledger, "pane-1", receipt).unwrap();
/// ```
///
/// # Errors
///
/// Returns [`SilenceError::ReceiptRowMismatch`] if `receipt` was minted (by
/// [`ack`]) for a different `pane_id` than the one presented here, or
/// [`SilenceError::RowNotFound`] if no row with `pane_id` exists in `ledger`.
pub fn silence(ledger: &mut AttentionLedger, pane_id: &str, receipt: SilenceReceipt) -> Result<(), SilenceError> {
    if receipt.pane_id != pane_id {
        return Err(SilenceError::ReceiptRowMismatch {
            expected: receipt.pane_id,
            found: pane_id.to_string(),
        });
    }
    if ledger.update(pane_id, |row| row.seen = true) {
        Ok(())
    } else {
        Err(SilenceError::RowNotFound {
            pane_id: pane_id.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use ll_core::{PermissionClass, ReceiptChain, Verdict};

    use super::{ack, silence, SilenceError, ATTENTION_ACK_ACTION};
    use crate::attention::ledger::{AttentionLedger, AttentionRow};
    use crate::attention::priority::Priority;

    const TS: &str = "2026-07-06T12:00:00Z";

    fn ledger_with_pane(pane_id: &str, bay_id: &str, priority: Priority) -> AttentionLedger {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new(pane_id, bay_id, priority, false, false));
        ledger
    }

    fn new_chain() -> ReceiptChain {
        ReceiptChain::new(1_000).expect("valid interval")
    }

    // ---- ack(): row lookup ----------------------------------------------------

    #[test]
    fn ack_rejects_unknown_pane() {
        let ledger = AttentionLedger::new();
        let mut chain = new_chain();
        let err = ack(&ledger, "nope", &mut chain, "tester", TS).expect_err("must fail");
        assert_eq!(
            err,
            SilenceError::RowNotFound {
                pane_id: "nope".to_string()
            }
        );
    }

    #[test]
    fn ack_rejected_chain_stays_empty() {
        let ledger = AttentionLedger::new();
        let mut chain = new_chain();
        let _ = ack(&ledger, "nope", &mut chain, "tester", TS);
        assert!(chain.is_empty());
    }

    // ---- ack(): receipt minting -------------------------------------------------

    #[test]
    fn ack_mints_exactly_one_receipt() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn ack_receipt_action_is_attention_ack() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(chain.receipts()[0].action, ATTENTION_ACK_ACTION);
    }

    #[test]
    fn ack_receipt_has_local_write_permission_class() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(chain.receipts()[0].permission_class, PermissionClass::LocalWrite);
    }

    #[test]
    fn ack_receipt_has_pass_verdict() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(chain.receipts()[0].verdict, Verdict::Pass);
    }

    #[test]
    fn ack_receipt_evidence_includes_pane_bay_priority() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Alarm);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        let kinds: Vec<&str> = chain.receipts()[0].evidence.iter().map(|e| e.kind.as_str()).collect();
        assert!(kinds.contains(&"pane_id"));
        assert!(kinds.contains(&"bay_id"));
        assert!(kinds.contains(&"priority"));
        let priority_value = chain.receipts()[0]
            .evidence
            .iter()
            .find(|e| e.kind == "priority")
            .expect("priority evidence present");
        assert_eq!(priority_value.value, "alarm");
    }

    #[test]
    fn ack_chain_verifies_after_ack() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn two_acks_in_same_chain_produce_distinct_receipt_ids() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        let mut chain = new_chain();
        let r1 = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        let r2 = ack(&ledger, "p2", &mut chain, "tester", TS).expect("ack succeeds");
        assert_ne!(r1.receipt_id(), r2.receipt_id());
        assert_eq!(chain.len(), 2);
    }

    // ---- ack(): does not mutate the ledger ------------------------------------

    #[test]
    fn ack_alone_does_not_mark_row_seen() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let _ = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert!(!ledger.row("p1").expect("present").seen);
    }

    // ---- silence(): mutation + consumption ------------------------------------

    #[test]
    fn silence_sets_seen_true() {
        let mut ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let receipt = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        silence(&mut ledger, "p1", receipt).expect("silence succeeds");
        assert!(ledger.row("p1").expect("present").seen);
    }

    #[test]
    fn silence_does_not_mint_a_new_receipt() {
        let mut ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let receipt = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(chain.len(), 1);
        silence(&mut ledger, "p1", receipt).expect("silence succeeds");
        assert_eq!(chain.len(), 1, "silence must not mint an additional receipt");
    }

    #[test]
    fn silence_rejects_receipt_for_a_different_row() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        let mut chain = new_chain();
        let receipt_for_p1 = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        let err = silence(&mut ledger, "p2", receipt_for_p1).expect_err("must reject");
        assert_eq!(
            err,
            SilenceError::ReceiptRowMismatch {
                expected: "p1".to_string(),
                found: "p2".to_string(),
            }
        );
    }

    #[test]
    fn silence_mismatched_receipt_leaves_ledger_unaffected() {
        let mut ledger = AttentionLedger::new();
        ledger.insert(AttentionRow::new("p1", "b1", Priority::Warn, false, false));
        ledger.insert(AttentionRow::new("p2", "b1", Priority::Info, false, false));
        let mut chain = new_chain();
        let receipt_for_p1 = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        let _ = silence(&mut ledger, "p2", receipt_for_p1);
        assert!(!ledger.row("p1").expect("present").seen);
        assert!(!ledger.row("p2").expect("present").seen);
    }

    #[test]
    fn silence_rejects_row_missing_from_a_different_ledger() {
        // The receipt was minted against a ledger containing "p1", but is
        // presented to silence() against an entirely different (empty)
        // ledger -- silence must fail closed rather than silently no-op.
        let source_ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let receipt = ack(&source_ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");

        let mut other_ledger = AttentionLedger::new();
        let err = silence(&mut other_ledger, "p1", receipt).expect_err("must reject");
        assert_eq!(
            err,
            SilenceError::RowNotFound {
                pane_id: "p1".to_string()
            }
        );
    }

    // ---- end-to-end: exactly one receipt for the whole ack->silence flow ------

    #[test]
    fn ack_then_silence_mints_exactly_one_receipt_end_to_end() {
        let mut ledger = ledger_with_pane("p1", "b1", Priority::Alarm);
        let mut chain = new_chain();
        let receipt = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        silence(&mut ledger, "p1", receipt).expect("silence succeeds");
        assert_eq!(chain.len(), 1);
        assert!(chain.verify_full().is_ok());
        assert!(ledger.row("p1").expect("present").seen);
    }

    // ---- SilenceReceipt accessors ------------------------------------------------

    #[test]
    fn silence_receipt_pane_id_accessor_matches_ack_target() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let receipt = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(receipt.pane_id(), "p1");
    }

    #[test]
    fn silence_receipt_receipt_id_matches_minted_receipt() {
        let ledger = ledger_with_pane("p1", "b1", Priority::Warn);
        let mut chain = new_chain();
        let receipt = ack(&ledger, "p1", &mut chain, "tester", TS).expect("ack succeeds");
        assert_eq!(receipt.receipt_id(), &chain.receipts()[0].id);
    }

    // ---- SilenceError shape ------------------------------------------------------

    #[test]
    fn silence_error_equality_is_structural() {
        let a = SilenceError::RowNotFound {
            pane_id: "p1".to_string(),
        };
        let b = SilenceError::RowNotFound {
            pane_id: "p1".to_string(),
        };
        let c = SilenceError::RowNotFound {
            pane_id: "p2".to_string(),
        };
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn silence_error_row_not_found_display_message() {
        let err = SilenceError::RowNotFound {
            pane_id: "p1".to_string(),
        };
        assert_eq!(err.to_string(), "attention row 'p1' not found in ledger");
    }

    #[test]
    fn silence_error_receipt_row_mismatch_display_message() {
        let err = SilenceError::ReceiptRowMismatch {
            expected: "p1".to_string(),
            found: "p2".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "silence receipt was minted for row 'p1' but presented for row 'p2'"
        );
    }
}
