//! Shared, `#[cfg(test)]`-only fixture builders used across `ll-core`'s
//! module test suites (receipt/chain/merkle/ids test modules all import
//! from here rather than re-deriving valid receipts ad hoc).

use crate::error::CoreError;
use crate::evidence::Evidence;
use crate::ids::ReceiptId;
use crate::permission::PermissionClass;
use crate::receipt::LatticeReceipt;
use crate::verdict::Verdict;

/// Builds a valid, unsealed receipt with a distinct id/actor/action derived
/// from `seq`, useful for building test chains of arbitrary length.
///
/// # Errors
///
/// Returns [`CoreError`] only if `seq` somehow produces an invalid receipt
/// id (it never does for any `usize` value; the `Result` return keeps this
/// helper `unwrap`/`expect`-free at the call site, per the workspace lint
/// wall).
pub(crate) fn valid_receipt(seq: usize) -> Result<LatticeReceipt, CoreError> {
    LatticeReceipt::new(
        ReceiptId::new(format!("receipt-{seq:04}"))?,
        "2026-07-06T00:00:00Z",
        format!("tester-{seq}"),
        "test.action",
        PermissionClass::Read,
        Verdict::Pass,
        vec![Evidence::new("test_evidence", format!("value-{seq}"))],
    )
}

#[cfg(test)]
mod tests {
    use super::valid_receipt;

    #[test]
    fn valid_receipt_builds_distinct_ids_per_sequence_number() {
        let a = valid_receipt(0).unwrap();
        let b = valid_receipt(1).unwrap();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn valid_receipt_passes_its_own_validation() {
        assert!(valid_receipt(42).unwrap().validate().is_ok());
    }
}
