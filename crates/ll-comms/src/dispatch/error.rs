//! The shared `DispatchError` type — returned by the frozen [`super::sink::
//! ReadbackSink`] adapter and (by convention, though T4.2 may extend this
//! enum with further variants inside this same file — its own write lease)
//! [`super::queue`]'s eventual pacing/serialization engine.

/// A dispatch-pipeline operation failed.
///
/// This is a starter enum (D2 binding, P4 A1 architect pass): the two
/// variants below are exactly what [`super::sink::ReadbackSink::seal`]
/// needs. T4.2 owns this file and may add further variants (e.g. queue-full,
/// duplicate-dispatch-id, pacing-violation) as it builds
/// [`super::queue`] — additive changes only, never removing/renaming these
/// two without updating every caller.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DispatchError {
    /// A dispatch's readback never sealed before its timeout
    /// (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md` §3: "unsealed past timeout
    /// ⇒ attention escalation").
    #[error("dispatch '{0}' timed out unsealed")]
    UnsealedTimeout(String),
    /// A [`super::sink::ReadbackSink`] implementation explicitly refused to
    /// seal a dispatch (distinct from a timeout — the sink actively
    /// rejected it, e.g. the underlying pane vanished).
    #[error("sink refused to seal dispatch '{0}': {1}")]
    SinkRefused(String, String),
    /// [`super::queue::DispatchQueue`]'s own `receipts` chain (composed
    /// [`ll_core::ReceiptChain`]) rejected an operation — mirrors
    /// [`crate::blackboard::store::BlackboardError::ReceiptChain`]'s own
    /// stringified-error shape. Added additively by T4.2, per this file's
    /// own docs.
    #[error("dispatch receipts chain rejected the operation: {0}")]
    ReceiptChain(String),
}

#[cfg(test)]
mod tests {
    use super::DispatchError;

    #[test]
    fn unsealed_timeout_display_includes_the_dispatch_id() {
        let err = DispatchError::UnsealedTimeout("dispatch-7".to_string());
        assert_eq!(err.to_string(), "dispatch 'dispatch-7' timed out unsealed");
    }

    #[test]
    fn sink_refused_display_includes_id_and_reason() {
        let err = DispatchError::SinkRefused("dispatch-9".to_string(), "pane gone".to_string());
        assert_eq!(err.to_string(), "sink refused to seal dispatch 'dispatch-9': pane gone");
    }

    #[test]
    fn dispatch_error_equality_is_structural() {
        let a = DispatchError::UnsealedTimeout("d1".to_string());
        let b = DispatchError::UnsealedTimeout("d1".to_string());
        let c = DispatchError::UnsealedTimeout("d2".to_string());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn dispatch_error_implements_std_error() {
        fn assert_error<E: std::error::Error>(_: &E) {}
        assert_error(&DispatchError::UnsealedTimeout("d1".to_string()));
    }

    #[test]
    fn dispatch_error_is_cloneable() {
        let err = DispatchError::SinkRefused("d1".to_string(), "reason".to_string());
        let cloned = err.clone();
        assert_eq!(err, cloned);
    }

    // ---- ReceiptChain (T4.2 additive variant) --------------------------------

    #[test]
    fn receipt_chain_display_includes_the_underlying_reason() {
        let err = DispatchError::ReceiptChain("boom".to_string());
        assert_eq!(err.to_string(), "dispatch receipts chain rejected the operation: boom");
    }

    #[test]
    fn receipt_chain_equality_is_structural() {
        let a = DispatchError::ReceiptChain("boom".to_string());
        let b = DispatchError::ReceiptChain("boom".to_string());
        let c = DispatchError::ReceiptChain("different".to_string());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn receipt_chain_variant_is_distinct_from_the_other_two_variants() {
        let receipt_chain = DispatchError::ReceiptChain("x".to_string());
        let timeout = DispatchError::UnsealedTimeout("x".to_string());
        let sink_refused = DispatchError::SinkRefused("x".to_string(), "x".to_string());
        assert_ne!(receipt_chain, timeout);
        assert_ne!(receipt_chain, sink_refused);
    }
}
