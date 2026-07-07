//! `ReadbackSink` — the composition boundary between T4.2's dispatch
//! pipeline and the readback primitive (`P4_COMMS_PLANE_SCHEMATICS_LL20260707.md`
//! §3/§9: "the readback primitive already exists" — `ll-daemon/src/
//! readback.rs`'s [`ReadbackLedger`], DO-NOT-RE-MINT).
//!
//! # Why a trait, not a direct dependency
//!
//! `ll-daemon` is the crate-DAG's state owner (`ARCHITECTURE_CRATES.md` §2
//! boundary law 1: "`ll-daemon` owns all shared runtime state; every other
//! component is a client"). A future daemon-integration task will make
//! `ll-daemon` depend on `ll-comms` (to host its dispatch queue + blackboard
//! as runtime state) — so `ll-comms` depending on `ll-daemon` in the other
//! direction would close a cycle. [`ReadbackSink`] is the sealed-trait
//! adapter that avoids it: T4.2's dispatch pipeline programs against this
//! trait; `ll-daemon`'s eventual wiring task implements it once, backed by
//! its own `ll_daemon::readback::ReadbackLedger` — composing the existing
//! primitive, never re-implementing its capture/seal logic here.

/// A sealed, point-in-time proof that a queued dispatch was delivered and
/// its readback captured and receipted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadbackSealReceipt {
    /// The dispatch this seal covers.
    pub dispatch_id: String,
    /// The `"readback.seal"`-shaped receipt id minted for this seal (see
    /// `ll_daemon::readback::ReadbackLedger::dump`'s
    /// `READBACK_SEAL_ACTION`).
    pub receipt_id: String,
}

impl ReadbackSealReceipt {
    /// Builds a readback-seal receipt.
    #[must_use]
    pub fn new(dispatch_id: impl Into<String>, receipt_id: impl Into<String>) -> Self {
        Self {
            dispatch_id: dispatch_id.into(),
            receipt_id: receipt_id.into(),
        }
    }
}

/// The composition boundary a paced [`super::queue`] delivery seals through.
/// T4.2 calls this after a [`super::permit::SendPermit`]-gated delivery;
/// `ll-daemon`'s eventual wiring task is the sole production implementer,
/// backed by `ll_daemon::readback::ReadbackLedger`.
pub trait ReadbackSink {
    /// Seals `dispatch_id`: captures its pane's post-delivery readback and
    /// mints a receipt proving it.
    ///
    /// # Errors
    ///
    /// Returns [`super::error::DispatchError::UnsealedTimeout`] if no
    /// readback arrived before the pacing/seal timeout, or
    /// [`super::error::DispatchError::SinkRefused`] if the sink actively
    /// rejected the seal (e.g. the target pane no longer exists).
    fn seal(&self, dispatch_id: &str, actor: &str, ts: &str) -> Result<ReadbackSealReceipt, super::error::DispatchError>;
}

#[cfg(test)]
mod tests {
    use super::{ReadbackSealReceipt, ReadbackSink};
    use crate::dispatch::error::DispatchError;

    /// A hermetic test double that always seals successfully — proves the
    /// trait is object-safe-shaped and usable end to end without needing a
    /// live daemon.
    struct AlwaysSeals;

    impl ReadbackSink for AlwaysSeals {
        fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
            Ok(ReadbackSealReceipt::new(dispatch_id.to_string(), format!("seal-{dispatch_id}")))
        }
    }

    /// A hermetic test double that always times out — proves the trait
    /// propagates a refusal cleanly.
    struct NeverSeals;

    impl ReadbackSink for NeverSeals {
        fn seal(&self, dispatch_id: &str, _actor: &str, _ts: &str) -> Result<ReadbackSealReceipt, DispatchError> {
            Err(DispatchError::UnsealedTimeout(dispatch_id.to_string()))
        }
    }

    #[test]
    fn a_sink_that_always_seals_returns_a_receipt_for_the_requested_dispatch() {
        let sink = AlwaysSeals;
        let receipt = sink.seal("dispatch-1", "tester", "2026-07-07T00:00:00Z").expect("seals");
        assert_eq!(receipt.dispatch_id, "dispatch-1");
        assert_eq!(receipt.receipt_id, "seal-dispatch-1");
    }

    #[test]
    fn a_sink_that_never_seals_returns_an_unsealed_timeout_error() {
        let sink = NeverSeals;
        let err = sink.seal("dispatch-2", "tester", "2026-07-07T00:00:00Z").expect_err("must fail");
        assert_eq!(err, DispatchError::UnsealedTimeout("dispatch-2".to_string()));
    }

    #[test]
    fn readback_seal_receipt_new_stores_both_fields() {
        let receipt = ReadbackSealReceipt::new("d1", "r1");
        assert_eq!(receipt.dispatch_id, "d1");
        assert_eq!(receipt.receipt_id, "r1");
    }

    #[test]
    fn readback_seal_receipt_is_cloneable_and_structurally_comparable() {
        let a = ReadbackSealReceipt::new("d1", "r1");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn two_different_dispatch_ids_seal_to_distinct_receipts_via_the_same_sink() {
        let sink = AlwaysSeals;
        let r1 = sink.seal("d1", "tester", "ts").expect("seals");
        let r2 = sink.seal("d2", "tester", "ts").expect("seals");
        assert_ne!(r1.receipt_id, r2.receipt_id);
    }

    #[test]
    fn sink_trait_is_usable_as_a_dyn_trait_object() {
        let sinks: Vec<Box<dyn ReadbackSink>> = vec![Box::new(AlwaysSeals), Box::new(NeverSeals)];
        let mut outcomes = Vec::new();
        for sink in &sinks {
            outcomes.push(sink.seal("d1", "tester", "ts").is_ok());
        }
        assert_eq!(outcomes, vec![true, false]);
    }
}
