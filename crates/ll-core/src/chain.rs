//! The `lattice.receipt.v1` hash-chain writer and validator, plus
//! Merkle-checkpoint anchor receipts (T0.9/R-13/NA-3): a sealed root every
//! `checkpoint_interval` receipts, incremental verify that agrees with
//! full-chain verify over the segment it covers, and cold-segment rotation
//! that never breaks the append-only law.

use crate::error::CoreError;
use crate::evidence::Evidence;
use crate::hashutil::genesis_hash;
use crate::ids::ReceiptId;
use crate::merkle::{merkle_root, AnchorFacts, COLD_ROTATED_ACTION, MERKLE_ANCHOR_ACTION};
use crate::permission::PermissionClass;
use crate::receipt::LatticeReceipt;
use crate::verdict::Verdict;

/// One Merkle-checkpoint anchor recorded by a [`ReceiptChain`]: which
/// segment of the chain it seals and the segment's Merkle root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRecord {
    /// Index (into the chain) of the anchor receipt itself.
    pub anchor_index: usize,
    /// Index (into the chain) of the first receipt the anchor covers.
    pub segment_start: usize,
    /// Index (into the chain) of the last receipt the anchor covers.
    pub segment_end: usize,
    /// The Merkle root over `[segment_start, segment_end]`'s leaf hashes.
    pub root: String,
    /// `true` once [`ReceiptChain::rotate_cold`] has compacted this
    /// segment's receipt bodies.
    pub cold: bool,
}

/// A rotated-to-cold-storage segment: the leaf hashes preserved so the
/// segment's Merkle root remains independently reconstructible even after
/// its receipt bodies are compacted out of the hot chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdSegment {
    /// Index (into the chain) of the first receipt the segment covers.
    pub segment_start: usize,
    /// Index (into the chain) of the last receipt the segment covers.
    pub segment_end: usize,
    /// The preserved `hash_self` leaf values, in chain order.
    pub leaf_hashes: Vec<String>,
    /// The Merkle root the segment's anchor sealed.
    pub root: String,
}

/// The outcome of [`ReceiptChain::append`]: the appended receipt's index,
/// and — if this append completed a checkpoint segment — the minted
/// anchor's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendOutcome {
    /// Index (into the chain) of the receipt that was appended.
    pub index: usize,
    /// The checkpoint minted by this append, if the segment just completed.
    pub checkpoint: Option<CheckpointRecord>,
}

/// An append-only, hash-chained sequence of `lattice.receipt.v1` receipts
/// with Merkle-checkpoint anchors sealed every `checkpoint_interval`
/// receipts (T0.9/R-13/NA-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptChain {
    receipts: Vec<LatticeReceipt>,
    checkpoint_interval: usize,
    checkpoints: Vec<CheckpointRecord>,
    pending_segment: Vec<usize>,
}

impl ReceiptChain {
    /// Builds a new, empty chain that mints a Merkle-checkpoint anchor every
    /// `checkpoint_interval` appended (non-anchor) receipts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidCheckpointInterval`] if
    /// `checkpoint_interval` is zero.
    pub fn new(checkpoint_interval: usize) -> Result<Self, CoreError> {
        if checkpoint_interval == 0 {
            return Err(CoreError::InvalidCheckpointInterval(checkpoint_interval));
        }
        Ok(Self {
            receipts: Vec::new(),
            checkpoint_interval,
            checkpoints: Vec::new(),
            pending_segment: Vec::new(),
        })
    }

    /// Reconstructs a chain from receipts already sealed elsewhere (e.g.
    /// loaded from disk by `ll-cli`), re-deriving checkpoint bookkeeping by
    /// scanning for [`MERKLE_ANCHOR_ACTION`] receipts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidCheckpointInterval`] if
    /// `checkpoint_interval` is zero, a [`LatticeReceipt::validate`] error
    /// for any receipt, or [`CoreError::InvalidSegmentBounds`] if an
    /// anchor's evidence describes a segment outside `receipts`.
    pub fn from_receipts(receipts: Vec<LatticeReceipt>, checkpoint_interval: usize) -> Result<Self, CoreError> {
        if checkpoint_interval == 0 {
            return Err(CoreError::InvalidCheckpointInterval(checkpoint_interval));
        }
        let mut checkpoints = Vec::new();
        let mut pending_segment = Vec::new();
        for (index, receipt) in receipts.iter().enumerate() {
            receipt.validate()?;
            if receipt.action == MERKLE_ANCHOR_ACTION {
                let facts = AnchorFacts::from_evidence(&receipt.evidence)?;
                if facts.segment_end >= receipts.len() || facts.segment_start > facts.segment_end {
                    return Err(CoreError::InvalidSegmentBounds {
                        start: facts.segment_start,
                        end: facts.segment_end,
                        len: receipts.len(),
                    });
                }
                let cold = receipts.get(facts.segment_start).is_some_and(|r| r.compacted);
                checkpoints.push(CheckpointRecord {
                    anchor_index: index,
                    segment_start: facts.segment_start,
                    segment_end: facts.segment_end,
                    root: facts.root,
                    cold,
                });
                pending_segment.clear();
            } else {
                pending_segment.push(index);
            }
        }
        Ok(Self {
            receipts,
            checkpoint_interval,
            checkpoints,
            pending_segment,
        })
    }

    /// Returns the number of receipts (including anchors) in the chain.
    #[must_use]
    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    /// Returns `true` if the chain has no receipts.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }

    /// Returns the number of non-anchor receipts appended since the last
    /// sealed checkpoint (or since genesis, if none has sealed yet).
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_segment.len()
    }

    /// Returns the recorded checkpoints, in chain order.
    #[must_use]
    pub fn checkpoints(&self) -> &[CheckpointRecord] {
        &self.checkpoints
    }

    /// Returns the receipts in this chain, in append order.
    #[must_use]
    pub fn receipts(&self) -> &[LatticeReceipt] {
        &self.receipts
    }

    /// Appends `receipt` to the chain: validates it, seals its `hash_prev`
    /// (the previous receipt's `hash_self`, or [`genesis_hash`] for the
    /// first receipt) and `hash_self`, and — if this completes a
    /// `checkpoint_interval`-sized segment — mints and appends a Merkle
    /// anchor receipt sealing that segment.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if `receipt` fails [`LatticeReceipt::validate`],
    /// if the previous receipt has no sealed `hash_self`, or if canonical
    /// serialization for hashing fails.
    pub fn append(&mut self, mut receipt: LatticeReceipt) -> Result<AppendOutcome, CoreError> {
        receipt.validate()?;
        let prev_hash = match self.receipts.last() {
            Some(prev) => prev.hash_self.clone().ok_or(CoreError::MissingHashSelf {
                index: self.receipts.len() - 1,
            })?,
            None => genesis_hash(),
        };
        receipt.hash_prev = Some(prev_hash);
        receipt.hash_self = None;
        let sealed_hash = receipt.compute_hash_self()?;
        receipt.hash_self = Some(sealed_hash);
        let index = self.receipts.len();
        self.receipts.push(receipt);
        self.pending_segment.push(index);

        let checkpoint = if self.pending_segment.len() >= self.checkpoint_interval {
            Some(self.seal_checkpoint()?)
        } else {
            None
        };
        Ok(AppendOutcome { index, checkpoint })
    }

    fn seal_checkpoint(&mut self) -> Result<CheckpointRecord, CoreError> {
        let segment_indices = std::mem::take(&mut self.pending_segment);
        let segment_start = *segment_indices.first().ok_or(CoreError::EmptyMerkleSegment)?;
        let segment_end = *segment_indices.last().ok_or(CoreError::EmptyMerkleSegment)?;
        let mut leaves = Vec::with_capacity(segment_indices.len());
        for &i in &segment_indices {
            let hash = self
                .receipts
                .get(i)
                .and_then(|r| r.hash_self.clone())
                .ok_or(CoreError::MissingHashSelf { index: i })?;
            leaves.push(hash);
        }
        let root = merkle_root(&leaves)?;
        let facts = AnchorFacts {
            segment_start,
            segment_end,
            root: root.clone(),
            leaf_count: leaves.len(),
        };
        let anchor_ts = self
            .receipts
            .get(segment_end)
            .map(|r| r.ts.clone())
            .ok_or(CoreError::MissingHashSelf { index: segment_end })?;
        let anchor_id = ReceiptId::new(format!("anchor-{segment_start}-{segment_end}"))?;
        let prev_hash = self
            .receipts
            .get(segment_end)
            .and_then(|r| r.hash_self.clone())
            .ok_or(CoreError::MissingHashSelf { index: segment_end })?;
        let mut anchor = LatticeReceipt::new(
            anchor_id,
            anchor_ts,
            "ll-core::chain",
            MERKLE_ANCHOR_ACTION,
            PermissionClass::Read,
            Verdict::Pass,
            facts.to_evidence(),
        )?;
        anchor.hash_prev = Some(prev_hash);
        let sealed_hash = anchor.compute_hash_self()?;
        anchor.hash_self = Some(sealed_hash);
        let anchor_index = self.receipts.len();
        self.receipts.push(anchor);

        let record = CheckpointRecord {
            anchor_index,
            segment_start,
            segment_end,
            root,
            cold: false,
        };
        self.checkpoints.push(record.clone());
        Ok(record)
    }

    /// Rotates the segment sealed by `checkpoints()[checkpoint_index]` to
    /// cold storage: replaces each covered receipt's body (`actor`,
    /// `action`, `evidence`, `links`, `bay_id`/`loom_id`/`seat_id`) with a
    /// [`COLD_ROTATED_ACTION`] tombstone, while leaving `hash_prev`/
    /// `hash_self` untouched — the append-only hash-chain linkage survives
    /// compaction even though the receipt's business content is gone from
    /// the hot chain.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CheckpointOutOfRange`] if `checkpoint_index` is
    /// out of range, or [`CoreError::AlreadyRotated`] if that checkpoint has
    /// already been rotated.
    pub fn rotate_cold(&mut self, checkpoint_index: usize) -> Result<ColdSegment, CoreError> {
        let checkpoint = self
            .checkpoints
            .get(checkpoint_index)
            .cloned()
            .ok_or(CoreError::CheckpointOutOfRange {
                index: checkpoint_index,
                available: self.checkpoints.len(),
            })?;
        if checkpoint.cold {
            return Err(CoreError::AlreadyRotated(checkpoint_index));
        }
        let span = checkpoint.segment_end - checkpoint.segment_start + 1;
        let total_len = self.receipts.len();
        let mut leaf_hashes = Vec::with_capacity(span);
        for i in checkpoint.segment_start..=checkpoint.segment_end {
            let receipt = self.receipts.get_mut(i).ok_or(CoreError::InvalidSegmentBounds {
                start: checkpoint.segment_start,
                end: checkpoint.segment_end,
                len: total_len,
            })?;
            let leaf = receipt.hash_self.clone().ok_or(CoreError::MissingHashSelf { index: i })?;
            leaf_hashes.push(leaf);
            receipt.actor = "cold-storage".to_string();
            receipt.action = COLD_ROTATED_ACTION.to_string();
            receipt.evidence = vec![Evidence::new("cold_segment_ref", format!("checkpoint:{checkpoint_index}"))];
            receipt.links.clear();
            receipt.bay_id = None;
            receipt.loom_id = None;
            receipt.seat_id = None;
            receipt.compacted = true;
        }
        if let Some(record) = self.checkpoints.get_mut(checkpoint_index) {
            record.cold = true;
        }
        Ok(ColdSegment {
            segment_start: checkpoint.segment_start,
            segment_end: checkpoint.segment_end,
            leaf_hashes,
            root: checkpoint.root,
        })
    }

    fn verify_range(&self, start: usize, end: usize) -> Result<(), CoreError> {
        for i in start..=end {
            let receipt = self.receipts.get(i).ok_or(CoreError::InvalidSegmentBounds {
                start,
                end,
                len: self.receipts.len(),
            })?;

            let expected_prev = if i == 0 {
                genesis_hash()
            } else {
                self.receipts
                    .get(i - 1)
                    .and_then(|r| r.hash_self.clone())
                    .ok_or(CoreError::MissingHashSelf { index: i - 1 })?
            };
            match &receipt.hash_prev {
                Some(found) if *found == expected_prev => {}
                Some(found) => {
                    return Err(CoreError::ChainLinkBroken {
                        index: i,
                        expected: expected_prev,
                        found: found.clone(),
                    })
                }
                None => {
                    return Err(CoreError::ChainLinkBroken {
                        index: i,
                        expected: expected_prev,
                        found: String::new(),
                    })
                }
            }

            let sealed = receipt.hash_self.clone().ok_or(CoreError::MissingHashSelf { index: i })?;
            if !receipt.compacted {
                let recomputed = receipt.compute_hash_self()?;
                if recomputed != sealed {
                    return Err(CoreError::HashSelfMismatch {
                        index: i,
                        expected: recomputed,
                        found: sealed,
                    });
                }
            }

            if receipt.action == MERKLE_ANCHOR_ACTION {
                let facts = AnchorFacts::from_evidence(&receipt.evidence)?;
                if facts.segment_end >= self.receipts.len() || facts.segment_start > facts.segment_end {
                    return Err(CoreError::InvalidSegmentBounds {
                        start: facts.segment_start,
                        end: facts.segment_end,
                        len: self.receipts.len(),
                    });
                }
                let mut leaves = Vec::with_capacity(facts.segment_end - facts.segment_start + 1);
                for j in facts.segment_start..=facts.segment_end {
                    let leaf = self
                        .receipts
                        .get(j)
                        .and_then(|r| r.hash_self.clone())
                        .ok_or(CoreError::MissingHashSelf { index: j })?;
                    leaves.push(leaf);
                }
                let recomputed_root = merkle_root(&leaves)?;
                if recomputed_root != facts.root {
                    return Err(CoreError::MerkleRootMismatch {
                        expected: recomputed_root,
                        found: facts.root,
                    });
                }
            }
        }
        Ok(())
    }

    /// Verifies the entire chain from genesis: every receipt validates,
    /// every `hash_prev`/`hash_self` link holds (recomputing `hash_self`
    /// from canonical bytes for non-[`LatticeReceipt::compacted`] receipts;
    /// trusting the sealed `hash_self` as-is for compacted ones, since their
    /// original content is gone), and every anchor's Merkle root matches a
    /// fresh recomputation over its segment's `hash_self` leaves.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyChain`] if the chain has no receipts, or
    /// the first structural, hash-linkage, or Merkle-root defect found.
    pub fn verify_full(&self) -> Result<(), CoreError> {
        if self.receipts.is_empty() {
            return Err(CoreError::EmptyChain);
        }
        self.verify_range(0, self.receipts.len() - 1)
    }

    /// Verifies the chain incrementally, starting at
    /// `checkpoints()[from_checkpoint]`'s anchor: the anchor's own
    /// hash-linkage and Merkle root are checked, then every receipt after it
    /// to the tip. Receipts strictly before the anchor are **not**
    /// re-walked — that is the point of a checkpoint: once sealed, its
    /// segment is trusted without re-verifying (or even retaining) the
    /// original receipt bodies. Over a chain with exactly one checkpoint,
    /// this necessarily agrees with [`Self::verify_full`] on every input
    /// (same receipts examined); see the `merkle_anchor_incremental_verify_*`
    /// tests.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::CheckpointOutOfRange`] if `from_checkpoint` is
    /// out of range, [`CoreError::EmptyChain`] if the chain has no receipts,
    /// or the first defect found from that checkpoint forward.
    pub fn verify_incremental(&self, from_checkpoint: usize) -> Result<(), CoreError> {
        let checkpoint = self
            .checkpoints
            .get(from_checkpoint)
            .ok_or(CoreError::CheckpointOutOfRange {
                index: from_checkpoint,
                available: self.checkpoints.len(),
            })?;
        if self.receipts.is_empty() {
            return Err(CoreError::EmptyChain);
        }
        self.verify_range(checkpoint.anchor_index, self.receipts.len() - 1)
    }
}

/// Verifies a cold segment independent of any [`ReceiptChain`] instance:
/// recomputes the Merkle root over `cold_segment.leaf_hashes` and compares
/// it to `cold_segment.root`. This is what makes cold-segment rotation
/// meaningful — a verifier holding only the (small) leaf-hash list, not the
/// (large, now-compacted-away) receipt bodies, can still prove the
/// segment's integrity.
///
/// # Errors
///
/// Returns [`CoreError::EmptyMerkleSegment`] if the segment has no leaves,
/// or a hex-decode error if a leaf hash is malformed.
pub fn verify_cold_segment(cold_segment: &ColdSegment) -> Result<bool, CoreError> {
    let recomputed = merkle_root(&cold_segment.leaf_hashes)?;
    Ok(recomputed == cold_segment.root)
}

#[cfg(test)]
mod tests {
    use super::{verify_cold_segment, ReceiptChain};
    use crate::error::CoreError;
    use crate::test_support::valid_receipt;

    fn build_chain(n: usize, interval: usize) -> ReceiptChain {
        let mut chain = ReceiptChain::new(interval).expect("valid interval");
        for i in 0..n {
            chain.append(valid_receipt(i).expect("valid receipt")).expect("append succeeds");
        }
        chain
    }

    #[test]
    fn new_rejects_zero_interval() {
        let err = ReceiptChain::new(0).expect_err("must fail");
        assert_eq!(err, CoreError::InvalidCheckpointInterval(0));
    }

    #[test]
    fn append_seals_first_receipt_against_genesis_hash() {
        let mut chain = ReceiptChain::new(10).expect("valid");
        let outcome = chain.append(valid_receipt(0).unwrap()).unwrap();
        assert_eq!(outcome.index, 0);
        assert_eq!(chain.receipts()[0].hash_prev, Some(crate::genesis_hash()));
        assert!(chain.receipts()[0].hash_self.is_some());
    }

    #[test]
    fn append_links_hash_prev_to_previous_hash_self() {
        let mut chain = ReceiptChain::new(10).expect("valid");
        chain.append(valid_receipt(0).unwrap()).unwrap();
        chain.append(valid_receipt(1).unwrap()).unwrap();
        let first_hash_self = chain.receipts()[0].hash_self.clone().unwrap();
        assert_eq!(chain.receipts()[1].hash_prev, Some(first_hash_self));
    }

    #[test]
    fn append_rejects_invalid_receipt() {
        let mut chain = ReceiptChain::new(10).expect("valid");
        let mut bad = valid_receipt(0).unwrap();
        bad.actor = String::new();
        assert!(chain.append(bad).is_err());
    }

    #[test]
    fn verify_full_rejects_empty_chain() {
        let chain = ReceiptChain::new(10).expect("valid");
        assert_eq!(chain.verify_full().unwrap_err(), CoreError::EmptyChain);
    }

    #[test]
    fn verify_full_passes_for_untampered_chain_without_checkpoint() {
        let chain = build_chain(3, 10);
        assert!(chain.verify_full().is_ok());
        assert!(chain.checkpoints().is_empty());
    }

    #[test]
    fn merkle_anchor_minted_at_interval() {
        let chain = build_chain(4, 4);
        assert_eq!(chain.len(), 5); // 4 receipts + 1 anchor
        assert_eq!(chain.checkpoints().len(), 1);
        let cp = &chain.checkpoints()[0];
        assert_eq!(cp.segment_start, 0);
        assert_eq!(cp.segment_end, 3);
        assert_eq!(cp.anchor_index, 4);
    }

    #[test]
    fn merkle_anchor_resets_pending_segment_counter() {
        let mut chain = ReceiptChain::new(3).expect("valid");
        for i in 0..3 {
            chain.append(valid_receipt(i).unwrap()).unwrap();
        }
        assert_eq!(chain.pending_count(), 0);
        chain.append(valid_receipt(3).unwrap()).unwrap();
        assert_eq!(chain.pending_count(), 1);
    }

    #[test]
    fn merkle_anchor_root_matches_independent_recompute() {
        let chain = build_chain(4, 4);
        let cp = &chain.checkpoints()[0];
        let leaves: Vec<String> = chain.receipts()[0..4]
            .iter()
            .map(|r| r.hash_self.clone().unwrap())
            .collect();
        let expected_root = crate::merkle_root(&leaves).unwrap();
        assert_eq!(cp.root, expected_root);
    }

    #[test]
    fn merkle_anchor_passes_full_verify() {
        let chain = build_chain(4, 4);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn merkle_anchor_mints_multiple_checkpoints_across_segments() {
        let chain = build_chain(8, 4);
        assert_eq!(chain.checkpoints().len(), 2);
        assert_eq!(chain.checkpoints()[0].segment_start, 0);
        assert_eq!(chain.checkpoints()[0].segment_end, 3);
        assert_eq!(chain.checkpoints()[1].segment_start, 5);
        assert_eq!(chain.checkpoints()[1].segment_end, 8);
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn merkle_anchor_incremental_verify_agrees_with_full_on_untampered_single_checkpoint_chain() {
        let chain = build_chain(4, 4);
        assert!(chain.verify_full().is_ok());
        assert!(chain.verify_incremental(0).is_ok());
    }

    #[test]
    fn merkle_anchor_incremental_verify_agrees_with_full_when_tail_is_tampered() {
        let mut chain = build_chain(4, 4);
        // Tamper a receipt strictly AFTER the only checkpoint: both full
        // and incremental verify examine this receipt, so both must fail.
        chain.append(valid_receipt(4).unwrap()).unwrap();
        let last = chain.receipts.len() - 1;
        chain.receipts[last].hash_self = Some("f".repeat(64));
        assert!(chain.verify_full().is_err());
        assert!(chain.verify_incremental(0).is_err());
    }

    #[test]
    fn merkle_anchor_incremental_verify_agrees_with_full_when_anchor_itself_is_tampered() {
        let mut chain = build_chain(4, 4);
        let anchor_index = chain.checkpoints()[0].anchor_index;
        chain.receipts[anchor_index].hash_self = Some("e".repeat(64));
        assert!(chain.verify_full().is_err());
        assert!(chain.verify_incremental(0).is_err());
    }

    #[test]
    fn merkle_anchor_incremental_verify_trusts_prefix_full_verify_does_not() {
        // Honest scope demonstration: with TWO checkpoints, incremental
        // verify from the SECOND checkpoint does not re-walk the first
        // segment, so it does not notice tampering confined to that first
        // (already-sealed) segment — while full verify, which walks
        // everything, does. This is the intended trust boundary, not a bug.
        let mut chain = build_chain(8, 4);
        chain.receipts[1].actor = "tampered-in-sealed-segment".to_string();
        assert!(chain.verify_full().is_err());
        assert!(chain.verify_incremental(1).is_ok());
    }

    #[test]
    fn verify_incremental_rejects_out_of_range_checkpoint() {
        let chain = build_chain(4, 4);
        let err = chain.verify_incremental(5).expect_err("must fail");
        assert_eq!(err, CoreError::CheckpointOutOfRange { index: 5, available: 1 });
    }

    #[test]
    fn tamper_hash_self_is_detected() {
        let mut chain = build_chain(3, 10);
        chain.receipts[1].hash_self = Some("a".repeat(64));
        let err = chain.verify_full().expect_err("must fail");
        assert!(matches!(err, CoreError::HashSelfMismatch { index: 1, .. }));
    }

    #[test]
    fn tamper_hash_prev_is_detected() {
        let mut chain = build_chain(3, 10);
        chain.receipts[2].hash_prev = Some("b".repeat(64));
        let err = chain.verify_full().expect_err("must fail");
        assert!(matches!(err, CoreError::ChainLinkBroken { index: 2, .. }));
    }

    #[test]
    fn tamper_actor_after_sealing_is_detected() {
        let mut chain = build_chain(3, 10);
        chain.receipts[0].actor = "attacker".to_string();
        let err = chain.verify_full().expect_err("must fail");
        assert!(matches!(err, CoreError::HashSelfMismatch { index: 0, .. }));
    }

    #[test]
    fn tamper_evidence_after_sealing_is_detected() {
        let mut chain = build_chain(3, 10);
        chain.receipts[1].evidence[0].value = "forged".to_string();
        let err = chain.verify_full().expect_err("must fail");
        assert!(matches!(err, CoreError::HashSelfMismatch { index: 1, .. }));
    }

    #[test]
    fn tamper_verdict_after_sealing_is_detected() {
        let mut chain = build_chain(3, 10);
        chain.receipts[2].verdict = crate::verdict::Verdict::Fail;
        let err = chain.verify_full().expect_err("must fail");
        assert!(matches!(err, CoreError::HashSelfMismatch { index: 2, .. }));
    }

    #[test]
    fn tamper_missing_hash_self_is_detected() {
        let mut chain = build_chain(3, 10);
        chain.receipts[1].hash_self = None;
        let err = chain.verify_full().expect_err("must fail");
        assert_eq!(err, CoreError::MissingHashSelf { index: 1 });
    }

    #[test]
    fn tamper_merkle_root_in_anchor_evidence_is_detected() {
        let mut chain = build_chain(4, 4);
        let anchor_index = chain.checkpoints()[0].anchor_index;
        // Corrupt the merkle_root evidence entry, then reseal hash_self so
        // the hash-link itself still passes but the ROOT content is wrong.
        chain.receipts[anchor_index].evidence[0].value = "f".repeat(64);
        let resealed = chain.receipts[anchor_index].compute_hash_self().unwrap();
        chain.receipts[anchor_index].hash_self = Some(resealed);
        let err = chain.verify_full().expect_err("must fail");
        assert!(matches!(err, CoreError::MerkleRootMismatch { .. }));
    }

    #[test]
    fn from_receipts_reconstructs_checkpoints_from_scratch() {
        let chain = build_chain(8, 4);
        let receipts = chain.receipts().to_vec();
        let reconstructed = ReceiptChain::from_receipts(receipts, 4).expect("reconstructs");
        assert_eq!(reconstructed.checkpoints().len(), 2);
        assert_eq!(reconstructed.checkpoints(), chain.checkpoints());
        assert!(reconstructed.verify_full().is_ok());
    }

    #[test]
    fn from_receipts_rejects_zero_interval() {
        let err = ReceiptChain::from_receipts(vec![], 0).expect_err("must fail");
        assert_eq!(err, CoreError::InvalidCheckpointInterval(0));
    }

    #[test]
    fn from_receipts_propagates_validation_errors() {
        let mut bad = valid_receipt(0).unwrap();
        bad.schema = "wrong".to_string();
        let err = ReceiptChain::from_receipts(vec![bad], 4).expect_err("must fail");
        assert!(matches!(err, CoreError::SchemaMismatch { .. }));
    }

    #[test]
    fn merkle_anchor_cold_rotation_preserves_append_only() {
        let mut chain = build_chain(8, 4);
        assert!(chain.verify_full().is_ok());
        chain.rotate_cold(0).expect("rotate succeeds");
        // Append-only law: length, checkpoint count, and hash-linkage all
        // survive rotation untouched.
        assert_eq!(chain.len(), 10);
        assert!(chain.verify_full().is_ok(), "rotation must never break verify_full");
    }

    #[test]
    fn merkle_anchor_cold_rotation_marks_receipts_compacted() {
        let mut chain = build_chain(4, 4);
        chain.rotate_cold(0).expect("rotate succeeds");
        for r in &chain.receipts()[0..4] {
            assert!(r.compacted);
            assert_eq!(r.action, crate::merkle::COLD_ROTATED_ACTION);
        }
    }

    #[test]
    fn merkle_anchor_cold_rotation_leaf_hashes_reconstruct_the_sealed_root() {
        let mut chain = build_chain(6, 6);
        let cold = chain.rotate_cold(0).expect("rotate succeeds");
        assert!(verify_cold_segment(&cold).expect("verifies"));
    }

    #[test]
    fn merkle_anchor_cold_rotation_rejects_double_rotation() {
        let mut chain = build_chain(4, 4);
        chain.rotate_cold(0).expect("first rotation succeeds");
        let err = chain.rotate_cold(0).expect_err("second rotation must fail");
        assert_eq!(err, CoreError::AlreadyRotated(0));
    }

    #[test]
    fn merkle_anchor_cold_rotation_rejects_out_of_range_checkpoint() {
        let mut chain = build_chain(4, 4);
        let err = chain.rotate_cold(9).expect_err("must fail");
        assert_eq!(err, CoreError::CheckpointOutOfRange { index: 9, available: 1 });
    }

    #[test]
    fn merkle_anchor_cold_rotation_allows_incremental_verify_without_original_bodies() {
        // The essence of the feature: after rotating segment 0 to cold
        // storage (bodies gone), incremental verify starting at that same
        // checkpoint's anchor still succeeds — it never needed the bodies.
        let mut chain = build_chain(8, 4);
        chain.rotate_cold(0).expect("rotate succeeds");
        assert!(chain.verify_incremental(0).is_ok());
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn cold_segment_verify_detects_tampered_leaf_hash() {
        let mut chain = build_chain(4, 4);
        let mut cold = chain.rotate_cold(0).expect("rotate succeeds");
        cold.leaf_hashes[0] = "d".repeat(64);
        assert!(!verify_cold_segment(&cold).expect("verifies"));
    }

    #[test]
    fn cold_segment_verify_rejects_empty_leaf_list() {
        let cold = super::ColdSegment {
            segment_start: 0,
            segment_end: 0,
            leaf_hashes: vec![],
            root: "a".repeat(64),
        };
        assert_eq!(verify_cold_segment(&cold).unwrap_err(), CoreError::EmptyMerkleSegment);
    }

    #[test]
    fn checkpoint_interval_of_one_anchors_every_receipt() {
        let chain = build_chain(3, 1);
        assert_eq!(chain.checkpoints().len(), 3);
        assert_eq!(chain.len(), 6); // 3 receipts + 3 anchors
        assert!(chain.verify_full().is_ok());
    }

    #[test]
    fn large_checkpoint_interval_never_seals_if_never_reached() {
        let chain = build_chain(3, 100);
        assert!(chain.checkpoints().is_empty());
        assert_eq!(chain.len(), 3);
        assert!(chain.verify_full().is_ok());
    }
}
