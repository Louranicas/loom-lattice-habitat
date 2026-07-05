//! Merkle-checkpoint anchors for `lattice.receipt.v1` (T0.9/R-13/NA-3):
//! sealed root computation over a segment of chain leaf hashes, inclusion
//! proofs for incremental verify, and the `AnchorFacts` encoding minted into
//! an anchor receipt's `evidence[]`.
//!
//! The tree construction follows RFC 6962 (Certificate Transparency)'s
//! balanced-binary scheme — recursively splitting at the largest power of
//! two strictly less than the leaf count — rather than the naive "duplicate
//! the odd node" Bitcoin-style scheme, which is vulnerable to a
//! second-preimage/duplicate-leaf ambiguity (CVE-2012-2459-class issue).

use crate::error::CoreError;
use crate::evidence::Evidence;
use crate::hashutil::{merkle_leaf_hash, merkle_node_hash};

/// The `lattice.checkpoint.merkle_anchor` receipt `action` value (T0.9/R-13).
pub const MERKLE_ANCHOR_ACTION: &str = "lattice.checkpoint.merkle_anchor";
/// The `lattice.checkpoint.cold_rotated` receipt `action` value minted when
/// a segment's receipts are compacted to cold storage (T0.9/R-13).
pub const COLD_ROTATED_ACTION: &str = "lattice.checkpoint.cold_rotated";

const EVIDENCE_KIND_ROOT: &str = "merkle_root";
const EVIDENCE_KIND_SEGMENT_START: &str = "segment_start";
const EVIDENCE_KIND_SEGMENT_END: &str = "segment_end";
const EVIDENCE_KIND_LEAF_COUNT: &str = "leaf_count";

/// Returns the largest power of two strictly less than `n` (RFC 6962 split
/// point). Only meaningful for `n >= 2`.
fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while k.saturating_mul(2) < n {
        k *= 2;
    }
    k
}

/// Recursively computes a Merkle root over `leaves` (hex-encoded digests),
/// per RFC 6962's balanced-binary construction.
fn compute_root(leaves: &[String]) -> Result<String, CoreError> {
    if leaves.len() == 1 {
        let leaf = leaves.first().ok_or(CoreError::EmptyMerkleSegment)?;
        return merkle_leaf_hash(leaf);
    }
    if leaves.is_empty() {
        return Err(CoreError::EmptyMerkleSegment);
    }
    // INVARIANT: leaves.len() >= 2 here (the len()==1 and is_empty() cases
    // returned above), so `k` from largest_power_of_two_less_than satisfies
    // 1 <= k < leaves.len(), making split_at(k) always in-bounds.
    let k = largest_power_of_two_less_than(leaves.len());
    let (left, right) = leaves.split_at(k);
    let left_root = compute_root(left)?;
    let right_root = compute_root(right)?;
    merkle_node_hash(&left_root, &right_root)
}

/// Computes the Merkle root over `leaves` (each a hex-encoded SHA-256
/// digest, e.g. a receipt's `hash_self`).
///
/// # Errors
///
/// Returns [`CoreError::EmptyMerkleSegment`] if `leaves` is empty, or
/// [`CoreError::InvalidHex`] if any leaf is not valid hex.
pub fn merkle_root(leaves: &[String]) -> Result<String, CoreError> {
    compute_root(leaves)
}

/// Which side of a Merkle combining-hash a sibling occupies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleSide {
    /// The sibling is the left child.
    Left,
    /// The sibling is the right child.
    Right,
}

/// One step of a Merkle inclusion proof: a sibling subtree's root, and
/// which side it occupies relative to the path being proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProofStep {
    /// The sibling subtree's Merkle root (already leaf/node hashed).
    pub sibling: String,
    /// Which side of the combining hash the sibling occupies.
    pub side: MerkleSide,
}

fn build_proof_recursive(
    leaves: &[String],
    index: usize,
    steps: &mut Vec<MerkleProofStep>,
) -> Result<(), CoreError> {
    if leaves.len() <= 1 {
        return Ok(());
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let (left, right) = leaves.split_at(k);
    if index < k {
        let sibling = compute_root(right)?;
        steps.push(MerkleProofStep {
            sibling,
            side: MerkleSide::Right,
        });
        build_proof_recursive(left, index, steps)
    } else {
        let sibling = compute_root(left)?;
        steps.push(MerkleProofStep {
            sibling,
            side: MerkleSide::Left,
        });
        build_proof_recursive(right, index - k, steps)
    }
}

/// Builds a Merkle inclusion proof for the leaf at `index` within `leaves`.
///
/// The returned steps run root-to-leaf order; [`verify_merkle_proof`]
/// consumes them in reverse (leaf-to-root) to reconstruct the claimed root.
///
/// # Errors
///
/// Returns [`CoreError::EmptyMerkleSegment`] if `leaves` is empty, or
/// [`CoreError::MerkleProofFailed`] if `index` is out of range.
pub fn build_merkle_proof(leaves: &[String], index: usize) -> Result<Vec<MerkleProofStep>, CoreError> {
    if leaves.is_empty() {
        return Err(CoreError::EmptyMerkleSegment);
    }
    if index >= leaves.len() {
        return Err(CoreError::MerkleProofFailed(index));
    }
    let mut steps = Vec::new();
    build_proof_recursive(leaves, index, &mut steps)?;
    Ok(steps)
}

/// Verifies a Merkle inclusion proof: recombines `leaf_hex` with `proof`'s
/// sibling steps (leaf-to-root order) and checks the result equals `root`.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHex`] if `leaf_hex` or a sibling hash is not
/// valid hex.
pub fn verify_merkle_proof(leaf_hex: &str, proof: &[MerkleProofStep], root: &str) -> Result<bool, CoreError> {
    let mut current = merkle_leaf_hash(leaf_hex)?;
    for step in proof.iter().rev() {
        current = match step.side {
            MerkleSide::Right => merkle_node_hash(&current, &step.sibling)?,
            MerkleSide::Left => merkle_node_hash(&step.sibling, &current)?,
        };
    }
    Ok(current == root)
}

/// The facts a Merkle-checkpoint anchor receipt seals: the chain segment it
/// covers and the Merkle root over that segment's leaf hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorFacts {
    /// Index (into the chain) of the first receipt covered by this anchor.
    pub segment_start: usize,
    /// Index (into the chain) of the last receipt covered by this anchor.
    pub segment_end: usize,
    /// The Merkle root over `[segment_start, segment_end]`'s leaf hashes.
    pub root: String,
    /// The number of leaves (receipts) covered.
    pub leaf_count: usize,
}

impl AnchorFacts {
    /// Encodes these facts as the `evidence[]` array of an anchor receipt.
    #[must_use]
    pub fn to_evidence(&self) -> Vec<Evidence> {
        vec![
            Evidence::new(EVIDENCE_KIND_ROOT, self.root.clone()),
            Evidence::new(EVIDENCE_KIND_SEGMENT_START, self.segment_start.to_string()),
            Evidence::new(EVIDENCE_KIND_SEGMENT_END, self.segment_end.to_string()),
            Evidence::new(EVIDENCE_KIND_LEAF_COUNT, self.leaf_count.to_string()),
        ]
    }

    /// Decodes anchor facts from an anchor receipt's `evidence[]` array.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::MissingAnchorFact`] if a required fact is
    /// absent, or [`CoreError::JsonParse`] if a numeric fact fails to parse.
    pub fn from_evidence(evidence: &[Evidence]) -> Result<Self, CoreError> {
        let find = |kind: &str| evidence.iter().find(|e| e.kind == kind).map(|e| e.value.clone());
        let root = find(EVIDENCE_KIND_ROOT).ok_or(CoreError::MissingAnchorFact("merkle_root"))?;
        let segment_start = find(EVIDENCE_KIND_SEGMENT_START)
            .ok_or(CoreError::MissingAnchorFact("segment_start"))?
            .parse::<usize>()
            .map_err(|e| CoreError::JsonParse(e.to_string()))?;
        let segment_end = find(EVIDENCE_KIND_SEGMENT_END)
            .ok_or(CoreError::MissingAnchorFact("segment_end"))?
            .parse::<usize>()
            .map_err(|e| CoreError::JsonParse(e.to_string()))?;
        let leaf_count = find(EVIDENCE_KIND_LEAF_COUNT)
            .ok_or(CoreError::MissingAnchorFact("leaf_count"))?
            .parse::<usize>()
            .map_err(|e| CoreError::JsonParse(e.to_string()))?;
        Ok(Self {
            segment_start,
            segment_end,
            root,
            leaf_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_merkle_proof, merkle_root, verify_merkle_proof, AnchorFacts, MerkleSide, COLD_ROTATED_ACTION,
        MERKLE_ANCHOR_ACTION,
    };
    use crate::error::CoreError;
    use crate::hashutil::sha256_hex;

    fn leaves(n: usize) -> Vec<String> {
        (0..n).map(|i| sha256_hex(format!("leaf-{i}").as_bytes())).collect()
    }

    #[test]
    fn merkle_root_rejects_empty_segment() {
        let err = merkle_root(&[]).expect_err("empty must fail");
        assert_eq!(err, CoreError::EmptyMerkleSegment);
    }

    #[test]
    fn merkle_root_single_leaf_equals_leaf_hash() {
        let l = leaves(1);
        let root = merkle_root(&l).expect("single-leaf root");
        let expected = crate::hashutil::merkle_leaf_hash(&l[0]).expect("leaf hash");
        assert_eq!(root, expected);
    }

    #[test]
    fn merkle_root_is_deterministic() {
        let l = leaves(5);
        assert_eq!(merkle_root(&l).unwrap(), merkle_root(&l).unwrap());
    }

    #[test]
    fn merkle_root_changes_if_any_leaf_changes() {
        let mut l = leaves(4);
        let original = merkle_root(&l).unwrap();
        l[2] = sha256_hex(b"tampered");
        let tampered = merkle_root(&l).unwrap();
        assert_ne!(original, tampered);
    }

    #[test]
    fn merkle_root_changes_if_leaf_order_changes() {
        let mut l = leaves(4);
        let original = merkle_root(&l).unwrap();
        l.swap(0, 1);
        let reordered = merkle_root(&l).unwrap();
        assert_ne!(original, reordered);
    }

    #[test]
    fn merkle_root_handles_power_of_two_counts() {
        for n in [2, 4, 8, 16] {
            assert!(merkle_root(&leaves(n)).is_ok());
        }
    }

    #[test]
    fn merkle_root_handles_non_power_of_two_counts() {
        for n in [3, 5, 6, 7, 9, 13, 17] {
            assert!(merkle_root(&leaves(n)).is_ok(), "n={n} should succeed");
        }
    }

    #[test]
    fn merkle_root_rejects_invalid_hex_leaf() {
        let l = vec!["not-hex!!".to_string()];
        assert!(merkle_root(&l).is_err());
    }

    #[test]
    fn inclusion_proof_verifies_for_every_leaf_in_odd_sized_segment() {
        let l = leaves(7);
        let root = merkle_root(&l).unwrap();
        for (i, leaf) in l.iter().enumerate() {
            let proof = build_merkle_proof(&l, i).expect("proof builds");
            assert!(
                verify_merkle_proof(leaf, &proof, &root).unwrap(),
                "leaf {i} must verify"
            );
        }
    }

    #[test]
    fn inclusion_proof_verifies_for_every_leaf_in_power_of_two_segment() {
        let l = leaves(8);
        let root = merkle_root(&l).unwrap();
        for (i, leaf) in l.iter().enumerate() {
            let proof = build_merkle_proof(&l, i).expect("proof builds");
            assert!(verify_merkle_proof(leaf, &proof, &root).unwrap());
        }
    }

    #[test]
    fn inclusion_proof_verifies_single_leaf_segment() {
        let l = leaves(1);
        let root = merkle_root(&l).unwrap();
        let proof = build_merkle_proof(&l, 0).expect("proof builds");
        assert!(proof.is_empty());
        assert!(verify_merkle_proof(&l[0], &proof, &root).unwrap());
    }

    #[test]
    fn inclusion_proof_fails_for_wrong_leaf() {
        let l = leaves(6);
        let root = merkle_root(&l).unwrap();
        let proof = build_merkle_proof(&l, 2).expect("proof builds");
        let wrong_leaf = sha256_hex(b"not-in-tree");
        assert!(!verify_merkle_proof(&wrong_leaf, &proof, &root).unwrap());
    }

    #[test]
    fn inclusion_proof_fails_against_wrong_root() {
        let l = leaves(6);
        let proof = build_merkle_proof(&l, 2).expect("proof builds");
        let wrong_root = sha256_hex(b"not-the-root");
        assert!(!verify_merkle_proof(&l[2], &proof, &wrong_root).unwrap());
    }

    #[test]
    fn build_proof_rejects_out_of_range_index() {
        let l = leaves(4);
        let err = build_merkle_proof(&l, 10).expect_err("must fail");
        assert_eq!(err, CoreError::MerkleProofFailed(10));
    }

    #[test]
    fn build_proof_rejects_empty_segment() {
        let err = build_merkle_proof(&[], 0).expect_err("must fail");
        assert_eq!(err, CoreError::EmptyMerkleSegment);
    }

    #[test]
    fn proof_step_sides_are_swapped_for_neighboring_leaves() {
        // In a 2-leaf tree, leaf 0's single proof step points Right (at
        // leaf 1), and leaf 1's points Left (at leaf 0).
        let l = leaves(2);
        let proof0 = build_merkle_proof(&l, 0).unwrap();
        let proof1 = build_merkle_proof(&l, 1).unwrap();
        assert_eq!(proof0.len(), 1);
        assert_eq!(proof1.len(), 1);
        assert_eq!(proof0[0].side, MerkleSide::Right);
        assert_eq!(proof1[0].side, MerkleSide::Left);
    }

    #[test]
    fn anchor_facts_roundtrip_through_evidence() {
        let facts = AnchorFacts {
            segment_start: 3,
            segment_end: 9,
            root: sha256_hex(b"root"),
            leaf_count: 7,
        };
        let evidence = facts.to_evidence();
        let back = AnchorFacts::from_evidence(&evidence).expect("decodes");
        assert_eq!(back, facts);
    }

    #[test]
    fn anchor_facts_from_evidence_rejects_missing_root() {
        let evidence = vec![crate::evidence::Evidence::new("segment_start", "0")];
        let err = AnchorFacts::from_evidence(&evidence).expect_err("must fail");
        assert_eq!(err, CoreError::MissingAnchorFact("merkle_root"));
    }

    #[test]
    fn anchor_facts_from_evidence_rejects_non_numeric_segment_bound() {
        let evidence = vec![
            crate::evidence::Evidence::new("merkle_root", "abc"),
            crate::evidence::Evidence::new("segment_start", "not-a-number"),
            crate::evidence::Evidence::new("segment_end", "1"),
            crate::evidence::Evidence::new("leaf_count", "1"),
        ];
        assert!(AnchorFacts::from_evidence(&evidence).is_err());
    }

    #[test]
    fn merkle_anchor_action_and_cold_rotated_action_are_distinct_constants() {
        assert_ne!(MERKLE_ANCHOR_ACTION, COLD_ROTATED_ACTION);
        assert!(MERKLE_ANCHOR_ACTION.starts_with("lattice.checkpoint."));
        assert!(COLD_ROTATED_ACTION.starts_with("lattice.checkpoint."));
    }
}
