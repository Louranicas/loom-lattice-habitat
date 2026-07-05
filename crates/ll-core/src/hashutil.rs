//! Pure hashing primitives shared by receipt hash-chaining
//! ([`crate::chain`]) and Merkle-checkpoint anchors ([`crate::merkle`]).

use sha2::{Digest, Sha256};

use crate::error::CoreError;

/// The sentinel `hash_prev` for the first receipt in a chain: 64 ASCII `'0'`
/// characters. SHA-256 never produces an all-zero digest for any real input
/// (astronomically unlikely — 2^-256 probability), so this sentinel is
/// unambiguous with a genuine hash.
#[must_use]
pub fn genesis_hash() -> String {
    "0".repeat(64)
}

/// Returns the lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Domain-separation prefix for Merkle **leaf** hashing (RFC 6962-style),
/// preventing leaf/internal-node hash confusion (a second-preimage attack
/// vector in naive Merkle trees that hash leaves and internal nodes the same
/// way).
const MERKLE_LEAF_PREFIX: u8 = 0x00;
/// Domain-separation prefix for Merkle **internal node** hashing.
const MERKLE_NODE_PREFIX: u8 = 0x01;

/// Hashes a single Merkle leaf (typically a receipt's hex-encoded
/// `hash_self`) with the leaf domain-separation prefix.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHex`] if `leaf_hex` is not valid hex.
pub fn merkle_leaf_hash(leaf_hex: &str) -> Result<String, CoreError> {
    let decoded =
        hex::decode(leaf_hex).map_err(|e| CoreError::InvalidHex(leaf_hex.to_string(), e.to_string()))?;
    let mut buf = Vec::with_capacity(decoded.len() + 1);
    buf.push(MERKLE_LEAF_PREFIX);
    buf.extend_from_slice(&decoded);
    Ok(sha256_hex(&buf))
}

/// Hashes two Merkle child hashes into their parent, with the internal-node
/// domain-separation prefix.
///
/// # Errors
///
/// Returns [`CoreError::InvalidHex`] if either child hash is not valid hex.
pub fn merkle_node_hash(left_hex: &str, right_hex: &str) -> Result<String, CoreError> {
    let left =
        hex::decode(left_hex).map_err(|e| CoreError::InvalidHex(left_hex.to_string(), e.to_string()))?;
    let right =
        hex::decode(right_hex).map_err(|e| CoreError::InvalidHex(right_hex.to_string(), e.to_string()))?;
    let mut buf = Vec::with_capacity(1 + left.len() + right.len());
    buf.push(MERKLE_NODE_PREFIX);
    buf.extend_from_slice(&left);
    buf.extend_from_slice(&right);
    Ok(sha256_hex(&buf))
}

#[cfg(test)]
mod tests {
    use super::{genesis_hash, merkle_leaf_hash, merkle_node_hash, sha256_hex};

    #[test]
    fn genesis_hash_is_64_zero_chars() {
        let g = genesis_hash();
        assert_eq!(g.len(), 64);
        assert!(g.chars().all(|c| c == '0'));
    }

    #[test]
    fn sha256_hex_is_64_hex_chars() {
        let h = sha256_hex(b"hello lattice");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sha256_hex_is_deterministic() {
        assert_eq!(sha256_hex(b"same input"), sha256_hex(b"same input"));
    }

    #[test]
    fn sha256_hex_differs_for_different_input() {
        assert_ne!(sha256_hex(b"input a"), sha256_hex(b"input b"));
    }

    #[test]
    fn sha256_hex_never_produces_genesis_hash_for_test_inputs() {
        // Not a formal proof (impossible for a hash function), but a sanity
        // check that ordinary inputs don't collide with the sentinel.
        for input in ["", "a", "lattice", "0", &"0".repeat(64)] {
            assert_ne!(sha256_hex(input.as_bytes()), genesis_hash());
        }
    }

    #[test]
    fn merkle_leaf_hash_rejects_invalid_hex() {
        assert!(merkle_leaf_hash("not-hex!!").is_err());
    }

    #[test]
    fn merkle_leaf_hash_accepts_valid_hex() {
        let leaf = sha256_hex(b"receipt-1");
        assert!(merkle_leaf_hash(&leaf).is_ok());
    }

    #[test]
    fn merkle_leaf_hash_is_deterministic() {
        let leaf = sha256_hex(b"receipt-1");
        assert_eq!(merkle_leaf_hash(&leaf).unwrap(), merkle_leaf_hash(&leaf).unwrap());
    }

    #[test]
    fn merkle_leaf_hash_differs_from_plain_rehash() {
        // Domain separation: leaf-hashing a value must NOT equal directly
        // sha256-ing its raw decoded bytes (that would collapse the leaf/
        // internal-node domains and reopen the duplicate-hash ambiguity).
        let leaf = sha256_hex(b"receipt-1");
        let decoded = hex::decode(&leaf).unwrap();
        assert_ne!(merkle_leaf_hash(&leaf).unwrap(), sha256_hex(&decoded));
    }

    #[test]
    fn merkle_node_hash_rejects_invalid_hex_on_either_side() {
        let good = sha256_hex(b"x");
        assert!(merkle_node_hash("bad!", &good).is_err());
        assert!(merkle_node_hash(&good, "bad!").is_err());
    }

    #[test]
    fn merkle_node_hash_is_order_sensitive() {
        let a = sha256_hex(b"left");
        let b = sha256_hex(b"right");
        assert_ne!(merkle_node_hash(&a, &b).unwrap(), merkle_node_hash(&b, &a).unwrap());
    }

    #[test]
    fn merkle_node_hash_differs_from_merkle_leaf_hash() {
        let a = sha256_hex(b"left");
        let b = sha256_hex(b"right");
        let node = merkle_node_hash(&a, &b).unwrap();
        let leaf = merkle_leaf_hash(&a).unwrap();
        assert_ne!(node, leaf);
    }
}
