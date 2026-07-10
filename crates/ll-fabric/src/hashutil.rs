//! Content-hash primitive for `ll-fabric`, matching the `ll-core` canonical
//! hash convention rather than reinventing one (P5 law 2: compose, never
//! re-mint).
//!
//! `ll_core::hashutil::sha256_hex` is crate-private (only
//! [`ll_core::genesis_hash`] is publicly re-exported from `ll-core`), so —
//! following the exact precedent `ll_memory::capsule` and
//! `ll_loom::contract::LoomContract::content_hash` document for themselves —
//! this hash is computed locally with the same `sha2`/`hex` primitives,
//! pinned to the same resolved crate versions the rest of the workspace
//! uses, rather than a second, divergent hashing scheme. Every hash
//! `ll-fabric` produces (pattern content hash, run input hash, run output
//! hash) routes through the single [`content_hash`] function below, so they
//! are all directly comparable and share one algorithm and one digest
//! encoding.

use sha2::{Digest, Sha256};

/// Returns the lowercase hex-encoded SHA-256 digest of `bytes` — `ll-fabric`'s
/// single canonical content-hash primitive.
#[must_use]
pub fn content_hash(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Returns `true` if `candidate` is a well-formed 64-character lowercase hex
/// SHA-256 digest string — the shape every [`content_hash`] output takes,
/// and the shape a `pins.toml` entry must have before it can be trusted as a
/// pin.
#[must_use]
pub fn is_well_formed_hash(candidate: &str) -> bool {
    candidate.len() == 64 && candidate.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

#[cfg(test)]
mod tests {
    use super::{content_hash, is_well_formed_hash};

    #[test]
    fn content_hash_is_64_lowercase_hex_chars() {
        let h = content_hash(b"hello fabric");
        assert_eq!(h.len(), 64);
        assert!(h.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
    }

    #[test]
    fn content_hash_is_deterministic_for_same_input() {
        assert_eq!(content_hash(b"same input"), content_hash(b"same input"));
    }

    #[test]
    fn content_hash_differs_for_different_input() {
        assert_ne!(content_hash(b"input a"), content_hash(b"input b"));
    }

    #[test]
    fn content_hash_of_empty_bytes_is_stable() {
        // The well-known SHA-256 digest of the empty string, so a regression
        // that swaps algorithms silently would be caught immediately.
        assert_eq!(
            content_hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn content_hash_matches_ll_core_genesis_hash_length() {
        // Not a claim the values are equal (genesis_hash is a sentinel, not
        // a real digest) — only that both are the same 64-hex-char shape,
        // so a hash-chain comparing them never trips a length mismatch.
        assert_eq!(content_hash(b"anything").len(), ll_core::genesis_hash().len());
    }

    #[test]
    fn content_hash_never_collides_with_genesis_sentinel_for_ordinary_input() {
        for input in ["", "a", "pattern", "0", &"0".repeat(64)] {
            assert_ne!(content_hash(input.as_bytes()), ll_core::genesis_hash());
        }
    }

    #[test]
    fn is_well_formed_hash_accepts_a_real_digest() {
        assert!(is_well_formed_hash(&content_hash(b"pattern body")));
    }

    #[test]
    fn is_well_formed_hash_rejects_wrong_length() {
        assert!(!is_well_formed_hash("abc123"));
        assert!(!is_well_formed_hash(&"a".repeat(63)));
        assert!(!is_well_formed_hash(&"a".repeat(65)));
    }

    #[test]
    fn is_well_formed_hash_rejects_uppercase_hex() {
        let upper = content_hash(b"case-check").to_uppercase();
        assert!(!is_well_formed_hash(&upper));
    }

    #[test]
    fn is_well_formed_hash_rejects_non_hex_characters() {
        assert!(!is_well_formed_hash(&"g".repeat(64)));
        assert!(!is_well_formed_hash(&"z".repeat(64)));
    }

    #[test]
    fn is_well_formed_hash_accepts_all_zero_sentinel() {
        // genesis_hash's shape (all-zero) is still a well-formed hash string
        // even though no real digest ever produces it.
        assert!(is_well_formed_hash(&ll_core::genesis_hash()));
    }

    #[test]
    fn is_well_formed_hash_rejects_empty_string() {
        assert!(!is_well_formed_hash(""));
    }
}
