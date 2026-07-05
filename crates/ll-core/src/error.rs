//! Unified error type for `ll-core`: identifier validation, receipt/schema
//! validation, hash-chain verification, and Merkle-checkpoint anchor errors.

use thiserror::Error;

/// The single error type returned by every fallible `ll-core` operation.
///
/// Grouped by concern (identifiers, receipt fields, hash-chain integrity,
/// Merkle anchors) but kept as one enum so callers (the future `ll-cli`
/// `receipt validate|verify --chain` wiring) can match on a single type.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// A typed identifier (`BayId`/`LoomId`/`SeatId`/`ReceiptId`) was empty.
    #[error("{kind} must not be empty")]
    EmptyId {
        /// The identifier kind (e.g. `"bay_id"`).
        kind: &'static str,
    },
    /// A typed identifier exceeded the maximum allowed length.
    #[error("{kind} '{value}' exceeds max length {max} (got {len})")]
    IdTooLong {
        /// The identifier kind.
        kind: &'static str,
        /// The offending raw value.
        value: String,
        /// The value's actual length in bytes.
        len: usize,
        /// The maximum permitted length.
        max: usize,
    },
    /// A typed identifier's first character was not ASCII alphanumeric.
    #[error("{kind} '{value}' must start with an ASCII alphanumeric character")]
    InvalidIdStart {
        /// The identifier kind.
        kind: &'static str,
        /// The offending raw value.
        value: String,
    },
    /// A typed identifier contained a character outside the allowed charset.
    #[error("{kind} '{value}' contains disallowed character '{ch}' at byte offset {pos}")]
    InvalidIdChar {
        /// The identifier kind.
        kind: &'static str,
        /// The offending raw value.
        value: String,
        /// The disallowed character.
        ch: char,
        /// Byte offset of the disallowed character within `value`.
        pos: usize,
    },

    /// A required receipt field was missing or empty.
    #[error("receipt field '{field}' is required but missing or empty")]
    MissingField {
        /// The name of the missing field.
        field: &'static str,
    },
    /// The receipt's `schema` constant did not match the expected value.
    #[error("receipt schema must be '{expected}', got '{actual}'")]
    SchemaMismatch {
        /// The expected schema constant.
        expected: &'static str,
        /// The schema value actually found.
        actual: String,
    },
    /// The receipt timestamp was not a well-formed RFC 3339 UTC timestamp.
    #[error("receipt timestamp '{0}' is not a well-formed RFC 3339 timestamp")]
    InvalidTimestamp(String),
    /// An evidence entry was missing a required field.
    #[error("evidence entry {index} is missing required field '{field}'")]
    InvalidEvidence {
        /// Index of the offending evidence entry.
        index: usize,
        /// The missing field name.
        field: &'static str,
    },
    /// A raw string did not match any known `PermissionClass` variant.
    #[error("invalid permission_class '{0}'")]
    InvalidPermissionClass(String),
    /// A raw string did not match any known `Verdict` variant.
    #[error("invalid verdict '{0}'")]
    InvalidVerdict(String),
    /// Receipt JSON failed to parse.
    #[error("failed to parse receipt JSON: {0}")]
    JsonParse(String),
    /// A receipt (or chain) failed to serialize to canonical JSON.
    #[error("failed to serialize receipt to canonical JSON: {0}")]
    JsonSerialize(String),

    /// The chain is empty; verification is undefined over zero receipts.
    #[error("an empty chain cannot be verified")]
    EmptyChain,
    /// A receipt in the chain has no sealed `hash_self`.
    #[error("receipt at index {index} has no sealed hash_self")]
    MissingHashSelf {
        /// Index of the offending receipt.
        index: usize,
    },
    /// A receipt's stated `hash_prev` did not match the previous receipt's
    /// sealed `hash_self`.
    #[error("hash-chain broken at index {index}: expected hash_prev '{expected}', found '{found}'")]
    ChainLinkBroken {
        /// Index of the offending receipt.
        index: usize,
        /// The expected `hash_prev` value.
        expected: String,
        /// The `hash_prev` value actually found (empty string if unset).
        found: String,
    },
    /// A receipt's recomputed hash did not match its sealed `hash_self`.
    #[error("hash_self mismatch at index {index}: recomputed '{expected}', receipt states '{found}'")]
    HashSelfMismatch {
        /// Index of the offending receipt.
        index: usize,
        /// The freshly recomputed hash.
        expected: String,
        /// The `hash_self` value stored on the receipt.
        found: String,
    },
    /// A checkpoint interval of zero was requested.
    #[error("checkpoint interval must be >= 1 (got {0})")]
    InvalidCheckpointInterval(usize),
    /// A checkpoint index was out of range for the chain.
    #[error("checkpoint index {index} out of range (chain has {available} checkpoint(s))")]
    CheckpointOutOfRange {
        /// The requested checkpoint index.
        index: usize,
        /// The number of checkpoints actually recorded.
        available: usize,
    },
    /// A segment's recorded bounds were out of range for the chain.
    #[error("segment bounds [{start}, {end}] out of range for a chain of length {len}")]
    InvalidSegmentBounds {
        /// Segment start index (inclusive).
        start: usize,
        /// Segment end index (inclusive).
        end: usize,
        /// The chain's current length.
        len: usize,
    },
    /// A Merkle segment had no leaves to hash.
    #[error("a Merkle segment must contain at least one leaf")]
    EmptyMerkleSegment,
    /// The Merkle root recomputed from leaves did not match the anchor.
    #[error("merkle root mismatch: recomputed '{expected}', anchor states '{found}'")]
    MerkleRootMismatch {
        /// The freshly recomputed root.
        expected: String,
        /// The root stored on the anchor receipt.
        found: String,
    },
    /// A hex-encoded hash failed to decode.
    #[error("invalid hex digest '{0}': {1}")]
    InvalidHex(String, String),
    /// A Merkle inclusion proof failed against the claimed root.
    #[error("merkle inclusion proof failed for leaf index {0}")]
    MerkleProofFailed(usize),
    /// A checkpoint has already been rotated to cold storage.
    #[error("checkpoint {0} has already been rotated to cold storage")]
    AlreadyRotated(usize),
    /// An anchor receipt's evidence was missing an expected fact.
    #[error("anchor receipt evidence is missing expected fact '{0}'")]
    MissingAnchorFact(&'static str),
}
