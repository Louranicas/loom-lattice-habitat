//! `Capsule` (T2.4): one admitted unit of lattice memory, sealed into a
//! tamper-evident content-hash chain.
//!
//! ## Content-hash chain
//!
//! Each capsule's [`Capsule::content_hash`] is the SHA-256 digest of a
//! canonical envelope over `{content, prev_hash}` (excluding `content_hash`
//! itself), so any change to a sealed capsule's `content` *or* its stated
//! `prev_hash` is detectable by recomputing and comparing — the same
//! "hash excludes itself, hash-links to the previous seal" technique
//! `ll_core::LatticeReceipt::compute_hash_self`/`ll_core::chain::ReceiptChain`
//! use for the receipt hash-chain (T0.3/T0.9), applied here to memory
//! capsules rather than receipts.
//!
//! `content_hash` is computed locally with `sha2`/`hex` rather than via a
//! public `ll-core` re-export: `ll_core::hashutil::sha256_hex` is
//! crate-private (only [`ll_core::genesis_hash`] is re-exported) — the same
//! precedent `ll_loom::contract::LoomContract::content_hash` documents for
//! itself.
//!
//! `prev_hash` for the first capsule in a chain is [`ll_core::genesis_hash`]
//! (the same 64-`'0'`-character sentinel the receipt hash-chain uses),
//! reused here rather than reinvented so both chains share one sentinel
//! convention across the lattice.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// The single error type returned by every fallible [`Capsule`] operation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CapsuleError {
    /// The capsule's `content` was JSON `null` (a capsule must hold real
    /// content — an absent payload is not a memory worth admitting).
    #[error("capsule content must not be JSON null")]
    EmptyContent,
    /// `content_hash` was not a 64-character lowercase hex string.
    #[error("capsule content_hash '{0}' must be a 64-character lowercase hex sha256 digest")]
    InvalidContentHash(String),
    /// `prev_hash` was not a 64-character lowercase hex string.
    #[error("capsule prev_hash '{0}' must be a 64-character lowercase hex sha256 digest")]
    InvalidPrevHash(String),
    /// The capsule's stated `content_hash` did not match the hash recomputed
    /// from its own `content` + `prev_hash` — the tamper-evidence trip wire.
    #[error("capsule content_hash mismatch: recomputed '{expected}', capsule states '{found}'")]
    ContentHashMismatch {
        /// The freshly recomputed hash.
        expected: String,
        /// The `content_hash` value stored on the capsule.
        found: String,
    },
    /// The capsule's `confidence` (T2.7/R-14) was not a finite value within
    /// `[0.0, 1.0]` — stored as its `Display` representation (not the raw
    /// `f64`) so this variant stays `Eq`-comparable even for a `NaN` payload,
    /// mirroring `ll_loom::scoring::ScoringError::NonFiniteValue`'s identical
    /// workaround.
    #[error("capsule confidence '{0}' must be a finite value in [0.0, 1.0]")]
    InvalidConfidence(String),
}

/// Whether a capsule currently carries full evidentiary weight
/// (`Authoritative`) or has been demoted to informational-only (`Advisory`)
/// — the T2.7/R-14 capsule-authority state machine.
///
/// A capsule is **never deleted** when it loses authority: TTL expiry, a
/// failed judged re-audit, or a genome upgrade that outdates it all demote a
/// capsule to `Advisory` rather than removing it from the store (this
/// crate's [`crate::store::CapsuleStore`] is append-only by construction
/// anyway — there is no delete path to begin with). `Advisory` capsules
/// remain fully readable; they are just no longer trusted as ground truth.
///
/// This crate only carries the raw state; the POLICY that *decides* when a
/// capsule crosses this line (TTL evaluation, confidence decay, judged
/// re-audit) lives one crate over, in `ll-loom`'s `capsule_decay` module —
/// mirroring the same "this crate stores, the crate above decides" split
/// this module's own docs already describe for admission (`ll_loom::metabolize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CapsuleAuthority {
    /// Full evidentiary weight: this capsule may be relied on as ground
    /// truth by any lattice consumer. The default for a freshly constructed
    /// capsule.
    #[default]
    Authoritative,
    /// Demoted: informational only. Never re-promoted silently or
    /// automatically — only through an explicit judged re-audit
    /// (`ll_loom::capsule_decay::re_audit`).
    Advisory,
}

impl CapsuleAuthority {
    /// Returns the canonical `snake_case` wire string for this authority
    /// state (the same string [`serde`] serializes, per this type's
    /// `#[serde(rename_all = "snake_case")]` attribute).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authoritative => "authoritative",
            Self::Advisory => "advisory",
        }
    }

    /// Returns `true` if this authority state is [`Self::Authoritative`].
    #[must_use]
    pub fn is_authoritative(self) -> bool {
        matches!(self, Self::Authoritative)
    }
}

impl fmt::Display for CapsuleAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The default confidence a freshly constructed capsule carries: full
/// confidence, decaying only via `ll_loom::capsule_decay::decay_confidence`
/// (T2.7/R-14) over time against a real clock.
fn default_confidence() -> f64 {
    1.0
}

/// Returns `true` if `s` is a 64-character lowercase hex string (the shape
/// every SHA-256 digest in the lattice takes).
fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// Computes the SHA-256 hex digest of the canonical `{content, prev_hash}`
/// envelope. `serde_json::json!` builds its object via `serde_json::Value`'s
/// default `BTreeMap`-backed `Map` (this workspace never enables
/// `serde_json`'s `preserve_order` feature for any crate sharing this
/// dependency), so the two keys always serialize in the same alphabetical
/// order (`"content"` before `"prev_hash"`) regardless of call-site
/// construction order — the canonical form this hash is stable over.
fn hash_capsule(content: &Value, prev_hash: &str) -> String {
    let envelope = serde_json::json!({ "content": content, "prev_hash": prev_hash });
    // `to_vec` over an already-parsed `Value` (no NaN/Infinity floats, no
    // non-string map keys) cannot fail in practice; `unwrap_or_default`
    // exists only as a defensive guard against a future construction
    // mistake, not a reachable path today (mirrors
    // `LoomContract::to_canonical_json`'s identical fallback).
    let bytes = serde_json::to_vec(&envelope).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    hex::encode(digest)
}

/// One admitted, tamper-evident unit of lattice memory.
///
/// Construct via [`Self::chained`] (or [`Self::genesis`] for the first
/// capsule in a chain); [`Self::validate`] re-checks an instance built by
/// some other means (e.g. deserialized from disk by
/// [`crate::store::CapsuleStore`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Capsule {
    /// The capsule's payload — any well-formed JSON value except `null`.
    pub content: Value,
    /// This capsule's sealed content hash: SHA-256 over
    /// `{content, prev_hash}`, excluding this field itself.
    pub content_hash: String,
    /// The previous capsule's `content_hash` in the chain, or
    /// [`ll_core::genesis_hash`] for the first capsule in a chain.
    pub prev_hash: String,
    /// This capsule's time-to-live in milliseconds since
    /// [`Self::admitted_at_ms`], or `None` if this capsule never expires on
    /// its own (T2.7/R-14). Attach via [`Self::with_ttl_ms`]. Evaluating
    /// this TTL against a real clock is `ll-loom`'s
    /// `capsule_decay::evaluate_ttl` policy — this crate only carries the
    /// raw duration; it is deliberately excluded from [`Self::content_hash`]
    /// (mutable metadata, not sealed content — see [`hash_capsule`]'s docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    /// The wall-clock time (milliseconds, caller-supplied — this crate
    /// stays as clock-read-free as `ll-loom` is; see that crate's
    /// `metabolize` module docs for the identical caller-supplied-`ts`
    /// precedent) this capsule was admitted, or `None` if unknown. A TTL
    /// evaluated over a capsule with no recorded admission time can never
    /// determine elapsed time, so it is treated exactly like "no TTL" —
    /// fail-safe, per the tick-clock scar (a missing time origin must never
    /// be silently treated as "expired" nor "fresh").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_at_ms: Option<u64>,
    /// This capsule's current confidence, in `[0.0, 1.0]`. Set to `1.0` (full
    /// confidence) by [`Self::genesis`]/[`Self::chained`]; decays over time
    /// via `ll-loom`'s `capsule_decay::decay_confidence` (T2.7/R-14).
    /// Deliberately excluded from [`Self::content_hash`] — see
    /// [`hash_capsule`]'s docs — so decaying it never trips tamper-evidence.
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    /// Whether this capsule currently carries full evidentiary weight or has
    /// been demoted to informational-only. See [`CapsuleAuthority`]'s docs.
    #[serde(default)]
    pub authority: CapsuleAuthority,
}

impl Capsule {
    /// Builds the first capsule in a new chain, chained onto
    /// [`ll_core::genesis_hash`].
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::EmptyContent`] if `content` is JSON `null`.
    pub fn genesis(content: Value) -> Result<Self, CapsuleError> {
        Self::chained(content, ll_core::genesis_hash())
    }

    /// Builds a capsule chained after `prev_hash` (the prior capsule's
    /// sealed `content_hash`, or [`ll_core::genesis_hash`] if this is the
    /// first capsule).
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::EmptyContent`] if `content` is JSON `null`, or
    /// [`CapsuleError::InvalidPrevHash`] if `prev_hash` is not a
    /// 64-character lowercase hex string.
    pub fn chained(content: Value, prev_hash: impl Into<String>) -> Result<Self, CapsuleError> {
        if content.is_null() {
            return Err(CapsuleError::EmptyContent);
        }
        let prev_hash = prev_hash.into();
        if !is_hex64(&prev_hash) {
            return Err(CapsuleError::InvalidPrevHash(prev_hash));
        }
        let content_hash = hash_capsule(&content, &prev_hash);
        Ok(Self {
            content,
            content_hash,
            prev_hash,
            ttl_ms: None,
            admitted_at_ms: None,
            confidence: default_confidence(),
            authority: CapsuleAuthority::Authoritative,
        })
    }

    /// Attaches a TTL (milliseconds since [`Self::admitted_at_ms`]) to this
    /// capsule, returning `self` for chaining. A capsule with no TTL
    /// attached (the default) never expires under `ll-loom`'s T2.7 TTL
    /// evaluation.
    #[must_use]
    pub fn with_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.ttl_ms = Some(ttl_ms);
        self
    }

    /// Attaches this capsule's admission wall-clock time (milliseconds,
    /// caller-supplied), returning `self` for chaining. Required alongside
    /// [`Self::with_ttl_ms`] for TTL evaluation to ever compute elapsed time
    /// — absent, TTL evaluation stays fail-safe (never expires).
    #[must_use]
    pub fn with_admitted_at_ms(mut self, admitted_at_ms: u64) -> Self {
        self.admitted_at_ms = Some(admitted_at_ms);
        self
    }

    /// Overrides this capsule's starting confidence (default `1.0`),
    /// returning `self` for chaining. [`Self::validate`] rejects a
    /// non-finite or out-of-`[0.0, 1.0]` value.
    #[must_use]
    pub fn with_confidence(mut self, confidence: f64) -> Self {
        self.confidence = confidence;
        self
    }

    /// Overrides this capsule's starting authority (default
    /// [`CapsuleAuthority::Authoritative`]), returning `self` for chaining.
    #[must_use]
    pub fn with_authority(mut self, authority: CapsuleAuthority) -> Self {
        self.authority = authority;
        self
    }

    /// Recomputes this capsule's hash from its own `content` + `prev_hash`
    /// and compares it to the stored [`Self::content_hash`] — the
    /// tamper-evidence check for a single capsule in isolation
    /// (cross-capsule chain-linkage verification is
    /// [`crate::store::CapsuleStore::verify_chain`]'s job).
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::ContentHashMismatch`] if the recomputed hash
    /// does not match [`Self::content_hash`].
    pub fn verify_self(&self) -> Result<(), CapsuleError> {
        let recomputed = hash_capsule(&self.content, &self.prev_hash);
        if recomputed == self.content_hash {
            Ok(())
        } else {
            Err(CapsuleError::ContentHashMismatch {
                expected: recomputed,
                found: self.content_hash.clone(),
            })
        }
    }

    /// Full structural + tamper-evidence validation: `content` is not
    /// `null`, `content_hash`/`prev_hash` are well-formed 64-character
    /// lowercase hex strings, and [`Self::verify_self`] passes.
    ///
    /// # Errors
    ///
    /// Returns [`CapsuleError::EmptyContent`], [`CapsuleError::InvalidPrevHash`],
    /// or [`CapsuleError::InvalidContentHash`] for the corresponding
    /// structural defect, [`CapsuleError::ContentHashMismatch`] if the
    /// hash itself has been tampered with, or [`CapsuleError::InvalidConfidence`]
    /// (T2.7/R-14) if `confidence` is not a finite value in `[0.0, 1.0]`.
    pub fn validate(&self) -> Result<(), CapsuleError> {
        if self.content.is_null() {
            return Err(CapsuleError::EmptyContent);
        }
        if !is_hex64(&self.prev_hash) {
            return Err(CapsuleError::InvalidPrevHash(self.prev_hash.clone()));
        }
        if !is_hex64(&self.content_hash) {
            return Err(CapsuleError::InvalidContentHash(self.content_hash.clone()));
        }
        self.verify_self()?;
        if !self.confidence.is_finite() || !(0.0..=1.0).contains(&self.confidence) {
            return Err(CapsuleError::InvalidConfidence(self.confidence.to_string()));
        }
        Ok(())
    }

    /// Returns `true` if [`Self::validate`] would return `Ok(())`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Capsule, CapsuleAuthority, CapsuleError};

    // ---- genesis / chained construction --------------------------------

    #[test]
    fn genesis_chains_onto_the_genesis_hash_sentinel() {
        let c = Capsule::genesis(json!({"a": 1})).expect("valid");
        assert_eq!(c.prev_hash, ll_core::genesis_hash());
    }

    #[test]
    fn genesis_rejects_null_content() {
        let err = Capsule::genesis(serde_json::Value::Null).expect_err("must fail");
        assert_eq!(err, CapsuleError::EmptyContent);
    }

    #[test]
    fn chained_accepts_a_custom_prev_hash() {
        let prev = "a".repeat(64);
        let c = Capsule::chained(json!({"a": 1}), prev.clone()).expect("valid");
        assert_eq!(c.prev_hash, prev);
    }

    #[test]
    fn chained_rejects_null_content() {
        let err = Capsule::chained(serde_json::Value::Null, "a".repeat(64)).expect_err("must fail");
        assert_eq!(err, CapsuleError::EmptyContent);
    }

    #[test]
    fn chained_rejects_empty_prev_hash() {
        let err = Capsule::chained(json!(1), String::new()).expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidPrevHash(String::new()));
    }

    #[test]
    fn chained_rejects_prev_hash_too_short() {
        let short = "a".repeat(63);
        let err = Capsule::chained(json!(1), short.clone()).expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidPrevHash(short));
    }

    #[test]
    fn chained_rejects_prev_hash_too_long() {
        let long = "a".repeat(65);
        let err = Capsule::chained(json!(1), long.clone()).expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidPrevHash(long));
    }

    #[test]
    fn chained_rejects_uppercase_prev_hash() {
        let upper = "A".repeat(64);
        let err = Capsule::chained(json!(1), upper.clone()).expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidPrevHash(upper));
    }

    #[test]
    fn chained_rejects_non_hex_prev_hash() {
        let bad = "z".repeat(64);
        let err = Capsule::chained(json!(1), bad.clone()).expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidPrevHash(bad));
    }

    #[test]
    fn chained_accepts_all_zero_prev_hash() {
        assert!(Capsule::chained(json!(1), "0".repeat(64)).is_ok());
    }

    #[test]
    fn chained_accepts_all_f_prev_hash() {
        assert!(Capsule::chained(json!(1), "f".repeat(64)).is_ok());
    }

    #[test]
    fn chained_accepts_str_and_string_prev_hash_interchangeably() {
        let hash = "b".repeat(64);
        let from_str = Capsule::chained(json!(1), hash.as_str()).expect("valid");
        let from_string = Capsule::chained(json!(1), hash.clone()).expect("valid");
        assert_eq!(from_str.content_hash, from_string.content_hash);
    }

    // ---- content_hash determinism / sensitivity ------------------------

    #[test]
    fn content_hash_is_64_lowercase_hex_chars() {
        let c = Capsule::genesis(json!({"a": 1})).expect("valid");
        assert_eq!(c.content_hash.len(), 64);
        assert!(c
            .content_hash
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase()));
    }

    #[test]
    fn content_hash_is_deterministic_for_same_inputs() {
        let a = Capsule::genesis(json!({"a": 1})).expect("valid");
        let b = Capsule::genesis(json!({"a": 1})).expect("valid");
        assert_eq!(a.content_hash, b.content_hash);
    }

    #[test]
    fn content_hash_differs_for_different_content() {
        let a = Capsule::genesis(json!({"a": 1})).expect("valid");
        let b = Capsule::genesis(json!({"a": 2})).expect("valid");
        assert_ne!(a.content_hash, b.content_hash);
    }

    #[test]
    fn content_hash_differs_for_different_prev_hash() {
        let a = Capsule::chained(json!({"a": 1}), "a".repeat(64)).expect("valid");
        let b = Capsule::chained(json!({"a": 1}), "b".repeat(64)).expect("valid");
        assert_ne!(a.content_hash, b.content_hash);
    }

    #[test]
    fn content_hash_never_collides_with_genesis_sentinel_for_ordinary_content() {
        for content in [json!(0), json!(""), json!([]), json!({}), json!(true)] {
            let c = Capsule::genesis(content).expect("valid");
            assert_ne!(c.content_hash, ll_core::genesis_hash());
        }
    }

    // ---- verify_self / tamper detection --------------------------------

    #[test]
    fn verify_self_passes_for_untampered_capsule() {
        let c = Capsule::genesis(json!({"a": 1})).expect("valid");
        assert!(c.verify_self().is_ok());
    }

    #[test]
    fn verify_self_detects_tampered_content() {
        let mut c = Capsule::genesis(json!({"a": 1})).expect("valid");
        c.content = json!({"a": 999});
        let err = c.verify_self().expect_err("must fail");
        assert!(matches!(err, CapsuleError::ContentHashMismatch { .. }));
    }

    #[test]
    fn verify_self_detects_tampered_prev_hash() {
        let mut c = Capsule::genesis(json!({"a": 1})).expect("valid");
        c.prev_hash = "d".repeat(64);
        let err = c.verify_self().expect_err("must fail");
        assert!(matches!(err, CapsuleError::ContentHashMismatch { .. }));
    }

    #[test]
    fn verify_self_detects_tampered_content_hash() {
        let mut c = Capsule::genesis(json!({"a": 1})).expect("valid");
        c.content_hash = "e".repeat(64);
        let err = c.verify_self().expect_err("must fail");
        assert!(matches!(err, CapsuleError::ContentHashMismatch { .. }));
    }

    #[test]
    fn verify_self_mismatch_reports_both_expected_and_found() {
        let mut c = Capsule::genesis(json!(1)).expect("valid");
        let original_hash = c.content_hash.clone();
        c.content_hash = "1".repeat(64);
        let err = c.verify_self().expect_err("must fail");
        assert_eq!(
            err,
            CapsuleError::ContentHashMismatch {
                expected: original_hash,
                found: "1".repeat(64),
            }
        );
    }

    // ---- validate() -----------------------------------------------------

    #[test]
    fn validate_passes_for_well_formed_capsule() {
        let c = Capsule::genesis(json!({"a": 1})).expect("valid");
        assert!(c.validate().is_ok());
        assert!(c.is_valid());
    }

    #[test]
    fn validate_rejects_null_content_even_if_hash_matches() {
        // A capsule cannot express null content via genesis/chained, but a
        // deserialized-from-disk instance could carry one directly — the
        // null check must run BEFORE hash verification, not rely on it.
        let mut c = Capsule::genesis(json!({"a": 1})).expect("valid");
        c.content = serde_json::Value::Null;
        let err = c.validate().expect_err("must fail");
        assert_eq!(err, CapsuleError::EmptyContent);
    }

    #[test]
    fn validate_rejects_malformed_prev_hash() {
        let mut c = Capsule::genesis(json!(1)).expect("valid");
        c.prev_hash = "short".to_string();
        let err = c.validate().expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidPrevHash("short".to_string()));
    }

    #[test]
    fn validate_rejects_malformed_content_hash() {
        let mut c = Capsule::genesis(json!(1)).expect("valid");
        c.content_hash = "not-hex".to_string();
        let err = c.validate().expect_err("must fail");
        assert_eq!(err, CapsuleError::InvalidContentHash("not-hex".to_string()));
    }

    #[test]
    fn validate_checks_prev_hash_shape_before_content_hash_shape() {
        let mut c = Capsule::genesis(json!(1)).expect("valid");
        c.prev_hash = "bad".to_string();
        c.content_hash = "also-bad".to_string();
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::InvalidPrevHash(_)));
    }

    #[test]
    fn validate_falls_through_to_hash_mismatch_when_shapes_are_fine() {
        let mut c = Capsule::genesis(json!(1)).expect("valid");
        c.content_hash = "9".repeat(64);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::ContentHashMismatch { .. }));
    }

    #[test]
    fn is_valid_reflects_validate_outcome() {
        let mut c = Capsule::genesis(json!(1)).expect("valid");
        assert!(c.is_valid());
        c.content_hash = "corrupt".to_string();
        assert!(!c.is_valid());
    }

    // ---- content-type coverage ------------------------------------------

    #[test]
    fn accepts_object_content() {
        assert!(Capsule::genesis(json!({"k": "v"})).is_ok());
    }

    #[test]
    fn accepts_array_content() {
        assert!(Capsule::genesis(json!([1, 2, 3])).is_ok());
    }

    #[test]
    fn accepts_string_content() {
        assert!(Capsule::genesis(json!("hello")).is_ok());
    }

    #[test]
    fn accepts_number_content() {
        assert!(Capsule::genesis(json!(42)).is_ok());
    }

    #[test]
    fn accepts_float_number_content() {
        assert!(Capsule::genesis(json!(3.5)).is_ok());
    }

    #[test]
    fn accepts_bool_content() {
        assert!(Capsule::genesis(json!(true)).is_ok());
        assert!(Capsule::genesis(json!(false)).is_ok());
    }

    #[test]
    fn accepts_empty_object_content() {
        assert!(Capsule::genesis(json!({})).is_ok());
    }

    #[test]
    fn accepts_empty_array_content() {
        assert!(Capsule::genesis(json!([])).is_ok());
    }

    #[test]
    fn accepts_deeply_nested_content() {
        let nested = json!({"a": {"b": {"c": [1, 2, {"d": "e"}]}}});
        assert!(Capsule::genesis(nested).is_ok());
    }

    #[test]
    fn accepts_unicode_string_content() {
        let c = Capsule::genesis(json!("hello \u{1F980} lattice")).expect("valid");
        assert!(c.validate().is_ok());
    }

    #[test]
    fn distinct_array_ordering_yields_distinct_hashes() {
        let a = Capsule::genesis(json!([1, 2, 3])).expect("valid");
        let b = Capsule::genesis(json!([3, 2, 1])).expect("valid");
        assert_ne!(a.content_hash, b.content_hash);
    }

    // ---- json roundtrip ---------------------------------------------------

    #[test]
    fn json_roundtrip_preserves_all_fields() {
        let c = Capsule::genesis(json!({"a": 1})).expect("valid");
        let json = serde_json::to_string(&c).expect("serialize");
        let back: Capsule = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, c);
    }

    #[test]
    fn json_roundtrip_still_validates() {
        let c = Capsule::genesis(json!({"nested": {"a": [1, 2]}})).expect("valid");
        let json = serde_json::to_string(&c).expect("serialize");
        let back: Capsule = serde_json::from_str(&json).expect("deserialize");
        assert!(back.validate().is_ok());
    }

    #[test]
    fn json_roundtrip_of_a_tampered_field_still_fails_validation_after_reload() {
        let mut c = Capsule::genesis(json!({"a": 1})).expect("valid");
        c.content = json!({"a": 2}); // tamper before serializing
        let json = serde_json::to_string(&c).expect("serialize");
        let back: Capsule = serde_json::from_str(&json).expect("deserialize");
        assert!(back.validate().is_err());
    }

    #[test]
    fn from_json_rejects_malformed_json() {
        let result: Result<Capsule, _> = serde_json::from_str("{not valid json");
        assert!(result.is_err());
    }

    #[test]
    fn from_json_rejects_missing_required_field() {
        let result: Result<Capsule, _> = serde_json::from_str(r#"{"content": 1}"#);
        assert!(result.is_err());
    }

    // ---- equality / cloning ----------------------------------------------

    #[test]
    fn equal_content_and_prev_hash_yield_structurally_equal_capsules() {
        let a = Capsule::chained(json!({"x": 1}), "c".repeat(64)).expect("valid");
        let b = Capsule::chained(json!({"x": 1}), "c".repeat(64)).expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn clone_produces_an_identical_capsule() {
        let a = Capsule::genesis(json!({"x": 1})).expect("valid");
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_content_yields_unequal_capsules() {
        let a = Capsule::genesis(json!(1)).expect("valid");
        let b = Capsule::genesis(json!(2)).expect("valid");
        assert_ne!(a, b);
    }

    // ---- error Display ------------------------------------------------

    #[test]
    fn empty_content_error_message_is_human_readable() {
        let err = CapsuleError::EmptyContent;
        assert_eq!(err.to_string(), "capsule content must not be JSON null");
    }

    #[test]
    fn invalid_prev_hash_error_message_names_the_value() {
        let err = CapsuleError::InvalidPrevHash("xyz".to_string());
        assert!(err.to_string().contains("xyz"));
    }

    #[test]
    fn invalid_content_hash_error_message_names_the_value() {
        let err = CapsuleError::InvalidContentHash("abc".to_string());
        assert!(err.to_string().contains("abc"));
    }

    #[test]
    fn content_hash_mismatch_error_message_names_both_hashes() {
        let err = CapsuleError::ContentHashMismatch {
            expected: "e".repeat(64),
            found: "f".repeat(64),
        };
        let msg = err.to_string();
        assert!(msg.contains(&"e".repeat(64)));
        assert!(msg.contains(&"f".repeat(64)));
    }

    #[test]
    fn errors_are_distinct_variants() {
        assert_ne!(
            CapsuleError::EmptyContent,
            CapsuleError::InvalidPrevHash("x".to_string())
        );
        assert_ne!(
            CapsuleError::InvalidPrevHash("x".to_string()),
            CapsuleError::InvalidContentHash("x".to_string())
        );
    }

    // ---- chain-of-two sanity (single-capsule module scope; multi-capsule
    // chain-linkage across a store is `store.rs`'s job) --------------------

    #[test]
    fn a_second_capsule_can_chain_onto_the_firsts_content_hash() {
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        let second =
            Capsule::chained(json!({"seq": 2}), first.content_hash.clone()).expect("valid");
        assert_eq!(second.prev_hash, first.content_hash);
        assert!(second.validate().is_ok());
    }

    #[test]
    fn chain_of_two_capsules_have_distinct_content_hashes() {
        let first = Capsule::genesis(json!({"seq": 1})).expect("valid");
        let second =
            Capsule::chained(json!({"seq": 2}), first.content_hash.clone()).expect("valid");
        assert_ne!(first.content_hash, second.content_hash);
    }

    // ---- T2.7/R-14: CapsuleAuthority --------------------------------------

    #[test]
    fn capsule_authority_default_is_authoritative() {
        assert_eq!(CapsuleAuthority::default(), CapsuleAuthority::Authoritative);
    }

    #[test]
    fn capsule_authority_as_str_matches_expected_wire_strings() {
        assert_eq!(CapsuleAuthority::Authoritative.as_str(), "authoritative");
        assert_eq!(CapsuleAuthority::Advisory.as_str(), "advisory");
    }

    #[test]
    fn capsule_authority_display_matches_as_str() {
        assert_eq!(
            format!("{}", CapsuleAuthority::Advisory),
            CapsuleAuthority::Advisory.as_str()
        );
    }

    #[test]
    fn capsule_authority_is_authoritative_true_only_for_authoritative() {
        assert!(CapsuleAuthority::Authoritative.is_authoritative());
        assert!(!CapsuleAuthority::Advisory.is_authoritative());
    }

    #[test]
    fn capsule_authority_serde_roundtrips_both_variants() {
        for variant in [CapsuleAuthority::Authoritative, CapsuleAuthority::Advisory] {
            let json = serde_json::to_string(&variant).expect("serialize");
            let back: CapsuleAuthority = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, variant);
        }
    }

    #[test]
    fn capsule_authority_serde_uses_snake_case_wire_strings() {
        let json = serde_json::to_string(&CapsuleAuthority::Authoritative).expect("serialize");
        assert_eq!(json, "\"authoritative\"");
    }

    #[test]
    fn capsule_authority_rejects_unknown_wire_string() {
        let result: Result<CapsuleAuthority, _> = serde_json::from_str("\"quarantined\"");
        assert!(result.is_err());
    }

    #[test]
    fn capsule_authority_debug_format_does_not_panic() {
        assert!(format!("{:?}", CapsuleAuthority::Advisory).contains("Advisory"));
    }

    #[test]
    fn capsule_authority_variants_are_distinct() {
        assert_ne!(CapsuleAuthority::Authoritative, CapsuleAuthority::Advisory);
    }

    // ---- T2.7/R-14: fresh capsule defaults --------------------------------

    #[test]
    fn genesis_capsule_defaults_to_full_confidence() {
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn genesis_capsule_defaults_to_authoritative() {
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert_eq!(c.authority, CapsuleAuthority::Authoritative);
    }

    #[test]
    fn genesis_capsule_defaults_to_no_ttl() {
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert_eq!(c.ttl_ms, None);
    }

    #[test]
    fn genesis_capsule_defaults_to_unknown_admitted_at() {
        let c = Capsule::genesis(json!(1)).expect("valid");
        assert_eq!(c.admitted_at_ms, None);
    }

    #[test]
    fn chained_capsule_also_defaults_decay_fields() {
        let c = Capsule::chained(json!(1), "a".repeat(64)).expect("valid");
        assert!((c.confidence - 1.0).abs() < f64::EPSILON);
        assert_eq!(c.authority, CapsuleAuthority::Authoritative);
        assert_eq!(c.ttl_ms, None);
        assert_eq!(c.admitted_at_ms, None);
    }

    // ---- T2.7/R-14: builder methods ---------------------------------------

    #[test]
    fn with_ttl_ms_attaches_the_ttl() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_ttl_ms(60_000);
        assert_eq!(c.ttl_ms, Some(60_000));
    }

    #[test]
    fn with_admitted_at_ms_attaches_the_timestamp() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_admitted_at_ms(1_000);
        assert_eq!(c.admitted_at_ms, Some(1_000));
    }

    #[test]
    fn with_confidence_overrides_the_default() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(0.4);
        assert!((c.confidence - 0.4).abs() < f64::EPSILON);
    }

    #[test]
    fn with_authority_overrides_the_default() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        assert_eq!(c.authority, CapsuleAuthority::Advisory);
    }

    #[test]
    fn builder_methods_chain_together() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_ttl_ms(1_000)
            .with_admitted_at_ms(500)
            .with_confidence(0.9)
            .with_authority(CapsuleAuthority::Advisory);
        assert_eq!(c.ttl_ms, Some(1_000));
        assert_eq!(c.admitted_at_ms, Some(500));
        assert!((c.confidence - 0.9).abs() < f64::EPSILON);
        assert_eq!(c.authority, CapsuleAuthority::Advisory);
    }

    #[test]
    fn builder_methods_do_not_change_the_content_hash() {
        // ttl/confidence/authority are deliberately excluded from the sealed
        // content_hash (mutable metadata, not sealed content) — attaching
        // them must never change the hash a fresh construction produced.
        let plain = Capsule::genesis(json!({"a": 1})).expect("valid");
        let decorated = Capsule::genesis(json!({"a": 1}))
            .expect("valid")
            .with_ttl_ms(1)
            .with_admitted_at_ms(1)
            .with_confidence(0.1)
            .with_authority(CapsuleAuthority::Advisory);
        assert_eq!(plain.content_hash, decorated.content_hash);
    }

    #[test]
    fn builder_decorated_capsule_still_validates() {
        let c = Capsule::genesis(json!({"a": 1}))
            .expect("valid")
            .with_ttl_ms(60_000)
            .with_admitted_at_ms(0)
            .with_confidence(0.5)
            .with_authority(CapsuleAuthority::Advisory);
        assert!(c.validate().is_ok());
    }

    // ---- T2.7/R-14: confidence validation ----------------------------------

    #[test]
    fn validate_accepts_confidence_at_lower_bound() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(0.0);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn validate_accepts_confidence_at_upper_bound() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(1.0);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn validate_rejects_confidence_above_one() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(1.5);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::InvalidConfidence(_)));
    }

    #[test]
    fn validate_rejects_negative_confidence() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(-0.1);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::InvalidConfidence(_)));
    }

    #[test]
    fn validate_rejects_nan_confidence() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_confidence(f64::NAN);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::InvalidConfidence(_)));
    }

    #[test]
    fn validate_rejects_infinite_confidence() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_confidence(f64::INFINITY);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::InvalidConfidence(_)));
    }

    #[test]
    fn invalid_confidence_error_message_names_the_value() {
        let err = CapsuleError::InvalidConfidence("5".to_string());
        assert!(err.to_string().contains('5'));
    }

    #[test]
    fn is_valid_reflects_out_of_range_confidence() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(9.0);
        assert!(!c.is_valid());
    }

    #[test]
    fn validate_still_checks_hash_tamper_before_confidence() {
        // Both defects present: confidence out of range AND a tampered
        // content_hash. The pre-existing hash-mismatch check must still win
        // (confidence is checked LAST, after verify_self), matching
        // validate()'s documented order.
        let mut c = Capsule::genesis(json!(1)).expect("valid").with_confidence(9.0);
        c.content_hash = "9".repeat(64);
        let err = c.validate().expect_err("must fail");
        assert!(matches!(err, CapsuleError::ContentHashMismatch { .. }));
    }

    // ---- T2.7/R-14: serde defaults / backward compatibility ---------------

    #[test]
    fn deserializing_a_capsule_json_missing_decay_fields_applies_defaults() {
        // Simulates an on-disk capsule persisted BEFORE this T2.7 amendment:
        // no ttl_ms/admitted_at_ms/confidence/authority keys at all.
        let legacy = Capsule::genesis(json!({"a": 1})).expect("valid");
        let json = format!(
            r#"{{"content":{{"a":1}},"content_hash":"{}","prev_hash":"{}"}}"#,
            legacy.content_hash, legacy.prev_hash
        );
        let back: Capsule = serde_json::from_str(&json).expect("deserializes with defaults");
        assert!((back.confidence - 1.0).abs() < f64::EPSILON);
        assert_eq!(back.authority, CapsuleAuthority::Authoritative);
        assert_eq!(back.ttl_ms, None);
        assert_eq!(back.admitted_at_ms, None);
        assert!(back.validate().is_ok());
    }

    #[test]
    fn json_roundtrip_preserves_ttl_and_admitted_at_when_set() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_ttl_ms(3_600_000)
            .with_admitted_at_ms(42);
        let json = serde_json::to_string(&c).expect("serialize");
        let back: Capsule = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.ttl_ms, Some(3_600_000));
        assert_eq!(back.admitted_at_ms, Some(42));
    }

    #[test]
    fn json_roundtrip_omits_ttl_and_admitted_at_keys_when_none() {
        let c = Capsule::genesis(json!(1)).expect("valid");
        let json = serde_json::to_string(&c).expect("serialize");
        assert!(!json.contains("ttl_ms"));
        assert!(!json.contains("admitted_at_ms"));
    }

    #[test]
    fn json_roundtrip_always_includes_confidence_and_authority_keys() {
        // Unlike ttl_ms/admitted_at_ms, confidence/authority are always
        // serialized explicitly (first-class state, not a rare marker).
        let c = Capsule::genesis(json!(1)).expect("valid");
        let json = serde_json::to_string(&c).expect("serialize");
        assert!(json.contains("\"confidence\""));
        assert!(json.contains("\"authority\""));
    }

    #[test]
    fn json_roundtrip_preserves_advisory_authority() {
        let c = Capsule::genesis(json!(1))
            .expect("valid")
            .with_authority(CapsuleAuthority::Advisory);
        let json = serde_json::to_string(&c).expect("serialize");
        let back: Capsule = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.authority, CapsuleAuthority::Advisory);
    }

    #[test]
    fn json_roundtrip_preserves_decayed_confidence() {
        let c = Capsule::genesis(json!(1)).expect("valid").with_confidence(0.37);
        let json = serde_json::to_string(&c).expect("serialize");
        let back: Capsule = serde_json::from_str(&json).expect("deserialize");
        assert!((back.confidence - 0.37).abs() < f64::EPSILON);
    }
}
