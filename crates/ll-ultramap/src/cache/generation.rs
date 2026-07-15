//! The [`CacheGeneration`] key and [`GenerationDistance`] comparator — the
//! P1-C cache module's coherence-by-construction primitive (wave C0).
//!
//! A cached value is stamped with the [`CacheGeneration`] it was derived
//! at. Two organs holding the SAME generation can never have diverged
//! (`resolve_symbol`'s own frozen determinism law already guarantees a
//! fixed `HEAD` re-derives byte-identically), so a cache hit is only ever
//! safe when the caller's current generation exactly matches the cached
//! value's generation. [`CacheGeneration::distance`] therefore answers
//! "same, or not" rather than "how far apart" — see its own doc for why
//! `Incomparable` is the fail-strict default, not merely one case among
//! several.
//!
//! # Why `CacheGeneration` does not derive `Ord`/`PartialOrd`
//!
//! [`crate::extract::GenerationToken`] — the `Live` half of this type —
//! derives only `Debug`, `Clone`, `PartialEq`, `Eq` (see its own doc): an
//! opaque substrate-defined token has no natural linear order, so
//! `GenerationToken` itself cannot derive `Ord`. An enum embedding a
//! non-`Ord` field cannot derive `Ord` either — a hard compiler error, not
//! a style choice this module is free to make either way (mirrors
//! [`crate::resolve::Resolution`]'s own `Serialize`-only doc for the same
//! structural reason). This module deliberately does **not** hand-write an
//! `Ord` impl to route around that either: forcing SOME total order across
//! `Committed`/`Live` (or across two unrelated committed histories) would
//! fabricate a linear ranking this module has no evidence for — exactly
//! the failure [`GenerationDistance::Incomparable`] exists to refuse.
//! [`CacheGeneration::distance`] is the only comparison operation the P1-C
//! cache index actually needs (equality-or-incomparable, never "closer
//! to"), so no `Ord` impl is missing from this wave's contract.

use crate::extract::GenerationToken;
use crate::repo::CommitId;

// ============================================================================
// CacheGeneration.
// ============================================================================

/// The generation key a cached value is stamped with: either a **committed**
/// `HEAD` (a [`CommitId`], the Versioned freshness authority every P0
/// surface uses) or a **Live** [`GenerationToken`] (P-Live's own ordering
/// evidence).
///
/// # `Live` is unreachable at P0
///
/// [`crate::resolve::resolve_live`] always returns
/// [`crate::error::UltramapError::NotYetImplemented`] at P0 — no production
/// call path in this crate can ever construct a genuine `Live`-surface
/// resolution to derive a [`CacheGeneration::Live`] key from. The variant is
/// kept, not deleted, so the type stays complete for the eventual P-Live
/// cache producer (mirroring [`crate::resolve::Freshness::SurfaceUnavailable`]'s
/// own "declared, never produced at P0" posture) — a P-Live fiber can
/// construct one directly (`CacheGeneration::Live(token)`; the variant IS
/// its own public constructor, since [`GenerationToken`]'s inner value is a
/// `pub` field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheGeneration {
    /// A committed generation: the exact `HEAD` [`CommitId`] a resolution
    /// was derived at, wrapped **verbatim** — never synthesized, never
    /// truncated, never re-derived from anything but the caller's own
    /// [`crate::repo::RepoAt::head`] read.
    Committed(CommitId),
    /// A Live generation: an opaque [`GenerationToken`] (P-Live only).
    /// Unreachable at P0 — see this variant's parent doc.
    Live(GenerationToken),
}

impl CacheGeneration {
    /// Builds a [`CacheGeneration::Committed`] key from `head`, wrapping the
    /// commit id **verbatim** via [`Clone`] — never a synthesized or
    /// truncated value, and never anything derived from wall-clock time
    /// (this module is pure: no I/O, no filesystem, no `SystemTime`/
    /// `Instant` read, mirroring `resolve.rs`'s own determinism law).
    #[must_use]
    pub fn from_head(head: &CommitId) -> CacheGeneration {
        CacheGeneration::Committed(head.clone())
    }

    /// Compares `self` against `other`, fail-strict: [`GenerationDistance::Same`]
    /// only when both sides are [`CacheGeneration::Committed`] over the
    /// identical [`CommitId`]; [`GenerationDistance::Incomparable`] for every
    /// other pairing.
    ///
    /// # Fail-strict by construction, not by omission
    ///
    /// This module holds no repository handle, so it cannot walk git
    /// ancestry to prove one commit is a genuine descendant of another —
    /// there is no cheap, finite-budget way to answer "is `other` reachable
    /// from `self`" here. Rather than approximate that with a heuristic
    /// (e.g. comparing commit id byte order, which carries no ancestry
    /// meaning at all), two DIFFERENT [`CacheGeneration::Committed`] values
    /// are always [`GenerationDistance::Incomparable`] — coherence by
    /// construction: two organs at the same generation cannot diverge (the
    /// map's own zero-silent-stale law already guarantees that), but a
    /// DIFFERENT or UNKNOWN generation must force a re-derive, never a
    /// stale serve dressed up as "probably still close enough". Any
    /// [`CacheGeneration::Live`] operand is `Incomparable` against
    /// anything, including another `Live` value carrying the identical
    /// token — `Live` is unreachable at P0 (see [`CacheGeneration`]'s own
    /// doc), so no live cache index can ever legitimately compare two
    /// `Live` generations for equality at all; this method never grants an
    /// exception once P-Live lands, so a future caller cannot silently
    /// start trusting `Live == Live` without an explicit new ruling that
    /// edits this function's body.
    #[must_use]
    pub fn distance(&self, other: &CacheGeneration) -> GenerationDistance {
        match (self, other) {
            (CacheGeneration::Committed(a), CacheGeneration::Committed(b)) if a == b => {
                GenerationDistance::Same
            }
            // Every other pairing — a different committed commit, any
            // `Live` operand paired with anything (including another
            // `Live`, even carrying the identical token) — is the
            // fail-strict default. Deliberately a single wildcard arm here
            // (unlike `eligibility::classify`'s wildcard-free match over
            // `Freshness`): this function has only two variants to pair,
            // both already named above, and clippy's `unnested_or_patterns`
            // lint itself prefers exactly this shape over an explicitly
            // enumerated four-way or-pattern.
            _ => GenerationDistance::Incomparable,
        }
    }
}

// ============================================================================
// GenerationDistance.
// ============================================================================

/// The outcome of [`CacheGeneration::distance`]. `Ahead`/`Behind` are
/// declared for type completeness (a future ancestry-walking comparator —
/// one that DOES hold a repository handle and can genuinely prove
/// reachability — could produce them) but **no code path in this wave
/// constructs either variant**; [`CacheGeneration::distance`] only ever
/// returns [`GenerationDistance::Same`] or
/// [`GenerationDistance::Incomparable`] (mirrors
/// [`crate::resolve::Freshness::Unversioned`]/
/// [`crate::resolve::Freshness::SurfaceUnavailable`]'s own "declared for
/// the complete type, never produced yet" posture).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationDistance {
    /// Both generations are the identical committed commit — a cache hit
    /// MAY be served (subject to [`super::eligibility::Eligibility`]).
    Same,
    /// `self` is a known number of commits ahead of `other`. Never produced
    /// at P0 — see this type's own doc.
    Ahead(u32),
    /// `self` is a known number of commits behind `other`. Never produced
    /// at P0 — see this type's own doc.
    Behind(u32),
    /// The two generations cannot be compared at all — the fail-strict
    /// default. Different committed commits, any `Live` operand, or a
    /// `Committed`/`Live` mismatch all land here; a caller must re-derive
    /// rather than serve a cached value.
    Incomparable,
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{CacheGeneration, GenerationDistance};
    use crate::extract::GenerationToken;
    use crate::repo::CommitId;

    fn commit(hex: &str) -> CommitId {
        CommitId::parse(hex).expect("valid fixture commit id")
    }

    // ---- from_head -----------------------------------------------------

    #[test]
    fn from_head_wraps_commit_id_verbatim() {
        let head = commit("abcd1234");
        let generation = CacheGeneration::from_head(&head);
        assert_eq!(generation, CacheGeneration::Committed(head));
    }

    #[test]
    fn from_head_returns_committed_variant() {
        let head = commit("deadbeef");
        let generation = CacheGeneration::from_head(&head);
        assert!(matches!(generation, CacheGeneration::Committed(_)));
    }

    #[test]
    fn from_head_with_min_length_commit_id() {
        let head = commit("abcd");
        let generation = CacheGeneration::from_head(&head);
        assert_eq!(generation, CacheGeneration::Committed(commit("abcd")));
    }

    #[test]
    fn from_head_with_full_sha1_length_commit_id() {
        let head = commit("0123456789abcdef0123456789abcdef01234567");
        let generation = CacheGeneration::from_head(&head);
        assert_eq!(
            generation,
            CacheGeneration::Committed(commit("0123456789abcdef0123456789abcdef01234567"))
        );
    }

    #[test]
    fn from_head_with_max_length_sha256_commit_id() {
        let hex = "a".repeat(64);
        let head = commit(&hex);
        let generation = CacheGeneration::from_head(&head);
        assert_eq!(generation, CacheGeneration::Committed(commit(&hex)));
    }

    #[test]
    fn from_head_is_deterministic_across_repeated_calls() {
        let head = commit("cafef00d");
        let first = CacheGeneration::from_head(&head);
        let second = CacheGeneration::from_head(&head);
        assert_eq!(first, second);
    }

    #[test]
    fn from_head_distinct_inputs_yield_distinct_generations() {
        let a = CacheGeneration::from_head(&commit("aaaa1111"));
        let b = CacheGeneration::from_head(&commit("bbbb2222"));
        assert_ne!(a, b);
    }

    #[test]
    fn from_head_normalizes_uppercase_via_commit_id_parse() {
        let upper = commit("ABCD1234");
        let lower = commit("abcd1234");
        assert_eq!(CacheGeneration::from_head(&upper), CacheGeneration::from_head(&lower));
    }

    #[test]
    fn from_head_clone_equals_original() {
        let head = commit("00112233");
        let generation = CacheGeneration::from_head(&head);
        assert_eq!(generation.clone(), generation);
    }

    #[test]
    fn from_head_does_not_consume_the_borrowed_commit_id() {
        let head = commit("11223344");
        let _generation = CacheGeneration::from_head(&head);
        // `head` must still be usable after the call — `from_head` borrows,
        // it does not take ownership.
        assert_eq!(head.as_str(), "11223344");
    }

    // ---- CacheGeneration equality / clone / debug -----------------------

    #[test]
    fn cache_generation_committed_eq_same_commit() {
        let a = CacheGeneration::Committed(commit("f00dcafe"));
        let b = CacheGeneration::Committed(commit("f00dcafe"));
        assert_eq!(a, b);
    }

    #[test]
    fn cache_generation_committed_ne_different_commit() {
        let a = CacheGeneration::Committed(commit("11112222"));
        let b = CacheGeneration::Committed(commit("33334444"));
        assert_ne!(a, b);
    }

    #[test]
    fn cache_generation_committed_ne_live() {
        let committed = CacheGeneration::Committed(commit("55556666"));
        let live = CacheGeneration::Live(GenerationToken("55556666".to_string()));
        assert_ne!(committed, live);
    }

    #[test]
    fn cache_generation_live_eq_same_token() {
        let a = CacheGeneration::Live(GenerationToken("tok-a".to_string()));
        let b = CacheGeneration::Live(GenerationToken("tok-a".to_string()));
        assert_eq!(a, b);
    }

    #[test]
    fn cache_generation_live_ne_different_token() {
        let a = CacheGeneration::Live(GenerationToken("tok-a".to_string()));
        let b = CacheGeneration::Live(GenerationToken("tok-b".to_string()));
        assert_ne!(a, b);
    }

    #[test]
    fn cache_generation_clone_preserves_committed() {
        let original = CacheGeneration::Committed(commit("77778888"));
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn cache_generation_clone_preserves_live() {
        let original = CacheGeneration::Live(GenerationToken("clone-me".to_string()));
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn cache_generation_debug_not_empty_committed() {
        let generation = CacheGeneration::Committed(commit("99990000"));
        assert!(!format!("{generation:?}").is_empty());
    }

    #[test]
    fn cache_generation_debug_not_empty_live() {
        let generation = CacheGeneration::Live(GenerationToken("dbg".to_string()));
        assert!(!format!("{generation:?}").is_empty());
    }

    #[test]
    fn cache_generation_committed_debug_contains_hex() {
        let generation = CacheGeneration::Committed(commit("abcdef01"));
        assert!(format!("{generation:?}").contains("abcdef01"));
    }

    #[test]
    fn cache_generation_vec_contains_works_via_partial_eq() {
        let items = [
            CacheGeneration::Committed(commit("aaaaaaaa")),
            CacheGeneration::Committed(commit("bbbbbbbb")),
        ];
        assert!(items.contains(&CacheGeneration::Committed(commit("aaaaaaaa"))));
        assert!(!items.contains(&CacheGeneration::Committed(commit("cccccccc"))));
    }

    // ---- distance(): Committed vs Committed ------------------------------

    #[test]
    fn distance_committed_same_commit_is_same() {
        let a = CacheGeneration::Committed(commit("12341234"));
        let b = CacheGeneration::Committed(commit("12341234"));
        assert_eq!(a.distance(&b), GenerationDistance::Same);
    }

    #[test]
    fn distance_committed_different_commit_is_incomparable() {
        let a = CacheGeneration::Committed(commit("12341234"));
        let b = CacheGeneration::Committed(commit("56785678"));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_committed_reflexive_same_commit() {
        let a = CacheGeneration::Committed(commit("deadc0de"));
        assert_eq!(a.distance(&a), GenerationDistance::Same);
    }

    #[test]
    fn distance_committed_is_symmetric_for_same() {
        let a = CacheGeneration::Committed(commit("abababab"));
        let b = CacheGeneration::Committed(commit("abababab"));
        assert_eq!(a.distance(&b), b.distance(&a));
    }

    #[test]
    fn distance_committed_is_symmetric_for_incomparable() {
        let a = CacheGeneration::Committed(commit("11110000"));
        let b = CacheGeneration::Committed(commit("22220000"));
        assert_eq!(a.distance(&b), b.distance(&a));
    }

    #[test]
    fn distance_committed_case_insensitive_equal_is_same() {
        let a = CacheGeneration::Committed(commit("ABCDEF01"));
        let b = CacheGeneration::Committed(commit("abcdef01"));
        assert_eq!(a.distance(&b), GenerationDistance::Same);
    }

    #[test]
    fn distance_committed_never_produces_ahead_or_behind() {
        let a = CacheGeneration::Committed(commit("aaaa0000"));
        let b = CacheGeneration::Committed(commit("bbbb0000"));
        let result = a.distance(&b);
        assert!(matches!(result, GenerationDistance::Same | GenerationDistance::Incomparable));
    }

    #[test]
    fn distance_committed_min_length_hex_pair_incomparable() {
        let a = CacheGeneration::Committed(commit("aaaa"));
        let b = CacheGeneration::Committed(commit("bbbb"));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_committed_max_length_hex_pair_same() {
        let hex = "c".repeat(64);
        let a = CacheGeneration::Committed(commit(&hex));
        let b = CacheGeneration::Committed(commit(&hex));
        assert_eq!(a.distance(&b), GenerationDistance::Same);
    }

    // ---- distance(): Live involvement ------------------------------------

    #[test]
    fn distance_live_vs_live_same_token_is_incomparable() {
        let a = CacheGeneration::Live(GenerationToken("shared".to_string()));
        let b = CacheGeneration::Live(GenerationToken("shared".to_string()));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_live_vs_live_different_token_is_incomparable() {
        let a = CacheGeneration::Live(GenerationToken("one".to_string()));
        let b = CacheGeneration::Live(GenerationToken("two".to_string()));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_committed_vs_live_is_incomparable() {
        let a = CacheGeneration::Committed(commit("00001111"));
        let b = CacheGeneration::Live(GenerationToken("00001111".to_string()));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_live_vs_committed_is_incomparable() {
        let a = CacheGeneration::Live(GenerationToken("22223333".to_string()));
        let b = CacheGeneration::Committed(commit("22223333"));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_live_reflexive_same_token_is_still_incomparable() {
        let a = CacheGeneration::Live(GenerationToken("self".to_string()));
        assert_eq!(a.distance(&a), GenerationDistance::Incomparable);
    }

    #[test]
    fn distance_never_returns_same_for_any_live_operand() {
        let live = CacheGeneration::Live(GenerationToken("x".to_string()));
        let committed = CacheGeneration::Committed(commit("44445555"));
        assert_ne!(live.distance(&committed), GenerationDistance::Same);
        assert_ne!(committed.distance(&live), GenerationDistance::Same);
        assert_ne!(live.distance(&live), GenerationDistance::Same);
    }

    #[test]
    fn distance_from_head_helper_two_calls_same_head_is_same() {
        let head = commit("66667777");
        let a = CacheGeneration::from_head(&head);
        let b = CacheGeneration::from_head(&head);
        assert_eq!(a.distance(&b), GenerationDistance::Same);
    }

    #[test]
    fn distance_from_head_helper_two_distinct_heads_is_incomparable() {
        let a = CacheGeneration::from_head(&commit("88889999"));
        let b = CacheGeneration::from_head(&commit("aaaabbbb"));
        assert_eq!(a.distance(&b), GenerationDistance::Incomparable);
    }

    // ---- GenerationDistance type properties ------------------------------

    #[test]
    fn generation_distance_same_eq_same() {
        assert_eq!(GenerationDistance::Same, GenerationDistance::Same);
    }

    #[test]
    fn generation_distance_incomparable_eq_incomparable() {
        assert_eq!(GenerationDistance::Incomparable, GenerationDistance::Incomparable);
    }

    #[test]
    fn generation_distance_same_ne_incomparable() {
        assert_ne!(GenerationDistance::Same, GenerationDistance::Incomparable);
    }

    #[test]
    fn generation_distance_ahead_eq_same_value() {
        assert_eq!(GenerationDistance::Ahead(3), GenerationDistance::Ahead(3));
    }

    #[test]
    fn generation_distance_ahead_ne_different_value() {
        assert_ne!(GenerationDistance::Ahead(3), GenerationDistance::Ahead(4));
    }

    #[test]
    fn generation_distance_behind_eq_same_value() {
        assert_eq!(GenerationDistance::Behind(7), GenerationDistance::Behind(7));
    }

    #[test]
    fn generation_distance_behind_ne_different_value() {
        assert_ne!(GenerationDistance::Behind(7), GenerationDistance::Behind(8));
    }

    #[test]
    fn generation_distance_ahead_ne_behind_same_value() {
        assert_ne!(GenerationDistance::Ahead(2), GenerationDistance::Behind(2));
    }

    #[test]
    fn generation_distance_ahead_ne_same() {
        assert_ne!(GenerationDistance::Ahead(0), GenerationDistance::Same);
    }

    #[test]
    fn generation_distance_behind_ne_incomparable() {
        assert_ne!(GenerationDistance::Behind(1), GenerationDistance::Incomparable);
    }

    #[test]
    fn generation_distance_is_copy() {
        let original = GenerationDistance::Ahead(5);
        let copy = original;
        // Both bindings remain independently usable — proves `Copy`, not a
        // move (which would make `original` unusable below).
        assert_eq!(original, GenerationDistance::Ahead(5));
        assert_eq!(copy, GenerationDistance::Ahead(5));
    }

    #[test]
    fn generation_distance_debug_same_not_empty() {
        assert!(!format!("{:?}", GenerationDistance::Same).is_empty());
    }

    #[test]
    fn generation_distance_debug_incomparable_not_empty() {
        assert!(!format!("{:?}", GenerationDistance::Incomparable).is_empty());
    }

    #[test]
    fn generation_distance_debug_ahead_includes_value() {
        assert!(format!("{:?}", GenerationDistance::Ahead(42)).contains("42"));
    }

    #[test]
    fn generation_distance_debug_behind_includes_value() {
        assert!(format!("{:?}", GenerationDistance::Behind(13)).contains("13"));
    }

    // ---- Live variant type completeness ----------------------------------

    #[test]
    fn live_variant_constructible_directly_with_generation_token() {
        let token = GenerationToken("direct".to_string());
        let generation = CacheGeneration::Live(token.clone());
        assert_eq!(generation, CacheGeneration::Live(token));
    }

    #[test]
    fn live_variant_wraps_generation_token_verbatim() {
        let token = GenerationToken("verbatim-value".to_string());
        let generation = CacheGeneration::Live(token);
        match generation {
            CacheGeneration::Live(inner) => assert_eq!(inner.0, "verbatim-value"),
            CacheGeneration::Committed(_) => panic!("expected Live"),
        }
    }

    #[test]
    fn live_variant_accepts_empty_token() {
        let generation = CacheGeneration::Live(GenerationToken(String::new()));
        assert_eq!(generation, CacheGeneration::Live(GenerationToken(String::new())));
    }

    #[test]
    fn live_variant_accepts_token_with_special_characters() {
        let token = GenerationToken("tok:with/special-chars_123".to_string());
        let generation = CacheGeneration::Live(token.clone());
        assert_eq!(generation, CacheGeneration::Live(token));
    }

    #[test]
    fn live_generation_distance_against_committed_is_documented_unreachable_case() {
        // At P0 no production caller can ever construct a `Live` key
        // (`resolve_live` always errors), but the type must still behave
        // correctly if one is built directly, as a P-Live fiber will.
        let live = CacheGeneration::Live(GenerationToken("future".to_string()));
        let committed = CacheGeneration::from_head(&commit("f0f0f0f0"));
        assert_eq!(live.distance(&committed), GenerationDistance::Incomparable);
    }
}
