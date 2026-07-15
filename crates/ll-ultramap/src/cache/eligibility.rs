//! The [`Eligibility`] classifier — the P1-C cache module's FG-2 coherence
//! guarantee (wave C0).
//!
//! [`classify`] is the ONLY place in this crate that decides whether a
//! resolved value may ever be cached at all, given its
//! [`crate::resolve::Freshness`] stamp. It is deliberately **wildcard-free**
//! (no `_ =>` arm): every one of [`crate::resolve::Freshness`]'s eight
//! variants is named explicitly, so a future ninth variant fails to
//! **compile** here until this function is edited to classify it — the
//! NG-1 discipline (`resolve.rs`'s own `freshness_wire_tag` uses the same
//! wildcard-free pattern for the same reason) turns "a new state might slip
//! through uncached-or-worse silently mis-cached" into a build error, never
//! a runtime surprise.
//!
//! The classifier IS the FG-2 coherence guarantee: two organs at the same
//! [`super::generation::CacheGeneration`] cannot hold divergent freshness,
//! because only committed-pure freshness
//! ([`crate::resolve::Freshness::FreshAtHead`],
//! [`crate::resolve::Freshness::Dangling`],
//! [`crate::resolve::Freshness::Tombstoned`]) is ever cached — every
//! worktree-sensitive or live-sensitive variant, and the fail-closed U-26
//! `StaleButAudited` hook, are refused before a value can ever enter the
//! cache at all.

use crate::resolve::Freshness;

// ============================================================================
// Eligibility.
// ============================================================================

/// Whether a resolved value carrying a given [`crate::resolve::Freshness`]
/// stamp may ever be cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eligibility {
    /// Safe to cache under the committed `HEAD`-hex generation key: the
    /// freshness stamp is committed-pure, so any organ observing the same
    /// [`super::generation::CacheGeneration`] would derive the identical
    /// value.
    Cacheable,
    /// Never safe to cache, for the carried [`NotCacheableReason`].
    NotCacheable(NotCacheableReason),
}

/// Why a [`Freshness`] stamp is [`Eligibility::NotCacheable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotCacheableReason {
    /// The stamp depends on the current **working tree** or an in-flight/
    /// unversioned/unreachable-live observation — a `HEAD`-hex generation
    /// key cannot capture any of those coherently, because two working
    /// trees (or the same tree at two moments) at the identical `HEAD` can
    /// legitimately disagree.
    WorkTreeSensitive,
    /// The fail-closed U-26 hook: [`Freshness::StaleButAudited`] is
    /// deliberately never cacheable, even though it is keyed off a specific
    /// committed `as_of` — caching a known-stale, audited value would let a
    /// later cache hit silently re-serve the SAME staleness the audit
    /// already flagged, defeating the audit's own purpose. See matrix
    /// entry U-26.
    U26Open,
}

// ============================================================================
// classify — the wildcard-free NG-1-style classifier.
// ============================================================================

/// Classifies `freshness` into an [`Eligibility`] verdict. Wildcard-free
/// over every [`Freshness`] variant — see this module's own doc for why.
///
/// | [`Freshness`] variant | [`Eligibility`] | Reason |
/// |---|---|---|
/// | `FreshAtHead` | `Cacheable` | committed-pure all-clear |
/// | `Dangling` | `Cacheable` | committed-pure (unexplained absence, not worktree-dependent) |
/// | `Tombstoned` | `Cacheable` | committed-pure (a `HEAD`-ratified removal) |
/// | `FreshInWorkTree` | `NotCacheable(WorkTreeSensitive)` | worktree-only agreement |
/// | `InFlight` | `NotCacheable(WorkTreeSensitive)` | autonomous uncommitted window |
/// | `Unversioned` | `NotCacheable(WorkTreeSensitive)` | no committed/token authority to key on |
/// | `SurfaceUnavailable` | `NotCacheable(WorkTreeSensitive)` | a Live surface, unreachable at P0 |
/// | `StaleButAudited` | `NotCacheable(U26Open)` | fail-closed U-26 hook |
#[must_use]
pub fn classify(freshness: &Freshness) -> Eligibility {
    match freshness {
        Freshness::FreshAtHead | Freshness::Dangling | Freshness::Tombstoned { .. } => {
            Eligibility::Cacheable
        }
        Freshness::FreshInWorkTree
        | Freshness::InFlight
        | Freshness::Unversioned { .. }
        | Freshness::SurfaceUnavailable => {
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        }
        Freshness::StaleButAudited { .. } => Eligibility::NotCacheable(NotCacheableReason::U26Open),
    }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{classify, Eligibility, NotCacheableReason};
    use crate::repo::CommitId;
    use crate::resolve::Freshness;

    fn commit(hex: &str) -> CommitId {
        CommitId::parse(hex).expect("valid fixture commit id")
    }

    // ---- one test per Freshness variant ----------------------------------

    #[test]
    fn classify_fresh_at_head_is_cacheable() {
        assert_eq!(classify(&Freshness::FreshAtHead), Eligibility::Cacheable);
    }

    #[test]
    fn classify_fresh_in_work_tree_is_not_cacheable_worktree_sensitive() {
        assert_eq!(
            classify(&Freshness::FreshInWorkTree),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_stale_but_audited_is_not_cacheable_u26_open() {
        let freshness = Freshness::StaleButAudited { as_of: commit("aaaa1111") };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
    }

    #[test]
    fn classify_unversioned_is_not_cacheable_worktree_sensitive() {
        let freshness = Freshness::Unversioned {
            resolved_at: "resolved-at-HEAD aaaa1111".to_string(),
            token: String::new(),
        };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_in_flight_is_not_cacheable_worktree_sensitive() {
        assert_eq!(
            classify(&Freshness::InFlight),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_dangling_is_cacheable() {
        assert_eq!(classify(&Freshness::Dangling), Eligibility::Cacheable);
    }

    #[test]
    fn classify_surface_unavailable_is_not_cacheable_worktree_sensitive() {
        assert_eq!(
            classify(&Freshness::SurfaceUnavailable),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_tombstoned_is_cacheable() {
        let freshness = Freshness::Tombstoned { deleted_in: commit("bbbb2222") };
        assert_eq!(classify(&freshness), Eligibility::Cacheable);
    }

    // ---- Eligibility / NotCacheableReason type properties -----------------

    #[test]
    fn eligibility_cacheable_eq_cacheable() {
        assert_eq!(Eligibility::Cacheable, Eligibility::Cacheable);
    }

    #[test]
    fn eligibility_not_cacheable_eq_same_reason() {
        assert_eq!(
            Eligibility::NotCacheable(NotCacheableReason::U26Open),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
    }

    #[test]
    fn eligibility_not_cacheable_ne_different_reason() {
        assert_ne!(
            Eligibility::NotCacheable(NotCacheableReason::U26Open),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn eligibility_cacheable_ne_not_cacheable() {
        assert_ne!(
            Eligibility::Cacheable,
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn not_cacheable_reason_worktree_sensitive_eq() {
        assert_eq!(NotCacheableReason::WorkTreeSensitive, NotCacheableReason::WorkTreeSensitive);
    }

    #[test]
    fn not_cacheable_reason_u26_open_eq() {
        assert_eq!(NotCacheableReason::U26Open, NotCacheableReason::U26Open);
    }

    #[test]
    fn not_cacheable_reason_worktree_sensitive_ne_u26_open() {
        assert_ne!(NotCacheableReason::WorkTreeSensitive, NotCacheableReason::U26Open);
    }

    #[test]
    fn eligibility_debug_not_empty_cacheable() {
        assert!(!format!("{:?}", Eligibility::Cacheable).is_empty());
    }

    #[test]
    fn eligibility_debug_not_empty_not_cacheable() {
        let value = Eligibility::NotCacheable(NotCacheableReason::U26Open);
        assert!(!format!("{value:?}").is_empty());
    }

    #[test]
    fn eligibility_clone_preserves_cacheable() {
        let original = Eligibility::Cacheable;
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn eligibility_clone_preserves_not_cacheable() {
        let original = Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive);
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn eligibility_is_copy() {
        let original = Eligibility::NotCacheable(NotCacheableReason::U26Open);
        let copy = original;
        assert_eq!(original, Eligibility::NotCacheable(NotCacheableReason::U26Open));
        assert_eq!(copy, Eligibility::NotCacheable(NotCacheableReason::U26Open));
    }

    #[test]
    fn not_cacheable_reason_debug_not_empty_worktree_sensitive() {
        assert!(!format!("{:?}", NotCacheableReason::WorkTreeSensitive).is_empty());
    }

    #[test]
    fn not_cacheable_reason_debug_not_empty_u26_open() {
        assert!(!format!("{:?}", NotCacheableReason::U26Open).is_empty());
    }

    #[test]
    fn not_cacheable_reason_clone_preserves_variant() {
        let original = NotCacheableReason::U26Open;
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn not_cacheable_reason_is_copy() {
        let original = NotCacheableReason::WorkTreeSensitive;
        let copy = original;
        assert_eq!(original, NotCacheableReason::WorkTreeSensitive);
        assert_eq!(copy, NotCacheableReason::WorkTreeSensitive);
    }

    // ---- behavioural / cross-variant properties ---------------------------

    #[test]
    fn classify_fresh_at_head_never_returns_not_cacheable() {
        assert!(!matches!(classify(&Freshness::FreshAtHead), Eligibility::NotCacheable(_)));
    }

    #[test]
    fn classify_stale_but_audited_never_returns_worktree_sensitive_reason() {
        let freshness = Freshness::StaleButAudited { as_of: commit("cccc3333") };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
        assert_ne!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_fresh_in_work_tree_never_returns_u26_open_reason() {
        assert_ne!(
            classify(&Freshness::FreshInWorkTree),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
    }

    #[test]
    fn classify_unversioned_with_empty_token_still_worktree_sensitive() {
        let freshness = Freshness::Unversioned {
            resolved_at: "resolved-at-HEAD dddd4444".to_string(),
            token: String::new(),
        };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_unversioned_with_nonempty_token_still_worktree_sensitive() {
        let freshness = Freshness::Unversioned {
            resolved_at: "resolved-at-HEAD eeee5555".to_string(),
            token: "recorded-token-hex".to_string(),
        };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive)
        );
    }

    #[test]
    fn classify_stale_but_audited_with_different_as_of_commits_still_u26_open() {
        let a = Freshness::StaleButAudited { as_of: commit("11110000") };
        let b = Freshness::StaleButAudited { as_of: commit("22220000") };
        assert_eq!(classify(&a), Eligibility::NotCacheable(NotCacheableReason::U26Open));
        assert_eq!(classify(&b), Eligibility::NotCacheable(NotCacheableReason::U26Open));
    }

    #[test]
    fn classify_tombstoned_with_various_deleted_in_commits_still_cacheable() {
        let a = Freshness::Tombstoned { deleted_in: commit("33330000") };
        let b = Freshness::Tombstoned { deleted_in: commit("44440000") };
        assert_eq!(classify(&a), Eligibility::Cacheable);
        assert_eq!(classify(&b), Eligibility::Cacheable);
    }

    #[test]
    fn classify_dangling_is_idempotent_across_repeated_calls() {
        assert_eq!(classify(&Freshness::Dangling), classify(&Freshness::Dangling));
    }

    #[test]
    fn classify_fresh_at_head_is_idempotent_across_repeated_calls() {
        assert_eq!(classify(&Freshness::FreshAtHead), classify(&Freshness::FreshAtHead));
    }

    #[test]
    fn classify_is_a_pure_function_same_input_same_output() {
        let freshness = Freshness::InFlight;
        let first = classify(&freshness);
        let second = classify(&freshness);
        assert_eq!(first, second);
    }

    #[test]
    fn classify_four_worktree_sensitive_variants_all_share_the_same_reason() {
        let fresh_in_work_tree = classify(&Freshness::FreshInWorkTree);
        let in_flight = classify(&Freshness::InFlight);
        let unversioned = classify(&Freshness::Unversioned {
            resolved_at: "resolved-at-HEAD ffff6666".to_string(),
            token: String::new(),
        });
        let surface_unavailable = classify(&Freshness::SurfaceUnavailable);

        let expected = Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive);
        assert_eq!(fresh_in_work_tree, expected);
        assert_eq!(in_flight, expected);
        assert_eq!(unversioned, expected);
        assert_eq!(surface_unavailable, expected);
    }

    #[test]
    fn classify_three_cacheable_variants_all_share_the_cacheable_value() {
        let fresh_at_head = classify(&Freshness::FreshAtHead);
        let dangling = classify(&Freshness::Dangling);
        let tombstoned = classify(&Freshness::Tombstoned { deleted_in: commit("55550000") });

        assert_eq!(fresh_at_head, Eligibility::Cacheable);
        assert_eq!(dangling, Eligibility::Cacheable);
        assert_eq!(tombstoned, Eligibility::Cacheable);
    }

    #[test]
    fn classify_only_stale_but_audited_maps_to_u26_open() {
        let variants = [
            classify(&Freshness::FreshAtHead),
            classify(&Freshness::FreshInWorkTree),
            classify(&Freshness::Dangling),
            classify(&Freshness::InFlight),
            classify(&Freshness::SurfaceUnavailable),
            classify(&Freshness::Tombstoned { deleted_in: commit("66660000") }),
            classify(&Freshness::Unversioned {
                resolved_at: "resolved-at-HEAD 77770000".to_string(),
                token: String::new(),
            }),
        ];
        let u26_open = Eligibility::NotCacheable(NotCacheableReason::U26Open);
        assert!(variants.iter().all(|v| *v != u26_open));

        let stale = classify(&Freshness::StaleButAudited { as_of: commit("88880000") });
        assert_eq!(stale, u26_open);
    }

    #[test]
    fn classify_stale_but_audited_with_min_length_commit_id() {
        let freshness = Freshness::StaleButAudited { as_of: commit("aaaa") };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
    }

    #[test]
    fn classify_stale_but_audited_with_max_length_commit_id() {
        let hex = "b".repeat(64);
        let freshness = Freshness::StaleButAudited { as_of: commit(&hex) };
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
    }

    #[test]
    fn classify_tombstoned_with_min_length_commit_id() {
        let freshness = Freshness::Tombstoned { deleted_in: commit("bbbb") };
        assert_eq!(classify(&freshness), Eligibility::Cacheable);
    }

    #[test]
    fn classify_tombstoned_with_max_length_commit_id() {
        let hex = "c".repeat(64);
        let freshness = Freshness::Tombstoned { deleted_in: commit(&hex) };
        assert_eq!(classify(&freshness), Eligibility::Cacheable);
    }

    #[test]
    fn classify_unversioned_resolved_at_label_variety_does_not_affect_classification() {
        let a = Freshness::Unversioned {
            resolved_at: "resolved-at-HEAD 11112222".to_string(),
            token: String::new(),
        };
        let b = Freshness::Unversioned {
            resolved_at: "a completely different label".to_string(),
            token: "some-token".to_string(),
        };
        let expected = Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive);
        assert_eq!(classify(&a), expected);
        assert_eq!(classify(&b), expected);
    }

    // The five tests below replace an earlier set of byte-identical
    // duplicates of the single-variant cases at lines 112..159 (cross-family
    // C0 tester finding, S1009378-B). They pin genuinely-distinct properties:
    // classify branches on the VARIANT and never on its payload, the two
    // refusal reasons are distinct, and Dangling's cacheability rests on a
    // committed-purity basis worth documenting at the classification site.

    #[test]
    fn classify_stale_but_audited_ignores_its_as_of_payload() {
        // Two StaleButAudited values with different `as_of` commits both map
        // to the fail-closed U-26 hook — classify must not branch on payload.
        let a = Freshness::StaleButAudited { as_of: commit("aaaa1111") };
        let b = Freshness::StaleButAudited { as_of: commit("bbbb2222") };
        assert_eq!(classify(&a), Eligibility::NotCacheable(NotCacheableReason::U26Open));
        assert_eq!(classify(&a), classify(&b));
    }

    #[test]
    fn classify_unversioned_ignores_its_resolved_at_and_token_payload() {
        // Two Unversioned values with different resolved_at + token payloads
        // are both worktree-sensitive — payload-independent classification.
        let a = Freshness::Unversioned { resolved_at: "resolved-at-HEAD 1".to_string(), token: "tok-a".to_string() };
        let b = Freshness::Unversioned { resolved_at: "resolved-at-HEAD 2".to_string(), token: String::new() };
        assert_eq!(classify(&a), Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive));
        assert_eq!(classify(&a), classify(&b));
    }

    #[test]
    fn classify_tombstoned_ignores_its_deleted_in_payload() {
        // Two Tombstoned values with different deleted_in commits are both
        // Cacheable (a tombstone is a committed fact — payload-independent).
        let a = Freshness::Tombstoned { deleted_in: commit("cccc3333") };
        let b = Freshness::Tombstoned { deleted_in: commit("dddd4444") };
        assert_eq!(classify(&a), Eligibility::Cacheable);
        assert_eq!(classify(&a), classify(&b));
    }

    #[test]
    fn classify_dangling_is_cacheable_on_committed_purity() {
        // Dangling is Cacheable, but its committed-purity is MODE-CONDITIONAL
        // (corrected after the C2 security review, cross-family SHO S1009378-B).
        // In COMMITTED mode (HeadSource) the whole freshness derivation reads
        // only HEAD, so Dangling is a pure function of (HEAD, path), coherent
        // under the HEAD-hex key. In the WORKING-TREE resolve path
        // (WorkTreeSource) reaching Dangling is worktree-sensitive: whether
        // resolve::stamp_freshness even delegates to stamp_missing_derivation_source
        // is gated by a LIVE worktree read (resolve.rs:725) — an untracked
        // source PRESENT in the worktree stamps FreshInWorkTree instead, and
        // deleting a source flips FreshAtHead -> Dangling/InFlight at an unmoved
        // HEAD. Hence the cache is COMMITTED-MODE-ONLY (see store.rs's
        // coherence-contract doc). classify() is correctly by-variant; the
        // committed-mode discipline is the wave-C3 decorator's responsibility.
        assert_eq!(classify(&Freshness::Dangling), Eligibility::Cacheable);
    }

    #[test]
    fn eligibility_not_cacheable_reasons_are_distinct() {
        // A worktree-sensitive refusal and the fail-closed U-26 hook are
        // different facts and must never compare equal.
        assert_ne!(
            Eligibility::NotCacheable(NotCacheableReason::WorkTreeSensitive),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
        assert_ne!(NotCacheableReason::WorkTreeSensitive, NotCacheableReason::U26Open);
    }

    #[test]
    fn classify_matches_wire_tag_naming_for_fresh_at_head() {
        // Cross-checks this module's classification against the crate's own
        // NG-1 wire-tag naming (`resolve::freshness_wire_tag`) — a
        // documentation/consistency guard, not a duplicate of the tag test
        // itself.
        assert_eq!(crate::resolve::freshness_wire_tag(&Freshness::FreshAtHead), "FreshAtHead");
        assert_eq!(classify(&Freshness::FreshAtHead), Eligibility::Cacheable);
    }

    #[test]
    fn classify_matches_wire_tag_naming_for_stale_but_audited() {
        let freshness = Freshness::StaleButAudited { as_of: commit("99990000") };
        assert_eq!(crate::resolve::freshness_wire_tag(&freshness), "StaleButAudited");
        assert_eq!(
            classify(&freshness),
            Eligibility::NotCacheable(NotCacheableReason::U26Open)
        );
    }

    #[test]
    fn classify_all_eight_variants_produce_a_result_without_panicking() {
        let samples = [
            Freshness::FreshAtHead,
            Freshness::FreshInWorkTree,
            Freshness::StaleButAudited { as_of: commit("10101010") },
            Freshness::Unversioned {
                resolved_at: "resolved-at-HEAD 20202020".to_string(),
                token: String::new(),
            },
            Freshness::InFlight,
            Freshness::Dangling,
            Freshness::SurfaceUnavailable,
            Freshness::Tombstoned { deleted_in: commit("30303030") },
        ];
        assert_eq!(samples.len(), 8);
        for freshness in &samples {
            let _ = classify(freshness);
        }
    }
}
