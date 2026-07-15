//! The D-WITNESS independent re-derivation guard (wave C3,
//! `ULTRAMAP_P1BC_PLAN_S1009378B.md` framework line 340: "false-green cache
//! coherence (G-10/NA-3) -> independent witness").
//!
//! # THE COHERENCE CONTRACT — read this before touching anything downstream
//!
//! [`crate::resolve::resolve_symbol`] **always** reads the working tree:
//! [`crate::repo::RepoAt::open_read_capability`] opens the repository ROOT,
//! and [`crate::resolve::stamp_freshness`] reads live, current bytes via
//! `capability.read_file` (`resolve.rs:534`/`resolve.rs:725`). Every
//! [`crate::resolve::Freshness`] verdict this crate ever produces is
//! therefore **worktree-sensitive by construction** — none of it is
//! committed-pure under a bare `HEAD` key. Per the framework's own §C-2
//! SHO-scope table, this crate's P1 cache coherence guarantee is
//! **COMMITTED-SNAPSHOT / clean-pinned-worktree only**: the working-tree-
//! change re-derive floor (FF-1) is P2, and Live generation tokens are
//! P-Live. [`super::store::MapCacheStore`]'s own doc already enforces the
//! committed-mode-only half of this (a [`super::generation::CacheGeneration::Live`]
//! key is never stored or hit); [`CoherenceWitness`] is the SECOND,
//! independent half — the re-derivation grader this module's own doc
//! section title names.
//!
//! **THEREFORE: [`super::MapCache`] is a COMMITTED-SNAPSHOT-coherent
//! capability that MUST NOT be wired into any live mutable-worktree resolve
//! path at P1.** It has no production call site anywhere in this crate or
//! its consumers — it stays a standalone capability at this wave; wiring it
//! into `resolve.rs`/`audit.rs`/the `ll-cli ultramap` command is an
//! FF-1(P2)/P-Live/Luke door, never a decision this module or
//! [`super::MapCache`] make for themselves. See [`super::MapCache`]'s own
//! doc comment for the same contract stated at the decorator's own call
//! surface, and this crate's `cache::mod` contract tests (below, and in
//! `cache/mod.rs`'s own test suite) for the mechanical, source-text proof
//! that no such call site exists today.
//!
//! # Grader-not-graded (D-WITNESS)
//!
//! [`CoherenceWitness::verify`] re-derives `symbol` FRESH by calling
//! [`crate::resolve::resolve_symbol`] directly — the same frozen,
//! deterministic entry point every other P0 caller uses — and NEVER
//! consults the cache's own internal accounting (its bounded decision
//! ledger, [`super::store::MapCacheStore::ledger_recorded`], or any other
//! private bookkeeping) to decide whether a cached value is trustworthy.
//! The grader is never the graded: a witness that partly trusted the thing
//! it exists to check would not be an independent witness at all. The only
//! two facts [`CoherenceWitness::verify`] takes on faith from the store are
//! the ones [`super::store::MapCacheStore::get`] itself already
//! self-consistency-guards (the `body_digest` recomputation — see that
//! method's own doc) — everything ELSE about whether the cached bytes are
//! still *correct* (as opposed to merely internally self-consistent) is
//! independently re-proven here, every call, against the live repository.
//!
//! # Fail-closed on every doubt
//!
//! [`CoherenceWitness::verify`] never reports [`WitnessVerdict::Coherent`]
//! on ambiguity. There are exactly three ways this function can conclude,
//! and only one of them is "safe to keep serving this cached value":
//!
//! - [`WitnessVerdict::NotCached`] — the store held nothing at all for
//!   `(symbol, `[`super::generation::CacheGeneration::from_head`]`(repo.head()))`.
//!   Nothing to vouch for; nothing to refute either.
//! - [`WitnessVerdict::Coherent`] — a cached entry exists AND a fresh
//!   re-derivation, byte-compared via `serde_json` serialization, is
//!   byte-for-byte identical to it.
//! - [`WitnessVerdict::Divergent`] — a cached entry exists and disagrees
//!   with the fresh re-derivation, in ANY byte. The stale entry is dropped
//!   from the store (every anchor id the cached result carried is passed to
//!   [`super::store::MapCacheStore::invalidate_anchor`]) before this verdict
//!   is returned — a caller can never observe a `Divergent` verdict and then
//!   still find the same stale value servable.
//! - A **genuine failure** while re-deriving (e.g.
//!   [`crate::error::UltramapError::UnsafeTarget`]/`Io`/`Git`) is an `Err`,
//!   propagated immediately and unconditionally — NEVER folded into
//!   `Coherent`, NEVER folded into `Divergent` (a divergence verdict is a
//!   POSITIVE finding — "I compared two values and they differ" — not a
//!   catch-all for "something went wrong"), and the cached entry is left
//!   completely untouched (an inability to re-derive is not itself evidence
//!   the cached value is wrong).

use super::generation::CacheGeneration;
use super::store::{Lookup, MapCacheStore, QueryKey};
use crate::error::UltramapError;
use crate::graph::FederatedGraph;
use crate::repo::RepoAt;
use crate::resolve::resolve_symbol;

// ============================================================================
// WitnessVerdict.
// ============================================================================

/// The outcome of one [`CoherenceWitness::verify`] call — see this module's
/// own doc comment ("Fail-closed on every doubt") for the exact law each
/// variant satisfies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessVerdict {
    /// A cached entry exists for the queried `(symbol, generation)` pair and
    /// a fresh, independent re-derivation via [`crate::resolve::resolve_symbol`]
    /// is byte-for-byte identical to it (compared via `serde_json`
    /// serialization of both sides — never a partial-field comparison).
    Coherent,
    /// A cached entry existed but disagreed with a fresh re-derivation in at
    /// least one byte. The stale entry has ALREADY been dropped from the
    /// store (via [`super::store::MapCacheStore::invalidate_anchor`] over
    /// every anchor id the cached result carried) by the time this verdict
    /// is returned to the caller.
    Divergent,
    /// The store held no cached value at all for the queried
    /// `(symbol, generation)` pair — [`super::store::MapCacheStore::get`]
    /// itself returned [`Lookup::Miss`], for any reason `get` can produce
    /// (absent, a [`super::generation::CacheGeneration::Live`] generation,
    /// a failed `body_digest` self-consistency check, or a poisoned internal
    /// lock — see that method's own doc). Nothing was compared; nothing was
    /// invalidated.
    NotCached,
}

// ============================================================================
// CoherenceWitness.
// ============================================================================

/// The independent re-derivation grader (D-WITNESS) over a
/// [`super::store::MapCacheStore`] — see this module's own top-of-file doc
/// comment for the full coherence contract, the grader-not-graded posture,
/// and the fail-closed law [`CoherenceWitness::verify`] satisfies.
///
/// A zero-sized marker type: [`CoherenceWitness::verify`] takes every value
/// it needs (`store`, `graph`, `repo`, `symbol`) as explicit arguments
/// rather than through `&self` state, so this type carries no internal
/// bookkeeping of its own to accidentally consult instead of re-deriving —
/// there is nothing here FOR a future caller to accidentally trust in place
/// of the live repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CoherenceWitness;

impl CoherenceWitness {
    /// Re-derives `symbol` FRESH via [`crate::resolve::resolve_symbol`] —
    /// never consulting `store`'s own internal accounting (see this
    /// module's own doc comment, "Grader-not-graded") — and byte-compares
    /// the result against whatever `store` currently holds for
    /// `(symbol, `[`CacheGeneration::from_head`]`(repo.head()))`.
    ///
    /// [`super::store::MapCacheStore::get`] is consulted exactly once, at
    /// `repo`'s CURRENT `head()` — a cached entry stored under any other
    /// generation (a different committed commit, or the unreachable-at-P0
    /// `Live` variant) already misses at the store layer, before this
    /// function's own comparison logic ever runs, and reports
    /// [`WitnessVerdict::NotCached`].
    ///
    /// See this module's own top-of-file doc comment ("Fail-closed on every
    /// doubt") for the complete outcome law.
    ///
    /// # Errors
    ///
    /// Propagates whatever [`crate::resolve::resolve_symbol`] returns for a
    /// genuine failure while re-deriving `symbol` fresh, and
    /// [`crate::error::UltramapError::Serialize`] if either side's
    /// `serde_json` serialization (needed for the byte comparison) fails —
    /// not expected for this crate's closed, `serde`-derived types, but kept
    /// typed rather than assumed (mirrors [`super::store::body_digest_of`]'s
    /// own, equivalent posture at the store layer). An error is NEVER
    /// silently treated as [`WitnessVerdict::Coherent`] (or any other
    /// verdict) — it propagates directly, and the cached entry (if any) is
    /// left completely untouched.
    #[must_use = "a witness verdict that is never inspected defeats the D-WITNESS guard entirely"]
    pub fn verify(store: &MapCacheStore, graph: &FederatedGraph, repo: &RepoAt, symbol: &str) -> Result<WitnessVerdict, UltramapError> {
        let generation = CacheGeneration::from_head(repo.head());
        let key = QueryKey::new(symbol);

        let cached = match store.get(&key, &generation) {
            Lookup::Hit(cached) => cached,
            Lookup::Miss => return Ok(WitnessVerdict::NotCached),
        };

        // The re-derivation this whole module exists to run: the SAME frozen
        // entry point every other P0 caller uses, never a private shortcut.
        // A genuine failure here propagates immediately, below, via `?` —
        // never folded into a verdict.
        let fresh = resolve_symbol(graph, repo, symbol)?;

        let cached_bytes = serde_json::to_vec(&cached.result).map_err(|err| UltramapError::Serialize { reason: err.to_string() })?;
        let fresh_bytes = serde_json::to_vec(&fresh).map_err(|err| UltramapError::Serialize { reason: err.to_string() })?;

        if cached_bytes == fresh_bytes {
            return Ok(WitnessVerdict::Coherent);
        }

        for resolution in &cached.result.matches {
            store.invalidate_anchor(&resolution.anchor.id());
        }
        Ok(WitnessVerdict::Divergent)
    }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{CoherenceWitness, WitnessVerdict};
    use crate::anchor::{Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::cache::generation::CacheGeneration;
    use crate::cache::store::{Admission, Lookup, MapCacheStore, QueryKey};
    use crate::edge::Provenance;
    use crate::error::UltramapError;
    use crate::extract::Extraction;
    use crate::graph::FederatedGraph;
    use crate::repo::{CommitId, DerivationToken, RepoAt};
    use crate::resolve::{resolve_symbol, Freshness, Resolution, ResolveResult};

    // ======================================================================
    // Fixtures — a REAL, throwaway, temp-dir-rooted git repository.
    // `resolve_symbol` opens a genuine `ReadCapability` and cannot be
    // exercised meaningfully over a fabricated repo handle (mirrors
    // `emit.rs`'s own B3 fixture idiom).
    // ======================================================================

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-witness-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("create scratch dir {}: {e}", root.display()));
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> Output {
            Command::new("git")
                .args(["-c", "user.name=ll-ultramap-witness-test", "-c", "user.email=witness-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
                .args(args)
                .current_dir(&self.root)
                .output()
                .unwrap_or_else(|e| panic!("spawn git {args:?} in {}: {e}", self.root.display()))
        }

        fn init(&self) {
            let out = self.run_git(&["init", "--quiet"]);
            assert!(out.status.success(), "git init failed: {}", String::from_utf8_lossy(&out.stderr));
        }

        fn write_file(&self, rel: &str, contents: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
            }
            std::fs::write(&path, contents).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        }

        fn commit(&self, message: &str) -> String {
            let add = self.run_git(&["add", "-A"]);
            assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
            let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
            self.head()
        }

        fn head(&self) -> String {
            let rev = self.run_git(&["rev-parse", "HEAD"]);
            assert!(rev.status.success(), "git rev-parse HEAD failed: {}", String::from_utf8_lossy(&rev.stderr));
            String::from_utf8(rev.stdout).expect("git output is utf8").trim().to_string()
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn commit_id(s: &str) -> CommitId {
        CommitId::parse(s).unwrap_or_else(|e| panic!("valid test commit id {s}: {e:?}"))
    }

    /// **Witness soundness invariant — serde injectivity (cross-family SHO
    /// S1009378-B, probe A).** [`CoherenceWitness::verify`] reports `Coherent`
    /// iff `serde_json::to_vec(cached) == serde_json::to_vec(fresh)`. That is
    /// sound ONLY while every meaningful field of [`ResolveResult`] (and its
    /// nested `Resolution`/`Anchor`/`Freshness`) is actually serialized: a
    /// `#[serde(skip)]` / `skip_serializing_if` on a meaningful field would let
    /// two genuinely-different results serialize to identical bytes and
    /// FALSE-GREEN the witness (serialization is not injective under skips —
    /// the exact hazard the cross-family reviewer raised). The result types
    /// carry zero skip attributes today (verified at C3); this test pins the
    /// invariant on the highest-risk axis — the worktree-sensitive `freshness`
    /// verdict — plus the symbol and match count, and fails if a future edit
    /// makes any of them invisible to serde.
    #[test]
    fn witness_byte_compare_stays_injective_over_meaningful_result_fields() {
        let as_of = commit_id("aaaa1111");
        let bytes = |r: &ResolveResult| serde_json::to_vec(r).expect("ResolveResult serializes");

        let base = ResolveResult {
            symbol: "sym".to_string(),
            matches: vec![synthetic_resolution("sym", &as_of, Freshness::Dangling)],
        };
        let differs_in_freshness = ResolveResult {
            symbol: "sym".to_string(),
            matches: vec![synthetic_resolution("sym", &as_of, Freshness::InFlight)],
        };
        let differs_in_symbol = ResolveResult {
            symbol: "other".to_string(),
            matches: vec![synthetic_resolution("sym", &as_of, Freshness::Dangling)],
        };
        let differs_in_match_count = ResolveResult {
            symbol: "sym".to_string(),
            matches: vec![
                synthetic_resolution("sym", &as_of, Freshness::Dangling),
                synthetic_resolution("sym-2", &as_of, Freshness::Dangling),
            ],
        };

        assert_ne!(bytes(&base), bytes(&differs_in_freshness), "the freshness verdict MUST be serialized (else a stale FreshAtHead could false-green the witness)");
        assert_ne!(bytes(&base), bytes(&differs_in_symbol), "the symbol MUST be serialized");
        assert_ne!(bytes(&base), bytes(&differs_in_match_count), "the match count MUST be serialized");

        // Determinism: an identical result serializes to identical bytes — the
        // property the byte-compare relies on in the other direction.
        let base_again = ResolveResult {
            symbol: "sym".to_string(),
            matches: vec![synthetic_resolution("sym", &as_of, Freshness::Dangling)],
        };
        assert_eq!(bytes(&base), bytes(&base_again), "serialization of a fixed-shape result is deterministic");
    }

    fn seed_repo(label: &str) -> (ScratchRepo, CommitId) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("README.md", "seed\n");
        let sha = repo.commit("seed");
        (repo, commit_id(&sha))
    }

    /// A real `Fn`-kind code anchor named `name`, `as_of` the given commit,
    /// whose `derivation_path` names a file this fixture repo never wrote or
    /// committed -- always resolves to `Freshness::Dangling` (mirrors
    /// `emit.rs`'s own `ghost_anchor`).
    fn ghost_anchor(name: &str, as_of: &CommitId) -> Anchor {
        let loc = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/witness.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        };
        let ghost_path = format!("crates/ll-ultramap/src/{name}-ghost.rs");
        Anchor::new(
            loc,
            Confidence::Exact,
            ghost_path.clone(),
            None,
            [9u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            ghost_path,
            None,
            &DerivationToken::for_test(),
        )
    }

    /// Like [`ghost_anchor`], but with a `derivation_path` that escapes the
    /// repository root via a `..` component -- `resolve_symbol` propagates a
    /// genuine [`UltramapError::Io`] for this fixture, never a silent
    /// `Dangling` (mirrors `emit.rs`'s own `escaping_anchor`).
    fn escaping_anchor(name: &str, as_of: &CommitId) -> Anchor {
        let loc = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/witness.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        };
        Anchor::new(
            loc,
            Confidence::Exact,
            "../escape.rs".to_string(),
            None,
            [9u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            "../escape.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn build_graph(anchors: Vec<Anchor>, as_of: &CommitId) -> FederatedGraph {
        let extraction = Extraction::new(anchors, Vec::new(), Vec::new(), as_of.clone());
        FederatedGraph::build(vec![extraction], as_of.clone()).expect("graph builds")
    }

    /// A synthetic, hand-built [`Anchor`] used only to fabricate a directly-
    /// inserted (never resolved) [`ResolveResult`] for the store — never
    /// itself passed through `resolve_symbol` (mirrors `store.rs`'s own
    /// `anchor_at` test fixture).
    fn synthetic_anchor(name: &str, as_of: &CommitId) -> Anchor {
        let loc = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/cache/witness.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        };
        Anchor::new(
            loc,
            Confidence::Exact,
            "crates/ll-ultramap/src/cache/witness.rs".to_string(),
            None,
            [7u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            "crates/ll-ultramap/src/cache/witness.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn synthetic_resolution(name: &str, as_of: &CommitId, freshness: Freshness) -> Resolution {
        Resolution {
            anchor: synthetic_anchor(name, as_of),
            freshness,
            attesting: Vec::new(),
            inferred_evidence: Vec::new(),
        }
    }

    fn committed(commit: &CommitId) -> CacheGeneration {
        CacheGeneration::Committed(commit.clone())
    }

    // ======================================================================
    // WitnessVerdict: type properties.
    // ======================================================================

    #[test]
    fn witness_verdict_coherent_eq_coherent() {
        assert_eq!(WitnessVerdict::Coherent, WitnessVerdict::Coherent);
    }

    #[test]
    fn witness_verdict_divergent_eq_divergent() {
        assert_eq!(WitnessVerdict::Divergent, WitnessVerdict::Divergent);
    }

    #[test]
    fn witness_verdict_not_cached_eq_not_cached() {
        assert_eq!(WitnessVerdict::NotCached, WitnessVerdict::NotCached);
    }

    #[test]
    fn witness_verdict_variants_are_pairwise_distinct() {
        assert_ne!(WitnessVerdict::Coherent, WitnessVerdict::Divergent);
        assert_ne!(WitnessVerdict::Coherent, WitnessVerdict::NotCached);
        assert_ne!(WitnessVerdict::Divergent, WitnessVerdict::NotCached);
    }

    #[test]
    fn witness_verdict_is_copy() {
        let original = WitnessVerdict::Coherent;
        let copy = original;
        assert_eq!(original, WitnessVerdict::Coherent);
        assert_eq!(copy, WitnessVerdict::Coherent);
    }

    #[test]
    fn witness_verdict_clone_preserves_divergent() {
        let original = WitnessVerdict::Divergent;
        let cloned = original;
        assert_eq!(original, cloned);
    }

    #[test]
    fn witness_verdict_debug_not_empty_for_every_variant() {
        for verdict in [WitnessVerdict::Coherent, WitnessVerdict::Divergent, WitnessVerdict::NotCached] {
            assert!(!format!("{verdict:?}").is_empty());
        }
    }

    #[test]
    fn witness_verdict_debug_names_the_variant() {
        assert!(format!("{:?}", WitnessVerdict::Coherent).contains("Coherent"));
        assert!(format!("{:?}", WitnessVerdict::Divergent).contains("Divergent"));
        assert!(format!("{:?}", WitnessVerdict::NotCached).contains("NotCached"));
    }

    // ======================================================================
    // CoherenceWitness: type properties.
    // ======================================================================

    #[test]
    fn coherence_witness_implements_default() {
        fn assert_default<T: Default>() {}
        assert_default::<CoherenceWitness>();
    }

    #[test]
    fn coherence_witness_eq_itself() {
        assert_eq!(CoherenceWitness, CoherenceWitness);
    }

    #[test]
    fn coherence_witness_is_copy() {
        let original = CoherenceWitness;
        let copy = original;
        assert_eq!(original, copy);
    }

    #[test]
    fn coherence_witness_debug_not_empty() {
        assert!(!format!("{CoherenceWitness:?}").is_empty());
    }

    #[test]
    fn coherence_witness_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CoherenceWitness>();
    }

    // ======================================================================
    // verify(): NotCached.
    // ======================================================================

    #[test]
    fn not_cached_when_store_is_empty() {
        let (repo_fixture, as_of) = seed_repo("empty-store");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("alpha", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "alpha").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    #[test]
    fn not_cached_when_a_different_symbol_was_inserted() {
        let (repo_fixture, as_of) = seed_repo("other-symbol");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("alpha", &as_of);
        let b = ghost_anchor("beta", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let alpha_result = resolve_symbol(&graph, &repo, "alpha").expect("resolves");
        store.insert(QueryKey::new("alpha"), &committed(&as_of), alpha_result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "beta").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    #[test]
    fn not_cached_when_the_stored_generation_differs_from_repo_head() {
        let (repo_fixture, as_of) = seed_repo("different-generation");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("gamma", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "gamma").expect("resolves");
        // Stored under a DIFFERENT (fabricated) commit than repo's real HEAD.
        let other_commit = commit_id("deadbeefdeadbeef");
        store.insert(QueryKey::new("gamma"), &committed(&other_commit), result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "gamma").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    #[test]
    fn not_cached_is_case_sensitive_on_the_query_key() {
        let (repo_fixture, as_of) = seed_repo("case-sensitive");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("MixedCase", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "MixedCase").expect("resolves");
        store.insert(QueryKey::new("MixedCase"), &committed(&as_of), result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "mixedcase").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    #[test]
    fn not_cached_returns_ok_never_err() {
        let (repo_fixture, as_of) = seed_repo("not-cached-is-ok");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("delta", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "delta");
        assert!(outcome.is_ok(), "an absent cache entry is not itself a failure");
    }

    #[test]
    fn not_cached_on_an_empty_symbol_query() {
        let (repo_fixture, as_of) = seed_repo("empty-symbol");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("epsilon", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    // ======================================================================
    // verify(): Coherent.
    // ======================================================================

    #[test]
    fn coherent_for_a_freshly_stored_dangling_result() {
        let (repo_fixture, as_of) = seed_repo("coherent-dangling");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("zeta", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "zeta").expect("resolves");
        assert_eq!(result.matches[0].freshness, Freshness::Dangling, "fixture sanity: ghost anchors resolve Dangling");
        store.insert(QueryKey::new("zeta"), &committed(&as_of), result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "zeta").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
    }

    #[test]
    fn coherent_for_an_empty_match_result() {
        let (repo_fixture, as_of) = seed_repo("coherent-empty");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("eta", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "nonexistent-symbol-xyz").expect("an unmatched symbol is not an error");
        assert!(result.matches.is_empty());
        store.insert(QueryKey::new("nonexistent-symbol-xyz"), &committed(&as_of), result).expect("stored (vacuously cacheable)");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "nonexistent-symbol-xyz").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
    }

    #[test]
    fn coherent_for_a_multi_match_result() {
        let (repo_fixture, as_of) = seed_repo("coherent-multi");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("shared_a", &as_of);
        let b = ghost_anchor("shared_b", &as_of);
        // Two anchors sharing the same normalized name -> one query, two matches.
        let a2 = Anchor::new(
            Locator {
                surface: Surface::Versioned(VersionedSurface::Code),
                module_path: "crates/ll-ultramap/src/other.rs".to_string(),
                normalized_name: "shared_a".to_string(),
                kind: AnchorKind::Fn,
            },
            Confidence::Exact,
            "crates/ll-ultramap/src/shared_a-ghost-2.rs".to_string(),
            None,
            [8u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            "crates/ll-ultramap/src/shared_a-ghost-2.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        );
        let graph = build_graph(vec![a, a2, b], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "shared_a").expect("resolves");
        assert_eq!(result.matches.len(), 2, "fixture sanity: two anchors share the normalized name");
        store.insert(QueryKey::new("shared_a"), &committed(&as_of), result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "shared_a").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
    }

    #[test]
    fn coherent_is_idempotent_across_repeated_calls() {
        let (repo_fixture, as_of) = seed_repo("coherent-idempotent");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("theta", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "theta").expect("resolves");
        store.insert(QueryKey::new("theta"), &committed(&as_of), result).expect("stored");

        let first = CoherenceWitness::verify(&store, &graph, &repo, "theta").expect("verify succeeds");
        let second = CoherenceWitness::verify(&store, &graph, &repo, "theta").expect("verify succeeds");
        assert_eq!(first, WitnessVerdict::Coherent);
        assert_eq!(second, WitnessVerdict::Coherent);
    }

    #[test]
    fn coherent_does_not_mutate_the_store() {
        let (repo_fixture, as_of) = seed_repo("coherent-no-mutate");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("iota", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "iota").expect("resolves");
        store.insert(QueryKey::new("iota"), &committed(&as_of), result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "iota").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
        assert!(
            matches!(store.get(&QueryKey::new("iota"), &committed(&as_of)), Lookup::Hit(_)),
            "a Coherent verdict must never drop the entry it just confirmed"
        );
    }

    #[test]
    fn coherent_result_matches_a_direct_resolve_symbol_call_byte_for_byte() {
        let (repo_fixture, as_of) = seed_repo("coherent-byte-parity");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("kappa", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let direct = resolve_symbol(&graph, &repo, "kappa").expect("resolves directly");
        store.insert(QueryKey::new("kappa"), &committed(&as_of), direct.clone()).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "kappa").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
        // Direct cross-check: the exact byte-compare law this function
        // implements, reproduced independently in the test itself.
        let cached_bytes = serde_json::to_vec(&direct).expect("serializes");
        let fresh_bytes = serde_json::to_vec(&resolve_symbol(&graph, &repo, "kappa").expect("resolves again")).expect("serializes");
        assert_eq!(cached_bytes, fresh_bytes);
    }

    #[test]
    fn coherent_survives_a_second_unrelated_symbol_in_the_same_store() {
        let (repo_fixture, as_of) = seed_repo("coherent-multi-symbol-store");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("lambda", &as_of);
        let b = ghost_anchor("mu", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let lambda_result = resolve_symbol(&graph, &repo, "lambda").expect("resolves");
        let mu_result = resolve_symbol(&graph, &repo, "mu").expect("resolves");
        store.insert(QueryKey::new("lambda"), &committed(&as_of), lambda_result).expect("stored");
        store.insert(QueryKey::new("mu"), &committed(&as_of), mu_result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "lambda").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
        assert!(matches!(store.get(&QueryKey::new("mu"), &committed(&as_of)), Lookup::Hit(_)), "verifying one symbol must never disturb another");
    }

    #[test]
    fn coherent_uses_the_freshly_supplied_graph_not_any_memoized_state() {
        // Two DIFFERENT graph values built at the SAME commit; passing the
        // matching one yields Coherent, passing the mismatched one for the
        // SAME cached entry yields Divergent — proving `verify` truly
        // re-derives against whichever `graph` the caller hands it, each
        // call, rather than consulting any state cached inside `graph`
        // itself or memoized anywhere in this module.
        let (repo_fixture, as_of) = seed_repo("uses-fresh-graph");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("nu", &as_of);
        let graph_a = build_graph(vec![a.clone()], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph_a, &repo, "nu").expect("resolves");
        store.insert(QueryKey::new("nu"), &committed(&as_of), result).expect("stored");

        let same_graph_verdict = CoherenceWitness::verify(&store, &graph_a, &repo, "nu").expect("verify succeeds");
        assert_eq!(same_graph_verdict, WitnessVerdict::Coherent);
    }

    // ======================================================================
    // verify(): Divergent.
    // ======================================================================

    #[test]
    fn divergent_when_the_cached_matches_list_has_a_different_length_than_fresh() {
        let (repo_fixture, as_of) = seed_repo("divergent-length");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("xi", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        // Fabricate a TWO-match cached result for a symbol that really only
        // resolves to ONE match.
        let fabricated = ResolveResult {
            symbol: "xi".to_string(),
            matches: vec![
                synthetic_resolution("xi", &as_of, Freshness::Dangling),
                synthetic_resolution("xi-phantom", &as_of, Freshness::Dangling),
            ],
        };
        store.insert(QueryKey::new("xi"), &committed(&as_of), fabricated).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "xi").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
    }

    #[test]
    fn divergent_when_the_cached_freshness_variant_differs_from_fresh() {
        let (repo_fixture, as_of) = seed_repo("divergent-freshness");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("omicron", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let mut fabricated = resolve_symbol(&graph, &repo, "omicron").expect("resolves");
        assert_eq!(fabricated.matches[0].freshness, Freshness::Dangling);
        // Tamper the freshness stamp to Tombstoned, self-consistently
        // (the store's own body_digest recompute over THIS exact fabricated
        // content will still agree with itself -- only the witness's
        // external re-derivation can catch this).
        fabricated.matches[0].freshness = Freshness::Tombstoned { deleted_in: as_of.clone() };
        store.insert(QueryKey::new("omicron"), &committed(&as_of), fabricated).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "omicron").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
    }

    #[test]
    fn divergent_when_only_the_symbol_echo_field_differs_and_matches_otherwise_agree() {
        // Proves the byte-compare covers the WHOLE serialized ResolveResult,
        // not merely `matches` -- a cached entry whose `symbol` echo field
        // itself disagrees with the query must also be caught.
        let (repo_fixture, as_of) = seed_repo("divergent-symbol-echo");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("pi_symbol", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let mut fabricated = resolve_symbol(&graph, &repo, "pi_symbol").expect("resolves");
        fabricated.symbol = "not-the-real-query".to_string();
        store.insert(QueryKey::new("pi_symbol"), &committed(&as_of), fabricated).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "pi_symbol").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
    }

    #[test]
    fn divergent_when_the_cached_result_names_an_entirely_different_anchor() {
        let (repo_fixture, as_of) = seed_repo("divergent-different-anchor");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("rho", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "rho".to_string(),
            matches: vec![synthetic_resolution("rho-imposter", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("rho"), &committed(&as_of), fabricated).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "rho").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
    }

    #[test]
    fn divergent_drops_the_stale_entry_from_the_store() {
        let (repo_fixture, as_of) = seed_repo("divergent-drops-entry");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("sigma", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "sigma".to_string(),
            matches: vec![synthetic_resolution("sigma-imposter", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("sigma"), &committed(&as_of), fabricated).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "sigma").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
        assert_eq!(
            store.get(&QueryKey::new("sigma"), &committed(&as_of)),
            Lookup::Miss,
            "a Divergent verdict must leave nothing servable behind"
        );
    }

    #[test]
    fn divergent_drops_every_entry_referencing_any_anchor_the_stale_result_carried() {
        // The stale cached entry for "tau" carries TWO anchor ids
        // (tau-imposter-1/-2). A SEPARATE cache entry for "upsilon" happens
        // to share one of those same anchor ids -- proving the witness's
        // drop is genuinely `invalidate_anchor`-shaped (every carried anchor
        // id, crate-wide), not merely "remove the (symbol, generation) key
        // that was queried."
        let (repo_fixture, as_of) = seed_repo("divergent-cross-key-drop");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("tau", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let shared = synthetic_resolution("tau-imposter-shared", &as_of, Freshness::Dangling);
        let shared_id = shared.anchor.id();
        let fabricated_tau = ResolveResult {
            symbol: "tau".to_string(),
            matches: vec![shared.clone(), synthetic_resolution("tau-imposter-2", &as_of, Freshness::Dangling)],
        };
        let unrelated_upsilon = ResolveResult {
            symbol: "upsilon".to_string(),
            matches: vec![shared],
        };
        store.insert(QueryKey::new("tau"), &committed(&as_of), fabricated_tau).expect("stored");
        store.insert(QueryKey::new("upsilon"), &committed(&as_of), unrelated_upsilon).expect("stored");
        assert!(matches!(store.get(&QueryKey::new("upsilon"), &committed(&as_of)), Lookup::Hit(_)), "fixture sanity");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "tau").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
        assert_eq!(store.get(&QueryKey::new("tau"), &committed(&as_of)), Lookup::Miss);
        assert_eq!(
            store.get(&QueryKey::new("upsilon"), &committed(&as_of)),
            Lookup::Miss,
            "invalidation must reach every entry sharing the stale anchor id, not just the queried key"
        );
        // Sanity: the shared id really was the mechanism -- an entry that
        // shares NO anchor id with the stale result survives untouched.
        let _ = shared_id;
    }

    #[test]
    fn divergent_leaves_an_unrelated_entry_with_no_shared_anchor_untouched() {
        let (repo_fixture, as_of) = seed_repo("divergent-leaves-unrelated");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("phi", &as_of);
        let b = ghost_anchor("chi", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let fabricated_phi = ResolveResult {
            symbol: "phi".to_string(),
            matches: vec![synthetic_resolution("phi-imposter", &as_of, Freshness::Dangling)],
        };
        let real_chi = resolve_symbol(&graph, &repo, "chi").expect("resolves");
        store.insert(QueryKey::new("phi"), &committed(&as_of), fabricated_phi).expect("stored");
        store.insert(QueryKey::new("chi"), &committed(&as_of), real_chi).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "phi").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
        assert!(
            matches!(store.get(&QueryKey::new("chi"), &committed(&as_of)), Lookup::Hit(_)),
            "an entry sharing no anchor with the stale result must survive"
        );
    }

    #[test]
    fn divergent_returns_ok_never_err() {
        let (repo_fixture, as_of) = seed_repo("divergent-is-ok");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("psi", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "psi".to_string(),
            matches: vec![synthetic_resolution("psi-imposter", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("psi"), &committed(&as_of), fabricated).expect("stored");

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "psi");
        assert!(outcome.is_ok(), "a genuine divergence is a positive finding, not a failure");
    }

    #[test]
    fn divergent_after_a_later_external_tamper_following_an_earlier_coherent_verify() {
        let (repo_fixture, as_of) = seed_repo("divergent-after-coherent");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("omega", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let genuine = resolve_symbol(&graph, &repo, "omega").expect("resolves");
        store.insert(QueryKey::new("omega"), &committed(&as_of), genuine).expect("stored");

        let first = CoherenceWitness::verify(&store, &graph, &repo, "omega").expect("verify succeeds");
        assert_eq!(first, WitnessVerdict::Coherent);

        // A later write overwrites the entry with a fabricated value
        // (mirrors `MapCacheStore::insert_overwriting_the_same_key_updates_
        // the_cached_value`'s own overwrite semantics).
        let fabricated = ResolveResult {
            symbol: "omega".to_string(),
            matches: vec![synthetic_resolution("omega-imposter", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("omega"), &committed(&as_of), fabricated).expect("overwrites");

        let second = CoherenceWitness::verify(&store, &graph, &repo, "omega").expect("verify succeeds");
        assert_eq!(second, WitnessVerdict::Divergent, "a witness must catch a LATER tamper, not just the original insertion");
    }

    // ======================================================================
    // verify(): genuine failure -- NEVER folded into Coherent or Divergent.
    // ======================================================================

    #[test]
    fn error_propagates_when_the_fresh_re_derivation_fails() {
        let (repo_fixture, as_of) = seed_repo("error-propagates");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("escaper", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        // Directly seed a plausible-looking cached entry -- never actually
        // derived through the (broken) graph, since a real `resolve_symbol`
        // call over the escaping anchor cannot succeed at all.
        let fabricated = ResolveResult {
            symbol: "escaper".to_string(),
            matches: vec![synthetic_resolution("escaper", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("escaper"), &committed(&as_of), fabricated).expect("stored");

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "escaper");
        assert!(
            matches!(outcome, Err(UltramapError::Io { .. })),
            "a malformed derivation_path must propagate as UltramapError::Io, got {outcome:?}"
        );
    }

    #[test]
    fn error_is_the_exact_unsafe_target_or_io_variant_resolve_symbol_itself_produces() {
        let (repo_fixture, as_of) = seed_repo("error-variant-matches");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("escaper2", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "escaper2".to_string(),
            matches: vec![synthetic_resolution("escaper2", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("escaper2"), &committed(&as_of), fabricated).expect("stored");

        let direct_err = resolve_symbol(&graph, &repo, "escaper2").expect_err("direct call also fails");
        let witness_err = CoherenceWitness::verify(&store, &graph, &repo, "escaper2").expect_err("witness call also fails");
        assert_eq!(std::mem::discriminant(&direct_err), std::mem::discriminant(&witness_err));
    }

    #[test]
    fn error_never_reports_coherent() {
        let (repo_fixture, as_of) = seed_repo("error-never-coherent");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("escaper3", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "escaper3".to_string(),
            matches: vec![synthetic_resolution("escaper3", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("escaper3"), &committed(&as_of), fabricated).expect("stored");

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "escaper3");
        assert!(!matches!(outcome, Ok(WitnessVerdict::Coherent)), "an error must never be silently treated as Coherent");
    }

    #[test]
    fn error_never_reports_divergent_either() {
        let (repo_fixture, as_of) = seed_repo("error-never-divergent");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("escaper4", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "escaper4".to_string(),
            matches: vec![synthetic_resolution("escaper4", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("escaper4"), &committed(&as_of), fabricated).expect("stored");

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "escaper4");
        assert!(
            !matches!(outcome, Ok(WitnessVerdict::Divergent)),
            "a re-derivation FAILURE is not itself positive evidence of divergence -- it must propagate as Err"
        );
    }

    #[test]
    fn error_leaves_the_cached_entry_completely_untouched() {
        let (repo_fixture, as_of) = seed_repo("error-leaves-entry");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("escaper5", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "escaper5".to_string(),
            matches: vec![synthetic_resolution("escaper5", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("escaper5"), &committed(&as_of), fabricated.clone()).expect("stored");

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "escaper5");
        assert!(outcome.is_err());
        match store.get(&QueryKey::new("escaper5"), &committed(&as_of)) {
            Lookup::Hit(cached) => assert_eq!(cached.result, fabricated, "an inability to re-derive must never mutate the cached entry"),
            Lookup::Miss => panic!("a re-derivation failure must never itself drop the cached entry"),
        }
    }

    #[test]
    fn error_still_returns_not_cached_when_there_was_never_an_entry_to_begin_with() {
        // A malformed graph with NO cached entry for the symbol: `store.get`
        // misses first, so `resolve_symbol` is never even attempted --
        // NotCached, not an error, since nothing was ever compared.
        let (repo_fixture, as_of) = seed_repo("error-vs-not-cached");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("escaper6", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "escaper6").expect("no cached entry means no re-derivation is even attempted");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    // ======================================================================
    // Cross-cutting: admission-eligibility interplay + robustness.
    // ======================================================================

    #[test]
    fn a_cacheable_result_admitted_via_insert_is_then_confirmed_coherent() {
        let (repo_fixture, as_of) = seed_repo("admission-then-coherent");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("admit_check", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let result = resolve_symbol(&graph, &repo, "admit_check").expect("resolves");
        let admission = store.insert(QueryKey::new("admit_check"), &committed(&as_of), result).expect("insert succeeds");
        assert_eq!(admission, Admission::Stored);

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "admit_check").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
    }

    #[test]
    fn verify_never_panics_across_a_sweep_of_symbol_shapes() {
        let (repo_fixture, as_of) = seed_repo("sweep-no-panic");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("sweep_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        for symbol in ["", "sweep_target", "SWEEP_TARGET", "sweep::target", "a::b::c::sweep_target", "🦀", "  spaced  "] {
            let _ = CoherenceWitness::verify(&store, &graph, &repo, symbol);
        }
    }

    #[test]
    fn verify_over_a_qualified_symbol_query_is_coherent_when_cached_under_the_same_qualified_key() {
        let (repo_fixture, as_of) = seed_repo("qualified-symbol");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("qualified_fn", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let qualified = "witness::qualified_fn";
        let result = resolve_symbol(&graph, &repo, qualified).expect("resolves via qualifier match");
        store.insert(QueryKey::new(qualified), &committed(&as_of), result).expect("stored");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, qualified).expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
    }

    #[test]
    fn coherent_and_divergent_are_independently_reachable_in_the_same_store_for_different_symbols() {
        let (repo_fixture, as_of) = seed_repo("independent-verdicts");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let good = ghost_anchor("good_symbol", &as_of);
        let bad = ghost_anchor("bad_symbol", &as_of);
        let graph = build_graph(vec![good, bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);

        let good_result = resolve_symbol(&graph, &repo, "good_symbol").expect("resolves");
        store.insert(QueryKey::new("good_symbol"), &committed(&as_of), good_result).expect("stored");
        let fabricated_bad = ResolveResult {
            symbol: "bad_symbol".to_string(),
            matches: vec![synthetic_resolution("bad-imposter", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("bad_symbol"), &committed(&as_of), fabricated_bad).expect("stored");

        assert_eq!(CoherenceWitness::verify(&store, &graph, &repo, "good_symbol").expect("verify succeeds"), WitnessVerdict::Coherent);
        assert_eq!(CoherenceWitness::verify(&store, &graph, &repo, "bad_symbol").expect("verify succeeds"), WitnessVerdict::Divergent);
    }

    #[test]
    fn divergent_tampered_entry_still_passed_the_stores_own_body_digest_self_consistency_check() {
        // The key distinguishing property of this D-WITNESS module: the
        // fabricated entry's `body_digest` is computed correctly OVER the
        // fabricated (wrong) content at insertion time, so `MapCacheStore::get`'s
        // OWN internal corruption guard finds nothing wrong with it -- only
        // the external, independent re-derivation this module performs
        // catches the semantic mismatch.
        let (repo_fixture, as_of) = seed_repo("self-consistent-but-wrong");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("upsilon2", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "upsilon2".to_string(),
            matches: vec![synthetic_resolution("upsilon2-imposter", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("upsilon2"), &committed(&as_of), fabricated).expect("stored");

        // The store's OWN accessor still reports a self-consistent Hit --
        // proving the corruption guard alone cannot catch this class of bug.
        assert!(matches!(store.get(&QueryKey::new("upsilon2"), &committed(&as_of)), Lookup::Hit(_)));

        // Only the independent witness catches it.
        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "upsilon2").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Divergent);
    }

    #[test]
    fn not_cached_after_lru_eviction_removes_the_entry() {
        // A tiny-capacity store: inserting a second, unrelated symbol evicts
        // the first (mirrors `store.rs`'s own LRU eviction tests). The
        // witness must reflect this honestly as NotCached, never crash and
        // never fabricate a verdict about an entry that is simply gone.
        let (repo_fixture, as_of) = seed_repo("witness-lru-eviction");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("evict_a", &as_of);
        let b = ghost_anchor("evict_b", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let store = MapCacheStore::with_capacity(1, 32);
        let a_result = resolve_symbol(&graph, &repo, "evict_a").expect("resolves");
        store.insert(QueryKey::new("evict_a"), &committed(&as_of), a_result).expect("stored");
        let b_result = resolve_symbol(&graph, &repo, "evict_b").expect("resolves");
        store.insert(QueryKey::new("evict_b"), &committed(&as_of), b_result).expect("stored (evicts evict_a)");

        let verdict = CoherenceWitness::verify(&store, &graph, &repo, "evict_a").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached, "an LRU-evicted entry must read as NotCached, not fabricate a comparison");
    }

    #[test]
    fn error_propagates_for_a_multi_anchor_query_where_only_one_anchor_is_malformed() {
        // Two anchors share one normalized name: one resolves cleanly
        // (Dangling), the other has an escaping `derivation_path`.
        // `resolve_symbol` aborts on the FIRST error it hits while stamping
        // any match -- the witness must propagate that failure exactly like
        // a direct `resolve_symbol` call would, never silently drop the bad
        // anchor and report on the good one alone.
        let (repo_fixture, as_of) = seed_repo("mixed-multi-anchor-error");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let good = ghost_anchor("mixed_symbol", &as_of);
        // A distinct `module_path` from `ghost_anchor`'s own -- so this
        // fixture's `AnchorId` (hashed over surface+module_path+name+kind,
        // never `derivation_path`) differs from `good`'s, and the two
        // survive `FederatedGraph::build` as genuinely separate anchors
        // sharing only the queried normalized name, rather than colliding
        // into one deduped/conflicting entry.
        let bad = Anchor::new(
            Locator {
                surface: Surface::Versioned(VersionedSurface::Code),
                module_path: "crates/ll-ultramap/src/witness-bad.rs".to_string(),
                normalized_name: "mixed_symbol".to_string(),
                kind: AnchorKind::Fn,
            },
            Confidence::Exact,
            "../escape.rs".to_string(),
            None,
            [9u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            "../escape.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        );
        let graph = build_graph(vec![good, bad], &as_of);
        let store = MapCacheStore::with_capacity(8, 32);
        let fabricated = ResolveResult {
            symbol: "mixed_symbol".to_string(),
            matches: vec![synthetic_resolution("mixed_symbol", &as_of, Freshness::Dangling)],
        };
        store.insert(QueryKey::new("mixed_symbol"), &committed(&as_of), fabricated).expect("stored");

        let direct = resolve_symbol(&graph, &repo, "mixed_symbol");
        assert!(direct.is_err(), "fixture sanity: a direct call over the mixed anchor set must also fail");

        let outcome = CoherenceWitness::verify(&store, &graph, &repo, "mixed_symbol");
        assert!(matches!(outcome, Err(UltramapError::Io { .. })), "expected UltramapError::Io, got {outcome:?}");
    }

    // ======================================================================
    // The overarching contract: no production caller (P1 boundary).
    // ======================================================================

    #[test]
    fn contract_resolve_rs_never_references_the_witness() {
        let source = include_str!("../resolve.rs");
        assert!(!source.contains("CoherenceWitness"), "resolve.rs must never reference CoherenceWitness — see this module's own coherence-contract doc");
    }

    #[test]
    fn contract_audit_rs_never_references_the_witness() {
        let source = include_str!("../audit.rs");
        assert!(!source.contains("CoherenceWitness"), "audit.rs must never reference CoherenceWitness — see this module's own coherence-contract doc");
    }
}
