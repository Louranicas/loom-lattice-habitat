//! The P1-C cache module: coherence-by-construction caching primitives over
//! [`crate::resolve::Freshness`].
//!
//! Wave C0 (`ULTRAMAP_P1BC_PLAN_S1009378B.md`'s P1-C lane) lands exactly two
//! pure, I/O-free building blocks:
//!
//! - [`generation::CacheGeneration`] — the generation key a cached value is
//!   stamped with: either a committed `HEAD` (a [`crate::anchor`]-adjacent
//!   [`crate::repo::CommitId`]) or a Live [`crate::extract::GenerationToken`]
//!   (unreachable at P0). [`generation::GenerationDistance`] compares two
//!   generations fail-strict: `Same` only for the identical committed
//!   commit, `Incomparable` for everything else — this crate has no repo
//!   handle here to walk ancestry with, so "different or unknown" always
//!   forces a re-derive, never a stale serve.
//! - [`eligibility::Eligibility`] — the FG-2 coherence guarantee: a
//!   wildcard-free classifier over every [`crate::resolve::Freshness`]
//!   variant that decides whether a resolved value may EVER be cached at
//!   all. Only committed-pure freshness (`FreshAtHead`, `Dangling`,
//!   `Tombstoned`) is cacheable; every worktree/live-sensitive variant and
//!   the fail-closed U-26 `StaleButAudited` hook are not.
//!
//! Wave C1 ([`budget`]) adds the staleness-budget policy layer; wave C2
//! ([`store`]) adds the internally synchronized `MapCacheStore` itself; wave
//! C3 ([`witness`] + [`MapCache`], this module's own top-level type) adds
//! the D-WITNESS independent re-derivation guard and the decorator that
//! composes every earlier wave into one call surface — see [`MapCache`]'s
//! own doc comment below for the load-bearing coherence contract that
//! surface is bound by.
//!
//! # THE COHERENCE CONTRACT (module-level summary — [`MapCache`] and
//! # [`witness`] each restate this at their own call surface)
//!
//! [`crate::resolve::resolve_symbol`] ALWAYS reads the working tree
//! (`repo.open_read_capability()` opens the repository ROOT;
//! `stamp_freshness` reads live via `capability.read_file`,
//! `resolve.rs:534`/`resolve.rs:725`) — so EVERY [`crate::resolve::Freshness`]
//! verdict this crate ever produces is worktree-sensitive, and NONE of it is
//! committed-pure under a bare `HEAD` key. Per the framework's own §C-2
//! SHO-scope table, this crate's P1 cache coherence guarantee is
//! **COMMITTED-SNAPSHOT / clean-pinned-worktree only** — the working-tree-
//! change re-derive floor (FF-1) is P2, and Live generation tokens are
//! P-Live. **THEREFORE: [`MapCache`] is wired into NO production resolve
//! path at P1** (not `resolve.rs`, not `audit.rs`, not the `ll-cli
//! ultramap` command) — it stays a standalone capability at this wave;
//! wiring it in is an FF-1(P2)/P-Live/Luke door, never a decision this
//! module makes for itself.

/// The [`generation::CacheGeneration`] key + [`generation::GenerationDistance`]
/// comparator.
pub mod generation;
/// The [`eligibility::Eligibility`] classifier over [`crate::resolve::Freshness`].
pub mod eligibility;
/// The [`budget::StalenessBudget`] policy + [`budget::decide`] serve/refresh
/// oracle over [`generation::GenerationDistance`] (wave C1).
pub mod budget;
/// [`store::MapCacheStore`] — the internally synchronized cache STORE over
/// [`crate::resolve::ResolveResult`], keyed on `(`[`store::QueryKey`]`,
/// `[`crate::repo::CommitId`]`)` and admitted through [`eligibility::classify`]
/// (wave C2).
pub mod store;
/// [`witness::CoherenceWitness`] — the D-WITNESS independent re-derivation
/// guard: re-derives a query FRESH via the frozen
/// [`crate::resolve::resolve_symbol`] and byte-compares it against whatever
/// [`store::MapCacheStore`] currently holds, NEVER consulting the store's
/// own internal accounting (wave C3).
pub mod witness;

use crate::emit::{emit_recall_frame, FrameSink};
use crate::error::UltramapError;
use crate::graph::FederatedGraph;
use crate::repo::RepoAt;
use crate::resolve::{resolve_symbol, ResolveResult};

use budget::{decide, ServeDecision, StalenessBudget};
use generation::CacheGeneration;
use store::{Lookup, MapCacheStore, QueryKey};

// ============================================================================
// MapCache — the wave-C3 decorator.
// ============================================================================

/// The `MapCache` decorator: composes [`generation::CacheGeneration`]
/// (C0), [`eligibility::classify`] (C0, via [`store::MapCacheStore::insert`]),
/// [`budget::decide`] (C1), and [`store::MapCacheStore`] (C2) into one call
/// surface over [`crate::resolve::resolve_symbol`].
///
/// # THE COHERENCE CONTRACT — read this before calling [`MapCache::resolve_cached`]
///
/// [`crate::resolve::resolve_symbol`] **ALWAYS** reads the working tree:
/// [`crate::repo::RepoAt::open_read_capability`] opens the repository ROOT,
/// and [`crate::resolve::stamp_freshness`] reads live, current bytes via
/// `capability.read_file` (`resolve.rs:534`/`resolve.rs:725`). Every
/// [`crate::resolve::Freshness`] verdict this crate can ever produce is
/// therefore **worktree-sensitive by construction** — none of it is
/// committed-pure under a bare `HEAD` key. Per the framework's own §C-2
/// SHO-scope table, this crate's P1 cache coherence guarantee is
/// **COMMITTED-SNAPSHOT / clean-pinned-worktree only**: the working-tree-
/// change re-derive floor (FF-1) is P2, and Live generation tokens are
/// P-Live.
///
/// **THEREFORE: `MapCache` is a COMMITTED-SNAPSHOT-coherent capability that
/// MUST NOT be wired into any live mutable-worktree resolve path at P1.**
/// It has **no production call site** anywhere in this crate — not
/// `resolve.rs`, not `audit.rs`, not the `ll-cli ultramap` command — and
/// stays a standalone capability at this wave; wiring it in is an
/// FF-1(P2)/P-Live/Luke door, never a decision `MapCache` or this module
/// make for themselves. See `cache::mod`'s own test suite (below) and
/// [`witness`]'s own top-of-file doc for the mechanical, source-text proof
/// that no such call site exists today, and [`witness::CoherenceWitness`]'s
/// own doc for the SECOND, independent half of this crate's coherence
/// guarantee (the D-WITNESS re-derivation grader).
///
/// # `resolve_cached` is a decorator, not a second resolve engine
///
/// [`MapCache::resolve_cached`] never re-implements any part of
/// [`crate::resolve::resolve_symbol`]'s own freshness algorithm — every
/// value it ever returns, on a cache HIT or a cache MISS alike, was
/// originally produced by exactly one call to
/// [`crate::resolve::resolve_symbol`] (either just now, on a miss, or
/// earlier, on the call that admitted the hit). Coherence on a HIT is
/// guaranteed by the committed-snapshot contract above — a
/// [`generation::CacheGeneration::Committed`] key can only ever be re-served
/// while the caller queries the SAME committed commit — never by a per-hit
/// independent re-derivation (that is [`witness::CoherenceWitness`]'s job,
/// deliberately kept separate: a decorator that re-derived on every hit
/// would defeat its own purpose as an accelerator).
#[derive(Debug)]
pub struct MapCache {
    store: MapCacheStore,
}

impl MapCache {
    /// Builds an empty `MapCache` bounded to at most `entries` cached values
    /// and at most `ledger_capacity` bounded decision-ledger receipts (see
    /// [`store::MapCacheStore::with_capacity`]).
    #[must_use]
    pub fn new(entries: usize, ledger_capacity: usize) -> MapCache {
        MapCache {
            store: MapCacheStore::with_capacity(entries, ledger_capacity),
        }
    }

    /// Read-only access to the underlying [`store::MapCacheStore`] — for a
    /// caller (a test, or [`witness::CoherenceWitness::verify`], composed
    /// explicitly by whoever holds both) that needs to inspect cache state
    /// directly rather than through [`MapCache::resolve_cached`]'s own
    /// decorator flow. Never itself a second, competing call surface into
    /// production resolve logic — [`store::MapCacheStore`] has no method
    /// that calls [`crate::resolve::resolve_symbol`] at all.
    #[must_use]
    pub fn store(&self) -> &MapCacheStore {
        &self.store
    }

    /// Resolves `symbol` against `graph`/`repo`, accelerating a repeat query
    /// at the SAME committed generation via the underlying
    /// [`store::MapCacheStore`] when `budget` permits serving it. See this
    /// type's own doc comment ("THE COHERENCE CONTRACT") before calling this
    /// from anywhere outside this crate's own cache-module tests — it is
    /// deliberately unwired from every production resolve path at P1.
    ///
    /// # Flow
    ///
    /// 1. `generation` = [`generation::CacheGeneration::from_head`]`(repo.head())`;
    ///    `key` = [`store::QueryKey::new`]`(symbol)`.
    /// 2. **HIT + budget permits serving:** if
    ///    [`store::MapCacheStore::get`] returns a
    ///    [`store::Lookup::Hit`] AND [`budget::decide`] over the cached
    ///    entry's own generation against `generation` returns
    ///    [`budget::ServeDecision::Serve`] — best-effort emits ONE Recall
    ///    [`crate::frame::MapFrame`] tagged `served_from_cache = true` (F5a),
    ///    then returns the cached value directly, **never re-deriving**
    ///    (the acceleration this whole type exists to provide; coherence is
    ///    guaranteed by the committed-snapshot contract, not by a per-hit
    ///    witness check).
    /// 3. **MISS, or a HIT the budget refuses to serve:** calls
    ///    [`crate::resolve::resolve_symbol`] fresh, makes a **best-effort**
    ///    [`store::MapCacheStore::insert`] attempt (any refusal —
    ///    [`store::Admission::RefusedIneligible`],
    ///    [`store::Admission::RefusedLiveGeneration`], or
    ///    [`store::CacheError::LedgerFull`]/[`store::CacheError::LockPoisoned`]/[`store::CacheError::Serialize`]
    ///    — is fail-open: it simply means "not cached this time," never a
    ///    reason to fail the caller's own query), best-effort emits ONE
    ///    Recall frame tagged `served_from_cache = false` (ordinary R2-1),
    ///    then returns the freshly derived value.
    ///
    /// # Decorator identity
    ///
    /// For a FIXED committed-snapshot context (an unmoved `repo.head()`, an
    /// unmutated working tree between calls), `resolve_cached` returns a
    /// value byte-identical to what [`crate::resolve::resolve_symbol`]
    /// itself would return, regardless of the cache's own internal state —
    /// see this module's own test suite,
    /// `c3_3_decorator_identity_holds_across_a_sweep_of_cache_states_and_budgets`,
    /// for the direct, multi-state proof.
    ///
    /// # Errors
    ///
    /// Returns whatever [`crate::resolve::resolve_symbol`] returns for a
    /// genuine failure while re-deriving `symbol` on a miss (or a
    /// budget-refused hit) — see its own documentation. A cache-layer
    /// failure (an `insert` refusal, an emit failure) never surfaces as an
    /// `Err` here; both degrade fail-open, per the flow above.
    pub fn resolve_cached(
        &self,
        graph: &FederatedGraph,
        repo: &RepoAt,
        symbol: &str,
        budget: StalenessBudget,
        sink: &mut dyn FrameSink,
    ) -> Result<ResolveResult, UltramapError> {
        let generation = CacheGeneration::from_head(repo.head());
        let key = QueryKey::new(symbol);

        if let Lookup::Hit(cached) = self.store.get(&key, &generation) {
            if decide(&cached.generation, &generation, budget) == ServeDecision::Serve {
                emit_recall_frame(graph, repo, &cached.result, true, sink);
                return Ok(cached.result);
            }
        }

        let result = resolve_symbol(graph, repo, symbol)?;
        let _admission = self.store.insert(key, &generation, result.clone());
        emit_recall_frame(graph, repo, &result, false, sink);
        Ok(result)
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

    use super::{
        budget::StalenessBudget,
        generation::CacheGeneration,
        store::{Lookup, QueryKey},
        MapCache,
    };
    use crate::anchor::{Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::cache::witness::{CoherenceWitness, WitnessVerdict};
    use crate::edge::Provenance;
    use crate::emit::{FrameSink, SinkOutcome};
    use crate::error::UltramapError;
    use crate::extract::Extraction;
    use crate::frame::{FrameScope, MapFrame};
    use crate::graph::FederatedGraph;
    use crate::repo::{CommitId, DerivationToken, RepoAt};
    use crate::resolve::{resolve_symbol, Freshness};

    // ======================================================================
    // Fixtures — a REAL, throwaway, temp-dir-rooted git repository (mirrors
    // `emit.rs`'s own B3 fixture idiom and `witness.rs`'s own copy of it).
    // ======================================================================

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-mapcache-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("create scratch dir {}: {e}", root.display()));
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> Output {
            Command::new("git")
                .args(["-c", "user.name=ll-ultramap-mapcache-test", "-c", "user.email=mapcache-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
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
    /// `emit.rs`'s/`witness.rs`'s own `ghost_anchor`).
    fn ghost_anchor(name: &str, as_of: &CommitId) -> Anchor {
        let loc = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/cache/mod.rs".to_string(),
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
    /// genuine [`UltramapError::Io`] for this fixture.
    fn escaping_anchor(name: &str, as_of: &CommitId) -> Anchor {
        let loc = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/cache/mod.rs".to_string(),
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

    /// A repo with one committed, tracked file at `rel`, whose commit id is
    /// returned as `as_of`.
    fn seed_repo_with_tracked_file(label: &str, rel: &str, contents: &str) -> (ScratchRepo, CommitId) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file(rel, contents);
        let sha = repo.commit("seed with tracked file");
        (repo, commit_id(&sha))
    }

    /// An anchor whose `derivation_path` names a file that WAS committed at
    /// `as_of` (see [`seed_repo_with_tracked_file`]) — a caller that then
    /// deletes `rel` from the working tree WITHOUT committing produces a
    /// `Freshness::InFlight` resolution for this anchor (an uncommitted
    /// delete at an unmoved `HEAD`) — the one worktree-sensitive,
    /// NOT-cacheable outcome this test module's fail-open fixtures need.
    fn tracked_anchor(rel: &str, name: &str, as_of: &CommitId) -> Anchor {
        let loc = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/cache/mod.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        };
        Anchor::new(
            loc,
            Confidence::Exact,
            rel.to_string(),
            None,
            [5u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            rel.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn committed(commit: &CommitId) -> CacheGeneration {
        CacheGeneration::Committed(commit.clone())
    }

    #[derive(Default)]
    struct CountingSink {
        frames: Vec<MapFrame>,
    }

    impl FrameSink for CountingSink {
        fn offer(&mut self, frame: &MapFrame) -> SinkOutcome {
            self.frames.push(frame.clone());
            SinkOutcome::Written
        }
    }

    struct FailingSink;

    impl FrameSink for FailingSink {
        fn offer(&mut self, _frame: &MapFrame) -> SinkOutcome {
            SinkOutcome::WriteFailed
        }
    }

    // ======================================================================
    // MapCache: construction / accessors.
    // ======================================================================

    #[test]
    fn new_builds_an_empty_cache() {
        let (repo_fixture, as_of) = seed_repo("new-empty");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let cache = MapCache::new(8, 32);
        assert_eq!(cache.store().get(&QueryKey::new("anything"), &committed(&as_of)), Lookup::Miss);
        assert_eq!(cache.store().ledger_len(), 0);
        let _ = repo;
    }

    #[test]
    fn new_with_zero_capacity_still_constructs() {
        let cache = MapCache::new(0, 0);
        assert_eq!(cache.store().ledger_len(), 0);
    }

    #[test]
    fn map_cache_debug_not_empty() {
        let cache = MapCache::new(4, 8);
        assert!(!format!("{cache:?}").is_empty());
    }

    #[test]
    fn map_cache_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MapCache>();
    }

    #[test]
    fn two_independent_map_cache_instances_do_not_share_state() {
        let (repo_fixture, as_of) = seed_repo("independent-instances");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("indep_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache_a = MapCache::new(8, 32);
        let cache_b = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache_a.resolve_cached(&graph, &repo, "indep_target", StalenessBudget::default(), &mut sink).expect("resolves");

        assert!(matches!(cache_a.store().get(&QueryKey::new("indep_target"), &committed(&as_of)), Lookup::Hit(_)));
        assert_eq!(
            cache_b.store().get(&QueryKey::new("indep_target"), &committed(&as_of)),
            Lookup::Miss,
            "a separate MapCache instance must never observe another instance's admissions"
        );
    }

    // ======================================================================
    // resolve_cached: MISS path.
    // ======================================================================

    #[test]
    fn miss_returns_the_same_result_as_a_direct_resolve_symbol_call() {
        let (repo_fixture, as_of) = seed_repo("miss-byte-parity");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("miss_parity", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let direct = resolve_symbol(&graph, &repo, "miss_parity").expect("resolves directly");
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let via_cache = cache.resolve_cached(&graph, &repo, "miss_parity", StalenessBudget::default(), &mut sink).expect("resolves");
        assert_eq!(via_cache, direct);
    }

    #[test]
    fn miss_inserts_an_eligible_result_into_the_store() {
        let (repo_fixture, as_of) = seed_repo("miss-inserts");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("miss_inserts", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "miss_inserts", StalenessBudget::default(), &mut sink).expect("resolves");
        assert!(matches!(cache.store().get(&QueryKey::new("miss_inserts"), &committed(&as_of)), Lookup::Hit(_)));
    }

    #[test]
    fn miss_inserts_a_vacuously_cacheable_empty_match_result() {
        let (repo_fixture, as_of) = seed_repo("miss-empty-match");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("present_symbol", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let result = cache
            .resolve_cached(&graph, &repo, "nonexistent-symbol-xyz", StalenessBudget::default(), &mut sink)
            .expect("an unmatched symbol is not an error");
        assert!(result.matches.is_empty());
        assert!(matches!(cache.store().get(&QueryKey::new("nonexistent-symbol-xyz"), &committed(&as_of)), Lookup::Hit(_)));
    }

    #[test]
    fn miss_emits_exactly_one_frame_tagged_served_from_cache_false() {
        let (repo_fixture, as_of) = seed_repo("miss-emits-false");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("miss_emit", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "miss_emit", StalenessBudget::default(), &mut sink).expect("resolves");
        assert_eq!(sink.frames.len(), 1);
        assert!(!sink.frames[0].body.served_from_cache);
    }

    #[test]
    fn miss_emitted_frame_scope_is_recall() {
        let (repo_fixture, as_of) = seed_repo("miss-scope");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("miss_scope", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "miss_scope", StalenessBudget::default(), &mut sink).expect("resolves");
        assert_eq!(sink.frames[0].scope, FrameScope::Recall);
    }

    #[test]
    fn miss_result_is_unaffected_by_a_sink_reporting_write_failed() {
        let (repo_fixture, as_of) = seed_repo("miss-failing-sink");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("miss_failsink", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let direct = resolve_symbol(&graph, &repo, "miss_failsink").expect("resolves directly");
        let cache = MapCache::new(8, 32);
        let mut failing = FailingSink;

        let via_cache = cache.resolve_cached(&graph, &repo, "miss_failsink", StalenessBudget::default(), &mut failing).expect("resolves despite a failing sink");
        assert_eq!(via_cache, direct);
    }

    #[test]
    fn miss_propagates_a_genuine_resolve_error() {
        let (repo_fixture, as_of) = seed_repo("miss-error");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("miss_escaper", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let err = cache
            .resolve_cached(&graph, &repo, "miss_escaper", StalenessBudget::default(), &mut sink)
            .expect_err("a malformed derivation_path must propagate");
        assert!(matches!(err, UltramapError::Io { .. }), "expected UltramapError::Io, got {err:?}");
        assert!(sink.frames.is_empty(), "no frame may be offered when resolve_symbol itself fails");
    }

    #[test]
    fn miss_with_an_ineligible_worktree_sensitive_result_is_not_stored_but_still_returns_it() {
        let (repo_fixture, as_of) = seed_repo_with_tracked_file("mapcache-inflight", "src/tracked.rs", "fn tracked() {}\n");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        // Delete the tracked file from the working tree WITHOUT committing.
        std::fs::remove_file(repo_fixture.path().join("src/tracked.rs")).expect("delete tracked file");
        let a = tracked_anchor("src/tracked.rs", "in_flight_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let result = cache
            .resolve_cached(&graph, &repo, "in_flight_target", StalenessBudget::default(), &mut sink)
            .expect("resolves");
        assert_eq!(result.matches[0].freshness, Freshness::InFlight, "fixture sanity: an uncommitted delete at unmoved HEAD is InFlight");
        assert_eq!(
            cache.store().get(&QueryKey::new("in_flight_target"), &committed(&as_of)),
            Lookup::Miss,
            "a worktree-sensitive (NotCacheable) result must never be admitted -- fail-open, not fail-loud"
        );
        // The caller's own query still succeeds and still emits its frame.
        assert_eq!(sink.frames.len(), 1);
        assert!(!sink.frames[0].body.served_from_cache);
    }

    #[test]
    fn miss_ledger_records_one_admission_decision() {
        let (repo_fixture, as_of) = seed_repo("miss-ledger");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("ledger_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        assert_eq!(cache.store().ledger_len(), 0);
        cache.resolve_cached(&graph, &repo, "ledger_target", StalenessBudget::default(), &mut sink).expect("resolves");
        assert_eq!(cache.store().ledger_len(), 1);
    }

    // ======================================================================
    // resolve_cached: HIT path.
    // ======================================================================

    #[test]
    fn hit_returns_the_same_result_the_miss_call_originally_admitted() {
        let (repo_fixture, as_of) = seed_repo("hit-round-trip");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("hit_round_trip", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let first = cache.resolve_cached(&graph, &repo, "hit_round_trip", StalenessBudget::default(), &mut sink).expect("miss, admits");
        let second = cache.resolve_cached(&graph, &repo, "hit_round_trip", StalenessBudget::default(), &mut sink).expect("hit, serves");
        assert_eq!(first, second);
    }

    #[test]
    fn hit_emits_exactly_one_frame_tagged_served_from_cache_true() {
        let (repo_fixture, as_of) = seed_repo("hit-emits-true");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("hit_emit", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "hit_emit", StalenessBudget::default(), &mut sink).expect("miss");
        sink.frames.clear();
        cache.resolve_cached(&graph, &repo, "hit_emit", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(sink.frames.len(), 1);
        assert!(sink.frames[0].body.served_from_cache);
    }

    #[test]
    fn hit_emitted_frame_scope_is_recall() {
        let (repo_fixture, as_of) = seed_repo("hit-scope");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("hit_scope", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "hit_scope", StalenessBudget::default(), &mut sink).expect("miss");
        sink.frames.clear();
        cache.resolve_cached(&graph, &repo, "hit_scope", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(sink.frames[0].scope, FrameScope::Recall);
    }

    #[test]
    fn hit_never_re_derives_it_serves_the_stored_value_verbatim_even_if_wrong() {
        // The decisive proof this decorator is an ACCELERATOR, not a second
        // resolve engine: overwrite the store directly with a fabricated,
        // WRONG value under the exact same (key, generation) a genuine miss
        // would have used, then confirm a subsequent hit serves the
        // fabricated value UNCHANGED -- if `resolve_cached` re-derived on a
        // hit, it would instead return the TRUE (Dangling) value.
        let (repo_fixture, as_of) = seed_repo("hit-no-rederive");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("no_rederive", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let genuine = cache.resolve_cached(&graph, &repo, "no_rederive", StalenessBudget::default(), &mut sink).expect("miss, admits genuine");
        assert_eq!(genuine.matches[0].freshness, Freshness::Dangling);

        let mut fabricated = genuine.clone();
        fabricated.matches[0].freshness = Freshness::Tombstoned { deleted_in: as_of.clone() };
        cache.store().insert(QueryKey::new("no_rederive"), &committed(&as_of), fabricated.clone()).expect("overwrites");

        let served = cache.resolve_cached(&graph, &repo, "no_rederive", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(served, fabricated, "a hit must serve the STORED value verbatim, never re-derive");
        assert_ne!(served, genuine, "fixture sanity: the fabricated value genuinely differs from the true one");
    }

    #[test]
    fn hit_does_not_mint_a_new_ledger_receipt() {
        let (repo_fixture, as_of) = seed_repo("hit-no-ledger-growth");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("hit_ledger", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "hit_ledger", StalenessBudget::default(), &mut sink).expect("miss");
        let after_miss = cache.store().ledger_len();
        cache.resolve_cached(&graph, &repo, "hit_ledger", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(cache.store().ledger_len(), after_miss, "a hit consults `get`, never `insert` -- the ledger must not grow");
    }

    #[test]
    fn hit_result_is_unaffected_by_a_sink_reporting_write_failed() {
        let (repo_fixture, as_of) = seed_repo("hit-failing-sink");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("hit_failsink", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        let first = cache.resolve_cached(&graph, &repo, "hit_failsink", StalenessBudget::default(), &mut sink).expect("miss");

        let mut failing = FailingSink;
        let second = cache.resolve_cached(&graph, &repo, "hit_failsink", StalenessBudget::default(), &mut failing).expect("hit despite a failing sink");
        assert_eq!(first, second);
    }

    #[test]
    fn hit_serves_under_a_bounded_budget_when_generation_matches() {
        let (repo_fixture, as_of) = seed_repo("hit-bounded-budget");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("hit_bounded", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        cache.resolve_cached(&graph, &repo, "hit_bounded", StalenessBudget::default(), &mut sink).expect("miss");

        for budget in [StalenessBudget::CurrentGenerationOnly, StalenessBudget::Bounded(0), StalenessBudget::Bounded(1_000)] {
            sink.frames.clear();
            cache.resolve_cached(&graph, &repo, "hit_bounded", budget, &mut sink).expect("hit under every budget shape");
            assert!(sink.frames[0].body.served_from_cache, "a same-generation hit must serve under every StalenessBudget shape at P0");
        }
    }

    #[test]
    fn a_hit_generation_always_equals_the_queried_generation_so_the_budget_check_always_serves() {
        // Structural proof of why the "Hit but budget refuses" branch is
        // unreachable at P0: `MapCacheStore::get`'s own key IS the exact
        // committed commit, so `cached.generation` can never disagree with
        // the generation that was just used to look it up.
        let (repo_fixture, as_of) = seed_repo("hit-generation-invariant");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("gen_invariant", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        cache.resolve_cached(&graph, &repo, "gen_invariant", StalenessBudget::default(), &mut sink).expect("miss");

        let current_generation = committed(&as_of);
        match cache.store().get(&QueryKey::new("gen_invariant"), &current_generation) {
            Lookup::Hit(cached) => assert_eq!(cached.generation, current_generation),
            Lookup::Miss => panic!("expected a hit"),
        }
    }

    #[test]
    fn two_consecutive_hits_both_serve_the_identical_value() {
        let (repo_fixture, as_of) = seed_repo("two-hits");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("two_hits", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        cache.resolve_cached(&graph, &repo, "two_hits", StalenessBudget::default(), &mut sink).expect("miss");

        let first_hit = cache.resolve_cached(&graph, &repo, "two_hits", StalenessBudget::default(), &mut sink).expect("hit 1");
        let second_hit = cache.resolve_cached(&graph, &repo, "two_hits", StalenessBudget::default(), &mut sink).expect("hit 2");
        assert_eq!(first_hit, second_hit);
    }

    // ======================================================================
    // Eviction / cache-pressure interplay.
    // ======================================================================

    #[test]
    fn eviction_forces_the_next_query_back_to_a_correctly_re_derived_miss() {
        let (repo_fixture, as_of) = seed_repo("eviction-miss");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("evict_a", &as_of);
        let b = ghost_anchor("evict_b", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let cache = MapCache::new(1, 32); // capacity 1 -> the second insert evicts the first.
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "evict_a", StalenessBudget::default(), &mut sink).expect("miss a");
        cache.resolve_cached(&graph, &repo, "evict_b", StalenessBudget::default(), &mut sink).expect("miss b, evicts a");

        assert_eq!(cache.store().get(&QueryKey::new("evict_a"), &committed(&as_of)), Lookup::Miss, "fixture sanity: a was evicted");

        sink.frames.clear();
        let direct_a = resolve_symbol(&graph, &repo, "evict_a").expect("direct resolve for comparison");
        let via_cache_a = cache.resolve_cached(&graph, &repo, "evict_a", StalenessBudget::default(), &mut sink).expect("re-derives correctly after eviction");
        assert_eq!(via_cache_a, direct_a);
        assert!(!sink.frames[0].body.served_from_cache, "a post-eviction re-derive is a genuine miss, not a hit");
    }

    // ======================================================================
    // C3.3 — DECORATOR-IDENTITY property.
    // ======================================================================

    #[test]
    fn c3_3_decorator_identity_holds_across_a_sweep_of_cache_states_and_budgets() {
        let (repo_fixture, as_of) = seed_repo("c3-3-decorator-identity");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("identity_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let direct = resolve_symbol(&graph, &repo, "identity_target").expect("resolves directly");

        // State 1: an EMPTY cache (a genuine miss).
        let cache_empty = MapCache::new(8, 32);
        let mut sink_empty = CountingSink::default();
        let via_empty = cache_empty
            .resolve_cached(&graph, &repo, "identity_target", StalenessBudget::default(), &mut sink_empty)
            .expect("resolves via an empty cache");
        assert_eq!(via_empty, direct, "empty-cache state must match resolve_symbol byte-for-byte");

        // State 2: a PRE-WARMED cache (a genuine hit).
        let cache_warm = MapCache::new(8, 32);
        let mut sink_warm = CountingSink::default();
        cache_warm.resolve_cached(&graph, &repo, "identity_target", StalenessBudget::default(), &mut sink_warm).expect("warms");
        let via_warm = cache_warm
            .resolve_cached(&graph, &repo, "identity_target", StalenessBudget::default(), &mut sink_warm)
            .expect("resolves via a warm cache (hit)");
        assert_eq!(via_warm, direct, "warm-cache (hit) state must match resolve_symbol byte-for-byte");

        // State 3: a ZERO-CAPACITY cache (every admission is immediately
        // evicted -- every query is structurally always a miss).
        let cache_zero = MapCache::new(0, 32);
        let mut sink_zero = CountingSink::default();
        let via_zero = cache_zero
            .resolve_cached(&graph, &repo, "identity_target", StalenessBudget::default(), &mut sink_zero)
            .expect("resolves via a zero-capacity cache");
        assert_eq!(via_zero, direct, "zero-capacity-cache state must match resolve_symbol byte-for-byte");

        // State 4: a Bounded budget rather than the default CurrentGenerationOnly.
        let cache_bounded = MapCache::new(8, 32);
        let mut sink_bounded = CountingSink::default();
        let via_bounded = cache_bounded
            .resolve_cached(&graph, &repo, "identity_target", StalenessBudget::Bounded(7), &mut sink_bounded)
            .expect("resolves under a Bounded budget");
        assert_eq!(via_bounded, direct, "a Bounded budget must not change the RETURNED value's identity to resolve_symbol");
    }

    #[test]
    fn c3_3_decorator_identity_holds_for_an_empty_match_query_too() {
        let (repo_fixture, as_of) = seed_repo("c3-3-empty-match");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("present_for_identity", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let direct = resolve_symbol(&graph, &repo, "totally-unmatched-xyz").expect("an unmatched symbol is not an error");
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let via_miss = cache.resolve_cached(&graph, &repo, "totally-unmatched-xyz", StalenessBudget::default(), &mut sink).expect("miss");
        let via_hit = cache.resolve_cached(&graph, &repo, "totally-unmatched-xyz", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(via_miss, direct);
        assert_eq!(via_hit, direct);
    }

    // ======================================================================
    // Additional coverage: distinct symbols, generations, ledger exhaustion,
    // qualifier queries, and pre-seeded store state.
    // ======================================================================

    #[test]
    fn distinct_symbols_cache_independently_and_correctly() {
        let (repo_fixture, as_of) = seed_repo("distinct-symbols");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("distinct_a", &as_of);
        let b = ghost_anchor("distinct_b", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let a1 = cache.resolve_cached(&graph, &repo, "distinct_a", StalenessBudget::default(), &mut sink).expect("miss a");
        let b1 = cache.resolve_cached(&graph, &repo, "distinct_b", StalenessBudget::default(), &mut sink).expect("miss b");
        let a2 = cache.resolve_cached(&graph, &repo, "distinct_a", StalenessBudget::default(), &mut sink).expect("hit a");
        let b2 = cache.resolve_cached(&graph, &repo, "distinct_b", StalenessBudget::default(), &mut sink).expect("hit b");
        assert_eq!(a1, a2);
        assert_eq!(b1, b2);
        assert_ne!(a1.symbol, b1.symbol);
    }

    #[test]
    fn resolve_cached_is_case_sensitive_on_the_symbol_query() {
        let (repo_fixture, as_of) = seed_repo("case-sensitive-query");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("MixedCaseSymbol", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "MixedCaseSymbol", StalenessBudget::default(), &mut sink).expect("miss, admits under the exact-case key");
        assert_eq!(
            cache.store().get(&QueryKey::new("mixedcasesymbol"), &committed(&as_of)),
            Lookup::Miss,
            "QueryKey preserves the symbol verbatim -- a differently-cased query is a different key"
        );
    }

    #[test]
    fn resolve_cached_over_a_qualified_symbol_query_round_trips_through_a_hit() {
        let (repo_fixture, as_of) = seed_repo("qualified-query");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("qualified_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        let qualified = "mod::qualified_target";

        let miss = cache.resolve_cached(&graph, &repo, qualified, StalenessBudget::default(), &mut sink).expect("resolves via qualifier match");
        let hit = cache.resolve_cached(&graph, &repo, qualified, StalenessBudget::default(), &mut sink).expect("hits on the same qualified key");
        assert_eq!(miss, hit);
        assert!(!miss.matches.is_empty(), "fixture sanity: the qualifier must actually match");
    }

    #[test]
    fn resolve_cached_over_an_empty_graph_returns_an_empty_result_and_still_caches_it() {
        let (repo_fixture, as_of) = seed_repo("empty-graph");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let graph = build_graph(Vec::new(), &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let result = cache.resolve_cached(&graph, &repo, "anything", StalenessBudget::default(), &mut sink).expect("resolves");
        assert!(result.matches.is_empty());
        assert!(matches!(cache.store().get(&QueryKey::new("anything"), &committed(&as_of)), Lookup::Hit(_)));
    }

    #[test]
    fn resolve_cached_on_an_empty_string_symbol_does_not_panic() {
        let (repo_fixture, as_of) = seed_repo("empty-string-symbol");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("some_symbol", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let result = cache.resolve_cached(&graph, &repo, "", StalenessBudget::default(), &mut sink).expect("resolves");
        assert!(result.matches.is_empty());
    }

    #[test]
    fn ledger_exhaustion_after_the_first_admission_is_fail_open_on_the_second_query() {
        let (repo_fixture, as_of) = seed_repo("ledger-exhaustion");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("ledger_full_a", &as_of);
        let b = ghost_anchor("ledger_full_b", &as_of);
        let graph = build_graph(vec![a, b], &as_of);
        let cache = MapCache::new(8, 1); // ledger capacity 1
        let mut sink = CountingSink::default();

        let first = cache.resolve_cached(&graph, &repo, "ledger_full_a", StalenessBudget::default(), &mut sink).expect("first admission fits");
        assert!(matches!(cache.store().get(&QueryKey::new("ledger_full_a"), &committed(&as_of)), Lookup::Hit(_)));

        // The ledger is now full -- the SECOND symbol's insert is refused,
        // but the caller's own query must still succeed with the correct
        // value (fail-open on the cache layer, never fail-loud to the caller).
        let direct_b = resolve_symbol(&graph, &repo, "ledger_full_b").expect("direct resolve for comparison");
        let second = cache.resolve_cached(&graph, &repo, "ledger_full_b", StalenessBudget::default(), &mut sink).expect("still resolves despite a full ledger");
        assert_eq!(second, direct_b);
        assert_eq!(
            cache.store().get(&QueryKey::new("ledger_full_b"), &committed(&as_of)),
            Lookup::Miss,
            "a ledger-full refusal must never silently cache the value anyway"
        );
        let _ = first;
    }

    #[test]
    fn resolve_cached_at_a_moved_head_re_derives_rather_than_reusing_a_stale_generation() {
        let (repo_fixture, as_of_1) = seed_repo("moved-head");
        let repo_1 = RepoAt::discover(repo_fixture.path()).expect("discover at commit 1");
        let a1 = ghost_anchor("moved_head_target", &as_of_1);
        let graph_1 = build_graph(vec![a1], &as_of_1);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        cache.resolve_cached(&graph_1, &repo_1, "moved_head_target", StalenessBudget::default(), &mut sink).expect("miss at commit 1");
        assert!(matches!(cache.store().get(&QueryKey::new("moved_head_target"), &committed(&as_of_1)), Lookup::Hit(_)));

        // Advance HEAD with an unrelated commit.
        repo_fixture.write_file("unrelated.txt", "more\n");
        let as_of_2 = commit_id(&repo_fixture.commit("advance head"));
        let repo_2 = RepoAt::discover(repo_fixture.path()).expect("discover at commit 2");
        let a2 = ghost_anchor("moved_head_target", &as_of_2);
        let graph_2 = build_graph(vec![a2], &as_of_2);

        sink.frames.clear();
        let via_new_head = cache
            .resolve_cached(&graph_2, &repo_2, "moved_head_target", StalenessBudget::default(), &mut sink)
            .expect("re-derives at the new HEAD");
        assert!(!sink.frames[0].body.served_from_cache, "a query at a NEW generation must never silently reuse the old commit's cached entry");
        let direct_at_new_head = resolve_symbol(&graph_2, &repo_2, "moved_head_target").expect("direct resolve at the new head");
        assert_eq!(via_new_head, direct_at_new_head);
    }

    #[test]
    fn a_value_pre_seeded_directly_via_store_insert_is_served_as_a_hit_by_resolve_cached() {
        let (repo_fixture, as_of) = seed_repo("pre-seeded-store");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("pre_seeded", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let genuine = resolve_symbol(&graph, &repo, "pre_seeded").expect("resolves directly (never through the cache)");
        cache.store().insert(QueryKey::new("pre_seeded"), &committed(&as_of), genuine.clone()).expect("pre-seeds the store directly");

        let mut sink = CountingSink::default();
        let served = cache.resolve_cached(&graph, &repo, "pre_seeded", StalenessBudget::default(), &mut sink).expect("serves the pre-seeded entry");
        assert_eq!(served, genuine);
        assert!(sink.frames[0].body.served_from_cache, "a pre-seeded store entry must be observed as a HIT, not re-derived as a miss");
    }

    #[test]
    fn resolve_cached_round_trips_a_multi_match_result() {
        let (repo_fixture, as_of) = seed_repo("multi-match-round-trip");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("shared_target", &as_of);
        let a2 = Anchor::new(
            Locator {
                surface: Surface::Versioned(VersionedSurface::Code),
                module_path: "crates/ll-ultramap/src/cache/other.rs".to_string(),
                normalized_name: "shared_target".to_string(),
                kind: AnchorKind::Fn,
            },
            Confidence::Exact,
            "crates/ll-ultramap/src/shared_target-ghost-2.rs".to_string(),
            None,
            [8u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            "crates/ll-ultramap/src/shared_target-ghost-2.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        );
        let graph = build_graph(vec![a, a2], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let miss = cache.resolve_cached(&graph, &repo, "shared_target", StalenessBudget::default(), &mut sink).expect("miss");
        assert_eq!(miss.matches.len(), 2, "fixture sanity: two anchors share the normalized name");
        let hit = cache.resolve_cached(&graph, &repo, "shared_target", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(miss, hit);
    }

    #[test]
    fn resolve_cached_served_from_cache_flips_true_across_the_second_call_for_the_same_symbol() {
        let (repo_fixture, as_of) = seed_repo("flip-tag");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("flip_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "flip_target", StalenessBudget::default(), &mut sink).expect("miss");
        cache.resolve_cached(&graph, &repo, "flip_target", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(sink.frames.len(), 2);
        assert!(!sink.frames[0].body.served_from_cache, "call 1 (miss) must be tagged false");
        assert!(sink.frames[1].body.served_from_cache, "call 2 (hit) must be tagged true");
    }

    #[test]
    fn resolve_cached_caches_a_tombstoned_result_since_it_is_committed_pure() {
        let repo = ScratchRepo::new("tombstoned-cacheable");
        repo.init();
        repo.write_file("src/gone.rs", "fn gone() {}\n");
        let first = commit_id(&repo.commit("add file"));
        std::fs::remove_file(repo.path().join("src/gone.rs")).expect("remove file");
        let second = commit_id(&repo.commit("delete file"));
        let repo_at = RepoAt::discover(repo.path()).expect("discover at the deletion commit");

        let a = tracked_anchor("src/gone.rs", "tombstoned_target", &first);
        let graph = build_graph(vec![a], &second);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let result = cache.resolve_cached(&graph, &repo_at, "tombstoned_target", StalenessBudget::default(), &mut sink).expect("resolves");
        assert_eq!(result.matches[0].freshness, Freshness::Tombstoned { deleted_in: second.clone() }, "fixture sanity: a committed deletion is Tombstoned");
        assert!(
            matches!(cache.store().get(&QueryKey::new("tombstoned_target"), &committed(&second)), Lookup::Hit(_)),
            "Tombstoned is committed-pure -- it must be cacheable, unlike InFlight"
        );
    }

    #[test]
    fn a_miss_inserts_identically_regardless_of_the_supplied_staleness_budget() {
        let (repo_fixture, as_of) = seed_repo("miss-budget-irrelevant");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("budget_irrelevant", &as_of);
        let graph = build_graph(vec![a], &as_of);

        for budget in [StalenessBudget::CurrentGenerationOnly, StalenessBudget::Bounded(0), StalenessBudget::Bounded(500)] {
            let cache = MapCache::new(8, 32);
            let mut sink = CountingSink::default();
            cache.resolve_cached(&graph, &repo, "budget_irrelevant", budget, &mut sink).expect("resolves");
            assert!(
                matches!(cache.store().get(&QueryKey::new("budget_irrelevant"), &committed(&as_of)), Lookup::Hit(_)),
                "budget {budget:?} must not change whether a genuinely eligible MISS gets admitted"
            );
        }
    }

    #[test]
    fn a_hit_never_consults_the_supplied_graph_argument_at_all() {
        // The hit branch serves the STORED value directly -- passing a
        // DIFFERENT (but still valid) graph on the second call must not
        // change what is served, proving the hit path never re-derives
        // against `graph`.
        let (repo_fixture, as_of) = seed_repo("hit-ignores-graph");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("graph_irrelevant", &as_of);
        let graph_1 = build_graph(vec![a.clone()], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        let first = cache.resolve_cached(&graph_1, &repo, "graph_irrelevant", StalenessBudget::default(), &mut sink).expect("miss");

        // A structurally different graph: same anchor PLUS an unrelated
        // second one, never previously seen by this cache.
        let extra = ghost_anchor("graph_irrelevant_extra", &as_of);
        let graph_2 = build_graph(vec![a, extra], &as_of);
        let second = cache.resolve_cached(&graph_2, &repo, "graph_irrelevant", StalenessBudget::default(), &mut sink).expect("hit");
        assert_eq!(first, second, "a hit must serve the stored value regardless of which graph argument the caller supplies");
    }

    #[test]
    fn resolve_cached_is_deterministic_across_five_repeated_hits() {
        let (repo_fixture, as_of) = seed_repo("five-repeated-hits");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("repeated_hits", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();
        let baseline = cache.resolve_cached(&graph, &repo, "repeated_hits", StalenessBudget::default(), &mut sink).expect("miss");

        for _ in 0..5 {
            let hit = cache.resolve_cached(&graph, &repo, "repeated_hits", StalenessBudget::default(), &mut sink).expect("hit");
            assert_eq!(hit, baseline);
        }
    }

    #[test]
    fn resolve_cached_never_panics_across_a_sweep_of_symbol_shapes() {
        let (repo_fixture, as_of) = seed_repo("sweep-no-panic");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("sweep_target", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        for symbol in ["", "sweep_target", "SWEEP_TARGET", "sweep::target", "a::b::c::sweep_target", "🦀", "  spaced  "] {
            let _ = cache.resolve_cached(&graph, &repo, symbol, StalenessBudget::default(), &mut sink);
        }
    }

    #[test]
    fn resolve_cached_propagates_the_exact_error_variant_a_direct_resolve_symbol_call_would() {
        let (repo_fixture, as_of) = seed_repo("error-variant-parity");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let bad = escaping_anchor("variant_parity", &as_of);
        let graph = build_graph(vec![bad], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        let direct_err = resolve_symbol(&graph, &repo, "variant_parity").expect_err("direct call also fails");
        let via_cache_err = cache
            .resolve_cached(&graph, &repo, "variant_parity", StalenessBudget::default(), &mut sink)
            .expect_err("cache call also fails");
        assert_eq!(std::mem::discriminant(&direct_err), std::mem::discriminant(&via_cache_err));
    }

    #[test]
    fn map_cache_with_ledger_capacity_zero_refuses_every_admission_but_still_resolves_correctly() {
        let (repo_fixture, as_of) = seed_repo("ledger-capacity-zero");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("ledger_zero", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 0);
        let direct = resolve_symbol(&graph, &repo, "ledger_zero").expect("direct resolve for comparison");
        let mut sink = CountingSink::default();

        let via_cache = cache.resolve_cached(&graph, &repo, "ledger_zero", StalenessBudget::default(), &mut sink).expect("still resolves");
        assert_eq!(via_cache, direct);
        assert_eq!(cache.store().get(&QueryKey::new("ledger_zero"), &committed(&as_of)), Lookup::Miss, "a zero-capacity ledger can never admit anything");
    }

    // ======================================================================
    // store() composability with CoherenceWitness.
    // ======================================================================

    #[test]
    fn store_accessor_is_directly_usable_with_coherence_witness_after_a_miss() {
        let (repo_fixture, as_of) = seed_repo("store-accessor-witness");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("witness_composed", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);
        let mut sink = CountingSink::default();

        cache.resolve_cached(&graph, &repo, "witness_composed", StalenessBudget::default(), &mut sink).expect("miss");
        let verdict = CoherenceWitness::verify(cache.store(), &graph, &repo, "witness_composed").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::Coherent);
    }

    #[test]
    fn store_accessor_reports_not_cached_before_any_query() {
        let (repo_fixture, as_of) = seed_repo("store-accessor-not-cached");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let a = ghost_anchor("witness_uncomposed", &as_of);
        let graph = build_graph(vec![a], &as_of);
        let cache = MapCache::new(8, 32);

        let verdict = CoherenceWitness::verify(cache.store(), &graph, &repo, "witness_uncomposed").expect("verify succeeds");
        assert_eq!(verdict, WitnessVerdict::NotCached);
    }

    // ======================================================================
    // The overarching contract: no production caller (P1 boundary).
    // ======================================================================

    #[test]
    fn contract_resolve_rs_has_no_call_to_resolve_cached() {
        let source = include_str!("../resolve.rs");
        assert!(!source.contains("resolve_cached"), "resolve.rs must never call MapCache::resolve_cached — see MapCache's own coherence-contract doc");
    }

    #[test]
    fn contract_audit_rs_has_no_call_to_resolve_cached() {
        let source = include_str!("../audit.rs");
        assert!(!source.contains("resolve_cached"), "audit.rs must never call MapCache::resolve_cached — see MapCache's own coherence-contract doc");
    }

    #[test]
    fn contract_lib_rs_has_no_call_to_resolve_cached() {
        let source = include_str!("../lib.rs");
        assert!(!source.contains("resolve_cached"), "lib.rs must never call MapCache::resolve_cached — see MapCache's own coherence-contract doc");
    }

    #[test]
    fn contract_the_lower_c0_c2_cache_waves_never_call_up_into_resolve_cached() {
        // A layering guard, not merely a P1-wiring one: the primitives C0-C2
        // are built ON never call UP into the C3 decorator built on them.
        for source in [
            include_str!("generation.rs"),
            include_str!("eligibility.rs"),
            include_str!("budget.rs"),
            include_str!("store.rs"),
        ] {
            assert!(!source.contains("resolve_cached"), "a lower cache wave must never call up into MapCache::resolve_cached");
        }
    }

    #[test]
    fn contract_the_ultramap_cli_command_has_no_call_to_resolve_cached() {
        // Best-effort cross-crate structural guard (a text-only,
        // workspace-relative sibling-crate check -- never a Cargo
        // dependency: this crate is a leaf and carries no dependency on
        // `ll-cli`). If the sibling crate's file has moved, this test skips
        // rather than false-failing on an absent, unrelated path.
        let candidate = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ll-cli/src/cmd/ultramap.rs");
        let Ok(source) = std::fs::read_to_string(&candidate) else {
            return;
        };
        assert!(!source.contains("resolve_cached"), "the ultramap CLI command must never call MapCache::resolve_cached");
    }
}
