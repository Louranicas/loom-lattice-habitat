//! [`MapCacheStore`] — the P1-C cache module's STORE (wave C2), built on top
//! of wave C0's [`super::generation::CacheGeneration`]/
//! [`super::eligibility::classify`] and wave C1's
//! [`super::budget::StalenessBudget`]/[`super::budget::decide`] policy layer.
//! This module adds no new coherence primitive of its own — it is the first
//! module in the P1-C lane that actually HOLDS data, so it is the highest-
//! risk wave: correctness over cleverness, fail-closed on every ambiguous
//! path.
//!
//! # The admission trap this module exists to close
//!
//! [`MapCacheStore`] is keyed on `(`[`QueryKey`]`, `[`crate::repo::CommitId`]`)`
//! — a committed `HEAD`-hex pair — **never** on a bare
//! [`super::generation::CacheGeneration`] (that type has no `Hash`/`Ord`
//! impl by design; see `generation.rs`'s own doc for why forcing one would
//! fabricate an ordering with no evidence behind it). A `HEAD`-hex key can
//! only ever capture the **committed** half of a [`crate::resolve::ResolveResult`]:
//! it says nothing about which working-tree state produced a
//! [`crate::resolve::Freshness::FreshInWorkTree`] or
//! [`crate::resolve::Freshness::InFlight`] match. [`MapCacheStore::insert`]
//! therefore classifies **every** [`crate::resolve::Resolution`] in the
//! result via [`super::eligibility::classify`] and refuses the **whole**
//! result — never a partial store of only the cacheable matches — the
//! moment even one match is [`super::eligibility::Eligibility::NotCacheable`].
//! The rationale is concrete, not merely cautious: a result mixing a
//! (committed-mode-pure — see the coherence contract below) `FreshAtHead`
//! anchor with a worktree-sensitive `InFlight` anchor, stored under the
//! committed key, would let a LATER cache hit silently re-serve the
//! `FreshAtHead` half unchanged while the `InFlight` anchor may since have
//! been committed, reverted, or otherwise moved on — the key has no way to
//! express that only ONE of the two matches drifted. Refusing the whole
//! result is the only choice that keeps a cache hit coherent with the FG-2
//! guarantee `eligibility.rs` already establishes.
//!
//! # Coherence contract — this store is COMMITTED-MODE-ONLY
//!
//! `eligibility::classify` treats `FreshAtHead` / `Dangling` / `Tombstoned`
//! as `Cacheable`. That is sound **only when the resolution ran in committed
//! mode** (the audit's `HeadSource`, whose `read` returns the committed blob
//! at `HEAD`). In the working-tree `resolve` path (`WorkTreeSource`, the
//! default `resolve` verb) those same three verdicts are **worktree-
//! sensitive**: `resolve::stamp_freshness` reads the live derivation source
//! through the resolution's `ReadCapability` (resolve.rs:725) and stamps
//! `FreshAtHead` only while that live content still digests to the committed
//! `content_digest`. A concrete stale-serve at an UNMOVED `HEAD` (cross-family
//! SHO S1009378-B, C2 security judge, verified against resolve.rs): resolve
//! `foo` on a clean tree → `FreshAtHead` → stored under `(foo, C)`; then an
//! uncommitted delete of `foo`'s source; then `get(foo, C)` → `Hit(FreshAtHead)`
//! while a fresh resolve now returns `InFlight`. A silent stale all-clear —
//! exactly the violation this crate exists to prevent.
//!
//! The design already carries the fix: a committed-mode resolution keys under
//! `CacheGeneration::Committed(CommitId)`; a working-tree resolution must
//! carry a `CacheGeneration::Live(_)` (which `insert` refuses as
//! `RefusedLiveGeneration` and `get` always misses), **never**
//! `Committed(HEAD)`. Therefore: this store MUST be populated and queried
//! ONLY under `Committed` generations produced by committed-mode resolutions,
//! and it MUST NOT be exposed to organs except through the wave-C3
//! `MapCache` decorator, which owns that committed-mode enforcement (and the
//! D-WITNESS re-derive). Safe caching of a working-tree resolution needs a
//! worktree-fingerprint generation — a P-Live/Luke item, not built here.
//! Latent today: this store has no production caller yet.
//!
//! # The bounded decision ledger (LLBUG-038 pattern)
//!
//! Every [`MapCacheStore::insert`] call mints exactly one bounded ledger
//! receipt recording the admission decision it reached (mirrors
//! `ll-router`'s `advisory.rs` `AdvisoryError::LedgerFull` pattern — a
//! parallel, independently reimplemented instance, never a dependency: this
//! crate does not and must not depend on `ll-router`). The ledger is capped
//! at the `ledger_capacity` [`MapCacheStore::with_capacity`] was built with.
//! Once full, [`MapCacheStore::insert`] refuses **every** subsequent call —
//! [`CacheError::LedgerFull`] — regardless of what the admission decision
//! would otherwise have been, and stores nothing: a store whose own decision
//! trail can no longer be bounded-accounted-for degrades to no-cache rather
//! than admit a value it cannot honestly audit. Already-minted receipts are
//! **never** pruned to make room — the ledger only ever grows up to its cap,
//! then holds steady; a caller that needs headroom again must build a new
//! [`MapCacheStore`] (or a future wave may add an explicit reset, not this
//! one). Already-*stored* cache entries remain servable via
//! [`MapCacheStore::get`] after the ledger fills — only new admissions stop.
//!
//! # Fail-closed on every ambiguous or corrupted path
//!
//! - A [`super::generation::CacheGeneration::Live`] generation is **never**
//!   stored ([`Admission::RefusedLiveGeneration`]) and **never** hits
//!   ([`Lookup::Miss`]) — the LRU key is `(`[`QueryKey`]`,
//!   `[`crate::repo::CommitId`]`)`, which has no way to name a `Live`
//!   generation at all.
//! - [`MapCacheStore::get`] recomputes each candidate's `body_digest` before
//!   ever returning it and refuses ([`Lookup::Miss`]) on any mismatch — a
//!   self-consistency guard against in-memory corruption, never a substitute
//!   for [`super::eligibility::classify`]'s own coherence guarantee.
//! - A poisoned internal mutex (a prior panicking holder) degrades every
//!   public method to its fail-closed outcome — [`Lookup::Miss`] for
//!   [`MapCacheStore::get`], [`CacheError::LockPoisoned`] for
//!   [`MapCacheStore::insert`], and a silent no-op for
//!   [`MapCacheStore::invalidate_anchor`]/[`MapCacheStore::invalidate_stale`]
//!   — **never** `.unwrap()`/`.expect()` on the lock result, and never a
//!   stale serve.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::anchor::{blake3_len_framed, AnchorId};
use crate::repo::CommitId;
use crate::resolve::ResolveResult;

use super::eligibility::{classify, Eligibility};
use super::generation::{CacheGeneration, GenerationDistance};

// ============================================================================
// QueryKey.
// ============================================================================

/// The resolve `--symbol` query, wrapped as a hashable cache key. Preserves
/// the caller's symbol **verbatim** (never normalized) — the same discipline
/// [`crate::resolve::ResolveResult::symbol`] already follows, so a cache hit
/// echoes exactly the query that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QueryKey(String);

impl QueryKey {
    /// Builds a [`QueryKey`] from a resolve `--symbol` query string.
    #[must_use]
    pub fn new(symbol: &str) -> QueryKey {
        QueryKey(symbol.to_string())
    }

    /// The wrapped symbol, verbatim.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// ============================================================================
// CachedResolution.
// ============================================================================

/// One cached [`ResolveResult`], paired with the [`CacheGeneration`] it was
/// admitted under and a `body_digest` self-consistency fingerprint.
///
/// # Additive derives beyond the wave contract's floor
///
/// The wave contract requires only `Debug`/`Clone` here; [`ResolveResult`]
/// and [`CacheGeneration`] both already derive `PartialEq`/`Eq`, so deriving
/// them here too costs nothing structurally and lets this module's own test
/// suite assert on a full [`Lookup::Hit`] payload with one `assert_eq!`
/// rather than manually destructuring every field — a strictly additive,
/// non-breaking widening of the derive set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedResolution {
    /// The cached resolve result, byte-identical to what
    /// [`crate::resolve::resolve_symbol`] returned at admission time.
    pub result: ResolveResult,
    /// The [`CacheGeneration`] this value was admitted under — always
    /// [`CacheGeneration::Committed`] (a [`CacheGeneration::Live`] value is
    /// never stored; see [`MapCacheStore::insert`]).
    pub generation: CacheGeneration,
    /// A BLAKE3 self-consistency fingerprint over `result`'s serialized
    /// bytes, recomputed and compared on every [`MapCacheStore::get`] — a
    /// corruption guard, never a substitute for
    /// [`super::eligibility::classify`]'s own coherence guarantee.
    pub body_digest: [u8; 32],
}

// ============================================================================
// Admission / Lookup.
// ============================================================================

/// The outcome of one [`MapCacheStore::insert`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Every match in the offered [`ResolveResult`] was
    /// [`Eligibility::Cacheable`]; the whole result was admitted.
    Stored,
    /// At least one match in the offered [`ResolveResult`] was
    /// [`Eligibility::NotCacheable`] — the **whole** result was refused,
    /// never a partial store of only the cacheable matches (see this
    /// module's own doc for the rationale).
    RefusedIneligible,
    /// The offered [`CacheGeneration`] was [`CacheGeneration::Live`] — never
    /// storable under this store's committed-`HEAD`-hex key.
    RefusedLiveGeneration,
}

/// The outcome of one [`MapCacheStore::get`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// A byte-identical, self-consistency-verified cached value.
    Hit(CachedResolution),
    /// No value is safe to serve: absent, keyed to a
    /// [`CacheGeneration::Live`] generation (never stored), body-digest
    /// mismatched (a fail-closed corruption guard), or the internal lock was
    /// poisoned (fail-closed).
    Miss,
}

// ============================================================================
// CacheError.
// ============================================================================

/// The single error type [`MapCacheStore::insert`] returns. Errors are
/// **returned**, never panicked — this crate forbids `.unwrap()`/`.expect()`
/// outside tests, including on a lock result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CacheError {
    /// The bounded decision ledger reached `capacity` receipts (LLBUG-038
    /// pattern — mirrors `ll-router`'s `advisory.rs`
    /// `AdvisoryError::LedgerFull`, reimplemented independently: this crate
    /// does not depend on `ll-router`). No new admission decision — Stored
    /// *or* refused — can be honestly accounted for once this triggers;
    /// [`MapCacheStore::insert`] stores nothing and mints no new receipt.
    #[error("cache decision ledger reached its capacity bound of {capacity} receipts")]
    LedgerFull {
        /// The capacity bound that was hit.
        capacity: usize,
    },
    /// The store's internal mutex was poisoned by a prior panicking holder.
    /// [`MapCacheStore::insert`] degrades fail-closed: nothing is stored,
    /// and no ledger receipt is minted for this call.
    #[error("cache internal lock was poisoned by a prior panicking holder; refusing to admit (fail-closed)")]
    LockPoisoned,
    /// The offered [`ResolveResult`] could not be serialized to compute its
    /// `body_digest`. Not expected to happen for the closed, `serde`-derived
    /// types this crate produces (mirrors [`crate::error::UltramapError::Serialize`]'s
    /// own "kept as a typed outcome rather than a panic" posture) — kept so
    /// a pathological future payload degrades honestly rather than
    /// panicking.
    #[error("failed to serialize a resolve result for its cache body-digest: {reason}")]
    Serialize {
        /// A human-readable reason the serialization failed.
        reason: String,
    },
}

// ============================================================================
// Internal storage types (private — never part of this module's public API).
// ============================================================================

/// The LRU key: a committed `(`[`QueryKey`]`, `[`CommitId`]`)` pair. Never
/// [`CacheGeneration`] itself (it has no `Hash`/`Ord` impl by design) — only
/// a [`CacheGeneration::Committed`] value is ever a key; a
/// [`CacheGeneration::Live`] value is never stored (see
/// [`MapCacheStore::insert`]).
type StoreKey = (QueryKey, CommitId);

/// One entry held by [`Inner::entries`]: the cached value plus an LRU
/// recency tick.
#[derive(Debug, Clone)]
struct StoredEntry {
    /// The cached resolution.
    cached: CachedResolution,
    /// The [`Inner::next_tick`] value this entry was last touched at (either
    /// admitted or read) — the LRU eviction ordering key. A strictly private
    /// bookkeeping field; deriving `Debug` on this type (and
    /// [`LedgerReceipt`] below) is what keeps every field genuinely "read"
    /// from `rustc`'s dead-code analysis even on the rare arm that has no
    /// other production-code reader.
    last_touched: u64,
}

/// One bounded decision-ledger receipt (LLBUG-038 pattern): what key, what
/// outcome. Never read back by production logic today — the ledger exists
/// to be **bounded**, not to be replayed — but retained (not just counted)
/// so a future consumer can audit exactly which decisions were reached,
/// matching `ll-router`'s own receipt-retention posture.
#[derive(Debug, Clone)]
struct LedgerReceipt {
    /// The [`QueryKey`] this admission decision concerned, verbatim.
    symbol: String,
    /// The admission outcome this receipt records.
    outcome: Admission,
}

/// The store's whole mutable state, held behind one [`Mutex`] so
/// [`MapCacheStore`] is `Send + Sync` and safely shareable across organs.
#[derive(Debug)]
struct Inner {
    /// Cached entries, keyed by [`StoreKey`].
    entries: HashMap<StoreKey, StoredEntry>,
    /// The maximum number of entries [`Inner::entries`] may hold before an
    /// insert triggers an LRU eviction.
    entry_capacity: usize,
    /// A monotonically increasing recency counter — the next tick
    /// [`Inner::bump_tick`] will hand out. Wraps (rather than panics) past
    /// [`u64::MAX`]; reaching that bound would require more admit/lookup
    /// calls than this process could physically issue in its lifetime.
    next_tick: u64,
    /// The bounded decision-ledger.
    ledger: Vec<LedgerReceipt>,
    /// The maximum number of receipts [`Inner::ledger`] may ever hold.
    ledger_capacity: usize,
}

impl Inner {
    /// Hands out the next LRU recency tick, advancing the counter.
    fn bump_tick(&mut self) -> u64 {
        let tick = self.next_tick;
        self.next_tick = self.next_tick.wrapping_add(1);
        tick
    }

    /// Admits `result` under `(key, commit)`, tagging it with `body_digest`,
    /// then evicts least-recently-used entries until [`Inner::entries`] is
    /// back within [`Inner::entry_capacity`].
    fn store_entry(&mut self, key: QueryKey, commit: CommitId, result: ResolveResult, body_digest: [u8; 32]) {
        let tick = self.bump_tick();
        let generation = CacheGeneration::Committed(commit.clone());
        let cached = CachedResolution { result, generation, body_digest };
        let store_key: StoreKey = (key, commit);
        self.entries.insert(store_key, StoredEntry { cached, last_touched: tick });
        self.evict_over_capacity();
    }

    /// Evicts the least-recently-touched entry, repeatedly, until
    /// [`Inner::entries`]`.len()` is at or under [`Inner::entry_capacity`].
    /// A `entry_capacity` of `0` is legal: the entry
    /// [`Inner::store_entry`] just inserted is itself the sole (and
    /// therefore least-recently-used) entry, so it is evicted immediately —
    /// `insert` still reports [`Admission::Stored`] (the whole-result
    /// eligibility decision was genuinely admitted), but nothing persists to
    /// be read back.
    fn evict_over_capacity(&mut self) {
        while self.entries.len() > self.entry_capacity {
            let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, stored)| stored.last_touched)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&lru_key);
        }
    }
}

// ============================================================================
// MapCacheStore.
// ============================================================================

/// A coherence-by-construction, internally synchronized cache over
/// [`ResolveResult`] values. `Send + Sync` (backed by a single
/// [`std::sync::Mutex`]), so one instance may be shared across organs behind
/// an `Arc` without any caller-side locking discipline. See this module's
/// own doc comment for the admission trap, the bounded ledger, and the
/// fail-closed postures every method below implements.
#[derive(Debug)]
pub struct MapCacheStore {
    inner: Mutex<Inner>,
}

impl MapCacheStore {
    /// Builds an empty store bounded to at most `entries` cached values and
    /// at most `ledger_capacity` bounded decision-ledger receipts.
    #[must_use]
    pub fn with_capacity(entries: usize, ledger_capacity: usize) -> MapCacheStore {
        MapCacheStore {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                entry_capacity: entries,
                next_tick: 0,
                ledger: Vec::new(),
                ledger_capacity,
            }),
        }
    }

    /// The number of bounded decision-ledger receipts currently held (never
    /// exceeds the `ledger_capacity` [`MapCacheStore::with_capacity`] was
    /// built with). A poisoned internal lock degrades to `0` — fail-closed,
    /// consistent with every other accessor on this type; a caller cannot
    /// distinguish "genuinely empty" from "lock poisoned" through this
    /// method alone, which is the deliberately conservative answer (never
    /// over-reports headroom that is not actually safely usable).
    #[must_use]
    pub fn ledger_len(&self) -> usize {
        match self.inner.lock() {
            Ok(inner) => inner.ledger.len(),
            Err(_poisoned) => 0,
        }
    }

    /// Returns `true` iff a bounded decision-ledger receipt exists recording
    /// an admission decision for `symbol` with exactly `outcome` — the "what
    /// key, what outcome" audit trail [`MapCacheStore::insert`] mints one
    /// entry into per call (LLBUG-038 pattern). Diagnostic-only: never
    /// consulted by [`MapCacheStore::insert`]/[`MapCacheStore::get`]
    /// themselves. A poisoned internal lock degrades to `false` —
    /// fail-closed, consistent with every other accessor on this type.
    #[must_use]
    pub fn ledger_recorded(&self, symbol: &str, outcome: Admission) -> bool {
        match self.inner.lock() {
            Ok(inner) => inner.ledger.iter().any(|receipt| receipt.symbol == symbol && receipt.outcome == outcome),
            Err(_poisoned) => false,
        }
    }

    /// Offers `result` — the value [`crate::resolve::resolve_symbol`]
    /// produced for `key` at `generation` — for admission into the cache.
    ///
    /// A [`CacheGeneration::Live`] `generation` is refused immediately
    /// ([`Admission::RefusedLiveGeneration`]): this store's LRU key is a
    /// committed `(`[`QueryKey`]`, `[`CommitId`]`)` pair, which cannot name a
    /// `Live` generation at all. Otherwise, **every** match in
    /// `result.matches` is classified via [`classify`]; the whole result is
    /// admitted only if every match is [`Eligibility::Cacheable`]
    /// ([`Admission::Stored`]) — a single [`Eligibility::NotCacheable`]
    /// match refuses the **entire** result
    /// ([`Admission::RefusedIneligible`]), never a partial store (see this
    /// module's own doc for why). An empty `result.matches` (a symbol that
    /// resolved to nothing) is vacuously all-cacheable and is stored: an
    /// honest empty answer carries no worktree-sensitive evidence at all, so
    /// any organ at the same generation would derive the identical empty
    /// result.
    ///
    /// On [`Admission::Stored`], the entry is tagged with a `body_digest`
    /// ([`blake3_len_framed`] over `result`'s serialized bytes) and least-
    /// recently-used entries are evicted until the store is back within its
    /// entry capacity.
    ///
    /// Every call — `Stored`, `RefusedIneligible`, or
    /// `RefusedLiveGeneration` alike — mints exactly one bounded ledger
    /// receipt first (LLBUG-038 pattern; see this module's own doc). Once
    /// the ledger is at capacity, this method refuses **every** subsequent
    /// call, regardless of what the decision would otherwise have been.
    ///
    /// # Errors
    ///
    /// Returns [`CacheError::LedgerFull`] if the bounded decision ledger has
    /// already reached its capacity — nothing is stored and no new receipt
    /// is minted. Returns [`CacheError::LockPoisoned`] if the internal mutex
    /// was poisoned by a prior panicking holder — nothing is stored.
    /// Returns [`CacheError::Serialize`] if `result` could not be serialized
    /// to compute its `body_digest` (only reachable on an eventual `Stored`
    /// decision; never for a refusal, which needs no digest).
    pub fn insert(&self, key: QueryKey, generation: &CacheGeneration, result: ResolveResult) -> Result<Admission, CacheError> {
        let candidate_commit = match generation {
            CacheGeneration::Live(_) => None,
            CacheGeneration::Committed(commit) => Some(commit.clone()),
        };
        let would_store = candidate_commit.is_some()
            && result.matches.iter().all(|resolution| classify(&resolution.freshness) == Eligibility::Cacheable);

        let body_digest = if would_store { Some(body_digest_of(&result)?) } else { None };

        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_poisoned) => return Err(CacheError::LockPoisoned),
        };

        if inner.ledger.len() >= inner.ledger_capacity {
            return Err(CacheError::LedgerFull { capacity: inner.ledger_capacity });
        }

        let outcome = match (&candidate_commit, would_store) {
            (None, _) => Admission::RefusedLiveGeneration,
            (Some(_), false) => Admission::RefusedIneligible,
            (Some(_), true) => Admission::Stored,
        };

        inner.ledger.push(LedgerReceipt { symbol: key.as_str().to_string(), outcome });

        if let (Admission::Stored, Some(commit), Some(digest)) = (outcome, candidate_commit, body_digest) {
            inner.store_entry(key, commit, result, digest);
        }

        Ok(outcome)
    }

    /// Looks up `key` at `generation`. A [`CacheGeneration::Live`]
    /// `generation` is always [`Lookup::Miss`] — no value is ever stored
    /// under a `Live` key (see [`MapCacheStore::insert`]). Otherwise, a
    /// cached value at the exact `(key, commit)` pair is found, its
    /// `body_digest` is recomputed over its stored `result` and compared
    /// byte-for-byte against the digest recorded at admission time; a
    /// mismatch is a fail-closed corruption guard — [`Lookup::Miss`], never
    /// a corrupt [`Lookup::Hit`]. A byte-identical hit refreshes the entry's
    /// LRU recency and returns [`Lookup::Hit`]. A poisoned internal lock
    /// degrades to [`Lookup::Miss`] — fail-closed, never a stale serve.
    #[must_use]
    pub fn get(&self, key: &QueryKey, generation: &CacheGeneration) -> Lookup {
        let commit = match generation {
            CacheGeneration::Committed(commit) => commit.clone(),
            CacheGeneration::Live(_) => return Lookup::Miss,
        };
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_poisoned) => return Lookup::Miss,
        };
        let tick = inner.bump_tick();
        let store_key: StoreKey = (key.clone(), commit);
        let Some(stored) = inner.entries.get_mut(&store_key) else {
            return Lookup::Miss;
        };
        let Ok(recomputed) = body_digest_of(&stored.cached.result) else {
            return Lookup::Miss;
        };
        if recomputed != stored.cached.body_digest {
            return Lookup::Miss;
        }
        stored.last_touched = tick;
        Lookup::Hit(stored.cached.clone())
    }

    /// Drops every cached entry whose result references `anchor_id` — a
    /// match's [`crate::anchor::Anchor::id`] equal to `anchor_id`, in any
    /// position of its `result.matches`. A poisoned internal lock degrades
    /// to a silent no-op (never a panic): any subsequent
    /// [`MapCacheStore::get`] already fails closed to [`Lookup::Miss`] on a
    /// poisoned store, so declining to mutate here costs nothing further.
    pub fn invalidate_anchor(&self, anchor_id: &AnchorId) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_poisoned) => return,
        };
        inner
            .entries
            .retain(|_key, stored| !stored.cached.result.matches.iter().any(|resolution| resolution.anchor.id() == *anchor_id));
    }

    /// Drops every cached entry not at `current_gen`, via
    /// [`CacheGeneration::distance`] (reusing wave C0's own comparator,
    /// never a second, independently-written commit-equality check): an
    /// entry survives iff its own committed generation's distance to
    /// `current_gen` is [`GenerationDistance::Same`]. A `current_gen` of
    /// [`CacheGeneration::Live`] is `Incomparable` against every stored
    /// (always-`Committed`) entry, so it drops everything — the fail-strict
    /// consequence of [`CacheGeneration::distance`]'s own law, not a special
    /// case this method adds. A poisoned internal lock degrades to a silent
    /// no-op, for the same reason documented on
    /// [`MapCacheStore::invalidate_anchor`].
    pub fn invalidate_stale(&self, current_gen: &CacheGeneration) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_poisoned) => return,
        };
        inner.entries.retain(|(_query, commit), _stored| {
            let entry_gen = CacheGeneration::Committed(commit.clone());
            entry_gen.distance(current_gen) == GenerationDistance::Same
        });
    }
}

/// The one crate-internal `body_digest` recomputation rule this module uses,
/// both at admission ([`MapCacheStore::insert`]) and at lookup
/// ([`MapCacheStore::get`]) — never two independent formulas: a `body_digest`
/// this function cannot reproduce is not a corruption detector. Serializes
/// `result` to JSON (deterministic for this crate's closed, `serde`-derived
/// types — the same field set in the same declared order every call) and
/// hashes the bytes via [`blake3_len_framed`] (a single-part frame; this is
/// a self-consistency fingerprint, not an [`crate::anchor::AnchorId`]-style
/// multi-field identity digest, so the extra anti-collision framing that
/// primitive exists for is not needed beyond the one length prefix
/// `blake3_len_framed` always applies).
///
/// # Errors
///
/// Returns [`CacheError::Serialize`] if `result` could not be serialized to
/// JSON (not expected for this crate's closed, `serde`-derived types).
fn body_digest_of(result: &ResolveResult) -> Result<[u8; 32], CacheError> {
    match serde_json::to_vec(result) {
        Ok(bytes) => Ok(blake3_len_framed(&[&bytes])),
        Err(err) => Err(CacheError::Serialize { reason: err.to_string() }),
    }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{Admission, CacheError, CachedResolution, Lookup, MapCacheStore, QueryKey};
    use crate::anchor::{Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::cache::generation::CacheGeneration;
    use crate::edge::Provenance;
    use crate::extract::GenerationToken;
    use crate::repo::{CommitId, DerivationToken};
    use crate::resolve::{Freshness, Resolution, ResolveResult};
    use std::panic::AssertUnwindSafe;
    use std::sync::Arc;

    // ---- fixtures ----------------------------------------------------

    fn commit(hex: &str) -> CommitId {
        CommitId::parse(hex).expect("valid fixture commit id")
    }

    fn locator(name: &str) -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/cache/store.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn anchor_at(name: &str, as_of_hex: &str) -> Anchor {
        Anchor::new(
            locator(name),
            Confidence::Exact,
            "crates/ll-ultramap/src/cache/store.rs".to_string(),
            None,
            [9u8; 32],
            commit(as_of_hex),
            Provenance::CodeStructural,
            "crates/ll-ultramap/src/cache/store.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn resolution_at(name: &str, as_of_hex: &str, freshness: Freshness) -> Resolution {
        Resolution {
            anchor: anchor_at(name, as_of_hex),
            freshness,
            attesting: Vec::new(),
            inferred_evidence: Vec::new(),
        }
    }

    fn cacheable_result(symbol: &str, as_of_hex: &str) -> ResolveResult {
        ResolveResult {
            symbol: symbol.to_string(),
            matches: vec![resolution_at(symbol, as_of_hex, Freshness::FreshAtHead)],
        }
    }

    fn empty_result(symbol: &str) -> ResolveResult {
        ResolveResult { symbol: symbol.to_string(), matches: Vec::new() }
    }

    fn committed(hex: &str) -> CacheGeneration {
        CacheGeneration::Committed(commit(hex))
    }

    // ---- QueryKey ------------------------------------------------------

    #[test]
    fn query_key_new_wraps_symbol_verbatim() {
        let key = QueryKey::new("admit");
        assert_eq!(key.as_str(), "admit");
    }

    #[test]
    fn query_key_preserves_a_qualified_symbol_verbatim() {
        let key = QueryKey::new("crate::module::name");
        assert_eq!(key.as_str(), "crate::module::name");
    }

    #[test]
    fn query_key_eq_same_symbol() {
        assert_eq!(QueryKey::new("admit"), QueryKey::new("admit"));
    }

    #[test]
    fn query_key_ne_different_symbol() {
        assert_ne!(QueryKey::new("admit"), QueryKey::new("drain"));
    }

    #[test]
    fn query_key_clone_preserves_value() {
        let original = QueryKey::new("clone-me");
        assert_eq!(original.clone(), original);
    }

    #[test]
    fn query_key_hash_consistent_with_eq_via_hash_set() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(QueryKey::new("admit"));
        assert!(set.contains(&QueryKey::new("admit")));
        assert!(!set.contains(&QueryKey::new("drain")));
    }

    #[test]
    fn query_key_debug_not_empty() {
        assert!(!format!("{:?}", QueryKey::new("admit")).is_empty());
    }

    #[test]
    fn query_key_new_accepts_empty_symbol() {
        let key = QueryKey::new("");
        assert_eq!(key.as_str(), "");
    }

    // ---- Admission / Lookup / CacheError: type properties ----------------

    #[test]
    fn admission_variants_are_pairwise_distinct() {
        assert_ne!(Admission::Stored, Admission::RefusedIneligible);
        assert_ne!(Admission::Stored, Admission::RefusedLiveGeneration);
        assert_ne!(Admission::RefusedIneligible, Admission::RefusedLiveGeneration);
    }

    #[test]
    fn admission_is_copy() {
        let original = Admission::Stored;
        let copy = original;
        assert_eq!(original, Admission::Stored);
        assert_eq!(copy, Admission::Stored);
    }

    #[test]
    fn lookup_miss_eq_miss() {
        assert_eq!(Lookup::Miss, Lookup::Miss);
    }

    #[test]
    fn lookup_debug_not_empty_for_miss() {
        assert!(!format!("{:?}", Lookup::Miss).is_empty());
    }

    #[test]
    fn cache_error_ledger_full_display_message() {
        let err = CacheError::LedgerFull { capacity: 7 };
        assert_eq!(err.to_string(), "cache decision ledger reached its capacity bound of 7 receipts");
    }

    #[test]
    fn cache_error_ledger_full_eq_same_capacity() {
        assert_eq!(CacheError::LedgerFull { capacity: 3 }, CacheError::LedgerFull { capacity: 3 });
    }

    #[test]
    fn cache_error_ledger_full_ne_different_capacity() {
        assert_ne!(CacheError::LedgerFull { capacity: 3 }, CacheError::LedgerFull { capacity: 4 });
    }

    #[test]
    fn cache_error_lock_poisoned_display_message() {
        assert!(CacheError::LockPoisoned.to_string().contains("poisoned"));
    }

    #[test]
    fn cache_error_serialize_display_message_includes_reason() {
        let err = CacheError::Serialize { reason: "boom".to_string() };
        assert!(err.to_string().contains("boom"));
    }

    // ---- basic insert / get round trip ------------------------------------

    #[test]
    fn insert_all_cacheable_result_is_stored() {
        let store = MapCacheStore::with_capacity(4, 16);
        let outcome = store.insert(QueryKey::new("admit"), &committed("abcd1234"), cacheable_result("admit", "abcd1234"));
        assert_eq!(outcome, Ok(Admission::Stored));
    }

    #[test]
    fn insert_then_get_round_trips_the_identical_result() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = cacheable_result("admit", "abcd1234");
        store.insert(QueryKey::new("admit"), &committed("abcd1234"), result.clone()).expect("stored");
        let lookup = store.get(&QueryKey::new("admit"), &committed("abcd1234"));
        match lookup {
            Lookup::Hit(cached) => assert_eq!(cached.result, result),
            Lookup::Miss => panic!("expected a hit"),
        }
    }

    #[test]
    fn get_before_any_insert_is_miss() {
        let store = MapCacheStore::with_capacity(4, 16);
        assert_eq!(store.get(&QueryKey::new("admit"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn get_with_a_different_commit_is_miss() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("admit"), &committed("aaaa1111"), cacheable_result("admit", "aaaa1111")).expect("stored");
        assert_eq!(store.get(&QueryKey::new("admit"), &committed("bbbb2222")), Lookup::Miss);
    }

    #[test]
    fn get_with_a_different_symbol_is_miss() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("admit"), &committed("abcd1234"), cacheable_result("admit", "abcd1234")).expect("stored");
        assert_eq!(store.get(&QueryKey::new("drain"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn insert_overwriting_the_same_key_updates_the_cached_value() {
        let store = MapCacheStore::with_capacity(4, 16);
        let first = cacheable_result("admit", "abcd1234");
        let mut second = cacheable_result("admit", "abcd1234");
        second.matches.push(resolution_at("admit_extra", "abcd1234", Freshness::Dangling));

        store.insert(QueryKey::new("admit"), &committed("abcd1234"), first).expect("stored");
        store.insert(QueryKey::new("admit"), &committed("abcd1234"), second.clone()).expect("stored");

        let lookup = store.get(&QueryKey::new("admit"), &committed("abcd1234"));
        match lookup {
            Lookup::Hit(cached) => assert_eq!(cached.result.matches.len(), second.matches.len()),
            Lookup::Miss => panic!("expected a hit"),
        }
    }

    #[test]
    fn insert_dangling_freshness_is_cacheable_and_stored() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = ResolveResult {
            symbol: "gone".to_string(),
            matches: vec![resolution_at("gone", "abcd1234", Freshness::Dangling)],
        };
        let outcome = store.insert(QueryKey::new("gone"), &committed("abcd1234"), result);
        assert_eq!(outcome, Ok(Admission::Stored));
    }

    #[test]
    fn insert_tombstoned_freshness_is_cacheable_and_stored() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = ResolveResult {
            symbol: "removed".to_string(),
            matches: vec![resolution_at("removed", "abcd1234", Freshness::Tombstoned { deleted_in: commit("abcd1234") })],
        };
        let outcome = store.insert(QueryKey::new("removed"), &committed("abcd1234"), result);
        assert_eq!(outcome, Ok(Admission::Stored));
    }

    #[test]
    fn insert_empty_matches_is_vacuously_stored() {
        let store = MapCacheStore::with_capacity(4, 16);
        let outcome = store.insert(QueryKey::new("nothing"), &committed("abcd1234"), empty_result("nothing"));
        assert_eq!(outcome, Ok(Admission::Stored));
        assert!(matches!(store.get(&QueryKey::new("nothing"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    // ---- the DEEP TRAP: mixed eligibility ----------------------------------

    #[test]
    fn insert_mixed_fresh_at_head_and_in_flight_is_refused_ineligible_and_never_stored() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = ResolveResult {
            symbol: "mixed".to_string(),
            matches: vec![
                resolution_at("mixed_a", "abcd1234", Freshness::FreshAtHead),
                resolution_at("mixed_b", "abcd1234", Freshness::InFlight),
            ],
        };
        let outcome = store.insert(QueryKey::new("mixed"), &committed("abcd1234"), result);
        assert_eq!(outcome, Ok(Admission::RefusedIneligible));
        assert_eq!(store.get(&QueryKey::new("mixed"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn insert_all_fresh_in_work_tree_is_refused_ineligible() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = ResolveResult {
            symbol: "worktree".to_string(),
            matches: vec![resolution_at("worktree", "abcd1234", Freshness::FreshInWorkTree)],
        };
        let outcome = store.insert(QueryKey::new("worktree"), &committed("abcd1234"), result);
        assert_eq!(outcome, Ok(Admission::RefusedIneligible));
    }

    #[test]
    fn insert_stale_but_audited_is_refused_ineligible_via_u26() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = ResolveResult {
            symbol: "stale".to_string(),
            matches: vec![resolution_at("stale", "abcd1234", Freshness::StaleButAudited { as_of: commit("abcd1234") })],
        };
        let outcome = store.insert(QueryKey::new("stale"), &committed("abcd1234"), result);
        assert_eq!(outcome, Ok(Admission::RefusedIneligible));
    }

    #[test]
    fn insert_one_ineligible_match_among_several_refuses_the_whole_result() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = ResolveResult {
            symbol: "mostly-fresh".to_string(),
            matches: vec![
                resolution_at("a", "abcd1234", Freshness::FreshAtHead),
                resolution_at("b", "abcd1234", Freshness::Tombstoned { deleted_in: commit("abcd1234") }),
                resolution_at("c", "abcd1234", Freshness::Dangling),
                resolution_at(
                    "d",
                    "abcd1234",
                    Freshness::Unversioned { resolved_at: "resolved-at-HEAD abcd1234".to_string(), token: String::new() },
                ),
            ],
        };
        let outcome = store.insert(QueryKey::new("mostly-fresh"), &committed("abcd1234"), result);
        assert_eq!(outcome, Ok(Admission::RefusedIneligible));
        assert_eq!(store.get(&QueryKey::new("mostly-fresh"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn refused_ineligible_still_consumes_a_ledger_slot() {
        let store = MapCacheStore::with_capacity(4, 1);
        let ineligible = ResolveResult {
            symbol: "x".to_string(),
            matches: vec![resolution_at("x", "abcd1234", Freshness::InFlight)],
        };
        assert_eq!(store.insert(QueryKey::new("x"), &committed("abcd1234"), ineligible), Ok(Admission::RefusedIneligible));
        // The ledger (capacity 1) is now full even though nothing was stored.
        let second = cacheable_result("y", "abcd1234");
        assert_eq!(
            store.insert(QueryKey::new("y"), &committed("abcd1234"), second),
            Err(CacheError::LedgerFull { capacity: 1 })
        );
    }

    // ---- Live generation ---------------------------------------------------

    #[test]
    fn insert_live_generation_is_refused_and_never_stored() {
        let store = MapCacheStore::with_capacity(4, 16);
        let live = CacheGeneration::Live(GenerationToken("tok".to_string()));
        let outcome = store.insert(QueryKey::new("admit"), &live, cacheable_result("admit", "abcd1234"));
        assert_eq!(outcome, Ok(Admission::RefusedLiveGeneration));
        assert_eq!(store.get(&QueryKey::new("admit"), &live), Lookup::Miss);
    }

    #[test]
    fn get_with_live_generation_is_always_miss_even_if_a_committed_entry_exists_for_the_same_symbol() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("admit"), &committed("abcd1234"), cacheable_result("admit", "abcd1234")).expect("stored");
        let live = CacheGeneration::Live(GenerationToken("abcd1234".to_string()));
        assert_eq!(store.get(&QueryKey::new("admit"), &live), Lookup::Miss);
    }

    #[test]
    fn live_generation_refusal_still_consumes_a_ledger_slot() {
        let store = MapCacheStore::with_capacity(4, 1);
        let live = CacheGeneration::Live(GenerationToken("tok".to_string()));
        assert_eq!(
            store.insert(QueryKey::new("x"), &live, cacheable_result("x", "abcd1234")),
            Ok(Admission::RefusedLiveGeneration)
        );
        let second = cacheable_result("y", "abcd1234");
        assert_eq!(
            store.insert(QueryKey::new("y"), &committed("abcd1234"), second),
            Err(CacheError::LedgerFull { capacity: 1 })
        );
    }

    // ---- LRU eviction --------------------------------------------------

    #[test]
    fn insert_beyond_entry_capacity_evicts_the_least_recently_used_entry() {
        let store = MapCacheStore::with_capacity(2, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        store.insert(QueryKey::new("b"), &committed("abcd1234"), cacheable_result("b", "abcd1234")).expect("stored");
        store.insert(QueryKey::new("c"), &committed("abcd1234"), cacheable_result("c", "abcd1234")).expect("stored");

        // "a" was the least recently touched (never read after insertion) and
        // must have been evicted to make room for "c".
        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
        assert!(matches!(store.get(&QueryKey::new("b"), &committed("abcd1234")), Lookup::Hit(_)));
        assert!(matches!(store.get(&QueryKey::new("c"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    #[test]
    fn get_touch_protects_an_entry_from_the_next_eviction() {
        let store = MapCacheStore::with_capacity(2, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        store.insert(QueryKey::new("b"), &committed("abcd1234"), cacheable_result("b", "abcd1234")).expect("stored");

        // Touch "a" so it becomes the most-recently-used, leaving "b" as LRU.
        assert!(matches!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Hit(_)));

        store.insert(QueryKey::new("c"), &committed("abcd1234"), cacheable_result("c", "abcd1234")).expect("stored");

        assert!(matches!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Hit(_)));
        assert_eq!(store.get(&QueryKey::new("b"), &committed("abcd1234")), Lookup::Miss);
        assert!(matches!(store.get(&QueryKey::new("c"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    #[test]
    fn insert_same_key_repeatedly_never_grows_past_capacity() {
        let store = MapCacheStore::with_capacity(1, 16);
        for _ in 0..5 {
            store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        }
        assert!(matches!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    #[test]
    fn entry_capacity_zero_never_retains_anything() {
        let store = MapCacheStore::with_capacity(0, 16);
        let outcome = store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234"));
        assert_eq!(outcome, Ok(Admission::Stored));
        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn insert_with_capacity_one_stores_only_the_most_recently_inserted_key() {
        let store = MapCacheStore::with_capacity(1, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        store.insert(QueryKey::new("b"), &committed("abcd1234"), cacheable_result("b", "abcd1234")).expect("stored");
        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
        assert!(matches!(store.get(&QueryKey::new("b"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    // ---- bounded ledger --------------------------------------------------

    #[test]
    fn ledger_full_returns_an_error_not_a_panic_and_stores_nothing() {
        let store = MapCacheStore::with_capacity(4, 1);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("first fits");
        let outcome = store.insert(QueryKey::new("b"), &committed("abcd1234"), cacheable_result("b", "abcd1234"));
        assert_eq!(outcome, Err(CacheError::LedgerFull { capacity: 1 }));
        assert_eq!(store.get(&QueryKey::new("b"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn ledger_full_never_prunes_already_admitted_entries() {
        let store = MapCacheStore::with_capacity(4, 1);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("first fits");
        // Ledger is now full; a second insert is refused...
        let refused = store.insert(QueryKey::new("b"), &committed("abcd1234"), cacheable_result("b", "abcd1234"));
        assert_eq!(refused, Err(CacheError::LedgerFull { capacity: 1 }));
        // ...but the FIRST entry, already admitted before the ledger filled,
        // is still servable: fullness degrades new admissions, never prunes
        // what is already held.
        assert!(matches!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    #[test]
    fn ledger_capacity_zero_refuses_the_very_first_insert() {
        let store = MapCacheStore::with_capacity(4, 0);
        let outcome = store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234"));
        assert_eq!(outcome, Err(CacheError::LedgerFull { capacity: 0 }));
    }

    #[test]
    fn ledger_len_reports_the_number_of_receipts_minted() {
        let store = MapCacheStore::with_capacity(4, 16);
        assert_eq!(store.ledger_len(), 0);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        assert_eq!(store.ledger_len(), 1);
        let ineligible = ResolveResult { symbol: "b".to_string(), matches: vec![resolution_at("b", "abcd1234", Freshness::InFlight)] };
        store.insert(QueryKey::new("b"), &committed("abcd1234"), ineligible).expect("refused, still ledgered");
        assert_eq!(store.ledger_len(), 2);
    }

    #[test]
    fn ledger_recorded_finds_a_minted_receipt_by_symbol_and_outcome() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        assert!(store.ledger_recorded("a", Admission::Stored));
        assert!(!store.ledger_recorded("a", Admission::RefusedIneligible));
        assert!(!store.ledger_recorded("b", Admission::Stored));
    }

    #[test]
    fn ledger_recorded_tracks_a_refusal_outcome_too() {
        let store = MapCacheStore::with_capacity(4, 16);
        let ineligible = ResolveResult { symbol: "b".to_string(), matches: vec![resolution_at("b", "abcd1234", Freshness::InFlight)] };
        store.insert(QueryKey::new("b"), &committed("abcd1234"), ineligible).expect("refused, still ledgered");
        assert!(store.ledger_recorded("b", Admission::RefusedIneligible));
        assert!(!store.ledger_recorded("b", Admission::Stored));
    }

    #[test]
    fn ledger_len_never_exceeds_its_configured_capacity() {
        let store = MapCacheStore::with_capacity(4, 2);
        for i in 0..5u32 {
            let symbol = format!("sym-{i}");
            let _ = store.insert(QueryKey::new(&symbol), &committed("abcd1234"), cacheable_result(&symbol, "abcd1234"));
        }
        assert_eq!(store.ledger_len(), 2);
    }

    // ---- body-digest corruption guard --------------------------------------

    #[test]
    fn body_digest_matches_for_a_legitimately_stored_entry() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        let inner = store.inner.lock().expect("not poisoned");
        let stored = inner
            .entries
            .get(&(QueryKey::new("a"), commit("abcd1234")))
            .expect("entry present");
        let recomputed = super::body_digest_of(&stored.cached.result).expect("serializes");
        assert_eq!(recomputed, stored.cached.body_digest);
    }

    #[test]
    fn body_digest_mismatch_forces_miss_never_a_corrupt_hit() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        {
            // Directly tamper with the stored digest to simulate in-memory
            // corruption (private-field access via the nested test module).
            let mut inner = store.inner.lock().expect("not poisoned");
            let stored = inner
                .entries
                .get_mut(&(QueryKey::new("a"), commit("abcd1234")))
                .expect("entry present");
            stored.cached.body_digest = [0xffu8; 32];
        }
        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn body_digest_is_deterministic_across_repeated_serializations() {
        let result = cacheable_result("a", "abcd1234");
        let first = super::body_digest_of(&result).expect("serializes");
        let second = super::body_digest_of(&result).expect("serializes");
        assert_eq!(first, second);
    }

    #[test]
    fn body_digest_distinguishes_different_symbols() {
        let a = super::body_digest_of(&cacheable_result("a", "abcd1234")).expect("serializes");
        let b = super::body_digest_of(&cacheable_result("b", "abcd1234")).expect("serializes");
        assert_ne!(a, b);
    }

    #[test]
    fn body_digest_distinguishes_different_matches() {
        let a = super::body_digest_of(&cacheable_result("a", "abcd1234")).expect("serializes");
        let b = super::body_digest_of(&empty_result("a")).expect("serializes");
        assert_ne!(a, b);
    }

    // ---- invalidation --------------------------------------------------

    #[test]
    fn invalidate_anchor_drops_every_entry_referencing_that_anchor() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result = cacheable_result("a", "abcd1234");
        let anchor_id = result.matches[0].anchor.id();
        store.insert(QueryKey::new("a"), &committed("abcd1234"), result).expect("stored");

        store.invalidate_anchor(&anchor_id);

        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn invalidate_anchor_leaves_unrelated_entries_untouched() {
        let store = MapCacheStore::with_capacity(4, 16);
        let result_a = cacheable_result("a", "abcd1234");
        let anchor_a = result_a.matches[0].anchor.id();
        let result_b = cacheable_result("b", "abcd1234");

        store.insert(QueryKey::new("a"), &committed("abcd1234"), result_a).expect("stored");
        store.insert(QueryKey::new("b"), &committed("abcd1234"), result_b).expect("stored");

        store.invalidate_anchor(&anchor_a);

        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
        assert!(matches!(store.get(&QueryKey::new("b"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    #[test]
    fn invalidate_anchor_on_an_absent_anchor_is_a_harmless_no_op() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234")).expect("stored");
        let unrelated = anchor_at("never-stored", "abcd1234").id();

        store.invalidate_anchor(&unrelated);

        assert!(matches!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Hit(_)));
    }

    #[test]
    fn invalidate_stale_drops_entries_at_a_different_commit() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("aaaa1111"), cacheable_result("a", "aaaa1111")).expect("stored");

        store.invalidate_stale(&committed("bbbb2222"));

        assert_eq!(store.get(&QueryKey::new("a"), &committed("aaaa1111")), Lookup::Miss);
    }

    #[test]
    fn invalidate_stale_keeps_entries_at_the_current_commit() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("aaaa1111"), cacheable_result("a", "aaaa1111")).expect("stored");

        store.invalidate_stale(&committed("aaaa1111"));

        assert!(matches!(store.get(&QueryKey::new("a"), &committed("aaaa1111")), Lookup::Hit(_)));
    }

    #[test]
    fn invalidate_stale_with_a_live_current_generation_drops_everything() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.insert(QueryKey::new("a"), &committed("aaaa1111"), cacheable_result("a", "aaaa1111")).expect("stored");

        let live = CacheGeneration::Live(GenerationToken("aaaa1111".to_string()));
        store.invalidate_stale(&live);

        assert_eq!(store.get(&QueryKey::new("a"), &committed("aaaa1111")), Lookup::Miss);
    }

    #[test]
    fn invalidate_stale_on_an_empty_store_does_not_panic() {
        let store = MapCacheStore::with_capacity(4, 16);
        store.invalidate_stale(&committed("aaaa1111"));
        assert_eq!(store.ledger_len(), 0);
    }

    // ---- poisoned lock: fail-closed degrade --------------------------------

    fn poison(store: &Arc<MapCacheStore>) {
        let clone = Arc::clone(store);
        let result = std::panic::catch_unwind(AssertUnwindSafe(move || {
            let _guard = clone.inner.lock().expect("lock acquires before the deliberate panic");
            panic!("deliberate poison for a fail-closed regression test");
        }));
        assert!(result.is_err(), "the panic must actually have poisoned the mutex");
    }

    #[test]
    fn poisoned_lock_degrades_get_to_miss() {
        let store = Arc::new(MapCacheStore::with_capacity(4, 16));
        poison(&store);
        assert_eq!(store.get(&QueryKey::new("a"), &committed("abcd1234")), Lookup::Miss);
    }

    #[test]
    fn poisoned_lock_degrades_insert_to_lock_poisoned_error() {
        let store = Arc::new(MapCacheStore::with_capacity(4, 16));
        poison(&store);
        let outcome = store.insert(QueryKey::new("a"), &committed("abcd1234"), cacheable_result("a", "abcd1234"));
        assert_eq!(outcome, Err(CacheError::LockPoisoned));
    }

    #[test]
    fn poisoned_lock_degrades_invalidate_anchor_to_a_silent_no_op_never_panics() {
        let store = Arc::new(MapCacheStore::with_capacity(4, 16));
        poison(&store);
        let anchor_id = anchor_at("a", "abcd1234").id();
        store.invalidate_anchor(&anchor_id);
    }

    #[test]
    fn poisoned_lock_degrades_invalidate_stale_to_a_silent_no_op_never_panics() {
        let store = Arc::new(MapCacheStore::with_capacity(4, 16));
        poison(&store);
        store.invalidate_stale(&committed("abcd1234"));
    }

    #[test]
    fn poisoned_lock_degrades_ledger_len_to_zero() {
        let store = Arc::new(MapCacheStore::with_capacity(4, 16));
        poison(&store);
        assert_eq!(store.ledger_len(), 0);
    }

    // ---- Send + Sync -----------------------------------------------------

    #[test]
    fn map_cache_store_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<MapCacheStore>();
    }

    // ---- CachedResolution -------------------------------------------------

    #[test]
    fn cached_resolution_clone_preserves_fields() {
        let original = CachedResolution {
            result: cacheable_result("a", "abcd1234"),
            generation: committed("abcd1234"),
            body_digest: [1u8; 32],
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn cached_resolution_debug_not_empty() {
        let value = CachedResolution {
            result: empty_result("a"),
            generation: committed("abcd1234"),
            body_digest: [0u8; 32],
        };
        assert!(!format!("{value:?}").is_empty());
    }
}
