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
//! Later C1-C3 waves add the eviction budget, the store, the witness, and
//! `MapCache` itself on top of these two primitives — none of that lands in
//! this wave.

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
