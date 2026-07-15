//! `ll-ultramap` — the derived federation lens over the habitat's Versioned
//! coordination surfaces (P0: code · just · runbook · receipt ·
//! graph-census). Stores no truth it cannot re-derive: an `Anchor` is a
//! coordinate + derivation rule, never a copy of surface content.
//! Read-only, leaf consumer, emitter-to-be. See `DESIGN_ULTRAMAP_P0.md`
//! (`loom-lattice-habitat/DESIGN_ULTRAMAP_P0.md`) for the binding module
//! contracts every fiber below is held to.
//!
//! # Module tree ownership
//!
//! The F0 scaffold + manifest-law fiber authored this file's module tree
//! once (the LL-GENESIS "frozen leaf list" discipline — see
//! `DESIGN_ULTRAMAP_P0.md` §21 collision plan) so no later module fiber
//! collides on the tree's *shape*. Every module below now carries real
//! content (each landed by its own leased fiber; see each module's own
//! header for its owner) and the crate-root re-export block is populated —
//! this file is edited by the foundations fiber (owner of `anchor.rs`/
//! `edge.rs`/`fdio.rs`/`extract/mod.rs`/`repo.rs`) whenever a hardening
//! pass changes the crate's public type surface (see `repo.rs`'s own
//! "as-built amendment" doc for the [`repo::ReadCapability`] addition
//! below), never by a per-surface extractor fiber.
#![forbid(unsafe_code)]

/// The stable coordinate (`Anchor`), its content-addressed id, and the
/// type-level Versioned/Live `Surface` split. Landed by fiber F1
/// (`DESIGN_ULTRAMAP_P0.md` §4).
pub mod anchor;
/// Typed-multigraph reciprocity, dangling-edge, and the U-17 derived
/// tombstone audit. Landed by fiber F6 (`DESIGN_ULTRAMAP_P0.md` §15).
pub mod audit;
/// P1-C: the cache generation key + eligibility classifier over
/// [`resolve::Freshness`] (wave C0 — the eviction budget, store, witness,
/// and `MapCache` itself land in later C1-C3 waves).
pub mod cache;
/// The attestation-bearing `Edge` and the attestation-impossible
/// `CensusEdge`. Landed by fiber F2 (`DESIGN_ULTRAMAP_P0.md` §5).
pub mod edge;
/// The one crate error every fallible `ll-ultramap` operation returns.
/// Landed by fiber F2R (`DESIGN_ULTRAMAP_P0.md` §3).
pub mod error;
/// B2 — the sink for `habitat.map.frame.v1`: [`emit::FrameSink`] plus the
/// real, fd-relative, record-count-bounded [`emit::FileFrameSink`] that
/// appends admitted [`frame::MapFrame`]s to a capped JSONL ledger (the
/// post-P3 ranker's training corpus). Does not wire `resolve -> emit`
/// (that is B3) — the durable sink only
/// (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B2). Split from the framework's
/// single `emit.rs` on the no-god-module standard, mirroring `frame.rs`'s
/// own split doc: this module owns the SINK only, never the type
/// (`frame.rs`, B1) or the orphan-attestation core (`negspace.rs`, B0).
/// Landed by the P1-B wave B2 fiber; `fdio.rs`/`frame.rs`/`negspace.rs`/
/// `audit.rs` (the frozen grader) stay byte-unchanged.
pub mod emit;
/// The Versioned/Live extractor contracts, the shared `Extraction`
/// output, and the five per-surface extractors (`code`/`just`/`runbook`/
/// `receipt`/`census`). Landed by fibers F8-F13 (`DESIGN_ULTRAMAP_P0.md`
/// §8-§13).
pub mod extract;
/// Net-new read-side fd-relative I/O — a pattern-copy of `ll-memory`'s
/// read side, never a re-export (`ll-memory` stays frozen/untouched).
/// `pub` only so the crate's own guard doctests can name it; every item
/// inside is `pub(crate)`. Landed by fiber F4
/// (`DESIGN_ULTRAMAP_P0.md` §7).
pub mod fdio;
/// The federated graph: build/merge/query, plus the `D(n)`
/// self-exclusion hook. Landed by fiber F5 (`DESIGN_ULTRAMAP_P0.md`
/// §14).
pub mod graph;
/// B3.5 — the fold/replay reader: this crate's first live in-substrate
/// consumer of `emit.rs`'s `series.jsonl` corpus (the exit-(d) "consumed by
/// ≥1 non-agent organ" closure), reading only the `Deserialize`-able
/// [`frame::FrameMeta`] header — never an authoritative `MapFrame` — with a
/// fail-closed per-record schema accept-gate and the F6 orphans-closed delta
/// (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B3.5). Landed by the P1-B wave B3
/// fiber; `frame.rs`/`fdio.rs` stay byte-unchanged.
pub mod reader;
/// B1 — the `MapFrame` type for `habitat.map.frame.v1`: a `Serialize`-only,
/// advisory-never-authoritative projection frame (graph + per-anchor
/// freshness + attestation-SLA + negative-space), the F2 organ-gating
/// distribution/coverage-ratio surface, and the `FrameMeta`
/// `Deserialize`-able reader-contract seam. Split from the framework's
/// single `emit.rs` on the no-god-module standard: this module owns the
/// TYPE only, never the sink (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B1).
/// Landed by the P1-B wave B1 fiber; `resolve.rs` and `audit.rs` (the
/// frozen grader) stay byte-unchanged.
pub mod frame;
/// B0 — the orphan-attestation core ("severed ears"): every
/// `Confidence::Exact` anchor with no incoming Exact attesting edge, split
/// into the `U-11`/`r41` committed/in-flight boundary via the
/// `SnapshotSource` seam. The frame's fourth mandated body component
/// (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B0). Landed by the P1-B wave B0
/// fiber; `audit.rs` (the frozen grader) stays byte-unchanged.
pub mod negspace;
/// `RepoAt`: the read-only git handle and the typed diff data it returns.
/// Landed by fiber F2R (`DESIGN_ULTRAMAP_P0.md` §6) — the only module in
/// this crate that shells `git`, and only its read-only plumbing.
pub mod repo;
/// The Versioned resolve engine and the honest `Freshness` stamp (a Live
/// resolution path is declared, never implemented, at P0). Landed by the
/// final integration fiber (`DESIGN_ULTRAMAP_P0.md` §16).
pub mod resolve;

// ============================================================================
// Crate-root re-export block (`DESIGN_ULTRAMAP_P0.md` §2).
//
// This is the exact, frozen surface `tests/kill_test.rs` (the
// pre-registered kill-test oracle, authored before any module existed)
// names — adding or removing anything here is a binding-contract change,
// not a style choice.
//
// As-built amendment (cross-family SHO closure, P0 hardening pass):
// `repo::ReadCapability` is added below. It was not part of the original
// frozen surface because it did not exist at design time — the extract
// seam originally passed a raw `&RepoAt` (see `repo.rs`'s own "as-built
// amendment" doc for the L3#1/L3#2 forgery this closes). `ReadCapability`
// is a legitimately public, opaque type (no public field, no public
// constructor besides `RepoAt::open_read_capability`) that a non-extractor
// caller (the `ultramap` CLI command, `tests/kill_test.rs`) must be able to
// name and hold in order to drive a `SurfaceExtractor::extract` call at
// all — re-exporting it here is additive, not a removal or narrowing of
// anything the frozen surface already named.
// ============================================================================

pub use anchor::{Anchor, AnchorId, AnchorKind, Confidence, Locator, Surface};
pub use audit::{AuditReport, BidiBreak, ReciprocityReport, TombstoneClass, TombstoneFinding};
pub use edge::{CensusEdge, Edge, Provenance, Relation};
pub use error::UltramapError;
pub use extract::{Extraction, LiveSurfaceExtractor, SurfaceExtractor};
pub use graph::FederatedGraph;
pub use repo::{CommitId, DiffEntry, DiffStatus, ReadCapability, RepoAt};
pub use resolve::{resolve_symbol, Freshness, Resolution, ResolveResult};
