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
/// type-level Versioned/Live `Surface` split. Placeholder at this
/// wave (`DESIGN_ULTRAMAP_P0.md` §4) — real content lands with fiber F1.
pub mod anchor;
/// Typed-multigraph reciprocity, dangling-edge, and the U-17 derived
/// tombstone audit. Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md` §15)
/// — real content lands with fiber F6.
pub mod audit;
/// The attestation-bearing `Edge` and the attestation-impossible
/// `CensusEdge`. Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md` §5) —
/// real content lands with fiber F2.
pub mod edge;
/// The one crate error every fallible `ll-ultramap` operation returns.
/// Landed by fiber F2R (`DESIGN_ULTRAMAP_P0.md` §3).
pub mod error;
/// The Versioned/Live extractor contracts, the shared `Extraction`
/// output, and the five per-surface extractors (`code`/`just`/`runbook`/
/// `receipt`/`census`). Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md`
/// §8-§13) — real content lands with fibers F8-F13.
pub mod extract;
/// Net-new read-side fd-relative I/O — a pattern-copy of `ll-memory`'s
/// read side, never a re-export (`ll-memory` stays frozen/untouched).
/// `pub` only so the crate's own guard doctests can name it; every item
/// inside is `pub(crate)`. Placeholder at this wave
/// (`DESIGN_ULTRAMAP_P0.md` §7) — real content lands with fiber F4.
pub mod fdio;
/// The federated graph: build/merge/query, plus the `D(n)`
/// self-exclusion hook. Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md`
/// §14) — real content lands with fiber F5.
pub mod graph;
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
