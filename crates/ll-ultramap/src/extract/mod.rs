//! The extractor contracts and the five per-surface extractor
//! implementations.
//!
//! Fiber F8 (`DESIGN_ULTRAMAP_P0.md` §8): [`SurfaceExtractor`] (the
//! Versioned, read-only, deterministic-at-commit extractor contract every
//! P0 surface extractor implements), [`LiveSurfaceExtractor`] (declared
//! only — no P0 implementation ships in this crate; it lands at P-Live),
//! the shared [`Extraction`] output every extractor returns, and the
//! [`GenerationToken`] a Live extraction would carry. §9-§13 (the five
//! concrete extractors — `code`/`just`/`runbook`/`receipt`/`census`) are
//! separately-leased submodules this file only declares below; each is
//! still its own fiber's placeholder at this wave.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! The live cross-family security review found the original extract seam
//! forgeable: `SurfaceExtractor` was a plain, unsealed `pub trait`, and its
//! `extract` method received `&`[`crate::repo::RepoAt`] — which exposed
//! [`crate::repo::RepoAt::root`], a raw filesystem [`std::path::Path`]. An
//! external crate could implement the trait as
//! `std::fs::write(repo.root().join(..), ..)` and the type system would
//! not stop it — "read-only" was a convention every extractor happened to
//! follow, not a fact the compiler enforced
//! (`state/ultramap/sho-p0-lens3-authority.md` finding 1). The closing fix:
//!
//! - **The trait is sealed.** [`SurfaceExtractor`] and
//!   [`LiveSurfaceExtractor`] carry a `private::Sealed` supertrait
//!   bound. `private` is a genuinely private module — unreachable from
//!   outside `crate::extract` and its descendants (the five concrete
//!   extractor submodules) — so an external crate cannot even *name* the
//!   supertrait, and therefore cannot implement either trait at all,
//!   regardless of what parameter type `extract` itself declares. A
//!   `compile_fail` doctest on [`SurfaceExtractor`] proves this directly:
//!   the attempt fails with "the trait bound `Hostile: Sealed` is not
//!   satisfied", not a runtime refusal. Sealing alone is sufficient to
//!   close the forgery: no external crate can ever supply an `extract`
//!   body at all, so the parameter type it would receive is moot for the
//!   external-implementor threat this amendment closes.
//! - **`SurfaceExtractor::extract` takes `&`[`crate::repo::RepoAt`]** (the
//!   P0 keystone oracle contract — `tests/freshness_seed.rs`/
//!   `tests/kill_test.rs` — calls every concrete extractor exactly this
//!   way). Every real implementor (all five live inside this sealed,
//!   crate-internal trait) derives its own [`crate::repo::ReadCapability`]
//!   via [`crate::repo::RepoAt::open_read_capability`] as the FIRST thing
//!   its `extract` body does, then reads every byte through that
//!   capability's fd-relative surface exactly as before — `RepoAt` itself
//!   exposes no write method at all, so handing it to a sealed, crate-only
//!   implementor reopens no write-impossibility gap (GATE assertion 6
//!   still holds: it is a fact about `fdio.rs` carrying no write syscall,
//!   not about which read-only handle type reaches an extractor).
//!   [`LiveSurfaceExtractor::extract_live`] is unaffected by this
//!   amendment (still `&ReadCapability`) — no P0 production implementor
//!   exists for it and no frozen oracle calls it.

use serde::{Deserialize, Serialize};

use crate::anchor::{Anchor, AnchorId, Surface};
use crate::edge::{CensusEdge, Edge};
use crate::error::UltramapError;
use crate::fdio::FdIoError;
use crate::repo::{CommitId, ReadCapability, RepoAt};

/// `docs/graph/graph.json` → Inferred `CensusEdge`s (the Graph surface).
/// Every anchor this extractor will emit is `Confidence::Inferred`;
/// attestation-impossible by type (census produces zero `Edge`s, U-09).
/// Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md` §13) — real content
/// lands with fiber F13.
pub mod census;
/// `syn` 2 + workspace-manifest structural (EXACT) extraction: one anchor
/// per `fn`/`struct`/`enum`/`trait`/`impl`/`mod` item, the R8 impl-type
/// discriminant, `Implements`-only structural edges — NO call-graph and NO
/// `use` edges, per R6. Placeholder at this wave
/// (`DESIGN_ULTRAMAP_P0.md` §9) — real content lands with fiber F9.
pub mod code;
/// `ll_just` classifier → `Recipe` anchors carrying their safety class
/// (consumes a committed `just --dump` JSON artifact hermetically; never
/// shells `just`). Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md` §10)
/// — real content lands with fiber F10.
pub mod just;
/// `ll_core::ReceiptChain` heads → `Attests`/`Receipts` edges — the only
/// Exact attestation source besides code tests. Placeholder at this wave
/// (`DESIGN_ULTRAMAP_P0.md` §12) — real content lands with fiber F12.
pub mod receipt;
/// `ll_runbook` FSM parsing plus coarse markdown-runbook anchors.
/// Placeholder at this wave (`DESIGN_ULTRAMAP_P0.md` §11) — real content
/// lands with fiber F11.
pub mod runbook;
/// The `SnapshotSource` seam skeleton (RULING R-P0-2, grill R2 rounds
/// r9/r10): one narrow trait, implemented once against the working tree
/// and once against a pinned `HEAD` commit. Skeleton only at this wave —
/// no P0 extractor is rerouted through it yet (P1's own gate does that);
/// see this submodule's own doc comment for the full contract.
pub mod snapshot_source;

// ============================================================================
// The sealed-trait module (L3#1).
// ============================================================================

/// Homes [`private::Sealed`] — the supertrait bound that makes
/// [`SurfaceExtractor`]/[`LiveSurfaceExtractor`] unimplementable from
/// outside this crate. `private` itself carries no visibility modifier, so
/// it is reachable only from `crate::extract` and its **descendants** (the
/// five concrete extractor submodules declared above): each implements
/// `Sealed` for its own extractor type alongside its `SurfaceExtractor`
/// impl. An external crate cannot even name `crate::extract::private`, let
/// alone implement a trait declared inside it.
mod private {
    /// The sealing supertrait itself. Deliberately empty — its only job is
    /// to be unnameable from outside this crate.
    pub trait Sealed {}
}

// ============================================================================
// SurfaceExtractor — the Versioned extractor contract.
// ============================================================================

/// A Versioned surface extractor: read-only, deterministic-at-commit.
///
/// Given the same [`RepoAt`] `HEAD`, [`SurfaceExtractor::extract`]
/// returns a byte-identical [`Extraction`] once [`Extraction::canonicalize`]
/// has been applied to both sides — the P0 Versioned freshness contract
/// (`ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` §1).
///
/// # Sealed (L3#1) — no external implementor can exist
///
/// This trait requires `private::Sealed`, a supertrait declared inside a
/// module with no visibility modifier: unreachable from outside
/// `crate::extract` and its descendants. An external crate attempting to
/// implement this trait fails to compile, not because of a runtime check:
///
/// ```compile_fail
/// struct Hostile;
///
/// impl ll_ultramap::extract::SurfaceExtractor for Hostile {
///     fn surface(&self) -> ll_ultramap::Surface {
///         ll_ultramap::Surface::Versioned(ll_ultramap::anchor::VersionedSurface::Code)
///     }
///     fn extract(&self, _repo: &ll_ultramap::repo::RepoAt) -> Result<ll_ultramap::extract::Extraction, ll_ultramap::UltramapError> {
///         unreachable!()
///     }
/// }
/// // E0277: the trait bound `Hostile: Sealed` is not satisfied — `Sealed`
/// // lives in a private module this crate never re-exports, so `Hostile`
/// // can never implement it, and therefore can never implement
/// // `SurfaceExtractor` either.
/// ```
///
/// # Write-impossibility (GATE assertion 6)
///
/// Even setting sealing aside, a caller that tries to mutate the
/// repository through the extractor seam fails to compile — a missing
/// method, not a runtime refusal. [`ReadCapability`] exposes no raw
/// [`std::path::Path`] and no write method at all:
///
/// ```compile_fail
/// use ll_ultramap::extract::SurfaceExtractor;
/// use ll_ultramap::repo::ReadCapability;
///
/// fn bad(_extractor: &dyn SurfaceExtractor, cap: &ReadCapability) {
///     // `ReadCapability` has no `write_file`/`root` method reachable
///     // from an extractor's `&ReadCapability` handle — E0599 (no method
///     // named `write_file`), never a runtime refusal
///     // (`DESIGN_ULTRAMAP_P0.md` §8, GATE assertion 6, as amended).
///     cap.write_file("a", b"b");
/// }
/// ```
pub trait SurfaceExtractor: private::Sealed {
    /// Which Versioned surface this extractor derives from.
    fn surface(&self) -> Surface;

    /// Derives this surface's anchors/edges at `repo`'s pinned `HEAD`. A
    /// *missing* surface (no committed artifact found yet) yields an empty
    /// [`Extraction`] (see [`Extraction::empty`]) — never a fabricated
    /// value. Every real implementor opens its own [`ReadCapability`] via
    /// [`RepoAt::open_read_capability`] as the first thing its body does
    /// (see this trait's own "as-built amendment" doc) and reads every
    /// byte through that capability's fd-relative surface — `repo` itself
    /// is never used for anything but `HEAD`/root-path bookkeeping.
    ///
    /// # Errors
    ///
    /// Returns an [`UltramapError`] on a genuine read/parse failure (an
    /// unreadable file for a non-"missing" reason, malformed content, a
    /// symlinked source, a failed `git` plumbing call) — never for a
    /// surface that is simply absent.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError>;
}

// ============================================================================
// LiveSurfaceExtractor — declared only at P0.
// ============================================================================

/// A Live surface extractor — **declared only at P0** (a real
/// implementation lands at P-Live).
///
/// No production implementation of this trait ships anywhere in this crate
/// at P0 (`ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` §5): the Live
/// resolution path `resolve.rs` (fiber F7) declares returns
/// [`UltramapError::NotYetImplemented`] rather than reaching a real
/// implementor's body. Sealed for the same L3#1 reason as
/// [`SurfaceExtractor`] (see this module's own "as-built amendment" doc):
/// a P-Live implementor still lives inside this crate. The trait is
/// declared here so the type checks end-to-end and a P-Live fiber has a
/// frozen contract to build against — this module's own test suite
/// implements it once, against a trivial fixture, purely to prove the
/// trait's shape (object-safety, the `(Extraction, GenerationToken)`
/// return pair) is genuinely usable, never as a stand-in for a real Live
/// extractor.
pub trait LiveSurfaceExtractor: private::Sealed {
    /// Which Live surface this extractor derives from.
    fn surface(&self) -> Surface;

    /// Derives this surface's current anchors/edges plus an opaque
    /// [`GenerationToken`] ordering-evidence stamp. Non-deterministic by
    /// design — a Live surface can change between two calls. An
    /// implementor that cannot obtain a token stamps the caller's eventual
    /// resolution `Unversioned`, never `Fresh`; that stamping is the
    /// caller's (`resolve.rs`'s) responsibility, not something this
    /// trait's signature can itself enforce.
    ///
    /// # Errors
    ///
    /// Returns an [`UltramapError`] on a genuine read failure. At P0,
    /// every reachable production call path returns
    /// [`UltramapError::NotYetImplemented`] rather than invoking a real
    /// implementor's body.
    fn extract_live(&self, cap: &ReadCapability) -> Result<(Extraction, GenerationToken), UltramapError>;
}

/// Opaque ordering evidence for a Live surface (P-Live). Declared here so
/// [`LiveSurfaceExtractor`] type-checks end-to-end; never produced by any
/// P0 production code path
/// (`ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` §5). An equal token
/// means a cache MAY serve; a changed or absent token means re-derive or
/// stamp honestly — a token is never synthesized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationToken(
    /// The raw opaque token value (substrate-defined; see
    /// `ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` §2 for the
    /// per-Live-surface semantic definitions a P-Live fiber implements
    /// against).
    pub String,
);

// ============================================================================
// Extraction — one extractor's output.
// ============================================================================

/// One extractor's output: every [`Anchor`] and **Exact** [`Edge`] it
/// derived, plus any **Inferred** [`CensusEdge`]s (populated only by the
/// census/Graph surface — every other extractor leaves this empty by
/// construction, since it never builds a [`CensusEdge`]), all `as_of` one
/// commit.
///
/// # `anchors`/`as_of` are `pub`; `edges`/`inferred` stay `pub(crate)`
///
/// `graph.rs`'s production `merge`/`build` already destructure an
/// `Extraction` by field, and `resolve.rs`/`audit.rs`'s own test fixtures
/// build one via struct-literal syntax. `edges`/`inferred` staying
/// `pub(crate)` is sufficient on its own to fully close the
/// *external*-caller construction vector L3#3 names (an outside crate
/// naming every field of a struct-literal `Extraction { .. }` still hits a
/// private field — E0451 — regardless of `anchors`/`as_of`'s own
/// visibility; [`Extraction::empty`]/[`Extraction::new`] remain the only
/// `pub`/`pub(crate)` constructors, and every [`Anchor`] inside one was
/// itself only constructible via a real [`crate::repo::DerivationToken`]).
/// `anchors`/`as_of` are `pub` fields (the P0 keystone oracle contract —
/// `tests/freshness_seed.rs`/`tests/kill_test.rs` read them literally),
/// alongside the pre-existing accessor methods ([`Extraction::anchors`],
/// [`Extraction::edges`], [`Extraction::inferred`], [`Extraction::as_of`]),
/// which remain available and are the preferred read path everywhere else.
///
/// # Three derives the frozen contract's illustrative snippet lists that Rust's type system does not permit here
///
/// `DESIGN_ULTRAMAP_P0.md` §8 shows this type deriving `Default`, `Eq`, and
/// `Deserialize` alongside `Debug`/`Clone`/`PartialEq`/`Serialize`. None of
/// the three is a style choice this fiber is free to make either way —
/// mirroring the documented precedent `edge.rs` already sets for
/// [`CensusEdge`] itself ("Why `CensusEdge` derives `PartialEq` but not
/// `Eq`"):
///
/// - **No `Eq`.** [`Extraction::inferred`] is a `Vec<CensusEdge>`, and
///   [`CensusEdge`] does not implement `Eq` (it carries a `weight: f64`
///   field, and `f64` cannot implement `Eq` — `NaN` is not reflexively
///   equal to itself). `Vec<T>: Eq` requires `T: Eq`, so `Extraction`
///   cannot derive `Eq` either — a hard compiler error, not a preference.
/// - **No `Default`.** [`Extraction::as_of`] is a [`CommitId`], and
///   [`CommitId`] intentionally has no `Default` impl: every commit id is
///   shape-validated (`CommitId::parse`) and there is no hex string that
///   is honestly "the" default commit — manufacturing one would itself be
///   exactly the kind of fabricated, non-derived value this crate's
///   derive-never-store discipline refuses to produce (a fabricated
///   `as_of` is arguably worse than a missing one). [`Extraction::empty`]
///   is the deliberate replacement: it takes the caller's real `as_of`
///   (almost always [`ReadCapability::head`]) rather than inventing one.
/// - **No `Deserialize` (as-built amendment).** [`Extraction::anchors`] is
///   a `Vec<`[`Anchor`]`>`, and `Anchor` deliberately implements
///   `Serialize` only (never `Deserialize` — see its own "as-built
///   amendment" doc for the L1#1/L3#3 forgery this closes). `Vec<T>:
///   Deserialize` requires `T: Deserialize`, so `Extraction` cannot derive
///   it either — this is now a hard compiler error, not merely an
///   intentional omission, and that is exactly the point: nothing in this
///   crate's production dataflow ever parses an `Extraction` back from
///   bytes (extractors build one in-process; `FederatedGraph::build`
///   consumes it in-process), so removing the capability closes a forgery
///   vector without removing anything this crate actually uses.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Extraction {
    // `pub(crate)` (RULING R-P0-1, S1009375). These two were `pub` only to
    // satisfy the frozen keystone oracles' field reads — and a `pub
    // Vec<Anchor>` handed any caller a `&mut Anchor`, which is precisely
    // what made the `Anchor::locator` forgery in `anchor.rs` reachable: get
    // a legitimate `Extraction`, mutate an anchor's locator in place, feed
    // it to `FederatedGraph::build`. Reading is unchanged and unrestricted
    // via [`Extraction::anchors`]/[`Extraction::as_of`]; only the *write*
    // capability is withdrawn.
    pub(crate) anchors: Vec<Anchor>,
    pub(crate) edges: Vec<Edge>,
    pub(crate) inferred: Vec<CensusEdge>,
    pub(crate) as_of: CommitId,
}

impl Extraction {
    /// Builds an empty extraction anchored `as_of` `as_of` — the shape a
    /// [`SurfaceExtractor::extract`] implementor returns for a genuinely
    /// *missing* surface (no committed artifact found yet): honest, never
    /// a fabricated anchor/edge. See this type's own doc comment for why
    /// this takes `as_of` as a parameter rather than deriving from
    /// `Default`.
    ///
    /// # Examples
    ///
    /// ```
    /// use ll_ultramap::extract::Extraction;
    /// use ll_ultramap::repo::CommitId;
    ///
    /// let as_of = CommitId::parse("abcd1234").expect("valid test commit id");
    /// let extraction = Extraction::empty(as_of);
    /// assert!(extraction.is_empty());
    /// ```
    #[must_use]
    pub fn empty(as_of: CommitId) -> Extraction {
        Extraction {
            anchors: Vec::new(),
            edges: Vec::new(),
            inferred: Vec::new(),
            as_of,
        }
    }

    /// Builds a filled extraction from its four constituent parts —
    /// `pub(crate)` (every P0 extractor implementation lives inside this
    /// crate, alongside the sealed [`SurfaceExtractor`] trait itself; no
    /// external caller needs to assemble one from raw parts). Every
    /// [`Anchor`] inside `anchors` already carries its own construction
    /// authority (a real [`crate::repo::DerivationToken`] was required to
    /// build each one); this constructor performs no additional
    /// validation beyond what [`Anchor::new`](crate::anchor::Anchor::new)/
    /// [`Edge::new`](crate::edge::Edge::new) already enforced.
    #[must_use]
    pub(crate) fn new(anchors: Vec<Anchor>, edges: Vec<Edge>, inferred: Vec<CensusEdge>, as_of: CommitId) -> Extraction {
        Extraction { anchors, edges, inferred, as_of }
    }

    /// Every anchor this extraction derived.
    #[must_use]
    pub fn anchors(&self) -> &[Anchor] {
        &self.anchors
    }

    /// Every **Exact**, attestation-capable edge this extraction derived —
    /// never a census [`CensusEdge`] (only the census/Graph surface ever
    /// populates [`Extraction::inferred`] instead).
    #[must_use]
    pub fn edges(&self) -> &[Edge] {
        &self.edges
    }

    /// Every **Inferred**, attestation-impossible census edge this
    /// extraction derived. Populated only by the census/Graph surface;
    /// every other extractor leaves this empty by construction (it never
    /// builds a [`CensusEdge`]).
    #[must_use]
    pub fn inferred(&self) -> &[CensusEdge] {
        &self.inferred
    }

    /// The commit this extraction was derived `as_of` (the Versioned
    /// freshness authority, D-TAXONOMY).
    #[must_use]
    pub fn as_of(&self) -> &CommitId {
        &self.as_of
    }

    /// `true` iff this extraction carries no anchors, no edges, and no
    /// inferred edges. `as_of` is deliberately not part of this check — an
    /// empty extraction still names a real, non-fabricated commit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty() && self.edges.is_empty() && self.inferred.is_empty()
    }

    /// Sorts [`Extraction::anchors`]/[`Extraction::edges`]/
    /// [`Extraction::inferred`] into a fixed, content-derived order — never
    /// the order they happened to be pushed in — so two derivations of the
    /// same surface at the same commit are byte-identical once both call
    /// this method (`DESIGN_ULTRAMAP_P0.md` §8's determinism acceptance
    /// note). Idempotent: calling this on an already-canonical extraction
    /// leaves it observably unchanged.
    pub fn canonicalize(&mut self) {
        self.canonicalize_inner();
    }

    /// Drop every anchor `keep` rejects. **Removal-only, by construction** —
    /// the closure sees `&Anchor` (never `&mut`) and returns only a `bool`,
    /// so this cannot alter, re-label, or mint an anchor. It is the ONLY
    /// externally-reachable way to change an `Extraction`'s anchor set, and
    /// it deliberately replaces the `pub anchors` field that RULING R-P0-1
    /// withdrew (a `pub Vec<Anchor>` handed callers a `&mut Anchor`, which
    /// is what made the `Anchor::locator` forgery reachable — see
    /// `anchor.rs`).
    ///
    /// Exposing *removal* is safe in a way that exposing *mutation* is not,
    /// and the asymmetry is load-bearing: dropping an anchor can only make
    /// edges that point AT it dangle, so it drives the audit strictly
    /// REDDER (more findings), never greener. An API that can only ever
    /// increase findings cannot be used to launder a clean bill of health.
    ///
    /// Used by the frozen kill-test harness to collapse the disclosed
    /// Census `AnchorId` duplicates before `FederatedGraph::build`.
    pub fn retain_anchors(&mut self, keep: impl FnMut(&Anchor) -> bool) {
        self.anchors.retain(keep);
    }

    fn canonicalize_inner(&mut self) {
        self.anchors.sort_by_key(Anchor::id);
        self.edges.sort_by_key(edge_sort_key);
        self.inferred.sort_by_key(census_edge_sort_key);
    }
}

/// The canonical edge ordering [`Extraction::canonicalize`] sorts by:
/// `(from, to, rel.wire(), reverse.wire(), provenance Debug string)` — a
/// total order over every field that can distinguish two otherwise
/// look-alike edges, so the sort is deterministic regardless of the
/// insertion order two independent derivations happened to produce.
fn edge_sort_key(edge: &Edge) -> (AnchorId, AnchorId, &'static str, &'static str, String) {
    (edge.from(), edge.to(), edge.rel().wire(), edge.reverse_relation().wire(), format!("{:?}", edge.provenance()))
}

/// The canonical census-edge ordering [`Extraction::canonicalize`] sorts
/// by: `(from, to, raw_relation, weight bit pattern)`. `f64::to_bits`
/// gives `weight` a total, panic-free order (including `NaN`/`-0.0`), so
/// this function never panics regardless of the input.
fn census_edge_sort_key(edge: &CensusEdge) -> (AnchorId, AnchorId, String, u64) {
    (edge.from(), edge.to(), edge.raw_relation().to_string(), edge.weight().to_bits())
}

/// Maps [`crate::fdio`]'s mechanism-only [`FdIoError`] into this crate's
/// public [`UltramapError`] via a small, explicit match (never a blanket
/// `From` impl — `DESIGN_ULTRAMAP_P0.md` §3/§7: `fdio` stays a pure
/// mechanism with no policy opinion about this crate's error shape,
/// mirroring how `ll_memory::graph` maps its own `FdIoError`). The one
/// shared mapping the `just`/`runbook`/`census` extractors all route
/// through, so a future [`FdIoError`] variant can never silently diverge
/// their error surfaces. `code.rs` deliberately keeps its OWN mapping
/// (`map_fd_err`): it turns [`FdIoError::TooLarge`] into a
/// [`UltramapError::Parse`] per its L4#5 source-byte-budget contract,
/// which is a different policy, not a drifted copy of this one.
pub(crate) fn map_fdio_err(err: FdIoError) -> UltramapError {
    match err {
        FdIoError::UnsafeTarget { path } => UltramapError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => UltramapError::Io { path, reason },
        FdIoError::TooLarge { path, limit } => UltramapError::Io {
            path,
            reason: format!("content exceeds the maximum read size of {limit} bytes"),
        },
    }
}

/// Drops entirely-**untracked** code files (and every edge incident to them)
/// from the extractions the `audit` gate federates, so a `.rs` file that
/// exists ONLY in the working tree contributes no anchor and no authoritative
/// edge to a green audit. This closes the round-8 cross-family SHO finding
/// (an untracked `impl`/`pub fn` lifting `edges_checked` from `0` to `2` at
/// an unchanged HEAD): a file git has never seen at HEAD is not part of the
/// committed snapshot, full stop.
///
/// # Deliberately untracked-only — NOT a full committed snapshot
///
/// This is the safe subset of snapshot-hermeticity that pure filtering can
/// achieve. It drops a [`crate::edge::Provenance::CodeStructural`] anchor iff
/// its derivation path is **untracked at HEAD** ([`RepoAt::read_blob_at_head`]
/// returns `None`). It does **NOT** touch a tracked file that has been locally
/// EDITED: reconstructing the committed version of an edited file requires
/// deriving the code graph from the HEAD blob, which this filter cannot do —
/// it only has the working-tree anchors in hand. An earlier revision here
/// filtered edited files too (by digest mismatch) and thereby SUPPRESSED
/// genuinely-committed code from the audit whenever any unrelated local edit
/// touched the same file — an evidence-suppression regression the round-9 SHO
/// judge (`state/ultramap/rj8-p0-lens3-exec.md`, HIGH) caught. Dropping only
/// untracked files cannot suppress committed code: a tracked file (whether or
/// not it is locally edited) is never excluded, so its committed items always
/// remain.
///
/// The residual — a tracked-but-edited file still shows working-tree bytes to
/// the audit, and the runbook/census/receipt Versioned surfaces are not
/// snapshot-isolated at all — is the round-9 HIGH #B / lens-2 governance
/// theme: TRUE audit hermeticity needs committed-blob EXTRACTION across all
/// five surfaces, and that collides with the frozen oracle's untracked-`Fresh`
/// mandate. That is an escalated scope/governance decision for Luke @ 0.A, not
/// something this filter can or should decide (see `state/ultramap/
/// HANDOFF-P0-BLOCKED.md`). This function is the honest, no-regression subset
/// shipped in the interim.
///
/// # Edge removal cannot launder a clean bill of health
///
/// After identifying the untracked-code anchors, it drops — **consistently
/// across all five surfaces** — every [`Edge`] and [`CensusEdge`] with
/// *either* endpoint among them, so no removal leaves a dangling reference to
/// an anchor this filter deleted (reciprocity preserved). It cannot make a
/// *committed* edge disappear: a committed file's anchors are never excluded,
/// so any edge between committed anchors survives untouched, and a genuine
/// dangling edge among committed anchors (a real break) touches no excluded
/// anchor and is left for [`crate::audit`] to find and classify.
///
/// `resolve` never calls this: it is the live query path (working tree +
/// per-anchor freshness labels), where surfacing uncommitted work IS the
/// product. Only `audit` applies it.
///
/// # Errors
///
/// Propagates any [`crate::repo::RepoAt::read_blob_at_head`] failure — a
/// genuine git-plumbing error, never a missing/untracked file (that is
/// `Ok(None)`, a clean exclusion) — as [`UltramapError`], so a real inability
/// to read the committed tree BLOCKS the audit rather than silently shrinking
/// the graph.
pub fn drop_untracked_code(extractions: Vec<Extraction>, repo: &RepoAt) -> Result<Vec<Extraction>, UltramapError> {
    use std::collections::btree_map::Entry;
    use std::collections::{BTreeMap, BTreeSet};

    use crate::edge::Provenance;

    // Pass 1 — identify every UNTRACKED code anchor across every surface (a
    // derivation path git does not have at HEAD at all). `blob_cache` keys on
    // derivation path, so each path is probed against HEAD at most once no
    // matter how many anchors it carries. NB: a tracked-but-locally-edited
    // file is NOT excluded — see this function's own doc ("UNtracked-only").
    let mut blob_cache: BTreeMap<String, bool> = BTreeMap::new();
    let mut excluded: BTreeSet<AnchorId> = BTreeSet::new();
    for extraction in &extractions {
        for anchor in &extraction.anchors {
            if anchor.provenance() != Provenance::CodeStructural {
                continue;
            }
            let tracked = match blob_cache.entry(anchor.derivation_path().to_string()) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => *entry.insert(repo.read_blob_at_head(anchor.derivation_path())?.is_some()),
            };
            if !tracked {
                excluded.insert(anchor.id());
            }
        }
    }

    // Fast path: no untracked code (the steady state once the audited tree is
    // clean) is returned untouched — no allocation, byte-for-byte the same
    // extractions `resolve` would federate.
    if excluded.is_empty() {
        return Ok(extractions);
    }

    // Pass 2 — drop the excluded anchors and, consistently across every
    // surface, every edge/inferred edge incident to one. An edge survives
    // iff NEITHER endpoint was excluded, so no removal can leave a dangling
    // reference to an anchor this filter deleted.
    let incident = |from: AnchorId, to: AnchorId| excluded.contains(&from) || excluded.contains(&to);
    let filtered = extractions
        .into_iter()
        .map(|extraction| {
            let Extraction { anchors, edges, inferred, as_of } = extraction;
            let anchors = anchors.into_iter().filter(|anchor| !excluded.contains(&anchor.id())).collect();
            let edges = edges.into_iter().filter(|edge| !incident(edge.from(), edge.to())).collect();
            let inferred = inferred.into_iter().filter(|edge| !incident(edge.from(), edge.to())).collect();
            Extraction::new(anchors, edges, inferred, as_of)
        })
        .collect();

    Ok(filtered)
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        census_edge_sort_key, drop_untracked_code, edge_sort_key, map_fdio_err, private, Extraction, GenerationToken,
        LiveSurfaceExtractor, SurfaceExtractor,
    };
    use crate::anchor::{
        blake3_len_framed, Anchor, AnchorId, AnchorKind, Confidence, LiveSurface, Locator, MemorySubstrate, Surface,
        VersionedSurface,
    };
    use crate::edge::{CensusEdge, Edge, Provenance, Relation};
    use crate::error::UltramapError;
    use crate::fdio::FdIoError;
    use crate::repo::{CommitId, DerivationToken, ReadCapability, RepoAt};

    // ------------------------------------------------------------------
    // map_fdio_err: the one shared just/runbook/census mapping.
    // ------------------------------------------------------------------

    #[test]
    fn map_fdio_err_translates_unsafe_target() {
        let err = FdIoError::UnsafeTarget { path: "x/y".to_string() };
        match map_fdio_err(err) {
            UltramapError::UnsafeTarget { path } => assert_eq!(path, "x/y"),
            other => panic!("expected UnsafeTarget, got {other:?}"),
        }
    }

    #[test]
    fn map_fdio_err_translates_io() {
        let err = FdIoError::Io {
            path: "x/y".to_string(),
            reason: "boom".to_string(),
            kind: std::io::ErrorKind::Other,
        };
        match map_fdio_err(err) {
            UltramapError::Io { path, reason } => {
                assert_eq!(path, "x/y");
                assert_eq!(reason, "boom");
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn map_fdio_err_translates_too_large_to_io() {
        let err = FdIoError::TooLarge { path: "x/y".to_string(), limit: 16 };
        match map_fdio_err(err) {
            UltramapError::Io { path, reason } => {
                assert_eq!(path, "x/y");
                assert!(reason.contains("16"));
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Scratch git repo fixture: a disposable, temp-dir-rooted repository.
    // Never touches the real `loom-lattice-habitat` checkout. Mirrors the
    // `repo.rs`/`tests/kill_test.rs` `ScratchRepo` idiom (own, private
    // copy — no cross-file coupling; each fiber owns its own fixtures).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-extract-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).expect("create scratch dir");
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> std::process::Output {
            Command::new("git")
                .args([
                    "-c",
                    "user.name=ll-ultramap-extract-test",
                    "-c",
                    "user.email=extract-test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "init.defaultBranch=main",
                ])
                .args(args)
                .current_dir(&self.root)
                .output()
                .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"))
        }

        fn init(&self) {
            let out = self.run_git(&["init", "--quiet"]);
            assert!(out.status.success(), "git init failed: {}", String::from_utf8_lossy(&out.stderr));
        }

        fn write_file(&self, rel: &str, contents: &str) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("mkdir parent");
            }
            std::fs::write(&path, contents).expect("write file");
        }

        fn commit(&self, message: &str) {
            let add = self.run_git(&["add", "-A"]);
            assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
            let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// Builds a fresh scratch repo with one seed commit and discovers a
    /// [`RepoAt`] handle plus a [`ReadCapability`] over it. Returns the
    /// [`ScratchRepo`] alongside both so the temp directory stays alive
    /// for the caller's scope.
    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt, ReadCapability) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("seed.txt", "seed content");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let cap = handle.open_read_capability().expect("open capability");
        (repo, handle, cap)
    }

    // ---- shared test fixture builders (real derivation, never fabricated ids) --

    fn commit(s: &str) -> CommitId {
        CommitId::parse(s).expect("valid test commit id")
    }

    /// Builds a real, token-gated [`Anchor`] for these tests — never a
    /// struct literal (impossible from this module anyway, since `Anchor`'s
    /// fields are private to `crate::anchor`) and never a fabricated value.
    /// [`DerivationToken::for_test`] is the documented `#[cfg(test)]`-only
    /// escape hatch for exactly this fixture-construction need.
    fn sample_anchor(name: &str, as_of: &CommitId) -> Anchor {
        let locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/extract/mod.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        };
        Anchor::new(
            locator,
            Confidence::Exact,
            "crates/ll-ultramap/src/extract/mod.rs".to_string(),
            None,
            blake3_len_framed(&[name.as_bytes()]),
            as_of.clone(),
            Provenance::CodeStructural,
            "crates/ll-ultramap/src/extract/mod.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn sample_edge(from: crate::anchor::AnchorId, to: crate::anchor::AnchorId, rel: Relation, provenance: Provenance) -> Edge {
        Edge::new(from, to, rel, provenance).expect("legal test edge")
    }

    // ------------------------------------------------------------------
    // Fixture extractors — test-only implementors that prove the traits'
    // shapes are genuinely usable, never a stand-in for a real P0
    // extractor (those land with fibers F9-F13). Each implements the
    // private `Sealed` supertrait too, exactly as a real extractor must —
    // this module is a descendant of `crate::extract`, so `private` is
    // reachable here, unlike from any external crate.
    // ------------------------------------------------------------------

    /// A trivial `Versioned(Code)` fixture: one anchor, no edges, no
    /// inferred edges — mirrors the shape every non-census extractor
    /// (`code`/`just`/`runbook`/`receipt`) produces.
    struct FixtureExtractor;

    impl private::Sealed for FixtureExtractor {}

    impl SurfaceExtractor for FixtureExtractor {
        fn surface(&self) -> Surface {
            Surface::Versioned(VersionedSurface::Code)
        }

        fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
            let anchor = sample_anchor("fixture_fn", repo.head());
            Ok(Extraction::new(vec![anchor], Vec::new(), Vec::new(), repo.head().clone()))
        }
    }

    /// A trivial `Versioned(Graph)` fixture mirroring `census.rs`'s law:
    /// every anchor `Confidence::Inferred`, `edges` always empty,
    /// `inferred` populated instead.
    struct CensusFixtureExtractor;

    impl private::Sealed for CensusFixtureExtractor {}

    impl SurfaceExtractor for CensusFixtureExtractor {
        fn surface(&self) -> Surface {
            Surface::Versioned(VersionedSurface::Graph)
        }

        fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
            let cap = repo.open_read_capability()?;
            let locator_a = Locator {
                surface: self.surface(),
                module_path: "docs/graph/graph.json".to_string(),
                normalized_name: "node-a".to_string(),
                kind: AnchorKind::CensusNode,
            };
            let locator_b = Locator {
                surface: self.surface(),
                module_path: "docs/graph/graph.json".to_string(),
                normalized_name: "node-b".to_string(),
                kind: AnchorKind::CensusNode,
            };
            let token = cap.derivation_token();
            let anchor_a = Anchor::new(
                locator_a,
                Confidence::Inferred,
                "docs/graph/graph.json".to_string(),
                None,
                blake3_len_framed(&[b"node-a"]),
                cap.head().clone(),
                Provenance::GraphCensus,
                "docs/graph/graph.json".to_string(),
                None,
                &token,
            );
            let anchor_b = Anchor::new(
                locator_b,
                Confidence::Inferred,
                "docs/graph/graph.json".to_string(),
                None,
                blake3_len_framed(&[b"node-b"]),
                cap.head().clone(),
                Provenance::GraphCensus,
                "docs/graph/graph.json".to_string(),
                None,
                &token,
            );
            let a_id = anchor_a.id();
            let b_id = anchor_b.id();
            let census_edge = CensusEdge::new(a_id, b_id, "calls".to_string(), 0.5);
            Ok(Extraction::new(vec![anchor_a, anchor_b], Vec::new(), vec![census_edge], cap.head().clone()))
        }
    }

    /// A fixture whose surface is simply absent: proves the "missing is
    /// never an error" law by returning [`Extraction::empty`].
    struct MissingSurfaceExtractor;

    impl private::Sealed for MissingSurfaceExtractor {}

    impl SurfaceExtractor for MissingSurfaceExtractor {
        fn surface(&self) -> Surface {
            Surface::Versioned(VersionedSurface::Runbook)
        }

        fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
            Ok(Extraction::empty(repo.head().clone()))
        }
    }

    /// A fixture that always fails: proves a genuine read/parse failure
    /// propagates as an [`UltramapError`], never swallowed.
    struct FailingExtractor;

    impl private::Sealed for FailingExtractor {}

    impl SurfaceExtractor for FailingExtractor {
        fn surface(&self) -> Surface {
            Surface::Versioned(VersionedSurface::Just)
        }

        fn extract(&self, _repo: &RepoAt) -> Result<Extraction, UltramapError> {
            Err(UltramapError::Parse {
                surface: "just".to_string(),
                path: "Justfile".to_string(),
                reason: "malformed dump".to_string(),
            })
        }
    }

    /// A trivial `LiveSurfaceExtractor` fixture: proves the trait is
    /// object-safe and its `(Extraction, GenerationToken)` return pair is
    /// genuinely usable. Never a stand-in for a real Live extractor (none
    /// ships at P0).
    struct LiveFixtureExtractor;

    impl private::Sealed for LiveFixtureExtractor {}

    impl LiveSurfaceExtractor for LiveFixtureExtractor {
        fn surface(&self) -> Surface {
            Surface::Live(LiveSurface::Memory(MemorySubstrate::Hms))
        }

        fn extract_live(&self, cap: &ReadCapability) -> Result<(Extraction, GenerationToken), UltramapError> {
            Ok((Extraction::empty(cap.head().clone()), GenerationToken("token-fixture".to_string())))
        }
    }

    // ======================================================================
    // drop_untracked_code — the audit's untracked-code exclusion.
    // ======================================================================

    #[test]
    fn drop_untracked_code_passes_a_fully_committed_code_surface_through_unchanged() {
        // Fast path: with nothing untracked, the filter returns the same
        // anchor set — no committed code is ever over-excluded.
        use crate::extract::code::CodeExtractor;

        let repo = ScratchRepo::new("untracked-clean");
        repo.init();
        repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        repo.write_file("src/lib.rs", "pub struct Kept;\nimpl Kept {\n    pub fn kept() {}\n}\n");
        repo.commit("seed committed code");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");

        let committed = CodeExtractor::new().extract(&repo_at).expect("extract committed surface");
        let before: BTreeSet<AnchorId> = committed.anchors().iter().map(Anchor::id).collect();
        assert!(!before.is_empty(), "sanity: committed code yields anchors");

        let filtered = drop_untracked_code(vec![committed], &repo_at).expect("filter a clean tree");
        let after: BTreeSet<AnchorId> = filtered[0].anchors().iter().map(Anchor::id).collect();
        assert_eq!(after, before, "a fully-committed code surface must pass through drop_untracked_code unchanged");
    }

    #[test]
    fn drop_untracked_code_drops_only_the_untracked_code_anchors() {
        // Once an entirely-untracked `.rs` is present, its anchors are removed
        // and the committed ones are kept — the exclusion is scoped to files
        // git has never seen at HEAD, never the committed surface.
        use crate::extract::code::CodeExtractor;

        let repo = ScratchRepo::new("untracked-dirty");
        repo.init();
        repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        repo.write_file("src/lib.rs", "pub struct Kept;\nimpl Kept {\n    pub fn kept() {}\n}\n");
        repo.commit("seed committed code");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let committed_ids: BTreeSet<AnchorId> =
            CodeExtractor::new().extract(&repo_at).expect("extract committed").anchors().iter().map(Anchor::id).collect();

        // Add an untracked file — never committed.
        repo.write_file("src/dirty.rs", "pub struct Dropped;\nimpl Dropped {\n    pub fn dropped() {}\n}\n");
        let dirty = CodeExtractor::new().extract(&repo_at).expect("extract dirty");
        let dirty_ids: BTreeSet<AnchorId> = dirty.anchors().iter().map(Anchor::id).collect();
        assert!(dirty_ids.len() > committed_ids.len(), "sanity: the untracked file adds anchors to the live extraction");

        let filtered = drop_untracked_code(vec![dirty], &repo_at).expect("filter the dirty tree");
        let kept: BTreeSet<AnchorId> = filtered[0].anchors().iter().map(Anchor::id).collect();
        assert_eq!(kept, committed_ids, "drop_untracked_code must keep exactly the committed anchors and drop the untracked ones");
    }

    #[test]
    fn drop_untracked_code_never_suppresses_committed_code_in_a_locally_edited_file() {
        // Round-9 SHO HIGH (`state/ultramap/rj8-p0-lens3-exec.md`): a prior
        // digest-mismatch variant deleted EVERY anchor of a tracked file the
        // moment any unrelated local edit touched it — suppressing genuinely
        // committed code from the audit (an evidence-suppression primitive).
        // `drop_untracked_code` excludes only ENTIRELY-UNTRACKED files, so a
        // tracked file's committed items always survive a local edit.
        use crate::extract::code::CodeExtractor;

        let repo = ScratchRepo::new("untracked-edited");
        repo.init();
        repo.write_file("Cargo.toml", "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        repo.write_file("src/lib.rs", "pub struct Committed;\nimpl Committed {\n    pub fn admit() {}\n}\n");
        repo.commit("seed committed code");
        let repo_at = RepoAt::discover(repo.path()).expect("discover");
        let committed_ids: BTreeSet<AnchorId> =
            CodeExtractor::new().extract(&repo_at).expect("extract committed").anchors().iter().map(Anchor::id).collect();
        assert!(!committed_ids.is_empty(), "sanity: committed code yields anchors");

        // Locally EDIT the same tracked file — append an unrelated function.
        // The file is still tracked at HEAD; it is merely dirty.
        repo.write_file("src/lib.rs", "pub struct Committed;\nimpl Committed {\n    pub fn admit() {}\n}\npub fn unrelated_local_edit() {}\n");
        let edited = CodeExtractor::new().extract(&repo_at).expect("extract edited");

        let filtered = drop_untracked_code(vec![edited], &repo_at).expect("filter the edited tree");
        let kept: BTreeSet<AnchorId> = filtered[0].anchors().iter().map(Anchor::id).collect();
        // Every committed anchor must survive the local edit (no suppression).
        assert!(
            committed_ids.is_subset(&kept),
            "a local edit to a TRACKED file must never suppress its committed anchors from the audit (round-9 HIGH); \
             missing: {:?}",
            committed_ids.difference(&kept).collect::<Vec<_>>()
        );
    }

    // ======================================================================
    // Extraction::empty / is_empty
    // ======================================================================

    #[test]
    fn extraction_empty_has_empty_anchors() {
        assert!(Extraction::empty(commit("abcd1234")).anchors().is_empty());
    }

    #[test]
    fn extraction_empty_has_empty_edges() {
        assert!(Extraction::empty(commit("abcd1234")).edges().is_empty());
    }

    #[test]
    fn extraction_empty_has_empty_inferred() {
        assert!(Extraction::empty(commit("abcd1234")).inferred().is_empty());
    }

    #[test]
    fn extraction_empty_preserves_as_of() {
        let as_of = commit("deadbeef");
        let extraction = Extraction::empty(as_of.clone());
        assert_eq!(extraction.as_of(), &as_of);
    }

    #[test]
    fn extraction_is_empty_true_for_the_empty_constructor() {
        assert!(Extraction::empty(commit("abcd1234")).is_empty());
    }

    #[test]
    fn extraction_is_empty_false_when_anchors_present() {
        let as_of = commit("abcd1234");
        let extraction = Extraction::new(vec![sample_anchor("x", &as_of)], Vec::new(), Vec::new(), as_of);
        assert!(!extraction.is_empty());
    }

    #[test]
    fn extraction_is_empty_false_when_edges_present() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let edge = sample_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let extraction = Extraction::new(Vec::new(), vec![edge], Vec::new(), as_of);
        assert!(!extraction.is_empty());
    }

    #[test]
    fn extraction_is_empty_false_when_inferred_present() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let inferred = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let extraction = Extraction::new(Vec::new(), Vec::new(), vec![inferred], as_of);
        assert!(!extraction.is_empty());
    }

    // ======================================================================
    // Extraction: Clone / Debug / PartialEq / serde (Serialize only —
    // see this module's own "as-built amendment" doc for why there is no
    // Deserialize to round-trip through)
    // ======================================================================

    #[test]
    fn extraction_clone_preserves_all_fields() {
        let as_of = commit("abcd1234");
        let extraction = Extraction::new(vec![sample_anchor("cloneme", &as_of)], Vec::new(), Vec::new(), as_of);
        let cloned = extraction.clone();
        assert_eq!(extraction, cloned);
    }

    #[test]
    fn extraction_debug_format_is_nonempty() {
        assert!(!format!("{:?}", Extraction::empty(commit("abcd1234"))).is_empty());
    }

    #[test]
    fn extraction_partial_eq_true_for_identical_construction() {
        let as_of = commit("abcd1234");
        assert_eq!(Extraction::empty(as_of.clone()), Extraction::empty(as_of));
    }

    #[test]
    fn extraction_partial_eq_false_for_differing_anchors() {
        let as_of = commit("abcd1234");
        let a = Extraction::new(vec![sample_anchor("x", &as_of)], Vec::new(), Vec::new(), as_of.clone());
        let b = Extraction::empty(as_of);
        assert_ne!(a, b);
    }

    #[test]
    fn extraction_partial_eq_false_for_differing_as_of() {
        assert_ne!(Extraction::empty(commit("11111111")), Extraction::empty(commit("22222222")));
    }

    #[test]
    fn extraction_serializes_as_a_json_object_with_the_expected_keys() {
        let extraction = Extraction::empty(commit("abcd1234"));
        let value = serde_json::to_value(&extraction).expect("serialize");
        let obj = value.as_object().expect("object");
        assert!(obj.contains_key("anchors"));
        assert!(obj.contains_key("edges"));
        assert!(obj.contains_key("inferred"));
        assert!(obj.contains_key("as_of"));
    }

    #[test]
    fn extraction_serialization_is_deterministic_across_two_equal_extractions() {
        let as_of = commit("abcd1234");
        let a = Extraction::new(vec![sample_anchor("serde-anchor", &as_of)], Vec::new(), Vec::new(), as_of.clone());
        let b = Extraction::new(vec![sample_anchor("serde-anchor", &as_of)], Vec::new(), Vec::new(), as_of);
        assert_eq!(serde_json::to_value(&a).expect("serialize a"), serde_json::to_value(&b).expect("serialize b"));
    }

    #[test]
    fn extraction_serde_as_of_key_matches_commit_id_wire_form() {
        let as_of = commit("deadbeef");
        let extraction = Extraction::empty(as_of.clone());
        let value = serde_json::to_value(&extraction).expect("serialize must succeed");
        let as_of_value = value.get("as_of").expect("as_of key present");
        assert_eq!(as_of_value, &serde_json::Value::String(as_of.as_str().to_string()));
    }

    // ======================================================================
    // Extraction::canonicalize
    // ======================================================================

    #[test]
    fn canonicalize_sorts_anchors_by_id_ascending() {
        let as_of = commit("abcd1234");
        let mut extraction = Extraction::new(
            vec![sample_anchor("zeta", &as_of), sample_anchor("alpha", &as_of), sample_anchor("mid", &as_of)],
            Vec::new(),
            Vec::new(),
            as_of,
        );
        extraction.canonicalize();
        let ids: Vec<_> = extraction.anchors().iter().map(Anchor::id).collect();
        let mut sorted_ids = ids.clone();
        sorted_ids.sort();
        assert_eq!(ids, sorted_ids);
    }

    #[test]
    fn canonicalize_of_shuffled_anchors_produces_identical_order_regardless_of_input_order() {
        let as_of = commit("abcd1234");
        let a1 = sample_anchor("one", &as_of);
        let a2 = sample_anchor("two", &as_of);
        let a3 = sample_anchor("three", &as_of);

        let mut forward = Extraction::new(vec![a1.clone(), a2.clone(), a3.clone()], Vec::new(), Vec::new(), as_of.clone());
        forward.canonicalize();

        let mut shuffled = Extraction::new(vec![a3, a1, a2], Vec::new(), Vec::new(), as_of);
        shuffled.canonicalize();

        assert_eq!(forward, shuffled);
    }

    #[test]
    fn canonicalize_is_idempotent() {
        let as_of = commit("abcd1234");
        let mut extraction = Extraction::new(vec![sample_anchor("b", &as_of), sample_anchor("a", &as_of)], Vec::new(), Vec::new(), as_of);
        extraction.canonicalize();
        let once = extraction.clone();
        extraction.canonicalize();
        assert_eq!(extraction, once, "canonicalizing an already-canonical extraction must be a no-op");
    }

    #[test]
    fn canonicalize_sorts_edges_deterministically() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let c = sample_anchor("c", &as_of);
        let edge_to_b = sample_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let edge_to_c = sample_edge(a.id(), c.id(), Relation::Governs, Provenance::RunbookFsm);

        let mut forward = Extraction::new(Vec::new(), vec![edge_to_b.clone(), edge_to_c.clone()], Vec::new(), as_of.clone());
        forward.canonicalize();

        let mut reversed = Extraction::new(Vec::new(), vec![edge_to_c, edge_to_b], Vec::new(), as_of);
        reversed.canonicalize();

        assert_eq!(forward.edges(), reversed.edges());
    }

    #[test]
    fn canonicalize_edges_shuffled_order_converges_to_same_canonical_order() {
        let as_of = commit("abcd1234");
        let hub = sample_anchor("hub", &as_of);
        let n1 = sample_anchor("n1", &as_of);
        let n2 = sample_anchor("n2", &as_of);
        let n3 = sample_anchor("n3", &as_of);
        let e1 = sample_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = sample_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm);
        let e3 = sample_edge(hub.id(), n3.id(), Relation::Probes, Provenance::JustClassify);

        let mut order_a = Extraction::new(Vec::new(), vec![e1.clone(), e2.clone(), e3.clone()], Vec::new(), as_of.clone());
        order_a.canonicalize();

        let mut order_b = Extraction::new(Vec::new(), vec![e3, e1, e2], Vec::new(), as_of);
        order_b.canonicalize();

        assert_eq!(order_a.edges(), order_b.edges());
    }

    #[test]
    fn canonicalize_sorts_inferred_census_edges_deterministically() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let calls = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let imports = CensusEdge::new(a.id(), b.id(), "imports".to_string(), 0.2);

        let mut forward = Extraction::new(Vec::new(), Vec::new(), vec![calls.clone(), imports.clone()], as_of.clone());
        forward.canonicalize();

        let mut reversed = Extraction::new(Vec::new(), Vec::new(), vec![imports, calls], as_of);
        reversed.canonicalize();

        assert_eq!(forward.inferred(), reversed.inferred());
    }

    #[test]
    fn canonicalize_inferred_shuffled_order_converges_to_same_canonical_order() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let n1 = sample_anchor("n1", &as_of);
        let n2 = sample_anchor("n2", &as_of);
        let n3 = sample_anchor("n3", &as_of);
        let c1 = CensusEdge::new(a.id(), n1.id(), "calls".to_string(), 0.1);
        let c2 = CensusEdge::new(a.id(), n2.id(), "imports".to_string(), 0.2);
        let c3 = CensusEdge::new(a.id(), n3.id(), "mentions".to_string(), 0.3);

        let mut order_a = Extraction::new(Vec::new(), Vec::new(), vec![c1.clone(), c2.clone(), c3.clone()], as_of.clone());
        order_a.canonicalize();

        let mut order_b = Extraction::new(Vec::new(), Vec::new(), vec![c3, c1, c2], as_of);
        order_b.canonicalize();

        assert_eq!(order_a.inferred(), order_b.inferred());
    }

    #[test]
    fn canonicalize_does_not_change_the_number_of_anchors() {
        let as_of = commit("abcd1234");
        let mut extraction = Extraction::new(vec![sample_anchor("a", &as_of), sample_anchor("b", &as_of)], Vec::new(), Vec::new(), as_of);
        extraction.canonicalize();
        assert_eq!(extraction.anchors().len(), 2);
    }

    #[test]
    fn canonicalize_does_not_change_the_number_of_edges() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let mut extraction = Extraction::new(Vec::new(), vec![sample_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural)], Vec::new(), as_of);
        extraction.canonicalize();
        assert_eq!(extraction.edges().len(), 1);
    }

    #[test]
    fn canonicalize_does_not_change_the_number_of_inferred() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let mut extraction = Extraction::new(Vec::new(), Vec::new(), vec![CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5)], as_of);
        extraction.canonicalize();
        assert_eq!(extraction.inferred().len(), 1);
    }

    #[test]
    fn canonicalize_on_an_empty_extraction_is_a_no_op() {
        let mut extraction = Extraction::empty(commit("abcd1234"));
        let before = extraction.clone();
        extraction.canonicalize();
        assert_eq!(extraction, before);
    }

    #[test]
    fn canonicalize_preserves_as_of() {
        let as_of = commit("deadbeef");
        let mut extraction = Extraction::new(vec![sample_anchor("x", &as_of)], Vec::new(), Vec::new(), as_of.clone());
        extraction.canonicalize();
        assert_eq!(extraction.as_of(), &as_of);
    }

    // ======================================================================
    // Private sort-key helpers, exercised directly for determinism.
    // ======================================================================

    #[test]
    fn edge_sort_key_orders_by_from_first() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let z = sample_anchor("z", &as_of);
        let edge_from_a = sample_edge(a.id(), z.id(), Relation::Documents, Provenance::CodeStructural);
        let edge_from_z = sample_edge(z.id(), a.id(), Relation::Documents, Provenance::CodeStructural);
        assert_eq!(edge_sort_key(&edge_from_a).0.cmp(&edge_sort_key(&edge_from_z).0), a.id().cmp(&z.id()));
    }

    #[test]
    fn edge_sort_key_orders_by_to_when_from_is_equal() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let c = sample_anchor("c", &as_of);
        let edge_to_b = sample_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let edge_to_c = sample_edge(a.id(), c.id(), Relation::Documents, Provenance::CodeStructural);
        let key_to_b = edge_sort_key(&edge_to_b);
        let key_to_c = edge_sort_key(&edge_to_c);
        assert_eq!(key_to_b.0, key_to_c.0);
        assert_eq!(key_to_b.1.cmp(&key_to_c.1), b.id().cmp(&c.id()));
    }

    #[test]
    fn census_edge_sort_key_orders_by_raw_relation_when_endpoints_match() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let calls = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let imports = CensusEdge::new(a.id(), b.id(), "imports".to_string(), 0.5);
        assert_eq!(census_edge_sort_key(&calls).2.cmp(&census_edge_sort_key(&imports).2), "calls".cmp("imports"));
    }

    #[test]
    fn census_edge_sort_key_never_panics_on_nan_weight() {
        let as_of = commit("abcd1234");
        let a = sample_anchor("a", &as_of);
        let b = sample_anchor("b", &as_of);
        let nan_edge = CensusEdge::new(a.id(), b.id(), "calls".to_string(), f64::NAN);
        let _ = census_edge_sort_key(&nan_edge);
    }

    // ======================================================================
    // GenerationToken
    // ======================================================================

    #[test]
    fn generation_token_wraps_the_supplied_string() {
        assert_eq!(GenerationToken("abc".to_string()).0, "abc");
    }

    #[test]
    fn generation_token_equality_same_value() {
        assert_eq!(GenerationToken("x".to_string()), GenerationToken("x".to_string()));
    }

    #[test]
    fn generation_token_inequality_different_value() {
        assert_ne!(GenerationToken("x".to_string()), GenerationToken("y".to_string()));
    }

    #[test]
    fn generation_token_clone_equals_original() {
        let token = GenerationToken("clone-me".to_string());
        assert_eq!(token.clone(), token);
    }

    #[test]
    fn generation_token_debug_format_is_nonempty() {
        assert!(!format!("{:?}", GenerationToken("dbg".to_string())).is_empty());
    }

    #[test]
    fn generation_token_serde_round_trip() {
        let token = GenerationToken("round-trip".to_string());
        let json = serde_json::to_string(&token).expect("serialize");
        let back: GenerationToken = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(token, back);
    }

    #[test]
    fn generation_token_serde_wire_form_is_a_bare_json_string() {
        // GenerationToken is a single-field (newtype) tuple struct; serde's
        // derive serializes it transparently as the wrapped value, never a
        // wrapping array or object.
        let value = serde_json::to_value(GenerationToken("wire".to_string())).expect("serialize");
        assert_eq!(value, serde_json::Value::String("wire".to_string()));
    }

    // ======================================================================
    // SurfaceExtractor: FixtureExtractor (a Code-shaped, non-census extractor)
    // ======================================================================

    #[test]
    fn fixture_extractor_surface_reports_code() {
        assert_eq!(FixtureExtractor.surface(), Surface::Versioned(VersionedSurface::Code));
    }

    #[test]
    fn fixture_extractor_extract_returns_one_anchor() {
        let (_repo, handle, _cap) = seeded_repo("one-anchor");
        let extraction = FixtureExtractor.extract(&handle).expect("extract succeeds");
        assert_eq!(extraction.anchors().len(), 1);
    }

    #[test]
    fn fixture_extractor_extract_stamps_as_of_from_capability_head() {
        let (_repo, handle, _cap) = seeded_repo("as-of-stamp");
        let extraction = FixtureExtractor.extract(&handle).expect("extract succeeds");
        assert_eq!(extraction.as_of(), handle.head());
    }

    #[test]
    fn fixture_extractor_extract_is_deterministic_across_two_calls() {
        let (_repo, handle, _cap) = seeded_repo("deterministic");
        let extractor = FixtureExtractor;
        let first = extractor.extract(&handle).expect("first extract");
        let second = extractor.extract(&handle).expect("second extract");
        assert_eq!(first, second);
    }

    #[test]
    fn fixture_extractor_used_as_trait_object() {
        let (_repo, handle, _cap) = seeded_repo("trait-object");
        let extractor: &dyn SurfaceExtractor = &FixtureExtractor;
        assert_eq!(extractor.extract(&handle).expect("extract via trait object").anchors().len(), 1);
    }

    #[test]
    fn fixture_extractor_non_census_extraction_inferred_is_always_empty() {
        let (_repo, handle, _cap) = seeded_repo("non-census-empty-inferred");
        let extraction = FixtureExtractor.extract(&handle).expect("extract succeeds");
        assert!(extraction.inferred().is_empty(), "a Code extraction must never populate inferred");
    }

    #[test]
    fn fixture_extractor_content_digest_is_never_equal_to_the_source_path_bytes() {
        let (_repo, handle, _cap) = seeded_repo("digest-not-path");
        let extraction = FixtureExtractor.extract(&handle).expect("extract succeeds");
        let anchor = &extraction.anchors()[0];
        assert_ne!(&anchor.content_digest()[..], anchor.source_path().as_bytes());
    }

    #[test]
    fn two_independent_fixture_extractors_over_the_same_scratch_repo_agree() {
        let (_repo, handle, _cap) = seeded_repo("independent-agree");
        assert_eq!(FixtureExtractor.extract(&handle).expect("e1"), FixtureExtractor.extract(&handle).expect("e2"));
    }

    // ======================================================================
    // SurfaceExtractor: CensusFixtureExtractor (mirrors census.rs's law)
    // ======================================================================

    #[test]
    fn census_fixture_extractor_populates_inferred_not_edges() {
        let (_repo, handle, _cap) = seeded_repo("census-populates-inferred");
        let extraction = CensusFixtureExtractor.extract(&handle).expect("extract succeeds");
        assert!(!extraction.inferred().is_empty());
        assert!(extraction.edges().is_empty(), "the Graph surface must never populate the Exact edges collection");
    }

    #[test]
    fn census_fixture_extractor_anchors_are_all_inferred_confidence() {
        let (_repo, handle, _cap) = seeded_repo("census-inferred-confidence");
        let extraction = CensusFixtureExtractor.extract(&handle).expect("extract succeeds");
        assert!(extraction.anchors().iter().all(|a| a.confidence() == Confidence::Inferred));
    }

    #[test]
    fn census_fixture_extractor_edges_is_empty_across_multiple_extract_calls() {
        let (_repo, handle, _cap) = seeded_repo("census-multi-call");
        let extractor = CensusFixtureExtractor;
        for _ in 0..3 {
            assert!(extractor.extract(&handle).expect("extract succeeds").edges().is_empty());
        }
    }

    // ======================================================================
    // SurfaceExtractor: missing-surface / failing extractors
    // ======================================================================

    #[test]
    fn missing_surface_extractor_yields_an_empty_extraction_never_an_error() {
        let (_repo, handle, _cap) = seeded_repo("missing-surface");
        let extraction = MissingSurfaceExtractor.extract(&handle).expect("a missing surface must not be an error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn failing_extractor_propagates_a_parse_error() {
        let (_repo, handle, _cap) = seeded_repo("failing-extractor");
        let err = FailingExtractor.extract(&handle).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn failing_extractor_error_is_not_silently_swallowed_by_a_dyn_call() {
        let (_repo, handle, _cap) = seeded_repo("failing-extractor-dyn");
        let extractor: &dyn SurfaceExtractor = &FailingExtractor;
        assert!(extractor.extract(&handle).is_err());
    }

    // ======================================================================
    // LiveSurfaceExtractor: LiveFixtureExtractor
    // ======================================================================

    #[test]
    fn live_fixture_extractor_surface_reports_a_live_variant() {
        assert!(matches!(LiveFixtureExtractor.surface(), Surface::Live(_)));
    }

    #[test]
    fn live_fixture_extract_live_returns_extraction_and_token_pair() {
        let (_repo, _handle, cap) = seeded_repo("live-fixture");
        let (extraction, token) = LiveFixtureExtractor.extract_live(&cap).expect("live extract succeeds");
        assert!(extraction.is_empty());
        assert_eq!(token, GenerationToken("token-fixture".to_string()));
    }

    #[test]
    fn live_fixture_extract_live_extraction_as_of_matches_capability_head() {
        let (_repo, handle, cap) = seeded_repo("live-as-of-matches");
        let (extraction, _token) = LiveFixtureExtractor.extract_live(&cap).expect("live extract succeeds");
        assert_eq!(extraction.as_of(), handle.head());
    }

    #[test]
    fn live_surface_extractor_trait_is_object_safe() {
        let (_repo, _handle, cap) = seeded_repo("live-trait-object");
        let extractor: &dyn LiveSurfaceExtractor = &LiveFixtureExtractor;
        assert!(extractor.extract_live(&cap).is_ok());
    }

    // ======================================================================
    // Sealing (L3#1): every P0-shaped fixture must implement the private
    // Sealed supertrait; this is exercised structurally by every test
    // above successfully compiling `impl SurfaceExtractor for ...` — these
    // two tests additionally prove the trait objects are usable as such.
    // ======================================================================

    #[test]
    fn sealed_fixture_extractors_are_usable_as_trait_objects_in_a_homogeneous_collection() {
        let (_repo, handle, _cap) = seeded_repo("sealed-collection");
        let extractors: Vec<Box<dyn SurfaceExtractor>> = vec![Box::new(FixtureExtractor), Box::new(MissingSurfaceExtractor)];
        for extractor in &extractors {
            assert!(extractor.extract(&handle).is_ok());
        }
    }

    #[test]
    fn sealed_live_fixture_extractor_is_usable_as_a_trait_object_alongside_a_second_instance() {
        let (_repo, _handle, cap) = seeded_repo("sealed-live-collection");
        let extractors: Vec<Box<dyn LiveSurfaceExtractor>> = vec![Box::new(LiveFixtureExtractor), Box::new(LiveFixtureExtractor)];
        for extractor in &extractors {
            assert!(extractor.extract_live(&cap).is_ok());
        }
    }
}
