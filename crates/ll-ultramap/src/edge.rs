//! Typed bidirectional relations: the attestation-bearing [`Edge`] and the
//! attestation-impossible [`CensusEdge`].
//!
//! Fiber F2 (`DESIGN_ULTRAMAP_P0.md` §5): the fixed [`Relation`] taxonomy —
//! ten forward relations, each with a materialized reverse, forming a
//! **total involution** (`r.reverse().reverse() == r` for every one of the
//! twenty variants) — [`Provenance`] (including `SelfMap`, the map's own
//! edges to the habitat it maps), and the type-level Exact/Inferred split
//! between [`Edge`] (attestation-capable) and [`CensusEdge`] (Inferred,
//! attestation-**impossible** — there is no field or method by which a
//! `CensusEdge` can express a [`Relation`], the type-level enforcement of
//! "Graph surface: all edges Inferred + attestation-FORBIDDEN", U-09).
//!
//! # Why `Edge` carries no `Confidence` field
//!
//! Confidence is not a mutable property an edge happens to have — it is a
//! structural fact about *which type constructed it*. `Edge` is Exact by
//! construction (only `code.rs`/`just.rs`/`runbook.rs`/`receipt.rs` build
//! one, never `census.rs`); `CensusEdge` is Inferred by construction (only
//! `census.rs` builds one). A `bool`/`enum` confidence field on either type
//! would let a future caller flip it and silently smuggle an Inferred call-
//! graph edge into attestation logic — precisely the failure U-09 forbids.
//! Encoding the split in the type system instead of a field value means the
//! compiler, not a runtime check, is the enforcement mechanism.
//!
//! # Why `CensusEdge` derives `PartialEq` but not `Eq`
//!
//! The frozen contract's illustrative snippet shows `#[derive(... Eq ...)]`
//! on `CensusEdge`, but the type carries a `weight: f64` field and `f64`
//! does not (cannot) implement `Eq` (`NaN` is not reflexively equal to
//! itself) — deriving `Eq` over a struct with a non-`Eq` field is a hard
//! compiler error, not a style choice this fiber is free to make either
//! way. `PartialEq` (which the test suite below exercises extensively via
//! `assert_eq!`/`assert_ne!`, both of which need only `PartialEq + Debug`)
//! is derived instead; this is a Rust-type-system necessity, not a
//! reopening of the design's decision. Downstream types that would embed a
//! `Vec<CensusEdge>` inherit the same constraint.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! Two findings from the live cross-family security review
//! (`state/ultramap/sho-p0-lens2-forgery.md` finding 4;
//! `state/ultramap/sho-p0-lens3-authority.md` finding 3, applied here too
//! for consistency) landed in this file:
//!
//! - **`GraphCensus` + attestation is now UNCONSTRUCTIBLE (L2#4).**
//!   [`Edge::new`] previously refused only a `SelfMap`-provenance
//!   attestation edge; a `Provenance::GraphCensus` edge carrying
//!   `Relation::Attests`/`Receipts`/etc. compiled and constructed
//!   successfully, silently bypassing the census surface's own "every
//!   census edge is Inferred and attestation-impossible" law (U-09) at the
//!   `Edge` type itself (the census *extractor* never builds one — it only
//!   ever builds [`CensusEdge`]s — but nothing at the `Edge` type level
//!   stopped some OTHER caller from doing so). [`Edge::new`] now refuses
//!   this combination too, returning [`UltramapError::InferredAttestation`]
//!   (the variant this crate's error type already reserves for exactly
//!   this refusal).
//! - **The refusal is enforced on deserialize too, not only construction.**
//!   `Edge`'s `Deserialize` impl previously derived directly, so
//!   `serde_json::from_str::<Edge>` could hand back a `SelfMap`+`Attests`
//!   or `GraphCensus`+`Attests` edge without ever passing through
//!   [`Edge::new`]'s checks. `Edge` now deserializes via a private shadow
//!   (`RawEdge`) funneled through [`Edge::new`] via `TryFrom` (the same
//!   `#[serde(try_from = "...")]` pattern `crate::repo::CommitId` already
//!   uses for its own shape validation) — a crafted or corrupted JSON
//!   payload is rejected exactly as a direct constructor call would be.
//!   `reverse` is never trusted from the wire either way: `TryFrom<RawEdge>`
//!   discards the deserialized `reverse` field entirely and always
//!   recomputes it from `rel` (mirroring [`Edge::new`]'s own behaviour), so
//!   a tampered `reverse` value can never desynchronize from `rel`.
//! - **`Edge`/`CensusEdge` fields are now `pub(crate)`, with `pub`
//!   accessors for external reads.** This closes the *external*-forgery
//!   half of L3#3's finding as it applies to edges (only code inside this
//!   crate can build one via struct-literal syntax; only
//!   [`Edge::new`]/[`CensusEdge::new`] are `pub`, and the former is
//!   validated) while deliberately **not** requiring the sealed
//!   `DerivationToken` `crate::anchor::Anchor::new` now requires — an edge
//!   carries no `as_of`/`content_digest` authority to forge into a false
//!   `Fresh` resolution the way an `Anchor` does, and `graph.rs`/
//!   `audit.rs`/`resolve.rs` (three OTHER in-crate fibers) read `Edge`/
//!   `CensusEdge` fields directly in already-shipped production code;
//!   `pub(crate)` preserves that direct field access unchanged while still
//!   fully closing the external-caller threat the finding names.

use serde::{Deserialize, Serialize};

use crate::anchor::{AnchorId, Confidence};
use crate::error::UltramapError;

/// The fixed relation taxonomy: ten forward relations, each with a
/// materialized reverse. [`Relation::reverse`] is a **total involution**:
/// `r.reverse().reverse() == r` for every variant, and the twenty variants
/// pair off into exactly ten forward/reverse pairs (never a fixed point —
/// no variant is its own reverse).
///
/// Eight of the twenty variants — `Tests`/`TestedBy`, `Verifies`/
/// `VerifiedBy`, `Attests`/`AttestedBy`, `Receipts`/`ReceiptedBy` — are
/// **attestation-bearing** ([`Relation::is_attestation`]): they assert a
/// coordinate is verified, tested, sealed, or covered. Attestation logic
/// (the resolver's safety slice, "what verifies this") consults ONLY these
/// eight, and only on `Confidence::Exact` [`Edge`]s (never a
/// [`CensusEdge`], which cannot even express a `Relation` — U-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Relation {
    /// A doc/runbook/design-note explains the target coordinate.
    Documents,
    /// An `impl Trait for Type` block implements the target trait.
    Implements,
    /// A test exercises the target coordinate.
    Tests,
    /// A receipt/gate/audit verifies the target coordinate is correct.
    Verifies,
    /// A ship/runbook step deploys the target coordinate.
    Deploys,
    /// A runbook/policy governs how the target coordinate may act.
    Governs,
    /// A receipt chain head receipts (seals) the target coordinate.
    Receipts,
    /// A probe/health-check probes the target coordinate.
    Probes,
    /// This session's anchor follows (comes after) the target session.
    FollowsSession,
    /// A receipt/test/gate attests to the freshness/correctness of the
    /// target coordinate — the strongest attestation relation.
    Attests,
    /// Reverse of [`Relation::Documents`]: the target is documented by this.
    DocumentedBy,
    /// Reverse of [`Relation::Implements`]: the target is implemented by this.
    ImplementedBy,
    /// Reverse of [`Relation::Tests`]: the target is tested by this.
    TestedBy,
    /// Reverse of [`Relation::Verifies`]: the target is verified by this.
    VerifiedBy,
    /// Reverse of [`Relation::Deploys`]: the target is deployed by this.
    DeployedBy,
    /// Reverse of [`Relation::Governs`]: the target is governed by this.
    GovernedBy,
    /// Reverse of [`Relation::Receipts`]: the target is receipted by this.
    ReceiptedBy,
    /// Reverse of [`Relation::Probes`]: the target is probed by this.
    ProbedBy,
    /// Reverse of [`Relation::FollowsSession`]: the target precedes this session.
    PrecedesSession,
    /// Reverse of [`Relation::Attests`]: the target is attested by this.
    AttestedBy,
}

impl Relation {
    /// The materialized reverse of this relation. Total and involutive:
    /// `r.reverse().reverse() == r` holds for every one of the twenty
    /// variants (proven exhaustively by the test suite below).
    #[must_use]
    pub fn reverse(self) -> Relation {
        match self {
            Relation::Documents => Relation::DocumentedBy,
            Relation::Implements => Relation::ImplementedBy,
            Relation::Tests => Relation::TestedBy,
            Relation::Verifies => Relation::VerifiedBy,
            Relation::Deploys => Relation::DeployedBy,
            Relation::Governs => Relation::GovernedBy,
            Relation::Receipts => Relation::ReceiptedBy,
            Relation::Probes => Relation::ProbedBy,
            Relation::FollowsSession => Relation::PrecedesSession,
            Relation::Attests => Relation::AttestedBy,
            Relation::DocumentedBy => Relation::Documents,
            Relation::ImplementedBy => Relation::Implements,
            Relation::TestedBy => Relation::Tests,
            Relation::VerifiedBy => Relation::Verifies,
            Relation::DeployedBy => Relation::Deploys,
            Relation::GovernedBy => Relation::Governs,
            Relation::ReceiptedBy => Relation::Receipts,
            Relation::ProbedBy => Relation::Probes,
            Relation::PrecedesSession => Relation::FollowsSession,
            Relation::AttestedBy => Relation::Attests,
        }
    }

    /// `true` for relations that assert a coordinate is verified, tested,
    /// sealed, or covered: exactly `Tests`/`TestedBy`, `Verifies`/
    /// `VerifiedBy`, `Attests`/`AttestedBy`, `Receipts`/`ReceiptedBy` (eight
    /// of the twenty variants). Attestation logic consults ONLY relations
    /// for which this returns `true`, and only on `Confidence::Exact`
    /// edges — never an Inferred [`CensusEdge`] (U-09), which structurally
    /// cannot carry a `Relation` at all.
    #[must_use]
    pub fn is_attestation(self) -> bool {
        matches!(
            self,
            Relation::Tests
                | Relation::TestedBy
                | Relation::Verifies
                | Relation::VerifiedBy
                | Relation::Attests
                | Relation::AttestedBy
                | Relation::Receipts
                | Relation::ReceiptedBy
        )
    }

    /// Stable wire label for this relation (lowercase `snake_case`, ASCII).
    /// Used in JSON output and any future display surface; a golden table
    /// pins every value below so a future edit that changes one is caught
    /// by a failing test rather than silently re-keying downstream JSON
    /// consumers.
    #[must_use]
    pub fn wire(self) -> &'static str {
        match self {
            Relation::Documents => "documents",
            Relation::Implements => "implements",
            Relation::Tests => "tests",
            Relation::Verifies => "verifies",
            Relation::Deploys => "deploys",
            Relation::Governs => "governs",
            Relation::Receipts => "receipts",
            Relation::Probes => "probes",
            Relation::FollowsSession => "follows_session",
            Relation::Attests => "attests",
            Relation::DocumentedBy => "documented_by",
            Relation::ImplementedBy => "implemented_by",
            Relation::TestedBy => "tested_by",
            Relation::VerifiedBy => "verified_by",
            Relation::DeployedBy => "deployed_by",
            Relation::GovernedBy => "governed_by",
            Relation::ReceiptedBy => "receipted_by",
            Relation::ProbedBy => "probed_by",
            Relation::PrecedesSession => "precedes_session",
            Relation::AttestedBy => "attested_by",
        }
    }

    /// Every variant, in declaration order — a closed, exhaustive list this
    /// module's own tests use to prove `reverse`/`is_attestation`/`wire`
    /// hold over the *entire* taxonomy rather than a hand-picked subset.
    /// `#[cfg(test)]`-only: P0's "no dead code" law means this helper does
    /// not ship in a production build, where nothing outside this module's
    /// tests needs to enumerate the closed variant set.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn all() -> [Relation; 20] {
        [
            Relation::Documents,
            Relation::Implements,
            Relation::Tests,
            Relation::Verifies,
            Relation::Deploys,
            Relation::Governs,
            Relation::Receipts,
            Relation::Probes,
            Relation::FollowsSession,
            Relation::Attests,
            Relation::DocumentedBy,
            Relation::ImplementedBy,
            Relation::TestedBy,
            Relation::VerifiedBy,
            Relation::DeployedBy,
            Relation::GovernedBy,
            Relation::ReceiptedBy,
            Relation::ProbedBy,
            Relation::PrecedesSession,
            Relation::AttestedBy,
        ]
    }
}

/// Which extractor/surface produced an edge. `SelfMap` is distinguished
/// from the other five: it marks the map's own edges *to* the habitat it
/// maps (D-SELF) rather than an edge *within* the habitat that some
/// extractor derived. `SelfMap` edges are excluded from
/// [`crate::graph::FederatedGraph::degree_excluding_self`]'s `D(n)` count
/// (NA-4: the map must never inflate a coordinate's apparent connectivity
/// merely by having mapped it) and are structurally forbidden from bearing
/// an attestation relation ([`Edge::new`] refuses this combination) — the
/// map may never testify to its own freshness. `GraphCensus` is likewise
/// forbidden from bearing an attestation relation (L2#4): the census/Graph
/// surface is Inferred by construction (U-09), and an `Edge` (the Exact,
/// attestation-capable type) claiming `GraphCensus` provenance would
/// contradict that surface's own law at the type level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Provenance {
    /// Derived by `extract/code.rs` from `syn`-parsed Rust structure.
    CodeStructural,
    /// Derived by `extract/just.rs` from an `ll_just` classification.
    JustClassify,
    /// Derived by `extract/runbook.rs` from an `ll_runbook` FSM parse.
    RunbookFsm,
    /// Derived by `extract/receipt.rs` from a `gates/receipts/` chain.
    ReceiptChain,
    /// Derived by `extract/census.rs` from `docs/graph/graph.json`.
    GraphCensus,
    /// The map's own edge to a habitat coordinate it has mapped (D-SELF).
    SelfMap,
}

/// An **Exact**, attestation-capable, bidirectional relation between two
/// coordinates. Confidence is not a field of this type: an `Edge` is Exact
/// *by construction* — [`crate::extract::census::CensusExtractor`] (a later
/// fiber) can never build one, only a [`CensusEdge`].
///
/// Fields are `pub(crate)` (readable directly by every module inside this
/// crate — `graph.rs`/`audit.rs`/`resolve.rs` all do), never `pub`: the
/// only ways to construct one from outside this crate are [`Edge::new`]
/// (validated) and this type's `Deserialize` impl (also validated, via a
/// private shadow — see this module's own "as-built amendment" doc). Use
/// the accessors below ([`Edge::from`], [`Edge::to`], [`Edge::rel`],
/// [`Edge::reverse_relation`], [`Edge::provenance`]) from outside this crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawEdge")]
pub struct Edge {
    pub(crate) from: AnchorId,
    pub(crate) to: AnchorId,
    pub(crate) rel: Relation,
    pub(crate) reverse: Relation,
    pub(crate) provenance: Provenance,
}

/// The wire-shape shadow [`Edge`]'s `Deserialize` impl parses into before
/// funneling through [`Edge::new`] (via `TryFrom`) — never trusted
/// directly. Mirrors [`Edge`]'s own field set exactly so the JSON shape a
/// legitimately-constructed `Edge` serializes to is exactly what this type
/// re-parses; `reverse` is accepted here (for shape/round-trip fidelity)
/// but is **discarded** by the `TryFrom` impl below, which always
/// recomputes it from `rel` instead of trusting the wire value.
#[derive(Debug, Deserialize)]
pub(crate) struct RawEdge {
    from: AnchorId,
    to: AnchorId,
    rel: Relation,
    #[allow(dead_code)] // intentionally parsed, then discarded — see the struct doc.
    reverse: Relation,
    provenance: Provenance,
}

impl TryFrom<RawEdge> for Edge {
    type Error = UltramapError;

    /// Funnels a deserialized [`RawEdge`] through [`Edge::new`]'s full
    /// validation (both the `SelfMap` and `GraphCensus` attestation
    /// refusals) rather than trusting the wire payload directly — a
    /// crafted or corrupted JSON document is rejected exactly as a direct
    /// `Edge::new` call with the same `(rel, provenance)` pair would be.
    ///
    /// # Errors
    ///
    /// Returns whatever [`Edge::new`] would return for the same
    /// `(from, to, rel, provenance)` — see its own documentation.
    fn try_from(raw: RawEdge) -> Result<Edge, UltramapError> {
        Edge::new(raw.from, raw.to, raw.rel, raw.provenance)
    }
}

impl Edge {
    /// The only constructor. Sets `reverse = rel.reverse()` and enforces
    /// the two structural refusals this type carries: a `SelfMap`-provenance
    /// edge may never use an attestation relation (D-SELF/NA-4 — the map
    /// may never testify to its own freshness), and a `GraphCensus`-
    /// provenance edge may never use an attestation relation either (L2#4 —
    /// the Graph/census surface is Inferred by construction, U-09, and an
    /// `Edge` claiming that provenance would contradict its own law). A
    /// non-`SelfMap`, non-`GraphCensus` Exact attestation edge is exactly
    /// what `extract/receipt.rs` (a later fiber) exists to build, and is
    /// always accepted here.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::SelfAttestation`] iff `provenance` is
    /// [`Provenance::SelfMap`] and `rel.is_attestation()` is `true`.
    /// Returns [`UltramapError::InferredAttestation`] iff `provenance` is
    /// [`Provenance::GraphCensus`] and `rel.is_attestation()` is `true`.
    /// Every other `(rel, provenance)` combination succeeds, including a
    /// `SelfMap`/`GraphCensus` edge that uses a non-attestation relation
    /// (e.g. `Documents`) and a self-loop (`from == to`) of any shape —
    /// neither is forbidden by this law.
    pub fn new(from: AnchorId, to: AnchorId, rel: Relation, provenance: Provenance) -> Result<Edge, UltramapError> {
        if matches!(provenance, Provenance::SelfMap) && rel.is_attestation() {
            return Err(UltramapError::SelfAttestation);
        }
        if matches!(provenance, Provenance::GraphCensus) && rel.is_attestation() {
            return Err(UltramapError::InferredAttestation { relation: rel.wire().to_string() });
        }
        Ok(Edge {
            from,
            to,
            reverse: rel.reverse(),
            rel,
            provenance,
        })
    }

    /// The source anchor's id.
    #[must_use]
    pub fn from(&self) -> AnchorId {
        self.from
    }

    /// The target anchor's id.
    #[must_use]
    pub fn to(&self) -> AnchorId {
        self.to
    }

    /// The forward relation [`Edge::from`] bears toward [`Edge::to`].
    #[must_use]
    pub fn rel(&self) -> Relation {
        self.rel
    }

    /// The materialized reverse of [`Edge::rel`] — always
    /// `self.rel().reverse()`.
    #[must_use]
    pub fn reverse_relation(&self) -> Relation {
        self.reverse
    }

    /// Which extractor/surface produced this edge.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// The materialized reverse edge: endpoints swapped (`to` becomes
    /// `from` and vice versa), `rel`/`reverse` swapped, same `provenance`.
    /// Calling this twice returns an edge equal to the original —
    /// materialization is itself involutive, mirroring
    /// [`Relation::reverse`]'s own involution.
    #[must_use]
    pub fn materialized_reverse(&self) -> Edge {
        Edge {
            from: self.to,
            to: self.from,
            rel: self.reverse,
            reverse: self.rel,
            provenance: self.provenance,
        }
    }

    /// `true` iff this edge should count toward a coordinate's `D(n)`
    /// co-derivation degree — every provenance except [`Provenance::SelfMap`]
    /// (NA-4: the map's own edges to the habitat never inflate a
    /// coordinate's apparent connectivity).
    #[must_use]
    pub fn counts_toward_dn(&self) -> bool {
        !matches!(self.provenance, Provenance::SelfMap)
    }
}

/// # Structural attestation-impossibility
///
/// `CensusEdge` carries no [`Relation`] field and no method that could
/// produce one — the following fails to compile, not because of a runtime
/// policy check but because the field genuinely does not exist:
///
/// ```compile_fail
/// use ll_ultramap::edge::{CensusEdge, Relation};
///
/// fn as_attestation(edge: &CensusEdge) -> Relation {
///     edge.rel
/// }
/// ```
///
/// An **Inferred**, attestation-**impossible** census edge. It carries only
/// the raw census relation string (e.g. `"calls"`) and a weight — never a
/// [`Relation`] — so no call site can bridge Inferred call-graph evidence
/// into attestation logic even by accident (U-09). This is the type-level
/// enforcement of "Graph surface: every edge is `Confidence::Inferred` and
/// attestation-FORBIDDEN": `census.rs` (a later fiber) constructs
/// `CensusEdge`s exclusively and never an [`Edge`].
///
/// Fields are `pub(crate)` (same rationale as [`Edge`]'s own fields —
/// `resolve.rs` reads `from`/`to` directly in already-shipped production
/// code); use the accessors below from outside this crate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CensusEdge {
    pub(crate) from: AnchorId,
    pub(crate) to: AnchorId,
    pub(crate) raw_relation: String,
    pub(crate) weight: f64,
}

impl CensusEdge {
    /// Constructs a census edge. Infallible: unlike [`Edge::new`], there is
    /// no attestation refusal to check — a `CensusEdge` cannot attest, so
    /// there is nothing to reject.
    #[must_use]
    pub fn new(from: AnchorId, to: AnchorId, raw_relation: String, weight: f64) -> CensusEdge {
        CensusEdge {
            from,
            to,
            raw_relation,
            weight,
        }
    }

    /// The source anchor's id (a [`crate::anchor::AnchorKind::CensusNode`]).
    #[must_use]
    pub fn from(&self) -> AnchorId {
        self.from
    }

    /// The target anchor's id (a [`crate::anchor::AnchorKind::CensusNode`]).
    #[must_use]
    pub fn to(&self) -> AnchorId {
        self.to
    }

    /// The raw census relation string as it appeared in
    /// `docs/graph/graph.json` (e.g. `"calls"`) — deliberately a `&str`,
    /// never a [`Relation`], so it can never be mistaken for one.
    #[must_use]
    pub fn raw_relation(&self) -> &str {
        &self.raw_relation
    }

    /// The census link's confidence weight, copied verbatim from
    /// `docs/graph/graph.json`.
    #[must_use]
    pub fn weight(&self) -> f64 {
        self.weight
    }

    /// Confidence is fixed at [`Confidence::Inferred`] for every
    /// `CensusEdge` — a `const fn` because the answer does not depend on
    /// `self`'s runtime content at all, only on the type.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        Confidence::Inferred
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{CensusEdge, Edge, Provenance, RawEdge, Relation};
    use crate::anchor::{AnchorId, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::error::UltramapError;

    /// Builds a real, derivation-backed [`AnchorId`] for these tests — never
    /// a fabricated byte array (this crate's whole "derive-never-store"
    /// discipline extends to how its own tests build ids). The same `name`
    /// always yields the same id; two distinct names always yield distinct
    /// ids (both properties this module's tests rely on).
    fn sample_anchor_id(name: &str) -> AnchorId {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/edge.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        }
        .anchor_id()
    }

    fn all_provenances() -> [Provenance; 6] {
        [
            Provenance::CodeStructural,
            Provenance::JustClassify,
            Provenance::RunbookFsm,
            Provenance::ReceiptChain,
            Provenance::GraphCensus,
            Provenance::SelfMap,
        ]
    }

    fn non_self_provenances() -> [Provenance; 5] {
        [
            Provenance::CodeStructural,
            Provenance::JustClassify,
            Provenance::RunbookFsm,
            Provenance::ReceiptChain,
            Provenance::GraphCensus,
        ]
    }

    fn non_census_non_self_provenances() -> [Provenance; 4] {
        [Provenance::CodeStructural, Provenance::JustClassify, Provenance::RunbookFsm, Provenance::ReceiptChain]
    }

    fn attestation_relations() -> [Relation; 8] {
        [
            Relation::Tests,
            Relation::TestedBy,
            Relation::Verifies,
            Relation::VerifiedBy,
            Relation::Attests,
            Relation::AttestedBy,
            Relation::Receipts,
            Relation::ReceiptedBy,
        ]
    }

    fn non_attestation_relations() -> Vec<Relation> {
        Relation::all().into_iter().filter(|r| !r.is_attestation()).collect()
    }

    // ------------------------------------------------------------------
    // Relation::reverse — the ten forward/reverse pairs, spelled out
    // individually (a change to any single mapping fails exactly one of
    // these, pinpointing the regression) plus the exhaustive properties.
    // ------------------------------------------------------------------

    #[test]
    fn reverse_documents_is_documented_by() {
        assert_eq!(Relation::Documents.reverse(), Relation::DocumentedBy);
    }

    #[test]
    fn reverse_documented_by_is_documents() {
        assert_eq!(Relation::DocumentedBy.reverse(), Relation::Documents);
    }

    #[test]
    fn reverse_implements_is_implemented_by() {
        assert_eq!(Relation::Implements.reverse(), Relation::ImplementedBy);
    }

    #[test]
    fn reverse_implemented_by_is_implements() {
        assert_eq!(Relation::ImplementedBy.reverse(), Relation::Implements);
    }

    #[test]
    fn reverse_tests_is_tested_by() {
        assert_eq!(Relation::Tests.reverse(), Relation::TestedBy);
    }

    #[test]
    fn reverse_tested_by_is_tests() {
        assert_eq!(Relation::TestedBy.reverse(), Relation::Tests);
    }

    #[test]
    fn reverse_verifies_is_verified_by() {
        assert_eq!(Relation::Verifies.reverse(), Relation::VerifiedBy);
    }

    #[test]
    fn reverse_verified_by_is_verifies() {
        assert_eq!(Relation::VerifiedBy.reverse(), Relation::Verifies);
    }

    #[test]
    fn reverse_deploys_is_deployed_by() {
        assert_eq!(Relation::Deploys.reverse(), Relation::DeployedBy);
    }

    #[test]
    fn reverse_deployed_by_is_deploys() {
        assert_eq!(Relation::DeployedBy.reverse(), Relation::Deploys);
    }

    #[test]
    fn reverse_governs_is_governed_by() {
        assert_eq!(Relation::Governs.reverse(), Relation::GovernedBy);
    }

    #[test]
    fn reverse_governed_by_is_governs() {
        assert_eq!(Relation::GovernedBy.reverse(), Relation::Governs);
    }

    #[test]
    fn reverse_receipts_is_receipted_by() {
        assert_eq!(Relation::Receipts.reverse(), Relation::ReceiptedBy);
    }

    #[test]
    fn reverse_receipted_by_is_receipts() {
        assert_eq!(Relation::ReceiptedBy.reverse(), Relation::Receipts);
    }

    #[test]
    fn reverse_probes_is_probed_by() {
        assert_eq!(Relation::Probes.reverse(), Relation::ProbedBy);
    }

    #[test]
    fn reverse_probed_by_is_probes() {
        assert_eq!(Relation::ProbedBy.reverse(), Relation::Probes);
    }

    #[test]
    fn reverse_follows_session_is_precedes_session() {
        assert_eq!(Relation::FollowsSession.reverse(), Relation::PrecedesSession);
    }

    #[test]
    fn reverse_precedes_session_is_follows_session() {
        assert_eq!(Relation::PrecedesSession.reverse(), Relation::FollowsSession);
    }

    #[test]
    fn reverse_attests_is_attested_by() {
        assert_eq!(Relation::Attests.reverse(), Relation::AttestedBy);
    }

    #[test]
    fn reverse_attested_by_is_attests() {
        assert_eq!(Relation::AttestedBy.reverse(), Relation::Attests);
    }

    #[test]
    fn reverse_is_a_total_involution_over_all_twenty_variants() {
        for r in Relation::all() {
            assert_eq!(r.reverse().reverse(), r, "double-reverse must return {r:?}");
        }
    }

    #[test]
    fn reverse_never_maps_a_variant_to_itself() {
        for r in Relation::all() {
            assert_ne!(r.reverse(), r, "{r:?} must not be its own reverse (no fixed points)");
        }
    }

    #[test]
    fn reverse_is_a_bijection_over_all_twenty_variants() {
        let reverses: HashSet<Relation> = Relation::all().into_iter().map(Relation::reverse).collect();
        assert_eq!(reverses.len(), 20, "every variant's reverse must be distinct (a true bijection)");
    }

    #[test]
    fn all_returns_exactly_twenty_variants() {
        assert_eq!(Relation::all().len(), 20);
    }

    #[test]
    fn all_variants_are_pairwise_distinct() {
        let set: HashSet<Relation> = Relation::all().into_iter().collect();
        assert_eq!(set.len(), 20, "Relation::all() must not repeat a variant");
    }

    // ------------------------------------------------------------------
    // Relation::is_attestation — the eight-variant truth table.
    // ------------------------------------------------------------------

    #[test]
    fn is_attestation_true_for_tests() {
        assert!(Relation::Tests.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_tested_by() {
        assert!(Relation::TestedBy.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_verifies() {
        assert!(Relation::Verifies.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_verified_by() {
        assert!(Relation::VerifiedBy.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_attests() {
        assert!(Relation::Attests.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_attested_by() {
        assert!(Relation::AttestedBy.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_receipts() {
        assert!(Relation::Receipts.is_attestation());
    }

    #[test]
    fn is_attestation_true_for_receipted_by() {
        assert!(Relation::ReceiptedBy.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_documents() {
        assert!(!Relation::Documents.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_documented_by() {
        assert!(!Relation::DocumentedBy.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_implements() {
        assert!(!Relation::Implements.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_deploys() {
        assert!(!Relation::Deploys.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_governs() {
        assert!(!Relation::Governs.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_probes() {
        assert!(!Relation::Probes.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_follows_session() {
        assert!(!Relation::FollowsSession.is_attestation());
    }

    #[test]
    fn is_attestation_false_for_precedes_session() {
        assert!(!Relation::PrecedesSession.is_attestation());
    }

    #[test]
    fn is_attestation_exactly_eight_of_twenty_variants_are_true() {
        let count = Relation::all().into_iter().filter(|r| r.is_attestation()).count();
        assert_eq!(count, 8, "exactly the eight test/verify/attest/receipt variants must attest");
    }

    #[test]
    fn is_attestation_matches_the_named_eight_variant_set_exactly() {
        let expected: HashSet<Relation> = attestation_relations().into_iter().collect();
        let actual: HashSet<Relation> = Relation::all().into_iter().filter(|r| r.is_attestation()).collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn is_attestation_is_symmetric_across_a_relation_and_its_reverse() {
        for r in Relation::all() {
            assert_eq!(r.is_attestation(), r.reverse().is_attestation(), "{r:?} and its reverse must agree on is_attestation()");
        }
    }

    // ------------------------------------------------------------------
    // Relation::wire — golden table + structural properties.
    // ------------------------------------------------------------------

    #[test]
    fn wire_golden_table_pins_every_variant() {
        assert_eq!(Relation::Documents.wire(), "documents");
        assert_eq!(Relation::Implements.wire(), "implements");
        assert_eq!(Relation::Tests.wire(), "tests");
        assert_eq!(Relation::Verifies.wire(), "verifies");
        assert_eq!(Relation::Deploys.wire(), "deploys");
        assert_eq!(Relation::Governs.wire(), "governs");
        assert_eq!(Relation::Receipts.wire(), "receipts");
        assert_eq!(Relation::Probes.wire(), "probes");
        assert_eq!(Relation::FollowsSession.wire(), "follows_session");
        assert_eq!(Relation::Attests.wire(), "attests");
        assert_eq!(Relation::DocumentedBy.wire(), "documented_by");
        assert_eq!(Relation::ImplementedBy.wire(), "implemented_by");
        assert_eq!(Relation::TestedBy.wire(), "tested_by");
        assert_eq!(Relation::VerifiedBy.wire(), "verified_by");
        assert_eq!(Relation::DeployedBy.wire(), "deployed_by");
        assert_eq!(Relation::GovernedBy.wire(), "governed_by");
        assert_eq!(Relation::ReceiptedBy.wire(), "receipted_by");
        assert_eq!(Relation::ProbedBy.wire(), "probed_by");
        assert_eq!(Relation::PrecedesSession.wire(), "precedes_session");
        assert_eq!(Relation::AttestedBy.wire(), "attested_by");
    }

    #[test]
    fn wire_values_are_pairwise_distinct() {
        let wires: HashSet<&'static str> = Relation::all().into_iter().map(Relation::wire).collect();
        assert_eq!(wires.len(), 20, "no two variants may share a wire label");
    }

    #[test]
    fn wire_values_are_lowercase_ascii_snake_case() {
        for r in Relation::all() {
            let w = r.wire();
            assert!(w.chars().all(|c| c.is_ascii_lowercase() || c == '_'), "{w:?} must be lowercase ascii + underscores only");
            assert!(!w.is_empty());
            assert!(!w.starts_with('_') && !w.ends_with('_'), "{w:?} must not have a leading/trailing underscore");
        }
    }

    #[test]
    fn wire_is_stable_across_repeated_calls() {
        for r in Relation::all() {
            assert_eq!(r.wire(), r.wire(), "wire() must be pure/stable for {r:?}");
        }
    }

    // ------------------------------------------------------------------
    // Edge::new — reverse derivation, field preservation, the D-SELF and
    // L2#4 GraphCensus attestation refusals, and the cases that must
    // remain legal.
    // ------------------------------------------------------------------

    #[test]
    fn edge_new_sets_reverse_field_from_rel_for_a_non_attestation_relation() {
        let from = sample_anchor_id("a");
        let to = sample_anchor_id("b");
        let edge = Edge::new(from, to, Relation::Documents, Provenance::CodeStructural).expect("Documents is not an attestation relation");
        assert_eq!(edge.rel(), Relation::Documents);
        assert_eq!(edge.reverse_relation(), Relation::DocumentedBy);
    }

    #[test]
    fn edge_new_preserves_from_and_to_ids_exactly() {
        let from = sample_anchor_id("from-anchor");
        let to = sample_anchor_id("to-anchor");
        let edge = Edge::new(from, to, Relation::Documents, Provenance::CodeStructural).expect("legal edge");
        assert_eq!(edge.from(), from);
        assert_eq!(edge.to(), to);
    }

    #[test]
    fn edge_new_preserves_provenance() {
        let from = sample_anchor_id("p1");
        let to = sample_anchor_id("p2");
        let edge = Edge::new(from, to, Relation::Governs, Provenance::RunbookFsm).expect("legal edge");
        assert_eq!(edge.provenance(), Provenance::RunbookFsm);
    }

    #[test]
    fn edge_new_accepts_a_selfmap_edge_using_a_non_attestation_relation() {
        let from = sample_anchor_id("self1");
        let to = sample_anchor_id("self2");
        let edge = Edge::new(from, to, Relation::Documents, Provenance::SelfMap);
        assert!(edge.is_ok(), "SelfMap + a non-attestation relation must be legal");
    }

    #[test]
    fn edge_new_rejects_a_selfmap_attests_edge() {
        let from = sample_anchor_id("sa1");
        let to = sample_anchor_id("sa2");
        let err = Edge::new(from, to, Relation::Attests, Provenance::SelfMap).expect_err("SelfMap + Attests must be refused");
        assert_eq!(err, UltramapError::SelfAttestation);
    }

    #[test]
    fn edge_new_rejects_selfmap_for_every_one_of_the_eight_attestation_relations() {
        for rel in attestation_relations() {
            let from = sample_anchor_id("loop-from");
            let to = sample_anchor_id("loop-to");
            let result = Edge::new(from, to, rel, Provenance::SelfMap);
            assert!(result.is_err(), "SelfMap + {rel:?} must be refused");
            assert_eq!(result.unwrap_err(), UltramapError::SelfAttestation);
        }
    }

    #[test]
    fn edge_new_accepts_selfmap_for_every_non_attestation_relation() {
        for rel in non_attestation_relations() {
            let from = sample_anchor_id("na-from");
            let to = sample_anchor_id("na-to");
            let result = Edge::new(from, to, rel, Provenance::SelfMap);
            assert!(result.is_ok(), "SelfMap + {rel:?} (non-attestation) must be legal");
        }
    }

    #[test]
    fn edge_new_accepts_a_non_self_non_census_attests_edge_for_every_remaining_provenance() {
        for provenance in non_census_non_self_provenances() {
            let from = sample_anchor_id("ns-from");
            let to = sample_anchor_id("ns-to");
            let result = Edge::new(from, to, Relation::Attests, provenance);
            assert!(result.is_ok(), "{provenance:?} + Attests must be legal");
        }
    }

    #[test]
    fn edge_new_error_is_reported_via_the_shared_is_self_attestation_predicate() {
        let from = sample_anchor_id("pred1");
        let to = sample_anchor_id("pred2");
        let err = Edge::new(from, to, Relation::Verifies, Provenance::SelfMap).expect_err("refused");
        assert!(err.is_self_attestation());
    }

    #[test]
    fn edge_new_allows_a_self_loop_when_the_relation_is_not_attestation() {
        let id = sample_anchor_id("loop-anchor");
        let edge = Edge::new(id, id, Relation::Documents, Provenance::CodeStructural);
        assert!(edge.is_ok(), "a self-loop (from == to) is not itself forbidden");
    }

    #[test]
    fn edge_new_allows_a_self_loop_attestation_when_provenance_is_not_selfmap_or_graphcensus() {
        let id = sample_anchor_id("loop-attest-anchor");
        let edge = Edge::new(id, id, Relation::Attests, Provenance::ReceiptChain);
        assert!(edge.is_ok(), "self-loop + Attests is legal as long as provenance != SelfMap/GraphCensus");
    }

    // ---- L2#4: GraphCensus + attestation is unconstructible -----------

    #[test]
    fn edge_new_rejects_a_graphcensus_attests_edge() {
        let from = sample_anchor_id("gc-a1");
        let to = sample_anchor_id("gc-a2");
        let err = Edge::new(from, to, Relation::Attests, Provenance::GraphCensus).expect_err("GraphCensus + Attests must be refused");
        assert_eq!(err, UltramapError::InferredAttestation { relation: "attests".to_string() });
    }

    #[test]
    fn edge_new_rejects_a_graphcensus_receipts_edge() {
        let from = sample_anchor_id("gc-r1");
        let to = sample_anchor_id("gc-r2");
        let err = Edge::new(from, to, Relation::Receipts, Provenance::GraphCensus).expect_err("GraphCensus + Receipts must be refused");
        assert_eq!(err, UltramapError::InferredAttestation { relation: "receipts".to_string() });
    }

    #[test]
    fn edge_new_rejects_graphcensus_for_every_one_of_the_eight_attestation_relations() {
        for rel in attestation_relations() {
            let from = sample_anchor_id("gc-loop-from");
            let to = sample_anchor_id("gc-loop-to");
            let result = Edge::new(from, to, rel, Provenance::GraphCensus);
            assert!(result.is_err(), "GraphCensus + {rel:?} must be refused");
            assert_eq!(result.unwrap_err(), UltramapError::InferredAttestation { relation: rel.wire().to_string() });
        }
    }

    #[test]
    fn edge_new_accepts_graphcensus_for_every_non_attestation_relation() {
        for rel in non_attestation_relations() {
            let from = sample_anchor_id("gc-na-from");
            let to = sample_anchor_id("gc-na-to");
            let result = Edge::new(from, to, rel, Provenance::GraphCensus);
            assert!(result.is_ok(), "GraphCensus + {rel:?} (non-attestation) must be legal — the census extractor never builds Edges, but the type itself must not forbid a non-attesting one");
        }
    }

    #[test]
    fn edge_new_graphcensus_rejection_error_is_not_reported_as_self_attestation() {
        let from = sample_anchor_id("gc-distinct1");
        let to = sample_anchor_id("gc-distinct2");
        let err = Edge::new(from, to, Relation::Verifies, Provenance::GraphCensus).expect_err("refused");
        assert!(!err.is_self_attestation(), "GraphCensus refusal must use a distinct error variant from SelfMap's");
    }

    #[test]
    fn edge_new_selfmap_and_graphcensus_refusals_are_distinguishable_error_variants() {
        let a = sample_anchor_id("distinguish-a");
        let b = sample_anchor_id("distinguish-b");
        let self_err = Edge::new(a, b, Relation::Attests, Provenance::SelfMap).expect_err("refused");
        let census_err = Edge::new(a, b, Relation::Attests, Provenance::GraphCensus).expect_err("refused");
        assert_ne!(self_err, census_err);
    }

    // ------------------------------------------------------------------
    // Edge: Deserialize funnels through Edge::new (validated, never a
    // blind derive) — L2#4 + L3#3-consistency.
    // ------------------------------------------------------------------

    #[test]
    fn edge_deserialize_accepts_a_legitimate_payload() {
        let from = sample_anchor_id("de-legit-from");
        let to = sample_anchor_id("de-legit-to");
        let edge = Edge::new(from, to, Relation::Documents, Provenance::CodeStructural).expect("legal");
        let json = serde_json::to_string(&edge).expect("serialize");
        let back: Edge = serde_json::from_str(&json).expect("a legitimate edge must deserialize");
        assert_eq!(back, edge);
    }

    #[test]
    fn edge_deserialize_rejects_a_forged_graphcensus_attests_payload() {
        let from = sample_anchor_id("de-forge-gc-from");
        let to = sample_anchor_id("de-forge-gc-to");
        let json = format!(
            r#"{{"from":"{}","to":"{}","rel":"Attests","reverse":"AttestedBy","provenance":"GraphCensus"}}"#,
            from.to_hex(),
            to.to_hex()
        );
        let result: Result<Edge, _> = serde_json::from_str(&json);
        assert!(result.is_err(), "a forged GraphCensus+Attests payload must not deserialize into an Edge");
    }

    #[test]
    fn edge_deserialize_rejects_a_forged_selfmap_attests_payload() {
        let from = sample_anchor_id("de-forge-self-from");
        let to = sample_anchor_id("de-forge-self-to");
        let json = format!(
            r#"{{"from":"{}","to":"{}","rel":"Attests","reverse":"AttestedBy","provenance":"SelfMap"}}"#,
            from.to_hex(),
            to.to_hex()
        );
        let result: Result<Edge, _> = serde_json::from_str(&json);
        assert!(result.is_err(), "a forged SelfMap+Attests payload must not deserialize into an Edge");
    }

    #[test]
    fn edge_deserialize_never_trusts_a_tampered_reverse_field() {
        let from = sample_anchor_id("de-tamper-from");
        let to = sample_anchor_id("de-tamper-to");
        // A tampered `reverse` that does NOT match `rel.reverse()` — the
        // deserialize path must recompute it, not trust the wire value.
        let json = format!(
            r#"{{"from":"{}","to":"{}","rel":"Documents","reverse":"Implements","provenance":"CodeStructural"}}"#,
            from.to_hex(),
            to.to_hex()
        );
        let edge: Edge = serde_json::from_str(&json).expect("legal (Documents is not an attestation relation)");
        assert_eq!(edge.reverse_relation(), Relation::DocumentedBy, "reverse must be recomputed from rel, never trusted from the wire");
    }

    #[test]
    fn raw_edge_shape_matches_edges_own_wire_fields() {
        // A structural sanity check: RawEdge must be able to parse
        // whatever Edge itself serializes (round-trip shape parity).
        let from = sample_anchor_id("shape-from");
        let to = sample_anchor_id("shape-to");
        let edge = Edge::new(from, to, Relation::Probes, Provenance::JustClassify).expect("legal");
        let json = serde_json::to_string(&edge).expect("serialize");
        let raw: RawEdge = serde_json::from_str(&json).expect("RawEdge must parse Edge's own wire shape");
        assert_eq!(raw.from, from);
        assert_eq!(raw.to, to);
    }

    // ------------------------------------------------------------------
    // Edge::materialized_reverse
    // ------------------------------------------------------------------

    #[test]
    fn materialized_reverse_swaps_from_and_to() {
        let from = sample_anchor_id("mr-from");
        let to = sample_anchor_id("mr-to");
        let edge = Edge::new(from, to, Relation::Deploys, Provenance::CodeStructural).expect("legal");
        let rev = edge.materialized_reverse();
        assert_eq!(rev.from(), to);
        assert_eq!(rev.to(), from);
    }

    #[test]
    fn materialized_reverse_swaps_rel_and_reverse_fields() {
        let from = sample_anchor_id("mr2-from");
        let to = sample_anchor_id("mr2-to");
        let edge = Edge::new(from, to, Relation::Governs, Provenance::RunbookFsm).expect("legal");
        let rev = edge.materialized_reverse();
        assert_eq!(rev.rel(), edge.reverse_relation());
        assert_eq!(rev.reverse_relation(), edge.rel());
    }

    #[test]
    fn materialized_reverse_preserves_provenance() {
        let from = sample_anchor_id("mr3-from");
        let to = sample_anchor_id("mr3-to");
        let edge = Edge::new(from, to, Relation::Probes, Provenance::JustClassify).expect("legal");
        let rev = edge.materialized_reverse();
        assert_eq!(rev.provenance(), Provenance::JustClassify);
    }

    #[test]
    fn materialized_reverse_of_materialized_reverse_returns_the_original_edge() {
        let from = sample_anchor_id("mr4-from");
        let to = sample_anchor_id("mr4-to");
        let edge = Edge::new(from, to, Relation::Receipts, Provenance::ReceiptChain).expect("legal");
        let double = edge.materialized_reverse().materialized_reverse();
        assert_eq!(double, edge, "materializing twice must return an edge equal to the original");
    }

    #[test]
    fn materialized_reverse_never_panics_on_a_self_loop() {
        let id = sample_anchor_id("mr-self");
        let edge = Edge::new(id, id, Relation::Documents, Provenance::CodeStructural).expect("legal");
        let rev = edge.materialized_reverse();
        assert_eq!(rev.from(), id);
        assert_eq!(rev.to(), id);
    }

    // ------------------------------------------------------------------
    // Edge::counts_toward_dn
    // ------------------------------------------------------------------

    #[test]
    fn counts_toward_dn_is_true_for_every_non_selfmap_provenance() {
        for provenance in non_self_provenances() {
            let from = sample_anchor_id("dn-from");
            let to = sample_anchor_id("dn-to");
            let edge = Edge::new(from, to, Relation::Documents, provenance).expect("legal");
            assert!(edge.counts_toward_dn(), "{provenance:?} must count toward D(n)");
        }
    }

    #[test]
    fn counts_toward_dn_is_false_for_selfmap() {
        let from = sample_anchor_id("dn-self-from");
        let to = sample_anchor_id("dn-self-to");
        let edge = Edge::new(from, to, Relation::Documents, Provenance::SelfMap).expect("legal");
        assert!(!edge.counts_toward_dn());
    }

    #[test]
    fn counts_toward_dn_is_false_for_selfmap_regardless_of_which_relation_is_used() {
        for rel in [Relation::Documents, Relation::Implements, Relation::Probes, Relation::FollowsSession] {
            let from = sample_anchor_id("dn-multi-from");
            let to = sample_anchor_id("dn-multi-to");
            let edge = Edge::new(from, to, rel, Provenance::SelfMap).expect("legal (none of these attest)");
            assert!(!edge.counts_toward_dn(), "SelfMap must never count toward D(n), even via {rel:?}");
        }
    }

    // ------------------------------------------------------------------
    // Edge: serde, Debug, Clone, PartialEq
    // ------------------------------------------------------------------

    #[test]
    fn edge_serde_round_trip_preserves_all_fields() {
        let from = sample_anchor_id("serde-from");
        let to = sample_anchor_id("serde-to");
        let edge = Edge::new(from, to, Relation::Verifies, Provenance::ReceiptChain).expect("legal");
        let json = serde_json::to_string(&edge).expect("serialize");
        let back: Edge = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(edge, back);
    }

    #[test]
    fn edge_debug_format_is_nonempty() {
        let from = sample_anchor_id("dbg-from");
        let to = sample_anchor_id("dbg-to");
        let edge = Edge::new(from, to, Relation::Documents, Provenance::CodeStructural).expect("legal");
        assert!(!format!("{edge:?}").is_empty());
    }

    #[test]
    fn edge_clone_produces_an_equal_value() {
        let from = sample_anchor_id("clone-from");
        let to = sample_anchor_id("clone-to");
        let edge = Edge::new(from, to, Relation::Implements, Provenance::CodeStructural).expect("legal");
        assert_eq!(edge.clone(), edge);
    }

    #[test]
    fn edge_equality_is_sensitive_to_from() {
        let a = Edge::new(sample_anchor_id("eqf1"), sample_anchor_id("shared-to"), Relation::Documents, Provenance::CodeStructural).expect("legal");
        let b = Edge::new(sample_anchor_id("eqf2"), sample_anchor_id("shared-to"), Relation::Documents, Provenance::CodeStructural).expect("legal");
        assert_ne!(a, b);
    }

    #[test]
    fn edge_equality_is_sensitive_to_to() {
        let a = Edge::new(sample_anchor_id("shared-from"), sample_anchor_id("eqt1"), Relation::Documents, Provenance::CodeStructural).expect("legal");
        let b = Edge::new(sample_anchor_id("shared-from"), sample_anchor_id("eqt2"), Relation::Documents, Provenance::CodeStructural).expect("legal");
        assert_ne!(a, b);
    }

    #[test]
    fn edge_equality_is_sensitive_to_relation() {
        let from = sample_anchor_id("eqr-from");
        let to = sample_anchor_id("eqr-to");
        let a = Edge::new(from, to, Relation::Documents, Provenance::CodeStructural).expect("legal");
        let b = Edge::new(from, to, Relation::Implements, Provenance::CodeStructural).expect("legal");
        assert_ne!(a, b);
    }

    #[test]
    fn edge_equality_is_sensitive_to_provenance() {
        let from = sample_anchor_id("eqp-from");
        let to = sample_anchor_id("eqp-to");
        let a = Edge::new(from, to, Relation::Documents, Provenance::CodeStructural).expect("legal");
        let b = Edge::new(from, to, Relation::Documents, Provenance::JustClassify).expect("legal");
        assert_ne!(a, b);
    }

    // ------------------------------------------------------------------
    // CensusEdge
    // ------------------------------------------------------------------

    #[test]
    fn census_edge_new_preserves_all_fields() {
        let from = sample_anchor_id("cn-from");
        let to = sample_anchor_id("cn-to");
        let edge = CensusEdge::new(from, to, "calls".to_string(), 0.75);
        assert_eq!(edge.from(), from);
        assert_eq!(edge.to(), to);
        assert_eq!(edge.raw_relation(), "calls");
        assert!((edge.weight() - 0.75).abs() < f64::EPSILON);
    }

    #[test]
    fn census_edge_confidence_is_always_inferred() {
        let edge = CensusEdge::new(sample_anchor_id("ci1"), sample_anchor_id("ci2"), "calls".to_string(), 1.0);
        assert_eq!(edge.confidence(), Confidence::Inferred);
    }

    #[test]
    fn census_edge_confidence_is_inferred_regardless_of_weight_or_relation_string() {
        for (relation, weight) in [("calls", 0.0), ("imports", 1.0), ("", -5.0), ("mentions", 1_000_000.0)] {
            let edge = CensusEdge::new(sample_anchor_id("cw1"), sample_anchor_id("cw2"), relation.to_string(), weight);
            assert_eq!(edge.confidence(), Confidence::Inferred, "confidence must never vary with content");
        }
    }

    #[test]
    fn census_edge_accepts_the_canonical_calls_relation() {
        let edge = CensusEdge::new(sample_anchor_id("calls1"), sample_anchor_id("calls2"), "calls".to_string(), 0.5);
        assert_eq!(edge.raw_relation(), "calls");
    }

    #[test]
    fn census_edge_accepts_an_empty_raw_relation_string() {
        let edge = CensusEdge::new(sample_anchor_id("er1"), sample_anchor_id("er2"), String::new(), 0.0);
        assert!(edge.raw_relation().is_empty());
    }

    #[test]
    fn census_edge_accepts_a_unicode_raw_relation_string() {
        let edge = CensusEdge::new(sample_anchor_id("uc1"), sample_anchor_id("uc2"), "\u{547c}\u{3073}\u{51fa}\u{3059}".to_string(), 0.3);
        assert!(!edge.raw_relation().is_empty());
    }

    #[test]
    fn census_edge_accepts_negative_zero_and_large_weights() {
        for w in [-100.0_f64, -1.0, 0.0, 1.0, 100.0, 1_000_000.5] {
            let edge = CensusEdge::new(sample_anchor_id("w1"), sample_anchor_id("w2"), "calls".to_string(), w);
            assert!((edge.weight() - w).abs() < f64::EPSILON);
        }
    }

    #[test]
    fn census_edge_partial_eq_true_for_identical_fields() {
        let a = CensusEdge::new(sample_anchor_id("pe1"), sample_anchor_id("pe2"), "calls".to_string(), 0.5);
        let b = CensusEdge::new(sample_anchor_id("pe1"), sample_anchor_id("pe2"), "calls".to_string(), 0.5);
        assert_eq!(a, b);
    }

    #[test]
    fn census_edge_partial_eq_false_for_differing_weight() {
        let a = CensusEdge::new(sample_anchor_id("pw1"), sample_anchor_id("pw2"), "calls".to_string(), 0.5);
        let b = CensusEdge::new(sample_anchor_id("pw1"), sample_anchor_id("pw2"), "calls".to_string(), 0.6);
        assert_ne!(a, b);
    }

    #[test]
    fn census_edge_partial_eq_false_for_differing_raw_relation() {
        let a = CensusEdge::new(sample_anchor_id("pr1"), sample_anchor_id("pr2"), "calls".to_string(), 0.5);
        let b = CensusEdge::new(sample_anchor_id("pr1"), sample_anchor_id("pr2"), "imports".to_string(), 0.5);
        assert_ne!(a, b);
    }

    #[test]
    fn census_edge_partial_eq_false_for_differing_from() {
        let a = CensusEdge::new(sample_anchor_id("pf1"), sample_anchor_id("shared"), "calls".to_string(), 0.5);
        let b = CensusEdge::new(sample_anchor_id("pf2"), sample_anchor_id("shared"), "calls".to_string(), 0.5);
        assert_ne!(a, b);
    }

    #[test]
    fn census_edge_partial_eq_false_for_differing_to() {
        let a = CensusEdge::new(sample_anchor_id("shared"), sample_anchor_id("pt1"), "calls".to_string(), 0.5);
        let b = CensusEdge::new(sample_anchor_id("shared"), sample_anchor_id("pt2"), "calls".to_string(), 0.5);
        assert_ne!(a, b);
    }

    #[test]
    fn census_edge_debug_format_is_nonempty() {
        let edge = CensusEdge::new(sample_anchor_id("dbg1"), sample_anchor_id("dbg2"), "calls".to_string(), 0.1);
        assert!(!format!("{edge:?}").is_empty());
    }

    #[test]
    fn census_edge_clone_equals_original() {
        let edge = CensusEdge::new(sample_anchor_id("cl1"), sample_anchor_id("cl2"), "calls".to_string(), 0.9);
        assert_eq!(edge.clone(), edge);
    }

    #[test]
    fn census_edge_serde_round_trip_preserves_fields() {
        let edge = CensusEdge::new(sample_anchor_id("sr1"), sample_anchor_id("sr2"), "calls".to_string(), 0.42);
        let json = serde_json::to_string(&edge).expect("serialize");
        let back: CensusEdge = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(edge, back);
    }

    #[test]
    fn census_edge_serialized_json_never_contains_a_rel_key() {
        let edge = CensusEdge::new(sample_anchor_id("nk1"), sample_anchor_id("nk2"), "calls".to_string(), 0.2);
        let value = serde_json::to_value(&edge).expect("serialize");
        let obj = value.as_object().expect("CensusEdge serializes as a JSON object");
        assert!(!obj.contains_key("rel"), "a CensusEdge must never carry a rel key structurally");
    }

    // ------------------------------------------------------------------
    // Provenance: totality + trivial trait sanity, since this crate's
    // rust standards require every derived trait to be exercised at least
    // once rather than assumed to "just work".
    // ------------------------------------------------------------------

    #[test]
    fn provenance_all_six_variants_are_pairwise_distinct() {
        let set: HashSet<Provenance> = all_provenances().into_iter().collect();
        assert_eq!(set.len(), 6);
    }

    #[test]
    fn provenance_is_copy_and_clone() {
        let p = Provenance::SelfMap;
        let copied = p;
        let cloned = p;
        assert_eq!(copied, cloned);
        assert_eq!(p, copied);
    }

    #[test]
    fn provenance_debug_format_is_nonempty_for_every_variant() {
        for p in all_provenances() {
            assert!(!format!("{p:?}").is_empty());
        }
    }

    #[test]
    fn relation_is_copy_and_clone() {
        let r = Relation::Attests;
        let copied = r;
        let cloned = r;
        assert_eq!(copied, cloned);
        assert_eq!(r, copied);
    }
}
