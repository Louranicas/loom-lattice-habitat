//! The federated graph: merge every extraction, dedupe anchors,
//! materialize reciprocal edges, and expose the `D(n)` self-exclusion
//! hook.
//!
//! Fiber F5 (`DESIGN_ULTRAMAP_P0.md` §14): [`FederatedGraph::build`]/
//! [`FederatedGraph::merge`] (dedupe anchors by id, [`UltramapError::AnchorConflict`]
//! on a genuine same-commit digest divergence, append each forward
//! [`Edge`] AND its [`Edge::materialized_reverse`]), the query surface
//! ([`FederatedGraph::anchor`]/[`FederatedGraph::anchors`]/
//! [`FederatedGraph::edges_from`]/[`FederatedGraph::edges_to`]/
//! [`FederatedGraph::inferred_from`]), the Exact attestation-edge accessor
//! [`FederatedGraph::attesting_edges`] (U-09 — never consults `inferred`,
//! never a `SelfMap` edge), [`FederatedGraph::self_anchor_id`] (D-SELF),
//! and [`FederatedGraph::degree_excluding_self`] (the NA-4
//! self-amplification guard).
//!
//! # Integration: consumes `extract::Extraction` directly (INTEGRATION fix)
//!
//! [`FederatedGraph::build`]/[`FederatedGraph::merge`] originally (fiber
//! F5, before `extract/mod.rs`'s fiber F8 landed) took a LOCAL,
//! `Extraction`-shaped type built only from the anchor/edge primitives
//! F1-F3 already had, deliberately omitting the real contract's
//! `as_of: CommitId` field -- see this comment's pre-integration form in
//! version control for the full original rationale. Now that
//! [`crate::extract::Extraction`] is real, this module consumes it
//! directly (a pure integration pass -- zero-cost, no new conversion
//! type): [`FederatedGraph::build`]/[`FederatedGraph::merge`] take
//! `crate::extract::Extraction` by value, exactly the frozen contract's
//! original signature named. This module still never reads
//! [`crate::extract::Extraction::as_of`] for any per-extraction check
//! (the graph's own `as_of` stays an explicit [`FederatedGraph::build`]
//! parameter -- P0 does not cross-validate an extraction's own `as_of`
//! against the graph's), so a caller may supply any real, non-fabricated
//! commit id there without it affecting merge behavior.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass, L4#1/L2#4)
//!
//! The live cross-family `DoS` review (`state/ultramap/sho-p0-lens4-dos.md`
//! finding 1) found [`FederatedGraph::merge`]'s census-edge dedupe
//! quadratic: `merge_inferred` tested every incoming [`CensusEdge`] against
//! the *entire* already-merged `inferred` vector with `Vec::contains`, an
//! `O(E)` scan repeated for every one of the `E` entries in a batch — `O(E^2)`
//! total. The real corpus (`docs/graph/graph.json`) already carries ~11,604
//! links over ~10,635 nodes at the time of this writing; a merge-edge dedupe
//! carried the identical shape (finding 3 in the same review). Four changes
//! close this:
//!
//! - **Canonical-key set dedupe, not linear scan.** [`EdgeKey`]/[`InferredKey`]
//!   reduce an [`Edge`]/[`CensusEdge`]'s dedup-relevant fields to
//!   `Ord`-implementing primitives (a `CensusEdge`'s `f64` weight cannot
//!   itself implement `Ord` — `NaN` has no total order under `<`/`>` — so
//!   [`InferredKey`] stores `weight.to_bits()`, an exact, panic-free total
//!   order over every bit pattern). [`FederatedGraph::insert_edge_if_new`]/
//!   [`FederatedGraph::merge_inferred`] test membership against a
//!   `BTreeSet` of these keys (`edge_keys`/`inferred_keys`, new private
//!   fields) — `O(log n)` per item, `O(E log E)` for a whole batch, never
//!   `O(E^2)`.
//! - **A position-based adjacency index, exposed.** [`FederatedGraph::edges_from`]/
//!   [`FederatedGraph::edges_to`]/[`FederatedGraph::inferred_from`] (and the
//!   new [`FederatedGraph::inferred_to`], finding 2's closure — no prior
//!   method could answer "what points at `id`" over `Inferred` links at all,
//!   which once forced `resolve.rs` to reconstruct a reverse index by
//!   calling `inferred_from` once per graph anchor, itself `O(nodes * links)`;
//!   `resolve.rs`'s `collect_inferred_evidence` now queries it directly)
//!   now look up a per-`AnchorId` position list instead of linearly
//!   filtering the whole backing `Vec`. [`FederatedGraph::rebuild_adjacency_indices`]
//!   rebuilds every index in `O(E + I)`, run once per [`FederatedGraph::merge`]
//!   call, right after [`FederatedGraph::canonicalize`]'s sort (a position
//!   recorded before that sort would silently point at the wrong entry once
//!   the backing `Vec` is reordered).
//! - **Explicit node/link ceilings, refused before federation.** [`FederatedGraph::merge`]
//!   now calls [`FederatedGraph::check_ceiling`] first, before mutating any
//!   state: a merge that would push the anchor, edge, or inferred-edge count
//!   past [`MAX_ANCHORS`]/[`MAX_EDGES`]/[`MAX_INFERRED`] is refused outright
//!   ("an oversized census must be refused, not absorbed") rather than
//!   partially applied. The typed refusal reuses [`UltramapError::Parse`] —
//!   the closest-fitting existing variant, since `error.rs` is outside this
//!   fiber's lease and no new variant is minted here.
//! - **L2#4, the merge-time half.** `edge.rs` already makes a `GraphCensus`-
//!   provenance attestation `Edge` unconstructible through [`Edge::new`]/its
//!   validated `Deserialize` impl, but `Edge`'s fields stay `pub(crate)` (an
//!   in-crate struct literal can still bypass that constructor — exactly
//!   the pattern this module's own tests already use to probe `SelfMap`).
//!   [`FederatedGraph::merge_edge`] now independently refuses a
//!   `GraphCensus`-provenance attestation edge with
//!   [`UltramapError::InferredAttestation`] regardless of how it was built,
//!   and [`FederatedGraph::attesting_edges`] now excludes `GraphCensus`
//!   provenance in addition to `SelfMap` — defense in depth, mirroring the
//!   `SelfMap` protection this module already carried at both layers.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::anchor::{Anchor, AnchorId, AnchorKind, Locator, Surface, VersionedSurface};
use crate::edge::{CensusEdge, Edge, Provenance};
use crate::error::UltramapError;
use crate::extract::Extraction;
use crate::repo::CommitId;

// ============================================================================
// Ceilings (finding 1's DoS closure, "impose explicit node/link CEILINGS
// before federation").
// ============================================================================

/// The maximum number of anchors a single [`FederatedGraph`] may federate.
/// Chosen with wide headroom over the current corpus scale
/// (`docs/graph/graph.json` census-derives ~10,635 anchors as of this
/// writing, per `state/ultramap/sho-p0-lens4-dos.md` finding 2) while still
/// refusing a truly pathological/adversarial extraction rather than
/// absorbing it unboundedly. [`FederatedGraph::check_ceiling`] enforces this
/// BEFORE [`FederatedGraph::merge`] mutates any state, so a refused merge
/// never partially applies.
const MAX_ANCHORS: usize = 1_000_000;

/// The maximum number of stored (forward + materialized-reverse) `Exact`
/// edges. See [`MAX_ANCHORS`] for the sizing rationale.
const MAX_EDGES: usize = 1_000_000;

/// The maximum number of stored `Inferred` [`CensusEdge`]s. Set above
/// [`MAX_ANCHORS`]/[`MAX_EDGES`] because the census/Graph surface is the
/// crate's densest today (~11,604 links over ~10,635 nodes) and is expected
/// to grow the fastest as more surfaces are cross-linked.
const MAX_INFERRED: usize = 2_000_000;

/// The pure ceiling arithmetic [`FederatedGraph::check_ceiling`] applies
/// three times (once per kind) — factored out so its boundary behavior
/// (exactly at the ceiling, saturating on extreme inputs, per-kind message
/// shape) can be tested directly against real production `max` values
/// without constructing anywhere near `max` real anchors/edges/census
/// links. `current`/`incoming` are deliberately plain counts, never a
/// collection: the caller decides what they mean (already-merged count vs a
/// batch about to be merged).
///
/// # Errors
///
/// Returns [`ceiling_error`] iff `current.saturating_add(incoming) > max`.
fn ceiling_check(current: usize, incoming: usize, max: usize, kind: &str) -> Result<(), UltramapError> {
    let after = current.saturating_add(incoming);
    if after > max {
        return Err(ceiling_error(kind, after, max));
    }
    Ok(())
}

/// Builds the typed refusal [`ceiling_check`] returns: [`UltramapError::Parse`]
/// (the closest-fitting existing variant — `error.rs` is outside this
/// fiber's lease, so no new variant is minted here), tagged with a `surface`
/// label naming which ceiling (`kind`) was exceeded and a `reason` carrying
/// the exact projected/ceiling counts.
fn ceiling_error(kind: &str, requested: usize, ceiling: usize) -> UltramapError {
    UltramapError::Parse {
        surface: format!("federated_graph_{kind}_ceiling"),
        path: "<in-memory federation>".to_string(),
        reason: format!(
            "refusing to federate: projected {kind} count {requested} would exceed the ceiling of {ceiling} \
             (an oversized census must be refused, not absorbed — state/ultramap/sho-p0-lens4-dos.md finding 1)"
        ),
    }
}

// ============================================================================
// EdgeKey / InferredKey — canonical dedupe keys (L4#1 closure).
// ============================================================================

/// A canonical, totally-ordered key over an [`Edge`]'s dedup-relevant
/// fields — every field the struct's own derived `PartialEq` considers
/// (`from`/`to`/`rel`/`reverse`/`provenance`), reduced to
/// `Ord`-implementing primitives ([`AnchorId`] is already `Ord`;
/// [`crate::edge::Relation::wire`] and [`provenance_rank`] give
/// `Relation`/[`Provenance`] a total order without requiring either type to
/// derive one itself — neither is this fiber's lease to amend). Used as the
/// membership key for [`FederatedGraph`]'s `edge_keys` set: a
/// `BTreeSet::insert` on this key is `O(log n)`, replacing the `O(n)`
/// `Vec::contains` scan [`FederatedGraph::insert_edge_if_new`] previously
/// ran for every merged edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    from: AnchorId,
    to: AnchorId,
    rel_wire: &'static str,
    reverse_wire: &'static str,
    provenance_rank: u8,
}

impl EdgeKey {
    /// Builds the canonical key for `edge`.
    fn of(edge: &Edge) -> EdgeKey {
        EdgeKey {
            from: edge.from,
            to: edge.to,
            rel_wire: edge.rel.wire(),
            reverse_wire: edge.reverse.wire(),
            provenance_rank: provenance_rank(edge.provenance),
        }
    }
}

/// A canonical, totally-ordered key over a [`CensusEdge`]'s dedup-relevant
/// fields. The `weight: f64` field cannot itself implement `Ord` (`NaN` has
/// no total order under `<`/`>`), so this key stores `weight.to_bits()` — an
/// exact, panic-free total order over every `f64` bit pattern, including
/// `NaN` and signed zero (a raw `f64` comparison chain would either refuse
/// to compile against `Ord` or, if built from partial comparisons, produce
/// an inconsistent order that could violate a `BTreeSet`'s invariants; see
/// `state/ultramap/sho-p0-lens4-dos.md` finding 1). Used as the membership
/// key for [`FederatedGraph`]'s `inferred_keys` set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InferredKey {
    from: AnchorId,
    to: AnchorId,
    raw_relation: String,
    weight_bits: u64,
}

impl InferredKey {
    /// Builds the canonical key for `census_edge`.
    fn of(census_edge: &CensusEdge) -> InferredKey {
        InferredKey {
            from: census_edge.from,
            to: census_edge.to,
            raw_relation: census_edge.raw_relation.clone(),
            weight_bits: census_edge.weight.to_bits(),
        }
    }
}

// ============================================================================
// FederatedGraph.
// ============================================================================

/// The federated graph: every [`Anchor`] and [`Edge`]/[`CensusEdge`] the
/// P0 Versioned extractors have derived, merged into one queryable
/// structure.
///
/// # Invariants this type maintains
///
/// - **Dedupe by id.** Two anchors sharing an [`AnchorId`] merge into one
///   entry when their [`Anchor::content_digest`]s agree (the same
///   coordinate, re-derived — idempotent); a genuine digest divergence at
///   the same commit is an [`UltramapError::AnchorConflict`], never
///   silently resolved either way.
/// - **Reciprocity by construction.** Every [`Edge`] merged in is stored
///   alongside its [`Edge::materialized_reverse`] — a forward relation
///   and its reverse are always both present after a successful merge
///   (later *audited*, not merely assumed, by `audit.rs`'s reciprocity
///   check).
/// - **Merge is idempotent.** Re-merging an extraction whose anchors,
///   edges, and inferred edges are all already present leaves every
///   query-visible collection observably unchanged — anchors dedupe by
///   id+digest, edges/inferred edges dedupe by full value equality.
/// - **Confidence stays type-separated.** [`CensusEdge`]s route into a
///   distinct `inferred` collection this type never mixes into `edges`
///   and never consults from [`FederatedGraph::attesting_edges`] (U-09).
/// - **Canonical ordering.** Every successful [`FederatedGraph::merge`]
///   re-sorts the internal edge/inferred collections into a fixed,
///   content-derived order, so two graphs built from the same
///   extractions in a different order are observably identical through
///   every query method — never merely "probably the same".
/// - **Refused, not absorbed.** A merge that would push the anchor, edge,
///   or inferred-edge count past [`MAX_ANCHORS`]/[`MAX_EDGES`]/
///   [`MAX_INFERRED`] fails outright, before any field of `self` is
///   mutated — an oversized census is a typed error, never a silently
///   truncated or partially-applied graph.
#[derive(Debug, Clone)]
pub struct FederatedGraph {
    anchors: BTreeMap<AnchorId, Anchor>,
    edges: Vec<Edge>,
    inferred: Vec<CensusEdge>,
    as_of: CommitId,
    /// Canonical dedupe-key membership set mirroring `edges` (L4#1):
    /// `edge_keys.len() == edges.len()` always holds after any successful
    /// [`FederatedGraph::merge`].
    edge_keys: BTreeSet<EdgeKey>,
    /// Canonical dedupe-key membership set mirroring `inferred` (L4#1):
    /// `inferred_keys.len() == inferred.len()` always holds after any
    /// successful [`FederatedGraph::merge`].
    inferred_keys: BTreeSet<InferredKey>,
    /// `from -> positions into edges`, rebuilt by
    /// [`FederatedGraph::rebuild_adjacency_indices`] after every merge's
    /// canonical sort. Backs [`FederatedGraph::edges_from`] and
    /// [`FederatedGraph::degree_excluding_self`].
    edges_from_index: BTreeMap<AnchorId, Vec<usize>>,
    /// `to -> positions into edges`, rebuilt alongside `edges_from_index`.
    /// Backs [`FederatedGraph::edges_to`] and
    /// [`FederatedGraph::attesting_edges`].
    edges_to_index: BTreeMap<AnchorId, Vec<usize>>,
    /// `from -> positions into inferred`, rebuilt alongside
    /// `edges_from_index`. Backs [`FederatedGraph::inferred_from`].
    inferred_from_index: BTreeMap<AnchorId, Vec<usize>>,
    /// `to -> positions into inferred`, rebuilt alongside
    /// `edges_from_index`. Backs [`FederatedGraph::inferred_to`] (finding
    /// 2's closure — no prior method could answer this direction for
    /// `Inferred` links at all).
    inferred_to_index: BTreeMap<AnchorId, Vec<usize>>,
}

impl FederatedGraph {
    /// Builds a [`FederatedGraph`] from a batch of extractions, all
    /// derived `as_of` the same commit. Equivalent to folding
    /// [`FederatedGraph::merge`] over an empty graph, one extraction at a
    /// time, in the supplied order — but the **result never depends on
    /// that order**: [`FederatedGraph::merge`]'s canonical re-sort after
    /// every call means a shuffled `extractions` list yields an
    /// observably identical graph (`anchors`/`edges_from`/`edges_to`/
    /// `inferred_from` all agree) as long as no two extractions disagree
    /// about the same [`AnchorId`]'s content.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::AnchorConflict`] the first time two
    /// extractions in `extractions` (processed in order) produce the same
    /// [`AnchorId`] with a differing [`Anchor::content_digest`] — a
    /// genuine same-commit determinism defect, surfaced rather than
    /// silently resolved either way.
    pub fn build(extractions: Vec<Extraction>, as_of: CommitId) -> Result<FederatedGraph, UltramapError> {
        let mut graph = FederatedGraph {
            anchors: BTreeMap::new(),
            edges: Vec::new(),
            inferred: Vec::new(),
            as_of,
            edge_keys: BTreeSet::new(),
            inferred_keys: BTreeSet::new(),
            edges_from_index: BTreeMap::new(),
            edges_to_index: BTreeMap::new(),
            inferred_from_index: BTreeMap::new(),
            inferred_to_index: BTreeMap::new(),
        };
        for extraction in extractions {
            graph.merge(extraction)?;
        }
        Ok(graph)
    }

    /// Merges one extraction's anchors/edges/inferred-edges into this
    /// graph in place. **Idempotent**: merging the same extraction twice
    /// leaves every query-visible collection observably unchanged the
    /// second time — anchors dedupe by id when their content digest
    /// agrees, and edges/inferred edges dedupe by full value equality
    /// (so a duplicate derivation of the identical relation, from the
    /// identical provenance, never inflates a query result or a
    /// [`FederatedGraph::degree_excluding_self`] count).
    ///
    /// # Not transactional past the ceiling pre-check
    ///
    /// [`FederatedGraph::check_ceiling`] runs before any mutation, but a
    /// mid-batch [`UltramapError::AnchorConflict`]/
    /// [`UltramapError::InferredAttestation`] refusal leaves the items
    /// merged BEFORE it committed in place — there is no rollback. On any
    /// `Err`, the graph must be discarded, never queried or merged into
    /// again (exactly what [`FederatedGraph::build`], the only production
    /// caller, does by propagating the `Err` and dropping the value).
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::AnchorConflict`] iff `extraction` contains
    /// an anchor whose [`AnchorId`] already exists in this graph with a
    /// **different** [`Anchor::content_digest`] — never for a missing
    /// edge target (a dangling edge is a finding for `audit.rs`, not an
    /// error here). Returns [`UltramapError::Parse`] iff merging
    /// `extraction` would push this graph's anchor, edge, or inferred-edge
    /// count past its ceiling ([`MAX_ANCHORS`]/[`MAX_EDGES`]/
    /// [`MAX_INFERRED`], checked BEFORE any mutation — "an oversized census
    /// must be refused, not absorbed"). Returns
    /// [`UltramapError::InferredAttestation`] iff `extraction` contains an
    /// [`Edge`] whose provenance is [`Provenance::GraphCensus`] and whose
    /// relation is attestation-bearing (L2#4, the merge-time half — `edge.rs`
    /// already refuses this at construction/deserialize, but a within-crate
    /// struct literal can still bypass that constructor, so this check does
    /// not merely rely on it).
    pub fn merge(&mut self, extraction: Extraction) -> Result<(), UltramapError> {
        self.check_ceiling(&extraction)?;
        for anchor in extraction.anchors {
            self.merge_anchor(anchor)?;
        }
        for edge in extraction.edges {
            self.merge_edge(edge)?;
        }
        self.merge_inferred(extraction.inferred);
        self.canonicalize();
        self.rebuild_adjacency_indices();
        Ok(())
    }

    /// Refuses `extraction` outright — before any field of `self` is
    /// mutated — if merging it could push this graph's anchor, edge, or
    /// inferred-edge count past [`MAX_ANCHORS`]/[`MAX_EDGES`]/
    /// [`MAX_INFERRED`] (finding 1's `DoS` closure). The check is
    /// deliberately conservative: it assumes every incoming anchor/edge/
    /// inferred-edge is genuinely new (never deduped against what is
    /// already present), and that every `Exact` edge doubles via its
    /// materialized reverse — a merge that would in practice dedupe down to
    /// a legal size may still be refused near a ceiling, which is the safe
    /// direction to err in.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Parse`] (see [`ceiling_error`]) for the
    /// first ceiling (anchor, then edge, then inferred) that would be
    /// exceeded.
    fn check_ceiling(&self, extraction: &Extraction) -> Result<(), UltramapError> {
        ceiling_check(self.anchors.len(), extraction.anchors.len(), MAX_ANCHORS, "anchor")?;
        // Every Exact edge merges as itself AND its materialized reverse.
        ceiling_check(self.edges.len(), extraction.edges.len().saturating_mul(2), MAX_EDGES, "edge")?;
        ceiling_check(self.inferred.len(), extraction.inferred.len(), MAX_INFERRED, "inferred")?;
        Ok(())
    }

    /// Inserts `anchor`, deduping by [`AnchorId`]: an identical
    /// re-derivation (same id, same [`Anchor::content_digest`]) is a
    /// silent no-op; a conflicting digest at the same id is refused.
    fn merge_anchor(&mut self, anchor: Anchor) -> Result<(), UltramapError> {
        // ── Ingress validation (RULING R-P0-1, S1009375) — defence in depth.
        //
        // `Anchor::new` already derives `id` from `locator`, and every
        // `Anchor` field is now private with no setter, so an anchor whose
        // `id` disagrees with its own `locator` is unconstructable TODAY.
        // This check exists so that stays true TOMORROW: it is the single
        // ingress every anchor must pass to enter the graph, and re-deriving
        // the id here costs one hash against a defect class (an anchor that
        // claims a coordinate it was not derived for) whose blast radius is
        // the entire map's authority. A future refactor that reopens a
        // mutation path fails HERE rather than resolving an invented
        // coordinate as `Fresh`.
        if anchor.id() != anchor.locator().anchor_id() {
            return Err(UltramapError::AnchorConflict { id: anchor.id().to_hex() });
        }
        // DELIBERATELY NOT CHECKED: `anchor.as_of() == self.as_of`. The
        // cross-family judges asked for it, and it is the wrong fix — it
        // contradicts a tested design decision (`graph.as_of` is the BUILD
        // parameter, never inherited from an anchor field) and it buys
        // nothing, because an `as_of` mismatch is already handled honestly
        // one layer down: `resolve::stamp_freshness` opens with
        // `head_moved = repo.head() != anchor.as_of()`, so an anchor carrying
        // a different commit resolves `StaleButAudited` and can NEVER be
        // stamped `Fresh`. Refusing the merge here would convert a correctly
        // -audited staleness into a hard error. Audited drift is the whole
        // product; refusing to represent it is not a security win.
        if let Some(existing) = self.anchors.get(&anchor.id()) {
            if existing.content_digest() == anchor.content_digest() {
                return Ok(());
            }
            return Err(UltramapError::AnchorConflict { id: anchor.id().to_hex() });
        }
        self.anchors.insert(anchor.id(), anchor);
        Ok(())
    }

    /// Inserts `edge` and its [`Edge::materialized_reverse`], each deduped
    /// (`O(log n)`, via [`EdgeKey`]) against what is already present.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::InferredAttestation`] iff `edge`'s
    /// provenance is [`Provenance::GraphCensus`] and its relation is
    /// attestation-bearing (L2#4 merge-time refusal). Checking only the
    /// incoming `edge` (never its not-yet-built materialized reverse) is
    /// sufficient: [`crate::edge::Relation::is_attestation`] is symmetric
    /// across a relation and its reverse, and [`Edge::materialized_reverse`]
    /// always preserves provenance, so a forward edge that passes this
    /// check guarantees its reverse would too.
    fn merge_edge(&mut self, edge: Edge) -> Result<(), UltramapError> {
        if matches!(edge.provenance, Provenance::GraphCensus) && edge.rel.is_attestation() {
            return Err(UltramapError::InferredAttestation {
                relation: edge.rel.wire().to_string(),
            });
        }
        let reverse = edge.materialized_reverse();
        self.insert_edge_if_new(edge);
        self.insert_edge_if_new(reverse);
        Ok(())
    }

    /// Pushes `edge` iff its [`EdgeKey`] is not already present (the edge
    /// half of merge idempotency) — an `O(log n)` `BTreeSet::insert`,
    /// replacing the `O(n)` `Vec::contains` scan this method previously ran
    /// (L4#1 closure).
    fn insert_edge_if_new(&mut self, edge: Edge) {
        if self.edge_keys.insert(EdgeKey::of(&edge)) {
            self.edges.push(edge);
        }
    }

    /// Extends `inferred` with every entry in `new_inferred` whose
    /// [`InferredKey`] is not already present (the inferred-edge half of
    /// merge idempotency) — an `O(log n)` `BTreeSet::insert` per entry,
    /// `O(E log E)` for the whole batch, replacing the `O(n)`
    /// `Vec::contains` scan this method previously ran per entry (`O(E^2)`
    /// total — L4#1 closure, `state/ultramap/sho-p0-lens4-dos.md` finding 1).
    fn merge_inferred(&mut self, new_inferred: Vec<CensusEdge>) {
        for census_edge in new_inferred {
            if self.inferred_keys.insert(InferredKey::of(&census_edge)) {
                self.inferred.push(census_edge);
            }
        }
    }

    /// Re-sorts `edges`/`inferred` into a fixed, content-derived order so
    /// every query method is insensitive to merge order (the canonical
    /// ordering invariant documented on [`FederatedGraph`] itself).
    fn canonicalize(&mut self) {
        self.edges.sort_by(cmp_edges);
        self.inferred.sort_by(cmp_census_edges);
    }

    /// Rebuilds every position-based adjacency index (`edges_from_index`/
    /// `edges_to_index`/`inferred_from_index`/`inferred_to_index`) from
    /// `self.edges`/`self.inferred`'s current (post-[`FederatedGraph::canonicalize`])
    /// order, in `O(E + I)` — finding 2's closure ("expose an adjacency
    /// index ... build it in O(E)"). Must run AFTER `canonicalize`'s sort: a
    /// position recorded before the sort would silently point at the wrong
    /// entry once the backing `Vec` is reordered.
    fn rebuild_adjacency_indices(&mut self) {
        self.edges_from_index.clear();
        self.edges_to_index.clear();
        self.inferred_from_index.clear();
        self.inferred_to_index.clear();
        for (position, edge) in self.edges.iter().enumerate() {
            self.edges_from_index.entry(edge.from).or_default().push(position);
            self.edges_to_index.entry(edge.to).or_default().push(position);
        }
        for (position, census_edge) in self.inferred.iter().enumerate() {
            self.inferred_from_index.entry(census_edge.from).or_default().push(position);
            self.inferred_to_index.entry(census_edge.to).or_default().push(position);
        }
    }

    /// Looks up a single anchor by its [`AnchorId`].
    #[must_use]
    pub fn anchor(&self, id: &AnchorId) -> Option<&Anchor> {
        self.anchors.get(id)
    }

    /// Iterates every anchor in this graph, in [`AnchorId`] order (the
    /// [`BTreeMap`] this type stores anchors in is always id-sorted). No
    /// `#[must_use]` here: the returned [`std::collections::btree_map::Values`]
    /// iterator is already `#[must_use]` at the concrete type it is built
    /// from, so an additional attribute on this function would be a
    /// redundant (`clippy::double_must_use`) annotation.
    pub fn anchors(&self) -> impl Iterator<Item = &Anchor> {
        self.anchors.values()
    }

    /// Every anchor whose [`crate::anchor::Locator::normalized_name`]
    /// equals `normalized_name` — the name half of "query by
    /// `AnchorId`/name" (multiple anchors legitimately share a name
    /// across different files/kinds, e.g. two `fn new` in different
    /// modules, so this returns a `Vec`, not a single anchor).
    #[must_use]
    pub fn anchors_by_name(&self, normalized_name: &str) -> Vec<&Anchor> {
        self.anchors
            .values()
            .filter(|anchor| anchor.locator().normalized_name == normalized_name)
            .collect()
    }

    /// Every **Exact** edge whose `from` equals `id` (both originally
    /// merged forward edges and materialized reverses count, since both
    /// are stored the same way). Backed by `edges_from_index`
    /// ([`FederatedGraph::rebuild_adjacency_indices`]): `O(matches)`, never
    /// a full scan of every stored edge (finding 2's closure).
    #[must_use]
    pub fn edges_from(&self, id: &AnchorId) -> Vec<&Edge> {
        self.edges_from_index.get(id).map_or_else(Vec::new, |positions| positions.iter().map(|&i| &self.edges[i]).collect())
    }

    /// Every **Exact** edge whose `to` equals `id`. Backed by
    /// `edges_to_index`: `O(matches)`.
    #[must_use]
    pub fn edges_to(&self, id: &AnchorId) -> Vec<&Edge> {
        self.edges_to_index.get(id).map_or_else(Vec::new, |positions| positions.iter().map(|&i| &self.edges[i]).collect())
    }

    /// Every **Inferred** [`CensusEdge`] whose `from` equals `id`. Backed by
    /// `inferred_from_index`: `O(matches)`, never a full scan of every
    /// stored census link (finding 2's closure — this is exactly the query
    /// an earlier `resolve.rs` revision called once per graph anchor,
    /// `O(nodes)` times, to work around the then-absence of
    /// [`FederatedGraph::inferred_to`]).
    #[must_use]
    pub fn inferred_from(&self, id: &AnchorId) -> Vec<&CensusEdge> {
        self.inferred_from_index.get(id).map_or_else(Vec::new, |positions| positions.iter().map(|&i| &self.inferred[i]).collect())
    }

    /// Every **Inferred** [`CensusEdge`] whose `to` equals `id` — the
    /// reverse-direction counterpart to [`FederatedGraph::inferred_from`]
    /// (finding 2's closure). `CensusEdge`s are never materialized in both
    /// directions the way an [`Edge`] is
    /// ([`FederatedGraph::merge_edge`] always inserts both a forward edge
    /// and its [`Edge::materialized_reverse`]; census links carry no such
    /// reciprocal insertion), so `inferred_from(id)` alone cannot answer
    /// "what points at `id`" — this method exists so a caller needing a
    /// `to -> evidence` answer (`resolve.rs`'s `collect_inferred_evidence`;
    /// an earlier revision there reconstructed a whole reverse index by
    /// calling `inferred_from` once per graph anchor — see
    /// `state/ultramap/sho-p0-lens4-dos.md` finding 2) can query the
    /// reverse direction directly in `O(matches)`, backed by
    /// `inferred_to_index`.
    #[must_use]
    pub fn inferred_to(&self, id: &AnchorId) -> Vec<&CensusEdge> {
        self.inferred_to_index.get(id).map_or_else(Vec::new, |positions| positions.iter().map(|&i| &self.inferred[i]).collect())
    }

    /// The Exact, attestation-bearing edges pointing at `id`
    /// ([`crate::edge::Relation::is_attestation`] only). **Never**
    /// consults `inferred` (U-09) and never returns a `SelfMap`- or
    /// `GraphCensus`-provenance edge — enforced here directly (not merely
    /// relied upon from [`Edge::new`]'s own D-SELF/NA-4 refusal or
    /// [`FederatedGraph::merge_edge`]'s L2#4 merge-time refusal), so this
    /// accessor stays correct even against a hand-constructed [`Edge`]
    /// value that bypassed both. Backed by `edges_to_index`: `O(matches)`.
    #[must_use]
    pub fn attesting_edges(&self, id: &AnchorId) -> Vec<&Edge> {
        self.edges_to_index.get(id).map_or_else(Vec::new, |positions| {
            positions
                .iter()
                .map(|&i| &self.edges[i])
                .filter(|edge| edge.rel.is_attestation() && !matches!(edge.provenance, Provenance::SelfMap | Provenance::GraphCensus))
                .collect()
        })
    }

    /// The `ll-ultramap` self anchor (D-SELF): the crate's own stable
    /// coordinate, derived the same way every other coordinate in the
    /// graph is derived (via [`Locator::anchor_id`]) rather than a
    /// hand-picked byte value. Identical across every [`FederatedGraph`]
    /// instance and every process run — it does not depend on this
    /// graph's contents.
    #[must_use]
    pub fn self_anchor_id(&self) -> AnchorId {
        self_locator().anchor_id()
    }

    /// Co-derivation degree of `id` **excluding** `SelfMap`-provenance
    /// edges (NA-4 self-amplification guard): the count of stored edges
    /// whose `from` equals `id` and whose
    /// [`Edge::counts_toward_dn`] is `true`. Because every merged
    /// relation is stored in both directions ([`Edge::materialized_reverse`]),
    /// counting only `from == id` (rather than `from == id || to == id`)
    /// counts each logical relation touching `id` exactly once — a true
    /// degree, never a double count. Backed by `edges_from_index`:
    /// `O(degree)`, never a full scan of every stored edge.
    #[must_use]
    pub fn degree_excluding_self(&self, id: &AnchorId) -> usize {
        self.edges_from_index.get(id).map_or(0, |positions| positions.iter().filter(|&&i| self.edges[i].counts_toward_dn()).count())
    }

    /// The commit this graph was built `as_of` (the Versioned freshness
    /// authority passed to [`FederatedGraph::build`]).
    #[must_use]
    pub fn as_of(&self) -> &CommitId {
        &self.as_of
    }
}

/// The stable coordinate this crate uses to name itself (D-SELF): a
/// deterministic [`Locator`] over `ll-ultramap`'s own crate path, hashed
/// by [`FederatedGraph::self_anchor_id`] on every call — never a
/// hand-picked or hard-coded byte value.
fn self_locator() -> Locator {
    Locator {
        surface: Surface::Versioned(VersionedSurface::Code),
        module_path: "crates/ll-ultramap".to_string(),
        normalized_name: "ll_ultramap".to_string(),
        kind: AnchorKind::Mod,
    }
}

/// A stable ordinal for [`Provenance`], used only to give
/// [`cmp_edges`] a total, deterministic tiebreak (never for any policy
/// decision — `resolve.rs`/`audit.rs`, later fibers, own provenance
/// *meaning*; this module only orders it).
const fn provenance_rank(provenance: Provenance) -> u8 {
    match provenance {
        Provenance::CodeStructural => 0,
        Provenance::JustClassify => 1,
        Provenance::RunbookFsm => 2,
        Provenance::ReceiptChain => 3,
        Provenance::GraphCensus => 4,
        Provenance::SelfMap => 5,
    }
}

/// The canonical edge ordering [`FederatedGraph::canonicalize`] sorts by:
/// `(from, to, rel.wire(), provenance rank)` — a total order over every
/// field that can distinguish two otherwise-equal-looking edges, so the
/// sort is deterministic regardless of insertion order.
fn cmp_edges(a: &Edge, b: &Edge) -> Ordering {
    a.from
        .cmp(&b.from)
        .then_with(|| a.to.cmp(&b.to))
        .then_with(|| a.rel.wire().cmp(b.rel.wire()))
        .then_with(|| provenance_rank(a.provenance).cmp(&provenance_rank(b.provenance)))
}

/// The canonical census-edge ordering [`FederatedGraph::canonicalize`]
/// sorts by: `(from, to, raw_relation, weight)` — `f64::total_cmp` gives
/// `weight` a total order (including `NaN`/`-0.0` edge cases) so the sort
/// never panics and is always deterministic.
fn cmp_census_edges(a: &CensusEdge, b: &CensusEdge) -> Ordering {
    a.from
        .cmp(&b.from)
        .then_with(|| a.to.cmp(&b.to))
        .then_with(|| a.raw_relation.cmp(&b.raw_relation))
        .then_with(|| a.weight.total_cmp(&b.weight))
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::{
        ceiling_check, ceiling_error, cmp_census_edges, cmp_edges, provenance_rank, EdgeKey, Extraction, FederatedGraph, InferredKey, MAX_ANCHORS,
        MAX_EDGES, MAX_INFERRED,
    };
    use crate::anchor::{blake3_len_framed, Anchor, AnchorId, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::{CensusEdge, Edge, Provenance, Relation};
    use crate::error::UltramapError;
    use crate::repo::{CommitId, DerivationToken};
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    // ---- fixture builders (real derivation, never fabricated ids) ------

    fn commit(s: &str) -> CommitId {
        CommitId::parse(s).expect("valid test commit id")
    }

    fn code_locator(module_path: &str, name: &str, kind: AnchorKind) -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: module_path.to_string(),
            normalized_name: name.to_string(),
            kind,
        }
    }

    /// Builds a real [`Anchor`] via the sealed [`Anchor::new`], gated by
    /// [`DerivationToken::for_test`] (the documented `#[cfg(test)]`-only
    /// escape hatch `repo.rs` reserves exactly for `graph.rs`/`audit.rs`/
    /// `resolve.rs`'s own sample-anchor fixture helpers) — never a
    /// fabricated struct literal, which the sealed type no longer permits
    /// from outside `anchor.rs` at all. `derivation_path`/`derivation_span`
    /// default to `source_path`/`source_span` (the common case where the
    /// coordinate's display path and the file whose bytes formed its digest
    /// agree); no existing caller of this helper needs them to diverge.
    fn make_anchor(module_path: &str, name: &str, kind: AnchorKind, digest_seed: &str, as_of: &CommitId, provenance: Provenance) -> Anchor {
        let locator = code_locator(module_path, name, kind);
        Anchor::new(
            locator,
            Confidence::Exact,
            module_path.to_string(),
            None,
            blake3_len_framed(&[digest_seed.as_bytes()]),
            as_of.clone(),
            provenance,
            module_path.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn simple_anchor(name: &str, as_of: &CommitId) -> Anchor {
        make_anchor("crates/ll-ultramap/src/graph.rs", name, AnchorKind::Fn, name, as_of, Provenance::CodeStructural)
    }

    fn simple_edge(from: AnchorId, to: AnchorId, rel: Relation, provenance: Provenance) -> Edge {
        Edge::new(from, to, rel, provenance).expect("legal test edge")
    }

    fn extraction_of(anchors: Vec<Anchor>, edges: Vec<Edge>, inferred: Vec<CensusEdge>, as_of: &CommitId) -> Extraction {
        Extraction { anchors, edges, inferred, as_of: as_of.clone() }
    }

    // ======================================================================
    // Extraction
    // ======================================================================

    #[test]
    fn extraction_empty_has_empty_vectors() {
        let extraction = Extraction::empty(commit("abcd1234"));
        assert!(extraction.anchors.is_empty());
        assert!(extraction.edges.is_empty());
        assert!(extraction.inferred.is_empty());
    }

    #[test]
    fn extraction_partial_eq_true_for_identical_construction() {
        let as_of = commit("abcd1234");
        let a = extraction_of(vec![simple_anchor("x", &as_of)], vec![], vec![], &as_of);
        let b = extraction_of(vec![simple_anchor("x", &as_of)], vec![], vec![], &as_of);
        assert_eq!(a, b);
    }

    #[test]
    fn extraction_partial_eq_false_for_differing_anchors() {
        let as_of = commit("abcd1234");
        let a = extraction_of(vec![simple_anchor("x", &as_of)], vec![], vec![], &as_of);
        let b = extraction_of(vec![simple_anchor("y", &as_of)], vec![], vec![], &as_of);
        assert_ne!(a, b);
    }

    #[test]
    fn extraction_clone_preserves_fields() {
        let as_of = commit("abcd1234");
        let original = extraction_of(vec![simple_anchor("x", &as_of)], vec![], vec![], &as_of);
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn extraction_debug_format_is_nonempty() {
        let extraction = Extraction::empty(commit("abcd1234"));
        assert!(!format!("{extraction:?}").is_empty());
    }

    // ======================================================================
    // FederatedGraph::build
    // ======================================================================

    #[test]
    fn build_empty_extractions_yields_an_empty_graph() {
        let graph = FederatedGraph::build(vec![], commit("abcd1234")).expect("empty build succeeds");
        assert_eq!(graph.anchors().count(), 0);
    }

    #[test]
    fn build_single_extraction_inserts_all_anchors() {
        let as_of = commit("abcd1234");
        let extraction = extraction_of(vec![simple_anchor("a", &as_of), simple_anchor("b", &as_of), simple_anchor("c", &as_of)], vec![], vec![], &as_of);
        let graph = FederatedGraph::build(vec![extraction], as_of).expect("build succeeds");
        assert_eq!(graph.anchors().count(), 3);
    }

    #[test]
    fn build_stamps_the_supplied_as_of() {
        let as_of = commit("deadbeef");
        let graph = FederatedGraph::build(vec![], as_of.clone()).expect("build succeeds");
        assert_eq!(graph.as_of(), &as_of);
    }

    #[test]
    fn build_is_deterministic_same_input_same_anchor_count() {
        let as_of = commit("abcd1234");
        let extraction1 = extraction_of(vec![simple_anchor("a", &as_of), simple_anchor("b", &as_of)], vec![], vec![], &as_of);
        let extraction2 = extraction1.clone();
        let graph1 = FederatedGraph::build(vec![extraction1], as_of.clone()).expect("build 1");
        let graph2 = FederatedGraph::build(vec![extraction2], as_of).expect("build 2");
        assert_eq!(graph1.anchors().count(), graph2.anchors().count());
    }

    #[test]
    fn build_propagates_anchor_conflict_error() {
        let as_of = commit("abcd1234");
        let e1 = extraction_of(
            vec![make_anchor("crates/ll-ultramap/src/graph.rs", "dup", AnchorKind::Fn, "seed-a", &as_of, Provenance::CodeStructural)],
            vec![],
            vec![],
            &as_of,
        );
        let e2 = extraction_of(
            vec![make_anchor("crates/ll-ultramap/src/graph.rs", "dup", AnchorKind::Fn, "seed-b", &as_of, Provenance::CodeStructural)],
            vec![],
            vec![],
            &as_of,
        );
        let result = FederatedGraph::build(vec![e1, e2], as_of);
        assert!(matches!(result, Err(UltramapError::AnchorConflict { .. })));
    }

    #[test]
    fn build_order_invariant_anchor_set() {
        let as_of = commit("abcd1234");
        let a1 = simple_anchor("a", &as_of);
        let a2 = simple_anchor("b", &as_of);
        let e1 = extraction_of(vec![a1.clone()], vec![], vec![], &as_of);
        let e2 = extraction_of(vec![a2.clone()], vec![], vec![], &as_of);
        let forward = FederatedGraph::build(vec![e1.clone(), e2.clone()], as_of.clone()).expect("forward build");
        let shuffled = FederatedGraph::build(vec![e2, e1], as_of).expect("shuffled build");
        assert!(forward.anchor(&a1.id()).is_some());
        assert!(shuffled.anchor(&a1.id()).is_some());
        assert_eq!(forward.anchors().count(), shuffled.anchors().count());
    }

    #[test]
    fn build_order_invariant_edges_from_result() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let edge1 = simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural);
        let edge2 = simple_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm);
        let e_a = extraction_of(vec![hub.clone(), n1.clone()], vec![edge1.clone()], vec![], &as_of);
        let e_b = extraction_of(vec![n2.clone()], vec![edge2.clone()], vec![], &as_of);
        let forward = FederatedGraph::build(vec![e_a.clone(), e_b.clone()], as_of.clone()).expect("forward");
        let shuffled = FederatedGraph::build(vec![e_b, e_a], as_of).expect("shuffled");
        assert_eq!(forward.edges_from(&hub.id()), shuffled.edges_from(&hub.id()));
    }

    // ======================================================================
    // FederatedGraph::merge
    // ======================================================================

    #[test]
    fn merge_adds_a_new_anchor() {
        let as_of = commit("abcd1234");
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let anchor = simple_anchor("solo", &as_of);
        graph.merge(extraction_of(vec![anchor.clone()], vec![], vec![], &as_of)).expect("merge succeeds");
        assert!(graph.anchor(&anchor.id()).is_some());
    }

    #[test]
    fn merge_identical_anchor_reinsertion_is_idempotent() {
        let as_of = commit("abcd1234");
        let anchor = simple_anchor("dup", &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph.merge(extraction_of(vec![anchor.clone()], vec![], vec![], &as_of)).expect("first merge");
        graph.merge(extraction_of(vec![anchor], vec![], vec![], &as_of)).expect("second identical merge");
        assert_eq!(graph.anchors().count(), 1, "re-merging an identical anchor must not duplicate it");
    }

    #[test]
    fn merge_whole_extraction_twice_is_fully_idempotent() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let census = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let extraction = extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![census], &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of).expect("empty build");
        graph.merge(extraction.clone()).expect("first merge");
        let anchors_after_first = graph.anchors().count();
        let edges_after_first = graph.edges_from(&a.id()).len();
        let inferred_after_first = graph.inferred_from(&a.id()).len();
        graph.merge(extraction).expect("second identical merge");
        assert_eq!(graph.anchors().count(), anchors_after_first, "anchors must not grow on re-merge");
        assert_eq!(graph.edges_from(&a.id()).len(), edges_after_first, "edges must not grow on re-merge");
        assert_eq!(graph.inferred_from(&a.id()).len(), inferred_after_first, "inferred edges must not grow on re-merge");
    }

    #[test]
    fn merge_conflicting_digest_returns_anchor_conflict_error() {
        let as_of = commit("abcd1234");
        let a1 = make_anchor("crates/ll-ultramap/src/graph.rs", "dup", AnchorKind::Fn, "seed-a", &as_of, Provenance::CodeStructural);
        let a2 = make_anchor("crates/ll-ultramap/src/graph.rs", "dup", AnchorKind::Fn, "seed-b", &as_of, Provenance::CodeStructural);
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph.merge(extraction_of(vec![a1], vec![], vec![], &as_of)).expect("first insert");
        let result = graph.merge(extraction_of(vec![a2], vec![], vec![], &as_of));
        assert!(matches!(result, Err(UltramapError::AnchorConflict { .. })));
    }

    #[test]
    fn merge_conflicting_digest_error_carries_the_hex_id() {
        let as_of = commit("abcd1234");
        let a1 = make_anchor("crates/ll-ultramap/src/graph.rs", "dup", AnchorKind::Fn, "seed-a", &as_of, Provenance::CodeStructural);
        let a2 = make_anchor("crates/ll-ultramap/src/graph.rs", "dup", AnchorKind::Fn, "seed-b", &as_of, Provenance::CodeStructural);
        let expected_id = a1.id().to_hex();
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph.merge(extraction_of(vec![a1], vec![], vec![], &as_of)).expect("first insert");
        let err = graph.merge(extraction_of(vec![a2], vec![], vec![], &as_of)).expect_err("conflict expected");
        assert!(err.to_string().contains(&expected_id));
    }

    #[test]
    fn merge_preserves_the_existing_anchor_on_identical_reinsert() {
        let as_of = commit("abcd1234");
        let anchor = simple_anchor("stable", &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph.merge(extraction_of(vec![anchor.clone()], vec![], vec![], &as_of)).expect("first merge");
        let reinsert = make_anchor("crates/ll-ultramap/src/graph.rs", "stable", AnchorKind::Fn, "stable", &as_of, Provenance::CodeStructural);
        graph.merge(extraction_of(vec![reinsert], vec![], vec![], &as_of)).expect("second merge (identical digest)");
        let stored = graph.anchor(&anchor.id()).expect("still present");
        assert_eq!(stored.content_digest(), anchor.content_digest());
    }

    #[test]
    fn merge_multiple_extractions_accumulates_anchors_across_surfaces() {
        let as_of = commit("abcd1234");
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph
            .merge(extraction_of(vec![simple_anchor("a", &as_of), simple_anchor("b", &as_of)], vec![], vec![], &as_of))
            .expect("first surface");
        graph
            .merge(extraction_of(vec![simple_anchor("c", &as_of), simple_anchor("d", &as_of), simple_anchor("e", &as_of)], vec![], vec![], &as_of))
            .expect("second surface");
        assert_eq!(graph.anchors().count(), 5);
    }

    #[test]
    fn merge_returns_ok_for_a_fully_empty_extraction() {
        let as_of = commit("abcd1234");
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        assert!(graph.merge(Extraction::empty(as_of)).is_ok());
        assert_eq!(graph.anchors().count(), 0);
    }

    #[test]
    fn merge_edge_referencing_an_absent_anchor_is_not_an_error() {
        let as_of = commit("abcd1234");
        let dangling_from = simple_anchor("ghost-from", &as_of).id();
        let dangling_to = simple_anchor("ghost-to", &as_of).id();
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let edge = simple_edge(dangling_from, dangling_to, Relation::Documents, Provenance::CodeStructural);
        let result = graph.merge(extraction_of(vec![], vec![edge], vec![], &as_of));
        assert!(result.is_ok(), "a dangling edge target is a finding for audit.rs, never a merge error");
        assert!(graph.anchor(&dangling_from).is_none());
        assert_eq!(graph.edges_from(&dangling_from).len(), 1);
    }

    // ======================================================================
    // Query: anchor / anchors / anchors_by_name
    // ======================================================================

    #[test]
    fn anchor_lookup_returns_some_for_a_present_id() {
        let as_of = commit("abcd1234");
        let anchor = simple_anchor("present", &as_of);
        let graph = FederatedGraph::build(vec![extraction_of(vec![anchor.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.anchor(&anchor.id()), Some(&anchor));
    }

    #[test]
    fn anchor_lookup_returns_none_for_an_absent_id() {
        let as_of = commit("abcd1234");
        let present = simple_anchor("present", &as_of);
        let absent = simple_anchor("absent", &as_of);
        let graph = FederatedGraph::build(vec![extraction_of(vec![present], vec![], vec![], &as_of)], as_of).expect("build");
        assert!(graph.anchor(&absent.id()).is_none());
    }

    #[test]
    fn anchors_iterator_yields_every_merged_anchor() {
        let as_of = commit("abcd1234");
        let names = ["a", "b", "c"];
        let anchors: Vec<Anchor> = names.iter().map(|n| simple_anchor(n, &as_of)).collect();
        let graph = FederatedGraph::build(vec![extraction_of(anchors.clone(), vec![], vec![], &as_of)], as_of).expect("build");
        let ids: std::collections::BTreeSet<AnchorId> = graph.anchors().map(Anchor::id).collect();
        for anchor in &anchors {
            assert!(ids.contains(&anchor.id()));
        }
    }

    #[test]
    fn anchors_by_name_returns_matching_anchors() {
        let as_of = commit("abcd1234");
        let anchor = make_anchor("crates/a.rs", "shared", AnchorKind::Fn, "shared-a", &as_of, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![anchor.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        let matches = graph.anchors_by_name("shared");
        assert_eq!(matches, vec![&anchor]);
    }

    #[test]
    fn anchors_by_name_returns_empty_for_no_match() {
        let as_of = commit("abcd1234");
        let anchor = simple_anchor("real", &as_of);
        let graph = FederatedGraph::build(vec![extraction_of(vec![anchor], vec![], vec![], &as_of)], as_of).expect("build");
        assert!(graph.anchors_by_name("nonexistent").is_empty());
    }

    #[test]
    fn anchors_by_name_can_return_multiple_when_names_collide_across_files() {
        let as_of = commit("abcd1234");
        let a1 = make_anchor("crates/a.rs", "new", AnchorKind::Fn, "a-new", &as_of, Provenance::CodeStructural);
        let a2 = make_anchor("crates/b.rs", "new", AnchorKind::Fn, "b-new", &as_of, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a1, a2], vec![], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.anchors_by_name("new").len(), 2);
    }

    #[test]
    fn anchors_by_name_on_an_empty_graph_is_empty() {
        let graph = FederatedGraph::build(vec![], commit("abcd1234")).expect("empty build");
        assert!(graph.anchors_by_name("anything").is_empty());
    }

    // ======================================================================
    // Query: edges_from / edges_to / inferred_from
    // ======================================================================

    #[test]
    fn edges_from_returns_only_edges_with_matching_source() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let c = simple_anchor("c", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b, c.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.edges_from(&a.id()).len(), 1);
        assert!(graph.edges_from(&c.id()).is_empty());
    }

    #[test]
    fn edges_to_returns_only_edges_with_matching_target() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Verifies, Provenance::ReceiptChain);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        let to_b = graph.edges_to(&b.id());
        assert_eq!(to_b.len(), 1);
        assert_eq!(to_b[0].rel, Relation::Verifies);
    }

    #[test]
    fn edges_from_is_empty_for_an_anchor_with_no_edges() {
        let as_of = commit("abcd1234");
        let isolated = simple_anchor("isolated", &as_of);
        let graph = FederatedGraph::build(vec![extraction_of(vec![isolated.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        assert!(graph.edges_from(&isolated.id()).is_empty());
    }

    #[test]
    fn edges_to_is_empty_for_an_anchor_with_no_edges() {
        let as_of = commit("abcd1234");
        let isolated = simple_anchor("isolated", &as_of);
        let graph = FederatedGraph::build(vec![extraction_of(vec![isolated.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        assert!(graph.edges_to(&isolated.id()).is_empty());
    }

    #[test]
    fn inferred_from_filters_by_source() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let census = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.9);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![], vec![census], &as_of)], as_of).expect("build");
        assert_eq!(graph.inferred_from(&a.id()).len(), 1);
        assert!(graph.inferred_from(&b.id()).is_empty());
    }

    #[test]
    fn inferred_edges_never_appear_in_edges_from() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let census = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.3);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b], vec![], vec![census], &as_of)], as_of).expect("build");
        assert!(graph.edges_from(&a.id()).is_empty(), "an Inferred CensusEdge must never surface via edges_from");
    }

    // ======================================================================
    // Reverse-edge materialization
    // ======================================================================

    #[test]
    fn merge_materializes_a_reverse_for_every_forward_edge() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.edges_from(&a.id()).len(), 1);
        assert_eq!(graph.edges_from(&b.id()).len(), 1, "the materialized reverse must be stored with from == b");
    }

    #[test]
    fn materialized_reverse_swaps_endpoints() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Governs, Provenance::RunbookFsm);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        let reverse = &graph.edges_from(&b.id())[0];
        assert_eq!(reverse.from, b.id());
        assert_eq!(reverse.to, a.id());
    }

    #[test]
    fn materialized_reverse_swaps_relation() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Deploys, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        let reverse = &graph.edges_from(&b.id())[0];
        assert_eq!(reverse.rel, Relation::DeployedBy);
    }

    #[test]
    fn materialized_reverse_preserves_provenance() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Probes, Provenance::JustClassify);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        let reverse = &graph.edges_from(&b.id())[0];
        assert_eq!(reverse.provenance, Provenance::JustClassify);
    }

    #[test]
    fn merge_doubles_the_edge_count_for_a_single_forward_edge() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Tests, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        let total = graph.edges_from(&a.id()).len() + graph.edges_from(&b.id()).len();
        assert_eq!(total, 2, "one forward edge must yield exactly 2 stored directed entries");
    }

    #[test]
    fn a_self_loop_edge_materializes_two_distinct_entries() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let edge = simple_edge(a.id(), a.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.edges_from(&a.id()).len(), 2, "forward + reverse of a self-loop are distinct edges (different rel)");
    }

    // ======================================================================
    // attesting_edges
    // ======================================================================

    #[test]
    fn attesting_edges_returns_only_attestation_relations() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let attests = simple_edge(a.id(), b.id(), Relation::Attests, Provenance::ReceiptChain);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![attests], vec![], &as_of)], as_of).expect("build");
        let result = graph.attesting_edges(&b.id());
        assert_eq!(result.len(), 1);
        assert!(result[0].rel.is_attestation());
    }

    #[test]
    fn attesting_edges_excludes_non_attestation_relations() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let documents = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![documents], vec![], &as_of)], as_of).expect("build");
        assert!(graph.attesting_edges(&b.id()).is_empty());
    }

    #[test]
    fn attesting_edges_filters_a_mixed_set_correctly() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let documents = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let verifies = simple_edge(a.id(), b.id(), Relation::Verifies, Provenance::ReceiptChain);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![documents, verifies], vec![], &as_of)], as_of).expect("build");
        let result = graph.attesting_edges(&b.id());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].rel, Relation::Verifies);
    }

    #[test]
    fn attesting_edges_is_empty_when_no_attestation_edges_exist() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let governs = simple_edge(a.id(), b.id(), Relation::Governs, Provenance::RunbookFsm);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![governs], vec![], &as_of)], as_of).expect("build");
        assert!(graph.attesting_edges(&a.id()).is_empty());
        assert!(graph.attesting_edges(&b.id()).is_empty());
    }

    #[test]
    fn attesting_edges_sees_the_reverse_attestation_edge_at_the_other_endpoint() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let attests = simple_edge(a.id(), b.id(), Relation::Attests, Provenance::ReceiptChain);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![attests], vec![], &as_of)], as_of).expect("build");
        // b is attested (to == b matches the forward Attests edge).
        assert_eq!(graph.attesting_edges(&b.id()).len(), 1);
        // a is also attestation-visible via the materialized AttestedBy
        // reverse (to == a).
        let via_a = graph.attesting_edges(&a.id());
        assert_eq!(via_a.len(), 1);
        assert_eq!(via_a[0].rel, Relation::AttestedBy);
    }

    #[test]
    fn attesting_edges_excludes_a_hand_constructed_selfmap_attestation_edge() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("solo", &as_of);
        // Bypasses `Edge::new`'s D-SELF refusal by constructing the
        // struct literal directly (every field is `pub`) — proves
        // `attesting_edges` enforces the SelfMap exclusion itself, in
        // depth, rather than relying solely on the constructor.
        let smuggled = Edge {
            from: a.id(),
            to: a.id(),
            rel: Relation::Attests,
            reverse: Relation::AttestedBy,
            provenance: Provenance::SelfMap,
        };
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone()], vec![smuggled], vec![], &as_of)], as_of).expect("build");
        assert!(graph.attesting_edges(&a.id()).is_empty(), "a SelfMap edge must never surface as an attestation");
    }

    #[test]
    fn attesting_edges_includes_multiple_attestation_sources() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let c = simple_anchor("c", &as_of);
        let attest1 = simple_edge(a.id(), c.id(), Relation::Attests, Provenance::ReceiptChain);
        let attest2 = simple_edge(b.id(), c.id(), Relation::Tests, Provenance::CodeStructural);
        let graph = FederatedGraph::build(
            vec![extraction_of(vec![a.clone(), b.clone(), c.clone()], vec![attest1, attest2], vec![], &as_of)],
            as_of,
        )
        .expect("build");
        assert_eq!(graph.attesting_edges(&c.id()).len(), 2);
    }

    // ======================================================================
    // self_anchor_id
    // ======================================================================

    #[test]
    fn self_anchor_id_is_deterministic_across_repeated_calls() {
        let graph = FederatedGraph::build(vec![], commit("abcd1234")).expect("empty build");
        assert_eq!(graph.self_anchor_id(), graph.self_anchor_id());
    }

    #[test]
    fn self_anchor_id_is_stable_across_separate_graph_instances() {
        let g1 = FederatedGraph::build(vec![], commit("abcd1234")).expect("build 1");
        let g2 = FederatedGraph::build(vec![], commit("ffffffff")).expect("build 2 (different as_of)");
        assert_eq!(g1.self_anchor_id(), g2.self_anchor_id(), "self_anchor_id must not depend on graph content or as_of");
    }

    #[test]
    fn self_anchor_id_is_distinct_from_an_arbitrary_code_anchor() {
        let as_of = commit("abcd1234");
        let arbitrary = simple_anchor("admit", &as_of);
        let graph = FederatedGraph::build(vec![], as_of).expect("empty build");
        assert_ne!(graph.self_anchor_id(), arbitrary.id());
    }

    // ======================================================================
    // degree_excluding_self
    // ======================================================================

    #[test]
    fn degree_excluding_self_counts_non_self_edges() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let edges = vec![
            simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm),
        ];
        let graph = FederatedGraph::build(vec![extraction_of(vec![hub.clone(), n1, n2], edges, vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&hub.id()), 2);
    }

    #[test]
    fn degree_excluding_self_counts_a_neighbor_relation_regardless_of_authored_direction() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let n3 = simple_anchor("n3", &as_of);
        let edges = vec![
            simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm),
            // authored with hub as the TARGET; the materialized reverse
            // still gives hub a from == hub entry.
            simple_edge(n3.id(), hub.id(), Relation::Probes, Provenance::JustClassify),
        ];
        let graph = FederatedGraph::build(vec![extraction_of(vec![hub.clone(), n1, n2, n3], edges, vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&hub.id()), 3);
    }

    #[test]
    fn degree_excluding_self_excludes_selfmap_edges() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let edges = vec![
            simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(hub.id(), n2.id(), Relation::Documents, Provenance::SelfMap),
        ];
        let graph = FederatedGraph::build(vec![extraction_of(vec![hub.clone(), n1, n2], edges, vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&hub.id()), 1, "the SelfMap edge must not count toward D(n)");
    }

    #[test]
    fn degree_excluding_self_is_zero_for_an_isolated_anchor() {
        let as_of = commit("abcd1234");
        let isolated = simple_anchor("isolated", &as_of);
        let graph = FederatedGraph::build(vec![extraction_of(vec![isolated.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&isolated.id()), 0);
    }

    #[test]
    fn degree_excluding_self_counts_a_self_loop_as_two() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let edge = simple_edge(a.id(), a.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&a.id()), 2);
    }

    #[test]
    fn degree_excluding_self_is_unaffected_by_edges_touching_other_anchors() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let n3 = simple_anchor("n3", &as_of);
        let edges = vec![
            simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(n2.id(), n3.id(), Relation::Governs, Provenance::RunbookFsm),
        ];
        let graph = FederatedGraph::build(vec![extraction_of(vec![hub.clone(), n1, n2, n3], edges, vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&hub.id()), 1);
    }

    // ======================================================================
    // as_of
    // ======================================================================

    #[test]
    fn as_of_reflects_the_build_parameter_not_any_anchor_field() {
        let build_commit = commit("11111111");
        let anchor_commit = commit("22222222");
        let anchor = simple_anchor("a", &anchor_commit);
        let graph = FederatedGraph::build(vec![extraction_of(vec![anchor], vec![], vec![], &anchor_commit)], build_commit.clone()).expect("build");
        assert_eq!(graph.as_of(), &build_commit);
    }

    // ======================================================================
    // Canonical ordering / determinism
    // ======================================================================

    #[test]
    fn edges_from_ordering_is_stable_regardless_of_merge_order() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let n3 = simple_anchor("n3", &as_of);
        let e1 = simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm);
        let e3 = simple_edge(hub.id(), n3.id(), Relation::Probes, Provenance::JustClassify);

        let mut forward = FederatedGraph::build(vec![], as_of.clone()).expect("build 1");
        forward
            .merge(extraction_of(vec![hub.clone(), n1.clone(), n2.clone(), n3.clone()], vec![e1.clone(), e2.clone(), e3.clone()], vec![], &as_of))
            .expect("merge forward order");

        let mut reordered = FederatedGraph::build(vec![], as_of.clone()).expect("build 2");
        reordered
            .merge(extraction_of(vec![hub.clone(), n1, n2, n3], vec![e3, e1, e2], vec![], &as_of))
            .expect("merge reordered");

        assert_eq!(forward.edges_from(&hub.id()), reordered.edges_from(&hub.id()));
    }

    #[test]
    fn inferred_from_ordering_is_stable_regardless_of_merge_order() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let c1 = CensusEdge::new(a.id(), n1.id(), "calls".to_string(), 0.1);
        let c2 = CensusEdge::new(a.id(), n2.id(), "imports".to_string(), 0.2);

        let mut forward = FederatedGraph::build(vec![], as_of.clone()).expect("build 1");
        forward
            .merge(extraction_of(vec![a.clone(), n1.clone(), n2.clone()], vec![], vec![c1.clone(), c2.clone()], &as_of))
            .expect("merge forward order");

        let mut reordered = FederatedGraph::build(vec![], as_of.clone()).expect("build 2");
        reordered.merge(extraction_of(vec![a.clone(), n1, n2], vec![], vec![c2, c1], &as_of)).expect("merge reordered");

        assert_eq!(forward.inferred_from(&a.id()), reordered.inferred_from(&a.id()));
    }

    // ======================================================================
    // Clone / Debug
    // ======================================================================

    #[test]
    fn clone_produces_an_independent_graph_snapshot() {
        let as_of = commit("abcd1234");
        let base = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let mut cloned = base.clone();
        let new_anchor = simple_anchor("new", &as_of);
        cloned.merge(extraction_of(vec![new_anchor.clone()], vec![], vec![], &as_of)).expect("merge into clone");
        assert!(base.anchor(&new_anchor.id()).is_none(), "mutating the clone must not affect the original");
        assert!(cloned.anchor(&new_anchor.id()).is_some());
    }

    #[test]
    fn debug_format_of_a_federated_graph_is_nonempty() {
        let graph = FederatedGraph::build(vec![], commit("abcd1234")).expect("empty build");
        assert!(!format!("{graph:?}").is_empty());
    }

    // ======================================================================
    // Internal sort/rank helpers (exercised directly for determinism)
    // ======================================================================

    #[test]
    fn provenance_rank_is_pairwise_distinct_across_all_six_variants() {
        let ranks = [
            provenance_rank(Provenance::CodeStructural),
            provenance_rank(Provenance::JustClassify),
            provenance_rank(Provenance::RunbookFsm),
            provenance_rank(Provenance::ReceiptChain),
            provenance_rank(Provenance::GraphCensus),
            provenance_rank(Provenance::SelfMap),
        ];
        let unique: std::collections::BTreeSet<u8> = ranks.iter().copied().collect();
        assert_eq!(unique.len(), 6);
    }

    #[test]
    fn cmp_edges_orders_by_from_first() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let z = simple_anchor("z", &as_of);
        let edge_from_a = simple_edge(a.id(), z.id(), Relation::Documents, Provenance::CodeStructural);
        let edge_from_z = simple_edge(z.id(), a.id(), Relation::Documents, Provenance::CodeStructural);
        let ordering = cmp_edges(&edge_from_a, &edge_from_z);
        assert_eq!(ordering, a.id().cmp(&z.id()));
    }

    #[test]
    fn cmp_edges_is_reflexively_equal_for_the_same_edge() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        assert_eq!(cmp_edges(&edge, &edge), Ordering::Equal);
    }

    #[test]
    fn cmp_census_edges_orders_by_raw_relation_when_endpoints_match() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let calls = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let imports = CensusEdge::new(a.id(), b.id(), "imports".to_string(), 0.5);
        assert_eq!(cmp_census_edges(&calls, &imports), "calls".cmp("imports"));
    }

    #[test]
    fn cmp_census_edges_never_panics_on_nan_weight() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let nan_edge = CensusEdge::new(a.id(), b.id(), "calls".to_string(), f64::NAN);
        let ordinary = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 1.0);
        // Must simply not panic; total_cmp gives NaN a defined (if
        // unusual) place in the order.
        let _ = cmp_census_edges(&nan_edge, &ordinary);
    }

    #[test]
    fn cmp_edges_is_reflexively_equal_for_two_structurally_identical_edges() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let e1 = simple_edge(a.id(), b.id(), Relation::Verifies, Provenance::ReceiptChain);
        let e2 = simple_edge(a.id(), b.id(), Relation::Verifies, Provenance::ReceiptChain);
        assert_eq!(cmp_edges(&e1, &e2), Ordering::Equal);
    }

    // ======================================================================
    // Cross-cutting: a small multi-surface scenario mirroring real usage.
    // ======================================================================

    #[test]
    fn a_multi_surface_merge_scenario_is_internally_consistent() {
        let as_of = commit("abcd1234");
        let code_fn = make_anchor("crates/ll-memory/src/store.rs", "admit", AnchorKind::Fn, "admit-body", &as_of, Provenance::CodeStructural);
        let receipt_head =
            make_anchor("gates/receipts/gate-ll-6", "gate-ll-6", AnchorKind::ReceiptChainHead { gate: "gate-ll-6".to_string() }, "head-hash", &as_of, Provenance::ReceiptChain);
        let attests = simple_edge(receipt_head.id(), code_fn.id(), Relation::Attests, Provenance::ReceiptChain);
        let census_a = simple_anchor("census-a", &as_of);
        let census_b = simple_anchor("census-b", &as_of);
        let inferred_edge = CensusEdge::new(census_a.id(), census_b.id(), "calls".to_string(), 0.75);

        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph
            .merge(extraction_of(vec![code_fn.clone(), receipt_head.clone()], vec![attests], vec![], &as_of))
            .expect("code + receipt merge");
        graph.merge(extraction_of(vec![census_a.clone(), census_b], vec![], vec![inferred_edge], &as_of)).expect("census merge");

        assert_eq!(graph.anchors().count(), 4);
        assert_eq!(graph.attesting_edges(&code_fn.id()).len(), 1);
        assert!(graph.attesting_edges(&census_a.id()).is_empty(), "census-derived anchors must carry no attestation");
        assert_eq!(graph.inferred_from(&census_a.id()).len(), 1);
        assert!(graph.edges_from(&census_a.id()).is_empty(), "an Inferred edge must never appear in the Exact edges collection");
    }

    // ======================================================================
    // EdgeKey (L4#1 closure — canonical dedupe key over Edge).
    // ======================================================================

    #[test]
    fn edge_key_of_two_structurally_identical_edges_is_equal() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-a", &as_of);
        let b = simple_anchor("ek-b", &as_of);
        let e1 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        assert_eq!(EdgeKey::of(&e1), EdgeKey::of(&e2));
    }

    #[test]
    fn edge_key_differs_when_from_differs() {
        let as_of = commit("abcd1234");
        let a1 = simple_anchor("ek-from-1", &as_of);
        let a2 = simple_anchor("ek-from-2", &as_of);
        let b = simple_anchor("ek-from-shared-to", &as_of);
        let e1 = simple_edge(a1.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(a2.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        assert_ne!(EdgeKey::of(&e1), EdgeKey::of(&e2));
    }

    #[test]
    fn edge_key_differs_when_to_differs() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-to-shared-from", &as_of);
        let b1 = simple_anchor("ek-to-1", &as_of);
        let b2 = simple_anchor("ek-to-2", &as_of);
        let e1 = simple_edge(a.id(), b1.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(a.id(), b2.id(), Relation::Documents, Provenance::CodeStructural);
        assert_ne!(EdgeKey::of(&e1), EdgeKey::of(&e2));
    }

    #[test]
    fn edge_key_differs_when_relation_differs() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-rel-a", &as_of);
        let b = simple_anchor("ek-rel-b", &as_of);
        let e1 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(a.id(), b.id(), Relation::Implements, Provenance::CodeStructural);
        assert_ne!(EdgeKey::of(&e1), EdgeKey::of(&e2));
    }

    #[test]
    fn edge_key_differs_when_provenance_differs() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-prov-a", &as_of);
        let b = simple_anchor("ek-prov-b", &as_of);
        let e1 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::JustClassify);
        assert_ne!(EdgeKey::of(&e1), EdgeKey::of(&e2));
    }

    #[test]
    fn edge_key_differs_between_a_forward_edge_and_its_materialized_reverse() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-mr-a", &as_of);
        let b = simple_anchor("ek-mr-b", &as_of);
        let forward = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let reverse = forward.materialized_reverse();
        assert_ne!(EdgeKey::of(&forward), EdgeKey::of(&reverse), "a forward edge and its reverse must key distinctly");
    }

    #[test]
    fn edge_key_is_ord_and_can_be_stored_in_a_btreeset() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-set-a", &as_of);
        let b = simple_anchor("ek-set-b", &as_of);
        let e1 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let mut set: BTreeSet<EdgeKey> = BTreeSet::new();
        assert!(set.insert(EdgeKey::of(&e1)), "first insert must report newly-inserted");
        assert!(!set.insert(EdgeKey::of(&e2)), "an equal key must report already-present");
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn edge_key_debug_format_is_nonempty() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ek-dbg-a", &as_of);
        let b = simple_anchor("ek-dbg-b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        assert!(!format!("{:?}", EdgeKey::of(&edge)).is_empty());
    }

    // ======================================================================
    // InferredKey (L4#1 closure — canonical dedupe key over CensusEdge).
    // ======================================================================

    #[test]
    fn inferred_key_of_two_structurally_identical_census_edges_is_equal() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-a", &as_of);
        let b = simple_anchor("ik-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let c2 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        assert_eq!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_differs_when_from_differs() {
        let as_of = commit("abcd1234");
        let a1 = simple_anchor("ik-from-1", &as_of);
        let a2 = simple_anchor("ik-from-2", &as_of);
        let b = simple_anchor("ik-from-shared-to", &as_of);
        let c1 = CensusEdge::new(a1.id(), b.id(), "calls".to_string(), 0.5);
        let c2 = CensusEdge::new(a2.id(), b.id(), "calls".to_string(), 0.5);
        assert_ne!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_differs_when_to_differs() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-to-shared-from", &as_of);
        let b1 = simple_anchor("ik-to-1", &as_of);
        let b2 = simple_anchor("ik-to-2", &as_of);
        let c1 = CensusEdge::new(a.id(), b1.id(), "calls".to_string(), 0.5);
        let c2 = CensusEdge::new(a.id(), b2.id(), "calls".to_string(), 0.5);
        assert_ne!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_differs_when_raw_relation_differs() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-rel-a", &as_of);
        let b = simple_anchor("ik-rel-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let c2 = CensusEdge::new(a.id(), b.id(), "imports".to_string(), 0.5);
        assert_ne!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_differs_when_weight_differs() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-w-a", &as_of);
        let b = simple_anchor("ik-w-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let c2 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.6);
        assert_ne!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_two_nan_weights_produce_the_same_bit_pattern_key() {
        // `f64::NAN` has a single canonical bit pattern in Rust, so two
        // independently-constructed NaN weights key identically -- the
        // documented consequence of using `to_bits()` for a total order
        // (state/ultramap/sho-p0-lens4-dos.md finding 1) rather than raw
        // `==`, under which NaN != NaN and this test would instead assert
        // inequality.
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-nan-a", &as_of);
        let b = simple_anchor("ik-nan-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), f64::NAN);
        let c2 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), f64::NAN);
        assert_eq!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_distinguishes_positive_and_negative_zero() {
        // `0.0_f64.to_bits() != (-0.0_f64).to_bits()` even though
        // `0.0 == -0.0` under `==` -- an intentional, documented consequence
        // of the bits-based key (see this module's own doc comment).
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-zero-a", &as_of);
        let b = simple_anchor("ik-zero-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.0);
        let c2 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), -0.0);
        assert_ne!(InferredKey::of(&c1), InferredKey::of(&c2));
    }

    #[test]
    fn inferred_key_never_panics_ordering_extreme_weights() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-extreme-a", &as_of);
        let b = simple_anchor("ik-extreme-b", &as_of);
        let mut set: BTreeSet<InferredKey> = BTreeSet::new();
        for w in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MIN, f64::MAX, 0.0, -0.0] {
            let c = CensusEdge::new(a.id(), b.id(), "calls".to_string(), w);
            set.insert(InferredKey::of(&c));
        }
        // No panic reaching here is the assertion; also sanity-check the
        // set actually grew (every listed bit pattern above is distinct).
        assert_eq!(set.len(), 7);
    }

    #[test]
    fn inferred_key_is_ord_and_can_be_stored_in_a_btreeset() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-set-a", &as_of);
        let b = simple_anchor("ik-set-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let c2 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let mut set: BTreeSet<InferredKey> = BTreeSet::new();
        assert!(set.insert(InferredKey::of(&c1)));
        assert!(!set.insert(InferredKey::of(&c2)));
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn inferred_key_debug_format_is_nonempty() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("ik-dbg-a", &as_of);
        let b = simple_anchor("ik-dbg-b", &as_of);
        let c = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        assert!(!format!("{:?}", InferredKey::of(&c)).is_empty());
    }

    // ======================================================================
    // Quadratic-avoidance (L4#1 closure): a large synthetic census must not
    // exhibit O(E^2) blowup, and must dedupe correctly at scale.
    // ======================================================================

    #[test]
    fn merge_inferred_dedupe_completes_quickly_for_a_large_distinct_census() {
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..40).map(|i| simple_anchor(&format!("perf-node-{i}"), &as_of)).collect();
        let ids: Vec<AnchorId> = anchors.iter().map(Anchor::id).collect();
        // 30,000 distinct CensusEdges (distinct `raw_relation` per entry
        // guarantees every one is a genuinely new InferredKey) -- the OLD
        // O(E^2) `Vec::contains` scan's worst case.
        let inferred: Vec<CensusEdge> = (0..30_000usize)
            .map(|i| CensusEdge::new(ids[i % ids.len()], ids[(i + 1) % ids.len()], format!("calls-{i}"), 0.5))
            .collect();
        let extraction = extraction_of(anchors, vec![], inferred, &as_of);
        let start = Instant::now();
        let graph = FederatedGraph::build(vec![extraction], as_of).expect("build must succeed");
        let elapsed = start.elapsed();
        assert_eq!(graph.inferred.len(), 30_000, "every distinct census edge must be retained exactly once");
        assert!(
            elapsed < Duration::from_secs(5),
            "merging 30,000 distinct census edges must complete in well under 5s if dedupe is not quadratic (took {elapsed:?})"
        );
    }

    #[test]
    fn merge_inferred_dedupe_collapses_repeated_identical_census_edges_efficiently() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("dup-perf-a", &as_of);
        let b = simple_anchor("dup-perf-b", &as_of);
        // The SAME logical census edge, repeated 20,000 times.
        let inferred: Vec<CensusEdge> = (0..20_000).map(|_| CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5)).collect();
        let extraction = extraction_of(vec![a.clone(), b.clone()], vec![], inferred, &as_of);
        let start = Instant::now();
        let graph = FederatedGraph::build(vec![extraction], as_of).expect("build must succeed");
        let elapsed = start.elapsed();
        assert_eq!(graph.inferred.len(), 1, "20,000 identical census edges must collapse to exactly one stored entry");
        assert!(elapsed < Duration::from_secs(5), "deduping 20,000 identical census edges took {elapsed:?}, too slow");
    }

    #[test]
    fn merge_inferred_dedupe_is_correct_across_two_separate_merge_calls() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("two-merge-a", &as_of);
        let b = simple_anchor("two-merge-b", &as_of);
        let c1 = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.5);
        let c2 = c1.clone();
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph.merge(extraction_of(vec![a.clone(), b.clone()], vec![], vec![c1], &as_of)).expect("first merge");
        graph.merge(extraction_of(vec![], vec![], vec![c2], &as_of)).expect("second, identical merge");
        assert_eq!(graph.inferred.len(), 1, "dedupe must persist across separate merge() calls, not just within one batch");
    }

    // ======================================================================
    // L2#4 merge-half: GraphCensus + attestation refused at merge, even
    // for a hand-constructed Edge that bypasses Edge::new.
    // ======================================================================

    #[test]
    fn merge_rejects_a_hand_constructed_graphcensus_attests_edge() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("gc-merge-attests-a", &as_of);
        let b = simple_anchor("gc-merge-attests-b", &as_of);
        let smuggled = Edge {
            from: a.id(),
            to: b.id(),
            rel: Relation::Attests,
            reverse: Relation::AttestedBy,
            provenance: Provenance::GraphCensus,
        };
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let result = graph.merge(extraction_of(vec![a, b], vec![smuggled], vec![], &as_of));
        assert!(
            matches!(result, Err(UltramapError::InferredAttestation { .. })),
            "merge must independently refuse a hand-constructed GraphCensus+Attests edge, not merely rely on Edge::new"
        );
    }

    #[test]
    fn merge_rejects_a_hand_constructed_graphcensus_receipts_edge() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("gc-merge-receipts-a", &as_of);
        let b = simple_anchor("gc-merge-receipts-b", &as_of);
        let smuggled = Edge {
            from: a.id(),
            to: b.id(),
            rel: Relation::Receipts,
            reverse: Relation::ReceiptedBy,
            provenance: Provenance::GraphCensus,
        };
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let result = graph.merge(extraction_of(vec![a, b], vec![smuggled], vec![], &as_of));
        assert!(matches!(result, Err(UltramapError::InferredAttestation { .. })));
    }

    #[test]
    fn merge_rejects_a_hand_constructed_graphcensus_edge_for_every_attestation_relation() {
        for rel in Relation::all().into_iter().filter(|r| r.is_attestation()) {
            let as_of = commit("abcd1234");
            let a = simple_anchor("gc-loop-from", &as_of);
            let b = simple_anchor("gc-loop-to", &as_of);
            let smuggled = Edge {
                from: a.id(),
                to: b.id(),
                rel,
                reverse: rel.reverse(),
                provenance: Provenance::GraphCensus,
            };
            let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
            let result = graph.merge(extraction_of(vec![a, b], vec![smuggled], vec![], &as_of));
            assert!(result.is_err(), "GraphCensus + {rel:?} must be refused at merge");
            assert!(matches!(result.unwrap_err(), UltramapError::InferredAttestation { .. }));
        }
    }

    #[test]
    fn merge_rejected_graphcensus_error_carries_the_relation_wire_label() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("gc-wire-a", &as_of);
        let b = simple_anchor("gc-wire-b", &as_of);
        let smuggled = Edge {
            from: a.id(),
            to: b.id(),
            rel: Relation::Verifies,
            reverse: Relation::VerifiedBy,
            provenance: Provenance::GraphCensus,
        };
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let err = graph.merge(extraction_of(vec![a, b], vec![smuggled], vec![], &as_of)).expect_err("must be refused");
        assert_eq!(err, UltramapError::InferredAttestation { relation: "verifies".to_string() });
    }

    #[test]
    fn merge_still_accepts_a_graphcensus_edge_using_a_non_attestation_relation() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("gc-ok-a", &as_of);
        let b = simple_anchor("gc-ok-b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::GraphCensus);
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let result = graph.merge(extraction_of(vec![a, b], vec![edge], vec![], &as_of));
        assert!(result.is_ok(), "GraphCensus + a non-attestation relation must still merge successfully");
    }

    #[test]
    fn merge_still_accepts_a_selfmap_attests_edge_hand_constructed_bypassing_edge_new() {
        // Regression: the NEW GraphCensus merge-time check must not
        // accidentally over-restrict the PRE-EXISTING SelfMap smuggling
        // path this module's tests already rely on (see
        // `attesting_edges_excludes_a_hand_constructed_selfmap_attestation_edge`
        // below) -- only GraphCensus is refused at merge time.
        let as_of = commit("abcd1234");
        let a = simple_anchor("selfmap-merge-ok", &as_of);
        let smuggled = Edge {
            from: a.id(),
            to: a.id(),
            rel: Relation::Attests,
            reverse: Relation::AttestedBy,
            provenance: Provenance::SelfMap,
        };
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let result = graph.merge(extraction_of(vec![a], vec![smuggled], vec![], &as_of));
        assert!(result.is_ok(), "merge must not refuse a hand-constructed SelfMap+Attests edge (only GraphCensus is checked at merge time)");
    }

    // ======================================================================
    // attesting_edges must exclude GraphCensus provenance too (not just
    // SelfMap) -- proven independently of merge-time validation by planting
    // a smuggled edge directly into internal storage.
    // ======================================================================

    #[test]
    fn attesting_edges_excludes_a_graphcensus_provenance_edge_planted_directly_in_storage() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("gcplant-a", &as_of);
        let b = simple_anchor("gcplant-b", &as_of);
        let mut graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        // Plant a GraphCensus+Attests edge directly into internal storage,
        // bypassing merge_edge's defensive refusal entirely -- proving
        // attesting_edges enforces the exclusion independently, exactly as
        // it already does for SelfMap.
        let smuggled = Edge {
            from: a.id(),
            to: b.id(),
            rel: Relation::Attests,
            reverse: Relation::AttestedBy,
            provenance: Provenance::GraphCensus,
        };
        graph.edges.push(smuggled);
        graph.rebuild_adjacency_indices();
        assert!(
            graph.attesting_edges(&b.id()).is_empty(),
            "attesting_edges must exclude a GraphCensus-provenance edge even if merge-time validation is somehow bypassed"
        );
    }

    #[test]
    fn attesting_edges_still_includes_a_legitimate_non_census_attestation_edge_alongside_a_planted_one() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("gcplant-mix-a", &as_of);
        let b = simple_anchor("gcplant-mix-b", &as_of);
        let c = simple_anchor("gcplant-mix-c", &as_of);
        let legitimate = simple_edge(c.id(), b.id(), Relation::Verifies, Provenance::ReceiptChain);
        let mut graph =
            FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone(), c.clone()], vec![legitimate], vec![], &as_of)], as_of).expect("build");
        let smuggled = Edge {
            from: a.id(),
            to: b.id(),
            rel: Relation::Attests,
            reverse: Relation::AttestedBy,
            provenance: Provenance::GraphCensus,
        };
        graph.edges.push(smuggled);
        graph.rebuild_adjacency_indices();
        let result = graph.attesting_edges(&b.id());
        assert_eq!(result.len(), 1, "the planted GraphCensus edge must be excluded while the legitimate ReceiptChain edge remains");
        assert_eq!(result[0].provenance, Provenance::ReceiptChain);
    }

    // ======================================================================
    // Ceiling arithmetic (finding 1's DoS closure): ceiling_check tested
    // directly against the real production constants at their exact
    // boundaries, without constructing anywhere near that many real
    // anchors/edges/census links.
    // ======================================================================

    #[test]
    fn ceiling_check_ok_when_well_under_the_maximum() {
        assert!(ceiling_check(10, 5, 1_000_000, "anchor").is_ok());
    }

    #[test]
    fn ceiling_check_ok_exactly_at_the_maximum() {
        assert!(ceiling_check(MAX_ANCHORS - 1, 1, MAX_ANCHORS, "anchor").is_ok(), "exactly at the ceiling must not be refused, only exceeding it");
    }

    #[test]
    fn ceiling_check_refuses_one_past_the_maximum() {
        let result = ceiling_check(MAX_ANCHORS, 1, MAX_ANCHORS, "anchor");
        assert!(result.is_err(), "one past the ceiling must be refused");
    }

    #[test]
    fn ceiling_check_refuses_using_the_real_max_edges_constant() {
        assert!(ceiling_check(MAX_EDGES, 1, MAX_EDGES, "edge").is_err());
        assert!(ceiling_check(MAX_EDGES - 1, 1, MAX_EDGES, "edge").is_ok());
    }

    #[test]
    fn ceiling_check_refuses_using_the_real_max_inferred_constant() {
        assert!(ceiling_check(MAX_INFERRED, 1, MAX_INFERRED, "inferred").is_err());
        assert!(ceiling_check(MAX_INFERRED - 1, 1, MAX_INFERRED, "inferred").is_ok());
    }

    #[test]
    fn ceiling_check_zero_current_zero_incoming_is_always_ok() {
        assert!(ceiling_check(0, 0, 0, "anchor").is_ok(), "0 + 0 does not exceed a 0 ceiling");
    }

    #[test]
    fn ceiling_check_saturating_add_never_panics_at_usize_max() {
        // Both `current` and `incoming` at `usize::MAX` must not overflow-
        // panic in a debug build -- `saturating_add` is load-bearing here.
        let result = ceiling_check(usize::MAX, usize::MAX, MAX_ANCHORS, "anchor");
        assert!(result.is_err(), "an overflowing projected count must still be refused, never panic or silently wrap");
    }

    #[test]
    fn ceiling_check_error_message_names_the_kind_and_counts() {
        let err = ceiling_check(1_000_000, 1, 1_000_000, "widget").expect_err("refused");
        let text = err.to_string();
        assert!(text.contains("widget"), "the kind must appear in the message: {text}");
        assert!(text.contains("1000001"), "the projected count must appear in the message: {text}");
        assert!(text.contains("1000000"), "the ceiling must appear in the message: {text}");
    }

    #[test]
    fn ceiling_check_error_messages_differ_across_kinds() {
        let anchor_err = ceiling_check(10, 10, 5, "anchor").expect_err("refused");
        let edge_err = ceiling_check(10, 10, 5, "edge").expect_err("refused");
        assert_ne!(anchor_err.to_string(), edge_err.to_string());
    }

    #[test]
    fn ceiling_error_reports_as_the_parse_tag() {
        let err = ceiling_error("anchor", 5, 1);
        assert_eq!(err.tag(), "parse", "the ceiling refusal reuses UltramapError::Parse, the closest-fitting existing variant");
    }

    // ======================================================================
    // check_ceiling / merge wiring: proves the method reads the correct
    // fields (self vs extraction, and the edge doubling) and that a
    // refused merge never partially mutates the graph.
    // ======================================================================

    #[test]
    fn check_ceiling_is_ok_for_an_ordinary_small_extraction() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("small-ceiling-a", &as_of);
        let b = simple_anchor("small-ceiling-b", &as_of);
        let graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let extraction = extraction_of(vec![a, b], vec![], vec![], &as_of);
        assert!(graph.check_ceiling(&extraction).is_ok());
    }

    #[test]
    fn merge_succeeds_for_an_extraction_sized_like_the_real_current_corpus() {
        // A sanity check at a scale resembling the real corpus
        // (docs/graph/graph.json ~10,635 nodes / ~11,604 links as of this
        // writing) -- proves the ceilings do not false-positive-reject a
        // realistic, non-adversarial extraction.
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..500).map(|i| simple_anchor(&format!("corpus-scale-{i}"), &as_of)).collect();
        let ids: Vec<AnchorId> = anchors.iter().map(Anchor::id).collect();
        let inferred: Vec<CensusEdge> =
            (0..600usize).map(|i| CensusEdge::new(ids[i % ids.len()], ids[(i + 7) % ids.len()], format!("calls-{i}"), 0.5)).collect();
        let extraction = extraction_of(anchors, vec![], inferred, &as_of);
        let graph = FederatedGraph::build(vec![extraction], as_of).expect("a realistic-scale extraction must not be refused by the ceilings");
        assert_eq!(graph.anchors().count(), 500);
    }

    #[test]
    fn merge_refuses_when_the_edge_ceiling_would_be_exceeded_at_real_scale() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("edge-ceiling-a", &as_of);
        let b = simple_anchor("edge-ceiling-b", &as_of);
        let one_edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        // MAX_EDGES + 1 total: 500_001 forward edges each double via their
        // materialized reverse, so check_ceiling projects 1_000_002 -- one
        // past MAX_EDGES (1_000_000).
        let edges: Vec<Edge> = std::iter::repeat_n(one_edge, 500_001).collect();
        let extraction = extraction_of(vec![a, b], edges, vec![], &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of).expect("empty build");
        let anchors_before = graph.anchors().count();
        let result = graph.merge(extraction);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "an oversized edge batch must be refused, not absorbed");
        assert_eq!(graph.anchors().count(), anchors_before, "a refused merge must not partially mutate the graph's anchors");
        assert_eq!(graph.edges.len(), 0, "a refused merge must leave the edge store completely untouched");
    }

    #[test]
    fn merge_accepts_exactly_at_the_edge_ceiling_boundary() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("edge-boundary-a", &as_of);
        let b = simple_anchor("edge-boundary-b", &as_of);
        let one_edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        // Exactly MAX_EDGES (500_000 forward * 2 = 1_000_000) -- at the
        // boundary, NOT exceeding it (check is strictly `>`).
        let edges: Vec<Edge> = std::iter::repeat_n(one_edge, 500_000).collect();
        let extraction = extraction_of(vec![a.clone(), b.clone()], edges, vec![], &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of).expect("empty build");
        let result = graph.merge(extraction);
        assert!(result.is_ok(), "exactly at the ceiling boundary (not exceeding it) must be accepted");
        assert_eq!(graph.edges.len(), 2, "500,000 identical edges dedupe to exactly 2 stored entries (forward + reverse)");
    }

    #[test]
    fn merge_refuses_when_the_inferred_ceiling_would_be_exceeded_at_real_scale() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("inferred-ceiling-a", &as_of);
        let b = simple_anchor("inferred-ceiling-b", &as_of);
        let one = CensusEdge::new(a.id(), b.id(), String::new(), 0.0);
        let inferred: Vec<CensusEdge> = std::iter::repeat_n(one, 2_000_001).collect();
        let extraction = extraction_of(vec![a, b], vec![], inferred, &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of).expect("empty build");
        let result = graph.merge(extraction);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "an oversized census batch must be refused, not absorbed");
        assert_eq!(graph.inferred.len(), 0, "a refused merge must leave the inferred store completely untouched");
    }

    // ======================================================================
    // Adjacency indices: edges_from / edges_to / inferred_from / inferred_to
    // stay correct once backed by a rebuilt position index instead of a
    // linear scan (finding 2's closure).
    // ======================================================================

    #[test]
    fn inferred_to_finds_the_target_of_a_census_link() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("it-a", &as_of);
        let b = simple_anchor("it-b", &as_of);
        let census = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.4);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![], vec![census], &as_of)], as_of).expect("build");
        let result = graph.inferred_to(&b.id());
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].from(), a.id());
    }

    #[test]
    fn inferred_to_is_empty_for_an_id_that_is_never_a_target() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("it-empty-a", &as_of);
        let b = simple_anchor("it-empty-b", &as_of);
        let census = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.4);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![], vec![census], &as_of)], as_of).expect("build");
        assert!(graph.inferred_to(&a.id()).is_empty(), "a census edge is one-directional -- its source is never its own target");
    }

    #[test]
    fn inferred_to_and_inferred_from_disagree_for_a_one_directional_census_link() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("it-asym-a", &as_of);
        let b = simple_anchor("it-asym-b", &as_of);
        let census = CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.4);
        let graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![], vec![census], &as_of)], as_of).expect("build");
        assert_eq!(graph.inferred_from(&a.id()).len(), 1, "a is the source");
        assert!(graph.inferred_from(&b.id()).is_empty(), "b is never a source (CensusEdge carries no materialized reverse)");
        assert_eq!(graph.inferred_to(&b.id()).len(), 1, "b is the target");
        assert!(graph.inferred_to(&a.id()).is_empty(), "a is never a target");
    }

    #[test]
    fn inferred_to_aggregates_multiple_sources_pointing_at_the_same_target() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("it-multi-a", &as_of);
        let b = simple_anchor("it-multi-b", &as_of);
        let hub = simple_anchor("it-multi-hub", &as_of);
        let c1 = CensusEdge::new(a.id(), hub.id(), "calls".to_string(), 0.4);
        let c2 = CensusEdge::new(b.id(), hub.id(), "imports".to_string(), 0.2);
        let graph =
            FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone(), hub.clone()], vec![], vec![c1, c2], &as_of)], as_of).expect("build");
        assert_eq!(graph.inferred_to(&hub.id()).len(), 2);
    }

    #[test]
    fn inferred_to_reflects_only_the_current_graph_after_rebuild_across_two_merges() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("it-two-merge-a", &as_of);
        let b = simple_anchor("it-two-merge-b", &as_of);
        let c = simple_anchor("it-two-merge-c", &as_of);
        let mut graph = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        graph
            .merge(extraction_of(vec![a.clone(), b.clone()], vec![], vec![CensusEdge::new(a.id(), b.id(), "calls".to_string(), 0.1)], &as_of))
            .expect("first merge");
        graph
            .merge(extraction_of(vec![c.clone()], vec![], vec![CensusEdge::new(c.id(), b.id(), "imports".to_string(), 0.2)], &as_of))
            .expect("second merge");
        assert_eq!(graph.inferred_to(&b.id()).len(), 2, "the index must reflect BOTH merges, not just the most recent one");
    }

    #[test]
    fn edges_from_and_edges_to_indices_stay_consistent_after_a_larger_fan_out() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("fanout-hub", &as_of);
        let leaves: Vec<Anchor> = (0..25).map(|i| simple_anchor(&format!("fanout-leaf-{i}"), &as_of)).collect();
        let edges: Vec<Edge> = leaves.iter().map(|leaf| simple_edge(hub.id(), leaf.id(), Relation::Governs, Provenance::RunbookFsm)).collect();
        let mut all_anchors = vec![hub.clone()];
        all_anchors.extend(leaves.iter().cloned());
        let graph = FederatedGraph::build(vec![extraction_of(all_anchors, edges, vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.edges_from(&hub.id()).len(), 25, "the hub must see all 25 forward relations");
        for leaf in &leaves {
            assert_eq!(graph.edges_to(&leaf.id()).len(), 1, "each leaf must see exactly the one edge naming it as target");
            assert_eq!(graph.edges_from(&leaf.id()).len(), 1, "each leaf must also see its own materialized reverse");
        }
    }

    #[test]
    fn rebuild_adjacency_indices_reflects_direct_storage_mutation() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("rebuild-a", &as_of);
        let b = simple_anchor("rebuild-b", &as_of);
        let mut graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![], vec![], &as_of)], as_of).expect("build");
        assert!(graph.edges_from(&a.id()).is_empty(), "no edges before the direct mutation");
        let planted = simple_edge(a.id(), b.id(), Relation::Probes, Provenance::JustClassify);
        graph.edges.push(planted);
        graph.rebuild_adjacency_indices();
        assert_eq!(graph.edges_from(&a.id()).len(), 1, "the index must reflect the directly-planted edge once rebuilt");
    }

    #[test]
    fn rebuild_adjacency_indices_clears_stale_entries_from_a_prior_build() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("rebuild-clear-a", &as_of);
        let b = simple_anchor("rebuild-clear-b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let mut graph = FederatedGraph::build(vec![extraction_of(vec![a.clone(), b.clone()], vec![edge], vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.edges_from(&a.id()).len(), 1);
        graph.edges.clear();
        graph.edge_keys.clear();
        graph.rebuild_adjacency_indices();
        assert!(graph.edges_from(&a.id()).is_empty(), "clearing storage then rebuilding must clear the index too, never leave stale positions");
    }

    #[test]
    fn degree_excluding_self_after_index_rewrite_matches_a_manual_from_count() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("degree-idx-hub", &as_of);
        let leaves: Vec<Anchor> = (0..12).map(|i| simple_anchor(&format!("degree-idx-leaf-{i}"), &as_of)).collect();
        let edges: Vec<Edge> = leaves.iter().map(|leaf| simple_edge(hub.id(), leaf.id(), Relation::Documents, Provenance::CodeStructural)).collect();
        let mut all_anchors = vec![hub.clone()];
        all_anchors.extend(leaves.iter().cloned());
        let graph = FederatedGraph::build(vec![extraction_of(all_anchors, edges, vec![], &as_of)], as_of).expect("build");
        let manual = graph.edges_from(&hub.id()).len();
        assert_eq!(graph.degree_excluding_self(&hub.id()), manual, "the index-backed degree must agree with a manual edges_from count");
        assert_eq!(manual, 12);
    }

    #[test]
    fn degree_excluding_self_mixed_provenance_still_excludes_only_selfmap() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("degree-mixed-hub", &as_of);
        let n1 = simple_anchor("degree-mixed-n1", &as_of);
        let n2 = simple_anchor("degree-mixed-n2", &as_of);
        let n3 = simple_anchor("degree-mixed-n3", &as_of);
        let edges = vec![
            simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(hub.id(), n2.id(), Relation::Documents, Provenance::GraphCensus),
            simple_edge(hub.id(), n3.id(), Relation::Documents, Provenance::SelfMap),
        ];
        let graph = FederatedGraph::build(vec![extraction_of(vec![hub.clone(), n1, n2, n3], edges, vec![], &as_of)], as_of).expect("build");
        assert_eq!(graph.degree_excluding_self(&hub.id()), 2, "GraphCensus DOES count toward D(n) -- only SelfMap is excluded");
    }

    #[test]
    fn edges_from_empty_and_edges_to_empty_for_an_id_never_merged_at_all() {
        let as_of = commit("abcd1234");
        let never_merged = simple_anchor("phantom-anchor", &as_of).id();
        let graph = FederatedGraph::build(vec![], as_of).expect("empty build");
        assert!(graph.edges_from(&never_merged).is_empty());
        assert!(graph.edges_to(&never_merged).is_empty());
        assert!(graph.inferred_from(&never_merged).is_empty());
        assert!(graph.inferred_to(&never_merged).is_empty());
    }
}
