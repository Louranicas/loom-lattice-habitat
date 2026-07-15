//! B1 — the `MapFrame` type for `habitat.map.frame.v1`: a `Serialize`-only,
//! **advisory-never-authoritative** PROJECTION frame carrying
//! `{ graph + per-anchor freshness + attestation-SLA + negative-space }`,
//! freshness-stamped, clock-free (`generation` is the committed `HEAD` hex,
//! never a wall-clock read) — `ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B1.
//!
//! # Split from the framework's single `emit.rs` (no-god-module standard)
//!
//! This module is the **type** half of the emit-frame framework: it owns
//! [`MapFrame`], its constructors, and its digest — nothing here calls
//! [`crate::resolve::resolve_symbol`] or stamps a [`crate::resolve::Freshness`]
//! itself. The sink half (`emit.rs`, wave B2/B3) is a later fiber's lease;
//! this module only ever *consumes* already-stamped `(Anchor, Freshness)`
//! pairs a caller supplies, exactly as [`crate::negspace::compute_negative_space`]'s
//! output ([`NegativeSpaceReport`], B0, just landed) is consumed here as the
//! frame's fourth mandated body component, never re-derived.
//!
//! # `Serialize`-only, compiler-enforced (mirrors `Extraction`/`NegativeSpaceReport`)
//!
//! [`MapFrame::body`] carries a `Vec<`[`AnchorFreshness`]`>`, and
//! [`AnchorFreshness::anchor`] is an [`Anchor`] — [`Anchor`] deliberately
//! implements `Serialize` only, never `Deserialize` (see its own "as-built
//! amendment" doc for the forgery this closes: any caller with no
//! relationship to the repository could otherwise hand-build an `Anchor`
//! naming an invented coordinate). `Vec<T>: Deserialize` requires `T:
//! Deserialize`, so neither [`AnchorFreshness`] nor [`MapFrameBody`] nor
//! [`MapFrame`] itself can derive `Deserialize` either — a hard compiler
//! error, not a style choice this module is free to relax, proven directly
//! below rather than merely asserted in prose (see [`MapFrame`]'s own doc
//! comment for the `compile_fail` doctest).
//!
//! # `resolve::freshness_wire_tag` — this module is the first production caller
//!
//! [`crate::resolve::freshness_wire_tag`] and
//! [`crate::resolve::is_undifferentiated_all_clear_wire_tag`] were built and
//! fully tested at RULING R-P0-2/NG-1 time with **no production caller yet**
//! (`resolve.rs`'s own doc: "No production caller lands until the P1 emit-
//! frame does"). [`AnchorFreshness::new`] is that first caller: every
//! [`AnchorFreshness`] this crate ever constructs stamps its
//! [`AnchorFreshness::freshness_tag`] by calling
//! [`crate::resolve::freshness_wire_tag`] — a wildcard-free, exhaustive
//! match over all eight [`Freshness`] variants, so a future ninth variant
//! will not compile here until that match is updated — and defensively
//! asserts (`debug_assert!`) that the tag is never
//! [`crate::resolve::is_undifferentiated_all_clear_wire_tag`]: **no bare
//! `fresh` end-to-end** (r11/r23/NG-1). The two genuine all-clears,
//! [`Freshness::FreshAtHead`] and [`Freshness::FreshInWorkTree`], each carry
//! their source IN the tag and are therefore never undifferentiated.
//!
//! # F2 — the organ-gating surface is the distribution, never a worst-of scalar
//!
//! An earlier design folded every anchor's freshness into one worst-of
//! scalar (`source_mode = worst-of`). A live cross-family adversarial review
//! found this collapses the whole frame to its single worst anchor: any
//! organ gating on that scalar sees a non-green frame almost every time a
//! federation of any real size carries even one stale/in-flight/dangling
//! anchor among thousands of fresh ones — the surface goes **write-only**
//! (the POVM trap: a channel nothing can ever safely consume). [`MapFrameBody`]
//! instead carries [`MapFrameBody::source_mode_distribution`] (a count per
//! wire tag — how many anchors are `FreshAtHead` vs `InFlight` vs `Dangling`
//! vs ...) and [`MapFrameBody::coverage_ratio`] (the fraction of THIS
//! frame's own anchors that are an all-clear tag,
//! [`Freshness::FreshAtHead`]/[`Freshness::FreshInWorkTree`]) as the
//! **organ-gating surface** — an organ reads the distribution/ratio, never a
//! single collapsed value. [`MapFrameBody::worst_observed`] still exists, as
//! a **human-glance summary only**: its own doc comment states, and this
//! module's own test suite proves
//! (`worst_observed_is_a_lossy_summary_the_distribution_still_carries_the_full_breakdown`),
//! that it is non-gating — reading it alone loses information the
//! distribution retains.
//!
//! # `attestation_sla` vs `coverage_ratio` — two distinct ratios, never conflated
//!
//! [`MapFrameBody::attestation_sla`] and [`MapFrameBody::coverage_ratio`]
//! sound similar but measure genuinely different things, and this module's
//! test suite deliberately proves they can diverge
//! (`attestation_sla_and_coverage_ratio_measure_independent_things_and_can_diverge`):
//! `attestation_sla` is derived from [`MapFrameBody::negative_space`] — the
//! fraction of the **whole graph's** [`crate::anchor::Confidence::Exact`]
//! anchors that carry an incoming Exact attesting edge (B0's own
//! "attestation coverage," mirroring `audit.rs`'s report-shape discipline).
//! `coverage_ratio` is derived from [`MapFrameBody::anchors`] — the fraction
//! of **this frame's own** carried anchors whose freshness stamp is an
//! all-clear tag. A frame can carry a fully-attested graph
//! (`attestation_sla == 1.0`) while every one of its OWN carried anchors
//! happens to be stale (`coverage_ratio == 0.0`), or vice versa — neither
//! ratio substitutes for the other.
//!
//! # The reader contract seam: `FrameMeta` — `Deserialize`-able, non-authoritative
//!
//! [`MapFrame`] stays `Serialize`-only by construction (forgery closure,
//! above), so nothing can ever reconstruct an authoritative `MapFrame` from
//! bytes. A future reader (the B3.5 `ll-cli ultramap replay` verb) still
//! needs to verify a written frame's schema/generation/digest/counts
//! without ever holding an authoritative [`Anchor`] or [`Freshness`] value —
//! [`FrameMeta`] is that minimal, `Deserialize`-able header: schema,
//! generation, digest, `orphan_count`, `total_exact_anchors`, and scope,
//! nothing more. [`MapFrame::to_meta`] projects a built frame's header
//! fields into one; [`FrameMeta::verify_schema`] runs the same
//! [`parse_schema_tag`] accept-gate a genuine reader would run before
//! trusting anything else in the record.
//!
//! # `truncated_below_complete` (FF-2/r15) — present now, enforced at P3
//!
//! [`MapFrameBody::truncated_below_complete`] is a verifiable wire fact a
//! future corpus-retention pass (B2.2) can flip when a frame's own anchor
//! list was capped below the graph's true population. It defaults to
//! `false` on every frame this module's own constructor builds — no code
//! path in this crate ever sets it `true` yet (P3 enforcement is a later
//! wave's lease) — but it is present on every wire record from day one, per
//! FF-2/r15's own "a future reader must never have to distinguish
//! 'complete' from 'this field did not exist yet.'"
//!
//! # B3 — the frame gains edges (the graph superset fix)
//!
//! An anti-reduction audit against the framework (`ULTRAMAP_P1BC_PLAN_S1009378B.md`
//! §1b, finding 4) caught a real narrowing: the framework's own frame spec
//! (§7) is a *"superset of **the graph** + per-anchor freshness +
//! attestation-SLA + negative-space,"* and the graph is (anchors + edges) —
//! but this module's [`MapFrameBody`] carried anchors and no edge set at
//! all, so a consumer could never see *which* anchor attests *which* (the
//! dependency structure itself). [`FrameEdge`] closes this: a
//! `Serialize`-only projection of one [`crate::edge::Edge`]
//! (`from`/`to`/`relation`/`provenance`), and [`MapFrameBody::edges`]
//! carries the relevant set (the builder in `emit.rs`, wave B3, decides
//! WHICH edges are relevant per [`FrameScope`] — this module only ever
//! stores what it is handed, exactly as it already does for `anchors`/
//! `negative_space`; see this module's own top-of-file doc, "the frame TYPE
//! never traverses a graph"). [`MapFrame::digest`] already hashes the whole
//! [`MapFrameBody`], so a changed edge changes the digest with zero digest
//! code changed — see this module's own test suite
//! (`digest_changes_when_a_single_edges_relation_differs`,
//! `digest_changes_when_edges_go_from_empty_to_present`) for the direct
//! proof. [`FrameEdge`] is `Serialize`-only by **deliberate derive
//! omission** (unlike [`Anchor`], whose non-`Deserialize`-ness is
//! structural): every one of `from`/`to`/`relation`/`provenance` is itself
//! `Deserialize`-able, so the forgery closure here is the simple, direct
//! one — this module never derives `Deserialize` for [`FrameEdge`], proven
//! by [`FrameEdge`]'s own `compile_fail` doctest rather than merely
//! asserted in prose. [`FrameEdge`] derives `Eq`/`Hash` (every one of its
//! four fields already implements both — [`crate::anchor::AnchorId`]
//! derives `Hash + Eq + Ord`, [`crate::edge::Relation`]/
//! [`crate::edge::Provenance`] both derive `Hash + Eq`) so a builder can
//! dedup a `Vec<FrameEdge>` via a `HashSet<FrameEdge>` first-seen guard
//! while iterating a deterministic order — never `Ord` (`Relation`/
//! `Provenance` do not derive it, and `edge.rs` is frozen), so output order
//! is the builder's own deterministic traversal order, not a sort this
//! module performs.
//!
//! [`FrameMeta`] (the reader-contract seam) does NOT gain edges — it stays
//! the minimal, non-authoritative header this module's own doc comment
//! already describes ("The reader contract seam"); see
//! `frame_meta_never_carries_an_edges_key` in this module's own test suite.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::anchor::{blake3_len_framed, hex_encode, Anchor, AnchorId};
use crate::edge::{Edge, Provenance, Relation};
use crate::error::UltramapError;
use crate::negspace::NegativeSpaceReport;
use crate::repo::CommitId;
use crate::resolve::{freshness_wire_tag, is_undifferentiated_all_clear_wire_tag, Freshness};

// ============================================================================
// Schema tag + accept-gate.
// ============================================================================

/// This crate's one emitted frame schema tag, `"habitat.map.frame.v1"` —
/// the exact value every [`MapFrame::new`] call stamps into
/// [`MapFrame::schema`]. A future reader accepts a record only when
/// [`parse_schema_tag`] parses its `schema` field successfully.
pub const SCHEMA_TAG: &str = "habitat.map.frame.v1";

/// The schema *family* [`parse_schema_tag`] requires — everything before the
/// final `.v<major>` segment of [`SCHEMA_TAG`]. A tag whose family differs
/// (e.g. `"foo.bar.v1"`) is a different wire contract entirely, never a
/// version of this one, and is rejected regardless of its major number.
const SCHEMA_FAMILY: &str = "habitat.map.frame";

/// The one schema *major* version [`parse_schema_tag`] currently accepts.
/// A future breaking wire-format change bumps this crate to
/// `"habitat.map.frame.v2"` and this constant to `2` in the same change —
/// until then, `v2` (or any major other than `1`) is fail-closed rejected,
/// never silently accepted as "probably compatible."
const SCHEMA_ACCEPTED_MAJOR: u32 = 1;

/// A parsed, accept-gated `habitat.map.frame` schema tag — the successful
/// outcome of [`parse_schema_tag`]. Exists as a distinct type (rather than
/// `parse_schema_tag` returning `()`) so a caller that only needs to know
/// "is this tag acceptable" and one that also wants the parsed
/// family/major share one function, one refusal shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameSchemaVersion {
    /// The schema family (everything before the final `.v<major>`
    /// segment) — always [`SCHEMA_FAMILY`] for a value [`parse_schema_tag`]
    /// successfully returned.
    pub family: String,
    /// The parsed major version number — always [`SCHEMA_ACCEPTED_MAJOR`]
    /// for a value [`parse_schema_tag`] successfully returned (a mismatched
    /// major is a rejection, never a successfully parsed but "differently
    /// versioned" result).
    pub major: u32,
}

/// Builds the [`UltramapError::Parse`] refusal [`parse_schema_tag`] returns
/// for `tag`, given `reason` — a small DRY helper, not a public API surface
/// (`UltramapError::Parse` is this module's closest existing fit: a schema
/// tag is a small parsed grammar, exactly what that variant already models
/// for every other surface in this crate).
fn schema_reject(tag: &str, reason: String) -> UltramapError {
    UltramapError::Parse {
        surface: "frame_schema".to_string(),
        path: tag.to_string(),
        reason,
    }
}

/// The frame schema accept-gate every future reader of a `MapFrame` record
/// (a [`FrameMeta`] header, or the eventual B3.5 `ll-cli ultramap replay`
/// verb) is expected to run before trusting anything else in the record.
/// **Fail-closed** on either axis independently: an unknown *family* (e.g.
/// `"foo.bar.v1"`) is rejected exactly like a known family with an unknown
/// *major* (e.g. `"habitat.map.frame.v2"`) — this function never treats "I
/// don't recognize this at all" more leniently than "I recognize the family
/// but not this version."
///
/// `tag` must have the shape `"<family>.v<digits>"`: everything up to the
/// final `.` is the family, and the segment after it must be a literal
/// `'v'` followed by one or more ASCII digits (parsed as [`u32`]). Any other
/// shape — no `.` separator, no `v` prefix, non-numeric or empty digits — is
/// rejected with the same [`UltramapError::Parse`] shape as a genuinely
/// unknown family/major, never a panic and never a silently-accepted guess.
///
/// # Errors
///
/// Returns [`UltramapError::Parse`] iff `tag` is malformed (no `.`
/// separator, no `v` prefix on the version segment, or a non-numeric major),
/// iff the parsed family does not equal [`SCHEMA_FAMILY`], or iff the parsed
/// major does not equal [`SCHEMA_ACCEPTED_MAJOR`].
pub fn parse_schema_tag(tag: &str) -> Result<FrameSchemaVersion, UltramapError> {
    let Some((family, version)) = tag.rsplit_once('.') else {
        return Err(schema_reject(tag, "missing a '.' separator between family and version".to_string()));
    };
    let Some(major_str) = version.strip_prefix('v') else {
        return Err(schema_reject(tag, format!("version segment '{version}' does not start with 'v'")));
    };
    let Ok(major) = major_str.parse::<u32>() else {
        return Err(schema_reject(
            tag,
            format!("version segment '{version}' is not a valid 'v<digits>' major"),
        ));
    };
    if family != SCHEMA_FAMILY {
        return Err(schema_reject(
            tag,
            format!("unknown schema family '{family}' (this crate accepts '{SCHEMA_FAMILY}' only)"),
        ));
    }
    if major != SCHEMA_ACCEPTED_MAJOR {
        return Err(schema_reject(
            tag,
            format!("unsupported schema major {major} (this crate accepts major {SCHEMA_ACCEPTED_MAJOR} only)"),
        ));
    }
    Ok(FrameSchemaVersion {
        family: family.to_string(),
        major,
    })
}

// ============================================================================
// FrameScope.
// ============================================================================

/// What population of anchors a [`MapFrame`] carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameScope {
    /// Every anchor the federated graph currently carries — a full-map
    /// snapshot frame (the eventual B3.2 `ultramap frame` CLI verb).
    FullMap,
    /// Only the anchors one [`crate::resolve::resolve_symbol`] query
    /// matched — a per-query frame (the eventual B3.1
    /// `resolve_and_emit`/R2-1 "one live query = one frame record" wiring).
    Recall,
}

// ============================================================================
// AnchorFreshness.
// ============================================================================

/// One anchor plus its already-stamped freshness — one entry of
/// [`MapFrameBody::anchors`]. Embeds the WHOLE [`Anchor`] (never a subset of
/// display fields copied out, mirroring [`crate::resolve::Resolution`]'s own
/// pattern) so a consumer never needs a second graph lookup to display a
/// carried anchor, and so [`AnchorFreshness`] — and therefore [`MapFrame`]
/// itself — inherits [`Anchor`]'s `Serialize`-only forgery closure
/// structurally (see this module's own top-of-file doc comment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnchorFreshness {
    /// The carried coordinate.
    pub anchor: Anchor,
    /// This anchor's already-stamped freshness — never re-derived by this
    /// module (see this module's own doc comment: the frame TYPE never
    /// calls [`crate::resolve::resolve_symbol`] itself).
    pub freshness: Freshness,
    /// [`crate::resolve::freshness_wire_tag`]`(&freshness)` — the exact
    /// serde wire tag an organ receives on this entry, computed once at
    /// construction (see [`AnchorFreshness::new`]) rather than re-derived on
    /// every read.
    pub freshness_tag: &'static str,
}

impl AnchorFreshness {
    /// Builds one [`AnchorFreshness`], stamping [`AnchorFreshness::freshness_tag`]
    /// via [`crate::resolve::freshness_wire_tag`] — this crate's first
    /// production caller of that function (see this module's own doc
    /// comment). Defensively asserts (debug builds only) that the stamped
    /// tag is never an undifferentiated bare-fresh
    /// ([`crate::resolve::is_undifferentiated_all_clear_wire_tag`]) —
    /// structurally impossible given [`freshness_wire_tag`]'s own
    /// exhaustive, wildcard-free match over all eight [`Freshness`]
    /// variants, but asserted here rather than merely assumed, per this
    /// crate's zero-silent-stale posture.
    #[must_use]
    pub fn new(anchor: Anchor, freshness: Freshness) -> AnchorFreshness {
        let freshness_tag = freshness_wire_tag(&freshness);
        debug_assert!(
            !is_undifferentiated_all_clear_wire_tag(freshness_tag),
            "freshness_wire_tag produced an undifferentiated bare-fresh tag: {freshness_tag}"
        );
        AnchorFreshness {
            anchor,
            freshness,
            freshness_tag,
        }
    }
}

// ============================================================================
// FrameEdge — the B3 graph-superset fix.
// ============================================================================

/// A `Serialize`-only projection of one [`crate::edge::Edge`] — one entry of
/// [`MapFrameBody::edges`]. See this module's own top-of-file doc comment
/// ("B3 — the frame gains edges") for why this exists and why it is
/// `Serialize`-only by deliberate derive omission rather than a structural
/// impossibility.
///
/// # `Serialize` only (proven, not merely asserted)
///
/// Every field here — [`crate::anchor::AnchorId`], [`crate::edge::Relation`],
/// [`crate::edge::Provenance`] — already implements `Deserialize` itself, so
/// (unlike [`MapFrame`], whose non-`Deserialize`-ness is forced by embedding
/// the structurally `Serialize`-only [`Anchor`]) this type could compile
/// with a derived `Deserialize` impl. It deliberately does not carry one:
///
/// ```compile_fail
/// use ll_ultramap::frame::FrameEdge;
///
/// fn forge(json: &str) -> FrameEdge {
///     // E0277: the trait bound `FrameEdge: serde::Deserialize<'_>` is not
///     // satisfied — no production code path in this crate ever needs to
///     // parse a `FrameEdge` back from bytes (the eventual B3 sink builds
///     // one in-process from a real, graph-derived `Edge` via
///     // `FrameEdge::from_edge` and appends its JSON).
///     serde_json::from_str(json).expect("must not type-check")
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct FrameEdge {
    /// [`crate::edge::Edge::from`] — the source anchor's id.
    pub from: AnchorId,
    /// [`crate::edge::Edge::to`] — the target anchor's id.
    pub to: AnchorId,
    /// [`crate::edge::Edge::rel`] — the forward relation `from` bears
    /// toward `to`. Serializes to its variant name (mirroring
    /// [`AnchorFreshness::freshness_tag`]'s own convention already carried
    /// elsewhere in this frame).
    pub relation: Relation,
    /// [`crate::edge::Edge::provenance`] — which extractor/surface produced
    /// this edge.
    pub provenance: Provenance,
}

impl FrameEdge {
    /// Projects `edge` into a [`FrameEdge`] via its public accessors only —
    /// never a raw field read (`edge.rs`'s own fields are `pub(crate)`, not
    /// `pub`; this module reads them the same way any other in-crate
    /// consumer does). Infallible: every [`crate::edge::Edge`] this crate
    /// can construct already carries a valid `(from, to, rel, provenance)`
    /// tuple (`Edge::new`'s own D-SELF/L2#4 refusals ran at construction
    /// time), so there is nothing left for this projection to reject.
    #[must_use]
    pub fn from_edge(edge: &Edge) -> FrameEdge {
        FrameEdge {
            from: edge.from(),
            to: edge.to(),
            relation: edge.rel(),
            provenance: edge.provenance(),
        }
    }
}

// ============================================================================
// MapFrameBody.
// ============================================================================

/// The four mandated body components (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3
/// B1) plus the B3 edge set and the F2-folded organ-gating surface. See this module's own
/// top-of-file doc comment for the full rationale behind
/// [`MapFrameBody::source_mode_distribution`]/[`MapFrameBody::coverage_ratio`]
/// (the organ-gating surface) vs [`MapFrameBody::worst_observed`] (summary
/// only), and [`MapFrameBody::attestation_sla`] vs
/// [`MapFrameBody::coverage_ratio`] (two distinct ratios).
///
/// No `Eq`/`Ord` derive: [`MapFrameBody::attestation_sla`] and
/// [`MapFrameBody::coverage_ratio`] are `f64` — `f64` does not implement
/// `Eq` (`NaN` is not reflexively equal to itself), mirroring
/// `crate::edge::CensusEdge`'s own documented "why not `Eq`" precedent for
/// its `weight: f64` field. `PartialEq` (structural, field-by-field
/// equality) is still derived and is what this module's own test suite
/// relies on.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MapFrameBody {
    /// Every carried anchor plus its already-stamped freshness — the
    /// per-anchor freshness DISTRIBUTION's raw material (F2 fold: see this
    /// module's own doc comment for why this, not a worst-of scalar, is the
    /// organ-gating surface).
    pub anchors: Vec<AnchorFreshness>,
    /// The B3 graph-superset fix: the relevant [`FrameEdge`]s for this
    /// frame's own [`FrameScope`] (the builder in `emit.rs` decides which —
    /// [`FrameScope::Recall`] carries every edge incident to
    /// [`MapFrameBody::anchors`], [`FrameScope::FullMap`] carries every
    /// stored edge with at least one present
    /// endpoint). Carried verbatim, never re-derived or deduplicated by
    /// this module (the caller already deduplicates before handing this
    /// constructor a `Vec` — see this module's own top-of-file doc,
    /// "B3 — the frame gains edges"). Always empty on a frame no caller
    /// has yet supplied edges to (e.g. every pre-B3 fixture in this
    /// module's own test suite).
    pub edges: Vec<FrameEdge>,
    /// The **whole graph's** [`crate::anchor::Confidence::Exact`]
    /// attestation coverage: `(negative_space.total_exact_anchors -
    /// negative_space.orphan_count) / negative_space.total_exact_anchors`,
    /// `1.0` when `total_exact_anchors == 0` (a graph with no Exact anchors
    /// has nothing to fail its attestation SLA on — the same vacuous-truth
    /// convention `audit.rs::AuditReport::is_green` already uses for "no
    /// dangling edges ⇒ reciprocal"). See this module's own doc comment
    /// ("`attestation_sla` vs `coverage_ratio`") for why this is a distinct
    /// measurement from [`MapFrameBody::coverage_ratio`].
    pub attestation_sla: f64,
    /// B0's full negative-space report (every severed ear this graph
    /// currently carries) — the frame's fourth mandated body component,
    /// carried verbatim, never re-summarized or re-derived by this module.
    pub negative_space: NegativeSpaceReport,
    /// FF-2/r15: `true` iff this frame's [`MapFrameBody::anchors`] were
    /// capped below the graph's true population by a corpus-retention pass.
    /// Always `false` on every frame [`MapFrame::new`] builds — no code
    /// path in this crate sets it `true` yet (P3 enforcement is a later
    /// wave's lease); present now as a verifiable wire fact regardless (see
    /// this module's own top-of-file doc comment).
    pub truncated_below_complete: bool,
    /// The F2 organ-gating surface: a count of
    /// [`AnchorFreshness::freshness_tag`] per distinct tag observed among
    /// [`MapFrameBody::anchors`]. Only tags that actually occur at least
    /// once are present as keys (an absent key means zero, never a
    /// fabricated zero-count entry for every one of the eight possible
    /// tags). An organ reads this map — never
    /// [`MapFrameBody::worst_observed`] — to decide whether to gate.
    pub source_mode_distribution: BTreeMap<&'static str, usize>,
    /// The F2 organ-gating ratio: the fraction of
    /// [`MapFrameBody::anchors`] whose [`AnchorFreshness::freshness_tag`] is
    /// an all-clear tag ([`Freshness::FreshAtHead`]/[`Freshness::FreshInWorkTree`]).
    /// `1.0` when `anchors` is empty (nothing observed ⇒ nothing failing —
    /// the same vacuous-truth convention as [`MapFrameBody::attestation_sla`]).
    /// See this module's own doc comment for why this is distinct from
    /// `attestation_sla`.
    pub coverage_ratio: f64,
    /// A **human-glance summary only** — the single most-severe
    /// [`AnchorFreshness::freshness_tag`] observed among
    /// [`MapFrameBody::anchors`] (severity order: [`FRESHNESS_SEVERITY_ORDER`],
    /// most-severe first), or `""` when `anchors` is empty. **Never an
    /// organ-gating surface**: collapsing the whole distribution to one tag
    /// necessarily discards how many anchors carry every OTHER tag — see
    /// this module's own top-of-file doc comment ("F2 — the organ-gating
    /// surface is the distribution") for the write-only-surface failure
    /// mode this field's own predecessor (a worst-of scalar as the ONLY
    /// freshness signal) produced, and this module's own test suite
    /// (`worst_observed_is_a_lossy_summary_the_distribution_still_carries_the_full_breakdown`)
    /// for the direct proof.
    pub worst_observed: &'static str,
    /// F5a (wave-C3 `cache` module): `true` iff this frame reports a cache
    /// HIT served by [`crate::cache::MapCache::resolve_cached`] rather than
    /// a fresh [`crate::resolve::resolve_symbol`] derivation. Always `false`
    /// on every frame [`MapFrame::new`] builds directly (including every
    /// frame [`crate::emit::resolve_and_emit`] offers — that path never
    /// consults the cache); [`MapFrame::with_served_from_cache`] is the only
    /// way to set it `true`. **Not itself an authority signal** — like every
    /// other field on this `Serialize`-only, advisory-never-authoritative
    /// frame, a reader may observe it but must never treat `false` as proof
    /// a value was freshly re-derived from committed authority (that
    /// guarantee still lives entirely in the carried [`AnchorFreshness::freshness_tag`]
    /// values, unaffected by this field). Present purely so a future
    /// corpus/ranker consumer can distinguish "cache-accelerated" from
    /// "freshly resolved" records in the wire log without any other
    /// out-of-band bookkeeping.
    pub served_from_cache: bool,
}

/// The severity order [`worst_observed_tag`] walks, most-severe first — the
/// ordering [`MapFrameBody::worst_observed`] reflects. A human-glance
/// heuristic, documented here rather than left implicit: an unexplained
/// absence ([`Freshness::Dangling`]) or an unreachable Live surface
/// ([`Freshness::SurfaceUnavailable`]) reads as more concerning than a
/// genuinely explained removal ([`Freshness::Tombstoned`]), which in turn
/// reads as more concerning than drift this map has at least audited
/// ([`Freshness::StaleButAudited`]) or a generated artifact with no
/// committed binding yet ([`Freshness::Unversioned`]); the benign,
/// gate-neutral autonomous-window state ([`Freshness::InFlight`]) and the
/// two genuine all-clears ([`Freshness::FreshInWorkTree`],
/// [`Freshness::FreshAtHead`]) sit at the least-concerning end. **This
/// ordering carries no authority of its own** — it exists solely to pick
/// one tag for a summary field a human glances at; an organ must never
/// consult it (see [`MapFrameBody::worst_observed`]'s own doc).
const FRESHNESS_SEVERITY_ORDER: [&str; 8] = [
    "Dangling",
    "SurfaceUnavailable",
    "Tombstoned",
    "StaleButAudited",
    "Unversioned",
    "InFlight",
    "FreshInWorkTree",
    "FreshAtHead",
];

/// `true` iff `tag` is one of the two genuine all-clear wire tags
/// ([`Freshness::FreshAtHead`]/[`Freshness::FreshInWorkTree`]) —
/// [`MapFrameBody::coverage_ratio`]'s per-anchor predicate.
fn is_all_clear_tag(tag: &str) -> bool {
    tag == "FreshAtHead" || tag == "FreshInWorkTree"
}

/// Builds [`MapFrameBody::source_mode_distribution`] from `anchors`: a count
/// per distinct [`AnchorFreshness::freshness_tag`], present-key-only (see
/// that field's own doc for why an absent tag is never a fabricated zero
/// entry).
fn build_distribution(anchors: &[AnchorFreshness]) -> BTreeMap<&'static str, usize> {
    let mut distribution: BTreeMap<&'static str, usize> = BTreeMap::new();
    for entry in anchors {
        *distribution.entry(entry.freshness_tag).or_insert(0) += 1;
    }
    distribution
}

/// A ratio in `[0.0, 1.0]`: `numerator / denominator`, or `1.0` when
/// `denominator == 0` (the vacuous-truth convention both
/// [`MapFrameBody::attestation_sla`] and [`MapFrameBody::coverage_ratio`]
/// share — see their own doc comments). No multiply-add opportunity exists
/// in a single division (there is no `a * b + c` shape here for
/// `mul_add` to fuse), so this function is a plain division, not an
/// unjustified FMA call.
#[allow(clippy::cast_precision_loss)]
// Both call sites bound `numerator`/`denominator` by this crate's own
// `MAX_ANCHORS` ceiling (1_000_000, `graph.rs`) — several orders of
// magnitude below f64's exact-integer range (2^53) — so the conversion
// below is lossless in every reachable case.
fn ratio_of(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        return 1.0;
    }
    numerator as f64 / denominator as f64
}

/// [`MapFrameBody::coverage_ratio`]: the fraction of `distribution`'s total
/// count that falls under an [`is_all_clear_tag`] key, over `total_anchors`.
fn compute_coverage_ratio(distribution: &BTreeMap<&'static str, usize>, total_anchors: usize) -> f64 {
    let all_clear: usize = distribution
        .iter()
        .filter_map(|(tag, count)| is_all_clear_tag(tag).then_some(*count))
        .sum();
    ratio_of(all_clear, total_anchors)
}

/// [`MapFrameBody::worst_observed`]: the first tag in
/// [`FRESHNESS_SEVERITY_ORDER`] (most-severe first) present in `distribution`
/// with a nonzero count, or `""` when `distribution` is empty.
fn worst_observed_tag(distribution: &BTreeMap<&'static str, usize>) -> &'static str {
    for tag in FRESHNESS_SEVERITY_ORDER {
        if distribution.get(tag).copied().unwrap_or(0) > 0 {
            return tag;
        }
    }
    ""
}

/// [`MapFrameBody::attestation_sla`]: the whole graph's Exact-anchor
/// attestation coverage, derived from `negative_space` — see that field's
/// own doc for the exact formula and the vacuous-truth `total == 0` case.
/// `saturating_sub` defends against a hand-built (in-crate-only)
/// [`NegativeSpaceReport`] whose `orphan_count` exceeds its
/// `total_exact_anchors` — never reachable through
/// [`crate::negspace::compute_negative_space`] itself, but cheap to refuse
/// rather than assume.
fn compute_attestation_sla(negative_space: &NegativeSpaceReport) -> f64 {
    let attested = negative_space.total_exact_anchors.saturating_sub(negative_space.orphan_count);
    ratio_of(attested, negative_space.total_exact_anchors)
}

// ============================================================================
// MapFrame.
// ============================================================================

/// The `habitat.map.frame.v1` emit frame: a `Serialize`-only, **advisory,
/// never authoritative** projection of one [`crate::graph::FederatedGraph`]
/// snapshot. See this module's own top-of-file doc comment for the full
/// design rationale (the split from `emit.rs`, the `Serialize`-only forgery
/// closure, the F2 organ-gating fold, the `FrameMeta` reader-contract seam).
///
/// # `Serialize` only (compiler-enforced)
///
/// [`MapFrame::body`] is a [`MapFrameBody`], which carries a
/// `Vec<`[`AnchorFreshness`]`>`, and [`AnchorFreshness::anchor`] is an
/// [`Anchor`] — `Serialize`-only by construction (see [`Anchor`]'s own
/// "as-built amendment" doc for the forgery this closes). A struct embedding
/// a non-`Deserialize` field cannot itself derive `Deserialize` — a hard
/// compiler error, not a style choice, proven directly below rather than
/// merely asserted in prose:
///
/// ```compile_fail
/// use ll_ultramap::frame::MapFrame;
///
/// fn forge(json: &str) -> MapFrame {
///     // E0277: the trait bound `MapFrame: serde::Deserialize<'_>` is not
///     // satisfied — no production code path in this crate ever needs to
///     // parse a `MapFrame` back from bytes (the eventual B2 sink builds
///     // one in-process and appends its JSON; a future reader consults the
///     // much smaller, genuinely `Deserialize`-able `FrameMeta` header
///     // instead — see this module's own doc comment).
///     serde_json::from_str(json).expect("must not type-check")
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MapFrame {
    /// Always [`SCHEMA_TAG`] — every [`MapFrame`] this crate constructs
    /// stamps the same, current schema tag.
    pub schema: &'static str,
    /// The clock-free identity: the committed `HEAD` commit id this frame
    /// was built against (a caller supplies `graph.as_of().clone()` — see
    /// [`MapFrame::new`]'s own doc). Never a wall-clock timestamp — two
    /// frames built from the same graph snapshot always share the same
    /// `generation`, regardless of when either was constructed.
    pub generation: CommitId,
    /// Always `true`. A [`MapFrame`] is a derived projection this crate
    /// re-derives from the repository, never a source of truth an organ may
    /// treat as authoritative on its own — this field exists so a consumer
    /// reading raw JSON (rather than the typed [`MapFrame`]) still sees the
    /// posture stated explicitly, not merely implied by which module
    /// produced the bytes.
    pub advisory: bool,
    /// Which anchor population this frame carries ([`FrameScope::FullMap`]
    /// or [`FrameScope::Recall`]).
    pub scope: FrameScope,
    /// The four mandated body components plus the F2 organ-gating surface —
    /// see [`MapFrameBody`]'s own doc comment.
    pub body: MapFrameBody,
    /// `hex(`[`blake3_len_framed`]`([canonical_body_json]))` — a
    /// re-derivable fingerprint of [`MapFrame::body`] only (never `schema`/
    /// `generation`/`advisory`/`scope`; see
    /// `digest_is_unaffected_by_scope_or_generation_only_the_body_matters`
    /// in this module's own test suite for the direct proof). Re-deriving
    /// this digest independently and finding it byte-identical to the one a
    /// frame was built with IS the advisory-not-authoritative proof (R2-2):
    /// this crate's own re-derivation is the only authority a `MapFrame`
    /// ever claims for itself.
    pub digest: String,
}

impl MapFrame {
    /// Builds a [`MapFrame`]: assembles `anchors` into
    /// [`AnchorFreshness`] entries (stamping each one's
    /// [`AnchorFreshness::freshness_tag`] via
    /// [`crate::resolve::freshness_wire_tag`]), derives the F2
    /// organ-gating surface ([`MapFrameBody::source_mode_distribution`],
    /// [`MapFrameBody::coverage_ratio`], [`MapFrameBody::worst_observed`])
    /// from the resulting list, derives [`MapFrameBody::attestation_sla`]
    /// from `negative_space`, stores `edges` verbatim into
    /// [`MapFrameBody::edges`] (the B3 graph-superset fix — see this
    /// module's own top-of-file doc comment), sets
    /// [`MapFrameBody::truncated_below_complete`]
    /// to `false` (see [`MapFrame::with_truncated_below_complete`] to opt
    /// in), and computes [`MapFrame::digest`] over the assembled body
    /// (which therefore covers `edges` too, automatically — a changed edge
    /// changes the digest with zero digest code changed).
    ///
    /// This constructor never calls [`crate::resolve::resolve_symbol`],
    /// [`crate::negspace::compute_negative_space`], nor walks
    /// [`crate::graph::FederatedGraph`] to derive `edges` itself — `anchors`,
    /// `edges`, and `negative_space` must already be stamped/computed/
    /// projected by the caller (see this module's own top-of-file doc
    /// comment: the frame TYPE is never the frame SINK, and never traverses
    /// a graph). `generation` is ordinarily `graph.as_of().clone()` for
    /// whichever [`crate::graph::FederatedGraph`]
    /// `anchors`/`edges`/`negative_space` were derived from.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Serialize`] iff the canonical body
    /// serialization this constructor hashes into [`MapFrame::digest`]
    /// fails. Unreachable through this constructor's own arithmetic (every
    /// float field it computes is a ratio in `[0.0, 1.0]`, never `NaN`/
    /// infinite — the only shape `serde_json` refuses to serialize), but
    /// kept typed rather than assumed, per this crate's own "no code path
    /// silently swallows a serialization failure" posture (mirroring
    /// `UltramapError::Serialize`'s own doc comment in `error.rs`).
    pub fn new(
        generation: CommitId,
        scope: FrameScope,
        anchors: Vec<(Anchor, Freshness)>,
        edges: Vec<FrameEdge>,
        negative_space: NegativeSpaceReport,
    ) -> Result<MapFrame, UltramapError> {
        let anchors: Vec<AnchorFreshness> = anchors
            .into_iter()
            .map(|(anchor, freshness)| AnchorFreshness::new(anchor, freshness))
            .collect();
        let source_mode_distribution = build_distribution(&anchors);
        let coverage_ratio = compute_coverage_ratio(&source_mode_distribution, anchors.len());
        let worst_observed = worst_observed_tag(&source_mode_distribution);
        let attestation_sla = compute_attestation_sla(&negative_space);

        let body = MapFrameBody {
            anchors,
            edges,
            attestation_sla,
            negative_space,
            truncated_below_complete: false,
            source_mode_distribution,
            coverage_ratio,
            worst_observed,
            served_from_cache: false,
        };
        let digest = frame_digest(&body)?;

        Ok(MapFrame {
            schema: SCHEMA_TAG,
            generation,
            advisory: true,
            scope,
            body,
            digest,
        })
    }

    /// Consumes `self`, sets [`MapFrameBody::truncated_below_complete`] to
    /// `truncated`, and recomputes [`MapFrame::digest`] over the mutated
    /// body (a digest is a fingerprint of the body's CURRENT content — see
    /// [`MapFrame::digest`]'s own doc — so a body mutation that did not also
    /// recompute it would make the digest a stale lie). Mirrors this
    /// crate's existing `Anchor::with_generation_token`
    /// builder-after-constructor idiom.
    ///
    /// # Errors
    ///
    /// See [`MapFrame::new`] — recomputing the digest can fail for the same
    /// (practically unreachable) reason.
    pub fn with_truncated_below_complete(mut self, truncated: bool) -> Result<MapFrame, UltramapError> {
        self.body.truncated_below_complete = truncated;
        self.digest = frame_digest(&self.body)?;
        Ok(self)
    }

    /// Consumes `self`, sets [`MapFrameBody::served_from_cache`] to
    /// `served_from_cache`, and recomputes [`MapFrame::digest`] over the
    /// mutated body (same digest-freshness discipline as
    /// [`MapFrame::with_truncated_below_complete`] — a digest is a
    /// fingerprint of the body's CURRENT content, so a body mutation that
    /// did not also recompute it would make the digest a stale lie). F5a
    /// (wave-C3 `cache` module): [`crate::cache::MapCache::resolve_cached`]
    /// calls this with `true` on a cache HIT and `false` on a cache MISS;
    /// every other caller (including [`crate::emit::resolve_and_emit`],
    /// whose own frame already defaults to `false` via [`MapFrame::new`])
    /// has no reason to call this at all.
    ///
    /// # Errors
    ///
    /// See [`MapFrame::new`] — recomputing the digest can fail for the same
    /// (practically unreachable) reason.
    pub fn with_served_from_cache(mut self, served_from_cache: bool) -> Result<MapFrame, UltramapError> {
        self.body.served_from_cache = served_from_cache;
        self.digest = frame_digest(&self.body)?;
        Ok(self)
    }

    /// Projects this frame's header fields into a [`FrameMeta`] — the
    /// `Deserialize`-able reader-contract seam (see this module's own
    /// top-of-file doc comment). Never reconstructs an authoritative
    /// [`MapFrame`] from a [`FrameMeta`]; the projection is one-directional.
    #[must_use]
    pub fn to_meta(&self) -> FrameMeta {
        FrameMeta {
            schema: self.schema.to_string(),
            generation: self.generation.to_string(),
            digest: self.digest.clone(),
            orphan_count: self.body.negative_space.orphan_count,
            total_exact_anchors: self.body.negative_space.total_exact_anchors,
            scope: self.scope,
        }
    }
}

/// [`MapFrame::digest`]'s computation: `hex(`[`blake3_len_framed`]`([json]))`
/// where `json` is `body`'s canonical `serde_json` serialization —
/// deterministic given `body`'s fixed struct field order,
/// [`MapFrameBody::source_mode_distribution`]'s key-sorted `BTreeMap`
/// iteration, and `Vec`'s insertion-order iteration, so two calls over an
/// equal `body` always produce byte-identical output. Framed through
/// [`blake3_len_framed`] (R2-2) rather than a bare `blake3::hash` call, for
/// the same anti-collision reason every other digest in this crate uses it
/// — a single part here, but consistency with the crate-wide primitive
/// costs nothing.
fn frame_digest(body: &MapFrameBody) -> Result<String, UltramapError> {
    let canonical =
        serde_json::to_vec(body).map_err(|e| UltramapError::Serialize { reason: e.to_string() })?;
    let raw = blake3_len_framed(&[canonical.as_slice()]);
    Ok(hex_encode(&raw))
}

// ============================================================================
// FrameMeta — the Deserialize-able, non-authoritative reader-contract seam.
// ============================================================================

/// A minimal, `Deserialize`-able, **non-authoritative** header a future
/// reader parses from one written frame record's JSON — see this module's
/// own top-of-file doc comment ("The reader contract seam"). Carries no
/// [`Anchor`] and no [`Freshness`]: a reader that only holds a
/// [`FrameMeta`] can verify a record's schema/generation/digest/counts, but
/// can never reconstruct anything resembling an authoritative [`MapFrame`]
/// from it — forgery closure is preserved by NEVER giving this type a path
/// back to [`Anchor`]/[`Freshness`] data, not merely by convention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameMeta {
    /// The record's schema tag, verbatim — verify with
    /// [`FrameMeta::verify_schema`] before trusting anything else here.
    pub schema: String,
    /// The record's clock-free generation identity (a commit hex string).
    pub generation: String,
    /// The record's [`MapFrame::digest`], verbatim — a genuine reader can
    /// re-fetch/re-derive the full frame and compare, but this type alone
    /// cannot perform that comparison (it has no body to hash).
    pub digest: String,
    /// [`NegativeSpaceReport::orphan_count`] at the time this record was
    /// written.
    pub orphan_count: usize,
    /// [`NegativeSpaceReport::total_exact_anchors`] at the time this record
    /// was written.
    pub total_exact_anchors: usize,
    /// The record's [`FrameScope`].
    pub scope: FrameScope,
}

impl FrameMeta {
    /// Runs [`parse_schema_tag`] over [`FrameMeta::schema`] — the accept-gate
    /// a genuine reader is expected to run before trusting anything else in
    /// this record.
    ///
    /// # Errors
    ///
    /// Returns whatever [`parse_schema_tag`] returns for
    /// [`FrameMeta::schema`] (fail-closed on an unknown family or major).
    pub fn verify_schema(&self) -> Result<FrameSchemaVersion, UltramapError> {
        parse_schema_tag(&self.schema)
    }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use std::collections::HashSet;

    use super::{
        build_distribution, compute_attestation_sla, compute_coverage_ratio, frame_digest, is_all_clear_tag,
        parse_schema_tag, ratio_of, worst_observed_tag, AnchorFreshness, FrameEdge, FrameMeta, FrameScope, MapFrame,
        FRESHNESS_SEVERITY_ORDER, SCHEMA_TAG,
    };
    use crate::anchor::{blake3_len_framed, hex_encode, Anchor, AnchorId, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::{Edge, Provenance, Relation};
    use crate::error::UltramapError;
    use crate::graph::FederatedGraph;
    use crate::extract::Extraction;
    use crate::negspace::{NegativeSpaceReport, OrphanBoundary, SeveredEar};
    use crate::repo::{CommitId, DerivationToken};
    use crate::resolve::Freshness;

    // ======================================================================
    // Fixture helpers — real derivation via `Anchor::new`, never fabricated
    // (mirrors `negspace.rs`'s own test fixture idiom).
    // ======================================================================

    fn commit(s: &str) -> CommitId {
        CommitId::parse(s).expect("valid test commit id")
    }

    fn code_locator(module_path: &str, name: &str) -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: module_path.to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        }
    }

    fn make_anchor(module_path: &str, name: &str, source_path: &str, as_of: &CommitId) -> Anchor {
        let locator = code_locator(module_path, name);
        Anchor::new(
            locator,
            Confidence::Exact,
            source_path.to_string(),
            None,
            blake3_len_framed(&[name.as_bytes(), source_path.as_bytes()]),
            as_of.clone(),
            Provenance::CodeStructural,
            source_path.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn anchor_n(n: usize, as_of: &CommitId) -> Anchor {
        make_anchor(
            "crates/ll-ultramap/src/x.rs",
            &format!("fn_{n}"),
            &format!("crates/ll-ultramap/src/x{n}.rs"),
            as_of,
        )
    }

    fn empty_negative_space() -> NegativeSpaceReport {
        NegativeSpaceReport {
            total_exact_anchors: 0,
            orphan_count: 0,
            committed_orphan_count: 0,
            in_flight_orphan_count: 0,
            orphans: Vec::new(),
        }
    }

    fn negative_space(total: usize, orphans: Vec<SeveredEar>) -> NegativeSpaceReport {
        let committed_orphan_count = orphans.iter().filter(|o| matches!(o.boundary, OrphanBoundary::Committed)).count();
        let in_flight_orphan_count = orphans.len() - committed_orphan_count;
        NegativeSpaceReport {
            total_exact_anchors: total,
            orphan_count: orphans.len(),
            committed_orphan_count,
            in_flight_orphan_count,
            orphans,
        }
    }

    fn severed_ear(as_of: &CommitId, n: usize, boundary: OrphanBoundary) -> SeveredEar {
        SeveredEar {
            anchor: anchor_n(n, as_of),
            boundary,
        }
    }

    // ---- Freshness fixtures — one per variant -----------------------------

    fn fresh_at_head() -> Freshness {
        Freshness::FreshAtHead
    }

    fn fresh_in_work_tree() -> Freshness {
        Freshness::FreshInWorkTree
    }

    fn stale_but_audited(as_of: &CommitId) -> Freshness {
        Freshness::StaleButAudited { as_of: as_of.clone() }
    }

    fn unversioned() -> Freshness {
        Freshness::Unversioned {
            resolved_at: "resolved-at-HEAD abcd1234".to_string(),
            token: String::new(),
        }
    }

    fn in_flight() -> Freshness {
        Freshness::InFlight
    }

    fn dangling() -> Freshness {
        Freshness::Dangling
    }

    fn surface_unavailable() -> Freshness {
        Freshness::SurfaceUnavailable
    }

    fn tombstoned(as_of: &CommitId) -> Freshness {
        Freshness::Tombstoned { deleted_in: as_of.clone() }
    }

    fn build_graph_with(anchors: Vec<Anchor>, as_of: &CommitId) -> FederatedGraph {
        let extraction = Extraction::new(anchors, Vec::new(), Vec::new(), as_of.clone());
        FederatedGraph::build(vec![extraction], as_of.clone()).expect("graph build succeeds")
    }

    // ======================================================================
    // parse_schema_tag — the accept-gate.
    // ======================================================================

    #[test]
    fn parse_schema_tag_accepts_the_canonical_tag() {
        let parsed = parse_schema_tag(SCHEMA_TAG).expect("canonical tag must parse");
        assert_eq!(parsed.family, "habitat.map.frame");
        assert_eq!(parsed.major, 1);
    }

    #[test]
    fn parse_schema_tag_rejects_an_unknown_major() {
        let err = parse_schema_tag("habitat.map.frame.v2").expect_err("v2 must be rejected");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_rejects_an_unknown_family() {
        let err = parse_schema_tag("foo.bar.v1").expect_err("unknown family must be rejected");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_rejects_missing_dot_separator() {
        let err = parse_schema_tag("habitatmapframev1").expect_err("must reject");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_rejects_missing_v_prefix() {
        let err = parse_schema_tag("habitat.map.frame.1").expect_err("must reject");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_rejects_non_numeric_major() {
        let err = parse_schema_tag("habitat.map.frame.vX").expect_err("must reject");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_rejects_empty_string() {
        let err = parse_schema_tag("").expect_err("must reject");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_rejects_empty_digits_after_v() {
        let err = parse_schema_tag("habitat.map.frame.v").expect_err("must reject");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn parse_schema_tag_reason_survives_into_display_for_unknown_major() {
        let err = parse_schema_tag("habitat.map.frame.v99").expect_err("must reject");
        assert!(err.to_string().contains('9'));
    }

    #[test]
    fn parse_schema_tag_reason_names_the_offending_family() {
        let err = parse_schema_tag("totally.unknown.v1").expect_err("must reject");
        assert!(err.to_string().contains("totally.unknown"));
    }

    #[test]
    fn frame_schema_version_derives_are_usable() {
        let a = parse_schema_tag(SCHEMA_TAG).expect("parses");
        let b = a.clone();
        assert_eq!(a, b);
        assert!(!format!("{a:?}").is_empty());
    }

    // ======================================================================
    // AnchorFreshness / freshness wire tag — first production caller.
    // ======================================================================

    #[test]
    fn fresh_at_head_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head());
        assert_eq!(entry.freshness_tag, "FreshAtHead");
    }

    #[test]
    fn fresh_in_work_tree_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), fresh_in_work_tree());
        assert_eq!(entry.freshness_tag, "FreshInWorkTree");
    }

    #[test]
    fn stale_but_audited_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), stale_but_audited(&as_of));
        assert_eq!(entry.freshness_tag, "StaleButAudited");
    }

    #[test]
    fn unversioned_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), unversioned());
        assert_eq!(entry.freshness_tag, "Unversioned");
    }

    #[test]
    fn in_flight_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), in_flight());
        assert_eq!(entry.freshness_tag, "InFlight");
    }

    #[test]
    fn dangling_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), dangling());
        assert_eq!(entry.freshness_tag, "Dangling");
    }

    #[test]
    fn surface_unavailable_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), surface_unavailable());
        assert_eq!(entry.freshness_tag, "SurfaceUnavailable");
    }

    #[test]
    fn tombstoned_stamps_the_expected_tag() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), tombstoned(&as_of));
        assert_eq!(entry.freshness_tag, "Tombstoned");
    }

    #[test]
    fn all_eight_freshness_tags_are_pairwise_distinct() {
        let as_of = commit("abcd1234");
        let tags = [
            AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head()).freshness_tag,
            AnchorFreshness::new(anchor_n(2, &as_of), fresh_in_work_tree()).freshness_tag,
            AnchorFreshness::new(anchor_n(3, &as_of), stale_but_audited(&as_of)).freshness_tag,
            AnchorFreshness::new(anchor_n(4, &as_of), unversioned()).freshness_tag,
            AnchorFreshness::new(anchor_n(5, &as_of), in_flight()).freshness_tag,
            AnchorFreshness::new(anchor_n(6, &as_of), dangling()).freshness_tag,
            AnchorFreshness::new(anchor_n(7, &as_of), surface_unavailable()).freshness_tag,
            AnchorFreshness::new(anchor_n(8, &as_of), tombstoned(&as_of)).freshness_tag,
        ];
        let mut sorted = tags.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 8, "all eight wire tags must be pairwise distinct, got {tags:?}");
    }

    #[test]
    fn no_freshness_tag_is_ever_a_bare_undifferentiated_fresh() {
        let as_of = commit("abcd1234");
        for tag in [
            AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head()).freshness_tag,
            AnchorFreshness::new(anchor_n(2, &as_of), fresh_in_work_tree()).freshness_tag,
            AnchorFreshness::new(anchor_n(3, &as_of), stale_but_audited(&as_of)).freshness_tag,
            AnchorFreshness::new(anchor_n(4, &as_of), unversioned()).freshness_tag,
            AnchorFreshness::new(anchor_n(5, &as_of), in_flight()).freshness_tag,
            AnchorFreshness::new(anchor_n(6, &as_of), dangling()).freshness_tag,
            AnchorFreshness::new(anchor_n(7, &as_of), surface_unavailable()).freshness_tag,
            AnchorFreshness::new(anchor_n(8, &as_of), tombstoned(&as_of)).freshness_tag,
        ] {
            assert_ne!(tag, "fresh");
            assert_ne!(tag, "Fresh");
            assert!(!tag.eq_ignore_ascii_case("fresh"), "tag '{tag}' must never be an undifferentiated bare-fresh");
        }
    }

    #[test]
    fn anchor_freshness_embeds_the_full_anchor_not_a_subset() {
        let as_of = commit("abcd1234");
        let anchor = anchor_n(1, &as_of);
        let id = anchor.id();
        let entry = AnchorFreshness::new(anchor, fresh_at_head());
        assert_eq!(entry.anchor.id(), id);
    }

    #[test]
    fn anchor_freshness_clone_preserves_fields() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), dangling());
        let cloned = entry.clone();
        assert_eq!(entry, cloned);
    }

    #[test]
    fn anchor_freshness_json_contains_expected_keys() {
        let as_of = commit("abcd1234");
        let entry = AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head());
        let value = serde_json::to_value(&entry).expect("serializes");
        let object = value.as_object().expect("object");
        for key in ["anchor", "freshness", "freshness_tag"] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    // ======================================================================
    // F2 — source_mode_distribution / coverage_ratio / worst_observed.
    // ======================================================================

    #[test]
    fn build_distribution_counts_each_tag_over_a_mixed_variant_frame() {
        let as_of = commit("abcd1234");
        let anchors = vec![
            AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head()),
            AnchorFreshness::new(anchor_n(2, &as_of), fresh_at_head()),
            AnchorFreshness::new(anchor_n(3, &as_of), fresh_in_work_tree()),
            AnchorFreshness::new(anchor_n(4, &as_of), dangling()),
            AnchorFreshness::new(anchor_n(5, &as_of), in_flight()),
            AnchorFreshness::new(anchor_n(6, &as_of), in_flight()),
            AnchorFreshness::new(anchor_n(7, &as_of), in_flight()),
        ];
        let distribution = build_distribution(&anchors);
        assert_eq!(distribution.get("FreshAtHead").copied(), Some(2));
        assert_eq!(distribution.get("FreshInWorkTree").copied(), Some(1));
        assert_eq!(distribution.get("Dangling").copied(), Some(1));
        assert_eq!(distribution.get("InFlight").copied(), Some(3));
        assert_eq!(distribution.get("Tombstoned"), None, "an absent tag must never appear as a fabricated zero entry");
    }

    #[test]
    fn distribution_counts_sum_to_the_total_anchor_count() {
        let as_of = commit("abcd1234");
        let anchors: Vec<AnchorFreshness> = (0..12)
            .map(|i| {
                let freshness = if i % 3 == 0 { dangling() } else { fresh_at_head() };
                AnchorFreshness::new(anchor_n(i, &as_of), freshness)
            })
            .collect();
        let distribution = build_distribution(&anchors);
        let total: usize = distribution.values().sum();
        assert_eq!(total, anchors.len());
    }

    #[test]
    fn coverage_ratio_is_one_when_every_anchor_is_an_all_clear_tag() {
        let as_of = commit("abcd1234");
        let anchors = vec![
            AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head()),
            AnchorFreshness::new(anchor_n(2, &as_of), fresh_in_work_tree()),
        ];
        let distribution = build_distribution(&anchors);
        assert!((compute_coverage_ratio(&distribution, anchors.len()) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn coverage_ratio_is_zero_when_no_anchor_is_an_all_clear_tag() {
        let as_of = commit("abcd1234");
        let anchors = vec![
            AnchorFreshness::new(anchor_n(1, &as_of), dangling()),
            AnchorFreshness::new(anchor_n(2, &as_of), in_flight()),
        ];
        let distribution = build_distribution(&anchors);
        assert!(compute_coverage_ratio(&distribution, anchors.len()).abs() < f64::EPSILON);
    }

    #[test]
    fn coverage_ratio_is_one_half_for_an_even_split() {
        let as_of = commit("abcd1234");
        let anchors = vec![
            AnchorFreshness::new(anchor_n(1, &as_of), fresh_at_head()),
            AnchorFreshness::new(anchor_n(2, &as_of), dangling()),
        ];
        let distribution = build_distribution(&anchors);
        assert!((compute_coverage_ratio(&distribution, anchors.len()) - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn coverage_ratio_is_one_for_an_empty_anchor_list_vacuous_truth() {
        let distribution: BTreeMap<&'static str, usize> = BTreeMap::new();
        assert!((compute_coverage_ratio(&distribution, 0) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn is_all_clear_tag_true_only_for_the_two_genuine_all_clears() {
        assert!(is_all_clear_tag("FreshAtHead"));
        assert!(is_all_clear_tag("FreshInWorkTree"));
        for tag in ["StaleButAudited", "Unversioned", "InFlight", "Dangling", "SurfaceUnavailable", "Tombstoned"] {
            assert!(!is_all_clear_tag(tag), "'{tag}' must never be treated as an all-clear");
        }
    }

    #[test]
    fn worst_observed_tag_picks_dangling_over_fresh_at_head() {
        let mut distribution: BTreeMap<&'static str, usize> = BTreeMap::new();
        distribution.insert("FreshAtHead", 10);
        distribution.insert("Dangling", 1);
        assert_eq!(worst_observed_tag(&distribution), "Dangling");
    }

    #[test]
    fn worst_observed_tag_is_fresh_at_head_when_only_fresh_at_head_present() {
        let mut distribution: BTreeMap<&'static str, usize> = BTreeMap::new();
        distribution.insert("FreshAtHead", 5);
        assert_eq!(worst_observed_tag(&distribution), "FreshAtHead");
    }

    #[test]
    fn worst_observed_tag_is_empty_string_for_an_empty_distribution() {
        let distribution: BTreeMap<&'static str, usize> = BTreeMap::new();
        assert_eq!(worst_observed_tag(&distribution), "");
    }

    #[test]
    fn worst_observed_tag_ignores_a_zero_count_entry() {
        let mut distribution: BTreeMap<&'static str, usize> = BTreeMap::new();
        distribution.insert("Dangling", 0);
        distribution.insert("InFlight", 4);
        assert_eq!(worst_observed_tag(&distribution), "InFlight");
    }

    #[test]
    fn freshness_severity_order_names_all_eight_tags_exactly_once() {
        let mut sorted = FRESHNESS_SEVERITY_ORDER.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 8);
    }

    #[test]
    fn worst_observed_is_a_lossy_summary_the_distribution_still_carries_the_full_breakdown() {
        // The direct proof this module's own doc comment promises: a
        // frame overwhelmingly FreshAtHead with one Dangling anchor
        // reports `worst_observed == "Dangling"` — an organ reading ONLY
        // that field would conclude nothing about the other 9 anchors.
        // `source_mode_distribution` still carries the full breakdown.
        let as_of = commit("abcd1234");
        let mut anchors: Vec<AnchorFreshness> = (0..9).map(|i| AnchorFreshness::new(anchor_n(i, &as_of), fresh_at_head())).collect();
        anchors.push(AnchorFreshness::new(anchor_n(9, &as_of), dangling()));
        let distribution = build_distribution(&anchors);
        let worst = worst_observed_tag(&distribution);

        assert_eq!(worst, "Dangling");
        assert_eq!(distribution.get("FreshAtHead").copied(), Some(9), "the distribution must still carry the 9 FreshAtHead anchors worst_observed alone hides");
        assert_eq!(distribution.get("Dangling").copied(), Some(1));
        assert!(distribution.len() > 1, "the distribution must never collapse to a single entry the way worst_observed does");
    }

    // ======================================================================
    // attestation_sla.
    // ======================================================================

    #[test]
    fn attestation_sla_is_one_when_total_exact_anchors_is_zero_vacuous_truth() {
        assert!((compute_attestation_sla(&empty_negative_space()) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn attestation_sla_is_one_when_there_are_no_orphans() {
        let ns = negative_space(4, Vec::new());
        assert!((compute_attestation_sla(&ns) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn attestation_sla_is_zero_when_every_exact_anchor_is_orphaned() {
        let as_of = commit("abcd1234");
        let orphans = vec![severed_ear(&as_of, 1, OrphanBoundary::Committed), severed_ear(&as_of, 2, OrphanBoundary::InFlight)];
        let ns = negative_space(2, orphans);
        assert!(compute_attestation_sla(&ns).abs() < f64::EPSILON);
    }

    #[test]
    fn attestation_sla_computes_a_partial_coverage_ratio_correctly() {
        let as_of = commit("abcd1234");
        let orphans = vec![severed_ear(&as_of, 1, OrphanBoundary::Committed)];
        let ns = negative_space(4, orphans);
        assert!((compute_attestation_sla(&ns) - 0.75).abs() < f64::EPSILON);
    }

    #[test]
    fn attestation_sla_matches_the_documented_formula_directly() {
        let as_of = commit("abcd1234");
        let orphans = vec![severed_ear(&as_of, 1, OrphanBoundary::Committed), severed_ear(&as_of, 2, OrphanBoundary::Committed)];
        let ns = negative_space(8, orphans);
        let expected = ratio_of(8 - 2, 8);
        assert!((compute_attestation_sla(&ns) - expected).abs() < f64::EPSILON);
    }

    #[test]
    fn attestation_sla_and_coverage_ratio_measure_independent_things_and_can_diverge() {
        let as_of = commit("abcd1234");
        // The whole graph is fully attested (no orphans at all)...
        let ns = negative_space(4, Vec::new());
        // ...but every anchor THIS FRAME carries is stale.
        let anchors = vec![
            AnchorFreshness::new(anchor_n(1, &as_of), dangling()),
            AnchorFreshness::new(anchor_n(2, &as_of), dangling()),
        ];
        let distribution = build_distribution(&anchors);
        let attestation_sla = compute_attestation_sla(&ns);
        let coverage_ratio = compute_coverage_ratio(&distribution, anchors.len());
        assert!((attestation_sla - 1.0).abs() < f64::EPSILON);
        assert!(coverage_ratio.abs() < f64::EPSILON);
        assert!((attestation_sla - coverage_ratio).abs() > 0.5, "the two ratios must be free to diverge, not lockstep");
    }

    // ======================================================================
    // MapFrame::new — construction, scope, generation, empty-map.
    // ======================================================================

    #[test]
    fn map_frame_new_stamps_the_canonical_schema_tag() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.schema, SCHEMA_TAG);
    }

    #[test]
    fn map_frame_new_advisory_is_always_true() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::Recall, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(frame.advisory);
    }

    #[test]
    fn map_frame_generation_matches_the_supplied_commit_id() {
        let as_of = commit("deadbeef");
        let frame = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.generation, as_of);
    }

    #[test]
    fn map_frame_generation_matches_a_real_federated_graphs_as_of() {
        let as_of = commit("cafebabe");
        let graph = build_graph_with(vec![anchor_n(1, &as_of)], &as_of);
        let frame = MapFrame::new(graph.as_of().clone(), FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(&frame.generation, graph.as_of());
    }

    #[test]
    fn map_frame_new_full_map_scope_is_set() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.scope, FrameScope::FullMap);
    }

    #[test]
    fn map_frame_new_recall_scope_is_set() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::Recall, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.scope, FrameScope::Recall);
    }

    #[test]
    fn frame_scope_full_map_and_recall_are_distinct() {
        assert_ne!(FrameScope::FullMap, FrameScope::Recall);
    }

    #[test]
    fn frame_scope_serializes_to_the_expected_json_tags() {
        assert_eq!(serde_json::to_value(FrameScope::FullMap).expect("serializes"), serde_json::json!("FullMap"));
        assert_eq!(serde_json::to_value(FrameScope::Recall).expect("serializes"), serde_json::json!("Recall"));
    }

    #[test]
    fn empty_map_frame_has_zero_anchors() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(frame.body.anchors.is_empty());
    }

    #[test]
    fn empty_map_frame_attestation_sla_is_one() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!((frame.body.attestation_sla - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn empty_map_frame_coverage_ratio_is_one() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!((frame.body.coverage_ratio - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn empty_map_frame_worst_observed_is_empty_string() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.body.worst_observed, "");
    }

    #[test]
    fn empty_map_frame_distribution_is_empty() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(frame.body.source_mode_distribution.is_empty());
    }

    #[test]
    fn non_empty_map_frame_carries_every_supplied_anchor() {
        let as_of = commit("abcd1234");
        let anchors = vec![(anchor_n(1, &as_of), fresh_at_head()), (anchor_n(2, &as_of), dangling())];
        let frame = MapFrame::new(as_of, FrameScope::FullMap, anchors, Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.body.anchors.len(), 2);
    }

    // ======================================================================
    // truncated_below_complete.
    // ======================================================================

    #[test]
    fn truncated_below_complete_defaults_to_false() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(!frame.body.truncated_below_complete);
    }

    #[test]
    fn with_truncated_below_complete_sets_true() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space())
            .expect("builds")
            .with_truncated_below_complete(true)
            .expect("recomputes digest");
        assert!(frame.body.truncated_below_complete);
    }

    #[test]
    fn with_truncated_below_complete_false_is_a_no_op_on_the_flag() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space())
            .expect("builds")
            .with_truncated_below_complete(false)
            .expect("recomputes digest");
        assert!(!frame.body.truncated_below_complete);
    }

    #[test]
    fn truncated_below_complete_is_present_in_json_even_at_its_default_value() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let value = serde_json::to_value(&frame.body).expect("serializes");
        let object = value.as_object().expect("object");
        assert_eq!(object.get("truncated_below_complete"), Some(&serde_json::json!(false)));
    }

    // ======================================================================
    // served_from_cache (F5a, wave-C3 `cache` module).
    // ======================================================================

    #[test]
    fn served_from_cache_defaults_to_false() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(!frame.body.served_from_cache);
    }

    #[test]
    fn with_served_from_cache_sets_true() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space())
            .expect("builds")
            .with_served_from_cache(true)
            .expect("recomputes digest");
        assert!(frame.body.served_from_cache);
    }

    #[test]
    fn with_served_from_cache_false_is_a_no_op_on_the_flag() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space())
            .expect("builds")
            .with_served_from_cache(false)
            .expect("recomputes digest");
        assert!(!frame.body.served_from_cache);
    }

    #[test]
    fn served_from_cache_is_present_in_json_even_at_its_default_value() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let value = serde_json::to_value(&frame.body).expect("serializes");
        let object = value.as_object().expect("object");
        assert_eq!(object.get("served_from_cache"), Some(&serde_json::json!(false)));
    }

    #[test]
    fn digest_changes_when_served_from_cache_flips() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let before = frame.digest.clone();
        let after = frame.with_served_from_cache(true).expect("recomputes").digest;
        assert_ne!(before, after, "a single-field body mutation must change the digest");
    }

    #[test]
    fn with_served_from_cache_false_on_an_already_false_frame_leaves_the_digest_unchanged() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let before = frame.digest.clone();
        let after = frame.with_served_from_cache(false).expect("recomputes").digest;
        assert_eq!(before, after, "setting the flag to the value it already held must not change the digest");
    }

    #[test]
    fn with_served_from_cache_true_then_false_round_trips_the_digest() {
        let as_of = commit("abcd1234");
        let original = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let original_digest = original.digest.clone();
        let round_tripped = original.with_served_from_cache(true).expect("recomputes").with_served_from_cache(false).expect("recomputes again");
        assert_eq!(round_tripped.digest, original_digest);
    }

    #[test]
    fn with_served_from_cache_does_not_disturb_truncated_below_complete() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space())
            .expect("builds")
            .with_truncated_below_complete(true)
            .expect("recomputes")
            .with_served_from_cache(true)
            .expect("recomputes again");
        assert!(frame.body.truncated_below_complete, "an unrelated builder call must never reset a previously set flag");
        assert!(frame.body.served_from_cache);
    }

    // ======================================================================
    // digest — determinism, re-derivability, and single-field mutation.
    // ======================================================================

    #[test]
    fn digest_is_deterministic_across_repeated_identical_builds() {
        let as_of = commit("abcd1234");
        let anchors = vec![(anchor_n(1, &as_of), fresh_at_head())];
        let ns = negative_space(1, Vec::new());
        let first = MapFrame::new(as_of.clone(), FrameScope::FullMap, anchors.clone(), Vec::new(), ns.clone()).expect("builds");
        let second = MapFrame::new(as_of, FrameScope::FullMap, anchors, Vec::new(), ns).expect("builds");
        assert_eq!(first.digest, second.digest);
    }

    #[test]
    fn digest_re_derives_byte_identically_via_an_independent_recomputation() {
        let as_of = commit("abcd1234");
        let anchors = vec![(anchor_n(1, &as_of), fresh_at_head()), (anchor_n(2, &as_of), dangling())];
        let frame = MapFrame::new(as_of, FrameScope::FullMap, anchors, Vec::new(), empty_negative_space()).expect("builds");

        let independently_recomputed = frame_digest(&frame.body).expect("recomputes");
        assert_eq!(frame.digest, independently_recomputed);

        // And once more, entirely by hand, calling the same primitives this
        // module's own `frame_digest` calls — the "advisory-not-
        // authoritative proof" this module's own doc comment promises.
        let canonical = serde_json::to_vec(&frame.body).expect("serializes");
        let raw = blake3_len_framed(&[canonical.as_slice()]);
        assert_eq!(frame.digest, hex_encode(&raw));
    }

    #[test]
    fn digest_is_a_64_character_lowercase_hex_string() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.digest.len(), 64);
        assert!(frame.digest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn digest_changes_when_truncated_below_complete_flips() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let before = frame.digest.clone();
        let after = frame.with_truncated_below_complete(true).expect("recomputes").digest;
        assert_ne!(before, after, "a single-field body mutation must change the digest");
    }

    #[test]
    fn digest_changes_when_a_single_anchors_freshness_variant_differs() {
        let as_of = commit("abcd1234");
        let anchor = anchor_n(1, &as_of);
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, vec![(anchor.clone(), fresh_at_head())], Vec::new(), empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of, FrameScope::FullMap, vec![(anchor, dangling())], Vec::new(), empty_negative_space()).expect("builds");
        assert_ne!(frame_a.digest, frame_b.digest);
    }

    #[test]
    fn digest_is_unaffected_by_scope_or_generation_only_the_body_matters() {
        let anchors = vec![(anchor_n(1, &commit("abcd1234")), fresh_at_head())];
        let ns = empty_negative_space();
        let frame_a = MapFrame::new(commit("abcd1234"), FrameScope::FullMap, anchors.clone(), Vec::new(), ns.clone()).expect("builds");
        let frame_b = MapFrame::new(commit("deadbeef"), FrameScope::Recall, anchors, Vec::new(), ns).expect("builds");
        assert_eq!(frame_a.digest, frame_b.digest, "digest hashes the body only, never schema/generation/advisory/scope");
    }

    #[test]
    fn digest_differs_for_genuinely_different_negative_space_reports() {
        let as_of = commit("abcd1234");
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), Vec::new(), negative_space(3, vec![severed_ear(&as_of, 1, OrphanBoundary::Committed)])).expect("builds");
        assert_ne!(frame_a.digest, frame_b.digest);
    }

    // ======================================================================
    // FrameMeta — round-trip, projection, accept-gate.
    // ======================================================================

    #[test]
    fn frame_meta_round_trips_serialize_then_deserialize() {
        let meta = FrameMeta {
            schema: SCHEMA_TAG.to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 3,
            total_exact_anchors: 10,
            scope: FrameScope::FullMap,
        };
        let json = serde_json::to_string(&meta).expect("serializes");
        let parsed: FrameMeta = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(meta, parsed);
    }

    #[test]
    fn map_frame_to_meta_projects_every_header_field() {
        let as_of = commit("abcd1234");
        let anchors = vec![(anchor_n(1, &as_of), fresh_at_head())];
        let ns = negative_space(4, vec![severed_ear(&as_of, 9, OrphanBoundary::InFlight)]);
        let frame = MapFrame::new(as_of.clone(), FrameScope::Recall, anchors, Vec::new(), ns).expect("builds");
        let meta = frame.to_meta();

        assert_eq!(meta.schema, frame.schema);
        assert_eq!(meta.generation, as_of.to_string());
        assert_eq!(meta.digest, frame.digest);
        assert_eq!(meta.orphan_count, frame.body.negative_space.orphan_count);
        assert_eq!(meta.total_exact_anchors, frame.body.negative_space.total_exact_anchors);
        assert_eq!(meta.scope, frame.scope);
    }

    #[test]
    fn frame_meta_verify_schema_accepts_the_canonical_tag() {
        let meta = FrameMeta {
            schema: SCHEMA_TAG.to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 0,
            total_exact_anchors: 0,
            scope: FrameScope::FullMap,
        };
        assert!(meta.verify_schema().is_ok());
    }

    #[test]
    fn frame_meta_verify_schema_fails_closed_on_an_unknown_major() {
        let meta = FrameMeta {
            schema: "habitat.map.frame.v7".to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 0,
            total_exact_anchors: 0,
            scope: FrameScope::FullMap,
        };
        assert!(meta.verify_schema().is_err());
    }

    #[test]
    fn frame_meta_deserialize_rejects_a_json_object_missing_a_field() {
        let malformed = serde_json::json!({
            "schema": SCHEMA_TAG,
            "generation": "abcd1234",
            "digest": "0".repeat(64),
            "orphan_count": 0,
            // total_exact_anchors and scope deliberately omitted
        });
        let result: Result<FrameMeta, _> = serde_json::from_value(malformed);
        assert!(result.is_err());
    }

    #[test]
    fn frame_meta_json_contains_expected_top_level_keys() {
        let meta = FrameMeta {
            schema: SCHEMA_TAG.to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 0,
            total_exact_anchors: 0,
            scope: FrameScope::FullMap,
        };
        let value = serde_json::to_value(&meta).expect("serializes");
        let object = value.as_object().expect("object");
        for key in ["schema", "generation", "digest", "orphan_count", "total_exact_anchors", "scope"] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn frame_meta_scope_round_trips_both_variants() {
        for scope in [FrameScope::FullMap, FrameScope::Recall] {
            let meta = FrameMeta {
                schema: SCHEMA_TAG.to_string(),
                generation: "abcd1234".to_string(),
                digest: "0".repeat(64),
                orphan_count: 0,
                total_exact_anchors: 0,
                scope,
            };
            let json = serde_json::to_string(&meta).expect("serializes");
            let parsed: FrameMeta = serde_json::from_str(&json).expect("deserializes");
            assert_eq!(parsed.scope, scope);
        }
    }

    #[test]
    fn frame_meta_never_carries_an_anchors_or_freshness_key() {
        let meta = FrameMeta {
            schema: SCHEMA_TAG.to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 0,
            total_exact_anchors: 0,
            scope: FrameScope::FullMap,
        };
        let value = serde_json::to_value(&meta).expect("serializes");
        let object = value.as_object().expect("object");
        assert!(!object.contains_key("anchors"));
        assert!(!object.contains_key("freshness"));
        assert!(!object.contains_key("body"));
    }

    #[test]
    fn frame_meta_clone_is_equal() {
        let meta = FrameMeta {
            schema: SCHEMA_TAG.to_string(),
            generation: "abcd1234".to_string(),
            digest: "0".repeat(64),
            orphan_count: 0,
            total_exact_anchors: 0,
            scope: FrameScope::FullMap,
        };
        let cloned = meta.clone();
        assert_eq!(meta, cloned);
    }

    // ======================================================================
    // JSON field-shape stability.
    // ======================================================================

    #[test]
    fn map_frame_json_contains_expected_top_level_keys() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let value = serde_json::to_value(&frame).expect("serializes");
        let object = value.as_object().expect("object");
        for key in ["schema", "generation", "advisory", "scope", "body", "digest"] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn map_frame_body_json_contains_expected_keys() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let value = serde_json::to_value(&frame.body).expect("serializes");
        let object = value.as_object().expect("object");
        for key in [
            "anchors",
            "edges",
            "attestation_sla",
            "negative_space",
            "truncated_below_complete",
            "source_mode_distribution",
            "coverage_ratio",
            "worst_observed",
        ] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn map_frame_advisory_field_serializes_as_json_true() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let value = serde_json::to_value(&frame).expect("serializes");
        assert_eq!(value["advisory"], serde_json::json!(true));
    }

    #[test]
    fn map_frame_serializes_to_nonempty_json_end_to_end() {
        let as_of = commit("abcd1234");
        let anchors = vec![(anchor_n(1, &as_of), fresh_at_head()), (anchor_n(2, &as_of), dangling())];
        let ns = negative_space(3, vec![severed_ear(&as_of, 9, OrphanBoundary::Committed)]);
        let frame = MapFrame::new(as_of, FrameScope::Recall, anchors, Vec::new(), ns).expect("builds");
        let json = serde_json::to_string(&frame).expect("serializes");
        assert!(!json.is_empty());
        assert!(json.contains("habitat.map.frame.v1"));
    }

    // ======================================================================
    // Derives / robustness.
    // ======================================================================

    #[test]
    fn map_frame_debug_is_nonempty() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(!format!("{frame:?}").is_empty());
    }

    #[test]
    fn map_frame_clone_preserves_every_field() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let cloned = frame.clone();
        assert_eq!(frame, cloned);
    }

    #[test]
    fn map_frame_body_partial_eq_holds_for_identically_constructed_bodies() {
        let as_of = commit("abcd1234");
        let anchors = vec![(anchor_n(1, &as_of), fresh_at_head())];
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, anchors.clone(), Vec::new(), empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of, FrameScope::FullMap, anchors, Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame_a.body, frame_b.body);
    }

    #[test]
    fn two_frames_with_different_anchor_sets_are_not_equal() {
        let as_of = commit("abcd1234");
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, vec![(anchor_n(1, &as_of), fresh_at_head())], Vec::new(), empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of.clone(), FrameScope::FullMap, vec![(anchor_n(2, &as_of), fresh_at_head())], Vec::new(), empty_negative_space()).expect("builds");
        assert_ne!(frame_a, frame_b);
    }

    #[test]
    fn ratio_of_handles_a_zero_denominator_as_vacuous_truth() {
        assert!((ratio_of(0, 0) - 1.0).abs() < f64::EPSILON);
        assert!((ratio_of(5, 0) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn ratio_of_computes_an_exact_fraction() {
        assert!((ratio_of(3, 4) - 0.75).abs() < f64::EPSILON);
        assert!((ratio_of(0, 4)).abs() < f64::EPSILON);
        assert!((ratio_of(4, 4) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn a_large_batch_of_anchors_all_appear_in_the_frame_and_the_distribution_agrees() {
        let as_of = commit("abcd1234");
        let anchors: Vec<(Anchor, Freshness)> = (0..40)
            .map(|i| {
                let freshness = if i % 4 == 0 { dangling() } else { fresh_at_head() };
                (anchor_n(i, &as_of), freshness)
            })
            .collect();
        let frame = MapFrame::new(as_of, FrameScope::FullMap, anchors, Vec::new(), empty_negative_space()).expect("builds");
        assert_eq!(frame.body.anchors.len(), 40);
        let total: usize = frame.body.source_mode_distribution.values().sum();
        assert_eq!(total, 40);
        assert_eq!(frame.body.source_mode_distribution.get("Dangling").copied(), Some(10));
        assert_eq!(frame.body.source_mode_distribution.get("FreshAtHead").copied(), Some(30));
    }

    // ======================================================================
    // B3 — FrameEdge + MapFrameBody::edges.
    // ======================================================================

    /// A real, derivation-backed [`AnchorId`] for these tests (mirrors
    /// `edge.rs`'s own `sample_anchor_id` idiom — never a fabricated byte
    /// array).
    fn edge_anchor_id(name: &str) -> AnchorId {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap/src/frame.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        }
        .anchor_id()
    }

    fn sample_edge(from: &str, to: &str, rel: Relation, provenance: Provenance) -> Edge {
        Edge::new(edge_anchor_id(from), edge_anchor_id(to), rel, provenance).expect("legal test edge")
    }

    #[test]
    fn from_edge_preserves_from() {
        let edge = sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural);
        let fe = FrameEdge::from_edge(&edge);
        assert_eq!(fe.from, edge.from());
    }

    #[test]
    fn from_edge_preserves_to() {
        let edge = sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural);
        let fe = FrameEdge::from_edge(&edge);
        assert_eq!(fe.to, edge.to());
    }

    #[test]
    fn from_edge_preserves_relation() {
        let edge = sample_edge("a", "b", Relation::Governs, Provenance::RunbookFsm);
        let fe = FrameEdge::from_edge(&edge);
        assert_eq!(fe.relation, Relation::Governs);
    }

    #[test]
    fn from_edge_preserves_provenance() {
        let edge = sample_edge("a", "b", Relation::Governs, Provenance::RunbookFsm);
        let fe = FrameEdge::from_edge(&edge);
        assert_eq!(fe.provenance, Provenance::RunbookFsm);
    }

    #[test]
    fn from_edge_projects_an_attestation_relation_faithfully() {
        let edge = sample_edge("attester", "attested", Relation::Attests, Provenance::ReceiptChain);
        let fe = FrameEdge::from_edge(&edge);
        assert_eq!(fe.relation, Relation::Attests);
        assert_eq!(fe.provenance, Provenance::ReceiptChain);
    }

    #[test]
    fn from_edge_projects_a_selfmap_edge_faithfully() {
        // D-SELF: a SelfMap edge is legal as long as its relation is not
        // attestation-bearing (Edge::new's own refusal, edge.rs) -- the
        // projection must still carry that provenance through unchanged.
        let edge = sample_edge("map", "habitat-coordinate", Relation::Documents, Provenance::SelfMap);
        let fe = FrameEdge::from_edge(&edge);
        assert_eq!(fe.provenance, Provenance::SelfMap);
    }

    #[test]
    fn frame_edge_json_contains_expected_keys() {
        let edge = sample_edge("a", "b", Relation::Tests, Provenance::CodeStructural);
        let fe = FrameEdge::from_edge(&edge);
        let value = serde_json::to_value(&fe).expect("serializes");
        let object = value.as_object().expect("object");
        for key in ["from", "to", "relation", "provenance"] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn frame_edge_relation_serializes_as_the_variant_name() {
        let edge = sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural);
        let fe = FrameEdge::from_edge(&edge);
        let value = serde_json::to_value(&fe).expect("serializes");
        assert_eq!(value["relation"], serde_json::json!("Documents"));
    }

    #[test]
    fn frame_edge_provenance_serializes_as_the_variant_name() {
        let edge = sample_edge("a", "b", Relation::Documents, Provenance::JustClassify);
        let fe = FrameEdge::from_edge(&edge);
        let value = serde_json::to_value(&fe).expect("serializes");
        assert_eq!(value["provenance"], serde_json::json!("JustClassify"));
    }

    #[test]
    fn frame_edge_partial_eq_is_sensitive_to_from() {
        let a = FrameEdge::from_edge(&sample_edge("x1", "shared-to", Relation::Documents, Provenance::CodeStructural));
        let b = FrameEdge::from_edge(&sample_edge("x2", "shared-to", Relation::Documents, Provenance::CodeStructural));
        assert_ne!(a, b);
    }

    #[test]
    fn frame_edge_partial_eq_is_sensitive_to_to() {
        let a = FrameEdge::from_edge(&sample_edge("shared-from", "y1", Relation::Documents, Provenance::CodeStructural));
        let b = FrameEdge::from_edge(&sample_edge("shared-from", "y2", Relation::Documents, Provenance::CodeStructural));
        assert_ne!(a, b);
    }

    #[test]
    fn frame_edge_partial_eq_is_sensitive_to_relation() {
        let a = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        let b = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Implements, Provenance::CodeStructural));
        assert_ne!(a, b);
    }

    #[test]
    fn frame_edge_partial_eq_is_sensitive_to_provenance() {
        let a = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        let b = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::JustClassify));
        assert_ne!(a, b);
    }

    #[test]
    fn frame_edge_clone_produces_an_equal_value() {
        let fe = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        assert_eq!(fe.clone(), fe);
    }

    #[test]
    fn frame_edge_debug_is_nonempty() {
        let fe = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        assert!(!format!("{fe:?}").is_empty());
    }

    #[test]
    fn frame_edge_is_usable_as_a_hashset_member_for_first_seen_dedup() {
        let a = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        let a_again = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        let c = FrameEdge::from_edge(&sample_edge("c", "d", Relation::Documents, Provenance::CodeStructural));
        let mut set: HashSet<FrameEdge> = HashSet::new();
        assert!(set.insert(a));
        assert!(!set.insert(a_again), "an identical FrameEdge must not insert twice into a HashSet");
        assert!(set.insert(c));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn map_frame_carries_supplied_edges_recall_scope() {
        let as_of = commit("abcd1234");
        let edges = vec![
            FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural)),
            FrameEdge::from_edge(&sample_edge("b", "c", Relation::Implements, Provenance::CodeStructural)),
        ];
        let frame = MapFrame::new(as_of, FrameScope::Recall, Vec::new(), edges.clone(), empty_negative_space()).expect("builds");
        assert_eq!(frame.body.edges, edges);
        assert_eq!(frame.scope, FrameScope::Recall);
    }

    #[test]
    fn map_frame_carries_supplied_edges_full_map_scope() {
        let as_of = commit("abcd1234");
        let edges = vec![
            FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural)),
            FrameEdge::from_edge(&sample_edge("b", "c", Relation::Implements, Provenance::CodeStructural)),
            FrameEdge::from_edge(&sample_edge("c", "d", Relation::Governs, Provenance::RunbookFsm)),
        ];
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), edges.clone(), empty_negative_space()).expect("builds");
        assert_eq!(frame.body.edges.len(), 3);
        assert_eq!(frame.body.edges, edges);
        assert_eq!(frame.scope, FrameScope::FullMap);
    }

    #[test]
    fn map_frame_with_no_supplied_edges_has_an_empty_edges_vec() {
        let as_of = commit("abcd1234");
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        assert!(frame.body.edges.is_empty());
    }

    #[test]
    fn digest_changes_when_a_single_edges_relation_differs() {
        let as_of = commit("abcd1234");
        let edges_a = vec![FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural))];
        let edges_b = vec![FrameEdge::from_edge(&sample_edge("a", "b", Relation::Implements, Provenance::CodeStructural))];
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), edges_a, empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), edges_b, empty_negative_space()).expect("builds");
        assert_ne!(frame_a.digest, frame_b.digest, "a changed edge relation must change the digest");
    }

    #[test]
    fn digest_changes_when_edges_go_from_empty_to_present() {
        let as_of = commit("abcd1234");
        let edges = vec![FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural))];
        let frame_empty = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), Vec::new(), empty_negative_space()).expect("builds");
        let frame_with_edges = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), edges, empty_negative_space()).expect("builds");
        assert_ne!(frame_empty.digest, frame_with_edges.digest, "edges-present vs edges-empty must produce different digests");
    }

    #[test]
    fn digest_is_identical_for_identical_edges_in_identical_order() {
        let as_of = commit("abcd1234");
        let edges_a = vec![
            FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural)),
            FrameEdge::from_edge(&sample_edge("b", "c", Relation::Implements, Provenance::CodeStructural)),
        ];
        let edges_b = vec![
            FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural)),
            FrameEdge::from_edge(&sample_edge("b", "c", Relation::Implements, Provenance::CodeStructural)),
        ];
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), edges_a, empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), edges_b, empty_negative_space()).expect("builds");
        assert_eq!(frame_a.digest, frame_b.digest);
    }

    #[test]
    fn digest_differs_when_edge_order_differs() {
        // The digest hashes the canonical JSON serialization of the body,
        // which preserves `Vec` insertion order (see `frame_digest`'s own
        // doc comment) -- two frames carrying the same two edges in
        // opposite order are not guaranteed to hash identically, and this
        // crate never claims order-insensitivity for `MapFrameBody::edges`
        // (the caller, not this module, owns producing a deterministic
        // order -- see this module's own top-of-file doc comment).
        let as_of = commit("abcd1234");
        let e1 = FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural));
        let e2 = FrameEdge::from_edge(&sample_edge("b", "c", Relation::Implements, Provenance::CodeStructural));
        let frame_a = MapFrame::new(as_of.clone(), FrameScope::FullMap, Vec::new(), vec![e1.clone(), e2.clone()], empty_negative_space()).expect("builds");
        let frame_b = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), vec![e2, e1], empty_negative_space()).expect("builds");
        assert_ne!(frame_a.digest, frame_b.digest, "edge order is part of the hashed canonical body");
    }

    #[test]
    fn frame_meta_never_carries_an_edges_key() {
        let as_of = commit("abcd1234");
        let edges = vec![FrameEdge::from_edge(&sample_edge("a", "b", Relation::Documents, Provenance::CodeStructural))];
        let frame = MapFrame::new(as_of, FrameScope::FullMap, Vec::new(), edges, empty_negative_space()).expect("builds");
        let meta = frame.to_meta();
        let value = serde_json::to_value(&meta).expect("serializes");
        let object = value.as_object().expect("object");
        assert!(!object.contains_key("edges"), "FrameMeta must stay the minimal non-authoritative header");
    }

    #[test]
    fn map_frame_body_json_edges_array_reflects_supplied_edges() {
        let as_of = commit("abcd1234");
        let edges = vec![FrameEdge::from_edge(&sample_edge("a", "b", Relation::Tests, Provenance::CodeStructural))];
        let frame = MapFrame::new(as_of, FrameScope::Recall, Vec::new(), edges, empty_negative_space()).expect("builds");
        let value = serde_json::to_value(&frame.body).expect("serializes");
        let edges_json = value["edges"].as_array().expect("edges is a JSON array");
        assert_eq!(edges_json.len(), 1);
        assert_eq!(edges_json[0]["relation"], serde_json::json!("Tests"));
    }
}
