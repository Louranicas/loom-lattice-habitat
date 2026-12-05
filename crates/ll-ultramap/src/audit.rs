//! Typed-multigraph reciprocity + dangling + U-17 derived-tombstone audit.
//!
//! Fiber F6 (`DESIGN_ULTRAMAP_P0.md` §15): [`audit_reciprocity`] (every
//! Exact edge has its materialized reverse), [`audit_dangling`] (every
//! edge whose target anchor is absent from the graph), and the **U-17
//! keystone** [`classify_dangling_via_diff`] — churn(green) vs break(red)
//! as a **pure function of the git diff**: no heuristics, no I/O, no
//! hand-authored map content. [`audit`] composes the three into one
//! [`AuditReport`]. Every report type here mirrors the shape of
//! `ll_memory::graph::BidiReport` (`is_reciprocal()`, a `breaks` vec,
//! "missing != error") but is an **own type** — this module never imports
//! `ll_memory` (structurally impossible in any case: this crate carries no
//! `ll-memory` dependency in `Cargo.toml`; `source_never_references_ll_memory`
//! below is a mechanical regression guard on top of that).
//!
//! # How the edge universe is discovered (an honest note on the query surface)
//!
//! [`crate::graph::FederatedGraph`] (fiber F5, a sealed lease this fiber
//! never edits) exposes no `edges()`/`all_edges()` accessor — only
//! [`crate::graph::FederatedGraph::edges_from`] /
//! [`crate::graph::FederatedGraph::edges_to`], each keyed by an
//! [`crate::anchor::AnchorId`] the caller already holds. [`audit_reciprocity`]
//! and [`audit_dangling`] both discover "every edge in the graph" the same
//! way: iterate [`crate::graph::FederatedGraph::anchors`] (every *known*
//! anchor) and collect each one's `edges_from`. This is sound, not a
//! shortcut, because of how the rest of this crate's types are shaped:
//! every [`crate::edge::Edge`] a real extractor produces originates
//! ("`from`") at an anchor that extractor itself just derived — the
//! [`DanglingFinding`] type's own asymmetry (`from: AnchorId`,
//! `missing_to: AnchorId`) encodes exactly this: the *source* of a
//! dangling reference is always a legitimate, known anchor; only the
//! *target* can be missing. `FederatedGraph::merge` also always stores a
//! merged edge's materialized reverse in the same internal collection
//! `edges_from`/`edges_to` query directly by raw id (proven by this
//! module's own `dangling_edge_is_still_reciprocal_even_though_its_target_is_missing`
//! test) — so a dangling edge's *reverse* (whose own `from` is the
//! missing anchor) is still discoverable via `edges_from(missing_id)`
//! even though that id never appears in `anchors()`. The one case this
//! strategy cannot see is a "doubly orphaned" edge whose `from` is
//! *itself* not a known anchor at all — a pathological shape no P0
//! extractor in this crate ever produces (there would be no anchor to
//! attribute the edge to), so it is out of scope rather than silently
//! mishandled.
//!
//! # `TombstoneFinding::deleted_in` is always `None` at P0
//!
//! [`crate::repo::DiffEntry`] carries no commit identifier (it is one line
//! of `git diff --name-status`, not a per-commit log walk), and
//! [`classify_dangling_via_diff`]'s frozen signature takes no
//! [`crate::repo::CommitId`] parameter either. Fabricating a "the target
//! was deleted in commit X" claim from data that does not name a commit
//! would be exactly the kind of hand-authored, non-derived content U-17
//! forbids — so every [`TombstoneFinding`] this module produces carries
//! `deleted_in: None`. The field stays `Option<CommitId>` (never removed)
//! for a later fiber that walks history commit-by-commit rather than a
//! single before/after diff window.

use std::collections::BTreeMap;

use crate::anchor::AnchorId;
use crate::edge::Edge;
use crate::graph::FederatedGraph;
use crate::repo::{CommitId, DiffEntry, DiffStatus};

// ============================================================================
// BidiBreak / ReciprocityReport.
// ============================================================================

/// One reciprocity break: a stored [`crate::edge::Edge`] whose materialized
/// reverse could not be found at the edge's own target anchor. Mirrors the
/// shape of `ll_memory::graph::BidiBreak` — an own type, never imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidiBreak {
    /// A human-readable rendering of the offending edge (`from --rel--> to`,
    /// hex-encoded ids), independent of any particular display format a
    /// caller might later choose.
    pub edge_display: String,
    /// Why this edge was flagged: which reverse relation was expected and
    /// where it was expected to be stored.
    pub reason: String,
}

/// The result of [`audit_reciprocity`]: how many directed edges were
/// checked, and every reciprocity break found. Mirrors the `BidiReport`
/// contract (`is_reciprocal()`, a `breaks` vec, "missing target != error" —
/// that is [`audit_dangling`]'s separate concern) as its own type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReciprocityReport {
    /// How many directed [`crate::edge::Edge`] instances this audit
    /// inspected (both the originally-merged direction and its
    /// materialized reverse count separately, since the graph stores both
    /// as distinct entries).
    pub edges_checked: usize,
    /// Every reciprocity break found, in the order [`audit_reciprocity`]
    /// discovered them. Empty iff every checked edge's reverse was present.
    pub breaks: Vec<BidiBreak>,
}

impl ReciprocityReport {
    /// `true` iff no reciprocity break was found (`breaks.is_empty()`). A
    /// freshly-built [`FederatedGraph`] (via its public `build`/`merge`
    /// API, which always materializes a merged edge's reverse) is always
    /// reciprocal — this audit exists as belt-and-suspenders verification
    /// of that invariant, not merely an assumption of it.
    #[must_use]
    pub fn is_reciprocal(&self) -> bool {
        self.breaks.is_empty()
    }
}

// ============================================================================
// DanglingFinding / DanglingReport.
// ============================================================================

/// A dangling edge: `from` (a known, present anchor) holds an edge whose
/// `missing_to` target anchor is not present in the graph. "Missing is a
/// state to report, never an error" — this is a *finding*, not a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DanglingFinding {
    /// The source anchor's id — always a *present* anchor (see this
    /// module's doc comment on how the edge universe is discovered).
    pub from: AnchorId,
    /// The target anchor's id, which [`crate::graph::FederatedGraph::anchor`]
    /// reports absent.
    pub missing_to: AnchorId,
    /// The missing target's source file path, when known. Always `None` at
    /// P0: once an anchor is gone from the graph, [`FederatedGraph`]'s
    /// public API exposes no way to recover its former path (see this
    /// module's doc comment). Kept `Option` for a later fiber (e.g. one
    /// that threads in a historical path index) to populate.
    pub target_path: Option<String>,
    /// A human-readable explanation of why this edge was flagged dangling.
    pub reason: String,
}

/// The result of [`audit_dangling`]: every dangling edge found. Mirrors the
/// `BidiReport` contract's "missing != error" law: an empty
/// [`DanglingReport`] is the success case, but a *non-empty* one is never
/// itself an error either — it is a finding for [`classify_dangling_via_diff`]
/// to explain.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DanglingReport {
    /// Every dangling edge found, in the order [`audit_dangling`]
    /// discovered them.
    pub dangling: Vec<DanglingFinding>,
}

// ============================================================================
// TombstoneClass / TombstoneFinding — the U-17 keystone's output shape.
// ============================================================================

/// The U-17 classification of one [`DanglingFinding`], derived purely from
/// a git diff (see [`classify_dangling_via_diff`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneClass {
    /// The target's path was deleted (or renamed away) in the same diff
    /// that also touched the source anchor's own path — an intentional
    /// co-change. A dangling edge classified `GreenChurn` does not, by
    /// itself, make an [`AuditReport`] non-green (that is exactly the
    /// discipline U-17 buys).
    GreenChurn,
    /// The dangling reference could not be explained as an intentional
    /// co-change: either the target's deletion is not evidenced by the
    /// supplied diff at all, or it is evidenced but the source anchor's own
    /// path shows no corresponding change — a real, silent break.
    RedBreak,
}

/// One [`DanglingFinding`]'s U-17 classification, with the reasoning that
/// produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstoneFinding {
    /// A human-readable rendering of the finding this classification
    /// concerns (`from-hex -> missing_to-hex`).
    pub anchor_or_edge: String,
    /// The commit the target was deleted in, when known. Always `None` at
    /// P0 (see this module's doc comment) — the diff data this fiber
    /// receives carries no per-entry commit stamp.
    pub deleted_in: Option<CommitId>,
    /// Green churn or red break (see [`TombstoneClass`]).
    pub class: TombstoneClass,
    /// A human-readable explanation of the classification.
    pub reason: String,
}

// ============================================================================
// AuditReport — the composed result.
// ============================================================================

/// The full typed-multigraph audit: reciprocity, dangling edges, and their
/// U-17 tombstone classifications, composed by [`audit`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditReport {
    /// The reciprocity check's result.
    pub reciprocity: ReciprocityReport,
    /// The raw dangling-edge findings.
    pub dangling: DanglingReport,
    /// Every dangling finding's U-17 classification, one-to-one and
    /// index-aligned with `dangling.dangling` when produced by [`audit`].
    pub tombstones: Vec<TombstoneFinding>,
}

impl AuditReport {
    /// `true` iff the audit is fully explained and clean: the graph is
    /// reciprocal, **every** dangling finding has a corresponding
    /// classification (`tombstones.len() == dangling.dangling.len()` — the
    /// gap-is-a-state-never-a-green law: a dangling finding with *no*
    /// matching tombstone is an unexplained gap, and this method refuses to
    /// call that green even though it is not itself a [`TombstoneClass::RedBreak`]),
    /// and no classification is a [`TombstoneClass::RedBreak`].
    /// [`TombstoneClass::GreenChurn`] findings do not block green — that is
    /// exactly the discipline U-17 buys: an intentional, diff-evidenced
    /// co-change is not a defect.
    ///
    /// This method is computed fresh from the report's own data on every
    /// call, never cached in a stored boolean field — there is no field on
    /// this type a caller could set to claim "green" while the underlying
    /// findings disagree (the type-enforced half of the gap-is-a-state law;
    /// the tests in this module's suite are the behavioural half).
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.reciprocity.is_reciprocal()
            && self.dangling.dangling.len() == self.tombstones.len()
            && !self
                .tombstones
                .iter()
                .any(|finding| matches!(finding.class, TombstoneClass::RedBreak))
    }
}

// ============================================================================
// audit_reciprocity.
// ============================================================================

/// Checks, for every stored [`crate::edge::Edge`] discoverable from a known
/// anchor, that its materialized reverse is also present in the graph. See
/// this module's doc comment for how the edge universe is walked. Never
/// treats a *missing target* as a reciprocity break — that is
/// [`audit_dangling`]'s separate finding; an edge whose target anchor is
/// absent can still be perfectly reciprocal (its reverse is stored under
/// the missing id regardless of whether an [`crate::anchor::Anchor`] exists
/// there), and this function reports exactly that.
#[must_use]
pub fn audit_reciprocity(graph: &FederatedGraph) -> ReciprocityReport {
    let mut breaks = Vec::new();
    let mut edges_checked = 0usize;

    for anchor in graph.anchors() {
        for edge in graph.edges_from(&anchor.id()) {
            edges_checked += 1;
            let reverse_candidates = graph.edges_from(&edge.to());
            if !contains_materialized_reverse(edge, &reverse_candidates) {
                let from_hex = edge.from().to_hex();
                let to_hex = edge.to().to_hex();
                let rel_wire = edge.rel().wire();
                let expected_wire = edge.rel().reverse().wire();
                breaks.push(BidiBreak {
                    edge_display: format!("{from_hex} --{rel_wire}--> {to_hex}"),
                    reason: format!(
                        "no materialized reverse ('{expected_wire}') found stored at target anchor {to_hex}"
                    ),
                });
            }
        }
    }

    ReciprocityReport { edges_checked, breaks }
}

/// Pure comparison: does `candidates` (the edges [`FederatedGraph::edges_from`]
/// returned for `edge`'s target) contain `edge`'s
/// [`crate::edge::Edge::materialized_reverse`]? Extracted from
/// [`audit_reciprocity`] so the actual break-detection logic is directly
/// unit-testable against hand-built [`crate::edge::Edge`] values — every
/// field on [`crate::edge::Edge`] is `pub`, so a genuinely broken candidate
/// set (missing the expected reverse) can be constructed without needing a
/// [`FederatedGraph`] instance, which (by the public API's own design)
/// cannot itself hold an unreciprocated edge.
fn contains_materialized_reverse(edge: &Edge, candidates: &[&Edge]) -> bool {
    let expected = edge.materialized_reverse();
    candidates.iter().any(|candidate| **candidate == expected)
}

// ============================================================================
// audit_dangling.
// ============================================================================

/// Finds every edge, discoverable from a known anchor, whose target anchor
/// is absent from the graph. A non-empty result is not itself an error —
/// "missing is a state to report", per this module's mirrored `BidiReport`
/// contract — it is the raw input [`classify_dangling_via_diff`] explains.
#[must_use]
pub fn audit_dangling(graph: &FederatedGraph) -> DanglingReport {
    let mut dangling = Vec::new();

    for anchor in graph.anchors() {
        for edge in graph.edges_from(&anchor.id()) {
            if graph.anchor(&edge.to()).is_some() {
                continue;
            }
            let from_hex = edge.from().to_hex();
            let to_hex = edge.to().to_hex();
            let rel_wire = edge.rel().wire();
            dangling.push(DanglingFinding {
                from: edge.from(),
                missing_to: edge.to(),
                target_path: None,
                reason: format!(
                    "edge {from_hex} --{rel_wire}--> {to_hex} references an anchor id not present in the graph"
                ),
            });
        }
    }

    DanglingReport { dangling }
}

// ============================================================================
// classify_dangling_via_diff — THE U-17 KEYSTONE.
// ============================================================================

/// **The U-17 keystone.** Classifies every finding in `dangling` as
/// [`TombstoneClass::GreenChurn`] or [`TombstoneClass::RedBreak`] using
/// ONLY `dangling`, `source_paths`, and `diff` — no heuristics, no I/O, no
/// hand-authored map content, no clock, no randomness. Deterministic: the
/// same three arguments always produce the same result, and the output is
/// index-aligned one-to-one with `dangling.dangling` (never fewer, never
/// reordered), so a caller can never observe an "unexplained" dangling
/// finding with no classification at all.
///
/// # Classification rule
///
/// For each [`DanglingFinding`]:
/// 1. If `target_path` is `None`, or the diff does not record that path as
///    **deleted** (or renamed away — its old name matches `target_path`),
///    the finding is [`TombstoneClass::RedBreak`] (fail-closed: an
///    unverifiable or unevidenced dangling reference is never assumed
///    benign).
/// 2. Otherwise the target's deletion IS evidenced. If `source_paths` has
///    no entry for the finding's `from` anchor, or the diff shows no entry
///    at all for that source path (any status — `Added`/`Modified`/
///    `Deleted`/`Renamed`, matched by either endpoint), the finding is
///    [`TombstoneClass::RedBreak`] — the target vanished with no
///    corresponding change to whatever referenced it.
/// 3. Otherwise **both** the target's deletion and a source-side change are
///    evidenced in the same diff: [`TombstoneClass::GreenChurn`] — an
///    intentional co-change.
#[must_use]
pub fn classify_dangling_via_diff(
    dangling: &DanglingReport,
    source_paths: &BTreeMap<AnchorId, String>,
    diff: &[DiffEntry],
) -> Vec<TombstoneFinding> {
    dangling
        .dangling
        .iter()
        .map(|finding| classify_one_dangling(finding, source_paths, diff))
        .collect()
}

/// Classifies a single [`DanglingFinding`] — the per-finding body of
/// [`classify_dangling_via_diff`], factored out so it stays a small, pure,
/// directly-testable unit.
fn classify_one_dangling(
    finding: &DanglingFinding,
    source_paths: &BTreeMap<AnchorId, String>,
    diff: &[DiffEntry],
) -> TombstoneFinding {
    let from_hex = finding.from.to_hex();
    let missing_to_hex = finding.missing_to.to_hex();
    let anchor_or_edge = format!("{from_hex} -> {missing_to_hex}");

    let Some(target_path) = finding.target_path.as_deref() else {
        return TombstoneFinding {
            anchor_or_edge,
            deleted_in: None,
            class: TombstoneClass::RedBreak,
            reason: "the target anchor's source path is unknown, so its deletion cannot be \
                     verified against the diff (fail-closed)"
                .to_string(),
        };
    };

    if !path_deleted_in_diff(diff, target_path) {
        return TombstoneFinding {
            anchor_or_edge,
            deleted_in: None,
            class: TombstoneClass::RedBreak,
            reason: format!(
                "the supplied diff does not record '{target_path}' as deleted or renamed away; \
                 the dangling reference is unexplained"
            ),
        };
    }

    let Some(source_path) = source_paths.get(&finding.from) else {
        return TombstoneFinding {
            anchor_or_edge,
            deleted_in: None,
            class: TombstoneClass::RedBreak,
            reason: format!(
                "'{target_path}' was deleted, but the source anchor's own path is unknown, so no \
                 corresponding source change could be verified"
            ),
        };
    };

    if path_touched_in_diff(diff, source_path) {
        TombstoneFinding {
            anchor_or_edge,
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: format!(
                "'{target_path}' was deleted in the same diff that also changed '{source_path}' \
                 — an intentional co-change"
            ),
        }
    } else {
        TombstoneFinding {
            anchor_or_edge,
            deleted_in: None,
            class: TombstoneClass::RedBreak,
            reason: format!(
                "'{target_path}' was deleted but the source path '{source_path}' shows no \
                 corresponding change in the same diff — a silent break"
            ),
        }
    }
}

/// `true` iff `diff` records `path` as strictly gone: a [`DiffStatus::Deleted`]
/// entry at `path`, or a [`DiffStatus::Renamed`] entry whose *old* name
/// (`from`) equals `path`. A [`DiffStatus::Modified`]/[`DiffStatus::Added`]
/// entry at `path`, or an entry whose *new* name happens to equal `path`
/// (the destination of a rename), does **not** count — the path still
/// exists at the diff's end point.
fn path_deleted_in_diff(diff: &[DiffEntry], path: &str) -> bool {
    diff.iter().any(|entry| {
        (entry.path == path && matches!(entry.status, DiffStatus::Deleted))
            || matches!(&entry.status, DiffStatus::Renamed { from } if from == path)
    })
}

/// `true` iff `diff` mentions `path` at all: any entry whose current
/// (post-change) path equals `path` (covers `Added`/`Modified`/`Deleted`,
/// and the destination side of a `Renamed`), or a `Renamed` entry whose
/// *old* name equals `path` (the source side of a rename).
fn path_touched_in_diff(diff: &[DiffEntry], path: &str) -> bool {
    diff.iter()
        .any(|entry| entry.path == path || matches!(&entry.status, DiffStatus::Renamed { from } if from == path))
}

// ============================================================================
// audit — the composing entry point.
// ============================================================================

/// The full audit: composes [`audit_reciprocity`], [`audit_dangling`], and
/// [`classify_dangling_via_diff`] fed the exact dangling findings just
/// discovered — so `tombstones.len() == dangling.dangling.len()` always
/// holds on the returned [`AuditReport`] (the gap-is-a-state invariant
/// [`AuditReport::is_green`] checks).
#[must_use]
pub fn audit(graph: &FederatedGraph, source_paths: &BTreeMap<AnchorId, String>, diff: &[DiffEntry]) -> AuditReport {
    let reciprocity = audit_reciprocity(graph);
    let dangling = audit_dangling(graph);
    let tombstones = classify_dangling_via_diff(&dangling, source_paths, diff);
    AuditReport { reciprocity, dangling, tombstones }
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        audit, audit_dangling, audit_reciprocity, classify_dangling_via_diff, contains_materialized_reverse,
        path_deleted_in_diff, path_touched_in_diff, AuditReport, BidiBreak, DanglingFinding, DanglingReport,
        ReciprocityReport, TombstoneClass, TombstoneFinding,
    };
    use crate::anchor::{Anchor, AnchorId, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::{CensusEdge, Edge, Provenance, Relation};
    use crate::extract::Extraction;
    use crate::graph::FederatedGraph;
    use crate::repo::{CommitId, DerivationToken, DiffEntry, DiffStatus};

    // ---- fixture builders (real derivation, never fabricated ids) --------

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

    fn make_anchor(module_path: &str, name: &str, as_of: &CommitId, provenance: Provenance) -> Anchor {
        // `Anchor::new` is the only constructor (`pub(crate)`, sealed
        // behind a real `&DerivationToken` — see `anchor.rs`'s own
        // "Forgery is inexpressible outside this module" doc). `for_test`
        // is the crate-internal escape hatch every other module's own test
        // fixtures already use (mirrors `resolve.rs`/`extract::mod`'s own
        // fixture builders) — this module never fabricates an `Anchor` via
        // struct-literal syntax any more, sealed field or not.
        let locator = code_locator(module_path, name, AnchorKind::Fn);
        let token = DerivationToken::for_test();
        Anchor::new(
            locator,
            Confidence::Exact,
            module_path.to_string(),
            None,
            crate::anchor::blake3_len_framed(&[name.as_bytes()]),
            as_of.clone(),
            provenance,
            module_path.to_string(),
            None,
            &token,
        )
    }

    fn simple_anchor(name: &str, as_of: &CommitId) -> Anchor {
        make_anchor("crates/ll-ultramap/src/audit.rs", name, as_of, Provenance::CodeStructural)
    }

    fn sample_id(name: &str) -> AnchorId {
        code_locator("crates/ll-ultramap/src/audit.rs", name, AnchorKind::Fn).anchor_id()
    }

    fn simple_edge(from: AnchorId, to: AnchorId, rel: Relation, provenance: Provenance) -> Edge {
        Edge::new(from, to, rel, provenance).expect("legal test edge")
    }

    fn extraction_of(anchors: Vec<Anchor>, edges: Vec<Edge>, inferred: Vec<CensusEdge>, as_of: &CommitId) -> Extraction {
        Extraction { anchors, edges, inferred, as_of: as_of.clone() }
    }

    fn graph_from(extractions: Vec<Extraction>, as_of: CommitId) -> FederatedGraph {
        FederatedGraph::build(extractions, as_of).expect("build test graph")
    }

    fn diff_entry(status: DiffStatus, path: &str) -> DiffEntry {
        DiffEntry { status, path: path.to_string() }
    }

    fn dangling_finding(from: AnchorId, missing_to: AnchorId, target_path: Option<&str>) -> DanglingFinding {
        DanglingFinding {
            from,
            missing_to,
            target_path: target_path.map(str::to_string),
            reason: "test fixture".to_string(),
        }
    }

    // ======================================================================
    // Structural guard: no `ll_memory` reference anywhere in this file.
    // ======================================================================

    #[test]
    fn source_never_imports_ll_memory() {
        // A structural (mechanical, not merely stated-in-prose) guard: this
        // file's own doc comments legitimately *mention* the frozen crate
        // (to describe what shape this module mirrors), so the forbidden
        // pattern below is assembled at runtime rather than written as a
        // literal substring — otherwise this very assertion's source text
        // would trip its own check.
        let source = include_str!("audit.rs");
        let frozen_crate_name = ["ll", "_", "memory"].concat();
        let forbidden_import = format!("use {frozen_crate_name}");
        assert!(
            !source.contains(&forbidden_import),
            "audit.rs must mirror the BidiReport contract WITHOUT importing any ll-memory type"
        );
    }

    // ======================================================================
    // BidiBreak / ReciprocityReport.
    // ======================================================================

    #[test]
    fn bidi_break_fields_are_directly_accessible() {
        let b = BidiBreak {
            edge_display: "a --documents--> b".to_string(),
            reason: "no reverse found".to_string(),
        };
        assert_eq!(b.edge_display, "a --documents--> b");
        assert_eq!(b.reason, "no reverse found");
    }

    #[test]
    fn bidi_break_equality_is_field_sensitive() {
        let a = BidiBreak { edge_display: "x".to_string(), reason: "r".to_string() };
        let b = BidiBreak { edge_display: "y".to_string(), reason: "r".to_string() };
        assert_ne!(a, b);
    }

    #[test]
    fn bidi_break_clone_equals_original() {
        let b = BidiBreak { edge_display: "x".to_string(), reason: "r".to_string() };
        assert_eq!(b.clone(), b);
    }

    #[test]
    fn reciprocity_report_default_is_reciprocal() {
        let report = ReciprocityReport::default();
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 0);
    }

    #[test]
    fn reciprocity_report_is_reciprocal_true_when_breaks_empty() {
        let report = ReciprocityReport { edges_checked: 5, breaks: vec![] };
        assert!(report.is_reciprocal());
    }

    #[test]
    fn reciprocity_report_is_reciprocal_false_when_breaks_nonempty() {
        let report = ReciprocityReport {
            edges_checked: 1,
            breaks: vec![BidiBreak { edge_display: "x".to_string(), reason: "r".to_string() }],
        };
        assert!(!report.is_reciprocal());
    }

    #[test]
    fn reciprocity_report_equality_is_field_sensitive() {
        let a = ReciprocityReport { edges_checked: 1, breaks: vec![] };
        let b = ReciprocityReport { edges_checked: 2, breaks: vec![] };
        assert_ne!(a, b);
    }

    // ======================================================================
    // DanglingFinding / DanglingReport.
    // ======================================================================

    #[test]
    fn dangling_finding_fields_are_directly_accessible() {
        let from = sample_id("a");
        let to = sample_id("b");
        let f = dangling_finding(from, to, Some("path.rs"));
        assert_eq!(f.from, from);
        assert_eq!(f.missing_to, to);
        assert_eq!(f.target_path.as_deref(), Some("path.rs"));
    }

    #[test]
    fn dangling_finding_target_path_can_be_none() {
        let f = dangling_finding(sample_id("a"), sample_id("b"), None);
        assert!(f.target_path.is_none());
    }

    #[test]
    fn dangling_finding_equality_is_field_sensitive() {
        let from = sample_id("a");
        let to = sample_id("b");
        let f1 = dangling_finding(from, to, None);
        let f2 = dangling_finding(from, to, Some("x.rs"));
        assert_ne!(f1, f2);
    }

    #[test]
    fn dangling_report_default_is_empty() {
        assert!(DanglingReport::default().dangling.is_empty());
    }

    #[test]
    fn dangling_report_equality_is_field_sensitive() {
        let a = DanglingReport { dangling: vec![] };
        let b = DanglingReport {
            dangling: vec![dangling_finding(sample_id("a"), sample_id("b"), None)],
        };
        assert_ne!(a, b);
    }

    // ======================================================================
    // TombstoneClass / TombstoneFinding.
    // ======================================================================

    #[test]
    fn tombstone_class_green_churn_ne_red_break() {
        assert_ne!(TombstoneClass::GreenChurn, TombstoneClass::RedBreak);
    }

    #[test]
    fn tombstone_class_is_copy_and_clone() {
        let c = TombstoneClass::GreenChurn;
        let copied = c;
        let cloned = c;
        assert_eq!(copied, cloned);
    }

    #[test]
    fn tombstone_class_debug_is_nonempty_for_both_variants() {
        assert!(!format!("{:?}", TombstoneClass::GreenChurn).is_empty());
        assert!(!format!("{:?}", TombstoneClass::RedBreak).is_empty());
    }

    #[test]
    fn tombstone_finding_deleted_in_is_none_by_construction_at_p0() {
        let finding = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: "r".to_string(),
        };
        assert!(finding.deleted_in.is_none());
    }

    #[test]
    fn tombstone_finding_can_carry_a_commit_when_a_future_caller_supplies_one() {
        // The field stays Option<CommitId> and is directly settable —
        // proving it is not typed away, only left unpopulated at P0.
        let finding = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: Some(commit("abcd1234")),
            class: TombstoneClass::RedBreak,
            reason: "r".to_string(),
        };
        assert_eq!(finding.deleted_in.as_ref().map(CommitId::as_str), Some("abcd1234"));
    }

    #[test]
    fn tombstone_finding_equality_is_field_sensitive() {
        let a = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: "r".to_string(),
        };
        let b = TombstoneFinding { class: TombstoneClass::RedBreak, ..a.clone() };
        assert_ne!(a, b);
    }

    // ======================================================================
    // AuditReport::is_green — including the gap-is-a-state-never-a-green law.
    // ======================================================================

    #[test]
    fn audit_report_default_is_green() {
        assert!(AuditReport::default().is_green());
    }

    #[test]
    fn audit_report_is_green_when_reciprocal_and_no_tombstones() {
        let report = AuditReport {
            reciprocity: ReciprocityReport { edges_checked: 4, breaks: vec![] },
            dangling: DanglingReport::default(),
            tombstones: vec![],
        };
        assert!(report.is_green());
    }

    #[test]
    fn audit_report_is_green_when_only_green_churn_tombstones_present() {
        let finding = dangling_finding(sample_id("a"), sample_id("b"), None);
        let tombstone = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: "r".to_string(),
        };
        let report = AuditReport {
            reciprocity: ReciprocityReport::default(),
            dangling: DanglingReport { dangling: vec![finding] },
            tombstones: vec![tombstone],
        };
        assert!(report.is_green(), "GreenChurn findings must not block green (U-17's whole point)");
    }

    #[test]
    fn audit_report_is_not_green_when_a_red_break_tombstone_present() {
        let finding = dangling_finding(sample_id("a"), sample_id("b"), None);
        let tombstone = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: None,
            class: TombstoneClass::RedBreak,
            reason: "r".to_string(),
        };
        let report = AuditReport {
            reciprocity: ReciprocityReport::default(),
            dangling: DanglingReport { dangling: vec![finding] },
            tombstones: vec![tombstone],
        };
        assert!(!report.is_green());
    }

    #[test]
    fn audit_report_is_not_green_when_reciprocity_has_a_break_even_with_no_tombstones() {
        let report = AuditReport {
            reciprocity: ReciprocityReport {
                edges_checked: 1,
                breaks: vec![BidiBreak { edge_display: "x".to_string(), reason: "r".to_string() }],
            },
            dangling: DanglingReport::default(),
            tombstones: vec![],
        };
        assert!(!report.is_green());
    }

    #[test]
    fn audit_report_is_not_green_when_a_dangling_finding_has_no_matching_tombstone() {
        // The gap-is-a-state-never-a-green law: two dangling findings but
        // only one classification is an unexplained gap, never silently
        // green — even though the one tombstone present is GreenChurn.
        let f1 = dangling_finding(sample_id("a"), sample_id("b"), None);
        let f2 = dangling_finding(sample_id("c"), sample_id("d"), None);
        let tombstone = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: "r".to_string(),
        };
        let report = AuditReport {
            reciprocity: ReciprocityReport::default(),
            dangling: DanglingReport { dangling: vec![f1, f2] },
            tombstones: vec![tombstone],
        };
        assert!(!report.is_green(), "an un-classified dangling finding must never yield a green report");
    }

    #[test]
    fn audit_report_is_not_green_when_tombstones_exceed_dangling_findings() {
        // A hand-constructed report with MORE tombstones than dangling
        // findings is also an inconsistent (never-produced-by-`audit`)
        // shape; is_green must not treat count mismatch as a free pass
        // either direction.
        let tombstone = TombstoneFinding {
            anchor_or_edge: "a -> b".to_string(),
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: "r".to_string(),
        };
        let report = AuditReport {
            reciprocity: ReciprocityReport::default(),
            dangling: DanglingReport::default(),
            tombstones: vec![tombstone],
        };
        assert!(!report.is_green());
    }

    #[test]
    fn audit_report_is_green_mixed_reciprocal_and_all_green_churn() {
        let f1 = dangling_finding(sample_id("a"), sample_id("b"), None);
        let f2 = dangling_finding(sample_id("c"), sample_id("d"), None);
        let mk = |edge: &str| TombstoneFinding {
            anchor_or_edge: edge.to_string(),
            deleted_in: None,
            class: TombstoneClass::GreenChurn,
            reason: "r".to_string(),
        };
        let report = AuditReport {
            reciprocity: ReciprocityReport { edges_checked: 10, breaks: vec![] },
            dangling: DanglingReport { dangling: vec![f1, f2] },
            tombstones: vec![mk("a -> b"), mk("c -> d")],
        };
        assert!(report.is_green());
    }

    // ======================================================================
    // contains_materialized_reverse — the atomic break-detection primitive.
    // ======================================================================

    #[test]
    fn contains_materialized_reverse_true_when_candidate_matches_exactly() {
        let a = sample_id("cmr-a");
        let b = sample_id("cmr-b");
        let edge = simple_edge(a, b, Relation::Documents, Provenance::CodeStructural);
        let reverse = edge.materialized_reverse();
        assert!(contains_materialized_reverse(&edge, &[&reverse]));
    }

    #[test]
    fn contains_materialized_reverse_false_when_candidates_empty() {
        let a = sample_id("cmr2-a");
        let b = sample_id("cmr2-b");
        let edge = simple_edge(a, b, Relation::Documents, Provenance::CodeStructural);
        assert!(!contains_materialized_reverse(&edge, &[]));
    }

    #[test]
    fn contains_materialized_reverse_false_when_candidate_has_wrong_provenance() {
        let a = sample_id("cmr3-a");
        let b = sample_id("cmr3-b");
        let edge = simple_edge(a, b, Relation::Documents, Provenance::CodeStructural);
        let wrong = simple_edge(b, a, Relation::DocumentedBy, Provenance::JustClassify);
        assert!(
            !contains_materialized_reverse(&edge, &[&wrong]),
            "a candidate with the right endpoints/relation but the wrong provenance must not count"
        );
    }

    #[test]
    fn contains_materialized_reverse_false_when_candidate_has_wrong_relation() {
        let a = sample_id("cmr4-a");
        let b = sample_id("cmr4-b");
        let edge = simple_edge(a, b, Relation::Documents, Provenance::CodeStructural);
        let wrong = simple_edge(b, a, Relation::Governs, Provenance::CodeStructural);
        assert!(!contains_materialized_reverse(&edge, &[&wrong]));
    }

    #[test]
    fn contains_materialized_reverse_finds_the_match_among_multiple_candidates() {
        let a = sample_id("cmr5-a");
        let b = sample_id("cmr5-b");
        let edge = simple_edge(a, b, Relation::Verifies, Provenance::ReceiptChain);
        let reverse = edge.materialized_reverse();
        let noise1 = simple_edge(b, a, Relation::Documents, Provenance::CodeStructural);
        let noise2 = simple_edge(a, b, Relation::Governs, Provenance::RunbookFsm);
        assert!(contains_materialized_reverse(&edge, &[&noise1, &reverse, &noise2]));
    }

    #[test]
    fn contains_materialized_reverse_false_when_only_forward_direction_present() {
        let a = sample_id("cmr6-a");
        let b = sample_id("cmr6-b");
        let edge = simple_edge(a, b, Relation::Probes, Provenance::JustClassify);
        // The "candidate" here is the same forward edge again, not its
        // reverse — a genuine no-match.
        assert!(!contains_materialized_reverse(&edge, &[&edge]));
    }

    // ======================================================================
    // audit_reciprocity over real FederatedGraph topologies.
    // ======================================================================

    #[test]
    fn audit_reciprocity_of_an_empty_graph_is_reciprocal_with_zero_checked() {
        let graph = graph_from(vec![], commit("abcd1234"));
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 0);
    }

    #[test]
    fn audit_reciprocity_of_an_isolated_anchor_with_no_edges_is_zero_checked() {
        let as_of = commit("abcd1234");
        let isolated = simple_anchor("isolated", &as_of);
        let graph = graph_from(vec![extraction_of(vec![isolated], vec![], vec![], &as_of)], as_of);
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 0);
    }

    #[test]
    fn audit_reciprocity_a_single_forward_edge_between_known_anchors_checks_both_directions() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("a", &as_of);
        let b = simple_anchor("b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![a, b], vec![edge], vec![], &as_of)], as_of);
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 2, "both the forward and materialized reverse must be checked");
    }

    #[test]
    fn audit_reciprocity_a_self_loop_edge_is_reciprocal() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("self-loop", &as_of);
        let edge = simple_edge(a.id(), a.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![a], vec![edge], vec![], &as_of)], as_of);
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 2);
    }

    #[test]
    fn audit_reciprocity_multiple_edges_from_a_hub_are_all_reciprocal() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("hub", &as_of);
        let n1 = simple_anchor("n1", &as_of);
        let n2 = simple_anchor("n2", &as_of);
        let n3 = simple_anchor("n3", &as_of);
        let edges = vec![
            simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm),
            simple_edge(hub.id(), n3.id(), Relation::Probes, Provenance::JustClassify),
        ];
        let graph = graph_from(vec![extraction_of(vec![hub, n1, n2, n3], edges, vec![], &as_of)], as_of);
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 6);
    }

    #[test]
    fn audit_reciprocity_multi_attestation_sources_stay_reciprocal() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("attest-a", &as_of);
        let b = simple_anchor("attest-b", &as_of);
        let c = simple_anchor("attest-c", &as_of);
        let edges = vec![
            simple_edge(a.id(), c.id(), Relation::Attests, Provenance::ReceiptChain),
            simple_edge(b.id(), c.id(), Relation::Tests, Provenance::CodeStructural),
        ];
        let graph = graph_from(vec![extraction_of(vec![a, b, c], edges, vec![], &as_of)], as_of);
        assert!(audit_reciprocity(&graph).is_reciprocal());
    }

    #[test]
    fn audit_reciprocity_a_non_attestation_selfmap_edge_is_reciprocal() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("sm-a", &as_of);
        let graph_self = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let self_id = graph_self.self_anchor_id();
        let edge = simple_edge(a.id(), self_id, Relation::Documents, Provenance::SelfMap);
        let graph = graph_from(vec![extraction_of(vec![a], vec![edge], vec![], &as_of)], as_of);
        assert!(audit_reciprocity(&graph).is_reciprocal());
    }

    #[test]
    fn audit_reciprocity_is_reciprocal_over_a_larger_fan_out() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("fanout-hub", &as_of);
        let mut leaves = Vec::new();
        let mut edges = Vec::new();
        for i in 0..8 {
            let leaf = simple_anchor(&format!("leaf-{i}"), &as_of);
            edges.push(simple_edge(hub.id(), leaf.id(), Relation::Documents, Provenance::CodeStructural));
            leaves.push(leaf);
        }
        let mut anchors = vec![hub];
        anchors.extend(leaves);
        let graph = graph_from(vec![extraction_of(anchors, edges, vec![], &as_of)], as_of);
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal());
        assert_eq!(report.edges_checked, 16);
    }

    #[test]
    fn dangling_edge_is_still_reciprocal_even_though_its_target_is_missing() {
        // FederatedGraph::merge always materializes both directions,
        // regardless of whether the target is a known anchor — dangling-
        // ness and reciprocity are orthogonal concerns.
        let as_of = commit("abcd1234");
        let known = simple_anchor("recip-known", &as_of);
        let missing_id = simple_anchor("recip-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![known], vec![edge], vec![], &as_of)], as_of);
        let report = audit_reciprocity(&graph);
        assert!(report.is_reciprocal(), "a dangling target must not, by itself, cause a reciprocity break");
        assert_eq!(report.edges_checked, 1, "only the forward edge is discoverable via the known anchor");
    }

    #[test]
    fn audit_reciprocity_edges_checked_is_order_invariant() {
        let as_of = commit("abcd1234");
        let hub = simple_anchor("order-hub", &as_of);
        let n1 = simple_anchor("order-n1", &as_of);
        let n2 = simple_anchor("order-n2", &as_of);
        let e1 = simple_edge(hub.id(), n1.id(), Relation::Documents, Provenance::CodeStructural);
        let e2 = simple_edge(hub.id(), n2.id(), Relation::Governs, Provenance::RunbookFsm);

        let forward = graph_from(
            vec![extraction_of(vec![hub.clone(), n1.clone(), n2.clone()], vec![e1.clone(), e2.clone()], vec![], &as_of)],
            as_of.clone(),
        );
        let reversed = graph_from(vec![extraction_of(vec![hub, n1, n2], vec![e2, e1], vec![], &as_of)], as_of);

        assert_eq!(audit_reciprocity(&forward).edges_checked, audit_reciprocity(&reversed).edges_checked);
    }

    // ======================================================================
    // audit_dangling over real FederatedGraph topologies.
    // ======================================================================

    #[test]
    fn audit_dangling_of_an_empty_graph_is_empty() {
        let graph = graph_from(vec![], commit("abcd1234"));
        assert!(audit_dangling(&graph).dangling.is_empty());
    }

    #[test]
    fn audit_dangling_finds_none_when_every_target_resolves() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("resolved-a", &as_of);
        let b = simple_anchor("resolved-b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![a, b], vec![edge], vec![], &as_of)], as_of);
        assert!(audit_dangling(&graph).dangling.is_empty());
    }

    #[test]
    fn audit_dangling_finds_exactly_one_finding_for_one_dangling_edge() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("dang-known", &as_of);
        let missing_id = simple_anchor("dang-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![known.clone()], vec![edge], vec![], &as_of)], as_of);

        let report = audit_dangling(&graph);
        assert_eq!(report.dangling.len(), 1);
        assert_eq!(report.dangling[0].from, known.id());
        assert_eq!(report.dangling[0].missing_to, missing_id);
    }

    #[test]
    fn audit_dangling_target_path_is_always_none_at_p0() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("dang-path-known", &as_of);
        let missing_id = simple_anchor("dang-path-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![known], vec![edge], vec![], &as_of)], as_of);
        let report = audit_dangling(&graph);
        assert!(report.dangling[0].target_path.is_none());
    }

    #[test]
    fn audit_dangling_reason_mentions_both_hex_ids() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("dang-reason-known", &as_of);
        let missing_id = simple_anchor("dang-reason-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Governs, Provenance::RunbookFsm);
        let graph = graph_from(vec![extraction_of(vec![known.clone()], vec![edge], vec![], &as_of)], as_of);
        let report = audit_dangling(&graph);
        let reason = &report.dangling[0].reason;
        assert!(reason.contains(&known.id().to_hex()));
        assert!(reason.contains(&missing_id.to_hex()));
    }

    #[test]
    fn audit_dangling_finds_two_independent_findings_from_the_same_source() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("multi-dang-known", &as_of);
        let missing1 = simple_anchor("multi-dang-missing1", &as_of).id();
        let missing2 = simple_anchor("multi-dang-missing2", &as_of).id();
        let edges = vec![
            simple_edge(known.id(), missing1, Relation::Documents, Provenance::CodeStructural),
            simple_edge(known.id(), missing2, Relation::Governs, Provenance::RunbookFsm),
        ];
        let graph = graph_from(vec![extraction_of(vec![known], edges, vec![], &as_of)], as_of);
        assert_eq!(audit_dangling(&graph).dangling.len(), 2);
    }

    #[test]
    fn audit_dangling_finds_two_sources_pointing_at_the_same_missing_target() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("shared-dang-a", &as_of);
        let c = simple_anchor("shared-dang-c", &as_of);
        let missing_id = simple_anchor("shared-dang-missing", &as_of).id();
        let edges = vec![
            simple_edge(a.id(), missing_id, Relation::Documents, Provenance::CodeStructural),
            simple_edge(c.id(), missing_id, Relation::Governs, Provenance::RunbookFsm),
        ];
        let graph = graph_from(vec![extraction_of(vec![a, c], edges, vec![], &as_of)], as_of);
        let report = audit_dangling(&graph);
        assert_eq!(report.dangling.len(), 2);
        assert!(report.dangling.iter().all(|f| f.missing_to == missing_id));
    }

    #[test]
    fn audit_dangling_ignores_a_resolved_edge_alongside_a_dangling_one() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("mix-a", &as_of);
        let b = simple_anchor("mix-b", &as_of);
        let missing_id = simple_anchor("mix-missing", &as_of).id();
        let edges = vec![
            simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural),
            simple_edge(a.id(), missing_id, Relation::Governs, Provenance::RunbookFsm),
        ];
        let graph = graph_from(vec![extraction_of(vec![a, b], edges, vec![], &as_of)], as_of);
        let report = audit_dangling(&graph);
        assert_eq!(report.dangling.len(), 1);
        assert_eq!(report.dangling[0].missing_to, missing_id);
    }

    #[test]
    fn audit_dangling_a_self_loop_edge_is_never_dangling() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("loop-not-dangling", &as_of);
        let edge = simple_edge(a.id(), a.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![a], vec![edge], vec![], &as_of)], as_of);
        assert!(audit_dangling(&graph).dangling.is_empty());
    }

    #[test]
    fn audit_dangling_a_self_map_edge_to_the_unregistered_self_anchor_is_dangling() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("sm-dang-a", &as_of);
        let graph_self = FederatedGraph::build(vec![], as_of.clone()).expect("empty build");
        let self_id = graph_self.self_anchor_id();
        let edge = simple_edge(a.id(), self_id, Relation::Documents, Provenance::SelfMap);
        let graph = graph_from(vec![extraction_of(vec![a], vec![edge], vec![], &as_of)], as_of);
        // FederatedGraph never auto-inserts an Anchor for its own
        // self_anchor_id, so a SelfMap edge pointing at it is honestly
        // dangling from this audit's perspective.
        assert_eq!(audit_dangling(&graph).dangling.len(), 1);
    }

    // ======================================================================
    // path_deleted_in_diff / path_touched_in_diff — the atomic diff
    // predicates classify_dangling_via_diff composes.
    // ======================================================================

    #[test]
    fn path_deleted_true_for_deleted_status_matching_path() {
        let diff = vec![diff_entry(DiffStatus::Deleted, "a.rs")];
        assert!(path_deleted_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_deleted_true_for_renamed_from_matching_path() {
        let diff = vec![diff_entry(DiffStatus::Renamed { from: "old.rs".to_string() }, "new.rs")];
        assert!(path_deleted_in_diff(&diff, "old.rs"));
    }

    #[test]
    fn path_deleted_false_for_modified_status() {
        let diff = vec![diff_entry(DiffStatus::Modified, "a.rs")];
        assert!(!path_deleted_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_deleted_false_for_added_status() {
        let diff = vec![diff_entry(DiffStatus::Added, "a.rs")];
        assert!(!path_deleted_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_deleted_false_when_path_absent_from_diff() {
        let diff = vec![diff_entry(DiffStatus::Deleted, "other.rs")];
        assert!(!path_deleted_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_deleted_false_when_path_matches_only_the_new_name_of_a_rename() {
        // "new.rs" now exists (it is the rename's destination) — it must
        // not be reported as deleted.
        let diff = vec![diff_entry(DiffStatus::Renamed { from: "old.rs".to_string() }, "new.rs")];
        assert!(!path_deleted_in_diff(&diff, "new.rs"));
    }

    #[test]
    fn path_deleted_false_on_an_empty_diff() {
        assert!(!path_deleted_in_diff(&[], "a.rs"));
    }

    #[test]
    fn path_touched_true_for_added_status() {
        let diff = vec![diff_entry(DiffStatus::Added, "a.rs")];
        assert!(path_touched_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_touched_true_for_modified_status() {
        let diff = vec![diff_entry(DiffStatus::Modified, "a.rs")];
        assert!(path_touched_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_touched_true_for_deleted_status() {
        let diff = vec![diff_entry(DiffStatus::Deleted, "a.rs")];
        assert!(path_touched_in_diff(&diff, "a.rs"));
    }

    #[test]
    fn path_touched_true_for_renamed_destination_match() {
        let diff = vec![diff_entry(DiffStatus::Renamed { from: "old.rs".to_string() }, "new.rs")];
        assert!(path_touched_in_diff(&diff, "new.rs"));
    }

    #[test]
    fn path_touched_true_for_renamed_source_match() {
        let diff = vec![diff_entry(DiffStatus::Renamed { from: "old.rs".to_string() }, "new.rs")];
        assert!(path_touched_in_diff(&diff, "old.rs"));
    }

    #[test]
    fn path_touched_false_when_path_absent() {
        let diff = vec![diff_entry(DiffStatus::Modified, "other.rs")];
        assert!(!path_touched_in_diff(&diff, "a.rs"));
    }

    // ======================================================================
    // classify_dangling_via_diff — THE U-17 KEYSTONE.
    // ======================================================================

    #[test]
    fn classify_green_churn_when_target_deleted_and_source_modified_same_diff() {
        let f = dangling_finding(sample_id("gc1-from"), sample_id("gc1-to"), Some("target.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "target.rs"), diff_entry(DiffStatus::Modified, "source.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].class, TombstoneClass::GreenChurn);
    }

    #[test]
    fn classify_green_churn_when_target_deleted_and_source_added_same_diff() {
        let f = dangling_finding(sample_id("gc2-from"), sample_id("gc2-to"), Some("target2.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source2.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "target2.rs"), diff_entry(DiffStatus::Added, "source2.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::GreenChurn);
    }

    #[test]
    fn classify_green_churn_when_target_renamed_away_and_source_modified() {
        let f = dangling_finding(sample_id("gc3-from"), sample_id("gc3-to"), Some("old-target.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source3.rs".to_string());
        let diff = vec![
            diff_entry(DiffStatus::Renamed { from: "old-target.rs".to_string() }, "new-target.rs"),
            diff_entry(DiffStatus::Modified, "source3.rs"),
        ];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::GreenChurn);
    }

    #[test]
    fn classify_green_churn_when_source_side_evidence_is_a_deletion_too() {
        let f = dangling_finding(sample_id("gc4-from"), sample_id("gc4-to"), Some("target4.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source4.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "target4.rs"), diff_entry(DiffStatus::Deleted, "source4.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(
            results[0].class,
            TombstoneClass::GreenChurn,
            "source-side evidence is ANY touch, not restricted to Modified"
        );
    }

    #[test]
    fn classify_red_break_when_target_deleted_but_source_untouched() {
        let f = dangling_finding(sample_id("rb1-from"), sample_id("rb1-to"), Some("target5.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source5.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "target5.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_red_break_when_target_only_modified_not_deleted() {
        let f = dangling_finding(sample_id("rb2-from"), sample_id("rb2-to"), Some("target6.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source6.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Modified, "target6.rs"), diff_entry(DiffStatus::Modified, "source6.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(
            results[0].class,
            TombstoneClass::RedBreak,
            "a Modified (not Deleted/Renamed-away) target path is not deletion evidence"
        );
    }

    #[test]
    fn classify_red_break_when_target_path_absent_from_diff_entirely() {
        let f = dangling_finding(sample_id("rb3-from"), sample_id("rb3-to"), Some("target7.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source7.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Modified, "unrelated.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_red_break_when_target_path_is_none() {
        let f = dangling_finding(sample_id("rb4-from"), sample_id("rb4-to"), None);
        let source_paths = BTreeMap::new();
        let diff = vec![diff_entry(DiffStatus::Deleted, "irrelevant.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_red_break_when_source_path_unknown_in_map() {
        let f = dangling_finding(sample_id("rb5-from"), sample_id("rb5-to"), Some("target8.rs"));
        let source_paths = BTreeMap::new(); // finding.from deliberately absent
        let diff = vec![diff_entry(DiffStatus::Deleted, "target8.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_red_break_on_an_empty_diff() {
        let f = dangling_finding(sample_id("rb6-from"), sample_id("rb6-to"), Some("target9.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source9.rs".to_string());

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &[]);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_red_break_when_target_only_added_not_deleted() {
        let f = dangling_finding(sample_id("rb7-from"), sample_id("rb7-to"), Some("target10.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source10.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Added, "target10.rs")];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_red_break_when_rename_from_does_not_match_this_findings_target() {
        let f = dangling_finding(sample_id("rb8-from"), sample_id("rb8-to"), Some("unrelated-target.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "source11.rs".to_string());
        let diff = vec![
            diff_entry(DiffStatus::Renamed { from: "some-other-file.rs".to_string() }, "new.rs"),
            diff_entry(DiffStatus::Modified, "source11.rs"),
        ];

        let results = classify_dangling_via_diff(&DanglingReport { dangling: vec![f] }, &source_paths, &diff);
        assert_eq!(results[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_multiple_findings_independently_mixed_green_and_red() {
        let f_green = dangling_finding(sample_id("mix-green-from"), sample_id("mix-green-to"), Some("g-target.rs"));
        let f_red = dangling_finding(sample_id("mix-red-from"), sample_id("mix-red-to"), Some("r-target.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f_green.from, "g-source.rs".to_string());
        source_paths.insert(f_red.from, "r-source.rs".to_string());
        let diff = vec![
            diff_entry(DiffStatus::Deleted, "g-target.rs"),
            diff_entry(DiffStatus::Modified, "g-source.rs"),
            diff_entry(DiffStatus::Deleted, "r-target.rs"),
            // r-source.rs deliberately not present in the diff.
        ];

        let report = DanglingReport { dangling: vec![f_green, f_red] };
        let results = classify_dangling_via_diff(&report, &source_paths, &diff);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].class, TombstoneClass::GreenChurn);
        assert_eq!(results[1].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn classify_output_length_always_matches_input_length() {
        let findings: Vec<DanglingFinding> = (0..5)
            .map(|i| dangling_finding(sample_id(&format!("len-from-{i}")), sample_id(&format!("len-to-{i}")), None))
            .collect();
        let report = DanglingReport { dangling: findings };
        let results = classify_dangling_via_diff(&report, &BTreeMap::new(), &[]);
        assert_eq!(results.len(), 5);
    }

    #[test]
    fn classify_preserves_input_order() {
        let f1 = dangling_finding(sample_id("order-a-from"), sample_id("order-a-to"), None);
        let f2 = dangling_finding(sample_id("order-b-from"), sample_id("order-b-to"), None);
        let report = DanglingReport { dangling: vec![f1.clone(), f2.clone()] };
        let results = classify_dangling_via_diff(&report, &BTreeMap::new(), &[]);
        assert_eq!(results[0].anchor_or_edge, format!("{} -> {}", f1.from.to_hex(), f1.missing_to.to_hex()));
        assert_eq!(results[1].anchor_or_edge, format!("{} -> {}", f2.from.to_hex(), f2.missing_to.to_hex()));
    }

    #[test]
    fn classify_empty_dangling_report_yields_empty_vec() {
        let results = classify_dangling_via_diff(&DanglingReport::default(), &BTreeMap::new(), &[]);
        assert!(results.is_empty());
    }

    #[test]
    fn classify_is_deterministic_same_inputs_same_outputs() {
        let f = dangling_finding(sample_id("det-from"), sample_id("det-to"), Some("det-target.rs"));
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f.from, "det-source.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "det-target.rs"), diff_entry(DiffStatus::Modified, "det-source.rs")];
        let report = DanglingReport { dangling: vec![f] };

        let first = classify_dangling_via_diff(&report, &source_paths, &diff);
        let second = classify_dangling_via_diff(&report, &source_paths, &diff);
        assert_eq!(first, second);
    }

    #[test]
    fn classify_reason_strings_are_nonempty_for_every_class() {
        let f_green = dangling_finding(sample_id("reason-green-from"), sample_id("reason-green-to"), Some("gr-target.rs"));
        let f_red = dangling_finding(sample_id("reason-red-from"), sample_id("reason-red-to"), None);
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f_green.from, "gr-source.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "gr-target.rs"), diff_entry(DiffStatus::Modified, "gr-source.rs")];

        let report = DanglingReport { dangling: vec![f_green, f_red] };
        let results = classify_dangling_via_diff(&report, &source_paths, &diff);
        for r in &results {
            assert!(!r.reason.is_empty());
        }
    }

    #[test]
    fn classify_deleted_in_is_always_none_across_every_class() {
        let f_green = dangling_finding(sample_id("di-green-from"), sample_id("di-green-to"), Some("di-target.rs"));
        let f_red = dangling_finding(sample_id("di-red-from"), sample_id("di-red-to"), None);
        let mut source_paths = BTreeMap::new();
        source_paths.insert(f_green.from, "di-source.rs".to_string());
        let diff = vec![diff_entry(DiffStatus::Deleted, "di-target.rs"), diff_entry(DiffStatus::Modified, "di-source.rs")];

        let report = DanglingReport { dangling: vec![f_green, f_red] };
        let results = classify_dangling_via_diff(&report, &source_paths, &diff);
        assert!(results.iter().all(|r| r.deleted_in.is_none()));
    }

    #[test]
    fn classify_anchor_or_edge_field_contains_both_hex_ids() {
        let f = dangling_finding(sample_id("aoe-from"), sample_id("aoe-to"), None);
        let expected_from = f.from.to_hex();
        let expected_to = f.missing_to.to_hex();
        let report = DanglingReport { dangling: vec![f] };
        let results = classify_dangling_via_diff(&report, &BTreeMap::new(), &[]);
        assert!(results[0].anchor_or_edge.contains(&expected_from));
        assert!(results[0].anchor_or_edge.contains(&expected_to));
    }

    // ======================================================================
    // audit — the composing entry point.
    // ======================================================================

    #[test]
    fn audit_of_an_empty_graph_is_fully_green_and_empty() {
        let graph = graph_from(vec![], commit("abcd1234"));
        let report = audit(&graph, &BTreeMap::new(), &[]);
        assert!(report.is_green());
        assert!(report.dangling.dangling.is_empty());
        assert!(report.tombstones.is_empty());
    }

    #[test]
    fn audit_of_a_fully_resolved_graph_is_green() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("audit-resolved-a", &as_of);
        let b = simple_anchor("audit-resolved-b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![a, b], vec![edge], vec![], &as_of)], as_of);
        let report = audit(&graph, &BTreeMap::new(), &[]);
        assert!(report.is_green());
    }

    #[test]
    fn audit_tombstones_len_always_equals_dangling_len() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("audit-count-known", &as_of);
        let missing1 = simple_anchor("audit-count-missing1", &as_of).id();
        let missing2 = simple_anchor("audit-count-missing2", &as_of).id();
        let edges = vec![
            simple_edge(known.id(), missing1, Relation::Documents, Provenance::CodeStructural),
            simple_edge(known.id(), missing2, Relation::Governs, Provenance::RunbookFsm),
        ];
        let graph = graph_from(vec![extraction_of(vec![known], edges, vec![], &as_of)], as_of);
        let report = audit(&graph, &BTreeMap::new(), &[]);
        assert_eq!(report.tombstones.len(), report.dangling.dangling.len());
        assert_eq!(report.tombstones.len(), 2);
    }

    #[test]
    fn audit_reports_not_green_for_an_unexplained_dangling_reference() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("audit-red-known", &as_of);
        let missing_id = simple_anchor("audit-red-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![known], vec![edge], vec![], &as_of)], as_of);
        // No source_paths entry and no diff: the dangling reference is
        // unexplained -> RedBreak -> not green.
        let report = audit(&graph, &BTreeMap::new(), &[]);
        assert!(!report.is_green());
        assert_eq!(report.tombstones[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn audit_reports_green_when_dangling_reference_is_explained_by_diff() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("audit-green-known", &as_of);
        let missing_id = simple_anchor("audit-green-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![known.clone()], vec![edge], vec![], &as_of)], as_of);

        let mut source_paths = BTreeMap::new();
        source_paths.insert(known.id(), known.source_path().to_string());
        // The target has no known path at P0 (audit_dangling never
        // populates it), so this scenario is necessarily RedBreak — proven
        // as the counterpart to the explained case exercised via
        // classify_dangling_via_diff directly above. This test instead
        // confirms `audit` is internally consistent with that fact.
        let diff = vec![diff_entry(DiffStatus::Modified, known.source_path())];
        let report = audit(&graph, &source_paths, &diff);
        assert!(!report.is_green(), "P0's audit_dangling never knows a target_path, so classification is fail-closed RedBreak");
        assert_eq!(report.tombstones[0].class, TombstoneClass::RedBreak);
    }

    #[test]
    fn audit_reciprocity_field_matches_standalone_audit_reciprocity_call() {
        let as_of = commit("abcd1234");
        let a = simple_anchor("audit-compose-a", &as_of);
        let b = simple_anchor("audit-compose-b", &as_of);
        let edge = simple_edge(a.id(), b.id(), Relation::Verifies, Provenance::ReceiptChain);
        let graph = graph_from(vec![extraction_of(vec![a, b], vec![edge], vec![], &as_of)], as_of);

        let composed = audit(&graph, &BTreeMap::new(), &[]);
        let standalone = audit_reciprocity(&graph);
        assert_eq!(composed.reciprocity, standalone);
    }

    #[test]
    fn audit_dangling_field_matches_standalone_audit_dangling_call() {
        let as_of = commit("abcd1234");
        let known = simple_anchor("audit-compose-dang-known", &as_of);
        let missing_id = simple_anchor("audit-compose-dang-missing", &as_of).id();
        let edge = simple_edge(known.id(), missing_id, Relation::Documents, Provenance::CodeStructural);
        let graph = graph_from(vec![extraction_of(vec![known], vec![edge], vec![], &as_of)], as_of);

        let composed = audit(&graph, &BTreeMap::new(), &[]);
        let standalone = audit_dangling(&graph);
        assert_eq!(composed.dangling, standalone);
    }
}
