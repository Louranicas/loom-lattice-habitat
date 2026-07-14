//! B0 — the orphan-attestation core ("severed ears"): every
//! [`crate::anchor::Confidence::Exact`] anchor this crate's federated graph
//! carries with **no incoming Exact attesting edge** — the frame's fourth
//! mandated body component (`ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B0, the
//! campaign's NA-1 afferent-inversion closure).
//!
//! # What counts as a severed ear
//!
//! [`compute_negative_space`] walks every anchor a [`FederatedGraph`]
//! carries. A [`crate::anchor::Confidence::Inferred`] anchor never counts
//! at all (`U-09`: only Exact coordinates are attestable — the census/Graph
//! surface's own evidence is display-only, never a substitute for a real
//! `Tests`/`Verifies`/`Deploys`/`Governs`/`Receipts`/`Documents`/`Attests`
//! edge). Of the Exact anchors, one whose
//! [`FederatedGraph::attesting_edges`] answer is empty is a **severed ear**
//! — this crate has derived a coordinate for it, but nothing in the
//! federated graph attests to it. [`FederatedGraph::attesting_edges`]
//! already enforces both structural exclusions this module relies on and
//! never re-implements: it never consults `Inferred` [`crate::edge::CensusEdge`]
//! evidence (`U-09`), and it never returns a `SelfMap`- or
//! `GraphCensus`-provenance edge even if one were hand-constructed to
//! bypass [`crate::edge::Edge::new`]'s own refusal. The one additional
//! exclusion this module owns directly is [`FederatedGraph::self_anchor_id`]
//! (`NA-4`/`D-SELF`): the map's own coordinate is never reported as a
//! severed ear of itself, no matter how genuinely unattested it is —
//! reporting it would be the map testifying, by omission, about its own
//! freshness, exactly what `D-SELF` forbids everywhere else in this crate.
//! It still counts toward [`NegativeSpaceReport::total_exact_anchors`]: it
//! IS a real, Exact coordinate, and hiding it from the denominator would be
//! its own quiet dishonesty.
//!
//! # The committed/in-flight boundary (`U-11`/`r41`)
//!
//! Every severed ear is further classified against the **committed `HEAD`**
//! via the [`crate::extract::snapshot_source::SnapshotSource`] seam
//! (grill `r21`/`FF-4`): [`OrphanBoundary::Committed`] iff the severed
//! ear's own [`crate::anchor::Anchor::source_path`] resolves to real bytes
//! at `HEAD`, [`OrphanBoundary::InFlight`] otherwise. This is a **fail-closed
//! boundary, never an escalation ladder**: a `Committed` severed ear is a
//! genuine, fail-closed-*eligible* gap the committed tree itself carries (a
//! later gate assertion, `luke_gated`, may act on it); an `InFlight` one is
//! an in-progress, uncommitted annotation ONLY — this module never
//! escalates it to a `Dangling`-style alarm, because doing so would fire on
//! every ordinary edit-in-progress and halt the very autonomous window this
//! map exists to monitor (the same asymmetry [`crate::resolve::Freshness::InFlight`]
//! already encodes for the Versioned resolve engine, applied here to the
//! orphan-attestation axis instead of the freshness axis).
//!
//! # Serialize only — a gap is a state, never a green
//!
//! [`NegativeSpaceReport`] mirrors `audit.rs`'s own report-shape discipline
//! ("a gap is a state, never a green" — this module never collapses an
//! honest orphan count into a boolean pass/fail) and `resolve.rs`'s own
//! forgery-closure discipline: it embeds [`SeveredEar`], which embeds
//! [`crate::anchor::Anchor`] — `Serialize`-only by construction (see
//! [`SeveredEar`]'s own doc for why this crate's own type system, not a
//! runtime check, is what forbids ever parsing a [`NegativeSpaceReport`]
//! back from bytes).

use serde::Serialize;

use crate::anchor::{Anchor, AnchorId, AnchorKind, Confidence, Surface};
use crate::error::UltramapError;
use crate::extract::snapshot_source::{HeadSource, SnapshotSource};
use crate::graph::FederatedGraph;
use crate::repo::RepoAt;

// ============================================================================
// OrphanBoundary.
// ============================================================================

/// The `U-11`/`r41` fail-closed committed boundary a [`SeveredEar`] is
/// classified against: whether its own [`Anchor::source_path`] resolves to
/// real bytes at the committed `HEAD` a
/// [`crate::extract::snapshot_source::SnapshotSource`] observes. See this
/// module's own doc comment ("The committed/in-flight boundary") for the
/// full asymmetry this type encodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum OrphanBoundary {
    /// The severed ear's [`Anchor::source_path`] resolves to a real,
    /// committed blob at `HEAD` — a genuine gap the committed tree itself
    /// carries, fail-closed-**eligible** (a future, `luke_gated` gate
    /// assertion may act on this; this module itself never escalates it any
    /// further than reporting it).
    Committed,
    /// The severed ear's [`Anchor::source_path`] does not resolve at the
    /// committed `HEAD` — it exists only in the current working tree, an
    /// in-progress edit `HEAD` has not yet ratified. **Annotation only**:
    /// never escalated to a `Dangling`-style alarm or any fail-closed
    /// outcome — escalating would fire on every ordinary edit-in-progress
    /// and halt the very autonomous window this map exists to monitor
    /// (`U-11`/`r41`).
    InFlight,
}

// ============================================================================
// SeveredEar.
// ============================================================================

/// One [`crate::anchor::Confidence::Exact`] anchor with **no incoming
/// Exact attesting edge** — a "severed ear" (this module's own doc comment
/// names the full definition).
///
/// # Why this embeds the full [`Anchor`] rather than a handful of fields
///
/// [`SeveredEar::anchor`] carries the whole coordinate — mirroring
/// [`crate::resolve::Resolution`]'s own pattern (`resolve.rs`'s
/// `Resolution` embeds an `Anchor` the exact same way), not a fresh
/// invention — for two reasons. First, it is the single source of truth
/// for every display field a consumer might want (id, source path,
/// surface, kind, and more — see the thin accessors below, which never
/// duplicate storage, only delegate); a parallel set of copied-out fields
/// could silently drift from the anchor they were copied from. Second, and
/// load-bearing for the forgery closure documented on
/// [`NegativeSpaceReport`] itself: [`Anchor`] deliberately implements
/// `Serialize` only — never `Deserialize` (see [`Anchor`]'s own "as-built
/// amendment" doc for the L1#1/L3#3 forgery that closes). A struct
/// embedding a non-`Deserialize` field cannot itself derive `Deserialize`
/// — a hard compiler error, not a style choice this module is free to
/// relax — so `SeveredEar`, and therefore [`NegativeSpaceReport`] (which
/// carries `Vec<SeveredEar>`), inherit the same closure structurally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeveredEar {
    /// The orphaned coordinate itself.
    pub anchor: Anchor,
    /// Whether this orphan is fail-closed-eligible against the committed
    /// `HEAD`, or an in-progress annotation only — see [`OrphanBoundary`]'s
    /// own doc.
    pub boundary: OrphanBoundary,
}

impl SeveredEar {
    /// This severed ear's [`AnchorId`] — a thin accessor delegating to
    /// [`Anchor::id`], never a second copy of the value.
    #[must_use]
    pub fn anchor_id(&self) -> AnchorId {
        self.anchor.id()
    }

    /// This severed ear's display source path — a thin accessor delegating
    /// to [`Anchor::source_path`].
    #[must_use]
    pub fn source_path(&self) -> &str {
        self.anchor.source_path()
    }

    /// This severed ear's [`Surface`] — a thin accessor delegating to
    /// [`Anchor::locator`].
    #[must_use]
    pub fn surface(&self) -> &Surface {
        &self.anchor.locator().surface
    }

    /// This severed ear's [`AnchorKind`] — a thin accessor delegating to
    /// [`Anchor::locator`].
    #[must_use]
    pub fn kind(&self) -> &AnchorKind {
        &self.anchor.locator().kind
    }

    /// `true` iff this severed ear is [`OrphanBoundary::Committed`]
    /// (fail-closed-eligible); `false` iff it is
    /// [`OrphanBoundary::InFlight`] (annotation only).
    #[must_use]
    pub fn is_committed(&self) -> bool {
        matches!(self.boundary, OrphanBoundary::Committed)
    }
}

// ============================================================================
// NegativeSpaceReport.
// ============================================================================

/// The full B0 negative-space report for one [`FederatedGraph`]: every
/// severed ear the map currently carries, plus the counts a consumer (the
/// eventual P1-B `frame.rs`, per `ULTRAMAP_P1BC_PLAN_S1009378B.md` §3 B1)
/// needs without re-walking [`NegativeSpaceReport::orphans`] itself.
///
/// # Serialize only (mirrors [`crate::resolve::ResolveResult`])
///
/// [`NegativeSpaceReport::orphans`] is a `Vec<`[`SeveredEar`]`>`, and
/// [`SeveredEar`] is `Serialize`-only by construction (see its own doc).
/// `Vec<T>: Deserialize` requires `T: Deserialize`, so this type cannot
/// derive `Deserialize` either — a hard compiler error, not an intentional
/// omission left uncovered. Proven directly below, never merely asserted
/// in prose:
///
/// ```compile_fail
/// use ll_ultramap::negspace::NegativeSpaceReport;
///
/// fn forge(json: &str) -> NegativeSpaceReport {
///     // E0277: the trait bound `NegativeSpaceReport: serde::Deserialize<'_>`
///     // is not satisfied — no production code path in this crate ever
///     // needs to parse a `NegativeSpaceReport` back from bytes
///     // (`compute_negative_space` builds one in-process; a future CLI
///     // verb only ever *prints* one, exactly as `ultramap resolve --json`
///     // already does for `ResolveResult`).
///     serde_json::from_str(json).expect("must not type-check")
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NegativeSpaceReport {
    /// The total number of [`crate::anchor::Confidence::Exact`] anchors
    /// this graph carries — the denominator negative-space is measured
    /// against. A [`crate::anchor::Confidence::Inferred`] anchor never
    /// counts (`U-09`); [`FederatedGraph::self_anchor_id`] DOES count here
    /// even though it is excluded from [`NegativeSpaceReport::orphans`]
    /// (`NA-4`/`D-SELF`) — it is still a real, Exact coordinate.
    pub total_exact_anchors: usize,
    /// `orphans.len()`, stored so a JSON consumer never has to count the
    /// array itself.
    pub orphan_count: usize,
    /// The count of [`OrphanBoundary::Committed`] severed ears
    /// (`orphans.iter().filter(SeveredEar::is_committed).count()`, stored).
    pub committed_orphan_count: usize,
    /// The count of [`OrphanBoundary::InFlight`] severed ears
    /// (`orphan_count - committed_orphan_count`, stored).
    pub in_flight_orphan_count: usize,
    /// Every severed ear found (both `Committed` and `InFlight`), in
    /// [`AnchorId`] order — a structural consequence of walking
    /// [`FederatedGraph::anchors`] (itself `BTreeMap`-backed, so already
    /// id-sorted), never a separate sort this module performs.
    pub orphans: Vec<SeveredEar>,
}

// ============================================================================
// classify_boundary.
// ============================================================================

/// Classifies one severed ear's fail-closed eligibility against `source`
/// (`U-11`/`r41` — the committed boundary): a severed ear whose
/// [`Anchor::source_path`] resolves to real bytes through `source` is
/// [`OrphanBoundary::Committed`]; one that does not is
/// [`OrphanBoundary::InFlight`]. See this module's own doc comment ("The
/// committed/in-flight boundary") for why the latter is never escalated
/// any further than this classification.
///
/// # Errors
///
/// Returns whatever [`SnapshotSource::read`] returns for a genuine read
/// failure (an unsafe symlinked `source_path`, or an underlying git
/// plumbing failure) — never merely because `source_path` is absent, which
/// is the honest [`OrphanBoundary::InFlight`] answer, not a failure.
fn classify_boundary(anchor: &Anchor, source: &dyn SnapshotSource) -> Result<OrphanBoundary, UltramapError> {
    match source.read(anchor.source_path())? {
        Some(_) => Ok(OrphanBoundary::Committed),
        None => Ok(OrphanBoundary::InFlight),
    }
}

// ============================================================================
// compute_negative_space_against / compute_negative_space.
// ============================================================================

/// The core B0 computation, generic over any [`SnapshotSource`] — kept
/// separate from the public, `HEAD`-pinned [`compute_negative_space`] so
/// this module's own test suite can drive the committed/in-flight split
/// against a [`crate::extract::snapshot_source::WorkTreeSource`] too,
/// proving the two sources' boundary answers genuinely diverge (mirroring
/// [`crate::extract::snapshot_source`]'s own "cross-source parity" test
/// section), without needing a full [`RepoAt`]-backed [`HeadSource`] for
/// every fixture that only exercises the pure graph-traversal half of this
/// logic.
///
/// Walks every anchor `graph` carries, in [`AnchorId`] order. See this
/// module's own top-of-file doc comment ("What counts as a severed ear")
/// for the full exclusion rules ([`crate::anchor::Confidence::Inferred`]
/// never counts at all, `U-09`; [`FederatedGraph::self_anchor_id`] counts
/// toward the total but is never itself reported, `NA-4`/`D-SELF`) this
/// function implements.
///
/// # Errors
///
/// Returns whatever [`classify_boundary`] returns for the first severed
/// ear whose boundary classification fails for a genuine reason.
fn compute_negative_space_against(graph: &FederatedGraph, source: &dyn SnapshotSource) -> Result<NegativeSpaceReport, UltramapError> {
    let self_id = graph.self_anchor_id();
    let mut total_exact_anchors: usize = 0;
    let mut orphans: Vec<SeveredEar> = Vec::new();

    for anchor in graph.anchors() {
        if anchor.confidence() != Confidence::Exact {
            continue;
        }
        total_exact_anchors += 1;
        if anchor.id() == self_id {
            continue;
        }
        if !graph.attesting_edges(&anchor.id()).is_empty() {
            continue;
        }
        let boundary = classify_boundary(anchor, source)?;
        orphans.push(SeveredEar { anchor: anchor.clone(), boundary });
    }

    let committed_orphan_count = orphans.iter().filter(|orphan| orphan.is_committed()).count();
    let in_flight_orphan_count = orphans.len().saturating_sub(committed_orphan_count);

    Ok(NegativeSpaceReport {
        total_exact_anchors,
        orphan_count: orphans.len(),
        committed_orphan_count,
        in_flight_orphan_count,
        orphans,
    })
}

/// Computes this graph's B0 negative-space report — every severed ear —
/// against the **committed `HEAD`** `repo` currently points at, via the
/// [`crate::extract::snapshot_source::HeadSource`] wrapper over `repo`
/// (grill `r21`/`FF-4`: the committed-snapshot audit's own reading of the
/// `SnapshotSource` seam this crate's P1-A tranche stood up — this
/// function is the seam's first B0 consumer). See this module's own doc
/// comment for the full "severed ear" definition and the `U-11`/`r41`
/// committed-vs-in-flight boundary [`SeveredEar::boundary`] carries.
///
/// # Errors
///
/// Returns an [`UltramapError`] iff classifying some severed ear's
/// boundary fails for a genuine reason (an unsafe symlinked
/// [`Anchor::source_path`], or an underlying git plumbing failure reading
/// `repo`'s committed tree) — never merely because a severed ear's source
/// is absent at `HEAD`, which is the honest [`OrphanBoundary::InFlight`]
/// answer, not a failure.
pub fn compute_negative_space(graph: &FederatedGraph, repo: &RepoAt) -> Result<NegativeSpaceReport, UltramapError> {
    let head = HeadSource::new(repo);
    compute_negative_space_against(graph, &head)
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

    use super::{classify_boundary, compute_negative_space, compute_negative_space_against, OrphanBoundary, SeveredEar};
    use crate::anchor::{blake3_len_framed, Anchor, AnchorKind, Confidence, Locator, Surface, VersionedSurface};
    use crate::edge::{CensusEdge, Edge, Provenance, Relation};
    use crate::error::UltramapError;
    use crate::extract::snapshot_source::{HeadSource, SnapshotSource, WorkTreeSource};
    use crate::extract::Extraction;
    use crate::graph::FederatedGraph;
    use crate::repo::{CommitId, DerivationToken, RepoAt};

    // ======================================================================
    // Fixture helpers — real derivation via `Anchor::new`, never fabricated.
    // ======================================================================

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
    /// [`DerivationToken::for_test`] — never a fabricated struct literal
    /// (the sealed type no longer permits one from outside `anchor.rs` at
    /// all). Exactly 7 parameters (at `clippy::too_many_arguments`'s
    /// default threshold, not past it).
    fn make_anchor(module_path: &str, name: &str, kind: AnchorKind, confidence: Confidence, source_path: &str, as_of: &CommitId, provenance: Provenance) -> Anchor {
        let locator = code_locator(module_path, name, kind);
        Anchor::new(
            locator,
            confidence,
            source_path.to_string(),
            None,
            blake3_len_framed(&[name.as_bytes(), source_path.as_bytes()]),
            as_of.clone(),
            provenance,
            source_path.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn exact_code_anchor(module_path: &str, name: &str, source_path: &str, as_of: &CommitId) -> Anchor {
        make_anchor(module_path, name, AnchorKind::Fn, Confidence::Exact, source_path, as_of, Provenance::CodeStructural)
    }

    fn inferred_census_anchor(module_path: &str, name: &str, source_path: &str, as_of: &CommitId) -> Anchor {
        make_anchor(module_path, name, AnchorKind::CensusNode, Confidence::Inferred, source_path, as_of, Provenance::GraphCensus)
    }

    /// The EXACT `Locator` `graph.rs`'s own private `self_locator` derives
    /// (see `graph.rs::self_anchor_id`'s own doc) — reconstructed here
    /// deliberately (rather than imported, since it is private to
    /// `graph.rs`) to prove [`FederatedGraph::self_anchor_id`] is a real,
    /// re-derivable function of a fixed tuple, never a hand-picked byte
    /// value this module's own tests would otherwise be unable to target.
    fn self_locator() -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-ultramap".to_string(),
            normalized_name: "ll_ultramap".to_string(),
            kind: AnchorKind::Mod,
        }
    }

    fn self_anchor(as_of: &CommitId) -> Anchor {
        Anchor::new(
            self_locator(),
            Confidence::Exact,
            "crates/ll-ultramap/src/lib.rs".to_string(),
            None,
            blake3_len_framed(&[b"self"]),
            as_of.clone(),
            Provenance::CodeStructural,
            "crates/ll-ultramap/src/lib.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    fn simple_edge(from: crate::anchor::AnchorId, to: crate::anchor::AnchorId, rel: Relation) -> Edge {
        Edge::new(from, to, rel, Provenance::CodeStructural).expect("legal test edge")
    }

    fn build_graph(anchors: Vec<Anchor>, edges: Vec<Edge>, inferred: Vec<CensusEdge>, as_of: &CommitId) -> FederatedGraph {
        let extraction = Extraction::new(anchors, edges, inferred, as_of.clone());
        FederatedGraph::build(vec![extraction], as_of.clone()).expect("graph build succeeds")
    }

    // ---- SnapshotSource test doubles -------------------------------------

    /// A minimal, in-memory [`SnapshotSource`] test double: `present` names
    /// every `rel_path` [`MockSource::read`] answers `Some(_)` for; every
    /// other path answers `None`. Exists so this module's pure
    /// graph-traversal tests never need to stand up a real git repository
    /// just to exercise the committed/in-flight branch — [`ScratchRepo`]
    /// (below) is reserved for the tests that specifically prove the
    /// [`HeadSource`]-vs-[`WorkTreeSource`] divergence
    /// [`compute_negative_space`] is built on.
    struct MockSource {
        present: BTreeSet<String>,
    }

    impl MockSource {
        fn with_present(paths: &[&str]) -> MockSource {
            MockSource {
                present: paths.iter().copied().map(str::to_string).collect(),
            }
        }

        fn empty() -> MockSource {
            MockSource { present: BTreeSet::new() }
        }
    }

    impl SnapshotSource for MockSource {
        fn enumerate(&self, _rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            Ok(self.present.iter().cloned().collect())
        }

        fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            if self.present.contains(rel_path) {
                Ok(Some(b"present".to_vec()))
            } else {
                Ok(None)
            }
        }
    }

    /// A [`SnapshotSource`] that always fails to read — proves this
    /// module's error propagation (never a silent swallow) rather than
    /// only ever exercising the two success shapes.
    struct FailingSource;

    impl SnapshotSource for FailingSource {
        fn enumerate(&self, _rel_dir: &str) -> Result<Vec<String>, UltramapError> {
            Ok(Vec::new())
        }

        fn read(&self, rel_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
            Err(UltramapError::Io {
                path: rel_path.to_string(),
                reason: "simulated read failure".to_string(),
            })
        }
    }

    // ---- ScratchRepo: a disposable, temp-dir-rooted git repository -------
    //
    // Own, private copy — no cross-file coupling (matches
    // `extract/snapshot_source.rs`'s own documented "each fiber owns its
    // own fixtures" idiom).

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-negspace-test-{label}-{n}-{}", std::process::id()));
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
                    "user.name=ll-ultramap-negspace-test",
                    "-c",
                    "user.email=negspace-test@example.invalid",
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

    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("seed.txt", "seed content");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        (repo, handle)
    }

    // ======================================================================
    // OrphanBoundary / SeveredEar — small-type sanity.
    // ======================================================================

    #[test]
    fn orphan_boundary_committed_and_in_flight_are_distinct() {
        assert_ne!(OrphanBoundary::Committed, OrphanBoundary::InFlight);
    }

    #[test]
    fn orphan_boundary_clone_preserves_variant() {
        assert_eq!(OrphanBoundary::Committed.clone(), OrphanBoundary::Committed);
        assert_eq!(OrphanBoundary::InFlight.clone(), OrphanBoundary::InFlight);
    }

    #[test]
    fn orphan_boundary_has_exactly_two_reachable_variants_via_exhaustive_match() {
        // Wildcard-free: this only compiles while the enum has exactly
        // these two variants (NG-1-style discipline — see
        // `resolve.rs::freshness_wire_tag`'s own doc for the same pattern).
        let described = |boundary: OrphanBoundary| match boundary {
            OrphanBoundary::Committed => "committed",
            OrphanBoundary::InFlight => "in_flight",
        };
        assert_eq!(described(OrphanBoundary::Committed), "committed");
        assert_eq!(described(OrphanBoundary::InFlight), "in_flight");
    }

    fn severed_ear_fixture(boundary: OrphanBoundary) -> SeveredEar {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "orphan_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        SeveredEar { anchor, boundary }
    }

    #[test]
    fn severed_ear_anchor_id_delegates_to_embedded_anchor() {
        let ear = severed_ear_fixture(OrphanBoundary::Committed);
        assert_eq!(ear.anchor_id(), ear.anchor.id());
    }

    #[test]
    fn severed_ear_source_path_delegates_to_embedded_anchor() {
        let ear = severed_ear_fixture(OrphanBoundary::Committed);
        assert_eq!(ear.source_path(), ear.anchor.source_path());
    }

    #[test]
    fn severed_ear_surface_delegates_to_embedded_anchor_locator() {
        let ear = severed_ear_fixture(OrphanBoundary::Committed);
        assert_eq!(ear.surface(), &ear.anchor.locator().surface);
    }

    #[test]
    fn severed_ear_kind_delegates_to_embedded_anchor_locator() {
        let ear = severed_ear_fixture(OrphanBoundary::Committed);
        assert_eq!(ear.kind(), &ear.anchor.locator().kind);
    }

    #[test]
    fn severed_ear_is_committed_true_for_committed_boundary() {
        assert!(severed_ear_fixture(OrphanBoundary::Committed).is_committed());
    }

    #[test]
    fn severed_ear_is_committed_false_for_in_flight_boundary() {
        assert!(!severed_ear_fixture(OrphanBoundary::InFlight).is_committed());
    }

    #[test]
    fn severed_ear_clone_preserves_boundary_and_anchor() {
        let ear = severed_ear_fixture(OrphanBoundary::InFlight);
        let cloned = ear.clone();
        assert_eq!(ear, cloned);
    }

    // ======================================================================
    // compute_negative_space_against — core detection logic (MockSource).
    // ======================================================================

    #[test]
    fn empty_graph_yields_zero_total_and_zero_orphans() {
        let as_of = commit("abcd1234");
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.total_exact_anchors, 0);
        assert_eq!(report.orphan_count, 0);
    }

    #[test]
    fn empty_graph_report_orphans_vec_is_empty() {
        let as_of = commit("abcd1234");
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert!(report.orphans.is_empty());
    }

    #[test]
    fn isolated_exact_anchor_with_no_edges_is_reported_as_an_orphan() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "lonely_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let id = anchor.id();
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert_eq!(report.orphans[0].anchor_id(), id);
    }

    #[test]
    fn isolated_exact_anchor_counts_toward_total_exact_anchors() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "lonely_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.total_exact_anchors, 1);
    }

    #[test]
    fn an_inferred_anchor_alone_is_never_counted_toward_total_exact_anchors() {
        let as_of = commit("abcd1234");
        let anchor = inferred_census_anchor("docs/graph/graph.json", "census_node", "docs/graph/graph.json", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.total_exact_anchors, 0, "an Inferred anchor must never count toward the Exact denominator (U-09)");
    }

    #[test]
    fn an_inferred_anchor_alone_never_appears_in_orphans() {
        let as_of = commit("abcd1234");
        let anchor = inferred_census_anchor("docs/graph/graph.json", "census_node", "docs/graph/graph.json", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert!(report.orphans.is_empty(), "an Inferred anchor is never attestable, so it can never be a severed ear either");
    }

    #[test]
    fn a_code_anchor_with_an_incoming_tests_edge_is_not_an_orphan() {
        let as_of = commit("abcd1234");
        let code = exact_code_anchor("crates/ll-ultramap/src/x.rs", "under_test", "crates/ll-ultramap/src/x.rs", &as_of);
        let test = exact_code_anchor("crates/ll-ultramap/tests/x_test.rs", "test_under_test", "crates/ll-ultramap/tests/x_test.rs", &as_of);
        let edge = simple_edge(test.id(), code.id(), Relation::Tests);
        let graph = build_graph(vec![code, test], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 0);
    }

    #[test]
    fn a_code_anchor_without_any_edge_is_an_orphan_while_its_tested_sibling_is_not() {
        let as_of = commit("abcd1234");
        let tested = exact_code_anchor("crates/ll-ultramap/src/x.rs", "tested_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let untested = exact_code_anchor("crates/ll-ultramap/src/x.rs", "untested_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let test = exact_code_anchor("crates/ll-ultramap/tests/x_test.rs", "test_tested_fn", "crates/ll-ultramap/tests/x_test.rs", &as_of);
        let edge = simple_edge(test.id(), tested.id(), Relation::Tests);
        let untested_id = untested.id();
        let graph = build_graph(vec![tested, untested, test], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert_eq!(report.orphans[0].anchor_id(), untested_id);
    }

    #[test]
    fn an_anchor_attested_only_by_a_census_edge_is_still_an_orphan() {
        let as_of = commit("abcd1234");
        let a = exact_code_anchor("crates/ll-ultramap/src/a.rs", "a", "crates/ll-ultramap/src/a.rs", &as_of);
        let b = exact_code_anchor("crates/ll-ultramap/src/b.rs", "b", "crates/ll-ultramap/src/b.rs", &as_of);
        let a_id = a.id();
        let b_id = b.id();
        let inferred = vec![CensusEdge::new(b.id(), a.id(), "calls".to_string(), 0.5)];
        let graph = build_graph(vec![a, b], vec![], inferred, &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 2, "census evidence must never satisfy attestation (U-09)");
        let ids: BTreeSet<_> = report.orphans.iter().map(SeveredEar::anchor_id).collect();
        assert!(ids.contains(&a_id));
        assert!(ids.contains(&b_id));
    }

    #[test]
    fn a_census_edge_alone_never_creates_an_exact_attestation() {
        let as_of = commit("abcd1234");
        let a = exact_code_anchor("crates/ll-ultramap/src/a.rs", "a", "crates/ll-ultramap/src/a.rs", &as_of);
        let b = exact_code_anchor("crates/ll-ultramap/src/b.rs", "b", "crates/ll-ultramap/src/b.rs", &as_of);
        let inferred = vec![CensusEdge::new(b.id(), a.id(), "calls".to_string(), 1.0)];
        let graph = build_graph(vec![a.clone(), b], vec![], inferred, &as_of);
        assert!(graph.attesting_edges(&a.id()).is_empty());
    }

    #[test]
    fn a_single_tests_edge_clears_both_endpoints_via_materialized_reverse() {
        // A real, discovered property of `FederatedGraph`'s reciprocity
        // invariant (`Edge::materialized_reverse`): `Tests`/`TestedBy` are
        // BOTH attestation-bearing, so one forward `Tests` edge clears both
        // the code anchor (via the forward edge) and the test anchor (via
        // the materialized `TestedBy` reverse) — not a fabricated
        // assumption, verified directly here.
        let as_of = commit("abcd1234");
        let code = exact_code_anchor("crates/ll-ultramap/src/x.rs", "code_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let test = exact_code_anchor("crates/ll-ultramap/tests/x_test.rs", "test_fn", "crates/ll-ultramap/tests/x_test.rs", &as_of);
        let edge = simple_edge(test.id(), code.id(), Relation::Tests);
        let graph = build_graph(vec![code, test], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 0);
        assert_eq!(report.total_exact_anchors, 2);
    }

    #[test]
    fn self_anchor_is_never_reported_as_an_orphan_even_when_unattested() {
        let as_of = commit("abcd1234");
        let anchor = self_anchor(&as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert!(report.orphans.is_empty(), "the self anchor must never testify to its own freshness by appearing as an orphan (NA-4/D-SELF)");
    }

    #[test]
    fn self_anchor_still_counts_toward_total_exact_anchors() {
        let as_of = commit("abcd1234");
        let anchor = self_anchor(&as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.total_exact_anchors, 1, "the self anchor is a real Exact coordinate and must still count toward the denominator");
    }

    #[test]
    fn a_non_self_anchor_sharing_the_self_locators_kind_but_different_module_path_is_still_an_orphan() {
        let as_of = commit("abcd1234");
        // Same kind (`Mod`) and name as the self locator, but a DIFFERENT
        // module_path — a genuinely different AnchorId, so this must not
        // be excluded from the orphan set.
        let locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/some-other-crate".to_string(),
            normalized_name: "ll_ultramap".to_string(),
            kind: AnchorKind::Mod,
        };
        let anchor = Anchor::new(
            locator,
            Confidence::Exact,
            "crates/some-other-crate/src/lib.rs".to_string(),
            None,
            blake3_len_framed(&[b"decoy"]),
            as_of.clone(),
            Provenance::CodeStructural,
            "crates/some-other-crate/src/lib.rs".to_string(),
            None,
            &DerivationToken::for_test(),
        );
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 1, "a distinct coordinate must never be swept up by the self-exclusion just because it shares the self locator's kind/name");
    }

    #[test]
    fn mixing_attested_and_unattested_anchors_reports_only_the_unattested_one() {
        let as_of = commit("abcd1234");
        let attested = exact_code_anchor("crates/ll-ultramap/src/x.rs", "attested_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let orphan = exact_code_anchor("crates/ll-ultramap/src/y.rs", "orphan_fn", "crates/ll-ultramap/src/y.rs", &as_of);
        let witness = exact_code_anchor("crates/ll-ultramap/tests/x_test.rs", "witness", "crates/ll-ultramap/tests/x_test.rs", &as_of);
        let edge = simple_edge(witness.id(), attested.id(), Relation::Verifies);
        let orphan_id = orphan.id();
        let graph = build_graph(vec![attested, orphan, witness], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert_eq!(report.orphans[0].anchor_id(), orphan_id);
    }

    #[test]
    fn multiple_isolated_anchors_all_appear_as_orphans() {
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..5)
            .map(|i| exact_code_anchor("crates/ll-ultramap/src/x.rs", &format!("fn_{i}"), &format!("crates/ll-ultramap/src/x{i}.rs"), &as_of))
            .collect();
        let graph = build_graph(anchors, vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 5);
    }

    #[test]
    fn orphan_count_field_always_equals_orphans_vec_len() {
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..3)
            .map(|i| exact_code_anchor("crates/ll-ultramap/src/x.rs", &format!("fn_{i}"), &format!("crates/ll-ultramap/src/x{i}.rs"), &as_of))
            .collect();
        let graph = build_graph(anchors, vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, report.orphans.len());
    }

    #[test]
    fn total_exact_anchors_counts_both_attested_and_unattested_exact_anchors() {
        let as_of = commit("abcd1234");
        let attested = exact_code_anchor("crates/ll-ultramap/src/x.rs", "attested_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let orphan = exact_code_anchor("crates/ll-ultramap/src/y.rs", "orphan_fn", "crates/ll-ultramap/src/y.rs", &as_of);
        let witness = exact_code_anchor("crates/ll-ultramap/tests/x_test.rs", "witness", "crates/ll-ultramap/tests/x_test.rs", &as_of);
        let edge = simple_edge(witness.id(), attested.id(), Relation::Verifies);
        let graph = build_graph(vec![attested, orphan, witness], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.total_exact_anchors, 3);
    }

    #[test]
    fn a_receipt_chain_head_anchor_without_a_receipts_edge_is_an_orphan() {
        let as_of = commit("abcd1234");
        let anchor = make_anchor(
            "gates/receipts/gate-ll-6",
            "gate-ll-6",
            AnchorKind::ReceiptChainHead { gate: "gate-ll-6".to_string() },
            Confidence::Exact,
            "gates/receipts/gate-ll-6",
            &as_of,
            Provenance::ReceiptChain,
        );
        let id = anchor.id();
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert_eq!(report.orphans[0].anchor_id(), id);
    }

    #[test]
    fn a_receipt_chain_head_anchor_with_a_receipts_edge_is_not_an_orphan() {
        let as_of = commit("abcd1234");
        let receipt = make_anchor(
            "gates/receipts/gate-ll-6",
            "gate-ll-6",
            AnchorKind::ReceiptChainHead { gate: "gate-ll-6".to_string() },
            Confidence::Exact,
            "gates/receipts/gate-ll-6",
            &as_of,
            Provenance::ReceiptChain,
        );
        let target = exact_code_anchor("crates/ll-ultramap/src/x.rs", "sealed_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let edge = simple_edge(receipt.id(), target.id(), Relation::Receipts);
        let graph = build_graph(vec![receipt, target], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 0);
    }

    #[test]
    fn orphans_are_produced_in_ascending_anchor_id_order() {
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..8)
            .map(|i| exact_code_anchor("crates/ll-ultramap/src/x.rs", &format!("orphan_{i}"), &format!("crates/ll-ultramap/src/x{i}.rs"), &as_of))
            .collect();
        let graph = build_graph(anchors, vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let ids: Vec<_> = report.orphans.iter().map(SeveredEar::anchor_id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted);
    }

    // ======================================================================
    // Determinism / order-invariance.
    // ======================================================================

    #[test]
    fn compute_negative_space_against_is_deterministic_across_repeated_calls() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "orphan_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let first = compute_negative_space_against(&graph, &MockSource::empty()).expect("first");
        let second = compute_negative_space_against(&graph, &MockSource::empty()).expect("second");
        assert_eq!(first, second);
    }

    #[test]
    fn compute_negative_space_against_is_order_invariant_wrt_extraction_merge_order() {
        let as_of = commit("abcd1234");
        let a = exact_code_anchor("crates/ll-ultramap/src/a.rs", "a", "crates/ll-ultramap/src/a.rs", &as_of);
        let b = exact_code_anchor("crates/ll-ultramap/src/b.rs", "b", "crates/ll-ultramap/src/b.rs", &as_of);
        let edge = simple_edge(b.id(), a.id(), Relation::Verifies);
        let e1 = Extraction::new(vec![a.clone()], vec![], vec![], as_of.clone());
        let e2 = Extraction::new(vec![b.clone()], vec![edge], vec![], as_of.clone());

        let forward = FederatedGraph::build(vec![e1.clone(), e2.clone()], as_of.clone()).expect("forward build");
        let shuffled = FederatedGraph::build(vec![e2, e1], as_of.clone()).expect("shuffled build");

        let forward_report = compute_negative_space_against(&forward, &MockSource::empty()).expect("forward computes");
        let shuffled_report = compute_negative_space_against(&shuffled, &MockSource::empty()).expect("shuffled computes");
        assert_eq!(forward_report, shuffled_report);
    }

    // ======================================================================
    // Serialize / JSON shape.
    // ======================================================================

    #[test]
    fn negative_space_report_serializes_to_valid_json() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "orphan_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let json = serde_json::to_string(&report).expect("serializes");
        assert!(!json.is_empty());
    }

    #[test]
    fn negative_space_report_json_contains_expected_top_level_keys() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "orphan_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let value = serde_json::to_value(&report).expect("serializes");
        let object = value.as_object().expect("report serializes to a JSON object");
        for key in ["total_exact_anchors", "orphan_count", "committed_orphan_count", "in_flight_orphan_count", "orphans"] {
            assert!(object.contains_key(key), "missing key {key}");
        }
    }

    #[test]
    fn severed_ear_json_contains_a_boundary_field() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/ll-ultramap/src/x.rs", "orphan_fn", "crates/ll-ultramap/src/x.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let value = serde_json::to_value(&report).expect("serializes");
        let boundary = &value["orphans"][0]["boundary"];
        assert_eq!(boundary, &serde_json::json!("InFlight"));
    }

    #[test]
    fn empty_report_serializes_with_an_empty_orphans_array() {
        let as_of = commit("abcd1234");
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let value = serde_json::to_value(&report).expect("serializes");
        assert_eq!(value["orphans"].as_array().expect("array").len(), 0);
    }

    #[test]
    fn negative_space_report_json_orphan_count_matches_array_length() {
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..4)
            .map(|i| exact_code_anchor("crates/ll-ultramap/src/x.rs", &format!("fn_{i}"), &format!("crates/ll-ultramap/src/x{i}.rs"), &as_of))
            .collect();
        let graph = build_graph(anchors, vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let value = serde_json::to_value(&report).expect("serializes");
        let array_len = value["orphans"].as_array().expect("array").len();
        assert_eq!(value["orphan_count"].as_u64(), Some(u64::try_from(array_len).expect("fits")));
    }

    // ======================================================================
    // HeadSource vs WorkTreeSource — the committed/in-flight boundary,
    // against a real git repository.
    // ======================================================================

    #[test]
    fn head_source_classifies_a_committed_orphan_as_committed() {
        let (_repo, handle) = seeded_repo("head-committed");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "seed", "seed.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let head_source = HeadSource::new(&handle);
        let report = compute_negative_space_against(&graph, &head_source).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert!(report.orphans[0].is_committed());
    }

    #[test]
    fn head_source_classifies_an_uncommitted_only_orphan_as_in_flight() {
        let (repo, handle) = seeded_repo("head-in-flight");
        repo.write_file("never-committed.txt", "new, never git-added");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "brand_new", "never-committed.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let head_source = HeadSource::new(&handle);
        let report = compute_negative_space_against(&graph, &head_source).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert!(!report.orphans[0].is_committed());
        assert_eq!(report.orphans[0].boundary, OrphanBoundary::InFlight);
    }

    #[test]
    fn work_tree_source_and_head_source_disagree_on_a_brand_new_uncommitted_file() {
        // The seam's central, defining property (mirrors
        // `extract/snapshot_source.rs`'s own "cross-source parity" tests):
        // the SAME orphan classifies differently depending on which source
        // observes it.
        let (repo, handle) = seeded_repo("cross-source-disagree");
        repo.write_file("brand-new.txt", "never committed");
        let cap = handle.open_read_capability().expect("open capability");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "brand_new", "brand-new.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);

        let head_source = HeadSource::new(&handle);
        let work_tree_source = WorkTreeSource::new(&cap);

        let head_report = compute_negative_space_against(&graph, &head_source).expect("head computes");
        let work_tree_report = compute_negative_space_against(&graph, &work_tree_source).expect("worktree computes");

        assert_eq!(head_report.orphans[0].boundary, OrphanBoundary::InFlight, "HeadSource must never see an uncommitted file");
        assert_eq!(work_tree_report.orphans[0].boundary, OrphanBoundary::Committed, "WorkTreeSource sees the file right now — the two sources genuinely diverge, not a defect");
    }

    #[test]
    fn work_tree_source_classifies_a_worktree_present_orphan_as_committed_boundary() {
        let (_repo, handle) = seeded_repo("worktree-present");
        let cap = handle.open_read_capability().expect("open capability");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "seed", "seed.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let work_tree_source = WorkTreeSource::new(&cap);
        let report = compute_negative_space_against(&graph, &work_tree_source).expect("computes");
        assert!(report.orphans[0].is_committed());
    }

    #[test]
    fn compute_negative_space_pub_wrapper_reports_committed_for_a_real_commit() {
        let (_repo, handle) = seeded_repo("pub-wrapper-committed");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "seed", "seed.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space(&graph, &handle).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert!(report.orphans[0].is_committed());
    }

    #[test]
    fn compute_negative_space_pub_wrapper_reports_in_flight_for_an_uncommitted_orphan() {
        let (repo, handle) = seeded_repo("pub-wrapper-in-flight");
        repo.write_file("uncommitted.txt", "dirty");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "dirty_fn", "uncommitted.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space(&graph, &handle).expect("computes");
        assert_eq!(report.orphan_count, 1);
        assert!(!report.orphans[0].is_committed());
    }

    #[test]
    fn compute_negative_space_pub_wrapper_is_stable_across_repeated_calls() {
        let (_repo, handle) = seeded_repo("pub-wrapper-stable");
        let as_of = handle.head().clone();
        let anchor = exact_code_anchor("crates/x", "seed", "seed.txt", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let first = compute_negative_space(&graph, &handle).expect("first");
        let second = compute_negative_space(&graph, &handle).expect("second");
        assert_eq!(first, second);
    }

    // ======================================================================
    // Error propagation.
    // ======================================================================

    #[test]
    fn classify_boundary_propagates_a_read_error() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/x", "orphan_fn", "any.rs", &as_of);
        let err = classify_boundary(&anchor, &FailingSource).expect_err("must propagate");
        assert!(matches!(err, UltramapError::Io { .. }));
    }

    #[test]
    fn compute_negative_space_against_propagates_a_read_error_from_the_source() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/x", "orphan_fn", "any.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let result = compute_negative_space_against(&graph, &FailingSource);
        assert!(result.is_err());
    }

    #[test]
    fn an_anchor_with_an_empty_source_path_never_panics() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/x", "no_path_fn", "", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("must not panic");
        assert_eq!(report.orphan_count, 1);
        assert_eq!(report.orphans[0].boundary, OrphanBoundary::InFlight);
    }

    #[test]
    fn a_large_batch_of_isolated_anchors_are_all_reported() {
        let as_of = commit("abcd1234");
        let anchors: Vec<Anchor> = (0..25)
            .map(|i| exact_code_anchor("crates/ll-ultramap/src/x.rs", &format!("orphan_{i}"), &format!("crates/ll-ultramap/src/x{i}.rs"), &as_of))
            .collect();
        let graph = build_graph(anchors, vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 25);
        assert_eq!(report.total_exact_anchors, 25);
    }

    // ======================================================================
    // NegativeSpaceReport derives.
    // ======================================================================

    #[test]
    fn negative_space_report_clone_is_equal() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/x", "orphan_fn", "x.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        let cloned = report.clone();
        assert_eq!(report, cloned);
    }

    #[test]
    fn negative_space_report_debug_is_nonempty() {
        let as_of = commit("abcd1234");
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert!(!format!("{report:?}").is_empty());
    }

    #[test]
    fn two_reports_with_different_orphan_sets_are_not_equal() {
        let as_of = commit("abcd1234");
        let a = exact_code_anchor("crates/x", "a", "a.rs", &as_of);
        let b = exact_code_anchor("crates/x", "b", "b.rs", &as_of);
        let graph_a = build_graph(vec![a], vec![], vec![], &as_of);
        let graph_b = build_graph(vec![b], vec![], vec![], &as_of);
        let report_a = compute_negative_space_against(&graph_a, &MockSource::empty()).expect("a computes");
        let report_b = compute_negative_space_against(&graph_b, &MockSource::empty()).expect("b computes");
        assert_ne!(report_a, report_b);
    }

    #[test]
    fn an_in_flight_orphan_is_never_simultaneously_reported_as_committed() {
        let as_of = commit("abcd1234");
        let anchor = exact_code_anchor("crates/x", "orphan_fn", "absent.rs", &as_of);
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::with_present(&["present.rs"])).expect("computes");
        assert_eq!(report.in_flight_orphan_count, 1);
        assert_eq!(report.committed_orphan_count, 0);
    }

    // ======================================================================
    // Broader attestation-relation coverage.
    // ======================================================================

    #[test]
    fn attesting_via_verifies_relation_also_clears_an_anchor() {
        let as_of = commit("abcd1234");
        let target = exact_code_anchor("crates/x", "target", "target.rs", &as_of);
        let verifier = exact_code_anchor("crates/x", "verifier", "verifier.rs", &as_of);
        let edge = simple_edge(verifier.id(), target.id(), Relation::Verifies);
        let graph = build_graph(vec![target, verifier], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 0);
    }

    #[test]
    fn attesting_via_attests_relation_also_clears_an_anchor() {
        let as_of = commit("abcd1234");
        let target = exact_code_anchor("crates/x", "target", "target.rs", &as_of);
        let attester = exact_code_anchor("crates/x", "attester", "attester.rs", &as_of);
        let edge = simple_edge(attester.id(), target.id(), Relation::Attests);
        let graph = build_graph(vec![target, attester], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 0);
    }

    #[test]
    fn attesting_via_receipts_relation_also_clears_an_anchor() {
        let as_of = commit("abcd1234");
        let target = exact_code_anchor("crates/x", "target", "target.rs", &as_of);
        let receipt = make_anchor(
            "gates/receipts/gate-x",
            "gate-x",
            AnchorKind::ReceiptChainHead { gate: "gate-x".to_string() },
            Confidence::Exact,
            "gates/receipts/gate-x",
            &as_of,
            Provenance::ReceiptChain,
        );
        let edge = simple_edge(receipt.id(), target.id(), Relation::Receipts);
        let graph = build_graph(vec![target, receipt], vec![edge], vec![], &as_of);
        let report = compute_negative_space_against(&graph, &MockSource::empty()).expect("computes");
        assert_eq!(report.orphan_count, 0);
    }

    #[test]
    fn a_selfmap_provenance_attestation_edge_is_unconstructible_so_cannot_hide_an_orphan() {
        // A defensive/regression check on the invariant this module's own
        // self-exclusion relies on being the ONLY way `SelfMap` provenance
        // can affect attestation: `Edge::new` structurally refuses a
        // `SelfMap`-provenance edge that uses an attestation relation
        // (D-SELF/NA-4), so there is no way to construct one that would
        // otherwise let a `SelfMap` edge silently clear a real orphan.
        let as_of = commit("abcd1234");
        let a = exact_code_anchor("crates/x", "a", "a.rs", &as_of);
        let b = exact_code_anchor("crates/x", "b", "b.rs", &as_of);
        let result = Edge::new(a.id(), b.id(), Relation::Tests, Provenance::SelfMap);
        assert!(matches!(result, Err(UltramapError::SelfAttestation)));
    }
}
