//! The Graph surface (R41): `docs/graph/graph.json` → Inferred `CensusEdge`s.
//!
//! Fiber F13 (`DESIGN_ULTRAMAP_P0.md` §13): [`CensusExtractor`] parses the
//! habitat's call-graph census (`nodes[{id,label,source_file,
//! source_location,community}]` + `links[{source,target,relation,
//! confidence,weight}]`) into [`crate::anchor::Anchor`]s and
//! [`crate::edge::CensusEdge`]s. Every anchor this extractor emits is
//! [`crate::anchor::Confidence::Inferred`]; **it produces ZERO
//! [`crate::edge::Edge`]s** — the census surface is attestation-impossible
//! *by type*, not by a runtime policy check (U-09): [`crate::extract::Extraction::edges`]
//! stays empty on every call, and [`crate::extract::Extraction::inferred`]
//! (a `Vec<`[`crate::edge::CensusEdge`]`>`) carries no field or method that
//! could express a [`crate::edge::Relation`] at all — see this module's own
//! `compile_fail` doctest below and `crate::edge`'s "Why `CensusEdge`
//! derives `PartialEq` but not `Eq`" note for the type-level enforcement
//! this module inherits rather than re-implements.
//!
//! # Read-only, fd-relative, never a fabricated anchor
//!
//! [`CensusExtractor::extract`] reads the census file through
//! [`crate::fdio`] (`openat`/`O_NOFOLLOW`, never a path-based check-then-use
//! — the P6/P7 TOCTOU scar this crate refuses to repeat). A genuinely
//! *missing* census (no directory, no file) yields
//! [`crate::extract::Extraction::empty`] — honest, never a fabricated
//! anchor or edge. A symlinked ancestor directory or leaf file is refused
//! ([`crate::UltramapError::UnsafeTarget`]), never followed. A link whose
//! `source`/`target` census id does not name a known node is **skipped** —
//! a dangling census link is a normal, honest outcome of an evolving
//! call-graph export, not a defect this extractor raises an error over.
//!
//! # Not a heuristic, not hand-authored
//!
//! Every anchor/edge this module produces is a direct, deterministic
//! projection of `docs/graph/graph.json`'s own content — there is no
//! judgment call, filter, or hand-authored mapping table beyond the fixed
//! `Locator`/[`crate::anchor::AnchorKind::CensusNode`] shape every anchor
//! takes (U-17's derived-tombstone discipline lives in `crate::audit`, a
//! separate fiber; this module never classifies churn vs. break).
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! The live cross-family security review (`state/ultramap/sho-p0-lens1-
//! fstoctou.md`, KEYSTONE finding L1#1) found this extractor's
//! [`crate::anchor::Anchor::source_path`] pointed at the census NODE's
//! *referenced* code file (`node.source_file`) while
//! [`crate::anchor::Anchor::content_digest`] was actually formed from
//! `docs/graph/graph.json` itself (`label` + `source_location`) — two
//! genuinely different files. A freshness check that (as `resolve.rs`'s
//! `stamp_freshness` does) re-derives staleness from a `git diff` match
//! against `source_path` can therefore never observe an ordinary,
//! uncommitted, same-HEAD mutation of `graph.json`: it stamps `Fresh` on
//! stale content deterministically, no race required. Two changes close
//! this here:
//!
//! - **[`Anchor::derivation_path`] now names `docs/graph/graph.json`
//!   itself** (this extractor's own [`CensusExtractor::graph_json`],
//!   rendered repo-relative via [`repo_relative_string`] when possible) —
//!   the *exact* file whose bytes formed [`Anchor::content_digest`]. This
//!   is the coordinate a freshness check re-reads and re-hashes.
//!   [`Anchor::source_path`] keeps its pre-existing, still-legitimate
//!   *display* meaning (`node.source_file`, the code file the census node
//!   *describes* — a materially different, and still useful, coordinate).
//! The repository root the [`Anchor::derivation_path`] computation needs is
//! derived fresh from `extract`'s own `repo: &`[`crate::repo::RepoAt`]
//! parameter (`repo.root()`) on every call — never stored on
//! [`CensusExtractor`] itself (the P0 keystone oracle contract; see
//! `crate::extract`'s own "as-built amendment" doc).
//!
//! # As-built amendment (2026-07-12, positive-control keystone remediation)
//!
//! `derivation_path` naming `docs/graph/graph.json` (above) closed HALF of
//! L1#1; `content_digest` still was not actually re-derivable from that
//! file's raw bytes — it was `blake3_len_framed(&[label, source_location])`,
//! a length-framed digest over two DECODED fields, a formula
//! `resolve.rs::stamp_freshness`'s raw-byte recompute could never
//! reproduce (a genuine drift detector needs to be able to reproduce the
//! value from bytes alone). The live main-loop positive-control finding
//! (`tests/freshness_seed.rs`'s
//! `seed_unmutated_anchor_at_same_head_is_fresh_for_census`) proved the
//! consequence: an UNMUTATED census node anchor could never stamp `Fresh`
//! either. `content_digest` is now
//! [`crate::anchor::content_digest_of_region`] over the census file's raw
//! bytes (`derivation_span = None` — the whole file), computed ONCE per
//! `extract()` call and shared by every node the census names — see
//! [`crate::anchor::content_digest_of_region`]'s own doc for the
//! deliberate, accepted consequence (any node's mutation now marks every
//! OTHER node in the same census file stale too; conservative, never a
//! false `Fresh`; [`AnchorId`] identity is unaffected, since it never
//! depends on `content_digest`).
//!
//! # As-built amendment (P1 pattern step: the `SnapshotSource` seam bridge)
//!
//! [`CensusExtractor::extract`] and [`CensusExtractor::extract_committed`]
//! now share one pure core, [`extract_census_core`], that differs only in
//! which [`crate::extract::snapshot_source::SnapshotSource`] it reads
//! through: [`crate::extract::snapshot_source::WorkTreeSource`] (working
//! tree, fd-relative, `O_NOFOLLOW`) for `extract`, or
//! [`crate::extract::snapshot_source::HeadSource`] (the pinned `HEAD`
//! commit, via `git cat-file`) for `extract_committed`. Both the byte
//! inventory AND the byte content now flow exclusively through that one
//! `source` parameter — `repo: &`[`RepoAt`] is used only for
//! `repo.root()` (to compute the repo-relative coordinate the seam
//! requires) and, inside [`extract_census_bytes`], `repo.open_read_capability()`
//! for `cap.head()`/`cap.derivation_token()` (`as_of` stamping and
//! [`Anchor`] construction authority) — that second capability is never
//! used to read [`CensusExtractor::graph_json`]'s content, so it stays
//! orthogonal to `source` and cannot reintroduce a worktree read into the
//! committed path.
//!
//! **Two disclosed, behavior-preserving-for-production deltas — both
//! fail-closed (they only ever turn a previously-accepted odd input into a
//! refusal, never the reverse):**
//!
//! 1. *Live path, absolute-out-of-repo:* the LIVE path previously read
//!    `graph_json` through a raw, repo-independent `fdio` walk
//!    (absolute-or-cwd-relative, symlink-safe but otherwise unscoped) — it
//!    could read a census file anywhere on the filesystem, in or out of the
//!    discovered repository. Routing `extract` through
//!    [`crate::extract::snapshot_source::WorkTreeSource`] means the live
//!    path now requires the same repo-root-relative coordinate the
//!    committed path already required, so a `graph_json` outside the repo
//!    root is now refused (an [`UltramapError::Io`], the same shape
//!    `extract_committed` already returned for the same input) rather than
//!    silently read via an ambient filesystem path.
//!
//! 2. *Committed path, already-relative input:* the COMMITTED path's
//!    pre-reroute branch accepted an already-repo-relative `graph_json`
//!    verbatim as a `git` pathspec, with no repo-root verification. Now
//!    `extract_committed` — like `extract` — resolves `graph_json` through
//!    [`repo_relative_string`] against `repo.root()`, so a `graph_json`
//!    that is not an absolute path *under* the repo root (e.g. a bare
//!    relative `"docs/graph/graph.json"`) is now refused with the same
//!    [`UltramapError::Io`] rather than used unverified. This is the
//!    symmetric half: after the reroute BOTH entry points demand an
//!    absolute, in-repo coordinate, so the two paths can never disagree on
//!    which file they resolve.
//!
//! Every production caller (`ll-cli`'s `root.join(DEFAULT_CENSUS_GRAPH_JSON)`)
//! always supplies an absolute, in-repo path, so both deltas are
//! unobservable in production. Delta 1 changes exactly one non-hermeticity
//! test's expectation; delta 2 is pinned by
//! [`tests::a_relative_graph_json_is_refused_by_both_paths_after_the_reroute`]
//! (see this module's own test suite).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::anchor::{
    content_digest_of_region, Anchor, AnchorId, AnchorKind, Confidence, Locator, Span, Surface,
    VersionedSurface,
};
use crate::edge::{CensusEdge, Provenance};
use crate::error::UltramapError;
use crate::extract::private::Sealed;
use crate::extract::snapshot_source::{HeadSource, SnapshotSource, WorkTreeSource};
use crate::extract::{Extraction, SurfaceExtractor};
use crate::repo::RepoAt;

/// The Graph surface (R41) extractor: `docs/graph/graph.json` → Inferred
/// [`crate::anchor::Anchor`]s and [`crate::edge::CensusEdge`]s.
///
/// Holds the census file's own path (an absolute or process-relative
/// [`PathBuf`], resolved by the caller — this type never guesses a default
/// location itself, matching every other P0 extractor's constructor shape).
/// The repository root used to render [`crate::anchor::Anchor::derivation_path`]
/// repo-relative is derived fresh from `extract`'s own `repo` parameter —
/// never stored here (see this module's own "as-built amendment" doc).
pub struct CensusExtractor {
    graph_json: PathBuf,
}

impl CensusExtractor {
    /// Builds a census extractor that will read `graph_json` (typically
    /// `<repo_root>/docs/graph/graph.json`) when [`SurfaceExtractor::extract`]
    /// is called. Does not touch the filesystem itself — a missing or
    /// unreadable path is only ever observed at `extract` time.
    #[must_use]
    pub fn new(graph_json: PathBuf) -> CensusExtractor {
        CensusExtractor { graph_json }
    }

    /// Extracts the census exclusively from its blob in the pinned commit
    /// (via [`crate::extract::snapshot_source::HeadSource`] — see this
    /// module's own "as-built amendment" doc). A missing committed census
    /// is an honest empty surface. Immune to any subsequent working-tree
    /// edit, deletion, or untracked-file injection at
    /// [`CensusExtractor::graph_json`]'s coordinate — the committed path
    /// never opens that path on disk at all.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError`] for an unsafe/out-of-repository path, Git
    /// object read failure, over-budget blob, or malformed census document.
    pub fn extract_committed(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        extract_census_core(repo, &self.graph_json, &HeadSource::new(repo))
    }
}

impl Sealed for CensusExtractor {}

/// # Structural attestation-impossibility (U-09)
///
/// [`CensusExtractor::extract`] never returns a value from which an
/// attestation [`crate::edge::Relation`] can be read: its
/// [`crate::extract::Extraction::inferred`] field holds
/// [`crate::edge::CensusEdge`]s, and that type carries no `rel` field —
/// the following fails to compile, not because of a runtime policy check
/// but because the field genuinely does not exist:
///
/// ```compile_fail
/// use ll_ultramap::extract::census::CensusExtractor;
/// use ll_ultramap::extract::SurfaceExtractor;
/// use ll_ultramap::repo::RepoAt;
///
/// fn bad(repo: &RepoAt) {
///     let extractor = CensusExtractor::new("docs/graph/graph.json".into());
///     let extraction = extractor.extract(repo).expect("extract succeeds");
///     // `Extraction::inferred` is `Vec<CensusEdge>`; `CensusEdge` has no
///     // `.rel` field to project an Inferred census edge into an
///     // attestation relation — E0609, not a runtime refusal
///     // (U-09, `DESIGN_ULTRAMAP_P0.md` §13).
///     let _ = extraction.inferred()[0].rel;
/// }
/// ```
impl SurfaceExtractor for CensusExtractor {
    fn surface(&self) -> Surface {
        Surface::Versioned(VersionedSurface::Graph)
    }

    /// Parses the census at [`CensusExtractor::graph_json`] into one
    /// [`Anchor`] per node (always [`Confidence::Inferred`]) and one
    /// [`CensusEdge`] per link whose endpoints both resolve to a known
    /// node. [`Extraction::edges`] is always empty on the returned value —
    /// this extractor never constructs a [`crate::edge::Edge`].
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::UnsafeTarget`] if any path component from
    /// the census file's parent directory down to the file itself is a
    /// symlink (refused, never followed). Returns [`UltramapError::Parse`]
    /// (`surface == "graph"`) if the file's bytes are not valid JSON, or do
    /// not match the census shape (a node missing `id`/`label`/
    /// `source_file`, or a value of the wrong type). Returns
    /// [`UltramapError::Io`] for any other read failure (including the
    /// content exceeding [`crate::fdio::DEFAULT_MAX_READ_BYTES`]). Returns
    /// [`UltramapError::Io`] if [`CensusExtractor::graph_json`] does not
    /// resolve to a coordinate inside `repo`'s root (see
    /// [`extract_census_core`]'s own doc). A genuinely *missing* census (no
    /// parent directory, or the file itself absent) is **not** an error: it
    /// yields [`Extraction::empty`], stamped with `cap`'s pinned `HEAD`.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        extract_census_core(repo, &self.graph_json, &WorkTreeSource::new(&cap))
    }
}

/// Shared core for both [`CensusExtractor::extract`] (working tree, via
/// [`crate::extract::snapshot_source::WorkTreeSource`]) and
/// [`CensusExtractor::extract_committed`] (pinned `HEAD`, via
/// [`crate::extract::snapshot_source::HeadSource`]): resolves `graph_json`
/// to a repository-root-relative coordinate, reads its bytes exclusively
/// through `source`, and funnels the result into [`extract_census_bytes`].
/// `source` is the ONLY thing that differs between the two call paths —
/// see this module's own "as-built amendment" doc and
/// [`crate::extract::snapshot_source`]'s doc for why `WorkTreeSource` and
/// `HeadSource` legitimately disagree on a dirty tree and agree on a
/// clean one.
///
/// [`extract_census_bytes`] independently re-opens a
/// [`crate::repo::ReadCapability`] of its own (for `cap.head()`/
/// `cap.derivation_token()` — `as_of` stamping and [`Anchor`] construction
/// authority). That second capability is used only for those two calls,
/// **never** to read `graph_json`'s content, so it stays orthogonal to
/// `source` — repurposing it to read bytes on the committed path would
/// silently reintroduce a worktree read into what must stay a `HEAD`-only
/// derivation.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `graph_json` does not resolve to a
/// coordinate inside `repo`'s root (a raw filesystem path escape, absolute
/// or otherwise, is refused rather than silently read); otherwise
/// propagates whatever `source.read` or [`extract_census_bytes`] returns.
fn extract_census_core(repo: &RepoAt, graph_json: &Path, source: &dyn SnapshotSource) -> Result<Extraction, UltramapError> {
    let relative = repo_relative_string(graph_json, repo.root()).ok_or_else(|| UltramapError::Io {
        path: graph_json.display().to_string(),
        reason: "census input must be inside the pinned repository root".to_string(),
    })?;
    let bytes = source.read(&relative)?;
    extract_census_bytes(repo, graph_json, bytes)
}

/// Shared parser/deriver for live and committed census bytes.
fn extract_census_bytes(repo: &RepoAt, graph_json: &Path, bytes: Option<Vec<u8>>) -> Result<Extraction, UltramapError> {
    let cap = repo.open_read_capability()?;
    let Some(bytes) = bytes else {
        return Ok(Extraction::empty(cap.head().clone()));
    };
    let parsed: CensusFile = serde_json::from_slice(&bytes).map_err(|err| UltramapError::Parse {
        surface: "graph".to_string(),
        path: graph_json.display().to_string(),
        reason: err.to_string(),
    })?;
    let derivation_path = repo_relative_string(graph_json, repo.root()).unwrap_or_else(|| graph_json.display().to_string());
    let census_digest = content_digest_of_region(&bytes, None);
    let as_of = cap.head().clone();
    let token = cap.derivation_token();
    let mut id_map: BTreeMap<u64, AnchorId> = BTreeMap::new();
    let mut anchors = Vec::with_capacity(parsed.nodes.len());
    for node in &parsed.nodes {
        let locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Graph),
            module_path: node.source_file.clone(),
            normalized_name: node.label.clone(),
            kind: AnchorKind::CensusNode,
        };
        let id = locator.anchor_id();
        if id_map.insert(node.id, id).is_some() {
            return Err(UltramapError::Parse {
                surface: "graph".to_string(),
                path: graph_json.display().to_string(),
                reason: format!("duplicate census node id {} is ambiguous", node.id),
            });
        }
        anchors.push(Anchor::new(
            locator,
            Confidence::Inferred,
            node.source_file.clone(),
            parse_source_location(&node.source_location),
            census_digest,
            as_of.clone(),
            Provenance::GraphCensus,
            derivation_path.clone(),
            None,
            &token,
        ));
    }
    let mut inferred = Vec::with_capacity(parsed.links.len());
    for link in &parsed.links {
        let (Some(&from), Some(&to)) = (id_map.get(&link.source), id_map.get(&link.target)) else {
            continue;
        };
        inferred.push(CensusEdge::new(from, to, link.relation.clone(), link.weight));
    }
    let mut extraction = Extraction::new(anchors, Vec::new(), inferred, as_of);
    extraction.canonicalize();
    Ok(extraction)
}

/// Strips `repo_root` off the front of `absolute`, rejoining the remaining
/// components with `/` (never the platform separator) for a stable,
/// portable repo-relative coordinate. Purely lexical — never touches the
/// filesystem (no `canonicalize`, no re-open) — so this can safely run
/// *after* [`CensusExtractor::extract`] has already read `absolute`'s bytes
/// without reintroducing the L1#5 post-read-canonicalize TOCTOU class
/// `crate::extract::runbook`'s own "as-built amendment" doc describes.
///
/// Returns `None` (never a misleadingly "repo-relative-looking" string
/// that could actually escape `repo_root`) when `absolute` is not
/// (strictly) nested under `repo_root`, when the two paths share no
/// relationship at all, or when the stripped remainder still contains a
/// `..`/root/prefix component (a lexically malformed `repo_root` or
/// `absolute`, or a genuine attempt to escape).
#[must_use]
pub(crate) fn repo_relative_string(absolute: &Path, repo_root: &Path) -> Option<String> {
    let relative = absolute.strip_prefix(repo_root).ok()?;
    if relative
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return None;
    }
    let joined: Vec<String> = relative.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if joined.is_empty() {
        None
    } else {
        Some(joined.join("/"))
    }
}

// ============================================================================
// The raw JSON shape (`habitat-graph.graph.v0`) — private deserialize-only
// mirrors of `docs/graph/graph.json`'s node/link records. Both top-level
// collections are required: an explicit empty array is an honest empty
// census, while an absent collection is malformed and must not silently
// shrink the graph. Any field this extractor does not
// consume (`community`, the link `confidence` string, the file's own
// `directed`/`graph`/`multigraph` envelope keys) is simply not modeled here
// — serde ignores unrecognized JSON keys by default (no
// `#[serde(deny_unknown_fields)]`), so the real, larger census file
// deserializes cleanly against this narrower shape.
// ============================================================================

#[derive(Debug, Deserialize)]
struct CensusFile {
    nodes: Vec<CensusNodeRaw>,
    links: Vec<CensusLinkRaw>,
}

#[derive(Debug, Deserialize)]
struct CensusNodeRaw {
    id: u64,
    label: String,
    source_file: String,
    #[serde(default)]
    source_location: String,
}

#[derive(Debug, Deserialize)]
struct CensusLinkRaw {
    source: u64,
    target: u64,
    relation: String,
    #[serde(default)]
    weight: f64,
}

/// Parses a census node's `source_location` (e.g. `"L135"`) into a
/// single-line [`Span`] (`start_line == end_line`, since a census node
/// names one line, never a range). Returns `None` for any string that does
/// not match the `L<digits>` shape (a missing/empty `source_location`, or a
/// future export format this extractor has not been taught) — never a
/// fabricated span.
fn parse_source_location(raw: &str) -> Option<Span> {
    let digits = raw.strip_prefix('L')?;
    let line: u32 = digits.parse().ok()?;
    Some(Span {
        start_line: line,
        end_line: line,
    })
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{extract_census_bytes, parse_source_location, repo_relative_string, CensusExtractor, CensusFile, CensusNodeRaw};
    use crate::anchor::{AnchorKind, Confidence, Locator, Span, Surface, VersionedSurface};
    use crate::edge::Provenance;
    use crate::error::UltramapError;
    use crate::extract::{Extraction, SurfaceExtractor};
    use crate::repo::RepoAt;

    // ------------------------------------------------------------------
    // Scratch git repo fixture: a disposable, temp-dir-rooted repository.
    // Never touches the real `loom-lattice-habitat` checkout. Mirrors the
    // `anchor.rs`/`edge.rs`/`repo.rs`/`extract/mod.rs` `ScratchRepo` idiom
    // (own, private copy per fiber — no cross-file coupling). This module
    // only ever needs `RepoAt::head()` for `as_of` stamping; the census
    // file itself is written as a plain (uncommitted) scratch file, since
    // `CensusExtractor` reads through `fdio`, never through git.
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!(
                "ll-ultramap-census-test-{label}-{n}-{}",
                std::process::id()
            ));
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
                    "user.name=ll-ultramap-census-test",
                    "-c",
                    "user.email=census-test@example.invalid",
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
            assert!(
                out.status.success(),
                "git init failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn write_file(&self, rel: &str, contents: &str) -> PathBuf {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("mkdir parent");
            }
            std::fs::write(&path, contents).expect("write file");
            path
        }

        fn commit(&self, message: &str) {
            let add = self.run_git(&["add", "-A"]);
            assert!(
                add.status.success(),
                "git add failed: {}",
                String::from_utf8_lossy(&add.stderr)
            );
            let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            assert!(
                commit.status.success(),
                "git commit failed: {}",
                String::from_utf8_lossy(&commit.stderr)
            );
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// Builds a fresh scratch repo with one seed commit and discovers a
    /// [`RepoAt`] handle over it. Returns the [`ScratchRepo`] alongside the
    /// handle so the temp directory stays alive for the caller's scope.
    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("seed.txt", "seed content");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        (repo, handle)
    }

    /// Runs `CensusExtractor::new(graph_json).extract(handle)` — the one
    /// place every test below funnels `extract()` through. `repo_fixture`
    /// is no longer needed to build a `repo_root` (the extractor derives
    /// its own from `handle.root()` — see this module's own "as-built
    /// amendment" doc); it stays as a parameter only to avoid rewriting
    /// every call site below and is intentionally unused.
    fn extract_over(_repo_fixture: &ScratchRepo, handle: &RepoAt, graph_json: PathBuf) -> Result<Extraction, UltramapError> {
        CensusExtractor::new(graph_json).extract(handle)
    }

    /// The real `loom-lattice-habitat` workspace root (two levels up from
    /// this crate's manifest directory), used only by the `#[ignore]`d
    /// real-repo smoke test below — never mutated.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root resolves")
    }

    /// The [`Locator`] this extractor derives for a given `(source_file,
    /// label)` pair — built the exact same way `CensusExtractor::extract`
    /// builds it, so tests can compute an expected [`crate::AnchorId`]
    /// independently rather than trusting the extractor's own output
    /// circularly.
    fn expected_census_locator(source_file: &str, label: &str) -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Graph),
            module_path: source_file.to_string(),
            normalized_name: label.to_string(),
            kind: AnchorKind::CensusNode,
        }
    }

    // ======================================================================
    // CensusExtractor::surface
    // ======================================================================

    #[test]
    fn surface_reports_versioned_graph() {
        let extractor = CensusExtractor::new(PathBuf::from("docs/graph/graph.json"));
        assert_eq!(extractor.surface(), Surface::Versioned(VersionedSurface::Graph));
    }

    #[test]
    fn surface_is_stable_across_repeated_calls() {
        let extractor = CensusExtractor::new(PathBuf::from("docs/graph/graph.json"));
        assert_eq!(extractor.surface(), extractor.surface());
    }

    // ======================================================================
    // extract(): success path — anchors
    // ======================================================================

    #[test]
    fn extract_returns_ok_for_a_valid_minimal_census() {
        let (repo, handle) = seeded_repo("minimal-ok");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"admit","source_file":"crates/ll-memory/src/store.rs","source_location":"L42"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path);
        assert!(extraction.is_ok(), "expected Ok, got {extraction:?}");
    }

    #[test]
    fn extract_populates_one_anchor_per_node() {
        let (repo, handle) = seeded_repo("one-anchor-per-node");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"},
                {"id":3,"label":"c","source_file":"c.rs","source_location":"L3"}
            ],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors().len(), 3);
    }

    #[test]
    fn extract_anchor_confidence_is_always_inferred() {
        let (repo, handle) = seeded_repo("confidence-inferred");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.anchors().iter().all(|a| a.confidence() == Confidence::Inferred));
    }

    #[test]
    fn extract_anchor_module_path_matches_source_file() {
        let (repo, handle) = seeded_repo("module-path-matches");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"admit","source_file":"crates/ll-memory/src/store.rs","source_location":"L42"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].locator().module_path, "crates/ll-memory/src/store.rs");
    }

    #[test]
    fn extract_anchor_normalized_name_matches_label() {
        let (repo, handle) = seeded_repo("normalized-name-matches");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"admit","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].locator().normalized_name, "admit");
    }

    #[test]
    fn extract_anchor_kind_is_census_node() {
        let (repo, handle) = seeded_repo("kind-census-node");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].locator().kind, AnchorKind::CensusNode);
    }

    #[test]
    fn extract_anchor_provenance_is_graph_census() {
        let (repo, handle) = seeded_repo("provenance-graph-census");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].provenance(), Provenance::GraphCensus);
    }

    #[test]
    fn extract_anchor_source_path_matches_source_file() {
        let (repo, handle) = seeded_repo("source-path-matches");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"nested/deep/file.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].source_path(), "nested/deep/file.rs");
    }

    #[test]
    fn extract_anchor_as_of_matches_repo_head() {
        let (repo, handle) = seeded_repo("as-of-matches-head");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].as_of(), handle.head());
    }

    #[test]
    fn extract_extraction_as_of_matches_repo_head() {
        let (repo, handle) = seeded_repo("extraction-as-of-matches-head");
        let path = repo.write_file("docs/graph/graph.json", r#"{"nodes":[],"links":[]}"#);
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.as_of(), handle.head());
    }

    #[test]
    fn extract_anchor_content_digest_is_32_bytes() {
        let (repo, handle) = seeded_repo("digest-32-bytes");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].content_digest().len(), 32);
    }

    #[test]
    fn extract_anchor_content_digest_never_equals_the_raw_label_bytes() {
        let (repo, handle) = seeded_repo("digest-never-equals-label");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_ne!(&extraction.anchors()[0].content_digest()[..], b"a");
    }

    #[test]
    fn extract_anchor_content_digest_is_shared_by_every_node_in_the_same_census_file() {
        // content_digest is now the crate-wide raw-bytes rule: one digest
        // per CENSUS FILE (derivation_span = None -- the whole file), not
        // one per node (see this module's own "As-built amendment
        // (2026-07-12" doc for why a per-node structural digest could
        // never be re-derived from raw bytes alone). Two nodes sharing one
        // census file therefore legitimately share one content_digest,
        // even though their AnchorIds never collide (different labels).
        let (repo, handle) = seeded_repo("digest-shared-same-file");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"alpha","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"beta","source_file":"a.rs","source_location":"L1"}
            ],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_ne!(extraction.anchors()[0].id(), extraction.anchors()[1].id(), "sanity: distinct labels must never share an AnchorId");
        assert_eq!(
            extraction.anchors()[0].content_digest(),
            extraction.anchors()[1].content_digest(),
            "two nodes from the SAME census file must share one whole-file content_digest"
        );
    }

    #[test]
    fn extract_anchor_content_digest_differs_across_two_different_census_files() {
        let (repo, handle) = seeded_repo("digest-differs-across-files");
        let path_a = repo.write_file(
            "docs/graph/graph-a.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let path_b = repo.write_file(
            "docs/graph/graph-b.json",
            r#"{"nodes":[{"id":1,"label":"b","source_file":"b.rs","source_location":"L2"}],"links":[]}"#,
        );
        let extraction_a = extract_over(&repo, &handle, path_a).expect("extract a succeeds");
        let extraction_b = extract_over(&repo, &handle, path_b).expect("extract b succeeds");
        assert_ne!(
            extraction_a.anchors()[0].content_digest(),
            extraction_b.anchors()[0].content_digest(),
            "two genuinely different census files must never share a content_digest"
        );
    }

    #[test]
    fn extract_anchor_content_digest_matches_the_crate_wide_whole_file_raw_bytes_formula() {
        let (repo, handle) = seeded_repo("digest-matches-formula");
        let json = r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        let path = repo.write_file("docs/graph/graph.json", json);
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(*extraction.anchors()[0].content_digest(), crate::anchor::content_digest_of_region(json.as_bytes(), None));
    }

    #[test]
    fn extract_anchor_content_digest_is_deterministic_across_two_separate_extracts() {
        let (repo, handle) = seeded_repo("digest-deterministic");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let first = extract_over(&repo, &handle, path.clone()).expect("first extract");
        let second = extract_over(&repo, &handle, path).expect("second extract");
        assert_eq!(first.anchors()[0].content_digest(), second.anchors()[0].content_digest());
    }

    #[test]
    fn extract_anchor_source_span_parsed_from_l_prefixed_location() {
        let (repo, handle) = seeded_repo("span-l-prefixed");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L135"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(
            extraction.anchors()[0].source_span(),
            Some(Span { start_line: 135, end_line: 135 })
        );
    }

    #[test]
    fn extract_anchor_source_span_is_none_for_an_unparseable_location() {
        let (repo, handle) = seeded_repo("span-unparseable");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"not-a-line-ref"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.anchors()[0].source_span().is_none());
    }

    #[test]
    fn extract_anchor_source_span_is_none_when_the_location_field_is_absent() {
        let (repo, handle) = seeded_repo("span-absent-field");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.anchors()[0].source_span().is_none());
    }

    #[test]
    fn extract_anchor_id_matches_locator_anchor_id_invariant() {
        let (repo, handle) = seeded_repo("id-matches-locator");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].id(), extraction.anchors()[0].locator().anchor_id());
    }

    #[test]
    fn extract_anchor_id_matches_an_independently_computed_locator() {
        let (repo, handle) = seeded_repo("id-matches-independent-locator");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"admit","source_file":"crates/ll-memory/src/store.rs","source_location":"L42"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        let expected = expected_census_locator("crates/ll-memory/src/store.rs", "admit").anchor_id();
        assert_eq!(extraction.anchors()[0].id(), expected);
    }

    #[test]
    fn extract_two_nodes_with_same_label_but_different_source_file_get_distinct_ids() {
        let (repo, handle) = seeded_repo("distinct-ids-by-source-file");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"new","source_file":"crates/a/src/lib.rs","source_location":"L1"},
                {"id":2,"label":"new","source_file":"crates/b/src/lib.rs","source_location":"L1"}
            ],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_ne!(extraction.anchors()[0].id(), extraction.anchors()[1].id());
    }

    // ======================================================================
    // extract(): derivation_path / derivation_span — the KEYSTONE fix
    // (L1#1): the exact file whose bytes formed content_digest, structurally
    // distinct from source_path.
    // ======================================================================

    #[test]
    fn extract_anchor_derivation_path_is_the_census_file_not_the_node_source_file() {
        let (repo, handle) = seeded_repo("derivation-path-is-census-file");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"admit","source_file":"crates/ll-memory/src/store.rs","source_location":"L42"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        let anchor = &extraction.anchors()[0];
        assert_eq!(anchor.derivation_path(), "docs/graph/graph.json");
        assert_ne!(
            anchor.derivation_path(),
            anchor.source_path(),
            "the KEYSTONE fix: derivation_path (the digest source) must differ from source_path \
             (the node's referenced code file) whenever they legitimately differ"
        );
    }

    #[test]
    fn extract_anchor_derivation_path_is_repo_relative_when_graph_json_is_under_repo_root() {
        let (repo, handle) = seeded_repo("derivation-path-repo-relative");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].derivation_path(), "docs/graph/graph.json");
        assert!(
            !Path::new(extraction.anchors()[0].derivation_path()).is_absolute(),
            "derivation_path must be repo-relative, got {}",
            extraction.anchors()[0].derivation_path()
        );
    }

    #[test]
    fn extract_anchor_derivation_path_is_identical_across_every_node_in_the_same_file() {
        let (repo, handle) = seeded_repo("derivation-path-shared-across-nodes");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors()[0].derivation_path(), extraction.anchors()[1].derivation_path());
    }

    #[test]
    fn extract_anchor_derivation_span_is_none() {
        let (repo, handle) = seeded_repo("derivation-span-none");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L42"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(
            extraction.anchors()[0].derivation_span().is_none(),
            "census hashes derived node fields, not a literal byte range -- no natural single span exists"
        );
    }

    #[test]
    fn extract_refuses_a_census_path_outside_the_repo_root_consistently_with_extract_committed() {
        // As-built amendment (`SnapshotSource` seam bridge): `extract` now
        // routes exclusively through `WorkTreeSource`, which -- like
        // `HeadSource` on the committed path -- refuses any coordinate that
        // does not resolve inside the discovered repository's root, rather
        // than falling back to an ambient, repo-independent filesystem
        // read. This closes the prior live/committed asymmetry (the old
        // fdio-based live read could reach any absolute path on the
        // filesystem, in or out of the repo, while the committed path
        // already refused an out-of-repo path). Zero production callers
        // are affected: `ll-cli` always supplies an absolute, in-repo path.
        let (_repo, handle) = seeded_repo("derivation-path-outside-root");
        let outside = ScratchRepo::new("derivation-path-outside-root-graph");
        let path = outside.write_file(
            "graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let err = CensusExtractor::new(path.clone())
            .extract(&handle)
            .expect_err("a census path outside the discovered repo's root must now be refused, matching extract_committed");
        match err {
            UltramapError::Io { path: err_path, reason } => {
                assert_eq!(err_path, path.display().to_string());
                assert!(reason.contains("pinned repository root"), "unexpected reason: {reason}");
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    // ======================================================================
    // extract(): success path — inferred (CensusEdge) + the attestation-
    // impossibility law (U-09: `edges` always empty).
    // ======================================================================

    #[test]
    fn extract_edges_is_always_empty_even_when_links_are_present() {
        let (repo, handle) = seeded_repo("edges-always-empty");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(!extraction.inferred().is_empty(), "sanity: the link must have produced inferred evidence");
        assert!(extraction.edges().is_empty(), "the Graph surface must never populate Exact edges (U-09)");
    }

    #[test]
    fn extract_inferred_populated_for_a_calls_link() {
        let (repo, handle) = seeded_repo("inferred-populated-calls");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred().len(), 1);
    }

    #[test]
    fn extract_inferred_raw_relation_matches_the_json_relation_string() {
        let (repo, handle) = seeded_repo("inferred-raw-relation-matches");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred()[0].raw_relation(), "calls");
    }

    #[test]
    fn extract_inferred_preserves_a_non_calls_relation_string_verbatim() {
        let (repo, handle) = seeded_repo("inferred-preserves-defines");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"defines","weight":1.0}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred()[0].raw_relation(), "defines");
    }

    #[test]
    fn extract_inferred_weight_matches_the_json_weight() {
        let (repo, handle) = seeded_repo("inferred-weight-matches");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.42}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!((extraction.inferred()[0].weight() - 0.42).abs() < f64::EPSILON);
    }

    #[test]
    fn extract_inferred_confidence_is_always_inferred() {
        let (repo, handle) = seeded_repo("inferred-confidence-inferred");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred()[0].confidence(), Confidence::Inferred);
    }

    #[test]
    fn extract_link_to_unknown_source_id_is_skipped() {
        let (repo, handle) = seeded_repo("skip-unknown-source");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}],
                "links":[{"source":999,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.inferred().is_empty(), "a link with an unknown source id must be skipped, not fabricated");
    }

    #[test]
    fn extract_link_to_unknown_target_id_is_skipped() {
        let (repo, handle) = seeded_repo("skip-unknown-target");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],
                "links":[{"source":1,"target":999,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.inferred().is_empty(), "a link with an unknown target id must be skipped, not fabricated");
    }

    #[test]
    fn extract_link_with_both_endpoints_unknown_is_skipped() {
        let (repo, handle) = seeded_repo("skip-both-unknown");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[],"links":[{"source":111,"target":222,"relation":"calls","weight":0.5}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.inferred().is_empty());
    }

    #[test]
    fn extract_link_with_both_endpoints_known_is_included() {
        let (repo, handle) = seeded_repo("include-both-known");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred().len(), 1);
    }

    #[test]
    fn extract_multiple_links_from_the_same_source_are_all_included() {
        let (repo, handle) = seeded_repo("multi-links-same-source");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"},
                {"id":3,"label":"c","source_file":"c.rs","source_location":"L3"}
            ],"links":[
                {"source":1,"target":2,"relation":"calls","weight":0.1},
                {"source":1,"target":3,"relation":"calls","weight":0.2}
            ]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred().len(), 2);
    }

    #[test]
    fn extract_self_loop_link_is_included_not_filtered() {
        let (repo, handle) = seeded_repo("self-loop-link");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],
                "links":[{"source":1,"target":1,"relation":"calls","weight":0.3}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.inferred().len(), 1);
        assert_eq!(extraction.inferred()[0].from(), extraction.inferred()[0].to());
    }

    #[test]
    fn extract_link_endpoints_resolve_to_the_correct_node_anchor_ids() {
        let (repo, handle) = seeded_repo("link-endpoints-resolve");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":10,"label":"caller","source_file":"caller.rs","source_location":"L1"},
                {"id":20,"label":"callee","source_file":"callee.rs","source_location":"L2"}
            ],"links":[{"source":10,"target":20,"relation":"calls","weight":0.9}]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        let expected_from = expected_census_locator("caller.rs", "caller").anchor_id();
        let expected_to = expected_census_locator("callee.rs", "callee").anchor_id();
        assert_eq!(extraction.inferred()[0].from(), expected_from);
        assert_eq!(extraction.inferred()[0].to(), expected_to);
    }

    #[test]
    fn extract_negative_and_large_weight_values_are_preserved() {
        for w in [-100.0_f64, -1.0, 0.0, 1.0, 100.0, 1_000_000.5] {
            let (repo, handle) = seeded_repo("weight-values");
            let path = repo.write_file(
                "docs/graph/graph.json",
                format!(
                    r#"{{"nodes":[
                        {{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}},
                        {{"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}}
                    ],"links":[{{"source":1,"target":2,"relation":"calls","weight":{w}}}]}}"#
                )
                .as_str(),
            );
            let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
            assert!((extraction.inferred()[0].weight() - w).abs() < f64::EPSILON, "weight {w} must round-trip");
        }
    }

    #[test]
    fn extract_duplicate_node_id_is_rejected_as_ambiguous() {
        let (repo, handle) = seeded_repo("duplicate-node-id-rejected");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"first","source_file":"a.rs","source_location":"L1"},
                {"id":1,"label":"second","source_file":"b.rs","source_location":"L2"},
                {"id":2,"label":"c","source_file":"c.rs","source_location":"L3"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.5}]}"#,
        );
        let error = extract_over(&repo, &handle, path).expect_err("duplicate census ids must fail closed");
        match error {
            UltramapError::Parse { surface, reason, .. } => {
                assert_eq!(surface, "graph");
                assert!(reason.contains("duplicate census node id 1"), "unexpected reason: {reason}");
            }
            other => panic!("expected graph parse error, got {other:?}"),
        }
    }

    #[test]
    fn extract_unicode_label_and_source_file_do_not_panic() {
        let (repo, handle) = seeded_repo("unicode-label");
        let path = repo.write_file(
            "docs/graph/graph.json",
            "{\"nodes\":[{\"id\":1,\"label\":\"\u{547c}\u{3073}\u{51fa}\u{3059}\",\"source_file\":\"caf\u{e9}.rs\",\"source_location\":\"L1\"}],\"links\":[]}",
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors().len(), 1);
    }

    // ======================================================================
    // extract(): determinism + canonical ordering
    // ======================================================================

    #[test]
    fn extract_is_deterministic_across_two_calls() {
        let (repo, handle) = seeded_repo("deterministic-two-calls");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs","source_location":"L1"},
                {"id":2,"label":"b","source_file":"b.rs","source_location":"L2"}
            ],"links":[{"source":1,"target":2,"relation":"calls","weight":0.8}]}"#,
        );
        let first = extract_over(&repo, &handle, path.clone()).expect("first extract");
        let second = extract_over(&repo, &handle, path).expect("second extract");
        assert_eq!(first, second);
    }

    #[test]
    fn extract_anchors_are_canonically_sorted_by_id() {
        let (repo, handle) = seeded_repo("anchors-canonically-sorted");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"zeta","source_file":"z.rs","source_location":"L1"},
                {"id":2,"label":"alpha","source_file":"a.rs","source_location":"L2"},
                {"id":3,"label":"mid","source_file":"m.rs","source_location":"L3"}
            ],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        let ids: Vec<_> = extraction.anchors().iter().map(crate::anchor::Anchor::id).collect();
        let mut sorted_ids = ids.clone();
        sorted_ids.sort();
        assert_eq!(ids, sorted_ids);
    }

    #[test]
    fn extract_inferred_are_canonically_sorted() {
        let (repo, handle) = seeded_repo("inferred-canonically-sorted");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"hub","source_file":"h.rs","source_location":"L1"},
                {"id":2,"label":"n1","source_file":"n1.rs","source_location":"L2"},
                {"id":3,"label":"n2","source_file":"n2.rs","source_location":"L3"},
                {"id":4,"label":"n3","source_file":"n3.rs","source_location":"L4"}
            ],"links":[
                {"source":1,"target":4,"relation":"calls","weight":0.1},
                {"source":1,"target":2,"relation":"calls","weight":0.2},
                {"source":1,"target":3,"relation":"calls","weight":0.3}
            ]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        let tos: Vec<_> = extraction.inferred().iter().map(crate::edge::CensusEdge::to).collect();
        let mut sorted_tos = tos.clone();
        sorted_tos.sort();
        assert_eq!(tos, sorted_tos);
    }

    // ======================================================================
    // extract(): empty / degenerate-but-valid census
    // ======================================================================

    #[test]
    fn extract_of_empty_nodes_and_links_yields_an_empty_extraction() {
        let (repo, handle) = seeded_repo("empty-nodes-and-links");
        let path = repo.write_file("docs/graph/graph.json", r#"{"nodes":[],"links":[]}"#);
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_missing_nodes_key_is_a_parse_error() {
        let (repo, handle) = seeded_repo("missing-nodes-key");
        let path = repo.write_file("docs/graph/graph.json", r#"{"links":[]}"#);
        assert!(matches!(extract_over(&repo, &handle, path), Err(UltramapError::Parse { .. })));
    }

    #[test]
    fn extract_missing_links_key_is_a_parse_error() {
        let (repo, handle) = seeded_repo("missing-links-key");
        let path = repo.write_file("docs/graph/graph.json", r#"{"nodes":[]}"#);
        assert!(matches!(extract_over(&repo, &handle, path), Err(UltramapError::Parse { .. })));
    }

    #[test]
    fn extract_tolerates_the_real_files_extra_envelope_keys() {
        // Mirrors the real `docs/graph/graph.json`'s top-level shape
        // (`directed`/`graph`/`multigraph` alongside `nodes`/`links`).
        let (repo, handle) = seeded_repo("extra-envelope-keys");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"directed":true,"multigraph":false,"graph":{},"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extraction = extract_over(&repo, &handle, path).expect("extract succeeds");
        assert_eq!(extraction.anchors().len(), 1);
    }

    // ======================================================================
    // extract(): missing surface — honest empty, never an error
    // ======================================================================

    #[test]
    fn extract_missing_file_yields_an_empty_extraction_not_an_error() {
        let (repo, handle) = seeded_repo("missing-file");
        std::fs::create_dir_all(repo.path().join("docs/graph")).expect("seed the parent dir only");
        let path = repo.path().join("docs/graph/graph.json");
        let extraction = extract_over(&repo, &handle, path).expect("a missing census must not error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_missing_directory_yields_an_empty_extraction_not_an_error() {
        let (repo, handle) = seeded_repo("missing-directory");
        let path = repo.path().join("docs/does-not-exist/graph.json");
        let extraction = extract_over(&repo, &handle, path).expect("a missing directory must not error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_missing_surface_preserves_as_of() {
        let (repo, handle) = seeded_repo("missing-surface-preserves-as-of");
        let path = repo.path().join("nowhere/graph.json");
        let extraction = extract_over(&repo, &handle, path).expect("must not error");
        assert_eq!(extraction.as_of(), handle.head());
    }

    // ======================================================================
    // extract(): malformed census — typed Parse errors, never swallowed
    // ======================================================================

    #[test]
    fn extract_invalid_json_syntax_returns_a_parse_error() {
        let (repo, handle) = seeded_repo("invalid-json-syntax");
        let path = repo.write_file("docs/graph/graph.json", "{not valid json");
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn extract_parse_error_surface_label_is_graph() {
        let (repo, handle) = seeded_repo("parse-error-surface-label");
        let path = repo.write_file("docs/graph/graph.json", "not json at all");
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        match err {
            UltramapError::Parse { surface, .. } => assert_eq!(surface, "graph"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn extract_wrong_type_for_id_field_returns_a_parse_error() {
        let (repo, handle) = seeded_repo("wrong-type-id");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":"not-a-number","label":"a","source_file":"a.rs"}],"links":[]}"#,
        );
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn extract_missing_required_label_field_returns_a_parse_error() {
        let (repo, handle) = seeded_repo("missing-label-field");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"source_file":"a.rs"}],"links":[]}"#,
        );
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn extract_missing_required_source_file_field_returns_a_parse_error() {
        let (repo, handle) = seeded_repo("missing-source-file-field");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a"}],"links":[]}"#,
        );
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn extract_non_object_top_level_json_returns_a_parse_error() {
        let (repo, handle) = seeded_repo("non-object-top-level");
        let path = repo.write_file("docs/graph/graph.json", "\"just a bare string\"");
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn extract_malformed_link_missing_relation_field_returns_a_parse_error() {
        let (repo, handle) = seeded_repo("malformed-link-missing-relation");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[
                {"id":1,"label":"a","source_file":"a.rs"},
                {"id":2,"label":"b","source_file":"b.rs"}
            ],"links":[{"source":1,"target":2}]}"#,
        );
        let err = extract_over(&repo, &handle, path).expect_err("must fail");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    // ======================================================================
    // extract(): symlink refusal (fdio integration, the P6/P7 TOCTOU law)
    // ======================================================================

    #[test]
    fn extract_refuses_a_symlinked_census_leaf() {
        let (repo, handle) = seeded_repo("symlink-leaf");
        let outside = ScratchRepo::new("symlink-leaf-outside");
        let decoy = outside.write_file("decoy.json", r#"{"nodes":[],"links":[]}"#);
        std::fs::create_dir_all(repo.path().join("docs/graph")).expect("seed parent dir");
        let leaf = repo.path().join("docs/graph/graph.json");
        symlink(&decoy, &leaf).expect("seed attacker symlink");
        let err = extract_over(&repo, &handle, leaf).expect_err("must refuse");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn extract_refuses_a_symlinked_ancestor_directory() {
        let (repo, handle) = seeded_repo("symlink-ancestor");
        let outside = ScratchRepo::new("symlink-ancestor-outside");
        outside.write_file("graph.json", r#"{"nodes":[],"links":[]}"#);
        let linked = repo.path().join("linked-graph-dir");
        symlink(outside.path(), &linked).expect("seed attacker symlink ancestor");
        let path = linked.join("graph.json");
        let err = extract_over(&repo, &handle, path).expect_err("must refuse");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn extract_symlink_refusal_never_leaves_the_leaf_readable_through_the_decoy() {
        let (repo, handle) = seeded_repo("symlink-no-leak");
        let outside = ScratchRepo::new("symlink-no-leak-outside");
        let decoy = outside.write_file(
            "decoy.json",
            r#"{"nodes":[{"id":1,"label":"decoy-should-never-appear","source_file":"decoy.rs"}],"links":[]}"#,
        );
        std::fs::create_dir_all(repo.path().join("docs/graph")).expect("seed parent dir");
        let leaf = repo.path().join("docs/graph/graph.json");
        symlink(&decoy, &leaf).expect("seed attacker symlink");
        let result = extract_over(&repo, &handle, leaf);
        assert!(result.is_err(), "the decoy content must never be parsed into anchors");
    }

    // ======================================================================
    // extract(): trait-object usage
    // ======================================================================

    #[test]
    fn census_extractor_is_usable_as_a_surface_extractor_trait_object() {
        let (repo, handle) = seeded_repo("trait-object");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let extractor = CensusExtractor::new(path);
        let dyn_extractor: &dyn SurfaceExtractor = &extractor;
        let extraction = dyn_extractor.extract(&handle).expect("extract via trait object");
        assert_eq!(extraction.anchors().len(), 1);
    }

    // ======================================================================
    // extract_committed(): committed-snapshot hermeticity — the seam-bridge
    // pattern step's whole point (INV-1..INV-6). Every test in this section
    // proves `extract_committed` derives inventory + bytes EXCLUSIVELY from
    // the pinned commit, immune to any subsequent working-tree edit,
    // deletion, or untracked-file injection at the same coordinate.
    // ======================================================================

    #[test]
    fn extract_committed_reads_committed_bytes_not_worktree_after_edit() {
        // INV-1: for a fixed RepoAt handle, extract_committed() must return
        // a byte-identical Extraction regardless of any subsequent worktree
        // edit to the census path.
        let (repo, _handle) = seeded_repo("committed-reads-committed-not-worktree");
        let json_v1 = r#"{"nodes":[{"id":1,"label":"v1","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        let path = repo.write_file("docs/graph/graph.json", json_v1);
        repo.commit("add graph v1");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at v1 head");

        // Overwrite the WORKTREE copy with v2 -- never committed.
        let json_v2 = r#"{"nodes":[{"id":1,"label":"v2","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        std::fs::write(&path, json_v2).expect("dirty the worktree, never committed");

        let extraction = CensusExtractor::new(path).extract_committed(&handle).expect("extract_committed succeeds");
        assert_eq!(extraction.anchors().len(), 1);
        assert_eq!(
            extraction.anchors()[0].locator().normalized_name,
            "v1",
            "extract_committed must read the COMMITTED v1 label, never the dirty worktree v2"
        );
        let expected_digest = crate::anchor::content_digest_of_region(json_v1.as_bytes(), None);
        assert_eq!(
            *extraction.anchors()[0].content_digest(),
            expected_digest,
            "content_digest must be derived from the committed v1 bytes, never the worktree v2 bytes"
        );
    }

    #[test]
    fn extract_committed_ignores_untracked_census_injection() {
        // INV-2: an untracked graph.json (never committed) contributes ZERO
        // anchors to the committed extraction.
        let (repo, handle) = seeded_repo("committed-ignores-untracked-injection");
        let path = repo.write_file(
            "docs/graph/graph.json",
            r#"{"nodes":[{"id":1,"label":"injected","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        // Deliberately never committed -- `handle` was discovered before
        // this file existed at all.
        let extraction = CensusExtractor::new(path).extract_committed(&handle).expect("extract_committed succeeds");
        assert!(
            extraction.is_empty(),
            "an untracked census injection must contribute zero anchors to the committed extraction"
        );
    }

    #[test]
    fn extract_committed_still_sees_census_after_worktree_deletion() {
        // INV-3: a graph.json committed at HEAD but deleted from the
        // worktree must still yield its committed anchors.
        let (repo, _handle) = seeded_repo("committed-survives-worktree-deletion");
        let json = r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        let path = repo.write_file("docs/graph/graph.json", json);
        repo.commit("add graph");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        std::fs::remove_file(&path).expect("delete the worktree copy");

        let extraction = CensusExtractor::new(path).extract_committed(&handle).expect("extract_committed must still succeed after the worktree file is deleted");
        assert_eq!(extraction.anchors().len(), 1);
    }

    #[test]
    fn extract_committed_never_touches_the_worktree_path() {
        // INV-3 (stronger, poison variant): even when the worktree path is
        // replaced with a SYMLINK that WorkTreeSource/fdio would hard-refuse,
        // extract_committed must still succeed with the committed anchors --
        // proof the committed path never opens the worktree path at all.
        let (repo, _handle) = seeded_repo("committed-never-touches-worktree-poison");
        let json = r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        let path = repo.write_file("docs/graph/graph.json", json);
        repo.commit("add graph");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        std::fs::remove_file(&path).expect("remove the worktree copy");
        let outside = ScratchRepo::new("committed-never-touches-worktree-poison-decoy");
        let decoy = outside.write_file("decoy.json", r#"{"nodes":[{"id":99,"label":"decoy-must-never-appear","source_file":"decoy.rs"}],"links":[]}"#);
        symlink(&decoy, &path).expect("poison the worktree path with a symlink WorkTreeSource would refuse");

        let extraction = CensusExtractor::new(path)
            .extract_committed(&handle)
            .expect("extract_committed must succeed even though the worktree path is now a refused symlink -- it never opens it");
        assert_eq!(extraction.anchors().len(), 1);
        assert_eq!(extraction.anchors()[0].locator().normalized_name, "a", "must be the committed node, never the symlinked decoy's");
    }

    #[test]
    fn extract_committed_via_head_source_equals_pre_reroute_golden() {
        // INV-4: core(HeadSource) must equal a value obtained by reading
        // the committed blob DIRECTLY through RepoAt (bypassing the
        // SnapshotSource seam entirely), never trusting the extractor
        // circularly.
        let (repo, _handle) = seeded_repo("committed-golden-equals-direct-blob-read");
        let json = r#"{"nodes":[{"id":1,"label":"golden","source_file":"a.rs","source_location":"L7"}],"links":[{"source":1,"target":1,"relation":"calls","weight":0.5}]}"#;
        let path = repo.write_file("docs/graph/graph.json", json);
        repo.commit("add graph");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        let via_extractor = CensusExtractor::new(path.clone()).extract_committed(&handle).expect("extract_committed succeeds");

        let direct_bytes = handle.read_blob_at_head("docs/graph/graph.json").expect("direct blob read").expect("blob present at head");
        let expected = extract_census_bytes(&handle, &path, Some(direct_bytes)).expect("independent recompute succeeds");

        assert_eq!(via_extractor, expected, "core(HeadSource) must be byte-identical to a direct RepoAt::read_blob_at_head recompute");
    }

    #[test]
    fn census_extract_and_extract_committed_agree_on_a_clean_committed_tree() {
        // INV-5 (part 1): on a fully-committed clean tree, live and
        // committed extraction must agree.
        let (repo, _handle) = seeded_repo("clean-tree-live-committed-agree");
        let json = r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        let path = repo.write_file("docs/graph/graph.json", json);
        repo.commit("add graph");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        let extractor = CensusExtractor::new(path);
        let live = extractor.extract(&handle).expect("live extract succeeds");
        let committed = extractor.extract_committed(&handle).expect("committed extract succeeds");
        assert_eq!(live, committed, "on a clean, fully-committed tree the live and committed census paths must agree");
    }

    #[test]
    fn census_sources_diverge_after_a_local_edit() {
        // INV-5 (part 2): after a local, uncommitted edit, live and
        // committed extraction must diverge -- the seam's whole point.
        let (repo, _handle) = seeded_repo("dirty-tree-live-committed-diverge");
        let json_v1 = r#"{"nodes":[{"id":1,"label":"v1","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        let path = repo.write_file("docs/graph/graph.json", json_v1);
        repo.commit("add graph v1");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        let json_v2 = r#"{"nodes":[{"id":1,"label":"v2","source_file":"a.rs","source_location":"L1"}],"links":[]}"#;
        std::fs::write(&path, json_v2).expect("dirty the worktree, never committed");

        let extractor = CensusExtractor::new(path);
        let live = extractor.extract(&handle).expect("live extract succeeds");
        let committed = extractor.extract_committed(&handle).expect("committed extract succeeds");
        assert_ne!(live, committed, "a local edit must make the live and committed census extractions disagree -- this is the seam's whole point, not a defect");
        assert_eq!(live.anchors()[0].locator().normalized_name, "v2");
        assert_eq!(committed.anchors()[0].locator().normalized_name, "v1");
    }

    #[test]
    fn extract_committed_refuses_outside_repo_census_path() {
        // INV-6: extract_committed refuses an outside-repo census path.
        let (_repo, handle) = seeded_repo("committed-refuses-outside-repo");
        let outside = ScratchRepo::new("committed-refuses-outside-repo-graph");
        let path = outside.write_file(
            "graph.json",
            r#"{"nodes":[{"id":1,"label":"a","source_file":"a.rs","source_location":"L1"}],"links":[]}"#,
        );
        let err = CensusExtractor::new(path).extract_committed(&handle).expect_err("an outside-repo committed census path must be refused");
        match err {
            UltramapError::Io { reason, .. } => assert!(reason.contains("pinned repository root"), "unexpected reason: {reason}"),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn a_relative_graph_json_is_refused_by_both_paths_after_the_reroute() {
        // Disclosed delta 2 (see this module's own "as-built amendment" doc):
        // a relative `graph_json` — not an absolute path UNDER the repo root —
        // is now refused by BOTH extract and extract_committed with the same
        // Io("pinned repository root") error. Pre-reroute, the committed branch
        // accepted an already-relative pathspec verbatim; the reroute makes both
        // entry points demand an absolute in-repo coordinate, so they can never
        // resolve different files. Unobservable in production (ll-cli always
        // supplies root.join(..), an absolute in-repo path); pinned here so the
        // fail-closed delta is a tested invariant, not an accident.
        let (_repo, handle) = seeded_repo("relative-graph-json-refused-both-paths");
        let relative = std::path::PathBuf::from("docs/graph/graph.json");

        let live = CensusExtractor::new(relative.clone())
            .extract(&handle)
            .expect_err("a relative graph_json must be refused by the live path");
        match live {
            UltramapError::Io { reason, .. } => assert!(reason.contains("pinned repository root"), "unexpected live reason: {reason}"),
            other => panic!("expected Io from extract, got {other:?}"),
        }

        let committed = CensusExtractor::new(relative)
            .extract_committed(&handle)
            .expect_err("a relative graph_json must be refused by the committed path");
        match committed {
            UltramapError::Io { reason, .. } => assert!(reason.contains("pinned repository root"), "unexpected committed reason: {reason}"),
            other => panic!("expected Io from extract_committed, got {other:?}"),
        }
    }

    #[test]
    fn extract_committed_missing_committed_file_yields_an_empty_extraction_not_an_error() {
        let (repo, handle) = seeded_repo("committed-missing-file-empty");
        std::fs::create_dir_all(repo.path().join("docs/graph")).expect("seed the parent dir only, no file, no commit");
        let path = repo.path().join("docs/graph/graph.json");
        let extraction = CensusExtractor::new(path).extract_committed(&handle).expect("a missing committed census must not error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn census_extract_missing_in_repo_file_is_empty() {
        // Pins the missing-file mapping through the new WorkTreeSource
        // front-end: source.read Ok(None) => extract_census_bytes empty
        // branch, exactly as the pre-reroute fdio-based read behaved for
        // every in-repo path.
        let (repo, handle) = seeded_repo("worktree-source-missing-in-repo-file-empty");
        let path = repo.path().join("docs/graph/graph.json");
        let extraction = CensusExtractor::new(path).extract(&handle).expect("a missing in-repo census must not error");
        assert!(extraction.is_empty());
    }

    // ======================================================================
    // repo_relative_string (private helper, exercised directly).
    // ======================================================================

    #[test]
    fn repo_relative_string_strips_a_child_path() {
        let root = Path::new("/a/b");
        let child = Path::new("/a/b/docs/graph/graph.json");
        assert_eq!(repo_relative_string(child, root).as_deref(), Some("docs/graph/graph.json"));
    }

    #[test]
    fn repo_relative_string_none_for_a_path_outside_root() {
        let root = Path::new("/a/b");
        let outside = Path::new("/x/y/graph.json");
        assert_eq!(repo_relative_string(outside, root), None);
    }

    #[test]
    fn repo_relative_string_none_for_the_root_itself() {
        let root = Path::new("/a/b");
        assert_eq!(repo_relative_string(root, root), None);
    }

    #[test]
    fn repo_relative_string_none_when_stripped_remainder_contains_parent_dir() {
        // A caller-supplied `repo_root` that only partially matches (e.g. a
        // `graph_json` path containing a literal `..` component after the
        // matched prefix) must never yield a "repo-relative-looking" string
        // that could actually escape `repo_root`.
        let root = Path::new("/a/b");
        let escaping = Path::new("/a/b/../c/graph.json");
        assert_eq!(repo_relative_string(escaping, root), None);
    }

    #[test]
    fn repo_relative_string_is_purely_lexical_never_touches_the_filesystem() {
        // Neither path need exist on disk at all -- this is a pure string
        // operation (the L1#5 fix's own discipline: never re-touch the
        // filesystem after a read).
        let root = Path::new("/definitely/does/not/exist/anywhere");
        let child = Path::new("/definitely/does/not/exist/anywhere/graph.json");
        assert_eq!(repo_relative_string(child, root).as_deref(), Some("graph.json"));
    }

    // ======================================================================
    // parse_source_location (private helper, exercised directly)
    // ======================================================================

    #[test]
    fn parse_source_location_accepts_a_valid_l_prefixed_line() {
        assert_eq!(parse_source_location("L42"), Some(Span { start_line: 42, end_line: 42 }));
    }

    #[test]
    fn parse_source_location_rejects_a_missing_l_prefix() {
        assert_eq!(parse_source_location("42"), None);
    }

    #[test]
    fn parse_source_location_rejects_a_non_numeric_suffix() {
        assert_eq!(parse_source_location("Labc"), None);
    }

    #[test]
    fn parse_source_location_rejects_the_empty_string() {
        assert_eq!(parse_source_location(""), None);
    }

    #[test]
    fn parse_source_location_accepts_multi_digit_line_numbers() {
        assert_eq!(parse_source_location("L123456"), Some(Span { start_line: 123_456, end_line: 123_456 }));
    }

    #[test]
    fn parse_source_location_start_equals_end_for_every_valid_input() {
        let span = parse_source_location("L7").expect("valid");
        assert_eq!(span.start_line, span.end_line);
    }

    #[test]
    fn parse_source_location_rejects_a_negative_looking_line_number() {
        assert_eq!(parse_source_location("L-5"), None);
    }

    #[test]
    fn parse_source_location_rejects_lowercase_l_prefix() {
        // Only the exact uppercase `L` prefix the real census export emits
        // is recognized; a lowercase variant is honestly unparseable rather
        // than guessed at.
        assert_eq!(parse_source_location("l42"), None);
    }

    #[test]
    fn parse_source_location_rejects_l_with_no_digits() {
        assert_eq!(parse_source_location("L"), None);
    }

    // ======================================================================
    // The private raw JSON shape: deserialize-only smoke tests.
    // ======================================================================

    #[test]
    fn census_file_deserializes_with_extra_unknown_top_level_keys() {
        let json = r#"{"directed":true,"graph":{},"multigraph":false,"nodes":[],"links":[]}"#;
        let parsed: Result<CensusFile, _> = serde_json::from_str(json);
        assert!(parsed.is_ok(), "unknown top-level keys must not fail deserialization");
    }

    #[test]
    fn census_node_raw_deserializes_with_an_extra_community_field() {
        let json = r#"{"id":1,"label":"a","source_file":"a.rs","source_location":"L1","community":0}"#;
        let parsed: Result<CensusNodeRaw, _> = serde_json::from_str(json);
        assert!(parsed.is_ok(), "an unmodeled 'community' field must not fail deserialization");
    }

    #[test]
    fn census_file_requires_the_nodes_key() {
        let parsed: Result<CensusFile, _> = serde_json::from_str(r#"{"links":[]}"#);
        assert!(parsed.is_err());
    }

    #[test]
    fn census_file_requires_the_links_key() {
        let parsed: Result<CensusFile, _> = serde_json::from_str(r#"{"nodes":[]}"#);
        assert!(parsed.is_err());
    }

    // ======================================================================
    // Real-repo smoke test (protocol §13 acceptance: an `#[ignore]`-gated
    // pass over the actual, ~10k-node `docs/graph/graph.json`).
    // ======================================================================

    #[test]
    #[ignore = "expensive: parses the real 10k+-node docs/graph/graph.json"]
    fn real_repo_census_extraction_finds_calls_edges() {
        let root = workspace_root();
        let repo = RepoAt::discover(&root).expect("discover the real habitat repo");
        let extractor = CensusExtractor::new(root.join("docs/graph/graph.json"));
        let extraction = extractor.extract(&repo).expect("extract the real census");
        assert!(!extraction.anchors().is_empty(), "the real census must yield at least one anchor");
        assert!(extraction.edges().is_empty(), "U-09: the real census must never populate Exact edges");
        assert!(
            extraction.inferred().iter().any(|e| e.raw_relation() == "calls"),
            "the real census must contain at least one 'calls' Inferred edge"
        );
        assert!(extraction.anchors().iter().all(|a| a.confidence() == Confidence::Inferred));
    }

    #[test]
    #[ignore = "expensive: parses the real 10k+-node docs/graph/graph.json"]
    fn real_repo_census_extraction_is_deterministic() {
        let root = workspace_root();
        let repo = RepoAt::discover(&root).expect("discover the real habitat repo");
        let extractor = CensusExtractor::new(root.join("docs/graph/graph.json"));
        let first = extractor.extract(&repo).expect("first extract");
        let second = extractor.extract(&repo).expect("second extract");
        assert_eq!(first, second);
    }

    #[test]
    #[ignore = "expensive: parses the real 10k+-node docs/graph/graph.json"]
    fn real_repo_census_extraction_derivation_path_is_the_committed_graph_json() {
        let root = workspace_root();
        let repo = RepoAt::discover(&root).expect("discover the real habitat repo");
        let extractor = CensusExtractor::new(root.join("docs/graph/graph.json"));
        let extraction = extractor.extract(&repo).expect("extract the real census");
        assert!(extraction.anchors().iter().all(|a| a.derivation_path() == "docs/graph/graph.json"));
    }
}
