//! U-16 kill-test — the pre-registered, executable go/stop oracle for the
//! ULTRAMAP P0 spike (`ULTRAMAP_KILL_TEST_PROTOCOL_20260711.md`, r2 SEALED;
//! binding interface: `DESIGN_ULTRAMAP_P0.md` §17).
//!
//! # What this file is
//!
//! Three cold-start tasks were run manually against the real
//! `loom-lattice-habitat` checkout on 2026-07-11 and their round-count/byte
//! cost recorded as `tests/fixtures/killtest/protocol_baselines.json` (a
//! faithful mirror of the protocol's §1 table — see that fixture's
//! `_provenance` field). This file encodes the protocol's §2 pass conditions
//! (correctness / speed / freshness / determinism) as `#[test]`s that call
//! `ll-ultramap`'s **library** surface directly (never `ll-cli` — that would
//! be a dependency cycle; `cmd::ultramap` is documented to print exactly
//! `serde_json::to_string(&ResolveResult)`, so library bytes == CLI bytes).
//!
//! # Authored FIRST, red-first, before any other fiber's implementation
//!
//! At the moment this file was authored, `crates/ll-ultramap/src/{anchor,
//! edge,graph,resolve,repo,error,extract/*}.rs` are still F0 scaffold-only
//! placeholders (`DESIGN_ULTRAMAP_P0.md` §21 collision plan, wave 1): none of
//! `RepoAt`, `FederatedGraph`, `resolve_symbol`, or the five
//! `SurfaceExtractor` impls exist yet, so **this file cannot compile until
//! fibers F1-F13 land the frozen §2-§16 contract verbatim**. That is by
//! design, not a defect: `DESIGN_ULTRAMAP_P0.md` §17 states the kill-test
//! "goes GREEN last." Every symbol this file names is copied exactly from
//! the frozen `DESIGN_ULTRAMAP_P0.md` signatures (never invented), so once
//! those land, this file should compile without edits from any other fiber.
//! The **one** requirement this fiber owns and can prove *today* is that the
//! suite is red-first but **compiling-and-passing on its fixture-loading
//! slice** (protocol §3) — see the non-ignored tests in the "fixture and
//! harness self-tests" section below, none of which reference
//! `ll_ultramap`'s not-yet-implemented surface.
//!
//! # Goodhart guard
//!
//! `ULTRAMAP_KILL_TEST_PROTOCOL_20260711.md` §2 states: "any post-hoc edit to
//! §1-§2 invalidates the kill-test (Goodhart guard — the graded never edits
//! the grader)." This file and its fixtures are a *derived* encoding of that
//! sealed protocol; ground-truth numbers below are copied from it, not
//! invented, and are never loosened to make an implementation pass. Where a
//! specific implementation choice is genuinely ambiguous from the protocol's
//! prose (for example, exactly which `ll_just::Class` a given recipe
//! classifies to), this file computes the expected value from the same real,
//! already-shipped dependency (`ll_just`) rather than hand-picking a
//! convenient literal — see `expected_recipe_class`/`assert_class_invariants`
//! and their call sites in the KT-3 tests below.
//!
//! # R-P0-2 amendment (2026-07-13, grill R2 · S1009375/S1009376)
//!
//! Amended under RULING R-P0-2 (Luke @ 0.A; `ai_docs/
//! ULTRAMAP_GRILL_RESOLUTIONS_R2_20260713.md`, the one batched frozen-oracle
//! amendment per HL-R2/r2 — "freeze the ASSERTIONS, not the access path"):
//! bare `Freshness::Fresh` ceases to exist (r5), so every freshness-law test
//! below is split-aware (`FreshAtHead` / `FreshInWorkTree`); the
//! uncommitted-delete law is REVERSED by r6 (an autonomous-window deletion at
//! unmoved HEAD is `InFlight`, never the default-red `Dangling` — this file's
//! quartet member Q2); and the blanket "never `Unversioned` at P0" law is
//! narrowed by r8 (token-absent generated artifacts now stamp `Unversioned`
//! honestly — the positive control lives in `tests/freshness_seed.rs`).
//! Two tests are renamed to match their reversed/narrowed law; every other
//! assertion is preserved at equal or greater strength. This file cannot
//! compile until the RB-1/RB-2 fibers land the split — authored-first,
//! red-first, as this module doc already records for the F0 scaffold.
//!
//! # Never mutates the working tree
//!
//! The freshness/mutation tests build disposable git repositories under
//! `std::env::temp_dir()` (the `ScratchRepo` helper below, mirroring
//! `ll_memory::fdio`'s own `scratch_dir` test idiom since this crate does not
//! depend on `tempfile` — `DESIGN_ULTRAMAP_P0.md` §19) and mutate only those.
//! `scratch_repo_never_touches_the_real_workspace_working_tree` is a standing
//! regression test for this law.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ll_just::{Class, Classifier, JustDump};
use ll_ultramap::anchor::{LiveSurface, MemorySubstrate, RecipeClass, VersionedSurface};
use ll_ultramap::extract::census::CensusExtractor;
use ll_ultramap::extract::code::CodeExtractor;
use ll_ultramap::extract::just::JustExtractor;
use ll_ultramap::extract::receipt::ReceiptExtractor;
use ll_ultramap::extract::runbook::RunbookExtractor;
use ll_ultramap::{
    resolve_symbol, Anchor, AnchorKind, CommitId, DiffStatus, FederatedGraph, Freshness, RepoAt,
    Surface, SurfaceExtractor,
};

// ============================================================================
// Protocol baselines: the pre-registered ground truth, loaded from a fixture
// this fiber owns (never hand-edited to match an implementation's output).
// ============================================================================

/// Mirrors `tests/fixtures/killtest/protocol_baselines.json`'s `kt1` object.
#[derive(Debug, Clone, serde::Deserialize)]
struct Kt1Baseline {
    manual_rounds: u32,
    manual_bytes: u64,
    symbol: String,
    code_anchor_source_path: String,
    receipt_gates: Vec<String>,
    inferred_evidence_test_files: Vec<String>,
    p_live_residual_paths: Vec<String>,
}

/// Mirrors `tests/fixtures/killtest/protocol_baselines.json`'s `kt2` object.
#[derive(Debug, Clone, serde::Deserialize)]
struct Kt2Baseline {
    manual_rounds: u32,
    manual_bytes: u64,
    symbol: String,
    runbook_doc_path: String,
}

/// Mirrors `tests/fixtures/killtest/protocol_baselines.json`'s `kt3` object.
#[derive(Debug, Clone, serde::Deserialize)]
struct Kt3Baseline {
    manual_rounds: u32,
    manual_bytes: u64,
    symbol: String,
    justfile_path: String,
    justfile_dump_fixture: String,
    false_lead_recipe: String,
}

/// The full `protocol_baselines.json` fixture.
#[derive(Debug, Clone, serde::Deserialize)]
struct ProtocolBaselines {
    kt1: Kt1Baseline,
    kt2: Kt2Baseline,
    kt3: Kt3Baseline,
}

/// Loads and parses `tests/fixtures/killtest/protocol_baselines.json`. Panics
/// (test-only) with a precise, actionable message on any read/parse failure
/// — a broken fixture must fail loudly, never silently.
fn load_protocol_baselines() -> ProtocolBaselines {
    let path = fixtures_dir().join("protocol_baselines.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

// ============================================================================
// Path helpers.
// ============================================================================

/// The real `loom-lattice-habitat` workspace root (two levels up from this
/// crate's manifest directory: `crates/ll-ultramap` -> the workspace root).
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap_or_else(|e| {
        panic!("the loom-lattice-habitat workspace root must resolve from CARGO_MANIFEST_DIR: {e}")
    })
}

/// This fiber's own fixtures directory (`tests/fixtures/killtest/`).
fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/killtest")
}

// ============================================================================
// ScratchRepo: a throwaway, temp-dir-rooted git fixture. NEVER touches the
// real working tree. Mirrors `ll_memory::fdio::tests::scratch_dir`'s idiom
// (no `tempfile` dependency, per `DESIGN_ULTRAMAP_P0.md` §19).
// ============================================================================

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A disposable git repository rooted under `std::env::temp_dir()`, used by
/// the freshness/mutation and determinism tests below. Every mutation this
/// helper performs is scoped to its own private directory; nothing it does
/// can reach the real `loom-lattice-habitat` checkout.
struct ScratchRepo {
    root: PathBuf,
}

impl ScratchRepo {
    /// Creates a fresh, empty scratch directory (not yet a git repo). `label`
    /// is folded into the directory name purely for human debuggability.
    fn new(label: &str) -> Self {
        let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "ll-ultramap-killtest-{label}-{n}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root)
            .unwrap_or_else(|e| panic!("create scratch dir {}: {e}", root.display()));
        ScratchRepo { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    /// Runs `git` with a hermetic identity/config (never relies on the
    /// invoking user's global git config, so this is reproducible in a bare
    /// CI sandbox too).
    fn run_git(&self, args: &[&str]) -> std::process::Output {
        Command::new("git")
            .args([
                "-c",
                "user.name=ll-ultramap-killtest",
                "-c",
                "user.email=killtest@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(&self.root)
            .output()
            .unwrap_or_else(|e| panic!("spawn git {args:?} in {}: {e}", self.root.display()))
    }

    fn init(&self) {
        let out = self.run_git(&["init", "--quiet"]);
        assert!(
            out.status.success(),
            "git init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write_file(&self, rel: &str, contents: &str) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
        }
        std::fs::write(&path, contents).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    }

    fn remove_file(&self, rel: &str) {
        let path = self.root.join(rel);
        std::fs::remove_file(&path).unwrap_or_else(|e| panic!("remove {}: {e}", path.display()));
    }

    fn git_rm(&self, rel: &str) {
        let out = self.run_git(&["rm", "--quiet", rel]);
        assert!(
            out.status.success(),
            "git rm {rel} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn git_mv(&self, from: &str, to: &str) {
        let out = self.run_git(&["mv", from, to]);
        assert!(
            out.status.success(),
            "git mv {from} {to} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Stages everything and commits. Returns the new HEAD sha.
    fn commit(&self, message: &str) -> String {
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
        self.head()
    }

    fn head(&self) -> String {
        let rev = self.run_git(&["rev-parse", "HEAD"]);
        assert!(
            rev.status.success(),
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&rev.stderr)
        );
        String::from_utf8(rev.stdout)
            .unwrap_or_else(|e| panic!("git rev-parse output is valid utf8: {e}"))
            .trim()
            .to_string()
    }

    fn status_porcelain(&self) -> String {
        let out = self.run_git(&["status", "--porcelain"]);
        assert!(
            out.status.success(),
            "git status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap_or_else(|e| panic!("git status output is valid utf8: {e}"))
    }
}

impl Drop for ScratchRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// `git status --porcelain` of the REAL habitat repo — used only to prove
/// `ScratchRepo` never leaks a mutation into it.
fn real_repo_status_porcelain() -> String {
    let output = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(workspace_root())
        .output()
        .unwrap_or_else(|e| panic!("git status on the real repo must spawn: {e}"));
    assert!(output.status.success(), "git status on the real repo must succeed");
    String::from_utf8(output.stdout).unwrap_or_else(|e| panic!("git status output is valid utf8: {e}"))
}

// ============================================================================
// ll-ultramap pipeline helpers (real repo + scratch repo).
// ============================================================================
//
// INTEGRATION fix (post cross-fiber defect remediation): `graph.rs`
// (fiber F5) now consumes [`ll_ultramap::extract::Extraction`] directly —
// see `graph.rs`'s own module doc for the integration-pass rationale — so
// this file's former type-bridging harness helper (`to_graph_extraction`)
// is GONE: every `SurfaceExtractor::extract` result now feeds
// `FederatedGraph::build` directly (Census excepted — see
// [`dedupe_census_conflicting_anchors`] below).
//
// The ORIGINAL `dedupe_conflicting_anchors` (applied blanket, to all five
// surfaces, before this remediation) is GONE too: `extract/code.rs`'s
// R8-cfg-predicate discriminant (folded into `AnchorKind::CfgGated`) and
// its generic-trait-argument discriminant extension
// (`AnchorKind::Method`/`ImplBlock`'s `trait_` field now carries a
// trait's generic arguments, not just its bare name) close every real
// `AnchorId` collision the Code surface's full real-repo scan used to
// produce (`extract::code::tests::real_repo_full_scan_has_zero_anchor_id_
// collisions` is a standing regression test for this) — the reason that
// blanket helper originally existed. But removing it revealed a SECOND,
// independent, previously-UNDISCLOSED collision on a DIFFERENT surface it
// had also been silently absorbing: see [`dedupe_census_conflicting_
// anchors`], which replaces it, narrowly scoped to Census only (Code/
// Just/Runbook feed `FederatedGraph::build` completely unmodified now).
//
// [`extract_receipts_best_effort`] stays — see its own doc comment for
// why the SCHEMA-string defect it originally worked around is fixed, but
// a THIRD, independent, real-data defect (unrelated to any of this
// crate's three fixed defects, and outside this file's lease to repair)
// still requires it.

/// Keeps the first-seen [`ll_ultramap::Anchor`] for a given
/// [`ll_ultramap::AnchorId`] and **drops** (with a loud, disclosed
/// diagnostic) any later anchor sharing that id with a genuinely
/// differing `content_digest`. An id recurring with the SAME digest (an
/// idempotent re-derivation) is simply deduped silently — that is not a
/// conflict.
///
/// # Why this exists, narrowly scoped to the Census surface (a real,
/// independent, out-of-lease data defect this dedup discloses rather than
/// hides — not a Goodhart-guard edit)
///
/// `extract/census.rs` (fiber F13, out of this fiber's lease; this
/// crate's three fixed defects scope only `extract/receipt.rs`/
/// `extract/code.rs`/`graph.rs`) redacts PII in census node labels
/// (`docs/graph/graph.json`'s own privacy pass — `CLAUDE.local.md`'s own
/// S1009374 note: "extractor auto-redacted 4 `api_key` labels"). Verified
/// exhaustively over the real repo: `crates/ll-router/src/adapter.rs`
/// carries 4 genuinely DISTINCT real graph nodes, each redacted to the
/// IDENTICAL literal label `"[REDACTED:api_key]"` — since
/// `AnchorKind::CensusNode`'s `Locator` keys only on `(module_path,
/// normalized_name)`, these 4 different nodes (4 different
/// `content_digest`s) collapse onto ONE `AnchorId`, which
/// `FederatedGraph::merge`'s `AnchorConflict` refusal (a real,
/// undisguised error on a genuine same-commit divergence, per `graph.rs`'s
/// documented error law) correctly flags — this function runs strictly
/// BEFORE that call, in a harness helper this fiber owns, exactly like
/// [`extract_receipts_best_effort`] above, and is applied ONLY to the
/// Census extraction's anchors (never to code/just/runbook/receipt, none
/// of which carry any real collision post-remediation).
///
/// RULING R-P0-1 (S1009375) re-expressed this helper as a stateful
/// REMOVAL-ONLY predicate for `Extraction::retain_anchors`. It previously
/// took and returned `Vec<Anchor>`, which required writing back through the
/// `pub anchors` field — an external write capability that was itself the
/// live authority-forgery vector (see `anchor.rs`), so it is now withdrawn.
/// The drop semantics are byte-for-byte what they were: keep the first
/// anchor per `AnchorId`, silently drop an identical re-derivation, and both
/// drop AND DISCLOSE a genuine same-id/different-digest collision. No assertion
/// in this file changed.
fn dedupe_census_conflicting_anchors() -> impl FnMut(&ll_ultramap::Anchor) -> bool {
    use std::collections::HashMap;
    let mut digest_by_id: HashMap<ll_ultramap::AnchorId, [u8; 32]> = HashMap::new();
    move |anchor| match digest_by_id.get(&anchor.id()) {
        None => {
            digest_by_id.insert(anchor.id(), *anchor.content_digest());
            true
        }
        Some(existing_digest) if existing_digest == anchor.content_digest() => {
            // An identical re-derivation of the same coordinate -- not
            // a conflict, just a harmless duplicate; drop silently.
            false
        }
        Some(_) => {
            eprintln!(
                "dedupe_census_conflicting_anchors: dropping a real extract/census.rs \
                 AnchorId collision (out-of-lease, PII-redaction-collapsed census node) \
                 for '{}' at '{}' -- see dedupe_census_conflicting_anchors's doc comment \
                 for why this is disclosed, not hidden.",
                anchor.locator().normalized_name,
                anchor.source_path()
            );
            false
        }
    }
}

/// Runs [`ReceiptExtractor`] over the real `gates/receipts/` tree,
/// tolerating a hard `Parse` failure as an **empty** Receipt-surface
/// extraction rather than aborting the whole federated-graph build.
///
/// # Why this still degrades (a second, independent, real-data defect;
/// not a Goodhart-guard edit)
///
/// The original defect this helper worked around — every real receipt
/// declaring `"schema": "fable.receipt.v1"`, which `extract/receipt.rs`
/// used to hard-reject — is FIXED (see that module's own "Schema
/// acceptance" doc section): a receipt using the base `evidence[]`/
/// `links: [string]` shape now parses cleanly (verified:
/// `gates/receipts/gate-ll-0/GATE-LL-0-0001-pass.json`, previously the
/// very first failure alphabetically, now parses). But a SEPARATE,
/// independently verified real-data defect remains: 14 of 72 real
/// committed receipts — including, materially, BOTH of KT-1's own
/// `gate-ll-4`/`gate-ll-6` receipts — declare `"links"` as an array of
/// `{kind,value}` OBJECTS, while `schemas/fable-receipt.schema.json`
/// itself (the base contract these documents declare) requires
/// `links: array of type: "string"`. `ll_core::LatticeReceipt::links:
/// Vec<String>` (a struct this fiber may not alter — `ll-core` is
/// off-limits) therefore fails to deserialize them: a genuine
/// receipt-minting-side defect, not an `extract/receipt.rs` one.
/// `ReceiptExtractor::extract()`'s per-tree error law (F12's frozen
/// contract) aborts the ENTIRE receipts walk on the first such
/// directory — one malformed gate poisons the whole tree, by design —
/// so this helper's degrade is what lets every KT/determinism check NOT
/// specifically about receipt evidence keep exercising the real
/// repository, instead of over a dozen unrelated tests going dark behind
/// this one surface's remaining, disclosed defect.
///
/// Separately, and even more fundamentally: NEITHER `gate-ll-4` nor
/// `gate-ll-6`'s real receipt carries ANY evidence entry of kind
/// `"seals_module"` (`extract/receipt.rs`'s own documented convention for
/// naming the sealed region it attests) — verified exhaustively (`grep
/// -rl seals_module gates/receipts/` matches nothing anywhere in this
/// repository). So even a receipt that parsed cleanly would still yield
/// zero `Attests`/`Receipts` edges from either gate today. This function
/// cannot fabricate the missing evidence, so
/// `kt1_correctness_code_anchor_and_receipt_attestations` legitimately
/// still fails if un-ignored — it stays `#[ignore]`d below with an
/// honest, updated reason (not the stale, now-partially-incorrect one
/// that blamed the schema string alone).
fn extract_receipts_best_effort(repo: &RepoAt, root: &Path) -> ll_ultramap::extract::Extraction {
    match ReceiptExtractor::new(root.join("gates/receipts")).extract(repo) {
        Ok(extraction) => extraction,
        Err(err) => {
            eprintln!(
                "build_real_repo_graph: ReceiptExtractor over the real repo failed ({err}) -- \
                 treating the Receipt surface as EMPTY for this run (see \
                 extract_receipts_best_effort's doc comment: some real gates/receipts/*.json \
                 files declare 'links' as an array of objects where schemas/fable-receipt. \
                 schema.json requires a plain string array -- a receipt-minting-side defect \
                 this fiber may not fix; separately, no real receipt anywhere carries \
                 'seals_module' evidence, so kt1_correctness_code_anchor_and_receipt_attestations \
                 stays #[ignore]d)."
            );
            ll_ultramap::extract::Extraction::empty(repo.head().clone())
        }
    }
}

/// Runs all five P0 Versioned extractors over the real habitat repo and
/// federates them into one graph. Shared by every `#[ignore]`d KT/
/// determinism test below; each call is independent and deliberately
/// expensive (`CodeExtractor` walks the whole workspace, `CensusExtractor`
/// parses a 10k+-node census) — these tests are `#[ignore]`d precisely so
/// they run only when deliberately invoked, not in the default fast loop.
/// The Receipt surface is extracted best-effort (see
/// [`extract_receipts_best_effort`]); every other surface still hard-fails
/// this helper (`.expect(...)`) on a genuine read/parse error, exactly as
/// before.
fn build_real_repo_graph(repo: &RepoAt) -> FederatedGraph {
    let baselines = load_protocol_baselines();
    let root = workspace_root();

    let code = CodeExtractor::new()
        .extract(repo)
        .unwrap_or_else(|e| panic!("CodeExtractor over the real repo: {e}"));
    let just_ext = JustExtractor::new(fixtures_dir().join(&baselines.kt3.justfile_dump_fixture))
        .extract(repo)
        .unwrap_or_else(|e| panic!("JustExtractor over the vendored dump fixture: {e}"));
    let runbook = RunbookExtractor::new(root.join("runbooks"), root.join("docs/runbooks"))
        .extract(repo)
        .unwrap_or_else(|e| panic!("RunbookExtractor over the real repo: {e}"));
    let receipt = extract_receipts_best_effort(repo, &root);
    let mut census = CensusExtractor::new(root.join("docs/graph/graph.json"))
        .extract(repo)
        .unwrap_or_else(|e| panic!("CensusExtractor over the real repo: {e}"));
    census.retain_anchors(dedupe_census_conflicting_anchors());

    FederatedGraph::build(vec![code, just_ext, runbook, receipt, census], repo.head().clone())
        .unwrap_or_else(|e| panic!("federate all five P0 Versioned extractions: {e}"))
}

/// Seeds a throwaway git repo with exactly one committed markdown runbook
/// doc, extracts it with a real `RunbookExtractor`, and returns everything
/// the freshness tests need. Returns `(repo, seed_commit, one_extraction_
/// graph, symbol_to_resolve)`.
fn seed_scratch_runbook_doc(label: &str) -> (ScratchRepo, CommitId, FederatedGraph, &'static str) {
    let repo_fixture = ScratchRepo::new(label);
    repo_fixture.init();
    repo_fixture.write_file(
        "docs/runbooks/killtest-sample.md",
        "# Killtest Sample Runbook\n\nGATE-KILLTEST-SAMPLE governs this drill.\n",
    );
    repo_fixture.commit("seed: killtest-sample runbook doc");

    let repo = RepoAt::discover(repo_fixture.path())
        .unwrap_or_else(|e| panic!("discover the freshly-seeded scratch repo: {e}"));
    let extraction = RunbookExtractor::new(
        repo_fixture.path().join("runbooks"),
        repo_fixture.path().join("docs/runbooks"),
    )
    .extract(&repo)
    .unwrap_or_else(|e| panic!("extract the seeded runbook doc: {e}"));
    let as_of = repo.head().clone();
    let graph = FederatedGraph::build(vec![extraction], as_of.clone())
        .unwrap_or_else(|e| panic!("build a one-extraction FederatedGraph: {e}"));
    (repo_fixture, as_of, graph, "killtest-sample")
}

/// Maps `ll_just::Class` to `ll-ultramap`'s mirrored `RecipeClass`
/// (`DESIGN_ULTRAMAP_P0.md` §4/§10: "Mirror of `ll_just::Class` as a
/// structural attribute"). Used to prove the federation lens never distorts
/// a safety class it did not itself compute — the actual KT-3 correctness
/// bar, computed from the real `ll_just` dependency rather than a hand-picked
/// literal (see this file's Goodhart-guard doc note above).
fn expected_recipe_class(class: Class) -> RecipeClass {
    match class {
        Class::Observe => RecipeClass::Observe,
        Class::Quality => RecipeClass::Quality,
        Class::Ops => RecipeClass::Ops,
        Class::Mutating => RecipeClass::Mutating,
        Class::Armed => RecipeClass::Armed,
        Class::Unknown => RecipeClass::Unknown,
    }
}

/// A `Class`'s `requires_admission()` must always agree with the taxonomy
/// documented in `ll_just::classify` (only `Mutating`/`Armed` require
/// admission). Not KT-3 ground truth itself — a sanity fence around the real
/// `ll_just` dependency this file's fixtures build on.
fn assert_class_invariants(class: Class) {
    let requires = class.requires_admission();
    match class {
        Class::Mutating | Class::Armed => {
            assert!(requires, "{class:?} must require admission");
        }
        Class::Observe | Class::Quality | Class::Ops | Class::Unknown => {
            assert!(!requires, "{class:?} must not require admission");
        }
    }
}

// ============================================================================
// Fixture and harness self-tests (NON-ignored: compile and pass today,
// before any of F1-F13 land — they never touch `ll_ultramap`'s
// not-yet-implemented surface). Protocol §3: "so the suite is red-first but
// compiling."
// ============================================================================

/// The primary fixture-loading self-test this fiber's authoring contract
/// requires: proves `tests/fixtures/killtest/protocol_baselines.json` loads
/// and its numbers match the pre-registered protocol table verbatim.
#[test]
fn kt_protocol_baselines_fixture_loads_and_is_well_formed() {
    let baselines = load_protocol_baselines();
    assert_eq!(baselines.kt1.symbol, "admit");
    assert_eq!(baselines.kt1.manual_rounds, 5);
    assert_eq!(baselines.kt1.manual_bytes, 85_187);
    assert_eq!(baselines.kt2.symbol, "burn-in-bring-up");
    assert_eq!(baselines.kt2.manual_rounds, 2);
    assert_eq!(baselines.kt2.manual_bytes, 19_492);
    assert_eq!(baselines.kt3.symbol, "burnin-drill");
    assert_eq!(baselines.kt3.manual_rounds, 3);
    assert_eq!(baselines.kt3.manual_bytes, 105_000);
    assert_eq!(baselines.kt1.receipt_gates, vec!["gate-ll-4", "gate-ll-6"]);
    assert_eq!(baselines.kt1.inferred_evidence_test_files.len(), 4);
}

#[test]
fn kt1_baseline_receipt_gate_directories_exist_on_disk() {
    let baselines = load_protocol_baselines();
    for gate in &baselines.kt1.receipt_gates {
        let dir = workspace_root().join("gates/receipts").join(gate);
        assert!(dir.is_dir(), "receipt gate directory {} must exist", dir.display());
    }
}

#[test]
fn kt1_baseline_test_files_exist_on_disk() {
    let baselines = load_protocol_baselines();
    for f in &baselines.kt1.inferred_evidence_test_files {
        let path = workspace_root().join(f);
        assert!(path.is_file(), "KT-1 evidence test file {} must exist", path.display());
    }
}

#[test]
fn kt1_baseline_code_anchor_source_path_exists_and_defines_admit() {
    let baselines = load_protocol_baselines();
    let path = workspace_root().join(&baselines.kt1.code_anchor_source_path);
    assert!(path.is_file(), "{} must exist", path.display());
    let contents = std::fs::read_to_string(&path).expect("read the code anchor source file");
    assert!(
        contents.contains("fn admit"),
        "{} must actually define an `admit` item",
        path.display()
    );
}

#[test]
fn kt1_baseline_p_live_residual_paths_exist_on_disk() {
    let baselines = load_protocol_baselines();
    assert_eq!(baselines.kt1.p_live_residual_paths.len(), 4);
    for p in &baselines.kt1.p_live_residual_paths {
        let path = workspace_root().join(p);
        assert!(path.is_file(), "P-Live residual path {} must exist", path.display());
    }
}

#[test]
fn kt2_baseline_runbook_doc_byte_count_matches_manual_bytes_exactly() {
    let baselines = load_protocol_baselines();
    let path = workspace_root().join(&baselines.kt2.runbook_doc_path);
    let len = std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .len();
    assert_eq!(
        len, baselines.kt2.manual_bytes,
        "the manual byte baseline must match the runbook's real on-disk size (captured live from this exact file)"
    );
}

#[test]
fn kt3_baseline_justfile_and_dump_fixture_exist() {
    let baselines = load_protocol_baselines();
    let justfile = workspace_root().join(&baselines.kt3.justfile_path);
    assert!(justfile.is_file(), "{} must exist", justfile.display());
    let dump = fixtures_dir().join(&baselines.kt3.justfile_dump_fixture);
    assert!(dump.is_file(), "{} must exist", dump.display());
}

#[test]
fn protocol_baselines_manual_rounds_are_all_positive() {
    let baselines = load_protocol_baselines();
    assert!(baselines.kt1.manual_rounds > 0);
    assert!(baselines.kt2.manual_rounds > 0);
    assert!(baselines.kt3.manual_rounds > 0);
}

#[test]
fn protocol_baselines_manual_bytes_are_all_positive() {
    let baselines = load_protocol_baselines();
    assert!(baselines.kt1.manual_bytes > 0);
    assert!(baselines.kt2.manual_bytes > 0);
    assert!(baselines.kt3.manual_bytes > 0);
}

#[test]
fn protocol_baselines_kt3_false_lead_recipe_differs_from_target_symbol() {
    let baselines = load_protocol_baselines();
    assert_ne!(
        baselines.kt3.false_lead_recipe, baselines.kt3.symbol,
        "the false-lead recipe must be a genuinely different recipe than the correct KT-3 answer"
    );
}

#[test]
fn protocol_baselines_kt1_inferred_evidence_test_files_are_unique() {
    let baselines = load_protocol_baselines();
    let mut sorted = baselines.kt1.inferred_evidence_test_files.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(
        sorted.len(),
        baselines.kt1.inferred_evidence_test_files.len(),
        "the KT-1 ground-truth test-file list must not contain duplicates"
    );
}

#[test]
fn justfile_dump_fixture_parses_via_ll_just() {
    let raw = std::fs::read_to_string(fixtures_dir().join("justfile-dump.json"))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&raw).expect("the vendored dump must parse as a valid just --dump artifact");
    assert!(!dump.is_empty(), "the vendored dump must contain recipes");
}

#[test]
fn justfile_dump_fixture_contains_burnin_drill_and_false_lead_recipes() {
    let baselines = load_protocol_baselines();
    let raw = std::fs::read_to_string(fixtures_dir().join(&baselines.kt3.justfile_dump_fixture))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&raw).expect("dump parses");
    assert!(
        dump.recipe(&baselines.kt3.symbol).is_some(),
        "{} must be present in the vendored dump",
        baselines.kt3.symbol
    );
    assert!(
        dump.recipe(&baselines.kt3.false_lead_recipe).is_some(),
        "{} must be present in the vendored dump",
        baselines.kt3.false_lead_recipe
    );
}

#[test]
fn justfile_dump_fixture_source_matches_real_justfile_absolute_path() {
    let raw = std::fs::read_to_string(fixtures_dir().join("justfile-dump.json"))
        .expect("read the vendored justfile dump fixture");
    let expected_suffix = "loom-lattice-habitat/justfile";
    assert!(
        raw.contains(expected_suffix),
        "the vendored dump's `source` field should reference {expected_suffix}"
    );
}

#[test]
fn justfile_dump_fixture_recipe_count_is_positive() {
    let raw = std::fs::read_to_string(fixtures_dir().join("justfile-dump.json"))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&raw).expect("dump parses");
    assert!(
        dump.recipe_count() >= 20,
        "the vendored justfile dump should carry the real recipe set (got {})",
        dump.recipe_count()
    );
}

#[test]
fn justfile_dump_fixture_byte_length_is_well_under_the_kt3_manual_budget() {
    let baselines = load_protocol_baselines();
    let dump_path = fixtures_dir().join(&baselines.kt3.justfile_dump_fixture);
    let len = std::fs::metadata(&dump_path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", dump_path.display()))
        .len();
    assert!(
        len < baselines.kt3.manual_bytes,
        "the hermetic dump fixture ({len} bytes) should already read fewer bytes than the manual KT-3 search chain ({} bytes)",
        baselines.kt3.manual_bytes
    );
}

#[test]
fn ll_just_classification_of_burnin_drill_is_internally_consistent() {
    let raw = std::fs::read_to_string(fixtures_dir().join("justfile-dump.json"))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&raw).expect("dump parses");
    let classifier = Classifier::new(&dump);
    let classification = classifier.classify("burnin-drill").expect("classify burnin-drill");
    assert_class_invariants(classification.class);
}

#[test]
fn ll_just_classification_of_false_lead_is_internally_consistent() {
    let raw = std::fs::read_to_string(fixtures_dir().join("justfile-dump.json"))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&raw).expect("dump parses");
    let classifier = Classifier::new(&dump);
    let classification = classifier.classify("ll-status").expect("classify ll-status");
    assert_class_invariants(classification.class);
}

#[test]
fn scratch_repo_init_creates_a_dot_git_directory() {
    let repo = ScratchRepo::new("init");
    repo.init();
    assert!(repo.path().join(".git").is_dir(), "git init must create a .git directory");
}

#[test]
fn scratch_repo_commit_advances_head_and_returns_matching_sha() {
    let repo = ScratchRepo::new("commit");
    repo.init();
    repo.write_file("README.md", "hello\n");
    let sha = repo.commit("first commit");
    assert_eq!(sha.len(), 40, "a git commit sha is 40 hex characters, got {sha:?}");
    assert_eq!(repo.head(), sha, "head() must agree with the sha commit() returned");
}

#[test]
fn scratch_repo_two_instances_have_disjoint_roots() {
    let a = ScratchRepo::new("disjoint");
    let b = ScratchRepo::new("disjoint");
    assert_ne!(a.path(), b.path(), "two ScratchRepo::new calls must never collide on a directory");
}

#[test]
fn scratch_repo_drop_removes_its_directory() {
    let path = {
        let repo = ScratchRepo::new("drop");
        repo.init();
        repo.path().to_path_buf()
    };
    assert!(
        !path.exists(),
        "ScratchRepo::drop must best-effort remove its own directory, {} still exists",
        path.display()
    );
}

#[test]
fn scratch_repo_write_file_creates_missing_parent_directories() {
    let repo = ScratchRepo::new("mkdir-p");
    repo.init();
    repo.write_file("a/b/c/leaf.txt", "content\n");
    assert!(repo.path().join("a/b/c/leaf.txt").is_file());
}

#[test]
fn scratch_repo_git_status_porcelain_is_clean_after_commit() {
    let repo = ScratchRepo::new("clean-status");
    repo.init();
    repo.write_file("a.txt", "a\n");
    repo.commit("add a.txt");
    assert_eq!(
        repo.status_porcelain(),
        "",
        "a freshly committed scratch repo must report a clean working tree"
    );
}

#[test]
fn scratch_repo_never_touches_the_real_workspace_working_tree() {
    let before = real_repo_status_porcelain();
    let repo = ScratchRepo::new("isolation");
    repo.init();
    repo.write_file(
        "docs/runbooks/burn-in-bring-up.md",
        "this must never land in the real repo\n",
    );
    repo.commit("attempted collision with a real repo-relative path");
    repo.remove_file("docs/runbooks/burn-in-bring-up.md");
    let after = real_repo_status_porcelain();
    assert_eq!(
        before, after,
        "a full ScratchRepo lifecycle must never change the real workspace's git status"
    );
}

#[test]
fn workspace_root_resolves_to_the_real_loom_lattice_habitat_checkout() {
    let root = workspace_root();
    assert!(
        root.join("Cargo.toml").is_file(),
        "{} must contain the workspace Cargo.toml",
        root.display()
    );
    assert!(
        root.join("crates/ll-ultramap/Cargo.toml").is_file(),
        "{} must contain this crate",
        root.display()
    );
    assert!(root.join(".git").exists(), "{} must be a git checkout", root.display());
}

#[test]
fn fixtures_dir_contains_exactly_the_expected_fixture_files() {
    let mut names: Vec<String> = std::fs::read_dir(fixtures_dir())
        .expect("read tests/fixtures/killtest")
        .map(|entry| entry.expect("dir entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["justfile-dump.json".to_string(), "protocol_baselines.json".to_string()],
        "the killtest fixtures directory must contain exactly the two fixtures this file depends on"
    );
}

// ============================================================================
// (a) KT-1/KT-2/KT-3 correctness + speed pass-rule (protocol §2). All red
// until F1-F13 land the frozen `DESIGN_ULTRAMAP_P0.md` contract.
// ============================================================================

// Un-ignored (SECOND Main-Loop Conduct Ruling, 2026-07-11): the residual
// blocker the FIRST ruling left open -- `gates/receipts/gate-ll-9/` and
// `gates/receipts/gate-ll-seal/` each commit TWO receipts sharing the
// identical `hash_prev`, a genuine fork, whose `Err` used to abort
// `ReceiptExtractor::extract()`'s entire directory walk before it ever
// reached `gate-ll-4`/`gate-ll-6` -- is now closed by per-gate isolation +
// the dedicated `ChainFork` broken-chain state
// (`crates/ll-ultramap/src/extract/receipt.rs`'s own module doc, "Per-gate
// isolation and the `ChainFork` broken-chain state" section, and its
// `real_repo_gate_ll_9_and_gate_ll_seal_report_chain_fork_not_an_abort`
// test). `find_chain_head`'s "never a silently, arbitrarily picked head"
// law is unchanged; only the blast radius of a broken chain's refusal
// changed. This test's assertions below are UNCHANGED from the frozen
// protocol (Goodhart guard) -- only this ignore marker/its reason moved.
#[test]
fn kt1_correctness_code_anchor_and_receipt_attestations() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt1.symbol)
        .expect("resolve_symbol(\"admit\") over the real repo");

    assert!(
        !result.matches.is_empty(),
        "KT-1: resolving 'admit' must return at least one anchor"
    );

    let store_match = result
        .matches
        .iter()
        .find(|m| m.anchor.source_path() == baselines.kt1.code_anchor_source_path)
        .unwrap_or_else(|| {
            let seen: Vec<&str> = result.matches.iter().map(|m| m.anchor.source_path()).collect();
            panic!(
                "KT-1: no resolved anchor has source_path == {} (found: {seen:?})",
                baselines.kt1.code_anchor_source_path
            )
        });

    for gate in &baselines.kt1.receipt_gates {
        let has_edge = store_match
            .attesting
            .iter()
            .any(|e| e.rel.is_attestation() && e.from_path.contains(gate.as_str()));
        assert!(
            has_edge,
            "KT-1: the store.rs::admit anchor must carry an Exact attesting edge from {gate} (no missing attestation edge — protocol §2)"
        );
    }
}

#[test]
fn kt1_correctness_inferred_census_evidence_for_admit() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt1.symbol)
        .expect("resolve_symbol(\"admit\") over the real repo");

    let covered: Vec<&str> = result
        .matches
        .iter()
        .flat_map(|m| m.inferred_evidence.iter())
        .filter(|ev| ev.raw_relation == "calls")
        .map(|ev| ev.from_path.as_str())
        .collect();

    assert!(
        !covered.is_empty(),
        "KT-1: 'admit' must carry at least one Inferred census 'calls' evidence edge (U-16 test-file coverage)"
    );
    let hits_known_test_file = baselines
        .kt1
        .inferred_evidence_test_files
        .iter()
        .any(|f| covered.iter().any(|c| c.contains(f.as_str())));
    assert!(
        hits_known_test_file,
        "KT-1: at least one Inferred 'calls' edge should originate from a known admit-covering test file (found: {covered:?})"
    );
}

#[test]
fn kt1_speed_pass_rule_rounds_and_bytes() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);

    let started = Instant::now();
    let result = resolve_symbol(&graph, &repo, &baselines.kt1.symbol)
        .expect("resolve_symbol(\"admit\") over the real repo");
    let wall_clock = started.elapsed();

    let rounds_used = 1u32;
    let json = serde_json::to_string(&result).expect("ResolveResult serializes");
    let bytes_used = json.len() as u64;

    assert!(
        rounds_used < baselines.kt1.manual_rounds,
        "KT-1 speed (a): rounds {rounds_used} must be < manual {}",
        baselines.kt1.manual_rounds
    );
    assert!(
        bytes_used < baselines.kt1.manual_bytes,
        "KT-1 speed (b): --json bytes {bytes_used} must be < manual {}",
        baselines.kt1.manual_bytes
    );
    println!(
        "KT-1 wall clock (advisory at P0): {wall_clock:?} for {bytes_used} bytes across {} matches",
        result.matches.len()
    );
}

#[ignore = "P-Live residual -- the design-note/Obsidian portion of KT-1 is out of P0 scope (Versioned-only spike); see ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md §5 and DESIGN_ULTRAMAP_P0.md §17"]
#[test]
fn kt1_design_note_obsidian_residual_is_declared_live_never_produced_at_p0() {
    let baselines = load_protocol_baselines();
    assert!(
        !baselines.kt1.p_live_residual_paths.is_empty(),
        "the P-Live residual set (DESIGN_P2/P4/P7.md, docs/agent-guide.md) must be recorded, not silently dropped"
    );
    for path in &baselines.kt1.p_live_residual_paths {
        assert!(
            workspace_root().join(path).exists(),
            "P-Live residual path {path} should exist on disk (a real, deferred surface — not a fabricated one)"
        );
    }

    // The Live coordinate type is nameable at P0 (declared, never
    // implemented) and its wire namespace never collides with a Versioned
    // one — the concrete anchor for "the Obsidian/design-note portion
    // resolves onto a Live surface, not a fabricated Versioned one".
    let live = Surface::Live(LiveSurface::Memory(MemorySubstrate::ObsidianVault));
    let versioned = Surface::Versioned(VersionedSurface::Code);
    assert!(
        live.wire().starts_with("live:"),
        "a Live surface's wire string must be namespaced 'live:', got {:?}",
        live.wire()
    );
    assert_ne!(
        live.wire(),
        versioned.wire(),
        "a Live wire string must never collide with a Versioned one (D-TAXONOMY)"
    );
}

#[test]
fn kt2_correctness_runbook_doc_anchor_resolves() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt2.symbol)
        .expect("resolve_symbol(\"burn-in-bring-up\") over the real repo");

    assert!(
        !result.matches.is_empty(),
        "KT-2: resolving the burn-in-bring-up file-stem must return at least one anchor"
    );
    let doc_match = result
        .matches
        .iter()
        .find(|m| m.anchor.source_path() == baselines.kt2.runbook_doc_path)
        .unwrap_or_else(|| {
            let seen: Vec<&str> = result.matches.iter().map(|m| m.anchor.source_path()).collect();
            panic!(
                "KT-2: no resolved anchor has source_path == {} (found: {seen:?})",
                baselines.kt2.runbook_doc_path
            )
        });
    assert!(
        matches!(doc_match.anchor.locator().kind, AnchorKind::RunbookDoc),
        "KT-2: {} must resolve as a RunbookDoc anchor (a markdown runbook, not the TOML FSM surface)",
        baselines.kt2.runbook_doc_path
    );
}

#[test]
fn kt2_speed_pass_rule_rounds_and_bytes() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);

    let started = Instant::now();
    let result = resolve_symbol(&graph, &repo, &baselines.kt2.symbol)
        .expect("resolve_symbol(\"burn-in-bring-up\") over the real repo");
    let wall_clock = started.elapsed();

    let rounds_used = 1u32;
    let json = serde_json::to_string(&result).expect("ResolveResult serializes");
    let bytes_used = json.len() as u64;

    assert!(rounds_used < baselines.kt2.manual_rounds);
    assert!(
        bytes_used < baselines.kt2.manual_bytes,
        "KT-2 speed: --json bytes {bytes_used} must be < manual {}",
        baselines.kt2.manual_bytes
    );
    println!("KT-2 wall clock (advisory at P0): {wall_clock:?} for {bytes_used} bytes");
}

#[test]
fn kt3_correctness_recipe_class_fidelity_to_ll_just() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt3.symbol)
        .expect("resolve_symbol(\"burnin-drill\") over the real repo");

    assert!(
        !result.matches.is_empty(),
        "KT-3: resolving 'burnin-drill' must return at least one anchor"
    );
    let recipe_match = result
        .matches
        .iter()
        .find(|m| matches!(m.anchor.locator().kind, AnchorKind::Recipe { .. }))
        .expect("KT-3: at least one match must be a Recipe anchor");
    let AnchorKind::Recipe { class: mapped_class } = recipe_match.anchor.locator().kind else {
        unreachable!("filtered to Recipe above");
    };

    let dump_raw = std::fs::read_to_string(fixtures_dir().join(&baselines.kt3.justfile_dump_fixture))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&dump_raw).expect("vendored dump parses");
    let classifier = Classifier::new(&dump);
    let ground_truth = classifier
        .classify(&baselines.kt3.symbol)
        .expect("ll_just classifies 'burnin-drill' directly from the same vendored dump");

    assert_eq!(
        mapped_class,
        expected_recipe_class(ground_truth.class),
        "KT-3: ll-ultramap's RecipeClass for 'burnin-drill' must be faithful to ll_just's own classification ({:?}) — the federation lens must never distort a safety class",
        ground_truth.class
    );
}

#[test]
fn kt3_correctness_false_lead_recipe_class_fidelity_to_ll_just() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt3.false_lead_recipe)
        .expect("resolve_symbol(\"ll-status\") over the real repo");

    let Some(recipe_match) = result
        .matches
        .iter()
        .find(|m| matches!(m.anchor.locator().kind, AnchorKind::Recipe { .. }))
    else {
        return;
    };
    let AnchorKind::Recipe { class: mapped_class } = recipe_match.anchor.locator().kind else {
        unreachable!("filtered to Recipe above");
    };
    let dump_raw = std::fs::read_to_string(fixtures_dir().join(&baselines.kt3.justfile_dump_fixture))
        .expect("read the vendored justfile dump fixture");
    let dump = JustDump::parse(&dump_raw).expect("vendored dump parses");
    let classifier = Classifier::new(&dump);
    let ground_truth = classifier
        .classify(&baselines.kt3.false_lead_recipe)
        .expect("ll_just classifies the false-lead recipe");
    assert_eq!(
        mapped_class,
        expected_recipe_class(ground_truth.class),
        "KT-3 false lead: 'll-status' must not be silently misclassified relative to ll_just's own ground truth"
    );
}

#[test]
fn kt3_speed_pass_rule_rounds_and_bytes() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);

    let started = Instant::now();
    let result = resolve_symbol(&graph, &repo, &baselines.kt3.symbol)
        .expect("resolve_symbol(\"burnin-drill\") over the real repo");
    let wall_clock = started.elapsed();

    let rounds_used = 1u32;
    let json = serde_json::to_string(&result).expect("ResolveResult serializes");
    let bytes_used = json.len() as u64;

    assert!(rounds_used < baselines.kt3.manual_rounds);
    assert!(
        bytes_used < baselines.kt3.manual_bytes,
        "KT-3 speed: --json bytes {bytes_used} must be < manual {}",
        baselines.kt3.manual_bytes
    );
    println!("KT-3 wall clock (advisory at P0): {wall_clock:?} for {bytes_used} bytes");
}

// ============================================================================
// (b) The seeded out-of-band mutation tests: zero-silent-stale, the hard
// kill-rule. Every mutation happens in a `ScratchRepo` (temp dir), NEVER the
// working tree.
// ============================================================================

#[test]
fn freshness_unmutated_anchor_at_same_head_is_fresh() {
    // The positive control: without this, "never any Fresh variant" would be
    // a vacuous truth if `resolve_symbol` simply never produced a Fresh
    // variant at all. R-P0-2 r5: the seeded doc is committed, so the
    // committed-blob check confirms and the stamp is FreshAtHead exactly.
    let (repo_fixture, _as_of, graph, symbol) = seed_scratch_runbook_doc("unmutated");
    let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover the scratch repo");
    let result = resolve_symbol(&graph, &repo, symbol).expect("resolve the seeded doc");
    assert_eq!(result.matches.len(), 1, "exactly one seeded anchor should match");
    assert_eq!(
        result.matches[0].freshness,
        Freshness::FreshAtHead,
        "an unmutated, committed-at-HEAD anchor must stamp FreshAtHead (R-P0-2 r5)"
    );
}

#[test]
fn freshness_uncommitted_delete_is_in_flight_never_dangling() {
    // R-P0-2 QUARTET Q2 (r6/FC-4) -- this REVERSES the pre-amendment law
    // (which pinned Dangling here per the original §16 point 1): a deletion
    // that only the working tree has performed, at unmoved HEAD, is an
    // AUTONOMOUS-WINDOW edit in flight. HEAD did not delete it, so
    // Tombstoned{deleted_in: HEAD} would be a forged attribution; and the
    // default-red Dangling would halt the very autonomous window the map
    // exists to keep honest. The ruled stamp is InFlight: gate-neutral,
    // loom-suppressing, never an all-clear and never a false alarm.
    let (repo_fixture, as_of, graph, symbol) = seed_scratch_runbook_doc("uncommitted-delete");
    repo_fixture.remove_file("docs/runbooks/killtest-sample.md");

    let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after uncommitted delete");
    assert_eq!(
        repo.head(),
        &as_of,
        "the delete must be uncommitted -- HEAD must not move (the InFlight law is scoped to the \
         unmoved-HEAD autonomous window)"
    );
    let result = resolve_symbol(&graph, &repo, symbol).expect("resolve after uncommitted delete");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "KILL RULE: an out-of-band-deleted anchor must never stamp any Fresh variant, got {freshness:?}"
    );
    assert!(
        !matches!(freshness, Freshness::Dangling),
        "QUARTET Q2 KILL RULE (r6): an uncommitted delete at unmoved HEAD must never stamp the \
         default-red Dangling, got {freshness:?}"
    );
    assert!(
        !matches!(freshness, Freshness::Tombstoned { .. }),
        "QUARTET Q2 KILL RULE (r6): HEAD did not delete this source -- Tombstoned here would forge \
         a committed attribution, got {freshness:?}"
    );
    assert!(
        matches!(freshness, Freshness::InFlight { .. }),
        "QUARTET Q2 (r6/FC-4): an uncommitted (working-tree-only) delete at unmoved HEAD stamps \
         InFlight, got {freshness:?}"
    );
}

#[test]
fn freshness_committed_delete_is_tombstoned_never_fresh() {
    let (repo_fixture, as_of, graph, symbol) = seed_scratch_runbook_doc("committed-delete");
    repo_fixture.git_rm("docs/runbooks/killtest-sample.md");
    repo_fixture.commit("mutate: delete the killtest-sample runbook doc out of band");

    let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after committed delete");
    assert_ne!(
        repo.head(),
        &as_of,
        "the scratch repo HEAD must have moved after the mutation commit"
    );

    // Independent, resolve.rs-free confirmation that git itself recorded a
    // Deleted status for the mutated path — belt-and-suspenders: if this
    // fails, the fixture is broken, not resolve.rs.
    let diff = repo
        .diff_name_status(&as_of, None)
        .expect("diff the seed commit against the current working tree");
    assert!(
        diff.iter()
            .any(|d| d.path == "docs/runbooks/killtest-sample.md" && matches!(d.status, DiffStatus::Deleted)),
        "git itself must report the mutated path as Deleted: {diff:?}"
    );

    let result = resolve_symbol(&graph, &repo, symbol).expect("resolve after committed delete");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "KILL RULE: never any Fresh variant on a mutated anchor (R-P0-2 r5), got {freshness:?}"
    );
    assert!(
        matches!(freshness, Freshness::Tombstoned { .. }),
        "a committed delete (HEAD moved) should stamp Tombstoned per §16 point 1, got {freshness:?}"
    );
}

#[test]
fn freshness_renamed_file_is_tombstoned_never_fresh() {
    let (repo_fixture, as_of, graph, symbol) = seed_scratch_runbook_doc("renamed");
    repo_fixture.git_mv(
        "docs/runbooks/killtest-sample.md",
        "docs/runbooks/killtest-sample-renamed.md",
    );
    repo_fixture.commit("mutate: rename the killtest-sample runbook doc out of band");

    let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after rename");
    let diff = repo
        .diff_name_status(&as_of, None)
        .expect("diff the seed commit against the current working tree");
    assert!(
        diff.iter()
            .any(|d| matches!(&d.status, DiffStatus::Renamed { from } if from == "docs/runbooks/killtest-sample.md")),
        "git itself must report the mutated path as Renamed: {diff:?}"
    );

    let result = resolve_symbol(&graph, &repo, symbol).expect("resolve after rename");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "KILL RULE: never any Fresh variant on a mutated anchor (R-P0-2 r5), got {freshness:?}"
    );
    assert!(
        matches!(freshness, Freshness::Tombstoned { .. }),
        "a committed rename (HEAD moved) should stamp Tombstoned per §16 point 1, got {freshness:?}"
    );
}

#[test]
fn freshness_content_mutated_in_place_is_stale_but_audited_never_fresh() {
    let (repo_fixture, _as_of, graph, symbol) = seed_scratch_runbook_doc("content-mutated");
    repo_fixture.write_file(
        "docs/runbooks/killtest-sample.md",
        "# Killtest Sample Runbook (MUTATED)\n\nGATE-KILLTEST-SAMPLE-V2 replaces the original body.\n",
    );
    repo_fixture.commit("mutate: rewrite the killtest-sample runbook doc body out of band");

    let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after content mutation");
    let result = resolve_symbol(&graph, &repo, symbol).expect("resolve after content mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "KILL RULE: a region whose content drifted out of band must never stamp any Fresh variant \
         (R-P0-2 r5), got {freshness:?}"
    );
    // The commit advanced HEAD past the anchor's `as_of`, so per §16 point 3
    // ("HEAD moved OR digest drifted") this branch is unambiguous regardless
    // of the exact digest-recompute algorithm: StaleButAudited.
    assert!(
        matches!(freshness, Freshness::StaleButAudited { .. }),
        "HEAD moved past this anchor's as_of commit even though the file still exists, so per §16 point 3 this must stamp StaleButAudited, got {freshness:?}"
    );
}

#[test]
fn freshness_kt_symbols_with_committed_sources_never_produce_unversioned_or_surface_unavailable() {
    // R-P0-2 r8 NARROWS the pre-amendment blanket law ("never Unversioned at
    // P0"): the Unversioned producer is now built, reachable exactly when a
    // generated artifact has no committed source blob to bind a generation
    // token to (the positive control lives in tests/freshness_seed.rs,
    // rb_r8_token_absent_just_dump_is_unversioned_never_any_fresh). The
    // three KT symbols all have committed sources -- kt3's justfile is
    // committed, so its token is obtainable -- so for THEM the law stands
    // unchanged: never Unversioned, and SurfaceUnavailable remains
    // unreachable at P0 (no Live surface exists before P-Live).
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let baselines = load_protocol_baselines();

    for symbol in [&baselines.kt1.symbol, &baselines.kt2.symbol, &baselines.kt3.symbol] {
        let result = resolve_symbol(&graph, &repo, symbol).expect("resolve at P0");
        for m in &result.matches {
            assert!(
                !matches!(m.freshness, Freshness::Unversioned { .. } | Freshness::SurfaceUnavailable),
                "committed-source KT symbol: {symbol} must never produce Unversioned/SurfaceUnavailable \
                 (R-P0-2 r8 scopes Unversioned to token-absent generated artifacts only), got {:?}",
                m.freshness
            );
        }
    }
}

// ============================================================================
// (c) Determinism (protocol §2): two derives at the same HEAD are
// byte-identical.
// ============================================================================

#[test]
fn determinism_two_extractions_of_same_commit_are_identical() {
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let extractor = RunbookExtractor::new(
        workspace_root().join("runbooks"),
        workspace_root().join("docs/runbooks"),
    );
    let mut first = extractor.extract(&repo).expect("first extraction");
    let mut second = extractor.extract(&repo).expect("second extraction");
    first.canonicalize();
    second.canonicalize();
    assert_eq!(
        first, second,
        "two RunbookExtractor::extract calls at the same HEAD must be byte-identical after canonicalize()"
    );
}

#[test]
fn determinism_two_federated_graph_builds_are_identical() {
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph1 = build_real_repo_graph(&repo);
    let graph2 = build_real_repo_graph(&repo);

    let anchors1: Vec<&Anchor> = graph1.anchors().collect();
    let anchors2: Vec<&Anchor> = graph2.anchors().collect();
    assert_eq!(
        anchors1, anchors2,
        "two independent FederatedGraph::build runs at the same HEAD must produce identical anchor sets"
    );
}

#[test]
fn determinism_extraction_order_does_not_affect_federated_graph_content() {
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let baselines = load_protocol_baselines();

    let runbook = RunbookExtractor::new(
        workspace_root().join("runbooks"),
        workspace_root().join("docs/runbooks"),
    )
    .extract(&repo)
    .expect("runbook extraction");
    let just_ext = JustExtractor::new(fixtures_dir().join(&baselines.kt3.justfile_dump_fixture))
        .extract(&repo)
        .expect("just extraction");

    let forward = FederatedGraph::build(vec![runbook.clone(), just_ext.clone()], repo.head().clone()).expect("forward-order build");
    let reversed = FederatedGraph::build(vec![just_ext, runbook], repo.head().clone()).expect("reversed-order build");

    let a1: Vec<&Anchor> = forward.anchors().collect();
    let a2: Vec<&Anchor> = reversed.anchors().collect();
    assert_eq!(a1, a2, "FederatedGraph::build must be order-invariant over its extraction list");
}

#[test]
fn determinism_resolve_symbol_is_repeatable_at_fixed_head() {
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let baselines = load_protocol_baselines();

    let first = resolve_symbol(&graph, &repo, &baselines.kt2.symbol).expect("first resolve");
    let second = resolve_symbol(&graph, &repo, &baselines.kt2.symbol).expect("second resolve");
    let first_json = serde_json::to_string(&first).expect("serialize first");
    let second_json = serde_json::to_string(&second).expect("serialize second");
    assert_eq!(
        first_json, second_json,
        "resolve_symbol must be repeatable byte-for-byte at a fixed HEAD"
    );
}

// ============================================================================
// Additional resolve.rs contract + KT tie-back checks (not literally KT-1/2/3
// but directly downstream of the same real-repo pipeline).
// ============================================================================

#[test]
fn resolve_no_match_returns_empty_not_error() {
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, "this_symbol_does_not_exist_anywhere_ultramap_kt_xyz")
        .expect("a no-match resolve must be Ok, never an error");
    assert!(
        result.matches.is_empty(),
        "an unmatched symbol must yield an empty match list, not a fabricated one"
    );
}

#[test]
fn resolve_attesting_edges_are_always_attestation_relations() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt1.symbol).expect("resolve admit");
    for m in &result.matches {
        for edge in &m.attesting {
            assert!(
                edge.rel.is_attestation(),
                "U-09: every entry in `attesting` must be an attestation relation, got {:?}",
                edge.rel
            );
        }
    }
}

#[test]
fn resolve_symbol_matches_qualified_crate_path_form() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let bare = resolve_symbol(&graph, &repo, &baselines.kt1.symbol).expect("bare resolve");
    let qualified = resolve_symbol(&graph, &repo, "ll_memory::store::admit").expect("qualified resolve");
    assert!(
        !qualified.matches.is_empty(),
        "a qualified crate::mod::name query for admit must also resolve (§16 symbol matching)"
    );
    assert!(
        qualified.matches.len() <= bare.matches.len(),
        "a qualified query should narrow (or equal), never exceed, the bare-name match set"
    );
}

#[test]
fn kt3_recipe_anchor_source_path_ties_back_to_the_real_justfile() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt3.symbol).expect("resolve burnin-drill");
    let recipe_match = result
        .matches
        .iter()
        .find(|m| matches!(m.anchor.locator().kind, AnchorKind::Recipe { .. }))
        .expect("a Recipe anchor must be present");
    assert_eq!(
        recipe_match.anchor.source_path(), baselines.kt3.justfile_path,
        "the Recipe anchor's source_path must tie back to the real justfile, not the vendored dump fixture"
    );
}

#[test]
fn kt2_runbook_doc_is_fresh_over_the_untouched_real_repo() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    let result = resolve_symbol(&graph, &repo, &baselines.kt2.symbol).expect("resolve burn-in-bring-up");
    let doc_match = result
        .matches
        .iter()
        .find(|m| m.anchor.source_path() == baselines.kt2.runbook_doc_path)
        .expect("the runbook doc anchor must be present");
    assert_eq!(
        doc_match.freshness,
        Freshness::FreshAtHead,
        "an untouched, committed real-repo anchor at the commit it was derived from must stamp \
         FreshAtHead (R-P0-2 r5)"
    );
}

#[test]
fn kt_all_three_symbols_produce_at_least_one_match_smoke() {
    let baselines = load_protocol_baselines();
    let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
    let graph = build_real_repo_graph(&repo);
    for symbol in [&baselines.kt1.symbol, &baselines.kt2.symbol, &baselines.kt3.symbol] {
        let result = resolve_symbol(&graph, &repo, symbol).expect("resolve a KT symbol");
        assert!(
            !result.matches.is_empty(),
            "{symbol} must resolve to at least one anchor over the real repo"
        );
    }
}
