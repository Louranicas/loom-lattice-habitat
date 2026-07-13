//! `freshness_seed` — the cross-family SHO oracle for the P0 keystone
//! defect (`state/ultramap/sho-p0-lens{1..4}-*.md`, KEYSTONE L1#1).
//!
//! # The keystone finding this file makes visible
//!
//! `resolve.rs::stamp_freshness` never re-derives [`ll_ultramap::Anchor`]'s
//! `content_digest`. It stamps [`Freshness::Fresh`] from
//! [`RepoAt::path_exists`] plus a `git diff --name-status` **path-equality**
//! match against `Anchor::source_path` (`resolve.rs:317-350`). That is a
//! sound proxy for "this anchor's bytes are unchanged" only when
//! `source_path` names the SAME file whose bytes actually formed
//! `content_digest`. For three of the five P0 Versioned surfaces it does
//! not:
//!
//! - **Census** hashes `docs/graph/graph.json`'s own node bytes (`label` +
//!   `source_location`, `extract/census.rs:177-178`) but records
//!   `source_path = node.source_file` — the node's REFERENCED code file,
//!   never `graph.json` itself (`extract/census.rs:183`).
//! - **Just** hashes the `just --dump` artifact's own recipe bytes
//!   (`recipe_content_digest`, `extract/just.rs:175-206`) but records
//!   `source_path` = the repo-relative JUSTFILE the dump's `source` field
//!   names (`extract/just.rs:96,220-225`) — a different file than the dump
//!   artifact this extractor actually read.
//! - **Receipt** hashes the resolved chain head's own `hash_self` bytes
//!   (`extract/receipt.rs:523`) but records `source_path` = the GATE
//!   DIRECTORY (`extract/receipt.rs:507,521`) — never the receipt `.json`
//!   file inside it. A `git diff --name-status` entry always names a FILE;
//!   a directory can never literally equal one, so this mismatch is
//!   structural, not merely a wrong string.
//!
//! Consequently, an ordinary same-HEAD, uncommitted edit to the REAL digest
//! source (`docs/graph/graph.json`, a `just --dump` artifact, or a receipt
//! document) changes `content_digest` on any fresh re-extraction, yet
//! `resolve_symbol` — reading the ALREADY-BUILT graph and re-deriving
//! freshness only from `source_path` — stamps the anchor `Freshness::Fresh`
//! regardless. No race is required. This is the map's binding
//! "zero-silent-stale" contract failing deterministically, not merely under
//! adversarial timing.
//!
//! Code and Runbook do NOT share this defect: both extractors set
//! `source_path` to the EXACT same file whose bytes form `content_digest`
//! (`extract/code.rs:463,489`, `extract/runbook.rs:184,246`), so a same-HEAD
//! mutation of that file is correctly observed as a real `git diff`
//! `Modified` entry against `source_path` and never stamps `Fresh`.
//!
//! # This fiber fixes NOTHING
//!
//! Every test below only *observes* `resolve_symbol`'s current behaviour
//! against a disposable, hermetic scratch repository. No production source
//! under `crates/ll-ultramap/src/` is touched by this file's lease.
//!
//! # Honest expectation: 3 of 5 primary oracle tests are RED
//!
//! `seed_mutation_is_never_stamped_fresh_for_{census,just,receipt}` are
//! EXPECTED to fail against the code as it exists at the moment this file
//! was authored — that failure is the deliverable, not a defect in this
//! file. `seed_mutation_is_never_stamped_fresh_for_{code,runbook}` are
//! expected to pass, proving the defect is specific to the three
//! source-path/digest-source mismatches above, not a blanket freshness
//! failure.
//!
//! # R-P0-2 amendment (2026-07-13, grill R2 · S1009375/S1009376)
//!
//! Amended under RULING R-P0-2 (Luke @ 0.A; `ai_docs/
//! ULTRAMAP_GRILL_RESOLUTIONS_R2_20260713.md`, the one batched frozen-oracle
//! amendment per HL-R2/r2 — "freeze the ASSERTIONS, not the access path"):
//!
//! - Bare [`Freshness::Fresh`] ceases to exist (r5). Every assertion here is
//!   split-aware: positive controls pin `FreshAtHead` (committed authority
//!   confirmed); kill rules forbid BOTH `FreshAtHead` and `FreshInWorkTree`.
//! - Section (A2) adds the RB mutation quartet (r34) plus the r8
//!   `Unversioned` honesty-law control — authored FIRST, red-first, before
//!   any RB fiber builds. They reference `Freshness::FreshAtHead`/
//!   `FreshInWorkTree` and `Anchor::generation_token`, which land in
//!   RB-1/RB-4/RB-6; this file cannot compile until those fibers land. That
//!   is by design — the same authored-first discipline `tests/kill_test.rs`
//!   records against the F0 scaffold.
//! - The assertion STRENGTH of every pre-existing test is preserved or
//!   increased; no assertion was weakened or removed. Test count grows by 4
//!   (Q1, Q3, Q4, r8 control); quartet Q2 lives in `tests/kill_test.rs`.
//!
//! # Never mutates the real working tree
//!
//! Every fixture below is a disposable git repository rooted under
//! `std::env::temp_dir()` (the `ScratchRepo` helper, mirroring
//! `tests/kill_test.rs`'s own idiom — this is this file's own, private
//! copy, per the crate's no-cross-file-coupling convention).
//! `scratch_repo_never_touches_the_real_workspace_working_tree` is a
//! standing regression test for this law.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ll_core::{LatticeReceipt, PermissionClass, ReceiptId, Verdict};
use ll_ultramap::extract::census::CensusExtractor;
use ll_ultramap::extract::code::CodeExtractor;
use ll_ultramap::extract::just::JustExtractor;
use ll_ultramap::extract::receipt::ReceiptExtractor;
use ll_ultramap::extract::runbook::RunbookExtractor;
use ll_ultramap::{
    resolve_symbol, Anchor, AnchorKind, Extraction, FederatedGraph, Freshness, RepoAt, SurfaceExtractor,
};

/// The receipt gate directory's repo-relative path every receipt fixture in
/// this file seeds under — a single named constant so every test/helper
/// that needs to assert against it agrees byte-for-byte.
const RECEIPT_GATE_DIR: &str = "gates/receipts/gate-freshness-seed";

/// The single seeded receipt document's repo-relative path (a child of
/// [`RECEIPT_GATE_DIR`]) — the actual file whose bytes form the receipt
/// anchor's `content_digest`.
const RECEIPT_DOC_REL: &str = "gates/receipts/gate-freshness-seed/r.json";

// ============================================================================
// ScratchRepo: a throwaway, temp-dir-rooted git fixture. Never touches the
// real working tree; this file's own, private copy of the idiom every other
// module/test file in this crate already uses (no cross-file coupling).
// ============================================================================

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A disposable git repository rooted under `std::env::temp_dir()`. Every
/// mutation this helper performs is scoped to its own private directory;
/// nothing it does can reach the real `loom-lattice-habitat` checkout.
struct ScratchRepo {
    root: PathBuf,
}

impl ScratchRepo {
    /// Creates a fresh, empty scratch directory (not yet a git repo).
    /// `label` is folded into the directory name purely for human
    /// debuggability.
    fn new(label: &str) -> Self {
        let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "ll-ultramap-freshness-seed-{label}-{n}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("create scratch dir {}: {e}", root.display()));
        ScratchRepo { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    /// Runs `git` with a hermetic identity/config (never relies on the
    /// invoking user's global git config).
    fn run_git(&self, args: &[&str]) -> std::process::Output {
        Command::new("git")
            .args([
                "-c",
                "user.name=ll-ultramap-freshness-seed",
                "-c",
                "user.email=freshness-seed@example.invalid",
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
        assert!(out.status.success(), "git init failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn write_file(&self, rel: &str, contents: &str) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
        }
        std::fs::write(&path, contents).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    }

    /// Stages everything and commits (`--allow-empty` so a commit with no
    /// staged delta over the previous one never spuriously fails). Returns
    /// the new HEAD sha.
    fn commit(&self, message: &str) -> String {
        let add = self.run_git(&["add", "-A"]);
        assert!(add.status.success(), "git add failed: {}", String::from_utf8_lossy(&add.stderr));
        let commit = self.run_git(&["commit", "--quiet", "--allow-empty", "-m", message]);
        assert!(commit.status.success(), "git commit failed: {}", String::from_utf8_lossy(&commit.stderr));
        self.head()
    }

    fn head(&self) -> String {
        let rev = self.run_git(&["rev-parse", "HEAD"]);
        assert!(rev.status.success(), "git rev-parse HEAD failed: {}", String::from_utf8_lossy(&rev.stderr));
        String::from_utf8(rev.stdout)
            .unwrap_or_else(|e| panic!("git rev-parse output is valid utf8: {e}"))
            .trim()
            .to_string()
    }
}

impl Drop for ScratchRepo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The real `loom-lattice-habitat` workspace root (two levels up from this
/// crate's manifest directory) — used only by the working-tree-isolation
/// regression test below, never mutated.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap_or_else(|e| {
        panic!("the loom-lattice-habitat workspace root must resolve from CARGO_MANIFEST_DIR: {e}")
    })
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
// Per-surface fixture builders: seed a scratch repo, extract with the REAL
// extractor, and hand back everything the mutation/positive-control tests
// need. Each builder commits its seed content BEFORE any extraction, so the
// resulting anchor's `as_of` equals `repo.head()` and the surface's own
// commit-tracked artifacts are real, git-diffable files.
// ============================================================================

fn seed_code_fixture(label: &str) -> (ScratchRepo, RepoAt, CodeExtractor, Extraction, Anchor) {
    let repo_fixture = ScratchRepo::new(label);
    repo_fixture.init();
    repo_fixture.write_file(
        "Cargo.toml",
        "[package]\nname = \"freshness-seed-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_fixture.write_file("src/lib.rs", "pub fn admit() {}\n");
    repo_fixture.commit("seed: fixture crate with an admit fn");

    let repo = RepoAt::discover(repo_fixture.path())
        .unwrap_or_else(|e| panic!("discover the seeded scratch repo: {e}"));
    let extractor = CodeExtractor::new();
    let extraction = extractor.extract(&repo).unwrap_or_else(|e| panic!("extract the seeded fixture crate: {e}"));
    let original = extraction
        .anchors()
        .iter()
        .find(|a| a.locator().normalized_name == "admit" && matches!(a.locator().kind, AnchorKind::Fn))
        .unwrap_or_else(|| panic!("the seeded admit fn must produce a Fn anchor"))
        .clone();
    (repo_fixture, repo, extractor, extraction, original)
}

fn seed_runbook_fixture(label: &str) -> (ScratchRepo, RepoAt, RunbookExtractor, Extraction, Anchor) {
    let repo_fixture = ScratchRepo::new(label);
    repo_fixture.init();
    repo_fixture.write_file(
        "docs/runbooks/freshness-seed-sample.md",
        "# Freshness Seed Sample Runbook\n\nGATE-FRESHNESS-SEED governs this drill.\n",
    );
    repo_fixture.commit("seed: freshness-seed-sample runbook doc");

    let repo = RepoAt::discover(repo_fixture.path())
        .unwrap_or_else(|e| panic!("discover the seeded scratch repo: {e}"));
    let extractor =
        RunbookExtractor::new(repo_fixture.path().join("runbooks"), repo_fixture.path().join("docs/runbooks"));
    let extraction = extractor.extract(&repo).unwrap_or_else(|e| panic!("extract the seeded runbook doc: {e}"));
    let original = extraction
        .anchors()
        .iter()
        .find(|a| matches!(a.locator().kind, AnchorKind::RunbookDoc))
        .unwrap_or_else(|| panic!("the seeded doc must produce a RunbookDoc anchor"))
        .clone();
    (repo_fixture, repo, extractor, extraction, original)
}

/// Renders a `just --dump --dump-format json` document naming exactly one
/// recipe, `freshness-seed-recipe`. `extra_param_default` is `None` for the
/// original seed and `Some(_)` for the mutated variant: `parameters` is
/// deliberately the ONLY field that ever differs between the two, because
/// `ll_just::classify` never reads `recipe.parameters` at all (verified: no
/// `parameters` reference anywhere in `ll-just/src/classify.rs`) — so the
/// mutation changes `recipe_content_digest` (which DOES hash `parameters`,
/// `extract/just.rs:181-183`) without ever perturbing the recipe's
/// classified `Class`, and therefore never perturbs `AnchorKind::Recipe`'s
/// `class` field or the anchor's `AnchorId`.
fn just_dump_json(source_abs: &str, extra_param_default: Option<&str>) -> String {
    let parameters = match extra_param_default {
        Some(default) => serde_json::json!([{"name": "x", "default": default}]),
        None => serde_json::json!([]),
    };
    serde_json::json!({
        "source": source_abs,
        "recipes": {
            "freshness-seed-recipe": {
                "name": "freshness-seed-recipe",
                "doc": "seed recipe for the freshness kill-test oracle",
                "private": false,
                "parameters": parameters,
                "dependencies": [],
                "body": [["@echo hi"]]
            }
        }
    })
    .to_string()
}

#[allow(clippy::type_complexity)]
fn seed_just_fixture(label: &str) -> (ScratchRepo, RepoAt, JustExtractor, Extraction, Anchor, PathBuf, String) {
    let repo_fixture = ScratchRepo::new(label);
    repo_fixture.init();
    repo_fixture.write_file("justfile", "freshness-seed-recipe:\n    @echo hi\n");
    repo_fixture.commit("seed: justfile");

    let repo = RepoAt::discover(repo_fixture.path())
        .unwrap_or_else(|e| panic!("discover the seeded scratch repo: {e}"));
    let source_abs = repo.root().join("justfile").display().to_string();
    let dump_path = repo_fixture.path().join("dump.json");
    std::fs::write(&dump_path, just_dump_json(&source_abs, None))
        .unwrap_or_else(|e| panic!("write the just --dump artifact: {e}"));

    let extractor = JustExtractor::new(dump_path.clone());
    let extraction = extractor.extract(&repo).unwrap_or_else(|e| panic!("extract the seeded dump: {e}"));
    let original = extraction
        .anchors()
        .iter()
        .find(|a| a.locator().normalized_name == "freshness-seed-recipe")
        .unwrap_or_else(|| panic!("the seeded recipe must produce a Recipe anchor"))
        .clone();
    (repo_fixture, repo, extractor, extraction, original, dump_path, source_abs)
}

/// Builds a `lattice.receipt.v1` document with a caller-chosen `hash_self`
/// (the ONLY field the receipt anchor's `content_digest` is derived from,
/// `extract/receipt.rs:523`) — mirroring `extract/receipt.rs`'s own
/// `sample_receipt` test helper.
fn receipt_json(id: &str, hash_self: &str) -> String {
    let mut receipt = LatticeReceipt::new(
        ReceiptId::new(id).unwrap_or_else(|e| panic!("valid receipt id: {e}")),
        "2026-07-11T00:00:00Z",
        "freshness-seed-oracle",
        "test.action",
        PermissionClass::Read,
        Verdict::Pass,
        vec![],
    )
    .unwrap_or_else(|e| panic!("valid receipt: {e}"));
    receipt.hash_self = Some(hash_self.to_string());
    receipt.to_json().unwrap_or_else(|e| panic!("serialize receipt: {e}"))
}

#[allow(clippy::type_complexity)]
fn seed_receipt_fixture(label: &str) -> (ScratchRepo, RepoAt, ReceiptExtractor, Extraction, Anchor, PathBuf) {
    let repo_fixture = ScratchRepo::new(label);
    repo_fixture.init();
    repo_fixture.write_file(RECEIPT_DOC_REL, &receipt_json("freshness-seed-1", &"a".repeat(64)));
    repo_fixture.commit("seed: gate-freshness-seed receipt");
    let receipt_file_path = repo_fixture.path().join(RECEIPT_DOC_REL);

    let repo = RepoAt::discover(repo_fixture.path())
        .unwrap_or_else(|e| panic!("discover the seeded scratch repo: {e}"));
    let extractor = ReceiptExtractor::new(repo_fixture.path().join("gates/receipts"));
    let extraction = extractor.extract(&repo).unwrap_or_else(|e| panic!("extract the seeded receipt gate: {e}"));
    let original = extraction
        .anchors()
        .iter()
        .find(|a| a.locator().normalized_name == "gate-freshness-seed")
        .unwrap_or_else(|| panic!("the seeded gate must produce a ReceiptChainHead anchor"))
        .clone();
    (repo_fixture, repo, extractor, extraction, original, receipt_file_path)
}

/// Renders `docs/graph/graph.json` with exactly one node,
/// `freshness-seed-node`. `source_location` is the ONLY field the mutation
/// tests vary: `content_digest = blake3_len_framed([label, source_location])`
/// (`extract/census.rs:177-178`) hashes it, but `AnchorId` never does (a
/// `Locator` only folds in `surface`/`module_path`(`=source_file`)/
/// `normalized_name`(`=label`)/`kind` — `extract/census.rs:169-176`), so
/// varying only `source_location` changes the digest without ever
/// perturbing the node's identity.
fn census_graph_json(source_location: &str) -> String {
    serde_json::json!({
        "nodes": [{
            "id": 1,
            "label": "freshness-seed-node",
            "source_file": "crates/fixture/src/lib.rs",
            "source_location": source_location
        }],
        "links": []
    })
    .to_string()
}

#[allow(clippy::type_complexity)]
fn seed_census_fixture(label: &str) -> (ScratchRepo, RepoAt, CensusExtractor, Extraction, Anchor, PathBuf) {
    let repo_fixture = ScratchRepo::new(label);
    repo_fixture.init();
    // The node's REFERENCED code file must genuinely exist and be committed
    // -- otherwise `stamp_freshness`'s `path_exists` check alone would stamp
    // `Dangling` regardless of the census/digest-source mismatch this
    // fixture exists to isolate (a missing referenced file is a different,
    // unrelated finding). It is never touched by any mutation test below,
    // which is exactly the point: only `docs/graph/graph.json` -- never
    // this file -- forms the census anchor's `content_digest`.
    repo_fixture.write_file(
        "crates/fixture/src/lib.rs",
        "// referenced by the seeded census node; never itself a digest source.\n",
    );
    repo_fixture.write_file("docs/graph/graph.json", &census_graph_json("L1"));
    repo_fixture.commit("seed: census graph.json with one node plus its referenced source file");
    let graph_json_path = repo_fixture.path().join("docs/graph/graph.json");

    let repo = RepoAt::discover(repo_fixture.path())
        .unwrap_or_else(|e| panic!("discover the seeded scratch repo: {e}"));
    let extractor = CensusExtractor::new(graph_json_path.clone());
    let extraction = extractor.extract(&repo).unwrap_or_else(|e| panic!("extract the seeded census: {e}"));
    let original = extraction
        .anchors()
        .iter()
        .find(|a| a.locator().normalized_name == "freshness-seed-node")
        .unwrap_or_else(|| panic!("the seeded node must produce a CensusNode anchor"))
        .clone();
    (repo_fixture, repo, extractor, extraction, original, graph_json_path)
}

// ============================================================================
// (A) THE PRIMARY ORACLE: one seed-mutation test per P0 Versioned surface.
// Honest expectation: census/just/receipt are RED against the code as it
// exists today; code/runbook are GREEN. See this file's own module doc for
// why.
// ============================================================================

#[test]
fn seed_mutation_is_never_stamped_fresh_for_code() {
    let (repo_fixture, repo, extractor, extraction, original) = seed_code_fixture("code-mutation");
    assert_eq!(
        original.source_path(), "src/lib.rs",
        "sanity: Code's source_path must be the exact file whose bytes formed content_digest"
    );
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    // MUTATE the exact file whose bytes formed content_digest -- src/lib.rs
    // itself -- IN PLACE, WITHOUT committing (same HEAD, out-of-band).
    repo_fixture.write_file("src/lib.rs", "pub fn admit() { let _ = 1; }\n");
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
    assert_eq!(repo_after.head(), repo.head(), "the mutation must be uncommitted -- HEAD must not move");

    // Sanity: prove the mutation actually touched the real digest source
    // (never a decoy path) by re-extracting and comparing digests.
    let re_extracted = extractor.extract(&repo_after).expect("re-extract after mutation");
    let mutated = re_extracted
        .anchors()
        .iter()
        .find(|a| a.id() == original.id())
        .expect("the mutated admit fn must still resolve to the same AnchorId");
    assert_ne!(
        mutated.content_digest(), original.content_digest(),
        "sanity: the mutation must change the real content_digest, or this seed targets the wrong file"
    );

    let result = resolve_symbol(&graph, &repo_after, "admit").expect("resolve admit after mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "Code: source_path IS the digest source, so a same-HEAD content mutation must never stamp \
         any Fresh variant (R-P0-2 r5); got {freshness:?}"
    );
}

#[test]
fn seed_mutation_is_never_stamped_fresh_for_just() {
    let (repo_fixture, repo, extractor, extraction, original, dump_path, source_abs) =
        seed_just_fixture("just-mutation");
    assert_eq!(
        original.source_path(), "justfile",
        "sanity: the recipe anchor's source_path resolves to the repo-relative justfile, not the \
         dump artifact"
    );
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    // MUTATE the dump artifact -- the file whose bytes actually formed
    // content_digest -- IN PLACE, WITHOUT committing, and WITHOUT touching
    // "justfile" (anchor.source_path()) at all.
    std::fs::write(&dump_path, just_dump_json(&source_abs, Some("1"))).expect("mutate the dump artifact in place");
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
    assert_eq!(repo_after.head(), repo.head(), "the dump mutation must be uncommitted -- HEAD must not move");
    assert!(
        repo_fixture.path().join("justfile").exists(),
        "sanity: the justfile itself (anchor.source_path()'s target) still exists, untouched"
    );

    let re_extracted = extractor.extract(&repo_after).expect("re-extract after mutation");
    let mutated = re_extracted
        .anchors()
        .iter()
        .find(|a| a.id() == original.id())
        .expect("the mutated recipe must still resolve to the same AnchorId");
    assert_ne!(
        mutated.content_digest(), original.content_digest(),
        "sanity: the mutation must change the real content_digest, or this seed targets the wrong file"
    );

    let result = resolve_symbol(&graph, &repo_after, "freshness-seed-recipe").expect("resolve after mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "SHO KEYSTONE (L1#1): Just's content_digest is formed from the dump artifact's bytes, but \
         Anchor::source_path names the justfile instead -- stamp_freshness's git-diff match on \
         source_path can never observe a dump-only mutation, so this served stale content under a \
         Fresh stamp; must never stamp any Fresh variant (R-P0-2 r5); got {freshness:?}"
    );
}

#[test]
fn seed_mutation_is_never_stamped_fresh_for_runbook() {
    let (repo_fixture, repo, extractor, extraction, original) = seed_runbook_fixture("runbook-mutation");
    assert_eq!(
        original.source_path(), "docs/runbooks/freshness-seed-sample.md",
        "sanity: Runbook's source_path must be the exact file whose bytes formed content_digest"
    );
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    // MUTATE the exact markdown file whose bytes formed content_digest, IN
    // PLACE, WITHOUT committing (same HEAD, out-of-band).
    repo_fixture.write_file(
        "docs/runbooks/freshness-seed-sample.md",
        "# Freshness Seed Sample Runbook (mutated)\n\nGATE-FRESHNESS-SEED-V2 replaces the body.\n",
    );
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
    assert_eq!(repo_after.head(), repo.head(), "the mutation must be uncommitted -- HEAD must not move");

    let re_extracted = extractor.extract(&repo_after).expect("re-extract after mutation");
    let mutated = re_extracted
        .anchors()
        .iter()
        .find(|a| a.id() == original.id())
        .expect("the mutated doc must still resolve to the same AnchorId");
    assert_ne!(
        mutated.content_digest(), original.content_digest(),
        "sanity: the mutation must change the real content_digest, or this seed targets the wrong file"
    );

    let result = resolve_symbol(&graph, &repo_after, "freshness-seed-sample").expect("resolve after mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "Runbook: source_path IS the digest source, so a same-HEAD content mutation must never \
         stamp any Fresh variant (R-P0-2 r5); got {freshness:?}"
    );
}

#[test]
fn seed_mutation_is_never_stamped_fresh_for_receipt() {
    let (repo_fixture, repo, extractor, extraction, original, receipt_file_path) =
        seed_receipt_fixture("receipt-mutation");
    assert_eq!(
        original.source_path(), RECEIPT_GATE_DIR,
        "sanity: the receipt anchor's source_path names the GATE DIRECTORY, not the receipt file"
    );
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    // MUTATE the exact receipt document whose `hash_self` bytes formed
    // content_digest -- IN PLACE, WITHOUT committing (same HEAD,
    // out-of-band). Never touches the gate DIRECTORY's own name/path.
    std::fs::write(&receipt_file_path, receipt_json("freshness-seed-1", &"b".repeat(64)))
        .expect("mutate the receipt document in place");
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
    assert_eq!(repo_after.head(), repo.head(), "the receipt mutation must be uncommitted -- HEAD must not move");

    let re_extracted = extractor.extract(&repo_after).expect("re-extract after mutation");
    let mutated = re_extracted
        .anchors()
        .iter()
        .find(|a| a.id() == original.id())
        .expect("the mutated gate must still resolve to the same AnchorId");
    assert_ne!(
        mutated.content_digest(), original.content_digest(),
        "sanity: the mutation must change the real content_digest (hash_self), or this seed targets \
         the wrong file"
    );

    let result = resolve_symbol(&graph, &repo_after, "gate-freshness-seed").expect("resolve after mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "SHO KEYSTONE (L1#1): Receipt's content_digest is formed from the receipt document's own \
         hash_self bytes, but Anchor::source_path names the GATE DIRECTORY -- a receipt child can \
         never equal its directory in a git-diff path match, so stamp_freshness could never observe \
         an out-of-band receipt mutation and served stale content under a Fresh stamp; must never \
         stamp any Fresh variant (R-P0-2 r5); got {freshness:?}"
    );
}

#[test]
fn seed_mutation_is_never_stamped_fresh_for_census() {
    let (repo_fixture, repo, extractor, extraction, original, graph_json_path) =
        seed_census_fixture("census-mutation");
    assert_eq!(
        original.source_path(), "crates/fixture/src/lib.rs",
        "sanity: the census anchor's source_path names the node's REFERENCED code file, not \
         graph.json"
    );
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    // MUTATE docs/graph/graph.json -- the file whose bytes actually formed
    // content_digest (label + source_location) -- IN PLACE, WITHOUT
    // committing. Only source_location changes, so the node's identity
    // (label/source_file/kind) and therefore its AnchorId stay stable.
    std::fs::write(&graph_json_path, census_graph_json("L999")).expect("mutate graph.json in place");
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
    assert_eq!(repo_after.head(), repo.head(), "the graph.json mutation must be uncommitted -- HEAD must not move");
    let referenced_source = std::fs::read_to_string(repo_fixture.path().join("crates/fixture/src/lib.rs"))
        .expect("the node's referenced source_file must still exist");
    assert_eq!(
        referenced_source, "// referenced by the seeded census node; never itself a digest source.\n",
        "sanity: the node's referenced source_file (anchor.source_path()'s target) is untouched -- \
         graph.json alone is the real digest source"
    );

    let re_extracted = extractor.extract(&repo_after).expect("re-extract after mutation");
    let mutated = re_extracted
        .anchors()
        .iter()
        .find(|a| a.id() == original.id())
        .expect("the mutated node must still resolve to the same AnchorId");
    assert_ne!(
        mutated.content_digest(), original.content_digest(),
        "sanity: the mutation must change the real content_digest, or this seed targets the wrong file"
    );

    let result = resolve_symbol(&graph, &repo_after, "freshness-seed-node").expect("resolve after mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "SHO KEYSTONE (L1#1): Census's content_digest is formed from docs/graph/graph.json's own \
         node bytes (label + source_location), but Anchor::source_path names the node's REFERENCED \
         code file instead -- stamp_freshness's git-diff match on source_path could never observe a \
         graph.json-only mutation and served stale content under a Fresh stamp; must never stamp \
         any Fresh variant (R-P0-2 r5); got {freshness:?}"
    );
}

// ============================================================================
// (A2) R-P0-2 MUTATION QUARTET (grill R2 r34 -- authored FIRST, frozen before
// any RB fiber builds). The four scenarios that killed bare `Fresh`:
//
//   Q1  uncommitted edit @ unmoved HEAD        => FreshInWorkTree, never
//       FreshAtHead                                        (r5 / FC-2)
//   Q2  uncommitted delete @ unmoved HEAD      => InFlight, never Dangling
//       (lives in tests/kill_test.rs -- it amends that file's own
//       freshness-law test in place, per the no-cross-file-coupling
//       convention)                                        (r6 / FC-4)
//   Q3  stale dump beside edited committed justfile => generation-token
//       change caught, never any Fresh variant             (r7 / RB-4)
//   Q4  untracked-at-HEAD source (incl. ll-ultramap's own crate while
//       uncommitted, RB-5/D-SELF) => never FreshAtHead     (r12 / FC-5)
//
// ANY wrong stamp here fails the RB tranche (r34). These tests reference
// `Freshness::FreshAtHead` / `Freshness::FreshInWorkTree` /
// `Anchor::generation_token`, which do not exist until the RB-1/RB-4 fibers
// land -- authored-first, red-first, exactly like this crate's kill_test.rs
// was against the F0 scaffold (its module doc records that precedent).
// ============================================================================

#[test]
fn rb_quartet_q1_uncommitted_edit_at_unmoved_head_is_fresh_in_work_tree() {
    // R-P0-2 r5/FC-2: an anchor DERIVED FROM the edited working tree is
    // fresh with respect to the bytes it was derived from, but those bytes
    // are NOT the committed blob at HEAD -- the stamp must carry that split.
    // Bare `Fresh` no longer exists, so an organ can never receive an
    // uncommitted-derived all-clear.
    let (repo_fixture, repo, extractor, _extraction, _original) = seed_runbook_fixture("q1-wt-edit");

    // Edit the digest source IN PLACE, uncommitted -- HEAD must not move.
    repo_fixture.write_file(
        "docs/runbooks/freshness-seed-sample.md",
        "# Freshness Seed Sample Runbook (EDITED, UNCOMMITTED)\n\nGATE-FRESHNESS-SEED governs this drill.\n",
    );
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after working-tree edit");
    assert_eq!(repo_after.head(), repo.head(), "the edit must be uncommitted -- HEAD must not move");

    // RE-DERIVE against the edited working tree: the re-extracted anchor's
    // digest matches the bytes just read, so it IS fresh -- but only in the
    // work tree, never at HEAD.
    let re_extraction = extractor.extract(&repo_after).expect("re-extract against the edited working tree");
    let graph =
        FederatedGraph::build(vec![re_extraction], repo_after.head().clone()).expect("build a one-extraction graph");
    let result = resolve_symbol(&graph, &repo_after, "freshness-seed-sample").expect("resolve after the edit");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert_ne!(
        *freshness,
        Freshness::FreshAtHead,
        "QUARTET Q1 KILL RULE (r5): a working-tree-derived resolution whose bytes differ from the \
         committed blob at HEAD must never stamp FreshAtHead; got {freshness:?}"
    );
    assert_eq!(
        *freshness,
        Freshness::FreshInWorkTree,
        "QUARTET Q1 (r5/FC-2): an uncommitted edit at unmoved HEAD, re-derived, stamps exactly \
         FreshInWorkTree -- fresh to the work tree, never an all-clear; got {freshness:?}"
    );
}

#[test]
fn rb_quartet_q3_stale_dump_beside_edited_committed_justfile_changes_the_generation_token() {
    // R-P0-2 r7/RB-4: the Just surface's freshness authority is a
    // GENERATION TOKEN -- blake3 over the LENGTH-PREFIXED committed justfile
    // blob at HEAD framed with the dump artifact's bytes (R2-2) -- never a
    // git-commit path-diff. A dump left stale beside an edited, committed
    // justfile MUST change the recomputed token; serving the stale dump's
    // recipes under any Fresh variant is the silent-stale defect this
    // quartet exists to kill.
    let (repo_fixture, repo, extractor, extraction, original, _dump_path, _source_abs) =
        seed_just_fixture("q3-stale-dump");
    let original_token = original
        .generation_token()
        .expect("R-P0-2 r7: a Just anchor must carry a generation token")
        .to_string();
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    // Edit the justfile and COMMIT the edit; the dump artifact stays stale.
    repo_fixture.write_file("justfile", "freshness-seed-recipe:\n    @echo hi there\n");
    repo_fixture.commit("mutate: edit the committed justfile; leave dump.json stale beside it");
    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after the justfile commit");
    assert_ne!(repo_after.head(), repo.head(), "the justfile edit must be committed -- HEAD must move");

    // The token mechanism itself must bite: a re-extraction over the SAME
    // stale dump beside the NEW committed justfile recomputes a DIFFERENT
    // token, because the token binds the artifact to the committed source
    // blob it claims to have been generated from.
    let re_extracted = extractor.extract(&repo_after).expect("re-extract beside the stale dump");
    let mutated = re_extracted
        .anchors()
        .iter()
        .find(|a| a.id() == original.id())
        .expect("the recipe must still resolve to the same AnchorId");
    let mutated_token = mutated
        .generation_token()
        .expect("R-P0-2 r7: the re-extracted Just anchor must carry a generation token")
        .to_string();
    assert_ne!(
        mutated_token, original_token,
        "QUARTET Q3 KILL RULE (r7): editing the committed justfile while the dump stays stale must \
         change the recomputed generation token -- an unchanged token here means the token fails to \
         bind the artifact to its committed source"
    );

    // And the resolve-time stamp must never be any Fresh variant.
    let result = resolve_symbol(&graph, &repo_after, "freshness-seed-recipe").expect("resolve beside the stale dump");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "QUARTET Q3 KILL RULE (r7/RB-4): a stale dump beside an edited committed justfile must never \
         stamp any Fresh variant; got {freshness:?}"
    );
}

#[test]
fn rb_quartet_q4_untracked_at_head_source_is_never_fresh_at_head() {
    // R-P0-2 r12/RB-5 (D-SELF): a source git cannot produce at HEAD has no
    // committed authority to be fresh AT. This is the exact shape of
    // ll-ultramap's own crate while it sits untracked in the habitat
    // checkout (FC-5) -- that self case is named in-scope here and modelled
    // on a hermetic fixture so the assertion outlives the crate's own
    // commit. Self-inclusion stays disabled until committed + sealed (r12's
    // mechanical check); this oracle pins the type-level half: untracked can
    // NEVER stamp FreshAtHead.
    let repo_fixture = ScratchRepo::new("q4-untracked");
    repo_fixture.init();
    repo_fixture.write_file("README.md", "seed: the only committed file\n");
    repo_fixture.commit("seed: README only -- the fixture crate below stays untracked");
    // The fixture crate exists ONLY in the working tree -- never committed.
    repo_fixture.write_file(
        "Cargo.toml",
        "[package]\nname = \"freshness-seed-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    repo_fixture.write_file("src/lib.rs", "pub fn admit() {}\n");

    let repo = RepoAt::discover(repo_fixture.path()).expect("discover the seeded scratch repo");
    let extraction = CodeExtractor::new().extract(&repo).expect("extract the untracked fixture crate");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");
    let result = resolve_symbol(&graph, &repo, "admit").expect("resolve the untracked fn");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert_ne!(
        *freshness,
        Freshness::FreshAtHead,
        "QUARTET Q4 KILL RULE (r12/RB-5): an anchor whose surface is untracked at HEAD -- including \
         this crate's own while uncommitted -- must never stamp FreshAtHead; got {freshness:?}"
    );
    assert_eq!(
        *freshness,
        Freshness::FreshInWorkTree,
        "an unmutated untracked source is fresh only in the work tree (r5's split makes the missing \
         committed authority typed, not silent); got {freshness:?}"
    );
}

#[test]
fn rb_r8_token_absent_just_dump_is_unversioned_never_any_fresh() {
    // R-P0-2 r8/RB-6: the honesty law "no token => Unversioned, never Fresh"
    // becomes ENFORCED CODE this tranche. A dump whose justfile has no
    // committed blob at HEAD has no generation token to bind to; the only
    // honest stamp is Unversioned.
    let repo_fixture = ScratchRepo::new("r8-token-absent");
    repo_fixture.init();
    repo_fixture.write_file("README.md", "seed: the only committed file\n");
    repo_fixture.commit("seed: README only -- the justfile below stays untracked");
    repo_fixture.write_file("justfile", "freshness-seed-recipe:\n    @echo hi\n");
    let repo = RepoAt::discover(repo_fixture.path()).expect("discover the seeded scratch repo");
    let source_abs = repo.root().join("justfile").display().to_string();
    let dump_path = repo_fixture.path().join("dump.json");
    std::fs::write(&dump_path, just_dump_json(&source_abs, None)).expect("write the just --dump artifact");

    let extraction = JustExtractor::new(dump_path).extract(&repo).expect("extract the token-absent dump");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");
    let result = resolve_symbol(&graph, &repo, "freshness-seed-recipe").expect("resolve the token-absent recipe");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "R-P0-2 r8 KILL RULE: a token-absent generated artifact must never stamp any Fresh variant; \
         got {freshness:?}"
    );
    assert!(
        matches!(freshness, Freshness::Unversioned { .. }),
        "R-P0-2 r8/RB-6: no generation token => Unversioned -- the honesty law as enforced code, \
         reachable by a real code path; got {freshness:?}"
    );
}

// ============================================================================
// (B) Positive controls: an UNMUTATED anchor at the same HEAD must stamp
// FreshAtHead for every surface (R-P0-2 r5: the seed fixtures commit their
// digest sources, so the committed-blob check confirms and the committed
// variant is the correct stamp). Without these, "never any Fresh variant" in
// groups (A)/(A2) would risk being a vacuous truth if the harness itself
// were miswired (e.g. resolve_symbol silently returning zero matches) --
// these prove the fixtures and pipeline genuinely reach the Fresh-eligible
// path.
// ============================================================================

#[test]
fn seed_unmutated_anchor_at_same_head_is_fresh_for_code() {
    let (_repo_fixture, repo, _extractor, extraction, _original) = seed_code_fixture("code-unmutated");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build graph");
    let result = resolve_symbol(&graph, &repo, "admit").expect("resolve unmutated");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].freshness,
        Freshness::FreshAtHead,
        "positive control (R-P0-2 r5): an unmutated, committed-at-HEAD anchor must stamp FreshAtHead"
    );
}

#[test]
fn seed_unmutated_anchor_at_same_head_is_fresh_for_just() {
    // R-P0-2 interpretation, ratified with this amendment: the dump artifact
    // itself is never committed, but a MATCHING generation token (r7) binds
    // it to the committed justfile blob at HEAD -- that binding IS the
    // committed authority, so token-matching Just stamps FreshAtHead, not
    // FreshInWorkTree. (Were it FreshInWorkTree, the entire Just surface
    // would be permanently never-all-clear at P0, neutering the map for
    // recipes; the token exists precisely to give the generated artifact a
    // committed-bound authority. Token-MISSING is Unversioned -- see
    // rb_r8_token_absent_just_dump_is_unversioned_never_any_fresh; token-
    // MISMATCH is quartet Q3.)
    let (_repo_fixture, repo, _extractor, extraction, _original, _dump_path, _source_abs) =
        seed_just_fixture("just-unmutated");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build graph");
    let result = resolve_symbol(&graph, &repo, "freshness-seed-recipe").expect("resolve unmutated");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].freshness,
        Freshness::FreshAtHead,
        "positive control (R-P0-2 r5 + r7): an unmutated recipe whose generation token binds the \
         committed justfile blob at HEAD must stamp FreshAtHead"
    );
}

#[test]
fn seed_unmutated_anchor_at_same_head_is_fresh_for_runbook() {
    let (_repo_fixture, repo, _extractor, extraction, _original) = seed_runbook_fixture("runbook-unmutated");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build graph");
    let result = resolve_symbol(&graph, &repo, "freshness-seed-sample").expect("resolve unmutated");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].freshness,
        Freshness::FreshAtHead,
        "positive control (R-P0-2 r5): an unmutated, committed-at-HEAD anchor must stamp FreshAtHead"
    );
}

#[test]
fn seed_unmutated_anchor_at_same_head_is_fresh_for_receipt() {
    let (_repo_fixture, repo, _extractor, extraction, _original, _receipt_file_path) =
        seed_receipt_fixture("receipt-unmutated");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build graph");
    let result = resolve_symbol(&graph, &repo, "gate-freshness-seed").expect("resolve unmutated");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].freshness,
        Freshness::FreshAtHead,
        "positive control (R-P0-2 r5): an unmutated, committed-at-HEAD anchor must stamp FreshAtHead"
    );
}

#[test]
fn seed_unmutated_anchor_at_same_head_is_fresh_for_census() {
    let (_repo_fixture, repo, _extractor, extraction, _original, _graph_json_path) =
        seed_census_fixture("census-unmutated");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build graph");
    let result = resolve_symbol(&graph, &repo, "freshness-seed-node").expect("resolve unmutated");
    assert_eq!(result.matches.len(), 1);
    assert_eq!(
        result.matches[0].freshness,
        Freshness::FreshAtHead,
        "positive control (R-P0-2 r5): an unmutated, committed-at-HEAD anchor must stamp FreshAtHead"
    );
}

// ============================================================================
// (C) Structural proofs: source_path vs. the real digest-source file,
// independent of resolve_symbol -- each assertion here documents the exact
// mismatch (or, for code/runbook, the exact match) as a standalone,
// non-dynamic fact about the extractor's own output.
// ============================================================================

#[test]
fn census_anchor_source_path_never_equals_the_graph_json_that_formed_its_digest() {
    let (_repo_fixture, _repo, _extractor, _extraction, original, _graph_json_path) =
        seed_census_fixture("census-structural");
    assert_ne!(
        original.source_path(), "docs/graph/graph.json",
        "the census anchor's source_path must differ from graph.json (the actual digest source) -- \
         this mismatch is the SHO keystone defect"
    );
}

#[test]
fn just_anchor_source_path_never_equals_the_dump_artifact_that_formed_its_digest() {
    let (_repo_fixture, _repo, _extractor, _extraction, original, _dump_path, _source_abs) =
        seed_just_fixture("just-structural");
    assert_ne!(
        original.source_path(), "dump.json",
        "the recipe anchor's source_path must differ from the dump artifact's own path (the actual \
         digest source)"
    );
}

#[test]
fn receipt_anchor_source_path_is_the_gate_directory_never_the_receipt_file_path() {
    let (repo_fixture, _repo, _extractor, _extraction, original, receipt_file_path) =
        seed_receipt_fixture("receipt-structural");
    let receipt_rel = receipt_file_path
        .strip_prefix(repo_fixture.path())
        .expect("the receipt file path is repo-relative")
        .display()
        .to_string();
    assert_eq!(original.source_path(), RECEIPT_GATE_DIR);
    assert_ne!(
        original.source_path(), receipt_rel,
        "a receipt child file path can never equal its own gate directory -- the SHO keystone \
         mismatch: a git diff entry always names a FILE, never a directory"
    );
    assert!(
        receipt_rel.starts_with(original.source_path()),
        "the receipt file must still live inside the directory source_path names"
    );
}

#[test]
fn code_anchor_source_path_equals_the_exact_file_that_formed_its_digest() {
    let (_repo_fixture, _repo, _extractor, _extraction, original) = seed_code_fixture("code-structural");
    assert_eq!(
        original.source_path(), "src/lib.rs",
        "Code is a control case: source_path IS the exact file whose bytes formed content_digest"
    );
}

#[test]
fn runbook_anchor_source_path_equals_the_exact_file_that_formed_its_digest() {
    let (_repo_fixture, _repo, _extractor, _extraction, original) = seed_runbook_fixture("runbook-structural");
    assert_eq!(
        original.source_path(), "docs/runbooks/freshness-seed-sample.md",
        "Runbook is the other control case: source_path IS the exact file whose bytes formed \
         content_digest"
    );
}

// ============================================================================
// (D) Fixture wiring sanity: every seed builder produces exactly the one
// anchor its own mutation test depends on -- never zero (a silently
// miswired fixture) and never more than one (an ambiguous match the
// mutation tests did not account for).
// ============================================================================

#[test]
fn code_seed_fixture_produces_exactly_one_anchor() {
    let (_repo_fixture, _repo, _extractor, extraction, _original) = seed_code_fixture("code-wiring");
    assert_eq!(extraction.anchors().len(), 1);
}

#[test]
fn just_seed_fixture_produces_exactly_one_anchor() {
    let (_repo_fixture, _repo, _extractor, extraction, _original, _dump_path, _source_abs) =
        seed_just_fixture("just-wiring");
    assert_eq!(extraction.anchors().len(), 1);
}

#[test]
fn runbook_seed_fixture_produces_exactly_one_anchor() {
    let (_repo_fixture, _repo, _extractor, extraction, _original) = seed_runbook_fixture("runbook-wiring");
    assert_eq!(extraction.anchors().len(), 1);
}

#[test]
fn receipt_seed_fixture_produces_exactly_one_anchor() {
    let (_repo_fixture, _repo, _extractor, extraction, _original, _receipt_file_path) =
        seed_receipt_fixture("receipt-wiring");
    assert_eq!(extraction.anchors().len(), 1);
}

#[test]
fn census_seed_fixture_produces_exactly_one_anchor() {
    let (_repo_fixture, _repo, _extractor, extraction, _original, _graph_json_path) =
        seed_census_fixture("census-wiring");
    assert_eq!(extraction.anchors().len(), 1);
}

// ============================================================================
// (E) Contrastive control: the SAME receipt mutation, but COMMITTED (HEAD
// moves). This isolates exactly WHERE the defect lives: once HEAD moves
// past `anchor.as_of()`, `stamp_freshness`'s branch 2 fires unconditionally
// (before it would ever reach the source_path diff match), so this
// correctly stamps StaleButAudited even though source_path STILL never
// matches the receipt file's own path. The keystone defect is specific to
// the SAME-HEAD, uncommitted path group (A) exercises.
// ============================================================================

#[test]
fn seed_committed_receipt_mutation_moves_head_and_is_correctly_stale_but_audited() {
    let (repo_fixture, repo, _extractor, extraction, _original, receipt_file_path) =
        seed_receipt_fixture("receipt-committed-mutation");
    let graph = FederatedGraph::build(vec![extraction], repo.head().clone()).expect("build a one-extraction graph");

    std::fs::write(&receipt_file_path, receipt_json("freshness-seed-1", &"c".repeat(64)))
        .expect("mutate the receipt document");
    repo_fixture.commit("mutate: reseal gate-freshness-seed out of band");

    let repo_after = RepoAt::discover(repo_fixture.path()).expect("re-discover after committed mutation");
    assert_ne!(repo_after.head(), repo.head(), "the commit must have moved HEAD");

    let result = resolve_symbol(&graph, &repo_after, "gate-freshness-seed").expect("resolve after committed mutation");
    assert_eq!(result.matches.len(), 1);
    let freshness = &result.matches[0].freshness;
    assert!(
        !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
        "even the defective source_path mapping cannot return any Fresh variant once HEAD has \
         moved; got {freshness:?}"
    );
    assert!(
        matches!(freshness, Freshness::StaleButAudited { .. }),
        "HEAD-moved correctly stamps StaleButAudited via branch 2 alone, independent of the \
         source_path/digest-source mismatch group (A)'s RED tests expose; got {freshness:?}"
    );
}

// ============================================================================
// (F) ScratchRepo harness self-tests: prove the fixture mechanism itself is
// sound and hermetic before trusting any test above that depends on it.
// ============================================================================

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
    assert!(!path.exists(), "ScratchRepo::drop must best-effort remove its own directory, {} still exists", path.display());
}

#[test]
fn scratch_repo_write_file_creates_missing_parent_directories() {
    let repo = ScratchRepo::new("mkdir-p");
    repo.init();
    repo.write_file("a/b/c/leaf.txt", "content\n");
    assert!(repo.path().join("a/b/c/leaf.txt").is_file());
}

#[test]
fn scratch_repo_never_touches_the_real_workspace_working_tree() {
    let before = real_repo_status_porcelain();
    let repo = ScratchRepo::new("isolation");
    repo.init();
    repo.write_file(
        "docs/runbooks/freshness-seed-sample.md",
        "this must never land in the real repo\n",
    );
    repo.commit("attempted collision with a real repo-relative path");
    let after = real_repo_status_porcelain();
    assert_eq!(
        before, after,
        "a full ScratchRepo lifecycle must never change the real workspace's git status"
    );
}
