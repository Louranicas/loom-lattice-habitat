# DESIGN_ULTRAMAP_P0 — Binding P0 Module Contracts · `ll-ultramap` · ULTRAMAP-20260711

> **Status:** binding interface authority for the ULTRAMAP **P0 (Versioned-only)**
> spike. Once this doc exists, it is the contract the tester holds every builder
> to. Scope = **P0 only**: Versioned surfaces 1–5, `SurfaceExtractor` trait only.
> `LiveSurfaceExtractor` is *declared, never implemented* here. `emit`/`cache`/
> `cadence`/`ml/*`/`timetravel`/`negspace`/`receipt_out`/`extract/{memory,loom,
> obsidian}` are **out of P0** and are NOT declared in `lib.rs` at this phase —
> they land at their own phases (P1/P-Live/P2/P3/P5).
>
> Authorities folded in (do not re-open): framework
> `CODEBASE_DEPLOYMENT_FRAMEWORK_ULTRAMAP_20260711.md` (v2.1) §5–§8;
> `ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` (r2, SEALED);
> `ULTRAMAP_KILL_TEST_PROTOCOL_20260711.md` (pre-registered oracle).
>
> Back to: [[CODEBASE_DEPLOYMENT_FRAMEWORK_ULTRAMAP_20260711]] · [[DESIGN_P0]] ·
> [[CLAUDE.md]]

---

## §0 · Campaign laws every fiber inherits (non-negotiable)

- **HEAD pinned `40ebb97`.** No `git add/commit/push/stash`. Read-only git only.
- **NEVER read or write** any `factory.authorize.*` key. No verb, no test, no
  fixture touches it.
- **Derive-never-store (L1 / D-STORE):** `Anchor` has **NO `value` field** and no
  field that stores surface *content*. A content *fingerprint* (`content_digest:
  [u8; 32]`, a blake3 hash) is permitted — it is re-derivable ordering evidence,
  never the content. A structural test asserts the absence of a value field and
  that no `Anchor` round-trips back into source text.
- **Extractors are READ-ONLY:** a write capability is a compile-time impossibility
  (`RepoAt` exposes only `&self` read methods; no extractor holds a writable
  handle). A `compile_fail` doctest proves it.
- **Versioned/Live split:** P0 implements `Versioned` only. A `Live` resolution
  path returns `UltramapError::NotYetImplemented`. No-token → `Unversioned`, never
  `Fresh` (Unversioned/`SurfaceUnavailable` are *declared but never produced* at
  P0 — P-Live only).
- **U-17 derived tombstones:** churn(green) vs break(red) is a **pure function of
  the git diff** — `audit::classify_dangling_via_diff(dangling, diff)`. No
  heuristics, no hand-authored map content.
- **Graph surface (`extract/census.rs`):** every census edge is `Confidence::
  Inferred` and **attestation-FORBIDDEN by type** — census produces ZERO
  `Edge`s (the attestation-bearing type) and only `CensusEdge`s (a distinct type
  with no way to express an attestation relation). U-09: Inferred edges are never
  consulted by attestation logic.
- **Length-prefixed blake3 (R2-2):** every hash over a concatenation frames each
  field as `(len:u64 LE) ‖ bytes`. `AnchorId = blake3_len_framed([surface_wire,
  module_path, normalized_name, kind_wire])`. A test proves `("ab","c") ≠
  ("a","bc")`.
- **fdio:** fd-relative `openat`/`O_NOFOLLOW` via `rustix`; never path-based
  check-then-use. `ll-memory` is FROZEN — `fdio.rs` is a **net-new pattern-copy**
  of `ll-memory/src/fdio.rs`'s read side, never a re-export (the source is
  `pub(crate)`; cross-crate re-export is impossible anyway).
- **Rust standards:** `#![forbid(unsafe_code)]`; no `unwrap`/`expect`/`panic` in
  lib (tests may); `thiserror` errors; doc comment on every public item; **≥50
  meaningful tests per module** (no test-fitting); `clippy -D warnings` +
  pedantic clean; **no dead code** (P0 includes only primitives it uses).
- **Single-writer:** touch ONLY your fiber's files (see §14 ownership map).

---

## §1 · Module map (the DAG — acyclic, leaf consumer)

```
crates/ll-ultramap/
├── Cargo.toml            (F0)  member; deps §13
├── src/
│   ├── lib.rs            (F0)  #![forbid(unsafe_code)]; frozen mod tree + pub use
│   ├── error.rs          (F0)  UltramapError (thiserror)                    ≥50t
│   ├── anchor.rs         (F1)  Anchor · AnchorId · Locator · Surface ·
│   │                            Confidence · AnchorKind · blake3_len_framed  ≥50t
│   ├── edge.rs           (F2)  Edge · Relation (+total reverse) · CensusEdge ·
│   │                            Provenance                                   ≥50t
│   ├── repo.rs           (F3)  RepoAt · CommitId · DiffEntry (read-only git) ≥50t
│   ├── fdio.rs           (F4)  net-new read-side fd-relative I/O            ≥50t
│   ├── graph.rs          (F5)  FederatedGraph build/merge/query; D(n) hook   ≥50t
│   ├── audit.rs          (F6)  typed-multigraph bidi+dangling+tombstones     ≥50t
│   ├── resolve.rs        (F7)  Versioned resolve + Freshness; Live=NYI       ≥50t
│   └── extract/
│       ├── mod.rs        (F8)  SurfaceExtractor + LiveSurfaceExtractor +
│       │                        Extraction; write-impossibility law          ≥50t
│       ├── code.rs       (F9)  syn2 + cargo_metadata (EXACT structural)      ≥50t
│       ├── just.rs       (F10) ll_just classifier → Just anchors+class       ≥50t
│       ├── runbook.rs    (F11) ll_runbook FSM + md-runbook coarse anchors    ≥50t
│       ├── receipt.rs    (F12) ll_core::ReceiptChain heads → Attests         ≥50t
│       └── census.rs     (F13) docs/graph/graph.json → Inferred CensusEdges  ≥50t
└── tests/
    └── kill_test.rs      (FK)  U-16 executable oracle (authored FIRST, red)  n/a

crates/ll-cli/            (F-CLI, sole writer of every ll-cli file it touches)
├── Cargo.toml            +  ll-ultramap = { path = "../ll-ultramap" }
└── src/
    ├── cmd/mod.rs        +  pub mod ultramap;  + one reachability line
    ├── cmd/ultramap.rs   NET-NEW: `ll-cli ultramap resolve --symbol X --json`
    └── bin/lattice.rs    +  TopCommand::Ultramap variant + match arm

gates/                    (F0)
├── members.txt           +  ll-ultramap  (sorted → last line)
└── member-manifest.toml  +  [[member]] row + count bump (§13)
Cargo.toml (workspace)    (F0)  +  "crates/ll-ultramap",
```

**Dependency edges (one-way; no crate depends back on `ll-ultramap`):**
`error → {anchor, fdio, repo}` · `anchor → edge` · `{anchor,edge} → extract/mod`
· `{extract/mod, anchor, edge, repo, fdio, ll-just, ll-runbook, ll-core} →
extract/*` · `{anchor, edge} → graph` · `{graph, edge, anchor, repo} → audit` ·
`{graph, audit, extract, repo} → resolve` · `resolve → {cmd/ultramap, kill_test}`.
External one-way deps: `ll-core` (receipt chain), `ll-just` (classifier),
`ll-runbook` (FSM). **No `ll-memory` dependency** (fdio is copied, not imported;
the frozen crate is never touched).

**DAG depth = 7 levels** (longest path `error → anchor → edge → graph → audit →
resolve → cli/kill_test`), acyclic, zero cycles.

---

## §2 · `lib.rs` (F0) — crate root, frozen module tree

**Responsibility.** Declare the P0 module tree ONCE and re-export the public
surface. This is the single collision point; F0 authors it complete so no module
fiber ever edits it (the LL-GENESIS "frozen leaf list" discipline).

**Exact content (the frozen skeleton):**
```rust
//! `ll-ultramap` — the derived federation lens over the habitat's Versioned
//! coordination surfaces (P0: code · just · runbook · receipt · graph-census).
//! Stores no truth it cannot re-derive: an [`anchor::Anchor`] is a coordinate +
//! derivation rule, never a copy of surface content. Read-only, leaf consumer,
//! emitter-to-be. See `DESIGN_ULTRAMAP_P0.md` for the binding contracts.
#![forbid(unsafe_code)]

pub mod anchor;
pub mod audit;
pub mod edge;
pub mod error;
pub mod extract;
pub mod fdio;      // pub so doctests reach it; every fn is pub(crate)
pub mod graph;
pub mod repo;
pub mod resolve;

pub use anchor::{Anchor, AnchorId, AnchorKind, Confidence, Locator, Surface};
pub use audit::{AuditReport, BidiBreak, ReciprocityReport, TombstoneClass, TombstoneFinding};
pub use edge::{CensusEdge, Edge, Provenance, Relation};
pub use error::UltramapError;
pub use extract::{Extraction, LiveSurfaceExtractor, SurfaceExtractor};
pub use graph::FederatedGraph;
pub use repo::{CommitId, DiffEntry, DiffStatus, RepoAt};
pub use resolve::{resolve_symbol, Freshness, Resolution, ResolveResult};
```
> `fdio` is declared `pub mod` only so the crate's own `compile_fail`/guard
> doctests can name it; **every item inside is `pub(crate)`**, so nothing leaks.

**Error law.** None (declarations only).
**Acceptance.** `cargo check -p ll-ultramap` compiles the tree once every module
lands; `lib_tests` proves each re-export is reachable without module
qualification (mirror `ll_runbook::lib_tests`).

---

## §3 · `error.rs` (F0) — the one crate error

**Responsibility.** The single `thiserror` error every fallible public fn returns.
Narrow, typed, no `Box<dyn Error>`.

```rust
use thiserror::Error;

/// The one error type every fallible `ll-ultramap` operation returns.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UltramapError {
    /// A read (source file, dump, receipt, census) failed for a non-"missing"
    /// reason (permission denied, a plain file blocking a dir, ...).
    #[error("i/o error at '{path}': {reason}")]
    Io { path: String, reason: String },
    /// A symlink was found where a plain file/directory was required — refused,
    /// never followed (fd-relative `O_NOFOLLOW` guarantee).
    #[error("refusing to read '{path}': a symlink was found where a plain file/directory was required")]
    UnsafeTarget { path: String },
    /// A surface's source could not be parsed into its typed form.
    #[error("failed to parse {surface} at '{path}': {reason}")]
    Parse { surface: String, path: String, reason: String },
    /// A read-only git plumbing call (rev-parse / diff / cat-file) failed.
    #[error("git {op} failed: {reason}")]
    Git { op: String, reason: String },
    /// Two extractions produced the same [`crate::AnchorId`] with a conflicting
    /// derivation at the same commit (a genuine determinism defect).
    #[error("anchor id {id} appears twice with conflicting derivations at the same commit")]
    AnchorConflict { id: String },
    /// A census/Inferred edge attempted an attestation relation (U-09).
    #[error("an inferred edge may never bear an attestation relation ('{relation}') — U-09")]
    InferredAttestation { relation: String },
    /// A `Self`-provenance edge attempted an attestation relation (D-SELF/NA-4:
    /// the map may never testify to its own freshness).
    #[error("the map may never attest to itself (self-attestation forbidden — D-SELF/NA-4)")]
    SelfAttestation,
    /// A `Live` surface resolution was attempted at P0 (Versioned-only).
    #[error("live surface '{surface}' is not implemented at P0 (Versioned-only spike); lands at P-Live")]
    NotYetImplemented { surface: String },
    /// Serializing a resolve/audit result to JSON failed (should not happen).
    #[error("serialization failed: {reason}")]
    Serialize { reason: String },
}
```
`fdio::FdIoError` maps into `Io`/`UnsafeTarget` at each extractor boundary via a
small `match` (never a blanket `From`), exactly as `ll_memory::graph` maps its
own `FdIoError` — so `fdio` stays a pure mechanism.

**Acceptance.** Every variant's `Display` is asserted; `is_*` helper predicates
(`is_missing`-style if any) tested; no variant carries a non-`Clone` payload.

---

## §4 · `anchor.rs` (F1) — the stable coordinate (NO stored value)

**Responsibility.** The `Anchor` coordinate, its content-addressed `AnchorId`
(length-framed blake3), the `Surface` type-level Versioned/Live split, the
`Confidence` grade, and `AnchorKind` (with the R8 impl-type discriminant). Owns
`blake3_len_framed`.

```rust
/// A surface a coordinate lives on. **Type-level** Versioned/Live split
/// (D-TAXONOMY): a `Versioned` freshness authority is a git commit; a `Live`
/// one is a generation token (P-Live). P0 only ever constructs `Versioned`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Surface {
    Versioned(VersionedSurface),
    Live(LiveSurface),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum VersionedSurface { Code, Just, Runbook, Receipt, Graph }
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum LiveSurface { Memory(MemorySubstrate), Loom }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum MemorySubstrate { Hms, InjectionDb, MemPalace, ObsidianVault }

impl Surface {
    /// Stable wire bytes used in [`AnchorId`] framing and JSON. Never changes
    /// (changing it re-keys every anchor).
    #[must_use] pub fn wire(&self) -> &'static str; // "versioned:code", "live:memory:hms", ...
}

/// Structural fact vs inferred. `Inferred` = census call-graph; **forbidden from
/// attestation logic** (U-09). Carried on [`Anchor`]; edge-confidence is enforced
/// *structurally* by the [`crate::edge::Edge`] (Exact) / [`crate::edge::CensusEdge`]
/// (Inferred) type split, not by a mutable field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Confidence { Exact, Inferred }

/// The kind of node a coordinate names. The R8 overload discriminant lives here:
/// two `fn new` on different `impl` types get distinct kinds → distinct
/// [`AnchorId`]s.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum AnchorKind {
    Fn,
    Method { self_ty: String, trait_: Option<String> }, // R8: impl-type discriminant
    Struct, Enum, Trait, Mod,
    ImplBlock { self_ty: String, trait_: Option<String> },
    Recipe { class: RecipeClass },       // ll_just safety class, a structural fact
    RunbookToml,                          // a validated TOML FSM runbook
    RunbookDoc,                           // a coarse markdown-runbook anchor
    ReceiptChainHead { gate: String },    // a gates/receipts/<gate>/ chain head
    CensusNode,                           // Versioned(Graph); always Confidence::Inferred
}
/// Mirror of `ll_just::Class` as a structural attribute (never re-derives it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum RecipeClass { Observe, Quality, Ops, Mutating, Armed, Unknown }

/// Where a coordinate lives: the tuple that hashes into its [`AnchorId`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Locator {
    pub surface: Surface,
    pub module_path: String,     // e.g. "crates/ll-memory/src/store.rs" or "ll_memory::store"
    pub normalized_name: String, // e.g. "admit"
    pub kind: AnchorKind,
}
impl Locator {
    #[must_use] pub fn anchor_id(&self) -> AnchorId; // length-framed blake3
}

/// A content-addressed anchor id: 32 blake3 bytes. `Display`/serde = lowercase hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnchorId([u8; 32]);
impl AnchorId {
    #[must_use] pub fn as_bytes(&self) -> &[u8; 32];
    #[must_use] pub fn to_hex(&self) -> String;
}
// serde::Serialize/Deserialize as a hex string; Display = to_hex().

/// A stable coordinate + derivation rule. **NO `value` field** (D-STORE). The
/// only cached datum is `content_digest`, a *fingerprint* (re-derivable ordering
/// evidence, the Versioned analog of a Live generation token) used solely to
/// detect drift — never the region's content.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Anchor {
    pub id: AnchorId,
    pub locator: Locator,
    pub confidence: Confidence,
    pub source_path: String,        // repo-relative file the region derives from
    pub source_span: Option<Span>,  // line span (display/re-derive hint), never content
    pub content_digest: [u8; 32],   // blake3 fingerprint of the normalized region
    pub as_of: crate::repo::CommitId,
    pub provenance: crate::edge::Provenance,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Span { pub start_line: u32, pub end_line: u32 }

/// Length-prefixed blake3 (R2-2): each field framed as `(len:u64 LE) ‖ bytes`
/// before the single finalize, so no concatenation can collide.
#[must_use]
pub(crate) fn blake3_len_framed(parts: &[&[u8]]) -> [u8; 32];
```

**Error law.** Pure constructors; no fallible path except deserialization of a
malformed hex `AnchorId` (`serde` error, not `UltramapError`).

**Acceptance / test themes (≥50):** framing anti-collision (`("ab","c") ≠
("a","bc")`, and the full 4-tuple field-boundary shifts); `AnchorId`
determinism (same `Locator` → same id across runs); hex round-trip; R8 — two
`Method{self_ty:"A"}` vs `{self_ty:"B"}` with equal name/kind → distinct ids;
`Surface::wire` stability (a golden table pinning every variant's wire string —
a change reddens the test); **NO-value structural test** (`serde_json::to_value`
of a sample `Anchor` has no key in `{value, content, body, source_text, text}`);
a `compile_fail` doctest that `anchor.value` does not exist; `Ord`/`Hash`
totality for `BTreeMap`/dedupe; `content_digest` is a hash, never equals the
input bytes.

---

## §5 · `edge.rs` (F2) — typed bidirectional relations + the total reverse table

**Responsibility.** The attestation-bearing `Edge` (always `Confidence::Exact`,
by type), the fixed `Relation` taxonomy with a **total** reverse involution, the
distinct `CensusEdge` (Inferred, attestation-impossible), and `Provenance`
(incl. `SelfMap`).

```rust
/// The fixed relation taxonomy: ten forward relations, each with a materialized
/// reverse. `reverse` is a **total involution**: `r.reverse().reverse() == r`
/// for every variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Relation {
    // forward
    Documents, Implements, Tests, Verifies, Deploys,
    Governs, Receipts, Probes, FollowsSession, Attests,
    // reverse (materialized on the paired edge)
    DocumentedBy, ImplementedBy, TestedBy, VerifiedBy, DeployedBy,
    GovernedBy, ReceiptedBy, ProbedBy, PrecedesSession, AttestedBy,
}
impl Relation {
    /// The materialized reverse (total; involutive).
    #[must_use] pub fn reverse(self) -> Relation;
    /// True for relations that assert a coordinate is verified/covered/sealed:
    /// `Tests·TestedBy·Verifies·VerifiedBy·Attests·AttestedBy·Receipts·ReceiptedBy`.
    /// Attestation logic (resolve's safety slice / "what verifies this") consults
    /// ONLY these on `Confidence::Exact` edges (U-09).
    #[must_use] pub fn is_attestation(self) -> bool;
    #[must_use] pub fn wire(self) -> &'static str;
}

/// Which extractor/surface produced an edge. `SelfMap` = the map's own edges to
/// the habitat (D-SELF): excluded from `D(n)` and forbidden from attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Provenance { CodeStructural, JustClassify, RunbookFsm, ReceiptChain, GraphCensus, SelfMap }

/// An **Exact**, attestation-capable, bidirectional relation. Confidence is not a
/// field: an `Edge` is Exact *by type* (census can never construct one).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Edge {
    pub from: crate::AnchorId,
    pub to: crate::AnchorId,
    pub rel: Relation,
    pub reverse: Relation,   // == rel.reverse(), audited
    pub provenance: Provenance,
}
impl Edge {
    /// The only constructor. Sets `reverse = rel.reverse()` and enforces:
    /// (a) a `SelfMap`-provenance edge may not use an attestation relation
    /// (`UltramapError::SelfAttestation`, D-SELF/NA-4). Non-self, Exact
    /// attestation edges are allowed (that is receipt.rs's whole job).
    pub fn new(from: AnchorId, to: AnchorId, rel: Relation, provenance: Provenance)
        -> Result<Edge, crate::UltramapError>;
    /// The materialized reverse edge (from/to swapped, rel↔reverse, same provenance).
    #[must_use] pub fn materialized_reverse(&self) -> Edge;
    /// Counts toward `D(n)` iff provenance is not `SelfMap` (NA-4).
    #[must_use] pub fn counts_toward_dn(&self) -> bool;
}

/// An **Inferred**, attestation-IMPOSSIBLE census edge. There is no field and no
/// method by which it can express a [`Relation`] — it carries the raw census
/// relation string only. This is the type-level enforcement of
/// "Graph surface: all edges Inferred + attestation-FORBIDDEN".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CensusEdge {
    pub from: crate::AnchorId,
    pub to: crate::AnchorId,
    pub raw_relation: String, // e.g. "calls" — never a `Relation`
    pub weight: f64,
}
impl CensusEdge {
    /// Confidence is fixed `Inferred`; there is deliberately no way to attest.
    #[must_use] pub fn new(from: AnchorId, to: AnchorId, raw_relation: String, weight: f64) -> CensusEdge;
    #[must_use] pub const fn confidence(&self) -> crate::Confidence; // always Confidence::Inferred
}
```

**Error law.** `Edge::new` → `UltramapError::SelfAttestation` for a `SelfMap`
attestation edge; infallible otherwise. `CensusEdge::new` is infallible (it
*cannot* attest, so there is nothing to reject).

**Acceptance / test themes (≥50):** reverse involution over ALL 20 variants
(`reverse(reverse(x)) == x`, and forward↔reverse pairing is a bijection);
`is_attestation` truth table (exactly the 8 verify/test/attest/receipt variants);
`materialized_reverse` swaps endpoints and rel/reverse; `Edge::new` rejects a
`SelfMap` `Attests`, accepts a non-self `Attests`; `counts_toward_dn` false only
for `SelfMap`; `CensusEdge::confidence()` is always `Inferred`; a `compile_fail`
doctest that `CensusEdge` has no `rel: Relation` field and cannot be turned into
an attestation.

---

## §6 · `repo.rs` (F3) — RepoAt + read-only git (isolates the impure part)

**Responsibility.** A read-only handle to the repo at a commit, and the *only*
place that shells `git` (read-only: `rev-parse`, `diff --name-status`,
`cat-file`). Every method is `&self` and returns owned data — no write path
exists (extractor write-impossibility). The git diff it returns is **data**; the
churn/break *classification* is a pure function in `audit.rs` fed that data.

```rust
/// A git commit oid (40-hex or a resolved short form), validated on construction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct CommitId(String);
impl CommitId {
    pub fn parse(s: &str) -> Result<CommitId, crate::UltramapError>;
    #[must_use] pub fn as_str(&self) -> &str;
}

/// One entry of `git diff --name-status`. Pure data (no interpretation here).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiffEntry { pub status: DiffStatus, pub path: String }
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DiffStatus { Added, Modified, Deleted, Renamed { from: String } }

/// Read-only repository handle pinned at a resolved HEAD.
#[derive(Debug, Clone)]
pub struct RepoAt { /* root: PathBuf, head: CommitId (both private) */ }
impl RepoAt {
    /// Discover the repo rooted at `root`, resolving `HEAD` via `git rev-parse`.
    pub fn discover(root: &std::path::Path) -> Result<RepoAt, crate::UltramapError>;
    #[must_use] pub fn root(&self) -> &std::path::Path;
    #[must_use] pub fn head(&self) -> &CommitId;
    /// `git diff --name-status <from> <to>` (`to = None` ⇒ working tree). Pure
    /// data for `audit::classify_dangling_via_diff`.
    pub fn diff_name_status(&self, from: &CommitId, to: Option<&CommitId>)
        -> Result<Vec<DiffEntry>, crate::UltramapError>;
    /// Whether `rel_path` currently exists in the working tree (freshness/tombstone).
    pub fn path_exists(&self, rel_path: &str) -> Result<bool, crate::UltramapError>;
    // NOTE: no write/checkout/commit method exists — read-only by construction.
}
```

**Error law.** Every git failure → `UltramapError::Git{op,reason}` (never a
panic on a non-zero exit; capture stderr). A missing path is `Ok(false)`, not an
error (missing ≠ error). Never runs a mutating git subcommand.

**Acceptance / test themes (≥50):** `CommitId::parse` accepts 40-hex + resolved
short, rejects junk; `discover` over a temp fixture repo (built with plumbing in
the test, `std::env::temp_dir` scratch dirs à la `ll_memory::fdio` tests — no
`tempfile` dep); `diff_name_status` parses each status letter incl. `R### old
new`; working-tree diff (`to=None`); `path_exists` true/false/after-delete; a
`compile_fail` doctest that no write method (`repo.checkout`/`repo.write`) exists;
`Git` error carries the real stderr; determinism (two `discover`s of the same
HEAD equal).

---

## §7 · `fdio.rs` (F4) — net-new read-side fd-relative I/O

**Responsibility.** A faithful **net-new pattern-copy of the READ side** of
`ll-memory/src/fdio.rs` (never a re-export; `ll-memory` untouched): pin a
directory fd once, then `openat(O_NOFOLLOW)` every read — never a path-based
check-then-use (the P6/P7 TOCTOU scar). **P0 copies only the primitives the
extractors use** (no dead code; the write side lands at P1 with `emit.rs`).

```rust
use std::ffi::{OsStr, OsString};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

/// Mechanism-only error (mirrors `ll_memory::fdio::FdIoError`); each extractor
/// maps it into `UltramapError::{Io, UnsafeTarget}` via a small match.
#[derive(Debug)]
pub(crate) enum FdIoError {
    UnsafeTarget { path: String },
    Io { path: String, reason: String, kind: std::io::ErrorKind },
}
impl FdIoError { pub(crate) fn is_not_found(&self) -> bool; }

pub(crate) fn open_dir_chain(dir: &Path, create_missing: bool) -> Result<OwnedFd, FdIoError>;
pub(crate) fn read_file_no_follow(dir_fd: &OwnedFd, filename: &OsStr, display: &Path)
    -> Result<Option<Vec<u8>>, FdIoError>;   // Ok(None) = benign missing leaf
pub(crate) fn read_dir_names(dir_fd: &OwnedFd, display: &Path) -> Result<Vec<OsString>, FdIoError>;
pub(crate) fn parent_dir_or_cwd(path: &Path) -> PathBuf;
```
> `create_missing` is retained on `open_dir_chain` (its parameter shape matches
> the source) but P0 callers always pass `false` (read-only). The write-side
> (`write_file_exclusive`/`create_temp_exclusive`, `O_EXCL`/`create_new` +
> `renameat`) is the **same-pattern extension deferred to P1** — omitted at P0 to
> keep zero dead code. This omission is recorded so the P1 fiber re-copies it
> verbatim rather than re-inventing a weaker design.

**Error law.** `UnsafeTarget` for any symlinked component/leaf (refused, never
followed); `Io{kind}` preserves `ErrorKind` so `is_not_found()` distinguishes
"genuinely absent" (benign) from "exists-but-unreadable" (real error) — the P7
r3 finding. Missing leaf → `Ok(None)`.

**Acceptance / test themes (≥50):** port the source's suite — `open_dir_chain`
non-creating succeeds on existing / fails on missing; **refuses a symlinked leaf
dir**; **refuses a symlinked ancestor** (and never traverses through it);
`read_file_no_follow` round-trip, missing→`None`, **refuses a symlinked leaf**;
`read_dir_names` lists plain files, skips `.`/`..`; the **marquee swap-after-pin
test** (pin the fd, THEN swap the leaf/ancestor for a symlink → still refuses /
still lists the original inode); `is_not_found` true only for ENOENT.

---

## §8 · `extract/mod.rs` (F8) — the extractor contract + write-impossibility

**Responsibility.** The `SurfaceExtractor` (Versioned) trait, the declared-only
`LiveSurfaceExtractor` trait, and the shared `Extraction` output. Encodes the
read-only law.

```rust
/// A Versioned surface extractor. **Read-only, deterministic-at-commit**: given
/// the same `RepoAt` HEAD, `extract` returns a byte-identical [`Extraction`]
/// (anchors + edges sorted by id). There is deliberately no method that mutates
/// the repo — the trait cannot express a write.
pub trait SurfaceExtractor {
    fn surface(&self) -> crate::Surface;
    /// Derive this surface's anchors/edges at `repo`'s HEAD. Fails to
    /// `UltramapError` on an I/O/parse error; a *missing* surface yields an
    /// empty [`Extraction`], never a fabricated value.
    fn extract(&self, repo: &crate::RepoAt) -> Result<Extraction, crate::UltramapError>;
}

/// A Live surface extractor — **DECLARED ONLY at P0** (P-Live). No P0 impl; a
/// P0 caller reaching a Live path receives `UltramapError::NotYetImplemented`.
/// Its `extract_live` returns a `(Extraction, GenerationToken)`: non-deterministic
/// by design, no-token → the resolver stamps `Unversioned`, never `Fresh`.
pub trait LiveSurfaceExtractor {
    fn surface(&self) -> crate::Surface;
    fn extract_live(&self, repo: &crate::RepoAt)
        -> Result<(Extraction, GenerationToken), crate::UltramapError>;
}
/// Opaque ordering evidence for a Live surface (P-Live). Declared so the trait
/// type-checks; never produced at P0.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationToken(pub String);

/// One extractor's output. `edges` are the Exact, attestation-bearing kind;
/// `inferred` are census `CensusEdge`s (only `census.rs` fills it — non-census
/// extractors leave it empty *by type*, they never construct a `CensusEdge`).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct Extraction {
    pub anchors: Vec<crate::Anchor>,
    pub edges: Vec<crate::Edge>,
    pub inferred: Vec<crate::CensusEdge>,
    pub as_of: crate::CommitId,
}
impl Extraction {
    /// Sort anchors + edges + inferred into the canonical (id-lexicographic)
    /// order so two derives at one commit are byte-identical.
    pub fn canonicalize(&mut self);
}
```

**Write-impossibility law (GATE assertion 6).** `RepoAt` has no write method;
`SurfaceExtractor::extract` takes `&RepoAt` (shared) and returns owned data. A
`compile_fail` doctest in this module proves a builder cannot mutate through the
extractor seam:
```rust
/// ```compile_fail
/// use ll_ultramap::{RepoAt, extract::SurfaceExtractor};
/// fn bad(x: &dyn SurfaceExtractor, r: &RepoAt) { r.write_file("a", b"b"); }
/// ```
```

**Acceptance / test themes (≥50):** `Extraction::default`/`canonicalize`
determinism (shuffled input → identical canonical output); `canonicalize` is
idempotent; non-census extractions always have `inferred.is_empty()`; the
`compile_fail` write-impossibility doctest; a mock `SurfaceExtractor` over a temp
repo proves the trait object is usable; `GenerationToken` serde round-trip
(declared-only, but typed).

---

## §9 · `extract/code.rs` (F9) — syn 2 + cargo_metadata (EXACT structural)

**Responsibility.** Parse the workspace's Rust with `syn` 2 (`full`,`visit`,
`extra-traits`) over the file set from `cargo_metadata`, emitting **EXACT**
anchors for `fn / struct / enum / trait / impl / mod` — the R8 impl-type
discriminant in `AnchorKind` (overloaded `new` on distinct `impl` types differ).
**NO call-graph and NO `use` edges (R6).** The only structural edge emitted is
`Implements` (an `impl Trait for Type` block → the trait it implements) — a pure
structural fact, not a call graph.

```rust
pub struct CodeExtractor { /* workspace_root: PathBuf */ }
impl CodeExtractor { #[must_use] pub fn new() -> Self; }
impl SurfaceExtractor for CodeExtractor { /* surface = Versioned(Code) */ }
```

**Contract.** anchors: one per item, `Surface::Versioned(Code)`,
`Confidence::Exact`, `module_path` = repo-relative file (methods carry
`self_ty`/`trait_` in `AnchorKind::Method` for R8), `content_digest` = blake3 of
the item's normalized token span, `source_span` set. edges: `Implements` only
(`from` = impl-block anchor, `to` = trait anchor when the trait is resolvable
in-workspace; unresolved trait ⇒ no edge, honest). Reads `.rs` via `fdio`
(`O_NOFOLLOW`). Deterministic: sort by id.

**Error law.** `cargo_metadata` failure → `UltramapError::Git`/`Parse`
(`op="cargo metadata"`); a syn parse error on one file → `Parse{surface:"code",
path, reason}` (never skip-silently a malformed file). A symlinked source →
`UnsafeTarget`.

**Acceptance / test themes (≥50):** every item kind → an anchor; **R8** — two
`fn new` under `impl A`/`impl B` → distinct ids; free `fn new` vs `A::new` →
distinct; **R6** — a body calling another fn produces NO edge; a `use` import
produces NO edge; `impl Display for A` → exactly one `Implements` edge;
determinism (two extracts byte-identical); `content_digest` changes when the body
changes; malformed `.rs` → `Parse` error; runs over a small in-test crate fixture
(temp dir) AND (an `#[ignore]`-gated) real-repo smoke that finds
`ll_memory::store::admit`.

---

## §10 · `extract/just.rs` (F10) — ll_just classifier → Just anchors + safety class

**Responsibility.** Consume `ll_just` (`JustDump::parse` + `Classifier`) over a
committed `just --dump` JSON artifact (hermetic — never shell `just`, matching
`ll-just`'s own law), emitting one `Recipe` anchor per recipe carrying its
`RecipeClass` (mapped from `ll_just::Class`). No edges at P0 (safety class is the
payload; KT-3 needs the class, not edges).

```rust
pub struct JustExtractor { /* dump_path: PathBuf (default: a committed dump artifact) */ }
impl JustExtractor { #[must_use] pub fn new(dump_path: std::path::PathBuf) -> Self; }
impl SurfaceExtractor for JustExtractor { /* surface = Versioned(Just) */ }
```

**Contract.** anchors: `Surface::Versioned(Just)`, `Confidence::Exact`,
`normalized_name` = recipe name, `kind = Recipe{class}`, `module_path` =
`justfile_source`, `content_digest` = blake3 of the recipe's dump body.
`ll_just::Class` → `RecipeClass` is a total mapping (a golden table test pins it).
Reads the dump JSON via `fdio`. Missing dump → empty `Extraction` (honest).

**Error law.** Unparseable dump → `Parse{surface:"just"}`; symlinked dump →
`UnsafeTarget`; missing → empty (not an error).

**Acceptance / test themes (≥50):** each of the 6 `Class` values maps to its
`RecipeClass`; a `Mutating`/`Armed` recipe's class survives into the anchor
(KT-3: daemon-touching recipes surface as `Mutating`/`ProcessControl`-rank);
determinism; missing dump → empty; malformed JSON → `Parse`; anchor id stable
across runs; uses a vendored dump fixture (mirror `ll_just`'s fixture posture).

---

## §11 · `extract/runbook.rs` (F11) — ll_runbook FSM + markdown-runbook coarse anchors

**Responsibility.** Consume `ll_runbook` over `runbooks/*.toml` (the 4 validated
FSM runbooks) → `RunbookToml` anchors; **and** emit coarse `RunbookDoc` anchors
for markdown runbooks under `docs/runbooks/*.md` (filename-stem id + any
structurally-parsed `GATE-*` / authority reference) so KT-2's target
(`docs/runbooks/burn-in-bring-up.md`, a *markdown* runbook outside the TOML FSM
surface) is resolvable. Both are `Surface::Versioned(Runbook)`, git-commit fresh.

```rust
pub struct RunbookExtractor { /* toml_dir, doc_dir: PathBuf */ }
impl RunbookExtractor { #[must_use] pub fn new(toml_dir: PathBuf, doc_dir: PathBuf) -> Self; }
impl SurfaceExtractor for RunbookExtractor { /* surface = Versioned(Runbook) */ }
```

**Contract.** TOML branch: delegate parsing to `ll_runbook::parse_runbook_toml`
(one `RunbookToml` anchor per valid runbook, `normalized_name` = runbook `id`).
Doc branch: read each `docs/runbooks/*.md` via `fdio`, coarse structural parse
(title + `GATE-*` tokens), one `RunbookDoc` anchor (`normalized_name` =
file-stem). `content_digest` = blake3 of the file bytes (TOML) / normalized doc.
Optional `Governs` edges from a runbook to a named recipe/daemon are P1 (not P0).

**Error law.** A TOML file that `ll_runbook` reports invalid → surfaced as a
finding-bearing anchor is NOT allowed (parse error → `Parse{surface:"runbook"}`
with the file path). Missing dir → empty (honest). Symlink → `UnsafeTarget`.

**Acceptance / test themes (≥50):** each of the 4 seed TOML runbooks → an anchor
with its `id`; a markdown runbook fixture → a `RunbookDoc` anchor with the
file-stem name (KT-2 shape); `GATE-*` token extraction; determinism; missing
dirs → empty; malformed TOML → `Parse`; `RunbookToml` vs `RunbookDoc` kinds never
collide on id (kind is framed into the id).

---

## §12 · `extract/receipt.rs` (F12) — receipt chain heads → Attests edges

**Responsibility.** Walk `gates/receipts/<gate>/` chains via `ll_core::
ReceiptChain`, emit one `ReceiptChainHead{gate}` anchor per gate chain and the
**Exact attestation edges** `Receipts`/`Attests` from a chain head to the
crate/module anchor it seals (crate/module granularity). This is the *only*
Exact attestation source besides code tests — it supplies KT-1's `gate-ll-4/`,
`gate-ll-6/` receipts answer.

```rust
pub struct ReceiptExtractor { /* receipts_root: PathBuf (gates/receipts) */ }
impl ReceiptExtractor { #[must_use] pub fn new(receipts_root: PathBuf) -> Self; }
impl SurfaceExtractor for ReceiptExtractor { /* surface = Versioned(Receipt) */ }
```

**Contract.** For each `gates/receipts/<gate>/` dir: read `*.json` via `fdio`,
parse with `ll_core::parse_chain_json`/`LatticeReceipt::from_json`, take the chain
head (latest `hash_self` with no successor). anchor: `Surface::Versioned(Receipt)`,
`Confidence::Exact`, `kind = ReceiptChainHead{gate}`. edges: `Receipts`
(head → the sealed crate/module code anchor, resolved by name where a receipt
names its region) and `Attests` (head → crate/module), both
`Provenance::ReceiptChain`, Exact. `content_digest` = the head receipt's
`hash_self`.

**Error law.** A malformed/broken chain → `Parse{surface:"receipt"}` (a broken
receipt chain is a real defect, never silently a green empty); missing receipts
dir → empty; symlink → `UnsafeTarget`. A receipt naming a region that does not
resolve to a code anchor ⇒ the `Attests` edge target is left **Dangling** (a
finding for audit), never fabricated.

**Acceptance / test themes (≥50):** a fixture chain → one head anchor;
`Attests`/`Receipts` edges are Exact + `is_attestation()`; a self-referential
receipt never produces a `SelfMap` attestation (guarded by `Edge::new`); broken
chain → `Parse`; missing dir → empty; determinism; KT-1 shape — a
`gate-ll-6`-style fixture attests an `ll-memory` crate/module anchor.

---

## §13 · `extract/census.rs` (F13) — Graph surface (R41): Inferred, attestation-impossible

**Responsibility.** Parse `docs/graph/graph.json` (`habitat-graph.graph.v0`:
`nodes[{id:u64,label,source_file,source_location,community}]` +
`links[{source,target,relation,confidence,weight}]`), emit `CensusNode` anchors
(`Confidence::Inferred`, `Surface::Versioned(Graph)`) and `CensusEdge`s (Inferred,
**attestation-impossible by type**). census produces **ZERO `Edge`s** — it *cannot*
attest.

```rust
pub struct CensusExtractor { /* graph_json: PathBuf (default docs/graph/graph.json) */ }
impl CensusExtractor { #[must_use] pub fn new(graph_json: PathBuf) -> Self; }
impl SurfaceExtractor for CensusExtractor { /* surface = Versioned(Graph) */ }
```

**Contract.** Build `BTreeMap<u64 census_id → AnchorId>` from nodes
(`module_path` = `source_file`, `normalized_name` = `label`, `kind = CensusNode`,
`source_span` from `source_location` `L###`). Each link → a `CensusEdge`
(`raw_relation` = the census `relation`, e.g. `"calls"`, `weight`). A link whose
endpoint id is absent from `nodes` → **skipped** (dangling census link, honest,
not an error). Returned `Extraction.edges` is **always empty**; `Extraction.
inferred` holds the `CensusEdge`s; all anchors `Confidence::Inferred`.

**Error law.** Unparseable JSON → `Parse{surface:"graph"}`; missing file → empty
`Extraction` (honest, not `SurfaceUnavailable` — that is a Live-only stamp);
symlink → `UnsafeTarget`.

**Acceptance / test themes (≥50):** **`edges.is_empty()` ALWAYS** (the type-level
attestation-forbidden proof); every anchor `Confidence::Inferred`; a `"calls"`
link → a `CensusEdge` with `raw_relation=="calls"`; a link to an unknown id is
skipped; determinism; missing file → empty; malformed JSON → `Parse`; the
real-repo (`#[ignore]`) smoke parses `docs/graph/graph.json` and finds admit-test
`calls` edges (KT-1 Inferred-evidence lane).

---

## §14 · `graph.rs` (F5) — FederatedGraph build/merge/query + D(n) self-exclusion

**Responsibility.** Merge every `Extraction` into one federated graph; dedupe
anchors by id; **materialize the reverse edge** for every forward `Edge`
(reciprocity is a built invariant, then *audited*); provide query, the Exact
attestation-edge accessor (U-09), the self-anchor, and the `D(n)` self-exclusion
hook.

```rust
#[derive(Debug, Clone, Default)]
pub struct FederatedGraph {
    /* anchors: BTreeMap<AnchorId, Anchor>,
       edges: Vec<Edge>,          // Exact, both directions materialized
       inferred: Vec<CensusEdge>, // Inferred, never attestation
       as_of: CommitId */
}
impl FederatedGraph {
    /// Build from extractions: dedupe anchors (identical id+digest merge; id with
    /// a CONFLICTING digest at the same commit → `AnchorConflict`), append each
    /// `Edge` AND its `materialized_reverse`, route `inferred`, canonicalize.
    pub fn build(extractions: Vec<crate::Extraction>, as_of: crate::CommitId)
        -> Result<FederatedGraph, crate::UltramapError>;
    pub fn merge(&mut self, extraction: crate::Extraction) -> Result<(), crate::UltramapError>;
    #[must_use] pub fn anchor(&self, id: &crate::AnchorId) -> Option<&crate::Anchor>;
    #[must_use] pub fn anchors(&self) -> impl Iterator<Item = &crate::Anchor>;
    #[must_use] pub fn edges_from(&self, id: &crate::AnchorId) -> Vec<&crate::Edge>;
    #[must_use] pub fn edges_to(&self, id: &crate::AnchorId) -> Vec<&crate::Edge>;
    #[must_use] pub fn inferred_from(&self, id: &crate::AnchorId) -> Vec<&crate::CensusEdge>;
    /// The Exact, attestation-bearing edges pointing at `id` (`is_attestation()`
    /// only). **Never** consults `inferred` (U-09) and never a `SelfMap` edge.
    #[must_use] pub fn attesting_edges(&self, id: &crate::AnchorId) -> Vec<&crate::Edge>;
    /// The `ll-ultramap` self anchor (D-SELF): the crate's own coordinate.
    #[must_use] pub fn self_anchor_id(&self) -> crate::AnchorId;
    /// Co-derivation degree EXCLUDING `SelfMap` edges (NA-4 self-amplification guard).
    #[must_use] pub fn degree_excluding_self(&self, id: &crate::AnchorId) -> usize;
    #[must_use] pub fn as_of(&self) -> &crate::CommitId;
}
```

**Error law.** `AnchorConflict` on a genuine same-commit digest divergence (a
determinism defect, surfaced not swallowed). Missing target anchors are NOT an
error here — they are dangling *findings* for `audit.rs` (missing ≠ error).

**Acceptance / test themes (≥50):** merge dedupes identical anchors; conflicting
digest → `AnchorConflict`; every forward edge yields a materialized reverse (count
== 2×forward); `attesting_edges` returns only Exact `is_attestation()` edges and
excludes `inferred` and `SelfMap`; `degree_excluding_self` drops `SelfMap` edges;
`self_anchor_id` is stable and present; query determinism; `build` order-invariant
(shuffled extraction order → identical graph).

---

## §15 · `audit.rs` (F6) — typed-multigraph bidi + dangling + DERIVED tombstones

**Responsibility.** The **net-new** typed-multigraph audit (the G-2 keystone): a
reciprocity check, a dangling check, and the **U-17 derived-tombstone
classification** — churn(green) vs break(red) as a **pure function of the git
diff**. Report types **mirror the `BidiReport` CONTRACT** (`is_reciprocal()`,
`breaks` vec, missing ≠ error) but are **own types** — `ll-memory` is not
imported.

```rust
/// One reciprocity break (mirrors `ll_memory::graph::BidiBreak`'s shape).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidiBreak { pub edge_display: String, pub reason: String }

/// Reciprocity result (mirrors the `BidiReport` contract; own type).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReciprocityReport { pub edges_checked: usize, pub breaks: Vec<BidiBreak> }
impl ReciprocityReport { #[must_use] pub fn is_reciprocal(&self) -> bool; } // breaks.is_empty()

/// A dangling edge: a target anchor that is not present in the graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DanglingFinding { pub from: crate::AnchorId, pub missing_to: crate::AnchorId, pub target_path: Option<String>, pub reason: String }
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DanglingReport { pub dangling: Vec<DanglingFinding> }

/// U-17: a dangling target explained by the diff. GreenChurn = the target's
/// source region was deleted in the SAME commit that also changed the source
/// region (intentional co-change). RedBreak = the target vanished with NO
/// corresponding source change in that commit (a real, silent break).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TombstoneClass { GreenChurn, RedBreak }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstoneFinding { pub anchor_or_edge: String, pub deleted_in: Option<crate::CommitId>, pub class: TombstoneClass, pub reason: String }

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditReport {
    pub reciprocity: ReciprocityReport,
    pub dangling: DanglingReport,
    pub tombstones: Vec<TombstoneFinding>,
}
impl AuditReport {
    /// Green iff reciprocal AND no `RedBreak` tombstone (GreenChurn is allowed —
    /// that is exactly the discipline U-17 buys). A gap is a state to DISPLAY,
    /// never a silent green.
    #[must_use] pub fn is_green(&self) -> bool;
}

/// Reciprocity over the graph's Exact edges (every forward edge must have its
/// materialized reverse; a duplicate/ambiguous id is a break). Never errors on a
/// missing target (that is `audit_dangling`'s job) — returns findings.
#[must_use] pub fn audit_reciprocity(graph: &crate::FederatedGraph) -> ReciprocityReport;

/// Every edge whose `to` anchor is absent from the graph.
#[must_use] pub fn audit_dangling(graph: &crate::FederatedGraph) -> DanglingReport;

/// **THE U-17 KEYSTONE — a PURE function of the diff.** Classifies each dangling
/// finding as GreenChurn or RedBreak using ONLY `diff` (data) + the endpoints'
/// source paths. No heuristics, no I/O, no hand-authored map. Deterministic.
#[must_use]
pub fn classify_dangling_via_diff(
    dangling: &DanglingReport,
    source_paths: &std::collections::BTreeMap<crate::AnchorId, String>, // from-anchor → path
    diff: &[crate::DiffEntry],
) -> Vec<TombstoneFinding>;

/// The full audit (composes the three above; `diff` supplied by `repo.rs`).
#[must_use]
pub fn audit(graph: &crate::FederatedGraph,
             source_paths: &std::collections::BTreeMap<crate::AnchorId, String>,
             diff: &[crate::DiffEntry]) -> AuditReport;
```

**Error law.** The audit functions **do not return `Result`** for graph content —
a gap/dangling/break is a *finding* in the report, never an `Err` (the "gap is a
state, never a green" law). Only the *caller* (resolve/CLI) that obtains the
`diff` from `repo.rs` can surface an `UltramapError::Git`.

**Acceptance / test themes (≥50):** reciprocal graph → `is_reciprocal()`;
a hand-removed reverse → a `BidiBreak`; duplicate-id ambiguity → a break;
`audit_dangling` finds a missing target; **U-17 truth table** — target deleted +
source changed in the same diff → `GreenChurn`; target deleted + source untouched
→ `RedBreak`; `classify_dangling_via_diff` is a pure fn (same inputs → same
output, no I/O — call it twice, identical); `is_green` true with GreenChurn only,
false with any RedBreak; `AuditReport` mirrors the BidiReport contract
(`missing != error`); a synthetic-diff-driven classification never touches the
filesystem (the purity proof).

---

## §16 · `resolve.rs` (F7) — Versioned resolve + honest Freshness (Live = NYI)

**Responsibility.** The query verb's engine: resolve a `--symbol` to matching
anchors, stamp each with an **honest** `Freshness`, gather Exact attesting edges
(the safety slice) + Inferred census evidence (clearly labeled), and serialize to
the exact `--json` the CLI passes through verbatim. The Live branch returns
`NotYetImplemented`.

```rust
/// The honest freshness stamp. P0 produces only `Fresh · StaleButAudited ·
/// Dangling · Tombstoned`. `Unversioned`/`SurfaceUnavailable` are DECLARED (the
/// type is complete for P-Live) but **never produced at P0**.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Freshness {
    Fresh,
    StaleButAudited { as_of: crate::CommitId },
    Unversioned { resolved_at: String, token: String }, // P-Live only
    Dangling,
    SurfaceUnavailable,                                  // P-Live only
    Tombstoned { deleted_in: crate::CommitId },
}

/// One resolved anchor + its honesty envelope.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Resolution {
    pub anchor: crate::Anchor,
    pub freshness: Freshness,
    pub attesting: Vec<AttestingEdge>,      // Exact only (U-09) — the safety slice
    pub inferred_evidence: Vec<InferredRef>,// census, stamped Inferred (display only)
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttestingEdge { pub from: crate::AnchorId, pub rel: crate::Relation, pub from_path: String }
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InferredRef { pub from: crate::AnchorId, pub raw_relation: String, pub from_path: String }

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResolveResult { pub symbol: String, pub matches: Vec<Resolution> }

/// Resolve `symbol` against a built `graph`, stamping freshness by RE-DERIVING
/// each matched anchor's current state via `repo` (never trusting the cached
/// graph blindly). Versioned only.
pub fn resolve_symbol(graph: &crate::FederatedGraph, repo: &crate::RepoAt, symbol: &str)
    -> Result<ResolveResult, crate::UltramapError>;
```

**Freshness algorithm (the zero-silent-stale guarantee).** For a matched anchor
`a` at `a.as_of`:
1. If `a`'s `source_path` no longer exists in the working tree → consult
   `repo.diff_name_status(a.as_of, None)`: a `Deleted`/`Renamed` of that path →
   `Tombstoned{deleted_in}` (or, when only the working tree removed it,
   `Dangling`).
2. Else re-derive `a`'s region digest at the current tree; if `repo.head() ==
   a.as_of` **and** the re-derived digest == `a.content_digest` → `Fresh`.
3. Else (HEAD moved OR digest drifted, region still present) →
   `StaleButAudited{as_of: a.as_of}`.
**A mutated anchor can never stamp `Fresh`** — the kill-test's hard gate.
`attesting` = `graph.attesting_edges(a.id)` (Exact, non-`SelfMap`).
`inferred_evidence` = `graph.inferred_*` for `a.id`, always labeled Inferred.

**Live branch (declared, unimplemented).** A helper `resolve_live(surface, ...)`
returns `Err(UltramapError::NotYetImplemented{ surface })`. No Live anchor is ever
produced at P0.

**Error law.** Git failure during re-derivation → `UltramapError::Git`. A symbol
with no match → `Ok(ResolveResult{matches: vec![]})` (empty, not an error — the
agent gets an honest empty answer). Serialization failure → `Serialize`.

**Acceptance / test themes (≥50):** symbol matching (bare name + qualified
`crate::mod::name`); **freshness — a fresh anchor at HEAD → `Fresh`**; **a
digest-drifted region → `StaleButAudited`**; **a deleted region → `Tombstoned`/
`Dangling`, never `Fresh`** (the marquee anti-silent-stale test over a temp
fixture repo); `attesting` never includes an Inferred or `SelfMap` edge;
`inferred_evidence` is always labeled Inferred; no-match → empty result; the Live
helper → `NotYetImplemented`; `ResolveResult` JSON is stable/deterministic (the
CLI-parity fixture).

---

## §17 · `tests/kill_test.rs` (FK) — the U-16 executable oracle (authored FIRST, red)

**Responsibility.** Encode the pre-registered `ULTRAMAP_KILL_TEST_PROTOCOL`
§2 as `#[test]`s, **authored before any other fiber's code**, red-first,
compiling against the frozen `resolve_symbol`/`FederatedGraph`/`RepoAt`
signatures in this doc. It goes GREEN last. It calls the **library** (never
`ll-cli` — that would be a dependency cycle); `cmd::ultramap` prints exactly
`serde_json::to_string(&ResolveResult)` so library-bytes == CLI-bytes (a parity
note is asserted in §18's cmd tests).

**Binding checks (per KT, Versioned-scoped at P0 per taxonomy §5):**
- **Correctness (hard):** the resolve output for each KT anchor contains the
  **Versioned subset** of the ground-truth answer: KT-1 = the `store.rs::admit`
  code anchor + the `gate-ll-4`/`gate-ll-6` receipt `Attests` edges (Exact) + the
  test-file coverage via **Inferred** census `calls` evidence (labeled Inferred);
  KT-2 = the `docs/runbooks/burn-in-bring-up.md` `RunbookDoc` anchor; KT-3 = the
  daemon-touching recipes + their `RecipeClass` (`Mutating`). The **design-note /
  Obsidian** portion of KT-1 is the explicit **U-16 residual to P-Live**
  (`#[ignore]` with a reason string citing taxonomy §5) — not faked green.
- **Speed (≥2/3 must win):** `rounds == 1 < manual_rounds` AND `bytes(--json) <
  manual_bytes`. Wall-clock reported, advisory at P0.
- **Freshness (hard, zero silent-stale):** the seeded out-of-band mutation runs
  in a **temp-dir fixture repo** (never the working tree): delete/rename the
  `admit` region WITHOUT re-deriving, then `resolve_symbol` → every affected value
  MUST stamp `StaleButAudited`/`Dangling`/`Tombstoned`. **Any `Fresh` on a
  mutated anchor = instant fail.**
- **Determinism:** two `FederatedGraph::build`s at the same HEAD are
  byte-identical (canonicalized).

**Kill rule (recorded, not enforced by this fiber):** lose on speed on ≥2/3 OR
serve any silent-stale ⇒ the campaign STOPS at P0. The receipt lands in
`gates/receipts/spike/` with the P0 seal (F-CLI/assembler mints it, not this
fiber). **Goodhart guard:** this file's §1–§2 checks are pinned to the protocol;
never edit the protocol to make the test pass.

---

## §18 · `ll-cli` wiring (F-CLI) — `ll-cli ultramap resolve --symbol X --json`

**Responsibility (sole writer of every ll-cli file below).** Add the `ultramap`
noun following the per-noun `cmd::graph` pattern (local-file, composes the
library directly — never over the daemon socket).

`crates/ll-cli/src/cmd/ultramap.rs` (net-new):
```rust
use std::process::ExitCode;
use clap::Subcommand;

/// `lattice ultramap <verb>`. P0 = `resolve` only (attest/frame/audit/... are P1+).
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum UltramapAction {
    /// Resolve a symbol to its federated anchors + honest freshness stamps.
    Resolve {
        /// The symbol to resolve (bare name or `crate::mod::name`).
        #[arg(long)] symbol: String,
        /// Re-derive the graph even if a warm one exists (P0: always fresh build).
        #[arg(long)] force_resolve: bool,
        /// Result tier (P0 accepts the flag; only `lean` is implemented).
        #[arg(long)] tier: Option<String>,
    },
}

/// Runs `lattice ultramap <verb>` against the repo discovered at cwd.
/// `json` mirrors the human output byte-for-byte via
/// `serde_json::to_string(&ResolveResult)` (CLI-parity with the kill-test's
/// library oracle). Never reads/writes `factory.authorize.*`.
#[must_use]
pub fn run(json: bool, action: &UltramapAction) -> ExitCode;
```
- `run` builds a `RepoAt::discover(".")`, runs the five Versioned extractors,
  `FederatedGraph::build`, `resolve_symbol`, prints (human or the exact JSON),
  maps exit code (`0` ok, `1` empty/finding, `2` usage/git error — the bay-manifest
  convention). Error paths render through `crate::cmd::error_with_hint`.

Shared-file edits (single-writer = F-CLI):
- `crates/ll-cli/src/cmd/mod.rs`: add `pub mod ultramap;` and one reachability
  line (`let _ = crate::cmd::ultramap::UltramapAction::Resolve{ symbol:"x".into(),
  force_resolve:false, tier:None };`).
- `crates/ll-cli/src/bin/lattice.rs`: add `TopCommand::Ultramap { #[command(
  subcommand)] action: cmd::ultramap::UltramapAction }` and the match arm
  `TopCommand::Ultramap { action } => cmd::ultramap::run(json, &action)` (mirror
  the existing `Graph` variant at L194/L288).
- `crates/ll-cli/Cargo.toml`: add `ll-ultramap = { path = "../ll-ultramap" }`.

**Acceptance / test themes (≥50 for cmd/ultramap.rs):** `resolve --symbol` over a
temp fixture repo → success + expected anchors; `--json` output ==
`serde_json::to_string(&ResolveResult)` (the parity assertion the kill-test
relies on); empty match → exit `1`; git-less dir → exit `2` + hinted stderr;
`--tier`/`--force-resolve` parsed; never touches `factory.authorize.*` (a test
greps the rendered output/args for the forbidden key and asserts absence).

---

## §19 · Cargo.toml (F0) — dependency set (aligned to the workspace lock)

```toml
[package]
name = "ll-ultramap"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true
description = "LoomLattice Habitat: ll-ultramap (build phase P0 — derived federation lens, Versioned surfaces)"
publish = false

[dependencies]
ll-core    = { path = "../ll-core" }       # ReceiptChain (receipt.rs)
ll-just    = { path = "../ll-just" }       # classifier (just.rs)
ll-runbook = { path = "../ll-runbook" }    # FSM (runbook.rs)
serde      = { version = "1.0.228", default-features = false, features = ["derive", "std"] }
serde_json = { version = "1.0.150", default-features = false, features = ["std"] }
thiserror  = { version = "2.0.18", default-features = false }
rustix     = { version = "0.38", features = ["fs"] }            # fdio (locked 0.38.44)
syn        = { version = "2.0.118", features = ["full", "visit", "extra-traits", "parsing"] }  # already in lock
blake3     = "1.5"          # NET-NEW to the workspace (G6-safe open crate, §3b); pin what cargo resolves
cargo_metadata = "0.18"     # NET-NEW to the workspace (G6-safe open crate, §3b); pin what cargo resolves

[lints]
workspace = true
```
> `serde`/`serde_json`/`thiserror`/`rustix`/`syn` are pinned to the **exact
> versions already in `Cargo.lock`** (verified: `syn 2.0.118`, `rustix 0.38.44`,
> `serde 1.0.228`, `serde_json 1.0.150`, `thiserror 2.0.18`). `blake3` and
> `cargo_metadata` are **net-new** (clean-room, open, no Herdr lineage — §3b) —
> the assembler records the resolved versions into `Cargo.lock` in the same
> change. **No `ll-memory` dependency** (fdio is a pattern-copy; the frozen crate
> is never imported). No `tempfile` dep — tests use `std::env::temp_dir` scratch
> dirs (the `ll_memory::fdio` test posture).

---

## §20 · Census / membership rows (F0) — GATE-LL-0 stays byte-exact

Adding `ll-ultramap` as a workspace member changes `cargo metadata`, so all three
membership surfaces move in lockstep (GATE-LL-0 diffs `cargo metadata` names vs
`gates/members.txt`).

- **`Cargo.toml` (workspace `[workspace].members`):** add `"crates/ll-ultramap",`.
- **`gates/members.txt`:** append `ll-ultramap` (sorts AFTER `ll-runbook` — `r <
  u` — so it becomes the last line).
- **`gates/member-manifest.toml`:** add the row below and bump
  `canonical_member_count` by `+1` (documentary; the load-bearing assertion is the
  `members.txt ↔ cargo metadata` diff). The pre-existing `ll-observe` count drift
  is OUT OF SCOPE — do not "fix" unrelated rows (single-writer).

```toml
[[member]]
name = "ll-ultramap"
kind = "lib"
scaffold = "P0/ULTRAMAP-20260711"
build_phase = "P0 (ULTRAMAP spike — Versioned surfaces only)"
owns = "derived federation lens: Anchor/Edge/FederatedGraph, net-new typed-multigraph audit (bidi + dangling + derived tombstones, U-17), Versioned SurfaceExtractors (code/just/runbook/receipt/census), resolve + honest Freshness stamp"
source = "CODEBASE_DEPLOYMENT_FRAMEWORK_ULTRAMAP_20260711 §6 + DESIGN_ULTRAMAP_P0.md"
```

**GATE-LL-0 acceptance:** `bash gates/gate-ll-0.sh` → PASS (`cargo metadata`
package set == `gates/members.txt` byte-exact, now +1 member). GATE-ULTRAMAP stub
asserts 1 (derive-never-store: no `Anchor.value`), 2 (Versioned/Live split), 6
(extractor write-impossibility). The kill-test (§17) is the third P0 seal gate.

---

## §21 · Collision plan (per-module lease → disjoint file sets)

| Fiber | Owns (exclusive) | Depends on | Wave |
|---|---|---|---|
| **F0** scaffold/census | `crates/ll-ultramap/Cargo.toml`, `src/lib.rs`, `src/error.rs`, workspace `Cargo.toml`(+1 line), `gates/members.txt`(+1), `gates/member-manifest.toml`(+row) | — | 0 |
| **F1** anchor | `src/anchor.rs` | F0 | 1 |
| **F3** repo | `src/repo.rs` | F0 | 1 |
| **F4** fdio | `src/fdio.rs` | F0 | 1 |
| **FK** kill-test | `tests/kill_test.rs` | F0 (frozen sigs) | 1 (red) |
| **F2** edge | `src/edge.rs` | F1 | 2 |
| **F8** extract/mod | `src/extract/mod.rs` | F1, F2 | 2 |
| **F9** code | `src/extract/code.rs` | F8,F1,F2,F3,F4 | 3 |
| **F10** just | `src/extract/just.rs` | F8,F1,F2,F4, ll-just | 3 |
| **F11** runbook | `src/extract/runbook.rs` | F8,F1,F2,F4, ll-runbook | 3 |
| **F12** receipt | `src/extract/receipt.rs` | F8,F1,F2,F4, ll-core | 3 |
| **F13** census | `src/extract/census.rs` | F8,F1,F2,F4 | 3 |
| **F5** graph | `src/graph.rs` | F1,F2,F8 | 3 |
| **F6** audit | `src/audit.rs` | F5,F2,F1,F3 | 4 |
| **F7** resolve | `src/resolve.rs` | F5,F6,F8,F3,F1,F2 | 5 |
| **F-CLI** | `crates/ll-cli/src/cmd/ultramap.rs`, and the minimal insertions into `crates/ll-cli/src/cmd/mod.rs`, `crates/ll-cli/src/bin/lattice.rs`, `crates/ll-cli/Cargo.toml` (sole writer of these ll-cli files) | F7 | 6 |

**Guarantees.** Every source file has exactly ONE owning fiber. `lib.rs` and
`error.rs` are authored once by F0 (frozen), so no module fiber edits them → no
churn collision. All three membership surfaces move together in F0's single
lease. All ll-cli shared-file edits are F-CLI's sole lease (no other fiber touches
ll-cli). `ll-memory` is never touched (frozen). The assembler/debugger runs the
scoped gate `cd loom-lattice-habitat && CARGO_TARGET_DIR=./target cargo check -p
ll-ultramap` (gate on `${PIPESTATUS[0]}`) + `cargo test -p ll-ultramap` +
`cargo test -p ll-cli cmd::ultramap` + `bash gates/gate-ll-0.sh` after all waves.

---

*Binding P0 module contracts for `ll-ultramap`. Versioned-only; Live declared,
never built. Derive-never-store, read-only extractors, type-enforced
attestation-forbidden census, pure-function derived tombstones, honest freshness.
The kill-test is the pre-registered go/stop oracle.*

---

## As-built amendment: receipt edge derivation (Main-Loop Conduct Ruling, 2026-07-11)

A main-loop conduct ruling amended §12's `extract/receipt.rs` contract after
`kt1_correctness_code_anchor_and_receipt_attestations` (`tests/kill_test.rs`)
was found blocked by real, ground-truth data drift the original text did not
anticipate. Three amendments landed, all owned entirely by fiber F12's file
(`crates/ll-ultramap/src/extract/receipt.rs`, its fixtures, and the
`#[ignore]` attribute + reason on the one kill-test it concerns):

1. **Lenient `links` fallback.** 14 of the 72 real `gates/receipts/**/*.json`
   files this repository commits — including BOTH `gate-ll-4` and `gate-ll-6`
   (KT-1's own two attestation sources) — declare `"links"` as an array of
   `{kind, value}` objects, not the plain string array
   `schemas/fable-receipt.schema.json`/`ll_core::LatticeReceipt::links`
   require. `extract/receipt.rs` now deserializes its `fable.receipt.v1`
   fallback path through its OWN, local `LenientReceiptWire`/`LenientLink`
   wire types (never `ll_core`, which stays off-limits to edit) — a plain
   string or a `{kind, value}` object both parse, normalized to a single
   `"kind:value"` string per entry.
2. **§12's `seals_module` evidence convention is RETIRED, replaced by
   verbatim identifier-reference derivation.** Ground truth: no real receipt
   in this repository has ever carried a `seals_module` evidence entry (`grep
   -rl seals_module gates/receipts/` matches nothing), so the original
   convention could never produce one real attestation edge. It is replaced
   by a derivation over data the repository actually contains: for each gate
   whose chain head is found, `extract/receipt.rs` now runs a real
   `crate::extract::code::CodeExtractor` pass over the same `repo` (once per
   `extract()` call), indexes every code anchor by bare item name (`"admit"`),
   qualified tail (`"store::admit"`), and crate name (`"ll-memory"`), and
   scans the gate's own `*.json` receipt text plus its `STATUS.md` (if
   present) for each identifier, WORD-BOUNDARY-EXACT (no regex engine, no
   NLP). A bare-name/qualified-tail hit emits a `Receipts`/`Attests` edge
   pair to the REAL code anchor's actual id (never re-derived by hand); a
   crate-name hit emits an edge pair to a deterministic, synthetic
   `Versioned(Code)` coordinate that honestly stays `Dangling` at P0 (no
   crate-root anchor exists yet). This is `Confidence::Exact`: the edge
   asserts the document verbatim, word-boundary-exact CONTAINS the
   reference — a fact, never an interpretation. This amendment introduces a
   real, disclosed dependency `extract/receipt.rs -> extract/code.rs` not
   named in §1/§21's original acyclic DAG/collision table (both files remain
   fully within fiber F12's/F9's own leases respectively; F9's `code.rs` is
   read-only referenced, never edited, by F12).
3. **`looks_like_a_receipt_document` pre-parse filter.** Two further real,
   independently-verified `.json`-named siblings never claimed receipt-hood
   in any schema at all — `gates/receipts/gate-ll-ops/gate-rb-daemon-restart.json`
   (plain text, not JSON) and `gates/receipts/spike/live-status-snapshot.json`
   (well-formed JSON, zero receipt fields) — and, before this amendment, both
   hard-failed exactly as a genuinely malformed receipt would, aborting
   `extract()`'s entire per-tree walk. A narrow pre-check now excludes a
   `.json` file from both chain-aggregation and the identifier-matching
   corpus when it is not JSON at all, or is JSON with no `"schema"` key
   whatsoever — the same honest treatment `is_json_file` already gives a
   non-`.json` sibling. A document that DOES carry a `"schema"` key naming an
   unrecognized value is UNCHANGED — still hard-refused by `parse_receipt_file`.

**Residual, disclosed blocker (not closed by this ruling).**
`gates/receipts/gate-ll-9/` and `gates/receipts/gate-ll-seal/` each commit
TWO receipts sharing an identical `hash_prev` with neither referenced as the
other's successor — a genuine fork. `find_chain_head` correctly returns
`None` for both (§12's binding "never a silently, arbitrarily picked head"
law, which this ruling does not license reopening), and `extract()`'s
per-tree error propagation (also unchanged, binding — the trait's `Result`
can only report one outcome for the whole surface) still aborts the entire
walk when it reaches either directory, discarding gate-ll-4/6's
already-derived anchors/edges before `tests/kill_test.rs`'s
`extract_receipts_best_effort` degrade-to-empty ever sees them. Verified
empirically: `cargo test -p ll-ultramap --test kill_test -- --include-ignored
kt1_correctness` fails with `ReceiptExtractor over the real repo failed (...
gates/receipts/gate-ll-9 ...: ambiguous or unresolved chain head ...)`.
`kt1_correctness_code_anchor_and_receipt_attestations` therefore stays
`#[ignore]`d, its reason string updated to this new, ground-truth-verified
diagnosis (not the stale one this ruling fixed). Resolving it is a
DESIGN-level decision (per-gate error isolation vs. per-tree abort, or an
authorized tie-break rule for a genuine fork) explicitly out of this
ruling's scope.

---

## As-built amendment: per-gate isolation + the `ChainFork` broken-chain
## state (SECOND Main-Loop Conduct Ruling, 2026-07-11 — resolves the
## residual blocker above)

A second main-loop conduct ruling resolved the residual blocker the first
ruling (above) left explicitly out of scope: `extract/receipt.rs`'s
per-tree error propagation, which let one gate directory's genuine
head-resolution ambiguity abort the ENTIRE `ReceiptExtractor::extract()`
walk, hiding every already-derived healthy sibling gate's anchors/edges
(concretely: `gate-ll-9`/`gate-ll-seal`'s real fork was discarding
`gate-ll-4`/`gate-ll-6`'s already-derived attestation edges — KT-1's own
two attestation sources — before `tests/kill_test.rs` ever saw them). The
ruling found this granularity was a **fiber implementation choice, never
ratified law**: this crate's actual extractor law (§8, `extract/mod.rs`) is
"fails to `Dangling`/`SurfaceUnavailable`, never a fabricated value," and
the taxonomy's law (`ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md`, r2) is
"a gap is a state to display, never a green" — neither requires, or even
suggests, that ONE gate's ambiguity should blind every OTHER gate.

**Fully owned by fiber F12's own file** (`crates/ll-ultramap/src/extract/
receipt.rs`, its fixtures, and the `tests/kill_test.rs` `#[ignore]`
attribute/reason line it concerns — assertions in that test file stay
FROZEN, untouched, Goodhart guard held) — two changes, both documented in
full in `receipt.rs`'s own module doc, "Per-gate isolation and the
`ChainFork` broken-chain state" section:

1. **Extraction is now PER-GATE-DIRECTORY isolated for head-resolution
   ambiguity specifically.** `ReceiptExtractor::extract_gate` returns a new,
   internal `GateOutcome` enum (`NoReceipts` / `Resolved(Anchor, Vec<Edge>)`
   / `ChainBroken(Anchor)`) instead of `Result<Option<(Anchor, Vec<Edge>)>,
   UltramapError>`. Crucially, a gate whose receipts do not resolve to a
   UNIQUE chain head (`resolve_chain_head` — a renamed, `candidates`-
   exposing generalization of the original `find_chain_head`, which is kept
   as a thin, `#[cfg(test)]`-only `Option`-returning wrapper over it —
   returns `HeadResolution::Broken { candidates }`) is now an **`Ok`**
   outcome, never an `Err`. `ReceiptExtractor::extract()`'s per-gate loop
   therefore never aborts on a broken chain: the `?` after each
   `extract_gate` call can no longer fire for that failure class, so a
   fork/cycle in one gate directory never hides a healthy sibling's
   already-derived data. This scope is **deliberately narrow**: an unsafe
   symlink (`UltramapError::UnsafeTarget`), a genuine I/O failure
   (`UltramapError::Io`), or a receipt-shaped-but-undeserializable document
   (`UltramapError::Parse` from `parse_receipt_file`) are all UNCHANGED —
   `extract_gate` still returns a real `Err` for those, and the whole walk
   still aborts exactly as this document's §12 originally specified. Ground
   truth, re-verified for this ruling: after the first ruling's three
   amendments, no real `gates/receipts/**` document triggers any of those
   three error paths any more — head-resolution ambiguity is the ONLY
   remaining defect class the real repository exhibits, so this narrower,
   more conservative scope was sufficient to close KT-1 without loosening
   `receipt.rs`'s existing symlink-refusal/malformed-document security
   tests (all of which remain unchanged and still pass).

2. **A broken chain is now a first-class, disclosed `ChainFork` finding,
   never a silently, arbitrarily picked head.** `find_chain_head`'s "never a
   silently, arbitrarily picked head" law is explicitly UNCHANGED — what
   changed is where its refusal's consequence is scoped. A broken gate's
   `chain_fork_anchor` (net-new, `receipt.rs`-local) carries: `locator.kind`
   stays `AnchorKind::ReceiptChainHead` — this fiber's lease does not extend
   to `src/anchor.rs`, so **no new `AnchorKind` variant is added**; this is
   the "or equivalent per the existing type vocabulary" reading of the
   ruling text's own `ChainFork{candidates}` proposal — with its `gate`
   field kept literal (the real gate name, still filterable exactly like a
   healthy head's); `locator.normalized_name` carries the actual disclosed
   finding, `"<gate>::chain-fork::<candidate-count>"` (`candidate_count` is
   `0` for a cycle or `>= 2` for a fork — a real, derived fact, never
   fabricated, and it guarantees the broken anchor's `AnchorId` can never
   collide with a healthy head's at the same gate/commit, since `AnchorId`
   frames all four `Locator` fields — R2-2); `content_digest` is a
   length-framed BLAKE3 hash of every candidate's `hash_self` (sorted, so
   candidate order never affects it) — a real, re-derivable fingerprint of
   the disagreement itself (D-STORE: still never the receipts' content).
   The caller attaches **zero** edges to a `ChainBroken` outcome — "no
   attestation edges derived from the forked chain" is enforced
   structurally: the broken-chain branch returns before this module's
   document-corpus/`CodeVocabulary` matching ever runs for that gate. This
   satisfies the taxonomy's "a gap is a state to display, never a green"
   law: the finding is present in `Extraction.anchors` (where a future
   audit/report layer can surface it), not hidden behind a swallowed error
   and not silently resolved to an arbitrary candidate.

**KT-1 is now FULLY GREEN.** `kt1_correctness_code_anchor_and_receipt_
attestations` is un-ignored (its `#[ignore]` attribute/reason line removed,
replaced by a plain historical comment; its assertions are byte-unchanged
from the frozen protocol encoding — Goodhart guard held) and PASSES over the
real repository: `cargo test -p ll-ultramap --test kill_test
kt1_correctness_code_anchor_and_receipt_attestations` — green. `receipt.rs`
gained a dedicated `real_repo_gate_ll_9_and_gate_ll_seal_report_chain_fork_
not_an_abort` test (`#[ignore]`d for cost — a full real-repo walk plus a
`CodeExtractor` pass over the whole workspace — passes green under
`--ignored`) proving `gate-ll-9`/`gate-ll-seal` both report the `ChainFork`
state with exactly 2 candidates apiece while `gate-ll-4`/`gate-ll-6` extract
fully, each carrying at least one real `Receipts`/`Attests` edge to
`ll_memory::store::admit`. A synthetic fork fixture
(`tests/fixtures/f11/gates/receipts/gate-epsilon/`, two receipts sealed
against the identical `hash_prev`) plus three new scratch-repo tests
(`extract_ambiguous_gate_reports_chain_fork_never_an_error`,
`extract_cyclic_gate_reports_chain_fork_with_zero_candidates`,
`extract_chain_fork_gate_never_hides_a_healthy_sibling_gates_anchor_and_edges`)
exercise the same law at unit scale, including the explicit "a forked gate
never hides a healthy sibling's edges" acceptance case.

**A real, disclosed habitat integrity finding (negative-space evidence).**
`gate-ll-9`/`gate-ll-seal`'s fork is not an artifact of `ll-ultramap` — it is
a real defect in the committed `gates/receipts/` tree (the "P8 seal-saga
scar": two receipts sealed against the identical predecessor, neither ever
recorded as the other's successor). ULTRAMAP surfacing it as a first-class
`ChainFork` anchor, rather than hiding it behind a swallowed error or
silently picking one of the two candidates, is exactly the kind of
negative-space finding this federation lens exists to produce. Resolving
the underlying `gates/receipts/gate-ll-9/` and `gates/receipts/gate-ll-
seal/` fork itself (which receipt, if either, should be treated as
canonical; whether the seal-saga tooling that produced it needs a
tie-break/reseal fix) remains explicitly OUT of this ruling's scope — a
Luke @ 0.A door, not a `ll-ultramap` extraction concern.

---

## As-built amendment: RB tranche + independent-review hardening deltas (2026-07-12/13)

Two later passes changed contracts this document froze at authoring: the RB
tranche (source-typed freshness, `InFlight`, the Just generation token,
D-SELF gate) and the independent-review hardening pass recorded in
`state/ultramap/ZENGUARD-HARDENING-RECEIPT-2026-07-12.md` (portability,
batched audit, pinned-object authority). The frozen sections above stand as
the authored record; where they and the shipped tree disagree, the shipped
surface is:

1. **§18 — the P0 CLI ships `audit` too, not `resolve` only.**
   `lattice ultramap audit --since <commit> [--list-dangling] [--json]`
   runs the P0 typed-multigraph audit (frozen `AuditSummary` JSON shape,
   exit codes 0/1/2, `--since` required — never defaulted);
   `gates/gate-ultramap.sh` consumes it. `resolve`'s own §18 contract
   (flags, exit codes, lean-only `--tier`, no-op `--force-resolve`) shipped
   as written.
2. **§20/§21 acceptance (and §8's "GATE assertion 6") — the GATE-ULTRAMAP
   stub assert mapping as-built** is: assert 1 = zero dangling anchors,
   assert 2 = full bidirectional reciprocity, assert 6 = correct U-17
   churn/break classification (asserts 3/4/5 honestly `not_evaluated` at
   P0). The properties this document numbered 1/2/6 (derive-never-store,
   the Versioned/Live split, extractor write-impossibility) are enforced
   structurally in the type system, not as gate asserts.
3. **§16 — Freshness taxonomy.** `Fresh` split into `FreshAtHead` /
   `FreshInWorkTree`, and a new `InFlight` variant covers uncommitted
   working-tree deltas (an uncommitted delete stamps `InFlight`, never
   `Dangling`); `Unversioned` IS produced at P0 for generation-token
   surfaces. The algorithm diffs commit-to-commit (as_of → HEAD, cached)
   and reads committed bytes via `read_blob_at_head`; a digest match alone
   yields only `FreshInWorkTree` — `FreshAtHead` additionally requires the
   committed-blob/generation-token check.
4. **§8 — sealed extractor traits + the committed/live split.**
   `SurfaceExtractor` and `LiveSurfaceExtractor` carry a `private::Sealed`
   supertrait (an external impl or mock cannot exist), and `extract_live`
   takes `&ReadCapability`, not `&RepoAt`. `extract()` is the LIVE
   working-tree path; determinism-at-commit is provided by the
   per-extractor `extract_committed` inherent methods — `audit` uses the
   committed path while `resolve` stays working-tree. `Extraction`'s and
   `Anchor`'s fields are `pub(crate)` behind read accessors, and `Anchor`
   gained `derivation_path`/`derivation_span`/`generation_token`.
5. **§9/§19 — `cargo_metadata` removed.** The code extractor does
   execution-free direct manifest parsing (H1 hardening pass; see
   `crates/ll-ultramap/Cargo.toml`'s own disclosure) — the §19 dependency
   pin is dead.
6. **§6 — `repo.rs` also shells read-only `ls-tree`** (`read_blob_at_head`,
   `tracked_paths_at_head`, the batched-audit divergence probe); the
   "only module that shells git, read-only plumbing only" law itself is
   intact.
7. **§18 — `--json` parity, precisely.** The human rendering and `--json`
   differ; the frozen contract is that `--json` prints exactly
   `serde_json::to_string(&ResolveResult)` (library-bytes == CLI-bytes),
   not a byte-mirror of the human table.
8. **F12 — committed supersession authority (Policy A, operator-ratified
   2026-07-13).** Live extraction remains topology-only. Committed audit may
   exclude a target from head candidacy only when an exact object-shaped
   `links:supersedes` declaration comes from a current topology head and
   both source and target are committed in the pinned snapshot, hash-valid,
   strictly identified, and bound to the same internal/directory gate.
   Plain normalized strings, malformed/ambiguous targets, extra members,
   wrong case, non-head sources, sources that are themselves suppressed,
   multiple superseders, and cycles hard-fail. Every suppressed target's full
   local predecessor lineage verifies before suppression. Suppressed receipts
   remain in the full integrity/predecessor corpus. This
   preserves GATE-LL-8's link to GATE-LL-9-0001 and GATE-LL-SEAL's local
   predecessor while selecting the ratified successor as authority. The
   residual trust boundary is repository commit authority rather than an
   external signature; see `docs/risk-register.md` RISK-012.
9. **F12 corpus boundary — sealed spike chain versus construction inputs.**
   `gates/receipts/spike/spike-chain.json` is the sole direct authoritative
   receipt document. Four byte-preserved, unsealed minting inputs live under
   `spike/inputs/`, outside the non-recursive committed receipt inventory.
   The script permanently mints there. Duplicate direct IDs remain a hard
   error; no sealed/unsealed winner heuristic was added.

Nothing here re-opens the two Main-Loop Conduct Ruling amendments above —
both match the shipped `receipt.rs`, with Policy A recording the later
operator authority decision rather than rewriting the historical ruling.
