//! The stable coordinate type tree for `ll-ultramap`.
//!
//! Fiber F2 (`DESIGN_ULTRAMAP_P0.md` §4): `Anchor`, `AnchorId`, `Locator`,
//! the type-level Versioned/Live `Surface` split, `Confidence`, and
//! `AnchorKind` (with the R8 impl-type discriminant), plus the
//! length-prefixed [`blake3_len_framed`] helper (R2-2 — no concatenation
//! collisions).
//!
//! **Derive-never-store (D-STORE):** [`Anchor`] carries **no `value` field**
//! and no field that stores surface *content* — only [`Anchor::content_digest`],
//! a re-derivable BLAKE3 *fingerprint* used solely to detect drift. A
//! structural test in this module's suite asserts a serialized `Anchor`
//! never carries a `value`/`content`/`body`/`source_text`/`text` key, and a
//! `compile_fail` doctest on [`Anchor`] proves `.value` does not exist as a
//! field at all.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! The live cross-family security review found `Anchor` — the type every
//! resolution authority ultimately rests on — fully forgeable: every field
//! was `pub`, including the freshness-authority `as_of` and the drift
//! fingerprint `content_digest`, and both [`Anchor`] and
//! [`crate::extract::Extraction`] (which holds a `Vec<Anchor>`) were
//! publicly constructible via struct-literal syntax and a derived
//! `Deserialize` impl. A caller with no relationship to the repository at
//! all could hand-build an `Anchor` naming any coordinate, any digest, and
//! `as_of = HEAD`, feed it through [`crate::graph::FederatedGraph::build`],
//! and receive an authoritative-looking `Fresh` resolution for content no
//! extractor ever actually read (`state/ultramap/sho-p0-lens1-fstoctou.md`
//! finding 1; `state/ultramap/sho-p0-lens3-authority.md` finding 3).
//!
//! Two changes close this:
//!
//! - **Every field is now private** (not even `pub(crate)` — genuinely
//!   private to this module). The only constructor, [`Anchor::new`], is
//!   `pub(crate)` *and* requires `&`[`crate::repo::DerivationToken`]: a
//!   zero-sized, unforgeable proof that the caller actually holds a real,
//!   fd-pinned [`crate::repo::ReadCapability`] over the repository it
//!   claims to describe. Since [`crate::extract::SurfaceExtractor`] is now
//!   sealed and receives only a capability (never a raw
//!   [`crate::repo::RepoAt`]), the only code anywhere that can mint a token
//!   — and therefore the only code that can ever construct an `Anchor` at
//!   all — is a real P0 extractor implementation running inside this
//!   crate. `Anchor` no longer implements `Deserialize` (it keeps
//!   `Serialize`, for CLI/audit JSON *output*): nothing in this crate's
//!   production dataflow ever parses one back from bytes (extractions
//!   reach [`crate::graph::FederatedGraph::build`] in-process, never via
//!   JSON), so re-adding a deserialize path would only reopen the exact
//!   forgery this amendment closes. Public read access is via the
//!   accessor methods below ([`Anchor::id`], [`Anchor::locator`], ...).
//! - **A new, distinct derivation-source pair:** [`Anchor::derivation_path`]
//!   / [`Anchor::derivation_span`] name the *exact* repo-relative file (and
//!   region, if any) whose bytes actually formed [`Anchor::content_digest`]
//!   — kept **structurally separate** from [`Anchor::source_path`] /
//!   [`Anchor::source_span`] (the pre-existing *display* hint, which for
//!   some surfaces legitimately names a *different* file than the one
//!   hashed — e.g. a census node's `source_path` is the code file the node
//!   describes, while its `content_digest` was formed from
//!   `docs/graph/graph.json` itself). This is the coordinate `resolve.rs`
//!   (a later fiber, not owned by this one) re-reads and re-hashes at
//!   resolution time to close the L1#1 keystone finding ("`stamp_freshness`
//!   never re-derives `content_digest`"); it is a re-derivable *coordinate*
//!   (a path + line span), never surface content, so D-STORE still holds.

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::{self, Write as FmtWrite};

// ============================================================================
// Surface — the type-level Versioned/Live split (D-TAXONOMY).
// ============================================================================

/// A surface a coordinate lives on. **Type-level** Versioned/Live split
/// (D-TAXONOMY): a `Versioned` freshness authority is a git commit; a `Live`
/// one is a generation token (P-Live, not implemented here). P0 only ever
/// constructs `Versioned` — see `DESIGN_ULTRAMAP_P0.md` §5 (P0 scope
/// consequence) and `ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` (r2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Surface {
    /// A git-commit-fresh surface (P0: code / just / runbook / receipt /
    /// graph-census).
    Versioned(VersionedSurface),
    /// A generation-token-fresh surface (P-Live only; declared for the
    /// complete taxonomy type, never constructed at P0 — a P0 caller
    /// reaching a `Live` resolution path observes
    /// `UltramapError::NotYetImplemented` instead).
    Live(LiveSurface),
}

/// The five Versioned surfaces P0 extracts
/// (`ULTRAMAP_SURFACE_TAXONOMY_PMINUS1_20260711.md` r2, table rows 1-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VersionedSurface {
    /// The llh Rust tree (`syn` + workspace-manifest parsing, EXACT structural only —
    /// call-graph/`use` edges are omitted at P0, R5/R6).
    Code,
    /// Justfiles, safety-classified by `ll_just`.
    Just,
    /// TOML FSM runbooks (`ll_runbook`) plus coarse markdown runbook docs.
    Runbook,
    /// `gates/receipts/<gate>/` chain heads.
    Receipt,
    /// The census graph (`docs/graph/graph.json`) — every anchor and edge
    /// on this surface is `Confidence::Inferred`, never attestation-bearing.
    Graph,
}

impl VersionedSurface {
    /// Whether this Versioned surface's freshness authority is a
    /// **generation token** ([`Anchor::generation_token`], RULING R-P0-2
    /// r7/RB-4) bound to a committed source, rather than a direct
    /// git-commit path-diff match against [`Anchor::source_path`] /
    /// raw-bytes re-derivation of [`Anchor::content_digest`] at
    /// [`Anchor::derivation_path`]. `true` only for [`VersionedSurface::
    /// Just`] — every other Versioned surface's authority is unaffected by
    /// RB-4: it stays a plain committed-blob re-derivation.
    ///
    /// This is an **additive classification marker**, deliberately added
    /// instead of moving [`VersionedSurface::Just`] into a new enum variant
    /// or into [`Surface::Live`]: `Just` must keep constructing
    /// `Surface::Versioned(VersionedSurface::Just)` exactly as every other
    /// extractor and the frozen P0 oracle already expect (an enum-variant
    /// churn here would re-key every existing Just [`AnchorId`] and break
    /// every call site that matches on the Versioned/Live split). A
    /// committed-snapshot audit — or any other caller holding a `Surface`/
    /// `VersionedSurface` — recognizes Just's generation-token authority by
    /// calling this method, never by hardcoding `matches!(surface,
    /// Surface::Versioned(VersionedSurface::Just))` at each call site (the
    /// exact "never special-case it back to a working-tree read inside a
    /// committed gate" property RB-4 exists to make checkable in one place).
    #[must_use]
    pub fn is_generation_token_authority(&self) -> bool {
        matches!(self, VersionedSurface::Just)
    }
}

/// The two Live surfaces (table rows 6-7; P-Live only, declared here for the
/// complete taxonomy type so `Surface` type-checks end-to-end at P0).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LiveSurface {
    /// A memory substrate (HMS / injection.db / `MemPalace` / Obsidian
    /// vault).
    Memory(MemorySubstrate),
    /// The `ll-loom` registry / TIERWRIGHT `:8201`.
    Loom,
}

/// The four memory substrates a [`LiveSurface::Memory`] may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MemorySubstrate {
    /// `hmem` (Obsidian + FTS5).
    Hms,
    /// `injection.db` (cold-start causal chains).
    InjectionDb,
    /// `MemPalace` (drawer count + status generation).
    MemPalace,
    /// The Obsidian vault (content-generation hash).
    ObsidianVault,
}

impl Surface {
    /// Stable wire bytes used in [`AnchorId`] framing and JSON. **Never
    /// changes** once assigned — changing a wire string re-keys every
    /// anchor on that surface. A golden-table test in this module's suite
    /// pins every variant's exact string so an accidental change reddens
    /// immediately.
    #[must_use]
    pub fn wire(&self) -> &'static str {
        match self {
            Surface::Versioned(VersionedSurface::Code) => "versioned:code",
            Surface::Versioned(VersionedSurface::Just) => "versioned:just",
            Surface::Versioned(VersionedSurface::Runbook) => "versioned:runbook",
            Surface::Versioned(VersionedSurface::Receipt) => "versioned:receipt",
            Surface::Versioned(VersionedSurface::Graph) => "versioned:graph",
            Surface::Live(LiveSurface::Memory(MemorySubstrate::Hms)) => "live:memory:hms",
            Surface::Live(LiveSurface::Memory(MemorySubstrate::InjectionDb)) => {
                "live:memory:injection_db"
            }
            Surface::Live(LiveSurface::Memory(MemorySubstrate::MemPalace)) => {
                "live:memory:mempalace"
            }
            Surface::Live(LiveSurface::Memory(MemorySubstrate::ObsidianVault)) => {
                "live:memory:obsidian_vault"
            }
            Surface::Live(LiveSurface::Loom) => "live:loom",
        }
    }

    /// Whether this surface's freshness authority is a **generation
    /// token** (RULING R-P0-2 r7/RB-4) — a thin, ergonomic delegate to
    /// [`VersionedSurface::is_generation_token_authority`] so a caller
    /// holding the outer `Surface` (as [`Locator::surface`] always is)
    /// never needs to destructure it first. `false` for every `Surface::
    /// Live` variant too: P-Live's own generation-token authority (once
    /// implemented) is a distinct, not-yet-built mechanism from RB-4's Just
    /// token, so this method deliberately answers only for the Versioned
    /// half of the type until that lands.
    #[must_use]
    pub fn is_generation_token_authority(&self) -> bool {
        matches!(self, Surface::Versioned(versioned) if versioned.is_generation_token_authority())
    }
}

// ============================================================================
// Confidence.
// ============================================================================

/// Structural fact ([`Confidence::Exact`]) vs inferred call-graph evidence
/// ([`Confidence::Inferred`]). Carried on [`Anchor`]; edge-confidence itself
/// is enforced *structurally* by the `Edge` (Exact) / `CensusEdge`
/// (Inferred) type split in `crate::edge`, not by a mutable field there
/// (U-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Confidence {
    /// A structural fact: a parsed AST item, a classified recipe, a parsed
    /// runbook, a receipt chain head.
    Exact,
    /// Inferred evidence (the census call-graph) — never consulted by
    /// attestation logic (U-09).
    Inferred,
}

// ============================================================================
// AnchorKind — the R8 impl-type discriminant lives here.
// ============================================================================

/// A mirror of `ll_just::Class` as a structural attribute on
/// [`AnchorKind::Recipe`] (this crate never re-derives `ll_just`'s own
/// classification — it copies the already-computed class onto the anchor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RecipeClass {
    /// Read-only / observational (`ll_just::Class::Observe`).
    Observe,
    /// Runs quality gates (`ll_just::Class::Quality`).
    Quality,
    /// Operational, non-mutating-to-source (`ll_just::Class::Ops`).
    Ops,
    /// Mutates state (`ll_just::Class::Mutating`).
    Mutating,
    /// Requires an armed `factory.authorize.*` key (`ll_just::Class::Armed`).
    Armed,
    /// Unclassifiable / unknown (`ll_just::Class::Unknown`).
    Unknown,
}

impl RecipeClass {
    /// The wire tag folded into a `Recipe` anchor's [`AnchorKind::wire`].
    /// Stable — never changes once assigned (it feeds [`AnchorId`] framing
    /// transitively).
    #[must_use]
    pub fn wire(self) -> &'static str {
        match self {
            RecipeClass::Observe => "observe",
            RecipeClass::Quality => "quality",
            RecipeClass::Ops => "ops",
            RecipeClass::Mutating => "mutating",
            RecipeClass::Armed => "armed",
            RecipeClass::Unknown => "unknown",
        }
    }
}

/// The kind of node a coordinate names. Carries the **R8 impl-type
/// discriminant**: two `fn new` under `impl A`/`impl B` differ in
/// `self_ty`, so [`AnchorKind::wire`] (and therefore [`Locator::anchor_id`])
/// gives them distinct ids even though their outer tag and
/// `normalized_name` match.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AnchorKind {
    /// A free function.
    Fn,
    /// A method inside an `impl` block.
    Method {
        /// The receiver type's name (e.g. `"RepoAt"`).
        self_ty: String,
        /// The trait implemented, if any (e.g. `Some("SurfaceExtractor")`) —
        /// `None` for an inherent method.
        trait_: Option<String>,
    },
    /// A struct declaration.
    Struct,
    /// An enum declaration.
    Enum,
    /// A trait declaration.
    Trait,
    /// A module declaration.
    Mod,
    /// An `impl <trait_> for <self_ty>` block (or an inherent `impl` when
    /// `trait_` is `None`).
    ImplBlock {
        /// The type the block implements against.
        self_ty: String,
        /// The trait implemented, if any.
        trait_: Option<String>,
    },
    /// A `just` recipe, carrying its `ll_just` safety classification.
    Recipe {
        /// The recipe's safety class.
        class: RecipeClass,
    },
    /// A validated TOML FSM runbook.
    RunbookToml,
    /// A coarse markdown-runbook anchor.
    RunbookDoc,
    /// A `gates/receipts/<gate>/` chain head.
    ReceiptChainHead {
        /// The gate name (e.g. `"gate-ll-6"`).
        gate: String,
    },
    /// A census graph node — always paired with [`Confidence::Inferred`].
    CensusNode,
    /// A `#[cfg(...)]`-gated wrapper around another [`AnchorKind`] (an
    /// R8-consistent extension, `crates/ll-ultramap/src/extract/code.rs`
    /// fiber): `syn` parses every `#[cfg(...)]`-gated sibling item in a
    /// file regardless of which one the compiler would actually select for
    /// a given target (it never evaluates `cfg`), so two same-named,
    /// same-kind items gated by mutually exclusive predicates — e.g. a
    /// `#[cfg(target_os = "linux")]` / `#[cfg(not(target_os = "linux"))]`
    /// pair of same-named `fn`s — would otherwise collapse onto one
    /// [`AnchorId`] despite carrying genuinely different `content_digest`s.
    /// This variant folds the item's own `#[cfg(...)]` attribute(s) into
    /// the identity, exactly as [`AnchorKind::Method`]/[`AnchorKind::ImplBlock`]
    /// already do for `self_ty`/`trait_` — never a line number.
    CfgGated {
        /// The wrapped item's own kind (e.g. [`AnchorKind::Fn`]).
        base: Box<AnchorKind>,
        /// The item's `#[cfg(...)]` attribute(s), rendered as a
        /// normalized, deterministic predicate string — refactor-stable
        /// (a pure function of the attribute's own tokens; see
        /// `crates/ll-ultramap/src/extract/code.rs`'s `cfg_predicate` for
        /// why this is safe without leaking a byte position).
        cfg_predicate: String,
    },
}

impl AnchorKind {
    /// The wire tag folded into an anchor's [`AnchorId`] framing (see
    /// [`Locator::anchor_id`]). Every variant emits a distinct, stable
    /// prefix; variants carrying extra structural fields (the R8
    /// discriminant on [`AnchorKind::Method`]/[`AnchorKind::ImplBlock`])
    /// weave those fields in via a **nested** length-framed digest (see
    /// [`blake3_len_framed`]) so no sub-field boundary shift can collide
    /// with a different value — R2-2 applies recursively, not only at the
    /// outer `Locator` framing.
    #[must_use]
    pub fn wire(&self) -> String {
        match self {
            AnchorKind::Fn => "fn".to_string(),
            AnchorKind::Method { self_ty, trait_ } => {
                format!("method:{}", framed_pair_hex(self_ty, trait_.as_deref()))
            }
            AnchorKind::Struct => "struct".to_string(),
            AnchorKind::Enum => "enum".to_string(),
            AnchorKind::Trait => "trait".to_string(),
            AnchorKind::Mod => "mod".to_string(),
            AnchorKind::ImplBlock { self_ty, trait_ } => {
                format!("implblock:{}", framed_pair_hex(self_ty, trait_.as_deref()))
            }
            AnchorKind::Recipe { class } => format!("recipe:{}", class.wire()),
            AnchorKind::RunbookToml => "runbook_toml".to_string(),
            AnchorKind::RunbookDoc => "runbook_doc".to_string(),
            AnchorKind::ReceiptChainHead { gate } => format!("receipt_chain_head:{gate}"),
            AnchorKind::CensusNode => "census_node".to_string(),
            AnchorKind::CfgGated { base, cfg_predicate } => {
                format!("cfg_gated:{}", framed_pair_hex(&base.wire(), Some(cfg_predicate)))
            }
        }
    }
}

/// Folds a `(String, Option<String>)` pair into a stable hex digest via
/// [`blake3_len_framed`], plus an explicit "has trait" flag byte so
/// `(self_ty, None)` never collides with `(self_ty, Some(""))` — used by
/// [`AnchorKind::wire`] to keep the R8 discriminant collision-free even
/// though it is folded through a single string component of the outer
/// `Locator::anchor_id` framing.
fn framed_pair_hex(a: &str, b: Option<&str>) -> String {
    let has_b: u8 = u8::from(b.is_some());
    let b_bytes = b.unwrap_or("").as_bytes();
    let digest = blake3_len_framed(&[a.as_bytes(), b_bytes, &[has_b]]);
    hex_encode(&digest)
}

// ============================================================================
// Locator — the tuple that hashes into an AnchorId.
// ============================================================================

/// Where a coordinate lives: the tuple that hashes into its [`AnchorId`]
/// (via [`Locator::anchor_id`]). Deliberately does **not** carry a file
/// line-span or content — those live on [`Anchor`] as display/re-derive
/// hints, kept out of the id so a display-only detail never re-keys a
/// coordinate.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Locator {
    /// The Versioned/Live surface this coordinate lives on.
    pub surface: Surface,
    /// A stable path/module identifier for the coordinate's home (a
    /// repo-relative file path for code/just/runbook/receipt anchors, or a
    /// `crate::module`-style string) — folded into [`AnchorId`].
    pub module_path: String,
    /// The coordinate's normalized name (a function/recipe/runbook id) —
    /// folded into [`AnchorId`].
    pub normalized_name: String,
    /// The kind of node this coordinate names, including the R8 impl-type
    /// discriminant — folded into [`AnchorId`] via [`AnchorKind::wire`].
    pub kind: AnchorKind,
}

impl Locator {
    /// Derives this locator's stable [`AnchorId`]: a length-prefixed BLAKE3
    /// digest ([`blake3_len_framed`], R2-2) over `(surface.wire(),
    /// module_path, normalized_name, kind.wire())`. Pure and deterministic —
    /// the same `Locator` always yields the same id, on any run, on any
    /// machine.
    #[must_use]
    pub fn anchor_id(&self) -> AnchorId {
        let digest = blake3_len_framed(&[
            self.surface.wire().as_bytes(),
            self.module_path.as_bytes(),
            self.normalized_name.as_bytes(),
            self.kind.wire().as_bytes(),
        ]);
        AnchorId(digest)
    }
}

// ============================================================================
// AnchorId — the content-addressed coordinate id.
// ============================================================================

/// A content-addressed anchor id: 32 BLAKE3 bytes computed by
/// [`Locator::anchor_id`] via [`blake3_len_framed`]. `Display` and the serde
/// wire form are both the lowercase-hex encoding ([`AnchorId::to_hex`]) —
/// never the raw bytes — so an id is safe to embed in JSON/CLI output and a
/// filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnchorId([u8; 32]);

impl AnchorId {
    /// The raw 32 BLAKE3 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The lowercase-hex encoding of the id (64 characters) — the id's
    /// canonical text form; `Display`, serde, and CLI output all agree on
    /// it.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Parses a 64-character hex string (either case) back into an
    /// `AnchorId`, the inverse of [`AnchorId::to_hex`]. Used by this
    /// module's [`Deserialize`] impl.
    fn from_hex(s: &str) -> Result<Self, String> {
        if s.len() != 64 {
            return Err(format!(
                "anchor id must be exactly 64 hex characters, got {} in '{s}'",
                s.len()
            ));
        }
        let mut bytes = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            let pair = std::str::from_utf8(chunk)
                .map_err(|e| format!("invalid utf-8 in '{s}': {e}"))?;
            let byte = u8::from_str_radix(pair, 16)
                .map_err(|e| format!("invalid hex byte '{pair}' in '{s}': {e}"))?;
            bytes[i] = byte;
        }
        Ok(AnchorId(bytes))
    }
}

impl fmt::Display for AnchorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for AnchorId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for AnchorId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        AnchorId::from_hex(&raw).map_err(DeError::custom)
    }
}

/// Lowercase-hex encodes `bytes` (used by [`AnchorId::to_hex`] and the
/// [`AnchorKind::wire`] nested-framing helper `framed_pair_hex`).
/// `pub(crate)` so [`crate::extract::just`] can render its RB-4/r7
/// generation-token digest ([`blake3_len_framed`]) the same way every other
/// hex-rendered digest in this crate already is — one hex-encoding rule,
/// never a second copy.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // `write!` to a `String` is infallible; the result is deliberately
        // discarded via `let _ =` rather than `unwrap`/`expect` (both
        // denied outside tests).
        let _ = write!(out, "{byte:02x}");
    }
    out
}

// ============================================================================
// Span + Anchor.
// ============================================================================

/// A line span within a source file: a display/re-derive hint only, never
/// surface content (D-STORE) — an [`Anchor`] re-derives text from
/// [`Anchor::derivation_path`] plus this span, it never caches the text
/// itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    /// The first line of the region (1-indexed, inclusive).
    pub start_line: u32,
    /// The last line of the region (1-indexed, inclusive).
    pub end_line: u32,
}

/// A stable coordinate + derivation rule (D-STORE): the only cached datum is
/// [`Anchor::content_digest`], a re-derivable *fingerprint* used solely to
/// detect drift — **never** the region's content. There is deliberately no
/// `value`/`content`/`body`/`source_text`/`text` field on this type (see the
/// structural NO-value test in this module's suite, and the `compile_fail`
/// doctest below).
///
/// ```compile_fail
/// use ll_ultramap::anchor::Anchor;
/// fn bad(a: &Anchor) -> &str {
///     // `Anchor` has no `value` field — this does not compile, by design
///     // (D-STORE: derive-never-store).
///     &a.value
/// }
/// ```
///
/// # Forgery is inexpressible outside this module (L1#1/L3#3)
///
/// Every field is private and there is no public constructor — the
/// following fails to compile before any value is even considered:
///
/// ```compile_fail
/// use ll_ultramap::anchor::{Anchor, Confidence};
///
/// fn forge() -> Anchor {
///     // Every field named here is private; this is E0451/E0063, not a
///     // runtime refusal. The only constructor, `Anchor::new`, is
///     // `pub(crate)` and requires a `&DerivationToken` proving a real,
///     // fd-pinned `ReadCapability` was in scope.
///     Anchor { confidence: Confidence::Exact }
/// }
/// ```
///
/// Nor — and this is the vector four independent cross-family judges
/// actually exploited in S1009375, which construction-only reasoning missed
/// — can a caller MUTATE a legitimately-obtained anchor. Forging by
/// construction was never reachable; forging by *rewriting what an existing,
/// honestly-derived anchor claims to be* was. `locator` was `pub`, so this
/// compiled, and the invented coordinate then resolved `Fresh` (freshness
/// faithfully re-hashed the real, untouched derivation source and agreed):
///
/// ```compile_fail
/// # use ll_ultramap::extract::{CodeExtractor, SurfaceExtractor};
/// # use ll_ultramap::repo::RepoAt;
/// fn forge_by_mutation(repo: &RepoAt) {
///     let extractor = CodeExtractor::new();
///     let mut extraction = extractor.extract(repo).expect("a LEGITIMATE extraction");
///
///     // E0616 (private field) — `anchors` is `pub(crate)` and every
///     // `Anchor` field is private, so no `&mut Anchor` is reachable from
///     // outside this crate and there is no setter. Callers read through
///     // `Extraction::anchors()` (`&[Anchor]`) and `Anchor::locator()`
///     // (`&Locator`) — shared references only. The single externally
///     // reachable mutator, `Extraction::retain_anchors`, can only DROP
///     // anchors, never alter one (and dropping drives the audit redder,
///     // never greener).
///     extraction.anchors[0].locator.normalized_name = "a_symbol_that_does_not_exist".to_string();
/// }
/// ```
///
/// Nor can a caller manufacture one by deserializing crafted JSON —
/// `Anchor` implements `Serialize` (for CLI/audit output) but deliberately
/// **not** `Deserialize`:
///
/// ```compile_fail
/// use ll_ultramap::anchor::Anchor;
///
/// fn forge_from_json(json: &str) -> Anchor {
///     // E0277: the trait bound `Anchor: serde::Deserialize<'_>` is not
///     // satisfied — no production code path in this crate ever needs to
///     // parse an `Anchor` back from bytes (extractions reach
///     // `FederatedGraph::build` in-process, never via JSON).
///     serde_json::from_str(json).expect("must not type-check")
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Anchor {
    // ── EVERY field is private (RULING R-P0-1, S1009375) ──────────────────
    //
    // These four (`id`, `locator`, `source_path`, `content_digest`) were
    // `pub` for exactly one reason: the frozen P0 keystone oracles read them
    // as fields. That was not a design choice — it was a *freeze artifact*,
    // and it was load-bearing for a real HIGH: four independent cross-family
    // judges showed that a `pub locator` lets a caller take a LEGITIMATELY
    // extracted anchor, rewrite `locator.normalized_name` to name a symbol
    // that does not exist, hand it to `FederatedGraph::build`, and have the
    // invented coordinate resolve `Fresh` — freshness would faithfully
    // re-hash the real, untouched derivation source and agree.
    //
    // Construction was never the hole: [`Anchor::new`] is `pub(crate)`,
    // requires a [`crate::repo::DerivationToken`], and always derives `id`
    // from `locator` — so an `id`/`locator` disagreement is unconstructable.
    // MUTATION was the hole. Privatising the fields makes the attack
    // *inexpressible*: callers read through the accessors below and can only
    // ever hold a `&Locator`, never a `&mut` one.
    //
    // The oracles were migrated field-read → accessor-call under RULING
    // R-P0-1: their ACCESS PATH changed, not one assertion. A freeze pins
    // what must remain true, never which syntax the test reached through.
    id: AnchorId,
    locator: Locator,
    confidence: Confidence,
    source_path: String,
    source_span: Option<Span>,
    content_digest: [u8; 32],
    as_of: crate::repo::CommitId,
    provenance: crate::edge::Provenance,
    derivation_path: String,
    derivation_span: Option<Span>,
    // ── generation_token (RULING R-P0-2 r7, RB-4) ──────────────────────────
    //
    // `None` for every anchor [`Anchor::new`] constructs directly — additive
    // and non-breaking, so every pre-existing extractor call site (code/
    // runbook/receipt/census) compiles and behaves unchanged. Only
    // [`crate::extract::just::JustExtractor`] ever attaches `Some(_)` here,
    // via the [`Anchor::with_generation_token`] builder, for the surface
    // whose freshness authority is a token bound to a committed source
    // rather than a direct git-commit path-diff match
    // ([`VersionedSurface::is_generation_token_authority`]).
    generation_token: Option<String>,
}

impl Anchor {
    /// The only constructor. `pub(crate)` — unreachable from outside this
    /// crate — and requires `_token`, a real
    /// [`crate::repo::DerivationToken`] proving the caller actually holds a
    /// [`crate::repo::ReadCapability`] over the repository it claims to
    /// describe (L1#1/L3#3). `id` is always derived fresh from `locator`
    /// via [`Locator::anchor_id`], never accepted as an input — there is no
    /// way to construct an `Anchor` whose `id` disagrees with
    /// `locator.anchor_id()`.
    #[allow(clippy::too_many_arguments)]
    // `_token` is a zero-sized capability-proof marker (see
    // `crate::repo::DerivationToken`'s own doc) conventionally passed by
    // reference throughout this crate's extractor call chains, matching
    // every other `&DerivationToken` parameter — a deliberate, crate-wide
    // idiom, not a performance-sensitive path.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    #[must_use]
    pub(crate) fn new(
        locator: Locator,
        confidence: Confidence,
        source_path: String,
        source_span: Option<Span>,
        content_digest: [u8; 32],
        as_of: crate::repo::CommitId,
        provenance: crate::edge::Provenance,
        derivation_path: String,
        derivation_span: Option<Span>,
        _token: &crate::repo::DerivationToken,
    ) -> Anchor {
        let id = locator.anchor_id();
        Anchor {
            id,
            locator,
            confidence,
            source_path,
            source_span,
            content_digest,
            as_of,
            provenance,
            derivation_path,
            derivation_span,
            generation_token: None,
        }
    }

    /// Attaches a **generation-token** freshness authority (RULING R-P0-2
    /// r7/RB-4) to this already-constructed anchor. Additive and
    /// non-breaking by construction: every pre-existing [`Anchor::new`]
    /// call site compiles unchanged and yields `generation_token() == None`
    /// unless it explicitly opts in by chaining this builder. Only
    /// [`crate::extract::just`] calls this today — for exactly the recipe
    /// anchors whose freshness authority is a token bound to a committed
    /// justfile blob rather than a direct git-commit path-diff match against
    /// [`Anchor::source_path`] (see
    /// [`VersionedSurface::is_generation_token_authority`]). Consumes and
    /// returns `self` so a caller can chain it directly onto the value
    /// [`Anchor::new`] returns, mirroring this crate's existing
    /// builder-after-constructor idiom. `pub(crate)` — like [`Anchor::new`]
    /// itself, unreachable from outside this crate, so a caller can never
    /// forge a token onto an anchor it did not legitimately derive.
    #[must_use]
    pub(crate) fn with_generation_token(mut self, generation_token: Option<String>) -> Anchor {
        self.generation_token = generation_token;
        self
    }

    /// The content-addressed id, always equal to `self.locator().anchor_id()`
    /// — a structural invariant this module's tests enforce on every
    /// constructed sample.
    #[must_use]
    pub fn id(&self) -> AnchorId {
        self.id
    }

    /// Where this coordinate lives: the tuple that hashes into
    /// [`Anchor::id`].
    #[must_use]
    pub fn locator(&self) -> &Locator {
        &self.locator
    }

    /// Structural fact ([`Confidence::Exact`]) vs inferred call-graph
    /// evidence ([`Confidence::Inferred`]) — the latter is forbidden from
    /// attestation logic (U-09), enforced structurally by the
    /// `Edge`/`CensusEdge` type split in `crate::edge`, not by this field
    /// alone.
    #[must_use]
    pub fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// The repo-relative file this coordinate is *displayed* as living in —
    /// kept **out** of [`Anchor::id`] so moving a file does not re-key
    /// every anchor inside it (only [`Locator::module_path`] does that).
    /// May differ from [`Anchor::derivation_path`] (the file whose bytes
    /// actually formed [`Anchor::content_digest`]) — see this module's own
    /// "as-built amendment" doc for why the two are structurally distinct.
    #[must_use]
    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    /// A line-span display hint (kept out of the id for the same reason as
    /// [`Anchor::source_path`]) — genuinely absent (`None`) for coarse
    /// anchors that have no natural single span (e.g. a whole-file
    /// `RunbookDoc`).
    #[must_use]
    pub fn source_span(&self) -> Option<Span> {
        self.source_span
    }

    /// A BLAKE3 fingerprint of the normalized region's bytes — re-derivable
    /// ordering evidence used solely to detect drift, never the region's
    /// content (D-STORE).
    #[must_use]
    pub fn content_digest(&self) -> &[u8; 32] {
        &self.content_digest
    }

    /// The commit this coordinate was derived at (the Versioned freshness
    /// authority, D-TAXONOMY).
    #[must_use]
    pub fn as_of(&self) -> &crate::repo::CommitId {
        &self.as_of
    }

    /// Which extractor/surface produced this coordinate.
    #[must_use]
    pub fn provenance(&self) -> crate::edge::Provenance {
        self.provenance
    }

    /// The **exact** repo-relative file whose bytes formed
    /// [`Anchor::content_digest`] — the coordinate a freshness check
    /// re-reads and re-hashes. Structurally distinct from
    /// [`Anchor::source_path`] (a display hint that may legitimately name a
    /// different file, e.g. a census node's display path is the code file
    /// it describes, while its digest was formed from
    /// `docs/graph/graph.json`). A re-derivable *coordinate*, never surface
    /// content (D-STORE still holds).
    #[must_use]
    pub fn derivation_path(&self) -> &str {
        &self.derivation_path
    }

    /// The region within [`Anchor::derivation_path`] whose bytes formed
    /// [`Anchor::content_digest`] — `None` when the whole file was hashed
    /// (no natural single span, e.g. a receipt chain head keyed on an
    /// entire JSON document).
    #[must_use]
    pub fn derivation_span(&self) -> Option<Span> {
        self.derivation_span
    }

    /// The RULING R-P0-2 r7/RB-4 generation token binding this anchor's
    /// derived bytes to a committed source blob at `HEAD`, if any. `None`
    /// for every P0 surface except Just's token-classed recipes (see
    /// [`VersionedSurface::is_generation_token_authority`]) — and still
    /// `None` for a Just recipe whose justfile has no committed blob at
    /// `HEAD` at all (an untracked or altogether absent source; the honest
    /// r8 law is "no token, never `Fresh`", not "no token, refuse to
    /// build"). Never re-derived here: this accessor only exposes whatever
    /// [`Anchor::with_generation_token`] recorded at extraction time —
    /// re-derivation (recomputing the token from the current committed
    /// justfile blob and comparing) is `resolve`'s job, not this type's.
    #[must_use]
    pub fn generation_token(&self) -> Option<&str> {
        self.generation_token.as_deref()
    }
}

// ============================================================================
// blake3_len_framed — the R2-2 anti-collision primitive.
// ============================================================================

/// Computes a length-prefixed BLAKE3 digest over `parts` (R2-2): each part
/// is framed as an 8-byte little-endian length prefix followed by its raw
/// bytes, all fed into a single hasher before one `finalize()`. This makes
/// the digest resistant to concatenation-boundary collisions —
/// `("ab", "c")` and `("a", "bc")` hash to different values because the
/// length prefixes differ, even though the naive concatenation
/// `"ab" + "c" == "a" + "bc"` would not.
#[must_use]
pub(crate) fn blake3_len_framed(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hasher.update(&len.to_le_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

// ============================================================================
// digest_source_region / content_digest_of_region — the ONE crate-wide
// content-digest recomputation rule (SHO keystone freshness remediation).
// ============================================================================
//
// # Why this lives here, not in `resolve.rs`
//
// The live main-loop CONDUCT ruling (`state/ultramap/` freshness-positive-
// control remediation, 2026-07-12) found `resolve.rs::stamp_freshness`
// re-deriving [`Anchor::content_digest`] via its own private, inlined
// slice-then-hash pair while several extractors (`extract::code`,
// `extract::just`, `extract::receipt`, `extract::census`) independently
// computed `content_digest` from a totally different formula (an AST
// `Debug` rendering, a length-framed multi-field structural digest, ...) —
// two INDEPENDENT implementations of "what does this anchor's digest mean"
// that were never provably the same function, and in practice were not: a
// digest the re-deriver cannot reproduce is not a drift detector, so every
// anchor on every affected surface was permanently stamped
// [`crate::resolve::Freshness::StaleButAudited`], never any Fresh variant, even
// completely unmutated. [`content_digest_of_region`] closes this by being
// the SINGLE place either side may compute a content digest from: every P0
// extractor calls it on the raw bytes it read at
// [`Anchor::derivation_path`] (sliced to whatever [`Anchor::derivation_span`]
// it records), and `resolve.rs::stamp_freshness` re-derives by re-reading
// that same derivation source and calling this SAME function — never its
// own copy of the slice-then-hash logic.
//
// # The accepted, deliberate consequence: coarser-than-before granularity
// # on three surfaces, never a false `Fresh`
//
// [`content_digest_of_region`] hashes literal bytes, never a normalized or
// structurally-selected projection of them. Three extractors used to
// digest a NORMALIZED view (Code: an AST `Debug` rendering, immune to
// whitespace/comment changes; Just: a length-framed selection of a
// recipe's own fields, immune to unrelated recipes in the same dump;
// Census: a length-framed `(label, source_location)` pair, immune to
// unrelated nodes in the same census) — none of those normalized views are
// literal byte regions a re-deriver can reproduce from a file plus a line
// span, so switching to raw-byte hashing necessarily coarsens granularity
// on those three surfaces to whichever [`Span`] (or, for Code/Just/Census
// specifically, the WHOLE derivation file — `syn` spans need
// `proc-macro2`'s `span-locations` feature this crate's `Cargo.toml`
// boundary does not carry, and Just/Census dump/census JSON documents
// carry no per-record byte-offset data this crate has access to) each
// extractor's own `Anchor::derivation_span` names. A cosmetic edit
// ANYWHERE in that region — a whitespace change elsewhere in the same
// source file, an unrelated recipe/node's own edit in the same dump/
// census document — now marks every anchor sharing that region stale.
// This is the deliberately ACCEPTED direction: **over-reporting stale is
// conservative and safe; under-reporting (stale content silently served as
// `Fresh`) is the one failure mode this whole remediation exists to
// eliminate, and raw-byte re-derivability is the only way to guarantee it
// never recurs.**
//
// [`Anchor::id`] (identity) is entirely unaffected — it is a pure function
// of [`Locator`], never [`Anchor::content_digest`] — so this coarsening
// never causes two genuinely different anchors to collapse onto one id; it
// only means anchors that already share one derivation region now also
// share one drift fingerprint.

/// Slices `bytes` down to the region `span` names — the whole of `bytes`
/// when `span` is `None` (no natural single region, e.g. a whole file
/// digest). A [`Span`] is a 1-indexed, **inclusive** LINE range: `bytes` is
/// split on `b'\n'` (a line's own content never includes its trailing
/// newline byte), the `[start_line-1..=end_line-1]` slice is selected (an
/// `end_line` beyond the number of lines actually present is clamped to the
/// last available line — a since-shrunk file is an honest staleness signal
/// the digest mismatch will surface, never a panic), and the selected lines
/// are rejoined with a single `b'\n'` between each consecutive pair (never a
/// leading or trailing one). A malformed span (`start_line == 0`,
/// `start_line > end_line`, or `start_line` beyond the number of lines
/// present) yields an empty region — its hash will simply never equal a
/// real `content_digest`, correctly forcing `StaleButAudited` rather than
/// panicking.
#[must_use]
pub(crate) fn digest_source_region(bytes: &[u8], span: Option<Span>) -> Vec<u8> {
    let Some(span) = span else {
        return bytes.to_vec();
    };
    if span.start_line == 0 || span.start_line > span.end_line {
        return Vec::new();
    }
    let lines: Vec<&[u8]> = bytes.split(|byte| *byte == b'\n').collect();
    let start_idx = usize::try_from(span.start_line - 1).unwrap_or(usize::MAX);
    if start_idx >= lines.len() {
        return Vec::new();
    }
    let end_idx = usize::try_from(span.end_line - 1).unwrap_or(usize::MAX).min(lines.len() - 1);

    let mut region = Vec::with_capacity(bytes.len());
    for (offset, line) in lines[start_idx..=end_idx].iter().enumerate() {
        if offset > 0 {
            region.push(b'\n');
        }
        region.extend_from_slice(line);
    }
    region
}

/// The ONE crate-wide "content digest" recomputation rule every P0
/// extractor's [`Anchor::content_digest`] must be computed with, and the
/// SAME function [`crate::resolve::stamp_freshness`] re-derives with: the
/// plain (unframed — deliberately NOT [`blake3_len_framed`], which exists
/// for [`AnchorId`]/[`AnchorKind`] identity framing, a different job) BLAKE3
/// hash of [`digest_source_region`]'s output over `bytes` sliced to `span`.
/// See this section's own module-level doc comment for why every extractor
/// must call this exact function (never re-derive the formula independently)
/// and the deliberate, accepted granularity consequence of doing so.
#[must_use]
pub(crate) fn content_digest_of_region(bytes: &[u8], span: Option<Span>) -> [u8; 32] {
    *blake3::hash(&digest_source_region(bytes, span)).as_bytes()
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{
        blake3_len_framed, content_digest_of_region, digest_source_region, framed_pair_hex,
        hex_encode, Anchor, AnchorId, AnchorKind, Confidence, Locator, LiveSurface,
        MemorySubstrate, RecipeClass, Span, Surface, VersionedSurface,
    };
    use crate::edge::Provenance;
    use crate::repo::{CommitId, DerivationToken};
    use std::collections::{BTreeSet, HashSet};

    // ---- helpers -----------------------------------------------------

    fn sample_code_locator(name: &str) -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-memory/src/store.rs".to_string(),
            normalized_name: name.to_string(),
            kind: AnchorKind::Fn,
        }
    }

    fn method_locator(self_ty: &str, trait_: Option<&str>) -> Locator {
        Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/ll-memory/src/store.rs".to_string(),
            normalized_name: "new".to_string(),
            kind: AnchorKind::Method {
                self_ty: self_ty.to_string(),
                trait_: trait_.map(str::to_string),
            },
        }
    }

    /// The one place this module's tests build an [`Anchor`] — always via
    /// the real, token-gated [`Anchor::new`], never a fabricated value.
    /// [`DerivationToken::for_test`] is the documented `#[cfg(test)]`-only
    /// escape hatch (see `crate::repo`'s own doc) for exactly this: a
    /// fixture helper that needs an `Anchor` without standing up a full
    /// scratch git repository + `ReadCapability` for every test.
    #[allow(clippy::too_many_arguments)]
    fn build_anchor(
        locator: Locator,
        confidence: Confidence,
        source_path: &str,
        source_span: Option<Span>,
        content_digest: [u8; 32],
        as_of: &str,
        provenance: Provenance,
        derivation_path: &str,
        derivation_span: Option<Span>,
    ) -> Anchor {
        Anchor::new(
            locator,
            confidence,
            source_path.to_string(),
            source_span,
            content_digest,
            CommitId::parse(as_of).expect("valid fixture commit id"),
            provenance,
            derivation_path.to_string(),
            derivation_span,
            &DerivationToken::for_test(),
        )
    }

    /// A fully-populated sample [`Anchor`] for the structural/derive tests
    /// below.
    fn sample_anchor() -> Anchor {
        build_anchor(
            sample_code_locator("admit"),
            Confidence::Exact,
            "crates/ll-memory/src/store.rs",
            Some(Span { start_line: 12, end_line: 40 }),
            blake3_len_framed(&[b"fn admit() { /* normalized body */ }"]),
            "abcd1234",
            Provenance::CodeStructural,
            "crates/ll-memory/src/store.rs",
            Some(Span { start_line: 12, end_line: 40 }),
        )
    }

    // ---- Surface::wire golden table -----------------------------------

    #[test]
    fn surface_wire_versioned_code() {
        assert_eq!(Surface::Versioned(VersionedSurface::Code).wire(), "versioned:code");
    }

    #[test]
    fn surface_wire_versioned_just() {
        assert_eq!(Surface::Versioned(VersionedSurface::Just).wire(), "versioned:just");
    }

    #[test]
    fn surface_wire_versioned_runbook() {
        assert_eq!(
            Surface::Versioned(VersionedSurface::Runbook).wire(),
            "versioned:runbook"
        );
    }

    #[test]
    fn surface_wire_versioned_receipt() {
        assert_eq!(
            Surface::Versioned(VersionedSurface::Receipt).wire(),
            "versioned:receipt"
        );
    }

    #[test]
    fn surface_wire_versioned_graph() {
        assert_eq!(Surface::Versioned(VersionedSurface::Graph).wire(), "versioned:graph");
    }

    #[test]
    fn surface_wire_live_memory_hms() {
        assert_eq!(
            Surface::Live(LiveSurface::Memory(MemorySubstrate::Hms)).wire(),
            "live:memory:hms"
        );
    }

    #[test]
    fn surface_wire_live_memory_injection_db() {
        assert_eq!(
            Surface::Live(LiveSurface::Memory(MemorySubstrate::InjectionDb)).wire(),
            "live:memory:injection_db"
        );
    }

    #[test]
    fn surface_wire_live_memory_mempalace() {
        assert_eq!(
            Surface::Live(LiveSurface::Memory(MemorySubstrate::MemPalace)).wire(),
            "live:memory:mempalace"
        );
    }

    #[test]
    fn surface_wire_live_memory_obsidian_vault() {
        assert_eq!(
            Surface::Live(LiveSurface::Memory(MemorySubstrate::ObsidianVault)).wire(),
            "live:memory:obsidian_vault"
        );
    }

    #[test]
    fn surface_wire_live_loom() {
        assert_eq!(Surface::Live(LiveSurface::Loom).wire(), "live:loom");
    }

    #[test]
    fn surface_wire_live_variants_start_with_live_prefix() {
        let live = Surface::Live(LiveSurface::Memory(MemorySubstrate::ObsidianVault));
        assert!(live.wire().starts_with("live:"));
    }

    #[test]
    fn surface_wire_versioned_variants_start_with_versioned_prefix() {
        let versioned = Surface::Versioned(VersionedSurface::Code);
        assert!(versioned.wire().starts_with("versioned:"));
    }

    #[test]
    fn surface_wire_live_and_versioned_never_equal() {
        let live = Surface::Live(LiveSurface::Memory(MemorySubstrate::ObsidianVault));
        let versioned = Surface::Versioned(VersionedSurface::Code);
        assert_ne!(live.wire(), versioned.wire());
    }

    #[test]
    fn surface_wire_all_ten_variants_are_pairwise_distinct() {
        let all = [
            Surface::Versioned(VersionedSurface::Code).wire(),
            Surface::Versioned(VersionedSurface::Just).wire(),
            Surface::Versioned(VersionedSurface::Runbook).wire(),
            Surface::Versioned(VersionedSurface::Receipt).wire(),
            Surface::Versioned(VersionedSurface::Graph).wire(),
            Surface::Live(LiveSurface::Memory(MemorySubstrate::Hms)).wire(),
            Surface::Live(LiveSurface::Memory(MemorySubstrate::InjectionDb)).wire(),
            Surface::Live(LiveSurface::Memory(MemorySubstrate::MemPalace)).wire(),
            Surface::Live(LiveSurface::Memory(MemorySubstrate::ObsidianVault)).wire(),
            Surface::Live(LiveSurface::Loom).wire(),
        ];
        let unique: BTreeSet<&str> = all.iter().copied().collect();
        assert_eq!(unique.len(), all.len(), "every Surface wire string must be unique");
    }

    // ---- RecipeClass::wire ---------------------------------------------

    #[test]
    fn recipe_class_wire_all_six_variants_pairwise_distinct() {
        let all = [
            RecipeClass::Observe.wire(),
            RecipeClass::Quality.wire(),
            RecipeClass::Ops.wire(),
            RecipeClass::Mutating.wire(),
            RecipeClass::Armed.wire(),
            RecipeClass::Unknown.wire(),
        ];
        let unique: BTreeSet<&str> = all.iter().copied().collect();
        assert_eq!(unique.len(), 6);
    }

    #[test]
    fn recipe_class_wire_observe_is_stable() {
        assert_eq!(RecipeClass::Observe.wire(), "observe");
    }

    #[test]
    fn recipe_class_wire_armed_is_stable() {
        assert_eq!(RecipeClass::Armed.wire(), "armed");
    }

    // ---- AnchorKind::wire ------------------------------------------------

    #[test]
    fn anchor_kind_wire_fn() {
        assert_eq!(AnchorKind::Fn.wire(), "fn");
    }

    #[test]
    fn anchor_kind_wire_struct() {
        assert_eq!(AnchorKind::Struct.wire(), "struct");
    }

    #[test]
    fn anchor_kind_wire_enum() {
        assert_eq!(AnchorKind::Enum.wire(), "enum");
    }

    #[test]
    fn anchor_kind_wire_trait() {
        assert_eq!(AnchorKind::Trait.wire(), "trait");
    }

    #[test]
    fn anchor_kind_wire_mod() {
        assert_eq!(AnchorKind::Mod.wire(), "mod");
    }

    #[test]
    fn anchor_kind_wire_runbook_toml() {
        assert_eq!(AnchorKind::RunbookToml.wire(), "runbook_toml");
    }

    #[test]
    fn anchor_kind_wire_runbook_doc() {
        assert_eq!(AnchorKind::RunbookDoc.wire(), "runbook_doc");
    }

    #[test]
    fn anchor_kind_wire_census_node() {
        assert_eq!(AnchorKind::CensusNode.wire(), "census_node");
    }

    #[test]
    fn anchor_kind_wire_receipt_chain_head_includes_gate_name() {
        let kind = AnchorKind::ReceiptChainHead { gate: "gate-ll-6".to_string() };
        assert_eq!(kind.wire(), "receipt_chain_head:gate-ll-6");
    }

    #[test]
    fn anchor_kind_wire_recipe_includes_class_tag() {
        let kind = AnchorKind::Recipe { class: RecipeClass::Mutating };
        assert_eq!(kind.wire(), "recipe:mutating");
    }

    #[test]
    fn anchor_kind_wire_recipe_distinguishes_classes() {
        let observe = AnchorKind::Recipe { class: RecipeClass::Observe }.wire();
        let armed = AnchorKind::Recipe { class: RecipeClass::Armed }.wire();
        assert_ne!(observe, armed);
    }

    #[test]
    fn anchor_kind_wire_top_level_tags_are_pairwise_distinct() {
        let all = [
            AnchorKind::Fn.wire(),
            AnchorKind::Struct.wire(),
            AnchorKind::Enum.wire(),
            AnchorKind::Trait.wire(),
            AnchorKind::Mod.wire(),
            AnchorKind::RunbookToml.wire(),
            AnchorKind::RunbookDoc.wire(),
            AnchorKind::CensusNode.wire(),
        ];
        let unique: BTreeSet<String> = all.into_iter().collect();
        assert_eq!(unique.len(), 8);
    }

    // R8: the impl-type discriminant.
    #[test]
    fn anchor_kind_wire_r8_method_distinct_self_ty_distinct_wire() {
        let a = AnchorKind::Method { self_ty: "A".to_string(), trait_: None };
        let b = AnchorKind::Method { self_ty: "B".to_string(), trait_: None };
        assert_ne!(a.wire(), b.wire());
    }

    #[test]
    fn anchor_kind_wire_r8_method_same_shape_equal_wire() {
        let a1 = AnchorKind::Method { self_ty: "A".to_string(), trait_: None };
        let a2 = AnchorKind::Method { self_ty: "A".to_string(), trait_: None };
        assert_eq!(a1.wire(), a2.wire());
    }

    #[test]
    fn anchor_kind_wire_method_none_trait_differs_from_some_empty_trait() {
        let none = AnchorKind::Method { self_ty: "A".to_string(), trait_: None };
        let some_empty = AnchorKind::Method { self_ty: "A".to_string(), trait_: Some(String::new()) };
        assert_ne!(none.wire(), some_empty.wire());
    }

    #[test]
    fn anchor_kind_wire_r8_implblock_distinct_self_ty_distinct_wire() {
        let a = AnchorKind::ImplBlock { self_ty: "A".to_string(), trait_: Some("Display".to_string()) };
        let b = AnchorKind::ImplBlock { self_ty: "B".to_string(), trait_: Some("Display".to_string()) };
        assert_ne!(a.wire(), b.wire());
    }

    #[test]
    fn anchor_kind_wire_method_and_implblock_never_collide() {
        let m = AnchorKind::Method { self_ty: "A".to_string(), trait_: None };
        let i = AnchorKind::ImplBlock { self_ty: "A".to_string(), trait_: None };
        assert_ne!(m.wire(), i.wire());
    }

    #[test]
    fn anchor_kind_wire_fn_never_equals_method_wire() {
        let free_fn = AnchorKind::Fn;
        let method = AnchorKind::Method { self_ty: "A".to_string(), trait_: None };
        assert_ne!(free_fn.wire(), method.wire());
    }

    #[test]
    fn anchor_kind_wire_method_self_ty_containing_colon_does_not_collide() {
        // A naive "self_ty:trait" concatenation would let self_ty="A:B",
        // trait_=None collide with self_ty="A", trait_=Some("B"). The
        // nested length-framed digest must keep them distinct.
        let a = AnchorKind::Method { self_ty: "A:B".to_string(), trait_: None };
        let b = AnchorKind::Method { self_ty: "A".to_string(), trait_: Some("B".to_string()) };
        assert_ne!(a.wire(), b.wire());
    }

    // ---- CfgGated (the R8-consistent cfg-predicate discriminant) -------

    #[test]
    fn anchor_kind_wire_cfg_gated_differs_from_its_own_base() {
        let base = AnchorKind::Fn;
        let gated = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "target_os = \"linux\"".to_string() };
        assert_ne!(base.wire(), gated.wire());
    }

    #[test]
    fn anchor_kind_wire_cfg_gated_distinct_predicates_distinct_wire() {
        let linux = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "target_os = \"linux\"".to_string() };
        let not_linux = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "not(target_os = \"linux\")".to_string() };
        assert_ne!(linux.wire(), not_linux.wire());
    }

    #[test]
    fn anchor_kind_wire_cfg_gated_same_shape_equal_wire() {
        let a = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "unix".to_string() };
        let b = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "unix".to_string() };
        assert_eq!(a.wire(), b.wire());
    }

    #[test]
    fn anchor_kind_wire_cfg_gated_distinct_base_kinds_distinct_wire() {
        let fn_gated = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "unix".to_string() };
        let struct_gated = AnchorKind::CfgGated { base: Box::new(AnchorKind::Struct), cfg_predicate: "unix".to_string() };
        assert_ne!(fn_gated.wire(), struct_gated.wire());
    }

    #[test]
    fn anchor_kind_wire_cfg_gated_can_wrap_a_method_r8_discriminant() {
        let a = AnchorKind::CfgGated {
            base: Box::new(AnchorKind::Method { self_ty: "A".to_string(), trait_: None }),
            cfg_predicate: "unix".to_string(),
        };
        let b = AnchorKind::CfgGated {
            base: Box::new(AnchorKind::Method { self_ty: "B".to_string(), trait_: None }),
            cfg_predicate: "unix".to_string(),
        };
        assert_ne!(a.wire(), b.wire());
    }

    #[test]
    fn anchor_kind_wire_cfg_gated_never_collides_with_a_naive_concatenation_ambiguity() {
        // A naive "base_wire:predicate" concatenation would let
        // base=Fn.wire()="fn", predicate="x:y" collide against a
        // differently-shaped pair rendering to the same joined bytes.
        // The nested length-framed digest (shared with the R8 Method/
        // ImplBlock discriminant) must keep them distinct regardless.
        let a = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "x:y".to_string() };
        let b = AnchorKind::CfgGated { base: Box::new(AnchorKind::Fn), cfg_predicate: "x".to_string() };
        assert_ne!(a.wire(), b.wire());
    }

    #[test]
    fn anchor_kind_wire_cfg_gated_is_deterministic() {
        let kind = AnchorKind::CfgGated { base: Box::new(AnchorKind::Trait), cfg_predicate: "test".to_string() };
        assert_eq!(kind.wire(), kind.wire());
    }

    #[test]
    fn anchor_kind_cfg_gated_locator_yields_distinct_anchor_ids_for_distinct_predicates() {
        let base_locator = |kind: AnchorKind| Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "crates/x/src/socket.rs".to_string(),
            normalized_name: "verify_peer_uid".to_string(),
            kind,
        };
        let linux = base_locator(AnchorKind::CfgGated {
            base: Box::new(AnchorKind::Fn),
            cfg_predicate: "target_os = \"linux\"".to_string(),
        });
        let not_linux = base_locator(AnchorKind::CfgGated {
            base: Box::new(AnchorKind::Fn),
            cfg_predicate: "not(target_os = \"linux\")".to_string(),
        });
        assert_ne!(
            linux.anchor_id(),
            not_linux.anchor_id(),
            "two cfg-gated same-name/same-file/same-kind items must never collapse onto one AnchorId"
        );
    }

    // ---- framed_pair_hex (the R8 collision-safety primitive) -----------

    #[test]
    fn framed_pair_hex_is_64_hex_chars() {
        let h = framed_pair_hex("x", None);
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn framed_pair_hex_deterministic() {
        assert_eq!(framed_pair_hex("x", Some("y")), framed_pair_hex("x", Some("y")));
    }

    #[test]
    fn framed_pair_hex_none_differs_from_some_empty() {
        assert_ne!(framed_pair_hex("x", None), framed_pair_hex("x", Some("")));
    }

    #[test]
    fn framed_pair_hex_order_sensitive() {
        assert_ne!(framed_pair_hex("x", Some("y")), framed_pair_hex("y", Some("x")));
    }

    // ---- Locator::anchor_id ---------------------------------------------

    #[test]
    fn locator_anchor_id_deterministic_same_locator_same_id() {
        let l1 = sample_code_locator("admit");
        let l2 = sample_code_locator("admit");
        assert_eq!(l1.anchor_id(), l2.anchor_id());
    }

    #[test]
    fn locator_anchor_id_changes_with_surface() {
        let mut l = sample_code_locator("admit");
        let base = l.anchor_id();
        l.surface = Surface::Versioned(VersionedSurface::Just);
        assert_ne!(base, l.anchor_id());
    }

    #[test]
    fn locator_anchor_id_changes_with_module_path() {
        let mut l = sample_code_locator("admit");
        let base = l.anchor_id();
        l.module_path = "crates/ll-memory/src/graph.rs".to_string();
        assert_ne!(base, l.anchor_id());
    }

    #[test]
    fn locator_anchor_id_changes_with_normalized_name() {
        let l1 = sample_code_locator("admit");
        let l2 = sample_code_locator("evict");
        assert_ne!(l1.anchor_id(), l2.anchor_id());
    }

    #[test]
    fn locator_anchor_id_changes_with_kind() {
        let mut l = sample_code_locator("admit");
        let base = l.anchor_id();
        l.kind = AnchorKind::Struct;
        assert_ne!(base, l.anchor_id());
    }

    #[test]
    fn locator_anchor_id_r8_two_methods_different_self_ty_distinct_ids() {
        let a = method_locator("A", None);
        let b = method_locator("B", None);
        assert_ne!(a.anchor_id(), b.anchor_id());
    }

    #[test]
    fn locator_anchor_id_r8_two_methods_same_shape_equal_ids() {
        let a1 = method_locator("A", Some("Display"));
        let a2 = method_locator("A", Some("Display"));
        assert_eq!(a1.anchor_id(), a2.anchor_id());
    }

    #[test]
    fn locator_anchor_id_free_fn_new_differs_from_method_new() {
        let free_fn = sample_code_locator("new");
        let method = method_locator("A", None);
        assert_ne!(free_fn.anchor_id(), method.anchor_id());
    }

    #[test]
    fn locator_ord_total_supports_btreeset_dedupe() {
        let mut set: BTreeSet<Locator> = BTreeSet::new();
        set.insert(sample_code_locator("admit"));
        set.insert(sample_code_locator("admit"));
        set.insert(sample_code_locator("evict"));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn locator_hash_total_supports_hashset_dedupe() {
        let mut set: HashSet<Locator> = HashSet::new();
        set.insert(sample_code_locator("admit"));
        set.insert(sample_code_locator("admit"));
        set.insert(method_locator("A", None));
        assert_eq!(set.len(), 2);
    }

    // ---- blake3_len_framed: the R2-2 anti-collision primitive ----------

    #[test]
    fn blake3_len_framed_boundary_shift_ab_c_vs_a_bc() {
        let left = blake3_len_framed(&[b"ab", b"c"]);
        let right = blake3_len_framed(&[b"a", b"bc"]);
        assert_ne!(left, right, "naive concatenation would collide; framing must not");
    }

    #[test]
    fn blake3_len_framed_full_four_tuple_boundary_shift() {
        // Mirrors the four Locator components: shifting one byte across a
        // component boundary must change the digest.
        let left = blake3_len_framed(&[b"versioned:code", b"a", b"bc", b"fn"]);
        let right = blake3_len_framed(&[b"versioned:code", b"ab", b"c", b"fn"]);
        assert_ne!(left, right);
    }

    #[test]
    fn blake3_len_framed_empty_parts_is_deterministic() {
        assert_eq!(blake3_len_framed(&[]), blake3_len_framed(&[]));
    }

    #[test]
    fn blake3_len_framed_order_matters() {
        let forward = blake3_len_framed(&[b"one", b"two"]);
        let reversed = blake3_len_framed(&[b"two", b"one"]);
        assert_ne!(forward, reversed);
    }

    #[test]
    fn blake3_len_framed_is_32_bytes() {
        assert_eq!(blake3_len_framed(&[b"anything"]).len(), 32);
    }

    #[test]
    fn blake3_len_framed_same_input_same_output() {
        let a = blake3_len_framed(&[b"x", b"y", b"z"]);
        let b = blake3_len_framed(&[b"x", b"y", b"z"]);
        assert_eq!(a, b);
    }

    #[test]
    fn blake3_len_framed_empty_string_part_differs_from_no_part() {
        let with_empty = blake3_len_framed(&[b"a", b""]);
        let without = blake3_len_framed(&[b"a"]);
        assert_ne!(with_empty, without);
    }

    #[test]
    fn blake3_len_framed_single_byte_difference_changes_digest() {
        let a = blake3_len_framed(&[b"hello"]);
        let b = blake3_len_framed(&[b"hellp"]);
        assert_ne!(a, b);
    }

    // ---- AnchorId: hex round-trip, Display, serde -----------------------

    #[test]
    fn anchor_id_hex_round_trip() {
        let id = sample_code_locator("admit").anchor_id();
        let hex = id.to_hex();
        let parsed = AnchorId::from_hex(&hex).expect("round-trip parse must succeed");
        assert_eq!(id, parsed);
    }

    #[test]
    fn anchor_id_hex_is_64_lowercase_chars() {
        let id = sample_code_locator("admit").anchor_id();
        let hex = id.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn anchor_id_from_hex_rejects_short_string() {
        assert!(AnchorId::from_hex("abcd").is_err());
    }

    #[test]
    fn anchor_id_from_hex_rejects_long_string() {
        let too_long = "a".repeat(65);
        assert!(AnchorId::from_hex(&too_long).is_err());
    }

    #[test]
    fn anchor_id_from_hex_rejects_non_hex_character() {
        let bogus = "z".repeat(64);
        assert!(AnchorId::from_hex(&bogus).is_err());
    }

    #[test]
    fn anchor_id_from_hex_accepts_uppercase() {
        let id = sample_code_locator("admit").anchor_id();
        let upper = id.to_hex().to_uppercase();
        let parsed = AnchorId::from_hex(&upper).expect("uppercase hex must parse");
        assert_eq!(id, parsed);
    }

    #[test]
    fn anchor_id_display_matches_to_hex() {
        let id = sample_code_locator("admit").anchor_id();
        assert_eq!(id.to_string(), id.to_hex());
    }

    #[test]
    fn anchor_id_serde_round_trip_json() {
        let id = sample_code_locator("admit").anchor_id();
        let json = serde_json::to_string(&id).expect("serialize must succeed");
        let back: AnchorId = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(id, back);
    }

    #[test]
    fn anchor_id_serde_wire_form_is_a_json_string() {
        let id = sample_code_locator("admit").anchor_id();
        let value = serde_json::to_value(id).expect("serialize must succeed");
        assert!(value.is_string(), "AnchorId must serialize as a hex string, not an array");
    }

    #[test]
    fn anchor_id_serde_rejects_malformed_hex() {
        let bad = serde_json::Value::String("not-hex".repeat(8));
        let result: Result<AnchorId, _> = serde_json::from_value(bad);
        assert!(result.is_err());
    }

    #[test]
    fn anchor_id_ord_total_supports_sorting() {
        let mut ids = [
            sample_code_locator("zeta").anchor_id(),
            sample_code_locator("alpha").anchor_id(),
            sample_code_locator("mid").anchor_id(),
        ];
        ids.sort();
        assert!(ids.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn anchor_id_hash_total_supports_hashset_dedupe() {
        let mut set: HashSet<AnchorId> = HashSet::new();
        set.insert(sample_code_locator("admit").anchor_id());
        set.insert(sample_code_locator("admit").anchor_id());
        set.insert(sample_code_locator("evict").anchor_id());
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn anchor_id_equal_locators_equal_ids() {
        assert_eq!(
            sample_code_locator("admit").anchor_id(),
            sample_code_locator("admit").anchor_id()
        );
    }

    #[test]
    fn anchor_id_different_locators_different_ids() {
        assert_ne!(
            sample_code_locator("admit").anchor_id(),
            sample_code_locator("evict").anchor_id()
        );
    }

    #[test]
    fn anchor_id_as_bytes_matches_hex() {
        let id = sample_code_locator("admit").anchor_id();
        assert_eq!(hex_encode(id.as_bytes()), id.to_hex());
    }

    // ---- Span ------------------------------------------------------------

    #[test]
    fn span_fields_are_directly_accessible() {
        let span = Span { start_line: 10, end_line: 20 };
        assert_eq!(span.start_line, 10);
        assert_eq!(span.end_line, 20);
    }

    #[test]
    fn span_serde_round_trip() {
        let span = Span { start_line: 5, end_line: 9 };
        let json = serde_json::to_string(&span).expect("serialize must succeed");
        let back: Span = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(span, back);
    }

    #[test]
    fn span_is_copy() {
        let span = Span { start_line: 1, end_line: 1 };
        let copied = span;
        // Both remain usable: Span is Copy, not moved-from.
        assert_eq!(span, copied);
    }

    #[test]
    fn span_single_line_span_start_equals_end() {
        let span = Span { start_line: 42, end_line: 42 };
        assert_eq!(span.start_line, span.end_line);
    }

    // ---- Confidence --------------------------------------------------

    #[test]
    fn confidence_exact_ne_inferred() {
        assert_ne!(Confidence::Exact, Confidence::Inferred);
    }

    #[test]
    fn confidence_is_copy_and_clone() {
        let c = Confidence::Exact;
        let cloned = c;
        assert_eq!(c, cloned);
    }

    #[test]
    fn confidence_serde_round_trip() {
        let json = serde_json::to_string(&Confidence::Inferred).expect("serialize must succeed");
        let back: Confidence = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(back, Confidence::Inferred);
    }

    // ---- hex_encode -------------------------------------------------

    #[test]
    fn hex_encode_empty_slice_is_empty_string() {
        assert_eq!(hex_encode(&[]), "");
    }

    #[test]
    fn hex_encode_single_byte() {
        assert_eq!(hex_encode(&[0xAB]), "ab");
    }

    #[test]
    fn hex_encode_zero_byte_pads_two_digits() {
        assert_eq!(hex_encode(&[0x00]), "00");
    }

    #[test]
    fn hex_encode_max_byte() {
        assert_eq!(hex_encode(&[0xFF]), "ff");
    }

    #[test]
    fn hex_encode_multi_byte_sequence() {
        assert_eq!(hex_encode(&[0x01, 0x02, 0x0A]), "01020a");
    }

    // ---- Locator/Surface/AnchorKind serde round-trips -------------------

    #[test]
    fn locator_serde_round_trip() {
        let l = sample_code_locator("admit");
        let json = serde_json::to_string(&l).expect("serialize must succeed");
        let back: Locator = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(l, back);
    }

    #[test]
    fn surface_serde_round_trip_versioned() {
        let s = Surface::Versioned(VersionedSurface::Receipt);
        let json = serde_json::to_string(&s).expect("serialize must succeed");
        let back: Surface = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(s, back);
    }

    #[test]
    fn surface_serde_round_trip_live() {
        let s = Surface::Live(LiveSurface::Memory(MemorySubstrate::MemPalace));
        let json = serde_json::to_string(&s).expect("serialize must succeed");
        let back: Surface = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(s, back);
    }

    #[test]
    fn anchor_kind_serde_round_trip_method() {
        let k = AnchorKind::Method { self_ty: "RepoAt".to_string(), trait_: None };
        let json = serde_json::to_string(&k).expect("serialize must succeed");
        let back: AnchorKind = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(k, back);
    }

    #[test]
    fn anchor_kind_serde_round_trip_recipe() {
        let k = AnchorKind::Recipe { class: RecipeClass::Armed };
        let json = serde_json::to_string(&k).expect("serialize must succeed");
        let back: AnchorKind = serde_json::from_str(&json).expect("deserialize must succeed");
        assert_eq!(k, back);
    }

    // ---- module_path/name ordering sanity (non-fitted behavioural checks) --

    #[test]
    fn locator_anchor_id_is_order_sensitive_across_module_path_and_name() {
        // Swapping module_path and normalized_name content across two
        // locators must not accidentally produce the same id.
        let l1 = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "a".to_string(),
            normalized_name: "bc".to_string(),
            kind: AnchorKind::Fn,
        };
        let l2 = Locator {
            surface: Surface::Versioned(VersionedSurface::Code),
            module_path: "ab".to_string(),
            normalized_name: "c".to_string(),
            kind: AnchorKind::Fn,
        };
        assert_ne!(l1.anchor_id(), l2.anchor_id());
    }

    #[test]
    fn recipe_class_variants_all_reachable_via_anchor_kind() {
        let classes = [
            RecipeClass::Observe,
            RecipeClass::Quality,
            RecipeClass::Ops,
            RecipeClass::Mutating,
            RecipeClass::Armed,
            RecipeClass::Unknown,
        ];
        let wires: BTreeSet<String> = classes
            .into_iter()
            .map(|class| AnchorKind::Recipe { class }.wire())
            .collect();
        assert_eq!(wires.len(), 6, "each RecipeClass must yield a distinct Recipe wire");
    }

    // ---- Anchor: the D-STORE structural laws + L1#1/L3#3 forgery closure --

    #[test]
    fn anchor_no_value_field_structural_serde_json() {
        let anchor = sample_anchor();
        let value = serde_json::to_value(&anchor).expect("serialize must succeed");
        let obj = value.as_object().expect("Anchor must serialize as a JSON object");
        for forbidden in ["value", "content", "body", "source_text", "text"] {
            assert!(
                !obj.contains_key(forbidden),
                "Anchor must never carry a '{forbidden}' key (D-STORE derive-never-store)"
            );
        }
    }

    #[test]
    fn anchor_id_matches_locator_anchor_id_invariant() {
        let anchor = sample_anchor();
        assert_eq!(anchor.id(), anchor.locator().anchor_id());
    }

    #[test]
    fn anchor_content_digest_never_equals_raw_source_path_bytes() {
        let anchor = sample_anchor();
        assert_ne!(&anchor.content_digest()[..], anchor.source_path().as_bytes());
    }

    #[test]
    fn anchor_content_digest_is_32_bytes() {
        let anchor = sample_anchor();
        assert_eq!(anchor.content_digest().len(), 32);
    }

    #[test]
    fn anchor_serialization_is_deterministic_across_two_independently_built_equal_anchors() {
        // `Anchor` intentionally has no `Deserialize` impl (see this
        // module's "as-built amendment" doc), so a classic
        // serialize-then-deserialize round trip is not expressible; this
        // instead proves the same meaningful property the old round-trip
        // test did — serialization faithfully and deterministically
        // reflects every field — by building two independent instances
        // from identical inputs and checking their JSON agrees exactly.
        let a = sample_anchor();
        let b = sample_anchor();
        assert_eq!(serde_json::to_value(&a).expect("serialize a"), serde_json::to_value(&b).expect("serialize b"));
    }

    #[test]
    fn anchor_serialized_json_carries_every_public_accessor_value() {
        let anchor = sample_anchor();
        let value = serde_json::to_value(&anchor).expect("serialize");
        let obj = value.as_object().expect("object");
        assert!(obj.contains_key("id"));
        assert!(obj.contains_key("locator"));
        assert!(obj.contains_key("confidence"));
        assert!(obj.contains_key("source_path"));
        assert!(obj.contains_key("content_digest"));
        assert!(obj.contains_key("as_of"));
        assert!(obj.contains_key("provenance"));
        assert!(obj.contains_key("derivation_path"));
        assert!(obj.contains_key("derivation_span"));
        assert!(
            obj.contains_key("generation_token"),
            "RB-4/r7: generation_token must serialize even when None (as JSON null), never be dropped"
        );
    }

    #[test]
    fn anchor_confidence_field_reachable_and_matches_construction() {
        let anchor = sample_anchor();
        assert_eq!(anchor.confidence(), Confidence::Exact);
    }

    #[test]
    fn anchor_provenance_field_reachable_and_matches_construction() {
        let anchor = sample_anchor();
        assert_eq!(anchor.provenance(), Provenance::CodeStructural);
    }

    #[test]
    fn anchor_as_of_field_reachable_and_matches_construction() {
        let anchor = sample_anchor();
        assert_eq!(anchor.as_of().as_str(), "abcd1234");
    }

    #[test]
    fn anchor_source_span_can_be_none_for_coarse_anchors() {
        let anchor = build_anchor(
            sample_code_locator("whole_file_doc"),
            Confidence::Exact,
            "docs/RUNBOOK.md",
            None,
            blake3_len_framed(&[b"whole runbook doc"]),
            "abcd1234",
            Provenance::RunbookFsm,
            "docs/RUNBOOK.md",
            None,
        );
        assert!(anchor.source_span().is_none());
    }

    #[test]
    fn anchor_source_span_can_be_some_for_precise_anchors() {
        let anchor = sample_anchor();
        assert_eq!(anchor.source_span(), Some(Span { start_line: 12, end_line: 40 }));
    }

    #[test]
    fn anchor_two_distinct_locators_yield_distinct_anchor_ids() {
        let a1 = build_anchor(
            sample_code_locator("admit"),
            Confidence::Exact,
            "crates/ll-memory/src/store.rs",
            None,
            blake3_len_framed(&[b"admit body"]),
            "abcd1234",
            Provenance::CodeStructural,
            "crates/ll-memory/src/store.rs",
            None,
        );
        let a2 = build_anchor(
            sample_code_locator("evict"),
            Confidence::Exact,
            "crates/ll-memory/src/store.rs",
            None,
            blake3_len_framed(&[b"evict body"]),
            "abcd1234",
            Provenance::CodeStructural,
            "crates/ll-memory/src/store.rs",
            None,
        );
        assert_ne!(a1.id(), a2.id());
    }

    #[test]
    fn anchor_clone_preserves_equality() {
        let anchor = sample_anchor();
        let cloned = anchor.clone();
        assert_eq!(anchor, cloned);
    }

    // ---- derivation_path / derivation_span (the L1#1/L3#3 keystone field) --

    #[test]
    fn anchor_derivation_path_can_differ_from_source_path() {
        // The motivating case: a census node's display source_path is the
        // code file it describes, but the bytes that formed its
        // content_digest came from docs/graph/graph.json itself.
        let anchor = build_anchor(
            Locator {
                surface: Surface::Versioned(VersionedSurface::Graph),
                module_path: "docs/graph/graph.json".to_string(),
                normalized_name: "some_node".to_string(),
                kind: AnchorKind::CensusNode,
            },
            Confidence::Inferred,
            "crates/ll-memory/src/store.rs",
            None,
            blake3_len_framed(&[b"node payload"]),
            "abcd1234",
            Provenance::GraphCensus,
            "docs/graph/graph.json",
            None,
        );
        assert_eq!(anchor.source_path(), "crates/ll-memory/src/store.rs");
        assert_eq!(anchor.derivation_path(), "docs/graph/graph.json");
        assert_ne!(anchor.source_path(), anchor.derivation_path());
    }

    #[test]
    fn anchor_derivation_path_matches_source_path_for_a_directly_hashed_surface() {
        // The common case (code/just/runbook/receipt): the file displayed
        // IS the file hashed.
        let anchor = sample_anchor();
        assert_eq!(anchor.source_path(), anchor.derivation_path());
    }

    #[test]
    fn anchor_derivation_span_can_be_none_when_the_whole_file_was_hashed() {
        let anchor = build_anchor(
            sample_code_locator("chain_head"),
            Confidence::Exact,
            "gates/receipts/gate-ll-6/",
            None,
            blake3_len_framed(&[b"whole receipt json"]),
            "abcd1234",
            Provenance::ReceiptChain,
            "gates/receipts/gate-ll-6/receipt.json",
            None,
        );
        assert!(anchor.derivation_span().is_none());
    }

    #[test]
    fn anchor_derivation_span_can_be_some_and_differ_from_source_span() {
        let anchor = build_anchor(
            sample_code_locator("precise"),
            Confidence::Exact,
            "crates/x/src/lib.rs",
            Some(Span { start_line: 1, end_line: 1 }),
            blake3_len_framed(&[b"region"]),
            "abcd1234",
            Provenance::CodeStructural,
            "crates/x/src/lib.rs",
            Some(Span { start_line: 40, end_line: 60 }),
        );
        assert_eq!(anchor.source_span(), Some(Span { start_line: 1, end_line: 1 }));
        assert_eq!(anchor.derivation_span(), Some(Span { start_line: 40, end_line: 60 }));
    }

    #[test]
    fn anchor_derivation_path_is_never_empty_for_a_constructed_sample() {
        let anchor = sample_anchor();
        assert!(!anchor.derivation_path().is_empty());
    }

    #[test]
    fn anchor_new_always_derives_id_from_locator_even_when_locators_are_deeply_nested() {
        let locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Runbook),
            module_path: "loom-lattice/runbooks/deep/nested/path.toml".to_string(),
            normalized_name: "state_machine".to_string(),
            kind: AnchorKind::RunbookToml,
        };
        let expected_id = locator.anchor_id();
        let anchor = build_anchor(
            locator,
            Confidence::Exact,
            "loom-lattice/runbooks/deep/nested/path.toml",
            None,
            blake3_len_framed(&[b"toml body"]),
            "deadbeef",
            Provenance::RunbookFsm,
            "loom-lattice/runbooks/deep/nested/path.toml",
            None,
        );
        assert_eq!(anchor.id(), expected_id);
    }

    #[test]
    fn anchor_accessors_are_all_reachable_and_agree_with_construction_inputs() {
        let locator = sample_code_locator("full_coverage");
        let anchor = build_anchor(
            locator.clone(),
            Confidence::Inferred,
            "display/path.rs",
            Some(Span { start_line: 3, end_line: 9 }),
            blake3_len_framed(&[b"full coverage payload"]),
            "cafebabe",
            Provenance::JustClassify,
            "derive/path.rs",
            Some(Span { start_line: 100, end_line: 120 }),
        );
        assert_eq!(anchor.locator(), &locator);
        assert_eq!(anchor.confidence(), Confidence::Inferred);
        assert_eq!(anchor.source_path(), "display/path.rs");
        assert_eq!(anchor.source_span(), Some(Span { start_line: 3, end_line: 9 }));
        assert_eq!(anchor.as_of().as_str(), "cafebabe");
        assert_eq!(anchor.provenance(), Provenance::JustClassify);
        assert_eq!(anchor.derivation_path(), "derive/path.rs");
        assert_eq!(anchor.derivation_span(), Some(Span { start_line: 100, end_line: 120 }));
    }

    #[test]
    fn anchor_debug_format_is_nonempty() {
        let anchor = sample_anchor();
        assert!(!format!("{anchor:?}").is_empty());
    }

    #[test]
    fn anchor_equality_is_sensitive_to_derivation_path() {
        let a = build_anchor(
            sample_code_locator("eq-check"),
            Confidence::Exact,
            "same/display.rs",
            None,
            blake3_len_framed(&[b"same digest"]),
            "abcd1234",
            Provenance::CodeStructural,
            "derive/one.rs",
            None,
        );
        let b = build_anchor(
            sample_code_locator("eq-check"),
            Confidence::Exact,
            "same/display.rs",
            None,
            blake3_len_framed(&[b"same digest"]),
            "abcd1234",
            Provenance::CodeStructural,
            "derive/two.rs",
            None,
        );
        assert_ne!(a, b, "two anchors differing only in derivation_path must not be equal");
    }

    // ---- generation_token / with_generation_token (RULING R-P0-2 r7/RB-4) --

    #[test]
    fn anchor_generation_token_defaults_to_none() {
        let anchor = sample_anchor();
        assert_eq!(anchor.generation_token(), None, "Anchor::new alone must never invent a generation token");
    }

    #[test]
    fn anchor_with_generation_token_some_is_reachable_via_the_accessor() {
        let anchor = sample_anchor().with_generation_token(Some("deadbeefcafe".to_string()));
        assert_eq!(anchor.generation_token(), Some("deadbeefcafe"));
    }

    #[test]
    fn anchor_with_generation_token_none_stays_none() {
        let anchor = sample_anchor().with_generation_token(None);
        assert_eq!(anchor.generation_token(), None);
    }

    #[test]
    fn anchor_with_generation_token_overwrites_a_prior_some_with_a_later_none() {
        // The builder always REPLACES, never merges/accumulates -- calling
        // it twice must leave exactly the last value in effect.
        let anchor = sample_anchor().with_generation_token(Some("first".to_string())).with_generation_token(None);
        assert_eq!(anchor.generation_token(), None);
    }

    #[test]
    fn anchor_with_generation_token_overwrites_a_prior_some_with_a_later_some() {
        let anchor = sample_anchor()
            .with_generation_token(Some("first".to_string()))
            .with_generation_token(Some("second".to_string()));
        assert_eq!(anchor.generation_token(), Some("second"));
    }

    #[test]
    fn anchor_with_generation_token_does_not_change_id() {
        let base = sample_anchor();
        let expected_id = base.id();
        let with_token = base.with_generation_token(Some("token-value".to_string()));
        assert_eq!(
            with_token.id(),
            expected_id,
            "attaching a generation token must never perturb the locator-derived AnchorId"
        );
    }

    #[test]
    fn anchor_with_generation_token_does_not_change_content_digest() {
        let base = sample_anchor();
        let expected_digest = *base.content_digest();
        let with_token = base.with_generation_token(Some("token-value".to_string()));
        assert_eq!(
            *with_token.content_digest(),
            expected_digest,
            "attaching a generation token must never perturb content_digest -- it is a distinct \
             freshness coordinate, not a replacement for the drift fingerprint"
        );
    }

    #[test]
    fn anchor_with_generation_token_does_not_change_source_or_derivation_paths() {
        let base = sample_anchor();
        let source = base.source_path().to_string();
        let derivation = base.derivation_path().to_string();
        let with_token = base.with_generation_token(Some("token-value".to_string()));
        assert_eq!(with_token.source_path(), source);
        assert_eq!(with_token.derivation_path(), derivation);
    }

    #[test]
    fn anchor_generation_token_serializes_as_null_when_absent() {
        let anchor = sample_anchor();
        let value = serde_json::to_value(&anchor).expect("serialize");
        assert_eq!(value.get("generation_token"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn anchor_generation_token_serializes_as_a_string_when_present() {
        let anchor = sample_anchor().with_generation_token(Some("abc123".to_string()));
        let value = serde_json::to_value(&anchor).expect("serialize");
        assert_eq!(value.get("generation_token"), Some(&serde_json::Value::String("abc123".to_string())));
    }

    #[test]
    fn anchor_equality_is_sensitive_to_generation_token() {
        let a = sample_anchor().with_generation_token(Some("token-a".to_string()));
        let b = sample_anchor().with_generation_token(Some("token-b".to_string()));
        assert_ne!(a, b, "two otherwise-identical anchors differing only in generation_token must not be equal");
    }

    #[test]
    fn anchor_equality_holds_when_generation_token_matches() {
        let a = sample_anchor().with_generation_token(Some("same-token".to_string()));
        let b = sample_anchor().with_generation_token(Some("same-token".to_string()));
        assert_eq!(a, b);
    }

    #[test]
    fn anchor_with_generation_token_clone_preserves_the_token() {
        let anchor = sample_anchor().with_generation_token(Some("cloneable".to_string()));
        let cloned = anchor.clone();
        assert_eq!(cloned.generation_token(), Some("cloneable"));
    }

    // ======================================================================
    // digest_source_region / content_digest_of_region — the ONE crate-wide
    // content-digest recomputation rule.
    // ======================================================================

    #[test]
    fn digest_source_region_none_span_returns_the_whole_input() {
        let bytes = b"line one\nline two\nline three";
        assert_eq!(digest_source_region(bytes, None), bytes.to_vec());
    }

    #[test]
    fn digest_source_region_single_line_span() {
        let bytes = b"line one\nline two\nline three";
        let span = Span { start_line: 2, end_line: 2 };
        assert_eq!(digest_source_region(bytes, Some(span)), b"line two".to_vec());
    }

    #[test]
    fn digest_source_region_multi_line_span_joins_with_a_single_newline_between_lines() {
        let bytes = b"a\nb\nc\nd";
        let span = Span { start_line: 2, end_line: 3 };
        assert_eq!(digest_source_region(bytes, Some(span)), b"b\nc".to_vec());
    }

    #[test]
    fn digest_source_region_start_line_zero_is_malformed_and_empty() {
        let bytes = b"a\nb\nc";
        let span = Span { start_line: 0, end_line: 1 };
        assert!(digest_source_region(bytes, Some(span)).is_empty());
    }

    #[test]
    fn digest_source_region_start_greater_than_end_is_malformed_and_empty() {
        let bytes = b"a\nb\nc";
        let span = Span { start_line: 3, end_line: 1 };
        assert!(digest_source_region(bytes, Some(span)).is_empty());
    }

    #[test]
    fn digest_source_region_end_line_beyond_available_lines_is_clamped() {
        let bytes = b"only\ntwo\nlines";
        let span = Span { start_line: 1, end_line: 999 };
        assert_eq!(digest_source_region(bytes, Some(span)), b"only\ntwo\nlines".to_vec());
    }

    #[test]
    fn digest_source_region_start_line_beyond_available_lines_is_empty() {
        let bytes = b"one\ntwo";
        let span = Span { start_line: 50, end_line: 60 };
        assert!(digest_source_region(bytes, Some(span)).is_empty());
    }

    #[test]
    fn digest_source_region_empty_bytes_with_none_span_is_empty() {
        assert!(digest_source_region(b"", None).is_empty());
    }

    #[test]
    fn digest_source_region_is_deterministic() {
        let bytes = b"a\nb\nc";
        let span = Span { start_line: 1, end_line: 2 };
        assert_eq!(digest_source_region(bytes, Some(span)), digest_source_region(bytes, Some(span)));
    }

    #[test]
    fn digest_source_region_full_file_span_equals_the_none_span_result_when_no_trailing_newline() {
        let bytes = b"a\nb\nc";
        let full_span = Span { start_line: 1, end_line: 3 };
        assert_eq!(digest_source_region(bytes, Some(full_span)), digest_source_region(bytes, None));
    }

    #[test]
    fn content_digest_of_region_is_32_bytes() {
        assert_eq!(content_digest_of_region(b"hello world", None).len(), 32);
    }

    #[test]
    fn content_digest_of_region_is_deterministic() {
        let a = content_digest_of_region(b"same bytes", None);
        let b = content_digest_of_region(b"same bytes", None);
        assert_eq!(a, b);
    }

    #[test]
    fn content_digest_of_region_changes_with_a_single_byte_difference() {
        let a = content_digest_of_region(b"hello", None);
        let b = content_digest_of_region(b"hellp", None);
        assert_ne!(a, b);
    }

    #[test]
    fn content_digest_of_region_none_span_matches_a_direct_plain_blake3_hash_of_the_whole_input() {
        let bytes = b"whole-file region";
        let expected = *blake3::hash(bytes).as_bytes();
        assert_eq!(content_digest_of_region(bytes, None), expected);
    }

    #[test]
    fn content_digest_of_region_is_never_length_framed_unlike_blake3_len_framed() {
        // The whole point of this function existing separately from
        // `blake3_len_framed`: it must equal a PLAIN hash of the region,
        // never the length-framed variant used for AnchorId/AnchorKind
        // identity -- a re-deriver that only has the raw bytes (never a
        // length prefix an extractor chose not to record) must be able to
        // reproduce it exactly.
        let bytes = b"region bytes";
        assert_ne!(content_digest_of_region(bytes, None), blake3_len_framed(&[bytes]));
    }

    #[test]
    fn content_digest_of_region_respects_a_span_the_same_way_digest_source_region_does() {
        let bytes = b"a\nb\nc\nd";
        let span = Span { start_line: 2, end_line: 3 };
        let expected = *blake3::hash(&digest_source_region(bytes, Some(span))).as_bytes();
        assert_eq!(content_digest_of_region(bytes, Some(span)), expected);
    }

    #[test]
    fn content_digest_of_region_a_mutation_outside_the_span_never_changes_the_digest() {
        let original = b"header\nbody line\nfooter";
        let mutated = b"HEADER\nbody line\nFOOTER";
        let span = Span { start_line: 2, end_line: 2 };
        assert_eq!(
            content_digest_of_region(original, Some(span)),
            content_digest_of_region(mutated, Some(span)),
            "a byte change strictly outside the recorded span must never change the digest"
        );
    }

    #[test]
    fn content_digest_of_region_a_mutation_inside_the_span_changes_the_digest() {
        let original = b"header\nbody line\nfooter";
        let mutated = b"header\nBODY LINE\nfooter";
        let span = Span { start_line: 2, end_line: 2 };
        assert_ne!(content_digest_of_region(original, Some(span)), content_digest_of_region(mutated, Some(span)));
    }

    #[test]
    fn content_digest_of_region_empty_region_is_stable_and_never_panics() {
        let malformed_span = Span { start_line: 0, end_line: 0 };
        let a = content_digest_of_region(b"anything", Some(malformed_span));
        let b = content_digest_of_region(b"", None);
        assert_eq!(a, b, "both reduce to hashing an empty byte region");
    }

    // ======================================================================
    // taxonomy::just_generated — the RULING R-P0-2 r7/RB-4 classification
    // marker (`VersionedSurface`/`Surface::is_generation_token_authority`).
    // Nested so `cargo test -p ll-ultramap taxonomy::just_generated`
    // selects exactly this set (RB-4 validation contract).
    // ======================================================================

    mod taxonomy {
        mod just_generated {
            use crate::anchor::{LiveSurface, MemorySubstrate, Surface, VersionedSurface};

            #[test]
            fn versioned_just_is_a_generation_token_authority() {
                assert!(VersionedSurface::Just.is_generation_token_authority());
            }

            #[test]
            fn versioned_code_is_not_a_generation_token_authority() {
                assert!(!VersionedSurface::Code.is_generation_token_authority());
            }

            #[test]
            fn versioned_runbook_is_not_a_generation_token_authority() {
                assert!(!VersionedSurface::Runbook.is_generation_token_authority());
            }

            #[test]
            fn versioned_receipt_is_not_a_generation_token_authority() {
                assert!(!VersionedSurface::Receipt.is_generation_token_authority());
            }

            #[test]
            fn versioned_graph_is_not_a_generation_token_authority() {
                assert!(!VersionedSurface::Graph.is_generation_token_authority());
            }

            #[test]
            fn exactly_one_versioned_surface_is_a_generation_token_authority() {
                // A structural regression guard: if a future fiber adds a
                // sixth Versioned surface without deciding its RB-4
                // classification, this test forces that decision to be
                // explicit rather than silently defaulting either way.
                let all = [
                    VersionedSurface::Code,
                    VersionedSurface::Just,
                    VersionedSurface::Runbook,
                    VersionedSurface::Receipt,
                    VersionedSurface::Graph,
                ];
                let count = all.iter().filter(|s| s.is_generation_token_authority()).count();
                assert_eq!(count, 1, "exactly Just must be generation-token classed at P0");
            }

            #[test]
            fn surface_versioned_just_is_a_generation_token_authority() {
                assert!(Surface::Versioned(VersionedSurface::Just).is_generation_token_authority());
            }

            #[test]
            fn surface_versioned_non_just_variants_are_never_generation_token_authorities() {
                for surface in [
                    Surface::Versioned(VersionedSurface::Code),
                    Surface::Versioned(VersionedSurface::Runbook),
                    Surface::Versioned(VersionedSurface::Receipt),
                    Surface::Versioned(VersionedSurface::Graph),
                ] {
                    assert!(
                        !surface.is_generation_token_authority(),
                        "{surface:?} must never report generation-token authority"
                    );
                }
            }

            #[test]
            fn surface_live_memory_variants_are_never_generation_token_authorities() {
                for substrate in [
                    MemorySubstrate::Hms,
                    MemorySubstrate::InjectionDb,
                    MemorySubstrate::MemPalace,
                    MemorySubstrate::ObsidianVault,
                ] {
                    let surface = Surface::Live(LiveSurface::Memory(substrate));
                    assert!(!surface.is_generation_token_authority(), "{surface:?} is Live, never RB-4 token-classed");
                }
            }

            #[test]
            fn surface_live_loom_is_never_a_generation_token_authority() {
                assert!(!Surface::Live(LiveSurface::Loom).is_generation_token_authority());
            }

            #[test]
            fn surface_delegate_agrees_with_the_underlying_versioned_surface_for_every_variant() {
                // The Surface-level marker must never diverge from the
                // VersionedSurface-level one it delegates to.
                for versioned in [
                    VersionedSurface::Code,
                    VersionedSurface::Just,
                    VersionedSurface::Runbook,
                    VersionedSurface::Receipt,
                    VersionedSurface::Graph,
                ] {
                    assert_eq!(
                        Surface::Versioned(versioned).is_generation_token_authority(),
                        versioned.is_generation_token_authority()
                    );
                }
            }
        }
    }
}
