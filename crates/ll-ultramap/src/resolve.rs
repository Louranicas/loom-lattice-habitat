//! The Versioned resolve engine and the honest `Freshness` stamp.
//!
//! Fiber F7 (`DESIGN_ULTRAMAP_P0.md` §16): [`resolve_symbol`] matches a
//! `--symbol` query against an already-built [`crate::graph::FederatedGraph`],
//! re-derives each matched [`crate::anchor::Anchor`]'s current state via
//! [`crate::repo::RepoAt`] (never trusting the cached graph blindly), and
//! stamps an honest [`Freshness`] — `FreshAtHead` · `FreshInWorkTree` ·
//! `StaleButAudited` · `Dangling` · `Tombstoned` · `InFlight` at P0
//! (`Unversioned` · `SurfaceUnavailable` are declared for the complete
//! P-Live type but never produced by this module, D-TAXONOMY). `InFlight`
//! is RULING R-P0-2/RB-2's autonomous-window state: [`stamp_missing_derivation_source`]
//! (wave 2, RB-2's lease) now produces it whenever a derivation source's
//! absence is attributable to an uncommitted, working-tree-only change at
//! an unmoved `HEAD` (see that function's own doc for the exact rule). A
//! mutated anchor can never stamp `FreshAtHead` or `FreshInWorkTree` — the
//! zero-silent-stale guarantee and the kill-test's hard gate. The `Live`
//! branch ([`resolve_live`]) is declared and always returns
//! [`crate::UltramapError::NotYetImplemented`] — never built at P0.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! The live cross-family security review found this module's original
//! freshness algorithm structurally broken (`state/ultramap/sho-p0-lens{1,4}-
//! *.md`, KEYSTONE L1#1 + L1#2 + L3#3 + L4#2 + L4#6): [`stamp_freshness`]
//! never re-derived [`crate::anchor::Anchor::content_digest`] at all — it
//! stamped `Fresh` purely from [`crate::repo::RepoAt::path_exists`] plus a
//! `git diff --name-status` **path-equality** match against
//! `Anchor::source_path`. That is only a sound proxy for "this anchor's
//! bytes are unchanged" when `source_path` names the SAME file whose bytes
//! actually formed `content_digest` — true for Code/Runbook, but **false**
//! for Census (hashes `docs/graph/graph.json`, displays the node's
//! *referenced* code file), Just (hashes the `just --dump` artifact,
//! displays the justfile the dump's `source` field names), and Receipt
//! (hashes the receipt document, displays the GATE DIRECTORY — a directory
//! can never literally equal a `git diff` file entry). An ordinary,
//! uncommitted, same-`HEAD` edit to the REAL digest source therefore stamped
//! `Fresh` on stale content, deterministically, with no race required — the
//! map's binding zero-silent-stale contract was false.
//!
//! Five changes close this, using the [`crate::anchor::Anchor::derivation_path`]
//! / [`crate::anchor::Anchor::derivation_span`] pair the foundations fiber
//! added specifically for this purpose (the *exact* file/region whose bytes
//! formed `content_digest`, kept structurally distinct from the
//! `source_path`/`source_span` *display* hint):
//!
//! 1. **A real digest recompute, not a diff-based proxy (L1#1 keystone).**
//!    [`stamp_freshness`] fd-relatively re-opens
//!    [`crate::anchor::Anchor::derivation_path`] through a
//!    [`crate::repo::ReadCapability`] (`openat`/`O_NOFOLLOW`, never a raw
//!    `std::fs` path check), and hashes the read bytes — sliced to
//!    [`crate::anchor::Anchor::derivation_span`] — via
//!    [`crate::anchor::content_digest_of_region`] (see that function's own
//!    doc, and the "content_digest recomputation contract" section below,
//!    for why this module calls the SAME function every extractor calls to
//!    produce `content_digest` in the first place, rather than keeping its
//!    own private copy of the slice-then-hash logic), and compares the
//!    result **byte-for-byte** against [`crate::anchor::Anchor::content_digest`].
//!    Any `Freshness::FreshAtHead`/`Freshness::FreshInWorkTree` stamp (see
//!    R-P0-2's split, below) now requires BOTH `repo.head() ==
//!    anchor.as_of()` AND an exact digest match — a mismatch on either axis
//!    stamps `StaleButAudited`, never a Fresh variant. This is a real
//!    re-derivation, not an approximation: it is
//!    keyed on the file that actually produced the digest, so Census/Just/
//!    Receipt's display-path mismatch can no longer hide a stale value, and
//!    it is a direct byte comparison rather than a `git diff` proxy, so it
//!    also catches drift in a derivation source `git` has no record of at
//!    all (an uncommitted, never-`git add`-ed build artifact such as a
//!    `just --dump` output — `git diff` structurally cannot observe a
//!    mutation to an untracked file, since git has no prior state to diff
//!    against; only a direct read-and-rehash can).
//! 2. **One fd-pinned observation, not a check-then-use pair (L1#2).** The
//!    prior algorithm's existence check ([`crate::repo::RepoAt::path_exists`],
//!    a raw `std::fs::try_exists` call) and its content-staleness check (a
//!    separate `git diff` subprocess, which itself re-resolves the
//!    repository's raw path) were two independent observations of "now",
//!    with an attacker-controlled window between them. [`stamp_freshness`]
//!    now determines BOTH "does the derivation source currently exist" and
//!    "what are its current bytes" from the **same** single
//!    [`crate::repo::ReadCapability::read_file`] call — one fd-relative
//!    descent from one pinned root, per anchor. `git diff` is still
//!    consulted, but only for the orthogonal, historical question of
//!    "was this path's absence attributable to a specific commit"
//!    (`Tombstoned` vs. `Dangling`) — never as part of the `Fresh` decision
//!    itself, which now depends solely on the one fd-pinned read.
//! 3. **The diff is computed once per [`resolve_symbol`] call, not once per
//!    matched anchor (L4#6).** [`DiffCache`] memoizes
//!    [`crate::repo::RepoAt::diff_name_status`] per distinct `as_of` commit
//!    encountered — in the overwhelmingly common case every matched anchor
//!    shares one `as_of` (one extraction pass), so a query with many matches
//!    now shells `git diff` at most once, not once per match.
//! 4. **Inferred evidence is looked up per matched anchor, never rebuilt
//!    per call (L4#2, closed).** [`resolve_symbol`] returns immediately for
//!    an empty match set, before ever calling [`collect_inferred_evidence`]
//!    or [`RepoAt::open_read_capability`] — a symbol that resolves to
//!    nothing costs nothing beyond the name lookup itself. For a non-empty
//!    match set, [`collect_inferred_evidence`] consults
//!    [`crate::graph::FederatedGraph::inferred_to`] — the `to`-keyed
//!    adjacency index `graph.rs` maintains once at build time, added for
//!    exactly this call site — so per-query cost scales with the matched
//!    anchors' own in-degree, never with the whole graph's anchor/edge
//!    count. (An earlier revision reconstructed a whole-graph reverse index
//!    on every call — the disclosed residual this closes.)
//!
//! # The `content_digest` recomputation contract this module now enforces
//!
//! [`stamp_freshness`]'s digest recompute is deliberately **generic** — it
//! never depends on any one surface's own private parsing/normalization
//! logic, because this module cannot reach any of those (they are private
//! to their own extractor modules, by design — U-09/L3#3 discipline: only
//! the extractor that derived a value may know how it derived it). Instead,
//! this module defines and enforces ONE crate-wide recomputation rule every
//! P0 surface's `content_digest` must satisfy for either Fresh variant
//! ([`Freshness::FreshAtHead`]/[`Freshness::FreshInWorkTree`]) to ever be
//! reachable at all: **`content_digest` equals
//! [`crate::anchor::content_digest_of_region`] over the exact bytes at
//! `derivation_path`, sliced to `derivation_span` when present** — the
//! plain (unframed) BLAKE3 hash of [`digest_source_region`]'s output (see
//! that function's own doc for the exact, 1-indexed-inclusive line-range
//! slicing rule).
//!
//! # 2026-07-12 remediation: the contract is now enforced structurally, not
//! # merely by convention (positive-control keystone)
//!
//! The paragraph above used to describe an *aspirational* rule this module
//! enforced unilaterally: `extract::runbook::RunbookExtractor`'s
//! `RunbookToml` branch (and only that branch) happened to already satisfy
//! it, while `extract::code`, `extract::just`, `extract::receipt`'s healthy-
//! head case, `extract::census`, and `extract::runbook`'s OWN `RunbookDoc`
//! branch each computed `content_digest` from a normalized/structural
//! projection [`stamp_freshness`]'s raw-byte recompute could never
//! reproduce — so `Freshness::Fresh` (the single bare variant that existed
//! at the time; see R-P0-2's later `FreshAtHead`/`FreshInWorkTree` split,
//! documented on [`Freshness`] itself) was UNREACHABLE for every anchor on
//! those five kinds, mutated or not (a live cross-family SHO regression:
//! the FIRST remediation pass closed the original false-`Fresh` keystone by
//! making the digest check real, but left it permanently red rather than
//! genuinely re-derivable, an equally-forbidden failure mode by this
//! module's own "zero-silent-stale" law read the other direction — a
//! freshness map that is NEVER `Fresh` is as useless as one that is always
//! `Fresh`). Every extractor now calls
//! [`crate::anchor::content_digest_of_region`] directly — the SAME function
//! this module calls, not merely the same FORMULA re-implemented — so the
//! two sides are provably, not just conventionally, in agreement. See
//! [`crate::anchor::content_digest_of_region`]'s own doc for the accepted,
//! deliberate consequence (coarser-than-before granularity on the three
//! surfaces whose derivation region is now a whole file rather than a
//! normalized field selection) and why it is the safe direction.
//!
//! # 2026-07-13 remediation: the RB-6 token-authority branch (RULING R-P0-2 r7/r8)
//!
//! The 2026-07-12 amendment above made the generic H3 committed-blob check
//! reachable, but it is structurally the WRONG question for the Just
//! surface: a `just --dump` artifact is generated output, never itself
//! committed, so H3 always answers `None` there — every Just recipe was
//! permanently pinned to [`Freshness::FreshInWorkTree`], never
//! [`Freshness::FreshAtHead`], no matter how genuinely unmutated it was
//! (the exact "never all-clear" failure mode this module's own doc already
//! names as equally forbidden to "never stale"). [`stamp_freshness`] now
//! branches on [`Surface::is_generation_token_authority`]
//! ([`Anchor::locator`]`().surface`) BEFORE running the H3 check: a
//! token-authority anchor (currently exactly Just) is routed to
//! [`stamp_token_authority`] instead, which recomputes the RULING R-P0-2 r7
//! **generation token** — a length-prefixed BLAKE3 digest
//! ([`blake3_len_framed`], R2-2) over the committed justfile blob at `HEAD`
//! ([`Anchor::source_path`], via [`crate::repo::RepoAt::read_blob_at_head`])
//! framed with the derivation source's current bytes (the SAME single
//! fd-pinned read [`stamp_freshness`] already made, L1#2 — never a second,
//! independently-resolved read) — and compares it, hex-encoded, against
//! [`Anchor::generation_token`]. A match IS committed authority
//! ([`Freshness::FreshAtHead`]); a token-absent artifact, or one whose
//! current token cannot even be recomputed (the justfile itself has no
//! committed blob at `HEAD`), stamps [`Freshness::Unversioned`] — RULING
//! R-P0-2 r8's honesty law, now reachable, enforced code rather than an
//! aspirational "never happens at P0" note. Every other Versioned surface
//! is untouched: [`Surface::is_generation_token_authority`] is `false` for
//! all of them, so they keep running the exact H3 path this module's
//! 2026-07-12 section above documents.
//!
//! # 2026-07-13 remediation: RB-1 (cross-family SHO F1 CRITICAL closure) —
//! # the `InFlight` attribution no longer touches the working tree
//!
//! A live cross-family security judge (`state/ultramap/sho-rb-session-b.log`)
//! found [`stamp_missing_derivation_source`]'s `head_moved == false` branch
//! still issued a **working-tree** `git diff` ([`DiffCache::diff_from_worktree`],
//! now deleted) to decide `Freshness::InFlight` vs. [`Freshness::Dangling`].
//! `crate::repo`'s own regression test
//! (`a_repo_gitattributes_clean_filter_executes_during_a_working_tree_diff_even_through_the_hardened_production_call`)
//! proves that a hostile repository's own committed `.gitattributes` plus a
//! repo-local `filter.<name>.clean` driver EXECUTES arbitrary code through
//! exactly that call shape, even with every `-c` security override this
//! crate's `git diff` plumbing already applies — a nominally read-only
//! resolve therefore ran attacker-controlled code, and, transitively, could
//! write to the repository (F1 CRITICAL / F2 HIGH). It was also unbounded:
//! a hung clean filter hangs the diff call with no execution timeout
//! (part of F5 MEDIUM).
//!
//! [`stamp_missing_derivation_source`] now answers the unmoved-`HEAD`
//! question — "is this working-tree-absent path still committed, right
//! now, at `HEAD`?" — with the **object store only**:
//! [`crate::repo::RepoAt::read_blob_at_head`] (an `ls-tree`+`cat-file` pair
//! that never normalizes a working-tree file, so no clean/smudge filter is
//! ever invoked, and never hangs on one). `Some(_)` (the path is still
//! tracked at `HEAD`) means the caller's own fd-pinned read already proved
//! the path is ABSENT from the working tree, so a path that is BOTH
//! committed at `HEAD` AND missing from the working tree is, by
//! construction, an uncommitted delete or rename-away — [`Freshness::InFlight`].
//! `None` (never committed at `HEAD` at all) is [`Freshness::Dangling`] — an
//! unexplained absence, exactly like the never-existed-at-all case always
//! was. The outcome contract every existing test already pinned is
//! unchanged (uncommitted delete/rename-away at unmoved `HEAD` ⇒
//! `InFlight`; committed ⇒ `Tombstoned`; never-existed ⇒ `Dangling`) — only
//! the MECHANISM changed, from a `git diff` subprocess to a single
//! object-store read. [`DiffCache::diff_from`] (the committed `from..HEAD`
//! basis the `head_moved == true` branch uses) is untouched: that basis was
//! never the vulnerable one (`crate::repo`'s own
//! `a_commit_to_commit_diff_never_executes_a_repo_gitattributes_clean_filter_and_still_reports_the_diff`
//! proves a commit-to-commit diff never normalizes a working-tree file
//! either, which is exactly why production diffs were narrowed to
//! commit-to-commit in the first place).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::anchor::{
    blake3_len_framed, content_digest_of_region, hex_encode, Anchor, AnchorId, AnchorKind, LiveSurface, Surface,
};
use crate::edge::Relation;
use crate::error::UltramapError;
use crate::fdio;
use crate::graph::FederatedGraph;
use crate::repo::{CommitId, DiffEntry, DiffStatus, ReadCapability, RepoAt};

// ============================================================================
// Freshness — the honest, zero-silent-stale stamp.
// ============================================================================

/// The honest freshness stamp a resolved [`Anchor`] carries. P0 produces
/// [`Freshness::FreshAtHead`], [`Freshness::FreshInWorkTree`],
/// [`Freshness::StaleButAudited`], [`Freshness::Dangling`],
/// [`Freshness::Tombstoned`], and (RB-2, wave 2)
/// [`Freshness::InFlight`] — [`Freshness::Unversioned`] and
/// [`Freshness::SurfaceUnavailable`] are declared here so the type is
/// complete for the eventual P-Live surface (D-TAXONOMY: no-token
/// resolutions stamp `Unversioned`, never any Fresh variant), but no code
/// path in this module constructs either of those two yet
/// (`freshness_kt_symbols_with_committed_sources_never_produce_unversioned_or_surface_unavailable`
/// in `tests/kill_test.rs` is the cross-file proof).
///
/// # Bare `Fresh` no longer exists (RULING R-P0-2, grill R2 r5)
///
/// The pre-amendment type had a single `Fresh` variant covering both "this
/// anchor's bytes match a COMMITTED blob at `HEAD`" and "this anchor's bytes
/// match only the CURRENT WORKING TREE" — collapsing a genuine organ-facing
/// all-clear and a merely self-consistent (H3-vulnerable) observation into
/// one indistinguishable stamp. R-P0-2 splits it into
/// [`Freshness::FreshAtHead`] and [`Freshness::FreshInWorkTree`]: every
/// match arm over [`Freshness`] anywhere in this crate or its consumers is
/// now forced, at compile time, to handle the split explicitly — there is
/// no default/wildcard case that could silently keep treating both as one
/// undifferentiated "fresh".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Freshness {
    /// Freshness confirmed against **committed authority**: `HEAD` has not
    /// moved past [`Anchor::as_of`], the freshly recomputed digest over
    /// [`Anchor::derivation_path`]/[`Anchor::derivation_span`] equals
    /// [`Anchor::content_digest`] exactly, AND EITHER [`stamp_freshness`]'s
    /// H3 committed-blob check (see that function's doc) found the SAME
    /// derivation source blob at `HEAD` with a matching region digest, OR
    /// — RULING R-P0-2 r7/RB-6, for a [`Surface::is_generation_token_authority`]
    /// surface only — [`stamp_token_authority`]'s recomputed generation
    /// token matches [`Anchor::generation_token`] exactly (the ratified
    /// interpretation: a matching token binding a generated artifact to its
    /// committed source IS committed authority). This is the only
    /// [`Freshness`] variant that constitutes a genuine, organ-facing
    /// all-clear.
    FreshAtHead,
    /// Freshness confirmed only against the **current working-tree bytes**:
    /// the recomputed digest matches [`Anchor::content_digest`] at the same
    /// `HEAD`, but [`stamp_freshness`]'s H3 committed-blob check could not
    /// confirm it — the derivation source is not tracked at `HEAD` at all
    /// (e.g. a surface that is wholly untracked, D-SELF/r12). **Never
    /// produced for a [`Surface::is_generation_token_authority`] surface**
    /// (RULING R-P0-2 r7/RB-6): those surfaces resolve the "no committed
    /// authority" case to [`Freshness::Unversioned`] instead, via
    /// [`stamp_token_authority`], never to this variant — an all-clear-less
    /// generated artifact is either bound by a token or honestly
    /// `Unversioned`, never merely "fresh to itself". **`FreshInWorkTree` is
    /// NEVER an all-clear to any organ** — it certifies only that this
    /// map's own re-derivation agrees with itself right now, never that
    /// these exact bytes were ever committed or reviewed.
    FreshInWorkTree,
    /// The anchor's derivation source still exists, but either `HEAD` moved
    /// past [`Anchor::as_of`] or the freshly recomputed digest over
    /// [`Anchor::derivation_path`]/[`Anchor::derivation_span`] no longer
    /// equals [`Anchor::content_digest`] — re-derive before trusting this
    /// value, but the map has *audited* the drift rather than served it
    /// silently.
    StaleButAudited {
        /// The commit this anchor was originally derived `as_of`.
        as_of: CommitId,
    },
    /// A resolution with no generation token available to bind a generated
    /// artifact to its committed source (RULING R-P0-2 r8/RB-6 — a
    /// Versioned-surface honesty law, not P-Live-only as originally scoped;
    /// see `tests/freshness_seed.rs`'s
    /// `rb_r8_token_absent_just_dump_is_unversioned_never_any_fresh` for the
    /// positive control), or a `Live` surface resolved with no generation
    /// token available (P-Live). [`stamp_token_authority`] is the Versioned
    /// producer: it stamps this variant exactly when either
    /// [`Anchor::generation_token`] is `None`, or a current token cannot be
    /// recomputed at all (the derivation source's committed authority — the
    /// justfile blob [`Anchor::source_path`] names, for Just — is itself
    /// unobtainable at `HEAD`).
    Unversioned {
        /// A deterministic, `HEAD`-derived label for when this resolution
        /// ran — never a wall-clock timestamp (`resolve_symbol`'s own
        /// frozen repeatable-at-fixed-`HEAD` determinism law forbids a
        /// `SystemTime`/`Instant` read here; see
        /// [`stamp_token_authority`]'s own doc for the exact, deterministic
        /// label this crate constructs).
        resolved_at: String,
        /// The opaque token substrate identifier this resolution could not
        /// obtain or confirm (empty when the substrate has no concept of one
        /// at all, i.e. [`Anchor::generation_token`] was `None`; otherwise
        /// the recorded token hex, preserved even when it could not be
        /// re-confirmed).
        token: String,
    },
    /// An **autonomous-window** state (RULING R-P0-2 r6/RB-2): a
    /// working-tree-only change (an uncommitted deletion or rename of the
    /// derivation source at an unmoved `HEAD`) that `HEAD` has not yet
    /// ratified. Gate-neutral and loom-suppressing — never a default-red
    /// [`Freshness::Dangling`] alarm (which would fire on every ordinary
    /// edit-in-progress) and never a [`Freshness::Tombstoned`] attribution
    /// to a commit that never happened. Produced by
    /// [`stamp_missing_derivation_source`] (RB-2, wave 2) exactly when
    /// `head_moved` is `false` and the working-tree diff against
    /// [`Anchor::as_of`] attributes the derivation source's absence to a
    /// `Deleted` or `Renamed`-from entry — see that function's own doc for
    /// the full three-way split against [`Freshness::Tombstoned`] and
    /// [`Freshness::Dangling`]. A later ruling may add a payload (for
    /// example `since_commit`) once the autonomous window needs to be
    /// dated; this variant stays a bare unit variant until then.
    InFlight,
    /// The anchor's derivation source no longer resolves at all — either the
    /// working tree alone removed it (uncommitted) or the diff evidence
    /// otherwise does not attribute the absence to a specific commit.
    Dangling,
    /// A `Live` surface is currently unreachable (P-Live only; never
    /// produced at P0 — see this type's own doc comment).
    SurfaceUnavailable,
    /// The anchor's derivation source was deleted or renamed away in a
    /// commit at or before the current `HEAD` — a genuine, attributable
    /// removal, never a silently missing value.
    Tombstoned {
        /// The commit at which the deletion/rename is visible (the `HEAD`
        /// this resolution ran against).
        deleted_in: CommitId,
    },
}

/// The exact serde wire tag (externally-tagged variant name) a [`Freshness`]
/// value serializes to — the SAME token an organ receives on the emitted frame.
/// The match is deliberately wildcard-free: a newly added variant will not
/// compile until its wire tag is named here, so the wire vocabulary can never
/// silently grow (NG-1's "sequencing law → checked invariant", grill r23). The
/// regression test `ng1_wire_tag_equals_the_serde_serialization` pins each arm
/// to serde's own output so the two authorities can never drift.
///
/// No production caller lands until the P1 emit-frame does — this is the
/// primitive the P1-E GATE-ULTRAMAP "no bare `fresh` in the wire vocabulary"
/// assertion will call. Retained + fully tested now as the ratifiable
/// foundation (see this module's `ng1_wire_vocabulary` tests).
#[cfg_attr(not(test), allow(dead_code))]
#[must_use]
pub(crate) fn freshness_wire_tag(freshness: &Freshness) -> &'static str {
    match freshness {
        Freshness::FreshAtHead => "FreshAtHead",
        Freshness::FreshInWorkTree => "FreshInWorkTree",
        Freshness::StaleButAudited { .. } => "StaleButAudited",
        Freshness::Unversioned { .. } => "Unversioned",
        Freshness::InFlight => "InFlight",
        Freshness::Dangling => "Dangling",
        Freshness::SurfaceUnavailable => "SurfaceUnavailable",
        Freshness::Tombstoned { .. } => "Tombstoned",
    }
}

/// NG-1 predicate (grill r23): is `tag` an *undifferentiated* all-clear — the
/// legacy bare `Fresh`/`fresh` stamp the source-mode split abolished, which an
/// organ could mistake a working-tree-only agreement for committed authority?
/// The P1-E gate asserts this is `false` for every tag the crate can emit; the
/// two live all-clears ([`Freshness::FreshAtHead`], [`Freshness::FreshInWorkTree`])
/// each carry their source IN the tag and are therefore NOT undifferentiated.
///
/// See [`freshness_wire_tag`] for why there is no production caller yet.
#[cfg_attr(not(test), allow(dead_code))]
#[must_use]
pub(crate) fn is_undifferentiated_all_clear_wire_tag(tag: &str) -> bool {
    tag.eq_ignore_ascii_case("fresh")
}

// ============================================================================
// Resolution / AttestingEdge / InferredRef / ResolveResult.
// ============================================================================

/// One entry in [`Resolution::attesting`]: an **Exact**, attestation-bearing
/// edge pointing at the resolved anchor (`DESIGN_ULTRAMAP_P0.md` §16's
/// "safety slice", U-09 — never an Inferred [`crate::edge::CensusEdge`] and
/// never a `SelfMap`-provenance edge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestingEdge {
    /// The attesting coordinate's id (the receipt/test/gate that attests).
    pub from: AnchorId,
    /// The attestation relation ([`Relation::is_attestation`] is always
    /// `true` for every entry this crate ever populates here).
    pub rel: Relation,
    /// The attesting coordinate's [`Anchor::source_path`], for display
    /// without a second graph lookup.
    pub from_path: String,
}

/// One entry in [`Resolution::inferred_evidence`]: **Inferred**, census
/// call-graph evidence pointing at the resolved anchor — always clearly
/// labeled Inferred, never mistaken for an attestation (U-09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredRef {
    /// The evidence source coordinate's id (a
    /// [`crate::anchor::AnchorKind::CensusNode`]).
    pub from: AnchorId,
    /// The raw census relation string as recorded in `docs/graph/graph.json`
    /// (e.g. `"calls"`) — deliberately a `String`, never a [`Relation`], so
    /// it can never be bridged into attestation logic (U-09).
    pub raw_relation: String,
    /// The evidence source's [`Anchor::source_path`], for display without a
    /// second graph lookup.
    pub from_path: String,
}

/// One resolved anchor plus its honesty envelope: the [`Freshness`] stamp,
/// the Exact attesting edges (the safety slice), and the Inferred census
/// evidence (display-only, clearly labeled).
///
/// # Serialize only (as-built amendment, cross-family SHO closure)
///
/// [`Resolution::anchor`] is an [`Anchor`], and [`Anchor`] deliberately
/// implements `Serialize` only — never `Deserialize` (see its own "as-built
/// amendment" doc for the L1#1/L3#3 forgery closing that). A struct
/// embedding a non-`Deserialize` field cannot itself derive `Deserialize`
/// (a hard compiler error, not a style choice), so `Resolution` — and
/// therefore [`ResolveResult`], which embeds `Vec<Resolution>` — carries
/// only `Serialize` too. Nothing in this crate's production dataflow ever
/// parses either type back from bytes (`ll-cli`'s `ultramap resolve --json`
/// only ever *prints* one); JSON round-trip regression coverage lives at
/// the field-shape level instead (see this module's own test suite).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Resolution {
    /// The matched, federated coordinate.
    pub anchor: Anchor,
    /// This anchor's honest freshness stamp, re-derived against the live
    /// repository — never trusted blindly from the cached graph.
    pub freshness: Freshness,
    /// Exact, attestation-bearing edges pointing at [`Resolution::anchor`]
    /// (U-09: never an Inferred edge, never a `SelfMap` edge).
    pub attesting: Vec<AttestingEdge>,
    /// Inferred census evidence pointing at [`Resolution::anchor`], always
    /// clearly labeled Inferred — display evidence only, never consulted by
    /// attestation logic.
    pub inferred_evidence: Vec<InferredRef>,
}

/// The full result of one [`resolve_symbol`] call: the query verb's `--json`
/// payload, byte-for-byte (`ll-cli`'s `ultramap resolve` command is
/// documented to print exactly `serde_json::to_string(&ResolveResult)`, so
/// library bytes equal CLI bytes). `Serialize` only — see [`Resolution`]'s
/// own doc comment for why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolveResult {
    /// The symbol query as supplied, verbatim (not normalized) — an honest
    /// echo of what was asked, never a silently rewritten query.
    pub symbol: String,
    /// Every matching [`Resolution`], sorted by [`AnchorId`] (a structural
    /// consequence of [`FederatedGraph`]'s own `BTreeMap`-backed storage,
    /// not a separate sort this function performs) — deterministic across
    /// repeated calls at a fixed `HEAD`.
    pub matches: Vec<Resolution>,
}

// ============================================================================
// resolve_symbol — the Versioned query engine.
// ============================================================================

/// Resolves `symbol` against `graph`, stamping each match's current
/// [`Freshness`] by re-deriving it via `repo` (never trusting `graph`'s
/// cached state blindly). `symbol` matches either a bare coordinate name
/// (`Anchor::locator::normalized_name`, e.g. `"admit"`) or a qualified
/// `crate::module::name`/`module::name` form, in which case every `::`
/// -separated segment before the final name must appear (in either its
/// literal or crate-directory-hyphenated form) within the candidate's
/// `module_path` — so a qualified query only ever *narrows* the bare-name
/// match set, never exceeds it. An unmatched symbol yields
/// `Ok(ResolveResult { matches: vec![], .. })`, never an error — an honest
/// empty answer, not a fabricated one, and (L4#2) costs nothing beyond the
/// name lookup itself: no [`crate::repo::ReadCapability`] is opened and no
/// inferred-evidence index is built when there is nothing to stamp.
///
/// # Errors
///
/// Returns [`UltramapError::Git`] if a `git diff`/`rev-parse` call this
/// function issues while re-deriving a match's [`Freshness`] fails for a
/// genuine reason (never for a merely-missing path — that is
/// [`Freshness::Dangling`], not an error). Returns
/// [`UltramapError::UnsafeTarget`] if a matched anchor's
/// [`Anchor::derivation_path`] (or an ancestor component of it) is a
/// symlink — refused rather than silently treated as a missing surface.
/// Returns [`UltramapError::Io`] for any other genuine read failure,
/// including a [`Anchor::derivation_path`] that is malformed (absolute, or
/// escaping the repository root via a `..` component).
pub fn resolve_symbol(
    graph: &FederatedGraph,
    repo: &RepoAt,
    symbol: &str,
) -> Result<ResolveResult, UltramapError> {
    let matched_anchors = match_anchors(graph, symbol);
    if matched_anchors.is_empty() {
        return Ok(ResolveResult {
            symbol: symbol.to_string(),
            matches: Vec::new(),
        });
    }

    let capability = repo.open_read_capability()?;
    let mut diff_cache = DiffCache::new(repo);

    let mut matches = Vec::with_capacity(matched_anchors.len());
    for anchor in matched_anchors {
        let freshness = stamp_freshness(anchor, repo, &capability, &mut diff_cache)?;
        let attesting = collect_attesting(graph, anchor);
        let inferred_evidence = collect_inferred_evidence(graph, &anchor.id());
        matches.push(Resolution {
            anchor: anchor.clone(),
            freshness,
            attesting,
            inferred_evidence,
        });
    }

    Ok(ResolveResult {
        symbol: symbol.to_string(),
        matches,
    })
}

// ============================================================================
// resolve_live — declared, never implemented at P0.
// ============================================================================

/// The `Live` resolution path (P-Live). **Declared only at P0** — every call
/// returns [`UltramapError::NotYetImplemented`], regardless of `surface`.
/// This is the *only* outcome a P0 caller can ever observe from a `Live`
/// resolution, so "no-token → `Freshness::Unversioned`, never `Fresh`" can
/// never be silently bypassed by a stub `Live` path that happens to return
/// something else (D-TAXONOMY).
///
/// # Errors
///
/// Always returns [`UltramapError::NotYetImplemented`], naming `surface`'s
/// wire label.
pub fn resolve_live(surface: LiveSurface) -> Result<ResolveResult, UltramapError> {
    Err(UltramapError::NotYetImplemented {
        surface: Surface::Live(surface).wire().to_string(),
    })
}

// ============================================================================
// Private helpers.
// ============================================================================

/// Matches `symbol` against `graph`'s anchors: a bare name matches every
/// anchor sharing that [`crate::anchor::Locator::normalized_name`]; a
/// qualified `a::b::name` form additionally requires every `a`/`b` segment
/// to appear (literally or crate-directory-hyphenated) in the candidate's
/// `module_path` (see [`qualifier_matches`]).
fn match_anchors<'g>(graph: &'g FederatedGraph, symbol: &str) -> Vec<&'g Anchor> {
    match symbol.rsplit_once("::") {
        Some((qualifier, name)) => {
            let segments: Vec<&str> = qualifier.split("::").filter(|s| !s.is_empty()).collect();
            graph
                .anchors_by_name(name)
                .into_iter()
                .filter(|anchor| qualifier_matches(&anchor.locator().module_path, &segments))
                .collect()
        }
        None => graph.anchors_by_name(symbol),
    }
}

/// `true` iff every entry in `segments` appears in `module_path`, either
/// literally or with its underscores rewritten to hyphens (the real,
/// workspace-wide convention this repository already uses: a Rust
/// identifier segment like `ll_memory` names a crate directory `ll-memory`).
/// An empty `segments` list matches trivially (a query with a dangling `::`
/// prefix and no real qualifier segments narrows nothing).
fn qualifier_matches(module_path: &str, segments: &[&str]) -> bool {
    segments.iter().all(|segment| {
        let dashed = segment.replace('_', "-");
        module_path.contains(segment) || module_path.contains(dashed.as_str())
    })
}

// ============================================================================
// DiffCache — memoizes RepoAt::diff_name_status per distinct `from` commit
// across one resolve_symbol call (L4#6).
// ============================================================================

/// Memoizes [`RepoAt::diff_name_status`] results, keyed by the `from`
/// commit, for the lifetime of one [`resolve_symbol`] call. In the
/// overwhelmingly common case every matched anchor shares the same `as_of`
/// (all derived by one extraction pass at one `HEAD`), so this issues at
/// most ONE `git diff` subprocess for however many anchors match, rather
/// than re-shelling it once per anchor; a genuinely mixed-vintage match set
/// still issues at most one call per distinct `as_of` value encountered.
///
/// # RB-1 amendment: one basis only
///
/// This cache used to back TWO distinct diff bases — the committed
/// `from..HEAD` question ([`DiffCache::diff_from`]) and a `from..WORKING-
/// TREE` question a now-deleted `diff_from_worktree` method answered via a
/// working-tree `git diff`. That second basis is gone (see this module's own
/// "2026-07-13 remediation: RB-1" doc section): the `head_moved == false`
/// question [`stamp_missing_derivation_source`] needs is now answered by a
/// direct [`crate::repo::RepoAt::read_blob_at_head`] object-store read
/// instead, so this cache only ever memoizes the one remaining, safe,
/// commit-to-commit basis.
struct DiffCache<'r> {
    repo: &'r RepoAt,
    entries: BTreeMap<CommitId, Vec<DiffEntry>>,
}

impl<'r> DiffCache<'r> {
    /// Builds an empty cache bound to `repo` — no `git diff` call is issued
    /// until [`DiffCache::diff_from`] is first called for a given commit.
    fn new(repo: &'r RepoAt) -> DiffCache<'r> {
        DiffCache {
            repo,
            entries: BTreeMap::new(),
        }
    }

    /// Returns the `from..HEAD` diff (commit-to-commit), computing and caching
    /// it on the first call for that exact `from` value; every subsequent
    /// call with the same `from` returns the cached data without shelling
    /// `git` again.
    ///
    /// The second argument is `Some(HEAD)`, NOT `None`: this is deliberately a
    /// diff between two committed trees, never `from..WORKING-TREE`. The
    /// tombstone question this diff answers — "is this missing derivation
    /// source's absence attributable to a COMMIT that has already landed at
    /// `HEAD`?" — is a committed-history question by definition, so
    /// `from..HEAD` is both the precise and the safe basis: an object-store
    /// diff between two committed trees never re-normalizes a working-tree
    /// file, so no repo-local clean/smudge filter or `core.fsmonitor` hook
    /// is ever invoked (see `crate::repo`'s own
    /// `a_commit_to_commit_diff_never_executes_a_repo_gitattributes_clean_filter_and_still_reports_the_diff`
    /// for the production proof). Used only from
    /// [`stamp_missing_derivation_source`]'s `head_moved == true` branch —
    /// the `head_moved == false` (uncommitted-only) branch no longer
    /// consults any diff basis at all (RB-1: see this module's own
    /// "2026-07-13 remediation" doc section — it reads the object store
    /// directly via [`crate::repo::RepoAt::read_blob_at_head`] instead).
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] iff the underlying
    /// [`RepoAt::diff_name_status`] call fails (only on the first call for a
    /// given `from` — a cached hit never fails).
    fn diff_from(&mut self, from: &CommitId) -> Result<&[DiffEntry], UltramapError> {
        use std::collections::btree_map::Entry;
        match self.entries.entry(from.clone()) {
            Entry::Occupied(entry) => Ok(entry.into_mut().as_slice()),
            Entry::Vacant(entry) => {
                let diff = self.repo.diff_name_status(from, Some(self.repo.head()))?;
                Ok(entry.insert(diff).as_slice())
            }
        }
    }
}

// ============================================================================
// stamp_freshness — the honest, zero-silent-stale re-derivation (L1#1/L1#2).
// ============================================================================

/// Re-derives `anchor`'s honest [`Freshness`] against `repo`'s current
/// state, via `capability` (a single [`ReadCapability`] opened once per
/// [`resolve_symbol`] call — L1#2: every derivation-source observation this
/// function makes descends from that ONE pinned root fd, never a raw path
/// re-resolved fresh) and `diff_cache` (memoized per distinct `as_of`,
/// L4#6). See this module's own doc comment ("As-built amendment") for the
/// full algorithm this implements.
///
/// # Errors
///
/// Returns [`UltramapError::UnsafeTarget`] if [`Anchor::derivation_path`] (or
/// an ancestor component) is a symlink, [`UltramapError::Io`] if it is
/// malformed (absolute, or escapes the repository root via `..`) or any
/// other read fails for a genuine reason, or [`UltramapError::Git`] if a
/// `git diff` call this function needs fails for a genuine reason (never for
/// a merely-missing path).
fn stamp_freshness(
    anchor: &Anchor,
    repo: &RepoAt,
    capability: &ReadCapability,
    diff_cache: &mut DiffCache<'_>,
) -> Result<Freshness, UltramapError> {
    let head_moved = repo.head() != anchor.as_of();
    let derivation_rel = Path::new(anchor.derivation_path());

    // The ONE current-state observation this function makes: does the
    // derivation source exist right now, and if so, what are its bytes —
    // both answered by a single fd-pinned read (L1#2), never a separate
    // `std::fs::try_exists` followed by a second, independently-resolved
    // check.
    let current = capability.read_file(derivation_rel, fdio::DEFAULT_MAX_READ_BYTES)?;

    let Some(bytes) = current else {
        return stamp_missing_derivation_source(anchor, repo, diff_cache, head_moved);
    };

    if head_moved {
        // Per §16 point 3: `HEAD` having moved is *by itself* sufficient,
        // regardless of whether this particular region's bytes happen to be
        // byte-identical to what was derived — an unrelated commit still
        // means this resolution is running against a repository state the
        // anchor was never actually derived at.
        return Ok(Freshness::StaleButAudited {
            as_of: anchor.as_of().clone(),
        });
    }

    let recomputed = content_digest_of_region(&bytes, anchor.derivation_span());
    if &recomputed != anchor.content_digest() {
        return Ok(Freshness::StaleButAudited {
            as_of: anchor.as_of().clone(),
        });
    }

    // ── RULING R-P0-2 r7/r8 (RB-6): a token-authority surface (currently
    // exactly Just, see `VersionedSurface::is_generation_token_authority`)
    // never reaches the generic H3 committed-blob check below — a
    // generated artifact (`just --dump` output) is never itself committed,
    // so H3 would always answer `None` and permanently pin
    // `FreshInWorkTree`. `stamp_token_authority` is this surface's real
    // committed-authority check instead; see that function's own doc for
    // the full three-way split.
    if anchor.locator().surface.is_generation_token_authority() {
        return stamp_token_authority(anchor, repo, &bytes);
    }

    // ── (3) DR2/R-P0-2 r5: the stored digest must ALSO be a COMMITTED
    // digest for the stamp to carry committed authority (finding H3).
    //
    // Conditions (1) and (2) above compare the working tree only against
    // ITSELF: `recomputed` is hashed from the worktree, and
    // `anchor.content_digest` was ALSO derived from the worktree. So bytes
    // edited WITHOUT committing are hashed identically on both sides and
    // agree — that agreement is real (H3: extract at a dirty tree and the
    // malicious bytes are self-consistent), but it is authority over the
    // WORK TREE ONLY, never proof these are the committed bytes. R-P0-2
    // (grill R2, ruling r5) makes that distinction TYPED rather than
    // collapsing both into one `Fresh`: a committed match stamps
    // [`Freshness::FreshAtHead`] (genuine organ-facing authority); anything
    // less stamps [`Freshness::FreshInWorkTree`] (fresh to the map's own
    // re-derivation, never an all-clear to any organ).
    //
    // Region-scoped on purpose: a whole-file cleanliness check would be too
    // coarse and would break the (correct) rule that a mutation entirely
    // OUTSIDE an anchor's own `derivation_span` must stay Fresh.
    //
    // `None` = the derivation source is not tracked at HEAD at all. That is a
    // real, expected state, not a failure: the Just surface's digest source
    // is `just --dump` output, a generated artifact that is not itself
    // committed (R-P0-2 r7 later binds it to a committed justfile via a
    // generation token instead — RB-4's lease, not this function's).
    // Committedness of the derivation source itself is unprovable there BY
    // CONSTRUCTION — its integrity rests on the generator, not on git. This
    // now deterministically stamps `FreshInWorkTree`, never silently
    // upgraded to `FreshAtHead` and never faked green.
    //
    // `Some(committed)` but `committed_digest != anchor.content_digest()` is
    // the RB quartet Q1 shape (RULING R-P0-2 r5/FC-2, `tests/freshness_seed.
    // rs::rb_quartet_q1_uncommitted_edit_at_unmoved_head_is_fresh_in_work_
    // tree`): a tracked derivation source edited without committing, then
    // (re-)extracted against the dirty tree — conditions (1)/(2) above
    // already confirmed self-consistency, so this is NOT a drift the map
    // failed to notice; it is the "anything less [than a committed match]
    // stamps FreshInWorkTree" half of the split this comment documents
    // above, made explicit here (an EARLIER form of this match arm collapsed
    // this case into `StaleButAudited`, contradicting the very split this
    // comment already describes — R-P0-2 r5's split exists precisely so this
    // self-consistent-but-uncommitted state gets its own honest, non-authoritative
    // label instead of being folded into "drifted / needs re-derivation").
    match repo.read_blob_at_head(anchor.derivation_path())? {
        Some(committed) => {
            let committed_digest = content_digest_of_region(&committed, anchor.derivation_span());
            if &committed_digest == anchor.content_digest() {
                Ok(Freshness::FreshAtHead)
            } else {
                Ok(Freshness::FreshInWorkTree)
            }
        }
        None => Ok(Freshness::FreshInWorkTree),
    }
}

// ============================================================================
// stamp_token_authority — RULING R-P0-2 r7/r8 (RB-6): the generation-token
// committed authority for a token-authority surface (currently exactly
// Just).
// ============================================================================

/// The number of leading hex characters of a [`CommitId`] folded into
/// [`Freshness::Unversioned::resolved_at`]'s label (RULING R-P0-2 r8) — long
/// enough to be practically distinguishable for a human/log reader, short
/// enough to read as a label rather than a second copy of the full id.
/// Purely cosmetic: nothing anywhere compares against this truncation, so
/// its exact value carries no part of any frozen contract.
const RESOLVED_AT_HEAD_PREFIX_LEN: usize = 8;

/// Builds [`Freshness::Unversioned::resolved_at`]'s label: a deterministic,
/// `HEAD`-derived string, **never** a wall-clock read
/// (`SystemTime`/`Instant`). `resolve_symbol`'s own frozen determinism law
/// (`tests/kill_test.rs::determinism_resolve_symbol_is_repeatable_at_fixed_head`)
/// requires two calls at the same `HEAD` to be byte-identical; a timestamp
/// here would break that guarantee the first time this branch fired twice.
/// Deliberately coarser than the raw [`CommitId`]: the leading
/// [`RESOLVED_AT_HEAD_PREFIX_LEN`] hex characters are enough for a human
/// reader without duplicating a full commit id inline — this field is
/// display-only (never compared or parsed back, per
/// [`Freshness::Unversioned`]'s own doc).
fn resolved_at_label(repo: &RepoAt) -> String {
    let head = repo.head().as_str();
    let prefix_len = head.len().min(RESOLVED_AT_HEAD_PREFIX_LEN);
    format!("resolved-at-HEAD {}", &head[..prefix_len])
}

/// The RULING R-P0-2 r7/r8 (RB-6) branch of [`stamp_freshness`] for a
/// token-authority surface ([`Surface::is_generation_token_authority`] —
/// currently exactly [`crate::anchor::VersionedSurface::Just`]): a generated
/// artifact (`just --dump` output) is never itself committed, so the
/// generic H3 committed-blob check the sibling [`stamp_freshness`] branch
/// runs for every other surface would always answer `None` here and
/// permanently pin [`Freshness::FreshInWorkTree`] — the exact "never
/// all-clear" gap r7 exists to close. Called only after the caller's own
/// digest recompute has already confirmed `current_bytes` (the derivation
/// source this call reads — already fd-pinned by the ONE
/// [`crate::repo::ReadCapability::read_file`] call [`stamp_freshness`] made;
/// L1#2, never a second, independently-resolved read of the same file)
/// agrees with [`Anchor::content_digest`] at an unmoved `HEAD`.
///
/// Recomputes the current generation token as
/// `hex(`[`blake3_len_framed`]`([justfile_blob_at_HEAD, current_bytes]))` —
/// the SAME two-frame, length-prefixed formula
/// `extract::just::compute_generation_token` uses at extraction time (R2-2:
/// no concatenation-boundary collision), where `justfile_blob_at_HEAD` is
/// [`RepoAt::read_blob_at_head`] over [`Anchor::source_path`] (the
/// repo-relative justfile this anchor's dump claims to describe — NOT
/// [`Anchor::derivation_path`], which names the dump artifact itself).
///
/// - [`Anchor::generation_token`] is `Some(recorded)`, and the current token
///   recomputes AND equals `recorded` exactly ⇒ [`Freshness::FreshAtHead`] —
///   the ratified r7 interpretation: a matching token binding the artifact
///   to a committed source IS committed authority.
/// - `Some(recorded)`, but the current token recomputes to something
///   different ⇒ [`Freshness::StaleButAudited`] — the committed justfile
///   moved on without the dump (the RB quartet Q3 shape). In practice this
///   arm is defensive/unreachable through the live call path today: any
///   change to a COMMITTED justfile blob necessarily moves `HEAD`, which
///   [`stamp_freshness`]'s earlier `head_moved` early-out already catches
///   before this function is ever invoked — kept for the same
///   belt-and-suspenders symmetry the sibling H3 branch's own
///   `committed_digest`/`content_digest` comparison keeps.
/// - Either the justfile blob is unobtainable at `HEAD` at all (the current
///   token is uncomputable — an untracked or altogether absent justfile),
///   OR [`Anchor::generation_token`] is `None` ⇒ [`Freshness::Unversioned`]
///   — RULING R-P0-2 r8's honesty law, now reachable, enforced code: never
///   a fabricated Fresh stamp for an artifact with no committed binding at
///   all. `token` carries the recorded token hex when one existed (even if
///   it could not be recomputed now to confirm it), or an empty string when
///   it never existed.
///
/// # Errors
///
/// Returns [`UltramapError::Git`] iff the underlying
/// [`RepoAt::read_blob_at_head`] call fails for a genuine reason (never for
/// a merely-missing blob, which is `Ok(None)`).
fn stamp_token_authority(anchor: &Anchor, repo: &RepoAt, current_bytes: &[u8]) -> Result<Freshness, UltramapError> {
    let justfile_blob = repo.read_blob_at_head(anchor.source_path())?;
    let current_token = justfile_blob.as_deref().map(|blob| hex_encode(&blake3_len_framed(&[blob, current_bytes])));

    match anchor.generation_token() {
        Some(recorded) => match current_token {
            Some(current) if current == recorded => Ok(Freshness::FreshAtHead),
            Some(_) => Ok(Freshness::StaleButAudited {
                as_of: anchor.as_of().clone(),
            }),
            None => Ok(Freshness::Unversioned {
                resolved_at: resolved_at_label(repo),
                token: recorded.to_string(),
            }),
        },
        None => Ok(Freshness::Unversioned {
            resolved_at: resolved_at_label(repo),
            token: String::new(),
        }),
    }
}

/// The `!exists` branch of [`stamp_freshness`]: `anchor`'s derivation source
/// does not currently resolve in the working tree (the caller's single
/// fd-pinned [`crate::repo::ReadCapability::read_file`] call already
/// returned `None`). Stamps a three-way split (RULING R-P0-2 r6/FC-4)
/// rather than a pre-amendment two-way `Tombstoned`/`Dangling` choice:
///
/// - `head_moved == true` AND the **committed** `from..HEAD` diff
///   ([`DiffCache::diff_from`]) attributes the absence to a `Deleted`/
///   `Renamed`-from entry ⇒ [`Freshness::Tombstoned`] — `HEAD` itself
///   ratified the removal, a genuine committed attribution.
/// - `head_moved == false` AND [`crate::repo::RepoAt::read_blob_at_head`]
///   still finds `anchor`'s derivation path committed at (unmoved) `HEAD`
///   ⇒ [`Freshness::InFlight`] — a path that is BOTH still tracked at `HEAD`
///   AND absent from the working tree the caller already probed is, by
///   construction, an uncommitted delete or rename-away (a rename-away
///   reads as a delete of the OLD path under this object-store-only check
///   — the same `InFlight` outcome the unit tests below pin either way).
///   `HEAD` has not moved, so it did not delete this source; stamping
///   `Tombstoned` here would forge a committed attribution to a commit that
///   never happened, and the default-red [`Freshness::Dangling`] would fire
///   on every ordinary uncommitted edit-in-progress, halting the very
///   autonomous window this map exists to keep honest rather than block.
/// - Neither of the above (the absence is not attributable on `HEAD`'s
///   committed history at all — including the never-existed-at-all case,
///   where [`RepoAt::read_blob_at_head`]/the committed diff both report
///   nothing for this path) ⇒ [`Freshness::Dangling`] — a genuinely
///   unexplained absence, never silently upgraded to any Fresh variant.
///
/// # RB-1 amendment (cross-family SHO F1 CRITICAL / F2 HIGH closure)
///
/// The `head_moved == false` arm used to consult a **working-tree**
/// `from..WORKING-TREE` diff (a now-deleted `DiffCache::diff_from_worktree`
/// method) instead of the object-store read above. `crate::repo`'s own
/// regression test
/// (`a_repo_gitattributes_clean_filter_executes_during_a_working_tree_diff_even_through_the_hardened_production_call`)
/// proves that call shape EXECUTES an attacker-controlled
/// `.gitattributes`/`filter.<name>.clean` script even through every
/// existing `-c` security override — a nominally read-only resolve could
/// therefore run arbitrary code and, transitively, write to the repository,
/// and could hang indefinitely on a malicious filter with no execution
/// timeout. [`RepoAt::read_blob_at_head`] is an `ls-tree`+`cat-file` pair
/// over already-committed blobs: it never normalizes a working-tree file,
/// so no clean/smudge filter is ever invoked and it cannot hang on one. The
/// `head_moved == true` arm is untouched — [`DiffCache::diff_from`] was
/// never the vulnerable basis (a commit-to-commit diff never re-normalizes
/// a working-tree file either; see `crate::repo`'s own
/// `a_commit_to_commit_diff_never_executes_a_repo_gitattributes_clean_filter_and_still_reports_the_diff`).
/// The outcome contract (uncommitted delete/rename-away at unmoved `HEAD`
/// ⇒ `InFlight`; committed ⇒ `Tombstoned`; never-existed ⇒ `Dangling`) is
/// unchanged — only the mechanism the `head_moved == false` arm uses to
/// answer it changed.
///
/// # Errors
///
/// Returns [`UltramapError::Git`] iff [`DiffCache::diff_from`] (the
/// `head_moved == true` arm only) fails for a genuine reason, or
/// [`UltramapError::Git`]/[`UltramapError::Io`] iff
/// [`RepoAt::read_blob_at_head`] (the `head_moved == false` arm) fails for a
/// genuine reason — never for a merely-untracked path, which is `Ok(None)`.
fn stamp_missing_derivation_source(
    anchor: &Anchor,
    repo: &RepoAt,
    diff_cache: &mut DiffCache<'_>,
    head_moved: bool,
) -> Result<Freshness, UltramapError> {
    let derivation_path = anchor.derivation_path();

    if head_moved {
        let committed_diff = diff_cache.diff_from(anchor.as_of())?;
        let attributes_absence = committed_diff.iter().any(|entry| {
            (entry.path.as_str() == derivation_path && matches!(entry.status, DiffStatus::Deleted))
                || matches!(&entry.status, DiffStatus::Renamed { from } if from.as_str() == derivation_path)
        });
        if attributes_absence {
            return Ok(Freshness::Tombstoned {
                deleted_in: repo.head().clone(),
            });
        }
        return Ok(Freshness::Dangling);
    }

    match repo.read_blob_at_head(derivation_path)? {
        Some(_) => Ok(Freshness::InFlight),
        None => Ok(Freshness::Dangling),
    }
}

/// Collects `anchor`'s Exact attesting edges from `graph`
/// ([`FederatedGraph::attesting_edges`] already enforces U-09/D-SELF; this
/// helper only shapes the result into [`AttestingEdge`]).
fn collect_attesting(graph: &FederatedGraph, anchor: &Anchor) -> Vec<AttestingEdge> {
    graph
        .attesting_edges(&anchor.id())
        .into_iter()
        .map(|edge| AttestingEdge {
            from: edge.from,
            rel: edge.rel,
            from_path: source_path_of(graph, &edge.from),
        })
        .collect()
}

/// Collects the Inferred census evidence targeting `id` via
/// [`FederatedGraph::inferred_to`] — the `to`-keyed adjacency index
/// `graph.rs` maintains once at build time — so each matched anchor's
/// evidence costs its own in-degree, never a scan over every anchor and
/// inferred edge in the graph. Only edges whose SOURCE anchor is a present
/// `CensusNode`-kind anchor qualify (see this module's own doc comment,
/// "Why `inferred_evidence` only ever scans `CensusNode` anchors" in the
/// historical design note, for why that boundary is complete for real
/// census data). Only ever called when [`resolve_symbol`] already has at
/// least one match to stamp (L4#2) — never unconditionally.
fn collect_inferred_evidence(graph: &FederatedGraph, id: &AnchorId) -> Vec<InferredRef> {
    graph
        .inferred_to(id)
        .into_iter()
        .filter(|edge| {
            graph
                .anchor(&edge.from)
                .is_some_and(|from| matches!(from.locator().kind, AnchorKind::CensusNode))
        })
        .map(|edge| InferredRef {
            from: edge.from,
            raw_relation: edge.raw_relation.clone(),
            from_path: source_path_of(graph, &edge.from),
        })
        .collect()
}

/// `graph.anchor(id)`'s `source_path`, or an empty string when `id` does not
/// resolve in `graph` (a dangling edge endpoint — an honest empty display
/// value, never a fabricated path; `crate::audit` is where a dangling
/// endpoint becomes a first-class finding).
fn source_path_of(graph: &FederatedGraph, id: &AnchorId) -> String {
    graph.anchor(id).map_or_else(String::new, |a| a.source_path().to_string())
}

// ============================================================================
// Tests.
// ============================================================================

#[cfg(test)]
mod tests {
    use super::{
        collect_attesting, collect_inferred_evidence, match_anchors, qualifier_matches, resolve_live,
        resolve_symbol, source_path_of, stamp_freshness, AttestingEdge, DiffCache, Freshness, InferredRef,
        Resolution,
    };
    use crate::anchor::{
        digest_source_region, Anchor, AnchorKind, Confidence, LiveSurface, Locator, MemorySubstrate, Span,
        Surface, VersionedSurface,
    };
    use crate::edge::{CensusEdge, Edge, Provenance, Relation};
    use crate::error::UltramapError;
    use crate::extract::Extraction;
    use crate::graph::FederatedGraph;
    use crate::repo::{CommitId, DerivationToken, RepoAt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    // ------------------------------------------------------------------
    // ScratchRepo: a throwaway, temp-dir-rooted git fixture. Never touches
    // the real working tree; mirrors the same no-`tempfile`-dependency
    // idiom `tests/kill_test.rs` and `ll_memory::fdio`'s own suite use.
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!(
                "ll-ultramap-resolve-test-{label}-{n}-{}",
                std::process::id()
            ));
            std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("create scratch dir {}: {e}", root.display()));
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> Output {
            Command::new("git")
                .args([
                    "-c",
                    "user.name=ll-ultramap-resolve-test",
                    "-c",
                    "user.email=resolve-test@example.invalid",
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

        fn remove_file(&self, rel: &str) {
            std::fs::remove_file(self.root.join(rel)).unwrap_or_else(|e| panic!("remove {rel}: {e}"));
        }

        fn git_rm(&self, rel: &str) {
            let out = self.run_git(&["rm", "--quiet", rel]);
            assert!(out.status.success(), "git rm {rel} failed: {}", String::from_utf8_lossy(&out.stderr));
        }

        fn git_mv(&self, from: &str, to: &str) {
            let out = self.run_git(&["mv", from, to]);
            assert!(out.status.success(), "git mv {from} {to} failed: {}", String::from_utf8_lossy(&out.stderr));
        }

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
            String::from_utf8(rev.stdout).expect("git output is utf8").trim().to_string()
        }

        /// Creates a symlink at `link_name` (repo-relative) pointing at
        /// `target` — used only by the fd-relative-refusal regression tests
        /// below; never committed (the refusal happens at fd-open time,
        /// independent of git tracking).
        fn symlink(&self, target: &str, link_name: &str) {
            let link_path = self.root.join(link_name);
            if let Some(parent) = link_path.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
            }
            std::os::unix::fs::symlink(target, &link_path)
                .unwrap_or_else(|e| panic!("symlink {link_name} -> {target}: {e}"));
        }
    }

    impl Drop for ScratchRepo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    // ------------------------------------------------------------------
    // Sample-data helpers.
    // ------------------------------------------------------------------

    fn commit_id(s: &str) -> CommitId {
        CommitId::parse(s).unwrap_or_else(|e| panic!("valid test commit id {s}: {e:?}"))
    }

    fn locator(surface: Surface, module_path: &str, name: &str, kind: AnchorKind) -> Locator {
        Locator {
            surface,
            module_path: module_path.to_string(),
            normalized_name: name.to_string(),
            kind,
        }
    }

    /// Test-only convenience: opens a fresh capability + diff cache and
    /// calls the private [`stamp_freshness`] once — mirrors what
    /// [`resolve_symbol`] does internally, without every test needing to
    /// thread its own capability/cache explicitly.
    fn stamp(anchor: &Anchor, repo: &RepoAt) -> Result<Freshness, UltramapError> {
        let capability = repo.open_read_capability()?;
        let mut diff_cache = DiffCache::new(repo);
        stamp_freshness(anchor, repo, &capability, &mut diff_cache)
    }

    /// A `RunbookDoc`-kind anchor at `source_path`, named `name`, `as_of`
    /// the given commit, with a fixed placeholder `content_digest` — used by
    /// every test that never inspects the resulting [`Freshness`] value
    /// (match/attesting/inferred-evidence structural tests). Its
    /// `derivation_path` equals `source_path` (the Code/Runbook "control
    /// case" shape) and its `derivation_span` is `None`.
    fn doc_anchor(source_path: &str, name: &str, as_of: &CommitId) -> Anchor {
        let loc = locator(Surface::Versioned(VersionedSurface::Runbook), source_path, name, AnchorKind::RunbookDoc);
        Anchor::new(
            loc,
            Confidence::Exact,
            source_path.to_string(),
            None,
            [7u8; 32],
            as_of.clone(),
            Provenance::RunbookFsm,
            source_path.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    /// A `Fn`-kind code anchor at `source_path`, named `name` — placeholder
    /// digest, same shape/purpose as [`doc_anchor`].
    fn code_anchor(source_path: &str, name: &str, as_of: &CommitId) -> Anchor {
        let loc = locator(Surface::Versioned(VersionedSurface::Code), source_path, name, AnchorKind::Fn);
        Anchor::new(
            loc,
            Confidence::Exact,
            source_path.to_string(),
            None,
            [3u8; 32],
            as_of.clone(),
            Provenance::CodeStructural,
            source_path.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    /// A `ReceiptChainHead`-kind anchor named `gate` — placeholder digest,
    /// same shape/purpose as [`doc_anchor`].
    fn receipt_anchor(gate: &str, as_of: &CommitId) -> Anchor {
        let source_path = format!("gates/receipts/{gate}");
        let loc = locator(
            Surface::Versioned(VersionedSurface::Receipt),
            &source_path,
            gate,
            AnchorKind::ReceiptChainHead { gate: gate.to_string() },
        );
        Anchor::new(
            loc,
            Confidence::Exact,
            source_path.clone(),
            None,
            [9u8; 32],
            as_of.clone(),
            Provenance::ReceiptChain,
            source_path,
            None,
            &DerivationToken::for_test(),
        )
    }

    /// A `CensusNode`-kind anchor named `name` at `source_file` —
    /// placeholder digest, same shape/purpose as [`doc_anchor`].
    fn census_anchor(source_file: &str, name: &str, as_of: &CommitId) -> Anchor {
        let loc = locator(Surface::Versioned(VersionedSurface::Graph), source_file, name, AnchorKind::CensusNode);
        Anchor::new(
            loc,
            Confidence::Inferred,
            source_file.to_string(),
            None,
            [1u8; 32],
            as_of.clone(),
            Provenance::GraphCensus,
            source_file.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    /// Builds a genuinely Fresh-eligible `RunbookDoc` anchor: its
    /// `content_digest` is the REAL recomputation rule's own output
    /// (`digest_source_region` + BLAKE3) over `repo_fixture`'s CURRENT bytes
    /// at `derivation_path`, optionally sliced to `span` — unlike
    /// [`doc_anchor`]'s fixed placeholder (which exists only for tests that
    /// never inspect the freshness value). `source_path` and
    /// `derivation_path` may differ (the exact SHO-keystone shape: Census/
    /// Just/Receipt's display path names something other than the file
    /// whose bytes formed the digest).
    fn matching_anchor(
        repo_fixture: &ScratchRepo,
        source_path: &str,
        derivation_path: &str,
        name: &str,
        as_of: &CommitId,
        span: Option<Span>,
    ) -> Anchor {
        let bytes = std::fs::read(repo_fixture.path().join(derivation_path))
            .unwrap_or_else(|e| panic!("read the real digest-source file {derivation_path}: {e}"));
        let digest = *blake3::hash(&digest_source_region(&bytes, span)).as_bytes();
        let loc = locator(Surface::Versioned(VersionedSurface::Runbook), source_path, name, AnchorKind::RunbookDoc);
        Anchor::new(
            loc,
            Confidence::Exact,
            source_path.to_string(),
            span,
            digest,
            as_of.clone(),
            Provenance::RunbookFsm,
            derivation_path.to_string(),
            span,
            &DerivationToken::for_test(),
        )
    }

    fn build_graph(anchors: Vec<Anchor>, edges: Vec<Edge>, inferred: Vec<CensusEdge>, as_of: &CommitId) -> FederatedGraph {
        FederatedGraph::build(vec![Extraction { anchors, edges, inferred, as_of: as_of.clone() }], as_of.clone())
            .expect("build a test federated graph")
    }

    // ------------------------------------------------------------------
    // Freshness / basic type tests.
    // ------------------------------------------------------------------

    #[test]
    fn freshness_fresh_at_head_and_dangling_are_not_equal() {
        assert_ne!(Freshness::FreshAtHead, Freshness::Dangling);
    }

    #[test]
    fn freshness_fresh_in_work_tree_and_dangling_are_not_equal() {
        assert_ne!(Freshness::FreshInWorkTree, Freshness::Dangling);
    }

    #[test]
    fn freshness_fresh_at_head_and_fresh_in_work_tree_are_not_equal() {
        // R-P0-2 r5: the split must be a REAL distinction, not two names for
        // the same value -- PartialEq must see them as different.
        assert_ne!(Freshness::FreshAtHead, Freshness::FreshInWorkTree);
    }

    #[test]
    fn freshness_in_flight_is_distinct_from_every_other_variant() {
        let others = [
            Freshness::FreshAtHead,
            Freshness::FreshInWorkTree,
            Freshness::StaleButAudited { as_of: commit_id("1234") },
            Freshness::Unversioned { resolved_at: "now".to_string(), token: "t".to_string() },
            Freshness::Dangling,
            Freshness::SurfaceUnavailable,
            Freshness::Tombstoned { deleted_in: commit_id("5678") },
        ];
        for other in others {
            assert_ne!(Freshness::InFlight, other);
        }
    }

    #[test]
    fn freshness_stale_but_audited_carries_the_as_of_commit() {
        let stamp = Freshness::StaleButAudited { as_of: commit_id("deadbeef") };
        match stamp {
            Freshness::StaleButAudited { as_of } => assert_eq!(as_of.as_str(), "deadbeef"),
            other => panic!("expected StaleButAudited, got {other:?}"),
        }
    }

    #[test]
    fn freshness_tombstoned_carries_the_deleted_in_commit() {
        let stamp = Freshness::Tombstoned { deleted_in: commit_id("cafebabe") };
        match stamp {
            Freshness::Tombstoned { deleted_in } => assert_eq!(deleted_in.as_str(), "cafebabe"),
            other => panic!("expected Tombstoned, got {other:?}"),
        }
    }

    #[test]
    fn freshness_clone_preserves_equality() {
        let a = Freshness::StaleButAudited { as_of: commit_id("1234") };
        let b = a.clone();
        assert_eq!(a, b);
    }

    /// Every [`Freshness`] variant, once each — the shared sample set for
    /// the Debug/serde exhaustiveness tests below. Kept as a `fn` (not a
    /// `const`) since [`CommitId`] construction is fallible at the API
    /// boundary even though these literals are always valid.
    fn every_freshness_variant() -> [Freshness; 8] {
        [
            Freshness::FreshAtHead,
            Freshness::FreshInWorkTree,
            Freshness::StaleButAudited { as_of: commit_id("1234") },
            Freshness::Unversioned { resolved_at: "now".to_string(), token: "t".to_string() },
            Freshness::InFlight,
            Freshness::Dangling,
            Freshness::SurfaceUnavailable,
            Freshness::Tombstoned { deleted_in: commit_id("5678") },
        ]
    }

    #[test]
    fn freshness_debug_format_is_non_empty_for_every_variant() {
        for sample in every_freshness_variant() {
            assert!(!format!("{sample:?}").is_empty());
        }
    }

    #[test]
    fn freshness_debug_format_distinguishes_fresh_at_head_from_fresh_in_work_tree() {
        // R-P0-2 r5: the two Fresh variants must render distinguishably, not
        // just compare unequal -- a debug/log line must never let a human
        // conflate them back into one undifferentiated "fresh".
        assert_ne!(format!("{:?}", Freshness::FreshAtHead), format!("{:?}", Freshness::FreshInWorkTree));
    }

    #[test]
    fn freshness_variants_round_trip_through_json() {
        for sample in every_freshness_variant() {
            let json = serde_json::to_string(&sample).expect("serialize");
            let back: Freshness = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(sample, back);
        }
    }

    #[test]
    fn freshness_unversioned_and_surface_unavailable_are_constructible_but_declared_only() {
        // Proves the P-Live type is complete (D-TAXONOMY) even though no P0
        // code path in this module ever constructs either variant — see
        // `tests/kill_test.rs::freshness_kt_symbols_with_committed_sources_never_produce_unversioned_or_surface_unavailable`
        // for the cross-file proof that `resolve_symbol` itself never does
        // for a committed-source symbol.
        let unversioned = Freshness::Unversioned { resolved_at: "2026-07-11T00:00:00Z".to_string(), token: String::new() };
        let unavailable = Freshness::SurfaceUnavailable;
        assert_ne!(unversioned, unavailable);
    }

    #[test]
    fn freshness_in_flight_is_constructible_equatable_and_debug_formattable() {
        // RULING R-P0-2 r6/RB-2: `InFlight` is a real, usable value
        // independent of any one production code path -- constructible,
        // equatable, Debug-formattable. `stamp_missing_derivation_source`
        // (RB-2, wave 2) is the production path that now PRODUCES it (see
        // the `tombstone::inflight` nested module below for that coverage);
        // this test stays a pure type-level check.
        let in_flight = Freshness::InFlight;
        assert_eq!(in_flight.clone(), Freshness::InFlight);
        assert!(!format!("{in_flight:?}").is_empty());
    }

    // ------------------------------------------------------------------
    // match_anchors / qualifier_matches.
    // ------------------------------------------------------------------

    #[test]
    fn qualifier_matches_translates_underscores_to_hyphens() {
        assert!(qualifier_matches("crates/ll-memory/src/store.rs", &["ll_memory", "store"]));
    }

    #[test]
    fn qualifier_matches_accepts_literal_underscore_form_too() {
        assert!(qualifier_matches("ll_memory::store", &["ll_memory", "store"]));
    }

    #[test]
    fn qualifier_matches_true_for_empty_segment_list() {
        assert!(qualifier_matches("anything/at/all.rs", &[]));
    }

    #[test]
    fn qualifier_matches_false_when_a_segment_is_absent() {
        assert!(!qualifier_matches("crates/ll-memory/src/store.rs", &["ll_router"]));
    }

    #[test]
    fn qualifier_matches_requires_every_segment_not_just_one() {
        assert!(!qualifier_matches("crates/ll-memory/src/store.rs", &["ll_memory", "nonexistent_module"]));
    }

    #[test]
    fn match_anchors_bare_name_returns_every_same_named_anchor_across_surfaces() {
        let as_of = commit_id("aaaa1111");
        let a = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let b = code_anchor("crates/ll-comms/src/consent/audit.rs", "admit", &as_of);
        let c = doc_anchor("docs/runbooks/other.md", "not-admit", &as_of);
        let graph = build_graph(vec![a, b, c], vec![], vec![], &as_of);
        let matches = match_anchors(&graph, "admit");
        assert_eq!(matches.len(), 2, "both admit-named code anchors must match a bare query");
    }

    #[test]
    fn match_anchors_qualified_narrows_to_the_matching_module_path() {
        let as_of = commit_id("aaaa1111");
        let a = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let b = code_anchor("crates/ll-comms/src/consent/audit.rs", "admit", &as_of);
        let graph = build_graph(vec![a, b], vec![], vec![], &as_of);
        let matches = match_anchors(&graph, "ll_memory::store::admit");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].source_path(), "crates/ll-memory/src/store.rs");
    }

    #[test]
    fn match_anchors_qualified_never_exceeds_the_bare_match_count() {
        let as_of = commit_id("aaaa1111");
        let a = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let b = code_anchor("crates/ll-comms/src/consent/audit.rs", "admit", &as_of);
        let graph = build_graph(vec![a, b], vec![], vec![], &as_of);
        let bare = match_anchors(&graph, "admit");
        let qualified = match_anchors(&graph, "ll_comms::consent::audit::admit");
        assert!(qualified.len() <= bare.len());
        assert_eq!(qualified.len(), 1);
    }

    #[test]
    fn match_anchors_symbol_with_no_double_colon_uses_bare_lookup() {
        let as_of = commit_id("aaaa1111");
        let a = doc_anchor("docs/runbooks/burn-in-bring-up.md", "burn-in-bring-up", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        let matches = match_anchors(&graph, "burn-in-bring-up");
        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn match_anchors_returns_empty_for_an_unknown_symbol() {
        let as_of = commit_id("aaaa1111");
        let a = doc_anchor("docs/runbooks/x.md", "x", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        assert!(match_anchors(&graph, "totally_unknown_symbol_xyz").is_empty());
    }

    #[test]
    fn match_anchors_result_is_sorted_by_anchor_id() {
        let as_of = commit_id("aaaa1111");
        let a = code_anchor("crates/aa/src/lib.rs", "shared", &as_of);
        let b = code_anchor("crates/bb/src/lib.rs", "shared", &as_of);
        let graph = build_graph(vec![a, b], vec![], vec![], &as_of);
        let matches = match_anchors(&graph, "shared");
        assert_eq!(matches.len(), 2);
        assert!(matches[0].id() < matches[1].id(), "match order must follow AnchorId order");
    }

    #[test]
    fn match_anchors_qualifier_with_no_real_segments_matches_trivially() {
        let as_of = commit_id("aaaa1111");
        let a = doc_anchor("docs/runbooks/x.md", "x", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        // "::x" -> qualifier="" -> zero real segments -> matches trivially.
        let matches = match_anchors(&graph, "::x");
        assert_eq!(matches.len(), 1);
    }

    // ------------------------------------------------------------------
    // stamp_freshness (scratch-repo-backed) — the recomputed-digest
    // algorithm.
    // ------------------------------------------------------------------

    fn seed_doc_repo(label: &str) -> (ScratchRepo, CommitId) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("docs/runbooks/killtest-sample.md", "# Sample\n\nbody\n");
        let sha = repo.commit("seed");
        (repo, commit_id(&sha))
    }

    #[test]
    fn stamp_freshness_unmutated_anchor_with_a_real_matching_committed_digest_is_fresh_at_head() {
        let (repo_fixture, as_of) = seed_doc_repo("fresh");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let anchor = matching_anchor(
            &repo_fixture,
            "docs/runbooks/killtest-sample.md",
            "docs/runbooks/killtest-sample.md",
            "killtest-sample",
            &as_of,
            None,
        );
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(freshness, Freshness::FreshAtHead);
    }

    #[test]
    fn stamp_freshness_uncommitted_delete_is_in_flight() {
        // RULING R-P0-2 r6/FC-4 REVERSES the pre-amendment law this test used
        // to pin (`Dangling`): an uncommitted delete at an unmoved `HEAD` is
        // an autonomous-window edit in flight, not a default-red alarm. See
        // `tests/kill_test.rs::freshness_uncommitted_delete_is_in_flight_never_dangling`
        // for the frozen-oracle cross-file pin of the same law.
        let (repo_fixture, as_of) = seed_doc_repo("uncommitted-delete");
        repo_fixture.remove_file("docs/runbooks/killtest-sample.md");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        assert_eq!(repo.head(), &as_of, "the delete must be uncommitted -- HEAD must not move");
        let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(freshness, Freshness::InFlight);
    }

    #[test]
    fn stamp_freshness_committed_delete_is_tombstoned() {
        let (repo_fixture, as_of) = seed_doc_repo("committed-delete");
        repo_fixture.git_rm("docs/runbooks/killtest-sample.md");
        let new_head = repo_fixture.commit("delete out of band");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(freshness, Freshness::Tombstoned { deleted_in: commit_id(&new_head) });
    }

    #[test]
    fn stamp_freshness_renamed_file_is_tombstoned() {
        let (repo_fixture, as_of) = seed_doc_repo("renamed");
        repo_fixture.git_mv("docs/runbooks/killtest-sample.md", "docs/runbooks/renamed.md");
        repo_fixture.commit("rename out of band");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert!(matches!(freshness, Freshness::Tombstoned { .. }));
    }

    #[test]
    fn stamp_freshness_committed_content_mutation_is_stale_but_audited() {
        let (repo_fixture, as_of) = seed_doc_repo("content-mutated");
        let anchor = matching_anchor(
            &repo_fixture,
            "docs/runbooks/killtest-sample.md",
            "docs/runbooks/killtest-sample.md",
            "killtest-sample",
            &as_of,
            None,
        );
        repo_fixture.write_file("docs/runbooks/killtest-sample.md", "# Sample (mutated)\n\nnew body\n");
        repo_fixture.commit("mutate content out of band");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(freshness, Freshness::StaleButAudited { as_of: as_of.clone() });
    }

    #[test]
    fn stamp_freshness_uncommitted_content_mutation_at_the_same_head_is_stale_but_audited() {
        // The digest-mismatch branch without HEAD moving at all: a real
        // edge every P0 extractor must handle correctly (the anchor's
        // recorded digest was computed BEFORE this mutation).
        let (repo_fixture, as_of) = seed_doc_repo("uncommitted-content-mutation");
        let anchor = matching_anchor(
            &repo_fixture,
            "docs/runbooks/killtest-sample.md",
            "docs/runbooks/killtest-sample.md",
            "killtest-sample",
            &as_of,
            None,
        );
        repo_fixture.write_file("docs/runbooks/killtest-sample.md", "# Sample (mutated, uncommitted)\n");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        assert_eq!(repo.head(), &as_of, "HEAD must not have moved (nothing was committed)");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::StaleButAudited { as_of: as_of.clone() },
            "an uncommitted content change at a stable HEAD must never stamp Fresh"
        );
    }

    #[test]
    fn stamp_freshness_never_fresh_once_head_moved_even_when_this_anchors_bytes_are_untouched() {
        let (repo_fixture, as_of) = seed_doc_repo("unrelated-commit-moves-head");
        let anchor = matching_anchor(
            &repo_fixture,
            "docs/runbooks/killtest-sample.md",
            "docs/runbooks/killtest-sample.md",
            "killtest-sample",
            &as_of,
            None,
        );
        // A commit that touches a completely different file -- this
        // anchor's own derivation-source bytes stay byte-identical.
        repo_fixture.write_file("docs/runbooks/unrelated.md", "# Unrelated\n");
        repo_fixture.commit("unrelated change");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        assert_ne!(repo.head(), &as_of);
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::StaleButAudited { as_of: as_of.clone() },
            "HEAD moved for any reason is sufficient for StaleButAudited (DESIGN §16 point 3), even \
             though the digest would still recompute identically"
        );
    }

    #[test]
    fn stamp_freshness_path_that_never_existed_is_dangling() {
        let (repo_fixture, as_of) = seed_doc_repo("never-existed");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let anchor = doc_anchor("docs/runbooks/never-was-here.md", "never-was-here", &as_of);
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(freshness, Freshness::Dangling);
    }

    #[test]
    fn stamp_freshness_propagates_a_genuine_git_error() {
        let (repo_fixture, _as_of) = seed_doc_repo("bad-as-of");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        // A shape-valid but non-existent commit id, paired with a source
        // path that does not exist either: this always reaches the
        // `!exists` branch, which always consults the diff regardless of
        // `head_moved`, so a bogus `as_of` propagates a real git failure.
        let bogus = commit_id("deadfeed0000");
        let anchor = doc_anchor("docs/runbooks/never-existed.md", "never-existed", &bogus);
        let result = stamp(&anchor, &repo);
        assert!(matches!(result, Err(UltramapError::Git { .. })), "got {result:?}");
    }

    #[test]
    fn stamp_freshness_multiple_anchors_in_one_repo_are_stamped_independently() {
        let repo_fixture = ScratchRepo::new("multi-anchor");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/keep.md", "# Keep\n");
        repo_fixture.write_file("docs/runbooks/drop.md", "# Drop\n");
        let sha = repo_fixture.commit("seed two docs");
        let as_of = commit_id(&sha);
        repo_fixture.git_rm("docs/runbooks/drop.md");
        repo_fixture.commit("drop one of the two");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");

        let keep = doc_anchor("docs/runbooks/keep.md", "keep", &as_of);
        let drop = doc_anchor("docs/runbooks/drop.md", "drop", &as_of);
        assert_eq!(
            stamp(&keep, &repo).expect("stamp keep"),
            Freshness::StaleButAudited { as_of: as_of.clone() },
            "HEAD moved, so even the untouched doc is StaleButAudited, not Fresh"
        );
        assert!(matches!(stamp(&drop, &repo).expect("stamp drop"), Freshness::Tombstoned { .. }));
    }

    // ------------------------------------------------------------------
    // stamp_freshness — the SHO KEYSTONE fix: derivation_path is the
    // authority, source_path is display-only and NEVER consulted for
    // freshness (L1#1).
    // ------------------------------------------------------------------

    #[test]
    fn stamp_freshness_detects_a_mutation_to_derivation_path_even_though_source_path_names_a_different_untouched_file() {
        // Recreates the exact SHO census/just/receipt shape: `source_path`
        // is a DECOY the freshness algorithm must never consult; the real
        // digest source lives at `derivation_path`.
        let repo_fixture = ScratchRepo::new("keystone-derivation-mutated");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/decoy.md", "# Decoy\n\nnever touched by this test.\n");
        repo_fixture.write_file("docs/graph/graph.json", "{\"nodes\":[{\"label\":\"seed\"}]}");
        let sha = repo_fixture.commit("seed decoy + real digest source");
        let as_of = commit_id(&sha);
        let anchor = matching_anchor(&repo_fixture, "docs/runbooks/decoy.md", "docs/graph/graph.json", "seed-node", &as_of, None);

        // Mutate ONLY the real digest source, uncommitted; the decoy stays
        // byte-identical throughout.
        repo_fixture.write_file("docs/graph/graph.json", "{\"nodes\":[{\"label\":\"mutated\"}]}");
        let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
        assert_eq!(repo.head(), &as_of, "the mutation must be uncommitted");

        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::StaleButAudited { as_of: as_of.clone() },
            "SHO KEYSTONE (L1#1): a same-HEAD mutation to the REAL digest source (derivation_path) \
             must never stamp Fresh just because the unrelated display path (source_path) is \
             untouched; got {freshness:?}"
        );
    }

    #[test]
    fn stamp_freshness_ignores_a_mutation_to_source_path_when_derivation_path_is_untouched() {
        // The inverse of the previous test: mutating ONLY the decoy display
        // path must never affect freshness -- proves source_path is
        // genuinely never consulted, not merely "also" consulted.
        let repo_fixture = ScratchRepo::new("keystone-decoy-mutated");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/decoy.md", "# Decoy\n\noriginal.\n");
        repo_fixture.write_file("docs/graph/graph.json", "{\"nodes\":[{\"label\":\"seed\"}]}");
        let sha = repo_fixture.commit("seed decoy + real digest source");
        let as_of = commit_id(&sha);
        let anchor = matching_anchor(&repo_fixture, "docs/runbooks/decoy.md", "docs/graph/graph.json", "seed-node", &as_of, None);

        // Mutate ONLY the decoy display path, uncommitted; the real digest
        // source stays byte-identical.
        repo_fixture.write_file("docs/runbooks/decoy.md", "# Decoy\n\nmutated, but irrelevant.\n");
        let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");

        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::FreshAtHead,
            "a mutation to source_path (a display-only hint) must never affect freshness when the \
             real, COMMITTED derivation_path is untouched; got {freshness:?}"
        );
    }

    #[test]
    fn stamp_freshness_untracked_derivation_source_mutation_is_detected_without_any_git_history() {
        // The Just-shaped case the diff-only design could never catch: the
        // digest source is NEVER `git add`-ed, so `git diff` structurally
        // cannot observe any mutation to it. Only a direct read-and-rehash
        // detects this.
        let repo_fixture = ScratchRepo::new("untracked-mutated");
        repo_fixture.init();
        repo_fixture.write_file("justfile", "recipe:\n    @echo hi\n");
        let sha = repo_fixture.commit("seed justfile only");
        let as_of = commit_id(&sha);
        // dump.json is written AFTER the seed commit and never committed.
        repo_fixture.write_file("dump.json", "{\"recipes\":{\"recipe\":{\"parameters\":[]}}}");
        let anchor = matching_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, None);

        repo_fixture.write_file("dump.json", "{\"recipes\":{\"recipe\":{\"parameters\":[{\"name\":\"x\"}]}}}");
        let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover after mutation");
        assert_eq!(repo.head(), &as_of, "dump.json was never committed -- HEAD cannot have moved");

        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::StaleButAudited { as_of: as_of.clone() },
            "an untracked derivation source's mutation must be detected via direct digest \
             recomputation, independent of git diff; got {freshness:?}"
        );
    }

    // ------------------------------------------------------------------
    // stamp_freshness — H3: a digest derived from UNCOMMITTED working-tree
    // bytes must never confer `FreshAtHead` (genuine, organ-facing)
    // authority, even though it is perfectly self-consistent — RULING
    // R-P0-2 r5/FC-2 (RB quartet Q1) types this exact state as
    // `FreshInWorkTree` rather than folding it into `StaleButAudited`: it is
    // fresh to the map's own re-derivation, never an all-clear, but it is
    // NOT the same "needs re-derivation" signal a genuine drift produces.
    // ------------------------------------------------------------------

    #[test]
    fn stamp_freshness_a_digest_derived_from_dirty_worktree_bytes_is_never_fresh_at_head() {
        // THE H3 ATTACK, exactly: edit a tracked derivation source WITHOUT
        // committing, and only THEN extract. The anchor's digest is now the
        // digest of the MALICIOUS bytes, so re-hashing the working tree at
        // resolve time AGREES with it — conditions (1) and (2) both pass.
        // Before the original H3 fix this stamped bare `Fresh`: the dirty
        // bytes certified themselves. Only the HEAD blob can break that
        // self-reference — R-P0-2 r5 then typed the result as
        // `FreshInWorkTree` (mirroring `rb_quartet_q1_uncommitted_edit_at_
        // unmoved_head_is_fresh_in_work_tree` in `tests/freshness_seed.rs`),
        // never `FreshAtHead`.
        let (repo_fixture, as_of) = seed_doc_repo("h3-dirty-extraction");
        repo_fixture.write_file(
            "docs/runbooks/killtest-sample.md",
            "# Sample\n\nEVIDENCE FORGED WITHOUT A COMMIT\n",
        );
        // `matching_anchor` digests the file as it stands NOW -- i.e. it
        // simulates an extraction that ran against the already-dirty tree.
        let anchor = matching_anchor(
            &repo_fixture,
            "docs/runbooks/killtest-sample.md",
            "docs/runbooks/killtest-sample.md",
            "killtest-sample",
            &as_of,
            None,
        );
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        assert_eq!(repo.head(), &as_of, "HEAD must not have moved -- nothing was committed");

        // Sanity: the self-consistency that made this Fresh is REAL, so this
        // test cannot pass for the wrong reason (a digest that never matched
        // would fail condition (2) and prove nothing about H3).
        let worktree = std::fs::read(repo_fixture.path().join("docs/runbooks/killtest-sample.md")).expect("read");
        assert_eq!(
            &crate::anchor::content_digest_of_region(&worktree, None),
            anchor.content_digest(),
            "sanity: the anchor's digest MUST agree with the dirty worktree, or condition (2) -- not \
             H3's condition (3) -- would be what rejects it"
        );

        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_ne!(
            freshness,
            Freshness::FreshAtHead,
            "H3: a digest derived from UNCOMMITTED bytes must never stamp FreshAtHead, however \
             self-consistent it is -- the stored digest must also be a COMMITTED digest; got \
             {freshness:?}"
        );
        assert_eq!(
            freshness,
            Freshness::FreshInWorkTree,
            "R-P0-2 r5/FC-2: a self-consistent-but-uncommitted digest stamps FreshInWorkTree, not \
             StaleButAudited -- it is not a drift the map failed to notice, it is a non-authoritative \
             agreement-with-itself; got {freshness:?}"
        );
    }

    #[test]
    fn stamp_freshness_a_clean_tracked_anchor_is_still_fresh_at_head_after_the_h3_committed_check() {
        // POSITIVE CONTROL for H3. Without this, a degenerate fix that simply
        // returned StaleButAudited for every tracked path would pass the test
        // above and quietly abolish `FreshAtHead` for the entire Versioned
        // tree -- which is EXACTLY the failure remediation R1 shipped (it
        // made the two sides hash differently, so nothing was ever Fresh
        // again).
        let (repo_fixture, as_of) = seed_doc_repo("h3-clean-control");
        let anchor = matching_anchor(
            &repo_fixture,
            "docs/runbooks/killtest-sample.md",
            "docs/runbooks/killtest-sample.md",
            "killtest-sample",
            &as_of,
            None,
        );
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::FreshAtHead,
            "an unmutated, COMMITTED derivation source must still stamp FreshAtHead -- H3's \
             committed-digest condition must reject uncommitted bytes, never abolish freshness; got \
             {freshness:?}"
        );
    }

    #[test]
    fn stamp_freshness_untracked_derivation_source_unmutated_is_fresh_in_work_tree() {
        // Positive control for the untracked case above. R-P0-2 r5: an
        // untracked-at-HEAD derivation source has no committed blob to
        // confirm against, so even a byte-for-byte-agreeing, unmutated
        // resolution can only ever be FreshInWorkTree here, never
        // FreshAtHead.
        let repo_fixture = ScratchRepo::new("untracked-unmutated");
        repo_fixture.init();
        repo_fixture.write_file("justfile", "recipe:\n    @echo hi\n");
        let sha = repo_fixture.commit("seed justfile only");
        let as_of = commit_id(&sha);
        repo_fixture.write_file("dump.json", "{\"recipes\":{\"recipe\":{\"parameters\":[]}}}");
        let anchor = matching_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, None);

        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::FreshInWorkTree,
            "an untracked-at-HEAD derivation source can never confer FreshAtHead, even unmutated; got {freshness:?}"
        );
    }

    // ------------------------------------------------------------------
    // stamp_freshness — derivation_span partial-region hashing.
    // ------------------------------------------------------------------

    #[test]
    fn stamp_freshness_span_scoped_anchor_is_stale_when_the_span_itself_is_mutated() {
        let repo_fixture = ScratchRepo::new("span-mutated-inside");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/multi-line.md", "line one\nline two\nline three\n");
        let sha = repo_fixture.commit("seed multi-line doc");
        let as_of = commit_id(&sha);
        let span = Span { start_line: 2, end_line: 2 };
        let anchor = matching_anchor(&repo_fixture, "docs/runbooks/multi-line.md", "docs/runbooks/multi-line.md", "line-two", &as_of, Some(span));

        // Mutate exactly the spanned line (line 2), uncommitted.
        repo_fixture.write_file("docs/runbooks/multi-line.md", "line one\nline TWO CHANGED\nline three\n");
        let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(freshness, Freshness::StaleButAudited { as_of: as_of.clone() });
    }

    #[test]
    fn stamp_freshness_span_scoped_anchor_stays_fresh_when_only_lines_outside_the_span_are_mutated() {
        let repo_fixture = ScratchRepo::new("span-mutated-outside");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/multi-line.md", "line one\nline two\nline three\n");
        let sha = repo_fixture.commit("seed multi-line doc");
        let as_of = commit_id(&sha);
        let span = Span { start_line: 2, end_line: 2 };
        let anchor = matching_anchor(&repo_fixture, "docs/runbooks/multi-line.md", "docs/runbooks/multi-line.md", "line-two", &as_of, Some(span));

        // Mutate lines 1 and 3, uncommitted -- line 2 (the span) is
        // byte-identical.
        repo_fixture.write_file("docs/runbooks/multi-line.md", "line ONE CHANGED\nline two\nline THREE CHANGED\n");
        let repo = RepoAt::discover(repo_fixture.path()).expect("re-discover");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert_eq!(
            freshness,
            Freshness::FreshAtHead,
            "a mutation entirely outside the anchor's own derivation_span must never stamp stale, and \
             the span itself is still backed by a COMMITTED blob, so this must be FreshAtHead, not \
             merely FreshInWorkTree; got {freshness:?}"
        );
    }

    #[test]
    fn stamp_freshness_malformed_zero_start_line_span_never_stamps_any_fresh_variant() {
        let repo_fixture = ScratchRepo::new("malformed-span");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/x.md", "only line\n");
        let sha = repo_fixture.commit("seed");
        let as_of = commit_id(&sha);
        let malformed = Span { start_line: 0, end_line: 1 };
        let loc = locator(Surface::Versioned(VersionedSurface::Runbook), "docs/runbooks/x.md", "x", AnchorKind::RunbookDoc);
        let anchor = Anchor::new(
            loc,
            Confidence::Exact,
            "docs/runbooks/x.md".to_string(),
            Some(malformed),
            [0u8; 32],
            as_of.clone(),
            Provenance::RunbookFsm,
            "docs/runbooks/x.md".to_string(),
            Some(malformed),
            &DerivationToken::for_test(),
        );
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let freshness = stamp(&anchor, &repo).expect("stamp");
        assert!(
            !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
            "a malformed span must never stamp any Fresh variant, never panic; got {freshness:?}"
        );
    }

    // ------------------------------------------------------------------
    // stamp_freshness — fd-relative safety (L1#2): a symlinked or
    // path-escaping derivation_path is refused, never silently treated as
    // a missing surface.
    // ------------------------------------------------------------------

    #[test]
    fn stamp_freshness_symlinked_derivation_path_is_refused_not_silently_dangling() {
        let repo_fixture = ScratchRepo::new("symlink-refused");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/seed.md", "seed\n");
        let sha = repo_fixture.commit("seed");
        let as_of = commit_id(&sha);
        repo_fixture.symlink("/etc/hostname", "docs/graph/graph.json");
        let anchor = census_anchor_at_derivation("docs/graph/graph.json", "sym-node", &as_of);
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let result = stamp(&anchor, &repo);
        assert!(
            matches!(result, Err(UltramapError::UnsafeTarget { .. })),
            "a symlinked derivation_path leaf must be refused as UnsafeTarget, never silently Dangling; got {result:?}"
        );
    }

    #[test]
    fn stamp_freshness_derivation_path_escaping_the_repo_root_is_rejected() {
        let repo_fixture = ScratchRepo::new("escaping-path");
        repo_fixture.init();
        repo_fixture.write_file("docs/runbooks/seed.md", "seed\n");
        let sha = repo_fixture.commit("seed");
        let as_of = commit_id(&sha);
        let anchor = census_anchor_at_derivation("../outside.txt", "escaping-node", &as_of);
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let result = stamp(&anchor, &repo);
        assert!(
            matches!(result, Err(UltramapError::Io { .. })),
            "a derivation_path escaping the repository root via '..' must be rejected, never \
             traversed; got {result:?}"
        );
    }

    /// A `CensusNode`-kind anchor whose `derivation_path` is `derivation`
    /// (independent of any `source_path`) -- used only by the fd-relative
    /// safety tests above, which need to name an arbitrary `derivation_path`
    /// string that may not itself be a sane display path.
    fn census_anchor_at_derivation(derivation: &str, name: &str, as_of: &CommitId) -> Anchor {
        let loc = locator(Surface::Versioned(VersionedSurface::Graph), "crates/fixture/src/lib.rs", name, AnchorKind::CensusNode);
        Anchor::new(
            loc,
            Confidence::Inferred,
            "crates/fixture/src/lib.rs".to_string(),
            None,
            [2u8; 32],
            as_of.clone(),
            Provenance::GraphCensus,
            derivation.to_string(),
            None,
            &DerivationToken::for_test(),
        )
    }

    // ------------------------------------------------------------------
    // digest_source_region — direct unit tests (no file I/O).
    // ------------------------------------------------------------------

    #[test]
    fn digest_source_region_none_span_returns_the_whole_input() {
        let bytes = b"whole file contents\nsecond line\n";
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
        let span = Span { start_line: 0, end_line: 2 };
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
        let span = Span { start_line: 1, end_line: 9999 };
        assert_eq!(digest_source_region(bytes, Some(span)), b"only\ntwo\nlines".to_vec());
    }

    #[test]
    fn digest_source_region_start_line_beyond_available_lines_is_empty() {
        let bytes = b"only\ntwo\nlines";
        let span = Span { start_line: 100, end_line: 200 };
        assert!(digest_source_region(bytes, Some(span)).is_empty());
    }

    #[test]
    fn digest_source_region_empty_bytes_with_none_span_is_empty() {
        assert!(digest_source_region(b"", None).is_empty());
    }

    #[test]
    fn digest_source_region_selecting_the_last_line_only() {
        let bytes = b"first\nsecond\nlast";
        let span = Span { start_line: 3, end_line: 3 };
        assert_eq!(digest_source_region(bytes, Some(span)), b"last".to_vec());
    }

    #[test]
    fn digest_source_region_never_produces_a_trailing_newline_for_a_selected_region() {
        let bytes = b"a\nb\nc\n";
        // Lines here (split on '\n'): "a", "b", "c", "" (a trailing empty
        // segment from the file's own trailing newline) -- selecting lines
        // 1..=3 must join exactly "a\nb\nc", never "a\nb\nc\n".
        let span = Span { start_line: 1, end_line: 3 };
        let region = digest_source_region(bytes, Some(span));
        assert_eq!(region, b"a\nb\nc".to_vec());
        assert!(!region.ends_with(b"\n"));
    }

    #[test]
    fn digest_source_region_is_deterministic() {
        let bytes = b"x\ny\nz";
        let span = Span { start_line: 1, end_line: 2 };
        assert_eq!(digest_source_region(bytes, Some(span)), digest_source_region(bytes, Some(span)));
    }

    #[test]
    fn digest_source_region_full_file_span_equals_the_none_span_result_when_no_trailing_newline() {
        let bytes = b"a\nb\nc";
        let full_span = Span { start_line: 1, end_line: 3 };
        assert_eq!(digest_source_region(bytes, Some(full_span)), digest_source_region(bytes, None));
    }

    // ------------------------------------------------------------------
    // DiffCache — memoization (L4#6).
    // ------------------------------------------------------------------

    #[test]
    fn diff_cache_memoizes_repeated_calls_for_the_same_commit() {
        let repo_fixture = ScratchRepo::new("diff-cache-memoize");
        repo_fixture.init();
        repo_fixture.write_file("a.md", "seed\n");
        let sha = repo_fixture.commit("seed");
        let as_of = commit_id(&sha);
        repo_fixture.write_file("a.md", "changed\n");
        repo_fixture.commit("change");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let mut cache = DiffCache::new(&repo);
        let first = cache.diff_from(&as_of).expect("first diff").to_vec();
        let second = cache.diff_from(&as_of).expect("second diff").to_vec();
        assert_eq!(first, second);
        assert_eq!(cache.entries.len(), 1, "a repeated call with the same commit must not grow the cache");
    }

    #[test]
    fn diff_cache_distinct_commits_populate_distinct_entries() {
        let repo_fixture = ScratchRepo::new("diff-cache-distinct");
        repo_fixture.init();
        repo_fixture.write_file("a.md", "one\n");
        let sha1 = repo_fixture.commit("first");
        repo_fixture.write_file("a.md", "two\n");
        let sha2 = repo_fixture.commit("second");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let mut cache = DiffCache::new(&repo);
        let _ = cache.diff_from(&commit_id(&sha1)).expect("diff from first");
        let _ = cache.diff_from(&commit_id(&sha2)).expect("diff from second");
        assert_eq!(cache.entries.len(), 2);
    }

    #[test]
    fn diff_cache_propagates_a_genuine_git_error() {
        let repo_fixture = ScratchRepo::new("diff-cache-error");
        repo_fixture.init();
        repo_fixture.write_file("a.md", "seed\n");
        repo_fixture.commit("seed");
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let mut cache = DiffCache::new(&repo);
        let bogus = commit_id("0123456789abcdef0123456789abcdef01234567");
        assert!(cache.diff_from(&bogus).is_err());
    }

    // ------------------------------------------------------------------
    // resolve_symbol end-to-end (graph-only, no scratch repo needed).
    // ------------------------------------------------------------------

    fn discover_here() -> RepoAt {
        RepoAt::discover(Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("discover the ll-ultramap crate's own workspace checkout")
    }

    #[test]
    fn resolve_symbol_empty_graph_returns_empty_matches() {
        let as_of = current_head_commit();
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "anything").expect("resolve");
        assert!(result.matches.is_empty());
        assert_eq!(result.symbol, "anything");
    }

    /// The real workspace's own current `HEAD`, used as a harmless `as_of`
    /// stamp for graph-only tests that never mutate anything (so
    /// `stamp_freshness`'s `HEAD`-comparison branch is exercised honestly
    /// against a real, resolvable commit rather than a synthetic one that
    /// would only ever hit the error path).
    fn current_head_commit() -> CommitId {
        discover_here().head().clone()
    }

    #[test]
    fn resolve_symbol_no_match_returns_empty_not_error() {
        let as_of = current_head_commit();
        let a = doc_anchor("docs/runbooks/x.md", "x", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "does_not_exist_anywhere_xyz").expect("resolve");
        assert!(result.matches.is_empty());
    }

    #[test]
    fn resolve_symbol_single_anchor_returns_one_resolution() {
        let as_of = current_head_commit();
        let a = doc_anchor("Cargo.toml", "root-marker", &as_of);
        let graph = build_graph(vec![a.clone()], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "root-marker").expect("resolve");
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].anchor.id(), a.id());
    }

    #[test]
    fn resolve_symbol_symbol_field_echoes_the_query_verbatim() {
        let as_of = current_head_commit();
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "SomeQuery").expect("resolve");
        assert_eq!(result.symbol, "SomeQuery");
    }

    #[test]
    fn resolve_symbol_attesting_only_includes_exact_attestation_edges() {
        let as_of = current_head_commit();
        let target = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let head = receipt_anchor("gate-example", &as_of);
        let edge = Edge::new(head.id(), target.id(), Relation::Attests, Provenance::ReceiptChain).expect("edge");
        let graph = build_graph(vec![target.clone(), head.clone()], vec![edge], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "admit").expect("resolve");
        let target_match = result.matches.iter().find(|m| m.anchor.id() == target.id()).expect("target present");
        assert_eq!(target_match.attesting.len(), 1);
        assert_eq!(target_match.attesting[0].from, head.id());
        assert!(target_match.attesting[0].rel.is_attestation());
        assert_eq!(target_match.attesting[0].from_path, head.source_path());
    }

    #[test]
    fn resolve_symbol_attesting_excludes_a_hand_constructed_self_map_edge() {
        // `Edge::new` structurally refuses a SelfMap attestation edge, so
        // this constructs one directly via the (`pub(crate)`-field) struct
        // literal to prove `FederatedGraph::attesting_edges`'s own D-SELF/
        // NA-4 exclusion holds even against a bypass of the constructor
        // guard.
        let as_of = current_head_commit();
        let target = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let self_map_source = code_anchor("crates/ll-ultramap/src/lib.rs", "self", &as_of);
        let bypassed_edge = Edge {
            from: self_map_source.id(),
            to: target.id(),
            rel: Relation::Attests,
            reverse: Relation::AttestedBy,
            provenance: Provenance::SelfMap,
        };
        let graph = build_graph(vec![target.clone(), self_map_source], vec![bypassed_edge], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "admit").expect("resolve");
        let target_match = result.matches.iter().find(|m| m.anchor.id() == target.id()).expect("target present");
        assert!(target_match.attesting.is_empty(), "a SelfMap edge must never surface as an attestation, even hand-constructed");
    }

    #[test]
    fn resolve_symbol_inferred_evidence_is_labeled_with_the_raw_relation() {
        let as_of = current_head_commit();
        let target = census_anchor("crates/ll-comms/src/consent/audit.rs", "admit", &as_of);
        let caller = census_anchor("crates/ll-comms/tests/envelopes.rs", "some_test", &as_of);
        let ce = CensusEdge::new(caller.id(), target.id(), "calls".to_string(), 0.8);
        let graph = build_graph(vec![target.clone(), caller.clone()], vec![], vec![ce], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "admit").expect("resolve");
        let target_match = result.matches.iter().find(|m| m.anchor.id() == target.id()).expect("target present");
        assert_eq!(target_match.inferred_evidence.len(), 1);
        assert_eq!(target_match.inferred_evidence[0].raw_relation, "calls");
        assert_eq!(target_match.inferred_evidence[0].from, caller.id());
        assert_eq!(target_match.inferred_evidence[0].from_path, caller.source_path());
    }

    #[test]
    fn resolve_symbol_inferred_evidence_is_empty_for_a_code_kind_match() {
        let as_of = current_head_commit();
        // A Code anchor named "admit" that no CensusEdge targets at all
        // (only the separate CensusNode "admit" anchor is targeted, if any
        // — none is constructed here).
        let a = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let graph = build_graph(vec![a.clone()], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "admit").expect("resolve");
        assert_eq!(result.matches.len(), 1);
        assert!(result.matches[0].inferred_evidence.is_empty());
    }

    #[test]
    fn resolve_symbol_qualified_form_also_resolves() {
        let as_of = current_head_commit();
        let a = code_anchor("crates/ll-memory/src/store.rs", "admit", &as_of);
        let b = code_anchor("crates/ll-comms/src/consent/audit.rs", "admit", &as_of);
        let graph = build_graph(vec![a.clone(), b], vec![], vec![], &as_of);
        let repo = discover_here();
        let bare = resolve_symbol(&graph, &repo, "admit").expect("bare resolve");
        let qualified = resolve_symbol(&graph, &repo, "ll_memory::store::admit").expect("qualified resolve");
        assert!(!qualified.matches.is_empty());
        assert!(qualified.matches.len() <= bare.matches.len());
        assert_eq!(qualified.matches[0].anchor.id(), a.id());
    }

    #[test]
    fn resolve_symbol_two_calls_at_a_fixed_state_are_byte_identical() {
        let as_of = current_head_commit();
        let a = doc_anchor("Cargo.toml", "root-marker", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        let repo = discover_here();
        let first = resolve_symbol(&graph, &repo, "root-marker").expect("first");
        let second = resolve_symbol(&graph, &repo, "root-marker").expect("second");
        let first_json = serde_json::to_string(&first).expect("serialize first");
        let second_json = serde_json::to_string(&second).expect("serialize second");
        assert_eq!(first_json, second_json);
    }

    #[test]
    fn resolve_symbol_multiple_matches_are_sorted_by_anchor_id() {
        let as_of = current_head_commit();
        let a = code_anchor("crates/aa/src/lib.rs", "shared_name", &as_of);
        let b = code_anchor("crates/bb/src/lib.rs", "shared_name", &as_of);
        let graph = build_graph(vec![a, b], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "shared_name").expect("resolve");
        assert_eq!(result.matches.len(), 2);
        assert!(result.matches[0].anchor.id() < result.matches[1].anchor.id());
    }

    #[test]
    fn resolve_symbol_json_serializes_the_expected_shape() {
        // `ResolveResult`/`Resolution` are `Serialize`-only (they embed
        // `Anchor`, which deliberately never implements `Deserialize` — see
        // `Resolution`'s own doc comment); this test proves the wire shape
        // is exactly what a `--json` consumer needs via `serde_json::Value`
        // (a generic, always-`Deserialize` type) rather than a typed
        // round-trip.
        let as_of = current_head_commit();
        let a = doc_anchor("Cargo.toml", "root-marker", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "root-marker").expect("resolve");
        let json = serde_json::to_string(&result).expect("serialize");
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse as generic JSON");
        assert_eq!(value.get("symbol").and_then(|v| v.as_str()), Some("root-marker"));
        let matches = value.get("matches").and_then(|v| v.as_array()).expect("matches array present");
        assert_eq!(matches.len(), 1);
        let first = &matches[0];
        assert!(first.get("anchor").is_some());
        assert!(first.get("freshness").is_some());
        assert!(first.get("attesting").is_some());
        assert!(first.get("inferred_evidence").is_some());
    }

    #[test]
    fn resolve_symbol_does_not_panic_on_an_empty_symbol_string() {
        let as_of = current_head_commit();
        let a = doc_anchor("docs/runbooks/x.md", "x", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        let repo = discover_here();
        let result = resolve_symbol(&graph, &repo, "").expect("resolve empty symbol");
        assert!(result.matches.is_empty());
    }

    #[test]
    fn resolve_symbol_multiple_symbols_each_resolve_independently_from_one_graph() {
        let as_of = current_head_commit();
        let a = doc_anchor("Cargo.toml", "root-marker", &as_of);
        let b = doc_anchor("docs/runbooks/x.md", "other-marker", &as_of);
        let graph = build_graph(vec![a, b], vec![], vec![], &as_of);
        let repo = discover_here();
        let first = resolve_symbol(&graph, &repo, "root-marker").expect("resolve first");
        let second = resolve_symbol(&graph, &repo, "other-marker").expect("resolve second");
        assert_eq!(first.matches.len(), 1);
        assert_eq!(second.matches.len(), 1);
        assert_ne!(first.matches[0].anchor.id(), second.matches[0].anchor.id());
    }

    // ------------------------------------------------------------------
    // resolve_symbol — the L4#2 zero-match short-circuit.
    // ------------------------------------------------------------------

    #[test]
    fn resolve_symbol_with_zero_matches_never_opens_a_read_capability() {
        // Discover a scratch repo, then delete its own root directory:
        // `RepoAt::open_read_capability` would now fail (the fd chain can
        // no longer be pinned). A query that matches nothing must still
        // succeed -- proof the capability open (and the inferred-evidence
        // index build) genuinely never happens when there is nothing to
        // stamp.
        let repo_fixture = ScratchRepo::new("zero-match-no-capability");
        repo_fixture.init();
        repo_fixture.write_file("a.md", "seed\n");
        let sha = repo_fixture.commit("seed");
        let as_of = commit_id(&sha);
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        std::fs::remove_dir_all(repo_fixture.path()).expect("remove the scratch repo's own root");

        let result = resolve_symbol(&graph, &repo, "nothing-can-match-an-empty-graph");
        assert!(
            result.is_ok(),
            "a zero-match query must succeed even when the repository root has vanished (the \
             capability must never be opened at all); got {result:?}"
        );
        assert!(result.expect("checked Ok above").matches.is_empty());
    }

    #[test]
    fn resolve_symbol_with_at_least_one_match_does_attempt_the_capability_open() {
        // The positive control for the test above: with a real match
        // present, the same vanished-root repository DOES propagate a
        // genuine error -- proving the previous test's "success" was not
        // simply because the deleted-root trick is harmless.
        let repo_fixture = ScratchRepo::new("has-match-needs-capability");
        repo_fixture.init();
        repo_fixture.write_file("a.md", "seed\n");
        let sha = repo_fixture.commit("seed");
        let as_of = commit_id(&sha);
        let anchor = doc_anchor("a.md", "present-marker", &as_of);
        let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
        let graph = build_graph(vec![anchor], vec![], vec![], &as_of);
        std::fs::remove_dir_all(repo_fixture.path()).expect("remove the scratch repo's own root");

        let result = resolve_symbol(&graph, &repo, "present-marker");
        assert!(
            result.is_err(),
            "a query with a real match must attempt to open a capability over the (now-vanished) \
             repository root and honestly propagate that failure, never silently succeed"
        );
    }

    // ------------------------------------------------------------------
    // resolve_live.
    // ------------------------------------------------------------------

    #[test]
    fn resolve_live_hms_returns_not_yet_implemented() {
        let result = resolve_live(LiveSurface::Memory(MemorySubstrate::Hms));
        assert!(matches!(result, Err(UltramapError::NotYetImplemented { .. })));
    }

    #[test]
    fn resolve_live_injection_db_returns_not_yet_implemented() {
        let result = resolve_live(LiveSurface::Memory(MemorySubstrate::InjectionDb));
        assert!(result.is_err());
        assert!(result.unwrap_err().is_not_yet_implemented());
    }

    #[test]
    fn resolve_live_mempalace_returns_not_yet_implemented() {
        let result = resolve_live(LiveSurface::Memory(MemorySubstrate::MemPalace));
        assert!(matches!(result, Err(UltramapError::NotYetImplemented { .. })));
    }

    #[test]
    fn resolve_live_obsidian_vault_returns_not_yet_implemented() {
        let result = resolve_live(LiveSurface::Memory(MemorySubstrate::ObsidianVault));
        assert!(matches!(result, Err(UltramapError::NotYetImplemented { .. })));
    }

    #[test]
    fn resolve_live_loom_returns_not_yet_implemented() {
        let result = resolve_live(LiveSurface::Loom);
        assert!(matches!(result, Err(UltramapError::NotYetImplemented { .. })));
    }

    #[test]
    fn resolve_live_error_surface_field_is_live_namespaced() {
        let err = resolve_live(LiveSurface::Loom).expect_err("Live path always errors at P0");
        match err {
            UltramapError::NotYetImplemented { surface } => assert!(surface.starts_with("live:")),
            other => panic!("expected NotYetImplemented, got {other:?}"),
        }
    }

    #[test]
    fn resolve_live_distinct_surfaces_carry_distinct_wire_labels() {
        let hms = resolve_live(LiveSurface::Memory(MemorySubstrate::Hms)).unwrap_err();
        let loom = resolve_live(LiveSurface::Loom).unwrap_err();
        let (UltramapError::NotYetImplemented { surface: hms_surface }, UltramapError::NotYetImplemented { surface: loom_surface }) =
            (hms, loom)
        else {
            panic!("both errors must be NotYetImplemented");
        };
        assert_ne!(hms_surface, loom_surface);
    }

    // ------------------------------------------------------------------
    // Structural / serde tests for the small result types.
    // ------------------------------------------------------------------

    #[test]
    fn attesting_edge_serializes_with_the_expected_field_names() {
        let edge = AttestingEdge { from: sample_id(), rel: Relation::Attests, from_path: "a.rs".to_string() };
        let json = serde_json::to_value(&edge).expect("serialize");
        assert!(json.get("from").is_some());
        assert!(json.get("rel").is_some());
        assert!(json.get("from_path").is_some());
    }

    #[test]
    fn inferred_ref_serializes_with_the_expected_field_names() {
        let evidence = InferredRef { from: sample_id(), raw_relation: "calls".to_string(), from_path: "a.rs".to_string() };
        let json = serde_json::to_value(&evidence).expect("serialize");
        assert_eq!(json.get("raw_relation").and_then(|v| v.as_str()), Some("calls"));
    }

    #[test]
    fn resolution_struct_equality_reflects_field_equality() {
        let as_of = current_head_commit();
        let anchor = doc_anchor("Cargo.toml", "root-marker", &as_of);
        let a = Resolution {
            anchor: anchor.clone(),
            freshness: Freshness::FreshAtHead,
            attesting: vec![],
            inferred_evidence: vec![],
        };
        let b = a.clone();
        assert_eq!(a, b);
        let mut c = a.clone();
        c.freshness = Freshness::Dangling;
        assert_ne!(a, c);
    }

    #[test]
    fn resolve_result_clone_is_independent_of_the_original() {
        let as_of = current_head_commit();
        let a = doc_anchor("Cargo.toml", "root-marker", &as_of);
        let graph = build_graph(vec![a], vec![], vec![], &as_of);
        let repo = discover_here();
        let original = resolve_symbol(&graph, &repo, "root-marker").expect("resolve");
        let mut cloned = original.clone();
        cloned.symbol = "mutated".to_string();
        assert_ne!(original.symbol, cloned.symbol);
        assert_eq!(original.matches, cloned.matches);
    }

    // ------------------------------------------------------------------
    // Private-helper unit tests (collect_attesting / collect_inferred_evidence
    // / source_path_of) exercised directly, independent of resolve_symbol.
    // ------------------------------------------------------------------

    fn sample_id() -> crate::anchor::AnchorId {
        let loc = locator(Surface::Versioned(VersionedSurface::Code), "a.rs", "a", AnchorKind::Fn);
        loc.anchor_id()
    }

    #[test]
    fn collect_attesting_returns_empty_for_an_anchor_with_no_edges() {
        let as_of = current_head_commit();
        let a = code_anchor("crates/aa/src/lib.rs", "lonely", &as_of);
        let graph = build_graph(vec![a.clone()], vec![], vec![], &as_of);
        assert!(collect_attesting(&graph, &a).is_empty());
    }

    #[test]
    fn source_path_of_returns_empty_string_for_a_dangling_id() {
        let as_of = current_head_commit();
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        assert_eq!(source_path_of(&graph, &sample_id()), "");
    }

    #[test]
    fn source_path_of_returns_the_anchors_source_path_when_present() {
        let as_of = current_head_commit();
        let a = doc_anchor("docs/runbooks/x.md", "x", &as_of);
        let graph = build_graph(vec![a.clone()], vec![], vec![], &as_of);
        assert_eq!(source_path_of(&graph, &a.id()), "docs/runbooks/x.md");
    }

    #[test]
    fn collect_inferred_evidence_ignores_non_census_source_anchors() {
        // A hand-constructed CensusEdge whose `from` is a Code-kind anchor
        // (something the real CensusExtractor never produces) must not
        // leak into the evidence — proves the documented CensusNode-only
        // boundary explicitly.
        let as_of = current_head_commit();
        let source = code_anchor("crates/aa/src/lib.rs", "helper", &as_of);
        let target = code_anchor("crates/aa/src/lib.rs", "admit", &as_of);
        let ce = CensusEdge::new(source.id(), target.id(), "calls".to_string(), 1.0);
        let graph = build_graph(vec![source, target.clone()], vec![], vec![ce], &as_of);
        assert!(
            collect_inferred_evidence(&graph, &target.id()).is_empty(),
            "a non-CensusNode source must never yield inferred evidence"
        );
    }

    #[test]
    fn collect_inferred_evidence_groups_multiple_edges_to_the_same_target() {
        let as_of = current_head_commit();
        let target = census_anchor("crates/x/src/y.rs", "target_fn", &as_of);
        let caller_a = census_anchor("crates/x/tests/a.rs", "test_a", &as_of);
        let caller_b = census_anchor("crates/x/tests/b.rs", "test_b", &as_of);
        let ce_a = CensusEdge::new(caller_a.id(), target.id(), "calls".to_string(), 1.0);
        let ce_b = CensusEdge::new(caller_b.id(), target.id(), "calls".to_string(), 1.0);
        let graph = build_graph(vec![target.clone(), caller_a, caller_b], vec![], vec![ce_a, ce_b], &as_of);
        assert_eq!(collect_inferred_evidence(&graph, &target.id()).len(), 2);
    }

    #[test]
    fn collect_inferred_evidence_empty_graph_is_empty() {
        let as_of = current_head_commit();
        let orphan = census_anchor("crates/x/src/y.rs", "target_fn", &as_of);
        let graph = build_graph(vec![], vec![], vec![], &as_of);
        assert!(collect_inferred_evidence(&graph, &orphan.id()).is_empty());
    }

    #[test]
    fn qualifier_matches_is_a_generic_convention_not_hardcoded_to_admit() {
        // Proves the segment-matching logic is the real, general
        // crate-directory-hyphenation convention rather than a literal
        // check tuned to any one symbol.
        assert!(qualifier_matches("crates/ll-router/src/registry.rs", &["ll_router", "registry"]));
        assert!(!qualifier_matches("crates/ll-router/src/registry.rs", &["ll_memory", "store"]));
    }

    // ======================================================================
    // freshness::source — dedicated RULING R-P0-2/DR2 coverage for the
    // committed-vs-work-tree split (`cargo test -p ll-ultramap
    // freshness::source` selects exactly this nested module: the test path
    // `resolve::tests::freshness::source::<name>` literally contains
    // `freshness::source`). Reuses the shared `tests` module fixtures
    // (`ScratchRepo`/`seed_doc_repo`/`matching_anchor`/`stamp`/`commit_id`)
    // rather than duplicating them.
    // ======================================================================
    mod freshness {
        mod source {
            use super::super::{commit_id, matching_anchor, stamp, seed_doc_repo, ScratchRepo};
            use crate::repo::RepoAt;
            use crate::resolve::Freshness;

            #[test]
            fn committed_match_stamps_fresh_at_head() {
                let (repo_fixture, as_of) = seed_doc_repo("freshness-source-committed-match");
                let anchor = matching_anchor(
                    &repo_fixture,
                    "docs/runbooks/killtest-sample.md",
                    "docs/runbooks/killtest-sample.md",
                    "killtest-sample",
                    &as_of,
                    None,
                );
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::FreshAtHead,
                    "an unmutated anchor whose derivation source is committed at HEAD, with a matching \
                     region digest, must stamp FreshAtHead; got {freshness:?}"
                );
            }

            #[test]
            fn untracked_source_stamps_fresh_in_work_tree() {
                let repo_fixture = ScratchRepo::new("freshness-source-untracked");
                repo_fixture.init();
                repo_fixture.write_file("justfile", "recipe:\n    @echo hi\n");
                let sha = repo_fixture.commit("seed justfile only");
                let as_of = commit_id(&sha);
                repo_fixture.write_file("dump.json", "{\"recipes\":{\"recipe\":{\"parameters\":[]}}}");
                let anchor = matching_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, None);
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::FreshInWorkTree,
                    "an unmutated anchor whose derivation source is NOT tracked at HEAD must stamp \
                     FreshInWorkTree, never FreshAtHead; got {freshness:?}"
                );
            }

            #[test]
            fn committed_and_untracked_sources_stamp_mutually_exclusive_fresh_variants() {
                // The property this quartet exists to pin: two inputs
                // differing ONLY in whether the derivation source has a
                // committed HEAD blob must always diverge to the two
                // DISTINCT Fresh variants -- never the same variant twice,
                // and never a single stamp_freshness call producing
                // something that could be read as "both".
                let (committed_fixture, committed_as_of) = seed_doc_repo("freshness-source-committed-exclusive");
                let committed_anchor = matching_anchor(
                    &committed_fixture,
                    "docs/runbooks/killtest-sample.md",
                    "docs/runbooks/killtest-sample.md",
                    "killtest-sample",
                    &committed_as_of,
                    None,
                );
                let committed_repo = RepoAt::discover(committed_fixture.path()).expect("discover committed fixture");
                let committed_freshness = stamp(&committed_anchor, &committed_repo).expect("stamp committed");

                let untracked_fixture = ScratchRepo::new("freshness-source-untracked-exclusive");
                untracked_fixture.init();
                untracked_fixture.write_file("justfile", "recipe:\n    @echo hi\n");
                let sha = untracked_fixture.commit("seed justfile only");
                let untracked_as_of = commit_id(&sha);
                untracked_fixture.write_file("dump.json", "{\"recipes\":{\"recipe\":{\"parameters\":[]}}}");
                let untracked_anchor =
                    matching_anchor(&untracked_fixture, "justfile", "dump.json", "recipe", &untracked_as_of, None);
                let untracked_repo = RepoAt::discover(untracked_fixture.path()).expect("discover untracked fixture");
                let untracked_freshness = stamp(&untracked_anchor, &untracked_repo).expect("stamp untracked");

                assert_eq!(committed_freshness, Freshness::FreshAtHead);
                assert_eq!(untracked_freshness, Freshness::FreshInWorkTree);
                assert_ne!(
                    committed_freshness, untracked_freshness,
                    "stamp_freshness must never conflate a committed derivation source with an \
                     untracked one -- the two inputs must always diverge to distinct Fresh variants"
                );
                assert!(
                    matches!(committed_freshness, Freshness::FreshAtHead)
                        && !matches!(committed_freshness, Freshness::FreshInWorkTree),
                    "a committed-match result must never simultaneously read as FreshInWorkTree"
                );
                assert!(
                    matches!(untracked_freshness, Freshness::FreshInWorkTree)
                        && !matches!(untracked_freshness, Freshness::FreshAtHead),
                    "an untracked-source result must never simultaneously read as FreshAtHead"
                );
            }

            #[test]
            fn stamp_freshness_is_deterministic_for_a_fixed_committed_input() {
                // Determinism, not just correctness: re-running stamp_freshness
                // twice over the exact same unmutated fixture must agree,
                // never flip between the two Fresh variants across calls.
                let (repo_fixture, as_of) = seed_doc_repo("freshness-source-deterministic");
                let anchor = matching_anchor(
                    &repo_fixture,
                    "docs/runbooks/killtest-sample.md",
                    "docs/runbooks/killtest-sample.md",
                    "killtest-sample",
                    &as_of,
                    None,
                );
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                let first = stamp(&anchor, &repo).expect("stamp first");
                let second = stamp(&anchor, &repo).expect("stamp second");
                assert_eq!(first, second, "stamp_freshness must be deterministic for a fixed input");
                assert_eq!(first, Freshness::FreshAtHead);
            }

            #[test]
            fn fresh_at_head_and_fresh_in_work_tree_round_trip_through_json() {
                for sample in [Freshness::FreshAtHead, Freshness::FreshInWorkTree] {
                    let json = serde_json::to_string(&sample).expect("serialize");
                    let back: Freshness = serde_json::from_str(&json).expect("deserialize");
                    assert_eq!(sample, back);
                }
            }

            #[test]
            fn in_flight_round_trips_through_json() {
                // RB-2's own declared variant (the Fresh split's sibling
                // addition to this type) must also serde-round-trip, now
                // that `stamp_missing_derivation_source` produces it in
                // production.
                let json = serde_json::to_string(&Freshness::InFlight).expect("serialize");
                let back: Freshness = serde_json::from_str(&json).expect("deserialize");
                assert_eq!(back, Freshness::InFlight);
            }

            #[test]
            fn fresh_at_head_and_fresh_in_work_tree_serialize_to_distinct_wire_strings() {
                // The wire vocabulary must distinguish the two Fresh variants
                // -- collapsing them back to one string would resurrect the
                // bare `Fresh` defect on the wire, even if the Rust type
                // itself stayed split.
                let head_json = serde_json::to_string(&Freshness::FreshAtHead).expect("serialize FreshAtHead");
                let wt_json = serde_json::to_string(&Freshness::FreshInWorkTree).expect("serialize FreshInWorkTree");
                assert_ne!(
                    head_json, wt_json,
                    "FreshAtHead and FreshInWorkTree must never share one wire representation"
                );
            }
        }

        // ==================================================================
        // freshness::ng1_wire_vocabulary — NG-1 (grill r23) at the wire level.
        // Part (a) of NG-1 ("legacy stamps are type-unrepresentable") is
        // enforced by `Freshness` having no bare `Fresh` variant at all. These
        // pin part (b): the emitted WIRE vocabulary carries the SOURCE of every
        // all-clear in the tag, so no organ can read a working-tree-only
        // agreement as committed authority — and they are the red-proof the
        // P1-E GATE-ULTRAMAP "no bare `fresh` in the wire vocabulary" assertion
        // ratifies. `cargo test -p ll-ultramap freshness::ng1_wire_vocabulary`.
        // ==================================================================
        mod ng1_wire_vocabulary {
            use super::super::commit_id;
            use crate::resolve::{freshness_wire_tag, is_undifferentiated_all_clear_wire_tag, Freshness};

            const HEX_A: &str = "0123456789abcdef0123456789abcdef01234567";
            const HEX_B: &str = "fedcba9876543210fedcba9876543210fedcba98";

            /// One representative of EVERY `Freshness` variant — the complete
            /// vocabulary the crate can emit. `freshness_wire_tag`'s wildcard-free
            /// match guarantees this list stays exhaustive: add a variant and the
            /// helper stops compiling until it is named, at which point this test
            /// battery covers it too.
            fn every_emittable_variant() -> Vec<Freshness> {
                vec![
                    Freshness::FreshAtHead,
                    Freshness::FreshInWorkTree,
                    Freshness::StaleButAudited { as_of: commit_id(HEX_A) },
                    Freshness::Unversioned { resolved_at: "at-HEAD".to_string(), token: String::new() },
                    Freshness::InFlight,
                    Freshness::Dangling,
                    Freshness::SurfaceUnavailable,
                    Freshness::Tombstoned { deleted_in: commit_id(HEX_B) },
                ]
            }

            #[test]
            fn ng1_no_emittable_variant_is_an_undifferentiated_all_clear() {
                // THE invariant NG-1 asserts: nothing the crate can put on the
                // wire is a bare, undifferentiated `Fresh`.
                for variant in every_emittable_variant() {
                    let tag = freshness_wire_tag(&variant);
                    assert!(
                        !is_undifferentiated_all_clear_wire_tag(tag),
                        "wire tag {tag:?} is an undifferentiated all-clear — the bare `Fresh` NG-1 abolished"
                    );
                }
            }

            #[test]
            fn ng1_wire_tag_equals_the_serde_serialization() {
                // The gate-facing helper and serde must name the SAME token, or
                // the gate would assert an invariant over bytes the organ never
                // actually receives. Unit variants serialize as `"Tag"`; struct
                // variants as `{"Tag":{...}}` — in both, `Tag` is the wire tag.
                for variant in every_emittable_variant() {
                    let helper_tag = freshness_wire_tag(&variant);
                    let json = serde_json::to_string(&variant).expect("serialize freshness");
                    let unit_form = format!("\"{helper_tag}\"");
                    let struct_form = format!("{{\"{helper_tag}\":");
                    assert!(
                        json == unit_form || json.starts_with(&struct_form),
                        "wire tag {helper_tag:?} does not match serde output {json:?} — the two authorities drifted"
                    );
                }
            }

            #[test]
            fn ng1_the_two_all_clears_carry_their_source_and_are_distinct() {
                // The only two all-clears are source-qualified and distinguishable.
                let head = freshness_wire_tag(&Freshness::FreshAtHead);
                let work = freshness_wire_tag(&Freshness::FreshInWorkTree);
                assert_ne!(head, work, "the two all-clears must be distinct on the wire");
                assert!(!is_undifferentiated_all_clear_wire_tag(head));
                assert!(!is_undifferentiated_all_clear_wire_tag(work));
                assert!(head.contains("Head") && work.contains("WorkTree"), "each all-clear must name its source");
            }

            #[test]
            fn ng1_the_predicate_flags_the_legacy_bare_fresh_a_reintroduction_would_emit() {
                // The mutation guard: were a bare `Fresh` variant reintroduced,
                // it would serialize to `"Fresh"` — and the predicate MUST flag
                // it (any case), while never flagging the source-qualified tags.
                assert!(is_undifferentiated_all_clear_wire_tag("Fresh"), "the legacy bare stamp must be caught");
                assert!(is_undifferentiated_all_clear_wire_tag("fresh"), "lower-case bare stamp must be caught");
                assert!(is_undifferentiated_all_clear_wire_tag("FRESH"), "upper-case bare stamp must be caught");
                assert!(!is_undifferentiated_all_clear_wire_tag("FreshAtHead"));
                assert!(!is_undifferentiated_all_clear_wire_tag("FreshInWorkTree"));
                assert!(!is_undifferentiated_all_clear_wire_tag("StaleButAudited"));
            }
        }

        // ==================================================================
        // freshness::unversioned — dedicated RULING R-P0-2 r7/r8 (RB-6)
        // coverage for `stamp_token_authority` (`cargo test -p ll-ultramap
        // freshness::unversioned` selects exactly this nested module: the
        // test path `resolve::tests::freshness::unversioned::<name>`
        // literally contains `freshness::unversioned`). Reuses the shared
        // `tests` module fixtures (`ScratchRepo`/`commit_id`/`stamp`/
        // `matching_anchor`) rather than duplicating them.
        // ==================================================================
        mod unversioned {
            use super::super::{commit_id, matching_anchor, stamp, ScratchRepo};
            use crate::anchor::{
                blake3_len_framed, content_digest_of_region, hex_encode, Anchor, AnchorKind, Confidence, Locator,
                RecipeClass, Surface, VersionedSurface,
            };
            use crate::edge::Provenance;
            use crate::repo::{CommitId, DerivationToken, RepoAt};
            use crate::resolve::Freshness;

            /// Builds a token-classed `Recipe` anchor whose `content_digest`
            /// is the real recomputation-rule output over `dump_rel`'s
            /// CURRENT bytes — the same law the parent `tests` module's
            /// `matching_anchor` follows for other surfaces. This module's
            /// own copy because it additionally needs
            /// `Surface::Versioned(VersionedSurface::Just)`/
            /// `AnchorKind::Recipe` (`matching_anchor` is hardcoded to
            /// `RunbookDoc`) and a caller-supplied `generation_token`, which
            /// no other helper in this file threads through.
            fn just_anchor(
                repo_fixture: &ScratchRepo,
                justfile_rel: &str,
                dump_rel: &str,
                name: &str,
                as_of: &CommitId,
                generation_token: Option<String>,
            ) -> Anchor {
                let dump_bytes = std::fs::read(repo_fixture.path().join(dump_rel))
                    .unwrap_or_else(|e| panic!("read the real dump artifact {dump_rel}: {e}"));
                let digest = content_digest_of_region(&dump_bytes, None);
                let locator = Locator {
                    surface: Surface::Versioned(VersionedSurface::Just),
                    module_path: justfile_rel.to_string(),
                    normalized_name: name.to_string(),
                    kind: AnchorKind::Recipe { class: RecipeClass::Observe },
                };
                Anchor::new(
                    locator,
                    Confidence::Exact,
                    justfile_rel.to_string(),
                    None,
                    digest,
                    as_of.clone(),
                    Provenance::JustClassify,
                    dump_rel.to_string(),
                    None,
                    &DerivationToken::for_test(),
                )
                .with_generation_token(generation_token)
            }

            /// Recomputes the RULING R-P0-2 r7 generation token formula
            /// directly — this module's OWN independent copy
            /// (`hex(blake3_len_framed([justfile_blob, dump_bytes]))`),
            /// never calling `stamp_token_authority`'s private recompute
            /// itself, so a test asserting `stamp_freshness`'s output
            /// against this value is a genuine cross-check, not a
            /// tautology.
            fn expected_token(justfile_blob: &[u8], dump_bytes: &[u8]) -> String {
                hex_encode(&blake3_len_framed(&[justfile_blob, dump_bytes]))
            }

            /// Seeds a scratch repo with a committed `justfile` + `dump.json`
            /// pair, returning `(repo_fixture, repo, as_of)`.
            fn seed_just_pair(label: &str, justfile_body: &str, dump_body: &str) -> (ScratchRepo, RepoAt, CommitId) {
                let repo_fixture = ScratchRepo::new(label);
                repo_fixture.init();
                repo_fixture.write_file("justfile", justfile_body);
                repo_fixture.write_file("dump.json", dump_body);
                let sha = repo_fixture.commit("seed justfile + dump");
                let as_of = commit_id(&sha);
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover the seeded scratch repo");
                (repo_fixture, repo, as_of)
            }

            #[test]
            fn token_matches_current_recompute_stamps_fresh_at_head() {
                let (repo_fixture, repo, as_of) =
                    seed_just_pair("unversioned-token-match", "recipe:\n    @true\n", "dump-bytes-v1");
                let justfile_blob = repo
                    .read_blob_at_head("justfile")
                    .expect("read justfile blob")
                    .expect("justfile must be committed");
                let dump_bytes = std::fs::read(repo_fixture.path().join("dump.json")).expect("read dump bytes");
                let token = expected_token(&justfile_blob, &dump_bytes);

                let anchor = just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, Some(token));
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::FreshAtHead,
                    "RULING R-P0-2 r7: a matching generation token IS committed authority -- must stamp \
                     FreshAtHead, got {freshness:?}"
                );
            }

            #[test]
            fn stale_token_beside_a_moved_head_never_stamps_any_fresh_variant() {
                // Mirrors `tests/freshness_seed.rs`'s RB quartet Q3 at the
                // unit level: the committed justfile moves on (HEAD
                // advances) while the anchor's recorded token still names
                // the OLD justfile blob -- caught by `stamp_freshness`'s own
                // `head_moved` early-out before `stamp_token_authority` is
                // ever reached, which is itself part of what this test
                // pins: the token law and the head_moved law must never
                // disagree.
                let (repo_fixture, _repo, as_of) =
                    seed_just_pair("unversioned-token-stale", "recipe:\n    @true\n", "dump-bytes-v1");
                let repo_before = RepoAt::discover(repo_fixture.path()).expect("discover before edit");
                let justfile_blob_before = repo_before
                    .read_blob_at_head("justfile")
                    .expect("read justfile blob")
                    .expect("justfile must be committed");
                let dump_bytes = std::fs::read(repo_fixture.path().join("dump.json")).expect("read dump bytes");
                let original_token = expected_token(&justfile_blob_before, &dump_bytes);

                repo_fixture.write_file("justfile", "recipe:\n    @true # edited\n");
                repo_fixture.commit("edit the committed justfile; leave dump.json stale beside it");
                let repo_after = RepoAt::discover(repo_fixture.path()).expect("discover after edit");
                assert_ne!(repo_after.head(), &as_of, "the justfile edit must be committed -- HEAD must move");

                let anchor =
                    just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, Some(original_token));
                let freshness = stamp(&anchor, &repo_after).expect("stamp");
                assert!(
                    !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
                    "a stale generation token beside a moved HEAD must never stamp any Fresh variant, got \
                     {freshness:?}"
                );
            }

            #[test]
            fn token_absent_on_the_anchor_stamps_unversioned_with_an_empty_token() {
                let (repo_fixture, repo, as_of) =
                    seed_just_pair("unversioned-token-absent", "recipe:\n    @true\n", "dump-bytes-v1");
                // No generation_token recorded on the anchor at all -- r8's
                // "no token, never Fresh" law must fire even though a
                // committed justfile blob genuinely exists and WOULD
                // recompute one.
                let anchor = just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, None);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                match freshness {
                    Freshness::Unversioned { ref token, .. } => assert!(
                        token.is_empty(),
                        "R-P0-2 r8: no recorded generation token must yield an empty token field, got {token:?}"
                    ),
                    other => panic!("expected Unversioned, got {other:?}"),
                }
            }

            #[test]
            fn justfile_blob_unobtainable_at_head_stamps_unversioned_preserving_the_recorded_token() {
                // The justfile itself is UNTRACKED at HEAD (never
                // committed), so the current token is uncomputable -- but
                // the anchor still carries whatever token a prior
                // (hypothetical) extraction recorded. r8: this must still
                // stamp Unversioned, and the `token` field must preserve
                // the RECORDED hex, never silently blank it.
                let repo_fixture = ScratchRepo::new("unversioned-justfile-untracked");
                repo_fixture.init();
                repo_fixture.write_file("README.md", "seed\n");
                let sha = repo_fixture.commit("seed README only -- justfile stays untracked");
                let as_of = commit_id(&sha);
                repo_fixture.write_file("justfile", "recipe:\n    @true\n");
                repo_fixture.write_file("dump.json", "dump-bytes-v1");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");

                let recorded_token = "deadbeefcafefeed".to_string();
                let anchor = just_anchor(
                    &repo_fixture,
                    "justfile",
                    "dump.json",
                    "recipe",
                    &as_of,
                    Some(recorded_token.clone()),
                );
                let freshness = stamp(&anchor, &repo).expect("stamp");
                match freshness {
                    Freshness::Unversioned { ref token, .. } => assert_eq!(
                        *token, recorded_token,
                        "the Unversioned token field must preserve the recorded token hex when the current \
                         one is uncomputable, not blank it"
                    ),
                    other => panic!("expected Unversioned, got {other:?}"),
                }
            }

            #[test]
            fn resolved_at_is_deterministic_across_repeated_stamps_at_the_same_head() {
                let repo_fixture = ScratchRepo::new("unversioned-resolved-at-determinism");
                repo_fixture.init();
                repo_fixture.write_file("README.md", "seed\n");
                let sha = repo_fixture.commit("seed README only -- justfile stays untracked");
                let as_of = commit_id(&sha);
                repo_fixture.write_file("justfile", "recipe:\n    @true\n");
                repo_fixture.write_file("dump.json", "dump-bytes-v1");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                let anchor = just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, None);

                let first = stamp(&anchor, &repo).expect("stamp first");
                let second = stamp(&anchor, &repo).expect("stamp second");
                let first_label = match &first {
                    Freshness::Unversioned { resolved_at, .. } => resolved_at.clone(),
                    other => panic!("expected Unversioned, got {other:?}"),
                };
                let second_label = match &second {
                    Freshness::Unversioned { resolved_at, .. } => resolved_at.clone(),
                    other => panic!("expected Unversioned, got {other:?}"),
                };
                assert_eq!(
                    first_label, second_label,
                    "resolved_at must be a deterministic function of HEAD, never a wall-clock read -- two \
                     stamps at the SAME HEAD must produce the identical label"
                );
                assert!(!first_label.is_empty(), "resolved_at must never be an empty label");
            }

            #[test]
            fn resolved_at_names_the_current_head() {
                let repo_fixture = ScratchRepo::new("unversioned-resolved-at-names-head");
                repo_fixture.init();
                repo_fixture.write_file("README.md", "seed\n");
                let sha = repo_fixture.commit("seed README only -- justfile stays untracked");
                let as_of = commit_id(&sha);
                repo_fixture.write_file("justfile", "recipe:\n    @true\n");
                repo_fixture.write_file("dump.json", "dump-bytes-v1");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                let anchor = just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, None);

                let freshness = stamp(&anchor, &repo).expect("stamp");
                let resolved_at = match &freshness {
                    Freshness::Unversioned { resolved_at, .. } => resolved_at.clone(),
                    other => panic!("expected Unversioned, got {other:?}"),
                };
                let head = repo.head().as_str();
                let prefix = &head[..head.len().min(8)];
                assert!(
                    resolved_at.contains(prefix),
                    "resolved_at must name the current HEAD it resolved against ({prefix}), got {resolved_at:?}"
                );
            }

            #[test]
            fn non_token_surface_never_produces_unversioned_even_when_untracked() {
                // Sanity/contrast: the r8 Unversioned law is scoped to
                // token-authority surfaces (Just). A non-token (Runbook)
                // anchor over an untracked derivation source stamps
                // FreshInWorkTree per the pre-existing H3 path -- never
                // Unversioned. Proves the token branch this fiber added is
                // reached ONLY for `Surface::is_generation_token_authority`.
                let repo_fixture = ScratchRepo::new("unversioned-non-token-contrast");
                repo_fixture.init();
                repo_fixture.write_file("README.md", "seed\n");
                let sha = repo_fixture.commit("seed README only -- the doc below stays untracked");
                let as_of = commit_id(&sha);
                repo_fixture.write_file("docs/runbooks/untracked-sample.md", "# Untracked\n\nbody\n");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                let anchor = matching_anchor(
                    &repo_fixture,
                    "docs/runbooks/untracked-sample.md",
                    "docs/runbooks/untracked-sample.md",
                    "untracked-sample",
                    &as_of,
                    None,
                );
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::FreshInWorkTree,
                    "a non-token surface's untracked derivation source stamps FreshInWorkTree, never \
                     Unversioned; got {freshness:?}"
                );
            }

            #[test]
            fn recorded_token_mismatches_current_recompute_at_unmoved_head_stamps_stale_but_audited() {
                // RM-5 (forge-tester panel hole, non-blocking per the SHO
                // remediation brief): a DIRECT unit test for
                // `stamp_token_authority`'s `Some(recorded)` /
                // current-computes-but-MISMATCHES / HEAD-unmoved arm (this
                // module's own doc for `stamp_token_authority`, the
                // "`Some(recorded)`, but the current token recomputes to
                // something different" bullet). The sibling test
                // `stale_token_beside_a_moved_head_never_stamps_any_fresh_variant`
                // above COMMITS the justfile edit it seeds, which moves
                // `HEAD` and short-circuits inside `stamp_freshness`'s own
                // `head_moved` early-out BEFORE `stamp_token_authority` is
                // ever reached -- so that test can never actually exercise
                // this arm (its own doc comment says so explicitly). This
                // test instead hand-sets a mismatching `generation_token` on
                // an anchor whose justfile + dump are otherwise
                // byte-identical, committed, and UNMOVED -- the only way to
                // reach `stamp_token_authority`'s `Some(_) =>
                // StaleButAudited` branch rather than short-circuiting
                // earlier on `head_moved` or on a digest mismatch.
                let (repo_fixture, repo, as_of) = seed_just_pair(
                    "unversioned-token-mismatch-unmoved-head",
                    "recipe:\n    @true\n",
                    "dump-bytes-v1",
                );
                assert_eq!(repo.head(), &as_of, "sanity: HEAD must stay unmoved for this test to reach stamp_token_authority at all");
                // A syntactically valid, 64-lowercase-hex-shaped token that
                // does NOT equal the real recompute over the actual
                // committed justfile blob + actual dump bytes.
                let wrong_token = "0".repeat(64);
                let anchor = just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, Some(wrong_token));
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::StaleButAudited { as_of: as_of.clone() },
                    "a recorded generation token that MISMATCHES the current recompute at an unmoved \
                     HEAD must stamp StaleButAudited, never any Fresh variant and never Unversioned; \
                     got {freshness:?}"
                );
            }

            #[test]
            fn recorded_token_mismatch_at_unmoved_head_never_stamps_any_fresh_variant() {
                // The same fixture as the direct-arm test above, phrased as
                // the organ-facing kill rule this arm exists to enforce
                // (mirrors the phrasing of every other quartet/kill-rule
                // assertion in this file): a mismatching token must never be
                // silently upgraded to either Fresh variant, regardless of
                // how self-consistent the underlying dump bytes are.
                let (repo_fixture, repo, as_of) =
                    seed_just_pair("unversioned-token-mismatch-never-fresh", "recipe:\n    @true\n", "dump-bytes-v1");
                let wrong_token = "1".repeat(64);
                let anchor = just_anchor(&repo_fixture, "justfile", "dump.json", "recipe", &as_of, Some(wrong_token));
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert!(
                    !matches!(freshness, Freshness::FreshAtHead | Freshness::FreshInWorkTree),
                    "RM-5 kill rule: a recorded generation token that mismatches the current recompute \
                     must never stamp any Fresh variant; got {freshness:?}"
                );
            }
        }
    }

    // ======================================================================
    // tombstone::inflight — dedicated RULING R-P0-2 r6/FC-4 coverage for
    // `stamp_missing_derivation_source`'s three-way split (`cargo test -p
    // ll-ultramap tombstone::inflight` selects exactly this nested module:
    // the test path `resolve::tests::tombstone::inflight::<name>` literally
    // contains `tombstone::inflight`). Reuses the shared `tests` module
    // fixtures (`ScratchRepo`/`seed_doc_repo`/`doc_anchor`/`stamp`/
    // `commit_id`) rather than duplicating them; mirrors the
    // `tests::kill_test.rs::freshness_uncommitted_delete_is_in_flight_never_dangling`
    // frozen oracle from inside this crate's own unit-test surface.
    // ======================================================================
    mod tombstone {
        mod inflight {
            use super::super::{commit_id, doc_anchor, seed_doc_repo, stamp, ScratchRepo};
            use crate::repo::RepoAt;
            use crate::resolve::Freshness;

            #[test]
            fn uncommitted_delete_at_unmoved_head_is_in_flight() {
                let (repo_fixture, as_of) = seed_doc_repo("tombstone-inflight-uncommitted-delete");
                repo_fixture.remove_file("docs/runbooks/killtest-sample.md");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover after uncommitted delete");
                assert_eq!(repo.head(), &as_of, "the delete must be uncommitted -- HEAD must not move");
                let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::InFlight,
                    "an uncommitted delete at an unmoved HEAD must stamp InFlight (R-P0-2 r6/FC-4), got {freshness:?}"
                );
            }

            #[test]
            fn committed_delete_is_tombstoned_not_in_flight() {
                let (repo_fixture, as_of) = seed_doc_repo("tombstone-inflight-committed-delete");
                repo_fixture.git_rm("docs/runbooks/killtest-sample.md");
                let new_head = repo_fixture.commit("delete out of band");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover after committed delete");
                assert_ne!(repo.head(), &as_of, "the delete must be committed -- HEAD must move");
                let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::Tombstoned { deleted_in: commit_id(&new_head) },
                    "a committed delete (HEAD moved) must stamp Tombstoned, never InFlight, got {freshness:?}"
                );
            }

            #[test]
            fn uncommitted_rename_at_unmoved_head_is_in_flight() {
                // `git mv` without a following `commit()` stages the rename
                // in the index but leaves HEAD exactly where it was -- the
                // same unmoved-HEAD autonomous window as an uncommitted
                // delete, reached via DiffStatus::Renamed { from } rather
                // than DiffStatus::Deleted.
                let (repo_fixture, as_of) = seed_doc_repo("tombstone-inflight-uncommitted-rename");
                repo_fixture.git_mv("docs/runbooks/killtest-sample.md", "docs/runbooks/killtest-sample-moved.md");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover after uncommitted rename");
                assert_eq!(repo.head(), &as_of, "the rename must be uncommitted -- HEAD must not move");
                let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::InFlight,
                    "an uncommitted rename-away at an unmoved HEAD must stamp InFlight (R-P0-2 r6/FC-4), got {freshness:?}"
                );
            }

            #[test]
            fn committed_rename_is_tombstoned_not_in_flight() {
                let (repo_fixture, as_of) = seed_doc_repo("tombstone-inflight-committed-rename");
                repo_fixture.git_mv("docs/runbooks/killtest-sample.md", "docs/runbooks/killtest-sample-moved.md");
                repo_fixture.commit("rename out of band");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover after committed rename");
                assert_ne!(repo.head(), &as_of, "the rename must be committed -- HEAD must move");
                let anchor = doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert!(
                    matches!(freshness, Freshness::Tombstoned { .. }),
                    "a committed rename (HEAD moved) must stamp Tombstoned, never InFlight, got {freshness:?}"
                );
            }

            #[test]
            fn never_existed_path_is_dangling_never_in_flight() {
                // A path with no history at all: neither diff basis ever
                // attributes it, at either a moved or an unmoved HEAD -- the
                // genuinely-unexplained-absence case must stay Dangling.
                let (repo_fixture, as_of) = seed_doc_repo("tombstone-inflight-never-existed");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                assert_eq!(repo.head(), &as_of, "HEAD must not have moved for this fixture");
                let anchor = doc_anchor("docs/runbooks/never-was-here.md", "never-was-here", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::Dangling,
                    "a path with no history at an unmoved HEAD must stay Dangling, never InFlight, got {freshness:?}"
                );
            }

            #[test]
            fn never_existed_path_is_dangling_even_after_head_moves() {
                let (repo_fixture, as_of) = seed_doc_repo("tombstone-inflight-never-existed-head-moved");
                repo_fixture.write_file("docs/runbooks/unrelated.md", "# Unrelated\n");
                repo_fixture.commit("unrelated change moves HEAD");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                assert_ne!(repo.head(), &as_of, "HEAD must have moved for this fixture");
                let anchor = doc_anchor("docs/runbooks/never-was-here.md", "never-was-here", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::Dangling,
                    "a path with no history stays Dangling even once HEAD has moved for an unrelated reason, got {freshness:?}"
                );
            }

            #[test]
            fn in_flight_is_never_confused_with_tombstoned_or_dangling() {
                let others = [Freshness::Dangling, Freshness::Tombstoned { deleted_in: commit_id("cafef00d") }];
                for other in others {
                    assert_ne!(
                        Freshness::InFlight,
                        other,
                        "InFlight must never equal Dangling or Tombstoned"
                    );
                }
            }

            #[test]
            fn uncommitted_delete_of_an_unrelated_file_never_stamps_this_anchors_missing_source_in_flight() {
                // The `attributable` check must be keyed on THIS anchor's own
                // `derivation_path`, never on "something was deleted
                // somewhere in the working tree" -- an uncommitted delete of
                // an unrelated file must not make an unrelated missing
                // anchor look attributed.
                let repo_fixture = ScratchRepo::new("tombstone-inflight-unrelated-delete");
                repo_fixture.init();
                repo_fixture.write_file("docs/runbooks/keep.md", "# Keep\n");
                let sha = repo_fixture.commit("seed one doc, no drop.md ever existed");
                let as_of = commit_id(&sha);
                repo_fixture.remove_file("docs/runbooks/keep.md");
                let repo = RepoAt::discover(repo_fixture.path()).expect("discover");
                assert_eq!(repo.head(), &as_of, "HEAD must not have moved");
                let anchor = doc_anchor("docs/runbooks/never-existed-either.md", "never-existed-either", &as_of);
                let freshness = stamp(&anchor, &repo).expect("stamp");
                assert_eq!(
                    freshness,
                    Freshness::Dangling,
                    "an unrelated uncommitted delete must never attribute a DIFFERENT anchor's missing \
                     source, got {freshness:?}"
                );
            }

            #[test]
            fn uncommitted_delete_and_committed_delete_of_the_same_history_diverge() {
                // The same seed, the same deletion -- differing only in
                // whether it was committed -- must diverge to the two
                // distinct, mutually exclusive stamps, never collapse to one.
                let (uncommitted_fixture, uncommitted_as_of) =
                    seed_doc_repo("tombstone-inflight-diverge-uncommitted");
                uncommitted_fixture.remove_file("docs/runbooks/killtest-sample.md");
                let uncommitted_repo = RepoAt::discover(uncommitted_fixture.path()).expect("discover uncommitted");
                let uncommitted_anchor =
                    doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &uncommitted_as_of);
                let uncommitted_freshness = stamp(&uncommitted_anchor, &uncommitted_repo).expect("stamp uncommitted");

                let (committed_fixture, committed_as_of) = seed_doc_repo("tombstone-inflight-diverge-committed");
                committed_fixture.git_rm("docs/runbooks/killtest-sample.md");
                committed_fixture.commit("delete out of band");
                let committed_repo = RepoAt::discover(committed_fixture.path()).expect("discover committed");
                let committed_anchor =
                    doc_anchor("docs/runbooks/killtest-sample.md", "killtest-sample", &committed_as_of);
                let committed_freshness = stamp(&committed_anchor, &committed_repo).expect("stamp committed");

                assert_eq!(uncommitted_freshness, Freshness::InFlight);
                assert!(matches!(committed_freshness, Freshness::Tombstoned { .. }));
                assert_ne!(
                    uncommitted_freshness, committed_freshness,
                    "an uncommitted vs. committed delete of the same path must never stamp the same Freshness"
                );
            }
        }
    }
}
