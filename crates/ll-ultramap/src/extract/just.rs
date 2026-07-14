//! `ll_just` classifier → `Recipe` anchors carrying their safety class.
//!
//! Fiber F9/F10 (`DESIGN_ULTRAMAP_P0.md` §10): consumes `ll_just`
//! ([`JustDump::parse`] + [`Classifier`]) over a **committed** `just --dump
//! --dump-format json` artifact — hermetically, matching `ll-just`'s own
//! law that it never shells `just` — and emits one [`crate::anchor::Anchor`]
//! per recipe, carrying the recipe's `ll_just::Class` mirrored onto
//! [`crate::anchor::RecipeClass`] via [`AnchorKind::Recipe`]. No edges at
//! P0: the safety class carried on the anchor is the payload KT-3 needs, not
//! a graph relation.
//!
//! # Read-only, honest-missing, honest-parse-failure
//!
//! [`JustExtractor::extract`] reads its dump artifact via
//! [`crate::fdio`]'s fd-relative, `O_NOFOLLOW`-guarded primitives — never a
//! path-based check-then-use — so a symlinked dump (or a symlinked ancestor
//! directory) is refused, never followed. A genuinely *missing* dump (no
//! parent directory, or no leaf file) yields an empty [`Extraction`]
//! ([`DESIGN_ULTRAMAP_P0.md`] §10: "Missing dump → empty `Extraction`
//! (honest)") — never a fabricated one. A dump that exists but fails to
//! parse (malformed JSON, non-UTF-8 bytes, oversized per `ll_just`'s own
//! cap or [`crate::fdio::DEFAULT_MAX_READ_BYTES`]) is a real
//! [`crate::UltramapError::Parse`], never silently swallowed.
//!
//! # Fidelity — never distorts a safety class it did not compute
//!
//! [`map_recipe_class`] is a total, golden-table-pinned mirror of
//! `ll_just::Class` — this extractor never re-derives a recipe's safety
//! class itself (that would risk drifting from `ll_just`'s own classifier
//! logic); it only carries the class `ll_just::Classifier` already computed
//! onto the anchor unchanged.
//!
//! # As-built amendment (cross-family SHO closure, P0 hardening pass)
//!
//! The live cross-family security review (`state/ultramap/sho-p0-lens1-
//! fstoctou.md`, KEYSTONE finding L1#1) found this extractor's
//! [`crate::anchor::Anchor::source_path`] pointed at the repo-relative
//! JUSTFILE the dump's own `source` field names, while
//! [`crate::anchor::Anchor::content_digest`] was actually formed from the
//! *dump artifact's* own recipe bytes. A same-HEAD, uncommitted mutation of
//! the dump artifact alone (never touching the justfile itself) therefore
//! changed `content_digest` on re-extraction while leaving every `git diff`
//! entry `source_path` could match untouched — `resolve.rs`'s path-keyed
//! freshness check could never observe it. Two changes close this:
//!
//! - **[`Anchor::derivation_path`] now names [`JustExtractor::dump_path`]
//!   itself** (rendered repo-relative via [`super::census::repo_relative_string`]
//!   when possible) — the *exact* artifact whose bytes formed
//!   [`Anchor::content_digest`]. [`Anchor::source_path`] keeps its
//!   pre-existing, still-legitimate *display* meaning (the repo-relative
//!   justfile the dump's `source` field names, or a best-available
//!   fallback) — a materially different, and still useful, coordinate the
//!   dump artifact never physically is. **This did not itself close L1#1**
//!   at the time it landed (`resolve.rs::stamp_freshness` still git-diff-
//!   matched on `source_path`, not `derivation_path`) — see the newer
//!   "As-built amendment (2026-07-12" section below for the fiber that
//!   actually closed it, once `resolve.rs` itself was rewritten to
//!   re-derive from `derivation_path`.
//! - **The repository root [`Anchor::source_path`]/[`Anchor::derivation_path`]
//!   render repo-relative against is derived fresh from `extract`'s own
//!   `repo: &`[`crate::repo::RepoAt`] parameter** (`repo.root()`) on every
//!   call — never stored on [`JustExtractor`] itself (the P0 keystone
//!   oracle contract; see `crate::extract`'s own "as-built amendment" doc).
//!
//! # As-built amendment (2026-07-12, positive-control keystone remediation)
//!
//! `derivation_path` naming the dump artifact (above) closed HALF of L1#1;
//! the other half — `content_digest` actually being re-derivable from that
//! artifact's raw bytes — was not yet true: `content_digest` was a
//! length-framed BLAKE3 fingerprint over a SELECTION of a recipe's own
//! decoded fields, a formula `resolve.rs::stamp_freshness`'s raw-byte
//! recompute (a genuine drift detector needs to be able to reproduce the
//! value from bytes alone) could never reproduce. The live main-loop
//! positive-control finding (`tests/freshness_seed.rs`'s
//! `seed_unmutated_anchor_at_same_head_is_fresh_for_just`) proved the
//! consequence: an UNMUTATED Just recipe anchor could never stamp `Fresh`
//! either — a freshness map that is never `Fresh` is as broken as one that
//! is always `Fresh`. `content_digest` is now
//! `crate::anchor::content_digest_of_region(&raw dump bytes, None)` — see
//! `SurfaceExtractor::extract`'s own doc for exactly where it is computed,
//! and this module's own "content_digest" section below for the
//! deliberate, accepted per-recipe granularity consequence.
//!
//! # As-built amendment (2026-07-13, RULING R-P0-2 r7/RB-4: the generation
//! # token)
//!
//! The 2026-07-12 amendment above closed L1#1 for `content_digest`, but the
//! Just surface still had no answer to a DIFFERENT question `resolve.rs`
//! needs: is the dump artifact this extractor just read still bound to the
//! justfile it claims to describe, or was the justfile edited (and
//! committed) while the dump artifact — generated output, never itself
//! committed — was left stale beside it? A `git diff --name-status` path
//! match against `Anchor::source_path` can never answer this: the dump
//! artifact and the justfile are two DIFFERENT files, and only the dump
//! artifact's bytes are what `content_digest` hashes.
//!
//! [`JustExtractor`] now computes a **generation token**
//! ([`Anchor::generation_token`], carried via [`Anchor::with_generation_token`])
//! for every recipe anchor it emits: a length-prefixed BLAKE3 digest
//! ([`crate::anchor::blake3_len_framed`], R2-2 — no concatenation-boundary
//! collisions) over exactly two frames — the committed justfile blob at
//! `HEAD` (read via [`crate::repo::RepoAt::read_blob_at_head`] against this
//! extraction's own `source_path`), then the dump artifact's raw bytes this
//! extraction actually read — hex encoded ([`compute_generation_token`]).
//! Editing and COMMITTING the justfile while the dump stays stale changes
//! the recomputed token even though the dump's own bytes (and therefore
//! `content_digest`) are completely unchanged
//! (`tests/freshness_seed.rs::rb_quartet_q3_stale_dump_beside_edited_committed_justfile_changes_the_generation_token`) —
//! this is the mechanism `resolve.rs` (a later fiber, not owned by this
//! one) recomputes against and compares to decide whether a Just recipe's
//! stamp may ever be `FreshAtHead`/`FreshInWorkTree`.
//!
//! When `source_path` names no committed blob at `HEAD` at all — an
//! untracked or altogether absent justfile, including the common case
//! where `source_path` is only a best-available ABSOLUTE fallback because
//! the dump's recorded source lies outside the repository entirely
//! ([`repo_relative_source_path`]) — [`generation_token_for`] answers
//! `None`: there is no committed authority to bind a token to, so the
//! anchor is emitted with `generation_token() == None`
//! ([`Anchor::generation_token`] docs; `resolve.rs` turns that into the
//! honest `Unversioned` stamp per r8 — never a fabricated token, and never
//! this extractor's job to decide what stamp that implies).
//!
//! # 2026-07-13 remediation: RM-2 (cross-family SHO F3 HIGH) — token
//! # minting is now constrained, never self-mintable by a crafted dump
//!
//! A live cross-family security judge (`state/ultramap/sho-rb-session-b.log`)
//! found the token mechanism above self-mints its OWN authority: a crafted
//! dump could name **any** committed blob as `dump.source` (not
//! necessarily a real justfile at all), and [`generation_token_for`] would
//! read that blob and mint a token over it framed with the attacker's own
//! dump bytes — `resolve.rs` then recomputes the SAME attacker-selected
//! pair and stamps `FreshAtHead` for entirely invented recipes, because
//! nothing ever proved the dump's contents were actually generated from the
//! blob it names.
//!
//! [`generation_token_for`] now mints a token ONLY when BOTH additional
//! constraints hold, checked in this order (either failing ⇒ `None`, the
//! same honest "no token" outcome [`generation_token_for`] already produced
//! for an untracked justfile — r8's honesty path then stamps `Unversioned`,
//! never any Fresh variant):
//!
//! 1. **The committed source is justfile-shaped**
//!    ([`source_path_is_justfile_shaped`]): `source_path`'s basename must be
//!    exactly `justfile`, `Justfile`, or `.justfile` — the three names
//!    `just` itself recognizes. A dump naming an arbitrary committed file
//!    (a `README.md`, a `.rs` source file, ...) can never mint a token no
//!    matter how convincingly its `recipes` object is shaped.
//! 2. **Every recipe name the dump claims lexically appears as a recipe
//!    header in the committed justfile blob**
//!    ([`every_recipe_name_has_a_header_line_in_justfile_blob`]): a
//!    conservative, syntax-agnostic scan (never a full justfile parser) for
//!    a line whose first token — after stripping an optional leading `@` —
//!    is exactly the recipe's name, reaching a bare `:` before any `#`
//!    comment on that line (see that function's own doc for the exact
//!    shape and its accepted false-negative/false-positive trade-off). A
//!    non-UTF-8 justfile blob fails this check outright (never a token).
//!
//! # Disclosed residual (ratified interpretation)
//!
//! This binds **name-membership + blob identity**, not **body fidelity**: a
//! dump that genuinely names a real, committed `justfile` and genuinely
//! echoes recipe names that justfile really defines still mints a token
//! even if the dump's OWN per-recipe fields (doc/parameters/dependencies/
//! body) were never actually produced by running `just --dump` over that
//! exact justfile — the two-frame token only ever hashes the dump
//! ARTIFACT's raw bytes plus the justfile BLOB's raw bytes (RB-4's own
//! design), never a re-derivation of one from the other. Full
//! dump-regeneration provenance (proving the dump's bytes are the genuine
//! `just --dump` output of the named justfile, not merely a plausible
//! hand-crafted document naming real recipes) is the P-Live token
//! substrate's job (r24), not this extractor's.
//!
//! # As-built amendment (P1 pattern step: the `SnapshotSource` seam bridge)
//!
//! [`JustExtractor::extract`] and [`JustExtractor::extract_committed`] now
//! share one pure core, [`extract_dump_core`], that differs only in which
//! [`crate::extract::snapshot_source::SnapshotSource`] it reads the dump
//! ARTIFACT's raw bytes through: [`crate::extract::snapshot_source::WorkTreeSource`]
//! (working tree, fd-relative, `O_NOFOLLOW`) for `extract`, or
//! [`crate::extract::snapshot_source::HeadSource`] (the pinned `HEAD`
//! commit, via `git cat-file`) for `extract_committed` — mirroring
//! `census.rs`'s own `extract_census_core` bridge exactly. `repo: &`[`RepoAt`]
//! is used only for `repo.root()` (to compute the repo-relative coordinate
//! the seam requires) and, inside [`extract_dump`], `repo.open_read_capability()`
//! for `cap.head()`/`cap.derivation_token()` (`as_of` stamping and
//! [`crate::anchor::Anchor`] construction authority).
//!
//! **The generation-token machinery (RULING R-P0-2 r7/RB-4, above) is
//! UNCHANGED and deliberately NOT routed through `source`.**
//! [`generation_token_for`] still reads the committed justfile blob via
//! [`crate::repo::RepoAt::read_blob_at_head`] directly, regardless of which
//! `source` supplied the dump artifact's own bytes — this is an ORTHOGONAL
//! `HEAD` read the token mechanism needs by definition (it binds whichever
//! dump bytes were actually just read to the COMMITTED justfile, never to
//! whatever snapshot the dump artifact's OWN bytes happened to come from),
//! and repurposing it to flow through `source` would collapse `extract`'s
//! token into a same-snapshot comparison against itself on a dirty tree,
//! silently defeating the Q3 staleness detection this whole mechanism
//! exists for
//! (`tests/freshness_seed.rs::rb_quartet_q3_stale_dump_beside_edited_committed_justfile_changes_the_generation_token`).
//!
//! **Two disclosed, behavior-preserving-for-production deltas — both
//! fail-closed (they only ever turn a previously-accepted odd input into a
//! refusal, never the reverse), exactly mirroring `census.rs`'s own two
//! deltas of the same shape:**
//!
//! 1. *Live path, unscoped-to-repo:* the LIVE path previously read
//!    [`JustExtractor`]'s dump artifact through a raw, repo-independent
//!    `fdio` walk (the now-removed `read_dump_bytes`) — an absolute path
//!    was read verbatim, and a *relative* path was resolved against the
//!    current process's working directory; neither was ever checked
//!    against the discovered repository's root at all. Routing `extract`
//!    through [`crate::extract::snapshot_source::WorkTreeSource`] means the
//!    live path now requires the same repo-root-relative coordinate the
//!    committed path already required for an absolute input, so a dump
//!    artifact outside the repo root — or named only by a bare relative
//!    path — is now refused ([`UltramapError::Io`]) rather than silently
//!    read via an ambient filesystem or cwd-relative path.
//! 2. *Committed path, already-relative input:* the COMMITTED path's
//!    pre-reroute helper (the now-removed `committed_relative_path`)
//!    accepted an already-repo-relative dump path verbatim as a `git`
//!    pathspec, with no lexical repo-root verification at all (unlike its
//!    own absolute-input branch). Now `extract_committed` — like `extract`
//!    — resolves the dump path through [`repo_relative_string`] against
//!    `repo.root()`, so a dump path that is not an absolute path *under*
//!    the repo root is now refused with the same [`UltramapError::Io`]
//!    rather than used unverified. This is the symmetric half: after the
//!    reroute BOTH entry points demand an absolute, in-repo coordinate, so
//!    the two paths can never disagree on which file they resolve.
//!
//! Every production caller (`ll-cli`'s `root.join(DEFAULT_JUST_DUMP_PATH)`)
//! always supplies an absolute, in-repo path, so both deltas are
//! unobservable in production.
//!
//! **A third, TEST-ONLY consequence, unique to this fiber** (`census.rs`'s
//! own fixtures were already written directly inside their own scratch
//! repos): this module's own test suite previously exercised
//! [`JustExtractor::extract`] against real fixture files living in this
//! crate's `tests/fixtures/f9/` directory, deliberately paired with
//! disposable, UNRELATED scratch repositories used only for `RepoAt`/
//! `as_of` bookkeeping. A `WorkTreeSource`/`HeadSource` can never resolve a
//! path outside the repository root it is pinned to (an fd-relative
//! capability structurally cannot open outside its own root file
//! descriptor; [`crate::repo::RepoAt::read_blob_at_head`] structurally
//! cannot name a blob outside its own tree), so every such test now routes
//! its dump path through the test module's own `seeded_dump_path` helper —
//! which copies a byte-identical copy of the fixture INTO the scratch
//! repo's own root the first time it is asked for a path that does not
//! already resolve there — rather than pointing at the external fixtures
//! directory directly. This changes only the FILESYSTEM COORDINATE a
//! test's dump artifact lives at during that test; every content-derived
//! assertion (recipe counts, safety classes, digests, spans...) is
//! unchanged, since the fixture's own bytes are copied verbatim. The
//! `no-source-dump.json`/`vendored-dump.json` tests, which already exercise
//! the real `workspace_root()` repository (a repository this crate's own
//! `tests/fixtures/f9/` directory is legitimately nested inside), needed no
//! such change.

use std::path::{Path, PathBuf};

use ll_just::{Class, Classifier, JustDump};

use crate::anchor::{
    blake3_len_framed, content_digest_of_region, hex_encode, Anchor, AnchorKind, Confidence, Locator, RecipeClass,
    Surface, VersionedSurface,
};
use crate::edge::Provenance;
use crate::error::UltramapError;
use crate::extract::census::repo_relative_string;
use crate::extract::private::Sealed;
use crate::extract::snapshot_source::{HeadSource, SnapshotSource, WorkTreeSource};
use crate::fdio;
use crate::repo::RepoAt;

use super::{Extraction, SurfaceExtractor};

/// The Just surface extractor: consumes a committed `just --dump
/// --dump-format json` artifact and emits one [`Anchor`] per recipe,
/// carrying that recipe's `ll_just` safety class.
///
/// `dump_path` names the JSON artifact to read — a caller (the P0 assembler,
/// `ll-cli`'s `ultramap` command, or a test fixture) supplies a path to a
/// vendored/committed dump; this extractor never shells `just` itself. The
/// repository root used to render [`Anchor::source_path`]/
/// [`Anchor::derivation_path`] repo-relative is derived fresh from
/// `extract`'s own `repo: &`[`RepoAt`] parameter on every call — never
/// stored here (see this module's own "as-built amendment" doc).
#[derive(Debug, Clone)]
pub struct JustExtractor {
    dump_path: PathBuf,
}

impl JustExtractor {
    /// Builds an extractor that will read its `just --dump` JSON artifact
    /// from `dump_path` when [`SurfaceExtractor::extract`] is called.
    #[must_use]
    pub fn new(dump_path: PathBuf) -> Self {
        JustExtractor { dump_path }
    }

    /// Extracts the Just surface exclusively from the dump blob in the
    /// pinned commit (via [`crate::extract::snapshot_source::HeadSource`] —
    /// see this module's own "as-built amendment (P1 pattern step..." doc).
    /// Missing committed input is an honest empty surface; mutable or
    /// untracked working-tree bytes are never consulted.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError`] for a dump path that does not resolve to a
    /// coordinate inside the pinned repository root, a failed object-store
    /// read, malformed UTF-8/JSON, or classifier refusal.
    pub fn extract_committed(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        extract_dump_core(repo, &self.dump_path, &HeadSource::new(repo))
    }
}

impl Sealed for JustExtractor {}

impl SurfaceExtractor for JustExtractor {
    fn surface(&self) -> Surface {
        Surface::Versioned(VersionedSurface::Just)
    }

    /// Reads and classifies every recipe in this extractor's dump artifact,
    /// exclusively through [`crate::extract::snapshot_source::WorkTreeSource`]
    /// (see this module's own "as-built amendment (P1 pattern step..." doc).
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if this extractor's dump path does not
    /// resolve to a coordinate inside the discovered repository's root (see
    /// [`extract_dump_core`]'s own doc), [`UltramapError::UnsafeTarget`] if
    /// the dump path (or any ancestor directory) is a symlink,
    /// [`UltramapError::Io`] for any other genuine read failure (including
    /// the content exceeding [`crate::fdio::DEFAULT_MAX_READ_BYTES`]), or
    /// [`UltramapError::Parse`] if the dump exists but is not valid UTF-8 or
    /// not a well-formed `just --dump` document. A genuinely *missing* dump
    /// artifact (no parent directory, or no leaf file) yields `Ok` with an
    /// empty [`Extraction`], never an error.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        extract_dump_core(repo, &self.dump_path, &WorkTreeSource::new(&cap))
    }
}

/// Shared core for both [`JustExtractor::extract`] (working tree, via
/// [`crate::extract::snapshot_source::WorkTreeSource`]) and
/// [`JustExtractor::extract_committed`] (pinned `HEAD`, via
/// [`crate::extract::snapshot_source::HeadSource`]): resolves `dump_path`
/// to a repository-root-relative coordinate, reads its bytes exclusively
/// through `source`, and funnels the result into [`extract_dump`]. `source`
/// is the ONLY thing that differs between the two call paths — see this
/// module's own "as-built amendment (P1 pattern step..." doc and
/// [`crate::extract::snapshot_source`]'s doc for why `WorkTreeSource` and
/// `HeadSource` legitimately disagree on a dirty tree and agree on a clean
/// one.
///
/// [`extract_dump`] independently reads the committed justfile blob (for
/// [`generation_token_for`]'s two-frame token) directly via
/// [`crate::repo::RepoAt::read_blob_at_head`] — an ORTHOGONAL `HEAD` read
/// this core function never routes through `source`; see this module's own
/// "as-built amendment (P1 pattern step..." doc for why that must stay
/// true.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `dump_path` does not resolve to a
/// coordinate inside `repo`'s root (a raw filesystem path escape, absolute
/// or otherwise, is refused rather than silently read); otherwise
/// propagates whatever `source.read` or [`extract_dump`] returns.
fn extract_dump_core(repo: &RepoAt, dump_path: &Path, source: &dyn SnapshotSource) -> Result<Extraction, UltramapError> {
    let relative = repo_relative_string(dump_path, repo.root()).ok_or_else(|| UltramapError::Io {
        path: dump_path.display().to_string(),
        reason: format!(
            "Just dump input must be inside the pinned repository root (its parent, {}, was never even a \
             candidate to search under the pinned root)",
            fdio::parent_dir_or_cwd(dump_path).display()
        ),
    })?;
    let raw = source.read(&relative)?;
    extract_dump(repo, dump_path, raw)
}

/// Shared parser/deriver for live and committed dump bytes.
fn extract_dump(repo: &RepoAt, dump_path: &Path, raw: Option<Vec<u8>>) -> Result<Extraction, UltramapError> {
    let cap = repo.open_read_capability()?;
    let repo_root = repo.root();
    let Some(raw) = raw else {
        return Ok(Extraction::empty(cap.head().clone()));
    };
    let dump_digest = content_digest_of_region(&raw, None);
    // Borrows `raw` rather than consuming it (unlike the pre-RB-4
    // `String::from_utf8(raw)`) so the SAME raw bytes are still available
    // below for `generation_token_for`'s "dump_bytes" frame -- no clone
    // needed, and it is provably the exact bytes this extraction read.
    let text = std::str::from_utf8(&raw).map_err(|err| UltramapError::Parse {
        surface: "just".to_string(),
        path: dump_path.display().to_string(),
        reason: format!("dump is not valid UTF-8: {err}"),
    })?;
    let dump = JustDump::parse(text).map_err(|err| UltramapError::Parse {
        surface: "just".to_string(),
        path: dump_path.display().to_string(),
        reason: err.to_string(),
    })?;
    let module_path = dump.source.clone().unwrap_or_else(|| dump_path.display().to_string());
    let source_path = repo_relative_source_path(dump.source.as_deref(), repo_root, dump_path);
    let derivation_path = repo_relative_string(dump_path, repo_root).unwrap_or_else(|| dump_path.display().to_string());
    let generation_token = generation_token_for(repo, &source_path, &raw, &dump)?;
    let classifier = Classifier::new(&dump);
    let classifications = classifier.classify_all();
    let as_of = cap.head().clone();
    let token = cap.derivation_token();
    let mut anchors = Vec::with_capacity(classifications.len());
    for (name, classification) in &classifications {
        if dump.recipe(name).is_none() {
            continue;
        }
        let locator = Locator {
            surface: Surface::Versioned(VersionedSurface::Just),
            module_path: module_path.clone(),
            normalized_name: name.clone(),
            kind: AnchorKind::Recipe { class: map_recipe_class(classification.class) },
        };
        anchors.push(
            Anchor::new(
                locator,
                Confidence::Exact,
                source_path.clone(),
                None,
                dump_digest,
                as_of.clone(),
                Provenance::JustClassify,
                derivation_path.clone(),
                None,
                &token,
            )
            .with_generation_token(generation_token.clone()),
        );
    }
    let mut extraction = Extraction::new(anchors, Vec::new(), Vec::new(), as_of);
    extraction.canonicalize();
    Ok(extraction)
}

// ============================================================================
// generation_token — the RULING R-P0-2 r7/RB-4 Just freshness authority.
// ============================================================================

/// Computes this dump's RB-4/r7 generation token, if the justfile
/// `source_path` names has a committed blob at `HEAD` to bind one to AND
/// (RM-2, SHO F3 HIGH) that committed source genuinely looks like a
/// justfile the dump's own recipe names actually appear in. `None` when any
/// constraint fails: there is no such blob (an untracked or otherwise
/// absent justfile, or a `source_path` that cannot even be interpreted as a
/// safe repo-relative coordinate, e.g. the best-available ABSOLUTE fallback
/// [`repo_relative_source_path`] returns when the dump's recorded source
/// lies outside the repository entirely), `source_path`'s basename is not
/// justfile-shaped ([`source_path_is_justfile_shaped`]), or the dump names a
/// recipe that does not lexically appear as a header in the committed
/// justfile blob ([`every_recipe_name_has_a_header_line_in_justfile_blob`])
/// — the honest r8 law, now also RM-2-constrained: no verified committed
/// authority, no token, and never a fabricated one. See this module's own
/// "2026-07-13 remediation: RM-2" doc section for the full rationale and the
/// disclosed name-membership-not-body-fidelity residual this narrowing
/// still accepts.
///
/// # Errors
///
/// Propagates a genuine [`crate::repo::RepoAt::read_blob_at_head`] plumbing
/// failure (a real git error against an otherwise-valid repo-relative
/// path) — never silently swallowed. A merely untracked justfile, a
/// `source_path` this function cannot even treat as repo-relative, a
/// non-justfile-shaped basename, or a dump naming a recipe absent from the
/// committed justfile blob, is `Ok(None)`, not an error.
fn generation_token_for(
    repo: &RepoAt,
    source_path: &str,
    dump_bytes: &[u8],
    dump: &JustDump,
) -> Result<Option<String>, UltramapError> {
    if !source_path_is_justfile_shaped(source_path) {
        return Ok(None);
    }
    let Some(blob) = justfile_blob_at_head(repo, source_path)? else {
        return Ok(None);
    };
    if !every_recipe_name_has_a_header_line_in_justfile_blob(&blob, dump.recipe_names()) {
        return Ok(None);
    }
    Ok(Some(compute_generation_token(&blob, dump_bytes)))
}

/// RM-2 constraint 1 (SHO F3 HIGH): `true` iff `source_path`'s basename is
/// exactly one of the three names `just` itself recognizes as its default
/// justfile (`justfile`, `Justfile`, `.justfile`) — case exactly as `just`'s
/// own convention distinguishes them, never case-insensitively. Narrows
/// token minting to a committed source that is at least NOMINALLY a
/// justfile, before ever reading its bytes or checking recipe-name
/// membership: a crafted dump naming an arbitrary committed file (a
/// `README.md`, a `.rs` source, ...) can never mint a token no matter how
/// convincingly its `recipes` object is shaped. This is a filename-shape
/// check only — it does not itself prove the named blob's CONTENTS are a
/// well-formed justfile, which
/// [`every_recipe_name_has_a_header_line_in_justfile_blob`] partially
/// closes next.
fn source_path_is_justfile_shaped(source_path: &str) -> bool {
    matches!(
        Path::new(source_path).file_name().and_then(std::ffi::OsStr::to_str),
        Some("justfile" | "Justfile" | ".justfile")
    )
}

/// RM-2 constraint 2 (SHO F3 HIGH): `true` iff EVERY name `recipe_names`
/// yields lexically appears as a recipe definition header somewhere in
/// `justfile_blob` — a conservative, syntax-agnostic scan
/// ([`recipe_header_name`]), never a full justfile parser. `false`
/// (never a token) if `justfile_blob` is not valid UTF-8, or if the dump
/// invents even ONE recipe name the committed justfile blob does not
/// itself define as a header — the all-or-nothing rule closes the same
/// self-minting gap for a partially-forged dump (a mix of real and
/// invented recipe names) as it does for a wholly-invented one, matching
/// [`crate::anchor::content_digest_of_region`]'s own shared-whole-dump
/// granularity (every recipe in one dump already shares one
/// `content_digest`, so sharing one generation-token gate is the same
/// conservative direction).
fn every_recipe_name_has_a_header_line_in_justfile_blob<'a>(
    justfile_blob: &[u8],
    recipe_names: impl Iterator<Item = &'a str>,
) -> bool {
    let Ok(text) = std::str::from_utf8(justfile_blob) else {
        return false;
    };
    let header_names: std::collections::BTreeSet<&str> = text.lines().filter_map(recipe_header_name).collect();
    recipe_names.into_iter().all(|name| header_names.contains(name))
}

/// Extracts the recipe name a single justfile line declares as its header,
/// if any — the conservative lexical check
/// [`every_recipe_name_has_a_header_line_in_justfile_blob`] applies per
/// line, never a full justfile parser.
///
/// Hardened per the Session-B round-2 cross-family SHO finding (2026-07-13,
/// `state/ultramap/sho-rb-session-b-r2.log` finding 1): the earlier form
/// `trim_start()`ed each line and accepted ANY `:` before a `#`, so an
/// INDENTED recipe-body line such as `    echo "status:"` lexically
/// qualified `echo` as a committed recipe name — letting a crafted dump
/// forge name-membership itself. Two structural rules of `just` syntax now
/// gate the match instead:
///
/// 1. **Column 0 only.** A recipe header always begins at the start of its
///    line; a recipe BODY line is always indented. A line with leading
///    whitespace can never name a header, so body content can never
///    qualify a name — the exact round-2 bypass.
/// 2. **The clause's FIRST `:` must not be `:=`.** `name := value`
///    assignments, `alias x := y`, and `set … := …` are column-0 lines
///    whose first colon is the assignment operator, never a header
///    terminator. (A genuine header whose parameter default contains a
///    colon, e.g. `deploy target="a:b":`, is still accepted — the name it
///    qualifies is genuinely defined by that very line.)
///
/// After stripping one optional leading `@` (`just`'s quiet-recipe prefix,
/// valid directly on a recipe's name), the leading token must be
/// justfile-identifier-shaped (ASCII alphanumerics, `-`, `_`). The check
/// still deliberately prefers FALSE POSITIVES over any FALSE NEGATIVE: a
/// missed real header only ever costs a legitimately-unmutated recipe its
/// token (falling back to `Unversioned`, never a forged `Fresh`), while a
/// spurious match can only ever help a name that some column-0 line in the
/// committed justfile — a coordinate the attacker does not control —
/// already, lexically, appears to define.
fn recipe_header_name(line: &str) -> Option<&str> {
    // Rule 1: headers live at column 0; indented lines are recipe bodies.
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let unquieted = line.strip_prefix('@').unwrap_or(line);
    if unquieted.is_empty() || unquieted.starts_with('#') || unquieted.starts_with('[') {
        return None;
    }
    let name_end = unquieted.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))?;
    if name_end == 0 {
        return None;
    }
    let name = &unquieted[..name_end];
    let rest = &unquieted[name_end..];
    let clause_end = rest.find('#').unwrap_or(rest.len());
    let clause = &rest[..clause_end];
    // Rule 2: the first UNQUOTED `:` decides — a header terminator
    // qualifies; the `:=` assignment operator never does; and a colon
    // inside a quoted string is argument text, never a header terminator
    // (round-3 SHO finding 1: `mod foo 'path:colon.just'` is a valid
    // column-0 directive whose only colon lives in its quoted module path —
    // it must never qualify `mod` as a recipe name). Single-quoted `just`
    // strings have no escapes; double-quoted ones honor backslash escapes.
    // A `#` that the comment cut above removed while it sat inside quotes
    // only ever SHRINKS the scanned clause — a false NEGATIVE (no token,
    // Unversioned), never a forged qualification.
    let mut in_single = false;
    let mut in_double = false;
    let mut skip_next = false;
    for (i, c) in clause.char_indices() {
        if skip_next {
            skip_next = false;
            continue;
        }
        match c {
            '\\' if in_double => skip_next = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ':' if !in_single && !in_double => {
                return if clause[i + 1..].starts_with('=') { None } else { Some(name) };
            }
            _ => {}
        }
    }
    None
}

/// Reads the committed justfile blob at `HEAD` `source_path` names, if any.
/// `Ok(None)` when `source_path` cannot even be interpreted as a safe
/// repo-relative coordinate ([`looks_repo_relative`] — absolute,
/// `..`-escaping, empty, or option-like: the same shape
/// [`crate::repo::RepoAt::read_blob_at_head`] itself refuses) — checked
/// HERE, before ever calling it, so a `source_path` this crate has already
/// decided is a "best-available absolute fallback" is treated as "no
/// committed authority to bind to", never surfaced as a plumbing error.
/// `Ok(None)` also for a syntactically valid repo-relative path git
/// genuinely has no blob for at the pinned commit (untracked/absent) —
/// [`crate::repo::RepoAt::read_blob_at_head`]'s own honest-missing
/// contract.
///
/// # Errors
///
/// Propagates [`crate::repo::RepoAt::read_blob_at_head`]'s own error for a
/// genuine git failure against an otherwise safe, repo-relative path.
fn justfile_blob_at_head(repo: &RepoAt, source_path: &str) -> Result<Option<Vec<u8>>, UltramapError> {
    if !looks_repo_relative(source_path) {
        return Ok(None);
    }
    repo.read_blob_at_head(source_path)
}

/// Mirrors the safety shape [`crate::repo::RepoAt::read_blob_at_head`]
/// itself enforces (non-empty, not absolute, no `..`-escaping, not
/// option-like) — checked speculatively here so an out-of-root
/// `source_path` is recognized as "no committed authority" before ever
/// reaching the git plumbing layer, rather than surfacing as an
/// [`UltramapError::Io`] this module's callers would otherwise have to
/// specially interpret and swallow themselves.
fn looks_repo_relative(source_path: &str) -> bool {
    !source_path.is_empty()
        && !source_path.starts_with('-')
        && !Path::new(source_path).is_absolute()
        && !Path::new(source_path).components().any(|c| matches!(c, std::path::Component::ParentDir))
}

/// The RULING R-P0-2 r7/RB-4 generation token itself: a length-prefixed
/// BLAKE3 digest ([`blake3_len_framed`], R2-2 — no concatenation-boundary
/// collisions) over exactly two frames — the committed justfile blob at
/// `HEAD`, then the dump artifact's own raw bytes this extraction read —
/// hex encoded ([`hex_encode`]). Binds the generated dump artifact to the
/// committed source it claims to have been produced from: editing EITHER
/// frame changes the token
/// (`tests/freshness_seed.rs::rb_quartet_q3_stale_dump_beside_edited_committed_justfile_changes_the_generation_token`
/// exercises the justfile-blob frame; this module's own
/// `token_changes_when_dump_bytes_change_but_justfile_blob_stays_same` test
/// exercises the dump-bytes frame).
fn compute_generation_token(justfile_blob_at_head: &[u8], dump_bytes: &[u8]) -> String {
    hex_encode(&blake3_len_framed(&[justfile_blob_at_head, dump_bytes]))
}

// ============================================================================
// map_recipe_class — the total, golden-table-pinned Class -> RecipeClass
// mirror.
// ============================================================================

/// The total mapping from `ll_just::Class` to this crate's mirrored
/// [`RecipeClass`] (`DESIGN_ULTRAMAP_P0.md` §4: "Mirror of `ll_just::Class`
/// as a structural attribute"). Never re-derives a class from a recipe's
/// text — it only carries the class `ll_just::Classifier` already computed.
fn map_recipe_class(class: Class) -> RecipeClass {
    match class {
        Class::Observe => RecipeClass::Observe,
        Class::Quality => RecipeClass::Quality,
        Class::Ops => RecipeClass::Ops,
        Class::Mutating => RecipeClass::Mutating,
        Class::Armed => RecipeClass::Armed,
        Class::Unknown => RecipeClass::Unknown,
    }
}

// ============================================================================
// content_digest — the crate-wide raw-bytes rule (see
// `SurfaceExtractor::extract`'s own doc above for where it is computed).
// ============================================================================
//
// A prior revision of this module computed `content_digest` as a
// length-framed BLAKE3 fingerprint over a SELECTION of a recipe's own
// decoded fields (name/doc/private/parameters/dependencies/body) rather
// than the dump artifact's raw bytes. That formula could never be
// reproduced by `resolve.rs::stamp_freshness`'s re-derivation (which only
// ever has the raw bytes at `Anchor::derivation_path`/`derivation_span` to
// hash, via `crate::anchor::content_digest_of_region`) — an unmutated Just
// anchor could therefore never observe `Freshness::Fresh` again, ever (the
// live main-loop positive-control keystone finding this revision closes).
// `content_digest` is now `content_digest_of_region(&raw dump bytes, None)`
// — one whole-dump-artifact digest shared by every recipe anchor the dump
// produces (see this crate's own `content_digest_of_region` doc for the
// deliberate, accepted granularity consequence: a mutation to any ONE
// recipe now marks every OTHER recipe in the same dump stale too —
// conservative, never a false `Fresh`).

// ============================================================================
// source_path / module_path derivation.
// ============================================================================

/// Computes the repo-relative [`Anchor::source_path`] every recipe anchor
/// from this dump carries. Prefers the dump's own recorded `source` (the
/// absolute justfile path `just --dump` captured) stripped to
/// `repo_root`-relative when it is rooted inside the repo; falls back to the
/// dump artifact's own path (similarly stripped when possible) when the
/// dump recorded no `source` at all. When neither can be made
/// repo-relative, the raw (absolute) string is kept verbatim — an honest
/// "best available" answer, never a fabricated justfile location.
fn repo_relative_source_path(dump_source: Option<&str>, repo_root: &Path, dump_path: &Path) -> String {
    if let Some(source) = dump_source {
        return repo_relative_string(Path::new(source), repo_root).unwrap_or_else(|| source.to_string());
    }
    repo_relative_string(dump_path, repo_root).unwrap_or_else(|| dump_path.display().to_string())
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

    use ll_just::{Class, Classifier, JustDump};

    use super::{
        compute_generation_token, every_recipe_name_has_a_header_line_in_justfile_blob, extract_dump, extract_dump_core,
        justfile_blob_at_head, looks_repo_relative, map_recipe_class, recipe_header_name, repo_relative_source_path,
        repo_relative_string, source_path_is_justfile_shaped, JustExtractor,
    };
    use crate::anchor::{blake3_len_framed, hex_encode, AnchorKind, Confidence, RecipeClass, Surface, VersionedSurface};
    use crate::edge::Provenance;
    use crate::error::UltramapError;
    use crate::extract::snapshot_source::{HeadSource, SnapshotSource, WorkTreeSource};
    use crate::extract::{Extraction, SurfaceExtractor};
    use crate::repo::RepoAt;

    // ------------------------------------------------------------------
    // Path helpers: this fiber's own fixtures directory + the real
    // workspace root (read-only git only, mirroring `repo.rs`'s own
    // real-repo test posture).
    // ------------------------------------------------------------------

    fn fixtures_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/f9")
    }

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("workspace root resolves")
    }

    // ------------------------------------------------------------------
    // ScratchRepo: a disposable, temp-dir-rooted repository. Never touches
    // the real `loom-lattice-habitat` checkout. Own, private copy — no
    // cross-file coupling (mirrors `repo.rs`/`fdio.rs`/`extract/mod.rs`'s
    // own idiom).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-just-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).expect("create scratch dir");
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> std::process::Output {
            Command::new("git")
                .args(["-c", "user.name=ll-ultramap-just-test", "-c", "user.email=just-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
                .args(args)
                .current_dir(&self.root)
                .output()
                .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"))
        }

        fn init(&self) {
            let out = self.run_git(&["init", "--quiet"]);
            assert!(out.status.success(), "git init failed: {}", String::from_utf8_lossy(&out.stderr));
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

    /// A fresh scratch repo with one seed commit and a discovered
    /// [`RepoAt`] handle over it.
    fn seeded_repo(label: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        std::fs::write(repo.path().join("seed.txt"), "seed").expect("write seed file");
        repo.commit("seed");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        (repo, handle)
    }

    /// Resolves `dump_path` to a coordinate [`JustExtractor::extract`] can
    /// actually read now that it consumes bytes exclusively through
    /// [`WorkTreeSource`] (repository-root-relative; see this module's own
    /// "as-built amendment (P1 pattern step..." doc): returned unchanged
    /// when it already resolves inside `handle`'s own repository root,
    /// otherwise copied byte-for-byte into that root (same basename) first.
    /// Lets every fixture-driven test below keep exercising a real fixture
    /// file's exact CONTENT against a disposable, unrelated scratch
    /// repository — exactly as before this fiber's reroute — without
    /// individually relocating every fixture on disk or rewriting every
    /// call site. Idempotent: a second call with the same external
    /// `dump_path` simply re-copies the same bytes to the same target.
    fn seeded_dump_path(handle: &RepoAt, dump_path: PathBuf) -> PathBuf {
        if repo_relative_string(&dump_path, handle.root()).is_some() {
            return dump_path;
        }
        let bytes = std::fs::read(&dump_path).unwrap_or_else(|e| panic!("read fixture {}: {e}", dump_path.display()));
        let name = dump_path
            .file_name()
            .unwrap_or_else(|| panic!("dump path has no file name component: {}", dump_path.display()));
        let target = handle.root().join(name);
        std::fs::write(&target, &bytes).unwrap_or_else(|e| panic!("seed fixture {} into scratch repo: {e}", dump_path.display()));
        target
    }

    /// Runs `JustExtractor::new(dump_path).extract(handle)` — the one place
    /// every test below funnels `extract()` through, after routing
    /// `dump_path` through [`seeded_dump_path`]. `repo_root` is no longer
    /// threaded to the extractor directly (it derives its own repository
    /// root from `handle.root()` — see this module's own "as-built
    /// amendment" doc); every call site below already passes a `repo_root`
    /// equal to `handle`'s own root, so this parameter stays only to avoid
    /// rewriting every call site below and is intentionally unused.
    fn extract_over(handle: &RepoAt, dump_path: PathBuf, _repo_root: PathBuf) -> Result<Extraction, UltramapError> {
        JustExtractor::new(seeded_dump_path(handle, dump_path)).extract(handle)
    }

    /// Every class an extraction over `fixtures_dir().join("basic-dump.json")`
    /// is expected to carry, computed by re-running the real `ll_just`
    /// classifier directly over the same fixture text (never hand-picked) —
    /// the same fidelity discipline `tests/kill_test.rs`'s KT-3 checks use.
    fn basic_dump_ground_truth() -> std::collections::BTreeMap<String, Class> {
        let raw = std::fs::read_to_string(fixtures_dir().join("basic-dump.json")).expect("read basic-dump.json");
        let dump = JustDump::parse(&raw).expect("basic-dump.json parses");
        let classifier = Classifier::new(&dump);
        classifier.classify_all().into_iter().map(|(name, c)| (name, c.class)).collect()
    }

    // ======================================================================
    // map_recipe_class: the golden table.
    // ======================================================================

    #[test]
    fn map_recipe_class_observe() {
        assert_eq!(map_recipe_class(Class::Observe), RecipeClass::Observe);
    }

    #[test]
    fn map_recipe_class_quality() {
        assert_eq!(map_recipe_class(Class::Quality), RecipeClass::Quality);
    }

    #[test]
    fn map_recipe_class_ops() {
        assert_eq!(map_recipe_class(Class::Ops), RecipeClass::Ops);
    }

    #[test]
    fn map_recipe_class_mutating() {
        assert_eq!(map_recipe_class(Class::Mutating), RecipeClass::Mutating);
    }

    #[test]
    fn map_recipe_class_armed() {
        assert_eq!(map_recipe_class(Class::Armed), RecipeClass::Armed);
    }

    #[test]
    fn map_recipe_class_unknown() {
        assert_eq!(map_recipe_class(Class::Unknown), RecipeClass::Unknown);
    }

    #[test]
    fn map_recipe_class_all_six_variants_are_pairwise_distinct() {
        let mapped: BTreeSet<RecipeClass> =
            [Class::Observe, Class::Quality, Class::Ops, Class::Mutating, Class::Armed, Class::Unknown]
                .into_iter()
                .map(map_recipe_class)
                .collect();
        assert_eq!(mapped.len(), 6, "the mapping must never collapse two distinct ll_just classes");
    }

    // ======================================================================
    // repo_relative_source_path.
    // ======================================================================

    #[test]
    fn repo_relative_source_path_prefers_dump_source_when_inside_root() {
        let root = Path::new("/repo");
        let got = repo_relative_source_path(Some("/repo/justfile"), root, Path::new("/elsewhere/dump.json"));
        assert_eq!(got, "justfile");
    }

    #[test]
    fn repo_relative_source_path_falls_back_to_raw_source_when_outside_root() {
        let root = Path::new("/repo");
        let got = repo_relative_source_path(Some("/outside/justfile"), root, Path::new("/repo/dump.json"));
        assert_eq!(got, "/outside/justfile");
    }

    #[test]
    fn repo_relative_source_path_uses_dump_path_when_source_is_none_and_inside_root() {
        let root = Path::new("/repo");
        let got = repo_relative_source_path(None, root, Path::new("/repo/tests/fixtures/dump.json"));
        assert_eq!(got, "tests/fixtures/dump.json");
    }

    #[test]
    fn repo_relative_source_path_uses_raw_dump_path_when_source_is_none_and_outside_root() {
        let root = Path::new("/repo");
        let got = repo_relative_source_path(None, root, Path::new("/elsewhere/dump.json"));
        assert_eq!(got, "/elsewhere/dump.json");
    }

    // ======================================================================
    // JustExtractor::new / surface().
    // ======================================================================

    #[test]
    fn surface_is_versioned_just_regardless_of_dump_path() {
        let e1 = JustExtractor::new(PathBuf::from("/a/b.json"));
        let e2 = JustExtractor::new(PathBuf::from("relative/dump.json"));
        assert_eq!(e1.surface(), Surface::Versioned(VersionedSurface::Just));
        assert_eq!(e2.surface(), Surface::Versioned(VersionedSurface::Just));
    }

    #[test]
    fn debug_format_is_nonempty() {
        let e = JustExtractor::new(PathBuf::from("/a/b.json"));
        assert!(!format!("{e:?}").is_empty());
    }

    #[test]
    fn used_as_a_surface_extractor_trait_object() {
        let (_repo, handle) = seeded_repo("trait-object");
        let e = JustExtractor::new(seeded_dump_path(&handle, fixtures_dir().join("basic-dump.json")));
        let boxed: &dyn SurfaceExtractor = &e;
        let extraction = boxed.extract(&handle).expect("extract via trait object");
        assert!(!extraction.anchors().is_empty());
    }

    // ======================================================================
    // extract(): missing / genuinely absent dump.
    // ======================================================================

    #[test]
    fn extract_missing_leaf_file_yields_an_empty_extraction() {
        let (repo, handle) = seeded_repo("missing-leaf");
        let extraction = extract_over(&handle, repo.path().join("does-not-exist.json"), repo.path().to_path_buf())
            .expect("a missing dump must not be an error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_missing_parent_directory_yields_an_empty_extraction() {
        let (repo, handle) = seeded_repo("missing-parent-dir");
        let extraction = extract_over(&handle, repo.path().join("no-such-subdir").join("dump.json"), repo.path().to_path_buf())
            .expect("a missing parent dir must not be an error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_missing_dump_still_stamps_as_of_from_repo_head() {
        let (repo, handle) = seeded_repo("missing-as-of");
        let extraction = extract_over(&handle, repo.path().join("absent.json"), repo.path().to_path_buf())
            .expect("missing dump is not an error");
        assert_eq!(extraction.as_of(), handle.head());
    }

    // ======================================================================
    // extract(): symlink refusal.
    // ======================================================================

    #[test]
    fn extract_refuses_a_symlinked_dump_leaf() {
        let (repo, handle) = seeded_repo("symlink-leaf");
        let outside = ScratchRepo::new("symlink-leaf-outside");
        let decoy = outside.path().join("decoy.json");
        std::fs::write(&decoy, "{\"recipes\": {}}").expect("seed decoy");
        let leaf = repo.path().join("dump.json");
        std::os::unix::fs::symlink(&decoy, &leaf).expect("seed attacker symlink");
        let err = extract_over(&handle, leaf, repo.path().to_path_buf()).expect_err("a symlinked dump leaf must be refused");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    #[test]
    fn extract_refuses_a_symlinked_ancestor_directory() {
        let (repo, handle) = seeded_repo("symlink-ancestor");
        let outside = ScratchRepo::new("symlink-ancestor-outside");
        let linked = repo.path().join("linked-dir");
        std::os::unix::fs::symlink(outside.path(), &linked).expect("seed symlinked ancestor");
        let err = extract_over(&handle, linked.join("dump.json"), repo.path().to_path_buf())
            .expect_err("a symlinked ancestor directory must be refused");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    // ======================================================================
    // extract(): read failures that are not "missing".
    // ======================================================================

    #[test]
    fn extract_dump_path_pointing_at_a_directory_is_refused_as_unsafe_target() {
        // Round-3 fdio hardening reclassified this: a directory is a
        // non-regular file object, refused by the same post-open fstat gate
        // that refuses FIFOs — UnsafeTarget, no longer a later EISDIR read
        // error dressed as Io.
        let (repo, handle) = seeded_repo("dump-is-a-directory");
        let dir_as_dump = repo.path().join("actually-a-directory.json");
        std::fs::create_dir_all(&dir_as_dump).expect("seed directory");
        let err = extract_over(&handle, dir_as_dump, repo.path().to_path_buf()).expect_err("reading a directory as the dump must fail");
        assert!(matches!(err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {err:?}");
    }

    // ======================================================================
    // extract(): parse failures.
    // ======================================================================

    #[test]
    fn extract_malformed_json_dump_is_a_parse_error() {
        let (repo, handle) = seeded_repo("malformed");
        let err = extract_over(&handle, fixtures_dir().join("malformed-dump.json"), repo.path().to_path_buf())
            .expect_err("malformed JSON must fail");
        assert!(matches!(err, UltramapError::Parse { .. }), "expected Parse, got {err:?}");
    }

    #[test]
    fn extract_malformed_dump_parse_error_names_the_just_surface() {
        let (repo, handle) = seeded_repo("malformed-surface-label");
        let err = extract_over(&handle, fixtures_dir().join("malformed-dump.json"), repo.path().to_path_buf())
            .expect_err("malformed JSON must fail");
        match err {
            UltramapError::Parse { surface, .. } => assert_eq!(surface, "just"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn extract_zero_byte_dump_is_a_parse_error() {
        let (repo, handle) = seeded_repo("zero-byte");
        let path = repo.path().join("empty-file.json");
        std::fs::write(&path, "").expect("seed zero-byte file");
        let err = extract_over(&handle, path, repo.path().to_path_buf()).expect_err("an empty file is not valid JSON");
        assert!(matches!(err, UltramapError::Parse { .. }));
    }

    #[test]
    fn extract_non_utf8_dump_bytes_is_a_parse_error() {
        let (repo, handle) = seeded_repo("non-utf8");
        let path = repo.path().join("bad-utf8.json");
        std::fs::write(&path, [0xFF, 0xFE, 0x00, 0x01]).expect("seed non-utf8 bytes");
        let err = extract_over(&handle, path, repo.path().to_path_buf()).expect_err("non-UTF-8 bytes must fail");
        assert!(matches!(err, UltramapError::Parse { .. }), "expected Parse, got {err:?}");
    }

    #[test]
    fn extract_oversized_dump_is_a_parse_error() {
        let (repo, handle) = seeded_repo("oversized");
        let path = repo.path().join("huge.json");
        // Comfortably above ll_just's own dump byte cap (4 MiB): padding
        // whitespace inside a malformed opening brace so this never depends
        // on ll_just's exact constant.
        let mut oversized = String::from("{");
        oversized.push_str(&" ".repeat(6_000_000));
        std::fs::write(&path, &oversized).expect("seed oversized file");
        let err = extract_over(&handle, path, repo.path().to_path_buf()).expect_err("an oversized dump must be refused");
        assert!(matches!(err, UltramapError::Parse { .. }), "expected Parse, got {err:?}");
    }

    // ======================================================================
    // extract(): a syntactically valid, recipe-free dump.
    // ======================================================================

    #[test]
    fn extract_empty_recipes_dump_yields_no_anchors() {
        let (repo, handle) = seeded_repo("empty-recipes");
        let extraction = extract_over(&handle, fixtures_dir().join("empty-dump.json"), repo.path().to_path_buf())
            .expect("a valid empty dump must not error");
        assert!(extraction.anchors().is_empty());
    }

    #[test]
    fn extract_empty_recipes_dump_still_reports_a_real_as_of() {
        let (repo, handle) = seeded_repo("empty-recipes-as-of");
        let extraction = extract_over(&handle, fixtures_dir().join("empty-dump.json"), repo.path().to_path_buf())
            .expect("a valid empty dump must not error");
        assert_eq!(extraction.as_of(), handle.head());
    }

    // ======================================================================
    // extract(): the happy path over basic-dump.json (a scratch repo, so
    // the dump's fixed "/nonexistent/example/justfile" source can never
    // accidentally be rooted inside a real repo).
    // ======================================================================

    #[test]
    fn extract_basic_dump_anchor_count_matches_recipe_count() {
        let (repo, handle) = seeded_repo("basic-count");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("basic-dump.json extracts");
        assert_eq!(extraction.anchors().len(), 8);
    }

    #[test]
    fn extract_basic_dump_every_anchor_is_exact_confidence() {
        let (repo, handle) = seeded_repo("basic-confidence");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.confidence() == Confidence::Exact));
    }

    #[test]
    fn extract_basic_dump_every_anchor_is_versioned_just_surface() {
        let (repo, handle) = seeded_repo("basic-surface");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.locator().surface == Surface::Versioned(VersionedSurface::Just)));
    }

    #[test]
    fn extract_basic_dump_every_anchor_kind_is_recipe() {
        let (repo, handle) = seeded_repo("basic-kind");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| matches!(a.locator().kind, AnchorKind::Recipe { .. })));
    }

    #[test]
    fn extract_basic_dump_every_anchor_carries_just_classify_provenance() {
        let (repo, handle) = seeded_repo("basic-provenance");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.provenance() == Provenance::JustClassify));
    }

    #[test]
    fn extract_basic_dump_normalized_name_matches_a_known_recipe_name() {
        let (repo, handle) = seeded_repo("basic-names");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "factory-deploy-dev"));
    }

    #[test]
    fn extract_basic_dump_class_fidelity_matches_ll_just_for_every_recipe() {
        let (repo, handle) = seeded_repo("basic-fidelity");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let ground_truth = basic_dump_ground_truth();
        for anchor in extraction.anchors() {
            let AnchorKind::Recipe { class } = anchor.locator().kind.clone() else {
                panic!("every basic-dump anchor must be a Recipe kind");
            };
            let expected = ground_truth.get(&anchor.locator().normalized_name).copied().unwrap_or_else(|| {
                panic!("ground truth missing recipe {}", anchor.locator().normalized_name)
            });
            assert_eq!(
                class,
                map_recipe_class(expected),
                "class fidelity broken for {}",
                anchor.locator().normalized_name
            );
        }
    }

    #[test]
    fn extract_basic_dump_observe_recipe_present() {
        let (repo, handle) = seeded_repo("basic-observe");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "demo-arm-check").expect("present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { class: RecipeClass::Observe }), "got {:?}", hit.locator().kind);
    }

    #[test]
    fn extract_basic_dump_quality_recipe_present() {
        let (repo, handle) = seeded_repo("basic-quality");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "wfe2-runs-gate").expect("present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { class: RecipeClass::Quality }), "got {:?}", hit.locator().kind);
    }

    #[test]
    fn extract_basic_dump_ops_recipe_present() {
        let (repo, handle) = seeded_repo("basic-ops");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "factory-emit-stage").expect("present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { class: RecipeClass::Ops }), "got {:?}", hit.locator().kind);
    }

    #[test]
    fn extract_basic_dump_mutating_recipe_present() {
        let (repo, handle) = seeded_repo("basic-mutating");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "factory-deploy-dev").expect("present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { class: RecipeClass::Mutating }), "got {:?}", hit.locator().kind);
    }

    #[test]
    fn extract_basic_dump_armed_recipe_present() {
        let (repo, handle) = seeded_repo("basic-armed");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "factory-rollback-drill").expect("present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { class: RecipeClass::Armed }), "got {:?}", hit.locator().kind);
    }

    #[test]
    fn extract_basic_dump_unknown_recipe_present() {
        let (repo, handle) = seeded_repo("basic-unknown");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "mystery-op").expect("present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { class: RecipeClass::Unknown }), "got {:?}", hit.locator().kind);
    }

    #[test]
    fn extract_basic_dump_private_recipe_still_produces_an_anchor() {
        let (repo, handle) = seeded_repo("basic-private");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(
            extraction.anchors().iter().any(|a| a.locator().normalized_name == "private-helper"),
            "the private flag must not exclude a recipe from extraction"
        );
    }

    #[test]
    fn extract_basic_dump_as_of_equals_repo_head() {
        let (repo, handle) = seeded_repo("basic-as-of");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert_eq!(extraction.as_of(), handle.head());
    }

    #[test]
    fn extract_basic_dump_anchors_are_canonically_sorted_by_id() {
        let (repo, handle) = seeded_repo("basic-sorted");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let ids: Vec<_> = extraction.anchors().iter().map(crate::anchor::Anchor::id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted, "extract() must return canonically (id-sorted) ordered anchors");
    }

    #[test]
    fn extract_basic_dump_produces_no_exact_edges() {
        let (repo, handle) = seeded_repo("basic-no-edges");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.edges().is_empty(), "the Just surface emits zero edges at P0");
    }

    #[test]
    fn extract_basic_dump_produces_no_inferred_edges() {
        let (repo, handle) = seeded_repo("basic-no-inferred");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.inferred().is_empty(), "the Just surface never constructs a CensusEdge");
    }

    #[test]
    fn extract_basic_dump_module_path_equals_the_raw_dump_source_verbatim() {
        let (repo, handle) = seeded_repo("basic-module-path");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.locator().module_path == "/nonexistent/example/justfile"));
    }

    #[test]
    fn extract_basic_dump_source_path_falls_back_to_raw_source_outside_repo_root() {
        let (repo, handle) = seeded_repo("basic-source-path-fallback");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.source_path() == "/nonexistent/example/justfile"));
    }

    #[test]
    fn extract_basic_dump_content_digest_is_shared_by_every_recipe_from_the_same_dump() {
        // content_digest is now the crate-wide raw-bytes rule: one digest
        // per DUMP ARTIFACT (derivation_span = None -- the whole file),
        // not one per recipe (see this module's own "As-built amendment
        // (2026-07-12" doc for why: a per-recipe structural digest could
        // never be re-derived from raw bytes alone, so it was replaced).
        // Two recipes sharing one dump therefore legitimately share one
        // content_digest, even though their AnchorIds never collide.
        let (repo, handle) = seeded_repo("basic-digest-shared");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        let a = extraction.anchors().iter().find(|a| a.locator().normalized_name == "wfe2-runs-gate").expect("present");
        let b = extraction.anchors().iter().find(|a| a.locator().normalized_name == "factory-emit-stage").expect("present");
        assert_ne!(a.id(), b.id(), "sanity: two different recipes must never share an AnchorId");
        assert_eq!(
            a.content_digest(),
            b.content_digest(),
            "two recipes from the SAME dump artifact must share one whole-file content_digest"
        );
    }

    #[test]
    fn extract_content_digest_differs_between_two_different_dump_artifacts() {
        let (repo, handle) = seeded_repo("digest-differs-across-dumps");
        let basic = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts basic");
        let vendored = extract_over(&handle, fixtures_dir().join("vendored-dump.json"), repo.path().to_path_buf()).expect("extracts vendored");
        let a = basic.anchors().first().expect("basic dump has at least one recipe");
        let b = vendored.anchors().first().expect("vendored dump has at least one recipe");
        assert_ne!(
            a.content_digest(),
            b.content_digest(),
            "two genuinely different dump artifacts must never share a content_digest"
        );
    }

    #[test]
    fn extract_content_digest_matches_the_crate_wide_whole_dump_raw_bytes_formula() {
        let (repo, handle) = seeded_repo("digest-matches-formula");
        let dump_path = fixtures_dir().join("basic-dump.json");
        let raw = std::fs::read(&dump_path).expect("read the fixture dump artifact");
        let extraction = extract_over(&handle, dump_path, repo.path().to_path_buf()).expect("extracts");
        let anchor = extraction.anchors().first().expect("at least one anchor");
        assert_eq!(*anchor.content_digest(), crate::anchor::content_digest_of_region(&raw, None));
    }

    #[test]
    fn extract_basic_dump_anchor_id_matches_locator_anchor_id_invariant() {
        let (repo, handle) = seeded_repo("basic-id-invariant");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        for anchor in extraction.anchors() {
            assert_eq!(anchor.id(), anchor.locator().anchor_id());
        }
    }

    #[test]
    fn extract_basic_dump_params_and_deps_recipe_present() {
        let (repo, handle) = seeded_repo("basic-params-deps");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "params-and-deps-demo"));
    }

    // ======================================================================
    // extract(): derivation_path — the KEYSTONE fix (L1#1): the dump
    // artifact itself, structurally distinct from source_path (the
    // justfile).
    // ======================================================================

    #[test]
    fn extract_basic_dump_derivation_path_is_the_dump_artifact_not_the_justfile() {
        let (repo, handle) = seeded_repo("derivation-path-is-dump-artifact");
        let dump_path = seeded_dump_path(&handle, fixtures_dir().join("basic-dump.json"));
        let expected_derivation_path =
            repo_relative_string(&dump_path, handle.root()).expect("the seeded dump path resolves repo-relative");
        let extraction = extract_over(&handle, dump_path, repo.path().to_path_buf()).expect("extracts");
        for anchor in extraction.anchors() {
            assert_eq!(anchor.derivation_path(), expected_derivation_path);
            assert_ne!(
                anchor.derivation_path(),
                anchor.source_path(),
                "the KEYSTONE fix: derivation_path (the dump artifact) must differ from source_path \
                 (the justfile) whenever they legitimately differ"
            );
        }
    }

    #[test]
    fn extract_basic_dump_derivation_span_is_none() {
        let (repo, handle) = seeded_repo("derivation-span-none");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.derivation_span().is_none()));
    }

    #[test]
    fn extract_derivation_path_is_repo_relative_when_dump_is_under_repo_root() {
        let (repo, handle) = seeded_repo("derivation-path-repo-relative");
        let dump_path = repo.path().join("nested/dump.json");
        std::fs::create_dir_all(dump_path.parent().expect("has parent")).expect("mkdir nested");
        std::fs::write(&dump_path, r#"{"recipes": {}}"#).expect("seed empty recipes dump");
        let extraction = extract_over(&handle, dump_path, repo.path().to_path_buf()).expect("extracts");
        // no recipes -> no anchors to inspect directly, but the extraction
        // itself must still succeed and report an honest as_of.
        assert_eq!(extraction.as_of(), handle.head());
    }

    #[test]
    fn extract_seed_recipe_derivation_path_changes_when_dump_path_moves() {
        let (repo, handle) = seeded_repo("derivation-path-moves-with-dump");
        let dump_a = repo.path().join("a/dump.json");
        let dump_b = repo.path().join("b/dump.json");
        std::fs::create_dir_all(dump_a.parent().expect("parent")).expect("mkdir a");
        std::fs::create_dir_all(dump_b.parent().expect("parent")).expect("mkdir b");
        let contents = std::fs::read_to_string(fixtures_dir().join("basic-dump.json")).expect("read fixture");
        std::fs::write(&dump_a, &contents).expect("write a");
        std::fs::write(&dump_b, &contents).expect("write b");
        let extraction_a = extract_over(&handle, dump_a, repo.path().to_path_buf()).expect("extract a");
        let extraction_b = extract_over(&handle, dump_b, repo.path().to_path_buf()).expect("extract b");
        assert_ne!(
            extraction_a.anchors()[0].derivation_path(),
            extraction_b.anchors()[0].derivation_path(),
            "derivation_path must track the ACTUAL dump artifact the extractor was constructed with"
        );
    }

    // ======================================================================
    // extract(): determinism.
    // ======================================================================

    #[test]
    fn extract_two_calls_on_the_same_extractor_are_identical() {
        let (_repo, handle) = seeded_repo("determinism-same-extractor");
        let extractor = JustExtractor::new(seeded_dump_path(&handle, fixtures_dir().join("basic-dump.json")));
        let first = extractor.extract(&handle).expect("first extract");
        let second = extractor.extract(&handle).expect("second extract");
        assert_eq!(first, second);
    }

    #[test]
    fn extract_two_independent_extractor_instances_agree() {
        let (_repo, handle) = seeded_repo("determinism-independent-instances");
        let a = JustExtractor::new(seeded_dump_path(&handle, fixtures_dir().join("basic-dump.json")));
        let b = JustExtractor::new(seeded_dump_path(&handle, fixtures_dir().join("basic-dump.json")));
        assert_eq!(a.extract(&handle).expect("a"), b.extract(&handle).expect("b"));
    }

    #[test]
    fn extract_of_a_cloned_extractor_matches_the_original() {
        let (_repo, handle) = seeded_repo("determinism-clone");
        let original = JustExtractor::new(seeded_dump_path(&handle, fixtures_dir().join("basic-dump.json")));
        let cloned = original.clone();
        assert_eq!(original.extract(&handle).expect("original"), cloned.extract(&handle).expect("clone"));
    }

    // ======================================================================
    // extract(): no-source-dump.json against the real repo (source_path
    // fallback to the dump artifact's own repo-relative path).
    // ======================================================================

    #[test]
    fn extract_no_source_dump_module_path_falls_back_to_the_dump_path_string() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let dump_path = fixtures_dir().join("no-source-dump.json");
        let extraction = extract_over(&repo, dump_path.clone(), workspace_root()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.locator().module_path == dump_path.display().to_string()));
    }

    #[test]
    fn extract_no_source_dump_source_path_is_repo_relative_to_the_dump_artifact() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("no-source-dump.json"), workspace_root()).expect("extracts");
        assert!(
            extraction.anchors().iter().all(|a| a.source_path() == "crates/ll-ultramap/tests/fixtures/f9/no-source-dump.json"),
            "anchors: {:?}",
            extraction.anchors().iter().map(crate::anchor::Anchor::source_path).collect::<Vec<_>>()
        );
    }

    #[test]
    fn extract_no_source_dump_yields_exactly_one_recipe() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("no-source-dump.json"), workspace_root()).expect("extracts");
        assert_eq!(extraction.anchors().len(), 1);
    }

    #[test]
    fn extract_no_source_dump_derivation_path_is_repo_relative_to_the_dump_artifact() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("no-source-dump.json"), workspace_root()).expect("extracts");
        assert_eq!(
            extraction.anchors()[0].derivation_path(),
            "crates/ll-ultramap/tests/fixtures/f9/no-source-dump.json"
        );
    }

    // ======================================================================
    // extract(): the real, vendored justfile dump against the real repo
    // (the "happy path" repo-relative source stripping — read-only git
    // only, never mutates the real checkout).
    // ======================================================================

    #[test]
    fn extract_vendored_dump_source_path_is_repo_relative_justfile_for_every_anchor() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        assert!(!extraction.anchors().is_empty());
        assert!(
            extraction.anchors().iter().all(|a| a.source_path() == "justfile"),
            "anchors: {:?}",
            extraction.anchors().iter().map(crate::anchor::Anchor::source_path).collect::<Vec<_>>()
        );
    }

    #[test]
    fn extract_vendored_dump_module_path_is_the_dumps_recorded_source_verbatim() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let raw = std::fs::read_to_string(fixtures_dir().join("vendored-dump.json")).expect("read vendored dump");
        let dump = JustDump::parse(&raw).expect("vendored dump parses");
        let recorded_source = dump.source.as_deref().expect("the vendored dump records a source");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        assert!(extraction.anchors().iter().all(|a| a.locator().module_path == recorded_source));
        assert_eq!(recorded_source, "justfile");
    }

    #[test]
    fn extract_vendored_dump_derivation_path_is_repo_relative_to_the_dump_artifact_never_the_justfile() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        assert!(
            extraction
                .anchors()
                .iter()
                .all(|a| a.derivation_path() == "crates/ll-ultramap/tests/fixtures/f9/vendored-dump.json"),
            "anchors: {:?}",
            extraction.anchors().iter().map(crate::anchor::Anchor::derivation_path).collect::<Vec<_>>()
        );
    }

    #[test]
    fn extract_vendored_dump_recipe_count_matches_the_dump() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let raw = std::fs::read_to_string(fixtures_dir().join("vendored-dump.json")).expect("read vendored dump");
        let dump = JustDump::parse(&raw).expect("vendored dump parses");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        assert_eq!(extraction.anchors().len(), dump.recipe_count());
    }

    #[test]
    fn extract_vendored_dump_class_fidelity_matches_ll_just_for_every_recipe() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let raw = std::fs::read_to_string(fixtures_dir().join("vendored-dump.json")).expect("read vendored dump");
        let dump = JustDump::parse(&raw).expect("vendored dump parses");
        let classifier = Classifier::new(&dump);
        let ground_truth = classifier.classify_all();

        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        for anchor in extraction.anchors() {
            let AnchorKind::Recipe { class } = anchor.locator().kind.clone() else {
                panic!("every vendored-dump anchor must be a Recipe kind");
            };
            let expected = ground_truth.get(&anchor.locator().normalized_name).unwrap_or_else(|| {
                panic!("ground truth missing recipe {}", anchor.locator().normalized_name)
            });
            assert_eq!(class, map_recipe_class(expected.class), "class fidelity broken for {}", anchor.locator().normalized_name);
        }
    }

    #[test]
    fn extract_vendored_dump_burnin_drill_recipe_resolves_with_a_valid_class() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        let hit = extraction.anchors().iter().find(|a| a.locator().normalized_name == "burnin-drill").expect("KT-3 symbol must be present");
        assert!(matches!(hit.locator().kind, AnchorKind::Recipe { .. }));
    }

    #[test]
    fn extract_vendored_dump_two_calls_are_identical() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extractor = JustExtractor::new(fixtures_dir().join("vendored-dump.json"));
        let first = extractor.extract(&repo).expect("first extract");
        let second = extractor.extract(&repo).expect("second extract");
        assert_eq!(first, second);
    }

    // ======================================================================
    // extract_dump_core / SnapshotSource seam bridge: hermeticity
    // (INV-1..INV-6, mirroring census.rs's own seam-bridge test section).
    // Every test below proves extract_committed() derives its dump
    // artifact's bytes EXCLUSIVELY from the pinned commit, immune to any
    // subsequent working-tree edit, deletion, or untracked-file injection at
    // the same coordinate -- distinct from generation_token_for's own
    // ORTHOGONAL HEAD read of the justfile blob, exercised by its own
    // dedicated section below and never routed through this seam.
    // ======================================================================

    /// A minimal `just --dump --dump-format json` document naming each of
    /// `recipe_names`, with no `source` field at all -- irrelevant to these
    /// pure byte-provenance tests (`dump.source` and the RM-2 generation
    /// token are exercised by their own dedicated section further below).
    fn minimal_dump_json(recipe_names: &[&str]) -> String {
        let recipes: Vec<String> = recipe_names
            .iter()
            .map(|name| {
                let name_json = serde_json::to_string(name).expect("serialize recipe name");
                format!(
                    r#"{name_json}: {{"name": {name_json}, "doc": null, "private": false, "parameters": [], "dependencies": [], "body": [["@echo hi"]]}}"#
                )
            })
            .collect();
        format!(r#"{{"recipes": {{{}}}}}"#, recipes.join(", "))
    }

    #[test]
    fn extract_committed_reads_committed_bytes_not_worktree_after_edit() {
        // INV-1: for a fixed RepoAt handle, extract_committed() must return
        // a byte-identical Extraction regardless of any subsequent worktree
        // edit to the dump path.
        let (repo, _handle) = seeded_repo("committed-reads-committed-not-worktree");
        let dump_v1 = minimal_dump_json(&["recipe-v1"]);
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, &dump_v1).expect("seed dump v1");
        repo.commit("add dump v1");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at v1 head");

        // Overwrite the WORKTREE copy with v2 -- never committed.
        let dump_v2 = minimal_dump_json(&["recipe-v2"]);
        std::fs::write(&dump_path, &dump_v2).expect("dirty the worktree, never committed");

        let extraction = JustExtractor::new(dump_path).extract_committed(&handle).expect("extract_committed succeeds");
        assert_eq!(extraction.anchors().len(), 1);
        assert_eq!(
            extraction.anchors()[0].locator().normalized_name,
            "recipe-v1",
            "extract_committed must read the COMMITTED v1 recipe name, never the dirty worktree v2"
        );
        let expected_digest = crate::anchor::content_digest_of_region(dump_v1.as_bytes(), None);
        assert_eq!(
            *extraction.anchors()[0].content_digest(),
            expected_digest,
            "content_digest must be derived from the committed v1 bytes, never the worktree v2 bytes"
        );
    }

    #[test]
    fn extract_committed_ignores_untracked_dump_injection() {
        // INV-2: an untracked dump.json (never committed) contributes ZERO
        // anchors to the committed extraction.
        let (repo, handle) = seeded_repo("committed-ignores-untracked-injection");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["injected"])).expect("write untracked dump");
        // Deliberately never committed -- `handle` was discovered before
        // this file existed at all.
        let extraction = JustExtractor::new(dump_path).extract_committed(&handle).expect("extract_committed succeeds");
        assert!(extraction.is_empty(), "an untracked dump injection must contribute zero anchors to the committed extraction");
    }

    #[test]
    fn extract_committed_still_sees_dump_after_worktree_deletion() {
        // INV-3: a dump.json committed at HEAD but deleted from the
        // worktree must still yield its committed anchors.
        let (repo, _handle) = seeded_repo("committed-survives-worktree-deletion");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump");
        repo.commit("add dump");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        std::fs::remove_file(&dump_path).expect("delete the worktree copy");

        let extraction = JustExtractor::new(dump_path)
            .extract_committed(&handle)
            .expect("extract_committed must still succeed after the worktree file is deleted");
        assert_eq!(extraction.anchors().len(), 1);
    }

    #[test]
    fn extract_committed_never_touches_the_worktree_path() {
        // INV-3 (stronger, poison variant): even when the worktree path is
        // replaced with a SYMLINK that WorkTreeSource/fdio would hard-refuse,
        // extract_committed must still succeed with the committed anchors --
        // proof the committed path never opens the worktree path at all.
        let (repo, _handle) = seeded_repo("committed-never-touches-worktree-poison");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump");
        repo.commit("add dump");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        std::fs::remove_file(&dump_path).expect("remove the worktree copy");
        let outside = ScratchRepo::new("committed-never-touches-worktree-poison-decoy");
        let decoy = outside.path().join("decoy.json");
        std::fs::write(&decoy, minimal_dump_json(&["decoy-should-never-appear"])).expect("seed decoy");
        std::os::unix::fs::symlink(&decoy, &dump_path).expect("poison the worktree path with a symlink WorkTreeSource would refuse");

        let extraction = JustExtractor::new(dump_path)
            .extract_committed(&handle)
            .expect("extract_committed must succeed even though the worktree path is now a refused symlink -- it never opens it");
        assert_eq!(extraction.anchors().len(), 1);
        assert_eq!(extraction.anchors()[0].locator().normalized_name, "recipe-a", "must be the committed recipe, never the symlinked decoy's");
    }

    #[test]
    fn extract_committed_via_head_source_equals_pre_reroute_golden() {
        // INV-4: extract_dump_core(HeadSource) must equal a value obtained
        // by reading the committed blob DIRECTLY through RepoAt (bypassing
        // the SnapshotSource seam entirely), never trusting the extractor
        // circularly.
        let (repo, _handle) = seeded_repo("committed-golden-equals-direct-blob-read");
        let dump_json = minimal_dump_json(&["golden"]);
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, &dump_json).expect("seed dump");
        repo.commit("add dump");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        let via_extractor = JustExtractor::new(dump_path.clone()).extract_committed(&handle).expect("extract_committed succeeds");

        let direct_bytes = handle.read_blob_at_head("dump.json").expect("direct blob read").expect("blob present at head");
        let expected = extract_dump(&handle, &dump_path, Some(direct_bytes)).expect("independent recompute succeeds");

        assert_eq!(via_extractor, expected, "extract_dump_core(HeadSource) must be byte-identical to a direct RepoAt::read_blob_at_head recompute");
    }

    #[test]
    fn just_extract_and_extract_committed_agree_on_a_clean_committed_tree() {
        // INV-5 (part 1): on a fully-committed clean tree, live and
        // committed extraction must agree.
        let (repo, _handle) = seeded_repo("clean-tree-live-committed-agree");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump");
        repo.commit("add dump");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        let extractor = JustExtractor::new(dump_path);
        let live = extractor.extract(&handle).expect("live extract succeeds");
        let committed = extractor.extract_committed(&handle).expect("committed extract succeeds");
        assert_eq!(live, committed, "on a clean, fully-committed tree the live and committed Just paths must agree");
    }

    #[test]
    fn just_sources_diverge_after_a_local_edit() {
        // INV-5 (part 2): after a local, uncommitted edit, live and
        // committed extraction must diverge -- the seam's whole point.
        let (repo, _handle) = seeded_repo("dirty-tree-live-committed-diverge");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-v1"])).expect("seed dump v1");
        repo.commit("add dump v1");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        std::fs::write(&dump_path, minimal_dump_json(&["recipe-v2"])).expect("dirty the worktree, never committed");

        let extractor = JustExtractor::new(dump_path);
        let live = extractor.extract(&handle).expect("live extract succeeds");
        let committed = extractor.extract_committed(&handle).expect("committed extract succeeds");
        assert_ne!(
            live, committed,
            "a local edit must make the live and committed Just extractions disagree -- this is the seam's whole point, not a defect"
        );
        assert_eq!(live.anchors()[0].locator().normalized_name, "recipe-v2");
        assert_eq!(committed.anchors()[0].locator().normalized_name, "recipe-v1");
    }

    #[test]
    fn extract_committed_refuses_outside_repo_dump_path() {
        // INV-6: extract_committed refuses an outside-repo dump path.
        let (_repo, handle) = seeded_repo("committed-refuses-outside-repo");
        let outside = ScratchRepo::new("committed-refuses-outside-repo-dump");
        let dump_path = outside.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump outside any repo");
        let err = JustExtractor::new(dump_path).extract_committed(&handle).expect_err("an outside-repo committed dump path must be refused");
        match err {
            UltramapError::Io { reason, .. } => assert!(reason.contains("pinned repository root"), "unexpected reason: {reason}"),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn extract_refuses_a_dump_path_outside_the_repo_root_consistently_with_extract_committed() {
        // Disclosed delta 1 (see this module's own "as-built amendment" doc):
        // extract() now routes exclusively through WorkTreeSource, which --
        // like HeadSource on the committed path -- refuses any coordinate
        // that does not resolve inside the discovered repository's root,
        // rather than falling back to an ambient, repo-independent
        // filesystem/cwd-relative read. This closes the prior live/committed
        // asymmetry. Zero production callers are affected: `ll-cli` always
        // supplies an absolute, in-repo path.
        let (_repo, handle) = seeded_repo("dump-path-outside-root");
        let outside = ScratchRepo::new("dump-path-outside-root-dump");
        let dump_path = outside.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump outside any repo");
        let err = JustExtractor::new(dump_path.clone())
            .extract(&handle)
            .expect_err("a dump path outside the discovered repo's root must now be refused, matching extract_committed");
        match err {
            UltramapError::Io { path: err_path, reason } => {
                assert_eq!(err_path, dump_path.display().to_string());
                assert!(reason.contains("pinned repository root"), "unexpected reason: {reason}");
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[test]
    fn a_relative_dump_path_is_refused_by_both_paths_after_the_reroute() {
        // Disclosed delta 2 (see this module's own "as-built amendment" doc):
        // a relative `dump_path` -- not an absolute path UNDER the repo root
        // -- is now refused by BOTH extract and extract_committed with the
        // same Io("pinned repository root") error. Pre-reroute, the
        // committed branch accepted an already-relative pathspec verbatim
        // (and the live branch resolved a relative path against the process
        // cwd); the reroute makes both entry points demand an absolute
        // in-repo coordinate, so they can never resolve different files.
        // Unobservable in production (ll-cli always supplies root.join(..),
        // an absolute in-repo path); pinned here so the fail-closed delta is
        // a tested invariant, not an accident.
        let (repo, handle) = seeded_repo("relative-dump-path-refused-both-paths");
        std::fs::write(repo.path().join("dump.json"), minimal_dump_json(&["recipe-a"])).expect("seed dump");
        let relative = PathBuf::from("dump.json");

        let live = JustExtractor::new(relative.clone()).extract(&handle).expect_err("a relative dump_path must be refused by the live path");
        match live {
            UltramapError::Io { reason, .. } => assert!(reason.contains("pinned repository root"), "unexpected live reason: {reason}"),
            other => panic!("expected Io from extract, got {other:?}"),
        }

        let committed = JustExtractor::new(relative).extract_committed(&handle).expect_err("a relative dump_path must be refused by the committed path");
        match committed {
            UltramapError::Io { reason, .. } => assert!(reason.contains("pinned repository root"), "unexpected committed reason: {reason}"),
            other => panic!("expected Io from extract_committed, got {other:?}"),
        }
    }

    #[test]
    fn extract_committed_missing_committed_file_yields_an_empty_extraction_not_an_error() {
        let (repo, handle) = seeded_repo("committed-missing-file-empty");
        let dump_path = repo.path().join("dump.json"); // never written, never committed
        let extraction = JustExtractor::new(dump_path).extract_committed(&handle).expect("a missing committed dump must not error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn just_extract_missing_in_repo_file_is_empty() {
        // Pins the missing-file mapping through the new WorkTreeSource
        // front-end: source.read Ok(None) => extract_dump's empty branch,
        // exactly as the pre-reroute fdio-based read behaved for every
        // in-repo path.
        let (repo, handle) = seeded_repo("worktree-source-missing-in-repo-file-empty");
        let dump_path = repo.path().join("dump.json");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("a missing in-repo dump must not error");
        assert!(extraction.is_empty());
    }

    #[test]
    fn extract_committed_generation_token_present_when_both_dump_and_justfile_are_committed() {
        // Confirms the "PRESERVE the generation-token machinery" contract:
        // generation_token_for's ORTHOGONAL HEAD read of the justfile blob
        // stays intact and load-bearing even when the dump artifact's own
        // bytes arrive via extract_committed's HeadSource, not just
        // extract's WorkTreeSource.
        let (repo, _handle) = seeded_repo("committed-token-present");
        std::fs::write(repo.path().join("justfile"), "token-recipe:\n    @echo hi\n").expect("seed justfile");
        let source_abs = repo.path().join("justfile").display().to_string();
        let source_json = serde_json::to_string(&source_abs).expect("serialize source");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(
            &dump_path,
            format!(
                r#"{{"source": {source_json}, "recipes": {{"token-recipe": {{"name": "token-recipe", "doc": null, "private": false, "parameters": [], "dependencies": [], "body": [["@echo hi"]]}}}}}}"#
            ),
        )
        .expect("seed dump");
        repo.commit("add justfile and dump, both committed together");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");

        let extraction = JustExtractor::new(dump_path).extract_committed(&handle).expect("extract_committed succeeds");
        assert_eq!(extraction.anchors().len(), 1);
        assert!(
            extraction.anchors()[0].generation_token().is_some(),
            "a committed dump naming a committed, real justfile must still mint a generation token via extract_committed"
        );
    }

    #[test]
    fn extract_dump_core_used_directly_with_a_work_tree_source() {
        // Exercises the seam function itself (not just through
        // JustExtractor) with an explicit WorkTreeSource, mirroring the
        // trait-object usage style this crate's other seam tests use.
        let (repo, handle) = seeded_repo("core-direct-worktree-source");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump");
        let cap = handle.open_read_capability().expect("open capability");
        let source: &dyn SnapshotSource = &WorkTreeSource::new(&cap);
        let extraction = extract_dump_core(&handle, &dump_path, source).expect("core succeeds directly");
        assert_eq!(extraction.anchors().len(), 1);
    }

    #[test]
    fn extract_dump_core_used_directly_with_a_head_source() {
        let (repo, _handle) = seeded_repo("core-direct-head-source");
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, minimal_dump_json(&["recipe-a"])).expect("seed dump");
        repo.commit("add dump");
        let handle = RepoAt::discover(repo.path()).expect("re-discover");
        let source: &dyn SnapshotSource = &HeadSource::new(&handle);
        let extraction = extract_dump_core(&handle, &dump_path, source).expect("core succeeds directly");
        assert_eq!(extraction.anchors().len(), 1);
    }

    // ======================================================================
    // generation_token — RULING R-P0-2 r7/RB-4: the Just freshness authority.
    // ======================================================================

    /// Seeds a scratch repo with a COMMITTED `justfile` (`justfile_body`)
    /// and a discovered [`RepoAt`] handle over it. The justfile is the
    /// exact file every dump artifact below names as its `source` (via
    /// [`single_recipe_dump_json`]/[`multi_recipe_dump_json`]), so
    /// [`RepoAt::read_blob_at_head`] can resolve it back from the
    /// recipe anchors' `source_path`.
    fn seeded_committed_justfile_repo(label: &str, justfile_body: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        std::fs::write(repo.path().join("justfile"), justfile_body).expect("write justfile");
        repo.commit("seed: justfile");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        (repo, handle)
    }

    /// Renders a minimal `just --dump --dump-format json` document naming
    /// exactly one recipe, `recipe_name`, sourced from `source_abs`. Uses
    /// `serde_json::to_string` (never hand-rolled escaping) to render every
    /// interpolated string as a guaranteed-valid JSON string token, since
    /// `recipe_name` is a genuine JSON *key* here (unlike
    /// `tests/freshness_seed.rs`'s own fixture builder, whose recipe name is
    /// always the same string literal).
    fn single_recipe_dump_json(source_abs: &str, recipe_name: &str, doc: &str) -> String {
        let source_json = serde_json::to_string(source_abs).expect("serialize source path");
        let name_json = serde_json::to_string(recipe_name).expect("serialize recipe name");
        let doc_json = serde_json::to_string(doc).expect("serialize doc");
        format!(
            r#"{{"source": {source_json}, "recipes": {{{name_json}: {{"name": {name_json}, "doc": {doc_json}, "private": false, "parameters": [], "dependencies": [], "body": [["@echo hi"]]}}}}}}"#
        )
    }

    /// Renders a minimal `just --dump --dump-format json` document naming
    /// every recipe in `recipe_names`, all sourced from `source_abs`.
    fn multi_recipe_dump_json(source_abs: &str, recipe_names: &[&str]) -> String {
        let source_json = serde_json::to_string(source_abs).expect("serialize source path");
        let recipes: Vec<String> = recipe_names
            .iter()
            .map(|name| {
                let name_json = serde_json::to_string(name).expect("serialize recipe name");
                format!(
                    r#"{name_json}: {{"name": {name_json}, "doc": null, "private": false, "parameters": [], "dependencies": [], "body": [["@echo hi"]]}}"#
                )
            })
            .collect();
        format!(r#"{{"source": {source_json}, "recipes": {{{}}}}}"#, recipes.join(", "))
    }

    #[test]
    fn token_present_and_nonempty_for_a_committed_justfile_and_dump() {
        let (repo, handle) = seeded_committed_justfile_repo("token-present", "token-test-recipe:\n    @echo hi\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "doc")).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        let anchor = extraction.anchors().first().expect("one anchor");
        let token = anchor.generation_token().expect("a committed justfile must yield a generation token");
        assert!(!token.is_empty());
    }

    #[test]
    fn token_is_a_64_character_lowercase_hex_string() {
        let (repo, handle) = seeded_committed_justfile_repo("token-hex-shape", "token-test-recipe:\n    @echo hi\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "doc")).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        let token = extraction.anchors()[0].generation_token().expect("token present");
        assert_eq!(token.len(), 64, "a BLAKE3 digest hex-encodes to exactly 64 characters");
        assert!(
            token.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "token must be lowercase hex: {token}"
        );
    }

    #[test]
    fn token_stable_across_two_extractions_of_the_same_committed_state() {
        let (repo, handle) = seeded_committed_justfile_repo("token-stable", "token-test-recipe:\n    @echo hi\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "doc")).expect("write dump");
        let extractor = JustExtractor::new(dump_path);
        let first = extractor.extract(&handle).expect("first extract");
        let second = extractor.extract(&handle).expect("second extract");
        assert_eq!(first.anchors()[0].generation_token(), second.anchors()[0].generation_token());
    }

    #[test]
    fn token_changes_when_the_committed_justfile_blob_changes_under_the_same_dump_bytes() {
        // The Q3 mechanism (`tests/freshness_seed.rs::
        // rb_quartet_q3_stale_dump_beside_edited_committed_justfile_changes_the_generation_token`),
        // exercised independently at this module's own unit-test level: a
        // dump artifact left byte-for-byte untouched, re-extracted after the
        // justfile it names is edited AND committed, must recompute a
        // DIFFERENT token.
        let (repo, handle) =
            seeded_committed_justfile_repo("token-q3-justfile-changes", "token-test-recipe:\n    @echo hi\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "doc")).expect("write dump");
        let extractor = JustExtractor::new(dump_path);
        let before = extractor.extract(&handle).expect("extract before the justfile edit");
        let original_token = before.anchors()[0].generation_token().expect("token present").to_string();

        std::fs::write(repo.path().join("justfile"), "token-test-recipe:\n    @echo hi there\n").expect("edit justfile");
        repo.commit("mutate: edit the committed justfile; dump.json stays stale beside it");
        let handle_after = RepoAt::discover(repo.path()).expect("re-discover after the justfile commit");
        assert_ne!(handle_after.head(), handle.head(), "the edit must be committed -- HEAD must move");

        let after = extractor.extract(&handle_after).expect("extract beside the stale dump");
        let mutated_token = after.anchors()[0].generation_token().expect("token still present").to_string();
        assert_ne!(
            original_token, mutated_token,
            "editing the committed justfile while the dump stays byte-for-byte stale must change the \
             recomputed generation token"
        );
    }

    #[test]
    fn token_changes_when_the_dump_bytes_change_but_the_justfile_blob_stays_the_same() {
        // The mirror direction of the Q3 mechanism: the justfile (and HEAD)
        // never move, but the dump ARTIFACT's own bytes change (a different
        // recipe doc) -- the token must still change, proving both frames
        // are load-bearing, not just the justfile-blob one.
        let (repo, handle) =
            seeded_committed_justfile_repo("token-dump-bytes-change", "token-test-recipe:\n    @echo hi\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "first doc")).expect("write dump");
        let extractor = JustExtractor::new(dump_path.clone());
        let before = extractor.extract(&handle).expect("extract before the dump rewrite");
        let original_token = before.anchors()[0].generation_token().expect("token present").to_string();

        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "a different doc"))
            .expect("rewrite the dump artifact");
        let after = extractor.extract(&handle).expect("extract after the dump rewrite");
        let mutated_token = after.anchors()[0].generation_token().expect("token still present").to_string();
        assert_ne!(
            original_token, mutated_token,
            "rewriting the dump artifact's own bytes (HEAD and the justfile blob unchanged) must still \
             change the recomputed generation token"
        );
    }

    #[test]
    fn token_is_shared_by_every_recipe_from_the_same_dump() {
        let (repo, handle) =
            seeded_committed_justfile_repo("token-shared", "recipe-a:\n    @echo a\nrecipe-b:\n    @echo b\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, multi_recipe_dump_json(&source_abs, &["recipe-a", "recipe-b"])).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        assert_eq!(extraction.anchors().len(), 2);
        let tokens: BTreeSet<Option<&str>> = extraction.anchors().iter().map(crate::anchor::Anchor::generation_token).collect();
        assert_eq!(tokens.len(), 1, "two recipes from the SAME dump artifact must share one generation token");
    }

    #[test]
    fn token_none_when_the_justfile_is_untracked_at_head() {
        let repo = ScratchRepo::new("token-untracked-justfile");
        repo.init();
        std::fs::write(repo.path().join("seed.txt"), "seed").expect("seed file");
        repo.commit("seed: only seed.txt -- the justfile below stays untracked");
        std::fs::write(repo.path().join("justfile"), "token-test-recipe:\n    @echo hi\n").expect("write untracked justfile");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "doc")).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        assert!(
            extraction.anchors()[0].generation_token().is_none(),
            "R-P0-2 r8: an untracked-at-HEAD justfile has no committed authority to bind a token to"
        );
    }

    // ======================================================================
    // RM-2 (SHO F3 HIGH, 2026-07-13): token minting is now constrained --
    // forged-source (non-justfile basename) => None; invented-recipe-name
    // => None; a legit fixture still mints Some.
    // ======================================================================

    #[test]
    fn token_none_when_the_committed_source_is_not_justfile_shaped_even_though_the_recipe_name_matches() {
        // The exact F3 self-minting shape: a crafted dump names a
        // COMMITTED, but NOT justfile-shaped, blob, whose own bytes
        // literally contain a line lexically shaped like the claimed
        // recipe's header. RM-2 constraint 1 must refuse this before ever
        // reaching the recipe-name membership check.
        let repo = ScratchRepo::new("token-forged-source-not-justfile");
        repo.init();
        std::fs::write(repo.path().join("notjustfile.txt"), "token-test-recipe:\n    @echo hi\n").expect("seed decoy file");
        repo.commit("seed: a committed, non-justfile-named file shaped like a justfile");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let source_abs = handle.root().join("notjustfile.txt").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "token-test-recipe", "doc")).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        assert!(
            extraction.anchors()[0].generation_token().is_none(),
            "RM-2: a committed source whose basename is not justfile/Justfile/.justfile must never mint a token"
        );
    }

    #[test]
    fn token_none_when_the_dump_invents_a_recipe_name_the_committed_justfile_never_defines() {
        // The other half of the F3 shape: source_path DOES name a real,
        // committed justfile, but the dump's own `recipes` object invents a
        // name that justfile never declares as a header -- a
        // self-consistent, self-minted forgery RM-2 constraint 2 must
        // refuse.
        let (repo, handle) =
            seeded_committed_justfile_repo("token-invented-recipe", "real-recipe:\n    @echo hi\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, single_recipe_dump_json(&source_abs, "invented-recipe", "doc")).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        assert_eq!(extraction.anchors().len(), 1);
        assert!(
            extraction.anchors()[0].generation_token().is_none(),
            "RM-2: a dump inventing a recipe name absent from the committed justfile must never mint a token"
        );
    }

    #[test]
    fn token_none_for_every_recipe_when_only_one_of_several_dump_recipe_names_is_invented() {
        // All-or-nothing: content_digest is already shared by the whole
        // dump (one mutation marks every sibling recipe stale too) -- the
        // generation token gate mirrors that same conservative,
        // whole-dump-scoped direction. A partially-forged dump (one real
        // name, one invented) must refuse minting for EVERY recipe in it,
        // never just the invented one.
        let (repo, handle) =
            seeded_committed_justfile_repo("token-partial-forgery", "recipe-a:\n    @echo a\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, multi_recipe_dump_json(&source_abs, &["recipe-a", "invented-recipe-b"])).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        assert_eq!(extraction.anchors().len(), 2);
        assert!(
            extraction.anchors().iter().all(|a| a.generation_token().is_none()),
            "a single invented recipe name anywhere in the dump must poison token-minting for the whole dump"
        );
    }

    #[test]
    fn token_still_present_for_a_legit_fixture_naming_a_real_committed_justfile_and_real_recipe_names() {
        // The positive control: RM-2's two constraints must not regress the
        // ordinary, honest case this whole mechanism exists to serve.
        let (repo, handle) =
            seeded_committed_justfile_repo("token-legit-fixture", "recipe-a:\n    @echo a\nrecipe-b:\n    @echo b\n");
        let source_abs = handle.root().join("justfile").display().to_string();
        let dump_path = repo.path().join("dump.json");
        std::fs::write(&dump_path, multi_recipe_dump_json(&source_abs, &["recipe-a", "recipe-b"])).expect("write dump");
        let extraction = JustExtractor::new(dump_path).extract(&handle).expect("extracts");
        assert_eq!(extraction.anchors().len(), 2);
        assert!(
            extraction.anchors().iter().all(|a| a.generation_token().is_some()),
            "a legit fixture naming a real committed justfile and real recipe headers must still mint tokens"
        );
    }

    // ---- source_path_is_justfile_shaped ----------------------------------

    #[test]
    fn source_path_is_justfile_shaped_accepts_lowercase_justfile() {
        assert!(source_path_is_justfile_shaped("justfile"));
    }

    #[test]
    fn source_path_is_justfile_shaped_accepts_capitalized_justfile() {
        assert!(source_path_is_justfile_shaped("Justfile"));
    }

    #[test]
    fn source_path_is_justfile_shaped_accepts_dotfile_justfile() {
        assert!(source_path_is_justfile_shaped(".justfile"));
    }

    #[test]
    fn source_path_is_justfile_shaped_accepts_a_nested_path_by_its_basename() {
        assert!(source_path_is_justfile_shaped("crates/ll-foo/justfile"));
    }

    #[test]
    fn source_path_is_justfile_shaped_rejects_an_unrelated_filename() {
        assert!(!source_path_is_justfile_shaped("README.md"));
    }

    #[test]
    fn source_path_is_justfile_shaped_rejects_a_similarly_named_but_wrong_file() {
        assert!(!source_path_is_justfile_shaped("Justfile.txt"));
    }

    #[test]
    fn source_path_is_justfile_shaped_rejects_uppercase_all_caps() {
        assert!(!source_path_is_justfile_shaped("JUSTFILE"));
    }

    #[test]
    fn source_path_is_justfile_shaped_rejects_an_empty_string() {
        assert!(!source_path_is_justfile_shaped(""));
    }

    // ---- every_recipe_name_has_a_header_line_in_justfile_blob -----------

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_a_simple_matching_recipe() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(
            b"build:\n    @echo hi\n",
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_a_recipe_with_parameters() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(
            b"build mode=\"debug\":\n    @echo hi\n",
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_a_recipe_with_dependencies() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(
            b"build: test lint\n    @echo hi\n",
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_a_quiet_at_prefixed_recipe() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(
            b"@build:\n    echo hi\n",
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_a_private_underscore_prefixed_recipe() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(
            b"_private:\n    @echo hi\n",
            ["_private"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_for_a_missing_recipe() {
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            b"build:\n    @echo hi\n",
            ["deploy"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_when_only_one_of_several_is_missing() {
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            b"build:\n    @echo hi\n",
            ["build", "deploy"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_multiple_matching_recipes() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(
            b"build:\n    @echo hi\ndeploy:\n    @echo hi\n",
            ["build", "deploy"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_for_non_utf8_blob() {
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            &[0xFF, 0xFE, 0x00, 0x01],
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_true_for_an_empty_recipe_name_set() {
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(b"build:\n    @echo hi\n", std::iter::empty()));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_when_the_name_only_appears_in_a_comment_line() {
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            b"# build: this is only a comment, never a real recipe header\ndeploy:\n    @echo hi\n",
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_when_the_name_only_appears_inside_a_quoted_body_line() {
        // A word embedded in a body line's quoted text is never a header --
        // and since the round-2 hardening, neither is the body line's own
        // leading token (see the dedicated regression below).
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            b"deploy:\n    echo \"build: not a real header\"\n",
            ["build"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_for_an_indented_body_lines_own_leading_token() {
        // Round-2 SHO finding 1 (sho-rb-session-b-r2.log), verbatim vector:
        // the committed body line `    echo "status:"` must NOT qualify
        // `echo` as a committed recipe name -- a crafted dump defining a
        // recipe named `echo` must mint NO token (=> Unversioned, never any
        // Fresh variant). Headers live at column 0; bodies are indented.
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            b"deploy:\n    echo \"status:\"\n",
            ["echo"].into_iter()
        ));
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_for_assignment_and_alias_and_set_lines() {
        // Column-0 lines whose first colon is the `:=` assignment operator
        // are variables/aliases/settings, never recipe headers.
        let blob = b"build := \"not a recipe:\"\nalias b := deploy\nset shell := [\"bash\", \"-c\"]\ndeploy:\n    @echo hi\n";
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(blob, ["build"].into_iter()));
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(blob, ["alias"].into_iter()));
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(blob, ["set"].into_iter()));
        assert!(every_recipe_name_has_a_header_line_in_justfile_blob(blob, ["deploy"].into_iter()));
    }

    // ---- recipe_header_name: the pure per-line scan ----------------------

    #[test]
    fn recipe_header_name_matches_a_bare_recipe() {
        assert_eq!(recipe_header_name("build:"), Some("build"));
    }

    #[test]
    fn recipe_header_name_none_with_leading_whitespace() {
        // Round-2 hardening REVERSAL of the earlier trim_start behavior: a
        // `just` recipe header always begins at column 0; an indented line
        // is a recipe BODY and must never qualify a name (the round-2 SHO
        // forgery vector).
        assert_eq!(recipe_header_name("   build:"), None);
        assert_eq!(recipe_header_name("    echo \"status:\""), None);
        assert_eq!(recipe_header_name("\techo \"status:\""), None);
    }

    #[test]
    fn recipe_header_name_none_when_the_first_colon_is_an_assignment() {
        assert_eq!(recipe_header_name("build := \"x:y\""), None);
        assert_eq!(recipe_header_name("alias b := deploy"), None);
    }

    #[test]
    fn recipe_header_name_none_when_the_only_colon_is_inside_a_quoted_string() {
        // Round-3 SHO finding 1, verbatim vector: a column-0 `mod`
        // directive whose only colon lives inside its quoted module path
        // must never qualify `mod` (or any directive keyword) as a recipe
        // name. Same law for single- and double-quoted strings and for
        // `import`.
        assert_eq!(recipe_header_name("mod foo 'path:colon.just'"), None);
        assert_eq!(recipe_header_name("mod foo \"path:colon.just\""), None);
        assert_eq!(recipe_header_name("import 'x:y.just'"), None);
    }

    #[test]
    fn recipe_header_name_double_quote_escapes_do_not_leak_a_quoted_colon() {
        // A backslash-escaped double quote stays INSIDE the string: the
        // colon after it is still quoted text, never a header terminator.
        assert_eq!(recipe_header_name("mod foo \"a\\\":b\""), None);
    }

    #[test]
    fn every_recipe_name_has_a_header_line_false_for_a_mod_directive_with_a_quoted_colon() {
        // Membership level of the same round-3 vector: a crafted dump
        // defining a recipe named `mod` against a committed justfile whose
        // only `mod` line is a module directive must mint NO token.
        assert!(!every_recipe_name_has_a_header_line_in_justfile_blob(
            b"mod foo 'path:colon.just'\ndeploy:\n    @echo hi\n",
            ["mod"].into_iter()
        ));
    }

    #[test]
    fn recipe_header_name_matches_when_a_parameter_default_contains_a_colon() {
        // A genuine header whose default value carries a colon is still a
        // genuine header -- the name it qualifies is defined by this line.
        assert_eq!(recipe_header_name("deploy target=\"a:b\":"), Some("deploy"));
    }

    #[test]
    fn recipe_header_name_matches_with_a_quiet_at_prefix() {
        assert_eq!(recipe_header_name("@build:"), Some("build"));
    }

    #[test]
    fn recipe_header_name_matches_with_parameters_and_a_default_value() {
        assert_eq!(recipe_header_name("build mode=\"debug\":"), Some("build"));
    }

    #[test]
    fn recipe_header_name_matches_with_dependencies() {
        assert_eq!(recipe_header_name("build: test lint"), Some("build"));
    }

    #[test]
    fn recipe_header_name_none_for_an_empty_line() {
        assert_eq!(recipe_header_name(""), None);
    }

    #[test]
    fn recipe_header_name_none_for_whitespace_only() {
        assert_eq!(recipe_header_name("    "), None);
    }

    #[test]
    fn recipe_header_name_none_for_a_comment_line() {
        assert_eq!(recipe_header_name("# a comment"), None);
    }

    #[test]
    fn recipe_header_name_none_for_an_attribute_line() {
        assert_eq!(recipe_header_name("[no-cd]"), None);
    }

    #[test]
    fn recipe_header_name_none_for_a_line_with_no_colon_at_all() {
        assert_eq!(recipe_header_name("notarecipe"), None);
    }

    #[test]
    fn recipe_header_name_none_for_a_body_line_with_no_colon() {
        assert_eq!(recipe_header_name("    echo hi"), None);
    }

    #[test]
    fn recipe_header_name_matches_only_the_leading_token_not_a_later_colon_bearing_word() {
        // The leading token is what a qualifying line names — never a later
        // colon-bearing word. Round-3 note: the colon must be UNQUOTED to
        // qualify at all, so the original double-quoted shape of this test
        // now (correctly) refuses — both facets pinned here.
        assert_eq!(recipe_header_name("echo build: not a header"), Some("echo"));
        assert_eq!(recipe_header_name("echo \"build: not a header\""), None);
    }

    #[test]
    fn recipe_header_name_stops_the_clause_scan_at_a_comment_marker() {
        // A `:` appearing only AFTER a `#` comment marker must never count
        // -- the colon has to arrive before any comment on the same line.
        assert_eq!(recipe_header_name("build # see docs: here"), None);
    }

    #[test]
    fn recipe_header_name_none_for_a_line_starting_with_a_symbol_it_does_not_recognize() {
        assert_eq!(recipe_header_name(":build"), None);
    }

    #[test]
    fn extract_basic_dump_generation_token_is_none_for_every_anchor() {
        // Regression: basic-dump.json's `source` is an absolute path
        // ("/nonexistent/example/justfile") that can never be made
        // repo-relative against the scratch repo used here -- no committed
        // authority exists to bind a token to, and this must be a clean
        // `None`, never an error.
        let (repo, handle) = seeded_repo("basic-dump-token-none");
        let extraction = extract_over(&handle, fixtures_dir().join("basic-dump.json"), repo.path().to_path_buf()).expect("extracts");
        assert!(!extraction.anchors().is_empty());
        assert!(extraction.anchors().iter().all(|a| a.generation_token().is_none()));
    }

    #[test]
    fn extract_no_source_dump_generation_token_is_none() {
        // Regression against the real repo: no-source-dump.json has no
        // `source` at all, so `source_path` falls back to the dump
        // artifact's own path -- which lives under this crate's own
        // directory, untracked at HEAD (D-SELF) -- so no token either.
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("no-source-dump.json"), workspace_root()).expect("extracts");
        assert_eq!(extraction.anchors().len(), 1);
        assert!(extraction.anchors()[0].generation_token().is_none());
    }

    #[test]
    fn extract_vendored_dump_generation_token_is_present_for_every_anchor() {
        // Against the real repo: vendored-dump.json's `source` is the real,
        // committed top-level `justfile` -- kt3's own committed-source case
        // (`tests/kill_test.rs::
        // freshness_kt_symbols_with_committed_sources_never_produce_unversioned_or_surface_unavailable`).
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        assert!(!extraction.anchors().is_empty());
        assert!(extraction.anchors().iter().all(|a| a.generation_token().is_some()));
    }

    #[test]
    fn extract_vendored_dump_generation_tokens_are_all_equal_across_recipes() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo, fixtures_dir().join("vendored-dump.json"), workspace_root()).expect("extracts");
        let tokens: BTreeSet<Option<&str>> = extraction.anchors().iter().map(crate::anchor::Anchor::generation_token).collect();
        assert_eq!(tokens.len(), 1, "every recipe from one dump artifact must share one generation token");
    }

    // ---- compute_generation_token: the pure two-frame formula -----------

    #[test]
    fn compute_generation_token_matches_the_documented_blake3_len_framed_formula() {
        let blob = b"justfile bytes";
        let dump = b"dump bytes";
        let expected = hex_encode(&blake3_len_framed(&[blob, dump]));
        assert_eq!(compute_generation_token(blob, dump), expected);
    }

    #[test]
    fn compute_generation_token_is_a_64_character_lowercase_hex_string() {
        let token = compute_generation_token(b"a", b"b");
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn compute_generation_token_is_deterministic() {
        assert_eq!(compute_generation_token(b"x", b"y"), compute_generation_token(b"x", b"y"));
    }

    #[test]
    fn compute_generation_token_length_prefix_framing_boundary_shift_changes_the_token() {
        // R2-2: length-prefixed framing must not collide the way naive
        // concatenation would -- ("AB","C") and ("A","BC") both concatenate
        // to "ABC", but the length prefixes differ, so the token must too.
        let left = compute_generation_token(b"AB", b"C");
        let right = compute_generation_token(b"A", b"BC");
        assert_ne!(left, right, "a two-frame boundary shift must change the generation token");
    }

    #[test]
    fn compute_generation_token_order_of_frames_matters() {
        let forward = compute_generation_token(b"justfile-bytes", b"dump-bytes");
        let reversed = compute_generation_token(b"dump-bytes", b"justfile-bytes");
        assert_ne!(forward, reversed);
    }

    #[test]
    fn compute_generation_token_changes_when_only_the_justfile_frame_changes() {
        let a = compute_generation_token(b"justfile-v1", b"dump-bytes");
        let b = compute_generation_token(b"justfile-v2", b"dump-bytes");
        assert_ne!(a, b);
    }

    #[test]
    fn compute_generation_token_changes_when_only_the_dump_frame_changes() {
        let a = compute_generation_token(b"justfile-bytes", b"dump-v1");
        let b = compute_generation_token(b"justfile-bytes", b"dump-v2");
        assert_ne!(a, b);
    }

    #[test]
    fn compute_generation_token_empty_frames_are_still_deterministic_and_never_panic() {
        assert_eq!(compute_generation_token(b"", b""), compute_generation_token(b"", b""));
    }

    // ---- justfile_blob_at_head: the committed-blob lookup ----------------

    #[test]
    fn justfile_blob_at_head_returns_some_for_a_tracked_relative_path() {
        let (repo, handle) = seeded_repo("blob-at-head-tracked");
        let blob = justfile_blob_at_head(&handle, "seed.txt").expect("reads").expect("tracked, must be present");
        let expected = std::fs::read(repo.path().join("seed.txt")).expect("read seed file");
        assert_eq!(blob, expected);
    }

    #[test]
    fn justfile_blob_at_head_returns_none_for_an_untracked_relative_path() {
        let (_repo, handle) = seeded_repo("blob-at-head-untracked");
        let blob = justfile_blob_at_head(&handle, "never-committed.txt").expect("no error for untracked");
        assert!(blob.is_none());
    }

    #[test]
    fn justfile_blob_at_head_returns_none_for_an_absolute_source_path() {
        let (_repo, handle) = seeded_repo("blob-at-head-absolute");
        let blob = justfile_blob_at_head(&handle, "/etc/passwd").expect("must not error, only decline");
        assert!(blob.is_none());
    }

    #[test]
    fn justfile_blob_at_head_returns_none_for_a_parent_dir_escaping_path() {
        let (_repo, handle) = seeded_repo("blob-at-head-parent-escape");
        let blob = justfile_blob_at_head(&handle, "../outside.txt").expect("must not error, only decline");
        assert!(blob.is_none());
    }

    #[test]
    fn justfile_blob_at_head_returns_none_for_an_empty_source_path() {
        let (_repo, handle) = seeded_repo("blob-at-head-empty");
        let blob = justfile_blob_at_head(&handle, "").expect("must not error, only decline");
        assert!(blob.is_none());
    }

    // ---- looks_repo_relative: the pre-check pure predicate ---------------

    #[test]
    fn looks_repo_relative_accepts_a_plain_relative_path() {
        assert!(looks_repo_relative("justfile"));
    }

    #[test]
    fn looks_repo_relative_accepts_a_nested_relative_path() {
        assert!(looks_repo_relative("crates/ll-ultramap/tests/fixtures/f9/no-source-dump.json"));
    }

    #[test]
    fn looks_repo_relative_rejects_an_absolute_path() {
        assert!(!looks_repo_relative("/etc/passwd"));
    }

    #[test]
    fn looks_repo_relative_rejects_a_parent_dir_escape_at_the_start() {
        assert!(!looks_repo_relative("../outside.txt"));
    }

    #[test]
    fn looks_repo_relative_rejects_a_parent_dir_escape_in_the_middle() {
        assert!(!looks_repo_relative("a/../../b"));
    }

    #[test]
    fn looks_repo_relative_rejects_an_empty_string() {
        assert!(!looks_repo_relative(""));
    }

    #[test]
    fn looks_repo_relative_rejects_an_option_like_leading_dash() {
        assert!(!looks_repo_relative("-rf"));
    }

    // ======================================================================
    // Fixtures self-check.
    // ======================================================================

    #[test]
    fn fixtures_dir_contains_exactly_the_expected_fixture_files() {
        let mut names: Vec<String> =
            std::fs::read_dir(fixtures_dir()).expect("read tests/fixtures/f9").map(|e| e.expect("dir entry").file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "basic-dump.json".to_string(),
                "empty-dump.json".to_string(),
                "malformed-dump.json".to_string(),
                "no-source-dump.json".to_string(),
                "vendored-dump.json".to_string(),
            ]
        );
    }
}
