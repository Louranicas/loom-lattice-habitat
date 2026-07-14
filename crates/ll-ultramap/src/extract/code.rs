//! `syn` 2 structural (EXACT) code extractor over a fd-relative,
//! swap-immune tree walk.
//!
//! Fiber F9 (`DESIGN_ULTRAMAP_P0.md` §9): [`CodeExtractor`] derives one
//! [`crate::anchor::Anchor`] per `fn`/`struct`/`enum`/`trait`/`impl`/`mod`
//! item across every workspace member's Rust source — the file set this
//! extractor discovers by directly parsing the workspace root `Cargo.toml`
//! (validated, never trusted blindly — see the amendments below; no
//! subprocess is ever spawned to do this, see the H1 amendment) starting
//! from [`CodeExtractor`]'s own configured workspace root. Two laws bound
//! this extractor tightly (r2 taxonomy §1 row 1):
//!
//! - **R5 — EXACT structural anchors only.** Only the six item kinds named
//!   above ever become an anchor. A `use`/`const`/`static`/`type`-alias/
//!   `macro_rules!` item, or anything nested inside a function body, is
//!   deliberately invisible to this extractor.
//! - **R6 — no call-graph and no `use` edges.** A function body calling
//!   another function produces no edge of any kind; the only structural
//!   edge this extractor ever emits is `Implements` (an `impl Trait for
//!   Type` block pointing at the trait it implements, and only when that
//!   trait is itself found as a `trait` item somewhere in the same
//!   workspace — an unresolved trait honestly yields no edge, never a
//!   fabricated one).
//! - **R8 — the impl-type discriminant.** Two methods named `new` under
//!   `impl A` and `impl B` (or two `impl Trait1 for X` / `impl Trait2 for
//!   X` blocks defining the same method name) get distinct
//!   [`crate::anchor::AnchorKind::Method`] values (`self_ty`/`trait_`
//!   differ), and therefore distinct [`crate::anchor::AnchorId`]s, even
//!   though the bare method name is identical.
//!
//! # As-built amendment (cross-family SHO closure, code.rs hardening pass)
//!
//! The live cross-family security review (`state/ultramap/sho-p0-lens1-
//! fstoctou.md`, finding 3) found this extractor's own recursive `.rs` file
//! walk vulnerable, independent of `fdio.rs`'s own already-safe primitives:
//!
//! - **L1#3 — fd-threaded recursion, never a re-opened pathname.** The
//!   original draft's recursive walk discarded its own already-pinned
//!   parent directory fd on every level: it listed through `dir_fd`, then
//!   rebuilt a raw `PathBuf` for a subdirectory and re-traversed it from a
//!   trusted anchor via [`crate::fdio::open_existing_dir_chain`] — a fresh,
//!   independent path resolution that a post-listing rename/replace of an
//!   ALREADY-VISITED ancestor with an ORDINARY (non-symlink) directory can
//!   silently redirect onto attacker-controlled bytes (`O_NOFOLLOW` alone
//!   never rejects a plain directory swap). [`collect_rs_file_bytes`] now
//!   pins exactly ONE directory fd per member root, then
//!   [`collect_rs_files_via_fd`] recurses ENTIRELY by passing the
//!   already-open [`std::os::fd::OwnedFd`] forward via
//!   [`crate::fdio::open_dir_at`] — never by reconstructing or reopening a
//!   pathname. See
//!   [`collect_rs_files_via_fd_is_immune_to_a_post_listing_directory_swap`]
//!   (this module's own marquee regression, mirroring `fdio.rs`'s own
//!   `open_dir_at_is_immune_to_a_post_open_swap_of_a_previously_visited_ancestor`).
//! - **L1#3b — the discovered member set is validated, never trusted
//!   (mechanism superseded by the H1 amendment below).** Originally
//!   `cargo_metadata` supplied this coarse, low-stakes member-discovery
//!   step; the H1 amendment removed that subprocess entirely. The
//!   boundary LAW this bullet always described is unchanged and still
//!   load-bearing: every reported member root — now sourced from
//!   [`discover_member_roots`]'s own direct parse of the workspace
//!   `Cargo.toml` — passes through [`validate_member_root`]:
//!   canonicalized and checked to be a descendant of the pinned,
//!   canonicalized workspace root before this extractor ever attempts to
//!   walk it — a root that escapes that boundary is refused outright
//!   ([`crate::error::UltramapError::Io`]), never silently trusted. The
//!   ACTUAL `.rs` byte content this extractor admits into anchors is then
//!   independently re-derived through the fd-relative chain above,
//!   regardless of what the workspace manifest's own member list claims.
//! - **L4#5 — source-byte and AST-depth budgets, a typed refusal instead
//!   of a crash.** [`collect_rs_files_via_fd`] bounds every `.rs` read to
//!   [`MAX_CODE_FILE_BYTES`] (via [`crate::fdio::read_file_no_follow`]'s
//!   own `max_bytes` ceiling — refused, via
//!   [`crate::error::UltramapError::Parse`], before the oversized payload
//!   is ever handed to `syn::parse_file`, whose own recursive-descent
//!   parser is itself unbounded). [`visit_items`] separately bounds its
//!   OWN inline-`mod` nesting recursion to [`MAX_MOD_NESTING_DEPTH`]
//!   levels, returning [`crate::error::UltramapError::Parse`] instead of
//!   exhausting the process stack, and threads `mod_path` as a
//!   mutated-and-restored `&mut Vec<String>` (push immediately before
//!   recursing, pop immediately after it returns) instead of cloning the
//!   whole path at every level (the prior `O(depth²)` shape). Extended by
//!   the H5a amendment below, which closes the two remaining gaps this
//!   bullet's caps did not: `syn::parse_file` itself ran to completion
//!   BEFORE [`MAX_MOD_NESTING_DEPTH`] was ever checked, and no cap existed
//!   on the SUM of bytes admitted across the whole file set.
//!
//! # H1 amendment — no subprocess execution at all; membership is parsed, never run
//!
//! A live cross-family security review found the *original*
//! `cargo_metadata::MetadataCommand::new()...exec()` call two ways unsafe
//! for a verb this crate's own contract documents as never-actuating
//! (`lattice ultramap audit`/`resolve`): `MetadataCommand` honours the
//! `$CARGO` environment variable to locate the `cargo` binary it spawns, so
//! `CARGO=/tmp/evil lattice ultramap audit` would execute
//! ATTACKER-CONTROLLED CODE; and the invocation ran unfrozen — free to
//! mutate `Cargo.lock` and reach the network, both writes, from a read-only
//! verb. Since this workspace's own root `Cargo.toml` lists every member
//! EXPLICITLY (zero glob patterns — verified), the honest, strictly
//! stronger fix is to never spawn a subprocess at all:
//! [`discover_member_roots`] now reads and parses the workspace root
//! `Cargo.toml` directly (via the `toml` crate — pure, in-process TOML
//! decoding: no process execution, no filesystem write, no network
//! reachable from this call at all), replicating cargo's own two
//! legitimate shapes (an explicit `[workspace]` table's `members` list, or
//! the implicit single-package-workspace default cargo itself applies when
//! a manifest carries a `[package]` table but no `[workspace]` table) and
//! REFUSING outright ([`crate::error::UltramapError::Parse`]) — never
//! silently under-counting — if a member entry is a glob pattern this
//! execution-free parser deliberately does not attempt to expand (see
//! [`is_glob_member`]: expanding a glob correctly, honoring `exclude` and
//! nested-workspace semantics, is exactly the policy `cargo` itself
//! implements, and a silent "zero matches" fallback would shrink the
//! discovered file set without saying so — fewer nodes, fewer dangling
//! edges, a false "clean" result). The L1#3b boundary check
//! ([`validate_member_root`]) is unchanged and still the sole authority a
//! discovered root is ever trusted through.
//!
//! # H5a amendment — the DoS caps now fire BEFORE the expensive work, not after
//!
//! [`MAX_MOD_NESTING_DEPTH`]'s AST-level check (L4#5 above) only runs AFTER
//! `syn::parse_file` has already recursed to completion over the WHOLE
//! file, so it never actually bounded `syn`'s own unbounded
//! recursive-descent parser's worst-case stack usage — only the post-parse
//! walk this crate's own code performs. Two independent caps close this:
//!
//! - [`prescan_bracket_depth`] is a cheap, single linear pass over the raw
//!   bytes (no recursion, no lexical awareness of strings/comments —
//!   deliberately conservative in the SAFE direction; see its own doc) that
//!   [`extract_file_structural`] runs as its very FIRST statement,
//!   REFUSING ([`crate::error::UltramapError::Parse`]) a file whose raw
//!   `{`/`(`/`[` nesting depth exceeds [`MAX_RAW_NESTING_DEPTH`] before
//!   `syn::parse_file` is ever invoked at all.
//! - [`MAX_TOTAL_CODE_BYTES`] bounds the SUM of every `.rs` file's byte
//!   length across the ENTIRE discovered file set — not merely any ONE
//!   file, which [`MAX_CODE_FILE_BYTES`] alone already bounded.
//!   [`collect_rs_files_via_fd`] refuses
//!   ([`crate::error::UltramapError::Parse`]) the instant admitting the
//!   next file's bytes would cross that ceiling, rather than continuing to
//!   accumulate an unbounded `Vec<(PathBuf, Vec<u8>)>` in memory.
//!
//! Both refusals are typed errors surfaced to the caller, never a silently
//! truncated or partially-empty extraction — a smaller graph reports FEWER
//! dangling edges, and silently shrinking the file set would be a false
//! "clean" result, exactly what this crate's derive-never-store discipline
//! forbids.
//!
//! # H6 amendment — the pre-scan is lexically aware (never gamed by a
//! delimiter hidden in a string/comment), and `syn::parse_file` itself now
//! runs on a dedicated, bounded-stack thread
//!
//! A live cross-family security review REPRODUCED a bypass of H5a's own
//! [`prescan_bracket_depth`] cap: the original scan counted every raw
//! `{`/`(`/`[`/`}`/`)`/`]` BYTE regardless of whether it appeared inside a
//! string literal, a char literal, or a comment — so a source shaped like
//! `fn f(){ let _="}"; { let _="}"; { ...5000 levels... }}}` has GENUINE
//! block nesting past 5000 (every bare `{` is a real, structural open `syn`
//! itself recurses through), yet every `"}"` string literal was ALSO
//! counted by the byte-blind scan as a structural CLOSE — so the counted
//! depth stayed near 1, sailed under [`MAX_RAW_NESTING_DEPTH`], and the file
//! reached `syn::parse_file` anyway, which then genuinely recursed past the
//! counted bound. The doc that scan carried at the time ("can only
//! over-count, never under-count") was itself the defect: a delimiter
//! hidden inside a string literal UNDER-counts, the unsafe direction. Two
//! independent fixes close this, deliberately never relying on either
//! ALONE:
//!
//! - **The pre-scan is now lexically aware ENOUGH to not be gamed.**
//!   [`prescan_bracket_depth`] tokenizes just enough of `source` to SKIP the
//!   contents of every string literal (plain, raw, and the `b`/`c`-prefixed
//!   byte-string/C-string forms), char literal (correctly distinguishing a
//!   char literal like `'{'` from a lifetime like `'a`/`'static`/`'_` via
//!   the same lookahead disambiguation `rustc`'s own lexer uses — see
//!   [`skip_char_or_lifetime`]), line comment, and (correctly NESTING,
//!   since Rust block comments nest) block comment — only a delimiter
//!   OUTSIDE every one of those contributes to the returned depth.
//!   [`prescan_bracket_depth`] now returns `Option<usize>`, not a bare
//!   `usize`: `None` is this scan's own explicit FAIL-CLOSED outcome for
//!   anything it cannot confidently classify to its true end (an
//!   unterminated string/char literal/block comment, or a malformed escape
//!   sequence) — [`extract_file_structural`] treats `None` exactly like
//!   exceeding [`MAX_RAW_NESTING_DEPTH`]: an outright refusal, never a
//!   "pass through and hope". Determining whether a position does NOT begin
//!   a string/char/comment token is always safe to leave to ordinary
//!   per-character scanning (no span is ever skipped without first
//!   confirming its true end) — see [`skip_normal_string`],
//!   [`skip_raw_string_content`], [`skip_block_comment`], and
//!   [`skip_char_or_lifetime`]'s own doc comments for the specific
//!   fail-closed conditions each one owns.
//! - **Defense in depth: `syn::parse_file` itself now runs on a dedicated,
//!   bounded-stack thread.** [`parse_and_visit_on_bounded_stack`] (built on
//!   the generic [`run_on_bounded_stack`]) spawns `syn::parse_file` (and the
//!   structural walk that consumes its result — `syn::File`/`syn::Error`
//!   are NOT `Send` under this crate's own `syn` feature set, which pulls in
//!   `proc-macro2`'s compiler-bridge backend, so the parse AND the walk both
//!   run together on the worker thread; only this module's own OWNED
//!   [`FileStructural`]/[`UltramapError`] ever cross back) on a
//!   [`std::thread::Scope`]-scoped worker whose stack is bounded to
//!   [`PARSE_THREAD_STACK_BYTES`] — an ORDINARY panic inside the parse (an
//!   internal `syn`/`proc-macro2` assertion, a debug-mode arithmetic
//!   overflow, ...) is caught at the [`std::thread::ScopedJoinHandle::join`]
//!   boundary and surfaces as a typed [`crate::error::UltramapError::Parse`]
//!   refusal instead of unwinding out of this crate uncaught. **Honesty
//!   about what this does NOT achieve** (verified empirically against this
//!   very toolchain before landing, never merely assumed): a genuine
//!   stack-overflow guard-page fault is a process-wide `abort()` in Rust —
//!   `std::panic::catch_unwind`'s own documentation states explicitly that
//!   it does not catch this, and this crate's `#![forbid(unsafe_code)]`
//!   boundary rules out any lower-level signal/`longjmp` workaround — so
//!   this thread is never the LOAD-BEARING bound (the lexically-aware
//!   pre-scan above is, and is what this module verifies against directly
//!   at the real [`MAX_RAW_NESTING_DEPTH`] ceiling —
//!   `a_file_at_exactly_the_raw_nesting_ceiling_parses_successfully_on_the_bounded_stack_thread`).
//!   It is a second, independent layer that (a) isolates `syn`'s own
//!   worst-case stack growth onto a disposable thread rather than the
//!   caller's own stack, (b) converts any ordinary, non-overflow panic into
//!   a typed refusal instead of an uncaught unwind, and (c) fails fast and
//!   predictably on a bounded stack rather than growing however large the
//!   caller's own stack happens to allow.
//!
//! # H7 amendment — a file-COUNT ceiling closes the gap H5a's byte budget
//! # alone left open, and directory LISTING itself is now bounded too
//!
//! A live cross-family security review found H5a's own
//! [`MAX_TOTAL_CODE_BYTES`] aggregate BYTE budget bounds the SUM of bytes
//! admitted across the whole file set, but never the NUMBER of files
//! admitted: a flood of millions of tiny (even zero-byte) `.rs` files each
//! adds one more `(PathBuf, Vec<u8>)` entry to [`CodeExtractor::extract`]'s
//! `files` accumulator — and, on `CodeExtractor::extract`'s current
//! pipeline, one more dedicated [`PARSE_THREAD_STACK_BYTES`]-stack worker
//! thread spawn per file (H6 above) — while barely ever advancing
//! `total_bytes`, so [`MAX_TOTAL_CODE_BYTES`] alone never refuses it.
//! [`MAX_TOTAL_CODE_FILES`] closes this independently of the byte budget:
//! [`collect_rs_files_via_fd`] now refuses the instant admitting the NEXT
//! `.rs` file would cross that file-COUNT ceiling, checked immediately
//! before a file's bytes are ever read (never after — a hostile flood is
//! refused before the read, the parse, or the thread spawn it would
//! otherwise trigger).
//!
//! The SAME review found this crate-wide "cap fires DURING, not after"
//! discipline had one more open gap specific to this module: the directory
//! LISTING itself, [`crate::fdio::read_dir_names`] as called from
//! [`collect_rs_files_via_fd`], carried no entry-count ceiling of its own
//! — a single directory (of ANY kind — skipped `target`/`node_modules`
//! names included, since they still show up as one entry each in their
//! own parent's listing) carrying millions of entries could exhaust memory
//! materializing that one `Vec<OsString>` before either the file-count or
//! the byte-count cap ever ran. [`collect_rs_files_via_fd`] now lists via
//! [`crate::fdio::read_dir_names_capped`] instead, bounded to the SAME
//! [`MAX_TOTAL_CODE_FILES`] ceiling — one constant, two independent
//! enforcement points (raw per-directory listing cardinality, and the
//! running total of ADMITTED `.rs` files across the whole walk), both
//! refusing DURING their respective operation rather than after.
//!
//! [`MAX_TOTAL_CODE_FILES`] is the running file-COUNT ceiling
//! [`collect_member_rs_files_capped`] enforces across the whole discovered
//! file set (see that function's own doc for the P1-A seam-routed
//! enforcement point, which superseded the fd-walk this paragraph
//! originally described).
//!
//! # P1-A amendment — the `.rs`-discovery walk now routes through the
//! # `SnapshotSource` seam; three disclosed fail-closed deltas
//!
//! [`CodeExtractor::extract`]'s own `.rs`-discovery walk (H1/L1#3/L4#5/H5a/
//! H7 above all originally described a hand-rolled, fd-threaded recursive
//! descent this module owned outright) now delegates to
//! [`crate::extract::snapshot_source::WorkTreeSource::enumerate_pruned`]
//! (via [`collect_member_rs_files_capped`]) — the seam every other
//! extractor in this crate (`census`/`just`/`runbook`/`receipt`) already
//! routes through. [`crate::extract::committed`] — this extractor's own
//! [`CodeExtractor::extract_committed`] — is deliberately UNCHANGED (see
//! that method's own doc for why [`crate::extract::snapshot_source::
//! HeadSource`] is never wired to it this tranche). The pre-seam and
//! seam-routed walks agree on every OBSERVABLE outcome for any real habitat
//! tree (the seam's own pruning happens at the same point in the descent,
//! before ever touching a pruned entry — see [`crate::extract::
//! snapshot_source`]'s own "P1-A worktree seam conversion" doc amendment),
//! but three fail-closed CEILINGS/behaviors legitimately moved, all in the
//! SAFER (refuse-more) direction, all honestly disclosed here rather than
//! silently inherited:
//!
//! 1. **Directory-descent depth ceiling: 256 (the former `MAX_CODE_DIR_DEPTH`)
//!    → 64** (`crate::extract::snapshot_source::MAX_ENUMERATE_DEPTH`, the
//!    seam's own shared ceiling for every source it enumerates). Real
//!    habitat trees nest roughly 20 directories deep — comfortably under
//!    both ceilings — so this narrowing is unobservable for any legitimate
//!    tree; only a deliberately pathological, 65-plus-level-deep chain
//!    would now be refused where it previously was not.
//! 2. **Breadth ceiling: 1,000,000 directories (the former `MAX_CODE_DIRS`)
//!    → 200,000 TOTAL admitted paths** (`crate::extract::snapshot_source::
//!    MAX_ENUMERATE_TOTAL_PATHS` — a differently-shaped ceiling: a count of
//!    every path the walk admits, not merely the directories it descends
//!    into). Real habitat trees hold a few thousand directories and a few
//!    hundred thousand paths at most, well under both ceilings.
//! 3. **A symlinked subdirectory NOT named by [`should_skip_dir_name`]:
//!    silently skipped (pre-seam) → a hard [`UltramapError::UnsafeTarget`]
//!    refusal of the WHOLE extraction (seam-routed).** The pre-seam walk's
//!    own dir-or-leaf probe (`open_dir_at` failing for any reason —
//!    symlink, or an ordinary non-`.rs` file blocking the directory
//!    component) silently moved on to the next sibling with no recursion
//!    and no admission; [`crate::extract::snapshot_source::
//!    enumerate_worktree_dir`]'s own probe instead distinguishes a
//!    symlink specifically and propagates [`UltramapError::UnsafeTarget`]
//!    for it, matching every other [`crate::extract::snapshot_source::
//!    SnapshotSource`]-routed surface in this crate. A workspace member
//!    root containing a stray, non-pruned symlinked directory (never a
//!    legitimate shape for real Rust source) now refuses extraction
//!    outright instead of silently omitting that one subtree's `.rs`
//!    files from the graph.
//!
//! Separately (not a ceiling delta, a budget ENFORCEMENT-POINT delta): the
//! per-file [`MAX_CODE_FILE_BYTES`] check now runs AFTER
//! [`crate::extract::snapshot_source::SnapshotSource::read`] returns (bounded
//! to the looser, generic 16 MiB [`crate::fdio::DEFAULT_MAX_READ_BYTES`]
//! ceiling), rather than at the `read(2)` syscall boundary itself — a file
//! between 1 MiB and 16 MiB is now fully buffered before being refused,
//! where the pre-seam fd-walk refused mid-read. The fail-CLOSED guarantee is
//! identical either way (a file exceeding [`MAX_CODE_FILE_BYTES`] is never
//! admitted into the extraction); only the amount of I/O performed before
//! that refusal fires changed. See [`collect_member_rs_files_capped`]'s own
//! doc for where this check now runs.
//!
//! The pre-seam fd-walk's own TOCTOU hardening (L1#3 above: threading one
//! already-open directory fd through the ENTIRE recursive descent, so an
//! already-visited ancestor's name is never re-resolved from a pathname a
//! concurrent local writer could have swapped in the interim) is NOT
//! reproduced by the seam-routed walk: [`crate::repo::ReadCapability`]'s own
//! `read_dir`/`read_file` each independently re-resolve every path
//! component from this capability's pinned root on every call, rather than
//! threading a single fd forward across the whole recursion. This is not a
//! NEW regression introduced by this amendment — every other
//! `SnapshotSource`-routed extractor in this crate (`census`/`just`/
//! `runbook`/`receipt`) already accepted this same seam-level property in
//! earlier P1-A steps; this extractor's own live `.rs` walk now joins them,
//! rather than remaining the one hold-out still carrying its own
//! independent, stronger-but-unshared hardening. The dedicated regression
//! this property motivated (`collect_rs_files_via_fd_is_immune_to_a_post_
//! listing_directory_swap`) exercised a mechanism that no longer exists on
//! this path and has been removed rather than left asserting on dead code —
//! disclosed here, not silently dropped.
//!
//! # R-P0-2 r12/FC-5 amendment — the mechanical self-inclusion gate (D-SELF)
//!
//! `ll-ultramap` is itself an ordinary workspace member (`Cargo.toml`'s
//! `[workspace].members` names `crates/ll-ultramap` beside every other crate,
//! with no special-casing at the manifest level) — so, left ungated, both
//! [`CodeExtractor::extract`] (the live walk) and
//! [`CodeExtractor::extract_committed`] (the committed-blob walk) map this
//! crate's own source exactly like any other habitat coordinate.
//! Investigation for this fiber (RB-5) confirmed that was the PRIOR
//! behavior: nothing in the manifest parsing, member-root discovery, or
//! `.rs` collection paths named above ever distinguished
//! `crates/ll-ultramap` from a sibling member, so this crate's own anchors
//! were included unconditionally, at any HEAD, committed or not.
//!
//! RULING r12/FC-5 (grill R2, `planwright.ultramap.decisions` register)
//! requires that to change: self-inclusion must be **mechanically
//! disabled** — this crate's own anchors excluded from every
//! [`Extraction`] this module produces — unless BOTH hold: (a) this crate's
//! own `crates/ll-ultramap/src/lib.rs` is committed at `HEAD`
//! ([`RepoAt::read_blob_at_head`] returns `Some`), and (b) at least one
//! phase receipt already exists under `gates/receipts/gate-ultramap/` (a
//! plain, read-only directory listing — never a write, and never an
//! inspection of a listed receipt's own verdict or contents). Both
//! conditions are evaluated by [`SelfInclusionPolicy::evaluate`] and
//! combined by [`SelfInclusionPolicy::is_enabled`]'s fail-closed AND: either
//! one missing — including both — collapses to the same DISABLED outcome,
//! filtering every `crates/ll-ultramap/...` path
//! ([`is_self_crate_path`]) out of the file set [`extract_files_structural`]
//! turns into anchors, honestly and unconditionally, never silently (see
//! that function's own call site for the exact filter).
//!
//! This is a MECHANICAL gate, deliberately independent of `resolve.rs`'s own
//! (wave-1, frozen-oracle-pinned) TYPE-LEVEL backstop —
//! `Freshness::FreshAtHead` is structurally unreachable for any anchor whose
//! derivation source is untracked at `HEAD` (see `tests/freshness_seed.rs`'s
//! `rb_quartet_q4_untracked_at_head_source_is_never_fresh_at_head`, which
//! names this crate's own untracked-while-uncommitted shape explicitly as
//! its motivating case). That type-level rule protects any anchor that DOES
//! make it into a graph from ever being trusted as committed authority; this
//! module's own [`SelfInclusionPolicy`] goes one step further for the
//! crate's OWN coordinates specifically, keeping them out of the graph
//! altogether until this crate has both landed at `HEAD` and been through
//! its own phase gate at least once — never merely trusting every
//! downstream consumer to notice and correctly interpret a
//! `Freshness::FreshInWorkTree` stamp. This module's own test suite verifies
//! (never edits) that the type-level backstop in `resolve.rs` still holds
//! independently of this mechanical gate (see the `self_inclusion` test
//! group's own `untracked_never_fresh_*` tests).
//!
//! # 2026-07-13 remediation: RM-3 (cross-family SHO F4 HIGH / F5 MEDIUM
//! # partial) — condition (b) is content-validated, fd-relative, and bounded
//!
//! A live cross-family security judge (`state/ultramap/sho-rb-session-b.log`)
//! found condition (b) above accepted **filename existence alone**: once
//! this crate's own `lib.rs` is committed, an attacker able to write
//! anywhere under `gates/receipts/gate-ultramap/` (never git-tracked in
//! production — [`phase_receipt_exists`]'s own doc) could drop an empty
//! `GATE-ULTRAMAP-forged.json` and enable self-inclusion with no genuine
//! gate run, schema, hash, or receipt validation at all — and a symlinked
//! receipts directory (or a symlinked receipt file) was followed rather
//! than refused. [`phase_receipt_exists`] now requires, before counting a
//! candidate file as a real receipt at all:
//!
//! 1. **Structural validation, not filename trust**
//!    ([`is_structurally_valid_gate_ultramap_receipt`]): the candidate must
//!    PARSE as JSON and carry `schema == "fable.receipt.v1"`, `gate ==
//!    "GATE-ULTRAMAP"`, `verdict == "pass"`, and a `hash_self` that is
//!    shape-valid (64 lowercase hex characters) — see that function's own
//!    doc for the disclosed residual (shape-checked, not byte-recomputed)
//!    and why.
//! 2. **fd-relative, symlink-refusing I/O** — the receipts directory itself
//!    is opened via [`open_existing_dir_chain`] (a symlinked directory, or a
//!    symlinked ANCESTOR of it, is refused, never traversed) and every
//!    candidate FILE is opened via [`read_file_no_follow`] (a symlinked
//!    file is refused, never read through) — matching this crate's L1#2
//!    fd-pinned-observation discipline everywhere else.
//! 3. **A bounded scan**: the directory listing is capped at
//!    [`SELF_RECEIPT_MAX_DIR_ENTRIES`] entries via [`read_dir_names_capped`]
//!    (an over-cap directory refuses the WHOLE scan rather than silently
//!    examining a truncated subset — this crate's own cardinality-DoS
//!    discipline), each candidate file is read under the existing
//!    [`DEFAULT_MAX_READ_BYTES`] ceiling (an oversized file is refused, not
//!    truncated), and the scan stops at the FIRST structurally valid
//!    receipt found (this function only ever needs a yes/no).
//! 4. **Fail-closed on every error path** — a missing directory, an
//!    unreadable directory, an over-cap listing, a symlinked file, an
//!    oversized file, or malformed/incomplete JSON all fold into `false`,
//!    never a panic and never a propagated [`UltramapError`].
//!
//! # `&RepoAt`, and why `CodeExtractor` carries no path of its own
//!
//! [`crate::extract::SurfaceExtractor::extract`] receives `&`
//! [`crate::repo::RepoAt`] (see `crate::extract`'s own "as-built amendment"
//! doc — the P0 keystone oracle contract every concrete extractor's public
//! entry point must match). This extractor fundamentally needs a real
//! filesystem path for two things a fd-relative-only capability surface
//! cannot itself provide: reading and parsing the workspace root
//! `Cargo.toml`, and independently pinning its own root fd via
//! [`crate::fdio::open_existing_dir_chain`].
//! [`CodeExtractor::extract`] derives both `workspace_root` (via
//! [`crate::repo::RepoAt::root`]) and its own fd-relative
//! [`crate::repo::ReadCapability`] (via
//! [`crate::repo::RepoAt::open_read_capability`]) fresh from `repo` on
//! every call — [`CodeExtractor`] itself carries no state at all (a unit
//! struct), so it remains `Copy`.
//!
//! # Determinism
//!
//! [`CodeExtractor::extract`] sorts the file set it discovers, sorts every
//! anchor/edge it derives via [`crate::extract::Extraction::canonicalize`]
//! before returning, and every anchor's identity ([`crate::anchor::Locator`])
//! is a pure function of that one file's own parsed content plus its
//! repo-relative path — never of iteration order, wall-clock time, or any
//! other non-reproducible input. Two extractions of the same commit are
//! byte-identical.
//!
//! # Read-only
//!
//! Every `.rs` file [`CodeExtractor::extract`] reads is opened via
//! [`crate::extract::snapshot_source::WorkTreeSource::read`] (a fd-relative,
//! `O_NOFOLLOW` pass-through to [`crate::repo::ReadCapability::read_file`] —
//! see the P1-A amendment above for exactly how this differs from the
//! pre-seam fd-walk this paragraph originally described); every `.rs` file
//! [`CodeExtractor::extract_committed`] reads comes from a `git`
//! object-store blob via [`crate::repo::RepoAt::read_regular_blobs_at_head_matching`],
//! never the filesystem at all. Either way, a symlinked source is refused,
//! never followed or dereferenced: on the LIVE (worktree) path as
//! [`crate::error::UltramapError::UnsafeTarget`]; on the COMMITTED path, a
//! tracked symlink is its own distinct `git` tree-entry mode (`120000`),
//! and [`crate::repo::RepoAt::read_regular_blobs_at_head_matching`]'s own
//! `is_regular_blob` check refuses any non-`100644`/`100755` entry as
//! [`crate::error::UltramapError::Git`] before its content is ever read.
//! This extractor never opens a file for writing; `fdio.rs` exposes no
//! write path at all (`DESIGN_ULTRAMAP_P0.md` §8's write-impossibility
//! law).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::anchor::{content_digest_of_region, Anchor, AnchorId, AnchorKind, Confidence, Locator, Span, Surface, VersionedSurface};
use crate::edge::{Edge, Provenance, Relation};
use crate::error::UltramapError;
use crate::extract::snapshot_source::{SnapshotSource, WorkTreeSource};
use crate::extract::{Extraction, SurfaceExtractor};
use crate::fdio::{open_existing_dir_chain, read_dir_names_capped, read_file_no_follow, FdIoError, DEFAULT_MAX_READ_BYTES};
use crate::repo::{CommitId, DerivationToken, RepoAt};

/// Directory component names this extractor never walks into: build
/// artifacts and VCS/tooling internals, never genuine crate source.
/// Anything else beginning with `.` is skipped by the same rule (see
/// [`should_skip_dir_name`]).
const SKIPPED_DIR_NAMES: [&str; 2] = ["target", "node_modules"];

/// The maximum `.rs` source file size this extractor will read before
/// refusing it outright — L4#5's "source-byte budget"
/// (`state/ultramap/sho-p0-lens1-fstoctou.md` finding 3): a generous
/// ceiling for any legitimate hand-written or generated Rust source file
/// (over 6× the largest file in this very crate at the time this constant
/// was chosen), while still bounding both [`crate::fdio::read_file_no_follow`]'s
/// own buffering and `syn::parse_file`'s worst-case parse cost/recursion
/// depth for a single file. Deliberately narrower than
/// [`crate::fdio::DEFAULT_MAX_READ_BYTES`] (16 MiB) — a `.rs` source file
/// has no legitimate reason to approach that generic ceiling.
const MAX_CODE_FILE_BYTES: u64 = 1024 * 1024;

/// The maximum inline `mod { .. }` nesting depth [`visit_items`] will
/// descend before refusing the file outright — L4#5's "AST depth budget".
/// [`visit_items`] recurses once per inline-`mod` level; each recursive
/// frame is small and bounded, so a depth ceiling here provably bounds
/// this function's own stack usage regardless of how a `.rs` file is
/// shaped. Far more generous than any real, hand-written Rust source ever
/// approaches (more than a handful of inline-`mod` nesting levels is
/// already unusual).
const MAX_MOD_NESTING_DEPTH: usize = 64;

/// The maximum raw `{`/`(`/`[` nesting depth [`prescan_bracket_depth`] will
/// tolerate before [`extract_file_structural`] refuses the file outright —
/// H5a's stack-safety pre-scan, run BEFORE `syn::parse_file` is ever
/// invoked (see this module's own "H5a amendment" doc). Deliberately far
/// more permissive than [`MAX_MOD_NESTING_DEPTH`] (64): ordinary Rust code
/// legitimately nests match arms/closures/tuples/arrays/parenthesized
/// expressions well past a few dozen levels without being a
/// stack-exhaustion attack, so this ceiling exists purely to bound
/// worst-case parser recursion depth for a single file, never to flag
/// "unusually deep but still ordinary" code — that is what the semantic
/// [`MAX_MOD_NESTING_DEPTH`] check above already governs, and it continues
/// to be the FIRST check a legitimately-shaped deep-`mod`-nesting fixture
/// (e.g. this module's own `nested_mod_source` test fixture) ever
/// observes, since its own depth stays far below this ceiling.
const MAX_RAW_NESTING_DEPTH: usize = 4096;

/// The maximum SUM of `.rs` source bytes this extractor will admit across
/// the ENTIRE discovered file set before refusing outright — H5a's
/// aggregate byte budget (see this module's own "H5a amendment" doc):
/// [`MAX_CODE_FILE_BYTES`] alone only bounds any ONE file's size, so a
/// workspace reporting an enormous NUMBER of individually-small files could
/// still exhaust memory building the `Vec<(PathBuf, Vec<u8>)>`
/// [`CodeExtractor::extract`] accumulates before parsing even begins.
/// Roughly 64× the total `.rs` byte count of this very workspace at the
/// time this constant was chosen — generous for any legitimate
/// habitat-scale repository, while still bounding worst-case memory.
/// Exceeding it is a typed [`crate::error::UltramapError::Parse`] refusal
/// (never a silently truncated file set — a SMALLER graph has FEWER
/// dangling edges, which would be a silent, false "clean" result).
const MAX_TOTAL_CODE_BYTES: u64 = 512 * 1024 * 1024;

/// The maximum NUMBER of `.rs` files this extractor will ever admit across
/// the ENTIRE discovered file set before refusing outright — H7's
/// aggregate file-COUNT budget (see this module's own "H7 amendment" doc):
/// [`MAX_TOTAL_CODE_BYTES`] alone only bounds the SUM of bytes admitted, so
/// a workspace reporting an enormous NUMBER of individually tiny (even
/// zero-byte) `.rs` files could flood [`CodeExtractor::extract`]'s `files`
/// accumulator — and spawn one dedicated [`PARSE_THREAD_STACK_BYTES`]-stack
/// worker thread per file (H6) — while barely ever advancing the byte
/// budget. ALSO the ceiling [`collect_rs_files_via_fd`] passes to
/// [`crate::fdio::read_dir_names_capped`] for each directory's own raw
/// listing (H7 — a single directory's entry COUNT is bounded independently
/// of how many of those entries turn out to be `.rs` files). This
/// workspace's member crates carry 352 `.rs` files today (`find crates
/// -name '*.rs' | wc -l`, excluding `target/`); this is roughly 284× that
/// — generous for any legitimate habitat-scale repository, while still
/// bounding worst-case file-count-driven memory and thread-spawn cost.
/// Exceeding it is a typed [`crate::error::UltramapError::Parse`] refusal
/// (never a silently truncated file set — a SMALLER graph has FEWER
/// dangling edges, which would be a silent, false "clean" result).
const MAX_TOTAL_CODE_FILES: usize = 100_000;

/// Ceiling on the number of workspace MEMBERS a single `Cargo.toml`'s
/// `[workspace].members` may declare (A4 F2 fix). The member list is
/// attacker-authored, and every tracked path in the whole tree
/// (up to `MAX_TREE_ENTRIES = 1_000_000`) is matched against EVERY member by
/// [`is_committed_member_rust_path`]'s `members.iter().any(..)` — so an
/// uncapped member list turns member-matching into an O(members × tracked)
/// scan (~10^11 iterations for a 100k-member manifest against a 1M-path tree),
/// a hang reachable through the COMMITTED audit path (`lattice ultramap audit`)
/// itself, not merely a live query. The existing file-count/byte budgets bound
/// the extractor's OUTPUT, never this matching COST. Real workspaces hold at
/// most a few hundred members; 4096 (matching [`MAX_TREE_ENTRIES`]'s sibling
/// receipt/runbook ceilings) is far above any legitimate manifest. Exceeding it
/// is a typed [`crate::error::UltramapError::Parse`] refusal, never a silently
/// truncated member set (a smaller member set would silently shrink the graph —
/// the same false-"clean" hazard the file-count cap guards against).
const MAX_WORKSPACE_MEMBERS: usize = 4096;

/// Hard ceiling on the TOTAL member-vs-tracked-path match operations committed
/// Code extraction will perform (A4-confirm F2b fix). Capping the member COUNT
/// ([`MAX_WORKSPACE_MEMBERS`]) alone does NOT bound the `DoS`: the cost is the
/// PRODUCT `members x tracked-.rs-paths`, because `is_committed_member_rust_path`
/// runs `members.iter().any(..)` for every candidate `.rs` path (up to
/// `repo::MAX_TREE_ENTRIES = 1_000_000`). At the member cap that product is still
/// ~4x10^9 prefix-checks — a measured ~150s CPU stall on the `lattice ultramap
/// audit` path (a benchmark-backed cross-family confirmation FAIL). This budget
/// bounds the ACTUAL work regardless of how the two factors combine: matching is
/// abandoned and the extraction refused with a typed
/// [`crate::error::UltramapError::Parse`] the instant the running product
/// exceeds it — never a silent truncation. `50_000_000` (~1-2s of matching) is far
/// above any legitimate workspace (dozens of members x thousands of `.rs` files
/// ~= 10^5–10^7) yet caps the hostile product to a small constant.
const MAX_MEMBER_MATCH_OPS: u64 = 50_000_000;

/// The maximum number of `#` characters [`try_raw_string_open`]'s own raw
/// string/byte-string/C-string prefix lookahead will count before giving up
/// on treating a `[b|c]?r#+` run as a raw-string OPENER (H6 — see this
/// module's own "H6 amendment" doc). Chosen to equal the real ceiling
/// `rustc` itself enforces (a raw string's own hash count is represented as
/// a `u8` internally), so this bound can never cause a false refusal of any
/// `.rs` file `syn::parse_file` would itself accept — it exists purely to
/// bound that ONE lookahead's own per-call cost (see
/// [`try_raw_string_open`]'s own doc for why the lexical awareness added
/// here cannot turn [`prescan_bracket_depth`]'s overall scan quadratic even
/// WITHOUT this cap).
const MAX_RAW_STRING_HASHES: usize = 255;

/// The stack size (bytes) [`run_on_bounded_stack`]/
/// [`parse_and_visit_on_bounded_stack`] gives the dedicated worker thread
/// every `syn::parse_file` call now runs on — H6's defense-in-depth measure
/// (see this module's own "H6 amendment" doc). Empirically verified (a
/// dedicated, throwaway probe against this exact `syn`/`proc-macro2`
/// version pair, in an UNOPTIMIZED debug build — the worse of the two
/// profiles this crate's own tests and release binary run under) to
/// comfortably exceed what `syn`'s own recursive-descent parser needs for a
/// source nested to exactly [`MAX_RAW_NESTING_DEPTH`] — the deepest input
/// [`extract_file_structural`]'s own pre-scan will ever admit — with roughly
/// 2× headroom over the smallest size the probe found sufficient at that
/// same depth; this module's own
/// `a_file_at_exactly_the_raw_nesting_ceiling_parses_successfully_on_the_bounded_stack_thread`
/// test re-proves the same property in-tree, in-crate, on every gate run.
const PARSE_THREAD_STACK_BYTES: usize = 128 * 1024 * 1024;

// ============================================================================
// Self-inclusion gate (RULING r12/FC-5, D-SELF) — see this module's own
// "R-P0-2 r12/FC-5 amendment" doc section above for the full rationale.
// ============================================================================

/// Repository-root-relative path [`SelfInclusionPolicy`]'s condition (a)
/// reads via [`RepoAt::read_blob_at_head`]: this crate's own library entry
/// point. A single, stable, always-present-once-committed file is a simpler
/// "is this crate committed at HEAD" probe than walking a whole subtree, and
/// [`RepoAt::read_blob_at_head`] already answers "tracked at HEAD" for
/// exactly one path per call.
const SELF_LIB_RS_PATH: &str = "crates/ll-ultramap/src/lib.rs";

/// Repository-root-relative directory [`SelfInclusionPolicy`]'s condition
/// (b) lists (via [`phase_receipt_exists`] — read-only, never written to
/// from this crate's side; `gates/gate-ultramap.sh`, frozen, is the only
/// writer).
const SELF_RECEIPTS_DIR: &str = "gates/receipts/gate-ultramap";

/// The filename PREFIX every real `GATE-ULTRAMAP-*` phase receipt carries
/// (see `gates/gate-ultramap.sh`'s own `mint_receipt` function — frozen,
/// read-only from this crate's side).
const SELF_RECEIPT_PREFIX: &str = "GATE-ULTRAMAP-";

/// The filename SUFFIX every real `GATE-ULTRAMAP-*` phase receipt carries.
const SELF_RECEIPT_SUFFIX: &str = ".json";

/// Repository-root-relative prefix identifying a path as belonging to this
/// crate's own `crates/ll-ultramap` source tree — the surface
/// [`SelfInclusionPolicy`] gates. Carries a trailing `/` deliberately (see
/// [`is_self_crate_path`]'s own doc for why that is load-bearing).
const SELF_CRATE_PATH_PREFIX: &str = "crates/ll-ultramap/";

/// The mechanical self-inclusion gate (RULING r12/FC-5, D-SELF): whether
/// `ll-ultramap`'s own source anchors are permitted into an [`Extraction`]
/// at all. See this module's own "R-P0-2 r12/FC-5 amendment" doc section for
/// the full rationale; this type is the mechanical half that doc names.
///
/// # The two conditions (both required — fail-closed AND, never OR)
///
/// - **(a) committed at HEAD** — [`RepoAt::read_blob_at_head`] on
///   [`SELF_LIB_RS_PATH`] returns `Some`: this crate's own library entry
///   point is tracked in the pinned commit, not merely present in the
///   working tree.
/// - **(b) a phase receipt exists** — [`phase_receipt_exists`] finds at
///   least one `GATE-ULTRAMAP-*.json` file inside [`SELF_RECEIPTS_DIR`]
///   beneath the repository root.
///
/// Either condition missing — including both — collapses to the SAME
/// disabled outcome ([`SelfInclusionPolicy::is_enabled`] returns `false`):
/// there is no partial-credit state, and no code path in this crate ever
/// asks which condition specifically failed before deciding whether to
/// filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SelfInclusionPolicy {
    lib_rs_committed: bool,
    phase_receipt_present: bool,
}

impl SelfInclusionPolicy {
    /// Evaluates both conditions against `repo`'s real, current state: reads
    /// [`SELF_LIB_RS_PATH`] at `repo`'s pinned `HEAD` (condition a) and lists
    /// [`SELF_RECEIPTS_DIR`] beneath [`RepoAt::root`] for at least one
    /// matching receipt filename (condition b, via [`phase_receipt_exists`]
    /// — read-only, never a write).
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] if the underlying `HEAD`-blob lookup
    /// fails for a genuine reason (never for a merely-untracked path, which
    /// is `Ok(None)` — condition (a) simply evaluates `false`). A missing or
    /// unreadable receipts directory folds into "no receipt present"
    /// (condition (b) `false`, via [`phase_receipt_exists`]), never an
    /// error: the phase gate having not run yet for this checkout is an
    /// ordinary, expected state, not a failure this evaluation needs to
    /// report.
    fn evaluate(repo: &RepoAt) -> Result<SelfInclusionPolicy, UltramapError> {
        let lib_rs_committed = repo.read_blob_at_head(SELF_LIB_RS_PATH)?.is_some();
        let phase_receipt_present = phase_receipt_exists(&repo.root().join(SELF_RECEIPTS_DIR));
        Ok(SelfInclusionPolicy {
            lib_rs_committed,
            phase_receipt_present,
        })
    }

    /// Audit-grade evaluation: both self source and enabling receipt come
    /// exclusively from the pinned commit. The live evaluator above remains
    /// the working-tree `resolve` policy; using it during audit would let a
    /// transient receipt-directory rename toggle committed Code coverage.
    fn evaluate_committed(repo: &RepoAt) -> Result<SelfInclusionPolicy, UltramapError> {
        let blobs = repo.read_regular_blobs_at_head_matching(
            |path| path == SELF_LIB_RS_PATH || is_self_receipt_path(path),
            SELF_RECEIPT_MAX_DIR_ENTRIES.saturating_add(1),
            DEFAULT_MAX_READ_BYTES,
            MAX_SELF_RECEIPT_TOTAL_BYTES,
            "code-self-inclusion",
        )?;
        let lib_rs_committed = blobs.iter().any(|(path, _)| path == SELF_LIB_RS_PATH);
        let phase_receipt_present = blobs
            .iter()
            .any(|(path, bytes)| path != SELF_LIB_RS_PATH && is_structurally_valid_gate_ultramap_receipt(bytes));
        Ok(SelfInclusionPolicy {
            lib_rs_committed,
            phase_receipt_present,
        })
    }

    /// Test-only direct constructor: builds a policy value straight from the
    /// two booleans this gate depends on, without standing up a scratch git
    /// repository or a receipts directory — this module's own unit tests use
    /// it to exercise every entry of [`SelfInclusionPolicy::is_enabled`]'s
    /// truth table directly and cheaply. [`SelfInclusionPolicy::evaluate`]
    /// remains the only production path that ever constructs one.
    #[cfg(test)]
    fn from_parts(lib_rs_committed: bool, phase_receipt_present: bool) -> SelfInclusionPolicy {
        SelfInclusionPolicy {
            lib_rs_committed,
            phase_receipt_present,
        }
    }

    /// `true` iff BOTH conditions this policy evaluated hold — self-inclusion
    /// enabled; `false` (the fail-closed default) whenever either is
    /// missing.
    #[must_use]
    fn is_enabled(self) -> bool {
        self.lib_rs_committed && self.phase_receipt_present
    }
}

/// The maximum number of directory entries [`phase_receipt_exists`] will
/// examine inside [`SELF_RECEIPTS_DIR`] before refusing to keep scanning at
/// all (RM-3, SHO F5 MEDIUM partial closure): a cardinality-`DoS` ceiling
/// mirroring [`read_dir_names_capped`]'s own discipline everywhere else in
/// this module — an over-cap directory refuses the WHOLE scan (`false`,
/// self-inclusion stays disabled) rather than silently examining only a
/// truncated subset of it.
const SELF_RECEIPT_MAX_DIR_ENTRIES: usize = 512;

/// Aggregate committed bytes inspected while deciding self-inclusion. This
/// is a policy proof, not a general receipt corpus reader.
const MAX_SELF_RECEIPT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// The `schema` value every genuine `GATE-ULTRAMAP` phase receipt carries
/// (`gates/gate-ultramap.sh`'s own `mint_receipt` function — frozen,
/// read-only from this crate's side).
const SELF_RECEIPT_SCHEMA: &str = "fable.receipt.v1";

/// The `gate` value every genuine `GATE-ULTRAMAP` phase receipt carries.
const SELF_RECEIPT_GATE: &str = "GATE-ULTRAMAP";

/// The `verdict` value [`is_structurally_valid_gate_ultramap_receipt`]
/// requires (RM-3 narrowing, ratified interpretation): condition (b) used
/// to count ANY verdict token found in a receipt's FILENAME (including
/// `blocked`/`fail`) as "the gate has run at least once"; now that this
/// function actually reads and validates the receipt's own CONTENT, the
/// bar is the content's own `verdict` field reading `"pass"` — a
/// structurally valid but failing/blocked receipt no longer enables
/// self-inclusion, closing the same filename-trust gap for the verdict
/// field that the schema/gate checks close for the rest of the document.
const SELF_RECEIPT_VERDICT: &str = "pass";

fn is_self_receipt_path(path: &str) -> bool {
    let path = Path::new(path);
    if path.parent() != Some(Path::new(SELF_RECEIPTS_DIR)) {
        return false;
    }
    path.file_name().and_then(|name| name.to_str()).is_some_and(|name| {
        name.starts_with(SELF_RECEIPT_PREFIX) && name.ends_with(SELF_RECEIPT_SUFFIX)
    })
}

/// Condition (b) of [`SelfInclusionPolicy`]: `true` iff `receipts_dir`
/// contains at least one file that is BOTH named like a
/// `GATE-ULTRAMAP-*.json` phase receipt AND structurally valid
/// ([`is_structurally_valid_gate_ultramap_receipt`]) — RM-3/SHO F4 HIGH
/// remediation (this function used to accept filename existence alone; see
/// this module's own "2026-07-13 remediation: RM-3" doc section). This
/// directory lives outside every workspace member's own tree, so it is
/// deliberately never reached through the fd-relative
/// [`crate::repo::ReadCapability`] surface every `.rs` file in this module
/// goes through — it uses this module's own, separately fd-pinned
/// [`open_existing_dir_chain`]/[`read_file_no_follow`] calls instead.
/// **READ-ONLY**: this function never creates, opens for writing, or
/// deletes anything inside `receipts_dir`.
///
/// A directory that does not exist, or exists but cannot be listed
/// (permission denied, is a plain file rather than a directory, is itself a
/// symlink, exceeds [`SELF_RECEIPT_MAX_DIR_ENTRIES`], ...), is `false` — the
/// same fail-closed answer as "no receipt found yet" — never a panic and
/// never an error this function propagates: the caller only ever needs a
/// yes/no, and a phase gate simply not having run yet for this checkout is
/// an ordinary, expected state.
fn phase_receipt_exists(receipts_dir: &Path) -> bool {
    phase_receipt_exists_capped(receipts_dir, SELF_RECEIPT_MAX_DIR_ENTRIES)
}

/// The `max_entries`-parameterized core of [`phase_receipt_exists`] — kept
/// as an explicit parameter (mirroring this module's own
/// [`collect_rs_files_via_fd`]/`_capped` idiom, see this module's own H7 doc
/// section) so this module's test suite can prove the cardinality-`DoS`
/// refusal fires at a real, small-scale boundary without materializing
/// [`SELF_RECEIPT_MAX_DIR_ENTRIES`]-plus-one scratch files on disk.
/// [`phase_receipt_exists`]'s own production call site always passes the
/// real [`SELF_RECEIPT_MAX_DIR_ENTRIES`] constant.
fn phase_receipt_exists_capped(receipts_dir: &Path, max_entries: usize) -> bool {
    let Ok(dir_fd) = open_existing_dir_chain(receipts_dir) else {
        return false;
    };
    let Ok(names) = read_dir_names_capped(&dir_fd, receipts_dir, max_entries) else {
        return false;
    };
    for name in names {
        let name_str = name.to_string_lossy();
        if !(name_str.starts_with(SELF_RECEIPT_PREFIX) && name_str.ends_with(SELF_RECEIPT_SUFFIX)) {
            continue;
        }
        let display_path = receipts_dir.join(&name);
        let Ok(Some(bytes)) = read_file_no_follow(&dir_fd, &name, &display_path, DEFAULT_MAX_READ_BYTES) else {
            // A symlinked file (refused), an oversized file (refused), a
            // vanished file (benign race), or any other genuine read
            // failure -- every one of these folds into "not a receipt",
            // never a propagated error and never a panic (point 4 of this
            // module's own "2026-07-13 remediation: RM-3" doc section).
            continue;
        };
        if is_structurally_valid_gate_ultramap_receipt(&bytes) {
            // Stop at the FIRST structurally valid receipt found -- this
            // function only ever needs a yes/no.
            return true;
        }
    }
    false
}

/// A structurally, not merely nominally, valid `GATE-ULTRAMAP` phase
/// receipt (RM-3/SHO F4 HIGH remediation): `bytes` must decode as UTF-8,
/// parse as a JSON *object*, and carry `schema == `[`SELF_RECEIPT_SCHEMA`],
/// `gate == `[`SELF_RECEIPT_GATE`], `verdict == `[`SELF_RECEIPT_VERDICT`],
/// and a `hash_self` field that is present and shape-valid
/// ([`is_64_char_lowercase_hex`]) — the four fields a genuine
/// `gates/gate-ultramap.sh` (frozen; `mint_receipt`) mint always sets.
///
/// # Disclosed residual: `hash_self` shape-checked, not byte-recomputed
///
/// `gates/gate-ultramap.sh`'s `mint_receipt` seals `hash_self` as
/// `sha256(hex)` over the EXACT `jq -n '{...}'`-rendered unsealed JSON
/// text — an INSERTION-ordered, `jq`-pretty-printed byte sequence (the
/// object literal's own field order, 2-space indentation), never an
/// alphabetically-sorted one. This crate's `serde_json` dependency is not
/// built with the `preserve_order` feature (`Cargo.toml` is outside this
/// fiber's lease, and the brief this fiber implements forbids adding a new
/// dependency/feature to close this) — even were it, a parsed, re-sorted
/// `Value::Object` still would not reproduce `jq`'s own insertion-ordered,
/// specifically-whitespaced text byte-for-byte. Recomputing the hash
/// byte-exactly would therefore require either shelling out to `jq` again
/// (reintroducing exactly the child-process attack surface this crate's own
/// H1/H7 hardening removed elsewhere) or hand-rolling a parallel,
/// order-preserving JSON writer that guesses `jq`'s exact pretty-print
/// formatting — a fragile, unverifiable duplication of behavior this
/// fiber's own brief explicitly permits falling back from. This function
/// therefore verifies `hash_self` is PRESENT and SHAPE-VALID rather than
/// recomputed byte-for-byte; combined with the fd-relative,
/// symlink-refusing, bounded read [`phase_receipt_exists_capped`] performs
/// and the schema/gate/verdict field checks above, a forged receipt must
/// now be a well-formed JSON object naming the exact schema/gate/verdict a
/// real mint uses AND carrying a hash-shaped `hash_self` — no longer "any
/// file with the right NAME" (the SEAL for this fiber discloses the same
/// residual).
fn is_structurally_valid_gate_ultramap_receipt(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    let schema_ok = object.get("schema").and_then(Value::as_str) == Some(SELF_RECEIPT_SCHEMA);
    let gate_ok = object.get("gate").and_then(Value::as_str) == Some(SELF_RECEIPT_GATE);
    let verdict_ok = object.get("verdict").and_then(Value::as_str) == Some(SELF_RECEIPT_VERDICT);
    let hash_self_ok = object.get("hash_self").and_then(Value::as_str).is_some_and(is_64_char_lowercase_hex);
    schema_ok && gate_ok && verdict_ok && hash_self_ok
}

/// `true` iff `s` is exactly 64 ASCII hex digits, all lowercase — the shape
/// every SHA-256 hex digest this crate compares takes, and the shape
/// [`is_structurally_valid_gate_ultramap_receipt`] requires of a receipt's
/// `hash_self` field (see that function's own doc for the disclosed
/// byte-recomputation residual this shape check stands in for).
fn is_64_char_lowercase_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// `true` iff `rel_path` (a forward-slash, repository-relative path string —
/// the form every path [`extract_files_structural`] filters already carries)
/// names a file under this crate's own `crates/ll-ultramap` source tree: the
/// surface [`SelfInclusionPolicy`] gates.
///
/// [`SELF_CRATE_PATH_PREFIX`] deliberately carries a trailing `/`: a bare
/// `starts_with("crates/ll-ultramap")` (no separator) would also match an
/// unrelated sibling crate merely named with that same prefix (for example a
/// hypothetical `crates/ll-ultramap-plugin`), silently widening the gate
/// beyond this crate's own tree — the trailing separator makes the match
/// exact-directory-or-below, never prefix-of-a-longer-name. The bare
/// directory string itself (no trailing separator at all) is also treated
/// as a self path via the explicit equality check below — this extractor
/// never actually emits an anchor whose `rel_path` is literally that bare
/// directory name, but treating it as self-inclusion-gated anyway is a
/// harmless, defensive inclusion rather than a gap a future caller could
/// exploit.
fn is_self_crate_path(rel_path: &str) -> bool {
    rel_path == "crates/ll-ultramap" || rel_path.starts_with(SELF_CRATE_PATH_PREFIX)
}

/// `syn` 2 structural (EXACT) extractor for the Code surface
/// (`DESIGN_ULTRAMAP_P0.md` §9): one anchor per `fn`/`struct`/`enum`/
/// `trait`/`impl`/`mod` item across every workspace member's Rust source,
/// the R8 impl-type discriminant, and `Implements`-only structural edges —
/// never a call-graph or `use` edge (R6).
///
/// Carries no state of its own: [`CodeExtractor::extract`] takes `&`
/// [`crate::repo::RepoAt`] directly (see `crate::extract`'s own "as-built
/// amendment" doc), so `workspace_root` is derived fresh from `repo.root()`
/// on every call rather than stored at construction time — the crate's
/// derive-never-store discipline applies to this extractor's own internals
/// too, not only to the [`crate::anchor::Anchor`]s it produces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodeExtractor;

impl CodeExtractor {
    /// Builds a new code extractor. The workspace root it walks is
    /// supplied per-call, via [`CodeExtractor::extract`]'s own `repo`
    /// parameter — never stored here.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Derives the Code surface exclusively from blobs in `repo`'s pinned
    /// commit. Unlike [`SurfaceExtractor::extract`]'s live working-tree view,
    /// this path never reads a source path from the filesystem: the workspace
    /// manifest, tracked path inventory, and every `.rs` byte all come from
    /// `git ls-tree`/`cat-file` object-store reads pinned to [`RepoAt::head`].
    /// It is the gate-grade audit seam, closing the tracked-edit and
    /// check-then-use classes by construction rather than by a cleanliness
    /// check that a concurrent writer could race.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Git`] for a failed/malformed object-store
    /// inventory or blob read (including [`SelfInclusionPolicy::evaluate`]'s
    /// own committed-blob lookup); [`UltramapError::Parse`] for a malformed
    /// committed manifest/source or any existing parser/resource-budget
    /// refusal; and [`UltramapError::Io`] if the read capability/token cannot
    /// be opened. A missing committed `Cargo.toml` is an honest hard error.
    pub fn extract_committed(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        let self_inclusion = SelfInclusionPolicy::evaluate_committed(repo)?;
        let manifest_bytes = repo.read_blob_at_head("Cargo.toml")?.ok_or_else(|| UltramapError::Io {
            path: "Cargo.toml".to_string(),
            reason: "the pinned commit has no workspace Cargo.toml".to_string(),
        })?;
        let manifest_text = std::str::from_utf8(&manifest_bytes).map_err(|err| UltramapError::Parse {
            surface: "workspace-manifest".to_string(),
            path: "Cargo.toml".to_string(),
            reason: format!("manifest is not valid UTF-8: {err}"),
        })?;
        let member_specs = parse_workspace_member_specs(manifest_text, Path::new("Cargo.toml"))?;
        let member_paths: Vec<PathBuf> = member_specs.into_iter().map(PathBuf::from).collect();

        let files = read_committed_member_rs_blobs(repo, &member_paths, MAX_MEMBER_MATCH_OPS)?
            .into_iter()
            .map(|(path, bytes)| (PathBuf::from(path), bytes))
            .collect();
        extract_files_structural(files, &cap, self_inclusion)
    }
}

impl crate::extract::private::Sealed for CodeExtractor {}

impl SurfaceExtractor for CodeExtractor {
    /// Always [`Surface::Versioned`]`(`[`VersionedSurface::Code`]`)`.
    fn surface(&self) -> Surface {
        Surface::Versioned(VersionedSurface::Code)
    }

    /// Discovers every workspace member by directly parsing the workspace
    /// root `Cargo.toml` (each reported root validated beneath the pinned,
    /// canonicalized `workspace_root` — L1#3b/H1; no subprocess is ever
    /// spawned to do this), walks each member's directory tree for `.rs`
    /// files (fd-threaded, symlink-refusing, per-file- and
    /// aggregate-size-bounded — L1#3/L4#5/H5a), parses each with `syn` 2 on
    /// a dedicated, bounded-stack thread (after a pre-parse, lexically-aware
    /// stack-safety scan — H5a/H6), and derives one
    /// [`Anchor`] per `fn`/`struct`/`enum`/`trait`/`impl`/`mod` item plus
    /// any `Implements` edges an `impl Trait for Type` block resolves to a
    /// `trait` item found elsewhere in the same workspace.
    ///
    /// # Errors
    ///
    /// Returns [`UltramapError::Io`] if `workspace_root` cannot be
    /// canonicalized, the workspace root `Cargo.toml` cannot be read, or a
    /// discovered member root escapes the pinned `workspace_root`
    /// (L1#3b/H1); [`UltramapError::Parse`] (`surface =
    /// "workspace-manifest"`) if the workspace root `Cargo.toml` is not
    /// valid TOML, declares neither a `[workspace]` nor a `[package]`
    /// table, or lists a glob-pattern member this execution-free parser
    /// does not expand (H1); [`UltramapError::UnsafeTarget`] if a source
    /// file or directory component is a symlink; [`UltramapError::Io`] if a
    /// discovered `.rs` file's dedicated bounded-stack parse thread could
    /// not be spawned (H6); and [`UltramapError::Parse`] (`surface =
    /// "code"`) if a discovered `.rs` file is not valid UTF-8, exceeds
    /// [`MAX_CODE_FILE_BYTES`] or the aggregate [`MAX_TOTAL_CODE_BYTES`]
    /// budget across the whole file set (H5a), exceeds
    /// [`MAX_RAW_NESTING_DEPTH`] raw bracket nesting or cannot be
    /// confidently lexically classified before `syn::parse_file` is ever
    /// invoked (H5a/H6), that bounded-stack parse thread panics (H6), fails
    /// to parse as Rust, or exceeds [`MAX_MOD_NESTING_DEPTH`] levels of
    /// inline `mod` nesting — never skipped silently.
    fn extract(&self, repo: &RepoAt) -> Result<Extraction, UltramapError> {
        let cap = repo.open_read_capability()?;
        let self_inclusion = SelfInclusionPolicy::evaluate(repo)?;
        let workspace_root = repo.root();
        let canonical_workspace_root = std::fs::canonicalize(workspace_root).map_err(|err| UltramapError::Io {
            path: workspace_root.display().to_string(),
            reason: err.to_string(),
        })?;
        let member_roots = discover_member_roots(&canonical_workspace_root)?;

        // P1-A worktree seam conversion: every member root's `.rs` file set
        // is now discovered through `WorkTreeSource::enumerate_pruned`
        // rather than this module's own former fd-threaded walk (see this
        // module's own "P1-A worktree seam conversion" doc amendment). Each
        // member root is rendered repo-relative BEFORE the seam call (the
        // seam's own `enumerate`/`enumerate_pruned` contract takes a
        // repository-root-relative directory, never an absolute path) —
        // `enumerate_pruned` already returns repo-relative strings, so
        // there is no repo-relative remap left to apply to the FILES this
        // loop accumulates (contrast the pre-seam walk, which discovered
        // absolute paths and remapped them to repo-relative form only
        // after the fact).
        let source = WorkTreeSource::new(&cap);
        let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        let mut total_bytes: u64 = 0;
        for member_root in &member_roots {
            let member_rel = repo_relative(&canonical_workspace_root, member_root);
            collect_member_rs_files_capped(&source, &member_rel, &mut files, &mut total_bytes, MAX_TOTAL_CODE_FILES)?;
        }
        files.sort_by(|left, right| left.0.cmp(&right.0));

        extract_files_structural(files, &cap, self_inclusion)
    }
}

/// `true` iff `rel_path` names a Rust source file (a case-insensitive `.rs`
/// extension) — the post-hoc admissibility filter
/// [`collect_member_rs_files_capped`] applies to every path
/// [`SnapshotSource::enumerate_pruned`] returns, mirroring the pre-seam
/// fd-walk's own `.rs`-suffix test (`extension().eq_ignore_ascii_case
/// ("rs")`). [`SnapshotSource::enumerate_pruned`] itself has no concept of
/// file extensions — it prunes whole DIRECTORY subtrees by name, never
/// individual leaf files by suffix — so this filter runs entirely in-memory,
/// after the seam call, over the (already directory-pruned) path list.
fn is_admissible_rs_path(rel_path: &str) -> bool {
    Path::new(rel_path).extension().is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
}

/// Enumerates `member_rel`'s pruned `.rs` file set through the
/// [`SnapshotSource`] seam (`source.enumerate_pruned(member_rel,
/// &should_skip_dir_name)` — restoring the pre-seam "prune `target`/
/// `node_modules`/dotdirs BEFORE ever descending into them" discipline, see
/// this module's own "P1-A worktree seam conversion" doc amendment) and
/// reads each admitted file's bytes, enforcing the SAME three budgets the
/// pre-seam fd-walk enforced: [`MAX_TOTAL_CODE_FILES`] (the running
/// file-COUNT across every call this extraction makes — H7), [`MAX_CODE_FILE_BYTES`]
/// (any ONE file's own size — L4#5), and [`MAX_TOTAL_CODE_BYTES`] (the
/// running aggregate byte SUM across every call — H5a). `out`/`total_bytes`
/// are threaded by mutable reference so [`CodeExtractor::extract`]'s own
/// caller loop accumulates ONE running budget across every member root it
/// visits, exactly mirroring the pre-seam fd-walk's own cross-member
/// accumulation.
///
/// `max_files` is threaded as an explicit parameter (rather than hard-coding
/// [`MAX_TOTAL_CODE_FILES`] directly) purely so this crate's own test suite
/// can inject a far smaller value to prove the H7 refusal fires at a real,
/// small-scale boundary without materializing the real ceiling's worth of
/// scratch files on disk — mirroring the pre-seam fd-walk's own documented
/// rationale for the same parameterization. [`CodeExtractor::extract`]'s
/// own production call site always passes the real
/// [`MAX_TOTAL_CODE_FILES`] constant.
///
/// # Errors
///
/// Returns whatever [`SnapshotSource::enumerate_pruned`]/[`SnapshotSource::
/// read`] return for a genuine read failure (an unsafe path, a symlink
/// outside a pruned directory, or an underlying I/O failure —
/// [`UltramapError::UnsafeTarget`]/[`UltramapError::Io`]); returns
/// [`UltramapError::Parse`] (`surface = "code"`) the instant admitting the
/// NEXT file would cross `max_files` (H7), a file's own size exceeds
/// [`MAX_CODE_FILE_BYTES`] (L4#5), or admitting a file would cross
/// [`MAX_TOTAL_CODE_BYTES`] in aggregate (H5a) — never a silently truncated
/// file set (a smaller graph has fewer dangling edges, a false "clean"
/// result).
fn collect_member_rs_files_capped(source: &dyn SnapshotSource, member_rel: &str, out: &mut Vec<(PathBuf, Vec<u8>)>, total_bytes: &mut u64, max_files: usize) -> Result<(), UltramapError> {
    let mut listed = source.enumerate_pruned(member_rel, &should_skip_dir_name)?;
    listed.retain(|rel_path| is_admissible_rs_path(rel_path));

    for rel_path in listed {
        // H7: the aggregate file-COUNT budget is enforced BEFORE this
        // file's bytes are ever read (never merely before they are
        // admitted into `out`) -- a flood of tiny/empty files is refused
        // before the read, the parse, or the dedicated parse-thread spawn
        // (H6) it would otherwise trigger one level up. See this module's
        // own "H7 amendment" doc.
        if out.len() >= max_files {
            return Err(UltramapError::Parse {
                surface: "code".to_string(),
                path: rel_path,
                reason: format!(
                    "discovered .rs file count would reach {}, exceeding the maximum supported file-count budget of {max_files} files (H7 aggregate file-count budget)",
                    out.len().saturating_add(1)
                ),
            });
        }
        let Some(bytes) = source.read(&rel_path)? else {
            continue; // vanished between listing and reading: a benign race, not an error
        };
        // L4#5: a single file's own size budget. `SnapshotSource::read` is
        // itself bounded to the generic `DEFAULT_MAX_READ_BYTES` ceiling
        // (16 MiB), looser than `MAX_CODE_FILE_BYTES` (1 MiB) -- so this
        // check, applied to the bytes actually read rather than at the
        // read syscall boundary itself, is the enforcement point for this
        // seam-routed path (a disclosed fail-closed-timing delta from the
        // pre-seam fd-walk, which refused mid-read; see this module's own
        // "P1-A worktree seam conversion" doc amendment).
        let file_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if file_len > MAX_CODE_FILE_BYTES {
            return Err(UltramapError::Parse {
                surface: "code".to_string(),
                path: rel_path,
                reason: format!("source file exceeds the maximum supported size of {MAX_CODE_FILE_BYTES} bytes (L4#5 source-byte budget)"),
            });
        }
        // H5a: the aggregate byte budget is enforced HERE, before `bytes`
        // is ever admitted into `out` -- a refusal at this point never
        // leaves a partially-large file set silently truncated (see this
        // module's own "H5a amendment" doc).
        let new_total = total_bytes.saturating_add(file_len);
        if new_total > MAX_TOTAL_CODE_BYTES {
            return Err(UltramapError::Parse {
                surface: "code".to_string(),
                path: rel_path,
                reason: format!(
                    "cumulative .rs source bytes across the discovered file set would reach {new_total}, exceeding the maximum supported aggregate budget of {MAX_TOTAL_CODE_BYTES} bytes (H5a aggregate byte budget)"
                ),
            });
        }
        *total_bytes = new_total;
        out.push((PathBuf::from(rel_path), bytes));
    }
    Ok(())
}

/// Shared in-memory half of live and committed extraction. Every path is
/// already repository-relative and every byte buffer has already passed the
/// caller's file-count/size/aggregate budgets; no filesystem or git access
/// occurs here (`self_inclusion`'s two booleans were already derived by the
/// caller via [`SelfInclusionPolicy::evaluate`] before this function runs).
///
/// # Self-inclusion filtering (RULING r12/FC-5, D-SELF)
///
/// Every `(rel_path, bytes)` pair whose `rel_path` names a file under this
/// crate's own `crates/ll-ultramap` source tree ([`is_self_crate_path`]) is
/// skipped entirely — no anchor, no trait-def entry, no `impl`-trait
/// reference candidate — whenever `self_inclusion.is_enabled()` is `false`.
/// This is an honest, disclosed exclusion (see this module's own "R-P0-2
/// r12/FC-5 amendment" doc), never a silent one: every OTHER discovered
/// file (every non-self workspace member) is extracted exactly as before,
/// so this filter can only ever shrink this crate's OWN footprint in the
/// resulting graph, never any other coordinate's.
fn extract_files_structural(
    files: Vec<(PathBuf, Vec<u8>)>,
    cap: &crate::repo::ReadCapability,
    self_inclusion: SelfInclusionPolicy,
) -> Result<Extraction, UltramapError> {
    let token = cap.derivation_token();
    let mut anchors: Vec<Anchor> = Vec::new();
    let mut trait_defs: BTreeMap<String, Vec<AnchorId>> = BTreeMap::new();
    let mut impl_refs: Vec<(AnchorId, String)> = Vec::new();

    for (rel_path, bytes) in files {
        let rel_path = rel_path.to_string_lossy().replace('\\', "/");
        if !self_inclusion.is_enabled() && is_self_crate_path(&rel_path) {
            // RULING r12/FC-5 (D-SELF): self-inclusion mechanically
            // disabled -- this crate's own source is excluded from the
            // Extraction honestly, here, rather than merely trusted to
            // resolve to a non-Fresh stamp downstream.
            continue;
        }
        let text = std::str::from_utf8(&bytes).map_err(|err| UltramapError::Parse {
            surface: "code".to_string(),
            path: rel_path.clone(),
            reason: format!("file is not valid utf-8: {err}"),
        })?;
        let structural = extract_file_structural(&rel_path, text, cap.head(), &token)?;
        anchors.extend(structural.anchors);
        for (bare_trait_name, ids) in structural.trait_defs {
            trait_defs.entry(bare_trait_name).or_default().extend(ids);
        }
        impl_refs.extend(structural.impl_trait_refs);
    }

    let mut edges: Vec<Edge> = Vec::new();
    for (impl_id, trait_name) in impl_refs {
        if let Some(candidates) = trait_defs.get(&trait_name) {
            if let [only] = candidates.as_slice() {
                edges.push(Edge::new(impl_id, *only, Relation::Implements, Provenance::CodeStructural)?);
            }
        }
    }

    let mut extraction = Extraction::new(anchors, edges, Vec::new(), cap.head().clone());
    extraction.canonicalize();
    Ok(extraction)
}

// ============================================================================
// Per-file structural extraction (pure, in-memory — no filesystem/git/
// process-execution access below this point).
// ============================================================================

/// One file's structural extraction: every anchor it defines, the bare
/// (unqualified) name of every `trait` item it declares mapped to that
/// trait's anchor id (for cross-file `Implements` resolution), and every
/// `impl <Trait> for ...` block's anchor id paired with the bare trait name
/// its header names (a pending edge candidate [`CodeExtractor::extract`]'s
/// full pipeline resolves once every file has been visited).
#[derive(Debug, Default)]
struct FileStructural {
    anchors: Vec<Anchor>,
    trait_defs: BTreeMap<String, Vec<AnchorId>>,
    impl_trait_refs: Vec<(AnchorId, String)>,
}

/// The read-only-plus-accumulator state [`visit_items`]/[`visit_impl`]
/// thread through their own recursive descent, bundled into one struct so
/// neither recursive function's own parameter count trips clippy's
/// `too_many_arguments` threshold: `rel_path`/`as_of`/`token` are per-file
/// constants, `impl_ordinal`/`out` are mutable accumulators, and both would
/// otherwise be five separate parameters stacked on top of `items`/
/// `mod_path`/`inherited_cfg`/`depth`.
struct WalkCtx<'a> {
    /// The repo-relative path every anchor this file derives is stamped
    /// with (`source_path` and `derivation_path` both — see
    /// [`make_anchor`]'s own doc comment for why they agree here).
    rel_path: &'a str,
    /// The commit every anchor this file derives is stamped `as_of`.
    as_of: &'a CommitId,
    /// Proof this traversal is running behind a real, fd-pinned
    /// [`crate::repo::ReadCapability`] — threaded to every [`make_anchor`]
    /// call.
    token: &'a DerivationToken,
    /// This file's own `content_digest`: [`crate::anchor::content_digest_of_region`]
    /// over the file's raw bytes (see [`extract_file_structural`]'s own doc
    /// for why every anchor this file produces shares this ONE value,
    /// rather than an item-specific one).
    file_digest: [u8; 32],
    /// A strictly-increasing per-file ordinal disambiguating multiple
    /// `impl` blocks for the same `(self_ty, trait_)` pair (a legal "split"
    /// impl) — see [`visit_impl`]'s own doc comment.
    impl_ordinal: &'a mut u64,
    /// The accumulator every anchor/trait-def/impl-ref this file derives
    /// is pushed into.
    out: &'a mut FileStructural,
}

/// Parses `source` (the already-read text of the file at `rel_path`) into
/// its structural anchors. Pure and in-memory — no filesystem or git access
/// at all. This is the core R5/R6/R8 logic [`CodeExtractor::extract`]'s
/// full pipeline calls once per discovered `.rs` file.
///
/// # `content_digest`: one whole-file digest, not one per item
///
/// Every anchor this file produces shares ONE `content_digest`:
/// [`crate::anchor::content_digest_of_region`] over `source`'s raw bytes,
/// with `derivation_span = None` (the crate-wide "whole file" convention —
/// see [`make_anchor`]'s own doc). This crate's `Cargo.toml` boundary does
/// not carry `proc-macro2`'s `span-locations` feature (see
/// [`trait_discriminant`]'s own doc for why), so this extractor has no
/// re-derivable per-item byte span to name as [`crate::anchor::Anchor::derivation_span`] —
/// and a digest [`crate::resolve::stamp_freshness`] cannot re-derive from a
/// real byte region is not a drift detector at all (the SHO keystone
/// remediation this crate-wide rule closes; see
/// [`crate::anchor::content_digest_of_region`]'s own doc). The accepted
/// consequence: two anchors from the same file (e.g. two `#[cfg(...)]`-
/// gated same-named `fn`s) now share one `content_digest` even though their
/// [`crate::anchor::AnchorId`]s remain distinct (identity is a pure
/// function of [`crate::anchor::Locator`], never of `content_digest`) — any
/// edit anywhere in the file marks every anchor in it stale together,
/// which is the conservative, safe direction (over-reporting, never
/// under-reporting).
///
/// # Errors
///
/// Returns [`UltramapError::Parse`] (`surface = "code"`) if `source`
/// exceeds [`MAX_RAW_NESTING_DEPTH`] raw `{`/`(`/`[` nesting depth, or if
/// the H6 lexically-aware pre-scan cannot confidently classify a
/// string/char-literal/comment token to its true end (both checked BEFORE
/// `syn::parse_file` is ever invoked, so neither refusal even reaches the
/// parser); [`UltramapError::Io`] if the dedicated bounded-stack worker
/// thread itself could not be spawned; [`UltramapError::Parse`] (`surface =
/// "code"`) again if that worker thread panics before completing, if
/// `source` fails to parse as a Rust file, or if it exceeds
/// [`MAX_MOD_NESTING_DEPTH`] levels of inline `mod` nesting (L4#5) — never
/// skipped silently.
// `token` is a zero-sized capability-proof marker (see
// `crate::repo::DerivationToken`'s own doc) conventionally passed by
// reference throughout this crate's extractor call chains — a deliberate,
// crate-wide idiom, not a performance-sensitive path.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn extract_file_structural(rel_path: &str, source: &str, as_of: &CommitId, token: &DerivationToken) -> Result<FileStructural, UltramapError> {
    // H5a/H6: the cheap, lexically-aware pre-scan runs FIRST, before
    // `syn::parse_file` ever sees `source` — see this module's own "H5a"
    // and "H6" amendment docs for why the AST-level `MAX_MOD_NESTING_DEPTH`
    // check inside `visit_items` is not, by itself, a real bound on `syn`'s
    // own recursive-descent parse.
    let raw_depth = prescan_bracket_depth(source).ok_or_else(|| UltramapError::Parse {
        surface: "code".to_string(),
        path: rel_path.to_string(),
        reason: "the H6 lexically-aware stack-safety pre-scan could not confidently classify a string/char-literal/comment token in this file (malformed or truncated) before syn::parse_file would ever run -- refused rather than risk an inaccurate depth bound".to_string(),
    })?;
    if raw_depth > MAX_RAW_NESTING_DEPTH {
        return Err(UltramapError::Parse {
            surface: "code".to_string(),
            path: rel_path.to_string(),
            reason: format!(
                "raw delimiter nesting depth {raw_depth} exceeds the maximum supported pre-parse depth of {MAX_RAW_NESTING_DEPTH} (H5a/H6 stack-safety pre-scan, refused before syn::parse_file ever runs)"
            ),
        });
    }
    parse_and_visit_on_bounded_stack(rel_path, source, as_of, token)
}

/// Runs `syn::parse_file(source)` AND the subsequent [`visit_items`]
/// structural walk TOGETHER on [`run_on_bounded_stack`]'s dedicated,
/// stack-bounded worker thread (H6 — see this module's own "H6 amendment"
/// doc), returning the fully-derived [`FileStructural`]. Both steps must run
/// on the SAME worker thread rather than merely the parse: `syn::File`/
/// `syn::Error` are not [`Send`] under this crate's own `syn` feature
/// configuration (`full`/`visit`/`extra-traits`/`parsing`, plus `syn`'s
/// OWN default `proc-macro` feature, which is never disabled here — that
/// pulls in `proc-macro2`'s compiler-bridge backend, whose `Span`/
/// `TokenStream` types are tied to compiler-internal, non-thread-safe
/// state), so the parsed AST can never itself cross back to the calling
/// thread; only this module's own plain, owned [`FileStructural`] (and
/// [`UltramapError`], on any failure) ever does.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if the dedicated worker thread could not be
/// spawned; [`UltramapError::Parse`] (`surface = "code"`) if that thread
/// panics before completing, if `source` fails to parse as Rust, or if the
/// structural walk exceeds [`MAX_MOD_NESTING_DEPTH`] levels of inline `mod`
/// nesting (L4#5).
// See `extract_file_structural`'s own matching `#[allow]` comment.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn parse_and_visit_on_bounded_stack(rel_path: &str, source: &str, as_of: &CommitId, token: &DerivationToken) -> Result<FileStructural, UltramapError> {
    run_on_bounded_stack(rel_path, PARSE_THREAD_STACK_BYTES, move || -> Result<FileStructural, UltramapError> {
        let file = syn::parse_file(source).map_err(|err| UltramapError::Parse {
            surface: "code".to_string(),
            path: rel_path.to_string(),
            reason: err.to_string(),
        })?;
        let file_digest = content_digest_of_region(source.as_bytes(), None);
        let mut out = FileStructural::default();
        let mut impl_ordinal: u64 = 0;
        let mut mod_path: Vec<String> = Vec::new();
        let mut ctx = WalkCtx {
            rel_path,
            as_of,
            token,
            file_digest,
            impl_ordinal: &mut impl_ordinal,
            out: &mut out,
        };
        visit_items(&file.items, &mut mod_path, None, 0, &mut ctx)?;
        Ok(out)
    })?
}

/// Runs `f` to completion on a dedicated [`std::thread::Scope`]-scoped
/// worker thread whose stack is bounded to `stack_size_bytes`, converting an
/// ORDINARY panic inside `f` into a typed [`UltramapError::Parse`] refusal
/// (caught at the [`std::thread::ScopedJoinHandle::join`] boundary) instead
/// of letting it unwind out of this function uncaught — the mechanism
/// [`parse_and_visit_on_bounded_stack`] (H6) relies on. `f` may freely
/// borrow from the CALLING scope (a scoped thread, unlike a `'static`
/// [`std::thread::spawn`], is guaranteed joined — here, explicitly, inside
/// this very function — before any such borrow could go stale).
///
/// This function's own honest limits are documented on this module's own
/// "H6 amendment" doc: a GENUINE stack-overflow guard-page fault aborts the
/// whole process regardless of `stack_size_bytes` or which thread hits it —
/// that is not something any safe-Rust mechanism (this one included) can
/// convert into a `Result`. What this function DOES reliably convert into a
/// typed `Result` is any ordinary, non-overflow panic, and it always
/// isolates the worker's own stack growth away from the calling thread's.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if the worker thread itself could not be
/// spawned (an OS resource failure); [`UltramapError::Parse`] (`surface =
/// "code"`) if the worker thread panicked before `f` completed.
fn run_on_bounded_stack<F, T>(rel_path: &str, stack_size_bytes: usize, f: F) -> Result<T, UltramapError>
where
    F: FnOnce() -> T + Send,
    T: Send,
{
    std::thread::scope(|scope| {
        let spawned = std::thread::Builder::new()
            .name("ll-ultramap-bounded-stack".to_string())
            .stack_size(stack_size_bytes)
            .spawn_scoped(scope, f);
        let handle = spawned.map_err(|err| UltramapError::Io {
            path: rel_path.to_string(),
            reason: format!("failed to spawn a bounded-stack worker thread ({stack_size_bytes} bytes, H6): {err}"),
        })?;
        handle.join().map_err(|_panic_payload| UltramapError::Parse {
            surface: "code".to_string(),
            path: rel_path.to_string(),
            reason: format!(
                "a bounded-stack worker thread ({stack_size_bytes} bytes, H6 defense-in-depth) panicked before completing -- refused rather than propagate the panic"
            ),
        })
    })
}

/// Decodes the single Unicode scalar value starting at byte offset `idx` in
/// `source`, returning it paired with its UTF-8-encoded length, or `None` at
/// end of input. `source` is a `&str` (already guaranteed valid UTF-8 by the
/// type system), so this never fails to decode as long as `idx` is itself a
/// valid char boundary — every caller in this module only ever advances
/// `idx` by a previously-returned length, so that invariant holds throughout
/// [`prescan_bracket_depth`]'s own scan and every helper it calls.
fn char_at(source: &str, idx: usize) -> Option<(char, usize)> {
    source.get(idx..)?.chars().next().map(|c| (c, c.len_utf8()))
}

/// Skips a `//`-introduced line comment (this covers `///`/`//!` doc
/// comments too — a third or fourth `/` is just ordinary comment content to
/// this scan): `slash_idx` names the position of the comment's own first
/// `/` (the caller has already confirmed the very next byte is also `/`).
/// Returns the byte offset of the first character AFTER the terminating
/// `\n`, or `source.len()` if the comment runs to end of file — a line
/// comment can never hide an unterminated-token ambiguity: nothing after it
/// on the SAME line could ever be a delimiter this scan needs to count, and
/// if the file simply ends inside the comment there is structurally nothing
/// left to misclassify, so this helper (unlike every other `skip_*` helper
/// in this module) never fails closed.
fn skip_line_comment(source: &str, slash_idx: usize) -> usize {
    let mut idx = slash_idx + 2; // the two ASCII '/' bytes that opened it
    loop {
        match char_at(source, idx) {
            None => return idx,
            Some((c, clen)) => {
                idx += clen;
                if c == '\n' {
                    return idx;
                }
            }
        }
    }
}

/// Skips a `/*`-introduced block comment, correctly honoring Rust's own
/// NESTING rule (an inner `/* .. */` inside an outer one does not close the
/// outer one early): `slash_idx` names the position of the comment's own
/// opening `/` (the caller has already confirmed the very next byte is
/// `*`). Purely ITERATIVE (a `depth` counter, never recursion), so however
/// deeply a `.rs` file nests block comments, this function's own stack usage
/// never grows — comment nesting is not itself a vector into the
/// stack-exhaustion class [`MAX_RAW_NESTING_DEPTH`] exists to bound.
///
/// # Errors
///
/// Returns `None` (this scan's fail-closed outcome) if end of input is
/// reached before every opened `/*` has a matching `*/` — an unterminated
/// block comment, which this scan can never safely resolve by guessing
/// where it "should" have ended.
fn skip_block_comment(source: &str, slash_idx: usize) -> Option<usize> {
    let mut idx = slash_idx + 2; // the "/*" that opened the outermost level
    let mut depth: usize = 1;
    loop {
        let (c, clen) = char_at(source, idx)?;
        let next = char_at(source, idx + clen);
        match (c, next) {
            ('/', Some(('*', next_len))) => {
                depth += 1;
                idx += clen + next_len;
            }
            ('*', Some(('/', next_len))) => {
                depth -= 1;
                idx += clen + next_len;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => idx += clen,
        }
    }
}

/// Skips a plain (non-raw) double-quoted string OR C-string literal —
/// `quote_idx` names the position of the OPENING `"` (a byte string
/// `b"..."` and a C-string `c"..."` both use exactly this same
/// escape/termination grammar; only a RAW variant, detected separately by
/// [`try_raw_string_open`] before this function is ever reached, differs). A
/// `\` inside the literal always protects the SINGLE character immediately
/// following it from ending the string — sufficient to correctly locate the
/// real terminating `"` for every one of Rust's escape forms
/// (`\'`,`\"`,`\\`,`\n`,`\r`,`\t`,`\0`,`\xHH`,`\u{..}`, and the string-only
/// line-continuation escape) without this scan needing to validate each
/// escape's own internal grammar: none of those forms can themselves
/// contain an un-escaped `"`, so "protect exactly the next character" can
/// never mis-skip past the genuine close.
///
/// # Errors
///
/// Returns `None` (this scan's fail-closed outcome) if end of input is
/// reached before an un-escaped terminating `"` is found.
fn skip_normal_string(source: &str, quote_idx: usize) -> Option<usize> {
    let mut idx = quote_idx + 1; // the opening '"' is 1 byte
    loop {
        let (c, clen) = char_at(source, idx)?;
        match c {
            '"' => return Some(idx + clen),
            '\\' => {
                idx += clen;
                let (_, next_len) = char_at(source, idx)?;
                idx += next_len;
            }
            _ => idx += clen,
        }
    }
}

/// Parses exactly one char-literal escape SEQUENCE (the portion after the
/// `\`) starting at `idx`, returning the byte offset immediately past it —
/// `\'`/`\"`/`\\`/`\n`/`\r`/`\t`/`\0` (one character), `\xHH` (exactly two
/// hex digits), or `\u{` + 1-6 hex digits + `}` (`rustc`'s own accepted
/// forms). Never used for a STRING literal's own escapes (see
/// [`skip_normal_string`]'s own doc for why that case does not need this
/// level of precision); a char literal DOES need it, since
/// [`skip_char_or_lifetime`] must know the escape's EXACT end to check for
/// an immediately-following closing `'`.
///
/// # Errors
///
/// Returns `None` if `idx` does not begin one of the forms above — an
/// unknown escape letter, a malformed or short hex run, or truncated input.
fn parse_char_escape(source: &str, idx: usize) -> Option<usize> {
    let (kind, klen) = char_at(source, idx)?;
    match kind {
        '\'' | '"' | '\\' | 'n' | 'r' | 't' | '0' => Some(idx + klen),
        'x' => {
            let mut pos = idx + klen;
            for _ in 0..2 {
                let (hex, hex_len) = char_at(source, pos)?;
                if !hex.is_ascii_hexdigit() {
                    return None;
                }
                pos += hex_len;
            }
            Some(pos)
        }
        'u' => {
            let mut pos = idx + klen;
            let (open_brace, brace_len) = char_at(source, pos)?;
            if open_brace != '{' {
                return None;
            }
            pos += brace_len;
            let mut hex_digits: u8 = 0;
            loop {
                let (c, clen) = char_at(source, pos)?;
                if c == '}' {
                    pos += clen;
                    break;
                }
                if !c.is_ascii_hexdigit() || hex_digits == 6 {
                    return None;
                }
                hex_digits += 1;
                pos += clen;
            }
            if hex_digits == 0 {
                None
            } else {
                Some(pos)
            }
        }
        _ => None,
    }
}

/// Disambiguates and skips whichever of a char literal (`'x'`, `'{'`,
/// `'\n'`, `'\u{1F600}'`, ...) or a LIFETIME (`'a`, `'static`, `'_`, ...) the
/// `'` at `quote_idx` begins — the exact lookahead rule `rustc`'s own lexer
/// uses: an escape sequence or a single character IMMEDIATELY followed by a
/// closing `'` is a char literal (consumed whole, through the closing
/// quote, so nothing inside it — including a literal `{`/`(`/`[` character
/// like `'{'` — is ever counted as a real delimiter); anything else that
/// starts with an identifier-start character (`is_alphabetic()` or `_`) is a
/// lifetime, and only the opening `'` itself is consumed — the identifier
/// text that follows contains no delimiter characters at all, so leaving it
/// for the caller's own per-character loop to walk over one byte at a time
/// is always safe.
///
/// # Errors
///
/// Returns `None` (this scan's fail-closed outcome) for anything this
/// lookahead cannot confidently place in either bucket: end of input
/// immediately after the `'`, an empty `''`, a malformed/unterminated escape
/// (delegated to [`parse_char_escape`]), or a character that is neither
/// followed by a closing `'` nor itself a valid lifetime start.
fn skip_char_or_lifetime(source: &str, quote_idx: usize) -> Option<usize> {
    let after_quote = quote_idx + 1; // the opening '\'' is 1 byte
    let (first, first_len) = char_at(source, after_quote)?;
    if first == '\\' {
        let escape_end = parse_char_escape(source, after_quote + first_len)?;
        return match char_at(source, escape_end) {
            Some(('\'', close_len)) => Some(escape_end + close_len),
            _ => None,
        };
    }
    if first == '\'' {
        return None; // an empty `''` is not valid Rust in either role
    }
    match char_at(source, after_quote + first_len) {
        Some(('\'', close_len)) => Some(after_quote + first_len + close_len),
        _ if first.is_alphabetic() || first == '_' => Some(after_quote),
        _ => None,
    }
}

/// Detects whether `idx` begins a RAW string/byte-string/C-string OPENER —
/// an optional `b`/`c` prefix, then `r`, then zero or more `#` (bounded by
/// [`MAX_RAW_STRING_HASHES`]), then the opening `"` — returning the hash
/// count and the byte offset of the raw string's own CONTENT (immediately
/// after that opening `"`) on a match.
///
/// Always safe to call speculatively at every `r`/`b`/`c` byte the outer
/// scan encounters (including as part of an ordinary identifier like `bar`
/// or a raw identifier like `r#type`): a `None` return means nothing has
/// been skipped yet, so the caller's own per-character loop simply resumes
/// one byte later and re-examines every intervening character on its own
/// merits — this lookahead can never hide a real delimiter, only fail to
/// find one that was never actually there. (Even entirely UNBOUNDED, this
/// lookahead could not turn the outer scan quadratic: it only ever runs past
/// a byte it does not immediately abandon on, and any run it commits to
/// scanning through is a run of `#` the outer loop would otherwise have
/// visited one-by-one anyway — [`MAX_RAW_STRING_HASHES`] exists purely to
/// bound THIS lookahead's own per-call cost, not to prevent an asymptotic
/// blowup that was never possible here.)
fn try_raw_string_open(source: &str, idx: usize) -> Option<(usize, usize)> {
    let mut pos = idx;
    if let Some((prefix, prefix_len)) = char_at(source, pos) {
        if prefix == 'b' || prefix == 'c' {
            pos += prefix_len;
        }
    }
    let (marker, marker_len) = char_at(source, pos)?;
    if marker != 'r' {
        return None;
    }
    pos += marker_len;
    let mut hashes: usize = 0;
    loop {
        match char_at(source, pos) {
            Some(('#', hash_len)) => {
                hashes += 1;
                pos += hash_len;
                if hashes > MAX_RAW_STRING_HASHES {
                    return None;
                }
            }
            Some(('"', quote_len)) => return Some((hashes, pos + quote_len)),
            _ => return None,
        }
    }
}

/// Skips a raw string's own CONTENT and matching close, given
/// `content_start` (the byte offset [`try_raw_string_open`] already
/// confirmed is right after the opening `"`) and the `hashes` count that
/// opener carried. Raw strings process NO escapes at all — the closing
/// delimiter is exactly `"` followed by that same number of `#` characters —
/// so this function's own logic is simpler than [`skip_normal_string`]'s:
/// every `"` encountered is a CANDIDATE close; only one immediately followed
/// by the required hash count actually ends the literal, and a `"` that
/// falls short (fewer `#` than required, or none) is simply content, and
/// scanning resumes right after that `"` byte — never past the
/// partially-matched hashes, so they are still visited (harmlessly, `#` is
/// not a delimiter) by whichever scan looks at them next.
///
/// # Errors
///
/// Returns `None` (this scan's fail-closed outcome) if end of input is
/// reached before a fully-matching close is found — an unterminated raw
/// string.
fn skip_raw_string_content(source: &str, content_start: usize, hashes: usize) -> Option<usize> {
    let mut idx = content_start;
    loop {
        let (c, clen) = char_at(source, idx)?;
        if c != '"' {
            idx += clen;
            continue;
        }
        let mut probe = idx + clen;
        let mut matched: usize = 0;
        while matched < hashes {
            match char_at(source, probe) {
                Some(('#', hash_len)) => {
                    probe += hash_len;
                    matched += 1;
                }
                _ => break,
            }
        }
        if matched == hashes {
            return Some(probe);
        }
        idx += clen;
    }
}

/// H6's lexically-aware stack-safety pre-scan (see this module's own "H6
/// amendment" doc — supersedes the byte-blind scan H5a originally shipped
/// with): a single, ITERATIVE (never recursive — the whole point is to
/// never itself risk the stack exhaustion it exists to prevent) linear pass
/// over `source` that tracks the running nesting depth of `{`/`(`/`[` (any
/// of the three increments the SAME counter; a close of any of `}`/`)`/`]`
/// decrements it, ignoring the matching close's actual delimiter kind and
/// any imbalance) — but, UNLIKE a byte-blind scan, only for delimiters that
/// actually appear OUTSIDE a string literal (plain, raw, and the `b`/`c`-
/// prefixed byte-string/C-string forms), a char literal, a line comment, or
/// a (correctly nesting) block comment. Returns the MAXIMUM depth observed
/// at any point in the scan.
///
/// Returns `None` — this scan's own explicit FAIL-CLOSED outcome — if any
/// string/char/comment token it encounters cannot be confidently classified
/// to its true end (an unterminated literal or comment, or a malformed
/// escape sequence): [`extract_file_structural`] treats `None` exactly like
/// exceeding [`MAX_RAW_NESTING_DEPTH`], refusing the file outright rather
/// than guessing a depth it cannot stand behind. See each `skip_*`/
/// [`parse_char_escape`]/[`try_raw_string_open`] helper's own doc for the
/// specific fail-closed conditions each one owns; determining that a
/// position does NOT begin one of those tokens is always safe to leave to
/// ordinary per-character scanning, since nothing is ever skipped without
/// first confirming its true end.
///
/// Bounded to run in `O(len(source))` time over a `source` this module's
/// own caller has already bounded to [`MAX_CODE_FILE_BYTES`] (see
/// [`try_raw_string_open`]'s own doc for why the lexical awareness added
/// here cannot turn this scan quadratic), so this scan itself is always
/// cheap regardless of what it finds.
fn prescan_bracket_depth(source: &str) -> Option<usize> {
    let mut depth: usize = 0;
    let mut max_depth: usize = 0;
    let mut idx: usize = 0;
    let len = source.len();
    while idx < len {
        let (c, clen) = char_at(source, idx)?;
        match c {
            '{' | '(' | '[' => {
                depth += 1;
                if depth > max_depth {
                    max_depth = depth;
                }
                idx += clen;
            }
            '}' | ')' | ']' => {
                depth = depth.saturating_sub(1);
                idx += clen;
            }
            '/' => match char_at(source, idx + clen) {
                Some(('/', _)) => idx = skip_line_comment(source, idx),
                Some(('*', _)) => idx = skip_block_comment(source, idx)?,
                _ => idx += clen,
            },
            '"' => idx = skip_normal_string(source, idx)?,
            '\'' => idx = skip_char_or_lifetime(source, idx)?,
            'r' | 'b' | 'c' => {
                if let Some((hashes, content_start)) = try_raw_string_open(source, idx) {
                    idx = skip_raw_string_content(source, content_start, hashes)?;
                } else {
                    idx += clen;
                }
            }
            _ => idx += clen,
        }
    }
    Some(max_depth)
}

/// Walks one item list (a file's top level, or an inline `mod { .. }`
/// block's contents), emitting an anchor for every `fn`/`struct`/`enum`/
/// `trait`/`mod` item and delegating `impl` blocks to [`visit_impl`]. Every
/// other item kind (`use`/`const`/`static`/`type`/`macro_rules!`/...) is
/// deliberately skipped (R5) — this function never descends into a
/// function's body (R6: no call-graph).
///
/// `mod_path` is mutated in place (push immediately before recursing into
/// an inline `mod`'s contents, pop immediately after that call returns)
/// rather than cloned per level — the L4#5 `O(depth²)` fix. `depth` counts
/// how many inline `mod` levels are already open; a `mod { .. }` block
/// whose entry would exceed [`MAX_MOD_NESTING_DEPTH`] is refused with a
/// typed error rather than recursed into (the L4#5 AST-depth budget).
///
/// `inherited_cfg` is any `#[cfg(...)]` predicate already folded in by an
/// ENCLOSING `mod { .. }` block (see [`combined_cfg`]): an item inside a
/// `#[cfg(unix)] mod platform { .. }` block is only ever compiled under
/// that same predicate even when it carries no `#[cfg(...)]` of its own,
/// so its own discriminant must inherit the enclosing block's — otherwise
/// two same-named items under two differently cfg-gated `mod` blocks of
/// the same name would still collapse onto one [`crate::anchor::AnchorId`].
///
/// # Errors
///
/// Returns [`UltramapError::Parse`] (`surface = "code"`) if entering an
/// inline `mod { .. }` block would exceed [`MAX_MOD_NESTING_DEPTH`] levels.
fn visit_items(items: &[syn::Item], mod_path: &mut Vec<String>, inherited_cfg: Option<&str>, depth: usize, ctx: &mut WalkCtx<'_>) -> Result<(), UltramapError> {
    for item in items {
        match item {
            syn::Item::Fn(item_fn) => {
                let name = qualify(mod_path, &item_fn.sig.ident.to_string());
                let kind = fold_cfg(AnchorKind::Fn, &item_fn.attrs, inherited_cfg);
                let anchor = make_anchor(ctx.rel_path, name, kind, ctx.file_digest, ctx.as_of, ctx.token);
                ctx.out.anchors.push(anchor);
            }
            syn::Item::Struct(item_struct) => {
                let name = qualify(mod_path, &item_struct.ident.to_string());
                let kind = fold_cfg(AnchorKind::Struct, &item_struct.attrs, inherited_cfg);
                let anchor = make_anchor(ctx.rel_path, name, kind, ctx.file_digest, ctx.as_of, ctx.token);
                ctx.out.anchors.push(anchor);
            }
            syn::Item::Enum(item_enum) => {
                let name = qualify(mod_path, &item_enum.ident.to_string());
                let kind = fold_cfg(AnchorKind::Enum, &item_enum.attrs, inherited_cfg);
                let anchor = make_anchor(ctx.rel_path, name, kind, ctx.file_digest, ctx.as_of, ctx.token);
                ctx.out.anchors.push(anchor);
            }
            syn::Item::Trait(item_trait) => {
                let bare_name = item_trait.ident.to_string();
                let qualified_name = qualify(mod_path, &bare_name);
                let kind = fold_cfg(AnchorKind::Trait, &item_trait.attrs, inherited_cfg);
                let anchor = make_anchor(ctx.rel_path, qualified_name, kind, ctx.file_digest, ctx.as_of, ctx.token);
                ctx.out.trait_defs.entry(bare_name).or_default().push(anchor.id());
                ctx.out.anchors.push(anchor);
            }
            syn::Item::Mod(item_mod) => {
                let name = qualify(mod_path, &item_mod.ident.to_string());
                let mod_cfg = combined_cfg(inherited_cfg, &item_mod.attrs);
                let kind = wrap_cfg(AnchorKind::Mod, mod_cfg.as_deref());
                let anchor = make_anchor(ctx.rel_path, name, kind, ctx.file_digest, ctx.as_of, ctx.token);
                ctx.out.anchors.push(anchor);
                if let Some((_, inner_items)) = &item_mod.content {
                    if depth >= MAX_MOD_NESTING_DEPTH {
                        return Err(UltramapError::Parse {
                            surface: "code".to_string(),
                            path: ctx.rel_path.to_string(),
                            reason: format!("module nesting depth exceeds the maximum supported depth of {MAX_MOD_NESTING_DEPTH} levels"),
                        });
                    }
                    mod_path.push(item_mod.ident.to_string());
                    let result = visit_items(inner_items, mod_path, mod_cfg.as_deref(), depth + 1, ctx);
                    mod_path.pop();
                    result?;
                }
            }
            syn::Item::Impl(item_impl) => visit_impl(item_impl, mod_path, inherited_cfg, ctx),
            _ => {} // R5: use/const/static/type/macro/... are never anchored.
        }
    }
    Ok(())
}

/// Emits the `impl` block's own [`AnchorKind::ImplBlock`] anchor, records a
/// pending `Implements` edge candidate if the block names a trait, and
/// emits one [`AnchorKind::Method`] anchor per `fn` inside the block (R6:
/// never descending into a method's own body). `self_ty` is qualified by
/// `mod_path` so two identically-named types declared in different inline
/// modules of the same file never collide (the R8 discriminant would
/// otherwise see the same bare `self_ty` string for both). The block's own
/// normalized name folds in a strictly-increasing per-file ordinal
/// (`ctx.impl_ordinal`) so two `impl` blocks for the exact same `(self_ty,
/// trait_)` pair in one file — legal Rust, a "split" impl — still get
/// distinct anchor ids. Never recurses (an `impl` block cannot contain a
/// further inline `mod`), so it carries no `depth` budget of its own.
///
/// # R8 extension: the trait's generic arguments are part of the discriminant
///
/// [`AnchorKind::ImplBlock`]/[`AnchorKind::Method`]'s `trait_` field carries
/// [`trait_discriminant`] (the trait's last path segment INCLUDING any
/// generic arguments), never [`trait_bare_name`] alone (the bare ident,
/// used ONLY to resolve the `Implements` edge target against
/// `FileStructural::trait_defs`, R6): `impl From<u64> for X` and
/// `impl From<String> for X` share one [`trait_bare_name`] ("From") but
/// differ in [`trait_discriminant`] ("From<u64>" vs "From<String>"), so
/// their same-named `fn from` methods (and the impl blocks themselves)
/// never collapse onto one [`crate::anchor::AnchorId`] — identity, which
/// this discriminant protects, is independent of `content_digest` (see
/// [`extract_file_structural`]'s own doc: every anchor in one file shares
/// one file-level `content_digest`).
///
/// `inherited_cfg` (see [`visit_items`]'s own doc comment) is folded in
/// alongside the `impl` block's own `#[cfg(...)]` attribute(s) via
/// [`combined_cfg`]; the RESULT is what every method inside the block
/// inherits in turn — a method carries no `#[cfg(...)]` attribute of its
/// own when its enclosing `impl` block is itself cfg-gated (the block's
/// predicate alone already governs the method's compilation), so without
/// this inheritance two same-named methods under two differently
/// cfg-gated `impl` blocks for the same `self_ty` would still collapse
/// onto one [`crate::anchor::AnchorId`].
fn visit_impl(item_impl: &syn::ItemImpl, mod_path: &[String], inherited_cfg: Option<&str>, ctx: &mut WalkCtx<'_>) {
    let self_ty = qualify(mod_path, &type_base_name(&item_impl.self_ty));
    let trait_bare = item_impl.trait_.as_ref().and_then(|(_, path, _)| trait_bare_name(path));
    let trait_ident = item_impl.trait_.as_ref().and_then(|(_, path, _)| trait_discriminant(path));

    let ordinal = *ctx.impl_ordinal;
    *ctx.impl_ordinal += 1;
    let impl_name = format!("impl#{ordinal}");

    let impl_cfg = combined_cfg(inherited_cfg, &item_impl.attrs);
    let impl_kind = wrap_cfg(
        AnchorKind::ImplBlock {
            self_ty: self_ty.clone(),
            trait_: trait_ident.clone(),
        },
        impl_cfg.as_deref(),
    );
    let impl_anchor = make_anchor(ctx.rel_path, impl_name, impl_kind, ctx.file_digest, ctx.as_of, ctx.token);
    if let Some(trait_name) = &trait_bare {
        ctx.out.impl_trait_refs.push((impl_anchor.id(), trait_name.clone()));
    }
    ctx.out.anchors.push(impl_anchor);

    for impl_item in &item_impl.items {
        if let syn::ImplItem::Fn(method) = impl_item {
            let method_name = method.sig.ident.to_string();
            let method_cfg = combined_cfg(impl_cfg.as_deref(), &method.attrs);
            let method_kind = wrap_cfg(
                AnchorKind::Method {
                    self_ty: self_ty.clone(),
                    trait_: trait_ident.clone(),
                },
                method_cfg.as_deref(),
            );
            let method_anchor = make_anchor(ctx.rel_path, method_name, method_kind, ctx.file_digest, ctx.as_of, ctx.token);
            ctx.out.anchors.push(method_anchor);
        }
    }
}

/// The trait's bare (unqualified) last-segment name, used ONLY to resolve
/// this `impl` block's candidate `Implements` edge target against
/// `FileStructural::trait_defs` (R6) — e.g. `"From"` for both
/// `impl From<u64> for X` and `impl From<String> for X`. Never used for
/// [`AnchorKind::ImplBlock`]/[`AnchorKind::Method`]'s own `trait_` identity
/// field (see [`trait_discriminant`]), since two DIFFERENT instantiations
/// of the same generic trait would otherwise collapse onto it.
fn trait_bare_name(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|segment| segment.ident.to_string())
}

/// The trait's last path segment INCLUDING any generic arguments (e.g.
/// `"From"` for a non-generic reference, or `"From<u64>"` — via `syn`'s
/// own `Debug` rendering of the `PathArguments` — for `From<u64>`),
/// rendered deterministically. This is the R8 discriminant
/// [`AnchorKind::ImplBlock`]/[`AnchorKind::Method`]'s own `trait_` field
/// actually carries; see [`visit_impl`]'s own doc comment for why folding
/// in the generic arguments (not just the bare ident [`trait_bare_name`]
/// resolves `Implements` edges with) is required to keep e.g. `impl
/// From<u64> for X` and `impl From<String> for X` from colliding.
///
/// Safe as an IDENTITY-forming discriminant for the same reason
/// [`cfg_predicate`] documents: this crate's `Cargo.toml` boundary never
/// enables `proc-macro2`'s `span-locations` feature, so a `syn` span here
/// carries no byte-position data to leak into the `Debug` rendering — a
/// pure function of the path's own tokens, REFACTOR-STABLE, never a line
/// number.
fn trait_discriminant(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|segment| {
        if matches!(segment.arguments, syn::PathArguments::None) {
            segment.ident.to_string()
        } else {
            format!("{}{:?}", segment.ident, segment.arguments)
        }
    })
}

/// Wraps `kind` in [`AnchorKind::CfgGated`] iff `attrs` carries at least
/// one `#[cfg(...)]` attribute of its own — no inheritance from an
/// enclosing scope (see [`combined_cfg`] for the inheriting variant `mod`/
/// `impl` recursion actually uses); returns `kind` itself unchanged
/// otherwise — the overwhelming common case, so an item with no `cfg`
/// gating anywhere in its lexical scope keeps exactly the
/// [`crate::anchor::AnchorId`] it always has (no behavior change for
/// anything not actually cfg-gated).
fn fold_cfg(kind: AnchorKind, attrs: &[syn::Attribute], inherited: Option<&str>) -> AnchorKind {
    wrap_cfg(kind, combined_cfg(inherited, attrs).as_deref())
}

/// Wraps `kind` in [`AnchorKind::CfgGated`] iff `predicate` is `Some`;
/// returns `kind` itself unchanged for `None` — the shared tail every
/// cfg-folding call site (`fn`/`struct`/`enum`/`trait`/`mod`/`impl`/
/// method) routes through.
fn wrap_cfg(kind: AnchorKind, predicate: Option<&str>) -> AnchorKind {
    match predicate {
        Some(predicate) => AnchorKind::CfgGated {
            base: Box::new(kind),
            cfg_predicate: predicate.to_string(),
        },
        None => kind,
    }
}

/// Combines an "inherited" cfg predicate (folded down from an enclosing
/// `mod`/`impl` block — see [`visit_items`]/[`visit_impl`]'s own doc
/// comments) with an item's own directly-attached `#[cfg(...)]`
/// attribute(s) ([`cfg_predicate`]) into one normalized predicate string,
/// or `None` if NEITHER contributes one. Order-preserving and
/// deterministic (inherited predicate first, then the item's own,
/// `&`-joined) so two items with the identical effective cfg nesting
/// always combine to the identical string regardless of how deep the
/// nesting is.
fn combined_cfg(inherited: Option<&str>, attrs: &[syn::Attribute]) -> Option<String> {
    let own = cfg_predicate(attrs);
    match (inherited, own) {
        (None, None) => None,
        (Some(i), None) => Some(i.to_string()),
        (None, Some(o)) => Some(o),
        (Some(i), Some(o)) => Some(format!("{i}&{o}")),
    }
}

/// Renders every `#[cfg(...)]` attribute directly attached to `attrs` into
/// one normalized, deterministic predicate string (comma-joined in source
/// order when more than one applies — Rust attributes stack, e.g.
/// `#[cfg(unix)] #[cfg(test)]`), or `None` if `attrs` carries no `cfg`
/// attribute at all. Two `#[cfg(...)]`-gated sibling items sharing every
/// other `Locator` field (`module_path`/`normalized_name`/the wrapped
/// [`AnchorKind`]) — for example a `#[cfg(target_os = "linux")]` /
/// `#[cfg(not(target_os = "linux"))]` pair of same-named `fn`s — would
/// otherwise collapse onto one [`crate::anchor::AnchorId`], since `syn`
/// parses BOTH regardless of which the compiler would actually select for
/// a given target (it never evaluates `cfg`).
///
/// # Why `Debug`-formatting `syn::Meta` is refactor-stable here
///
/// [`std::fmt::Debug`] on the parsed [`syn::Meta`] is safe for an
/// IDENTITY-forming discriminant (folded into [`AnchorKind::CfgGated`],
/// which feeds [`crate::anchor::AnchorId`] — never `content_digest`, which
/// this file now derives from a whole-file raw-byte hash instead, see
/// [`extract_file_structural`]'s own doc) specifically because this
/// crate's `Cargo.toml` boundary never enables `proc-macro2`'s
/// `span-locations` feature (documented on [`make_anchor`]'s own doc
/// comment) — with that feature off, every `syn`/`proc-macro2` span
/// carries no byte-position data at all, so there is nothing
/// position-dependent for `Debug` to leak; the rendered string is a pure
/// function of the attribute's own tokens (idents, literals, punctuation)
/// — REFACTOR-STABLE, never a line number.
fn cfg_predicate(attrs: &[syn::Attribute]) -> Option<String> {
    let predicates: Vec<String> = attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .map(|attr| format!("{:?}", attr.meta))
        .collect();
    if predicates.is_empty() {
        None
    } else {
        Some(predicates.join(","))
    }
}

/// Builds one [`Anchor`] for the Code surface: `confidence = Exact`,
/// `provenance = CodeStructural`, `source_path = derivation_path =
/// module_path = rel_path` — `digest` (see [`extract_file_structural`]'s
/// own doc: this file's ONE [`crate::anchor::content_digest_of_region`]
/// output, shared by every anchor this file produces) came from exactly
/// the same file this anchor's `source_path` displays (unlike, e.g., a
/// census node, whose `source_path` names the code file it describes
/// while its `content_digest` was formed from `docs/graph/graph.json`
/// itself), so both coordinate pairs legitimately agree here.
///
/// `source_span`/`derivation_span` are always `None`: this crate's
/// `Cargo.toml` boundary (§13 — every dependency pinned to what the
/// workspace already resolves, no new feature flags) does not carry
/// `proc-macro2`'s `span-locations` feature, so `syn`'s span line/column
/// accessors (`Span::start`/`Span::end`, reached via the
/// `syn::spanned::Spanned` trait) are not reachable here. Rather than
/// fabricate a placeholder line number (a `(0, 0)` span would be a
/// fabricated value, exactly what this crate's derive-never-store
/// discipline forbids), this extractor honestly leaves the display hint
/// absent — `DESIGN_ULTRAMAP_P0.md` §4 itself documents `source_span: None`
/// as legitimate for "anchors that have no natural single span"; the same
/// honesty applies when the span is real but not obtainable without a
/// dependency change outside this fiber's lease.
// `token` is a zero-sized capability-proof marker conventionally passed by
// reference throughout this crate's extractor call chains — see
// `extract_file_structural`'s own `#[allow]` comment above.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn make_anchor(rel_path: &str, normalized_name: String, kind: AnchorKind, digest: [u8; 32], as_of: &CommitId, token: &DerivationToken) -> Anchor {
    let locator = Locator {
        surface: Surface::Versioned(VersionedSurface::Code),
        module_path: rel_path.to_string(),
        normalized_name,
        kind,
    };
    Anchor::new(
        locator,
        Confidence::Exact,
        rel_path.to_string(),
        None::<Span>,
        digest,
        as_of.clone(),
        Provenance::CodeStructural,
        rel_path.to_string(),
        None::<Span>,
        token,
    )
}

/// Fully qualifies `name` by the enclosing inline-`mod` path segments seen
/// so far in the current file (never by the file path itself, which is
/// carried separately on [`Locator::module_path`]). Two same-named items
/// declared in different inline modules of one file therefore never
/// collide on [`Locator::normalized_name`].
fn qualify(mod_path: &[String], name: &str) -> String {
    if mod_path.is_empty() {
        name.to_string()
    } else {
        format!("{}::{name}", mod_path.join("::"))
    }
}

/// The base name an `impl` block's `self_ty` contributes to
/// [`AnchorKind::ImplBlock`]/[`AnchorKind::Method`] (the R8 discriminant):
/// the last path segment for an ordinary named type (`RepoAt`,
/// `std::vec::Vec` → `"Vec"`), INCLUDING any generic arguments — rendered
/// exactly the way [`trait_discriminant`] renders the trait side, and for
/// the same reason: `impl MyState<StateA>` and `impl MyState<StateB>` are
/// two different inherent-impl surfaces whose same-named methods must never
/// collapse onto one [`crate::anchor::AnchorId`] (they share one whole-file
/// `content_digest`, so a collision is silently merged, unqueryably, rather
/// than refused). Anything else (tuples, references, arrays, ...) falls
/// back to a normalized `Debug` rendering — deterministic, never empty,
/// never fabricated, and span-free for the reason [`trait_discriminant`]'s
/// own doc records (`span-locations` is never enabled).
fn type_base_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(type_path) => type_path.path.segments.last().map_or_else(
            || "<empty-path>".to_string(),
            |segment| {
                if matches!(segment.arguments, syn::PathArguments::None) {
                    segment.ident.to_string()
                } else {
                    format!("{}{:?}", segment.ident, segment.arguments)
                }
            },
        ),
        other => format!("{other:?}"),
    }
}

// ============================================================================
// Filesystem discovery: workspace-manifest member parsing (validated,
// execution-free — H1) + fd-threaded `.rs` file collection.
// ============================================================================

/// `true` for a directory-entry name this extractor never walks into: any
/// dotfile/dotdir (`.git`, `.cargo`, ...) or a name in [`SKIPPED_DIR_NAMES`]
/// (`target`, `node_modules`) — build artifacts and tooling internals,
/// never genuine crate source.
fn should_skip_dir_name(name: &str) -> bool {
    name.starts_with('.') || SKIPPED_DIR_NAMES.contains(&name)
}

/// `abs_path` rendered relative to `workspace_root` as a forward-slash
/// repo-relative string (the form every [`Locator::module_path`]/
/// [`Anchor::source_path`] on this surface uses). Falls back to `abs_path`'s
/// own display form if it is not actually rooted at `workspace_root` (never
/// panics on an unexpected input).
fn repo_relative(workspace_root: &Path, abs_path: &Path) -> String {
    abs_path.strip_prefix(workspace_root).unwrap_or(abs_path).to_string_lossy().replace('\\', "/")
}

/// Maps an [`FdIoError`] into this crate's [`UltramapError`] — the single
/// small `match` every fd-relative call site in this module routes through
/// (never a blanket `From`, matching `fdio.rs`'s own documented convention
/// that it stays a pure mechanism). [`FdIoError::TooLarge`] becomes
/// [`UltramapError::Parse`] (`surface = "code"`) — an oversized `.rs` file
/// is treated the same as any other "cannot be turned into this surface's
/// typed form" outcome (L4#5), never silently truncated or dropped.
fn map_fd_err(err: FdIoError) -> UltramapError {
    match err {
        FdIoError::UnsafeTarget { path } => UltramapError::UnsafeTarget { path },
        FdIoError::Io { path, reason, .. } => UltramapError::Io { path, reason },
        FdIoError::TooLarge { path, limit } => UltramapError::Parse {
            surface: "code".to_string(),
            path,
            reason: format!("source file exceeds the maximum supported size of {limit} bytes (L4#5 source-byte budget)"),
        },
    }
}

/// Canonicalizes `reported_root` and checks it is a descendant of
/// `canonical_workspace_root` — the L1#3b boundary check. Workspace-member
/// discovery ([`discover_member_roots`]) is a coarse, low-stakes step this
/// extractor's own contract names (it never itself supplies the bytes this
/// extractor admits as anchors), but its raw output must never be trusted
/// blindly: a member root that escapes the pinned workspace root is
/// refused outright, before this extractor ever attempts to walk it. This
/// check is unchanged by, and independent of, the H1 amendment that
/// replaced `cargo_metadata` with direct manifest parsing — it applies to
/// EVERY reported root regardless of how that root was discovered.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `reported_root` cannot be canonicalized
/// (does not exist, a permission error, ...), or if its canonical form is
/// not a descendant of `canonical_workspace_root`.
fn validate_member_root(canonical_workspace_root: &Path, reported_root: &Path) -> Result<PathBuf, UltramapError> {
    let canonical_member_root = std::fs::canonicalize(reported_root).map_err(|err| UltramapError::Io {
        path: reported_root.display().to_string(),
        reason: err.to_string(),
    })?;
    if canonical_member_root.starts_with(canonical_workspace_root) {
        Ok(canonical_member_root)
    } else {
        Err(UltramapError::Io {
            path: canonical_member_root.display().to_string(),
            reason: "a discovered workspace member root is outside the pinned repository root".to_string(),
        })
    }
}

/// A minimal, structural view of the workspace root `Cargo.toml`'s
/// top-level tables — only the two [`discover_member_roots`] needs to
/// decide which of cargo's two legitimate member-discovery shapes applies
/// (H1 fix, see this module's own "H1 amendment" doc). Every OTHER
/// top-level table (`[workspace.lints]`, `[dependencies]`, `[profile.*]`,
/// ...) is deliberately ignored via `#[serde(default)]` on both fields —
/// this extractor only ever needs the member path list, never anything
/// `cargo_metadata` used to resolve about dependency graphs or features.
#[derive(Debug, Deserialize)]
struct WorkspaceManifestToml {
    /// Present iff the manifest declares an explicit `[workspace]` table.
    #[serde(default)]
    workspace: Option<WorkspaceTableToml>,
    /// Present iff the manifest declares a `[package]` table — checked
    /// only for its PRESENCE (a manifest with `[package]` but no
    /// `[workspace]` is cargo's own "implicit single-package workspace"
    /// shape); its contents are never inspected.
    #[serde(default)]
    package: Option<toml::Value>,
}

/// The `[workspace]` table's own fields this extractor reads.
#[derive(Debug, Deserialize)]
struct WorkspaceTableToml {
    /// The workspace's explicitly-listed member paths (repo-root-relative).
    /// Every entry is required to be a literal path — see
    /// [`is_glob_member`] — never a glob pattern.
    #[serde(default)]
    members: Vec<String>,
}

/// `true` iff `member` contains a character (`*`, `?`, `[`, `]`) that would
/// make it a Cargo workspace GLOB member pattern (e.g. `crates/*`) rather
/// than a literal path. [`discover_member_roots`] refuses a glob member
/// outright rather than attempting to expand it: this extractor's own
/// discovery is deliberately execution-free (H1 — no `cargo_metadata`, no
/// subprocess at all), and expanding a glob correctly (honoring
/// `[workspace].exclude`, nested-workspace semantics, ...) is exactly the
/// kind of policy `cargo` itself implements; silently treating a glob
/// member as "zero matches" would instead risk a SILENT under-count of the
/// true member set (fewer nodes, fewer dangling edges — a false "clean"
/// result), so an explicit refusal is the only honest outcome here.
fn is_glob_member(member: &str) -> bool {
    member.contains(['*', '?', '[', ']'])
}

/// Parses and validates the member list shared by live and committed
/// extraction. Member specs are literal, repository-relative paths; absolute,
/// parent-escaping, empty, and glob-shaped entries are refused rather than
/// interpreted differently by the two modes.
fn parse_workspace_member_specs(manifest_text: &str, manifest_path: &Path) -> Result<Vec<String>, UltramapError> {
    let manifest: WorkspaceManifestToml = toml::from_str(manifest_text).map_err(|err| UltramapError::Parse {
        surface: "workspace-manifest".to_string(),
        path: manifest_path.display().to_string(),
        reason: err.to_string(),
    })?;
    let (members, declared_member_count) = match (manifest.workspace, manifest.package) {
        // Cargo includes a non-virtual workspace root package as a member
        // even when `.` is not repeated in `[workspace].members`. Omitting it
        // would silently shrink both live and committed Code extraction. Keep
        // the explicit count BEFORE adding that one implicit bookkeeping entry:
        // an attacker-authored explicit `"."` is still a declared member and
        // must consume the count budget like every other entry.
        (Some(workspace), Some(_)) => {
            let mut members = workspace.members;
            let declared_member_count = members.len();
            members.push(".".to_string());
            (members, declared_member_count)
        }
        (Some(workspace), None) => {
            let declared_member_count = workspace.members.len();
            (workspace.members, declared_member_count)
        }
        // The implicit single-package workspace contributes no entry to the
        // authored `[workspace].members` list, so its declared count is zero.
        (None, Some(_)) => (vec![".".to_string()], 0),
        (None, None) => {
            return Err(UltramapError::Parse {
                surface: "workspace-manifest".to_string(),
                path: manifest_path.display().to_string(),
                reason: "manifest declares neither a [workspace] table nor a [package] table -- nothing to discover".to_string(),
            });
        }
    };
    // A4 F2: refuse an attacker-flooded member list as a cheap FIRST guard
    // before the per-member validation walk below. This bounds the DECLARED
    // member count only; it is NOT the DoS ceiling on its own (the true cost is
    // members x tracked-paths — see the `MAX_MEMBER_MATCH_OPS` work budget in
    // `read_committed_member_rs_blobs`, the hard bound that closes A4-confirm
    // F2b). The count was captured from the authored list before the one
    // implicit `.` for a hybrid `[workspace]`+`[package]` root was appended:
    // exactly `MAX_WORKSPACE_MEMBERS` authored entries remain valid, while
    // duplicate explicit `"."` entries cannot bypass this cardinality guard.
    if declared_member_count > MAX_WORKSPACE_MEMBERS {
        return Err(UltramapError::Parse {
            surface: "workspace-manifest".to_string(),
            path: manifest_path.display().to_string(),
            reason: format!(
                "workspace declares {declared_member_count} members, exceeding the maximum supported {MAX_WORKSPACE_MEMBERS} \
                 (member-count DoS guard: every tracked path is matched against every member)"
            ),
        });
    }
    for member in &members {
        let member_path = Path::new(member);
        if member.is_empty()
            || is_glob_member(member)
            || member_path.is_absolute()
            || member_path.components().any(|component| matches!(component, std::path::Component::ParentDir | std::path::Component::RootDir | std::path::Component::Prefix(_)))
        {
            return Err(UltramapError::Parse {
                surface: "workspace-manifest".to_string(),
                path: manifest_path.display().to_string(),
                reason: format!("workspace member '{member}' must be a non-empty literal repository-relative path (no globs or parent escape)"),
            });
        }
    }
    Ok(members)
}

/// `true` when `path` is a Rust source the committed workspace-member walk
/// would visit. Mirrors the live walk's extension and skipped-component laws.
fn is_committed_member_rust_path(path: &Path, members: &[PathBuf]) -> bool {
    if !path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("rs")) {
        return false;
    }
    members.iter().any(|member| {
        let relative = if member == Path::new(".") {
            path
        } else if let Ok(relative) = path.strip_prefix(member) {
            relative
        } else {
            return false;
        };
        !relative.components().any(|component| {
            let name = component.as_os_str().to_string_lossy();
            should_skip_dir_name(&name)
        })
    })
}

/// Reads every committed `.rs` blob belonging to a workspace member, under a
/// hard ceiling on the member-vs-path MATCH WORK (A4-confirm F2b).
///
/// [`is_committed_member_rust_path`] runs `members.iter().any(..)` for every
/// candidate `.rs` path, so the cost is the PRODUCT `members x candidate-paths`.
/// Capping the member COUNT ([`MAX_WORKSPACE_MEMBERS`]) shrinks but does not
/// bound that product (at the cap it is still ~4x10^9 prefix-checks — a measured
/// multi-minute stall on the audit path). This funnel bounds the ACTUAL work:
/// each candidate `.rs` path charges the current member count against
/// `max_member_match_ops`, and the instant the running total exceeds the budget
/// the match is abandoned and the whole extraction refused with a typed
/// [`UltramapError::Parse`] — never a silent truncation (a shorter file set
/// silently shrinks the graph, the false-"clean" hazard the other budgets guard
/// against). Non-`.rs` paths do no member iteration and so are never charged,
/// keeping a `.rs`-sparse tree cheap regardless of member count. `max_ops` is a
/// parameter (not the bare [`MAX_MEMBER_MATCH_OPS`] constant) purely so a
/// regression can drive this exact refusal path with a tiny budget instead of
/// materializing tens of millions of matches.
fn read_committed_member_rs_blobs(
    repo: &RepoAt,
    member_paths: &[PathBuf],
    max_member_match_ops: u64,
) -> Result<Vec<(String, Vec<u8>)>, UltramapError> {
    let member_count = member_paths.len() as u64;
    let mut match_ops: u64 = 0;
    let mut over_budget = false;
    let files = repo.read_regular_blobs_at_head_matching(
        |tracked| {
            if over_budget {
                return false;
            }
            let path = Path::new(tracked);
            // Charge the worst-case member-iteration cost only for the `.rs`
            // candidates that actually reach `members.iter().any(..)`; a
            // non-`.rs` path short-circuits before any member is examined.
            if path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("rs")) {
                match_ops = match_ops.saturating_add(member_count);
                if match_ops > max_member_match_ops {
                    over_budget = true;
                    return false;
                }
            }
            is_committed_member_rust_path(path, member_paths)
        },
        MAX_TOTAL_CODE_FILES,
        MAX_CODE_FILE_BYTES,
        MAX_TOTAL_CODE_BYTES,
        "code",
    )?;
    if over_budget {
        return Err(UltramapError::Parse {
            surface: "code".to_string(),
            path: "Cargo.toml".to_string(),
            reason: format!(
                "committed workspace member-matching exceeded {max_member_match_ops} operations \
                 (member-count x tracked-`.rs`-path DoS guard: reduce the declared members or the tree size)"
            ),
        });
    }
    Ok(files)
}

/// Reads and parses `workspace_root`'s own `Cargo.toml` directly (H1 fix,
/// see this module's own "H1 amendment" doc — no subprocess, no `$CARGO`
/// exposure, no network, no lockfile write) and returns every workspace
/// member's root directory, each independently canonicalized and
/// boundary-checked via [`validate_member_root`] (L1#3b) — sorted,
/// deduplicated, and reduced to the OUTERMOST roots only: a member root
/// nested beneath another member root (every named member, when a hybrid
/// root manifest also lists `.`) is dropped, because the caller's `.rs`
/// walk is recursive — an ancestor root's walk already covers every
/// descendant, and walking both would double-count the descendant's bytes
/// against the aggregate budget and derive duplicate anchors whose merge
/// silently drops genuine `Implements` edges. This is the "file set" §9's
/// contract calls for: the directories this extractor's `.rs` walk starts
/// from, never a hand-picked or hard-coded path.
///
/// Mirrors cargo's own member-discovery shapes: an explicit virtual
/// `[workspace]` uses its `members` array; a non-virtual root carrying both
/// `[workspace]` and `[package]` includes the root package (`.`) in addition
/// to those members; and a manifest with `[package]` but no `[workspace]` is
/// an implicit single-member workspace rooted at its own directory.
///
/// # Errors
///
/// Returns [`UltramapError::Io`] if `workspace_root` cannot be
/// canonicalized, the workspace root `Cargo.toml` cannot be read (missing,
/// permission denied, ...), or a reported member root fails
/// [`validate_member_root`]. Returns [`UltramapError::Parse`] (`surface =
/// "workspace-manifest"`) if the manifest is not valid TOML, declares
/// neither a `[workspace]` nor a `[package]` table, or lists a member that
/// [`is_glob_member`] identifies as a glob pattern this execution-free
/// parser does not expand.
fn discover_member_roots(workspace_root: &Path) -> Result<Vec<PathBuf>, UltramapError> {
    let canonical_workspace_root = std::fs::canonicalize(workspace_root).map_err(|err| UltramapError::Io {
        path: workspace_root.display().to_string(),
        reason: err.to_string(),
    })?;
    let manifest_path = canonical_workspace_root.join("Cargo.toml");
    // Session-B round-4 SHO residual (cross-family judge, MEDIUM): this was
    // the LAST path-based `std::fs::read_to_string` on an extraction input.
    // A non-regular file (FIFO) at the workspace-root manifest path would
    // BLOCK workspace discovery indefinitely, and a symlinked manifest was
    // followed. Routed through the same fd-relative, `O_NOFOLLOW`,
    // `O_NONBLOCK`, non-regular-refusing, byte-capped funnel every other
    // extraction read already uses (L1#2) — no extraction input is read
    // outside `fdio` any more.
    let manifest_dir_fd = open_existing_dir_chain(&canonical_workspace_root).map_err(map_fd_err)?;
    let manifest_bytes = read_file_no_follow(
        &manifest_dir_fd,
        std::ffi::OsStr::new("Cargo.toml"),
        &manifest_path,
        MAX_CODE_FILE_BYTES,
    )
    .map_err(map_fd_err)?
    .ok_or_else(|| UltramapError::Io {
        path: manifest_path.display().to_string(),
        reason: "the workspace root Cargo.toml does not exist".to_string(),
    })?;
    let manifest_text = String::from_utf8(manifest_bytes).map_err(|err| UltramapError::Io {
        path: manifest_path.display().to_string(),
        reason: format!("the workspace root Cargo.toml is not valid UTF-8: {err}"),
    })?;
    let member_specs = parse_workspace_member_specs(&manifest_text, &manifest_path)?;

    let mut roots: Vec<PathBuf> = Vec::new();
    for member in &member_specs {
        let candidate = canonical_workspace_root.join(member);
        roots.push(validate_member_root(&canonical_workspace_root, &candidate)?);
    }
    roots.sort();
    roots.dedup();
    let mut outermost: Vec<PathBuf> = Vec::with_capacity(roots.len());
    for root in roots {
        if !outermost.iter().any(|kept| root.starts_with(kept)) {
            outermost.push(root);
        }
    }
    Ok(outermost)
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

    use super::{
        collect_member_rs_files_capped, discover_member_roots, extract_file_structural, is_admissible_rs_path, map_fd_err, parse_char_escape, prescan_bracket_depth,
        qualify, repo_relative, run_on_bounded_stack, should_skip_dir_name, parse_workspace_member_specs, read_committed_member_rs_blobs, skip_char_or_lifetime,
        try_raw_string_open, type_base_name, validate_member_root, CodeExtractor, MAX_CODE_FILE_BYTES, MAX_MOD_NESTING_DEPTH, MAX_MEMBER_MATCH_OPS,
        MAX_RAW_NESTING_DEPTH, MAX_RAW_STRING_HASHES, MAX_TOTAL_CODE_BYTES, MAX_TOTAL_CODE_FILES, MAX_WORKSPACE_MEMBERS,
    };
    use crate::anchor::{content_digest_of_region, AnchorKind, Confidence, Surface, VersionedSurface};
    use crate::edge::Relation;
    use crate::error::UltramapError;
    use crate::extract::snapshot_source::WorkTreeSource;
    use crate::extract::SurfaceExtractor;
    use crate::fdio::FdIoError;
    use crate::repo::{CommitId, DerivationToken, RepoAt};

    // ------------------------------------------------------------------
    // Scratch git repo fixture (own, private copy, no cross-file coupling
    // — mirrors the `ScratchRepo` idiom used by `anchor.rs`/`repo.rs`/
    // `extract/mod.rs`/`tests/kill_test.rs`).
    // ------------------------------------------------------------------

    static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct ScratchRepo {
        root: PathBuf,
    }

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let n = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir().join(format!("ll-ultramap-code-test-{label}-{n}-{}", std::process::id()));
            std::fs::create_dir_all(&root).expect("create scratch dir");
            ScratchRepo { root }
        }

        fn path(&self) -> &Path {
            &self.root
        }

        fn run_git(&self, args: &[&str]) -> std::process::Output {
            Command::new("git")
                .args(["-c", "user.name=ll-ultramap-code-test", "-c", "user.email=code-test@example.invalid", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"])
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

    const MINIMAL_MANIFEST: &str = "[package]\nname = \"fixture-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

    /// Seeds a single-package scratch repo (`Cargo.toml` + `src/lib.rs` at
    /// the repo root) and discovers a [`RepoAt`] handle over it.
    fn seed_single_crate_repo(label: &str, lib_rs_source: &str) -> (ScratchRepo, RepoAt) {
        let repo = ScratchRepo::new(label);
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("src/lib.rs", lib_rs_source);
        repo.commit("seed fixture crate");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        (repo, handle)
    }

    fn commit(s: &str) -> CommitId {
        CommitId::parse(s).expect("valid test commit id")
    }

    /// Runs the full [`CodeExtractor::extract`] pipeline over `handle`.
    /// [`CodeExtractor`] carries no state of its own — the workspace root
    /// it walks is derived from `handle` itself, per call.
    fn extract_over(handle: &RepoAt) -> Result<crate::extract::Extraction, UltramapError> {
        CodeExtractor::new().extract(handle)
    }

    /// [`extract_file_structural`] with the fixed `as_of`/token pair every
    /// test in this module uses — reduces call-site churn across the many
    /// tests that only vary `rel_path`/`source`.
    fn efs(rel_path: &str, source: &str) -> Result<super::FileStructural, UltramapError> {
        extract_file_structural(rel_path, source, &commit("aaaa"), &DerivationToken::for_test())
    }

    /// Generates `depth` levels of distinctly-named, VALID inline `mod {
    /// .. }` nesting (`mod m0 { mod m1 { .. mod m{depth-1} { pub fn leaf()
    /// {} } .. } }`) — the L4#5 marquee fixture shape: small in bytes
    /// regardless of `depth` (roughly 8 bytes per level), so it never trips
    /// [`MAX_CODE_FILE_BYTES`] even for a `depth` well past
    /// [`MAX_MOD_NESTING_DEPTH`].
    fn nested_mod_source(depth: usize) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        for i in 0..depth {
            let _ = write!(s, "mod m{i} {{ ");
        }
        s.push_str("pub fn leaf() {}");
        for _ in 0..depth {
            s.push_str(" }");
        }
        s
    }

    /// THE H6 BYPASS fixture (`state/ultramap/sho-p0-lens1-fstoctou.md`): for
    /// each of `real_depth` levels, emits ONE real, structural `{` open
    /// immediately preceded by a `}` HIDDEN inside a string literal, a block
    /// comment, or a line comment (cycled across all three forms) — the
    /// exact shape the byte-blind H5a scan could not tell apart from a
    /// genuine close. H5a's own counter would see, per level: one fake
    /// close (from the hidden `}`) immediately followed by one real open —
    /// net zero, so its own tracked depth never climbs past ~1 regardless of
    /// `real_depth`, even though the GENUINE structural nesting `syn` itself
    /// would recurse through reaches `real_depth + 1`. H6's lexically-aware
    /// scan must see through every one of the three hiding forms and report
    /// the true depth.
    fn h6_bypass_source(real_depth: usize) -> String {
        use std::fmt::Write as _;
        let mut s = String::from("fn f() {\n");
        for i in 0..real_depth {
            match i % 3 {
                0 => s.push_str("let _ = \"}\";\n{\n"),
                1 => s.push_str("/* } */\n{\n"),
                _ => s.push_str("// }\n{\n"),
            }
        }
        for _ in 0..real_depth {
            s.push_str("}\n");
        }
        s.push_str("}\n");
        let _ = write!(s, "// real_depth = {real_depth}");
        s
    }

    /// A realistic, shallow function whose STRINGS and COMMENTS are dense
    /// with brace characters (mirroring genuine patterns like JSON-shaped
    /// string literals, ASCII-art comments, and doc examples) but whose
    /// ACTUAL structural nesting stays trivially shallow — the "legitimate
    /// file, no false refusal" counterpart to [`h6_bypass_source`].
    fn brace_dense_but_shallow_source() -> &'static str {
        r##"
/// Example: `let cfg = Config { retries: 3 };` -- braces in docs.
// ASCII box: {=====} { nested-looking } comment text, still just a comment.
/* block comment with a } and a { and another }} for good measure */
pub fn build_payload(name: &str) -> String {
    let template = "{\"name\": \"{}\", \"tags\": [\"{a}\", \"{b}\"]}";
    let raw = r#"{ "already": "escaped", "nested": { "deep": true } }"#;
    let byte_ish = b"{{{ not real nesting }}}";
    let marker = '{';
    format!("{template}{raw}{byte_ish:?}{marker}{name}")
}
"##
    }

    // ======================================================================
    // CodeExtractor: surface / new / Default / Clone
    // ======================================================================

    #[test]
    fn surface_reports_versioned_code() {
        assert_eq!(CodeExtractor::new().surface(), Surface::Versioned(VersionedSurface::Code));
    }

    #[test]
    fn surface_is_stable_across_repeated_calls() {
        let extractor = CodeExtractor::new();
        assert_eq!(extractor.surface(), extractor.surface());
    }

    #[test]
    fn code_extractor_implements_default() {
        fn assert_implements_default<T: Default>() {}
        assert_implements_default::<CodeExtractor>();
    }

    #[test]
    // The whole point of this test is to invoke `Default::default()`
    // explicitly and compare its value against `CodeExtractor::new()` —
    // clippy's unit-struct lint would rather this call not exist at all,
    // but that is exactly the trait behaviour under test here.
    #[allow(clippy::default_constructed_unit_structs)]
    fn code_extractor_default_equals_new() {
        // `CodeExtractor` carries no state of its own (`repo: &RepoAt` is
        // now `extract`'s own per-call parameter — see this module's own
        // "as-built amendment" doc), so every value it can ever hold is
        // observably identical.
        assert_eq!(CodeExtractor::default(), CodeExtractor::new());
    }

    #[test]
    // The whole point of this test is to invoke `Clone::clone()` explicitly
    // and compare its value against the original — clippy's `Copy`-type
    // lint would rather this call not exist at all, but proving `Clone`
    // (not merely `Copy`) still produces an equal value is exactly what
    // this test exists to check.
    #[allow(clippy::clone_on_copy)]
    fn code_extractor_is_clone_and_produces_an_equal_value() {
        let a = CodeExtractor::new();
        let b = a.clone();
        assert_eq!(a, b);
    }

    #[test]
    fn code_extractor_is_copy_and_produces_an_equal_value() {
        // `CodeExtractor` carries no state of its own (the workspace root
        // it walks is `extract`'s own `repo: &RepoAt` parameter, derived
        // fresh on every call — see this module's own "as-built amendment"
        // doc), so it is `Copy` again: copying still produces an
        // observably identical value, and every two `CodeExtractor`
        // instances are always equal to one another.
        let a = CodeExtractor::new();
        let b = a;
        assert_eq!(a, b);
    }

    // ======================================================================
    // Helper: qualify
    // ======================================================================

    #[test]
    fn qualify_empty_mod_path_returns_bare_name() {
        assert_eq!(qualify(&[], "admit"), "admit");
    }

    #[test]
    fn qualify_single_segment_mod_path() {
        assert_eq!(qualify(&["inner".to_string()], "admit"), "inner::admit");
    }

    #[test]
    fn qualify_multi_segment_mod_path() {
        let path = vec!["a".to_string(), "b".to_string()];
        assert_eq!(qualify(&path, "deep"), "a::b::deep");
    }

    // ======================================================================
    // Helper: type_base_name
    // ======================================================================

    #[test]
    fn type_base_name_simple_path() {
        let ty: syn::Type = syn::parse_str("RepoAt").expect("parses");
        assert_eq!(type_base_name(&ty), "RepoAt");
    }

    #[test]
    fn type_base_name_generic_path_folds_arguments_into_the_discriminant() {
        // Two different instantiations of one generic type are two different
        // inherent-impl surfaces — the discriminant must keep them apart,
        // mirroring `trait_discriminant`'s own generic-argument folding.
        let a: syn::Type = syn::parse_str("Vec<Foo>").expect("parses");
        let b: syn::Type = syn::parse_str("Vec<Bar>").expect("parses");
        let base_a = type_base_name(&a);
        let base_b = type_base_name(&b);
        assert!(base_a.starts_with("Vec"), "the last segment's ident still leads the discriminant, got {base_a:?}");
        assert_ne!(base_a, base_b, "differently-parameterized self types must never share a discriminant");
        assert_eq!(base_a, type_base_name(&syn::parse_str::<syn::Type>("Vec<Foo>").expect("parses")), "deterministic");
    }

    #[test]
    fn type_base_name_module_qualified_path_uses_last_segment() {
        let ty: syn::Type = syn::parse_str("std::vec::Vec").expect("parses");
        assert_eq!(type_base_name(&ty), "Vec");
    }

    #[test]
    fn type_base_name_reference_type_falls_back_to_a_nonempty_string() {
        let ty: syn::Type = syn::parse_str("&Foo").expect("parses");
        assert!(!type_base_name(&ty).is_empty());
    }

    #[test]
    fn type_base_name_tuple_type_falls_back_to_a_nonempty_string() {
        let ty: syn::Type = syn::parse_str("(A, B)").expect("parses");
        assert!(!type_base_name(&ty).is_empty());
    }

    // ======================================================================
    // Helper: should_skip_dir_name
    // ======================================================================

    #[test]
    fn should_skip_dir_name_dotdir_is_skipped() {
        assert!(should_skip_dir_name(".git"));
    }

    #[test]
    fn should_skip_dir_name_target_is_skipped() {
        assert!(should_skip_dir_name("target"));
    }

    #[test]
    fn should_skip_dir_name_node_modules_is_skipped() {
        assert!(should_skip_dir_name("node_modules"));
    }

    #[test]
    fn should_skip_dir_name_plain_crate_dir_is_not_skipped() {
        assert!(!should_skip_dir_name("src"));
    }

    #[test]
    fn should_skip_dir_name_plain_rs_file_name_is_not_skipped() {
        assert!(!should_skip_dir_name("lib.rs"));
    }

    // ======================================================================
    // Helper: repo_relative
    // ======================================================================

    #[test]
    fn repo_relative_strips_the_workspace_root_prefix() {
        let root = Path::new("/repo");
        let abs = Path::new("/repo/crates/x/src/lib.rs");
        assert_eq!(repo_relative(root, abs), "crates/x/src/lib.rs");
    }

    #[test]
    fn repo_relative_falls_back_to_the_full_path_when_not_prefixed() {
        let root = Path::new("/repo");
        let abs = Path::new("/elsewhere/lib.rs");
        assert_eq!(repo_relative(root, abs), "/elsewhere/lib.rs");
    }

    #[test]
    fn repo_relative_never_returns_a_windows_style_backslash() {
        let root = Path::new("/repo");
        let abs = Path::new("/repo/a\\b.rs");
        assert!(!repo_relative(root, abs).contains('\\'));
    }

    #[test]
    fn qualify_name_containing_underscores_is_untouched_when_mod_path_is_empty() {
        assert_eq!(qualify(&[], "long_fn_name"), "long_fn_name");
    }

    #[test]
    fn type_base_name_deeply_qualified_path_still_uses_only_the_last_segment() {
        let ty: syn::Type = syn::parse_str("a::b::c::d::Target").expect("parses");
        assert_eq!(type_base_name(&ty), "Target");
    }

    // ======================================================================
    // extract_file_structural: one anchor per fn/struct/enum/trait/mod (R5)
    // ======================================================================

    #[test]
    fn free_function_yields_a_fn_anchor() {
        let s = efs("x.rs", "pub fn hello() {}\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "hello" && matches!(a.locator().kind, AnchorKind::Fn)));
    }

    #[test]
    fn struct_item_yields_a_struct_anchor() {
        let s = efs("x.rs", "pub struct Foo;\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "Foo" && matches!(a.locator().kind, AnchorKind::Struct)));
    }

    #[test]
    fn enum_item_yields_an_enum_anchor() {
        let s = efs("x.rs", "pub enum Bar { A, B }\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "Bar" && matches!(a.locator().kind, AnchorKind::Enum)));
    }

    #[test]
    fn trait_item_yields_a_trait_anchor_and_registers_its_bare_name() {
        let s = efs("x.rs", "pub trait Thing {}\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "Thing" && matches!(a.locator().kind, AnchorKind::Trait)));
        assert_eq!(s.trait_defs.get("Thing").map(Vec::len), Some(1));
    }

    #[test]
    fn mod_declaration_without_content_yields_a_mod_anchor() {
        let s = efs("x.rs", "mod other;\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "other" && matches!(a.locator().kind, AnchorKind::Mod)));
        assert_eq!(s.anchors.len(), 1, "a bare `mod other;` declaration must yield exactly its own Mod anchor");
    }

    #[test]
    fn inline_mod_yields_a_mod_anchor_and_recurses_into_its_contents() {
        let s = efs("x.rs", "mod inner { pub fn deep() {} }\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "inner" && matches!(a.locator().kind, AnchorKind::Mod)));
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "inner::deep" && matches!(a.locator().kind, AnchorKind::Fn)));
    }

    #[test]
    fn nested_mod_two_levels_deep_qualifies_correctly() {
        let s = efs("x.rs", "mod a { mod b { pub fn deep() {} } }\n").expect("parses");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name == "a::b::deep"));
    }

    #[test]
    fn inherent_impl_block_yields_an_implblock_anchor_with_no_trait() {
        let s = efs("x.rs", "pub struct A;\nimpl A {}\n").expect("parses");
        let impl_anchor = s.anchors.iter().find(|a| matches!(a.locator().kind, AnchorKind::ImplBlock { .. })).expect("an ImplBlock anchor");
        match &impl_anchor.locator().kind {
            AnchorKind::ImplBlock { self_ty, trait_ } => {
                assert_eq!(self_ty, "A");
                assert!(trait_.is_none());
            }
            other => panic!("expected ImplBlock, got {other:?}"),
        }
    }

    #[test]
    fn trait_impl_block_records_the_trait_name_in_the_kind() {
        let s = efs("x.rs", "pub struct A;\nimpl Greet for A {}\n").expect("parses");
        let impl_anchor = s.anchors.iter().find(|a| matches!(a.locator().kind, AnchorKind::ImplBlock { .. })).expect("an ImplBlock anchor");
        match &impl_anchor.locator().kind {
            AnchorKind::ImplBlock { trait_, .. } => assert_eq!(trait_.as_deref(), Some("Greet")),
            other => panic!("expected ImplBlock, got {other:?}"),
        }
    }

    #[test]
    fn impl_trait_refs_records_the_bare_trait_name_for_a_trait_impl() {
        let s = efs("x.rs", "pub trait Thing {}\npub struct A;\nimpl Thing for A {}\n").expect("parses");
        assert_eq!(s.impl_trait_refs.len(), 1);
        assert_eq!(s.impl_trait_refs[0].1, "Thing");
    }

    #[test]
    fn inherent_impl_never_registers_an_impl_trait_ref() {
        let s = efs("x.rs", "pub struct A;\nimpl A {}\n").expect("parses");
        assert!(s.impl_trait_refs.is_empty());
    }

    #[test]
    fn impl_method_yields_a_method_anchor_carrying_self_ty() {
        let s = efs("x.rs", "pub struct A;\nimpl A { pub fn go() {} }\n").expect("parses");
        let method = s
            .anchors
            .iter()
            .find(|a| matches!(&a.locator().kind, AnchorKind::Method { .. }) && a.locator().normalized_name == "go")
            .expect("a Method anchor named go");
        match &method.locator().kind {
            AnchorKind::Method { self_ty, trait_ } => {
                assert_eq!(self_ty, "A");
                assert!(trait_.is_none());
            }
            other => panic!("expected Method, got {other:?}"),
        }
    }

    #[test]
    fn inherent_impls_on_differently_parameterized_generics_never_collide() {
        // `impl MyState<StateA>` and `impl MyState<StateB>` are two distinct
        // inherent-impl surfaces sharing one whole-file content_digest —
        // colliding AnchorIds would make merge_anchor silently absorb the
        // second `advance` as an identical re-derivation, leaving one real
        // method unqueryable (the trait side already folds generic
        // arguments into its discriminant for exactly this reason).
        let source = "pub struct StateA;\npub struct StateB;\npub struct MyState<S> { _s: S }\n\
                      impl MyState<StateA> { pub fn advance(&self) {} }\n\
                      impl MyState<StateB> { pub fn advance(&self) {} }\n";
        let s = efs("x.rs", source).expect("parses");
        let advance_ids: BTreeSet<_> = s
            .anchors
            .iter()
            .filter(|a| matches!(&a.locator().kind, AnchorKind::Method { .. }) && a.locator().normalized_name == "advance")
            .map(crate::anchor::Anchor::id)
            .collect();
        assert_eq!(advance_ids.len(), 2, "both parameterizations' `advance` methods must keep distinct AnchorIds");
    }

    // ======================================================================
    // R5: only fn/struct/enum/trait/impl/mod ever get an anchor.
    // ======================================================================

    #[test]
    fn use_import_produces_no_anchor() {
        let s = efs("x.rs", "use std::fmt::Display;\nfn only() {}\n").expect("parses");
        assert_eq!(s.anchors.len(), 1, "a `use` import must never become an anchor");
    }

    #[test]
    fn const_and_static_items_produce_no_anchor() {
        let s = efs("x.rs", "const X: u32 = 1;\nstatic Y: u32 = 2;\nfn z() {}\n").expect("parses");
        assert_eq!(s.anchors.len(), 1);
    }

    #[test]
    fn type_alias_item_produces_no_anchor() {
        let s = efs("x.rs", "type Alias = u32;\nfn z() {}\n").expect("parses");
        assert_eq!(s.anchors.len(), 1);
    }

    #[test]
    fn empty_source_yields_zero_anchors() {
        let s = efs("x.rs", "// just a comment\n").expect("parses");
        assert!(s.anchors.is_empty());
    }

    // ======================================================================
    // R6: no call-graph, no `use` edges — the per-file layer never produces
    // anything beyond the item anchors themselves.
    // ======================================================================

    #[test]
    fn r6_a_function_call_in_a_body_produces_no_extra_anchor() {
        let s = efs("x.rs", "fn helper() {}\nfn caller() { helper(); }\n").expect("parses");
        assert_eq!(s.anchors.len(), 2, "calling helper() from caller() must not manufacture a third anchor or edge");
    }

    #[test]
    fn r6_a_method_body_calling_another_method_produces_no_extra_anchor() {
        let s = efs("x.rs", "pub struct A;\nimpl A { pub fn a(&self) { self.b(); } pub fn b(&self) {} }\n").expect("parses");
        // Exactly: 1 Struct + 1 ImplBlock + 2 Method anchors — the a()/b()
        // call inside a()'s body must never manufacture a fifth anchor or
        // any edge.
        assert_eq!(s.anchors.len(), 4);
    }

    // ======================================================================
    // R8: the impl-type discriminant.
    // ======================================================================

    #[test]
    fn r8_two_methods_new_under_different_impls_get_distinct_ids() {
        let s = efs("x.rs", "pub struct A;\npub struct B;\nimpl A { pub fn new() -> Self { A } }\nimpl B { pub fn new() -> Self { B } }\n").expect("parses");
        let ids: Vec<_> = s
            .anchors
            .iter()
            .filter(|a| a.locator().normalized_name == "new" && matches!(a.locator().kind, AnchorKind::Method { .. }))
            .map(crate::anchor::Anchor::id)
            .collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn r8_free_fn_new_and_method_new_are_distinct() {
        let s = efs("x.rs", "pub fn new() {}\npub struct A;\nimpl A { pub fn new() -> Self { A } }\n").expect("parses");
        let free_fn = s.anchors.iter().find(|a| matches!(a.locator().kind, AnchorKind::Fn)).expect("a free fn anchor");
        let method = s.anchors.iter().find(|a| matches!(a.locator().kind, AnchorKind::Method { .. })).expect("a method anchor");
        assert_ne!(free_fn.id(), method.id());
    }

    #[test]
    fn r8_same_method_name_different_trait_yields_distinct_ids() {
        let s = efs("x.rs", "pub struct A;\nimpl Display for A { fn fmt(&self) {} }\nimpl Debug for A { fn fmt(&self) {} }\n").expect("parses");
        let ids: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "fmt").map(crate::anchor::Anchor::id).collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn r8_qualified_self_ty_disambiguates_same_named_struct_in_different_inline_mods() {
        let s = efs("x.rs", "mod a { pub struct Foo; impl Foo { pub fn go() {} } }\nmod b { pub struct Foo; impl Foo { pub fn go() {} } }\n").expect("parses");
        let ids: Vec<_> = s
            .anchors
            .iter()
            .filter(|a| a.locator().normalized_name == "go" && matches!(a.locator().kind, AnchorKind::Method { .. }))
            .map(crate::anchor::Anchor::id)
            .collect();
        assert_eq!(ids.len(), 2, "expected exactly two `go` method anchors");
        assert_ne!(ids[0], ids[1], "a::Foo::go and b::Foo::go must not collide");
    }

    // ======================================================================
    // Split-impl (multiple impl blocks, same self_ty/trait) disambiguation.
    // ======================================================================

    #[test]
    fn two_impl_blocks_for_the_same_self_ty_get_distinct_ids() {
        let s = efs("x.rs", "pub struct Foo;\nimpl Foo { pub fn a() {} }\nimpl Foo { pub fn b() {} }\n").expect("parses");
        let impl_ids: Vec<_> = s.anchors.iter().filter(|a| matches!(a.locator().kind, AnchorKind::ImplBlock { .. })).map(crate::anchor::Anchor::id).collect();
        assert_eq!(impl_ids.len(), 2);
        assert_ne!(impl_ids[0], impl_ids[1]);
    }

    #[test]
    fn split_impl_ordinal_naming_is_stable_across_two_parses_of_identical_source() {
        let source = "pub struct Foo;\nimpl Foo { pub fn a() {} }\nimpl Foo { pub fn b() {} }\n";
        let s1 = efs("x.rs", source).expect("parses");
        let s2 = efs("x.rs", source).expect("parses");
        assert_eq!(s1.anchors, s2.anchors);
    }

    // ======================================================================
    // content_digest.
    // ======================================================================

    #[test]
    fn content_digest_changes_when_the_fn_body_changes() {
        let a = efs("x.rs", "fn f() { 1; }\n").expect("parses");
        let b = efs("x.rs", "fn f() { 2; }\n").expect("parses");
        assert_ne!(a.anchors[0].content_digest(), b.anchors[0].content_digest());
    }

    #[test]
    fn content_digest_is_stable_for_identical_source() {
        let a = efs("x.rs", "fn f() { 1; }\n").expect("parses");
        let b = efs("x.rs", "fn f() { 1; }\n").expect("parses");
        assert_eq!(a.anchors[0].content_digest(), b.anchors[0].content_digest());
    }

    #[test]
    fn content_digest_never_equals_the_raw_source_path_bytes() {
        let s = efs("crates/x/src/lib.rs", "fn f() {}\n").expect("parses");
        let anchor = &s.anchors[0];
        assert_ne!(&anchor.content_digest()[..], anchor.source_path().as_bytes());
    }

    #[test]
    fn content_digest_is_32_bytes() {
        let s = efs("x.rs", "fn f() {}\n").expect("parses");
        assert_eq!(s.anchors[0].content_digest().len(), 32);
    }

    #[test]
    fn content_digest_matches_the_crate_wide_whole_file_raw_bytes_formula() {
        let source = "fn f() {}\n";
        let s = efs("x.rs", source).expect("parses");
        assert_eq!(*s.anchors[0].content_digest(), crate::anchor::content_digest_of_region(source.as_bytes(), None));
    }

    #[test]
    fn content_digest_is_shared_by_every_anchor_derived_from_the_same_file() {
        let source = "pub struct Foo;\nimpl Foo { pub fn a() {} }\nimpl Foo { pub fn b() {} }\n";
        let s = efs("x.rs", source).expect("parses");
        assert!(s.anchors.len() > 1, "sanity: this fixture must produce more than one anchor");
        let first_digest = s.anchors[0].content_digest();
        assert!(
            s.anchors.iter().all(|a| a.content_digest() == first_digest),
            "content_digest is a whole-file rule -- every anchor from one file shares one value"
        );
    }

    #[test]
    fn content_digest_changes_when_an_unrelated_item_in_the_same_file_changes() {
        // The deliberate, accepted over-reporting consequence: a mutation
        // to a DIFFERENT item in the same file still changes every OTHER
        // anchor's own content_digest in that file too -- conservative
        // (never under-reporting), never fatal.
        let a = efs("x.rs", "fn f() {}\nfn g() {}\n").expect("parses");
        let b = efs("x.rs", "fn f() {}\nfn g() { 1; }\n").expect("parses");
        let f_a = a.anchors.iter().find(|x| x.locator().normalized_name == "f").expect("f present");
        let f_b = b.anchors.iter().find(|x| x.locator().normalized_name == "f").expect("f present");
        assert_ne!(
            f_a.content_digest(),
            f_b.content_digest(),
            "editing `g` must still change `f`'s content_digest -- both share the same derivation_path/span (the whole file)"
        );
    }

    #[test]
    fn content_digest_derivation_span_is_none_matching_the_whole_file_content_digest_convention() {
        let s = efs("x.rs", "fn f() {}\n").expect("parses");
        assert!(s.anchors[0].derivation_span().is_none());
    }

    // ======================================================================
    // source_span / structural anchor fields.
    // ======================================================================

    #[test]
    fn every_anchor_source_span_is_honestly_none_never_a_fabricated_placeholder() {
        // `syn`'s span line/column accessors need `proc-macro2`'s
        // `span-locations` feature, which this crate's frozen `Cargo.toml`
        // (a different fiber's lease) does not enable. `make_anchor` never
        // invents a `(0, 0)` stand-in — see its own doc comment.
        let s = efs("x.rs", "fn f() {}\nstruct S;\n").expect("parses");
        assert!(!s.anchors.is_empty());
        assert!(s.anchors.iter().all(|a| a.source_span().is_none()));
    }

    #[test]
    fn every_anchor_derivation_span_is_also_honestly_none() {
        let s = efs("x.rs", "fn f() {}\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.derivation_span().is_none()));
    }

    #[test]
    fn source_path_is_populated_and_matches_module_path_for_every_anchor() {
        let s = efs("crates/x/src/lib.rs", "fn f() {}\nstruct S;\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.source_path() == "crates/x/src/lib.rs" && a.locator().module_path == a.source_path()));
    }

    #[test]
    fn derivation_path_matches_source_path_for_every_code_anchor() {
        // The Code surface's `derivation_path`/`source_path` legitimately
        // agree (unlike, e.g., a census node) — see `make_anchor`'s own
        // doc comment.
        let s = efs("crates/x/src/lib.rs", "fn f() {}\nstruct S;\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.derivation_path() == a.source_path()));
    }

    #[test]
    fn every_anchor_has_versioned_code_surface() {
        let s = efs("x.rs", "fn f() {}\nstruct S;\ntrait T {}\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.locator().surface == Surface::Versioned(VersionedSurface::Code)));
    }

    #[test]
    fn every_anchor_has_exact_confidence() {
        let s = efs("x.rs", "fn f() {}\nstruct S;\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.confidence() == Confidence::Exact));
    }

    #[test]
    fn every_anchor_has_code_structural_provenance() {
        let s = efs("x.rs", "fn f() {}\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.provenance() == crate::edge::Provenance::CodeStructural));
    }

    #[test]
    fn every_anchor_id_matches_its_own_locator_anchor_id() {
        let s = efs("x.rs", "fn f() {}\nstruct S;\nenum E { A }\n").expect("parses");
        assert!(s.anchors.iter().all(|a| a.id() == a.locator().anchor_id()));
    }

    // ======================================================================
    // Determinism / distinctness at the file level.
    // ======================================================================

    #[test]
    fn multiple_items_yield_pairwise_distinct_ids() {
        let s = efs("x.rs", "fn f() {}\nstruct S;\nenum E { A }\ntrait T {}\nmod m;\n").expect("parses");
        assert_eq!(s.anchors.len(), 5);
        let ids: BTreeSet<_> = s.anchors.iter().map(crate::anchor::Anchor::id).collect();
        assert_eq!(ids.len(), 5, "five distinct items must yield five distinct anchor ids");
    }

    #[test]
    fn extract_file_structural_is_deterministic_for_identical_source() {
        let source = "fn f() {}\nstruct S;\nimpl S {}\ntrait T {}\nimpl T for S {}\n";
        let a = efs("x.rs", source).expect("parses");
        let b = efs("x.rs", source).expect("parses");
        assert_eq!(a.anchors, b.anchors);
    }

    #[test]
    fn trait_defs_records_the_bare_name_not_the_qualified_name() {
        let s = efs("x.rs", "mod inner { pub trait Thing {} }\n").expect("parses");
        assert!(s.trait_defs.contains_key("Thing"));
        let anchor = s.anchors.iter().find(|a| matches!(a.locator().kind, AnchorKind::Trait)).expect("a trait anchor");
        assert_eq!(anchor.locator().normalized_name, "inner::Thing");
    }

    // ======================================================================
    // Malformed source.
    // ======================================================================

    #[test]
    fn malformed_source_returns_a_parse_error() {
        let result = efs("x.rs", "fn broken( {\n");
        assert!(matches!(result, Err(UltramapError::Parse { .. })));
    }

    #[test]
    fn malformed_source_error_names_the_code_surface() {
        let result = efs("x.rs", "fn broken( {\n");
        match result {
            Err(UltramapError::Parse { surface, .. }) => assert_eq!(surface, "code"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn malformed_source_error_carries_the_file_path() {
        let result = efs("crates/x/src/broken.rs", "fn broken( {\n");
        match result {
            Err(UltramapError::Parse { path, .. }) => assert_eq!(path, "crates/x/src/broken.rs"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    // ======================================================================
    // Full pipeline: CodeExtractor::extract over real scratch git repos
    // (workspace-manifest parsing + fdio integration).
    // ======================================================================

    #[test]
    fn code_extractor_over_a_scratch_repo_finds_a_free_fn() {
        let (_repo, handle) = seed_single_crate_repo("free-fn", "pub fn hello() {}\n");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "hello" && matches!(a.locator().kind, AnchorKind::Fn)));
    }

    #[test]
    fn code_extractor_over_a_scratch_repo_finds_a_struct() {
        let (_repo, handle) = seed_single_crate_repo("struct", "pub struct Foo;\n");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "Foo" && matches!(a.locator().kind, AnchorKind::Struct)));
    }

    #[test]
    fn code_extractor_produces_an_implements_edge_when_the_trait_is_in_workspace() {
        let source = "pub trait Greet { fn greet(&self); }\npub struct Foo;\nimpl Greet for Foo { fn greet(&self) {} }\n";
        let (_repo, handle) = seed_single_crate_repo("impl-edge", source);
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert_eq!(extraction.edges().len(), 1);
        assert_eq!(extraction.edges()[0].rel(), Relation::Implements);
    }

    #[test]
    fn code_extractor_no_edge_when_the_trait_is_not_in_workspace() {
        let (_repo, handle) = seed_single_crate_repo("no-edge", "pub struct A;\nimpl SomeExternalTrait for A {}\n");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert!(extraction.edges().is_empty(), "an unresolved trait must yield no edge, honest");
        assert!(extraction.anchors().iter().any(|a| matches!(a.locator().kind, AnchorKind::ImplBlock { .. })));
    }

    #[test]
    fn code_extractor_extraction_inferred_is_always_empty() {
        let (_repo, handle) = seed_single_crate_repo("inferred-empty", "pub fn f() {}\n");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert!(extraction.inferred().is_empty(), "the Code surface must never populate inferred");
    }

    #[test]
    fn code_extractor_is_deterministic_across_two_full_extracts() {
        let source = "pub struct A;\nimpl A { pub fn new() -> Self { A } }\npub trait T {}\nimpl T for A {}\n";
        let (_repo, handle) = seed_single_crate_repo("determinism", source);
        let first = extract_over(&handle).expect("first extract");
        let second = extract_over(&handle).expect("second extract");
        assert_eq!(first, second);
    }

    #[test]
    fn committed_code_extraction_equals_live_extraction_on_a_clean_tree() {
        let source = "pub trait T {}\npub struct A;\nimpl T for A {}\n";
        let (_repo, handle) = seed_single_crate_repo("committed-clean-parity", source);
        let extractor = CodeExtractor::new();
        let live = extractor.extract(&handle).expect("live extract");
        let committed = extractor.extract_committed(&handle).expect("committed extract");
        assert_eq!(committed, live);
    }

    #[test]
    fn committed_code_extraction_is_immune_to_a_tracked_worktree_source_rewrite() {
        let (repo, handle) = seed_single_crate_repo("committed-source-rewrite", "pub fn committed_only() {}\n");
        let baseline = CodeExtractor::new().extract_committed(&handle).expect("baseline");
        repo.write_file("src/lib.rs", "pub fn attacker_only() {}\n");

        let committed = CodeExtractor::new().extract_committed(&handle).expect("pinned extraction");
        let live = CodeExtractor::new().extract(&handle).expect("live extraction");
        assert_eq!(committed, baseline, "pinned blobs must be invariant under a worktree rewrite");
        assert!(committed.anchors().iter().any(|anchor| anchor.locator().normalized_name == "committed_only"));
        assert!(!committed.anchors().iter().any(|anchor| anchor.locator().normalized_name == "attacker_only"));
        assert!(live.anchors().iter().any(|anchor| anchor.locator().normalized_name == "attacker_only"));
    }

    #[test]
    fn committed_code_extraction_ignores_a_worktree_manifest_that_shrinks_members_to_zero() {
        let (repo, handle) = seed_single_crate_repo("committed-manifest-rewrite", "pub fn committed_only() {}\n");
        repo.write_file("Cargo.toml", "[workspace]\nmembers = []\n");

        let committed = CodeExtractor::new().extract_committed(&handle).expect("pinned extraction");
        let live = CodeExtractor::new().extract(&handle).expect("live extraction");
        assert!(committed.anchors().iter().any(|anchor| anchor.locator().normalized_name == "committed_only"));
        assert!(live.anchors().is_empty(), "characterization: the mutable manifest really does shrink the live graph");
    }

    // A4 F2 — the workspace-member list is COUNT-capped.
    //
    // `is_committed_member_rust_path` matches every tracked path (up to
    // `MAX_TREE_ENTRIES = 1_000_000`) against EVERY declared member. Before this
    // cap an attacker-authored `Cargo.toml` could declare an unbounded member
    // list, turning committed Code extraction — the `lattice ultramap audit`
    // authority path — into an O(members × tracked) hang. The existing
    // file-count/byte budgets bound the extractor's OUTPUT, never this matching
    // COST, so this class is invisible to them.

    fn workspace_manifest_with_member_count(count: usize) -> String {
        let members: Vec<String> = (0..count).map(|i| format!("\"m{i}\"")).collect();
        format!("[workspace]\nmembers = [{}]\n", members.join(", "))
    }

    #[test]
    fn parse_workspace_member_specs_refuses_a_member_list_over_the_cap() {
        let over = MAX_WORKSPACE_MEMBERS + 1;
        let manifest = workspace_manifest_with_member_count(over);
        let err = parse_workspace_member_specs(&manifest, Path::new("Cargo.toml"))
            .expect_err("a member list over the cap must be refused, never matched unbounded against every path");
        match err {
            UltramapError::Parse { reason, .. } => assert!(
                reason.contains("member-count DoS guard") || reason.contains(&over.to_string()),
                "expected the member-count refusal reason, got {reason:?}"
            ),
            other => panic!("expected a Parse refusal, got {other:?}"),
        }
    }

    #[test]
    fn parse_workspace_member_specs_admits_a_member_list_exactly_at_the_cap() {
        // The cap must reject hostile floods WITHOUT rejecting a large-but-legit
        // monorepo: exactly `MAX_WORKSPACE_MEMBERS` valid members are admitted.
        let manifest = workspace_manifest_with_member_count(MAX_WORKSPACE_MEMBERS);
        let specs = parse_workspace_member_specs(&manifest, Path::new("Cargo.toml"))
            .expect("a member list exactly at the cap must still be admitted");
        assert_eq!(specs.len(), MAX_WORKSPACE_MEMBERS);
    }

    #[test]
    fn parse_workspace_member_specs_counts_the_cap_over_declared_members_not_the_implicit_dot() {
        // A4-confirm regression (gpt-lens4 LOW): a hybrid `[workspace]`+`[package]`
        // root pushes one implicit `.` member. A manifest declaring EXACTLY
        // MAX_WORKSPACE_MEMBERS authored members must not be tipped over the cap
        // by that implementation-generated bookkeeping entry.
        let mut manifest = workspace_manifest_with_member_count(MAX_WORKSPACE_MEMBERS);
        manifest.push_str("[package]\nname = \"root\"\nversion = \"0.0.0\"\n");
        let specs = parse_workspace_member_specs(&manifest, Path::new("Cargo.toml"))
            .expect("a hybrid manifest with exactly the cap in explicit members must still be admitted");
        // MAX authored members plus the implicit `.` the hybrid root contributes.
        assert_eq!(specs.len(), MAX_WORKSPACE_MEMBERS + 1);
        assert!(specs.iter().any(|member| member == "."), "the hybrid root's implicit `.` must be present");
    }

    #[test]
    fn parse_workspace_member_specs_counts_explicit_dot_entries_as_declared_members() {
        // A4C-forgery MEDIUM: filtering by value (`member != "."`) excluded
        // attacker-authored explicit dot entries as well as the single implicit
        // hybrid-root dot. A 16 MiB manifest could therefore inflate the parsed
        // Vec far beyond the 4096-entry cardinality guard. Record the authored
        // length before appending the implicit dot so explicit duplicates fail.
        let over = MAX_WORKSPACE_MEMBERS + 1;
        let explicit_dots = std::iter::repeat_n("\".\"", over).collect::<Vec<_>>().join(", ");
        let manifest = format!("[workspace]\nmembers = [{explicit_dots}]\n[package]\nname = \"root\"\nversion = \"0.0.0\"\n");
        let err = parse_workspace_member_specs(&manifest, Path::new("Cargo.toml"))
            .expect_err("explicit dot entries are authored members and must consume the cardinality budget");
        match err {
            UltramapError::Parse { reason, .. } => assert!(
                reason.contains("member-count DoS guard") || reason.contains(&over.to_string()),
                "expected the explicit-dot member-count refusal, got {reason:?}"
            ),
            other => panic!("expected a Parse refusal, got {other:?}"),
        }
    }

    // A4-confirm F2b — the member-vs-path MATCH WORK is hard-bounded.
    //
    // Capping the member COUNT alone leaves the DoS: cost is members x candidate
    // `.rs` paths, so even at the count cap (4096 x up to 1_000_000) a crafted
    // committed Cargo.toml stalls `lattice ultramap audit` for minutes (a
    // benchmark-backed cross-family confirmation FAIL). `read_committed_member_rs_blobs`
    // charges each `.rs` candidate against `MAX_MEMBER_MATCH_OPS` and refuses the
    // instant the running product exceeds it. These drive that production funnel
    // with a tiny injected budget (the real constant is far too large to trip in
    // a unit test) — a refactor dropping the budget check fails here.

    #[test]
    fn read_committed_member_rs_blobs_refuses_when_the_match_work_exceeds_the_budget() {
        // A committed repo with a real `.rs` file, matched against members that do
        // NOT contain it, so every `.rs` candidate iterates the whole member list.
        let (_repo, handle) = seed_single_crate_repo("member-match-budget-trip", "pub fn f() {}\n");
        let members = vec![PathBuf::from("no-match-a"), PathBuf::from("no-match-b"), PathBuf::from("no-match-c")];
        // Budget 2 < member_count 3, so the first `.rs` candidate (src/lib.rs)
        // already overruns it.
        let err = read_committed_member_rs_blobs(&handle, &members, 2)
            .expect_err("member-matching over the work budget must be refused, never run unbounded");
        match err {
            UltramapError::Parse { reason, .. } => assert!(
                reason.contains("member-matching exceeded") || reason.contains("DoS guard"),
                "expected the match-work refusal reason, got {reason:?}"
            ),
            other => panic!("expected a Parse refusal, got {other:?}"),
        }
    }

    #[test]
    fn read_committed_member_rs_blobs_admits_a_normal_repo_under_a_generous_budget() {
        // The work budget must bound hostile floods WITHOUT rejecting a normal
        // repo: one `.rs` file under the `.` member, generous budget, is admitted.
        let (_repo, handle) = seed_single_crate_repo("member-match-budget-ok", "pub fn f() {}\n");
        let members = vec![PathBuf::from(".")];
        let files = read_committed_member_rs_blobs(&handle, &members, MAX_MEMBER_MATCH_OPS)
            .expect("a normal repo under a generous match-work budget must be admitted");
        assert!(
            files.iter().any(|(path, _)| path == "src/lib.rs"),
            "the committed src/lib.rs must be extracted, got {:?}",
            files.iter().map(|(p, _)| p).collect::<Vec<_>>()
        );
    }

    #[test]
    fn code_extractor_as_of_matches_repo_head() {
        let (_repo, handle) = seed_single_crate_repo("as-of", "pub fn f() {}\n");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert_eq!(extraction.as_of(), handle.head());
    }

    #[test]
    fn code_extractor_malformed_rs_file_returns_a_parse_error() {
        let (_repo, handle) = seed_single_crate_repo("malformed-pipeline", "fn broken( {\n");
        let result = extract_over(&handle);
        assert!(matches!(result, Err(UltramapError::Parse { .. })));
    }

    #[test]
    // H1: member discovery no longer shells `cargo metadata`, so a missing
    // manifest now surfaces as an honest `Io` (the file genuinely could not
    // be read), never a `Git` error -- there is no git operation involved
    // in this extractor's discovery path at all.
    fn code_extractor_missing_cargo_toml_returns_an_io_error() {
        let repo = ScratchRepo::new("no-manifest");
        repo.init();
        repo.write_file("README.md", "hello\n");
        repo.commit("seed, no manifest");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let result = extract_over(&handle);
        assert!(matches!(result, Err(UltramapError::Io { .. })), "got {result:?}");
    }

    #[test]
    fn code_extractor_zero_workspace_members_yields_an_empty_extraction() {
        let repo = ScratchRepo::new("zero-members");
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = []\n");
        repo.commit("seed empty workspace");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert!(extraction.anchors().is_empty());
        assert!(extraction.edges().is_empty());
    }

    #[test]
    fn code_extractor_skips_the_target_directory() {
        let repo = ScratchRepo::new("skip-target");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("src/lib.rs", "pub fn real() {}\n");
        repo.write_file("target/debug/build/generated.rs", "pub fn fake() {}\n");
        repo.commit("seed with target dir");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let extraction = extract_over(&handle).expect("extract succeeds");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "real"));
        assert!(!extraction.anchors().iter().any(|a| a.locator().normalized_name == "fake"), "a `target/` artifact must never be extracted");
    }

    #[test]
    fn code_extractor_refuses_a_symlinked_source_file() {
        let repo = ScratchRepo::new("symlink-src");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("src/lib.rs", "pub fn f() {}\n");
        repo.commit("seed base crate");

        let outside = std::env::temp_dir().join(format!("ll-ultramap-code-test-symlink-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside).expect("create outside dir");
        let decoy = outside.join("decoy.rs");
        std::fs::write(&decoy, "pub fn evil() {}\n").expect("seed decoy");
        std::os::unix::fs::symlink(&decoy, repo.path().join("src/evil.rs")).expect("seed attacker symlink");
        repo.commit("attacker adds a symlinked source file");

        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let result = extract_over(&handle);
        assert!(matches!(result, Err(UltramapError::UnsafeTarget { .. })), "expected UnsafeTarget, got {result:?}");
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn code_extractor_same_symbol_name_in_different_files_gets_distinct_ids() {
        let repo = ScratchRepo::new("same-name-diff-files");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("src/lib.rs", "mod other;\npub fn shared_name() {}\n");
        repo.write_file("src/other.rs", "pub fn shared_name() {}\n");
        repo.commit("seed two files with the same fn name");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let extraction = extract_over(&handle).expect("extract succeeds");
        let matches: Vec<_> = extraction.anchors().iter().filter(|a| a.locator().normalized_name == "shared_name").collect();
        assert_eq!(matches.len(), 2, "expected one anchor per file");
        assert_ne!(matches[0].id(), matches[1].id());
        assert_ne!(matches[0].source_path(), matches[1].source_path());
    }

    // ======================================================================
    // cfg-predicate discriminant (AnchorKind::CfgGated): two mutually
    // exclusive #[cfg(...)]-gated same-named siblings must never collide.
    // ======================================================================

    #[test]
    fn cfg_predicate_is_none_for_an_item_with_no_cfg_attribute() {
        let s = efs("x.rs", "pub fn f() {}\n").expect("parses");
        assert!(matches!(s.anchors[0].locator().kind, AnchorKind::Fn), "an ungated fn must keep its plain AnchorKind::Fn, never CfgGated");
    }

    #[test]
    fn cfg_gated_fn_wraps_in_anchor_kind_cfg_gated() {
        let s = efs("x.rs", "#[cfg(target_os = \"linux\")]\npub fn only_linux() {}\n").expect("parses");
        let anchor = s.anchors.iter().find(|a| a.locator().normalized_name == "only_linux").expect("anchor present");
        assert!(matches!(&anchor.locator().kind, AnchorKind::CfgGated { base, .. } if matches!(**base, AnchorKind::Fn)));
    }

    #[test]
    fn cfg_gated_mutually_exclusive_fn_pair_never_collides() {
        // The exact real-repo defect class this fix closes:
        // `#[cfg(target_os = "linux")] fn verify_peer_uid` /
        // `#[cfg(not(target_os = "linux"))] fn verify_peer_uid` in one file
        // must yield two distinct anchors, never one collapsed AnchorId.
        let source = "#[cfg(target_os = \"linux\")]\npub fn verify_peer_uid() { 1; }\n\
                      #[cfg(not(target_os = \"linux\"))]\npub fn verify_peer_uid() { 2; }\n";
        let s = efs("socket.rs", source).expect("parses");
        let matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "verify_peer_uid").collect();
        assert_eq!(matches.len(), 2, "both cfg-gated definitions must be discovered");
        assert_ne!(matches[0].id(), matches[1].id(), "mutually exclusive cfg predicates must yield distinct AnchorIds");
        // `content_digest` is now a whole-FILE raw-byte hash (the crate-wide
        // re-derivable rule, see `extract_file_structural`'s own doc), so
        // two anchors sharing one source file legitimately share one
        // `content_digest` too, even though (asserted above) their
        // `AnchorId`s never collide -- identity and drift-fingerprint are
        // deliberately independent axes.
        assert_eq!(
            matches[0].content_digest(),
            matches[1].content_digest(),
            "both cfg-gated anchors were derived from the SAME file, so they share one file-level content_digest"
        );
    }

    #[test]
    fn cfg_gated_struct_never_collides_with_its_sibling() {
        let source = "#[cfg(unix)]\npub struct Handle(u32);\n#[cfg(not(unix))]\npub struct Handle(u64);\n";
        let s = efs("x.rs", source).expect("parses");
        let matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "Handle").collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].id(), matches[1].id());
    }

    #[test]
    fn cfg_gated_impl_block_and_method_never_collide() {
        // Mirrors the real-repo `authenticated_peer_actor` shape: two
        // `impl` blocks for the same inherent self_ty, each cfg-gated,
        // each defining a same-named method.
        let source = "pub struct A;\n\
                      #[cfg(unix)]\nimpl A { pub fn go() { 1; } }\n\
                      #[cfg(not(unix))]\nimpl A { pub fn go() { 2; } }\n";
        let s = efs("x.rs", source).expect("parses");
        let impl_matches: Vec<_> = s
            .anchors
            .iter()
            .filter(|a| matches!(a.locator().kind, AnchorKind::CfgGated { .. }) && matches!(a.locator().normalized_name.as_str(), n if n.starts_with("impl#")))
            .collect();
        assert_eq!(impl_matches.len(), 2, "both cfg-gated impl blocks must be discovered");
        assert_ne!(impl_matches[0].id(), impl_matches[1].id());
        let method_matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "go").collect();
        assert_eq!(method_matches.len(), 2, "both cfg-gated go() methods must be discovered");
        assert_ne!(method_matches[0].id(), method_matches[1].id(), "mutually exclusive cfg predicates must yield distinct method AnchorIds");
    }

    #[test]
    fn cfg_gated_trait_never_collides_with_its_sibling() {
        let source = "#[cfg(unix)]\npub trait Marker {}\n#[cfg(not(unix))]\npub trait Marker {}\n";
        let s = efs("x.rs", source).expect("parses");
        let matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "Marker").collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].id(), matches[1].id());
    }

    #[test]
    fn cfg_gated_enum_never_collides_with_its_sibling() {
        let source = "#[cfg(unix)]\npub enum E { A }\n#[cfg(not(unix))]\npub enum E { B }\n";
        let s = efs("x.rs", source).expect("parses");
        let matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "E").collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].id(), matches[1].id());
    }

    #[test]
    fn cfg_gated_mod_never_collides_with_its_sibling() {
        let source = "#[cfg(unix)]\nmod platform { pub fn f() {} }\n#[cfg(not(unix))]\nmod platform { pub fn f() {} }\n";
        let s = efs("x.rs", source).expect("parses");
        let matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "platform").collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].id(), matches[1].id());
    }

    #[test]
    fn cfg_gated_kind_is_deterministic_across_two_parses() {
        let source = "#[cfg(target_os = \"linux\")]\npub fn f() {}\n";
        let a = efs("x.rs", source).expect("parses");
        let b = efs("x.rs", source).expect("parses");
        assert_eq!(a.anchors, b.anchors, "identical cfg-gated source must parse byte-identically twice");
    }

    #[test]
    fn cfg_gated_full_pipeline_over_a_scratch_repo_yields_distinct_ids() {
        let source = "#[cfg(target_os = \"linux\")]\npub fn verify_peer_uid() { 1; }\n\
                      #[cfg(not(target_os = \"linux\"))]\npub fn verify_peer_uid() { 2; }\n";
        let (_repo, handle) = seed_single_crate_repo("cfg-gated-pipeline", source);
        let extraction = extract_over(&handle).expect("extract succeeds");
        let matches: Vec<_> = extraction.anchors().iter().filter(|a| a.locator().normalized_name == "verify_peer_uid").collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].id(), matches[1].id());
    }

    // ======================================================================
    // R8 extension: the trait's generic arguments are part of the
    // discriminant (`impl From<T> for X` for two different `T`s).
    // ======================================================================

    #[test]
    fn generic_trait_impl_distinct_type_args_never_collide() {
        // The exact real-repo defect class this fix closes:
        // `impl From<BayId> for String` / `impl From<LoomId> for String` /
        // ... each defining `fn from` must never collapse onto one
        // AnchorId just because the bare trait name ("From") and self_ty
        // ("String") match.
        let source = "pub struct A;\npub struct B;\nimpl std::convert::From<A> for String { fn from(_: A) -> Self { String::new() } }\n\
                      impl std::convert::From<B> for String { fn from(_: B) -> Self { String::new() } }\n";
        let s = efs("x.rs", source).expect("parses");
        let matches: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name == "from").collect();
        assert_eq!(matches.len(), 2, "both impl From<..> for String methods must be discovered");
        assert_ne!(matches[0].id(), matches[1].id(), "different generic trait arguments must yield distinct AnchorIds");
    }

    #[test]
    fn generic_trait_impl_block_anchors_also_never_collide() {
        let source = "pub struct A;\npub struct B;\nimpl From<A> for String { fn from(_: A) -> Self { String::new() } }\n\
                      impl From<B> for String { fn from(_: B) -> Self { String::new() } }\n";
        let s = efs("x.rs", source).expect("parses");
        let impl_ids: Vec<_> = s.anchors.iter().filter(|a| matches!(a.locator().kind, AnchorKind::ImplBlock { .. })).map(crate::anchor::Anchor::id).collect();
        assert_eq!(impl_ids.len(), 2);
        assert_ne!(impl_ids[0], impl_ids[1]);
    }

    #[test]
    fn generic_trait_impl_still_resolves_the_implements_edge_by_bare_trait_name() {
        // The R6 `Implements` edge resolution path (matching against
        // `trait_defs` by BARE name) must still work even though the
        // identity discriminant now carries the generic arguments too.
        let source = "pub trait Thing<T> {}\npub struct A;\nimpl Thing<u64> for A {}\n";
        let s = efs("x.rs", source).expect("parses");
        assert_eq!(s.impl_trait_refs.len(), 1);
        assert_eq!(s.impl_trait_refs[0].1, "Thing", "impl_trait_refs must still carry the BARE trait name for trait_defs lookup");
    }

    #[test]
    fn generic_trait_impl_non_generic_trait_discriminant_is_unchanged() {
        // A non-generic trait reference must render identically to before
        // this fix (no behavior change for the common, non-generic case).
        let source = "pub struct A;\nimpl std::fmt::Display for A { fn fmt(&self, _: &mut std::fmt::Formatter) -> std::fmt::Result { Ok(()) } }\n";
        let s = efs("x.rs", source).expect("parses");
        let impl_anchor = s.anchors.iter().find(|a| matches!(a.locator().kind, AnchorKind::ImplBlock { .. })).expect("impl anchor");
        match &impl_anchor.locator().kind {
            AnchorKind::ImplBlock { trait_, .. } => assert_eq!(trait_.as_deref(), Some("Display")),
            other => panic!("expected ImplBlock, got {other:?}"),
        }
    }

    #[test]
    fn generic_trait_impl_full_pipeline_over_a_scratch_repo_yields_distinct_ids() {
        let source = "pub struct A;\npub struct B;\nimpl From<A> for String { fn from(_: A) -> Self { String::new() } }\n\
                      impl From<B> for String { fn from(_: B) -> Self { String::new() } }\n";
        let (_repo, handle) = seed_single_crate_repo("generic-trait-impl-pipeline", source);
        let extraction = extract_over(&handle).expect("extract succeeds");
        let matches: Vec<_> = extraction.anchors().iter().filter(|a| a.locator().normalized_name == "from").collect();
        assert_eq!(matches.len(), 2);
        assert_ne!(matches[0].id(), matches[1].id());
    }

    // ======================================================================
    // Real-repo zero-collisions regression (heavy; ignored by default).
    // ======================================================================

    #[ignore = "heavy: walks the whole real habitat workspace via direct workspace-manifest parsing"]
    #[test]
    fn real_repo_full_scan_has_zero_anchor_id_collisions() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo).expect("extract over the real repo");
        let mut by_id: BTreeSet<crate::anchor::AnchorId> = BTreeSet::new();
        let mut collisions: Vec<String> = Vec::new();
        for anchor in extraction.anchors() {
            if !by_id.insert(anchor.id()) {
                collisions.push(format!("{} :: {} :: {:?}", anchor.source_path(), anchor.locator().normalized_name, anchor.locator().kind));
            }
        }
        assert!(collisions.is_empty(), "zero AnchorId collisions expected on the real repo, found: {collisions:?}");
    }

    #[test]
    fn code_extractor_never_leaves_the_scratch_repo_working_tree_dirty() {
        let (repo, handle) = seed_single_crate_repo("non-mutating", "pub fn f() {}\n");
        let _ = extract_over(&handle).expect("extract succeeds");
        let status = repo.run_git(&["status", "--porcelain"]);
        assert!(status.status.success());
        let stdout = String::from_utf8_lossy(&status.stdout);
        // H1: member discovery no longer shells `cargo metadata` at all (it
        // used to be free to deposit a Cargo.lock as a side effect) --
        // this now asserts the write-impossibility law by construction as
        // well as by observation: the extractor must never modify or stage
        // anything tracked.
        assert!(!stdout.lines().any(|l| l.starts_with(" M") || l.starts_with("M ")), "extract() must never modify a tracked file, got:\n{stdout}");
    }

    // ======================================================================
    // discover_member_roots / collect_rs_file_bytes (direct, focused).
    // ======================================================================

    #[test]
    fn discover_member_roots_finds_the_single_package_root() {
        // No [workspace] table at all -- MINIMAL_MANIFEST is a bare
        // [package] manifest, so this exercises cargo's own IMPLICIT
        // single-package-workspace default (H1 amendment).
        let (repo, _handle) = seed_single_crate_repo("discover-roots", "pub fn f() {}\n");
        let roots = discover_member_roots(repo.path()).expect("workspace-manifest parse succeeds");
        assert_eq!(roots, vec![repo.path().canonicalize().expect("canonicalize")]);
    }

    #[test]
    fn discover_member_roots_refuses_a_fifo_workspace_manifest_without_blocking() {
        // Session-B CONFIRMATION-round SHO residual (R-cov, MEDIUM), verbatim
        // vector, pinned AT THE CALL SITE: `fdio` unit tests already proved the
        // funnel refuses a FIFO, but nothing proved `discover_member_roots`
        // actually reaches that funnel. A FIFO at the workspace-root manifest
        // must be REFUSED promptly, never block workspace discovery at open(2)
        // waiting for a writer that will never come. The test itself is the
        // no-hang proof: under the pre-fix path-based `read_to_string` it would
        // never return.
        let repo = ScratchRepo::new("discover-roots-fifo-manifest");
        repo.init();
        let manifest = repo.path().join("Cargo.toml");
        let status = std::process::Command::new("mkfifo")
            .arg(&manifest)
            .status()
            .expect("spawn mkfifo");
        assert!(status.success(), "mkfifo must succeed to seed the fixture");
        match discover_member_roots(repo.path()) {
            Err(UltramapError::UnsafeTarget { path }) => assert!(path.ends_with("Cargo.toml"), "the refusal must name the manifest, got {path}"),
            other => panic!("expected UnsafeTarget for a FIFO workspace manifest, got {other:?}"),
        }
    }

    #[test]
    fn discover_member_roots_refuses_a_symlinked_workspace_manifest_and_never_reads_through_it() {
        // Same confirmation-round residual, second verbatim vector: a symlinked
        // workspace manifest must be refused (O_NOFOLLOW), not silently followed
        // to a manifest the repo does not actually contain -- which would let an
        // attacker redirect member discovery to an arbitrary member list.
        let repo = ScratchRepo::new("discover-roots-symlinked-manifest");
        repo.init();
        repo.write_file("elsewhere.toml", "[workspace]\nmembers = [\"smuggled\"]\n");
        std::os::unix::fs::symlink("elsewhere.toml", repo.path().join("Cargo.toml")).expect("seed symlinked manifest");
        match discover_member_roots(repo.path()) {
            Err(UltramapError::UnsafeTarget { path }) => assert!(path.ends_with("Cargo.toml"), "the refusal must name the manifest, got {path}"),
            other => panic!("expected UnsafeTarget for a symlinked workspace manifest, got {other:?}"),
        }
    }

    #[test]
    fn discover_member_roots_over_a_zero_member_workspace_is_empty() {
        let repo = ScratchRepo::new("discover-roots-empty");
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = []\n");
        repo.commit("seed empty workspace");
        let roots = discover_member_roots(repo.path()).expect("workspace-manifest parse succeeds");
        assert!(roots.is_empty());
    }

    #[test]
    // H1: no subprocess is ever run to discover members, so a missing
    // manifest surfaces as an honest `Io` (the read itself failed), never
    // a `Git` error.
    fn discover_member_roots_without_a_manifest_is_an_io_shaped_error() {
        let repo = ScratchRepo::new("discover-roots-no-manifest");
        repo.init();
        repo.write_file("README.md", "hello\n");
        repo.commit("seed, no manifest");
        let result = discover_member_roots(repo.path());
        assert!(matches!(result, Err(UltramapError::Io { .. })), "got {result:?}");
    }

    #[test]
    fn discover_member_roots_over_a_manifest_with_neither_workspace_nor_package_is_a_parse_error() {
        let repo = ScratchRepo::new("discover-roots-neither-table");
        repo.init();
        repo.write_file("Cargo.toml", "# just a comment, no [workspace] and no [package]\n");
        repo.commit("seed manifest with neither table");
        let result = discover_member_roots(repo.path());
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "workspace-manifest");
                assert!(reason.contains("neither"), "expected a 'neither table' reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn discover_member_roots_refuses_a_glob_member_pattern() {
        let repo = ScratchRepo::new("discover-roots-glob-member");
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        repo.commit("seed workspace with a glob member");
        let result = discover_member_roots(repo.path());
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "workspace-manifest");
                assert!(reason.contains("glob"), "expected a glob-shaped refusal reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn discover_member_roots_over_a_malformed_toml_manifest_is_a_parse_error() {
        let repo = ScratchRepo::new("discover-roots-malformed-toml");
        repo.init();
        repo.write_file("Cargo.toml", "[workspace\nmembers = [\n");
        repo.commit("seed malformed manifest");
        let result = discover_member_roots(repo.path());
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "got {result:?}");
    }

    #[test]
    fn discover_member_roots_includes_a_non_virtual_workspace_root_package() {
        // Cargo treats a root carrying BOTH tables as a package member even
        // when `.` is not repeated in the explicit members array.
        let repo = ScratchRepo::new("discover-roots-workspace-plus-package");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"member-a\"]\n\n[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn root_member() {}\n");
        repo.write_file("member-a/Cargo.toml", MINIMAL_MANIFEST);
        repo.commit("seed workspace root that is also a package");
        let roots = discover_member_roots(repo.path()).expect("workspace-manifest parse succeeds");
        let expected_root = repo.path().canonicalize().expect("canonicalize root");
        assert_eq!(
            roots,
            vec![expected_root],
            "the root package must be discovered, and — being an ancestor of every named member — it \
             alone remains after the outermost-only reduction (a recursive walk of the root already \
             covers member-a; walking both would double-collect its files)"
        );

        let handle = RepoAt::discover(repo.path()).expect("discover repo");
        let committed = CodeExtractor::new().extract_committed(&handle).expect("extract committed hybrid workspace");
        assert!(
            committed.anchors().iter().any(|anchor| anchor.locator().normalized_name == "root_member"),
            "the root package's committed Rust anchors must not be omitted"
        );
    }

    #[test]
    fn extract_live_hybrid_workspace_root_never_double_collects_member_files() {
        let repo = ScratchRepo::new("hybrid-live-no-double-collect");
        repo.init();
        repo.write_file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"member-a\"]\n\n[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        repo.write_file("src/lib.rs", "pub fn root_member() {}\n");
        repo.write_file("member-a/Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file(
            "member-a/src/lib.rs",
            "pub trait Widget { fn draw(&self); }\npub struct Gadget;\nimpl Widget for Gadget { fn draw(&self) {} }\n",
        );
        repo.commit("seed hybrid workspace for live double-collection regression");
        let handle = RepoAt::discover(repo.path()).expect("discover repo");
        let extraction = CodeExtractor::new().extract(&handle).expect("live extract hybrid workspace");
        let widget_trait_defs = extraction
            .anchors()
            .iter()
            .filter(|a| a.locator().normalized_name == "Widget" && matches!(a.locator().kind, AnchorKind::Trait))
            .count();
        assert_eq!(widget_trait_defs, 1, "a hybrid root must never derive the same trait anchor twice");
        assert!(
            extraction.edges().iter().any(|edge| edge.rel() == Relation::Implements),
            "the member's impl must still resolve its Implements edge (a duplicated trait def would \
             break the singleton candidate match and silently drop it)"
        );
        assert!(
            extraction.anchors().iter().any(|a| a.locator().normalized_name == "root_member"),
            "the root package's own live Rust anchors must not be omitted"
        );
    }

    #[test]
    fn discover_member_roots_over_a_nonexistent_directory_is_an_io_error() {
        let missing = std::env::temp_dir().join(format!("ll-ultramap-code-test-discover-missing-{}", std::process::id()));
        let result = discover_member_roots(&missing);
        assert!(matches!(result, Err(UltramapError::Io { .. })));
    }

    /// Recursively counts every `.rs` file under `dir` via plain
    /// `std::fs`, skipping `target`/`node_modules` -- a pure test-only
    /// ground-truth counter, independent of this module's own fd-relative
    /// production walk, so the two never share a bug.
    fn count_rs_files(dir: &Path, count: &mut usize) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n == "target" || n == "node_modules") {
                    continue;
                }
                count_rs_files(&path, count);
            } else if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("rs")) {
                *count += 1;
            }
        }
    }

    #[test]
    fn max_total_code_files_is_comfortably_above_the_real_workspaces_rs_file_count() {
        // Ground truth: this workspace's member crates carry 352 `.rs`
        // files today (`find crates -name '*.rs' | wc -l`, excluding
        // `target/`) -- the ceiling must stay generously above the real
        // corpus, not merely above a synthetic scratch fixture.
        let root = workspace_root().join("crates");
        if !root.is_dir() {
            // Not every CI/sandbox environment has a real checkout at this
            // path; skip rather than falsely fail.
            return;
        }
        let mut count = 0usize;
        count_rs_files(&root, &mut count);
        assert!(count <= MAX_TOTAL_CODE_FILES, "real workspace .rs file count {count} must stay under the cap {MAX_TOTAL_CODE_FILES}");
        assert!(count > 0, "sanity: the real workspace must carry at least one real .rs file");
    }

    // ======================================================================
    // Real-repo smoke (ignored by default — heavier, walks the whole
    // habitat workspace via direct workspace-manifest parsing).
    // ======================================================================

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().expect("workspace root resolves")
    }

    #[ignore = "heavy: walks the whole real habitat workspace via direct workspace-manifest parsing"]
    #[test]
    fn real_repo_smoke_finds_ll_memory_store_admit() {
        let repo = RepoAt::discover(&workspace_root()).expect("discover the real habitat repo");
        let extraction = extract_over(&repo).expect("extract over the real repo");
        assert!(
            extraction
                .anchors()
                .iter()
                .any(|a| a.source_path() == "crates/ll-memory/src/store.rs" && a.locator().normalized_name == "admit"),
            "expected to find ll_memory::store::admit"
        );
    }

    // ======================================================================
    // L1#3b — validate_member_root: a discovered member root's raw form is
    // never trusted blindly; every member root must be a descendant of the
    // pinned, canonicalized workspace root.
    // ======================================================================

    #[test]
    fn validate_member_root_accepts_a_root_beneath_the_workspace() {
        let dir = ScratchRepo::new("validate-inside");
        dir.init();
        dir.write_file("crates/foo/Cargo.toml", MINIMAL_MANIFEST);
        dir.commit("seed");
        let workspace_root = dir.path().canonicalize().expect("canonicalize");
        let member = workspace_root.join("crates").join("foo");
        let result = validate_member_root(&workspace_root, &member);
        assert_eq!(result.expect("must accept an in-boundary member"), member.canonicalize().expect("canonicalize member"));
    }

    #[test]
    fn validate_member_root_accepts_the_workspace_root_itself() {
        let dir = ScratchRepo::new("validate-self");
        dir.init();
        dir.commit("seed");
        let workspace_root = dir.path().canonicalize().expect("canonicalize");
        assert!(validate_member_root(&workspace_root, &workspace_root).is_ok());
    }

    #[test]
    fn validate_member_root_refuses_a_root_outside_the_workspace() {
        let workspace_dir = ScratchRepo::new("validate-outside-workspace");
        workspace_dir.init();
        workspace_dir.commit("seed workspace");
        let sibling_dir = ScratchRepo::new("validate-outside-sibling");
        sibling_dir.init();
        sibling_dir.commit("seed sibling");

        let workspace_root = workspace_dir.path().canonicalize().expect("canonicalize");
        let escaping_root = sibling_dir.path().canonicalize().expect("canonicalize");
        let result = validate_member_root(&workspace_root, &escaping_root);
        assert!(matches!(result, Err(UltramapError::Io { .. })), "a member root outside the workspace must be refused, got {result:?}");
    }

    #[test]
    fn validate_member_root_refuses_a_nonexistent_reported_root() {
        let dir = ScratchRepo::new("validate-nonexistent");
        dir.init();
        dir.commit("seed");
        let workspace_root = dir.path().canonicalize().expect("canonicalize");
        let missing = workspace_root.join("does-not-exist-anywhere");
        let result = validate_member_root(&workspace_root, &missing);
        assert!(matches!(result, Err(UltramapError::Io { .. })));
    }

    #[test]
    fn validate_member_root_error_message_names_the_escape() {
        let workspace_dir = ScratchRepo::new("validate-message-workspace");
        workspace_dir.init();
        workspace_dir.commit("seed");
        let sibling_dir = ScratchRepo::new("validate-message-sibling");
        sibling_dir.init();
        sibling_dir.commit("seed");
        let workspace_root = workspace_dir.path().canonicalize().expect("canonicalize");
        let escaping_root = sibling_dir.path().canonicalize().expect("canonicalize");
        let err = validate_member_root(&workspace_root, &escaping_root).expect_err("must refuse");
        match err {
            UltramapError::Io { reason, .. } => assert!(reason.contains("outside the pinned repository root")),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    // ======================================================================
    // map_fd_err — the FdIoError -> UltramapError mapping every fd-relative
    // call site in this module routes through.
    // ======================================================================

    #[test]
    fn map_fd_err_unsafe_target_becomes_unsafe_target() {
        let err = map_fd_err(FdIoError::UnsafeTarget { path: "a/b.rs".to_string() });
        assert!(matches!(err, UltramapError::UnsafeTarget { path } if path == "a/b.rs"));
    }

    #[test]
    fn map_fd_err_io_becomes_io() {
        let err = map_fd_err(FdIoError::Io {
            path: "a/b.rs".to_string(),
            reason: "permission denied".to_string(),
            kind: std::io::ErrorKind::PermissionDenied,
        });
        assert!(matches!(err, UltramapError::Io { path, reason } if path == "a/b.rs" && reason == "permission denied"));
    }

    #[test]
    fn map_fd_err_too_large_becomes_a_typed_parse_error_naming_the_code_surface() {
        let err = map_fd_err(FdIoError::TooLarge { path: "big.rs".to_string(), limit: 1024 });
        match err {
            UltramapError::Parse { surface, path, reason } => {
                assert_eq!(surface, "code");
                assert_eq!(path, "big.rs");
                assert!(reason.contains("1024"));
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    // ======================================================================
    // L4#5 — AST module-nesting depth budget.
    // ======================================================================

    #[test]
    fn module_nesting_exactly_at_the_max_depth_succeeds() {
        let source = nested_mod_source(MAX_MOD_NESTING_DEPTH);
        let result = efs("x.rs", &source);
        assert!(result.is_ok(), "nesting exactly at the maximum supported depth must still succeed, got {result:?}");
    }

    #[test]
    fn module_nesting_one_level_past_the_max_depth_is_a_typed_error_not_a_crash() {
        let source = nested_mod_source(MAX_MOD_NESTING_DEPTH + 1);
        let result = efs("x.rs", &source);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "expected a typed Parse error, got {result:?}");
    }

    #[test]
    fn module_nesting_error_names_the_code_surface_and_the_file_path() {
        let source = nested_mod_source(MAX_MOD_NESTING_DEPTH + 1);
        let result = extract_file_structural("deep/nested.rs", &source, &commit("aaaa"), &DerivationToken::for_test());
        match result {
            Err(UltramapError::Parse { surface, path, reason }) => {
                assert_eq!(surface, "code");
                assert_eq!(path, "deep/nested.rs");
                assert!(reason.contains("nesting"));
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn module_nesting_well_under_the_max_depth_still_finds_the_innermost_fn() {
        let source = nested_mod_source(10);
        let s = efs("x.rs", &source).expect("well under the budget must succeed");
        assert!(s.anchors.iter().any(|a| a.locator().normalized_name.ends_with("::leaf")));
    }

    #[test]
    fn code_extractor_full_pipeline_refuses_a_file_with_excessive_module_nesting_depth() {
        let source = nested_mod_source(MAX_MOD_NESTING_DEPTH + 1);
        let (_repo, handle) = seed_single_crate_repo("excess-mod-depth", &source);
        let result = extract_over(&handle);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "the CLI must refuse, never crash, on excessive module nesting");
    }

    #[test]
    fn two_sibling_inline_mods_each_with_their_own_nested_fn_qualify_independently() {
        // Regresses the L4#5 `mod_path` push/pop rewrite: two SIBLING
        // (not nested) inline `mod` blocks, each containing their own
        // further-nested fn, must not bleed state into one another --
        // proving `visit_items` correctly pops `mod_path` back after each
        // sibling's own recursive descent returns.
        let source = "mod left { mod deep { pub fn marker() {} } }\nmod right { mod deep { pub fn marker() {} } }\n";
        let s = efs("x.rs", source).expect("parses");
        let names: BTreeSet<String> = s.anchors.iter().map(|a| a.locator().normalized_name.clone()).collect();
        assert!(names.contains("left::deep::marker"));
        assert!(names.contains("right::deep::marker"));
        let ids: Vec<_> = s.anchors.iter().filter(|a| a.locator().normalized_name.ends_with("::marker")).map(crate::anchor::Anchor::id).collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1], "left::deep::marker and right::deep::marker must not collide");
    }

    // ======================================================================
    // H5a/H6 — prescan_bracket_depth: the pure counting function itself.
    // Exercised directly (never via a real `syn::parse_file` call anywhere
    // NEAR the configured ceiling) precisely so these tests can pin the
    // boundary arithmetic without ever risking the real stack-overflow
    // MAX_RAW_NESTING_DEPTH exists to guard against.
    // ======================================================================

    #[test]
    fn prescan_bracket_depth_counts_simple_curly_nesting() {
        assert_eq!(prescan_bracket_depth("{{{}}}"), Some(3));
    }

    #[test]
    fn prescan_bracket_depth_is_zero_for_source_with_no_brackets() {
        assert_eq!(prescan_bracket_depth("hello world, this is not bracketed at all"), Some(0));
    }

    #[test]
    fn prescan_bracket_depth_counts_mixed_bracket_kinds_together() {
        // {, (, and [ all increment the SAME counter -- `syn`'s own
        // recursive descent recurses through all three delimiter kinds,
        // not merely curly braces.
        assert_eq!(prescan_bracket_depth("({[ ]})"), Some(3));
    }

    #[test]
    fn prescan_bracket_depth_tracks_the_maximum_not_the_final_resting_depth() {
        // Depth climbs to 5, fully unwinds back to 0, then climbs again to
        // 2 -- the running MAXIMUM (5) must be reported, never the final
        // resting depth (which would be 0 here).
        assert_eq!(prescan_bracket_depth("{{{{{}}}}}{{}}"), Some(5));
    }

    #[test]
    fn prescan_bracket_depth_never_panics_on_more_closes_than_opens() {
        // Unbalanced input (more closes than opens) must saturate at 0,
        // never underflow/panic under debug-mode overflow checks.
        assert_eq!(prescan_bracket_depth("}}}}}"), Some(0));
    }

    #[test]
    fn prescan_bracket_depth_recovers_after_an_unbalanced_excursion() {
        // A run of unmatched closes (saturating depth back to 0) followed
        // by real opens must still report the LATER real maximum, proving
        // the saturating decrement does not corrupt subsequent counting.
        assert_eq!(prescan_bracket_depth("}}}{{{}}}"), Some(3));
    }

    #[test]
    fn prescan_bracket_depth_ignores_non_bracket_bytes() {
        // The letters/digits/`:`/`-`/`>`/whitespace surrounding the real
        // brackets must not perturb the count -- only the nested `(x + 1)`
        // INSIDE the fn body's `{ .. }` reaches depth 2 (the leading
        // `f(x: i32)` parameter-list parens only ever reach depth 1, since
        // they close again before the body's `{` opens).
        assert_eq!(prescan_bracket_depth("fn f(x: i32) -> i32 { (x + 1) }"), Some(2));
    }

    #[test]
    fn prescan_bracket_depth_at_exactly_the_configured_maximum_does_not_exceed_it() {
        let source = "{".repeat(MAX_RAW_NESTING_DEPTH);
        assert_eq!(prescan_bracket_depth(&source), Some(MAX_RAW_NESTING_DEPTH));
        assert!(prescan_bracket_depth(&source) <= Some(MAX_RAW_NESTING_DEPTH), "exactly at the ceiling must not exceed it");
    }

    #[test]
    fn prescan_bracket_depth_one_past_the_configured_maximum_does_exceed_it() {
        let source = "{".repeat(MAX_RAW_NESTING_DEPTH + 1);
        assert!(prescan_bracket_depth(&source) > Some(MAX_RAW_NESTING_DEPTH), "one past the ceiling must exceed it");
    }

    // ======================================================================
    // H6 — lexical awareness: strings, char literals/lifetimes, and
    // comments must not perturb the counted depth, and genuinely
    // unterminated/malformed tokens must fail closed (`None`), never
    // silently pass a guessed depth through.
    // ======================================================================

    #[test]
    fn prescan_bracket_depth_skips_a_brace_hidden_inside_a_string_literal() {
        // The `}` inside the string is NOT a real delimiter -- H5a's
        // byte-blind scan would have counted it as a close; H6 must not.
        assert_eq!(prescan_bracket_depth(r#"let _ = "}"; { 1 }"#), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_an_escaped_quote_inside_a_string_literal() {
        // The `\"` must not end the string early; the real end is the
        // SECOND unescaped `"`, so the `{` after it is genuinely outside
        // any string and must be counted.
        let source = r#"let _ = "a\"b"; { 1 }"#;
        assert_eq!(prescan_bracket_depth(source), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_byte_string_literal() {
        assert_eq!(prescan_bracket_depth(r#"let _ = b"{{{"; ( 1 )"#), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_c_string_literal() {
        assert_eq!(prescan_bracket_depth(r#"let _ = c"{{{"; ( 1 )"#), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_raw_string_literal() {
        assert_eq!(prescan_bracket_depth(r##"let _ = r#"{{{ nested "quote" too }}}"#; ( 1 )"##), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_raw_byte_string_literal() {
        assert_eq!(prescan_bracket_depth(r##"let _ = br#"{{{"#; ( 1 )"##), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_raw_string_close_requires_the_matching_hash_count() {
        // A single `"` (zero hashes) inside an `r#"..."#`-delimited raw
        // string must NOT end it -- only `"#` (matching the opener's one
        // hash) does. The `}` between them must therefore still be
        // invisible to the depth count.
        let source = r##"let _ = r#"one " quote } here"#; { 1 }"##;
        assert_eq!(prescan_bracket_depth(source), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_line_comment() {
        assert_eq!(prescan_bracket_depth("// { { { \n{ 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_doc_comment() {
        assert_eq!(prescan_bracket_depth("/// docs with a } inside\n{ 1 }"), Some(1));
        assert_eq!(prescan_bracket_depth("//! inner docs with a } inside\n{ 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_braces_inside_a_block_comment() {
        assert_eq!(prescan_bracket_depth("/* { { { } } } */ { 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_handles_nested_block_comments() {
        // Rust block comments NEST -- an inner `/* .. */` must not close
        // the outer one early. If it did, the trailing `*/ { 1 }` text
        // would be mis-scanned as ordinary code instead of comment tail.
        assert_eq!(prescan_bracket_depth("/* outer /* inner } */ still comment */ { 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_skips_a_char_literal_containing_a_brace() {
        assert_eq!(prescan_bracket_depth("let _ = '{'; ( 1 )"), Some(1));
        assert_eq!(prescan_bracket_depth("let _ = '}'; ( 1 )"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_distinguishes_a_lifetime_from_a_char_literal() {
        // `'a` (no closing quote right after) is a LIFETIME -- the source
        // has no real char-literal span to skip, so the surrounding
        // brackets are counted normally. `'c'` (closing quote immediately
        // after one character) IS a char literal.
        assert_eq!(prescan_bracket_depth("fn f<'a>(x: &'a str) -> &'a str { x }"), Some(1));
        assert_eq!(prescan_bracket_depth("let _: char = 'c'; { 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_handles_the_placeholder_lifetime_and_the_underscore_char_literal() {
        // `'_` (elided/placeholder lifetime, e.g. `Cow<'_, str>`) and `'_'`
        // (the char literal for the underscore character) are genuinely
        // ambiguous from a one-character lookahead alone -- disambiguated
        // by whether a closing `'` follows immediately.
        assert_eq!(prescan_bracket_depth("fn f(x: std::borrow::Cow<'_, str>) { }"), Some(1));
        assert_eq!(prescan_bracket_depth("let _: char = '_'; { 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_handles_an_escaped_quote_char_literal() {
        assert_eq!(prescan_bracket_depth(r"let _ = '\''; { 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_handles_a_hex_escape_char_literal() {
        assert_eq!(prescan_bracket_depth(r"let _ = '\x7B'; ( 1 )"), Some(1)); // 0x7B == '{'
    }

    #[test]
    fn prescan_bracket_depth_handles_a_unicode_escape_char_literal() {
        assert_eq!(prescan_bracket_depth(r"let _ = '\u{1F600}'; ( 1 )"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_handles_a_multibyte_unicode_char_literal() {
        // A char literal whose content is a multi-BYTE (but single
        // Unicode-scalar) character must still be recognized as ONE
        // literal unit via char-based (not byte-based) scanning.
        assert_eq!(prescan_bracket_depth("let _ = 'β'; { 1 }"), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_fails_closed_on_an_unterminated_string() {
        assert_eq!(prescan_bracket_depth(r#"let _ = "never closed"#), None);
    }

    #[test]
    fn prescan_bracket_depth_fails_closed_on_an_unterminated_raw_string() {
        assert_eq!(prescan_bracket_depth(r#"let _ = r#"never closed"#), None);
    }

    #[test]
    fn prescan_bracket_depth_fails_closed_on_an_unterminated_block_comment() {
        assert_eq!(prescan_bracket_depth("/* never closed { { {"), None);
    }

    #[test]
    fn prescan_bracket_depth_fails_closed_on_an_unterminated_char_literal_escape() {
        assert_eq!(prescan_bracket_depth(r"let _ = '\"), None);
    }

    #[test]
    fn prescan_bracket_depth_fails_closed_on_an_unknown_escape_letter() {
        assert_eq!(prescan_bracket_depth(r"let _ = '\q';"), None);
    }

    #[test]
    fn prescan_bracket_depth_never_over_trips_on_ordinary_identifiers_starting_with_r_b_c() {
        // `r`/`b`/`c`-prefixed literal detection must never misfire on
        // ordinary identifiers/keywords that merely start with one of
        // those letters.
        let source = "let bar = crate::rebuild(count, raw_value); { 1 }";
        assert_eq!(prescan_bracket_depth(source), Some(1));
    }

    #[test]
    fn prescan_bracket_depth_handles_a_raw_identifier_without_misreading_it_as_a_raw_string() {
        // `r#type` is a RAW IDENTIFIER (using a keyword as a name), never a
        // raw string opener -- there is no following quote.
        assert_eq!(prescan_bracket_depth("fn r#type() -> i32 { 1 }"), Some(1));
    }

    // ======================================================================
    // H6 — helper units exercised directly.
    // ======================================================================

    #[test]
    fn try_raw_string_open_returns_none_for_a_plain_identifier() {
        assert_eq!(try_raw_string_open("raw_value", 0), None);
    }

    #[test]
    fn try_raw_string_open_matches_a_zero_hash_opener() {
        let source = r#"r"content""#;
        assert_eq!(try_raw_string_open(source, 0), Some((0, 2)));
    }

    #[test]
    fn try_raw_string_open_matches_a_hashed_opener_with_a_b_prefix() {
        let source = r##"br#"content"#"##;
        assert_eq!(try_raw_string_open(source, 0), Some((1, 4)));
    }

    #[test]
    fn try_raw_string_open_refuses_beyond_the_configured_hash_cap() {
        let source = format!("r{}\"", "#".repeat(MAX_RAW_STRING_HASHES + 1));
        assert_eq!(try_raw_string_open(&source, 0), None);
    }

    #[test]
    fn parse_char_escape_accepts_every_simple_form() {
        for (escape, kind) in [("'", '\''), ("\"", '"'), ("\\", '\\'), ("n", 'n'), ("r", 'r'), ("t", 't'), ("0", '0')] {
            let source = format!("{escape}REST");
            let end = parse_char_escape(&source, 0).unwrap_or_else(|| panic!("{kind} escape must parse"));
            assert_eq!(end, escape.len());
        }
    }

    #[test]
    fn parse_char_escape_rejects_an_unknown_letter() {
        assert_eq!(parse_char_escape("q", 0), None);
    }

    #[test]
    fn parse_char_escape_rejects_a_short_hex_run() {
        assert_eq!(parse_char_escape("x4", 0), None); // only one hex digit present
    }

    #[test]
    fn parse_char_escape_rejects_an_empty_unicode_escape() {
        assert_eq!(parse_char_escape("u{}", 0), None);
    }

    #[test]
    fn parse_char_escape_rejects_a_unicode_escape_over_six_hex_digits() {
        assert_eq!(parse_char_escape("u{1234567}", 0), None);
    }

    #[test]
    fn skip_char_or_lifetime_returns_none_for_an_empty_quote_pair() {
        assert_eq!(skip_char_or_lifetime("''", 0), None);
    }

    // ======================================================================
    // H5a — the raw pre-scan refuses a nesting-bomb file BEFORE
    // `syn::parse_file` is ever invoked on it (the actual security
    // property: `extract_file_structural`'s very first statement is the
    // pre-scan, so a file this deeply nested never reaches the parser at
    // all).
    // ======================================================================

    #[test]
    fn raw_bracket_nesting_bomb_is_refused_by_the_prescan_before_syn_ever_runs() {
        let bomb = "{".repeat(MAX_RAW_NESTING_DEPTH + 1);
        let result = efs("bomb.rs", &bomb);
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "code");
                assert!(reason.contains("nesting"), "expected a nesting-shaped refusal reason, got {reason:?}");
            }
            other => panic!("expected a Parse refusal from the raw pre-scan, got {other:?}"),
        }
    }

    #[test]
    fn raw_bracket_nesting_bomb_error_names_the_file_path() {
        let bomb = "{".repeat(MAX_RAW_NESTING_DEPTH + 1);
        let result = extract_file_structural("evil/bomb.rs", &bomb, &commit("aaaa"), &DerivationToken::for_test());
        match result {
            Err(UltramapError::Parse { path, .. }) => assert_eq!(path, "evil/bomb.rs"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn raw_bracket_nesting_bomb_using_parens_instead_of_braces_is_also_refused() {
        // The prescan sums { / ( / [ into ONE counter -- a bomb built
        // entirely from parens must be caught exactly like one built from
        // braces.
        let bomb = "(".repeat(MAX_RAW_NESTING_DEPTH + 1);
        let result = efs("bomb.rs", &bomb);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "got {result:?}");
    }

    #[test]
    fn a_source_file_with_ordinary_nesting_well_under_the_raw_ceiling_still_parses_normally() {
        // A realistic (if unusually deep) nested-match shape, nowhere near
        // MAX_RAW_NESTING_DEPTH -- proves the prescan does not over-trigger
        // on ordinary, legitimate code.
        let mut source = String::from("fn f(x: i32) -> i32 {\n");
        for _ in 0..20 {
            source.push_str("if x > 0 {\n");
        }
        source.push_str("x\n");
        for _ in 0..20 {
            source.push_str("} else { x }\n");
        }
        source.push_str("}\n");
        let result = efs("ordinary.rs", &source);
        assert!(result.is_ok(), "ordinary nested code well under the ceiling must still parse, got {result:?}");
    }

    #[test]
    fn code_extractor_full_pipeline_refuses_a_raw_bracket_nesting_bomb_file() {
        let bomb = "{".repeat(MAX_RAW_NESTING_DEPTH + 1);
        let (_repo, handle) = seed_single_crate_repo("raw-nesting-bomb", &bomb);
        let result = extract_over(&handle);
        assert!(
            matches!(result, Err(UltramapError::Parse { .. })),
            "a raw bracket-nesting bomb must be refused end-to-end, never crash, got {result:?}"
        );
    }

    // ======================================================================
    // H6 — THE BYPASS: a source with GENUINE structural nesting past the
    // ceiling, entirely hidden from a byte-blind scan behind fake closes
    // inside a string / block comment / line comment. The pre-H6 scan would
    // have PASSED this file straight through to `syn::parse_file`; H6 must
    // see through all three hiding forms and refuse it BEFORE syn ever
    // runs (`state/ultramap/sho-p0-lens1-fstoctou.md`).
    // ======================================================================

    #[test]
    fn h6_bypass_source_genuinely_nests_past_the_ceiling() {
        // Sanity-check the fixture itself: real_depth + 1 (the outer fn
        // body's own brace) must exceed MAX_RAW_NESTING_DEPTH, and every
        // fake close must in fact be reachable only through a string/
        // comment (never a bare, uncommented `}`) -- otherwise this
        // wouldn't be testing the bypass at all.
        let real_depth = MAX_RAW_NESTING_DEPTH + 64;
        let source = h6_bypass_source(real_depth);
        assert!(source.contains("\"}\""), "fixture must hide a close inside a string");
        assert!(source.contains("/* } */"), "fixture must hide a close inside a block comment");
        assert!(source.contains("// }"), "fixture must hide a close inside a line comment");
    }

    #[test]
    fn h6_prescan_reports_the_true_depth_of_the_bypass_source_not_the_byte_blind_near_1_reading() {
        let real_depth = MAX_RAW_NESTING_DEPTH + 64;
        let source = h6_bypass_source(real_depth);
        let reported = prescan_bracket_depth(&source);
        assert!(
            reported.is_some_and(|d| d > MAX_RAW_NESTING_DEPTH),
            "H6 must report the GENUINE depth (> {MAX_RAW_NESTING_DEPTH}), proving the fake closes hidden in strings/comments were correctly skipped, not counted; got {reported:?}"
        );
    }

    #[test]
    fn h6_bypass_source_is_refused_by_extract_file_structural_before_syn_ever_runs() {
        // The load-bearing end-to-end proof: this exact shape, at the exact
        // vulnerability's own scale, must be refused by the pre-scan check
        // (the very FIRST statement in `extract_file_structural`) rather
        // than ever reaching `syn::parse_file` -- which is what makes this
        // test safe to run at all (a real reach into `syn::parse_file` at
        // this depth is the process-abort scenario H6 exists to prevent).
        let real_depth = MAX_RAW_NESTING_DEPTH + 64;
        let source = h6_bypass_source(real_depth);
        let result = efs("bypass.rs", &source);
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "code");
                assert!(reason.contains("nesting"), "expected a nesting-shaped refusal reason, got {reason:?}");
            }
            other => panic!("THE BYPASS must be refused before syn::parse_file ever runs, got {other:?}"),
        }
    }

    #[test]
    fn h6_bypass_source_is_refused_end_to_end_through_the_full_extractor_pipeline() {
        let real_depth = MAX_RAW_NESTING_DEPTH + 64;
        let source = h6_bypass_source(real_depth);
        let (_repo, handle) = seed_single_crate_repo("h6-bypass", &source);
        let result = extract_over(&handle);
        assert!(
            matches!(result, Err(UltramapError::Parse { .. })),
            "THE BYPASS must be refused end-to-end, never crash, got {result:?}"
        );
    }

    #[test]
    fn h6_bypass_using_only_string_hidden_closes_is_refused() {
        // The exact shape the vulnerability report itself describes:
        // `fn f(){ let _="}"; { let _="}"; { ...N levels... }}}`.
        let real_depth = MAX_RAW_NESTING_DEPTH + 64;
        let mut source = String::from("fn f() {\n");
        for _ in 0..real_depth {
            source.push_str("let _ = \"}\";\n{\n");
        }
        for _ in 0..real_depth {
            source.push_str("}\n");
        }
        source.push_str("}\n");
        let result = efs("string-only-bypass.rs", &source);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "got {result:?}");
    }

    // ======================================================================
    // H6 — a legitimate, brace-dense file (strings/comments full of braces,
    // real structural nesting trivially shallow) must never be falsely
    // refused.
    // ======================================================================

    #[test]
    fn a_brace_dense_but_structurally_shallow_file_is_not_falsely_refused() {
        let source = brace_dense_but_shallow_source();
        let reported = prescan_bracket_depth(source);
        assert!(
            reported.is_some_and(|d| d < 10),
            "a file whose brace-density lives entirely in strings/comments must report a small TRUE depth, got {reported:?}"
        );
        let result = efs("brace_dense.rs", source);
        assert!(result.is_ok(), "a legitimate brace-dense-in-strings-and-comments file must parse cleanly, got {result:?}");
    }

    #[test]
    fn a_brace_dense_but_structurally_shallow_file_still_extracts_its_real_anchor() {
        let source = brace_dense_but_shallow_source();
        let structural = efs("brace_dense.rs", source).expect("must parse cleanly");
        assert!(
            structural.anchors.iter().any(|a| a.locator().normalized_name == "build_payload"),
            "the real fn anchor must still be extracted despite the brace-dense strings/comments around it"
        );
    }

    #[test]
    fn a_brace_dense_but_structurally_shallow_file_extracts_end_to_end_through_the_full_pipeline() {
        let (_repo, handle) = seed_single_crate_repo("brace-dense", brace_dense_but_shallow_source());
        let extraction = extract_over(&handle).expect("a legitimate brace-dense file must extract cleanly end-to-end");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "build_payload"));
    }

    // ======================================================================
    // H6 — the dedicated bounded-stack worker thread: converts an ordinary
    // panic into a typed refusal (never an uncaught unwind), and the chosen
    // PARSE_THREAD_STACK_BYTES is proven sufficient for the real ceiling
    // this crate's own pre-scan admits.
    // ======================================================================

    #[test]
    fn run_on_bounded_stack_returns_the_closures_own_value_on_success() {
        let result = run_on_bounded_stack("ok.rs", 1024 * 1024, || 6 * 7);
        assert_eq!(result, Ok(42));
    }

    #[test]
    fn run_on_bounded_stack_converts_a_worker_panic_into_a_typed_parse_error_not_an_uncaught_panic() {
        // A genuine, ORDINARY panic (never an actual stack overflow, which
        // this same mechanism honestly cannot convert into a `Result` --
        // see this module's own "H6 amendment" doc) must surface here as a
        // typed `UltramapError::Parse`, proving the join-error path is
        // real and reachable, not merely documented.
        let result: Result<(), UltramapError> = run_on_bounded_stack("panicking.rs", 1024 * 1024, || {
            panic!("deliberate test panic exercising the H6 join-error path");
        });
        match result {
            Err(UltramapError::Parse { surface, path, reason }) => {
                assert_eq!(surface, "code");
                assert_eq!(path, "panicking.rs");
                assert!(reason.contains("panicked"), "expected a panic-shaped refusal reason, got {reason:?}");
            }
            other => panic!("expected a typed Parse refusal converted from the worker panic, got {other:?}"),
        }
    }

    #[test]
    fn run_on_bounded_stack_names_the_given_path_in_a_spawn_or_panic_refusal() {
        let result: Result<(), UltramapError> = run_on_bounded_stack("named/panicking.rs", 1024 * 1024, || panic!("boom"));
        match result {
            Err(UltramapError::Parse { path, .. }) => assert_eq!(path, "named/panicking.rs"),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn a_file_at_exactly_the_raw_nesting_ceiling_parses_successfully_on_the_bounded_stack_thread() {
        // The deepest input `extract_file_structural`'s own pre-scan will
        // EVER admit through to the bounded-stack worker -- proves
        // PARSE_THREAD_STACK_BYTES is sufficient at the real ceiling this
        // crate actually enforces, not merely at some smaller sample depth.
        // `PARSE_THREAD_STACK_BYTES`'s own doc records how this bound was
        // first established (an external, throwaway probe); this test
        // re-proves the same property in-tree, on every gate run.
        let paren_depth = MAX_RAW_NESTING_DEPTH - 1; // + the fn body's own outer `{` == the ceiling
        let mut source = String::from("pub fn f() -> i32 {\n");
        for _ in 0..paren_depth {
            source.push('(');
        }
        source.push('1');
        for _ in 0..paren_depth {
            source.push(')');
        }
        source.push_str("\n}\n");
        assert_eq!(prescan_bracket_depth(&source), Some(MAX_RAW_NESTING_DEPTH), "fixture must land exactly at the configured ceiling");
        let result = efs("at-ceiling.rs", &source);
        assert!(
            result.is_ok(),
            "a file at exactly the raw-nesting ceiling must still parse successfully on the bounded stack thread, got {result:?}"
        );
    }

    // ======================================================================
    // L4#5 — source-byte budget.
    // ======================================================================

    #[test]
    fn oversized_source_file_is_refused_before_parsing() {
        // A single-line comment padded well past MAX_CODE_FILE_BYTES,
        // followed by a trivially-valid trailing item -- proves the byte
        // budget fires on RAW SIZE, independent of the file's actual
        // syntactic content.
        let padding = "x".repeat(usize::try_from(MAX_CODE_FILE_BYTES).expect("fits usize") + 64);
        let source = format!("// {padding}\npub fn f() {{}}\n");
        let repo = ScratchRepo::new("oversized-file");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("src/lib.rs", &source);
        repo.commit("seed oversized file");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let result = extract_over(&handle);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "an oversized .rs file must be refused, not silently truncated, got {result:?}");
    }

    #[test]
    fn a_file_comfortably_under_the_byte_budget_still_extracts_normally() {
        let (_repo, handle) = seed_single_crate_repo("under-byte-budget", "pub fn comfortably_small() {}\n");
        let extraction = extract_over(&handle).expect("a small file must extract cleanly");
        assert!(extraction.anchors().iter().any(|a| a.locator().normalized_name == "comfortably_small"));
    }

    // ======================================================================
    // CodeExtractor::extract — workspace root vanished between discovery
    // and extraction.
    // ======================================================================

    #[test]
    fn extract_over_a_repo_whose_root_has_vanished_returns_an_io_error() {
        // `CodeExtractor` carries no path of its own (`extract` derives
        // `workspace_root` fresh from `repo.root()` — see this module's
        // own "as-built amendment" doc), and `RepoAt::discover` already
        // canonicalizes its root at discovery time, so a permanently-fake
        // path can no longer reach `CodeExtractor` at all. The equivalent,
        // still-reachable failure this test now exercises: the root
        // vanishes AFTER discovery (a same-HEAD out-of-band deletion) —
        // `extract` must still surface an honest `Io` error, never a panic
        // or a fabricated empty extraction.
        let (repo, handle) = seed_single_crate_repo("cap-source-for-vanished-root", "pub fn f() {}\n");
        std::fs::remove_dir_all(repo.path()).expect("remove the scratch repo's root before extracting");
        let result = CodeExtractor::new().extract(&handle);
        assert!(matches!(result, Err(UltramapError::Io { .. })), "got {result:?}");
    }

    // ======================================================================
    // P1-A seam integration -- `is_admissible_rs_path`.
    // ======================================================================

    #[test]
    fn is_admissible_rs_path_accepts_a_plain_rs_suffix() {
        assert!(is_admissible_rs_path("crates/a/src/lib.rs"));
    }

    #[test]
    fn is_admissible_rs_path_accepts_an_uppercase_rs_suffix() {
        assert!(is_admissible_rs_path("crates/a/src/LIB.RS"), "the suffix test is case-insensitive, mirroring the pre-seam fd-walk");
    }

    #[test]
    fn is_admissible_rs_path_rejects_a_non_rs_suffix() {
        assert!(!is_admissible_rs_path("crates/a/README.md"));
    }

    #[test]
    fn is_admissible_rs_path_rejects_an_extensionless_path() {
        assert!(!is_admissible_rs_path("crates/a/Makefile"));
    }

    #[test]
    fn is_admissible_rs_path_rejects_a_path_ending_in_rs_without_a_dot() {
        assert!(!is_admissible_rs_path("crates/a/librs"), "a bare suffix match without the extension separator must never count");
    }

    // ======================================================================
    // P1-A seam integration -- `collect_member_rs_files_capped`. Mirrors the
    // pre-seam fd-walk's own H5a/H7 test coverage, now driven through the
    // `SnapshotSource` seam instead of a hand-rolled fd-threaded walk.
    // ======================================================================

    #[test]
    fn collect_member_rs_files_capped_finds_every_rs_file_under_the_member_and_prunes_target() {
        let (repo, handle) = seed_single_crate_repo("collect-member-basic", "pub fn a() {}\n");
        repo.write_file("src/inner/more.rs", "pub fn b() {}\n");
        repo.write_file("src/notes.txt", "not rust\n");
        repo.write_file("target/debug/generated.rs", "pub fn generated() {}\n");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES).expect("collects");
        let names: BTreeSet<String> = out.iter().map(|(p, _)| p.to_string_lossy().into_owned()).collect();
        assert_eq!(
            names,
            BTreeSet::from(["src/inner/more.rs".to_string(), "src/lib.rs".to_string()]),
            "must find every .rs file under the member root, exclude the non-.rs notes.txt, and exclude target/'s generated.rs"
        );
        assert!(total_bytes > 0, "the aggregate byte counter must accumulate real file sizes");
    }

    #[test]
    fn collect_member_rs_files_capped_over_a_missing_member_yields_no_files_and_no_error() {
        let (_repo, handle) = seed_single_crate_repo("collect-member-missing", "pub fn a() {}\n");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        let result = collect_member_rs_files_capped(&source, "does/not/exist", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES);
        assert!(result.is_ok());
        assert!(out.is_empty());
        assert_eq!(total_bytes, 0);
    }

    #[test]
    fn collect_member_rs_files_capped_refuses_once_the_aggregate_byte_budget_is_crossed() {
        let (_repo, handle) = seed_single_crate_repo("collect-member-aggregate-budget", "pub fn a() {}\n");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        // Seed the running total just below the ceiling so admitting the
        // one real .rs file (however small) must cross it.
        let mut total_bytes: u64 = MAX_TOTAL_CODE_BYTES - 4;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "got {result:?}");
    }

    #[test]
    fn collect_member_rs_files_capped_aggregate_refusal_names_the_code_surface() {
        let (_repo, handle) = seed_single_crate_repo("collect-member-aggregate-surface", "pub fn a() {}\n");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = MAX_TOTAL_CODE_BYTES;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES);
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "code");
                assert!(reason.contains("aggregate"), "expected an aggregate-budget reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn collect_member_rs_files_capped_comfortably_under_the_aggregate_budget_still_collects_normally() {
        let (_repo, handle) = seed_single_crate_repo("collect-member-aggregate-under", "pub fn a() {}\n");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES);
        assert!(result.is_ok());
        assert_eq!(out.len(), 1);
        assert!(total_bytes > 0 && total_bytes < MAX_TOTAL_CODE_BYTES);
    }

    #[test]
    fn collect_member_rs_files_capped_refuses_a_single_file_exceeding_the_per_file_budget() {
        let (repo, handle) = seed_single_crate_repo("collect-member-per-file-budget", "pub fn a() {}\n");
        // Comfortably above MAX_CODE_FILE_BYTES (1 MiB) but well under the
        // seam's own generic read ceiling (16 MiB), so `SnapshotSource::read`
        // itself succeeds and this function's own post-read check is what
        // must refuse.
        let padding = "x".repeat(usize::try_from(MAX_CODE_FILE_BYTES).expect("fits usize") + 64);
        let oversized = format!("// {padding}\npub fn oversized() {{}}\n");
        repo.write_file("src/too_big.rs", &oversized);
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES);
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "code");
                assert!(reason.contains("L4#5"), "expected the L4#5 source-byte-budget reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn collect_member_rs_files_capped_refuses_once_the_file_count_budget_is_crossed_by_a_flood_of_empty_files() {
        // The precise gap H7 closes: every file is EMPTY (zero bytes), so
        // the byte budget never advances at all -- only an independent
        // file-COUNT ceiling can refuse this flood.
        let repo = ScratchRepo::new("collect-member-h7-empty-flood");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        for i in 0..6 {
            repo.write_file(&format!("src/f{i}.rs"), "");
        }
        repo.commit("seed six empty files");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, 5);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "got {result:?}");
        assert_eq!(total_bytes, 0, "every file was empty -- the byte budget never advanced, proving the file-count cap is what refused this");
    }

    #[test]
    fn collect_member_rs_files_capped_refusal_names_the_code_surface_and_h7() {
        let repo = ScratchRepo::new("collect-member-h7-names-surface");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("src/a.rs", "pub fn a() {}\n");
        repo.write_file("src/b.rs", "pub fn b() {}\n");
        repo.commit("seed two small files");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, 1);
        match result {
            Err(UltramapError::Parse { surface, reason, .. }) => {
                assert_eq!(surface, "code");
                assert!(reason.contains("file-count"), "expected a file-count-budget reason, got {reason:?}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn collect_member_rs_files_capped_accepts_exactly_the_injected_cap() {
        let repo = ScratchRepo::new("collect-member-h7-exact-cap");
        repo.init();
        repo.write_file("Cargo.toml", MINIMAL_MANIFEST);
        for i in 0..4 {
            repo.write_file(&format!("src/f{i}.rs"), "pub fn f() {}\n");
        }
        repo.commit("seed four small files");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        let result = collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, 4);
        assert!(result.is_ok(), "exactly the cap's worth of files must be accepted (never an off-by-one refusal), got {result:?}");
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn collect_member_rs_files_capped_budget_accumulates_across_two_separate_calls_like_two_member_roots() {
        // Mirrors `CodeExtractor::extract`'s own caller loop, which threads
        // ONE running `files`/`total_bytes` pair across every member root
        // it visits -- proves the count/byte accumulation genuinely
        // survives across repeated calls, not merely within one.
        let repo = ScratchRepo::new("collect-member-accumulates-across-calls");
        repo.init();
        repo.write_file("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n");
        repo.write_file("a/Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("a/src/lib.rs", "pub fn a() {}\n");
        repo.write_file("b/Cargo.toml", MINIMAL_MANIFEST);
        repo.write_file("b/src/lib.rs", "pub fn b() {}\n");
        repo.commit("seed two-member workspace");
        let handle = RepoAt::discover(repo.path()).expect("discover scratch repo");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        collect_member_rs_files_capped(&source, "a", &mut out, &mut total_bytes, 1).expect("the first member's one file must be accepted, exactly at the cap");
        let result = collect_member_rs_files_capped(&source, "b", &mut out, &mut total_bytes, 1);
        assert!(matches!(result, Err(UltramapError::Parse { .. })), "the second member's file must trip the cap the FIRST member already consumed, got {result:?}");
    }

    #[test]
    fn collect_member_rs_files_capped_prunes_node_modules_and_dotdirs_too() {
        let (repo, handle) = seed_single_crate_repo("collect-member-prunes-multiple-names", "pub fn a() {}\n");
        repo.write_file("node_modules/pkg/index.rs", "pub fn injected() {}\n");
        repo.write_file(".cache/scratch.rs", "pub fn cached() {}\n");
        let cap = handle.open_read_capability().expect("open capability");
        let source = WorkTreeSource::new(&cap);
        let mut out = Vec::new();
        let mut total_bytes: u64 = 0;
        collect_member_rs_files_capped(&source, "", &mut out, &mut total_bytes, MAX_TOTAL_CODE_FILES).expect("collects");
        let names: Vec<String> = out.iter().map(|(p, _)| p.to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["src/lib.rs".to_string()], "node_modules/ and .cache/ must both be pruned, mirroring should_skip_dir_name");
    }

    // ======================================================================
    // The `target/`-symlink regression (`tests/kill_test.rs` parity): the
    // exact shape this whole P1-A seam conversion exists to fix -- a
    // member root containing a gitignored `target/` directory with a
    // symlink inside it must not error, and `target/`'s own `.rs` files
    // must never appear in the extraction.
    // ======================================================================

    #[test]
    fn extract_succeeds_over_a_member_whose_target_directory_contains_a_symlink() {
        let (repo, handle) = seed_single_crate_repo("target-symlink-regression", "pub fn keep() {}\n");
        repo.write_file("real-artifact.txt", "artifact");
        std::fs::create_dir_all(repo.path().join("target").join("debug")).expect("mkdir target/debug");
        std::os::unix::fs::symlink(repo.path().join("real-artifact.txt"), repo.path().join("target").join("debug").join("linked-artifact"))
            .expect("seed a symlink INSIDE target/, exactly like a real build artifact");
        let result = CodeExtractor::new().extract(&handle);
        assert!(result.is_ok(), "extract() must never error on a target/-interior symlink -- it must be pruned BEFORE ever being touched, got {result:?}");
    }

    #[test]
    fn extract_excludes_rs_files_living_inside_a_pruned_target_directory() {
        let (repo, handle) = seed_single_crate_repo("target-symlink-excludes-rs-files", "pub fn keep() {}\n");
        std::fs::create_dir_all(repo.path().join("target").join("debug")).expect("mkdir target/debug");
        repo.write_file("target/debug/build/generated.rs", "pub fn must_never_appear() {}\n");
        std::os::unix::fs::symlink(repo.path().join("Cargo.toml"), repo.path().join("target").join("debug").join("cargo-link"))
            .expect("seed a symlink INSIDE target/ alongside the generated .rs file");
        let extraction = CodeExtractor::new().extract(&handle).expect("extract must succeed despite the symlink inside target/");
        assert!(
            extraction.anchors().iter().any(|a| a.locator().normalized_name == "keep"),
            "the member's own legitimate source must still be extracted"
        );
        assert!(
            !extraction.anchors().iter().any(|a| a.locator().normalized_name == "must_never_appear"),
            "a .rs file living inside a pruned target/ directory must never contribute an anchor"
        );
        assert!(
            !extraction.anchors().iter().any(|a| a.source_path().starts_with("target/")),
            "no anchor may ever be sourced from beneath target/"
        );
    }

    #[test]
    fn extract_still_refuses_a_symlink_living_outside_any_pruned_directory() {
        // Negative control for the two tests above: pruning is a NAMED,
        // narrow exception -- a symlink OUTSIDE target/node_modules/any
        // dotdir must still hard-refuse exactly as before this seam
        // conversion (the security invariant this whole tranche preserves).
        let (repo, handle) = seed_single_crate_repo("target-symlink-negative-control", "pub fn keep() {}\n");
        repo.write_file("real.rs", "pub fn real() {}\n");
        std::os::unix::fs::symlink(repo.path().join("real.rs"), repo.path().join("src").join("linked.rs")).expect("seed a symlink OUTSIDE any pruned directory");
        let result = CodeExtractor::new().extract(&handle);
        assert!(matches!(result, Err(UltramapError::UnsafeTarget { .. })), "a symlink outside every pruned directory must still refuse, got {result:?}");
    }

    // ======================================================================
    // Hermeticity -- extract() vs extract_committed() (mirrors census.rs's/
    // just.rs's/runbook.rs's own INV-style suite; this module carried NONE
    // of these before this P1-A seam conversion).
    // ======================================================================

    #[test]
    fn committed_reads_head_not_worktree_after_a_tracked_edit() {
        let (repo, _handle) = seed_single_crate_repo("hermetic-committed-tracked-edit", "pub fn v1() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");
        let committed_before = CodeExtractor::new().extract_committed(&handle).expect("extract committed before edit");
        assert!(committed_before.anchors().iter().any(|a| a.locator().normalized_name == "v1"));

        repo.write_file("src/lib.rs", "pub fn v2_never_committed() {}\n");
        let committed_after = CodeExtractor::new().extract_committed(&handle).expect("extract committed after edit");
        assert!(
            committed_after.anchors().iter().any(|a| a.locator().normalized_name == "v1"),
            "extract_committed must still see the COMMITTED v1 fn, never the dirty worktree edit"
        );
        assert!(!committed_after.anchors().iter().any(|a| a.locator().normalized_name == "v2_never_committed"));

        let live = CodeExtractor::new().extract(&handle).expect("extract live after edit");
        assert!(live.anchors().iter().any(|a| a.locator().normalized_name == "v2_never_committed"), "extract (live) must observe the uncommitted edit");
        assert!(!live.anchors().iter().any(|a| a.locator().normalized_name == "v1"));
    }

    #[test]
    fn committed_ignores_an_untracked_rs_injection() {
        let (repo, _handle) = seed_single_crate_repo("hermetic-untracked-injection", "pub fn seeded() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");
        let committed_before = CodeExtractor::new().extract_committed(&handle).expect("extract committed before injection");

        // Never committed -- `handle` was discovered before this file existed.
        repo.write_file("src/injected.rs", "pub fn injected_never_committed() {}\n");
        let committed_after = CodeExtractor::new().extract_committed(&handle).expect("extract committed after injection");
        assert_eq!(
            committed_before.anchors().len(),
            committed_after.anchors().len(),
            "an untracked new .rs file must never appear via extract_committed"
        );

        let live = CodeExtractor::new().extract(&handle).expect("extract live after injection");
        assert!(live.anchors().iter().any(|a| a.locator().normalized_name == "injected_never_committed"), "extract (live) must see the untracked injection");
    }

    #[test]
    fn committed_still_sees_a_worktree_deleted_rs_file() {
        let (repo, _handle) = seed_single_crate_repo("hermetic-worktree-deleted", "pub fn survives_deletion() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");
        std::fs::remove_file(repo.path().join("src/lib.rs")).expect("delete the tracked file from the working tree");

        let committed = CodeExtractor::new().extract_committed(&handle).expect("extract_committed must still succeed after the worktree file is deleted");
        assert!(committed.anchors().iter().any(|a| a.locator().normalized_name == "survives_deletion"));

        let live = CodeExtractor::new().extract(&handle).expect("extract live after worktree deletion");
        assert!(live.anchors().is_empty(), "extract (live) must never see a file that no longer exists in the working tree");
    }

    #[test]
    fn committed_never_touches_the_worktree_path() {
        // Poison variant, parity with census/just/runbook: even when the
        // committed file's worktree path is replaced by a SYMLINK
        // WorkTreeSource would hard-refuse, extract_committed must still
        // succeed with the committed anchor -- proof the committed path
        // never opens the worktree path at all.
        let (repo, _handle) = seed_single_crate_repo("hermetic-never-touches-worktree", "pub fn committed_marker() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");

        let tracked = repo.path().join("src/lib.rs");
        std::fs::remove_file(&tracked).expect("remove the tracked worktree copy");
        let outside = ScratchRepo::new("hermetic-never-touches-worktree-decoy");
        outside.write_file("decoy.rs", "pub fn decoy_must_never_appear() {}\n");
        std::os::unix::fs::symlink(outside.path().join("decoy.rs"), &tracked).expect("poison the worktree path with a symlink WorkTreeSource would refuse");

        let committed = CodeExtractor::new()
            .extract_committed(&handle)
            .expect("extract_committed must succeed even though the worktree path is now a refused symlink -- it never opens it");
        assert!(
            committed.anchors().iter().any(|a| a.locator().normalized_name == "committed_marker"),
            "must be the committed anchor, never the symlinked decoy's"
        );
        assert!(!committed.anchors().iter().any(|a| a.locator().normalized_name == "decoy_must_never_appear"));

        let live_err = CodeExtractor::new().extract(&handle).expect_err("extract (live) must refuse the poisoned symlink, not read the decoy");
        assert!(matches!(live_err, UltramapError::UnsafeTarget { .. }), "expected UnsafeTarget, got {live_err:?}");
    }

    #[test]
    fn committed_content_digest_equals_an_independent_direct_blob_recompute() {
        let (repo, _handle) = seed_single_crate_repo("hermetic-independent-recompute", "pub fn digested() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");
        let committed = CodeExtractor::new().extract_committed(&handle).expect("extract committed");
        let anchor = committed.anchors().iter().find(|a| a.locator().normalized_name == "digested").expect("the seeded fn must be present");
        let blob = handle.read_blob_at_head("src/lib.rs").expect("read blob").expect("blob present at head");
        let expected = content_digest_of_region(&blob, None);
        assert_eq!(
            *anchor.content_digest(),
            expected,
            "extract_committed's content_digest must be derived from the SAME committed bytes an independent direct RepoAt::read_blob_at_head recompute sees"
        );
    }

    #[test]
    fn extract_and_extract_committed_agree_on_a_clean_committed_tree() {
        let (repo, _handle) = seed_single_crate_repo("clean-tree-parity", "pub fn clean() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");
        let live = CodeExtractor::new().extract(&handle).expect("live extract succeeds");
        let committed = CodeExtractor::new().extract_committed(&handle).expect("committed extract succeeds");
        assert_eq!(
            live.anchors().iter().map(crate::anchor::Anchor::locator).collect::<Vec<_>>(),
            committed.anchors().iter().map(crate::anchor::Anchor::locator).collect::<Vec<_>>(),
            "on a clean, fully-committed tree the live and committed code paths must agree on which anchors exist"
        );
    }

    #[test]
    fn extract_and_extract_committed_diverge_after_a_local_edit() {
        let (repo, _handle) = seed_single_crate_repo("dirty-tree-diverge", "pub fn v1() {}\n");
        let handle = RepoAt::discover(repo.path()).expect("re-discover at the seeded head");
        repo.write_file("src/lib.rs", "pub fn v2_uncommitted() {}\n");

        let live = CodeExtractor::new().extract(&handle).expect("live extract succeeds");
        let committed = CodeExtractor::new().extract_committed(&handle).expect("committed extract succeeds");
        assert!(live.anchors().iter().any(|a| a.locator().normalized_name == "v2_uncommitted"));
        assert!(committed.anchors().iter().any(|a| a.locator().normalized_name == "v1"));
        assert_ne!(
            live.anchors().iter().map(|a| a.locator().normalized_name.clone()).collect::<BTreeSet<_>>(),
            committed.anchors().iter().map(|a| a.locator().normalized_name.clone()).collect::<BTreeSet<_>>(),
            "a local edit must make the live and committed code extractions disagree -- this is the seam's whole point, not a defect"
        );
    }

    // ======================================================================
    // Self-inclusion gate (RULING r12/FC-5, D-SELF).
    //
    // Module named `self_inclusion` (never `self` -- a reserved keyword,
    // making `self::untracked_never_fresh` unrepresentable in Rust) so
    // `cargo test -p ll-ultramap untracked_never_fresh` selects the
    // `untracked_never_fresh_*` tests below by substring match against their
    // full path `...::self_inclusion::untracked_never_fresh_*`.
    // ======================================================================

    mod self_inclusion {
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::super::{
            is_64_char_lowercase_hex, is_self_crate_path, is_structurally_valid_gate_ultramap_receipt,
            phase_receipt_exists, phase_receipt_exists_capped, SelfInclusionPolicy, SELF_RECEIPT_MAX_DIR_ENTRIES,
        };
        use super::{CodeExtractor, ScratchRepo};
        use crate::extract::SurfaceExtractor;
        use crate::graph::FederatedGraph;
        use crate::repo::RepoAt;
        use crate::resolve::{resolve_symbol, Freshness};

        // ------------------------------------------------------------------
        // is_self_crate_path
        // ------------------------------------------------------------------

        #[test]
        fn is_self_crate_path_true_for_the_lib_rs_path_itself() {
            assert!(is_self_crate_path("crates/ll-ultramap/src/lib.rs"));
        }

        #[test]
        fn is_self_crate_path_true_for_a_deeply_nested_source_file() {
            assert!(is_self_crate_path("crates/ll-ultramap/src/extract/code.rs"));
        }

        #[test]
        fn is_self_crate_path_true_for_the_bare_crate_directory_name() {
            assert!(is_self_crate_path("crates/ll-ultramap"));
        }

        #[test]
        fn is_self_crate_path_false_for_a_sibling_workspace_member() {
            assert!(!is_self_crate_path("crates/ll-memory/src/lib.rs"));
        }

        #[test]
        fn is_self_crate_path_false_for_a_similarly_prefixed_crate_name() {
            // Must not treat `ll-ultramap-plugin` as a self path via a bare
            // prefix match that omits the trailing separator -- exactly why
            // `SELF_CRATE_PATH_PREFIX` carries a trailing `/`.
            assert!(!is_self_crate_path("crates/ll-ultramap-plugin/src/lib.rs"));
        }

        #[test]
        fn is_self_crate_path_false_for_an_empty_string() {
            assert!(!is_self_crate_path(""));
        }

        #[test]
        fn is_self_crate_path_false_for_an_unrelated_root_file() {
            assert!(!is_self_crate_path("Cargo.toml"));
        }

        // ------------------------------------------------------------------
        // phase_receipt_exists
        // ------------------------------------------------------------------

        static RECEIPTS_FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

        /// A throwaway, non-git receipts-directory fixture: plain filesystem
        /// entries only, cleaned up on drop. Deliberately NOT a `ScratchRepo`
        /// -- `phase_receipt_exists` never touches git at all.
        struct TempReceiptsDir {
            path: PathBuf,
        }

        impl TempReceiptsDir {
            fn new(label: &str) -> Self {
                let n = RECEIPTS_FIXTURE_COUNTER.fetch_add(1, Ordering::SeqCst);
                let path = std::env::temp_dir().join(format!("ll-ultramap-self-incl-{label}-{n}-{}", std::process::id()));
                std::fs::create_dir_all(&path).expect("create temp receipts dir");
                TempReceiptsDir { path }
            }

            fn path(&self) -> &Path {
                &self.path
            }

            /// Writes `name` with arbitrary `content` bytes.
            fn touch_content(&self, name: &str, content: &[u8]) {
                std::fs::write(self.path.join(name), content).expect("write fixture receipt file");
            }

            /// Writes `name` with a garbage/insufficient-fields body (a
            /// well-formed, but empty, JSON object) -- the pre-RM-3 shape
            /// that filename existence alone used to accept.
            fn touch(&self, name: &str) {
                self.touch_content(name, b"{}");
            }

            /// Writes `name` with a genuinely, RM-3-structurally-valid
            /// `GATE-ULTRAMAP` phase receipt body (see
            /// [`valid_receipt_json`]).
            fn touch_valid(&self, name: &str) {
                self.touch_content(name, valid_receipt_json().as_bytes());
            }
        }

        impl Drop for TempReceiptsDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }

        /// A GENUINE, RM-3-structurally-valid `GATE-ULTRAMAP` phase receipt
        /// body: `schema == "fable.receipt.v1"`, `gate == "GATE-ULTRAMAP"`,
        /// `verdict == "pass"`, and a 64-lowercase-hex-shaped `hash_self` --
        /// mirroring the fields `gates/gate-ultramap.sh` (frozen)'s own
        /// `mint_receipt` always sets, minus `hash_self` byte-exact
        /// recomputation (see [`is_structurally_valid_gate_ultramap_receipt`]'s
        /// own doc for that disclosed residual).
        fn valid_receipt_json() -> String {
            serde_json::json!({
                "schema": "fable.receipt.v1",
                "id": "GATE-ULTRAMAP-0001",
                "ts": "2026-07-13T00:00:00Z",
                "actor": "self-inclusion-test-fixture",
                "action": "GATE-ULTRAMAP:audit-assert",
                "permission_class": "read",
                "verdict": "pass",
                "gate": "GATE-ULTRAMAP",
                "phase": "P0",
                "evidence": [],
                "links": [],
                "hash_prev": "genesis",
                "hash_self": "a".repeat(64),
            })
            .to_string()
        }

        #[test]
        fn phase_receipt_exists_true_for_a_structurally_valid_pass_receipt() {
            let dir = TempReceiptsDir::new("valid");
            dir.touch_valid("GATE-ULTRAMAP-0001-pass.json");
            assert!(phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_a_matching_filename_whose_content_is_an_empty_json_object() {
            // The RM-3 security fix itself, characterized directly: the
            // PRE-fix behavior accepted this (filename alone was the
            // signal); post-fix, a well-formed-but-fieldless body is
            // refused.
            let dir = TempReceiptsDir::new("empty-object");
            dir.touch("GATE-ULTRAMAP-0001-pass.json");
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_an_empty_file() {
            let dir = TempReceiptsDir::new("empty-file");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", b"");
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_garbage_non_json_content() {
            let dir = TempReceiptsDir::new("garbage");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", b"not json at all {{{");
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_non_utf8_content() {
            let dir = TempReceiptsDir::new("non-utf8");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", &[0xFF, 0xFE, 0x00, 0x01]);
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_wrong_schema_field() {
            let mut receipt: serde_json::Value = serde_json::from_str(&valid_receipt_json()).expect("valid json");
            receipt["schema"] = serde_json::Value::String("lattice.receipt.v1".to_string());
            let dir = TempReceiptsDir::new("wrong-schema");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", receipt.to_string().as_bytes());
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_wrong_gate_field() {
            let mut receipt: serde_json::Value = serde_json::from_str(&valid_receipt_json()).expect("valid json");
            receipt["gate"] = serde_json::Value::String("GATE-OTHER".to_string());
            let dir = TempReceiptsDir::new("wrong-gate");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", receipt.to_string().as_bytes());
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_when_content_verdict_is_not_pass_even_though_the_filename_says_pass() {
            let mut receipt: serde_json::Value = serde_json::from_str(&valid_receipt_json()).expect("valid json");
            receipt["verdict"] = serde_json::Value::String("blocked".to_string());
            let dir = TempReceiptsDir::new("wrong-verdict");
            // The filename still says "-pass.json" -- only the CONTENT
            // verdict must govern now, never the filename token.
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", receipt.to_string().as_bytes());
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_true_regardless_of_the_verdict_token_named_in_the_filename_when_content_verdict_is_pass() {
            // The mirror direction: a real "pass" verdict in the CONTENT
            // must count even when the filename itself carries a
            // "-blocked" token -- the filename's verdict substring was
            // always decorative; the content is now authoritative.
            let dir = TempReceiptsDir::new("filename-blocked-content-pass");
            dir.touch_valid("GATE-ULTRAMAP-0002-blocked.json");
            assert!(phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_missing_hash_self_field() {
            let mut receipt: serde_json::Value = serde_json::from_str(&valid_receipt_json()).expect("valid json");
            receipt.as_object_mut().expect("object").remove("hash_self");
            let dir = TempReceiptsDir::new("missing-hash-self");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", receipt.to_string().as_bytes());
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_a_too_short_hash_self() {
            let mut receipt: serde_json::Value = serde_json::from_str(&valid_receipt_json()).expect("valid json");
            receipt["hash_self"] = serde_json::Value::String("a".repeat(63));
            let dir = TempReceiptsDir::new("short-hash-self");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", receipt.to_string().as_bytes());
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_an_uppercase_hash_self() {
            let mut receipt: serde_json::Value = serde_json::from_str(&valid_receipt_json()).expect("valid json");
            receipt["hash_self"] = serde_json::Value::String("A".repeat(64));
            let dir = TempReceiptsDir::new("uppercase-hash-self");
            dir.touch_content("GATE-ULTRAMAP-0001-pass.json", receipt.to_string().as_bytes());
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_true_with_multiple_entries_present() {
            let dir = TempReceiptsDir::new("multi");
            dir.touch("GATE-ULTRAMAP-0001-pass.json");
            dir.touch_valid("GATE-ULTRAMAP-0002-pass.json");
            dir.touch("STATUS.md");
            assert!(phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_true_when_a_valid_receipt_is_found_among_invalid_siblings() {
            let dir = TempReceiptsDir::new("mixed-valid-invalid");
            dir.touch("GATE-ULTRAMAP-0001-forged.json");
            dir.touch_content("GATE-ULTRAMAP-0002-forged.json", b"garbage");
            dir.touch_valid("GATE-ULTRAMAP-0003-pass.json");
            assert!(phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_an_empty_directory() {
            let dir = TempReceiptsDir::new("empty");
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_a_nonexistent_directory() {
            let path = std::env::temp_dir().join(format!("ll-ultramap-self-incl-absent-{}-{}", std::process::id(), line!()));
            assert!(!path.exists(), "sanity: this path must genuinely not exist");
            assert!(!phase_receipt_exists(&path));
        }

        #[test]
        fn phase_receipt_exists_false_for_a_non_matching_prefix() {
            let dir = TempReceiptsDir::new("wrong-prefix");
            dir.touch_valid("OTHER-GATE-0001-pass.json");
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_false_for_a_non_matching_suffix() {
            let dir = TempReceiptsDir::new("wrong-suffix");
            dir.touch_valid("GATE-ULTRAMAP-0001-pass.txt");
            assert!(!phase_receipt_exists(dir.path()));
        }

        #[test]
        fn phase_receipt_exists_no_panic_when_the_path_is_a_plain_file_not_a_directory() {
            let dir = TempReceiptsDir::new("file-not-dir");
            let file_path = dir.path().join("not-a-directory.txt");
            std::fs::write(&file_path, b"x").expect("write plain file");
            // Opening a plain file as a directory fails -- must fold into
            // `false`, never panic (the fail-closed contract this function
            // documents).
            assert!(!phase_receipt_exists(&file_path));
        }

        #[test]
        fn phase_receipt_exists_false_when_the_receipts_directory_itself_is_a_symlink() {
            let real = TempReceiptsDir::new("symlinked-dir-target");
            real.touch_valid("GATE-ULTRAMAP-0001-pass.json");
            let link = std::env::temp_dir().join(format!("ll-ultramap-self-incl-symlink-dir-{}", std::process::id()));
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(real.path(), &link).expect("seed symlinked receipts dir");
            assert!(!phase_receipt_exists(&link), "a symlinked receipts directory must be refused, never traversed");
            let _ = std::fs::remove_file(&link);
        }

        #[test]
        fn phase_receipt_exists_false_for_a_symlinked_receipt_file_even_though_its_target_is_a_valid_receipt() {
            let target_dir = TempReceiptsDir::new("symlink-file-target");
            target_dir.touch_valid("GATE-ULTRAMAP-0001-pass.json");
            let dir = TempReceiptsDir::new("symlink-file-holder");
            std::os::unix::fs::symlink(target_dir.path().join("GATE-ULTRAMAP-0001-pass.json"), dir.path().join("GATE-ULTRAMAP-0002-pass.json"))
                .expect("seed symlinked receipt file");
            assert!(!phase_receipt_exists(dir.path()), "a symlinked receipt FILE must be refused, never read through");
        }

        #[test]
        fn phase_receipt_exists_capped_refuses_the_whole_scan_when_real_entries_exceed_the_injected_cap() {
            // Mirrors this module's own `_capped` test idiom elsewhere
            // (`collect_rs_files_via_fd`'s H7 group): proves the
            // cardinality-DoS refusal fires at a real, small-scale boundary
            // without materializing `SELF_RECEIPT_MAX_DIR_ENTRIES`-plus-one
            // scratch files on disk.
            let dir = TempReceiptsDir::new("over-injected-cap");
            dir.touch_valid("GATE-ULTRAMAP-0001-pass.json");
            dir.touch("GATE-ULTRAMAP-0002-filler.json");
            dir.touch("GATE-ULTRAMAP-0003-filler.json");
            assert!(
                !phase_receipt_exists_capped(dir.path(), 2),
                "a directory with more real entries than the injected cap must refuse the WHOLE scan, \
                 never examine a truncated subset -- even though a valid receipt is physically present"
            );
        }

        #[test]
        fn phase_receipt_exists_capped_still_finds_a_valid_receipt_comfortably_under_the_injected_cap() {
            let dir = TempReceiptsDir::new("under-injected-cap");
            dir.touch_valid("GATE-ULTRAMAP-0001-pass.json");
            assert!(phase_receipt_exists_capped(dir.path(), 100));
        }

        #[test]
        fn phase_receipt_exists_delegates_to_the_real_production_ceiling_constant() {
            let dir = TempReceiptsDir::new("real-ceiling-delegation");
            dir.touch_valid("GATE-ULTRAMAP-0001-pass.json");
            assert!(
                phase_receipt_exists(dir.path()) == phase_receipt_exists_capped(dir.path(), SELF_RECEIPT_MAX_DIR_ENTRIES),
                "the public entry point must behave identically to its own capped core called with the real production ceiling"
            );
        }

        // ------------------------------------------------------------------
        // is_structurally_valid_gate_ultramap_receipt (pure, no filesystem)
        // ------------------------------------------------------------------

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_true_for_a_genuine_receipt() {
            assert!(is_structurally_valid_gate_ultramap_receipt(valid_receipt_json().as_bytes()));
        }

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_false_for_an_empty_object() {
            assert!(!is_structurally_valid_gate_ultramap_receipt(b"{}"));
        }

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_false_for_a_json_array() {
            assert!(!is_structurally_valid_gate_ultramap_receipt(b"[1, 2, 3]"));
        }

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_false_for_a_bare_json_string() {
            assert!(!is_structurally_valid_gate_ultramap_receipt(b"\"just a string\""));
        }

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_false_for_malformed_json() {
            assert!(!is_structurally_valid_gate_ultramap_receipt(b"{not valid"));
        }

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_false_for_non_utf8_bytes() {
            assert!(!is_structurally_valid_gate_ultramap_receipt(&[0xFF, 0xFE]));
        }

        #[test]
        fn is_structurally_valid_gate_ultramap_receipt_false_for_an_empty_byte_slice() {
            assert!(!is_structurally_valid_gate_ultramap_receipt(b""));
        }

        // ------------------------------------------------------------------
        // is_64_char_lowercase_hex (pure)
        // ------------------------------------------------------------------

        #[test]
        fn is_64_char_lowercase_hex_true_for_a_genuine_shape() {
            assert!(is_64_char_lowercase_hex(&"a".repeat(64)));
        }

        #[test]
        fn is_64_char_lowercase_hex_true_mixing_digits_and_lowercase_letters() {
            let candidate = "0123456789abcdef".repeat(4);
            assert_eq!(candidate.len(), 64, "sanity: this fixture string must itself be exactly 64 characters");
            assert!(is_64_char_lowercase_hex(&candidate));
        }

        #[test]
        fn is_64_char_lowercase_hex_false_for_63_characters() {
            assert!(!is_64_char_lowercase_hex(&"a".repeat(63)));
        }

        #[test]
        fn is_64_char_lowercase_hex_false_for_65_characters() {
            assert!(!is_64_char_lowercase_hex(&"a".repeat(65)));
        }

        #[test]
        fn is_64_char_lowercase_hex_false_for_uppercase() {
            assert!(!is_64_char_lowercase_hex(&"A".repeat(64)));
        }

        #[test]
        fn is_64_char_lowercase_hex_false_for_a_non_hex_character() {
            assert!(!is_64_char_lowercase_hex(&format!("{}g", "a".repeat(63))));
        }

        #[test]
        fn is_64_char_lowercase_hex_false_for_an_empty_string() {
            assert!(!is_64_char_lowercase_hex(""));
        }

        // ------------------------------------------------------------------
        // SelfInclusionPolicy::is_enabled (pure truth table, via from_parts)
        // ------------------------------------------------------------------

        #[test]
        fn is_enabled_true_when_both_conditions_hold() {
            assert!(SelfInclusionPolicy::from_parts(true, true).is_enabled());
        }

        #[test]
        fn is_enabled_false_when_only_lib_rs_is_committed() {
            assert!(!SelfInclusionPolicy::from_parts(true, false).is_enabled());
        }

        #[test]
        fn is_enabled_false_when_only_the_receipt_is_present() {
            assert!(!SelfInclusionPolicy::from_parts(false, true).is_enabled());
        }

        #[test]
        fn is_enabled_false_when_neither_condition_holds() {
            assert!(!SelfInclusionPolicy::from_parts(false, false).is_enabled());
        }

        // ------------------------------------------------------------------
        // SelfInclusionPolicy::evaluate + full CodeExtractor::extract wiring.
        // ------------------------------------------------------------------

        /// Seeds a two-member workspace scratch repo: a genuine
        /// `crates/ll-ultramap/src/lib.rs` at the SAME repository-relative
        /// path [`SELF_LIB_RS_PATH`][super::super::SELF_LIB_RS_PATH] checks,
        /// beside an ordinary `crates/other/src/lib.rs` sibling member.
        /// `commit_self` controls condition (a) (whether the self crate's
        /// `lib.rs` is committed); `add_receipt` controls condition (b)
        /// (whether a `GATE-ULTRAMAP-0001-pass.json` file is dropped into
        /// `gates/receipts/gate-ultramap/`, unconditionally as a plain
        /// filesystem write -- receipts are never git-tracked in production
        /// either, matching `gate-ultramap.sh`'s own `mint_receipt`).
        fn seed_self_inclusion_fixture(label: &str, commit_self: bool, add_receipt: bool) -> (ScratchRepo, RepoAt) {
            let repo = ScratchRepo::new(label);
            repo.init();
            repo.write_file("Cargo.toml", "[workspace]\nmembers = [\"crates/ll-ultramap\", \"crates/other\"]\n");
            repo.write_file("crates/other/Cargo.toml", "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
            repo.write_file("crates/other/src/lib.rs", "pub fn other_fn() {}\n");
            repo.write_file("crates/ll-ultramap/Cargo.toml", "[package]\nname = \"ll-ultramap\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
            if commit_self {
                repo.write_file("crates/ll-ultramap/src/lib.rs", "pub fn self_fn() {}\n");
                repo.commit("seed: committed self crate + other crate");
            } else {
                // Commit everything WITHOUT the self crate's `lib.rs` (its
                // own `Cargo.toml` IS committed -- an ordinary, legitimate
                // workspace member on disk), then write `lib.rs` afterward
                // so it stays genuinely untracked at HEAD -- the exact
                // "committed manifest, uncommitted/newly-arrived source"
                // shape an in-progress build produces.
                repo.commit("seed: other crate committed; self crate manifest only, no lib.rs yet");
                repo.write_file("crates/ll-ultramap/src/lib.rs", "pub fn self_fn() {}\n");
            }
            if add_receipt {
                // RM-3 (SHO F4 HIGH): a genuinely, structurally valid
                // receipt now -- filename existence alone is no longer
                // sufficient for condition (b), so this fixture's
                // `add_receipt = true` case must actually satisfy the
                // hardened content checks to keep meaning what its name
                // says.
                repo.write_file("gates/receipts/gate-ultramap/GATE-ULTRAMAP-0001-pass.json", &valid_receipt_json());
            }
            let handle = RepoAt::discover(repo.path()).expect("discover self-inclusion fixture");
            (repo, handle)
        }

        #[test]
        fn evaluate_reports_enabled_when_committed_and_receipted() {
            let (_repo, repo_at) = seed_self_inclusion_fixture("eval-both", true, true);
            assert!(SelfInclusionPolicy::evaluate(&repo_at).expect("evaluate").is_enabled());
        }

        #[test]
        fn committed_evaluation_ignores_untracked_receipts_and_worktree_deletion() {
            let (repo, initial) = seed_self_inclusion_fixture("eval-committed-only", true, true);
            assert!(
                !SelfInclusionPolicy::evaluate_committed(&initial).expect("untracked receipt is not authority").is_enabled(),
                "an untracked receipt must not enable committed audit coverage"
            );
            repo.commit("commit phase receipt");
            let pinned = RepoAt::discover(repo.path()).expect("discover committed receipt");
            assert!(SelfInclusionPolicy::evaluate_committed(&pinned).expect("committed evaluation").is_enabled());
            std::fs::remove_file(
                repo.path().join("gates/receipts/gate-ultramap/GATE-ULTRAMAP-0001-pass.json"),
            )
            .expect("remove working-tree receipt");
            assert!(
                SelfInclusionPolicy::evaluate_committed(&pinned).expect("pinned evaluation after deletion").is_enabled(),
                "mutable worktree deletion must not suppress committed self coverage"
            );
        }

        #[test]
        fn evaluate_reports_disabled_when_lib_rs_uncommitted() {
            let (_repo, repo_at) = seed_self_inclusion_fixture("eval-uncommitted", false, true);
            assert!(!SelfInclusionPolicy::evaluate(&repo_at).expect("evaluate").is_enabled());
        }

        #[test]
        fn evaluate_reports_disabled_when_receipt_missing() {
            let (_repo, repo_at) = seed_self_inclusion_fixture("eval-no-receipt", true, false);
            assert!(!SelfInclusionPolicy::evaluate(&repo_at).expect("evaluate").is_enabled());
        }

        #[test]
        fn evaluate_reports_disabled_when_neither_condition_holds() {
            let (_repo, repo_at) = seed_self_inclusion_fixture("eval-neither", false, false);
            assert!(!SelfInclusionPolicy::evaluate(&repo_at).expect("evaluate").is_enabled());
        }

        #[test]
        fn untracked_never_fresh_self_crate_excluded_when_lib_rs_uncommitted_even_with_receipt_present() {
            // Mechanical half of r12/FC-5: an uncommitted self crate is
            // excluded from the Extraction ENTIRELY, never merely trusted
            // to resolve to a non-Fresh stamp downstream.
            let (_repo, repo_at) = seed_self_inclusion_fixture("excl-uncommitted", false, true);
            let extraction = CodeExtractor::new().extract(&repo_at).expect("extract over the fixture workspace");
            assert!(
                extraction.anchors().iter().all(|a| a.source_path() != "crates/ll-ultramap/src/lib.rs"),
                "an untracked self-crate lib.rs must be mechanically excluded from the extraction"
            );
            assert!(
                extraction.anchors().iter().any(|a| a.source_path() == "crates/other/src/lib.rs"),
                "an ordinary, non-self sibling member must still be extracted normally"
            );
        }

        #[test]
        fn untracked_never_fresh_self_crate_excluded_when_receipt_missing_even_though_committed() {
            let (_repo, repo_at) = seed_self_inclusion_fixture("excl-no-receipt", true, false);
            let extraction = CodeExtractor::new().extract(&repo_at).expect("extract over the fixture workspace");
            assert!(
                extraction.anchors().iter().all(|a| a.source_path() != "crates/ll-ultramap/src/lib.rs"),
                "a committed self crate with no phase receipt yet must still be mechanically excluded"
            );
        }

        #[test]
        fn self_crate_included_once_both_conditions_hold() {
            let (_repo, repo_at) = seed_self_inclusion_fixture("incl-both", true, true);
            let extraction = CodeExtractor::new().extract(&repo_at).expect("extract over the fixture workspace");
            assert!(
                extraction.anchors().iter().any(|a| a.source_path() == "crates/ll-ultramap/src/lib.rs"),
                "once both r12/FC-5 conditions hold, the self crate must be mapped like any ordinary member"
            );
        }

        #[test]
        fn self_crate_included_via_extract_committed_once_both_conditions_hold() {
            // The same gate applies through the committed-blob entry point,
            // not merely the live working-tree walk.
            let (repo, _repo_at) = seed_self_inclusion_fixture("incl-both-committed", true, true);
            repo.commit("commit the phase receipt used by committed authority");
            let repo_at = RepoAt::discover(repo.path()).expect("discover committed receipt state");
            let extraction = CodeExtractor::new().extract_committed(&repo_at).expect("extract_committed over the fixture workspace");
            assert!(extraction.anchors().iter().any(|a| a.source_path() == "crates/ll-ultramap/src/lib.rs"));
            assert!(extraction.anchors().iter().any(|a| a.source_path() == "crates/other/src/lib.rs"));
        }

        #[test]
        fn extract_committed_excludes_the_self_crate_when_the_receipt_is_missing() {
            // `extract_committed` only ever sees TRACKED bytes (it reads via
            // `git ls-tree`/`cat-file`), so condition (a) is trivially true
            // for anything it walks at all -- this proves condition (b)
            // alone still gates it out through this entry point too.
            let (_repo, repo_at) = seed_self_inclusion_fixture("committed-no-receipt", true, false);
            let extraction = CodeExtractor::new().extract_committed(&repo_at).expect("extract_committed over the fixture workspace");
            assert!(extraction.anchors().iter().all(|a| a.source_path() != "crates/ll-ultramap/src/lib.rs"));
            assert!(extraction.anchors().iter().any(|a| a.source_path() == "crates/other/src/lib.rs"));
        }

        #[test]
        fn untracked_never_fresh_self_crate_symbol_fails_to_resolve_at_all_while_wholly_uncommitted() {
            // A symbol that exists ONLY inside the (mechanically excluded)
            // self crate must not resolve at all -- a stronger guarantee
            // than "never Fresh": there is no anchor to stamp in the first
            // place while r12/FC-5's gate stays disabled.
            let (_repo, repo_at) = seed_self_inclusion_fixture("excl-symbol", false, true);
            let extraction = CodeExtractor::new().extract(&repo_at).expect("extract");
            let graph = FederatedGraph::build(vec![extraction], repo_at.head().clone()).expect("build graph");
            let result = resolve_symbol(&graph, &repo_at, "self_fn").expect("resolve must not error on a genuinely absent symbol");
            assert!(
                result.matches.is_empty(),
                "a symbol defined only inside the mechanically-excluded self crate must resolve to zero matches, got {:?}",
                result.matches
            );
        }

        #[test]
        fn untracked_never_fresh_resolve_type_level_backstop_holds_for_an_untracked_file_added_inside_an_included_self_crate() {
            // Cross-check with resolve.rs's own (frozen, wave-1) TYPE-LEVEL
            // backstop -- never edited here, only exercised: even once BOTH
            // SelfInclusionPolicy conditions hold and the self crate is
            // genuinely mapped, a NEW file added inside it after the seed
            // commit (untracked at this pinned HEAD) must still never stamp
            // FreshAtHead. The mechanical gate (this module) and the
            // type-level check (resolve.rs) are two SEPARATE layers; this
            // test proves neither depends on the other to hold.
            let (repo_fixture, repo_at) = seed_self_inclusion_fixture("backstop", true, true);
            repo_fixture.write_file("crates/ll-ultramap/src/fresh_probe.rs", "pub fn untracked_probe_fn() {}\n");
            let extraction = CodeExtractor::new().extract(&repo_at).expect("extract with the untracked addition");
            let graph = FederatedGraph::build(vec![extraction], repo_at.head().clone()).expect("build graph");
            let result = resolve_symbol(&graph, &repo_at, "untracked_probe_fn").expect("resolve the untracked self-crate fn");
            assert_eq!(result.matches.len(), 1);
            let freshness = &result.matches[0].freshness;
            assert_ne!(
                *freshness,
                Freshness::FreshAtHead,
                "an untracked derivation source -- including one inside a now-included self crate -- must never \
                 stamp FreshAtHead (resolve.rs's own type-level backstop, verified here, never edited); got {freshness:?}"
            );
            assert_eq!(*freshness, Freshness::FreshInWorkTree, "got {freshness:?}");
        }
    }
}
